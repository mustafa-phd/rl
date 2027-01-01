//! فحص استدعاء معامل الإغلاق في الدوال المساعدة المستخرج من `reachability_helpers.rs`.

use syn::{Block, ExprCall, Item, Signature, Stmt};

use super::super::super::{collect_alias_candidates, collect_pat_idents};
use super::super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool,
    expr_is_unconditional_terminator_in,
};
use super::{
    LocalFnScope, MAX_HELPER_DEPTH, ReachabilityCtx, collect_block_local_fns,
    expr_invokes_param_reachably, expr_matches_param_ident, helper_sig_param_names_at,
    resolve_helper_callee_name,
};

pub(super) fn block_invokes_param_reachably(
    block: &Block,
    param_names: &[String],
    tail_iter_consumed: bool,
    parent_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    let block_fns = collect_block_local_fns(block);
    let local_fns = if block_fns.is_empty() {
        parent_fns
    } else {
        &LocalFnScope::Frame {
            parent: parent_fns,
            fns: &block_fns,
        }
    };

    ConstBoolScope::in_scope_with(
        ctx,
        |c| &mut c.const_bools,
        |ctx| {
            let mut active_names: Vec<String> = param_names.to_vec();
            let len = block.stmts.len();
            for (idx, stmt) in block.stmts.iter().enumerate() {
                let is_last = idx + 1 == len;
                match stmt {
                    Stmt::Local(local) => {
                        if let Some(init) = &local.init {
                            if expr_invokes_param_reachably(
                                &init.expr,
                                &active_names,
                                false,
                                local_fns,
                                ctx,
                            ) {
                                return true;
                            }
                            if let Some((_, diverge)) = &init.diverge
                                && expr_invokes_param_reachably(
                                    diverge,
                                    &active_names,
                                    false,
                                    local_fns,
                                    ctx,
                                )
                            {
                                return true;
                            }
                            let mut bound = Vec::new();
                            collect_pat_idents(&local.pat, &mut bound);
                            if expr_matches_param_ident(&init.expr, &active_names) {
                                active_names.extend(bound);
                            } else {
                                match bound.as_slice() {
                                    [] => {}
                                    [single] => active_names.retain(|name| name != single),
                                    [first, second] => {
                                        active_names.retain(|name| name != first && name != second)
                                    }
                                    many => {
                                        let shadowed: std::collections::HashSet<&str> =
                                            many.iter().map(String::as_str).collect();
                                        active_names
                                            .retain(|name| !shadowed.contains(name.as_str()));
                                    }
                                }
                            }
                        }
                        bind_local_const_bool(
                            &mut ctx.const_bools,
                            &local.pat,
                            local.init.as_ref().map(|i| i.expr.as_ref()),
                        );
                    }
                    Stmt::Expr(expr, semi) => {
                        let expr_consumed = tail_iter_consumed && is_last && semi.is_none();
                        if expr_invokes_param_reachably(
                            expr,
                            &active_names,
                            expr_consumed,
                            local_fns,
                            ctx,
                        ) {
                            return true;
                        }
                        if expr_is_unconditional_terminator_in(expr, &mut ctx.const_bools) {
                            break;
                        }
                    }
                    Stmt::Item(Item::Const(ic)) => {
                        bind_const_item_bool(&mut ctx.const_bools, ic);
                    }
                    Stmt::Item(_) | Stmt::Macro(_) => {}
                }
            }
            false
        },
    )
}

fn helper_body_invokes_param_at(
    sig: &Signature,
    block: &Block,
    arg_idx: usize,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    if ctx.helper_depth >= MAX_HELPER_DEPTH {
        return false;
    }
    let param_names = helper_sig_param_names_at(sig, arg_idx);
    if param_names.is_empty() {
        return false;
    }
    let block_id = std::ptr::from_ref(block) as usize;
    if !ctx.visited.insert(block_id) {
        return false;
    }
    ctx.helper_depth += 1;
    let saved_bools = std::mem::replace(&mut ctx.const_bools, ConstBoolScope::for_block(block));
    let invoked =
        block_invokes_param_reachably(block, &param_names, false, &LocalFnScope::Empty, ctx);
    ctx.const_bools = saved_bools;
    ctx.helper_depth -= 1;
    ctx.visited.remove(&block_id);
    invoked
}

/// يحلّ أولًا الدالة المساعدة محليًا أو داخل نفس الملف:
/// - `Some(true)`: وُجد تعريف محلي/في الملف وثبت استدعاؤه لمعامل الإغلاق.
/// - `Some(false)`: وُجد تعريف محلي/في الملف ولم يثبت استدعاؤه (يُمنع الرجوع إلى قائمة السماح).
/// - `None`: لم يوجد تعريف محلي/في الملف (يجوز الرجوع إلى قائمة السماح القياسية).
pub(in crate::ast::taint) fn call_invokes_closure_arg(
    ec: &ExprCall,
    arg_idx: usize,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> Option<bool> {
    let callee_ident = resolve_helper_callee_name(ec)?;

    if let Some((sig, block)) = local_fns.find(callee_ident) {
        return Some(helper_body_invokes_param_at(sig, block, arg_idx, ctx));
    }

    let parsed = ctx.file_source?;
    let callee_name = callee_ident.to_string();
    let candidates = collect_alias_candidates(&callee_name, parsed.use_aliases());
    let mut matched_bodies = Vec::new();
    for candidate in candidates {
        for body in parsed.fn_bodies(candidate) {
            if let Some(sig) = body.sig {
                matched_bodies.push((sig, body.block));
            }
        }
    }
    if matched_bodies.is_empty() {
        return None;
    }
    Some(
        matched_bodies
            .into_iter()
            .all(|(sig, block)| helper_body_invokes_param_at(sig, block, arg_idx, ctx)),
    )
}
