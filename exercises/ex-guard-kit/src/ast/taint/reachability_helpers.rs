//! التحقّق من استدعاء معامل الإغلاق داخل الدوال المساعدة المحلية أو المعرَّفة في نفس الملف،
//! مع حماية ضد الدورات وتقييد العمق بـ `MAX_HELPER_DEPTH`.

use std::collections::HashSet;

use syn::{Block, Expr, ExprCall, FnArg, Item, Signature, Stmt};

use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::{
    ParsedSource, collect_alias_candidates, collect_pat_idents, unwrap_transparent_expr,
};
use super::const_eval::{
    ConstBoolScope, bind_local_const_bool, expr_const_bool_in, expr_is_unconditional_terminator_in,
};
use super::expr_taint::{
    MAX_HELPER_DEPTH, expr_call_last_ident_in, unwrap_expr_and_single_tail_block,
};
use super::flow::expr_is_statically_empty_range;
use super::reachability_loops::{
    CONSUMING_ITER_METHODS, EAGER_CLOSURE_PRIMITIVES, EMPTY_PRUNABLE_ITER_METHODS,
    LAZY_ITER_ADAPTERS, LAZY_ITER_CONSTRUCTORS,
    expr_is_statically_dead_option_or_result_combinator, expr_is_statically_live_option_or_result,
};

const FN_TRAIT_CALL_METHODS: &[&str] = &["call_once", "call_mut", "call"];

pub(super) fn expr_call_matches_callee(
    ec: &ExprCall,
    callee: &str,
    file_source: Option<&ParsedSource>,
) -> bool {
    if expr_call_last_ident_in(ec, &[callee]) {
        return true;
    }
    if let Some(parsed) = file_source
        && let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
        && let Some(seg) = ep.path.segments.last()
    {
        return crate::ast::alias_resolves_to(&seg.ident.to_string(), callee, parsed.use_aliases());
    }
    false
}

pub(super) struct ReachabilityCtx<'src> {
    pub(super) file_source: Option<&'src ParsedSource>,
    visited: HashSet<usize>,
    helper_depth: usize,
    pub(super) const_bools: ConstBoolScope,
}

impl<'src> ReachabilityCtx<'src> {
    pub(super) fn new(file_source: Option<&'src ParsedSource>, root_block: &Block) -> Self {
        let mut visited = HashSet::new();
        visited.insert(std::ptr::from_ref(root_block) as usize);
        Self {
            file_source,
            visited,
            helper_depth: 0,
            const_bools: ConstBoolScope::for_block(root_block),
        }
    }
}

pub(super) enum LocalFnScope<'a> {
    Empty,
    Frame {
        parent: &'a LocalFnScope<'a>,
        fns: &'a [(&'a Signature, &'a Block)],
    },
}

impl<'a> LocalFnScope<'a> {
    fn find(&self, name: &syn::Ident) -> Option<(&'a Signature, &'a Block)> {
        match self {
            Self::Empty => None,
            Self::Frame { parent, fns } => fns
                .iter()
                .rev()
                .find(|(sig, _)| sig.ident == *name)
                .copied()
                .or_else(|| parent.find(name)),
        }
    }
}

pub(super) fn collect_block_local_fns(block: &Block) -> Vec<(&Signature, &Block)> {
    block
        .stmts
        .iter()
        .filter_map(|stmt| match stmt {
            Stmt::Item(Item::Fn(item_fn)) => Some((&item_fn.sig, item_fn.block.as_ref())),
            _ => None,
        })
        .collect()
}

fn resolve_helper_callee_name(ec: &ExprCall) -> Option<&syn::Ident> {
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return None;
    };
    if ep.qself.is_some() {
        return None;
    }
    if let Some(ident) = ep.path.get_ident() {
        return Some(ident);
    }
    let first = ep.path.segments.first()?;
    if first.ident == "self" || first.ident == "crate" || first.ident == "super" {
        return ep.path.segments.last().map(|seg| &seg.ident);
    }
    None
}

fn expr_matches_param_ident(mut expr: &Expr, param_names: &[String]) -> bool {
    loop {
        match unwrap_expr_and_single_tail_block(expr) {
            Expr::Reference(er) => expr = &er.expr,
            Expr::Path(ep) => {
                return ep.qself.is_none()
                    && ep
                        .path
                        .get_ident()
                        .is_some_and(|id| param_names.iter().any(|name| id == name));
            }
            _ => return false,
        }
    }
}

fn helper_sig_param_names_at(sig: &Signature, arg_idx: usize) -> Vec<String> {
    let mut typed_idx = 0usize;
    for input in &sig.inputs {
        if let FnArg::Typed(pat_ty) = input {
            if typed_idx == arg_idx {
                let mut names = Vec::new();
                collect_pat_idents(&pat_ty.pat, &mut names);
                return names;
            }
            typed_idx += 1;
        }
    }
    Vec::new()
}

fn call_invokes_param_reachably(
    ec: &ExprCall,
    param_names: &[String],
    iter_consumed: bool,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    if expr_matches_param_ident(&ec.func, param_names) {
        return true;
    }
    if expr_call_last_ident_in(ec, FN_TRAIT_CALL_METHODS)
        && ec
            .args
            .first()
            .is_some_and(|arg| expr_matches_param_ident(arg, param_names))
    {
        return true;
    }
    if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
        return ec
            .args
            .iter()
            .any(|arg| expr_invokes_param_reachably(arg, param_names, false, local_fns, ctx))
            || expr_invokes_param_reachably(&closure.body, param_names, false, local_fns, ctx);
    }
    let allow_primitive = expr_call_last_ident_in(ec, EAGER_CLOSURE_PRIMITIVES)
        || (iter_consumed && expr_call_last_ident_in(ec, LAZY_ITER_CONSTRUCTORS));
    if expr_invokes_param_reachably(&ec.func, param_names, false, local_fns, ctx) {
        return true;
    }
    for (idx, arg) in ec.args.iter().enumerate() {
        let invoked_by_callee =
            call_invokes_closure_arg(ec, idx, local_fns, ctx).unwrap_or(allow_primitive);
        if expr_matches_param_ident(arg, param_names) && invoked_by_callee {
            return true;
        }
        if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
            && invoked_by_callee
            && expr_invokes_param_reachably(&closure.body, param_names, false, local_fns, ctx)
        {
            return true;
        }
        if expr_invokes_param_reachably(arg, param_names, false, local_fns, ctx) {
            return true;
        }
    }
    false
}

fn method_call_invokes_param_reachably(
    mc: &syn::ExprMethodCall,
    param_names: &[String],
    iter_consumed: bool,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    if FN_TRAIT_CALL_METHODS.iter().any(|&m| mc.method == m)
        && expr_matches_param_ident(&mc.receiver, param_names)
    {
        return true;
    }
    let is_consuming = CONSUMING_ITER_METHODS.iter().any(|&m| mc.method == m);
    let receiver_consumed =
        (iter_consumed || is_consuming) && !expr_is_statically_empty_range(&mc.receiver);
    if expr_invokes_param_reachably(&mc.receiver, param_names, receiver_consumed, local_fns, ctx) {
        return true;
    }
    let method_name = mc.method.to_string();
    let is_eager = EAGER_CLOSURE_PRIMITIVES.iter().any(|&m| mc.method == m);
    let is_lazy_adapter = LAZY_ITER_ADAPTERS.iter().any(|&m| mc.method == m);
    let is_invoking = is_eager
        || (is_lazy_adapter
            && (iter_consumed
                || expr_is_statically_live_option_or_result(&mc.receiver, &method_name)));
    let empty_iter = EMPTY_PRUNABLE_ITER_METHODS.iter().any(|&m| mc.method == m)
        && expr_is_statically_empty_range(&mc.receiver);
    if is_invoking && !empty_iter {
        for (arg_idx, arg) in mc.args.iter().enumerate() {
            if expr_is_statically_dead_option_or_result_combinator(
                &mc.receiver,
                &method_name,
                arg_idx,
            ) {
                continue;
            }
            if expr_matches_param_ident(arg, param_names) {
                return true;
            }
            if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
                && expr_invokes_param_reachably(&closure.body, param_names, false, local_fns, ctx)
            {
                return true;
            }
        }
    }
    mc.args
        .iter()
        .any(|arg| expr_invokes_param_reachably(arg, param_names, false, local_fns, ctx))
}

fn expr_invokes_param_reachably(
    expr: &Expr,
    param_names: &[String],
    iter_consumed: bool,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    match expr {
        Expr::Paren(ep) => {
            expr_invokes_param_reachably(&ep.expr, param_names, iter_consumed, local_fns, ctx)
        }
        Expr::Group(eg) => {
            expr_invokes_param_reachably(&eg.expr, param_names, iter_consumed, local_fns, ctx)
        }
        Expr::Call(ec) => {
            call_invokes_param_reachably(ec, param_names, iter_consumed, local_fns, ctx)
        }
        Expr::MethodCall(mc) => {
            method_call_invokes_param_reachably(mc, param_names, iter_consumed, local_fns, ctx)
        }
        Expr::If(eif) => {
            if expr_invokes_param_reachably(&eif.cond, param_names, false, local_fns, ctx) {
                return true;
            }
            match expr_const_bool_in(&eif.cond, &ctx.const_bools) {
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_invokes_param_reachably(eb, param_names, iter_consumed, local_fns, ctx)
                }),
                Some(true) => block_invokes_param_reachably(
                    &eif.then_branch,
                    param_names,
                    iter_consumed,
                    local_fns,
                    ctx,
                ),
                None => {
                    block_invokes_param_reachably(
                        &eif.then_branch,
                        param_names,
                        iter_consumed,
                        local_fns,
                        ctx,
                    ) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                        expr_invokes_param_reachably(eb, param_names, iter_consumed, local_fns, ctx)
                    })
                }
            }
        }
        Expr::While(ew) => {
            if expr_invokes_param_reachably(&ew.cond, param_names, false, local_fns, ctx) {
                return true;
            }
            if expr_const_bool_in(&ew.cond, &ctx.const_bools) == Some(false) {
                return false;
            }
            block_invokes_param_reachably(&ew.body, param_names, false, local_fns, ctx)
        }
        Expr::ForLoop(ef) => {
            let non_empty = !expr_is_statically_empty_range(&ef.expr);
            if expr_invokes_param_reachably(&ef.expr, param_names, non_empty, local_fns, ctx) {
                return true;
            }
            if !non_empty {
                return false;
            }
            block_invokes_param_reachably(&ef.body, param_names, false, local_fns, ctx)
        }
        Expr::Loop(el) => {
            block_invokes_param_reachably(&el.body, param_names, false, local_fns, ctx)
        }
        Expr::Block(eb) => {
            block_invokes_param_reachably(&eb.block, param_names, iter_consumed, local_fns, ctx)
        }
        Expr::Unsafe(eu) => {
            block_invokes_param_reachably(&eu.block, param_names, iter_consumed, local_fns, ctx)
        }
        Expr::Match(em) => {
            expr_invokes_param_reachably(&em.expr, param_names, false, local_fns, ctx)
                || em.arms.iter().any(|arm| {
                    if let Some((_, guard)) = &arm.guard {
                        if expr_invokes_param_reachably(guard, param_names, false, local_fns, ctx) {
                            return true;
                        }
                        if expr_const_bool_in(guard, &ctx.const_bools) == Some(false) {
                            return false;
                        }
                    }
                    expr_invokes_param_reachably(
                        &arm.body,
                        param_names,
                        iter_consumed,
                        local_fns,
                        ctx,
                    )
                })
        }
        Expr::Closure(_) => false,
        _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if expr_invokes_param_reachably(child, param_names, false, local_fns, ctx) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Block(b) => {
                if block_invokes_param_reachably(b, param_names, false, local_fns, ctx) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
            _ => WalkAction::Continue,
        }),
    }
}

fn block_invokes_param_reachably(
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

    let bool_cp = ctx.const_bools.enter_scope();
    let mut active_names: Vec<String> = param_names.to_vec();
    let mut matched = false;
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
                        matched = true;
                        break;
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
                        matched = true;
                        break;
                    }
                    let mut bound = Vec::new();
                    collect_pat_idents(&local.pat, &mut bound);
                    if expr_matches_param_ident(&init.expr, &active_names) {
                        active_names.extend(bound);
                    } else if !bound.is_empty() {
                        active_names.retain(|name| !bound.iter().any(|b| b == name));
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
                if expr_invokes_param_reachably(expr, &active_names, expr_consumed, local_fns, ctx)
                {
                    matched = true;
                    break;
                }
                if expr_is_unconditional_terminator_in(expr, &mut ctx.const_bools) {
                    break;
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    ctx.const_bools.leave_scope(bool_cp);
    matched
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
pub(super) fn call_invokes_closure_arg(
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

#[allow(clippy::too_many_arguments)]
pub(super) fn expr_call_contains_reachable_call(
    ec: &ExprCall,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
    iter_consumed: bool,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    use super::reachability::expr_contains_reachable_call;
    let loop_ok = !require_active_loop || loop_depth > 0;
    if loop_ok && expr_call_matches_callee(ec, callee, ctx.file_source) {
        return true;
    }
    if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
        return ec.args.iter().any(|arg| {
            expr_contains_reachable_call(
                arg,
                callee,
                require_active_loop,
                loop_depth,
                false,
                local_fns,
                ctx,
            )
        }) || expr_contains_reachable_call(
            &closure.body,
            callee,
            require_active_loop,
            loop_depth,
            false,
            local_fns,
            ctx,
        );
    }
    let is_consumed_repeat_with = iter_consumed
        && ec.args.len() == 1
        && expr_call_matches_callee(ec, "repeat_with", ctx.file_source);
    let allow_primitive = !require_active_loop
        && (expr_call_last_ident_in(ec, EAGER_CLOSURE_PRIMITIVES)
            || (iter_consumed && expr_call_last_ident_in(ec, LAZY_ITER_CONSTRUCTORS)));
    if expr_contains_reachable_call(
        &ec.func,
        callee,
        require_active_loop,
        loop_depth,
        false,
        local_fns,
        ctx,
    ) {
        return true;
    }
    for (arg_idx, arg) in ec.args.iter().enumerate() {
        if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg) {
            let helper = call_invokes_closure_arg(ec, arg_idx, local_fns, ctx);
            let next_depth = if is_consumed_repeat_with && arg_idx == 0 && helper.is_none() {
                Some(loop_depth + 1)
            } else if !require_active_loop && helper.unwrap_or(allow_primitive) {
                Some(loop_depth)
            } else {
                None
            };
            if let Some(d) = next_depth
                && expr_contains_reachable_call(
                    &closure.body,
                    callee,
                    require_active_loop,
                    d,
                    false,
                    local_fns,
                    ctx,
                )
            {
                return true;
            }
        }
        if expr_contains_reachable_call(
            arg,
            callee,
            require_active_loop,
            loop_depth,
            false,
            local_fns,
            ctx,
        ) {
            return true;
        }
    }
    false
}
