//! البحث العودي عن حلقة التصفير المتطاير غير المشروطة داخل التعابير ونقطة الدخول العامة.

use super::*;

pub(super) fn find_loop_in_expr(
    expr: &Expr,
    env: &mut WalkEnv<'_>,
    ctx: &mut ZeroizeCtx<'_>,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Block(eb) => find_loop_in_block(&eb.block, env, ctx),
        Expr::Unsafe(eu) => find_loop_in_block(&eu.block, env, ctx),
        Expr::If(eif) => {
            if find_loop_in_expr(&eif.cond, env, ctx) {
                return true;
            }
            match expr_const_bool_in(&eif.cond, env.const_bools) {
                Some(true) => env.with_child_scope(env.loop_depth, |then_env| {
                    find_loop_in_block(&eif.then_branch, then_env, ctx)
                }),
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    env.with_child_scope(env.loop_depth, |else_env| {
                        find_loop_in_expr(eb, else_env, ctx)
                    })
                }),
                None => {
                    let Some((_, else_expr)) = &eif.else_branch else {
                        return false;
                    };
                    let then_ok = env.with_child_scope(env.loop_depth, |then_env| {
                        find_loop_in_block(&eif.then_branch, then_env, ctx)
                    });
                    if !then_ok {
                        return false;
                    }
                    env.with_child_scope(env.loop_depth, |else_env| {
                        find_loop_in_expr(else_expr, else_env, ctx)
                    })
                }
            }
        }
        Expr::Match(em) => find_loop_in_match(em, env, ctx),
        Expr::ForLoop(ef) => {
            if expr_is_statically_empty_range(&ef.expr) {
                return false;
            }
            let iter_kind = expr_is_secret(&ef.expr, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            let buf_bound = expr_references_buf_or_len(&ef.expr, env.taint, env.aux);
            env.with_child_scope(env.loop_depth + 1, |body_env| {
                bind_pat_taint(body_env.taint, &ef.pat, iter_kind, &[]);
                check_loop_body(&ef.body, buf_bound, body_env, ctx)
            })
        }
        Expr::While(ew) => {
            if expr_const_bool_in(&ew.cond, env.const_bools) == Some(false) {
                return false;
            }
            let buf_bound = expr_references_buf_or_len(&ew.cond, env.taint, env.aux);
            env.with_child_scope(env.loop_depth + 1, |body_env| {
                if let Expr::Let(el) = unwrap_transparent_expr(&ew.cond) {
                    let kind = expr_is_secret(&el.expr, body_env.taint, body_env.const_bools)
                        .then_some(TaintKind::SecretSlice);
                    bind_pat_taint(body_env.taint, &el.pat, kind, &[]);
                }
                check_loop_body(&ew.body, buf_bound, body_env, ctx)
            })
        }
        Expr::Loop(el) => {
            let buf_bound = loop_body_has_buf_bound_exit(&el.body, env.taint, env.aux);
            env.with_child_scope(env.loop_depth + 1, |body_env| {
                check_loop_body(&el.body, buf_bound, body_env, ctx)
            })
        }
        Expr::MethodCall(mc)
            if ident_eq(&mc.method, "for_each")
                && mc.args.len() == 1
                && !expr_is_statically_empty_range(&mc.receiver)
                && expr_references_buf_or_len(&mc.receiver, env.taint, env.aux) =>
        {
            if let Some(arg0) = mc.args.first()
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg0)
            {
                let param_kind = expr_is_secret(&mc.receiver, env.taint, env.const_bools)
                    .then_some(TaintKind::SecretSlice);
                return env.with_child_scope(env.loop_depth + 1, |closure_env| {
                    for pat in &closure.inputs {
                        bind_pat_taint(closure_env.taint, pat, param_kind, &[]);
                    }
                    analyze_zeroize_expr(&closure.body, closure_env, ctx)
                        .is_unconditional_on_continue()
                });
            }
            false
        }
        Expr::Assign(assign) => {
            let rhs_kind = expr_is_secret(&assign.right, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            let aux_val = expr_references_buf_or_len(&assign.right, env.taint, env.aux);
            apply_assign_lhs_taint(env.taint, &assign.left, rhs_kind);
            let mut lhs_names = Vec::new();
            collect_assign_lhs_idents(&assign.left, &mut lhs_names);
            for name in lhs_names {
                env.aux.assign(&name, aux_val);
            }
            false
        }
        Expr::Let(el) => {
            let kind = expr_is_secret(&el.expr, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            let aux_val = expr_references_buf_or_len(&el.expr, env.taint, env.aux);
            bind_pat_taint(env.taint, &el.pat, kind, &[]);
            bind_pat_aux(env.aux, &el.pat, aux_val);
            false
        }
        _ => false,
    }
}

fn expr_is_buf_len(expr: &Expr, buf_param: &str) -> bool {
    matches!(
        unwrap_transparent_expr(expr),
        Expr::MethodCall(mc)
            if mc.method == "len"
                && mc.args.is_empty()
                && matches!(
                    unwrap_transparent_expr(&mc.receiver),
                    Expr::Path(ep) if ep.qself.is_none() && ep.path.is_ident(buf_param)
                )
    )
}

fn arm_proves_empty_buf_len(arm: &syn::Arm) -> bool {
    if matches!(
        &arm.pat,
        syn::Pat::Lit(pl) if matches!(&pl.lit, syn::Lit::Int(li) if li.base10_parse::<u128>().ok() == Some(0))
    ) && arm.guard.is_none()
    {
        return true;
    }
    if let Some((id, _)) = crate::shared::pat_single_ident(&arm.pat)
        && let Some((_, guard)) = &arm.guard
        && let Expr::Binary(eb) = unwrap_transparent_expr(guard)
        && matches!(eb.op, syn::BinOp::Eq(_))
    {
        let is_id = |e: &Expr| matches!(unwrap_transparent_expr(e), Expr::Path(ep) if ep.qself.is_none() && ep.path.is_ident(id));
        let is_zero = |e: &Expr| matches!(unwrap_transparent_expr(e), Expr::Lit(el) if matches!(&el.lit, syn::Lit::Int(li) if li.base10_parse::<u128>().ok() == Some(0)));
        return (is_id(&eb.left) && is_zero(&eb.right)) || (is_zero(&eb.left) && is_id(&eb.right));
    }
    false
}

fn find_loop_in_match(
    em: &syn::ExprMatch,
    env: &mut WalkEnv<'_>,
    ctx: &mut ZeroizeCtx<'_>,
) -> bool {
    if find_loop_in_expr(&em.expr, env, ctx) {
        return true;
    }
    let scrut_is_buf_len = !ctx.buf_shadowed && expr_is_buf_len(&em.expr, ctx.buf_param);
    let scrut_kind =
        expr_is_secret(&em.expr, env.taint, env.const_bools).then_some(TaintKind::SecretSlice);
    let scrut_val = expr_const_val_in(&em.expr, env.const_bools);
    let mut found_live_arm = false;
    for arm in &em.arms {
        if let Some(ref sv) = scrut_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        if scrut_is_buf_len && arm_proves_empty_buf_len(arm) {
            continue;
        }
        let arm_res = env.with_child_scope(env.loop_depth, |arm_env| {
            bind_pat_taint(arm_env.taint, &arm.pat, scrut_kind, &[]);
            if let Some(ref sv) = scrut_val {
                bind_pat_const_val_in(arm_env.const_bools, &arm.pat, sv);
            }
            let dead_guard = arm
                .guard
                .as_ref()
                .is_some_and(|(_, g)| expr_const_bool_in(g, arm_env.const_bools) == Some(false));
            if dead_guard {
                None
            } else {
                Some(find_loop_in_expr(&arm.body, arm_env, ctx))
            }
        });
        if let Some(ok) = arm_res {
            found_live_arm = true;
            if !ok {
                return false;
            }
        }
        if let Some(ref sv) = scrut_val
            && arm.guard.is_none()
            && pat_matches_const_val(&arm.pat, sv) == Some(true)
        {
            break;
        }
    }
    found_live_arm
}

/// يتحقق من وجود حلقة مرتبطة بالمخزن `buf_param` تنفّذ `write_volatile` بقيمة صفرية
/// على مسار غير مشروط داخل جسم الحلقة.
pub(in crate::ast) fn block_has_unconditional_volatile_zeroize_in_loop(
    block: &Block,
    buf_param: &str,
    file_source: Option<&ParsedSource>,
) -> bool {
    let mut taint: TaintScope = ScopeStack::new();
    let mut aux: ScopeStack<bool> = ScopeStack::new();
    let mut const_bools = ConstBoolScope::for_block(block);
    if let Some(src) = file_source {
        for item in &src.file().items {
            if let Item::Const(ic) = item {
                bind_const_item_bool(&mut const_bools, ic);
            }
        }
    }
    taint.bind(buf_param.to_string(), Some(TaintKind::SecretSlice));
    let mut env = WalkEnv {
        taint: &mut taint,
        aux: &mut aux,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    let mut ctx = ZeroizeCtx {
        file_source,
        buf_param,
        buf_shadowed: false,
        block_labels: Vec::new(),
    };
    find_loop_in_block(block, &mut env, &mut ctx)
}
