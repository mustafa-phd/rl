//! فحص المنهيات غير المشروطة (`return`/`break`/`continue`/ماكروز التوقف) عبر `ConstBoolLookup`.

use super::*;

fn block_is_unconditional_terminator_shared(block: &Block, env: &ConstBoolLookup<'_>) -> bool {
    let _guard = env.active_scope().scoped();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if local
                    .init
                    .as_ref()
                    .is_some_and(|i| expr_is_unconditional_terminator_shared(&i.expr, env))
                {
                    return true;
                }
                bind_local_const_bool_in_lookup(
                    env,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) if expr_is_unconditional_terminator_shared(expr, env) => {
                return true;
            }
            Stmt::Item(Item::Const(ic)) => bind_const_item_bool_in_lookup(env, ic),
            Stmt::Macro(sm) if macro_is_unconditional_terminator(&sm.mac) => return true,
            Stmt::Expr(..) | Stmt::Macro(_) | Stmt::Item(_) => {}
        }
    }
    false
}

pub(in crate::ast::taint) fn expr_is_unconditional_terminator(expr: &Expr) -> bool {
    let scope = ConstBoolScope::for_expr(expr);
    expr_is_unconditional_terminator_shared(expr, &ConstBoolLookup::Root(&scope))
}

pub(in crate::ast::taint) fn expr_is_unconditional_terminator_in(
    expr: &Expr,
    env: &mut ConstBoolScope,
) -> bool {
    expr_is_unconditional_terminator_shared(expr, &ConstBoolLookup::Root(env))
}

pub(super) fn expr_is_unconditional_terminator_shared(
    expr: &Expr,
    env: &ConstBoolLookup<'_>,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => macro_is_unconditional_terminator(&em.mac),
        Expr::Block(eb) => block_is_unconditional_terminator_shared(&eb.block, env),
        Expr::Unsafe(eu) => block_is_unconditional_terminator_shared(&eu.block, env),
        Expr::If(eif) => match expr_const_bool_in_lookup(&eif.cond, env) {
            Some(true) => block_is_unconditional_terminator_shared(&eif.then_branch, env),
            Some(false) => eif
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| expr_is_unconditional_terminator_shared(eb, env)),
            None => {
                block_is_unconditional_terminator_shared(&eif.then_branch, env)
                    && eif
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, eb)| expr_is_unconditional_terminator_shared(eb, env))
            }
        },
        Expr::Match(em) => {
            if expr_is_unconditional_terminator_shared(&em.expr, env) {
                return true;
            }
            let scrutinee_val =
                crate::ast::taint::const_pat::expr_const_val_in_lookup(&em.expr, env);
            let mut any_reachable = false;
            for arm in &em.arms {
                if let Some(ref sv) = scrutinee_val
                    && crate::ast::taint::const_pat::pat_matches_const_val(&arm.pat, sv)
                        == Some(false)
                {
                    continue;
                }
                let active = env.active_scope();
                let arm_guard = active.scoped();
                if let Some(ref sv) = scrutinee_val {
                    bind_pat_const_val_shared(active, &arm.pat, sv);
                } else {
                    let mut bound_names = Vec::new();
                    collect_pat_idents(&arm.pat, &mut bound_names);
                    for name in bound_names {
                        active.bind_shared(name, None);
                    }
                }
                if let Some((_, guard)) = &arm.guard {
                    if expr_is_unconditional_terminator_shared(guard, env) {
                        any_reachable = true;
                        drop(arm_guard);
                        continue;
                    }
                    if expr_const_bool_in_lookup(guard, env) == Some(false) {
                        drop(arm_guard);
                        continue;
                    }
                }
                any_reachable = true;
                let arm_terminates = expr_is_unconditional_terminator_shared(&arm.body, env);
                drop(arm_guard);
                if !arm_terminates {
                    return false;
                }
                if let Some(ref sv) = scrutinee_val
                    && arm.guard.is_none()
                    && crate::ast::taint::const_pat::pat_matches_const_val(&arm.pat, sv)
                        == Some(true)
                {
                    break;
                }
            }
            any_reachable
        }
        _ => false,
    }
}
