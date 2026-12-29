//! اجتياز تفرّعات `while` و`match` و`if` لمحلّل التراكم البتّي الموضعي.

use syn::Expr;

use super::super::positional_ct_helpers::{AccumContext, TaintScopes, expr_is_tainted};
use super::super::unwrap_transparent_expr;
use super::{walk_block_for_accum, walk_expr_for_accum};
use crate::ast::{
    ConstBoolScope, bind_pat_const_val_in, collect_pat_idents, expr_const_bool_in,
    expr_const_val_in, pat_matches_const_val,
};

pub(super) fn walk_while_for_accum(
    ew: &syn::ExprWhile,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    if let Expr::Let(el) = unwrap_transparent_expr(&ew.cond) {
        let prev_live = ctx.live_binding;
        ctx.live_binding = true;
        let cond_hit = walk_expr_for_accum(&el.expr, scopes, const_bools, ctx);
        ctx.live_binding = prev_live;
        if cond_hit {
            return true;
        }
        if expr_const_bool_in(&ew.cond, const_bools) == Some(false) {
            return false;
        }
        return scopes.in_scope(|scopes| {
            scopes.bind_pat(&el.pat, expr_is_tainted(&el.expr, scopes));
            let prev = ctx.live_binding;
            ctx.loop_depth += 1;
            ctx.live_binding = false;
            let hit = walk_block_for_accum(&ew.body, scopes, const_bools, ctx);
            ctx.loop_depth -= 1;
            ctx.live_binding = prev;
            hit
        });
    }
    let prev_live = ctx.live_binding;
    ctx.live_binding = true;
    let cond_hit = walk_expr_for_accum(&ew.cond, scopes, const_bools, ctx);
    ctx.live_binding = prev_live;
    if cond_hit {
        return true;
    }
    if expr_const_bool_in(&ew.cond, const_bools) == Some(false) {
        return false;
    }
    let prev = ctx.live_binding;
    ctx.loop_depth += 1;
    ctx.live_binding = false;
    let hit = walk_block_for_accum(&ew.body, scopes, const_bools, ctx);
    ctx.loop_depth -= 1;
    ctx.live_binding = prev;
    hit
}

pub(super) fn walk_match_for_accum(
    em: &syn::ExprMatch,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    let prev_live = ctx.live_binding;
    ctx.live_binding = true;
    let scrut_hit = walk_expr_for_accum(&em.expr, scopes, const_bools, ctx);
    ctx.live_binding = prev_live;
    if scrut_hit {
        return true;
    }
    let scrut_tainted = expr_is_tainted(&em.expr, scopes);
    let scrutinee_val = expr_const_val_in(&em.expr, const_bools);
    for arm in &em.arms {
        if let Some(ref sv) = scrutinee_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        let hit = scopes.in_scope(|scopes| {
            const_bools.in_scope(|const_bools| {
                scopes.bind_pat(&arm.pat, scrut_tainted);
                if let Some(ref sv) = scrutinee_val {
                    bind_pat_const_val_in(const_bools, &arm.pat, sv);
                } else {
                    let mut bound_names = Vec::new();
                    collect_pat_idents(&arm.pat, &mut bound_names);
                    for name in bound_names {
                        const_bools.bind(name, None);
                    }
                }
                let mut hit = false;
                let mut guard_false = false;
                if let Some((_, guard)) = &arm.guard {
                    let p_live = ctx.live_binding;
                    ctx.live_binding = true;
                    hit = walk_expr_for_accum(guard, scopes, const_bools, ctx);
                    ctx.live_binding = p_live;
                    if !hit && expr_const_bool_in(guard, const_bools) == Some(false) {
                        guard_false = true;
                    }
                }
                if !hit && !guard_false {
                    hit = walk_expr_for_accum(&arm.body, scopes, const_bools, ctx);
                }
                hit
            })
        });
        if hit {
            return true;
        }
        if let Some(ref sv) = scrutinee_val
            && arm.guard.is_none()
            && pat_matches_const_val(&arm.pat, sv) == Some(true)
        {
            break;
        }
    }
    false
}

pub(super) fn walk_if_for_accum(
    ei: &syn::ExprIf,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    if let Expr::Let(el) = unwrap_transparent_expr(&ei.cond) {
        let prev_live = ctx.live_binding;
        ctx.live_binding = true;
        let cond_hit = walk_expr_for_accum(&el.expr, scopes, const_bools, ctx);
        ctx.live_binding = prev_live;
        if cond_hit {
            return true;
        }
        let cond_const = expr_const_bool_in(&ei.cond, const_bools);
        if cond_const != Some(false) {
            let then_hit = scopes.in_scope(|scopes| {
                scopes.bind_pat(&el.pat, expr_is_tainted(&el.expr, scopes));
                walk_block_for_accum(&ei.then_branch, scopes, const_bools, ctx)
            });
            if then_hit {
                return true;
            }
        }
        return cond_const != Some(true)
            && ei
                .else_branch
                .as_ref()
                .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools, ctx));
    }
    let prev_live = ctx.live_binding;
    ctx.live_binding = true;
    let cond_hit = walk_expr_for_accum(&ei.cond, scopes, const_bools, ctx);
    ctx.live_binding = prev_live;
    if cond_hit {
        return true;
    }
    match expr_const_bool_in(&ei.cond, const_bools) {
        Some(true) => walk_block_for_accum(&ei.then_branch, scopes, const_bools, ctx),
        Some(false) => ei
            .else_branch
            .as_ref()
            .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools, ctx)),
        None => {
            walk_block_for_accum(&ei.then_branch, scopes, const_bools, ctx)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools, ctx))
        }
    }
}
