//! اجتياز تعبيرات التحكّم بالتدفق (`if`, `match`, `assign`, `while`, `for`) لمحرّك التلوّث.

use super::super::super::collect_pat_idents;
use super::super::const_eval::{expr_const_bool_in, expr_is_statically_empty_range};
use super::super::const_pat::{bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::super::expr_taint::{apply_assign_lhs_taint, bind_pat_taint, collect_assign_lhs_idents};
use super::{ScopedExprPolicy, WalkEnv, walk_expr};

pub(super) fn walk_expr_if<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    eif: &syn::ExprIf,
) -> bool {
    let cond_const = if policy.prune_dead_branches() {
        expr_const_bool_in(&eif.cond, env.const_bools)
    } else {
        None
    };
    let then_hit = env.with_child_scope(env.loop_depth, |cond_env| {
        policy.on_if_cond(&eif.cond, cond_env.taint, cond_env.loop_depth)
            || walk_expr(policy, cond_env, &eif.cond)
            || (cond_const != Some(false) && policy.walk_block(cond_env, &eif.then_branch))
    });
    if then_hit {
        return true;
    }
    if cond_const != Some(true)
        && let Some((_, else_branch)) = &eif.else_branch
    {
        return env.with_child_scope(env.loop_depth, |else_env| {
            walk_expr(policy, else_env, else_branch)
        });
    }
    false
}

pub(super) fn walk_expr_match<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    em: &syn::ExprMatch,
) -> bool {
    if policy.on_match_scrutinee(&em.expr, env.taint, env.loop_depth)
        || walk_expr(policy, env, &em.expr)
    {
        return true;
    }
    let scrutinee_kind = policy.classify_taint_in(&em.expr, env.taint, env.const_bools);
    let aux_val =
        policy.tracks_aux_on_let_match() && policy.classify_aux(&em.expr, env.taint, env.aux);
    let prune = policy.prune_dead_branches();
    let scrutinee_val = prune
        .then(|| expr_const_val_in(&em.expr, env.const_bools))
        .flatten();
    for arm in &em.arms {
        if let Some(ref sv) = scrutinee_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        let arm_hit = env.with_child_scope(env.loop_depth, |arm_env| {
            bind_pat_taint(
                arm_env.taint,
                &arm.pat,
                scrutinee_kind,
                policy.source_fields(),
            );
            if policy.tracks_aux_on_let_match() {
                let mut bound_names = Vec::new();
                collect_pat_idents(&arm.pat, &mut bound_names);
                for name in bound_names {
                    arm_env.aux.bind(name, aux_val);
                }
            }
            if let Some(ref sv) = scrutinee_val {
                bind_pat_const_val_in(arm_env.const_bools, &arm.pat, sv);
            } else {
                let mut bound_names = Vec::new();
                collect_pat_idents(&arm.pat, &mut bound_names);
                for name in bound_names {
                    arm_env.const_bools.bind(name, None);
                }
            }
            if let Some((_, guard)) = &arm.guard {
                if policy.on_match_guard(guard, arm_env.taint, arm_env.loop_depth)
                    || walk_expr(policy, arm_env, guard)
                {
                    return true;
                }
                if prune && expr_const_bool_in(guard, arm_env.const_bools) == Some(false) {
                    return false;
                }
            }
            walk_expr(policy, arm_env, &arm.body)
        });
        if arm_hit {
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

pub(super) fn walk_expr_assign<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    assign: &syn::ExprAssign,
) -> bool {
    if policy.on_assign_pre(assign, env.taint, env.loop_depth)
        || walk_expr(policy, env, &assign.left)
        || walk_expr(policy, env, &assign.right)
    {
        return true;
    }
    let rhs_kind = policy.classify_assign_rhs(assign, env.taint, env.loop_depth);
    let aux_val = policy.tracks_aux() && policy.classify_aux(&assign.right, env.taint, env.aux);
    apply_assign_lhs_taint(env.taint, &assign.left, rhs_kind);
    if policy.tracks_aux() {
        let mut lhs_names = Vec::new();
        collect_assign_lhs_idents(&assign.left, &mut lhs_names);
        for name in lhs_names {
            env.aux.assign(&name, aux_val);
        }
    }
    false
}

pub(super) fn walk_expr_while<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    ew: &syn::ExprWhile,
) -> bool {
    let cond_is_false = policy.prune_dead_branches()
        && expr_const_bool_in(&ew.cond, env.const_bools) == Some(false);
    if policy.on_while_cond(&ew.cond, env.taint, env.loop_depth) {
        return true;
    }
    let next_depth = policy.next_depth_while(&ew.cond, env.taint, env.aux, env.loop_depth);
    env.with_child_scope(next_depth, |cond_env| {
        walk_expr(policy, cond_env, &ew.cond)
            || (!cond_is_false && policy.walk_block(cond_env, &ew.body))
    })
}

pub(super) fn walk_expr_for_loop<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    ef: &syn::ExprForLoop,
) -> bool {
    if policy.on_for_iter(&ef.expr, env.taint, env.loop_depth) || walk_expr(policy, env, &ef.expr) {
        return true;
    }
    if policy.prune_dead_branches() && expr_is_statically_empty_range(&ef.expr) {
        return false;
    }
    let iter_kind = policy.classify_taint_in(&ef.expr, env.taint, env.const_bools);
    let next_depth = policy.next_depth_for(&ef.expr, env.taint, env.aux, env.loop_depth);
    env.with_child_scope(next_depth, |body_env| {
        bind_pat_taint(body_env.taint, &ef.pat, iter_kind, policy.source_fields());
        policy.walk_block(body_env, &ef.body)
    })
}
