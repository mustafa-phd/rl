//! اجتياز تعابير `syn::Expr` تحت سياسة [`ScopedExprPolicy`] مع تتبّع النطاقات والفروع الميتة.

use super::super::const_eval::binary_rhs_is_dead;
use super::*;

fn walk_scoped_block<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    block: &Block,
) -> bool {
    env.with_child_scope(env.loop_depth, |inner_env| {
        policy.walk_block(inner_env, block)
    })
}

pub(in crate::ast::taint) fn walk_expr<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    expr: &Expr,
) -> bool {
    match expr {
        Expr::Block(eb) => walk_scoped_block(policy, env, &eb.block),
        Expr::Unsafe(eu) => policy.on_unsafe_block(env, &eu.block),
        Expr::Async(ea) => {
            !policy.skip_unpolled_async() && walk_scoped_block(policy, env, &ea.block)
        }
        Expr::Await(ea) => {
            if policy.skip_unpolled_async()
                && let Expr::Async(async_expr) = unwrap_transparent_expr(&ea.base)
            {
                walk_scoped_block(policy, env, &async_expr.block)
            } else {
                walk_expr(policy, env, &ea.base)
            }
        }
        Expr::If(eif) => walk_expr_if(policy, env, eif),
        Expr::Let(el) => {
            if walk_expr(policy, env, &el.expr) {
                return true;
            }
            let kind = policy.classify_taint_in(&el.expr, env.taint, env.const_bools);
            let aux_val = policy.tracks_aux_on_let_match()
                && policy.classify_aux(&el.expr, env.taint, env.aux);
            bind_pat_taint(env.taint, &el.pat, kind, policy.source_fields());
            if policy.tracks_aux_on_let_match() {
                let mut bound_names = Vec::new();
                collect_pat_idents(&el.pat, &mut bound_names);
                for name in bound_names {
                    env.aux.bind(name, aux_val);
                }
            }
            false
        }
        Expr::Match(em) => walk_expr_match(policy, env, em),
        Expr::Loop(el) => {
            let next_depth = policy.next_depth_loop(&el.body, env.taint, env.aux, env.loop_depth);
            env.with_child_scope(next_depth, |loop_env| policy.walk_block(loop_env, &el.body))
        }
        Expr::While(ew) => walk_expr_while(policy, env, ew),
        Expr::ForLoop(ef) => walk_expr_for_loop(policy, env, ef),
        Expr::Closure(ec) => env.with_child_scope(env.loop_depth, |closure_env| {
            let fields = policy.closure_param_source_fields();
            for pat in &ec.inputs {
                bind_pat_taint(closure_env.taint, pat, None, fields);
            }
            policy.on_closure_body(closure_env, &ec.body)
        }),
        Expr::Assign(assign) => walk_expr_assign(policy, env, assign),
        Expr::Binary(bin) => {
            if policy.on_binary_pre(bin, env.taint, env.loop_depth)
                || walk_expr(policy, env, &bin.left)
            {
                return true;
            }
            let rhs_dead = policy.prune_dead_branches() && binary_rhs_is_dead(env.const_bools, bin);
            if !rhs_dead && walk_expr(policy, env, &bin.right) {
                return true;
            }
            policy.on_binary_post(bin, env.taint, env.loop_depth);
            false
        }
        Expr::Call(ec) => policy.on_call(env, ec),
        Expr::MethodCall(mc) => policy.on_method_call(env, mc),
        Expr::Try(et) => {
            policy.on_try_pre(et, env.taint, env.loop_depth) || walk_expr(policy, env, &et.expr)
        }
        Expr::Index(ei) => {
            policy.on_index_pre(ei, env.taint, env.loop_depth)
                || walk_expr(policy, env, &ei.expr)
                || walk_expr(policy, env, &ei.index)
        }
        Expr::Macro(em) => walk_macro_tokens_scoped(policy, env, &em.mac),
        _ => walk_expr_children_prunable(expr, false, |ev, _| match ev {
            AstEvent::Expr(n) => hit_action(walk_expr(policy, env, n)),
            AstEvent::Block(n) => hit_action(walk_scoped_block(policy, env, n)),
            AstEvent::Stmt(n) => hit_action(walk_stmt(policy, env, n)),
            AstEvent::Item(n) => hit_action(policy.on_item(env, n)),
            AstEvent::Macro(n) => hit_action(walk_macro_tokens_scoped(policy, env, n)),
            _ => WalkAction::Continue,
        }),
    }
}

const fn hit_action(hit: bool) -> WalkAction {
    if hit {
        WalkAction::Break
    } else {
        WalkAction::SkipChildren
    }
}
