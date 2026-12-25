//! فحص الوصول غير المتطاير للمؤشرات داخل `unsafe` وفحص الاستدعاءات القابلة للوصول
//! (ورفض الفروع الميتة ساكنًا مثل `if false` و`if 0 == 1` و`while false` و`for _ in 0..0`
//! و`for _ in []` و`core::iter::empty()` والإغلاقات غير المستدعاة).

use syn::{Block, Expr, Stmt};

use super::super::ParsedSource;
use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::expr_taint::{expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::flow::expr_is_statically_empty_range;
use super::reachability_helpers::{
    LocalFnScope, ReachabilityCtx, call_invokes_closure_arg, collect_block_local_fns,
};

use super::const_eval::{
    bind_local_const_bool, expr_const_bool_in, expr_is_unconditional_terminator_in,
};
use super::reachability_loops::{
    expr_is_statically_dead_option_or_result_combinator, expr_is_statically_live_option_or_result,
};

use super::reachability_loops::{
    CONSUMING_ITER_METHODS, EAGER_CLOSURE_PRIMITIVES, EMPTY_PRUNABLE_ITER_METHODS,
    LAZY_ITER_ADAPTERS, LAZY_ITER_CONSTRUCTORS,
};

pub(super) fn expr_contains_reachable_call(
    expr: &Expr,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
    iter_consumed: bool,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    match expr {
        Expr::Paren(ep) => expr_contains_reachable_call(
            &ep.expr,
            callee,
            require_active_loop,
            loop_depth,
            iter_consumed,
            local_fns,
            ctx,
        ),
        Expr::Group(eg) => expr_contains_reachable_call(
            &eg.expr,
            callee,
            require_active_loop,
            loop_depth,
            iter_consumed,
            local_fns,
            ctx,
        ),
        Expr::Call(ec) => {
            let loop_ok = !require_active_loop || loop_depth > 0;
            if loop_ok && expr_call_last_ident_in(ec, &[callee]) {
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
            let allow_primitive_closures = !require_active_loop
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
                if !require_active_loop
                    && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
                    && match call_invokes_closure_arg(ec, arg_idx, local_fns, ctx) {
                        Some(invoked) => invoked,
                        None => allow_primitive_closures,
                    }
                    && expr_contains_reachable_call(
                        &closure.body,
                        callee,
                        require_active_loop,
                        loop_depth,
                        false,
                        local_fns,
                        ctx,
                    )
                {
                    return true;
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
        Expr::MethodCall(mc) => {
            let loop_ok = !require_active_loop || loop_depth > 0;
            if loop_ok && mc.method == callee {
                return true;
            }
            let is_consuming = CONSUMING_ITER_METHODS.iter().any(|&m| mc.method == m);
            let receiver_empty = expr_is_statically_empty_range(&mc.receiver);
            let receiver_consumed = (iter_consumed || is_consuming) && !receiver_empty;
            if (mc.method == "for_each" || mc.method == "try_for_each")
                && mc.args.len() == 1
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
            {
                if expr_contains_reachable_call(
                    &mc.receiver,
                    callee,
                    require_active_loop,
                    loop_depth,
                    receiver_consumed,
                    local_fns,
                    ctx,
                ) {
                    return true;
                }
                if receiver_empty {
                    return false;
                }
                return expr_contains_reachable_call(
                    &closure.body,
                    callee,
                    require_active_loop,
                    loop_depth + 1,
                    false,
                    local_fns,
                    ctx,
                );
            }
            if expr_contains_reachable_call(
                &mc.receiver,
                callee,
                require_active_loop,
                loop_depth,
                receiver_consumed,
                local_fns,
                ctx,
            ) {
                return true;
            }
            let method_name = mc.method.to_string();
            let dead_combinator =
                expr_is_statically_dead_option_or_result_combinator(&mc.receiver, &method_name);
            let is_eager = EAGER_CLOSURE_PRIMITIVES.iter().any(|&m| mc.method == m);
            let is_lazy_adapter = LAZY_ITER_ADAPTERS.iter().any(|&m| mc.method == m);
            let is_invoking = is_eager
                || (is_lazy_adapter
                    && (iter_consumed
                        || expr_is_statically_live_option_or_result(&mc.receiver, &method_name)));
            let empty_iter =
                EMPTY_PRUNABLE_ITER_METHODS.iter().any(|&m| mc.method == m) && receiver_empty;
            let allow_method_closures = is_invoking
                && !empty_iter
                && !dead_combinator
                && (!require_active_loop
                    || matches!(
                        method_name.as_str(),
                        "and_then" | "or_else" | "unwrap_or_else" | "ok_or_else"
                    ));
            mc.args.iter().any(|arg| {
                if allow_method_closures
                    && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
                    && expr_contains_reachable_call(
                        &closure.body,
                        callee,
                        require_active_loop,
                        loop_depth,
                        false,
                        local_fns,
                        ctx,
                    )
                {
                    return true;
                }
                expr_contains_reachable_call(
                    arg,
                    callee,
                    require_active_loop,
                    loop_depth,
                    false,
                    local_fns,
                    ctx,
                )
            })
        }
        Expr::If(eif) => {
            if expr_contains_reachable_call(
                &eif.cond,
                callee,
                require_active_loop,
                loop_depth,
                false,
                local_fns,
                ctx,
            ) {
                return true;
            }
            match expr_const_bool_in(&eif.cond, &ctx.const_bools) {
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_contains_reachable_call(
                        eb,
                        callee,
                        require_active_loop,
                        loop_depth,
                        iter_consumed,
                        local_fns,
                        ctx,
                    )
                }),
                Some(true) => block_contains_reachable_call_inner(
                    &eif.then_branch,
                    callee,
                    require_active_loop,
                    loop_depth,
                    iter_consumed,
                    local_fns,
                    ctx,
                ),
                None => {
                    block_contains_reachable_call_inner(
                        &eif.then_branch,
                        callee,
                        require_active_loop,
                        loop_depth,
                        iter_consumed,
                        local_fns,
                        ctx,
                    ) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                        expr_contains_reachable_call(
                            eb,
                            callee,
                            require_active_loop,
                            loop_depth,
                            iter_consumed,
                            local_fns,
                            ctx,
                        )
                    })
                }
            }
        }
        Expr::While(ew) => {
            let cond_is_false = expr_const_bool_in(&ew.cond, &ctx.const_bools) == Some(false);
            let cond_depth = if cond_is_false {
                loop_depth
            } else {
                loop_depth + 1
            };
            if expr_contains_reachable_call(
                &ew.cond,
                callee,
                require_active_loop,
                cond_depth,
                false,
                local_fns,
                ctx,
            ) {
                return true;
            }
            if cond_is_false {
                return false;
            }
            block_contains_reachable_call_inner(
                &ew.body,
                callee,
                require_active_loop,
                loop_depth + 1,
                false,
                local_fns,
                ctx,
            )
        }
        Expr::ForLoop(ef) => {
            let non_empty = !expr_is_statically_empty_range(&ef.expr);
            if expr_contains_reachable_call(
                &ef.expr,
                callee,
                require_active_loop,
                loop_depth,
                non_empty,
                local_fns,
                ctx,
            ) {
                return true;
            }
            if !non_empty {
                return false;
            }
            block_contains_reachable_call_inner(
                &ef.body,
                callee,
                require_active_loop,
                loop_depth + 1,
                false,
                local_fns,
                ctx,
            )
        }
        Expr::Loop(el) => block_contains_reachable_call_inner(
            &el.body,
            callee,
            require_active_loop,
            loop_depth + 1,
            false,
            local_fns,
            ctx,
        ),
        Expr::Block(eb) => block_contains_reachable_call_inner(
            &eb.block,
            callee,
            require_active_loop,
            loop_depth,
            iter_consumed,
            local_fns,
            ctx,
        ),
        Expr::Unsafe(eu) => block_contains_reachable_call_inner(
            &eu.block,
            callee,
            require_active_loop,
            loop_depth,
            iter_consumed,
            local_fns,
            ctx,
        ),
        Expr::Match(em) => {
            expr_contains_reachable_call(
                &em.expr,
                callee,
                require_active_loop,
                loop_depth,
                false,
                local_fns,
                ctx,
            ) || em.arms.iter().any(|arm| {
                if let Some((_, guard)) = &arm.guard {
                    if expr_contains_reachable_call(
                        guard,
                        callee,
                        require_active_loop,
                        loop_depth,
                        false,
                        local_fns,
                        ctx,
                    ) {
                        return true;
                    }
                    if expr_const_bool_in(guard, &ctx.const_bools) == Some(false) {
                        return false;
                    }
                }
                expr_contains_reachable_call(
                    &arm.body,
                    callee,
                    require_active_loop,
                    loop_depth,
                    iter_consumed,
                    local_fns,
                    ctx,
                )
            })
        }
        // إغلاق غير مستدعى لا يمثّل استدعاءً قابلًا للوصول؛ تُفحص الإغلاقات فقط عند استدعائها الفعلي
        Expr::Closure(_) => false,
        _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if expr_contains_reachable_call(
                    child,
                    callee,
                    require_active_loop,
                    loop_depth,
                    false,
                    local_fns,
                    ctx,
                ) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Block(b) => {
                if block_contains_reachable_call_inner(
                    b,
                    callee,
                    require_active_loop,
                    loop_depth,
                    false,
                    local_fns,
                    ctx,
                ) {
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

pub(super) fn block_contains_reachable_call_inner(
    block: &Block,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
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
    let mut matched = false;
    let len = block.stmts.len();
    for (idx, stmt) in block.stmts.iter().enumerate() {
        let is_last = idx + 1 == len;
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if expr_contains_reachable_call(
                        &init.expr,
                        callee,
                        require_active_loop,
                        loop_depth,
                        false,
                        local_fns,
                        ctx,
                    ) {
                        matched = true;
                        break;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && expr_contains_reachable_call(
                            diverge,
                            callee,
                            require_active_loop,
                            loop_depth,
                            false,
                            local_fns,
                            ctx,
                        )
                    {
                        matched = true;
                        break;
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
                if expr_contains_reachable_call(
                    expr,
                    callee,
                    require_active_loop,
                    loop_depth,
                    expr_consumed,
                    local_fns,
                    ctx,
                ) {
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

/// يتحقق من وجود استدعاء قابل للوصول للدالة/الأسلوب `callee` خارج الفروع الميتة ساكنًا
/// (مثل `if false` و`if 0 == 1` و`while false` و`for _ in 0..0` و`for _ in []` وما بعد
/// `return`/`break` والإغلاقات غير المستدعاة)، ومع خيار اشتراط وجود الاستدعاء داخل حلقة نشطة
/// (`require_active_loop = true`).
pub(in crate::ast) fn block_contains_reachable_call(
    block: &Block,
    callee: &str,
    require_active_loop: bool,
) -> bool {
    block_contains_reachable_call_with_source(block, None, callee, require_active_loop)
}

/// يتحقق من وجود استدعاء قابل للوصول للدالة/الأسلوب `callee` مع التحقّق من دوال المساعدة
/// المعرَّفة في نفس الملف (`file_source`) أو محليًا عند تمرير إغلاق إليها.
pub(in crate::ast) fn block_contains_reachable_call_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callee: &str,
    require_active_loop: bool,
) -> bool {
    let mut ctx = ReachabilityCtx::new(file_source, block);
    block_contains_reachable_call_inner(
        block,
        callee,
        require_active_loop,
        0,
        false,
        &LocalFnScope::Empty,
        &mut ctx,
    )
}
