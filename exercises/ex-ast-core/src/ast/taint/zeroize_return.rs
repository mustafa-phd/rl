//! كشف عبارات `return` القابلة للوصول قبل حلقة التصفير المتطاير (`zeroize_loop`).

use syn::{Block, Expr, Item, Stmt};

use super::super::{
    any_value_expr_child, expr_is_empty_slice_check, pat_binds_ident, unwrap_transparent_expr,
};
use super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
    expr_is_unconditional_terminator_in, macro_is_unconditional_terminator,
};

fn cond_binds_buf(cond: &Expr, buf_param: Option<&str>) -> bool {
    let Some(bp) = buf_param else {
        return false;
    };
    match unwrap_transparent_expr(cond) {
        Expr::Let(el) => pat_binds_ident(&el.pat, bp),
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
            cond_binds_buf(&eb.left, buf_param) || cond_binds_buf(&eb.right, buf_param)
        }
        _ => false,
    }
}

pub(super) fn local_init_may_return(
    init: &syn::LocalInit,
    const_bools: &mut ConstBoolScope,
    buf_param: Option<&str>,
    buf_shadowed: bool,
) -> bool {
    expr_may_return_in(&init.expr, const_bools, buf_param, buf_shadowed)
        || init
            .diverge
            .as_ref()
            .is_some_and(|(_, div)| expr_may_return_in(div, const_bools, buf_param, buf_shadowed))
}

pub(super) fn block_may_return_in(
    block: &Block,
    const_bools: &mut ConstBoolScope,
    buf_param: Option<&str>,
    buf_shadowed: bool,
) -> bool {
    let cp = const_bools.enter_scope();
    let mut block_buf_shadowed = buf_shadowed;
    let mut found = false;
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init
                    && local_init_may_return(init, const_bools, buf_param, block_buf_shadowed)
                {
                    found = true;
                    break;
                }
                if buf_param.is_some_and(|bp| pat_binds_ident(&local.pat, bp)) {
                    block_buf_shadowed = true;
                }
                bind_local_const_bool(
                    const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) => {
                if expr_may_return_in(expr, const_bools, buf_param, block_buf_shadowed) {
                    found = true;
                    break;
                }
                if expr_is_unconditional_terminator_in(expr, const_bools) {
                    break;
                }
            }
            Stmt::Macro(sm) if macro_is_unconditional_terminator(&sm.mac) => break,
            Stmt::Macro(_) => {
                found = true;
                break;
            }
            Stmt::Item(Item::Const(ic)) => bind_const_item_bool(const_bools, ic),
            Stmt::Item(_) => {}
        }
    }
    const_bools.leave_scope(cp);
    found
}

pub(super) fn expr_may_return_in(
    expr: &Expr,
    const_bools: &mut ConstBoolScope,
    buf_param: Option<&str>,
    buf_shadowed: bool,
) -> bool {
    let inner = unwrap_transparent_expr(expr);
    match inner {
        Expr::Return(_) => true,
        Expr::Closure(_) | Expr::Async(_) => false,
        Expr::Macro(em) => !macro_is_unconditional_terminator(&em.mac),
        Expr::Block(eb) => block_may_return_in(&eb.block, const_bools, buf_param, buf_shadowed),
        Expr::Unsafe(eu) => block_may_return_in(&eu.block, const_bools, buf_param, buf_shadowed),
        Expr::If(eif) => {
            if expr_may_return_in(&eif.cond, const_bools, buf_param, buf_shadowed) {
                return true;
            }
            let is_empty_guard = !buf_shadowed
                && buf_param.is_some_and(|bp| expr_is_empty_slice_check(&eif.cond, bp));
            if is_empty_guard {
                return eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_may_return_in(eb, const_bools, buf_param, buf_shadowed)
                });
            }
            let then_shadowed = buf_shadowed || cond_binds_buf(&eif.cond, buf_param);
            match expr_const_bool_in(&eif.cond, const_bools) {
                Some(true) => {
                    block_may_return_in(&eif.then_branch, const_bools, buf_param, then_shadowed)
                }
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_may_return_in(eb, const_bools, buf_param, buf_shadowed)
                }),
                None => {
                    block_may_return_in(&eif.then_branch, const_bools, buf_param, then_shadowed)
                        || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                            expr_may_return_in(eb, const_bools, buf_param, buf_shadowed)
                        })
                }
            }
        }
        Expr::Match(em) => {
            if expr_may_return_in(&em.expr, const_bools, buf_param, buf_shadowed) {
                return true;
            }
            em.arms.iter().any(|arm| {
                let arm_shadowed =
                    buf_shadowed || buf_param.is_some_and(|bp| pat_binds_ident(&arm.pat, bp));
                if let Some((_, g)) = &arm.guard {
                    if expr_may_return_in(g, const_bools, buf_param, arm_shadowed) {
                        return true;
                    }
                    if expr_const_bool_in(g, const_bools) == Some(false) {
                        return false;
                    }
                }
                expr_may_return_in(&arm.body, const_bools, buf_param, arm_shadowed)
            })
        }
        Expr::Loop(el) => block_may_return_in(&el.body, const_bools, buf_param, buf_shadowed),
        Expr::While(ew) => {
            let body_shadowed = buf_shadowed || cond_binds_buf(&ew.cond, buf_param);
            expr_may_return_in(&ew.cond, const_bools, buf_param, buf_shadowed)
                || (expr_const_bool_in(&ew.cond, const_bools) != Some(false)
                    && block_may_return_in(&ew.body, const_bools, buf_param, body_shadowed))
        }
        Expr::ForLoop(ef) => {
            let body_shadowed =
                buf_shadowed || buf_param.is_some_and(|bp| pat_binds_ident(&ef.pat, bp));
            expr_may_return_in(&ef.expr, const_bools, buf_param, buf_shadowed)
                || block_may_return_in(&ef.body, const_bools, buf_param, body_shadowed)
        }
        Expr::Call(ec) => {
            expr_may_return_in(&ec.func, const_bools, buf_param, buf_shadowed)
                || ec
                    .args
                    .iter()
                    .any(|a| expr_may_return_in(a, const_bools, buf_param, buf_shadowed))
        }
        Expr::MethodCall(mc) => {
            expr_may_return_in(&mc.receiver, const_bools, buf_param, buf_shadowed)
                || mc
                    .args
                    .iter()
                    .any(|a| expr_may_return_in(a, const_bools, buf_param, buf_shadowed))
        }
        Expr::Break(eb) => eb
            .expr
            .as_deref()
            .is_some_and(|e| expr_may_return_in(e, const_bools, buf_param, buf_shadowed)),
        other => any_value_expr_child(other, |child| {
            expr_may_return_in(child, const_bools, buf_param, buf_shadowed)
        }),
    }
}
