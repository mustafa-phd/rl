//! كشف عبارات `return` القابلة للوصول قبل حلقة التصفير المتطاير (`zeroize_loop`).

use syn::{Block, Expr, Item, Stmt};

use super::super::unwrap_transparent_expr;
use super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
    expr_is_unconditional_terminator_in, macro_is_unconditional_terminator,
};

pub(super) fn local_init_may_return(
    init: &syn::LocalInit,
    const_bools: &mut ConstBoolScope,
) -> bool {
    expr_may_return_in(&init.expr, const_bools)
        || init
            .diverge
            .as_ref()
            .is_some_and(|(_, div)| expr_may_return_in(div, const_bools))
}

pub(super) fn block_may_return_in(block: &Block, const_bools: &mut ConstBoolScope) -> bool {
    let cp = const_bools.enter_scope();
    let mut found = false;
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init
                    && (expr_may_return_in(&init.expr, const_bools)
                        || init
                            .diverge
                            .as_ref()
                            .is_some_and(|(_, div)| expr_may_return_in(div, const_bools)))
                {
                    found = true;
                    break;
                }
                bind_local_const_bool(
                    const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) => {
                if expr_may_return_in(expr, const_bools) {
                    found = true;
                    break;
                }
                if expr_is_unconditional_terminator_in(expr, const_bools) {
                    break;
                }
            }
            Stmt::Macro(sm) if macro_is_unconditional_terminator(&sm.mac) => break,
            Stmt::Item(Item::Const(ic)) => bind_const_item_bool(const_bools, ic),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    const_bools.leave_scope(cp);
    found
}

pub(super) fn expr_may_return_in(expr: &Expr, const_bools: &mut ConstBoolScope) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(_) => true,
        Expr::Closure(_) | Expr::Async(_) | Expr::Macro(_) => false,
        Expr::Block(eb) => block_may_return_in(&eb.block, const_bools),
        Expr::Unsafe(eu) => block_may_return_in(&eu.block, const_bools),
        Expr::If(eif) => {
            if expr_may_return_in(&eif.cond, const_bools) {
                return true;
            }
            match expr_const_bool_in(&eif.cond, const_bools) {
                Some(true) => block_may_return_in(&eif.then_branch, const_bools),
                Some(false) => eif
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, eb)| expr_may_return_in(eb, const_bools)),
                None => {
                    block_may_return_in(&eif.then_branch, const_bools)
                        || eif
                            .else_branch
                            .as_ref()
                            .is_some_and(|(_, eb)| expr_may_return_in(eb, const_bools))
                }
            }
        }
        Expr::Match(em) => {
            if expr_may_return_in(&em.expr, const_bools) {
                return true;
            }
            em.arms.iter().any(|arm| {
                if let Some((_, g)) = &arm.guard {
                    if expr_may_return_in(g, const_bools) {
                        return true;
                    }
                    if expr_const_bool_in(g, const_bools) == Some(false) {
                        return false;
                    }
                }
                expr_may_return_in(&arm.body, const_bools)
            })
        }
        Expr::Loop(el) => block_may_return_in(&el.body, const_bools),
        Expr::While(ew) => {
            expr_may_return_in(&ew.cond, const_bools)
                || (expr_const_bool_in(&ew.cond, const_bools) != Some(false)
                    && block_may_return_in(&ew.body, const_bools))
        }
        Expr::ForLoop(ef) => {
            expr_may_return_in(&ef.expr, const_bools) || block_may_return_in(&ef.body, const_bools)
        }
        Expr::Call(ec) => {
            expr_may_return_in(&ec.func, const_bools)
                || ec.args.iter().any(|a| expr_may_return_in(a, const_bools))
        }
        Expr::MethodCall(mc) => {
            expr_may_return_in(&mc.receiver, const_bools)
                || mc.args.iter().any(|a| expr_may_return_in(a, const_bools))
        }
        Expr::Binary(eb) => {
            expr_may_return_in(&eb.left, const_bools) || expr_may_return_in(&eb.right, const_bools)
        }
        Expr::Assign(ea) => {
            expr_may_return_in(&ea.left, const_bools) || expr_may_return_in(&ea.right, const_bools)
        }
        Expr::Unary(eu) => expr_may_return_in(&eu.expr, const_bools),
        Expr::Reference(er) => expr_may_return_in(&er.expr, const_bools),
        Expr::Try(et) => expr_may_return_in(&et.expr, const_bools),
        Expr::Cast(ec) => expr_may_return_in(&ec.expr, const_bools),
        Expr::Field(ef) => expr_may_return_in(&ef.base, const_bools),
        Expr::Index(ei) => {
            expr_may_return_in(&ei.expr, const_bools) || expr_may_return_in(&ei.index, const_bools)
        }
        Expr::Tuple(et) => et.elems.iter().any(|e| expr_may_return_in(e, const_bools)),
        Expr::Array(ea) => ea.elems.iter().any(|e| expr_may_return_in(e, const_bools)),
        Expr::Break(eb) => eb
            .expr
            .as_deref()
            .is_some_and(|e| expr_may_return_in(e, const_bools)),
        _ => false,
    }
}
