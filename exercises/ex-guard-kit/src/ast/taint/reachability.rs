//! فحص الوصول غير المتطاير للمؤشرات داخل `unsafe` وفحص الاستدعاءات القابلة للوصول
//! (ورفض الفروع الميتة ساكنًا مثل `if false` و`if 0 == 1` و`while false` و`for _ in 0..0`
//! و`for _ in []` و`core::iter::empty()` والإغلاقات غير المستدعاة).

use std::ops::ControlFlow;

use syn::{BinOp, Block, Expr, Stmt};

use super::super::macros::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use super::super::unwrap_transparent_expr;
use super::expr_taint::{expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::flow::expr_is_statically_empty_range;

const NON_VOLATILE_PTR_FREE_CALLS: &[&str] = &[
    "read",
    "write",
    "read_unaligned",
    "write_unaligned",
    "copy",
    "copy_nonoverlapping",
    "replace",
    "swap",
];

const NON_VOLATILE_PTR_METHOD_CALLS: &[&str] = &[
    "read",
    "write",
    "read_unaligned",
    "write_unaligned",
    "copy_to",
    "copy_to_nonoverlapping",
    "copy_from",
    "copy_from_nonoverlapping",
    "replace",
    "swap",
];

fn expr_has_non_volatile_ptr_access_in_unsafe(expr: &Expr, in_unsafe: bool) -> bool {
    match expr {
        Expr::Unsafe(eu) => block_has_non_volatile_ptr_access_in_unsafe(&eu.block, true),
        Expr::Unary(eu) => {
            if in_unsafe && matches!(eu.op, syn::UnOp::Deref(_)) {
                return true;
            }
            expr_has_non_volatile_ptr_access_in_unsafe(&eu.expr, in_unsafe)
        }
        Expr::Block(eb) => block_has_non_volatile_ptr_access_in_unsafe(&eb.block, in_unsafe),
        Expr::Paren(ep) => expr_has_non_volatile_ptr_access_in_unsafe(&ep.expr, in_unsafe),
        Expr::Group(eg) => expr_has_non_volatile_ptr_access_in_unsafe(&eg.expr, in_unsafe),
        Expr::Cast(ec) => expr_has_non_volatile_ptr_access_in_unsafe(&ec.expr, in_unsafe),
        Expr::Reference(er) => expr_has_non_volatile_ptr_access_in_unsafe(&er.expr, in_unsafe),
        Expr::RawAddr(er) => expr_has_non_volatile_ptr_access_in_unsafe(&er.expr, in_unsafe),
        Expr::Field(ef) => expr_has_non_volatile_ptr_access_in_unsafe(&ef.base, in_unsafe),
        Expr::Index(ei) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&ei.expr, in_unsafe)
                || expr_has_non_volatile_ptr_access_in_unsafe(&ei.index, in_unsafe)
        }
        Expr::Assign(ea) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&ea.left, in_unsafe)
                || expr_has_non_volatile_ptr_access_in_unsafe(&ea.right, in_unsafe)
        }
        Expr::Binary(eb) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&eb.left, in_unsafe)
                || expr_has_non_volatile_ptr_access_in_unsafe(&eb.right, in_unsafe)
        }
        Expr::Call(ec) => {
            if in_unsafe && expr_call_last_ident_in(ec, NON_VOLATILE_PTR_FREE_CALLS) {
                return true;
            }
            expr_has_non_volatile_ptr_access_in_unsafe(&ec.func, in_unsafe)
                || ec
                    .args
                    .iter()
                    .any(|arg| expr_has_non_volatile_ptr_access_in_unsafe(arg, in_unsafe))
        }
        Expr::MethodCall(mc) => {
            if in_unsafe
                && NON_VOLATILE_PTR_METHOD_CALLS
                    .iter()
                    .any(|&name| mc.method == name)
            {
                return true;
            }
            expr_has_non_volatile_ptr_access_in_unsafe(&mc.receiver, in_unsafe)
                || mc
                    .args
                    .iter()
                    .any(|arg| expr_has_non_volatile_ptr_access_in_unsafe(arg, in_unsafe))
        }
        Expr::Macro(em) => macro_has_non_volatile_ptr_access_in_unsafe(&em.mac.tokens, in_unsafe),
        Expr::Tuple(et) => et
            .elems
            .iter()
            .any(|e| expr_has_non_volatile_ptr_access_in_unsafe(e, in_unsafe)),
        Expr::Array(ea) => ea
            .elems
            .iter()
            .any(|e| expr_has_non_volatile_ptr_access_in_unsafe(e, in_unsafe)),
        Expr::Repeat(er) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&er.expr, in_unsafe)
                || expr_has_non_volatile_ptr_access_in_unsafe(&er.len, in_unsafe)
        }
        Expr::Return(er) => er
            .expr
            .as_deref()
            .is_some_and(|e| expr_has_non_volatile_ptr_access_in_unsafe(e, in_unsafe)),
        Expr::Break(eb) => eb
            .expr
            .as_deref()
            .is_some_and(|e| expr_has_non_volatile_ptr_access_in_unsafe(e, in_unsafe)),
        Expr::If(ei) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&ei.cond, in_unsafe)
                || block_has_non_volatile_ptr_access_in_unsafe(&ei.then_branch, in_unsafe)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, eb)| expr_has_non_volatile_ptr_access_in_unsafe(eb, in_unsafe))
        }
        Expr::Match(em) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&em.expr, in_unsafe)
                || em.arms.iter().any(|arm| {
                    arm.guard.as_ref().is_some_and(|(_, g)| {
                        expr_has_non_volatile_ptr_access_in_unsafe(g, in_unsafe)
                    }) || expr_has_non_volatile_ptr_access_in_unsafe(&arm.body, in_unsafe)
                })
        }
        Expr::Loop(el) => block_has_non_volatile_ptr_access_in_unsafe(&el.body, in_unsafe),
        Expr::While(ew) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&ew.cond, in_unsafe)
                || block_has_non_volatile_ptr_access_in_unsafe(&ew.body, in_unsafe)
        }
        Expr::ForLoop(ef) => {
            expr_has_non_volatile_ptr_access_in_unsafe(&ef.expr, in_unsafe)
                || block_has_non_volatile_ptr_access_in_unsafe(&ef.body, in_unsafe)
        }
        Expr::Closure(ec) => expr_has_non_volatile_ptr_access_in_unsafe(&ec.body, false),
        Expr::Let(el) => expr_has_non_volatile_ptr_access_in_unsafe(&el.expr, in_unsafe),
        Expr::Try(et) => expr_has_non_volatile_ptr_access_in_unsafe(&et.expr, in_unsafe),
        Expr::Struct(es) => {
            es.fields
                .iter()
                .any(|f| expr_has_non_volatile_ptr_access_in_unsafe(&f.expr, in_unsafe))
                || es
                    .rest
                    .as_deref()
                    .is_some_and(|r| expr_has_non_volatile_ptr_access_in_unsafe(r, in_unsafe))
        }
        _ => false,
    }
}

fn stmt_has_non_volatile_ptr_access_in_unsafe(stmt: &Stmt, in_unsafe: bool) -> bool {
    match stmt {
        Stmt::Local(local) => local.init.as_ref().is_some_and(|init| {
            expr_has_non_volatile_ptr_access_in_unsafe(&init.expr, in_unsafe)
                || init.diverge.as_ref().is_some_and(|(_, d)| {
                    expr_has_non_volatile_ptr_access_in_unsafe(d, in_unsafe)
                })
        }),
        Stmt::Expr(expr, _) => expr_has_non_volatile_ptr_access_in_unsafe(expr, in_unsafe),
        Stmt::Macro(m) => macro_has_non_volatile_ptr_access_in_unsafe(&m.mac.tokens, in_unsafe),
        Stmt::Item(_) => false,
    }
}

fn macro_has_non_volatile_ptr_access_in_unsafe(
    tokens: &proc_macro2::TokenStream,
    in_unsafe: bool,
) -> bool {
    walk_macro_tokens(tokens, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
        let hit = match item {
            MacroTokenItem::Expr(expr) => {
                expr_has_non_volatile_ptr_access_in_unsafe(expr, in_unsafe)
            }
            MacroTokenItem::Stmt(stmt) => {
                stmt_has_non_volatile_ptr_access_in_unsafe(stmt, in_unsafe)
            }
            MacroTokenItem::Block(_) | MacroTokenItem::File(_) | MacroTokenItem::TokenTrees(_) => {
                false
            }
        };
        if hit {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}

pub(super) fn block_has_non_volatile_ptr_access_in_unsafe(block: &Block, in_unsafe: bool) -> bool {
    block
        .stmts
        .iter()
        .any(|stmt| stmt_has_non_volatile_ptr_access_in_unsafe(stmt, in_unsafe))
}

fn expr_const_int(expr: &Expr) -> Option<i128> {
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<i128>().ok(),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            expr_const_int(&eu.expr).and_then(i128::checked_neg)
        }
        _ => None,
    }
}

fn expr_const_bool(expr: &Expr) -> Option<bool> {
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            expr_const_bool(&eu.expr).map(|b| !b)
        }
        Expr::Binary(eb) => match eb.op {
            BinOp::And(_) => match (expr_const_bool(&eb.left), expr_const_bool(&eb.right)) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            BinOp::Or(_) => match (expr_const_bool(&eb.left), expr_const_bool(&eb.right)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
            BinOp::Eq(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l == r)
                } else if let (Some(l), Some(r)) =
                    (expr_const_bool(&eb.left), expr_const_bool(&eb.right))
                {
                    Some(l == r)
                } else {
                    None
                }
            }
            BinOp::Ne(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l != r)
                } else if let (Some(l), Some(r)) =
                    (expr_const_bool(&eb.left), expr_const_bool(&eb.right))
                {
                    Some(l != r)
                } else {
                    None
                }
            }
            BinOp::Lt(_) => {
                Some(expr_const_int(&eb.left)? < expr_const_int(&eb.right)?)
            }
            BinOp::Le(_) => {
                Some(expr_const_int(&eb.left)? <= expr_const_int(&eb.right)?)
            }
            BinOp::Gt(_) => {
                Some(expr_const_int(&eb.left)? > expr_const_int(&eb.right)?)
            }
            BinOp::Ge(_) => {
                Some(expr_const_int(&eb.left)? >= expr_const_int(&eb.right)?)
            }
            _ => None,
        },
        _ => None,
    }
}

fn block_is_unconditional_terminator(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(expr, _) => expr_is_unconditional_terminator(expr),
        _ => false,
    })
}

fn expr_is_unconditional_terminator(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Block(eb) => block_is_unconditional_terminator(&eb.block),
        Expr::Unsafe(eu) => block_is_unconditional_terminator(&eu.block),
        Expr::If(eif) => match expr_const_bool(&eif.cond) {
            Some(true) => block_is_unconditional_terminator(&eif.then_branch),
            Some(false) => eif
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| expr_is_unconditional_terminator(eb)),
            None => {
                block_is_unconditional_terminator(&eif.then_branch)
                    && eif
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, eb)| expr_is_unconditional_terminator(eb))
            }
        },
        _ => false,
    }
}

fn expr_contains_reachable_call(
    expr: &Expr,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
) -> bool {
    match expr {
        Expr::Call(ec) => {
            let loop_ok = !require_active_loop || loop_depth > 0;
            if loop_ok && expr_call_last_ident_in(ec, &[callee]) {
                return true;
            }
            if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
                return ec.args.iter().any(|arg| {
                    expr_contains_reachable_call(arg, callee, require_active_loop, loop_depth)
                }) || expr_contains_reachable_call(
                    &closure.body,
                    callee,
                    require_active_loop,
                    loop_depth,
                );
            }
            expr_contains_reachable_call(&ec.func, callee, require_active_loop, loop_depth)
                || ec.args.iter().any(|arg| {
                    expr_contains_reachable_call(arg, callee, require_active_loop, loop_depth)
                })
        }
        Expr::MethodCall(mc) => {
            let loop_ok = !require_active_loop || loop_depth > 0;
            if loop_ok && mc.method == callee {
                return true;
            }
            if mc.method == "for_each"
                && mc.args.len() == 1
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
            {
                if expr_contains_reachable_call(
                    &mc.receiver,
                    callee,
                    require_active_loop,
                    loop_depth,
                ) {
                    return true;
                }
                if expr_is_statically_empty_range(&mc.receiver) {
                    return false;
                }
                return expr_contains_reachable_call(
                    &closure.body,
                    callee,
                    require_active_loop,
                    loop_depth + 1,
                );
            }
            if (mc.method == "and_then"
                || mc.method == "or_else"
                || mc.method == "unwrap_or_else"
                || mc.method == "ok_or_else")
                && mc.args.len() == 1
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
            {
                return expr_contains_reachable_call(
                    &mc.receiver,
                    callee,
                    require_active_loop,
                    loop_depth,
                ) || expr_contains_reachable_call(
                    &closure.body,
                    callee,
                    require_active_loop,
                    loop_depth,
                );
            }
            expr_contains_reachable_call(&mc.receiver, callee, require_active_loop, loop_depth)
                || mc.args.iter().any(|arg| {
                    expr_contains_reachable_call(arg, callee, require_active_loop, loop_depth)
                })
        }
        Expr::If(eif) => {
            if expr_contains_reachable_call(&eif.cond, callee, require_active_loop, loop_depth) {
                return true;
            }
            match expr_const_bool(&eif.cond) {
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_contains_reachable_call(eb, callee, require_active_loop, loop_depth)
                }),
                Some(true) => block_contains_reachable_call_inner(
                    &eif.then_branch,
                    callee,
                    require_active_loop,
                    loop_depth,
                ),
                None => {
                    block_contains_reachable_call_inner(
                        &eif.then_branch,
                        callee,
                        require_active_loop,
                        loop_depth,
                    ) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                        expr_contains_reachable_call(eb, callee, require_active_loop, loop_depth)
                    })
                }
            }
        }
        Expr::While(ew) => {
            if expr_contains_reachable_call(&ew.cond, callee, require_active_loop, loop_depth) {
                return true;
            }
            if expr_const_bool(&ew.cond) == Some(false) {
                return false;
            }
            block_contains_reachable_call_inner(
                &ew.body,
                callee,
                require_active_loop,
                loop_depth + 1,
            )
        }
        Expr::ForLoop(ef) => {
            if expr_contains_reachable_call(&ef.expr, callee, require_active_loop, loop_depth) {
                return true;
            }
            if expr_is_statically_empty_range(&ef.expr) {
                return false;
            }
            block_contains_reachable_call_inner(
                &ef.body,
                callee,
                require_active_loop,
                loop_depth + 1,
            )
        }
        Expr::Loop(el) => block_contains_reachable_call_inner(
            &el.body,
            callee,
            require_active_loop,
            loop_depth + 1,
        ),
        Expr::Block(eb) => {
            block_contains_reachable_call_inner(&eb.block, callee, require_active_loop, loop_depth)
        }
        Expr::Unsafe(eu) => {
            block_contains_reachable_call_inner(&eu.block, callee, require_active_loop, loop_depth)
        }
        Expr::Match(em) => {
            expr_contains_reachable_call(&em.expr, callee, require_active_loop, loop_depth)
                || em.arms.iter().any(|arm| {
                    if let Some((_, guard)) = &arm.guard {
                        if expr_contains_reachable_call(
                            guard,
                            callee,
                            require_active_loop,
                            loop_depth,
                        ) {
                            return true;
                        }
                        if expr_const_bool(guard) == Some(false) {
                            return false;
                        }
                    }
                    expr_contains_reachable_call(&arm.body, callee, require_active_loop, loop_depth)
                })
        }
        Expr::Paren(ep) => {
            expr_contains_reachable_call(&ep.expr, callee, require_active_loop, loop_depth)
        }
        Expr::Group(eg) => {
            expr_contains_reachable_call(&eg.expr, callee, require_active_loop, loop_depth)
        }
        Expr::Cast(ec) => {
            expr_contains_reachable_call(&ec.expr, callee, require_active_loop, loop_depth)
        }
        Expr::Reference(er) => {
            expr_contains_reachable_call(&er.expr, callee, require_active_loop, loop_depth)
        }
        Expr::RawAddr(er) => {
            expr_contains_reachable_call(&er.expr, callee, require_active_loop, loop_depth)
        }
        Expr::Unary(eu) => {
            expr_contains_reachable_call(&eu.expr, callee, require_active_loop, loop_depth)
        }
        Expr::Field(ef) => {
            expr_contains_reachable_call(&ef.base, callee, require_active_loop, loop_depth)
        }
        Expr::Index(ei) => {
            expr_contains_reachable_call(&ei.expr, callee, require_active_loop, loop_depth)
                || expr_contains_reachable_call(&ei.index, callee, require_active_loop, loop_depth)
        }
        Expr::Assign(ea) => {
            expr_contains_reachable_call(&ea.left, callee, require_active_loop, loop_depth)
                || expr_contains_reachable_call(&ea.right, callee, require_active_loop, loop_depth)
        }
        Expr::Binary(eb) => {
            expr_contains_reachable_call(&eb.left, callee, require_active_loop, loop_depth)
                || expr_contains_reachable_call(&eb.right, callee, require_active_loop, loop_depth)
        }
        Expr::Let(el) => {
            expr_contains_reachable_call(&el.expr, callee, require_active_loop, loop_depth)
        }
        Expr::Try(et) => {
            expr_contains_reachable_call(&et.expr, callee, require_active_loop, loop_depth)
        }
        Expr::Return(er) => er.expr.as_deref().is_some_and(|e| {
            expr_contains_reachable_call(e, callee, require_active_loop, loop_depth)
        }),
        Expr::Break(eb) => eb.expr.as_deref().is_some_and(|e| {
            expr_contains_reachable_call(e, callee, require_active_loop, loop_depth)
        }),
        Expr::Tuple(et) => et
            .elems
            .iter()
            .any(|e| expr_contains_reachable_call(e, callee, require_active_loop, loop_depth)),
        Expr::Array(ea) => ea
            .elems
            .iter()
            .any(|e| expr_contains_reachable_call(e, callee, require_active_loop, loop_depth)),
        Expr::Repeat(er) => {
            expr_contains_reachable_call(&er.expr, callee, require_active_loop, loop_depth)
                || expr_contains_reachable_call(&er.len, callee, require_active_loop, loop_depth)
        }
        Expr::Struct(es) => {
            es.fields.iter().any(|f| {
                expr_contains_reachable_call(&f.expr, callee, require_active_loop, loop_depth)
            }) || es.rest.as_deref().is_some_and(|r| {
                expr_contains_reachable_call(r, callee, require_active_loop, loop_depth)
            })
        }
        // إغلاق غير مستدعى لا يمثّل استدعاءً قابلًا للوصول؛ تُفحص الإغلاقات فقط عند استدعائها الفعلي
        Expr::Closure(_) => false,
        _ => false,
    }
}

fn block_contains_reachable_call_inner(
    block: &Block,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if expr_contains_reachable_call(
                        &init.expr,
                        callee,
                        require_active_loop,
                        loop_depth,
                    ) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && expr_contains_reachable_call(
                            diverge,
                            callee,
                            require_active_loop,
                            loop_depth,
                        )
                    {
                        return true;
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                if expr_contains_reachable_call(expr, callee, require_active_loop, loop_depth) {
                    return true;
                }
                if expr_is_unconditional_terminator(expr) {
                    break;
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    false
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
    block_contains_reachable_call_inner(block, callee, require_active_loop, 0)
}
