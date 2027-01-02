//! Call-graph and expression/pattern helper utilities for `api_guard_calls`.

use std::collections::HashSet;

use ex_ast_core::shared::{
    ident_in_raw, ident_to_owned_stripped, unwrap_expr_ref_paren as unwrap_ref_paren,
};
use syn::{Block, Expr, Lit, Pat, Stmt};

fn expr_int_lit(expr: &Expr) -> Option<i128> {
    match unwrap_ref_paren(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => li.base10_parse::<i128>().ok(),
            _ => None,
        },
        Expr::Unary(eu) => match eu.op {
            syn::UnOp::Neg(_) => expr_int_lit(&eu.expr)?.checked_neg(),
            syn::UnOp::Not(_) => Some(!expr_int_lit(&eu.expr)?),
            _ => None,
        },
        Expr::Binary(eb) => {
            let l = expr_int_lit(&eb.left)?;
            let r = expr_int_lit(&eb.right)?;
            match eb.op {
                syn::BinOp::Add(_) => l.checked_add(r),
                syn::BinOp::Sub(_) => l.checked_sub(r),
                syn::BinOp::Mul(_) => l.checked_mul(r),
                syn::BinOp::Div(_) => l.checked_div(r),
                syn::BinOp::Rem(_) => l.checked_rem(r),
                syn::BinOp::BitAnd(_) => Some(l & r),
                syn::BinOp::BitOr(_) => Some(l | r),
                syn::BinOp::BitXor(_) => Some(l ^ r),
                syn::BinOp::Shl(_) => u32::try_from(r).ok().and_then(|s| l.checked_shl(s)),
                syn::BinOp::Shr(_) => u32::try_from(r).ok().and_then(|s| l.checked_shr(s)),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn expr_bool_lit(expr: &Expr) -> Option<bool> {
    match unwrap_ref_paren(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            expr_bool_lit(&eu.expr).map(|b| !b)
        }
        Expr::Binary(eb) => {
            match eb.op {
                syn::BinOp::And(_) => {
                    let l = expr_bool_lit(&eb.left);
                    let r = expr_bool_lit(&eb.right);
                    if l == Some(false) || r == Some(false) {
                        return Some(false);
                    }
                    return Some(l? && r?);
                }
                syn::BinOp::Or(_) => {
                    let l = expr_bool_lit(&eb.left);
                    let r = expr_bool_lit(&eb.right);
                    if l == Some(true) || r == Some(true) {
                        return Some(true);
                    }
                    return Some(l? || r?);
                }
                _ => {}
            }
            if let (Some(l), Some(r)) = (expr_int_lit(&eb.left), expr_int_lit(&eb.right)) {
                return match eb.op {
                    syn::BinOp::Eq(_) => Some(l == r),
                    syn::BinOp::Ne(_) => Some(l != r),
                    syn::BinOp::Lt(_) => Some(l < r),
                    syn::BinOp::Le(_) => Some(l <= r),
                    syn::BinOp::Gt(_) => Some(l > r),
                    syn::BinOp::Ge(_) => Some(l >= r),
                    _ => None,
                };
            }
            if let (Some(l), Some(r)) = (expr_bool_lit(&eb.left), expr_bool_lit(&eb.right)) {
                return match eb.op {
                    syn::BinOp::Eq(_) => Some(l == r),
                    syn::BinOp::Ne(_) => Some(l != r),
                    _ => None,
                };
            }
            None
        }
        _ => None,
    }
}

pub(super) fn unwrap_pat_transparent(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Type(pt) => pat = &pt.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            Pat::Reference(pr) => pat = &pr.pat,
            _ => return pat,
        }
    }
}

pub(super) fn unwrap_iter_receiver(mut expr: &Expr) -> &Expr {
    loop {
        let cur = unwrap_ref_paren(expr);
        if let Expr::MethodCall(mc) = cur
            && mc.args.is_empty()
            && ident_in_raw(&mc.method, &["iter", "into_iter", "copied", "cloned"])
        {
            expr = &mc.receiver;
            continue;
        }
        return cur;
    }
}

pub(super) fn pat_is_err_variant(pat: &Pat) -> bool {
    match unwrap_pat_transparent(pat) {
        Pat::TupleStruct(pts) => pts
            .path
            .segments
            .last()
            .is_some_and(|s| ex_ast_core::shared::ident_eq_raw(&s.ident, "Err")),
        Pat::Or(po) => po.cases.iter().any(pat_is_err_variant),
        _ => false,
    }
}

pub(super) fn pat_is_bool_lit(pat: &Pat) -> Option<bool> {
    match unwrap_pat_transparent(pat) {
        Pat::Lit(pl) => match &pl.lit {
            Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn expr_is_panic_or_diverging(expr: &Expr) -> bool {
    match unwrap_ref_paren(expr) {
        Expr::Macro(em) => em.mac.path.segments.last().is_some_and(|s| {
            ident_in_raw(&s.ident, &["panic", "unreachable", "todo", "unimplemented"])
        }),
        Expr::Block(eb) => eb.block.stmts.iter().any(|s| match s {
            Stmt::Expr(e, _) => expr_is_panic_or_diverging(e),
            Stmt::Macro(sm) => sm.mac.path.segments.last().is_some_and(|s| {
                ident_in_raw(&s.ident, &["panic", "unreachable", "todo", "unimplemented"])
            }),
            _ => false,
        }),
        _ => false,
    }
}

pub(super) fn expr_is_err_call(expr: &Expr) -> bool {
    match unwrap_ref_paren(expr) {
        Expr::Call(ec) => match unwrap_ref_paren(&ec.func) {
            Expr::Path(ep) => ep
                .path
                .segments
                .last()
                .is_some_and(|s| ex_ast_core::shared::ident_eq_raw(&s.ident, "Err")),
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn expr_is_return_err(expr: &Expr) -> bool {
    match unwrap_ref_paren(expr) {
        Expr::Return(ret) => ret.expr.as_deref().is_some_and(expr_is_err_call),
        _ => false,
    }
}

pub(super) fn block_is_fail_closed_abort(block: &Block) -> bool {
    block.stmts.iter().any(|s| match s {
        Stmt::Expr(e, _) => expr_is_return_err(e) || expr_is_panic_or_diverging(e),
        Stmt::Macro(sm) => sm.mac.path.segments.last().is_some_and(|seg| {
            ident_in_raw(
                &seg.ident,
                &["panic", "unreachable", "todo", "unimplemented"],
            )
        }),
        _ => false,
    })
}

pub(super) fn else_branch_aborts(else_branch: &Option<(syn::Token![else], Box<Expr>)>) -> bool {
    let Some((_, eb)) = else_branch else {
        return false;
    };
    match unwrap_ref_paren(eb) {
        Expr::Block(b) => block_is_fail_closed_abort(&b.block),
        Expr::If(nested) => {
            block_is_fail_closed_abort(&nested.then_branch)
                && else_branch_aborts(&nested.else_branch)
        }
        other => expr_is_panic_or_diverging(other) || expr_is_return_err(other),
    }
}

pub(super) fn match_expects_err(em: &syn::ExprMatch) -> bool {
    let has_non_panicking_err = em
        .arms
        .iter()
        .any(|a| pat_is_err_variant(&a.pat) && !expr_is_panic_or_diverging(&a.body));
    let all_non_err_panic = em
        .arms
        .iter()
        .filter(|a| !pat_is_err_variant(&a.pat))
        .all(|a| expr_is_panic_or_diverging(&a.body));
    has_non_panicking_err && all_non_err_panic
}

pub(super) fn extract_str_lit(expr: &Expr) -> Option<String> {
    match unwrap_ref_paren(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Str(s) => Some(s.value()),
            _ => None,
        },
        _ => None,
    }
}

fn handle_direct_callee_event(
    ev: &ex_ast_core::ast::walker::AstEvent<'_>,
    out: &mut HashSet<String>,
) -> ex_ast_core::ast::walker::WalkAction {
    use ex_ast_core::ast::walker::{AstEvent, WalkAction};
    match ev {
        AstEvent::Item(_) | AstEvent::Expr(Expr::Closure(_)) => WalkAction::SkipChildren,
        AstEvent::Expr(Expr::Call(ec)) => {
            if let Expr::Path(ep) = unwrap_ref_paren(&ec.func)
                && let Some(last) = ep.path.segments.last()
            {
                out.insert(ident_to_owned_stripped(&last.ident));
                return WalkAction::Continue;
            }
            if let Expr::Closure(clos) = unwrap_ref_paren(&ec.func) {
                collect_direct_callees_in_expr(&clos.body, out);
                for arg in &ec.args {
                    collect_direct_callees_in_expr(arg, out);
                }
                return WalkAction::SkipChildren;
            }
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::MethodCall(mc)) => {
            out.insert(ident_to_owned_stripped(&mc.method));
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::If(ei)) => {
            if let Some(b) = expr_bool_lit(&ei.cond) {
                if b {
                    collect_direct_callees_in_block(&ei.then_branch, out);
                } else if let Some((_, eb)) = &ei.else_branch {
                    collect_direct_callees_in_expr(eb, out);
                }
                return WalkAction::SkipChildren;
            }
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::While(ew)) if expr_bool_lit(&ew.cond) == Some(false) => {
            WalkAction::SkipChildren
        }
        AstEvent::Stmt(Stmt::Macro(sm)) => {
            if let Ok(args) = ex_ast_core::ast::parse_macro_expr_args(&sm.mac) {
                for arg in &args {
                    collect_direct_callees_in_expr(arg, out);
                }
            }
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::Macro(em)) => {
            if let Ok(args) = ex_ast_core::ast::parse_macro_expr_args(&em.mac) {
                for arg in &args {
                    collect_direct_callees_in_expr(arg, out);
                }
            }
            WalkAction::SkipChildren
        }
        _ => WalkAction::Continue,
    }
}

pub(super) fn collect_direct_callees_in_block(block: &Block, out: &mut HashSet<String>) {
    let _ = ex_ast_core::ast::walker::walk_block_prunable(block, false, |ev, _| {
        handle_direct_callee_event(&ev, out)
    });
}

pub(super) fn collect_direct_callees_in_expr(expr: &Expr, out: &mut HashSet<String>) {
    let _ = ex_ast_core::ast::walker::walk_expr_prunable(expr, false, |ev, _| {
        handle_direct_callee_event(&ev, out)
    });
}
