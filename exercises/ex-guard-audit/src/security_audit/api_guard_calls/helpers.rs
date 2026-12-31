//! Call-graph and expression/pattern helper utilities for `api_guard_calls`.

use std::collections::HashSet;

use ex_ast_core::shared::{strip_raw_ident, unwrap_expr_ref_paren as unwrap_ref_paren};
use syn::{Block, Expr, Lit, Pat, Stmt};

pub(super) fn expr_bool_lit(expr: &Expr) -> Option<bool> {
    match unwrap_ref_paren(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            expr_bool_lit(&eu.expr).map(|b| !b)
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
            && matches!(
                strip_raw_ident(&mc.method).as_str(),
                "iter" | "into_iter" | "copied" | "cloned"
            )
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
            matches!(
                strip_raw_ident(&s.ident).as_str(),
                "panic" | "unreachable" | "todo" | "unimplemented"
            )
        }),
        Expr::Block(eb) => eb.block.stmts.iter().any(|s| match s {
            Stmt::Expr(e, _) => expr_is_panic_or_diverging(e),
            Stmt::Macro(sm) => sm.mac.path.segments.last().is_some_and(|s| {
                matches!(
                    strip_raw_ident(&s.ident).as_str(),
                    "panic" | "unreachable" | "todo" | "unimplemented"
                )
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
            matches!(
                strip_raw_ident(&seg.ident).as_str(),
                "panic" | "unreachable" | "todo" | "unimplemented"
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

pub(super) fn collect_direct_callees_in_block(block: &Block, out: &mut HashSet<String>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    collect_direct_callees_in_expr(&init.expr, out);
                    if let Some((_, div)) = &init.diverge {
                        collect_direct_callees_in_expr(div, out);
                    }
                }
            }
            Stmt::Expr(expr, _) => collect_direct_callees_in_expr(expr, out),
            Stmt::Macro(sm) => {
                if let Ok(args) = sm.mac.parse_body_with(
                    syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                ) {
                    for arg in &args {
                        collect_direct_callees_in_expr(arg, out);
                    }
                }
            }
            Stmt::Item(_) => {}
        }
    }
}

pub(super) fn collect_direct_callees_in_expr(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_ref_paren(&ec.func)
                && let Some(last) = ep.path.segments.last()
            {
                out.insert(strip_raw_ident(&last.ident));
            } else if let Expr::Closure(clos) = unwrap_ref_paren(&ec.func) {
                collect_direct_callees_in_expr(&clos.body, out);
            } else {
                collect_direct_callees_in_expr(&ec.func, out);
            }
            for arg in &ec.args {
                collect_direct_callees_in_expr(arg, out);
            }
        }
        Expr::MethodCall(mc) => {
            out.insert(strip_raw_ident(&mc.method));
            collect_direct_callees_in_expr(&mc.receiver, out);
            for arg in &mc.args {
                collect_direct_callees_in_expr(arg, out);
            }
        }
        Expr::If(ei) => {
            if let Some(b) = expr_bool_lit(&ei.cond) {
                if b {
                    collect_direct_callees_in_block(&ei.then_branch, out);
                } else if let Some((_, eb)) = &ei.else_branch {
                    collect_direct_callees_in_expr(eb, out);
                }
                return;
            }
            collect_direct_callees_in_expr(&ei.cond, out);
            collect_direct_callees_in_block(&ei.then_branch, out);
            if let Some((_, eb)) = &ei.else_branch {
                collect_direct_callees_in_expr(eb, out);
            }
        }
        Expr::Block(eb) => collect_direct_callees_in_block(&eb.block, out),
        Expr::Unsafe(eu) => collect_direct_callees_in_block(&eu.block, out),
        Expr::Async(ea) => collect_direct_callees_in_block(&ea.block, out),
        Expr::Loop(el) => collect_direct_callees_in_block(&el.body, out),
        Expr::While(ew) => {
            if expr_bool_lit(&ew.cond) != Some(false) {
                collect_direct_callees_in_expr(&ew.cond, out);
                collect_direct_callees_in_block(&ew.body, out);
            }
        }
        Expr::ForLoop(ef) => {
            collect_direct_callees_in_expr(&ef.expr, out);
            collect_direct_callees_in_block(&ef.body, out);
        }
        Expr::Match(em) => {
            collect_direct_callees_in_expr(&em.expr, out);
            for arm in &em.arms {
                if let Some((_, g)) = &arm.guard {
                    collect_direct_callees_in_expr(g, out);
                }
                collect_direct_callees_in_expr(&arm.body, out);
            }
        }
        Expr::Closure(_) => {}
        Expr::Paren(ep) => collect_direct_callees_in_expr(&ep.expr, out),
        Expr::Group(eg) => collect_direct_callees_in_expr(&eg.expr, out),
        Expr::Reference(er) => collect_direct_callees_in_expr(&er.expr, out),
        Expr::Unary(eu) => collect_direct_callees_in_expr(&eu.expr, out),
        Expr::Try(et) => collect_direct_callees_in_expr(&et.expr, out),
        Expr::Await(ea) => collect_direct_callees_in_expr(&ea.base, out),
        Expr::Binary(eb) => {
            collect_direct_callees_in_expr(&eb.left, out);
            collect_direct_callees_in_expr(&eb.right, out);
        }
        Expr::Macro(em) => {
            if let Ok(args) = em.mac.parse_body_with(
                syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
            ) {
                for arg in &args {
                    collect_direct_callees_in_expr(arg, out);
                }
            }
        }
        _ => {}
    }
}
