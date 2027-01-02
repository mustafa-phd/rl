//! محمولات كشف سلاسل حراسة `bool::then` و`.then_some` وعبارات التفريغ `let _ = cond.then(...)`.

use ex_ast_core::shared::{ident_eq_raw, unwrap_expr_parens_groups};
use syn::{Expr, Pat, Stmt};

use super::predicates::unwrap_pat_wrappers;

fn expr_is_unit(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Tuple(t) if t.elems.is_empty()
    )
}

fn expr_is_negated_bool(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_))
    )
}

fn closure_returns_unit(expr: &Expr) -> bool {
    let Expr::Closure(ec) = unwrap_expr_parens_groups(expr) else {
        return false;
    };
    let body = unwrap_expr_parens_groups(&ec.body);
    if expr_is_unit(body) {
        return true;
    }
    if let Expr::Block(eb) = body {
        return eb.block.stmts.is_empty()
            || matches!(
                eb.block.stmts.as_slice(),
                [Stmt::Expr(inner, None)] if expr_is_unit(inner)
            );
    }
    false
}

/// Rule B: `.then_some(())` / `.then(|| ())` guard chains and negated-receiver `.then_some(...)`.
pub(super) fn is_then_some_guard_chain(mc: &syn::ExprMethodCall) -> bool {
    if ident_eq_raw(&mc.method, "then_some") {
        let has_unit_arg = mc.args.len() == 1 && mc.args.first().is_some_and(expr_is_unit);
        return has_unit_arg || expr_is_negated_bool(&mc.receiver);
    }
    ident_eq_raw(&mc.method, "then")
        && mc.args.len() == 1
        && mc.args.first().is_some_and(closure_returns_unit)
}

fn bool_then_call_line(ec: &syn::ExprCall) -> Option<usize> {
    if ec.args.len() != 2 {
        return None;
    }
    let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
        return None;
    };
    let last = ep.path.segments.last()?;
    if !ident_eq_raw(&last.ident, "then") {
        return None;
    }
    let is_bool_receiver = ep.qself.as_ref().is_some_and(|qs| {
        matches!(
            ex_ast_core::shared::unwrap_type_parens_groups(&qs.ty),
            syn::Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident("bool")
        )
    }) || ep
        .path
        .segments
        .iter()
        .rev()
        .nth(1)
        .is_some_and(|s| ident_eq_raw(&s.ident, "bool"));
    is_bool_receiver.then(|| last.ident.span().start().line)
}

/// Flags UFCS `bool::then(cond, || ())` / `<bool>::then(cond, || ())` guard chains.
pub(super) fn is_bool_then_unit_call(ec: &syn::ExprCall) -> Option<usize> {
    let line = bool_then_call_line(ec)?;
    ec.args
        .iter()
        .nth(1)
        .is_some_and(closure_returns_unit)
        .then_some(line)
}

/// Statement-position side-effect `cond.then(|| ...);` or `bool::then(cond, || ...);`.
pub(super) fn is_statement_bool_then(expr: &Expr) -> Option<usize> {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => {
            if !ident_eq_raw(&mc.method, "then") || mc.args.len() != 1 {
                return None;
            }
            mc.args
                .first()
                .is_some_and(|a| matches!(unwrap_expr_parens_groups(a), Expr::Closure(_)))
                .then(|| mc.method.span().start().line)
        }
        Expr::Call(ec) => {
            let line = bool_then_call_line(ec)?;
            ec.args
                .iter()
                .nth(1)
                .is_some_and(|a| matches!(unwrap_expr_parens_groups(a), Expr::Closure(_)))
                .then_some(line)
        }
        _ => None,
    }
}

/// Flags `let _ = cond.then(...);` and `let _ = bool::then(cond, ...);` discard statements.
pub(super) fn is_discard_bool_then_local(local: &syn::Local) -> Option<usize> {
    let Pat::Wild(_) = unwrap_pat_wrappers(&local.pat) else {
        return None;
    };
    let init = local.init.as_ref()?;
    is_statement_bool_then(&init.expr)
}
