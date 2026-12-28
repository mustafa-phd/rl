//! محمولات فحص شجرة الـ AST لمدقّق أنماط ضغط الشيفرة (Anti-Golfing — Wave 24B + Wave 28C).

use ex_ast_core::shared::{is_compound_assign_op, unwrap_expr_parens_groups};
use syn::spanned::Spanned;
use syn::{Block, Expr, Pat, Stmt};

pub(super) fn is_single_line(sp: proc_macro2::Span) -> bool {
    let start = sp.start().line;
    let end = sp.end().line;
    start > 0 && start == end
}

pub(super) fn stmt_has_semicolon_or_non_expr(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(_) | Stmt::Item(_) => true,
        Stmt::Expr(_, semi) => semi.is_some(),
        Stmt::Macro(m) => m.semi_token.is_some(),
    }
}

pub(super) fn branch_is_compressed_if_else(block: &Block) -> bool {
    block.stmts.len() >= 2
        || block
            .stmts
            .first()
            .is_some_and(stmt_has_semicolon_or_non_expr)
}

pub(super) fn is_compressed_if_else(ei: &syn::ExprIf) -> bool {
    if !is_single_line(ei.span()) {
        return false;
    }
    if branch_is_compressed_if_else(&ei.then_branch) {
        return true;
    }
    let Some((_, else_expr)) = &ei.else_branch else {
        return false;
    };
    match unwrap_expr_parens_groups(else_expr) {
        Expr::If(_) => true,
        Expr::Block(eb) => branch_is_compressed_if_else(&eb.block),
        _ => false,
    }
}

pub(super) fn expr_is_assign_or_compound(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Assign(_) => true,
        Expr::Binary(eb) => is_compound_assign_op(&eb.op),
        _ => false,
    }
}

pub(super) fn expr_is_side_effect_golf(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Call(_) | Expr::MethodCall(_) | Expr::Macro(_) | Expr::Assign(_) => true,
        Expr::Binary(eb) => is_compound_assign_op(&eb.op),
        _ => false,
    }
}

pub(super) fn is_destructuring_tuple_golf(ea: &syn::ExprAssign) -> bool {
    let Expr::Tuple(lhs_tup) = unwrap_expr_parens_groups(&ea.left) else {
        return false;
    };
    if lhs_tup
        .elems
        .iter()
        .any(|e| matches!(unwrap_expr_parens_groups(e), Expr::Infer(_)))
    {
        return true;
    }
    if let Expr::Tuple(rhs_tup) = unwrap_expr_parens_groups(&ea.right) {
        return rhs_tup.elems.iter().any(expr_is_side_effect_golf);
    }
    false
}

fn unwrap_pat_wrappers(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Paren(p) => pat = &p.pat,
            Pat::Type(t) => pat = &t.pat,
            _ => return pat,
        }
    }
}

fn pat_is_bool_lit(pat: &Pat) -> bool {
    matches!(
        unwrap_pat_wrappers(pat),
        Pat::Lit(lit) if matches!(lit.lit, syn::Lit::Bool(_))
    )
}

/// Rule A: `let true/false = ... else { ... };` on a single line (or with a single-line `else` block).
pub(super) fn is_single_line_bool_let_else(local: &syn::Local) -> bool {
    let Some(init) = &local.init else {
        return false;
    };
    let Some((_, diverge_expr)) = &init.diverge else {
        return false;
    };
    if !pat_is_bool_lit(&local.pat) {
        return false;
    }
    is_single_line(local.span()) || is_single_line(diverge_expr.span())
}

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

/// Rule B: `.then_some(())` guard chains and negated-receiver `(!(...)).then_some(...)` guards.
pub(super) fn is_then_some_guard_chain(mc: &syn::ExprMethodCall) -> bool {
    if mc.method != "then_some" {
        return false;
    }
    let has_unit_arg = mc.args.len() == 1 && expr_is_unit(&mc.args[0]);
    has_unit_arg || expr_is_negated_bool(&mc.receiver)
}

/// Rule C1: single-line `for ... { ... }` loop whose header and body sit on the same line.
pub(super) fn is_single_line_for_loop(ef: &syn::ExprForLoop) -> bool {
    is_single_line(ef.span())
}

/// Rule C2: closure with a single-line block body containing a semicolon or multiple statements.
pub(super) fn is_semicolon_packed_closure(ec: &syn::ExprClosure) -> Option<usize> {
    let Expr::Block(eb) = unwrap_expr_parens_groups(&ec.body) else {
        return None;
    };
    if !is_single_line(eb.block.span()) {
        return None;
    }
    let has_semi_or_multi =
        eb.block.stmts.len() >= 2 || eb.block.stmts.iter().any(stmt_has_semicolon_or_non_expr);
    has_semi_or_multi.then(|| eb.block.brace_token.span.open().start().line)
}

fn count_mut_bindings(pat: &Pat) -> usize {
    match pat {
        Pat::Ident(pi) => {
            usize::from(pi.mutability.is_some())
                + pi.subpat
                    .as_ref()
                    .map_or(0, |(_, sub)| count_mut_bindings(sub))
        }
        Pat::Tuple(pt) => pt.elems.iter().map(count_mut_bindings).sum(),
        Pat::TupleStruct(pts) => pts.elems.iter().map(count_mut_bindings).sum(),
        Pat::Struct(ps) => ps.fields.iter().map(|f| count_mut_bindings(&f.pat)).sum(),
        Pat::Slice(ps) => ps.elems.iter().map(count_mut_bindings).sum(),
        Pat::Paren(p) => count_mut_bindings(&p.pat),
        Pat::Type(t) => count_mut_bindings(&t.pat),
        Pat::Reference(r) => count_mut_bindings(&r.pat),
        _ => 0,
    }
}

/// Rule D: `let (mut a, mut b) = ...;` declaring two or more `mut` bindings in a tuple pattern.
pub(super) fn is_multi_mut_tuple_local(local: &syn::Local) -> bool {
    if local.init.is_none() {
        return false;
    }
    let Pat::Tuple(pt) = unwrap_pat_wrappers(&local.pat) else {
        return false;
    };
    pt.elems.iter().map(count_mut_bindings).sum::<usize>() >= 2
}
