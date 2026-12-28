//! مساعدات ربط الأنماط وتحديث الإسناد وجمع الإغلاقات المستخرجة من `expr_taint.rs`.

use syn::{Expr, Member, Pat, Stmt};

use super::super::super::pat_expr::collect_pat_idents;
use super::super::super::walker::{AstEvent, WalkAction, walk_expr_prunable};
use super::{TaintKind, TaintScope, expr_target_plain_ident, unwrap_expr_and_single_tail_block};

fn assign_taint(secret_locals: &mut TaintScope, name: &str, kind: Option<TaintKind>) {
    secret_locals.assign_with(name, kind, |old, new| match (old, new) {
        (_, None) => false,
        (Some(TaintKind::SecretSlice), Some(TaintKind::BitwiseAccumulator)) => false,
        (_, Some(_)) => true,
    });
}

pub(in crate::ast::taint) fn bind_pat_taint(
    secret_locals: &mut TaintScope,
    pat: &Pat,
    kind: Option<TaintKind>,
    source_fields: &[&str],
) {
    if kind.is_none() && !source_fields.is_empty() {
        bind_pat_with_source_fields(secret_locals, pat, source_fields);
        return;
    }
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    for name in names {
        secret_locals.bind(name, kind);
    }
}

fn bind_pat_with_source_fields(secret_locals: &mut TaintScope, pat: &Pat, source_fields: &[&str]) {
    match pat {
        Pat::Struct(ps) => {
            for field in &ps.fields {
                let is_secret_field = matches!(
                    &field.member,
                    Member::Named(id) if source_fields.iter().any(|&f| id == f)
                );
                if is_secret_field {
                    let mut names = Vec::new();
                    collect_pat_idents(&field.pat, &mut names);
                    for name in names {
                        secret_locals.bind(name, Some(TaintKind::SecretSlice));
                    }
                } else {
                    bind_pat_with_source_fields(secret_locals, &field.pat, source_fields);
                }
            }
        }
        Pat::Reference(pr) => {
            bind_pat_with_source_fields(secret_locals, &pr.pat, source_fields);
        }
        Pat::Type(pt) => {
            bind_pat_with_source_fields(secret_locals, &pt.pat, source_fields);
        }
        Pat::Paren(pp) => {
            bind_pat_with_source_fields(secret_locals, &pp.pat, source_fields);
        }
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                bind_pat_with_source_fields(secret_locals, elem, source_fields);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                bind_pat_with_source_fields(secret_locals, elem, source_fields);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                bind_pat_with_source_fields(secret_locals, case, source_fields);
            }
        }
        _ => {
            let mut names = Vec::new();
            collect_pat_idents(pat, &mut names);
            for name in names {
                secret_locals.bind(name, None);
            }
        }
    }
}

/// يحدّث حالة التلوّث لهدف إسناد `Expr::Assign` (معرّف مباشر، تفكيك صف/مصفوفة/بنية، أو فهرسة).
pub(in crate::ast::taint) fn apply_assign_lhs_taint(
    secret_locals: &mut TaintScope,
    lhs: &Expr,
    rhs_kind: Option<TaintKind>,
) {
    walk_expr_prunable(lhs, true, |ev, _ctx| {
        let AstEvent::Expr(expr) = ev else {
            return WalkAction::Continue;
        };
        match expr {
            Expr::Paren(_)
            | Expr::Group(_)
            | Expr::Reference(_)
            | Expr::RawAddr(_)
            | Expr::Try(_)
            | Expr::Await(_)
            | Expr::Tuple(_)
            | Expr::Array(_) => WalkAction::Continue,
            Expr::Path(ep) => {
                if let Some(id) = ep.path.get_ident() {
                    assign_taint(secret_locals, &id.to_string(), rhs_kind);
                }
                WalkAction::SkipChildren
            }
            Expr::Struct(es) => {
                for field in &es.fields {
                    apply_assign_lhs_taint(secret_locals, &field.expr, rhs_kind);
                }
                WalkAction::SkipChildren
            }
            Expr::Call(ec) => {
                for arg in &ec.args {
                    apply_assign_lhs_taint(secret_locals, arg, rhs_kind);
                }
                WalkAction::SkipChildren
            }
            Expr::Index(ix) => {
                if rhs_kind.is_some()
                    && let Some(id) = expr_target_plain_ident(&ix.expr)
                {
                    assign_taint(secret_locals, &id.to_string(), Some(TaintKind::SecretSlice));
                }
                WalkAction::SkipChildren
            }
            _ => WalkAction::SkipChildren,
        }
    });
}

pub(in crate::ast::taint) fn collect_expr_closures<'ast>(
    expr: &'ast Expr,
    local_closures: &[(Vec<String>, Vec<&'ast syn::ExprClosure>)],
    out: &mut Vec<&'ast syn::ExprClosure>,
) {
    let unwrapped = unwrap_expr_and_single_tail_block(expr);
    match unwrapped {
        Expr::Closure(ec) => out.push(ec),
        Expr::Path(ep) => {
            if ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
                && let Some((_, list)) = local_closures
                    .iter()
                    .rev()
                    .find(|(names, _)| names.iter().any(|n| id == n))
            {
                out.extend(list.iter().copied());
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                collect_expr_closures(elem, local_closures, out);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                collect_expr_closures(elem, local_closures, out);
            }
        }
        Expr::Repeat(er) => collect_expr_closures(&er.expr, local_closures, out),
        Expr::Struct(es) => {
            for field in &es.fields {
                collect_expr_closures(&field.expr, local_closures, out);
            }
            if let Some(rest) = &es.rest {
                collect_expr_closures(rest, local_closures, out);
            }
        }
        Expr::Field(ef) => collect_expr_closures(&ef.base, local_closures, out),
        Expr::Index(ei) => collect_expr_closures(&ei.expr, local_closures, out),
        Expr::Cast(ec) => collect_expr_closures(&ec.expr, local_closures, out),
        Expr::Unary(eu) => collect_expr_closures(&eu.expr, local_closures, out),
        Expr::Call(ec) => {
            for arg in &ec.args {
                collect_expr_closures(arg, local_closures, out);
            }
        }
        Expr::Block(eb) => {
            if let Some(Stmt::Expr(tail, None)) = eb.block.stmts.last() {
                collect_expr_closures(tail, local_closures, out);
            }
        }
        Expr::If(eif) => {
            if let Some(Stmt::Expr(tail, None)) = eif.then_branch.stmts.last() {
                collect_expr_closures(tail, local_closures, out);
            }
            if let Some((_, eb)) = &eif.else_branch {
                collect_expr_closures(eb, local_closures, out);
            }
        }
        Expr::Match(em) => {
            for arm in &em.arms {
                collect_expr_closures(&arm.body, local_closures, out);
            }
        }
        _ => {}
    }
}

pub(in crate::ast::taint) fn collect_assign_lhs_idents(lhs: &Expr, out: &mut Vec<String>) {
    walk_expr_prunable(lhs, true, |ev, _ctx| {
        let AstEvent::Expr(expr) = ev else {
            return WalkAction::Continue;
        };
        match expr {
            Expr::Paren(_)
            | Expr::Group(_)
            | Expr::Reference(_)
            | Expr::RawAddr(_)
            | Expr::Try(_)
            | Expr::Await(_)
            | Expr::Tuple(_)
            | Expr::Array(_) => WalkAction::Continue,
            Expr::Path(ep) => {
                if let Some(id) = ep.path.get_ident() {
                    out.push(id.to_string());
                }
                WalkAction::SkipChildren
            }
            Expr::Struct(es) => {
                for field in &es.fields {
                    collect_assign_lhs_idents(&field.expr, out);
                }
                WalkAction::SkipChildren
            }
            Expr::Call(ec) => {
                for arg in &ec.args {
                    collect_assign_lhs_idents(arg, out);
                }
                WalkAction::SkipChildren
            }
            _ => WalkAction::SkipChildren,
        }
    });
}
