//! تصنيف التلوّث المطبوع (`TaintKind`)، فاحص مراجع الأسرار (`SecretRefFinder`)،
//! وربط الأنماط وأهداف الإسناد واستخراج الإغلاقات المحلية.

use std::collections::HashMap;

use syn::{BinOp, Expr, ExprCall, ExprPath, Member, Pat, Stmt};

use super::super::walker::{AstEvent, ScopeStack, WalkAction, any_in_expr, walk_expr_prunable};
use super::super::{
    collect_pat_idents, ident_matches_with_aliases, path_ends_with, unwrap_transparent_expr,
};

pub(super) const MAX_HELPER_DEPTH: usize = 16;

pub(super) use super::expr_taint_tables::NON_VOLATILE_WRITE_CALLS;
use super::expr_taint_tables::{
    SHORT_CIRCUIT_METHODS, SHORT_CIRCUIT_QUALIFIED_CALLS, TRANSPARENT_SLICE_METHODS,
};

/// تصنيف التلوّث المطبوع للتمييز بين الشرائح/البايتات السرّية وبين مراكمات الاختزال البتّي
/// (`BitwiseAccumulator`) التي يجوز فحص صفريّتها النهائي خارج الحلقات.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TaintKind {
    SecretSlice,
    BitwiseAccumulator,
}

pub(super) type TaintScope = ScopeStack<Option<TaintKind>>;

pub(super) fn expr_call_is_ufcs_slice_len(ec: &ExprCall) -> bool {
    if ec.args.len() != 1 {
        return false;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    let Some(qself) = &ep.qself else {
        return false;
    };
    if qself.position != 0 || ep.path.segments.len() != 1 {
        return false;
    }
    let mut ty = qself.ty.as_ref();
    loop {
        match ty {
            syn::Type::Paren(p) => ty = &p.elem,
            syn::Type::Group(g) => ty = &g.elem,
            _ => break,
        }
    }
    if !matches!(ty, syn::Type::Slice(_)) {
        return false;
    }
    let seg = &ep.path.segments[0];
    seg.ident == "len" || seg.ident == "is_empty"
}

pub(super) fn expr_is_len_call(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::MethodCall(mc) => {
            (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty()
        }
        Expr::Call(ec) => expr_call_is_ufcs_slice_len(ec),
        _ => false,
    }
}

pub(super) fn expr_is_direct_slice_len_receiver(
    mut expr: &Expr,
    direct_len_idents: &[String],
    source_fields: &[&str],
) -> bool {
    loop {
        match unwrap_transparent_expr(expr) {
            Expr::MethodCall(mc)
                if mc.args.is_empty()
                    && (mc.method == "as_slice"
                        || mc.method == "as_bytes"
                        || mc.method == "as_ref") =>
            {
                expr = &mc.receiver;
            }
            Expr::Path(ep) => {
                return ep.qself.is_none()
                    && ep.path.get_ident().is_some_and(|id| {
                        direct_len_idents
                            .iter()
                            .any(|s| crate::ast::ident_eq(id, s))
                    });
            }
            Expr::Field(ef) => {
                if matches!(
                    &ef.member,
                    Member::Named(id) if source_fields.iter().any(|&f| id == f)
                ) {
                    return true;
                }
                return match unwrap_transparent_expr(&ef.base) {
                    Expr::Path(ep) => {
                        ep.qself.is_none()
                            && ep.path.get_ident().is_some_and(|id| {
                                direct_len_idents
                                    .iter()
                                    .any(|s| crate::ast::ident_eq(id, s))
                            })
                    }
                    _ => false,
                };
            }
            _ => return false,
        }
    }
}

pub(super) fn expr_is_direct_len_call(
    expr: &Expr,
    direct_len_idents: &[String],
    source_fields: &[&str],
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::MethodCall(mc) => {
            (mc.method == "len" || mc.method == "is_empty")
                && mc.args.is_empty()
                && expr_is_direct_slice_len_receiver(&mc.receiver, direct_len_idents, source_fields)
        }
        Expr::Call(ec) => {
            expr_call_is_ufcs_slice_len(ec)
                && expr_is_direct_slice_len_receiver(&ec.args[0], direct_len_idents, source_fields)
        }
        _ => false,
    }
}

pub(super) fn expr_is_black_box_arg(expr: &Expr) -> Option<&Expr> {
    let Expr::Call(ec) = unwrap_transparent_expr(expr) else {
        return None;
    };
    if ec.args.len() != 1 {
        return None;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return None;
    };
    ep.path
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "black_box")
        .then(|| &ec.args[0])
}

fn expr_is_zero_int_literal(expr: &Expr) -> bool {
    matches!(
        unwrap_transparent_expr(expr),
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(li),
            ..
        }) if li.base10_parse::<u128>().ok() == Some(0)
    )
}

fn expr_is_direct_bitwise_reduction(expr: &Expr) -> bool {
    matches!(
        unwrap_transparent_expr(expr),
        Expr::Binary(bin) if matches!(bin.op, BinOp::BitXor(_) | BinOp::BitOr(_))
    )
}

pub(super) fn expr_is_black_box_bitwise_zero_cmp(bin: &syn::ExprBinary) -> Option<&Expr> {
    if !matches!(bin.op, BinOp::Eq(_) | BinOp::Ne(_)) {
        return None;
    }
    if expr_is_zero_int_literal(&bin.right)
        && let Some(inner) = expr_is_black_box_arg(&bin.left)
        && expr_is_direct_bitwise_reduction(inner)
    {
        return Some(inner);
    }
    if expr_is_zero_int_literal(&bin.left)
        && let Some(inner) = expr_is_black_box_arg(&bin.right)
        && expr_is_direct_bitwise_reduction(inner)
    {
        return Some(inner);
    }
    None
}

pub(super) fn expr_contains_bitwise_accum_op(expr: &Expr) -> bool {
    any_in_expr(expr, |ev| match ev {
        AstEvent::ExprBinary(bin) => matches!(
            bin.op,
            BinOp::BitXor(_) | BinOp::BitOr(_) | BinOp::BitXorAssign(_) | BinOp::BitOrAssign(_)
        ),
        AstEvent::Path(path) => path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "bitor" || seg.ident == "bitxor"),
        AstEvent::ExprMethodCall(mc) => mc.method == "bitor" || mc.method == "bitxor",
        _ => false,
    })
}

pub(super) fn expr_call_last_ident_in(ec: &ExprCall, names: &[&str]) -> bool {
    matches!(
        unwrap_transparent_expr(&ec.func),
        Expr::Path(ep)
            if ep
                .path
                .segments
                .last()
                .is_some_and(|seg| names.iter().any(|&n| crate::ast::ident_eq(&seg.ident, n)))
    )
}

pub(super) fn is_transparent_slice_method(ident: &proc_macro2::Ident) -> bool {
    TRANSPARENT_SLICE_METHODS.iter().any(|&m| ident == m)
}

pub(super) fn is_short_circuit_method_ident(ident: &proc_macro2::Ident) -> bool {
    SHORT_CIRCUIT_METHODS.iter().any(|&m| ident == m)
}

pub(super) fn unwrap_expr_and_single_tail_block(mut expr: &Expr) -> &Expr {
    loop {
        let next = unwrap_transparent_expr(expr);
        if let Expr::Block(eb) = next
            && eb.block.stmts.len() == 1
            && let Some(Stmt::Expr(tail, None)) = eb.block.stmts.first()
        {
            expr = tail;
            continue;
        }
        return next;
    }
}

fn ident_matches_opt_aliases(
    ident: &proc_macro2::Ident,
    target: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    match aliases {
        Some(map) => ident_matches_with_aliases(ident, target, map),
        None => ident == target,
    }
}

pub(super) fn is_short_circuit_qualified_path_with_aliases(
    ep: &ExprPath,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    if SHORT_CIRCUIT_QUALIFIED_CALLS
        .iter()
        .any(|&(trait_name, method_name)| {
            let two_seg_match = ep.path.segments.len() >= 2 && {
                let len = ep.path.segments.len();
                ident_matches_opt_aliases(&ep.path.segments[len - 2].ident, trait_name, aliases)
                    && ident_matches_opt_aliases(
                        &ep.path.segments[len - 1].ident,
                        method_name,
                        aliases,
                    )
            };
            two_seg_match
                || path_ends_with(&ep.path, &[trait_name, method_name])
                || (ep.qself.is_some()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| ident_matches_opt_aliases(&s.ident, method_name, aliases))
                    && ep
                        .path
                        .segments
                        .iter()
                        .any(|s| ident_matches_opt_aliases(&s.ident, trait_name, aliases)))
        })
    {
        return true;
    }

    if ep.qself.is_some()
        && ep.path.segments.last().is_some_and(|s| {
            SHORT_CIRCUIT_METHODS
                .iter()
                .any(|&m| ident_matches_opt_aliases(&s.ident, m, aliases))
        })
    {
        return true;
    }

    if ep.qself.is_none()
        && let Some(id) = ep.path.get_ident()
        && let Some(map) = aliases
        && map.contains_key(&id.to_string())
        && SHORT_CIRCUIT_METHODS
            .iter()
            .any(|&m| ident_matches_with_aliases(id, m, map))
    {
        return true;
    }

    false
}

pub(super) fn expr_target_plain_ident(expr: &Expr) -> Option<&proc_macro2::Ident> {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Path(ep) => ep.path.get_ident(),
        Expr::MethodCall(mc) => {
            if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty() {
                None
            } else if is_transparent_slice_method(&mc.method) {
                expr_target_plain_ident(&mc.receiver)
            } else {
                None
            }
        }
        Expr::Index(ix) => expr_target_plain_ident(&ix.expr),
        _ => None,
    }
}

/// يتحقق مما إذا كانت القيمة المُعادة مباشرةً من التعبير هي ناتج استدعاء إحدى دوال
/// `safe_ct_calls` (بعد فك الأقواس والتحويلات والمرجعيات والعمليات الأحادية وتعبير الذيل للكتل فقط)،
/// فلا ينخدع باستدعاء `ct_eq` تمويهي داخل كتلة `{ let _ = ct_eq(...); secret }`.
pub(super) fn expr_is_direct_safe_ct_call(expr: &Expr, safe_ct_calls: &[&str]) -> bool {
    if safe_ct_calls.is_empty() {
        return false;
    }
    let mut cur = expr;
    loop {
        if let Some(inner) = expr_is_black_box_arg(cur) {
            cur = inner;
            continue;
        }
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Cast(c) => cur = &c.expr,
            Expr::Reference(r) => cur = &r.expr,
            Expr::Unary(u) => cur = &u.expr,
            Expr::Block(b) => match b.block.stmts.last() {
                Some(Stmt::Expr(tail, None)) => cur = tail,
                _ => return false,
            },
            Expr::Call(ec) => return expr_call_last_ident_in(ec, safe_ct_calls),
            Expr::MethodCall(mc) => return safe_ct_calls.iter().any(|&c| mc.method == c),
            _ => return false,
        }
    }
}

pub(super) use super::value_taint::{
    expr_referenced_taint, expr_referenced_taint_must, expr_referenced_taint_must_with_len,
    expr_referenced_taint_strict_ptr,
};

fn assign_taint(secret_locals: &mut TaintScope, name: &str, kind: Option<TaintKind>) {
    secret_locals.assign_with(name, kind, |old, new| match (old, new) {
        (_, None) => false,
        (Some(TaintKind::SecretSlice), Some(TaintKind::BitwiseAccumulator)) => false,
        (_, Some(_)) => true,
    });
}

pub(super) fn bind_pat_taint(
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
pub(super) fn apply_assign_lhs_taint(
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

pub(super) fn collect_expr_closures<'ast>(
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

pub(super) fn collect_assign_lhs_idents(lhs: &Expr, out: &mut Vec<String>) {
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
