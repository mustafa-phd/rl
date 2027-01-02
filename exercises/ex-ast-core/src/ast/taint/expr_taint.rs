//! تصنيف التلوّث المطبوع (`TaintKind`)، فاحص مراجع الأسرار (`SecretRefFinder`)،
//! وربط الأنماط وأهداف الإسناد واستخراج الإغلاقات المحلية.

mod bindings;

pub(super) use bindings::{
    apply_assign_lhs_taint, bind_pat_taint, collect_assign_lhs_idents, collect_expr_closures,
};

use std::collections::HashMap;

use syn::{BinOp, Expr, ExprCall, ExprPath, Member, Stmt};

use super::super::walker::{AstEvent, ScopeStack, any_in_expr};
use super::super::{ident_matches_with_aliases, path_ends_with, unwrap_transparent_expr};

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
    let Some(seg) = ep.path.segments.first() else {
        return false;
    };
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
                && ec.args.first().is_some_and(|arg| {
                    expr_is_direct_slice_len_receiver(arg, direct_len_idents, source_fields)
                })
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
    if ep
        .path
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "black_box")
    {
        ec.args.first()
    } else {
        None
    }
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
    let mut pairs = ep.path.segments.pairs().rev();
    let last_two = match (pairs.next(), pairs.next()) {
        (Some(last), Some(prev)) => Some((prev.into_value(), last.into_value())),
        _ => None,
    };
    if SHORT_CIRCUIT_QUALIFIED_CALLS
        .iter()
        .any(|&(trait_name, method_name)| {
            let two_seg_match = last_two.is_some_and(|(prev, last)| {
                ident_matches_opt_aliases(&prev.ident, trait_name, aliases)
                    && ident_matches_opt_aliases(&last.ident, method_name, aliases)
            });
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
                        .pairs()
                        .any(|s| ident_matches_opt_aliases(&s.value().ident, trait_name, aliases)))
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
