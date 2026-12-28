//! واجهات استعلام التلوّث المستخرجة من `value_taint.rs`.

use syn::Expr;

use super::super::super::ParsedSource;
use super::super::const_eval::{ConstBoolLookup, ConstBoolScope};
use super::super::expr_taint::{TaintKind, TaintScope};
use super::{TaintLookup, TaintQuerySpec, find_expr_referenced_taint_in};

pub(in crate::ast::taint) fn expr_referenced_taint_in_with_direct_len(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
    direct_len_idents: Option<&[String]>,
) -> Option<TaintKind> {
    let cfg = TaintQuerySpec {
        source_calls,
        source_fields,
        safe_ct_calls,
        seed_idents: &[],
        direct_len_idents,
        strict_pointer_provenance: false,
        require_all_live_branches: false,
        preserve_len_taint: false,
        const_bools: ConstBoolLookup::Root(const_bools),
        file_source: None,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}

pub(in crate::ast::taint) fn expr_referenced_taint_in(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
) -> Option<TaintKind> {
    expr_referenced_taint_in_with_direct_len(
        expr,
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        const_bools,
        None,
    )
}

pub(in crate::ast::taint) fn expr_referenced_taint(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> Option<TaintKind> {
    expr_referenced_taint_in(
        expr,
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        &ConstBoolScope::default(),
    )
}

pub(in crate::ast::taint) fn expr_referenced_taint_must_with_len(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
    preserve_len_taint: bool,
) -> Option<TaintKind> {
    let cfg = TaintQuerySpec {
        source_calls,
        source_fields,
        safe_ct_calls,
        seed_idents: &[],
        direct_len_idents: None,
        strict_pointer_provenance: false,
        require_all_live_branches: true,
        preserve_len_taint,
        const_bools: ConstBoolLookup::Root(const_bools),
        file_source: None,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}

pub(in crate::ast::taint) fn expr_referenced_taint_must(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
) -> Option<TaintKind> {
    expr_referenced_taint_must_with_len(
        expr,
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        const_bools,
        false,
    )
}

pub(in crate::ast::taint) fn expr_referenced_taint_strict_ptr(
    expr: &Expr,
    locals: &TaintScope,
    seed_idents: &[&str],
    const_bools: &ConstBoolScope,
    file_source: Option<&ParsedSource>,
) -> Option<TaintKind> {
    let cfg = TaintQuerySpec {
        source_calls: &[],
        source_fields: &[],
        safe_ct_calls: &[],
        seed_idents,
        direct_len_idents: None,
        strict_pointer_provenance: true,
        require_all_live_branches: true,
        preserve_len_taint: false,
        const_bools: ConstBoolLookup::Root(const_bools),
        file_source,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}
