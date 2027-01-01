//! AST-backed guard rejecting saturating/wrapping arithmetic on monotonic
//! protocol and persistence counters (`monotonic_counter_arithmetic`).
//!
//! Ensures `wal_seq`, `next_lease_token`, `ack_seq`, `next_seq`, and
//! `current_term` cannot silently clamp or wrap at `u64::MAX` via
//! `saturating_add` or `wrapping_add` in production code.

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_block_prunable, walk_expr_prod_prunable,
    walk_expr_prunable,
};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_in_raw, ident_to_owned_stripped, item_attrs, line_of,
};
use syn::{Block, Expr, ImplItem, Item, Member, TraitItem, UnOp};

use crate::security_audit::SecurityAuditFinding;

const MONOTONIC_COUNTER_FIELDS: &[&str] = &[
    "wal_seq",
    "next_lease_token",
    "ack_seq",
    "next_seq",
    "current_term",
];

const FORBIDDEN_ADD_METHODS: &[&str] = &["saturating_add", "wrapping_add"];

fn strip_wrappers(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

fn counter_field_name(expr: &Expr) -> Option<String> {
    match strip_wrappers(expr) {
        Expr::Field(ef) => match &ef.member {
            Member::Named(id) if ident_in_raw(id, MONOTONIC_COUNTER_FIELDS) => {
                Some(ident_to_owned_stripped(id))
            }
            _ => None,
        },
        Expr::Path(ep) if ep.qself.is_none() => {
            let id = ep.path.get_ident()?;
            if ident_in_raw(id, MONOTONIC_COUNTER_FIELDS) {
                Some(ident_to_owned_stripped(id))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn check_event(
    ev: AstEvent<'_>,
    audit: &'static str,
    findings: &mut Vec<SecurityAuditFinding>,
) -> WalkAction {
    match ev {
        AstEvent::Expr(Expr::MethodCall(mc)) => {
            if ident_in_raw(&mc.method, FORBIDDEN_ADD_METHODS)
                && let Some(counter) = counter_field_name(&mc.receiver)
            {
                let method = ident_to_owned_stripped(&mc.method);
                let detail = format!(
                    "forbidden `{method}` on monotonic counter `{counter}`; use `CheckedMonotonicCounter` or checked arithmetic that fails closed at `u64::MAX`"
                );
                findings.push(SecurityAuditFinding {
                    audit,
                    kind: "forbidden_monotonic_counter_add",
                    line: line_of(mc.method.span()),
                    item_name: counter,
                    detail,
                });
            }
        }
        AstEvent::Expr(Expr::Call(ec)) => {
            if let Expr::Path(ep) = strip_wrappers(&ec.func)
                && let Some(last) = ep.path.segments.last()
                && ident_in_raw(&last.ident, FORBIDDEN_ADD_METHODS)
                && ec.args.len() == 2
                && let Some(first_arg) = ec.args.first()
                && let Some(counter) = counter_field_name(first_arg)
            {
                let method = ident_to_owned_stripped(&last.ident);
                let detail = format!(
                    "forbidden `{method}` on monotonic counter `{counter}`; use `CheckedMonotonicCounter` or checked arithmetic that fails closed at `u64::MAX`"
                );
                findings.push(SecurityAuditFinding {
                    audit,
                    kind: "forbidden_monotonic_counter_add",
                    line: line_of(last.ident.span()),
                    item_name: counter,
                    detail,
                });
            }
        }
        _ => {}
    }
    WalkAction::Continue
}

fn scan_block(
    block: &Block,
    skip_cfg_test: bool,
    audit: &'static str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if skip_cfg_test {
        let _ = walk_block_prod_prunable(block, false, |ev, _| check_event(ev, audit, findings));
    } else {
        let _ = walk_block_prunable(block, false, |ev, _| check_event(ev, audit, findings));
    }
}

fn scan_expr(
    expr: &Expr,
    skip_cfg_test: bool,
    audit: &'static str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if skip_cfg_test {
        let _ = walk_expr_prod_prunable(expr, false, |ev, _| check_event(ev, audit, findings));
    } else {
        let _ = walk_expr_prunable(expr, false, |ev, _| check_event(ev, audit, findings));
    }
}

fn scan_item(
    item: &Item,
    skip_cfg_test: bool,
    audit: &'static str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
        return;
    }
    match item {
        Item::Fn(f) => scan_block(&f.block, skip_cfg_test, audit, findings),
        Item::Impl(imp) => {
            for member in &imp.items {
                if let ImplItem::Fn(f) = member
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs))
                {
                    scan_block(&f.block, skip_cfg_test, audit, findings);
                }
            }
        }
        Item::Trait(tr) => {
            for member in &tr.items {
                if let TraitItem::Fn(f) = member
                    && let Some(blk) = &f.default
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs))
                {
                    scan_block(blk, skip_cfg_test, audit, findings);
                }
            }
        }
        Item::Mod(m) => {
            if let Some((_, items)) = &m.content {
                for sub in items {
                    scan_item(sub, skip_cfg_test, audit, findings);
                }
            }
        }
        Item::Const(c) => scan_expr(&c.expr, skip_cfg_test, audit, findings),
        Item::Static(s) => scan_expr(&s.expr, skip_cfg_test, audit, findings),
        _ => {}
    }
}

pub(super) fn collect_monotonic_counter_findings(
    file: &syn::File,
    skip_cfg_test: bool,
    audit: &'static str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for item in &file.items {
        scan_item(item, skip_cfg_test, audit, findings);
    }
}

/// Audits production code for `saturating_add` / `wrapping_add` on monotonic
/// protocol and persistence counters (`wal_seq`, `next_lease_token`, `ack_seq`,
/// `next_seq`, `current_term`).
#[must_use]
pub fn audit_monotonic_counter_arithmetic(
    ctx: &crate::AuditContext<'_>,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    collect_monotonic_counter_findings(
        ctx.parsed.file(),
        ctx.skip_cfg_test(),
        "monotonic_counter_arithmetic",
        &mut findings,
    );
    findings
}
