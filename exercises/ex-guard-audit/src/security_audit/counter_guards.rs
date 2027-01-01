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
    unwrap_expr,
};
use syn::{Block, Expr, ImplItem, Item, Member, TraitItem};

use crate::security_audit::{FindingSink, SecurityAuditFinding};
use crate::{AstPassKind, AstPassRule, AstPassSession, AuditContext};

const AUDIT: &str = "monotonic_counter_arithmetic";

const MONOTONIC_COUNTER_FIELDS: &[&str] = &[
    "wal_seq",
    "next_lease_token",
    "ack_seq",
    "next_seq",
    "current_term",
];

const FORBIDDEN_ADD_METHODS: &[&str] = &["saturating_add", "wrapping_add"];

fn counter_field_name(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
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

fn check_event(ev: &AstEvent<'_>, sink: &mut FindingSink<'_>) -> WalkAction {
    match *ev {
        AstEvent::Expr(Expr::MethodCall(mc)) => {
            if ident_in_raw(&mc.method, FORBIDDEN_ADD_METHODS)
                && let Some(counter) = counter_field_name(&mc.receiver)
            {
                let method = ident_to_owned_stripped(&mc.method);
                let detail = format!(
                    "forbidden `{method}` on monotonic counter `{counter}`; use `CheckedMonotonicCounter` or checked arithmetic that fails closed at `u64::MAX`"
                );
                sink.push(
                    "forbidden_monotonic_counter_add",
                    line_of(mc.method.span()),
                    counter,
                    detail,
                );
            }
        }
        AstEvent::Expr(Expr::Call(ec)) => {
            if let Expr::Path(ep) = unwrap_expr(&ec.func)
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
                sink.push(
                    "forbidden_monotonic_counter_add",
                    line_of(last.ident.span()),
                    counter,
                    detail,
                );
            }
        }
        _ => {}
    }
    WalkAction::Continue
}

fn scan_block(block: &Block, skip_cfg_test: bool, sink: &mut FindingSink<'_>) {
    if skip_cfg_test {
        let _ = walk_block_prod_prunable(block, false, |ev, _| check_event(&ev, sink));
    } else {
        let _ = walk_block_prunable(block, false, |ev, _| check_event(&ev, sink));
    }
}

fn scan_expr(expr: &Expr, skip_cfg_test: bool, sink: &mut FindingSink<'_>) {
    if skip_cfg_test {
        let _ = walk_expr_prod_prunable(expr, false, |ev, _| check_event(&ev, sink));
    } else {
        let _ = walk_expr_prunable(expr, false, |ev, _| check_event(&ev, sink));
    }
}

fn scan_item_non_recursive(item: &Item, skip_cfg_test: bool, sink: &mut FindingSink<'_>) {
    if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
        return;
    }
    match item {
        Item::Fn(f) => scan_block(&f.block, skip_cfg_test, sink),
        Item::Impl(imp) => {
            for member in &imp.items {
                if let ImplItem::Fn(f) = member
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs))
                {
                    scan_block(&f.block, skip_cfg_test, sink);
                }
            }
        }
        Item::Trait(tr) => {
            for member in &tr.items {
                if let TraitItem::Fn(f) = member
                    && let Some(blk) = &f.default
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs))
                {
                    scan_block(blk, skip_cfg_test, sink);
                }
            }
        }
        Item::Const(c) => scan_expr(&c.expr, skip_cfg_test, sink),
        Item::Static(s) => scan_expr(&s.expr, skip_cfg_test, sink),
        _ => {}
    }
}

fn scan_item(item: &Item, skip_cfg_test: bool, sink: &mut FindingSink<'_>) {
    if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
        return;
    }
    if let Item::Mod(m) = item {
        if let Some((_, items)) = &m.content {
            for sub in items {
                scan_item(sub, skip_cfg_test, sink);
            }
        }
        return;
    }
    scan_item_non_recursive(item, skip_cfg_test, sink);
}

pub(super) fn collect_monotonic_counter_findings(
    file: &syn::File,
    skip_cfg_test: bool,
    audit: &'static str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut sink = FindingSink::new(audit, findings);
    for item in &file.items {
        scan_item(item, skip_cfg_test, &mut sink);
    }
}

struct MonotonicCounterSession;

impl<'ast> AstPassSession<'ast> for MonotonicCounterSession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &AuditContext<'ast>,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        let mut sink = FindingSink::new(AUDIT, out);
        scan_item_non_recursive(item, ctx.skip_cfg_test(), &mut sink);
    }
}

/// قاعدة [`AstPassRule`] أحادية التمرير لرفض `saturating_add` و`wrapping_add` على العدادات الرتيبة.
pub struct MonotonicCounterRule;

impl AstPassRule for MonotonicCounterRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(MonotonicCounterSession)
    }
}

/// Audits production code for `saturating_add` / `wrapping_add` on monotonic
/// protocol and persistence counters (`wal_seq`, `next_lease_token`, `ack_seq`,
/// `next_seq`, `current_term`).
#[must_use]
pub fn audit_monotonic_counter_arithmetic(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&MonotonicCounterRule])
}
