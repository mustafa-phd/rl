//! فحص إسقاط نتيجة `append_audit_log(...)` صمتًا عبر `let _ = ...` في مسارات الإنتاج.

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::shared::{attrs_have_test_fn_attr, attrs_is_skipped_in_prod, line_of};
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Pat, Stmt, TraitItem};

use crate::security_audit::SecurityAuditFinding;

fn pat_is_discard_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Type(pt) => pat_is_discard_wildcard(&pt.pat),
        Pat::Paren(pp) => pat_is_discard_wildcard(&pp.pat),
        Pat::Tuple(pt) => !pt.elems.is_empty() && pt.elems.iter().all(pat_is_discard_wildcard),
        _ => false,
    }
}

fn expr_calls_append_audit_log(expr: &Expr) -> bool {
    let mut found = false;
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        if found {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Expr(Expr::MethodCall(mc)) if mc.method == "append_audit_log" => {
                found = true;
                WalkAction::SkipChildren
            }
            AstEvent::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = ec.func.as_ref()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "append_audit_log")
                {
                    found = true;
                    return WalkAction::SkipChildren;
                }
                WalkAction::Continue
            }
            _ => WalkAction::Continue,
        }
    });
    found
}

fn scan_block_discarded_audit_log(
    block: &Block,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let _ = walk_block_prunable(block, skip_cfg_test, |ev, _| {
        if let AstEvent::Stmt(Stmt::Local(loc)) = ev
            && pat_is_discard_wildcard(&loc.pat)
            && let Some(init) = &loc.init
            && expr_calls_append_audit_log(&init.expr)
        {
            findings.push(SecurityAuditFinding {
                audit: "discarded_audit_log",
                kind: "discarded_audit_log",
                line: line_of(loc.let_token.span()),
                item_name: "append_audit_log".to_owned(),
                detail: "audit-log-discard lint: silently discarding `append_audit_log(...)` result with `let _ = ...` swallows audit write failures; propagate or handle the error explicitly".to_owned(),
            });
        }
        WalkAction::Continue
    });
}

fn walk_items_discarded_audit_log(
    items: &[Item],
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for item in items {
        if skip_cfg_test && attrs_is_skipped_in_prod(ex_ast_core::shared::item_attrs(item)) {
            continue;
        }
        match item {
            Item::Fn(func) => {
                if !(skip_cfg_test && attrs_have_test_fn_attr(&func.attrs)) {
                    scan_block_discarded_audit_log(&func.block, skip_cfg_test, findings);
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !(skip_cfg_test
                            && (attrs_is_skipped_in_prod(&m.attrs)
                                || attrs_have_test_fn_attr(&m.attrs)))
                    {
                        scan_block_discarded_audit_log(&m.block, skip_cfg_test, findings);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                        && !(skip_cfg_test
                            && (attrs_is_skipped_in_prod(&m.attrs)
                                || attrs_have_test_fn_attr(&m.attrs)))
                    {
                        scan_block_discarded_audit_log(blk, skip_cfg_test, findings);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    walk_items_discarded_audit_log(sub, skip_cfg_test, findings);
                }
            }
            _ => {}
        }
    }
}

/// يرصد `let _ = ...append_audit_log(...)` في شيفرة الإنتاج.
#[must_use]
pub fn audit_discarded_audit_log(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    walk_items_discarded_audit_log(&parsed.file().items, skip_cfg_test, &mut findings);
    findings
}
