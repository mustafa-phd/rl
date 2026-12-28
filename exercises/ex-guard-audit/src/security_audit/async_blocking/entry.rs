//! نقطة الدخول وتمرير العناصر لمدقّق `blocking_in_async`.

use ex_ast_core::ast::ParsedSource;
use syn::{Block, ImplItem, Item};

use super::scanner::scan_block_stmts_blocking;
use super::{
    AsyncBlockingScope, BlockingSignals, attrs_have_cfg_test, block_has_local_use,
    item_has_cfg_test, scope_for_block, scope_for_items,
};
use crate::security_audit::SecurityAuditFinding;

pub(super) fn emit_blocking_findings(
    name: &str,
    line: usize,
    sig: &BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for (hit, label) in [
        (sig.std_fs, "std::fs::*"),
        (sig.std_thread_sleep, "std::thread::sleep"),
        (sig.std_net_tcp, "std::net::Tcp*"),
    ] {
        if hit {
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "blocking_in_async",
                line,
                item_name: name.to_owned(),
                detail: format!(
                    "security-drift lint: positive `async fn {name}` calls blocking `{label}` directly on the async runtime; use async Tokio I/O (`tokio::fs` / `tokio::time::sleep` / `tokio::net`) or offload via `tokio::task::spawn_blocking`"
                ),
            });
        }
    }
}

pub(super) fn audit_fn_body_blocking(
    sig: &syn::Signature,
    block: &Block,
    enclosing_scope: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let fn_scope = if block_has_local_use(block) {
        local_scope = scope_for_block(block, enclosing_scope);
        &local_scope
    } else {
        enclosing_scope
    };
    let name = sig.ident.to_string();
    let is_async = sig.asyncness.is_some();
    let mut signals = BlockingSignals::default();
    scan_block_stmts_blocking(
        block,
        is_async,
        &name,
        fn_scope,
        skip_cfg_test,
        &mut signals,
        findings,
    );
    if is_async {
        emit_blocking_findings(&name, sig.ident.span().start().line, &signals, findings);
    }
}

pub(super) fn audit_items_blocking_in_async(
    items: &[Item],
    skip_cfg_test: bool,
    enclosing_scope: &AsyncBlockingScope<'_>,
    inherit_enclosing: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let scope = if inherit_enclosing
        || !items.iter().any(|it| {
            !(skip_cfg_test && item_has_cfg_test(it)) && matches!(it, Item::Use(_) | Item::Fn(_))
        }) {
        enclosing_scope
    } else {
        local_scope = scope_for_items(items, skip_cfg_test, enclosing_scope);
        &local_scope
    };

    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Fn(f) => {
                audit_fn_body_blocking(&f.sig, &f.block, scope, skip_cfg_test, findings);
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        audit_fn_body_blocking(&m.sig, &m.block, scope, skip_cfg_test, findings);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        audit_fn_body_blocking(&m.sig, blk, scope, skip_cfg_test, findings);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    audit_items_blocking_in_async(inner, skip_cfg_test, scope, false, findings);
                }
            }
            _ => {}
        }
    }
}

/// يرصد استدعاءات `std::fs::*` و`std::thread::sleep` و`std::net::Tcp*` المحجوبة داخل `async fn` وكتل `async`.
#[must_use]
pub fn audit_blocking_in_async(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let root_scope = AsyncBlockingScope::default();
    audit_items_blocking_in_async(
        &parsed.file().items,
        skip_cfg_test,
        &root_scope,
        false,
        &mut findings,
    );
    findings
}
