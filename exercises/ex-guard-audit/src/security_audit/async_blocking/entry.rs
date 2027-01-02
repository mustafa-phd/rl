//! نقطة الدخول وتمرير العناصر لمدقّق `blocking_in_async`.

use syn::{Block, ImplItem, Item};

use super::scanner::scan_block_stmts_blocking;
use super::{
    AsyncBlockingScope, BlockingSignals, attrs_have_cfg_test, block_has_local_use,
    item_has_cfg_test, populate_scope_for_block, populate_scope_for_items,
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
                audit: "blocking_in_async",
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
    scope: &mut AsyncBlockingScope,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    ex_ast_core::shared::with_raw_ident(&sig.ident, |name| {
        let is_async = sig.asyncness.is_some();
        let mut signals = BlockingSignals::default();
        if block_has_local_use(block) {
            scope.in_scope(|local| {
                populate_scope_for_block(block, local);
                scan_block_stmts_blocking(
                    block,
                    is_async,
                    name,
                    local,
                    skip_cfg_test,
                    &mut signals,
                    findings,
                );
            });
        } else {
            scan_block_stmts_blocking(
                block,
                is_async,
                name,
                scope,
                skip_cfg_test,
                &mut signals,
                findings,
            );
        }
        if is_async {
            emit_blocking_findings(name, sig.ident.span().start().line, &signals, findings);
        }
    });
}

pub(super) fn audit_items_blocking_in_async(
    items: &[Item],
    skip_cfg_test: bool,
    scope: &mut AsyncBlockingScope,
    inherit_enclosing: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let needs_scope = !inherit_enclosing
        && items.iter().any(|it| {
            !(skip_cfg_test && item_has_cfg_test(it)) && matches!(it, Item::Use(_) | Item::Fn(_))
        });
    let mut run_items = |active: &mut AsyncBlockingScope| {
        for item in items {
            if skip_cfg_test && item_has_cfg_test(item) {
                continue;
            }
            match item {
                Item::Fn(f) => {
                    audit_fn_body_blocking(&f.sig, &f.block, active, skip_cfg_test, findings);
                }
                Item::Impl(imp) => {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                                continue;
                            }
                            audit_fn_body_blocking(
                                &m.sig,
                                &m.block,
                                active,
                                skip_cfg_test,
                                findings,
                            );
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
                            audit_fn_body_blocking(&m.sig, blk, active, skip_cfg_test, findings);
                        }
                    }
                }
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        audit_items_blocking_in_async(
                            inner,
                            skip_cfg_test,
                            active,
                            false,
                            findings,
                        );
                    }
                }
                _ => {}
            }
        }
    };
    if needs_scope {
        scope.in_scope(|local| {
            populate_scope_for_items(items, skip_cfg_test, local);
            run_items(local);
        });
    } else {
        run_items(scope);
    }
}

/// يرصد استدعاءات `std::fs::*` و`std::thread::sleep` و`std::net::Tcp*` المحجوبة داخل `async fn` وكتل `async`.
#[must_use]
pub fn audit_blocking_in_async(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    let mut root_scope = AsyncBlockingScope::default();
    audit_items_blocking_in_async(
        &parsed.file().items,
        skip_cfg_test,
        &mut root_scope,
        false,
        &mut findings,
    );
    findings
}

/// قاعدة تمرير سياقيّة موحّدة لرصد الاستدعاءات الحاجزة داخل `async fn`.
#[cfg(feature = "cli")]
pub const BLOCKING_IN_ASYNC_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_blocking_in_async,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
