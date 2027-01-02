//! نقطة الدخول لفحص `contains_key` قبل `insert` في `map_entry_lookup`.

use std::collections::HashMap;

use ex_ast_core::ast::{attrs_is_false_in_prod, attrs_is_test_only};
use ex_ast_core::shared::{LocalTypeResolver, attrs_have_test_fn_attr};
use syn::{Block, ImplItem, Item, TraitItem};

use super::FnProbeState;
use crate::security_audit::SecurityAuditFinding;

fn is_skipped_fn_attrs(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    attrs_is_false_in_prod(attrs)
        || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
}

pub(super) fn check_impl_fns(
    imp: &syn::ItemImpl,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'static>,
    skip_cfg_test: bool,
    out: &mut Vec<SecurityAuditFinding>,
) {
    for ii in &imp.items {
        if let ImplItem::Fn(m) = ii {
            check_fn_body(&m.attrs, &m.block, aliases, resolver, skip_cfg_test, out);
        }
    }
}

pub(super) fn check_fn_body(
    attrs: &[syn::Attribute],
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'static>,
    skip_cfg_test: bool,
    out: &mut Vec<SecurityAuditFinding>,
) {
    if is_skipped_fn_attrs(attrs, skip_cfg_test) {
        return;
    }
    let mut state = FnProbeState {
        aliases,
        resolver,
        skip_cfg_test,
        local_map_aliases: Vec::new(),
        visiting: std::collections::HashSet::new(),
        key_to_id: HashMap::new(),
        seen_contains_key: HashMap::new(),
        undo_log: Vec::new(),
        recording_depth: 0,
        findings: out,
    };
    state.visit_block(block);
}

fn check_contains_key_before_insert_item(
    item: &Item,
    item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    ctx: &crate::AuditContext<'_>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let skip_cfg_test = ctx.skip_cfg_test();
    let resolver = ctx.parsed.local_type_resolver();
    match item {
        Item::Fn(f) => check_fn_body(
            &f.attrs,
            &f.block,
            item_ctx.aliases,
            resolver,
            skip_cfg_test,
            out,
        ),
        Item::Impl(imp) => check_impl_fns(imp, item_ctx.aliases, resolver, skip_cfg_test, out),
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    check_fn_body(
                        &m.attrs,
                        block,
                        item_ctx.aliases,
                        resolver,
                        skip_cfg_test,
                        out,
                    );
                }
            }
        }
        _ => {}
    }
}

/// قاعدة [`crate::AstPassRule`] لرصد `contains_key` قبل `insert`.
pub const CONTAINS_KEY_BEFORE_INSERT_RULE: crate::ExpandedItemPassRule =
    crate::ExpandedItemPassRule {
        on_item: check_contains_key_before_insert_item,
        skip_fn_blocks: true,
        crate_context: crate::AstPassCrateContext::None,
    };

/// Audits production functions for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`.
#[must_use]
pub fn audit_contains_key_before_insert(
    ctx: &crate::AuditContext<'_>,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ex_ast_core::ast::ItemWalkOptions::default()
        .with_skip_cfg_test(ctx.skip_cfg_test())
        .with_fn_blocks(false);
    ex_ast_core::ast::walk_expanded_items(ctx.parsed, opts, &mut |item, item_ctx| {
        check_contains_key_before_insert_item(item, item_ctx, ctx, &mut findings);
    });
    findings
}
