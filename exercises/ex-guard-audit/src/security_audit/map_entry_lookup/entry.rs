//! نقطة الدخول لفحص `contains_key` قبل `insert` في `map_entry_lookup`.

use std::collections::HashMap;

use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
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
        key_to_id: HashMap::new(),
        seen_contains_key: HashMap::new(),
        undo_log: Vec::new(),
        recording_depth: 0,
        findings: out,
    };
    state.visit_block(block);
}

/// Audits production functions for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`.
#[must_use]
pub fn audit_contains_key_before_insert(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_contains_key_before_insert_with_cfg(parsed, true)
}

/// `skip_cfg_test`-aware variant of [`audit_contains_key_before_insert`].
#[must_use]
pub fn audit_contains_key_before_insert_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut out = Vec::new();
    let resolver = parsed.local_type_resolver();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
        Item::Fn(f) => check_fn_body(
            &f.attrs,
            &f.block,
            ctx.aliases,
            resolver,
            skip_cfg_test,
            &mut out,
        ),
        Item::Impl(imp) => check_impl_fns(imp, ctx.aliases, resolver, skip_cfg_test, &mut out),
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    check_fn_body(
                        &m.attrs,
                        block,
                        ctx.aliases,
                        resolver,
                        skip_cfg_test,
                        &mut out,
                    );
                }
            }
        }
        _ => {}
    });
    out
}
