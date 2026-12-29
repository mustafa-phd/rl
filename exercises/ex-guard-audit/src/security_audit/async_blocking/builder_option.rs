//! مدقّق بناة آلات الحالة العامة `*Builder<...>` مع `Option<...>` و`.unwrap_or_default()`.

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::shared::{
    last_type_ident, type_is_option_with_aliases as type_is_option, with_raw_ident,
};
use syn::{Block, Fields, GenericParam, ImplItem, Item, ItemImpl, Stmt};

use crate::security_audit::{SecurityAuditFinding, visit_impls_with_cfg};

fn find_unwrap_or_default_line_in_block(block: &Block) -> Option<usize> {
    let mut found = None;
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::ExprMethodCall(mc) if mc.method == "unwrap_or_default" && mc.args.is_empty() => {
            found = Some(mc.method.span().start().line);
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    });
    found
}

/// يرصد بناة آلات الحالة العامة `*Builder<...>` التي تخزّن حقولًا في `Option<...>`
/// وتستدعي `.unwrap_or_default()` داخل `fn build`.
#[must_use]
pub fn audit_typestate_builder_option(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_typestate_builder_option_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_typestate_builder_option`].
#[must_use]
pub fn audit_typestate_builder_option_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut option_builders: HashMap<String, usize> = HashMap::new();
    let opts = ex_ast_core::ast::ItemWalkOptions::default()
        .with_fn_blocks(true)
        .with_skip_cfg_test(skip_cfg_test);
    ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Struct(st) = item {
            with_raw_ident(&st.ident, |name| {
                let has_type_param = st
                    .generics
                    .params
                    .iter()
                    .any(|p| matches!(p, GenericParam::Type(_)));
                if name.ends_with("Builder")
                    && has_type_param
                    && let Fields::Named(named) = &st.fields
                    && named
                        .named
                        .iter()
                        .any(|f| type_is_option(&f.ty, ctx.aliases))
                {
                    option_builders.insert(name.to_owned(), st.ident.span().start().line);
                }
            });
        }
    });
    if option_builders.is_empty() {
        return Vec::new();
    }

    let mut reported: HashSet<&str> = HashSet::new();
    let mut findings = Vec::new();

    visit_impls_with_cfg(parsed, skip_cfg_test, &mut |imp: &ItemImpl, _ctx| {
        let Some(builder_name) = last_type_ident(&imp.self_ty).map(ToString::to_string) else {
            return;
        };
        let Some((builder_key, &struct_line)) = option_builders.get_key_value(&builder_name) else {
            return;
        };
        if reported.contains(builder_key.as_str()) {
            return;
        }
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii
                && m.sig.ident == "build"
                && let Some(uod_line) = find_unwrap_or_default_line_in_block(&m.block)
            {
                reported.insert(builder_key.as_str());
                let detail = format!(
                    "typestate-builder-option lint: generic typestate builder `{builder_name}` (defined at line {struct_line}) stores fields in `Option<...>` and calls `.unwrap_or_default()` inside `fn build`; carry field values directly in sealed `Set<T>(T)` state types instead of `Option<T>` + `unwrap_or_default()`"
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "typestate_builder_option",
                    line: uod_line,
                    item_name: builder_name,
                    detail,
                });
                break;
            }
        }
    });

    findings
}
