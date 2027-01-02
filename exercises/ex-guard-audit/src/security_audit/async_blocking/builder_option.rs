//! مدقّق بناة آلات الحالة العامة `*Builder<...>` مع `Option<...>` و`.unwrap_or_default()`.

use std::collections::HashMap;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::shared::{
    last_type_ident, type_is_option_with_aliases as type_is_option, with_raw_ident,
};
use syn::{Block, Fields, GenericParam, ImplItem, Item, Stmt};

use crate::security_audit::SecurityAuditFinding;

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

#[derive(Default)]
struct TypestateBuilderOptionSession {
    option_builders: HashMap<String, usize>,
    build_uod_lines: HashMap<String, usize>,
}

impl<'ast> crate::AstPassSession<'ast> for TypestateBuilderOptionSession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        _ctx: &crate::AuditContext<'ast>,
        _out: &mut Vec<SecurityAuditFinding>,
    ) {
        match item {
            Item::Struct(st) => {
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
                            .any(|f| type_is_option(&f.ty, item_ctx.aliases))
                    {
                        self.option_builders
                            .insert(name.to_owned(), st.ident.span().start().line);
                    }
                });
            }
            Item::Impl(imp) => {
                let Some(builder_name) = last_type_ident(&imp.self_ty).map(ToString::to_string)
                else {
                    return;
                };
                if self.build_uod_lines.contains_key(&builder_name) {
                    return;
                }
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && m.sig.ident == "build"
                        && let Some(uod_line) = find_unwrap_or_default_line_in_block(&m.block)
                    {
                        self.build_uod_lines.insert(builder_name, uod_line);
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    fn on_finish(
        &mut self,
        _ctx: &crate::AuditContext<'ast>,
        findings: &mut Vec<SecurityAuditFinding>,
    ) {
        for (builder_name, &struct_line) in &self.option_builders {
            if let Some(&uod_line) = self.build_uod_lines.get(builder_name) {
                let detail = format!(
                    "typestate-builder-option lint: generic typestate builder `{builder_name}` (defined at line {struct_line}) stores fields in `Option<...>` and calls `.unwrap_or_default()` inside `fn build`; carry field values directly in sealed `Set<T>(T)` state types instead of `Option<T>` + `unwrap_or_default()`"
                );
                findings.push(SecurityAuditFinding {
                    audit: "typestate_builder_option",
                    kind: "typestate_builder_option",
                    line: uod_line,
                    item_name: builder_name.to_owned(),
                    detail,
                });
            }
        }
    }
}

/// قاعدة [`crate::AstPassRule`] لبناة آلات الحالة العامة `*Builder<...>`.
pub struct TypestateBuilderOptionRule;

impl crate::AstPassRule for TypestateBuilderOptionRule {
    fn pass_kind(&self) -> crate::AstPassKind {
        crate::AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        _ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn crate::AstPassSession<'ast> + 'ast> {
        Box::new(TypestateBuilderOptionSession::default())
    }
}

/// يرصد بناة آلات الحالة العامة `*Builder<...>` التي تخزّن حقولًا في `Option<...>`
/// وتستدعي `.unwrap_or_default()` داخل `fn build`.
#[must_use]
pub fn audit_typestate_builder_option(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&TypestateBuilderOptionRule])
}
