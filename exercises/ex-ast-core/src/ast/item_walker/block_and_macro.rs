//! توسيع عناصر الكتل والماكروز داخل `ItemWalker` المستخرج من `ast/item_walker.rs`.

use std::ops::ControlFlow;
use std::path::Path;

use syn::{Block, Item, Stmt};

use super::{ItemWalkContext, ItemWalkerState, ScopeMeta};
use crate::ast::cfg::attrs_is_test_only;
use crate::ast::item_walker_helpers::{collect_items_from_macro_token, is_include_macro_path};
use crate::ast::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroWalkOptions, is_non_executing_builtin_macro,
    parse_macro_rules_arms_from_stream, walk_macro_tokens_from_depth, walk_macro_tokens_owned,
};

impl ItemWalkerState {
    pub(super) fn walk_block_items<F>(
        &mut self,
        block: &Block,
        enclosing: ScopeMeta,
        current_file: Option<&Path>,
        macro_depth: usize,
        file_depth: usize,
        visitor: &mut F,
    ) where
        F: FnMut(&Item, &ItemWalkContext<'_>),
    {
        let has_item_or_macro = block
            .stmts
            .iter()
            .any(|s| matches!(s, Stmt::Item(_) | Stmt::Macro(_)));
        if !has_item_or_macro {
            return;
        }

        // Pre-scan `use` items inside the block so scoped aliases apply to all block items.
        let undo_log = self.push_use_aliases(block.stmts.iter().filter_map(|stmt| match stmt {
            Stmt::Item(item) => Some(item),
            _ => None,
        }));

        let block_scope = ScopeMeta {
            scope_id: self.alloc_scope_id(),
            parent_scope_id: Some(enclosing.scope_id),
            in_non_sealed_mod: enclosing.in_non_sealed_mod,
            in_sealed_mod: enclosing.in_sealed_mod,
            sealed_mod_kind: None,
        };

        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(item) => {
                    self.walk_items_slice(
                        std::slice::from_ref(item),
                        block_scope,
                        current_file,
                        macro_depth,
                        file_depth,
                        visitor,
                    );
                }
                Stmt::Macro(sm) => {
                    if self.options.skip_cfg_test && attrs_is_test_only(&sm.attrs) {
                        continue;
                    }
                    self.expand_macro_invocation(
                        &sm.mac,
                        block_scope,
                        current_file,
                        macro_depth,
                        file_depth,
                        visitor,
                    );
                }
                _ => {}
            }
        }

        self.pop_use_aliases(undo_log);
    }

    pub(super) fn expand_macro_invocation<F>(
        &mut self,
        mac: &syn::Macro,
        scope: ScopeMeta,
        current_file: Option<&Path>,
        macro_depth: usize,
        file_depth: usize,
        visitor: &mut F,
    ) where
        F: FnMut(&Item, &ItemWalkContext<'_>),
    {
        if self.options.expand_includes_and_path_mods
            && is_include_macro_path(&mac.path, &self.aliases)
        {
            if let Ok(lit) = mac.parse_body::<syn::LitStr>() {
                self.expand_external_file(
                    &lit.value(),
                    false,
                    scope,
                    current_file,
                    macro_depth,
                    file_depth,
                    visitor,
                );
            }
            return;
        }

        if !self.options.expand_macros
            || mac.tokens.is_empty()
            || macro_depth >= MAX_MACRO_RECURSION_DEPTH
            || is_non_executing_builtin_macro(&mac.path)
        {
            return;
        }

        if mac.path.is_ident("macro_rules") {
            let Ok(arms) = mac.parse_body_with(parse_macro_rules_arms_from_stream) else {
                return;
            };
            for arm in arms {
                let mut extracted_items = Vec::new();
                let _ = walk_macro_tokens_owned(
                    arm.transcriber,
                    MacroWalkOptions::FULL,
                    macro_depth + 1,
                    &mut |tok| {
                        collect_items_from_macro_token(tok, &mut extracted_items);
                        ControlFlow::Continue(())
                    },
                );
                if !extracted_items.is_empty() {
                    self.walk_items_slice(
                        &extracted_items,
                        scope,
                        current_file,
                        macro_depth + 1,
                        file_depth,
                        visitor,
                    );
                }
            }
            return;
        }

        let mut extracted_items = Vec::new();
        let _ = walk_macro_tokens_from_depth(
            mac,
            MacroWalkOptions::FULL,
            macro_depth + 1,
            &mut |tok| {
                collect_items_from_macro_token(tok, &mut extracted_items);
                ControlFlow::Continue(())
            },
        );
        if !extracted_items.is_empty() {
            self.walk_items_slice(
                &extracted_items,
                scope,
                current_file,
                macro_depth + 1,
                file_depth,
                visitor,
            );
        }
    }
}
