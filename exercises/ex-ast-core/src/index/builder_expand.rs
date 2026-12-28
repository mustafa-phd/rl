//! توسيع العناصر المملوكة والكتل والماكروهات والملفات الخارجية أثناء بناء [`ExpandedFileIndex`].

use std::fs;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use syn::{Block, ImplItem, Item, Stmt, TraitItem};

use super::builder::{IndexBuilder, MAX_TOTAL_EXPANDED_FILES};
use super::{BlockOwner, ItemRef, ScopeMeta};
use crate::ast::cfg::attrs_is_test_only;
use crate::ast::item_walker::MAX_FILE_EXPANSION_DEPTH;
use crate::ast::item_walker_helpers::{
    collect_items_from_macro_token, extract_path_attr, is_include_macro_path, item_is_cfg_test,
    resolve_contained_external_file,
};
use crate::ast::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroWalkOptions, is_non_executing_builtin_macro,
    parse_macro_rules_arms_from_stream, walk_macro_tokens_from_depth, walk_macro_tokens_owned,
};
use crate::shared::strip_raw_ident;

impl IndexBuilder {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn descend_into_owned_item(
        &mut self,
        owned_idx: usize,
        entry_idx: usize,
        scope: ScopeMeta,
        file_idx: Option<usize>,
        alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        enum OwnedAction {
            None,
            ModInline(String, ScopeMeta, Vec<Item>),
            ModExternal(String, ScopeMeta),
            Macro(syn::Macro),
            Blocks(Vec<(BlockOwner, Block)>),
        }

        let action = match &self.owned_items[owned_idx] {
            Item::Mod(m) => {
                let (clean_name, child_scope) =
                    make_mod_child_scope(&mut self.next_scope_id, m, scope);
                if let Some((_, inner)) = &m.content {
                    OwnedAction::ModInline(clean_name, child_scope, inner.clone())
                } else if let Some(rel_path) = extract_path_attr(&m.attrs) {
                    OwnedAction::ModExternal(rel_path, child_scope)
                } else {
                    OwnedAction::None
                }
            }
            Item::Macro(im) => OwnedAction::Macro(im.mac.clone()),
            Item::Fn(f) if block_has_items_or_macros(&f.block) => {
                OwnedAction::Blocks(vec![(BlockOwner::Fn, (*f.block).clone())])
            }
            Item::Impl(imp) => {
                let mut blocks = Vec::new();
                for (ii_idx, ii) in imp.items.iter().enumerate() {
                    if let ImplItem::Fn(m) = ii
                        && !(self.skip_cfg_test && attrs_is_test_only(&m.attrs))
                        && block_has_items_or_macros(&m.block)
                    {
                        blocks.push((BlockOwner::ImplFn(ii_idx), m.block.clone()));
                    }
                }
                if blocks.is_empty() {
                    OwnedAction::None
                } else {
                    OwnedAction::Blocks(blocks)
                }
            }
            Item::Trait(tr) => {
                let mut blocks = Vec::new();
                for (ti_idx, ti) in tr.items.iter().enumerate() {
                    if let TraitItem::Fn(m) = ti
                        && !(self.skip_cfg_test && attrs_is_test_only(&m.attrs))
                        && let Some(blk) = &m.default
                        && block_has_items_or_macros(blk)
                    {
                        blocks.push((BlockOwner::TraitFn(ti_idx), blk.clone()));
                    }
                }
                if blocks.is_empty() {
                    OwnedAction::None
                } else {
                    OwnedAction::Blocks(blocks)
                }
            }
            _ => OwnedAction::None,
        };

        match action {
            OwnedAction::None => {}
            OwnedAction::ModInline(clean_name, child_scope, inner) => {
                self.mod_dir_stack.push(clean_name);
                self.walk_owned_items(
                    inner,
                    child_scope,
                    file_idx,
                    alias_idx,
                    macro_depth,
                    file_depth,
                );
                self.mod_dir_stack.pop();
            }
            OwnedAction::ModExternal(rel_path, child_scope) => {
                self.expand_external_file(
                    &rel_path,
                    true,
                    child_scope,
                    file_idx,
                    alias_idx,
                    macro_depth,
                    file_depth,
                );
            }
            OwnedAction::Macro(mac) => {
                self.expand_macro_invocation(
                    &mac,
                    scope,
                    file_idx,
                    alias_idx,
                    macro_depth,
                    file_depth,
                );
            }
            OwnedAction::Blocks(blocks) => {
                for (owner, block) in blocks {
                    self.walk_block_items(
                        &block,
                        entry_idx,
                        owner,
                        scope,
                        file_idx,
                        alias_idx,
                        macro_depth,
                        file_depth,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn walk_block_items(
        &mut self,
        block: &Block,
        parent_entry: usize,
        owner: BlockOwner,
        enclosing: ScopeMeta,
        file_idx: Option<usize>,
        parent_alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        if !block_has_items_or_macros(block) {
            return;
        }
        let alias_idx = self.extend_aliases(
            parent_alias_idx,
            block.stmts.iter().filter_map(|s| match s {
                Stmt::Item(item) => Some(item),
                _ => None,
            }),
        );
        let block_scope = ScopeMeta {
            scope_id: self.alloc_scope_id(),
            parent_scope_id: Some(enclosing.scope_id),
            in_non_sealed_mod: enclosing.in_non_sealed_mod,
            in_sealed_mod: enclosing.in_sealed_mod,
            sealed_mod_kind: None,
            in_fn_block: true,
        };
        let mod_path_idx = self.intern_mod_path();
        for (stmt_idx, stmt) in block.stmts.iter().enumerate() {
            match stmt {
                Stmt::Item(item) => {
                    if self.skip_cfg_test && item_is_cfg_test(item) {
                        continue;
                    }
                    let entry_idx = self.push_entry(
                        ItemRef::InBlockStmt {
                            parent_entry,
                            owner,
                            stmt_idx,
                        },
                        block_scope,
                        file_idx,
                        mod_path_idx,
                        alias_idx,
                    );
                    self.descend_into_item(
                        item,
                        entry_idx,
                        block_scope,
                        file_idx,
                        alias_idx,
                        macro_depth,
                        file_depth,
                    );
                }
                Stmt::Macro(sm) => {
                    if self.skip_cfg_test && attrs_is_test_only(&sm.attrs) {
                        continue;
                    }
                    self.expand_macro_invocation(
                        &sm.mac,
                        block_scope,
                        file_idx,
                        alias_idx,
                        macro_depth,
                        file_depth,
                    );
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn expand_macro_invocation(
        &mut self,
        mac: &syn::Macro,
        scope: ScopeMeta,
        file_idx: Option<usize>,
        alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        if is_include_macro_path(&mac.path, self.alias_tables[alias_idx].renames()) {
            if let Ok(lit) = mac.parse_body::<syn::LitStr>() {
                self.expand_external_file(
                    &lit.value(),
                    false,
                    scope,
                    file_idx,
                    alias_idx,
                    macro_depth,
                    file_depth,
                );
            }
            return;
        }
        if mac.tokens.is_empty()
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
                let mut extracted = Vec::new();
                let _ = walk_macro_tokens_owned(
                    arm.transcriber,
                    MacroWalkOptions::FULL,
                    macro_depth + 1,
                    &mut |tok| {
                        collect_items_from_macro_token(tok, &mut extracted);
                        ControlFlow::Continue(())
                    },
                );
                if !extracted.is_empty() {
                    self.walk_owned_items(
                        extracted,
                        scope,
                        file_idx,
                        alias_idx,
                        macro_depth + 1,
                        file_depth,
                    );
                }
            }
            return;
        }
        let mut extracted = Vec::new();
        let _ = walk_macro_tokens_from_depth(
            mac,
            MacroWalkOptions::FULL,
            macro_depth + 1,
            &mut |tok| {
                collect_items_from_macro_token(tok, &mut extracted);
                ControlFlow::Continue(())
            },
        );
        if !extracted.is_empty() {
            self.walk_owned_items(
                extracted,
                scope,
                file_idx,
                alias_idx,
                macro_depth + 1,
                file_depth,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn expand_external_file(
        &mut self,
        rel_path: &str,
        is_path_mod: bool,
        scope: ScopeMeta,
        cur_file_idx: Option<usize>,
        alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        if file_depth >= MAX_FILE_EXPANSION_DEPTH
            || self.expanded_file_count >= MAX_TOTAL_EXPANDED_FILES
        {
            return;
        }
        let (Some(cf_idx), Some(crate_root)) = (cur_file_idx, self.crate_root.as_deref()) else {
            return;
        };
        let Some(canonical_target) = resolve_contained_external_file(
            rel_path,
            is_path_mod,
            &self.files[cf_idx],
            crate_root,
            &self.mod_dir_stack,
        ) else {
            return;
        };
        let canonical_rc: Rc<Path> = Rc::from(canonical_target.as_path());
        if !self.active_files.insert(Rc::clone(&canonical_rc)) {
            return;
        }
        self.expanded_file_count += 1;
        if let Ok(raw_src) = fs::read_to_string(&canonical_target)
            && let Ok(parsed_file) = syn::parse_file(&raw_src)
        {
            let target_file_idx = self.files.len();
            self.files.push(canonical_target);
            let saved_stack = if is_path_mod {
                std::mem::take(&mut self.mod_dir_stack)
            } else {
                Vec::new()
            };
            self.walk_owned_items(
                parsed_file.items,
                scope,
                Some(target_file_idx),
                alias_idx,
                macro_depth,
                file_depth + 1,
            );
            if is_path_mod {
                self.mod_dir_stack = saved_stack;
            }
        }
        self.active_files.remove(&canonical_rc);
    }
}

pub(super) fn make_mod_child_scope(
    next_scope_id: &mut usize,
    m: &syn::ItemMod,
    scope: ScopeMeta,
) -> (String, ScopeMeta) {
    let clean_name = strip_raw_ident(&m.ident);
    let is_non_public = !matches!(m.vis, syn::Visibility::Public(_));
    let sealed_kind = if is_non_public {
        match clean_name.as_str() {
            "sealed" => Some("sealed"),
            "private" => Some("private"),
            _ => None,
        }
    } else {
        None
    };
    let is_sealed = sealed_kind.is_some();
    let id = *next_scope_id;
    *next_scope_id += 1;
    let child_scope = ScopeMeta {
        scope_id: id,
        parent_scope_id: Some(scope.scope_id),
        in_non_sealed_mod: scope.in_non_sealed_mod || !is_sealed,
        in_sealed_mod: scope.in_sealed_mod || is_sealed,
        sealed_mod_kind: sealed_kind,
        in_fn_block: scope.in_fn_block,
    };
    (clean_name, child_scope)
}

fn block_has_items_or_macros(block: &Block) -> bool {
    block
        .stmts
        .iter()
        .any(|s| matches!(s, Stmt::Item(_) | Stmt::Macro(_)))
}
