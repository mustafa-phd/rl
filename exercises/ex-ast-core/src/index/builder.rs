//! بناء [`ExpandedFileIndex`] بتمريرة واحدة مع توسيع الماكروهات والملفات الخارجية.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use syn::{ImplItem, Item, TraitItem, UseTree};

use super::builder_expand::make_mod_child_scope;
use super::{BlockOwner, ExpandedItemEntry, ItemRef, ScopeMeta, UseAliasTable};
use crate::ast::ParsedSource;
use crate::ast::cfg::attrs_is_test_only;
use crate::ast::item_walker_helpers::{extract_path_attr, item_is_cfg_test};

pub(super) const MAX_TOTAL_EXPANDED_FILES: usize = 128;

pub(super) struct IndexBuilder<'src> {
    pub(super) parsed: &'src ParsedSource,
    pub(super) skip_cfg_test: bool,
    pub(super) crate_root: Option<PathBuf>,
    pub(super) active_files: HashSet<Rc<Path>>,
    pub(super) active_macros: Vec<String>,
    pub(super) expanded_file_count: usize,
    pub(super) next_scope_id: usize,
    pub(super) mod_dir_stack: Vec<String>,
    pub(super) entries: Vec<ExpandedItemEntry>,
    pub(super) owned_slices: Vec<Rc<[Item]>>,
    pub(super) alias_tables: Vec<UseAliasTable>,
    pub(super) mod_paths: Vec<Vec<String>>,
    pub(super) files: Vec<PathBuf>,
    pub(super) unresolved_includes: Vec<super::UnresolvedInclude>,
}

impl IndexBuilder<'_> {
    pub(super) fn alloc_scope_id(&mut self) -> usize {
        let id = self.next_scope_id;
        self.next_scope_id += 1;
        id
    }

    pub(super) fn intern_mod_path(&mut self) -> usize {
        if self.mod_dir_stack.is_empty() {
            return 0;
        }
        if let Some(pos) = self
            .mod_paths
            .iter()
            .position(|p| p.as_slice() == self.mod_dir_stack.as_slice())
        {
            return pos;
        }
        let idx = self.mod_paths.len();
        self.mod_paths.push(self.mod_dir_stack.clone());
        idx
    }

    pub(super) fn extend_aliases<'a>(
        &mut self,
        parent_idx: usize,
        items: impl IntoIterator<Item = &'a Item>,
    ) -> usize {
        let skip = self.skip_cfg_test;
        let trees: Vec<&UseTree> = items
            .into_iter()
            .filter_map(|item| {
                if skip && item_is_cfg_test(item) {
                    return None;
                }
                match item {
                    Item::Use(u) => Some(&u.tree),
                    _ => None,
                }
            })
            .collect();
        if trees.is_empty() {
            return parent_idx;
        }
        if let Some(child) = self.alias_tables[parent_idx].extend_from_trees(trees) {
            let idx = self.alias_tables.len();
            self.alias_tables.push(child);
            idx
        } else {
            parent_idx
        }
    }

    pub(super) fn walk_top_level_slice(
        &mut self,
        items: &[Item],
        scope: ScopeMeta,
        file_idx: Option<usize>,
        alias_idx: usize,
        mod_path_idx: usize,
    ) {
        let alias_idx = self.extend_aliases(alias_idx, items);
        for (idx, item) in items.iter().enumerate() {
            if self.skip_cfg_test && item_is_cfg_test(item) {
                continue;
            }
            let entry_idx = self.push_entry(
                ItemRef::TopLevel(idx),
                scope,
                file_idx,
                mod_path_idx,
                alias_idx,
            );
            self.descend_into_item(item, entry_idx, scope, file_idx, alias_idx, 0, 0);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_mod_slice(
        &mut self,
        items: &[Item],
        parent_entry: usize,
        scope: ScopeMeta,
        file_idx: Option<usize>,
        parent_alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        let alias_idx = self.extend_aliases(parent_alias_idx, items);
        let mod_path_idx = self.intern_mod_path();
        for (idx, item) in items.iter().enumerate() {
            if self.skip_cfg_test && item_is_cfg_test(item) {
                continue;
            }
            let entry_idx = self.push_entry(
                ItemRef::InMod { parent_entry, idx },
                scope,
                file_idx,
                mod_path_idx,
                alias_idx,
            );
            self.descend_into_item(
                item,
                entry_idx,
                scope,
                file_idx,
                alias_idx,
                macro_depth,
                file_depth,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn walk_owned_items(
        &mut self,
        items: Vec<Item>,
        scope: ScopeMeta,
        file_idx: Option<usize>,
        parent_alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        let alias_idx = self.extend_aliases(parent_alias_idx, items.iter());
        let mod_path_idx = self.intern_mod_path();
        let slab: Rc<[Item]> = Rc::from(items);
        let slab_idx = self.owned_slices.len();
        self.owned_slices.push(Rc::clone(&slab));
        for (idx, item) in slab.iter().enumerate() {
            if self.skip_cfg_test && item_is_cfg_test(item) {
                continue;
            }
            let entry_idx = self.push_entry(
                ItemRef::Owned {
                    slab: slab_idx,
                    idx,
                },
                scope,
                file_idx,
                mod_path_idx,
                alias_idx,
            );
            self.descend_into_item(
                item,
                entry_idx,
                scope,
                file_idx,
                alias_idx,
                macro_depth,
                file_depth,
            );
        }
    }

    pub(super) fn push_entry(
        &mut self,
        item_ref: ItemRef,
        scope: ScopeMeta,
        file_idx: Option<usize>,
        mod_path_idx: usize,
        alias_table_idx: usize,
    ) -> usize {
        let entry_idx = self.entries.len();
        self.entries.push(ExpandedItemEntry {
            item_ref,
            scope_id: scope.scope_id,
            parent_scope_id: scope.parent_scope_id,
            in_non_sealed_mod: scope.in_non_sealed_mod,
            in_sealed_mod: scope.in_sealed_mod,
            sealed_mod_kind: scope.sealed_mod_kind,
            in_fn_block: scope.in_fn_block,
            file_idx,
            mod_path_idx,
            alias_table_idx,
        });
        entry_idx
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn descend_into_item(
        &mut self,
        item: &Item,
        entry_idx: usize,
        scope: ScopeMeta,
        file_idx: Option<usize>,
        alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        match item {
            Item::Mod(m) => {
                let (clean_name, child_scope) =
                    make_mod_child_scope(&mut self.next_scope_id, m, scope);
                if let Some((_, inner)) = &m.content {
                    self.mod_dir_stack.push(clean_name);
                    self.walk_mod_slice(
                        inner,
                        entry_idx,
                        child_scope,
                        file_idx,
                        0,
                        macro_depth,
                        file_depth,
                    );
                    self.mod_dir_stack.pop();
                } else if let Some(rel_path) = extract_path_attr(&m.attrs) {
                    self.expand_external_file(
                        &rel_path,
                        true,
                        child_scope,
                        file_idx,
                        0,
                        macro_depth,
                        file_depth,
                    );
                }
            }
            Item::Macro(im) => {
                self.expand_macro_invocation(
                    &im.mac,
                    scope,
                    file_idx,
                    alias_idx,
                    macro_depth,
                    file_depth,
                );
            }
            Item::Const(c) => {
                self.walk_expr_items(&c.expr, scope, file_idx, alias_idx, macro_depth, file_depth);
            }
            Item::Static(s) => {
                self.walk_expr_items(&s.expr, scope, file_idx, alias_idx, macro_depth, file_depth);
            }
            Item::Fn(f) => {
                self.walk_block_items(
                    &f.block,
                    entry_idx,
                    BlockOwner::Fn,
                    scope,
                    file_idx,
                    alias_idx,
                    macro_depth,
                    file_depth,
                );
            }
            Item::Impl(imp) => {
                for (ii_idx, ii) in imp.items.iter().enumerate() {
                    match ii {
                        ImplItem::Fn(m) => {
                            if self.skip_cfg_test && attrs_is_test_only(&m.attrs) {
                                continue;
                            }
                            self.walk_block_items(
                                &m.block,
                                entry_idx,
                                BlockOwner::ImplFn(ii_idx),
                                scope,
                                file_idx,
                                alias_idx,
                                macro_depth,
                                file_depth,
                            );
                        }
                        ImplItem::Const(c) => {
                            if self.skip_cfg_test && attrs_is_test_only(&c.attrs) {
                                continue;
                            }
                            self.walk_expr_items(
                                &c.expr,
                                scope,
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
            Item::Trait(tr) => {
                for (ti_idx, ti) in tr.items.iter().enumerate() {
                    match ti {
                        TraitItem::Fn(m) => {
                            if self.skip_cfg_test && attrs_is_test_only(&m.attrs) {
                                continue;
                            }
                            if let Some(blk) = &m.default {
                                self.walk_block_items(
                                    blk,
                                    entry_idx,
                                    BlockOwner::TraitFn(ti_idx),
                                    scope,
                                    file_idx,
                                    alias_idx,
                                    macro_depth,
                                    file_depth,
                                );
                            }
                        }
                        TraitItem::Const(c) => {
                            if self.skip_cfg_test && attrs_is_test_only(&c.attrs) {
                                continue;
                            }
                            if let Some((_, expr)) = &c.default {
                                self.walk_expr_items(
                                    expr,
                                    scope,
                                    file_idx,
                                    alias_idx,
                                    macro_depth,
                                    file_depth,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}
