//! توسيع الكتل والماكروهات والملفات الخارجية أثناء بناء [`ExpandedFileIndex`].

use std::fs;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use syn::spanned::Spanned;
use syn::{Block, Stmt};

use super::builder::{IndexBuilder, MAX_TOTAL_EXPANDED_FILES};
use super::builder_expr::block_has_items_or_macros;
use super::{BlockOwner, ItemRef, ScopeMeta, UnresolvedInclude};
use crate::ast::cfg::attrs_is_test_only;
use crate::ast::item_walker::MAX_FILE_EXPANSION_DEPTH;
use crate::ast::item_walker_helpers::{
    collect_items_from_macro_token, eval_const_include_path, is_include_macro_path,
    item_is_cfg_test, resolve_contained_external_file,
};
use crate::ast::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroWalkOptions, is_non_executing_builtin_macro,
    walk_macro_tokens_from_depth, walk_macro_tokens_owned,
};
use crate::shared::{ident_to_owned_stripped, with_stripped_ident};

impl IndexBuilder<'_> {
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
        let mod_id = self.mod_arena.intern_mod_path(&self.mod_dir_stack);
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
                        mod_id,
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
                Stmt::Expr(expr, _) => {
                    self.walk_expr_items(
                        expr,
                        block_scope,
                        file_idx,
                        alias_idx,
                        macro_depth,
                        file_depth,
                    );
                }
                Stmt::Local(local) => {
                    if !(self.skip_cfg_test && attrs_is_test_only(&local.attrs))
                        && let Some(init) = &local.init
                    {
                        self.walk_expr_items(
                            &init.expr,
                            block_scope,
                            file_idx,
                            alias_idx,
                            macro_depth,
                            file_depth,
                        );
                        if let Some((_, diverge)) = &init.diverge {
                            self.walk_expr_items(
                                diverge,
                                block_scope,
                                file_idx,
                                alias_idx,
                                macro_depth,
                                file_depth,
                            );
                        }
                    }
                }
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
        if let Some(alias_table) = self.alias_tables.get(alias_idx)
            && is_include_macro_path(&mac.path, alias_table.renames())
        {
            let line = crate::shared::line_of(mac.path.span());
            if let Some(rel_path) =
                eval_const_include_path(mac, alias_table.renames(), self.crate_root.as_deref())
            {
                let expanded = self.expand_external_file(
                    &rel_path,
                    false,
                    scope,
                    file_idx,
                    alias_idx,
                    macro_depth,
                    file_depth,
                );
                if !expanded && self.crate_root.is_some() {
                    self.unresolved_includes.push(UnresolvedInclude {
                        line,
                        reason: "include_path_uncontained_or_missing",
                    });
                }
            } else {
                self.unresolved_includes.push(UnresolvedInclude {
                    line,
                    reason: "include_path_non_constant",
                });
            }
            return;
        }
        if macro_depth >= MAX_MACRO_RECURSION_DEPTH || is_non_executing_builtin_macro(&mac.path) {
            return;
        }
        if mac.path.is_ident("macro_rules") {
            if mac.tokens.is_empty() {
                return;
            }
            let Ok(arms) = crate::ast::macros::parse_macro_rules_arms(mac) else {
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
        if let Some(last) = mac.path.segments.last() {
            let macro_index = self.parsed.macro_index();
            let matches_user_macro = with_stripped_ident(&last.ident, |name| {
                macro_index.contains(name) && !self.active_macros.iter().any(|s| s == name)
            });
            if matches_user_macro {
                let macro_name = ident_to_owned_stripped(&last.ident);
                self.active_macros.push(macro_name);
                let mut produced_any = false;
                for stream in macro_index.expand_invocation_streams(mac) {
                    if let Ok(file) = syn::parse2::<syn::File>(stream)
                        && !file.items.is_empty()
                    {
                        produced_any = true;
                        self.walk_owned_items(
                            file.items,
                            scope,
                            file_idx,
                            alias_idx,
                            macro_depth + 1,
                            file_depth,
                        );
                    }
                }
                self.active_macros.pop();
                if produced_any {
                    return;
                }
            }
        }
        if mac.tokens.is_empty() {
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
    ) -> bool {
        if file_depth >= MAX_FILE_EXPANSION_DEPTH
            || self.expanded_file_count >= MAX_TOTAL_EXPANDED_FILES
        {
            return false;
        }
        let (Some(cf_idx), Some(crate_root)) = (cur_file_idx, self.crate_root.as_deref()) else {
            return false;
        };
        let Some(current_file) = self.files.get(cf_idx) else {
            return false;
        };
        let Some(canonical_target) = resolve_contained_external_file(
            rel_path,
            is_path_mod,
            current_file,
            crate_root,
            &self.mod_dir_stack,
        ) else {
            return false;
        };
        let canonical_rc: Rc<Path> = Rc::from(canonical_target.as_path());
        if !self.active_files.insert(Rc::clone(&canonical_rc)) {
            return false;
        }
        self.expanded_file_count += 1;
        let mut parsed_ok = false;
        if let Ok(raw_src) = fs::read_to_string(&canonical_target)
            && let Ok(parsed_file) = syn::parse_file(&raw_src)
        {
            parsed_ok = true;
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
        parsed_ok
    }
}

pub(super) fn make_mod_child_scope(
    next_scope_id: &mut usize,
    m: &syn::ItemMod,
    scope: ScopeMeta,
) -> (String, ScopeMeta) {
    let clean_name = ident_to_owned_stripped(&m.ident);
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
