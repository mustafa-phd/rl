//! النزول داخل التعابير والكتل المتداخلة (`const`/`static`/`if`/`match`/`unsafe`/إغلاقات) أثناء بناء [`ExpandedFileIndex`].

use syn::visit::{self, Visit};
use syn::{Block, Expr, Item, Stmt};

use super::builder::IndexBuilder;
use super::{ItemRef, ScopeMeta};
use crate::ast::cfg::attrs_is_test_only;
use crate::ast::item_walker_helpers::item_is_cfg_test;
use crate::ast::macros::is_non_executing_builtin_macro;

const STD_VALUE_MACROS: &[&str] = &[
    "panic",
    "format",
    "println",
    "eprintln",
    "print",
    "eprint",
    "write",
    "writeln",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "matches",
];

fn tokens_contain_brace(stream: proc_macro2::TokenStream) -> bool {
    stream.into_iter().any(|tt| match tt {
        proc_macro2::TokenTree::Group(g) => {
            g.delimiter() == proc_macro2::Delimiter::Brace || tokens_contain_brace(g.stream())
        }
        _ => false,
    })
}

fn is_item_free_std_macro(mac: &syn::Macro) -> bool {
    let is_std_val = mac
        .path
        .segments
        .last()
        .is_some_and(|seg| STD_VALUE_MACROS.iter().any(|&name| seg.ident == name));
    if !is_std_val {
        return false;
    }
    mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        let mut has_brace = false;
        while !input.is_empty() {
            let tt: proc_macro2::TokenTree = input.parse()?;
            if let proc_macro2::TokenTree::Group(g) = tt
                && (g.delimiter() == proc_macro2::Delimiter::Brace
                    || tokens_contain_brace(g.stream()))
            {
                has_brace = true;
            }
        }
        Ok(!has_brace)
    })
    .unwrap_or(false)
}

struct ExprHasItemsOrMacros {
    found: bool,
}

impl<'ast> Visit<'ast> for ExprHasItemsOrMacros {
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if self.found {
            return;
        }
        match stmt {
            Stmt::Item(_) => {
                self.found = true;
            }
            Stmt::Macro(sm) => {
                if !sm.mac.tokens.is_empty()
                    && !is_non_executing_builtin_macro(&sm.mac.path)
                    && !is_item_free_std_macro(&sm.mac)
                {
                    self.found = true;
                }
            }
            _ => visit::visit_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if !self.found {
            visit::visit_expr(self, expr);
        }
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if !node.mac.tokens.is_empty()
            && !is_non_executing_builtin_macro(&node.mac.path)
            && !is_item_free_std_macro(&node.mac)
        {
            self.found = true;
        }
    }

    fn visit_item(&mut self, _node: &'ast Item) {
        self.found = true;
    }
}

enum NestedExprEntry<'ast> {
    Block(&'ast Block),
    Macro(&'ast syn::Macro),
}

struct NestedExprCollector<'ast> {
    skip_cfg_test: bool,
    entries: Vec<NestedExprEntry<'ast>>,
}

impl<'ast> Visit<'ast> for NestedExprCollector<'ast> {
    fn visit_block(&mut self, block: &'ast Block) {
        self.entries.push(NestedExprEntry::Block(block));
    }

    fn visit_expr_block(&mut self, node: &'ast syn::ExprBlock) {
        if self.skip_cfg_test && attrs_is_test_only(&node.attrs) {
            return;
        }
        self.entries.push(NestedExprEntry::Block(&node.block));
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if self.skip_cfg_test && attrs_is_test_only(&node.attrs) {
            return;
        }
        self.entries.push(NestedExprEntry::Macro(&node.mac));
    }

    fn visit_item(&mut self, _node: &'ast Item) {}
}

enum BlockLookupMode {
    ByPtr(*const Block),
    ByOrdinal(usize),
}

struct BlockOrdinalVisitor<'ast> {
    mode: BlockLookupMode,
    seen: usize,
    found_ordinal: Option<usize>,
    found_block: Option<&'ast Block>,
    entered_root: bool,
}

impl<'ast> Visit<'ast> for BlockOrdinalVisitor<'ast> {
    fn visit_item(&mut self, item: &'ast Item) {
        if self.found_ordinal.is_some() || self.found_block.is_some() {
            return;
        }
        if !self.entered_root {
            self.entered_root = true;
            visit::visit_item(self, item);
        }
    }

    fn visit_block(&mut self, block: &'ast Block) {
        if self.found_ordinal.is_some() || self.found_block.is_some() {
            return;
        }
        match self.mode {
            BlockLookupMode::ByPtr(ptr) if std::ptr::eq(block, ptr) => {
                self.found_ordinal = Some(self.seen);
                return;
            }
            BlockLookupMode::ByOrdinal(target) if self.seen == target => {
                self.found_block = Some(block);
                return;
            }
            _ => {}
        }
        self.seen += 1;
        visit::visit_block(self, block);
    }
}

fn find_block_ordinal_in_item(parent: &Item, target: &Block) -> Option<usize> {
    let mut visitor = BlockOrdinalVisitor {
        mode: BlockLookupMode::ByPtr(std::ptr::from_ref(target)),
        seen: 0,
        found_ordinal: None,
        found_block: None,
        entered_root: false,
    };
    visitor.visit_item(parent);
    visitor.found_ordinal
}

pub(super) fn resolve_block_by_ordinal(parent: &Item, target_ordinal: usize) -> Option<&Block> {
    let mut visitor = BlockOrdinalVisitor {
        mode: BlockLookupMode::ByOrdinal(target_ordinal),
        seen: 0,
        found_ordinal: None,
        found_block: None,
        entered_root: false,
    };
    visitor.visit_item(parent);
    visitor.found_block
}

pub(super) fn expr_has_items_or_macros(expr: &Expr) -> bool {
    let mut probe = ExprHasItemsOrMacros { found: false };
    probe.visit_expr(expr);
    probe.found
}

pub(super) fn block_has_items_or_macros(block: &Block) -> bool {
    let mut probe = ExprHasItemsOrMacros { found: false };
    probe.visit_block(block);
    probe.found
}

impl IndexBuilder<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn walk_expr_items(
        &mut self,
        expr: &Expr,
        enclosing: ScopeMeta,
        file_idx: Option<usize>,
        alias_idx: usize,
        macro_depth: usize,
        file_depth: usize,
    ) {
        if !expr_has_items_or_macros(expr) {
            return;
        }
        let mut collector = NestedExprCollector {
            skip_cfg_test: self.skip_cfg_test,
            entries: Vec::new(),
        };
        collector.visit_expr(expr);
        for entry in collector.entries {
            match entry {
                NestedExprEntry::Block(blk) => {
                    self.walk_nested_block(
                        blk,
                        enclosing,
                        file_idx,
                        alias_idx,
                        macro_depth,
                        file_depth,
                    );
                }
                NestedExprEntry::Macro(mac) => {
                    self.expand_macro_invocation(
                        mac,
                        enclosing,
                        file_idx,
                        alias_idx,
                        macro_depth,
                        file_depth,
                    );
                }
            }
        }
    }

    fn find_enclosing_block_ref(&self, target: &Block) -> Option<(usize, usize)> {
        let file = self.parsed.file();
        for (entry_idx, entry) in self.entries.iter().enumerate().rev() {
            let Some(item) = entry
                .item_ref
                .resolve(file, &self.entries, &self.owned_slices)
            else {
                continue;
            };
            if !matches!(
                item,
                Item::Fn(_) | Item::Const(_) | Item::Static(_) | Item::Impl(_) | Item::Trait(_)
            ) {
                continue;
            }
            if let Some(block_ordinal) = find_block_ordinal_in_item(item, target) {
                return Some((entry_idx, block_ordinal));
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_nested_block(
        &mut self,
        block: &Block,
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
            in_fn_block: enclosing.in_fn_block,
        };
        let mod_id = self.mod_arena.intern_mod_path(&self.mod_dir_stack);
        let block_ref = self.find_enclosing_block_ref(block);
        for (stmt_idx, stmt) in block.stmts.iter().enumerate() {
            match stmt {
                Stmt::Item(item) => {
                    if self.skip_cfg_test && item_is_cfg_test(item) {
                        continue;
                    }
                    if let Some((parent_entry, block_ordinal)) = block_ref {
                        let entry_idx = self.push_entry(
                            ItemRef::InNestedBlockStmt {
                                parent_entry,
                                block_ordinal,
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
}
