//! الفهرس الموحّد أحادي التمريرة للعناصر الموسّعة (`ExpandedFileIndex`) وجدول الأسماء المستعارة (`UseAliasTable`).
//!
//! يُبنى [`ExpandedFileIndex`] مرة واحدة لكل زوج `(ParsedSource, skip_cfg_test)`، فيوسّع الماكروهات
//! (`Item::Macro`, `macro_rules!`) والملفات الخارجية (`include!`, `#[path = "..."] mod`) مرة واحدة
//! ويحتفظ بمؤشّرات فهرسية خالية من الاستنساخ نحو عناصر `parsed.file()` بحيث تقرأ جميع المدقّقات
//! شرائح مستعارة دون إعادة توسيع أو نسخ أشجار `syn::Item`.

mod builder;
mod builder_expand;
mod builder_expr;
mod use_alias_node;
mod use_aliases;

pub use use_aliases::{
    GlobAllowPolicy, UseAliasTable, UseLeaf, collect_full_path_use_aliases, use_tree_shadows_ident,
    walk_use_tree_entries,
};

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use syn::{File, ImplItem, Item, Stmt, TraitItem};

use builder::IndexBuilder;

use crate::ast::ParsedSource;
use crate::ast::item_walker::ItemWalkContext;
use crate::shared::{LocalTypeResolver, ModArena, ModId};

static EXPANSION_BUILD_COUNT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug)]
pub(super) enum BlockOwner {
    Fn,
    ImplFn(usize),
    TraitFn(usize),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum ItemRef {
    TopLevel(usize),
    InMod {
        parent_entry: usize,
        idx: usize,
    },
    InBlockStmt {
        parent_entry: usize,
        owner: BlockOwner,
        stmt_idx: usize,
    },
    InNestedBlockStmt {
        parent_entry: usize,
        block_ordinal: usize,
        stmt_idx: usize,
    },
    Owned {
        slab: usize,
        idx: usize,
    },
}

impl ItemRef {
    pub(super) fn resolve<'a>(
        self,
        file: &'a File,
        entries: &[ExpandedItemEntry],
        owned_slices: &'a [Rc<[Item]>],
    ) -> Option<&'a Item> {
        match self {
            Self::TopLevel(idx) => file.items.get(idx),
            Self::Owned { slab, idx } => owned_slices.get(slab)?.get(idx),
            Self::InMod { parent_entry, idx } => {
                let parent =
                    entries
                        .get(parent_entry)?
                        .item_ref
                        .resolve(file, entries, owned_slices)?;
                let Item::Mod(m) = parent else {
                    return None;
                };
                m.content.as_ref()?.1.get(idx)
            }
            Self::InBlockStmt {
                parent_entry,
                owner,
                stmt_idx,
            } => {
                let parent =
                    entries
                        .get(parent_entry)?
                        .item_ref
                        .resolve(file, entries, owned_slices)?;
                let block = match (parent, owner) {
                    (Item::Fn(f), BlockOwner::Fn) => Some(&*f.block),
                    (Item::Impl(imp), BlockOwner::ImplFn(idx)) => match imp.items.get(idx)? {
                        ImplItem::Fn(m) => Some(&m.block),
                        _ => None,
                    },
                    (Item::Trait(tr), BlockOwner::TraitFn(idx)) => match tr.items.get(idx)? {
                        TraitItem::Fn(m) => m.default.as_ref(),
                        _ => None,
                    },
                    _ => None,
                }?;
                match block.stmts.get(stmt_idx)? {
                    Stmt::Item(item) => Some(item),
                    _ => None,
                }
            }
            Self::InNestedBlockStmt {
                parent_entry,
                block_ordinal,
                stmt_idx,
            } => {
                let parent =
                    entries
                        .get(parent_entry)?
                        .item_ref
                        .resolve(file, entries, owned_slices)?;
                let block = builder_expr::resolve_block_by_ordinal(parent, block_ordinal)?;
                match block.stmts.get(stmt_idx)? {
                    Stmt::Item(item) => Some(item),
                    _ => None,
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ScopeMeta {
    pub(super) scope_id: usize,
    pub(super) parent_scope_id: Option<usize>,
    pub(super) in_non_sealed_mod: bool,
    pub(super) in_sealed_mod: bool,
    pub(super) sealed_mod_kind: Option<&'static str>,
    pub(super) in_fn_block: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ExpandedItemEntry {
    pub(super) item_ref: ItemRef,
    pub(super) scope_id: usize,
    pub(super) parent_scope_id: Option<usize>,
    pub(super) in_non_sealed_mod: bool,
    pub(super) in_sealed_mod: bool,
    pub(super) sealed_mod_kind: Option<&'static str>,
    pub(super) in_fn_block: bool,
    pub(super) file_idx: Option<usize>,
    pub(super) mod_id: ModId,
    pub(super) alias_table_idx: usize,
}

/// سجل تضمين `include!(...)` تعذّر حله أو خرق حدود الاحتواء/العمق أثناء بناء [`ExpandedFileIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedInclude {
    pub line: usize,
    pub reason: &'static str,
}

/// فهرس غير قابل للتعديل مبني بتمريرة واحدة لكل `(ParsedSource, skip_cfg_test)`.
pub struct ExpandedFileIndex {
    skip_cfg_test: bool,
    entries: Vec<ExpandedItemEntry>,
    owned_slices: Vec<Rc<[Item]>>,
    alias_tables: Vec<UseAliasTable>,
    mod_arena: ModArena,
    files: Vec<PathBuf>,
    unresolved_includes: Vec<UnresolvedInclude>,
}

impl ExpandedFileIndex {
    /// يبني فهرسًا كاملًا للعناصر الموسّعة بتمريرة واحدة على `parsed`.
    #[must_use]
    pub fn build(parsed: &ParsedSource, skip_cfg_test: bool) -> Self {
        EXPANSION_BUILD_COUNT.fetch_add(1, Ordering::Relaxed);
        let mut active_files: HashSet<Rc<Path>> = HashSet::new();
        let mut files = Vec::new();
        let root_file_idx = if let Some(f) = parsed.source_path() {
            active_files.insert(Rc::from(f));
            files.push(f.to_path_buf());
            Some(0)
        } else {
            None
        };
        let mut builder = IndexBuilder {
            parsed,
            skip_cfg_test,
            crate_root: parsed.crate_root().map(Path::to_path_buf),
            active_files,
            active_macros: Vec::new(),
            expanded_file_count: 0,
            next_scope_id: 1,
            mod_dir_stack: Vec::new(),
            entries: Vec::new(),
            owned_slices: Vec::new(),
            alias_tables: vec![UseAliasTable::new()],
            mod_arena: ModArena::new(),
            files,
            unresolved_includes: Vec::new(),
        };
        let root_scope = ScopeMeta {
            scope_id: 0,
            parent_scope_id: None,
            in_non_sealed_mod: false,
            in_sealed_mod: false,
            sealed_mod_kind: None,
            in_fn_block: false,
        };
        builder.walk_top_level_slice(
            &parsed.file().items,
            root_scope,
            root_file_idx,
            0,
            ModId::ROOT,
        );
        Self {
            skip_cfg_test,
            entries: builder.entries,
            owned_slices: builder.owned_slices,
            alias_tables: builder.alias_tables,
            mod_arena: builder.mod_arena,
            files: builder.files,
            unresolved_includes: builder.unresolved_includes,
        }
    }

    /// يعيد قائمة استدعاءات `include!(...)` التي تعذّر حلها أو تجاوزت حدود الاحتواء/العمق.
    #[must_use]
    pub fn unresolved_includes(&self) -> &[UnresolvedInclude] {
        &self.unresolved_includes
    }

    /// يعيد عدد مرات بناء [`ExpandedFileIndex`] التراكمي في العملية (لاختبارات الانحدار).
    #[doc(hidden)]
    #[must_use]
    pub fn __expansion_count() -> u64 {
        EXPANSION_BUILD_COUNT.load(Ordering::Relaxed)
    }

    /// يعيد عدد شرائح العناصر المملوكة (`owned_slices`) لاختبارات الفهرسة خالية الاستنساخ.
    #[doc(hidden)]
    #[must_use]
    pub fn __owned_slice_count(&self) -> usize {
        self.owned_slices.len()
    }

    /// يعيد عدد العناصر المفهرسة عبر `ItemRef::InBlockStmt` أو `ItemRef::InNestedBlockStmt` لاختبارات الفهرسة خالية الاستنساخ.
    #[doc(hidden)]
    #[must_use]
    pub fn __in_block_stmt_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| {
                matches!(
                    e.item_ref,
                    ItemRef::InBlockStmt { .. } | ItemRef::InNestedBlockStmt { .. }
                )
            })
            .count()
    }

    /// يعيد ما إذا كان الفهرس قد بُني مع تخطّي `#[cfg(test)]`.
    #[must_use]
    pub const fn skip_cfg_test(&self) -> bool {
        self.skip_cfg_test
    }

    /// يعيد عدد العناصر المفهرسة (شاملة عناصر الكتل والماكرو الموسّعة).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// يعيد جدول الأسماء المستعارة على مستوى جذر الملف.
    #[must_use]
    #[expect(
        clippy::indexing_slicing,
        reason = "ExpandedItemIndex always initializes alias_tables with root entry at index 0"
    )]
    pub fn root_aliases(&self) -> &UseAliasTable {
        let idx = self.entries.first().map_or(0, |e| e.alias_table_idx);
        self.alias_tables.get(idx).unwrap_or(&self.alias_tables[0])
    }

    /// يعيد محلّل الأنواع المحلية المخبّأ في `parsed`.
    #[must_use]
    pub fn local_type_resolver<'a>(
        &self,
        parsed: &'a ParsedSource,
    ) -> &'a LocalTypeResolver<'static> {
        parsed.local_type_resolver()
    }

    /// يجتاز جميع العناصر المفهرسة دون إعادة توسيع الماكروهات أو نسخ `syn::Item`.
    pub fn visit<'a, F>(
        &'a self,
        parsed: &'a ParsedSource,
        descend_into_fn_blocks: bool,
        visitor: &mut F,
    ) where
        F: FnMut(&'a Item, &ItemWalkContext<'a>),
    {
        let file = parsed.file();
        for entry in &self.entries {
            if !descend_into_fn_blocks && entry.in_fn_block {
                continue;
            }
            let Some(item) = entry
                .item_ref
                .resolve(file, &self.entries, &self.owned_slices)
            else {
                continue;
            };
            let Some(use_table) = self.alias_tables.get(entry.alias_table_idx) else {
                continue;
            };
            let ctx = ItemWalkContext {
                aliases: use_table.renames(),
                use_table,
                scope_id: entry.scope_id,
                parent_scope_id: entry.parent_scope_id,
                in_non_sealed_mod: entry.in_non_sealed_mod,
                in_sealed_mod: entry.in_sealed_mod,
                sealed_mod_kind: entry.sealed_mod_kind,
                current_file: entry
                    .file_idx
                    .and_then(|i| self.files.get(i))
                    .map(PathBuf::as_path),
                mod_path: self.mod_arena.path_of(entry.mod_id),
                in_fn_block: entry.in_fn_block,
            };
            visitor(item, &ctx);
        }
    }
}
