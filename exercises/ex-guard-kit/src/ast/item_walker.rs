//! المشّاء الموحّد لتوسيع العناصر (`Item::Macro`, `include!`, `#[path = "..."] mod`)
//! وتمرير خرائط الأسماء المستعارة النطاقية (`UseTree::Rename`) عبر جميع المدقّقات
//! (مدد الصلاحية، حالات الأنواع، والأمان) دون أي استدعاء لعملية `rustc` خارجية.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use syn::{Block, Ident, ImplItem, Item, Stmt, TraitItem, UseTree};

use super::aliases::walk_use_aliases;
use super::cfg::attrs_is_test_only;
use super::item_walker_helpers::{
    collect_items_from_macro_token, extract_path_attr, is_include_macro_path, item_is_cfg_test,
    resolve_contained_external_file,
};
use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroWalkOptions, is_non_executing_builtin_macro,
    parse_macro_rules_arms_from_stream, walk_macro_tokens_from_depth, walk_macro_tokens_owned,
};
use super::source::ParsedSource;

/// الحد الأقصى لعمق التوسيع العودي لملفات `include!` و`#[path = "..."] mod`.
pub(crate) const MAX_FILE_EXPANSION_DEPTH: usize = 16;

/// الحد الأقصى الإجمالي لعدد الملفات الخارجية الموسّعة في جولة تدقيق واحدة.
const MAX_TOTAL_EXPANDED_FILES: usize = 128;

/// خيارات التحكم في المشّاء الموحّد لتوسيع العناصر.
#[derive(Clone, Copy, Debug)]
pub struct ItemWalkOptions {
    /// تخطّي العناصر المعلّمة بـ `#[cfg(test)]`.
    pub skip_cfg_test: bool,
    /// النزول إلى العناصر المعلنة داخل كتل الدوال والأساليب (`Stmt::Item` و`Stmt::Macro`).
    pub descend_into_fn_blocks: bool,
    /// توسيع كتل `Item::Macro` و`macro_rules!` عبر [`super::macros`].
    pub expand_macros: bool,
    /// توسيع `include!("...")` ووحدات `#[path = "..."] mod` عند توفّر مسار الملف المصدري.
    pub expand_includes_and_path_mods: bool,
}

impl Default for ItemWalkOptions {
    fn default() -> Self {
        Self {
            skip_cfg_test: false,
            descend_into_fn_blocks: true,
            expand_macros: true,
            expand_includes_and_path_mods: true,
        }
    }
}

impl ItemWalkOptions {
    #[must_use]
    pub const fn with_skip_cfg_test(mut self, skip: bool) -> Self {
        self.skip_cfg_test = skip;
        self
    }

    #[must_use]
    pub const fn with_fn_blocks(mut self, descend: bool) -> Self {
        self.descend_into_fn_blocks = descend;
        self
    }
}

/// سياق النطاق الممرّر إلى كل دالة استدعاء عنصر في [`walk_expanded_items`].
pub struct ItemWalkContext<'a> {
    /// خريطة الأسماء المستعارة النطاقية (`UseTree::Rename`) النشطة عند هذا العنصر.
    pub aliases: &'a HashMap<String, Vec<String>>,
    /// معرّف النطاق الفريد (ملف / وحدة `mod` / كتلة دالة).
    /// تشترك عناصر `include!` و`Item::Macro` في `scope_id` النطاق الحاوي لها.
    pub scope_id: usize,
    /// معرّف النطاق الأب إن وُجد.
    pub parent_scope_id: Option<usize>,
    /// هل العنصر داخل وحدة `mod` غير `sealed`/`private`؟
    pub in_non_sealed_mod: bool,
    /// هل العنصر داخل وحدة `mod sealed` أو `mod private`؟
    pub in_sealed_mod: bool,
    /// اسم الوحدة المختومة المباشرة (`Some("sealed")` أو `Some("private")`) إن كان العنصر داخلها.
    pub sealed_mod_kind: Option<&'static str>,
    /// مسار الملف المصدري الحالي (إن وُجد).
    #[allow(dead_code)]
    pub current_file: Option<&'a Path>,
}

/// يجتاز جميع العناصر في [`ParsedSource`] مع توسيع `Item::Macro` و`include!` و`#[path = "..."] mod`
/// وتمرير خريطة الأسماء المستعارة النطاقية (`UseTree::Rename`) إلى `visitor` دون نسخ `syn::File`.
pub fn walk_expanded_items<F>(parsed: &ParsedSource, options: ItemWalkOptions, visitor: &mut F)
where
    F: FnMut(&Item, &ItemWalkContext<'_>),
{
    let mut active_files: HashSet<Rc<Path>> = HashSet::new();
    if let Some(f) = parsed.source_path() {
        active_files.insert(Rc::from(f));
    }
    let crate_root = parsed.crate_root().map(Path::to_path_buf);

    let mut state = ItemWalkerState {
        options,
        aliases: HashMap::new(),
        crate_root,
        active_files,
        expanded_file_count: 0,
        next_scope_id: 1,
        mod_dir_stack: Vec::new(),
    };

    let root_scope = ScopeMeta {
        scope_id: 0,
        parent_scope_id: None,
        in_non_sealed_mod: false,
        in_sealed_mod: false,
        sealed_mod_kind: None,
    };

    state.walk_items_slice(
        &parsed.file().items,
        root_scope,
        parsed.source_path(),
        0,
        0,
        visitor,
    );
}

#[derive(Clone, Copy)]
struct ScopeMeta {
    scope_id: usize,
    parent_scope_id: Option<usize>,
    in_non_sealed_mod: bool,
    in_sealed_mod: bool,
    sealed_mod_kind: Option<&'static str>,
}

struct ItemWalkerState {
    options: ItemWalkOptions,
    aliases: HashMap<String, Vec<String>>,
    crate_root: Option<PathBuf>,
    active_files: HashSet<Rc<Path>>,
    expanded_file_count: usize,
    next_scope_id: usize,
    mod_dir_stack: Vec<String>,
}

enum AliasUndo<'a> {
    Empty,
    ClearAll,
    Delta {
        extended: Vec<(String, usize)>,
        added: Vec<&'a Ident>,
    },
}

fn collect_rename_idents<'a>(tree: &'a UseTree, out: &mut Vec<&'a Ident>) {
    match tree {
        UseTree::Path(p) => collect_rename_idents(&p.tree, out),
        UseTree::Group(g) => g.items.iter().for_each(|i| collect_rename_idents(i, out)),
        UseTree::Rename(r) => out.push(&r.rename),
        UseTree::Name(_) | UseTree::Glob(_) => {}
    }
}

fn ident_key<'a>(id: &Ident, buf: &'a mut String) -> &'a str {
    buf.clear();
    let _ = write!(buf, "{id}");
    buf.strip_prefix("r#").unwrap_or(buf)
}

impl ItemWalkerState {
    fn alloc_scope_id(&mut self) -> usize {
        let id = self.next_scope_id;
        self.next_scope_id += 1;
        id
    }

    fn push_use_aliases<'a>(&mut self, items: impl IntoIterator<Item = &'a Item>) -> AliasUndo<'a> {
        let mut local_map: HashMap<String, Vec<String>> = HashMap::new();
        let mut rename_idents: Vec<&'a Ident> = Vec::new();
        let track_new_idents = !self.aliases.is_empty();
        for item in items {
            if self.options.skip_cfg_test && item_is_cfg_test(item) {
                continue;
            }
            if let Item::Use(u) = item {
                walk_use_aliases(&u.tree, None, &mut local_map);
                if track_new_idents {
                    collect_rename_idents(&u.tree, &mut rename_idents);
                }
            }
        }
        if local_map.is_empty() {
            return AliasUndo::Empty;
        }
        if !track_new_idents {
            self.aliases = local_map;
            return AliasUndo::ClearAll;
        }
        let mut key_buf = String::new();
        rename_idents.retain(|id| !self.aliases.contains_key(ident_key(id, &mut key_buf)));
        let mut extended = Vec::new();
        for (alias, targets) in local_map {
            if let Some(entry) = self.aliases.get_mut(&alias) {
                let before = entry.len();
                for target in targets {
                    if !entry.contains(&target) {
                        entry.push(target);
                    }
                }
                if entry.len() > before {
                    extended.push((alias, entry.len() - before));
                }
            } else {
                self.aliases.insert(alias, targets);
            }
        }
        AliasUndo::Delta {
            extended,
            added: rename_idents,
        }
    }

    fn pop_use_aliases(&mut self, undo: AliasUndo<'_>) {
        match undo {
            AliasUndo::Empty => {}
            AliasUndo::ClearAll => self.aliases.clear(),
            AliasUndo::Delta { extended, added } => {
                for (alias, count) in extended.into_iter().rev() {
                    if let Some(targets) = self.aliases.get_mut(&alias) {
                        debug_assert!(targets.len() >= count);
                        targets.truncate(targets.len().saturating_sub(count));
                        if targets.is_empty() {
                            self.aliases.remove(&alias);
                        }
                    }
                }
                let mut key_buf = String::new();
                for id in added {
                    self.aliases.remove(ident_key(id, &mut key_buf));
                }
            }
        }
    }

    fn walk_items_slice<F>(
        &mut self,
        items: &[Item],
        scope: ScopeMeta,
        current_file: Option<&Path>,
        macro_depth: usize,
        file_depth: usize,
        visitor: &mut F,
    ) where
        F: FnMut(&Item, &ItemWalkContext<'_>),
    {
        let undo_log = self.push_use_aliases(items);

        for item in items {
            if self.options.skip_cfg_test && item_is_cfg_test(item) {
                continue;
            }

            {
                let ctx = ItemWalkContext {
                    aliases: &self.aliases,
                    scope_id: scope.scope_id,
                    parent_scope_id: scope.parent_scope_id,
                    in_non_sealed_mod: scope.in_non_sealed_mod,
                    in_sealed_mod: scope.in_sealed_mod,
                    sealed_mod_kind: scope.sealed_mod_kind,
                    current_file,
                };
                visitor(item, &ctx);
            }

            match item {
                Item::Mod(m) => {
                    let mod_name = m.ident.to_string();
                    let sealed_kind = match mod_name.as_str() {
                        "sealed" => Some("sealed"),
                        "private" => Some("private"),
                        _ => None,
                    };
                    let is_sealed = sealed_kind.is_some();
                    let child_scope = ScopeMeta {
                        scope_id: self.alloc_scope_id(),
                        parent_scope_id: Some(scope.scope_id),
                        in_non_sealed_mod: scope.in_non_sealed_mod || !is_sealed,
                        in_sealed_mod: scope.in_sealed_mod || is_sealed,
                        sealed_mod_kind: sealed_kind,
                    };
                    if let Some((_, inner)) = &m.content {
                        self.mod_dir_stack.push(mod_name);
                        self.walk_items_slice(
                            inner,
                            child_scope,
                            current_file,
                            macro_depth,
                            file_depth,
                            visitor,
                        );
                        self.mod_dir_stack.pop();
                    } else if self.options.expand_includes_and_path_mods
                        && let Some(rel_path) = extract_path_attr(&m.attrs)
                    {
                        self.expand_external_file(
                            &rel_path,
                            true,
                            child_scope,
                            current_file,
                            macro_depth,
                            file_depth,
                            visitor,
                        );
                    }
                }
                Item::Macro(im) => {
                    self.expand_macro_invocation(
                        &im.mac,
                        scope,
                        current_file,
                        macro_depth,
                        file_depth,
                        visitor,
                    );
                }
                Item::Fn(f) if self.options.descend_into_fn_blocks => {
                    self.walk_block_items(
                        &f.block,
                        scope,
                        current_file,
                        macro_depth,
                        file_depth,
                        visitor,
                    );
                }
                Item::Impl(imp) if self.options.descend_into_fn_blocks => {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            if self.options.skip_cfg_test && attrs_is_test_only(&m.attrs) {
                                continue;
                            }
                            self.walk_block_items(
                                &m.block,
                                scope,
                                current_file,
                                macro_depth,
                                file_depth,
                                visitor,
                            );
                        }
                    }
                }
                Item::Trait(tr) if self.options.descend_into_fn_blocks => {
                    for ti in &tr.items {
                        if let TraitItem::Fn(m) = ti {
                            if self.options.skip_cfg_test && attrs_is_test_only(&m.attrs) {
                                continue;
                            }
                            if let Some(blk) = &m.default {
                                self.walk_block_items(
                                    blk,
                                    scope,
                                    current_file,
                                    macro_depth,
                                    file_depth,
                                    visitor,
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        self.pop_use_aliases(undo_log);
    }

    fn walk_block_items<F>(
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

    fn expand_macro_invocation<F>(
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

    #[allow(clippy::too_many_arguments)]
    fn expand_external_file<F>(
        &mut self,
        rel_path: &str,
        is_path_mod: bool,
        scope: ScopeMeta,
        current_file: Option<&Path>,
        macro_depth: usize,
        file_depth: usize,
        visitor: &mut F,
    ) where
        F: FnMut(&Item, &ItemWalkContext<'_>),
    {
        if file_depth >= MAX_FILE_EXPANSION_DEPTH
            || self.expanded_file_count >= MAX_TOTAL_EXPANDED_FILES
        {
            return;
        }
        let (Some(cur_file), Some(crate_root)) = (current_file, self.crate_root.as_deref()) else {
            return;
        };
        let Some(canonical_target) = resolve_contained_external_file(
            rel_path,
            is_path_mod,
            cur_file,
            crate_root,
            &self.mod_dir_stack,
        ) else {
            return;
        };
        let canonical_target: Rc<Path> = Rc::from(canonical_target);
        if !self.active_files.insert(Rc::clone(&canonical_target)) {
            return;
        }

        self.expanded_file_count += 1;
        if let Ok(raw_src) = fs::read_to_string(&*canonical_target)
            && let Ok(parsed_file) = syn::parse_file(&raw_src)
        {
            let saved_stack = if is_path_mod {
                std::mem::take(&mut self.mod_dir_stack)
            } else {
                Vec::new()
            };
            self.walk_items_slice(
                &parsed_file.items,
                scope,
                Some(&canonical_target),
                macro_depth,
                file_depth + 1,
                visitor,
            );
            if is_path_mod {
                self.mod_dir_stack = saved_stack;
            }
        }

        self.active_files.remove(&canonical_target);
    }
}
