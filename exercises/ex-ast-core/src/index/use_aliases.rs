//! جدول الأسماء المستعارة الموحّد (`UseAliasTable`) ومشّاء `syn::UseTree` الوحيد عبر جميع حزم التدقيق.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use syn::{Item, UseTree};

use super::use_alias_node::{EMPTY_ALIAS_MAP, UseAliasNode, insert_unique_sorted_owned};
use crate::shared::{ident_eq_raw, ident_to_owned_stripped, with_stripped_ident};

/// نوع الورقة المستخلصة أثناء اجتياز شجرة `syn::UseTree`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UseLeaf<'a> {
    /// استيراد مباشر (`use a::b::Name;` أو `use a::b::self;`).
    Name { local: &'a str },
    /// استيراد بإعادة تسمية (`use a::b::Orig as Alias;` أو `use a::b::self as Alias;`).
    Rename { local: &'a str },
    /// استيراد شمولي (`use a::b::*;`).
    Glob,
}

/// سياسة السماح بالاستيراد الشمولي (`use ...::*;`) عند فحص التظليل عبر [`use_tree_shadows_ident`].
#[derive(Clone, Copy, Debug)]
pub enum GlobAllowPolicy<'a> {
    /// يسمح فقط بالمسارات المطابقة تمامًا لأحد البادئات المحددة.
    Exact(&'a [&'a [&'a str]]),
    /// يسمح بأي مسار يبدأ بأحد الجذور المحددة (مثل `std` أو `core` أو `alloc`).
    StartsWith(&'a [&'a str]),
}

/// المشّاء الموحّد الوحيد لشجرة `syn::UseTree`: يبني المسار الكامل بتكديس صفري النسخ
/// ويمرّر `(full_path, leaf)` لكل ورقة مستوردة.
pub fn walk_use_tree_entries<F>(tree: &UseTree, visitor: &mut F)
where
    F: FnMut(&[String], UseLeaf<'_>),
{
    fn inner<F: FnMut(&[String], UseLeaf<'_>)>(
        tree: &UseTree,
        prefix: &mut Vec<String>,
        visitor: &mut F,
    ) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(ident_to_owned_stripped(&p.ident));
                inner(&p.tree, prefix, visitor);
                prefix.pop();
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    inner(item, prefix, visitor);
                }
            }
            UseTree::Name(n) => {
                if n.ident == "self" {
                    if let Some(last) = prefix.last() {
                        let local = last.as_str();
                        visitor(prefix, UseLeaf::Name { local });
                    }
                } else {
                    prefix.push(ident_to_owned_stripped(&n.ident));
                    let local = prefix.last().map_or("", String::as_str);
                    visitor(prefix, UseLeaf::Name { local });
                    prefix.pop();
                }
            }
            UseTree::Rename(r) => {
                if r.rename == "_" {
                    return;
                }
                with_stripped_ident(&r.rename, |alias| {
                    if r.ident == "self" {
                        visitor(prefix, UseLeaf::Rename { local: alias });
                    } else {
                        prefix.push(ident_to_owned_stripped(&r.ident));
                        visitor(prefix, UseLeaf::Rename { local: alias });
                        prefix.pop();
                    }
                });
            }
            UseTree::Glob(_) => {
                visitor(prefix, UseLeaf::Glob);
            }
        }
    }

    let mut prefix = Vec::new();
    inner(tree, &mut prefix, visitor);
}

fn path_in_allowed(segs: &[String], allowed_paths: &[&[&str]]) -> bool {
    allowed_paths.iter().any(|allowed| {
        segs.len() == allowed.len()
            && segs
                .iter()
                .zip(allowed.iter())
                .all(|(seg, want)| seg == want)
    })
}

/// يتحقق عبر المشّاء الموحّد مما إذا كانت شجرة `use` تظلّل `target_ident` من مسار غير مسموح به.
#[must_use]
pub fn use_tree_shadows_ident(
    tree: &UseTree,
    target_ident: &str,
    allowed_paths: &[&[&str]],
    glob_policy: GlobAllowPolicy<'_>,
) -> bool {
    let mut shadowed = false;
    walk_use_tree_entries(tree, &mut |path, leaf| {
        if shadowed {
            return;
        }
        match leaf {
            UseLeaf::Name { local } | UseLeaf::Rename { local } => {
                if local == target_ident && !path_in_allowed(path, allowed_paths) {
                    shadowed = true;
                }
            }
            UseLeaf::Glob => {
                let allowed = match glob_policy {
                    GlobAllowPolicy::Exact(prefixes) => path_in_allowed(path, prefixes),
                    GlobAllowPolicy::StartsWith(roots) => path
                        .first()
                        .is_some_and(|first| roots.iter().any(|&r| first == r)),
                };
                if !allowed {
                    shadowed = true;
                }
            }
        }
    });
    shadowed
}

/// يجمع تعيينات الأسماء المستعارة بالمسار الكامل (`alias -> ["a::b::Target"]`) من شجرة `use`.
pub fn collect_full_path_use_aliases(
    tree: &UseTree,
    out: &mut Option<HashMap<String, Vec<String>>>,
) {
    walk_use_tree_entries(tree, &mut |path, leaf| {
        if let UseLeaf::Rename { local } = leaf
            && !path.is_empty()
        {
            let map = out.get_or_insert_with(HashMap::new);
            insert_unique_sorted_owned(map, local, path.join("::"));
        }
    });
}

/// جدول الأسماء المستعارة والاستيرادات النطاقي (`use ...`, `use ... as Alias`, `use ...::*`)
/// المبني عبر المشّاء الموحّد لـ `UseTree` مع ربط النطاقات المتداخلة بالأب دون استنساخ خرائطه.
#[derive(Clone, Debug, Default)]
pub struct UseAliasTable {
    node: Option<Rc<UseAliasNode>>,
}

impl UseAliasTable {
    #[must_use]
    pub const fn new() -> Self {
        Self { node: None }
    }

    /// يبني جدولًا جديدًا من شريحة عناصر `syn::Item` ضمن نطاق واحد.
    #[must_use]
    pub fn from_items<'a>(items: impl IntoIterator<Item = &'a Item>) -> Self {
        let mut table = Self::new();
        for item in items {
            if let Item::Use(u) = item {
                table.record_use_tree(&u.tree);
            }
        }
        table
    }

    /// يدمج استيرادات `use` من `tree` في الجدول دون استنساخ خرائط العقدة الأب عند المشاركة.
    pub fn record_use_tree(&mut self, tree: &UseTree) {
        let mut mutated = false;
        walk_use_tree_entries(tree, &mut |path, leaf| {
            if path.is_empty() {
                return;
            }
            let rc = self
                .node
                .get_or_insert_with(|| Rc::new(UseAliasNode::default()));
            if Rc::strong_count(rc) > 1 {
                let parent = Rc::clone(rc);
                *rc = Rc::new(UseAliasNode::with_parent(Some(parent)));
            }
            let Some(target) = Rc::get_mut(rc) else {
                return;
            };
            mutated = true;
            match leaf {
                UseLeaf::Name { local } => target.record_import(path, local),
                UseLeaf::Rename { local } => target.record_rename(path, local),
                UseLeaf::Glob => target.record_glob(path),
            }
        });
        if mutated
            && let Some(rc) = self.node.as_mut()
            && let Some(target) = Rc::get_mut(rc)
        {
            target.clear_merged_caches();
        }
    }

    /// ينشئ نطاقًا فرعيًا مرتبطًا بمرجع غير قابل للتعديل نحو النطاق الأب دون استنساخ خرائط الأب
    /// (أو `None` إن لم تُضف أسماء جديدة).
    #[must_use]
    pub fn extend_from_trees<'a>(
        &self,
        trees: impl IntoIterator<Item = &'a UseTree>,
    ) -> Option<Self> {
        let mut child: Option<UseAliasNode> = None;
        for tree in trees {
            walk_use_tree_entries(tree, &mut |path, leaf| {
                if path.is_empty() {
                    return;
                }
                let target = child.get_or_insert_with(|| {
                    UseAliasNode::with_parent(self.node.as_ref().map(Rc::clone))
                });
                match leaf {
                    UseLeaf::Name { local } => target.record_import(path, local),
                    UseLeaf::Rename { local } => target.record_rename(path, local),
                    UseLeaf::Glob => target.record_glob(path),
                }
            });
        }
        child.map(|node| Self {
            node: Some(Rc::new(node)),
        })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        let mut cur = self.node.as_deref();
        while let Some(node) = cur {
            if !node.is_empty_local() {
                return false;
            }
            cur = node.parent.as_deref();
        }
        true
    }

    fn has_any_renames(&self) -> bool {
        let mut cur = self.node.as_deref();
        while let Some(node) = cur {
            if !node.renames.is_empty() {
                return true;
            }
            cur = node.parent.as_deref();
        }
        false
    }

    /// يعيد خريطة إعادة التسمية الورقية (`alias -> [target_ident]`).
    #[must_use]
    pub fn renames(&self) -> &HashMap<String, Vec<String>> {
        self.node.as_deref().map_or(&EMPTY_ALIAS_MAP, |node| {
            node.merged_map(&node.merged_renames, |n| &n.renames)
        })
    }

    /// يعيد خريطة إعادة التسمية بالمسار الكامل (`alias -> ["std::fmt::format_args"]`).
    #[must_use]
    pub fn full_path_aliases(&self) -> &HashMap<String, Vec<String>> {
        self.node.as_deref().map_or(&EMPTY_ALIAS_MAP, |node| {
            node.merged_map(&node.merged_full_paths, |n| &n.full_paths)
        })
    }

    /// يعيد خريطة جميع الاستيرادات المباشرة والمعاد تسميتها (`local -> ["a::b::Target"]`).
    #[must_use]
    pub fn imports(&self) -> &HashMap<String, Vec<String>> {
        self.node.as_deref().map_or(&EMPTY_ALIAS_MAP, |node| {
            node.merged_map(&node.merged_imports, |n| &n.imports)
        })
    }

    /// يعيد قائمة البادئات المستوردة شموليًا (`use a::b::*;` -> `["a", "b"]`).
    #[must_use]
    pub fn globs(&self) -> &[Vec<String>] {
        self.node.as_deref().map_or(&[], UseAliasNode::merged_globs)
    }

    /// يتحقق مما إذا كان هناك استيراد شمولي ينتهي باللاحقة المحددة (`use ...::parent::*;`).
    #[must_use]
    pub fn glob_imports_suffix(&self, suffix: &[&str]) -> bool {
        if suffix.is_empty() {
            return false;
        }
        let mut cur = self.node.as_deref();
        while let Some(node) = cur {
            if node.globs.iter().any(|g| {
                g.len()
                    .checked_sub(suffix.len())
                    .and_then(|start| g.get(start..))
                    .is_some_and(|tail| {
                        tail.iter()
                            .zip(suffix.iter())
                            .all(|(seg, want)| seg == want)
                    })
            }) {
                return true;
            }
            cur = node.parent.as_deref();
        }
        false
    }

    /// يتحقق مما إذا كان `start` يؤول إلى `target` مباشرةً أو عبر سلسلة `use ... as Alias`.
    #[must_use]
    pub fn resolves_to(&self, start: &str, target: &str) -> bool {
        if start == target {
            return true;
        }
        if !self.has_any_renames() {
            return false;
        }
        let mut visited: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = vec![start];
        let mut steps = 0usize;
        while let Some(cur) = stack.pop() {
            if steps >= 32 {
                break;
            }
            steps += 1;
            if !visited.insert(cur) {
                continue;
            }
            let mut node = self.node.as_deref();
            while let Some(scope) = node {
                if let Some(targets) = scope.renames.get(cur) {
                    for next in targets {
                        let next_str = next.as_str();
                        if next_str == target {
                            return true;
                        }
                        if !visited.contains(next_str) {
                            stack.push(next_str);
                        }
                    }
                }
                node = scope.parent.as_deref();
            }
        }
        false
    }

    /// يتحقق مما إذا كان المعرّف `ident` يطابق `target` مباشرةً أو عبر سلسلة `use ... as Alias`.
    #[must_use]
    pub fn ident_matches(&self, ident: &syn::Ident, target: &str) -> bool {
        if ident_eq_raw(ident, target) {
            return true;
        }
        if !self.has_any_renames() {
            return false;
        }
        with_stripped_ident(ident, |start| self.resolves_to(start, target))
    }

    /// يعيد أول هدف من `targets` يطابقه المعرّف `ident` مباشرةً أو عبر `use ... as Alias`.
    #[must_use]
    pub fn resolved_ident_target<'a>(
        &self,
        ident: &syn::Ident,
        targets: &[&'a str],
    ) -> Option<&'a str> {
        targets
            .iter()
            .copied()
            .find(|&t| self.ident_matches(ident, t))
    }

    fn any_import_for(&self, local: &str, mut pred: impl FnMut(&str) -> bool) -> bool {
        let mut cur = self.node.as_deref();
        while let Some(node) = cur {
            if let Some(paths) = node.imports.get(local)
                && paths.iter().any(|p| pred(p.as_str()))
            {
                return true;
            }
            cur = node.parent.as_deref();
        }
        false
    }

    fn find_map_import_for<T>(
        &self,
        local: &str,
        mut f: impl FnMut(&str) -> Option<T>,
    ) -> Option<T> {
        let mut cur = self.node.as_deref();
        while let Some(node) = cur {
            if let Some(paths) = node.imports.get(local) {
                for full in paths {
                    if let Some(found) = f(full.as_str()) {
                        return Some(found);
                    }
                }
            }
            cur = node.parent.as_deref();
        }
        None
    }

    fn segment_resolves_to_name(&self, seg: &str, target: &str) -> bool {
        if seg == target || self.resolves_to(seg, target) {
            return true;
        }
        self.any_import_for(seg, |p| {
            p == target || p.rsplit("::").next() == Some(target)
        })
    }

    /// يتحقق مما إذا كان المسار `path` يؤول إلى `parent::leaf` مباشرةً أو عبر الاستيراد المباشر
    /// أو إعادة التسمية (`use parent::leaf as x`, `use parent as p; p::leaf`) أو الاستيراد الشمولي (`use parent::*;`).
    #[must_use]
    pub fn path_resolves_to(&self, path: &syn::Path, parent: &str, leaf: &str) -> bool {
        let mut rev = path.segments.iter().rev();
        let Some(last_seg) = rev.next() else {
            return false;
        };
        if let Some(prev_seg) = rev.next() {
            return ident_eq_raw(&last_seg.ident, leaf)
                && with_stripped_ident(&prev_seg.ident, |p_seg| {
                    self.segment_resolves_to_name(p_seg, parent)
                });
        }
        with_stripped_ident(&last_seg.ident, |single| {
            if self.any_import_for(single, |full| {
                let mut parts = full.rsplit("::");
                let Some(last) = parts.next() else {
                    return false;
                };
                let Some(prev) = parts.next() else {
                    return false;
                };
                last == leaf && self.segment_resolves_to_name(prev, parent)
            }) {
                return true;
            }
            single == leaf && self.glob_imports_suffix(&[parent])
        })
    }

    /// يعيد اسم المتغيّر إن كان المسار `path` يشير إلى أحد متغيّرات التعداد `enum_name`
    /// سواء مباشرةً (`Enum::Var`) أو عبر اسم مستعار للتعداد (`Alg::Var`) أو استيراد المتغيّر أو `use Enum::*;`.
    #[must_use]
    pub fn path_resolves_enum_variant(&self, path: &syn::Path, enum_name: &str) -> Option<String> {
        let mut rev = path.segments.iter().rev();
        let last_seg = rev.next()?;
        if let Some(prev_seg) = rev.next() {
            let matches_parent = with_stripped_ident(&prev_seg.ident, |p_seg| {
                self.segment_resolves_to_name(p_seg, enum_name)
            });
            if matches_parent {
                return Some(ident_to_owned_stripped(&last_seg.ident));
            }
            return None;
        }
        with_stripped_ident(&last_seg.ident, |single| {
            if let Some(found) = self.find_map_import_for(single, |full| {
                let mut parts = full.rsplit("::");
                let (Some(var), Some(prev)) = (parts.next(), parts.next()) else {
                    return None;
                };
                self.segment_resolves_to_name(prev, enum_name)
                    .then(|| var.to_owned())
            }) {
                return Some(found);
            }
            if self.glob_imports_suffix(&[enum_name])
                && single
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase())
            {
                return Some(single.to_owned());
            }
            None
        })
    }
}
