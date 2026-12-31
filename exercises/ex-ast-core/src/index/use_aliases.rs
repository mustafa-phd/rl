//! جدول الأسماء المستعارة الموحّد (`UseAliasTable`) ومشّاء `syn::UseTree` الوحيد عبر جميع حزم التدقيق.

use std::collections::HashMap;

use syn::{Item, UseTree};

use crate::ast::aliases::alias_resolves_to;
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
            let full = path.join("::");
            let entry = out
                .get_or_insert_with(HashMap::new)
                .entry(local.to_owned())
                .or_default();
            if !entry.contains(&full) {
                entry.push(full);
            }
        }
    });
}

/// جدول الأسماء المستعارة والاستيرادات النطاقي (`use ...`, `use ... as Alias`, `use ...::*`)
/// المبني عبر المشّاء الموحّد لـ `UseTree`.
#[derive(Clone, Debug, Default)]
pub struct UseAliasTable {
    renames: HashMap<String, Vec<String>>,
    full_paths: HashMap<String, Vec<String>>,
    imports: HashMap<String, Vec<String>>,
    globs: Vec<Vec<String>>,
}

impl UseAliasTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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

    fn record_import(&mut self, path: &[String], local: &str) {
        if path.is_empty() {
            return;
        }
        let full = path.join("::");
        let entry = self.imports.entry(local.to_owned()).or_default();
        if !entry.contains(&full) {
            entry.push(full);
        }
    }

    fn record_rename(&mut self, path: &[String], local: &str) {
        let Some(target_leaf) = path.last() else {
            return;
        };
        if local != target_leaf {
            let entry = self.renames.entry(local.to_owned()).or_default();
            if !entry.iter().any(|t| t == target_leaf) {
                entry.push(target_leaf.clone());
            }
        }
        let full = path.join("::");
        let full_entry = self.full_paths.entry(local.to_owned()).or_default();
        if !full_entry.contains(&full) {
            full_entry.push(full);
        }
        self.record_import(path, local);
    }

    fn record_glob(&mut self, path: &[String]) {
        if !path.is_empty() && !self.globs.iter().any(|g| g.as_slice() == path) {
            self.globs.push(path.to_vec());
        }
    }

    /// يدمج استيرادات `use` من `tree` في الجدول.
    pub fn record_use_tree(&mut self, tree: &UseTree) {
        walk_use_tree_entries(tree, &mut |path, leaf| match leaf {
            UseLeaf::Name { local } => self.record_import(path, local),
            UseLeaf::Rename { local } => self.record_rename(path, local),
            UseLeaf::Glob => self.record_glob(path),
        });
    }

    /// ينشئ نسخة فرعية ممتدة بعناصر `use` إضافية لنطاق داخلي (أو `None` إن لم تُضف أسماء جديدة).
    #[must_use]
    pub(crate) fn extend_from_trees<'a>(
        &self,
        trees: impl IntoIterator<Item = &'a UseTree>,
    ) -> Option<Self> {
        let mut child: Option<Self> = None;
        for tree in trees {
            walk_use_tree_entries(tree, &mut |path, leaf| {
                if path.is_empty() {
                    return;
                }
                match leaf {
                    UseLeaf::Name { local } => {
                        child
                            .get_or_insert_with(|| self.clone())
                            .record_import(path, local);
                    }
                    UseLeaf::Rename { local } => {
                        child
                            .get_or_insert_with(|| self.clone())
                            .record_rename(path, local);
                    }
                    UseLeaf::Glob => {
                        child.get_or_insert_with(|| self.clone()).record_glob(path);
                    }
                }
            });
        }
        child
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.renames.is_empty()
            && self.full_paths.is_empty()
            && self.imports.is_empty()
            && self.globs.is_empty()
    }

    /// يعيد خريطة إعادة التسمية الورقية (`alias -> [target_ident]`).
    #[must_use]
    pub fn renames(&self) -> &HashMap<String, Vec<String>> {
        &self.renames
    }

    /// يعيد خريطة إعادة التسمية بالمسار الكامل (`alias -> ["std::fmt::format_args"]`).
    #[must_use]
    pub fn full_path_aliases(&self) -> &HashMap<String, Vec<String>> {
        &self.full_paths
    }

    /// يعيد خريطة جميع الاستيرادات المباشرة والمعاد تسميتها (`local -> ["a::b::Target"]`).
    #[must_use]
    pub fn imports(&self) -> &HashMap<String, Vec<String>> {
        &self.imports
    }

    /// يعيد قائمة البادئات المستوردة شموليًا (`use a::b::*;` -> `["a", "b"]`).
    #[must_use]
    pub fn globs(&self) -> &[Vec<String>] {
        &self.globs
    }

    /// يتحقق مما إذا كان هناك استيراد شمولي ينتهي باللاحقة المحددة (`use ...::parent::*;`).
    #[must_use]
    pub fn glob_imports_suffix(&self, suffix: &[&str]) -> bool {
        !suffix.is_empty()
            && self.globs.iter().any(|g| {
                g.len() >= suffix.len()
                    && g[g.len() - suffix.len()..]
                        .iter()
                        .zip(suffix.iter())
                        .all(|(seg, want)| seg == want)
            })
    }

    /// يتحقق مما إذا كان `start` يؤول إلى `target` مباشرةً أو عبر سلسلة `use ... as Alias`.
    #[must_use]
    pub fn resolves_to(&self, start: &str, target: &str) -> bool {
        alias_resolves_to(start, target, &self.renames)
    }

    /// يتحقق مما إذا كان المعرّف `ident` يطابق `target` مباشرةً أو عبر سلسلة `use ... as Alias`.
    #[must_use]
    pub fn ident_matches(&self, ident: &syn::Ident, target: &str) -> bool {
        if ident_eq_raw(ident, target) {
            return true;
        }
        if self.renames.is_empty() {
            return false;
        }
        with_stripped_ident(ident, |start| {
            alias_resolves_to(start, target, &self.renames)
        })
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

    fn segment_resolves_to_name(&self, seg: &str, target: &str) -> bool {
        if seg == target || self.resolves_to(seg, target) {
            return true;
        }
        self.imports.get(seg).is_some_and(|paths| {
            paths
                .iter()
                .any(|p| p == target || p.rsplit("::").next() == Some(target))
        })
    }

    /// يتحقق مما إذا كان المسار `path` يؤول إلى `parent::leaf` مباشرةً أو عبر الاستيراد المباشر
    /// أو إعادة التسمية (`use parent::leaf as x`, `use parent as p; p::leaf`) أو الاستيراد الشمولي (`use parent::*;`).
    #[must_use]
    pub fn path_resolves_to(&self, path: &syn::Path, parent: &str, leaf: &str) -> bool {
        let len = path.segments.len();
        if len == 0 {
            return false;
        }
        if len >= 2 {
            return ident_eq_raw(&path.segments[len - 1].ident, leaf)
                && with_stripped_ident(&path.segments[len - 2].ident, |p_seg| {
                    self.segment_resolves_to_name(p_seg, parent)
                });
        }
        with_stripped_ident(&path.segments[0].ident, |single| {
            if let Some(paths) = self.imports.get(single)
                && paths.iter().any(|full| {
                    let mut parts = full.rsplit("::");
                    let Some(last) = parts.next() else {
                        return false;
                    };
                    let Some(prev) = parts.next() else {
                        return false;
                    };
                    last == leaf && self.segment_resolves_to_name(prev, parent)
                })
            {
                return true;
            }
            single == leaf && self.glob_imports_suffix(&[parent])
        })
    }

    /// يعيد اسم المتغيّر إن كان المسار `path` يشير إلى أحد متغيّرات التعداد `enum_name`
    /// سواء مباشرةً (`Enum::Var`) أو عبر اسم مستعار للتعداد (`Alg::Var`) أو استيراد المتغيّر أو `use Enum::*;`.
    #[must_use]
    pub fn path_resolves_enum_variant(&self, path: &syn::Path, enum_name: &str) -> Option<String> {
        let len = path.segments.len();
        if len == 0 {
            return None;
        }
        if len >= 2 {
            let matches_parent = with_stripped_ident(&path.segments[len - 2].ident, |p_seg| {
                self.segment_resolves_to_name(p_seg, enum_name)
            });
            if matches_parent {
                return Some(ident_to_owned_stripped(&path.segments[len - 1].ident));
            }
            return None;
        }
        with_stripped_ident(&path.segments[0].ident, |single| {
            if let Some(paths) = self.imports.get(single) {
                for full in paths {
                    let mut parts = full.rsplit("::");
                    if let (Some(var), Some(prev)) = (parts.next(), parts.next())
                        && self.segment_resolves_to_name(prev, enum_name)
                    {
                        return Some(var.to_owned());
                    }
                }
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
