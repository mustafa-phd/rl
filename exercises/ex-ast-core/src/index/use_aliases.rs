//! جدول الأسماء المستعارة الموحّد (`UseAliasTable`) ومشّاء `syn::UseTree` الوحيد عبر جميع حزم التدقيق.

use std::collections::HashMap;

use syn::{Item, UseTree};

use crate::ast::aliases::alias_resolves_to;
use crate::shared::{ident_eq_raw, strip_raw_ident};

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
                prefix.push(strip_raw_ident(&p.ident));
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
                    prefix.push(strip_raw_ident(&n.ident));
                    let local = prefix.last().map_or("", String::as_str);
                    visitor(prefix, UseLeaf::Name { local });
                    prefix.pop();
                }
            }
            UseTree::Rename(r) => {
                if r.rename == "_" {
                    return;
                }
                let alias = strip_raw_ident(&r.rename);
                if r.ident == "self" {
                    visitor(prefix, UseLeaf::Rename { local: &alias });
                } else {
                    prefix.push(strip_raw_ident(&r.ident));
                    visitor(prefix, UseLeaf::Rename { local: &alias });
                    prefix.pop();
                }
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

/// جدول الأسماء المستعارة النطاقي (`use ... as Alias`) المبني عبر المشّاء الموحّد لـ `UseTree`.
#[derive(Clone, Debug, Default)]
pub struct UseAliasTable {
    renames: HashMap<String, Vec<String>>,
    full_paths: HashMap<String, Vec<String>>,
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

    /// يدمج استيرادات `use` من `tree` في الجدول.
    pub fn record_use_tree(&mut self, tree: &UseTree) {
        walk_use_tree_entries(tree, &mut |path, leaf| {
            if let UseLeaf::Rename { local } = leaf
                && let Some(target_leaf) = path.last()
            {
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
            }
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
                if let UseLeaf::Rename { local } = leaf
                    && let Some(target_leaf) = path.last()
                {
                    let tbl = child.get_or_insert_with(|| self.clone());
                    if local != target_leaf {
                        let entry = tbl.renames.entry(local.to_owned()).or_default();
                        if !entry.iter().any(|t| t == target_leaf) {
                            entry.push(target_leaf.clone());
                        }
                    }
                    let full = path.join("::");
                    let full_entry = tbl.full_paths.entry(local.to_owned()).or_default();
                    if !full_entry.contains(&full) {
                        full_entry.push(full);
                    }
                }
            });
        }
        child
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.renames.is_empty() && self.full_paths.is_empty()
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
        let start = strip_raw_ident(ident);
        alias_resolves_to(&start, target, &self.renames)
    }
}
