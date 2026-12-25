//! سياق حالات الأنواع على مستوى الحزمة (`CrateTypestateContext`) لتجميع السمات المختومة
//! وتطبيقات الوسوم عبر الملفات الشقيقة داخل الحزمة الواحدة دون إعادة تحليل الـ AST.

use std::collections::{HashMap, HashSet};

use syn::{Item, ItemTrait, Path, Type};

use ex_guard_kit::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};

use super::{
    collect_imported_sealed_traits, collect_zst_structs, has_generic_typestate_in_parsed,
    trait_refs_any,
};

/// سياق تجميعي على مستوى الحزمة لمدقّق typestate.
///
/// يجمع السمات المعرَّفة داخل `mod sealed` / `mod private` والسمات الخارجية
/// المقيَّدة بها ووسوم الحالة المطبِّقة لسمة مختومة عبر جميع ملفات الحزمة
/// المقروءة مسبقًا، حتى لا تنشأ إيجابيات كاذبة عند فصل `mod sealed` في ملف شقيق
/// ولا تنفلت وسوم الحالة القابلة للإنشاء العام في الملفات الشقيقة.
#[derive(Clone, Debug, Default)]
pub struct CrateTypestateContext {
    /// السمات المعرَّفة مباشرة داخل `mod sealed` أو `mod private` عبر ملفات الحزمة.
    pub(super) sealed_pairs: HashMap<&'static str, HashSet<String>>,
    /// أسماء السمات المختومة (المستوردة أو الخارجية المقيَّدة بسمة مختومة) عبر الحزمة.
    pub(super) sealed_traits: HashSet<String>,
    /// أسماء الأنواع التي تطبّق سمة مختومة (`impl sealed::Sealed for Marker`) عبر الحزمة.
    pub(super) sealed_impl_types: HashSet<String>,
    /// هل يحتوي أي ملف في الحزمة على بنية typestate عامة؟
    pub(super) has_generic_typestate: bool,
}

type OuterTraitEntry = (String, ItemTrait, HashMap<String, Vec<String>>);

impl CrateTypestateContext {
    /// يبني سياقًا تجميعيًا من مصفوفة ملفات [`ParsedSource`] محلَّلة مسبقًا داخل نفس الحزمة.
    #[must_use]
    pub fn from_parsed_files<'a>(files: impl IntoIterator<Item = &'a ParsedSource>) -> Self {
        let parsed_files: Vec<&'a ParsedSource> = files.into_iter().collect();
        if parsed_files.is_empty() {
            return Self::default();
        }

        let mut sealed_pairs: HashMap<&'static str, HashSet<String>> = HashMap::new();
        let mut outer_traits: Vec<OuterTraitEntry> = Vec::new();
        let mut has_generic_typestate = false;

        // Pass 1: collect `mod sealed`/`mod private` traits, outer traits, and generic typestate presence.
        for parsed in &parsed_files {
            walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
                if let Item::Trait(tr) = item {
                    if let Some(mkey) = ctx.sealed_mod_kind {
                        sealed_pairs
                            .entry(mkey)
                            .or_default()
                            .insert(tr.ident.to_string());
                    } else if !ctx.in_sealed_mod {
                        outer_traits.push((tr.ident.to_string(), tr.clone(), ctx.aliases.clone()));
                    }
                }
            });
            if !has_generic_typestate {
                let zst_structs = collect_zst_structs(parsed);
                if has_generic_typestate_in_parsed(parsed, &zst_structs) {
                    has_generic_typestate = true;
                }
            }
        }

        // Pass 2: collect imported sealed traits per file and propagate outer sealed traits to fixed point.
        let mut per_file_imported: Vec<HashSet<String>> = Vec::with_capacity(parsed_files.len());
        for parsed in &parsed_files {
            let mut imported = Vec::new();
            walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, _ctx| {
                if let Item::Use(u) = item {
                    collect_imported_sealed_traits(
                        &u.tree,
                        None,
                        &sealed_pairs,
                        None,
                        &mut imported,
                    );
                }
            });
            per_file_imported.push(imported.into_iter().collect());
        }

        let bound_is_direct_sealed = |path: &Path| -> bool {
            let len = path.segments.len();
            if len >= 2 {
                let mod_ident = &path.segments[len - 2].ident;
                let tr_seg = path.segments[len - 1].ident.to_string();
                let mod_key = if mod_ident == "sealed" {
                    "sealed"
                } else if mod_ident == "private" {
                    "private"
                } else {
                    return false;
                };
                return sealed_pairs
                    .get(mod_key)
                    .is_some_and(|set| set.contains(&tr_seg));
            }
            false
        };

        let mut is_sealed = vec![false; outer_traits.len()];
        let mut sealed_traits_borrowed: HashSet<&str> = HashSet::new();
        let mut changed = true;
        while changed {
            changed = false;
            for (idx, (tname, tr, aliases)) in outer_traits.iter().enumerate() {
                if !is_sealed[idx]
                    && trait_refs_any(
                        tr,
                        &bound_is_direct_sealed,
                        &sealed_traits_borrowed,
                        aliases,
                    )
                {
                    is_sealed[idx] = true;
                    sealed_traits_borrowed.insert(tname.as_str());
                    changed = true;
                }
            }
        }
        drop(sealed_traits_borrowed);
        let sealed_traits_owned: HashSet<String> = outer_traits
            .into_iter()
            .zip(is_sealed)
            .filter_map(|((tname, _, _), matched)| matched.then_some(tname))
            .collect();

        // Pass 3: collect all types implementing a sealed trait across all files in the crate.
        let all_inner_sealed: HashSet<&str> = sealed_pairs
            .values()
            .flat_map(|s| s.iter().map(String::as_str))
            .collect();
        let mut sealed_impl_types: HashSet<String> = HashSet::new();
        for (parsed, imported) in parsed_files.iter().zip(per_file_imported.iter()) {
            walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
                if let Item::Impl(imp) = item
                    && let Some((_, trait_path, _)) = &imp.trait_
                    && let Some(last) = trait_path.segments.last()
                {
                    let tname = last.ident.to_string();
                    let segs: Vec<String> = trait_path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    let is_qualified_sealed = segs.len() >= 2
                        && matches!(
                            segs[segs.len() - 2].as_str(),
                            "sealed" | "private" | "super"
                        )
                        && (tname.starts_with("Sealed")
                            || all_inner_sealed.contains(tname.as_str()));
                    let is_unqualified_in_sealed = ctx.in_sealed_mod
                        && (tname.starts_with("Sealed")
                            || all_inner_sealed.contains(tname.as_str()));
                    let is_imported = segs.len() == 1
                        && (imported.contains(&tname)
                            || all_inner_sealed
                                .iter()
                                .any(|&st| ex_guard_kit::ast::alias_resolves_to(&tname, st, ctx.aliases)));
                    if (is_qualified_sealed || is_unqualified_in_sealed || is_imported)
                        && let Type::Path(tp) = imp.self_ty.as_ref()
                        && let Some(self_last) = tp.path.segments.last()
                    {
                        sealed_impl_types.insert(self_last.ident.to_string());
                    }
                }
            });
        }

        Self {
            sealed_pairs,
            sealed_traits: sealed_traits_owned,
            sealed_impl_types,
            has_generic_typestate,
        }
    }

    /// يتحقق مما إذا كانت السمة معرَّفة داخل `mod sealed` / `mod private` في أي ملف بالحزمة.
    pub(super) fn contains_inner_sealed_trait(&self, name: &str) -> bool {
        self.sealed_pairs.values().any(|s| s.contains(name))
    }
}
