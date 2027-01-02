//! سياق حالات الأنواع على مستوى الحزمة (`CrateTypestateContext`) لتجميع السمات المختومة
//! وتطبيقات الوسوم عبر الملفات الشقيقة داخل الحزمة الواحدة دون إعادة تحليل الـ AST.

use std::collections::{HashMap, HashSet};

use syn::{Item, Type};

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};

use super::{
    BoundPathSummary, SealedUseImport, bounds_ref_any, collect_sealed_use_imports,
    collect_zst_structs, extend_imported_sealed_traits, extract_trait_bound_summaries,
    has_generic_typestate_in_parsed,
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

type OuterTraitEntry = (String, Vec<BoundPathSummary>);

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
        let mut per_file_uses: Vec<Vec<SealedUseImport>> = Vec::with_capacity(parsed_files.len());
        let mut has_generic_typestate = false;

        // Pass 1: collect `mod sealed`/`mod private` traits, outer trait bounds, sealed uses, and generic typestate presence.
        for parsed in &parsed_files {
            let mut file_uses = Vec::new();
            walk_expanded_items(
                parsed,
                ItemWalkOptions::default(),
                &mut |item, ctx| match item {
                    Item::Trait(tr) => {
                        if let Some(mkey) = ctx.sealed_mod_kind {
                            sealed_pairs
                                .entry(mkey)
                                .or_default()
                                .insert(ex_ast_core::shared::ident_to_owned(&tr.ident));
                        } else if !ctx.in_sealed_mod {
                            let bounds = extract_trait_bound_summaries(tr, ctx.aliases);
                            outer_traits
                                .push((ex_ast_core::shared::ident_to_owned(&tr.ident), bounds));
                        }
                    }
                    Item::Use(u) => collect_sealed_use_imports(&u.tree, None, &mut file_uses),
                    _ => {}
                },
            );
            per_file_uses.push(file_uses);
            if !has_generic_typestate {
                let zst_structs = collect_zst_structs(parsed);
                if has_generic_typestate_in_parsed(parsed, &zst_structs) {
                    has_generic_typestate = true;
                }
            }
        }

        // Pass 2: propagate outer sealed traits to fixed point, including imported sealed traits.

        let is_direct_sealed = |mod_key: &'static str, tr_seg: &str| -> bool {
            sealed_pairs
                .get(mod_key)
                .is_some_and(|set| set.contains(tr_seg))
        };

        let mut is_sealed = vec![false; outer_traits.len()];
        let mut sealed_traits_borrowed: HashSet<&str> = HashSet::new();
        for file_uses in &per_file_uses {
            extend_imported_sealed_traits(
                file_uses,
                &sealed_pairs,
                None,
                &mut sealed_traits_borrowed,
            );
        }
        let mut changed = true;
        while changed {
            changed = false;
            for ((tname, bounds), sealed_flag) in outer_traits.iter().zip(is_sealed.iter_mut()) {
                if !*sealed_flag
                    && bounds_ref_any(bounds, &is_direct_sealed, &sealed_traits_borrowed, None)
                {
                    *sealed_flag = true;
                    sealed_traits_borrowed.insert(tname.as_str());
                    changed = true;
                }
            }
        }
        drop(sealed_traits_borrowed);
        let sealed_traits_owned: HashSet<String> = outer_traits
            .into_iter()
            .zip(is_sealed)
            .filter_map(|((tname, _), matched)| matched.then_some(tname))
            .collect();

        // Pass 3: collect all types implementing a sealed trait across all files in the crate.
        let all_inner_sealed: HashSet<&str> = sealed_pairs
            .values()
            .flat_map(|s| s.iter().map(String::as_str))
            .collect();
        let mut sealed_impl_types: HashSet<String> = HashSet::new();
        for (parsed, file_uses) in parsed_files.iter().zip(per_file_uses.iter()) {
            let mut imported: HashSet<&str> = HashSet::new();
            extend_imported_sealed_traits(file_uses, &sealed_pairs, None, &mut imported);
            walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
                if let Item::Impl(imp) = item
                    && let Some((_, trait_path, _)) = &imp.trait_
                    && let Some(last) = trait_path.segments.last()
                {
                    let seg_len = trait_path.segments.len();
                    let matches_sealed =
                        ex_ast_core::shared::with_raw_ident(&last.ident, |tname| {
                            let is_qualified_sealed =
                                trait_path.segments.iter().rev().nth(1).is_some_and(|s| {
                                    ex_ast_core::shared::with_raw_ident(&s.ident, |prev| {
                                        matches!(prev, "sealed" | "private" | "super")
                                    })
                                }) && (tname.starts_with("Sealed")
                                    || all_inner_sealed.contains(tname));
                            let is_unqualified_in_sealed = ctx.in_sealed_mod
                                && (tname.starts_with("Sealed")
                                    || all_inner_sealed.contains(tname));
                            let is_imported = seg_len == 1
                                && (imported.contains(tname)
                                    || all_inner_sealed.iter().any(|&st| {
                                        ex_ast_core::ast::alias_resolves_to(tname, st, ctx.aliases)
                                    }));
                            is_qualified_sealed || is_unqualified_in_sealed || is_imported
                        });
                    if matches_sealed
                        && let Type::Path(tp) = imp.self_ty.as_ref()
                        && let Some(self_last) = tp.path.segments.last()
                    {
                        sealed_impl_types
                            .insert(ex_ast_core::shared::ident_to_owned(&self_last.ident));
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
