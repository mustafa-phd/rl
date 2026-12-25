//! سياق حالات الأنواع على مستوى الحزمة (`CrateTypestateContext`) لتجميع السمات المختومة
//! وتطبيقات الوسوم عبر الملفات الشقيقة داخل الحزمة الواحدة دون إعادة تحليل الـ AST.

use std::collections::{HashMap, HashSet};

use syn::{Item, ItemTrait, Path, Type};

use crate::ast::ParsedSource;

use super::{
    collect_imported_sealed_traits, collect_zst_structs, fn_block_items,
    has_generic_typestate_in_items, trait_refs_any,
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

type OuterTraitEntry<'a> = (String, &'a ItemTrait, &'a HashMap<String, Vec<String>>);

impl CrateTypestateContext {
    /// يبني سياقًا تجميعيًا من مصفوفة ملفات [`ParsedSource`] محلَّلة مسبقًا داخل نفس الحزمة.
    #[must_use]
    pub fn from_parsed_files<'a>(files: impl IntoIterator<Item = &'a ParsedSource>) -> Self {
        let parsed_files: Vec<&'a ParsedSource> = files.into_iter().collect();
        if parsed_files.is_empty() {
            return Self::default();
        }

        let mut sealed_pairs: HashMap<&'static str, HashSet<String>> = HashMap::new();
        let mut outer_traits: Vec<OuterTraitEntry<'a>> = Vec::new();
        let mut has_generic_typestate = false;

        // Pass 1: collect `mod sealed`/`mod private` traits, outer traits, and generic typestate presence.
        for parsed in &parsed_files {
            let file_items: Vec<&Item> = parsed.file().items.iter().collect();
            collect_crate_sealed_defs(
                &file_items,
                parsed.use_aliases(),
                &mut sealed_pairs,
                &mut outer_traits,
            );
            if !has_generic_typestate {
                let zst_structs = collect_zst_structs(&file_items);
                if has_generic_typestate_in_items(
                    &file_items,
                    &file_items,
                    parsed.use_aliases(),
                    &zst_structs,
                ) {
                    has_generic_typestate = true;
                }
            }
        }

        // Pass 2: collect imported sealed traits per file and propagate outer sealed traits to fixed point.
        let mut per_file_imported: Vec<HashSet<String>> = Vec::with_capacity(parsed_files.len());

        for parsed in &parsed_files {
            let mut imported = Vec::new();
            let file_items: Vec<&Item> = parsed.file().items.iter().collect();
            collect_all_imported_sealed(&file_items, &sealed_pairs, &mut imported);
            let set: HashSet<String> = imported.into_iter().collect();
            per_file_imported.push(set);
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
            let file_items: Vec<&Item> = parsed.file().items.iter().collect();
            collect_crate_sealed_impls(
                &file_items,
                false,
                &all_inner_sealed,
                imported,
                parsed.use_aliases(),
                &mut sealed_impl_types,
            );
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

fn collect_crate_sealed_defs<'a>(
    items: &[&'a Item],
    aliases: &'a HashMap<String, Vec<String>>,
    sealed_pairs: &mut HashMap<&'static str, HashSet<String>>,
    outer_traits: &mut Vec<OuterTraitEntry<'a>>,
) {
    for &item in items {
        match item {
            Item::Mod(m) => {
                let mod_key = if m.ident == "sealed" {
                    Some("sealed")
                } else if m.ident == "private" {
                    Some("private")
                } else {
                    None
                };
                if let Some((_, inner)) = &m.content {
                    if let Some(mkey) = mod_key {
                        let entry = sealed_pairs.entry(mkey).or_default();
                        for sub in inner {
                            if let Item::Trait(tr) = sub {
                                entry.insert(tr.ident.to_string());
                            }
                        }
                    } else {
                        let inner_refs: Vec<&Item> = inner.iter().collect();
                        collect_crate_sealed_defs(&inner_refs, aliases, sealed_pairs, outer_traits);
                    }
                }
            }
            Item::Trait(tr) => {
                outer_traits.push((tr.ident.to_string(), tr, aliases));
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    collect_crate_sealed_defs(&inner_refs, aliases, sealed_pairs, outer_traits);
                }
            }
            _ => {}
        }
    }
}

fn collect_all_imported_sealed(
    items: &[&Item],
    sealed_pairs: &HashMap<&'static str, HashSet<String>>,
    out: &mut Vec<String>,
) {
    for &item in items {
        match item {
            Item::Use(u) => {
                collect_imported_sealed_traits(&u.tree, None, sealed_pairs, None, out);
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    collect_all_imported_sealed(&inner_refs, sealed_pairs, out);
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    collect_all_imported_sealed(&inner_refs, sealed_pairs, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_crate_sealed_impls(
    items: &[&Item],
    in_sealed_mod: bool,
    all_inner_sealed: &HashSet<&str>,
    imported_sealed: &HashSet<String>,
    aliases: &HashMap<String, Vec<String>>,
    sealed_impl_types: &mut HashSet<String>,
) {
    for &item in items {
        match item {
            Item::Mod(m) => {
                let mname = m.ident.to_string();
                let is_sealed = in_sealed_mod || mname == "sealed" || mname == "private";
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    collect_crate_sealed_impls(
                        &inner_refs,
                        is_sealed,
                        all_inner_sealed,
                        imported_sealed,
                        aliases,
                        sealed_impl_types,
                    );
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    collect_crate_sealed_impls(
                        &inner_refs,
                        in_sealed_mod,
                        all_inner_sealed,
                        imported_sealed,
                        aliases,
                        sealed_impl_types,
                    );
                }
            }
            Item::Impl(imp) => {
                if let Some((_, trait_path, _)) = &imp.trait_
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
                    let is_unqualified_in_sealed = in_sealed_mod
                        && (tname.starts_with("Sealed")
                            || all_inner_sealed.contains(tname.as_str()));
                    let is_imported = segs.len() == 1
                        && (imported_sealed.contains(&tname)
                            || all_inner_sealed
                                .iter()
                                .any(|&st| crate::ast::alias_resolves_to(&tname, st, aliases)));
                    if (is_qualified_sealed || is_unqualified_in_sealed || is_imported)
                        && let Type::Path(tp) = imp.self_ty.as_ref()
                        && let Some(self_last) = tp.path.segments.last()
                    {
                        sealed_impl_types.insert(self_last.ident.to_string());
                    }
                }
            }
            _ => {}
        }
    }
}
