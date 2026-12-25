//! مدقّق تحصين نمط حالات الأنواع (Typestate Hardening) عبر `syn` 2 AST.
//!
//! يحلّ الأسماء المستعارة (`use std::marker::PhantomData as Pd;`) والمسارات المؤهَّلة
//! (`core::marker::PhantomData`) عبر [`ParsedSource`] حتى لا تنفلت البنى غير المغلَّفة
//! أو الحقول العامة أو `PhantomData<S>` المتغاير أو القيود غير المختومة من التدقيق.

use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{
    Fields, GenericArgument, GenericParam, Item, ItemFn, ItemImpl, ItemStruct, ItemTrait, Path,
    PathArguments, ReturnType, Stmt, Type, TypeParamBound, UseTree, Visibility, WherePredicate,
};

mod crate_context;
mod paired_and_markers;

use crate::ast::ParsedSource;
pub use crate_context::CrateTypestateContext;
use paired_and_markers::{check_paired_transitions, check_sealed_markers};

/// نوع مخالفة تدقيق حالات الأنواع.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypestateAuditKind {
    /// بنية typestate عامة غير مغلَّفة داخل `mod`.
    UnencapsulatedStruct,
    /// بنية typestate تعرض حقولًا عامة (`pub`).
    PublicField,
    /// استخدام `PhantomData<S>` بدل `PhantomData<fn() -> ...>`.
    CovariantPhantomData,
    /// غياب قيد سمة حالة مختومة داخل `mod sealed` / `mod private`.
    UnsealedStateBound,
    /// انتقال typestate غير عام (`Src::method(self) -> Dst`) خارج `mod`.
    UnencapsulatedTransition,
    /// بنية هدف في انتقال typestate تعرض حقولًا عامة.
    TransitionTargetPublicField,
    /// وسم حالة مختوم قابل للإنشاء العام بدل `pub struct Name(());`.
    PubliclyConstructibleMarker,
}

impl TypestateAuditKind {
    /// يعيد اسم النوع التسلسلي في JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnencapsulatedStruct => "typestate_unencapsulated_struct",
            Self::PublicField => "typestate_public_field",
            Self::CovariantPhantomData => "typestate_covariant_phantom",
            Self::UnsealedStateBound => "typestate_unsealed_bound",
            Self::UnencapsulatedTransition => "typestate_unencapsulated_transition",
            Self::TransitionTargetPublicField => "typestate_transition_pub_field",
            Self::PubliclyConstructibleMarker => "typestate_public_marker",
        }
    }
}

/// نتيجة تدقيق واحدة في مدقّق typestate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypestateAuditFinding {
    pub kind: TypestateAuditKind,
    pub line: usize,
    pub item_name: String,
    pub detail: String,
}

/// يدقّق شجرة [`ParsedSource`] بحثًا عن مخالفات تحصين typestate.
#[must_use]
pub fn audit_typestate(
    parsed: &ParsedSource,
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
) -> Vec<TypestateAuditFinding> {
    audit_typestate_with_context(parsed, require_inline_mod, check_sealed_unit_markers, None)
}

/// يدقّق شجرة [`ParsedSource`] مع سياق حزمة اختياري [`CrateTypestateContext`] لحل السمات
/// المختومة ووسوم الحالة عبر الملفات الشقيقة داخل الحزمة الواحدة.
#[must_use]
pub fn audit_typestate_with_context(
    parsed: &ParsedSource,
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
    crate_ctx: Option<&CrateTypestateContext>,
) -> Vec<TypestateAuditFinding> {
    let aliases = parsed.use_aliases();
    let file_items: Vec<&Item> = parsed.file().items.iter().collect();
    let zst_structs = collect_zst_structs(&file_items);
    let mut findings = Vec::new();
    let mut has_generic_typestate = false;

    check_scope_items(
        &file_items,
        &file_items,
        false,
        aliases,
        &zst_structs,
        require_inline_mod,
        crate_ctx,
        &mut has_generic_typestate,
        &mut findings,
    );

    // 2. Non-generic paired typestate transitions (Src::fn(self) -> Dst)
    check_paired_transitions(&file_items, require_inline_mod, &mut findings);

    // 3. Sealed typestate markers must use `pub struct Name(());`
    let crate_has_typestate = crate_ctx.is_some_and(|c| c.has_generic_typestate);
    if check_sealed_unit_markers && (has_generic_typestate || crate_has_typestate) {
        check_sealed_markers(&file_items, crate_ctx, &mut findings);
    }

    findings
}

pub(super) fn has_generic_typestate_in_items(
    scope_items: &[&Item],
    all_items: &[&Item],
    aliases: &HashMap<String, Vec<String>>,
    zst_structs: &HashSet<String>,
) -> bool {
    let mut dummy_findings = Vec::new();
    let mut found = false;
    check_scope_items(
        scope_items,
        all_items,
        true,
        aliases,
        zst_structs,
        false,
        None,
        &mut found,
        &mut dummy_findings,
    );
    found
}

pub(super) fn fn_block_items(func: &ItemFn) -> Vec<&Item> {
    func.block
        .stmts
        .iter()
        .filter_map(|stmt| match stmt {
            Stmt::Item(item) => Some(item),
            _ => None,
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn check_scope_items(
    scope_items: &[&Item],
    all_items: &[&Item],
    in_non_sealed_mod: bool,
    aliases: &HashMap<String, Vec<String>>,
    zst_structs: &HashSet<String>,
    require_inline_mod: bool,
    crate_ctx: Option<&CrateTypestateContext>,
    has_generic_typestate: &mut bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    for &item in scope_items {
        match item {
            Item::Struct(st) => {
                check_generic_typestate_struct(
                    st,
                    scope_items,
                    all_items,
                    in_non_sealed_mod,
                    aliases,
                    zst_structs,
                    require_inline_mod,
                    crate_ctx,
                    has_generic_typestate,
                    findings,
                );
            }
            Item::Mod(m) => {
                if let Some((_, inner_items)) = &m.content {
                    let mod_name = m.ident.to_string();
                    let next_in_mod =
                        in_non_sealed_mod || (mod_name != "sealed" && mod_name != "private");
                    let inner_refs: Vec<&Item> = inner_items.iter().collect();
                    check_scope_items(
                        &inner_refs,
                        all_items,
                        next_in_mod,
                        aliases,
                        zst_structs,
                        require_inline_mod,
                        crate_ctx,
                        has_generic_typestate,
                        findings,
                    );
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    check_scope_items(
                        &inner_refs,
                        all_items,
                        in_non_sealed_mod,
                        aliases,
                        zst_structs,
                        require_inline_mod,
                        crate_ctx,
                        has_generic_typestate,
                        findings,
                    );
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_generic_typestate_struct(
    st: &ItemStruct,
    scope_items: &[&Item],
    all_items: &[&Item],
    in_non_sealed_mod: bool,
    aliases: &HashMap<String, Vec<String>>,
    zst_structs: &HashSet<String>,
    require_inline_mod: bool,
    crate_ctx: Option<&CrateTypestateContext>,
    has_generic_typestate: &mut bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    let Fields::Named(named) = &st.fields else {
        return;
    };
    if st.generics.params.is_empty() {
        return;
    }

    let mut phantom_inners: Vec<&Type> = Vec::new();
    for field in &named.named {
        if let Some(inner) = extract_phantom_data_inner(&field.ty, aliases) {
            phantom_inners.push(inner);
        }
    }
    if phantom_inners.is_empty() {
        return;
    }

    // Collect type parameters and their bounds (inline + where clause).
    let mut type_params: Vec<(String, Vec<&TypeParamBound>)> = Vec::new();
    let mut const_param_names: Vec<String> = Vec::new();
    for param in &st.generics.params {
        match param {
            GenericParam::Type(tp) => {
                let name = tp.ident.to_string();
                let bounds: Vec<&TypeParamBound> = tp.bounds.iter().collect();
                type_params.push((name, bounds));
            }
            GenericParam::Const(cp) => {
                const_param_names.push(cp.ident.to_string());
            }
            GenericParam::Lifetime(_) => {}
        }
    }
    if let Some(wc) = &st.generics.where_clause {
        for pred in &wc.predicates {
            if let WherePredicate::Type(pt) = pred
                && let Some(ident) = simple_type_ident(&pt.bounded_ty)
                && let Some((_, bounds)) = type_params.iter_mut().find(|(n, _)| n == &ident)
            {
                bounds.extend(pt.bounds.iter());
            }
        }
    }
    if type_params.is_empty() {
        return;
    }
    let mut all_param_names: HashSet<&str> = type_params.iter().map(|(n, _)| n.as_str()).collect();
    all_param_names.extend(const_param_names.iter().map(String::as_str));

    let phantom_params: Vec<&str> = type_params
        .iter()
        .filter(|(p, _)| phantom_inners.iter().any(|ty| type_mentions_ident(ty, p)))
        .map(|(p, _)| p.as_str())
        .collect();
    if phantom_params.is_empty() {
        return;
    }

    let struct_name = st.ident.to_string();
    let line = st.ident.span().start().line;

    // Detect whether this generic struct is a typestate machine.
    let has_concrete_state_impl =
        items_have_concrete_state_impl(all_items, &struct_name, &all_param_names);
    let has_trait_bound = phantom_params.iter().any(|&p| {
        type_params
            .iter()
            .find(|(n, _)| n == p)
            .is_some_and(|(_, b)| !b.is_empty())
    });
    let has_state_param_signal = phantom_params.iter().any(|&p| {
        if p != "S" && p != "State" {
            return false;
        }
        if phantom_inners
            .iter()
            .any(|ty| simple_type_ident(ty).as_deref() == Some(p))
        {
            return true;
        }
        items_instantiate_struct_with_zst(all_items, &struct_name, zst_structs)
    });

    if !(has_concrete_state_impl || has_trait_bound || has_state_param_signal) {
        return;
    }

    *has_generic_typestate = true;

    let push_finding = |findings: &mut Vec<TypestateAuditFinding>,
                        kind: TypestateAuditKind,
                        finding_line: usize,
                        detail: String| {
        findings.push(TypestateAuditFinding {
            kind,
            line: finding_line,
            item_name: struct_name.to_owned(),
            detail,
        });
    };

    if require_inline_mod && !in_non_sealed_mod {
        push_finding(
            findings,
            TypestateAuditKind::UnencapsulatedStruct,
            line,
            format!(
                "typestate struct '{struct_name}' must be encapsulated inside a `mod` boundary (or tag intentional demos with `// typestate-lint: allow`)"
            ),
        );
    }

    if named
        .named
        .iter()
        .any(|f| !matches!(f.vis, Visibility::Inherited))
    {
        push_finding(
            findings,
            TypestateAuditKind::PublicField,
            line,
            format!(
                "typestate struct '{struct_name}' must not expose `pub` fields (or tag intentional demos with `// typestate-lint: allow`)"
            ),
        );
    }

    for inner in &phantom_inners {
        if phantom_params
            .iter()
            .any(|&p| type_mentions_ident(inner, p))
            && !is_bare_fn_type(inner)
        {
            let inner_str = compact_type_display(inner);
            push_finding(
                findings,
                TypestateAuditKind::CovariantPhantomData,
                inner.span().start().line,
                format!(
                    "typestate struct '{struct_name}' uses `PhantomData<{inner_str}>` instead of `PhantomData<fn() -> ...>` (or tag intentional demos with `// typestate-lint: allow`)"
                ),
            );
        }
    }

    let has_resolved_sealed_bound = has_trait_bound
        && has_sealed_trait_bound(
            scope_items,
            &type_params,
            &phantom_params,
            aliases,
            crate_ctx,
        );

    if !has_resolved_sealed_bound {
        let detail = format!(
            "typestate struct '{struct_name}' must bind its state parameter to a `mod sealed` state trait (or tag intentional demos with `// typestate-lint: allow`)"
        );
        findings.push(TypestateAuditFinding {
            kind: TypestateAuditKind::UnsealedStateBound,
            line,
            item_name: struct_name,
            detail,
        });
    }
}

fn is_phantom_data_path(path: &Path, aliases: &HashMap<String, Vec<String>>) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    if last.ident == "PhantomData" {
        return true;
    }
    if path.segments.len() == 1 {
        return crate::ast::alias_resolves_to(&last.ident.to_string(), "PhantomData", aliases);
    }
    false
}

fn extract_phantom_data_inner<'a>(
    ty: &'a Type,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<&'a Type> {
    match ty {
        Type::Group(g) => extract_phantom_data_inner(&g.elem, aliases),
        Type::Paren(p) => extract_phantom_data_inner(&p.elem, aliases),
        Type::Path(tp) if is_phantom_data_path(&tp.path, aliases) => {
            let last = tp.path.segments.last()?;
            if let PathArguments::AngleBracketed(ab) = &last.arguments {
                ab.args.iter().find_map(|arg| match arg {
                    GenericArgument::Type(inner) => Some(inner),
                    _ => None,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_bare_fn_type(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => is_bare_fn_type(&g.elem),
        Type::Paren(p) => is_bare_fn_type(&p.elem),
        Type::BareFn(bf) => matches!(bf.output, ReturnType::Type(_, _)),
        _ => false,
    }
}

pub(super) fn simple_type_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Group(g) => simple_type_ident(&g.elem),
        Type::Paren(p) => simple_type_ident(&p.elem),
        Type::Path(tp) if tp.qself.is_none() && tp.path.segments.len() == 1 => {
            let seg = tp.path.segments.first()?;
            if matches!(seg.arguments, PathArguments::None) {
                Some(seg.ident.to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn type_mentions_ident(ty: &Type, ident: &str) -> bool {
    match ty {
        Type::Group(g) => type_mentions_ident(&g.elem, ident),
        Type::Paren(p) => type_mentions_ident(&p.elem, ident),
        Type::Reference(r) => type_mentions_ident(&r.elem, ident),
        Type::Ptr(p) => type_mentions_ident(&p.elem, ident),
        Type::Slice(s) => type_mentions_ident(&s.elem, ident),
        Type::Array(a) => type_mentions_ident(&a.elem, ident),
        Type::Tuple(t) => t.elems.iter().any(|e| type_mentions_ident(e, ident)),
        Type::BareFn(bf) => {
            bf.inputs
                .iter()
                .any(|inp| type_mentions_ident(&inp.ty, ident))
                || matches!(&bf.output, ReturnType::Type(_, ret) if type_mentions_ident(ret, ident))
        }
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            seg.ident == ident
                || match &seg.arguments {
                    PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                        GenericArgument::Type(inner) => type_mentions_ident(inner, ident),
                        GenericArgument::AssocType(assoc) => type_mentions_ident(&assoc.ty, ident),
                        _ => false,
                    }),
                    PathArguments::Parenthesized(p) => {
                        p.inputs.iter().any(|i| type_mentions_ident(i, ident))
                            || matches!(&p.output, ReturnType::Type(_, ret) if type_mentions_ident(ret, ident))
                    }
                    PathArguments::None => false,
                }
        }),
        _ => false,
    }
}

fn compact_type_display(ty: &Type) -> String {
    let raw = ty.to_token_stream().to_string();
    raw.replace(" < ", "<")
        .replace(" >", ">")
        .replace(" , ", ", ")
        .replace(" :: ", "::")
}

pub(super) fn collect_zst_structs(items: &[&Item]) -> HashSet<String> {
    let mut out = HashSet::new();
    for &item in items {
        match item {
            Item::Struct(st) => {
                let is_zst = match &st.fields {
                    Fields::Unit => true,
                    Fields::Named(n) => n.named.is_empty(),
                    Fields::Unnamed(u) => {
                        u.unnamed.is_empty()
                            || (u.unnamed.len() == 1
                                && matches!(
                                    &u.unnamed[0].ty,
                                    Type::Tuple(t) if t.elems.is_empty()
                                ))
                    }
                };
                if is_zst {
                    out.insert(st.ident.to_string());
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    out.extend(collect_zst_structs(&inner_refs));
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    out.extend(collect_zst_structs(&inner_refs));
                }
            }
            _ => {}
        }
    }
    out
}

fn items_have_concrete_state_impl(
    items: &[&Item],
    struct_name: &str,
    all_param_names: &HashSet<&str>,
) -> bool {
    for &item in items {
        match item {
            Item::Impl(imp) => {
                if impl_has_concrete_arg_for(imp, struct_name, all_param_names) {
                    return true;
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    if items_have_concrete_state_impl(&inner_refs, struct_name, all_param_names) {
                        return true;
                    }
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty()
                    && items_have_concrete_state_impl(&inner_refs, struct_name, all_param_names)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn impl_has_concrete_arg_for(
    imp: &ItemImpl,
    struct_name: &str,
    all_param_names: &HashSet<&str>,
) -> bool {
    let Type::Path(tp) = imp.self_ty.as_ref() else {
        return false;
    };
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if last.ident != struct_name {
        return false;
    }
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    let impl_params: HashSet<String> = imp
        .generics
        .params
        .iter()
        .filter_map(|p| match p {
            GenericParam::Type(t) => Some(t.ident.to_string()),
            GenericParam::Const(c) => Some(c.ident.to_string()),
            GenericParam::Lifetime(_) => None,
        })
        .collect();
    for arg in &ab.args {
        if let GenericArgument::Type(inner) = arg
            && let Some(ident) = simple_type_ident(inner)
            && ident.starts_with(|c: char| c.is_ascii_uppercase())
            && !all_param_names.contains(ident.as_str())
            && !impl_params.contains(&ident)
        {
            return true;
        }
    }
    false
}

fn items_instantiate_struct_with_zst(
    items: &[&Item],
    struct_name: &str,
    zst_structs: &HashSet<String>,
) -> bool {
    if zst_structs.is_empty() {
        return false;
    }
    let mut found = false;
    for &item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    if items_instantiate_struct_with_zst(&inner_refs, struct_name, zst_structs) {
                        return true;
                    }
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty()
                    && items_instantiate_struct_with_zst(&inner_refs, struct_name, zst_structs)
                {
                    return true;
                }
                let ts = func.to_token_stream().to_string();
                if ts.contains(struct_name) {
                    for z in zst_structs {
                        if ts.contains(z.as_str()) {
                            found = true;
                            break;
                        }
                    }
                }
            }
            _ => {
                let ts = item.to_token_stream().to_string();
                if ts.contains(struct_name) {
                    for z in zst_structs {
                        if ts.contains(z.as_str()) {
                            found = true;
                            break;
                        }
                    }
                }
            }
        }
        if found {
            return true;
        }
    }
    false
}

fn has_sealed_trait_bound(
    scope_items: &[&Item],
    type_params: &[(String, Vec<&TypeParamBound>)],
    phantom_params: &[&str],
    aliases: &HashMap<String, Vec<String>>,
    crate_ctx: Option<&CrateTypestateContext>,
) -> bool {
    // Discover all (mod_name, trait_name) inside `mod sealed` / `mod private` in scope_items,
    // querying crate-scoped sibling `mod sealed` / `mod private` traits by reference when provided.
    let mut sealed_pairs: HashMap<&'static str, HashSet<String>> = HashMap::new();
    let crate_pairs = crate_ctx.map(|c| &c.sealed_pairs);
    let mut outer_traits: Vec<(String, &ItemTrait)> = Vec::new();
    let mut imported_sealed: Vec<String> = Vec::new();

    for &item in scope_items {
        match item {
            Item::Mod(m) => {
                let mod_key = if m.ident == "sealed" {
                    Some("sealed")
                } else if m.ident == "private" {
                    Some("private")
                } else {
                    None
                };
                if let Some(mkey) = mod_key
                    && let Some((_, inner)) = &m.content
                {
                    let entry = sealed_pairs.entry(mkey).or_default();
                    for sub in inner {
                        if let Item::Trait(tr) = sub {
                            entry.insert(tr.ident.to_string());
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                outer_traits.push((tr.ident.to_string(), tr));
            }
            _ => {}
        }
    }
    let has_crate_sealed_pairs = crate_pairs.is_some_and(|cp| cp.values().any(|s| !s.is_empty()));
    let has_crate_sealed_traits = crate_ctx.is_some_and(|c| !c.sealed_traits.is_empty());
    if sealed_pairs.values().all(HashSet::is_empty)
        && !has_crate_sealed_pairs
        && !has_crate_sealed_traits
    {
        return false;
    }

    // Direct `use sealed::Trait` or `use sealed::*` in scope_items.
    for &item in scope_items {
        if let Item::Use(u) = item {
            collect_imported_sealed_traits(
                &u.tree,
                None,
                &sealed_pairs,
                crate_pairs,
                &mut imported_sealed,
            );
        }
    }

    let mut sealed_traits: HashSet<&str> = imported_sealed.iter().map(String::as_str).collect();
    if let Some(ctx) = crate_ctx {
        sealed_traits.extend(ctx.sealed_traits.iter().map(String::as_str));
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
                .is_some_and(|set| set.contains(&tr_seg))
                || crate_pairs
                    .and_then(|cp| cp.get(mod_key))
                    .is_some_and(|set| set.contains(&tr_seg));
        }
        false
    };

    // Outer traits whose supertraits or where-clause reference a direct sealed trait.
    for (tname, tr) in &outer_traits {
        if trait_refs_any(tr, &bound_is_direct_sealed, &sealed_traits, aliases) {
            sealed_traits.insert(tname.as_str());
        }
    }

    // Fixed-point propagation across outer traits.
    let mut changed = true;
    while changed && !sealed_traits.is_empty() {
        changed = false;
        for (tname, tr) in &outer_traits {
            if !sealed_traits.contains(tname.as_str())
                && trait_refs_any(tr, &bound_is_direct_sealed, &sealed_traits, aliases)
            {
                sealed_traits.insert(tname.as_str());
                changed = true;
            }
        }
    }

    for &p in phantom_params {
        let Some((_, bounds)) = type_params.iter().find(|(n, _)| n == p) else {
            continue;
        };
        for bound in bounds {
            if let TypeParamBound::Trait(tb) = bound {
                if bound_is_direct_sealed(&tb.path) {
                    return true;
                }
                if let Some(last) = tb.path.segments.last() {
                    let lname = last.ident.to_string();
                    if sealed_traits.contains(lname.as_str())
                        || sealed_traits
                            .iter()
                            .any(|&st| crate::ast::alias_resolves_to(&lname, st, aliases))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub(super) fn collect_imported_sealed_traits(
    tree: &UseTree,
    parent_mod: Option<&str>,
    sealed_pairs: &HashMap<&'static str, HashSet<String>>,
    crate_pairs: Option<&HashMap<&'static str, HashSet<String>>>,
    out: &mut Vec<String>,
) {
    let has_trait = |pm: &str, name: &str| {
        sealed_pairs
            .get(pm)
            .is_some_and(|traits| traits.contains(name))
            || crate_pairs
                .and_then(|cp| cp.get(pm))
                .is_some_and(|traits| traits.contains(name))
    };
    match tree {
        UseTree::Path(p) => {
            let seg = p.ident.to_string();
            collect_imported_sealed_traits(&p.tree, Some(&seg), sealed_pairs, crate_pairs, out);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_imported_sealed_traits(item, parent_mod, sealed_pairs, crate_pairs, out);
            }
        }
        UseTree::Name(n) => {
            if let Some(pm) = parent_mod {
                let name = n.ident.to_string();
                if has_trait(pm, &name) {
                    out.push(name);
                }
            }
        }
        UseTree::Rename(r) => {
            if let Some(pm) = parent_mod
                && has_trait(pm, &r.ident.to_string())
                && r.rename != "_"
            {
                out.push(r.rename.to_string());
            }
        }
        UseTree::Glob(_) => {
            if let Some(pm) = parent_mod {
                if let Some(traits) = sealed_pairs.get(pm) {
                    out.extend(traits.iter().cloned());
                }
                if let Some(traits) = crate_pairs.and_then(|cp| cp.get(pm)) {
                    out.extend(traits.iter().cloned());
                }
            }
        }
    }
}

pub(super) fn trait_refs_any(
    tr: &ItemTrait,
    is_direct: &dyn Fn(&Path) -> bool,
    sealed_traits: &HashSet<&str>,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let check_bound = |b: &TypeParamBound| -> bool {
        if let TypeParamBound::Trait(tb) = b {
            if is_direct(&tb.path) {
                return true;
            }
            if let Some(last) = tb.path.segments.last() {
                let lname = last.ident.to_string();
                if sealed_traits.contains(lname.as_str())
                    || sealed_traits
                        .iter()
                        .any(|&st| crate::ast::alias_resolves_to(&lname, st, aliases))
                {
                    return true;
                }
            }
        }
        false
    };
    if tr.supertraits.iter().any(check_bound) {
        return true;
    }
    tr.generics.where_clause.as_ref().is_some_and(|wc| {
        wc.predicates.iter().any(|pred| match pred {
            WherePredicate::Type(pt) => pt.bounds.iter().any(check_bound),
            _ => false,
        })
    })
}
