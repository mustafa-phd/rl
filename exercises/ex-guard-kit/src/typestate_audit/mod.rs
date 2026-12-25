//! مدقّق تحصين نمط حالات الأنواع (Typestate Hardening) عبر `syn` 2 AST.
//!
//! يحلّ الأسماء المستعارة (`use std::marker::PhantomData as Pd;`) والمسارات المؤهَّلة
//! (`core::marker::PhantomData`) عبر [`ParsedSource`] حتى لا تنفلت البنى غير المغلَّفة
//! أو الحقول العامة أو `PhantomData<S>` المتغاير أو القيود غير المختومة من التدقيق.

mod checks;
use checks::*;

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

