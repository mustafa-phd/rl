//! مدقّق تحصين نمط حالات الأنواع (Typestate Hardening) عبر `syn` 2 AST.
//!
//! يحلّ الأسماء المستعارة (`use std::marker::PhantomData as Pd;`) والمسارات المؤهَّلة
//! (`core::marker::PhantomData`) عبر [`ParsedSource`] حتى لا تنفلت البنى غير المغلَّفة
//! أو الحقول العامة أو `PhantomData<S>` المتغاير أو القيود غير المختومة من التدقيق.

mod checks;
use checks::*;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::spanned::Spanned;
use syn::{
    Fields, GenericArgument, GenericParam, Item, ItemImpl, ItemStruct, ItemTrait, PathArguments,
    ReturnType, Type, TypeParamBound, UseTree, Visibility, WherePredicate,
};

mod crate_context;
mod extra_rules;
mod paired_and_markers;
mod transport;

pub use crate_context::CrateTypestateContext;
use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
pub use extra_rules::audit_typestate_extra;
use paired_and_markers::{
    check_paired_transitions, check_sealed_markers, collect_phantom_data_inners,
};
pub use transport::audit_transport_typestate;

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

/// قاعدة تمرير سياقيّة موحّدة لتحصين نمط حالات الأنواع (`typestate`).
pub const TYPESTATE_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_typestate_rule,
        crate_context: crate::audit_context::AstPassCrateContext::Typestate,
    };

/// يدقّق شجرة [`ParsedSource`] بحثًا عن مخالفات تحصين typestate ويعيدها كـ [`crate::SecurityAuditFinding`].
#[must_use]
pub fn audit_typestate_rule(
    ctx: &crate::AuditContext<'_>,
) -> Vec<crate::security_audit::SecurityAuditFinding> {
    audit_typestate(ctx)
        .into_iter()
        .map(|f| crate::security_audit::SecurityAuditFinding {
            audit: "typestate",
            kind: f.kind.as_str(),
            line: f.line,
            item_name: f.item_name,
            detail: f.detail,
        })
        .collect()
}

/// يدقّق شجرة [`ParsedSource`] بحثًا عن مخالفات تحصين typestate عبر [`crate::AuditContext`].
#[must_use]
pub fn audit_typestate(ctx: &crate::AuditContext<'_>) -> Vec<TypestateAuditFinding> {
    let parsed = ctx.parsed;
    let require_inline_mod = ctx.require_inline_mod;
    let check_sealed_unit_markers = ctx.check_sealed_unit_markers;
    let crate_ctx = ctx.typestate_ctx();
    let skip_cfg_test = ctx.skip_cfg_test();
    let zst_structs = collect_zst_structs(parsed);
    let sealed_index = ScopeSealedIndex::from_parsed(parsed);
    let mut findings = Vec::new();
    let mut has_generic_typestate = false;
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);

    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Struct(st) = item {
            check_generic_typestate_struct(
                st,
                parsed,
                ctx.scope_id,
                ctx.in_non_sealed_mod,
                ctx.aliases,
                ctx.mod_path,
                &zst_structs,
                &sealed_index,
                require_inline_mod,
                crate_ctx,
                &mut has_generic_typestate,
                &mut findings,
            );
        }
    });

    // 2. Non-generic paired typestate transitions (Src::fn(self) -> Dst)
    check_paired_transitions(parsed, require_inline_mod, skip_cfg_test, &mut findings);

    // 3. Sealed typestate markers must use `pub struct Name(());`
    let crate_has_typestate = crate_ctx.is_some_and(|c| c.has_generic_typestate);
    if check_sealed_unit_markers && (has_generic_typestate || crate_has_typestate) {
        check_sealed_markers(parsed, crate_ctx, skip_cfg_test, &mut findings);
    }

    findings
}

pub(super) fn has_generic_typestate_in_parsed(
    parsed: &ParsedSource,
    zst_structs: &HashSet<String>,
) -> bool {
    let sealed_index = ScopeSealedIndex::from_parsed(parsed);
    let mut dummy_findings = Vec::new();
    let mut found = false;
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if found {
            return;
        }
        if let Item::Struct(st) = item {
            check_generic_typestate_struct(
                st,
                parsed,
                ctx.scope_id,
                true,
                ctx.aliases,
                ctx.mod_path,
                zst_structs,
                &sealed_index,
                false,
                None,
                &mut found,
                &mut dummy_findings,
            );
        }
    });
    found
}

fn collect_struct_type_params(
    st: &ItemStruct,
) -> (Vec<(String, Vec<&TypeParamBound>)>, Vec<String>) {
    let mut type_params: Vec<(String, Vec<&TypeParamBound>)> = Vec::new();
    let mut const_param_names: Vec<String> = Vec::new();
    for param in &st.generics.params {
        match param {
            GenericParam::Type(tp) => {
                type_params.push((
                    ex_ast_core::shared::ident_to_owned(&tp.ident),
                    tp.bounds.iter().collect(),
                ));
            }
            GenericParam::Const(cp) => {
                const_param_names.push(ex_ast_core::shared::ident_to_owned(&cp.ident));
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
    (type_params, const_param_names)
}

#[allow(clippy::too_many_arguments)]
fn emit_typestate_findings(
    st: &ItemStruct,
    struct_name: String,
    line: usize,
    in_non_sealed_mod: bool,
    require_inline_mod: bool,
    phantom_inners: &[(Cow<'_, Type>, usize)],
    phantom_params: &[&str],
    has_resolved_sealed_bound: bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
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

    if st
        .fields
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

    for (inner, inner_line) in phantom_inners {
        if phantom_params
            .iter()
            .any(|&p| type_mentions_ident(inner.as_ref(), p))
            && !is_bare_fn_type(inner.as_ref())
        {
            let inner_str = compact_type_display(inner.as_ref());
            push_finding(
                findings,
                TypestateAuditKind::CovariantPhantomData,
                *inner_line,
                format!(
                    "typestate struct '{struct_name}' uses `PhantomData<{inner_str}>` instead of `PhantomData<fn() -> ...>` (or tag intentional demos with `// typestate-lint: allow`)"
                ),
            );
        }
    }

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

#[allow(clippy::too_many_arguments)]
fn check_generic_typestate_struct(
    st: &ItemStruct,
    parsed: &ParsedSource,
    scope_id: usize,
    in_non_sealed_mod: bool,
    aliases: &HashMap<String, Vec<String>>,
    mod_path: &[String],
    zst_structs: &HashSet<String>,
    sealed_index: &ScopeSealedIndex<'_>,
    require_inline_mod: bool,
    crate_ctx: Option<&CrateTypestateContext>,
    has_generic_typestate: &mut bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    if matches!(st.fields, Fields::Unit) || st.generics.params.is_empty() {
        return;
    }

    let resolver = parsed.local_type_resolver();
    let mut phantom_inners: Vec<(Cow<'_, Type>, usize)> = Vec::new();
    for field in &st.fields {
        let field_line = field.span().start().line.max(1);
        let mut visiting = HashSet::new();
        collect_phantom_data_inners(
            &field.ty,
            resolver,
            mod_path,
            aliases,
            field_line,
            &mut visiting,
            0,
            &mut phantom_inners,
        );
    }
    if phantom_inners.is_empty() {
        return;
    }

    let (type_params, const_param_names) = collect_struct_type_params(st);
    if type_params.is_empty() {
        return;
    }
    let mut all_param_names: HashSet<&str> = type_params.iter().map(|(n, _)| n.as_str()).collect();
    all_param_names.extend(const_param_names.iter().map(String::as_str));

    let phantom_params: Vec<&str> = type_params
        .iter()
        .filter(|(p, _)| {
            phantom_inners
                .iter()
                .any(|(ty, _)| type_mentions_ident(ty.as_ref(), p))
        })
        .map(|(p, _)| p.as_str())
        .collect();
    if phantom_params.is_empty() {
        return;
    }

    let struct_name = ex_ast_core::shared::ident_to_owned(&st.ident);
    let line = st.ident.span().start().line;

    // Detect whether this generic struct is a typestate machine.
    let has_concrete_state_impl =
        items_have_concrete_state_impl(parsed, &struct_name, &all_param_names);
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
            .any(|(ty, _)| simple_type_ident(ty.as_ref()).as_deref() == Some(p))
        {
            return true;
        }
        items_instantiate_struct_with_zst(parsed, &struct_name, zst_structs)
    });

    if !(has_concrete_state_impl || has_trait_bound || has_state_param_signal) {
        return;
    }

    *has_generic_typestate = true;

    let has_resolved_sealed_bound = has_trait_bound
        && has_sealed_trait_bound(
            scope_id,
            sealed_index,
            &type_params,
            &phantom_params,
            aliases,
            crate_ctx,
        );

    emit_typestate_findings(
        st,
        struct_name,
        line,
        in_non_sealed_mod,
        require_inline_mod,
        &phantom_inners,
        &phantom_params,
        has_resolved_sealed_bound,
        findings,
    );
}
