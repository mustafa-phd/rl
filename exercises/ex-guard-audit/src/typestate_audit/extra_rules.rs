//! AST rules for affine `LeasedJob`/Level 20 capabilities, Wave 10C typestate
//! builder/private_bounds/Default guards, and sealed-typestate extra rules.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, attrs_is_test_only, walk_expanded_items};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, last_type_ident, line_of, with_stripped_ident,
};
use quote::ToTokens;
use syn::{
    Fields, GenericParam, Item, ItemMod, ItemStruct, ItemTrait, Type, TypeParamBound, Visibility,
    WherePredicate,
};

fn meta_has_derive(meta: &syn::Meta, target: &str) -> bool {
    let syn::Meta::List(ml) = meta else {
        return false;
    };
    if ml.path.is_ident("derive") {
        return ml
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
            )
            .is_ok_and(|ps| {
                ps.iter().any(|p| {
                    p.segments
                        .last()
                        .is_some_and(|s| ident_eq_raw(&s.ident, target))
                })
            });
    }
    ml.path.is_ident("cfg_attr")
        && ml
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .is_ok_and(|ms| ms.iter().skip(1).any(|m| meta_has_derive(m, target)))
}

fn attrs_has_derive(attrs: &[syn::Attribute], target: &str) -> bool {
    attrs.iter().any(|a| meta_has_derive(&a.meta, target))
}

use crate::AuditContext;
use crate::security_audit::SecurityAuditFinding;

const LEVEL20_AFFINE_TOKENS: &[&str] = &[
    "ZeroTrustAccessToken",
    "S3PresignedEnvelope",
    "Http2StreamGuard",
    "Http2ResetGuard",
    "DhcpLease",
    "QueueLease",
    "MultipartUploadGuard",
    "QuicPathMigration",
];

const LEVEL20_PRIVATE_FIELD_TYPES: &[&str] = &[
    "QueueLease",
    "MultipartUploadGuard",
    "Http2StreamGuard",
    "Http2ResetGuard",
    "ZeroTrustAccessToken",
    "S3PresignedEnvelope",
    "DhcpLease",
    "BackendNode",
];

fn is_attested_name(name: &str) -> bool {
    const UNVAL: &str = "Pending Draft Raw Unverified Unvalidated Input Unchecked";
    const EXACT: &str = "Signed Verified Authenticated Authorized Validated Approved Attested Sealed Committed Settled Trusted Checked Certified Sanitized Confirmed Paid Shipped Active Ready Established HandshakeComplete Elevated";
    const CONTAINS: &str = "Verified Signed Authenticated Authorized Validated Attested Sealed";
    if UNVAL.split_ascii_whitespace().any(|p| name.starts_with(p)) {
        return false;
    }
    EXACT.split_ascii_whitespace().any(|w| w == name)
        || CONTAINS.split_ascii_whitespace().any(|s| name.contains(s))
}

fn fields_have_pub(fields: &Fields) -> bool {
    match fields {
        Fields::Named(nf) => nf
            .named
            .iter()
            .any(|f| !matches!(f.vis, Visibility::Inherited)),
        Fields::Unnamed(uf) => uf
            .unnamed
            .iter()
            .any(|f| !matches!(f.vis, Visibility::Inherited)),
        Fields::Unit => false,
    }
}

fn fields_mention_phantom_data(fields: &Fields) -> bool {
    let check_ty = |ty: &Type| {
        ty.to_token_stream()
            .to_string()
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|tok| tok == "PhantomData")
    };
    match fields {
        Fields::Named(nf) => nf.named.iter().any(|f| check_ty(&f.ty)),
        Fields::Unnamed(uf) => uf.unnamed.iter().any(|f| check_ty(&f.ty)),
        Fields::Unit => false,
    }
}

fn is_unit_type(ty: &Type) -> bool {
    matches!(ty, Type::Tuple(tt) if tt.elems.is_empty())
}

fn where_bounds_type_param(generics: &syn::Generics, pname: &str) -> bool {
    let Some(wc) = &generics.where_clause else {
        return false;
    };
    wc.predicates.iter().any(|pred| {
        let WherePredicate::Type(pt) = pred else {
            return false;
        };
        let Type::Path(tp) = &pt.bounded_ty else {
            return false;
        };
        tp.qself.is_none()
            && tp.path.segments.len() == 1
            && ident_eq_raw(&tp.path.segments[0].ident, pname)
            && !pt.bounds.is_empty()
    })
}

fn unbounded_type_params(generics: &syn::Generics) -> Vec<String> {
    let mut out = Vec::new();
    for p in &generics.params {
        if let GenericParam::Type(tp) = p {
            let pname = ident_to_owned_stripped(&tp.ident);
            if tp.bounds.is_empty() && !where_bounds_type_param(generics, &pname) {
                out.push(pname);
            }
        }
    }
    out
}

fn find_private_bound_in_bounds<'a>(
    bounds: impl Iterator<Item = &'a TypeParamBound>,
) -> Option<String> {
    for b in bounds {
        if let TypeParamBound::Trait(tb) = b
            && tb.path.segments.len() >= 2
        {
            let first = ident_to_owned_stripped(&tb.path.segments[0].ident);
            if matches!(first.as_str(), "sealed" | "private") {
                let second = ident_to_owned_stripped(&tb.path.segments[1].ident);
                return Some(format!("{first}::{second}"));
            }
        }
    }
    None
}

fn find_private_bound_path(generics: &syn::Generics) -> Option<String> {
    for p in &generics.params {
        if let GenericParam::Type(tp) = p
            && let Some(pb) = find_private_bound_in_bounds(tp.bounds.iter())
        {
            return Some(pb);
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let WherePredicate::Type(pt) = pred
                && let Some(pb) = find_private_bound_in_bounds(pt.bounds.iter())
            {
                return Some(pb);
            }
        }
    }
    None
}

fn has_type_params(generics: &syn::Generics) -> bool {
    generics
        .params
        .iter()
        .any(|p| matches!(p, GenericParam::Type(_)))
}

fn has_any_bounded_type_param(generics: &syn::Generics) -> bool {
    generics
        .params
        .iter()
        .any(|p| matches!(p, GenericParam::Type(tp) if !tp.bounds.is_empty()))
}

fn is_public_unit_unset(st: &ItemStruct) -> bool {
    if !matches!(st.vis, Visibility::Public(_)) || !ident_eq_raw(&st.ident, "Unset") {
        return false;
    }
    match &st.fields {
        Fields::Unit => true,
        Fields::Named(nf) => nf.named.is_empty(),
        Fields::Unnamed(uf) => {
            uf.unnamed.is_empty()
                || (uf.unnamed.len() == 1
                    && !matches!(uf.unnamed[0].vis, Visibility::Inherited)
                    && is_unit_type(&uf.unnamed[0].ty))
        }
    }
}

fn push_ts(
    findings: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    findings.push(SecurityAuditFinding {
        audit: "typestate_extra",
        kind,
        line,
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

fn check_wave10c_struct(
    st: &ItemStruct,
    has_mod_boundary: bool,
    has_sealed_mod: bool,
    has_public_unit_unset: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let line = line_of(st.ident.span());
    with_stripped_ident(&st.ident, |name| {
        if name == "Builder" && has_type_params(&st.generics) {
            if !has_mod_boundary {
                push_ts(
                    findings,
                    "wave10c_builder_no_mod",
                    line,
                    name,
                    "typestate builder 'Builder' must be encapsulated inside a `mod` boundary (or tag intentional demos with `// typestate-lint: allow`)",
                );
            }
            if !has_sealed_mod {
                push_ts(
                    findings,
                    "wave10c_builder_no_sealed_mod",
                    line,
                    name,
                    "typestate builder 'Builder' must seal its state parameters via `mod sealed` and a public `sealed::Sealed` supertrait (or tag intentional demos with `// typestate-lint: allow`)",
                );
            } else {
                let unbounded = unbounded_type_params(&st.generics);
                if !unbounded.is_empty() {
                    push_ts(
                        findings,
                        "wave10c_builder_unbounded",
                        line,
                        name,
                        format!(
                            "typestate builder 'Builder' has unbounded state parameter(s) ({}); bind them to a `mod sealed` trait (or tag intentional demos with `// typestate-lint: allow`)",
                            unbounded.join(", ")
                        ),
                    );
                }
            }
            if has_public_unit_unset {
                push_ts(
                    findings,
                    "wave10c_public_unit_unset",
                    line,
                    "Unset",
                    "typestate builder marker 'Unset' must use a private-field zero-byte tuple `pub struct Unset(());` instead of a publicly constructible marker",
                );
            }
        }

        if matches!(st.vis, Visibility::Public(_))
            && has_type_params(&st.generics)
            && let Some(pb) = find_private_bound_path(&st.generics)
        {
            push_ts(
                findings,
                "wave10c_private_bounds",
                line,
                name,
                format!(
                    "`pub struct {name}` bounds a generic parameter directly on private trait `{pb}` (`private_bounds`); expose a public sealed supertrait `pub trait State: sealed::Sealed {{}}` instead"
                ),
            );
        }

        if attrs_has_derive(&st.attrs, "Default")
            && has_type_params(&st.generics)
            && (fields_mention_phantom_data(&st.fields)
                || (has_sealed_mod && has_any_bounded_type_param(&st.generics)))
        {
            push_ts(
                findings,
                "wave10c_derive_default",
                line,
                name,
                format!(
                    "affine typestate handle '{name}' must not derive `Default`; provide an explicit constructor (e.g., `new()`) on the initial state instead (or tag intentional demos with `// typestate-lint: allow`)"
                ),
            );
        }

        if name == "Order" && has_type_params(&st.generics) {
            let generics_str = st
                .generics
                .params
                .iter()
                .map(|p| p.to_token_stream().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let bounded = unbounded_type_params(&st.generics).is_empty();
            let has_phantom = fields_mention_phantom_data(&st.fields);
            let has_pub = fields_have_pub(&st.fields);
            match &st.fields {
                Fields::Unnamed(uf) => {
                    if !has_phantom || has_pub || !bounded || !has_sealed_mod {
                        let inner_str = uf
                            .unnamed
                            .iter()
                            .map(|f| f.to_token_stream().to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        push_ts(
                            findings,
                            "sealed_order_tuple",
                            line,
                            name,
                            format!(
                                "sealed-typestate lint: `struct Order<{generics_str}>({inner_str})` exposes an unsealed or public-field state handle; seal the state trait via `mod sealed`, bind `S: State`, and store `PhantomData<S>` with private fields"
                            ),
                        );
                    }
                }
                Fields::Named(_) => {
                    if has_pub || !has_phantom || !bounded || !has_sealed_mod {
                        push_ts(
                            findings,
                            "sealed_order_brace",
                            line,
                            name,
                            format!(
                                "sealed-typestate lint: `struct Order<{generics_str}>` must keep all fields private, include `PhantomData`, bind its state parameter to a sealed trait (e.g., `S: State`), and define `mod sealed` in scope"
                            ),
                        );
                    }
                }
                Fields::Unit => {}
            }
        }
    });
}

fn check_affine_struct(st: &ItemStruct, findings: &mut Vec<SecurityAuditFinding>) {
    let line = line_of(st.ident.span());
    with_stripped_ident(&st.ident, |name| {
        if name == "LeasedJob" {
            if attrs_has_derive(&st.attrs, "Clone") {
                push_ts(
                    findings,
                    "leased_job_clone_derive",
                    line,
                    name,
                    "typestate lint: affine `LeasedJob` must not derive `Clone`; keep `LeasedJob` move-only so terminal lease transitions consume it once",
                );
            }
            if fields_have_pub(&st.fields) {
                push_ts(
                    findings,
                    "leased_job_pub_fields",
                    line,
                    name,
                    "typestate lint: affine `LeasedJob` must keep all fields private (expose read-only getters and crate-private `lease_token()`) to prevent forgery",
                );
            }
        }

        if LEVEL20_AFFINE_TOKENS.contains(&name) {
            for forbidden in ["Copy", "Clone"] {
                if attrs_has_derive(&st.attrs, forbidden) {
                    push_ts(
                        findings,
                        "level20_affine_copy_clone_derive",
                        line,
                        name,
                        format!(
                            "typestate lint: affine `{name}` must not derive `{forbidden}`; keep verified capabilities move-only so single-use ownership is enforced at compile time"
                        ),
                    );
                }
            }
        }

        if LEVEL20_PRIVATE_FIELD_TYPES.contains(&name) && fields_have_pub(&st.fields) {
            push_ts(
                findings,
                "level20_private_fields",
                line,
                name,
                format!(
                    "typestate lint: `{name}` must keep all fields private to protect security and state-machine invariants from external mutation"
                ),
            );
        }
    });
}

fn check_attested_tuple_in_mod(
    m: &ItemMod,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    with_stripped_ident(&m.ident, |mod_name| {
        if matches!(mod_name, "sealed" | "private") {
            return;
        }
        let Some((_, items)) = &m.content else {
            return;
        };
        for it in items {
            let Item::Struct(st) = it else {
                continue;
            };
            if skip_cfg_test && attrs_is_test_only(&st.attrs) {
                continue;
            }
            let Fields::Unnamed(uf) = &st.fields else {
                continue;
            };
            if !fields_have_pub(&st.fields) {
                continue;
            }
            if uf.unnamed.len() == 1 && is_unit_type(&uf.unnamed[0].ty) {
                continue;
            }
            with_stripped_ident(&st.ident, |name| {
                if is_attested_name(name) {
                    push_ts(
                        findings,
                        "sealed_attested_tuple_pub",
                        line_of(st.ident.span()),
                        name,
                        format!(
                            "sealed-typestate lint: attested tuple struct `pub struct {name}(pub ...)` inside `mod {mod_name}` exposes a `pub` inner field allowing callers to forge attested state; keep inner fields private"
                        ),
                    );
                }
            });
        }
    });
}

fn check_can_rw_trait(tr: &ItemTrait, findings: &mut Vec<SecurityAuditFinding>) {
    if !matches!(tr.vis, Visibility::Public(_)) {
        return;
    }
    with_stripped_ident(&tr.ident, |name| {
        if !matches!(name, "CanRead" | "CanWrite") {
            return;
        }
        let has_sealed = tr.supertraits.iter().any(|b| {
            matches!(b, TypeParamBound::Trait(tb) if tb.path.segments.last().is_some_and(|s| ident_eq_raw(&s.ident, "Sealed")))
        });
        if !has_sealed {
            push_ts(
                findings,
                "sealed_can_rw_trait",
                line_of(tr.ident.span()),
                name,
                format!(
                    "sealed-typestate lint: `pub trait {name}` must be sealed via a private `sealed::Sealed` supertrait so external crates cannot forge register capabilities"
                ),
            );
        }
    });
}

/// Audits affine `LeasedJob` / Level 20 capability tokens, Wave 10C typestate rules,
/// and sealed typestate extra rules via `syn` 2 AST.
#[must_use]
pub fn audit_typestate_extra(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let skip_cfg_test = ctx.skip_cfg_test();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut has_mod_boundary = false;
    let mut has_sealed_mod = false;
    let mut has_public_unit_unset = false;

    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Mod(m) => {
            if !(skip_cfg_test && attrs_is_test_only(&m.attrs)) && m.content.is_some() {
                has_mod_boundary = true;
                let mname = ident_to_owned_stripped(&m.ident);
                if matches!(mname.as_str(), "sealed" | "private") {
                    has_sealed_mod = true;
                }
            }
        }
        Item::Struct(st)
            if !(skip_cfg_test && attrs_is_test_only(&st.attrs)) && is_public_unit_unset(st) =>
        {
            has_public_unit_unset = true;
        }
        _ => {}
    });

    let mut findings = Vec::new();
    let mut seen_leased_clone_impl = false;
    let mut seen_l20_impls: HashSet<(&'static str, &'static str)> = HashSet::new();

    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Struct(st) => {
            if !(skip_cfg_test && attrs_is_test_only(&st.attrs)) {
                check_affine_struct(st, &mut findings);
                check_wave10c_struct(
                    st,
                    has_mod_boundary,
                    has_sealed_mod,
                    has_public_unit_unset,
                    &mut findings,
                );
            }
        }
        Item::Mod(m) => {
            if !(skip_cfg_test && attrs_is_test_only(&m.attrs)) {
                check_attested_tuple_in_mod(m, skip_cfg_test, &mut findings);
            }
        }
        Item::Trait(tr) => {
            if !(skip_cfg_test && attrs_is_test_only(&tr.attrs)) {
                check_can_rw_trait(tr, &mut findings);
            }
        }
        Item::Impl(imp) => {
            if skip_cfg_test && attrs_is_test_only(&imp.attrs) {
                return;
            }
            let Some((_, trait_path, _)) = &imp.trait_ else {
                return;
            };
            let Some(trait_last) = trait_path.segments.last() else {
                return;
            };
            let Some(owner_ident) = last_type_ident(&imp.self_ty) else {
                return;
            };
            let line = imp.impl_token.span.start().line.max(1);
            with_stripped_ident(owner_ident, |owner| {
                if owner == "LeasedJob"
                    && ident_eq_raw(&trait_last.ident, "Clone")
                    && !seen_leased_clone_impl
                {
                    seen_leased_clone_impl = true;
                    push_ts(
                        &mut findings,
                        "leased_job_clone_impl",
                        line,
                        owner,
                        "typestate lint: affine `LeasedJob` must not implement `Clone`; keep `LeasedJob` move-only so terminal lease transitions consume it once",
                    );
                }
                if let Some(&l20_tok) = LEVEL20_AFFINE_TOKENS.iter().find(|&&tok| tok == owner)
                    && let Some(tr) = ["Copy", "Clone"]
                        .into_iter()
                        .find(|t| ident_eq_raw(&trait_last.ident, t))
                    && seen_l20_impls.insert((l20_tok, tr))
                {
                    push_ts(
                        &mut findings,
                        "level20_affine_copy_clone_impl",
                        line,
                        l20_tok,
                        format!(
                            "typestate lint: affine `{l20_tok}` must not implement `{tr}`; keep verified capabilities move-only so single-use ownership is enforced at compile time"
                        ),
                    );
                }
            });
        }
        _ => {}
    });

    findings
}
