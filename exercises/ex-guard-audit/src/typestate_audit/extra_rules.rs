//! AST rules for affine `LeasedJob`/Level 20 capabilities, Wave 10C typestate
//! builder/private_bounds/Default guards, and sealed-typestate extra rules.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, attrs_is_test_only, walk_expanded_items};
use ex_ast_core::shared::{
    format_tokens_display, has_derive_attr, ident_eq_raw, ident_to_owned_stripped, last_type_ident,
    line_of, type_mentions_ident, with_stripped_ident,
};
use syn::{
    Fields, GenericParam, Item, ItemMod, ItemStruct, ItemTrait, Type, TypeParamBound, Visibility,
    WherePredicate,
};

use crate::AuditContext;
use crate::security_audit::{FindingSink, SecurityAuditFinding};

const AUDIT: &str = "typestate_extra";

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
    match fields {
        Fields::Named(nf) => nf
            .named
            .iter()
            .any(|f| type_mentions_ident(&f.ty, "PhantomData")),
        Fields::Unnamed(uf) => uf
            .unnamed
            .iter()
            .any(|f| type_mentions_ident(&f.ty, "PhantomData")),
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
            && tp
                .path
                .segments
                .first()
                .is_some_and(|s| ident_eq_raw(&s.ident, pname))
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
            && let (Some(seg0), Some(seg1)) =
                (tb.path.segments.first(), tb.path.segments.iter().nth(1))
        {
            let first = ident_to_owned_stripped(&seg0.ident);
            if matches!(first.as_str(), "sealed" | "private") {
                let second = ident_to_owned_stripped(&seg1.ident);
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
                    && uf.unnamed.first().is_some_and(|f| {
                        !matches!(f.vis, Visibility::Inherited) && is_unit_type(&f.ty)
                    }))
        }
    }
}

fn check_wave10c_struct(
    st: &ItemStruct,
    has_mod_boundary: bool,
    has_sealed_mod: bool,
    has_public_unit_unset: bool,
    sink: &mut FindingSink<'_>,
) {
    let line = line_of(st.ident.span());
    with_stripped_ident(&st.ident, |name| {
        if name == "Builder" && has_type_params(&st.generics) {
            if !has_mod_boundary {
                sink.push(
                    "wave10c_builder_no_mod",
                    line,
                    name,
                    "typestate builder 'Builder' must be encapsulated inside a `mod` boundary (or tag intentional demos with `// typestate-lint: allow`)",
                );
            }
            if !has_sealed_mod {
                sink.push(
                    "wave10c_builder_no_sealed_mod",
                    line,
                    name,
                    "typestate builder 'Builder' must seal its state parameters via `mod sealed` and a public `sealed::Sealed` supertrait (or tag intentional demos with `// typestate-lint: allow`)",
                );
            } else {
                let unbounded = unbounded_type_params(&st.generics);
                if !unbounded.is_empty() {
                    sink.push(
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
                sink.push(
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
            sink.push(
                "wave10c_private_bounds",
                line,
                name,
                format!(
                    "`pub struct {name}` bounds a generic parameter directly on private trait `{pb}` (`private_bounds`); expose a public sealed supertrait `pub trait State: sealed::Sealed {{}}` instead"
                ),
            );
        }

        if has_derive_attr(&st.attrs, "Default")
            && has_type_params(&st.generics)
            && (fields_mention_phantom_data(&st.fields)
                || (has_sealed_mod && has_any_bounded_type_param(&st.generics)))
        {
            sink.push(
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
                .map(format_tokens_display)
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
                            .map(format_tokens_display)
                            .collect::<Vec<_>>()
                            .join(", ");
                        sink.push(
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
                        sink.push(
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

fn check_affine_struct(st: &ItemStruct, sink: &mut FindingSink<'_>) {
    let line = line_of(st.ident.span());
    with_stripped_ident(&st.ident, |name| {
        if name == "LeasedJob" {
            if has_derive_attr(&st.attrs, "Clone") {
                sink.push(
                    "leased_job_clone_derive",
                    line,
                    name,
                    "typestate lint: affine `LeasedJob` must not derive `Clone`; keep `LeasedJob` move-only so terminal lease transitions consume it once",
                );
            }
            if fields_have_pub(&st.fields) {
                sink.push(
                    "leased_job_pub_fields",
                    line,
                    name,
                    "typestate lint: affine `LeasedJob` must keep all fields private (expose read-only getters and crate-private `lease_token()`) to prevent forgery",
                );
            }
        }

        if LEVEL20_AFFINE_TOKENS.contains(&name) {
            for forbidden in ["Copy", "Clone"] {
                if has_derive_attr(&st.attrs, forbidden) {
                    sink.push(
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
            sink.push(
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

fn check_attested_tuple_in_mod(m: &ItemMod, skip_cfg_test: bool, sink: &mut FindingSink<'_>) {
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
            if uf.unnamed.len() == 1 && uf.unnamed.first().is_some_and(|f| is_unit_type(&f.ty)) {
                continue;
            }
            with_stripped_ident(&st.ident, |name| {
                if is_attested_name(name) {
                    sink.push(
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

fn check_can_rw_trait(tr: &ItemTrait, sink: &mut FindingSink<'_>) {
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
            sink.push(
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
    let mut sink = FindingSink::new(AUDIT, &mut findings);
    let mut seen_leased_clone_impl = false;
    let mut seen_l20_impls: HashSet<(&'static str, &'static str)> = HashSet::new();

    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Struct(st) => {
            if !(skip_cfg_test && attrs_is_test_only(&st.attrs)) {
                check_affine_struct(st, &mut sink);
                check_wave10c_struct(
                    st,
                    has_mod_boundary,
                    has_sealed_mod,
                    has_public_unit_unset,
                    &mut sink,
                );
            }
        }
        Item::Mod(m) => {
            if !(skip_cfg_test && attrs_is_test_only(&m.attrs)) {
                check_attested_tuple_in_mod(m, skip_cfg_test, &mut sink);
            }
        }
        Item::Trait(tr) => {
            if !(skip_cfg_test && attrs_is_test_only(&tr.attrs)) {
                check_can_rw_trait(tr, &mut sink);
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
                    sink.push(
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
                    sink.push(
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
