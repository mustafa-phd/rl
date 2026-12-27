//! قواعد تكميلية لـ `primitive_policy_enums` و`ttl_store_hygiene`
//! (حقول/معاملات `bool` في السياسات، `.expect(` داخل `HttpsIssuer`،
//! `.unwrap()`/`.expect()` على `try_new`، `impl ZeroizeOnDrop` الفارغ بلا `Drop`،
//! ومعاملات `impl Into<String>` لمفاتيح TTL المُجزَّأة).

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{LocalTypeResolver, strip_raw_ident, unwrap_type_parens_groups};
use syn::spanned::Spanned;
use syn::{Expr, FnArg, GenericArgument, ImplItem, Item, Pat, PathArguments, Type, TypeParamBound};

use super::ttl_try_new::scan_ttl_try_new_in_items;
use super::{
    WalkNode, is_skipped_prod_attrs, line_of, type_root_ident_str, walk_block_nodes,
    walk_items_prod,
};
use crate::security_audit::SecurityAuditFinding;

const BOOL_FORBIDDEN_POLICY_STRUCTS: &[&str] =
    &["CacheKeyPolicy", "JwtHeaderPolicy", "GraphQlGuardPolicy"];
const BOOL_FORBIDDEN_POLICY_FNS: &[&str] = &["split_jwt_parts", "sanitize_graphql_error"];
const CORS_BOOL_FORBIDDEN_METHODS: &[&str] = &["new", "allow_credentials", "with_credentials"];

const TTL_HASHED_KEY_PARAMS: &[&str] = &[
    "key",
    "state",
    "selector",
    "cred_id",
    "credential_id",
    "challenge",
    "jti",
    "nonce",
    "idempotency_key",
    "client_ip",
    "account",
    "token_id",
    "raw_token",
];

fn type_is_raw_bool_inner(
    ty: &Type,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    resolver.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
        Type::Reference(r) => type_is_raw_bool_inner(&r.elem, resolver, v),
        Type::Path(tp) => tp.qself.is_none() && tp.path.is_ident("bool"),
        _ => false,
    })
}

fn type_is_raw_bool(ty: &Type, resolver: &LocalTypeResolver<'_>) -> bool {
    type_is_raw_bool_inner(ty, resolver, &mut HashSet::new())
}

fn bound_is_into_string(bound: &TypeParamBound, resolver: &LocalTypeResolver<'_>) -> bool {
    let TypeParamBound::Trait(tb) = bound else {
        return false;
    };
    let Some(last) = tb.path.segments.last() else {
        return false;
    };
    if last.ident != "Into" {
        return false;
    }
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    ab.args.iter().any(|arg| {
        let GenericArgument::Type(inner) = arg else {
            return false;
        };
        resolver.type_matches_resolved(inner, &mut HashSet::new(), &mut |resolved, _| {
            matches!(
                resolved,
                Type::Path(tp) if tp.qself.is_none() && tp.path.segments.last().is_some_and(|s| s.ident == "String")
            )
        })
    })
}

fn type_is_impl_into_string(
    ty: &Type,
    sig_generics: &syn::Generics,
    impl_generics: &syn::Generics,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    match unwrap_type_parens_groups(ty) {
        Type::ImplTrait(it) => it
            .bounds
            .iter()
            .any(|bound| bound_is_into_string(bound, resolver)),
        Type::Path(tp) if tp.qself.is_none() => {
            let Some(ident) = tp.path.get_ident() else {
                return false;
            };
            let param_name = strip_raw_ident(ident);
            LocalTypeResolver::any_bound_for_type_param(sig_generics, &param_name, |b| {
                bound_is_into_string(b, resolver)
            }) || LocalTypeResolver::any_bound_for_type_param(impl_generics, &param_name, |b| {
                bound_is_into_string(b, resolver)
            })
        }
        _ => false,
    }
}

fn check_sig_raw_bool_params(
    sig: &syn::Signature,
    item_label: &str,
    resolver: &LocalTypeResolver<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for input in &sig.inputs {
        if let FnArg::Typed(pt) = input
            && type_is_raw_bool(&pt.ty, resolver)
        {
            let param_name = match pt.pat.as_ref() {
                Pat::Ident(pi) => pi.ident.to_string(),
                _ => "_".to_owned(),
            };
            findings.push(SecurityAuditFinding {
                line: line_of(pt.span()),
                kind: "policy_fn_raw_bool_param",
                item_name: format!("{item_label}::{param_name}"),
                detail: format!(
                    "security policy API `{item_label}` takes raw `bool` parameter `{param_name}`; use an explicit enum instead"
                ),
                audit: "primitive_policy_enums",
            });
        }
    }
}

pub(super) fn audit_policy_bool_and_issuer_expect(
    parsed: &ParsedSource,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let resolver = LocalTypeResolver::from_file(parsed.file());
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default(),
        &mut |item, _ctx| match item {
            Item::Struct(st) => {
                let name = st.ident.to_string();
                if BOOL_FORBIDDEN_POLICY_STRUCTS.contains(&name.as_str()) {
                    for f in &st.fields {
                        if type_is_raw_bool(&f.ty, &resolver) {
                            let fname = f
                                .ident
                                .as_ref()
                                .map_or_else(|| "field".to_owned(), ToString::to_string);
                            findings.push(SecurityAuditFinding {
                                line: line_of(f.span()),
                                kind: "policy_struct_raw_bool_field",
                                item_name: format!("{name}::{fname}"),
                                detail: format!(
                                    "policy struct `{name}` has raw `bool` field `{fname}`; use an explicit enum"
                                ),
                                audit: "primitive_policy_enums",
                            });
                        }
                    }
                }
            }
            Item::Fn(func) => {
                let name = func.sig.ident.to_string();
                if BOOL_FORBIDDEN_POLICY_FNS.contains(&name.as_str()) {
                    check_sig_raw_bool_params(&func.sig, &name, &resolver, findings);
                }
            }
            Item::Impl(imp) => {
                let Some(ty_name) = type_root_ident_str(&imp.self_ty) else {
                    return;
                };
                if ty_name == "CorsAllowOrigin" {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii
                            && !is_skipped_prod_attrs(&m.attrs)
                        {
                            let mname = m.sig.ident.to_string();
                            if CORS_BOOL_FORBIDDEN_METHODS.contains(&mname.as_str()) {
                                check_sig_raw_bool_params(
                                    &m.sig,
                                    &format!("CorsAllowOrigin::{mname}"),
                                    &resolver,
                                    findings,
                                );
                            }
                        }
                    }
                } else if ty_name == "HttpsIssuer" {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii
                            && !is_skipped_prod_attrs(&m.attrs)
                        {
                            let mname = m.sig.ident.to_string();
                            walk_block_nodes(&m.block, &mut |node| {
                                if let WalkNode::Expr(Expr::MethodCall(mc)) = node
                                    && matches!(
                                        mc.method.to_string().as_str(),
                                        "expect" | "unwrap" | "unwrap_unchecked"
                                    )
                                {
                                    let method_name = mc.method.to_string();
                                    findings.push(SecurityAuditFinding {
                                        line: line_of(mc.method.span()),
                                        kind: "https_issuer_expect",
                                        item_name: format!("HttpsIssuer::{mname}"),
                                        detail: format!(
                                            "`impl HttpsIssuer` must return `Result` instead of calling `.{method_name}(...)`"
                                        ),
                                        audit: "primitive_policy_enums",
                                    });
                                }
                            });
                        }
                    }
                }
            }
            _ => {}
        },
    );
}

const SAFE_SCALAR_AND_MARKER_TYPES: &[&str] = &[
    "bool",
    "char",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "f32",
    "f64",
    "NonZeroU8",
    "NonZeroU16",
    "NonZeroU32",
    "NonZeroU64",
    "NonZeroU128",
    "NonZeroUsize",
    "NonZeroI8",
    "NonZeroI16",
    "NonZeroI32",
    "NonZeroI64",
    "NonZeroI128",
    "NonZeroIsize",
    "AtomicBool",
    "AtomicU8",
    "AtomicU16",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
    "AtomicI8",
    "AtomicI16",
    "AtomicI32",
    "AtomicI64",
    "AtomicIsize",
    "PhantomData",
    "Duration",
    "Instant",
    "SystemTime",
];

const KNOWN_ZEROIZING_WRAPPERS: &[&str] = &[
    "Zeroizing",
    "Secret",
    "SecretBox",
    "SecretSlice",
    "SecretString",
    "SecretKeyBytes",
    "DomainSecretKey",
    "SecretBuffer",
    "MinLenSecret",
    "CtDigest32",
    "SecretStackBuf",
    "BlindedKey",
    "KeyBlinder",
    "BlindedSessionRegistry",
    "KeyedTtlStore",
    "DomainHmacVerifier",
    "Aes256Gcm",
    "ChaCha20Poly1305",
    "NonceSequence",
    "ReplayWindow",
    "OutboundNonce",
    "InboundNonce",
    "BearerAuthenticator",
    "LibsqlStore",
];

const TRANSPARENT_WRAPPERS: &[&str] = &[
    "Option",
    "Box",
    "Arc",
    "Rc",
    "Mutex",
    "RwLock",
    "Cell",
    "RefCell",
    "UnsafeCell",
];

fn type_is_known_zeroizing_or_scalar(
    ty: &syn::Type,
    resolver: &LocalTypeResolver<'_>,
    manual_drop_types: &HashSet<String>,
    visiting: &mut HashSet<String>,
) -> bool {
    match ty {
        syn::Type::Paren(p) => {
            type_is_known_zeroizing_or_scalar(&p.elem, resolver, manual_drop_types, visiting)
        }
        syn::Type::Group(g) => {
            type_is_known_zeroizing_or_scalar(&g.elem, resolver, manual_drop_types, visiting)
        }
        syn::Type::Tuple(t) => t
            .elems
            .iter()
            .all(|e| type_is_known_zeroizing_or_scalar(e, resolver, manual_drop_types, visiting)),
        syn::Type::Path(tp) if tp.qself.is_none() => {
            if let Some((alias_name, target)) = resolver.resolve_alias_path(ty, visiting) {
                let ok = type_is_known_zeroizing_or_scalar(
                    target,
                    resolver,
                    manual_drop_types,
                    visiting,
                );
                visiting.remove(&alias_name);
                return ok;
            }
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            let ident = strip_raw_ident(&last.ident);
            if SAFE_SCALAR_AND_MARKER_TYPES.contains(&ident.as_str())
                || KNOWN_ZEROIZING_WRAPPERS.contains(&ident.as_str())
            {
                return true;
            }
            if TRANSPARENT_WRAPPERS.contains(&ident.as_str()) {
                let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
                    return false;
                };
                let mut saw_type_arg = false;
                for arg in &ab.args {
                    if let syn::GenericArgument::Type(inner) = arg {
                        saw_type_arg = true;
                        if !type_is_known_zeroizing_or_scalar(
                            inner,
                            resolver,
                            manual_drop_types,
                            visiting,
                        ) {
                            return false;
                        }
                    }
                }
                return saw_type_arg;
            }
            if tp.path.segments.len() == 1 {
                if manual_drop_types.contains(&ident) || resolver.has_derive_zeroize_on_drop(&ident)
                {
                    return true;
                }
                if let Some(ok) = resolver.all_fields_satisfy(&ident, visiting, &mut |ft, v| {
                    type_is_known_zeroizing_or_scalar(ft, resolver, manual_drop_types, v)
                }) {
                    return ok;
                }
            }
            false
        }
        _ => false,
    }
}

fn collect_pure_wrapper_types(
    parsed: &ParsedSource,
    manual_drop_types: &HashSet<String>,
) -> HashSet<String> {
    let resolver = LocalTypeResolver::from_file(parsed.file());
    let mut wrappers = HashSet::new();
    walk_items_prod(&parsed.file().items, &mut |item| match item {
        Item::Struct(s) if !s.fields.is_empty() => {
            let mut visiting = HashSet::from([strip_raw_ident(&s.ident)]);
            if s.fields.iter().all(|f| {
                type_is_known_zeroizing_or_scalar(
                    &f.ty,
                    &resolver,
                    manual_drop_types,
                    &mut visiting,
                )
            }) {
                wrappers.extend(visiting);
            }
        }
        Item::Enum(e) if e.variants.iter().any(|v| !v.fields.is_empty()) => {
            let mut visiting = HashSet::from([strip_raw_ident(&e.ident)]);
            if e.variants.iter().all(|v| {
                v.fields.iter().all(|f| {
                    type_is_known_zeroizing_or_scalar(
                        &f.ty,
                        &resolver,
                        manual_drop_types,
                        &mut visiting,
                    )
                })
            }) {
                wrappers.extend(visiting);
            }
        }
        _ => {}
    });
    wrappers
}

pub(super) fn scan_empty_zeroize_on_drop_without_drop(
    parsed: &ParsedSource,
    manual_drop_types: &HashSet<String>,
    is_ttl_consumer: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let pure_wrappers = if is_ttl_consumer {
        HashSet::new()
    } else {
        collect_pure_wrapper_types(parsed, manual_drop_types)
    };
    let unscrubbed_drop_types: HashSet<String> = ex_ast_core::audit_parsed_verifiers(parsed)
        .into_iter()
        .filter(|f| f.kind == ex_ast_core::VerifierAuditKind::MissingSecretDropScrubbing)
        .map(|f| f.item_name)
        .collect();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(true),
        &mut |item, _ctx| {
            let Item::Impl(imp) = item else {
                return;
            };
            if let Some((_, tp, _)) = &imp.trait_
                && tp
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "ZeroizeOnDrop")
                && imp.items.is_empty()
                && let Some(tname) = type_root_ident_str(&imp.self_ty)
                && (!manual_drop_types.contains(&tname) || unscrubbed_drop_types.contains(&tname))
                && (is_ttl_consumer || !pure_wrappers.contains(&tname))
            {
                let detail = if manual_drop_types.contains(&tname) {
                    format!(
                        "empty manual `impl ZeroizeOnDrop for {tname} {{}}` paired with non-scrubbing `impl Drop for {tname}`"
                    )
                } else {
                    format!(
                        "empty manual `impl ZeroizeOnDrop for {tname} {{}}` without a matching `impl Drop for {tname}`"
                    )
                };
                findings.push(SecurityAuditFinding {
                    line: line_of(imp.impl_token.span),
                    kind: "ttl_empty_zeroize_on_drop_without_drop",
                    item_name: tname,
                    detail,
                    audit: "ttl_store_hygiene",
                });
            }
        },
    );
}

pub(super) fn audit_ttl_consumer_hygiene(
    parsed: &ParsedSource,
    manual_drop_types: &HashSet<String>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    // 1) Reject `.unwrap()` / `.expect()` / `.unwrap_unchecked()` chained directly
    //    or via local bindings on `KeyedTtlStore::try_new` / `KeyBlinder::try_new`.
    scan_ttl_try_new_in_items(&parsed.file().items, findings);

    // 2) Reject empty `impl ZeroizeOnDrop for T {}` without `impl Drop for T`.
    scan_empty_zeroize_on_drop_without_drop(parsed, manual_drop_types, true, findings);

    // 3) Reject public methods taking `impl Into<String>` or generic `S: Into<String>` for hashed key params.
    let resolver = LocalTypeResolver::from_file(parsed.file());
    walk_items_prod(&parsed.file().items, &mut |item| {
        let Item::Impl(imp) = item else {
            return;
        };

        let owner = type_root_ident_str(&imp.self_ty).unwrap_or_else(|| "impl".to_owned());
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii
                && matches!(m.vis, syn::Visibility::Public(_))
                && !is_skipped_prod_attrs(&m.attrs)
            {
                let mname = m.sig.ident.to_string();
                for input in &m.sig.inputs {
                    if let FnArg::Typed(pt) = input
                        && let Pat::Ident(pi) = pt.pat.as_ref()
                    {
                        let pname = pi.ident.to_string();
                        if TTL_HASHED_KEY_PARAMS.contains(&pname.as_str())
                            && type_is_impl_into_string(
                                &pt.ty,
                                &m.sig.generics,
                                &imp.generics,
                                &resolver,
                            )
                        {
                            findings.push(SecurityAuditFinding {
                                line: line_of(pt.span()),
                                kind: "ttl_hashed_key_impl_into_string",
                                item_name: format!("{owner}::{mname}::{pname}"),
                                detail: format!(
                                    "public TTL method `{owner}::{mname}` takes `impl Into<String>` for hashed key `{pname}`; accept `&str` instead"
                                ),
                                audit: "ttl_store_hygiene",
                            });
                        }
                    }
                }
            }
        }
    });
}
