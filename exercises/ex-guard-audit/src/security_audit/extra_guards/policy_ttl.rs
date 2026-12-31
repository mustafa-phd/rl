//! قواعد تكميلية لـ `primitive_policy_enums` و`ttl_store_hygiene`
//! (حقول/معاملات `bool` في السياسات، `.expect(` داخل `HttpsIssuer`،
//! `.unwrap()`/`.expect()` على `try_new`، `impl ZeroizeOnDrop` الفارغ بلا `Drop`،
//! ومعاملات `impl Into<String>` لمفاتيح TTL المُجزَّأة).

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{
    LocalTypeResolver, ident_to_owned, unwrap_expr_parens_groups, unwrap_type_parens_groups,
    with_raw_ident, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Expr, FnArg, GenericArgument, ImplItem, Item, Pat, PathArguments, Type, TypeParamBound};

use super::{WalkNode, is_skipped_prod_attrs, line_of, type_root_ident_str, walk_block_nodes};
use crate::security_audit::SecurityAuditFinding;

const BOOL_FORBIDDEN_POLICY_STRUCTS: &[&str] =
    &["CacheKeyPolicy", "JwtHeaderPolicy", "GraphQlGuardPolicy"];
const BOOL_FORBIDDEN_POLICY_FNS: &[&str] = &["split_jwt_parts", "sanitize_graphql_error"];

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
    visiting: &mut HashSet<usize>,
) -> bool {
    resolver.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
        Type::Reference(r) => type_is_raw_bool_inner(&r.elem, resolver, v),
        Type::Paren(p) => type_is_raw_bool_inner(&p.elem, resolver, v),
        Type::Group(g) => type_is_raw_bool_inner(&g.elem, resolver, v),
        Type::Array(a) => type_is_raw_bool_inner(&a.elem, resolver, v),
        Type::Slice(s) => type_is_raw_bool_inner(&s.elem, resolver, v),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|elem| type_is_raw_bool_inner(elem, resolver, v)),
        Type::Path(tp) if tp.qself.is_none() => {
            if tp.path.is_ident("bool") {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    ab.args.iter().any(|arg| {
                        matches!(
                            arg,
                            GenericArgument::Type(arg_ty)
                                if type_is_raw_bool_inner(arg_ty, resolver, v)
                        )
                    })
                } else {
                    false
                }
            })
        }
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
            with_stripped_ident(ident, |param_name| {
                LocalTypeResolver::any_bound_for_type_param(sig_generics, param_name, |b| {
                    bound_is_into_string(b, resolver)
                }) || LocalTypeResolver::any_bound_for_type_param(impl_generics, param_name, |b| {
                    bound_is_into_string(b, resolver)
                })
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
                Pat::Ident(pi) => ident_to_owned(&pi.ident),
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
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let resolver = parsed.local_type_resolver();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Struct(st) => {
            with_raw_ident(&st.ident, |name| {
                if BOOL_FORBIDDEN_POLICY_STRUCTS.contains(&name) {
                    for f in &st.fields {
                        if type_is_raw_bool(&f.ty, resolver) {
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
            });
        }
        Item::Fn(func) => {
            with_raw_ident(&func.sig.ident, |name| {
                if BOOL_FORBIDDEN_POLICY_FNS.contains(&name) {
                    check_sig_raw_bool_params(&func.sig, name, resolver, findings);
                }
            });
        }
        Item::Impl(imp) => {
            let Some(ty_name) = type_root_ident_str(&imp.self_ty) else {
                return;
            };
            if ty_name == "CorsAllowOrigin" {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && matches!(m.vis, syn::Visibility::Public(_))
                        && !is_skipped_prod_attrs(&m.attrs)
                    {
                        with_raw_ident(&m.sig.ident, |mname| {
                            check_sig_raw_bool_params(
                                &m.sig,
                                &format!("CorsAllowOrigin::{mname}"),
                                resolver,
                                findings,
                            );
                        });
                    }
                }
            } else if ty_name == "HttpsIssuer" {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !is_skipped_prod_attrs(&m.attrs)
                    {
                        with_raw_ident(&m.sig.ident, |mname| {
                            walk_block_nodes(&m.block, true, &mut |node| match node {
                                WalkNode::Expr(Expr::MethodCall(mc)) => {
                                    with_stripped_ident(&mc.method, |method_name| {
                                        if matches!(
                                            method_name,
                                            "expect" | "unwrap" | "unwrap_unchecked"
                                        ) {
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
                                WalkNode::Expr(Expr::Call(ec)) => {
                                    if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                                        && let Some(last) = ep.path.segments.last()
                                    {
                                        with_stripped_ident(&last.ident, |fn_name| {
                                            if matches!(
                                                fn_name,
                                                "expect" | "unwrap" | "unwrap_unchecked"
                                            ) {
                                                findings.push(SecurityAuditFinding {
                                                    line: line_of(last.ident.span()),
                                                    kind: "https_issuer_expect",
                                                    item_name: format!("HttpsIssuer::{mname}"),
                                                    detail: format!(
                                                        "`impl HttpsIssuer` must return `Result` instead of calling `{fn_name}(...)`"
                                                    ),
                                                    audit: "primitive_policy_enums",
                                                });
                                            }
                                        });
                                    }
                                }
                                _ => {}
                            });
                        });
                    }
                }
            }
        }
        _ => {}
    });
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
    visiting: &mut HashSet<usize>,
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
            with_stripped_ident(&last.ident, |ident| {
                if SAFE_SCALAR_AND_MARKER_TYPES.contains(&ident)
                    || KNOWN_ZEROIZING_WRAPPERS.contains(&ident)
                {
                    return true;
                }
                if TRANSPARENT_WRAPPERS.contains(&ident) {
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
                    if manual_drop_types.contains(ident)
                        || resolver.has_derive_zeroize_on_drop(ident)
                    {
                        return true;
                    }
                    if let Some(ok) = resolver.all_fields_satisfy(ident, visiting, &mut |ft, v| {
                        type_is_known_zeroizing_or_scalar(ft, resolver, manual_drop_types, v)
                    }) {
                        return ok;
                    }
                }
                false
            })
        }
        _ => false,
    }
}

mod consumer;
pub(super) use consumer::{audit_ttl_consumer_hygiene, scan_empty_zeroize_on_drop_without_drop};
