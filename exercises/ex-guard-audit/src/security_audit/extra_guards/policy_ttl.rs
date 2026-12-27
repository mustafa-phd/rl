//! قواعد تكميلية لـ `primitive_policy_enums` و`ttl_store_hygiene`
//! (حقول/معاملات `bool` في السياسات، `.expect(` داخل `HttpsIssuer`،
//! `.unwrap()`/`.expect()` على `try_new`، `impl ZeroizeOnDrop` الفارغ بلا `Drop`،
//! ومعاملات `impl Into<String>` لمفاتيح TTL المُجزَّأة).

use std::collections::HashSet;

use ex_guard_kit::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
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

fn type_is_raw_bool(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_raw_bool(&g.elem),
        Type::Paren(p) => type_is_raw_bool(&p.elem),
        Type::Reference(r) => type_is_raw_bool(&r.elem),
        Type::Path(tp) => tp.path.is_ident("bool"),
        _ => false,
    }
}

fn type_is_impl_into_string(ty: &Type) -> bool {
    let Type::ImplTrait(it) = ty else {
        return false;
    };
    it.bounds.iter().any(|bound| {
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
            matches!(
                arg,
                GenericArgument::Type(Type::Path(tp))
                    if tp.path.segments.last().is_some_and(|s| s.ident == "String")
            )
        })
    })
}

fn check_sig_raw_bool_params(
    sig: &syn::Signature,
    item_label: &str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for input in &sig.inputs {
        if let FnArg::Typed(pt) = input
            && type_is_raw_bool(&pt.ty)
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
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default(),
        &mut |item, _ctx| match item {
            Item::Struct(st) => {
                let name = st.ident.to_string();
                if BOOL_FORBIDDEN_POLICY_STRUCTS.contains(&name.as_str()) {
                    for f in &st.fields {
                        if type_is_raw_bool(&f.ty) {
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
                    check_sig_raw_bool_params(&func.sig, &name, findings);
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

fn type_holds_raw_unzeroized_buffer(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Array(_) | syn::Type::Slice(_) => true,
        syn::Type::Paren(p) => type_holds_raw_unzeroized_buffer(&p.elem),
        syn::Type::Group(g) => type_holds_raw_unzeroized_buffer(&g.elem),
        syn::Type::Tuple(t) => t.elems.iter().any(type_holds_raw_unzeroized_buffer),
        syn::Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            let ident = last.ident.to_string();
            if matches!(
                ident.as_str(),
                "Vec"
                    | "String"
                    | "CString"
                    | "OsString"
                    | "Bytes"
                    | "BytesMut"
                    | "SmallVec"
                    | "str"
            ) {
                return true;
            }
            if matches!(
                ident.as_str(),
                "Box"
                    | "Option"
                    | "Result"
                    | "Cell"
                    | "RefCell"
                    | "UnsafeCell"
                    | "ManuallyDrop"
                    | "MaybeUninit"
                    | "Mutex"
                    | "RwLock"
                    | "Arc"
                    | "Rc"
            ) && let syn::PathArguments::AngleBracketed(ab) = &last.arguments
            {
                return ab.args.iter().any(|arg| {
                    matches!(arg, syn::GenericArgument::Type(inner) if type_holds_raw_unzeroized_buffer(inner))
                });
            }
            false
        }
        _ => false,
    }
}

fn collect_pure_wrapper_types(parsed: &ParsedSource) -> HashSet<String> {
    let mut wrappers = HashSet::new();
    walk_items_prod(&parsed.file().items, &mut |item| match item {
        Item::Struct(s) if !s.fields.is_empty() => {
            if !s
                .fields
                .iter()
                .any(|f| type_holds_raw_unzeroized_buffer(&f.ty))
            {
                wrappers.insert(s.ident.to_string());
            }
        }
        Item::Enum(e)
            if e.variants.iter().any(|v| !v.fields.is_empty())
                && !e.variants.iter().any(|v| {
                    v.fields
                        .iter()
                        .any(|f| type_holds_raw_unzeroized_buffer(&f.ty))
                }) =>
        {
            wrappers.insert(e.ident.to_string());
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
        collect_pure_wrapper_types(parsed)
    };
    walk_items_prod(&parsed.file().items, &mut |item| {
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
            && !manual_drop_types.contains(&tname)
            && (is_ttl_consumer || !pure_wrappers.contains(&tname))
        {
            let detail = format!(
                "empty manual `impl ZeroizeOnDrop for {tname} {{}}` without a matching `impl Drop for {tname}`"
            );
            findings.push(SecurityAuditFinding {
                line: line_of(imp.impl_token.span),
                kind: "ttl_empty_zeroize_on_drop_without_drop",
                item_name: tname,
                detail,
                audit: "ttl_store_hygiene",
            });
        }
    });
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

    // 3) Reject public methods taking `impl Into<String>` for hashed key params.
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
                            && type_is_impl_into_string(&pt.ty)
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
