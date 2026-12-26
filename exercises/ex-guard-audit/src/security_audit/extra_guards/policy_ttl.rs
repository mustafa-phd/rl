//! قواعد تكميلية لـ `primitive_policy_enums` و`ttl_store_hygiene`
//! (حقول/معاملات `bool` في السياسات، `.expect(` داخل `HttpsIssuer`،
//! `.unwrap()`/`.expect()` على `try_new`، `impl ZeroizeOnDrop` الفارغ بلا `Drop`،
//! ومعاملات `impl Into<String>` لمفاتيح TTL المُجزَّأة).

use std::collections::HashSet;

use ex_guard_kit::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use syn::spanned::Spanned;
use syn::{Expr, FnArg, GenericArgument, ImplItem, Item, Pat, PathArguments, Type, TypeParamBound};

use super::{
    WalkNode, is_skipped_prod_attrs, line_of, type_root_ident_str, walk_block_nodes,
    walk_items_prod, walk_prod_nodes,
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
                                    && mc.method == "expect"
                                {
                                    findings.push(SecurityAuditFinding {
                                        line: line_of(mc.method.span()),
                                        kind: "https_issuer_expect",
                                        item_name: format!("HttpsIssuer::{mname}"),
                                        detail: "`impl HttpsIssuer` must return `Result` instead of calling `.expect(...)`"
                                            .to_owned(),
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

fn expr_is_ttl_try_new_call(expr: &Expr) -> Option<&'static str> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Call(ec) => {
                let Expr::Path(ep) = ec.func.as_ref() else {
                    return None;
                };
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if segs.len() >= 2 && segs[segs.len() - 1] == "try_new" {
                    return match segs[segs.len() - 2].as_str() {
                        "KeyedTtlStore" => Some("KeyedTtlStore::try_new"),
                        "KeyBlinder" => Some("KeyBlinder::try_new"),
                        _ => None,
                    };
                }
                return None;
            }
            _ => return None,
        }
    }
}

pub(super) fn audit_ttl_consumer_hygiene(
    parsed: &ParsedSource,
    manual_drop_types: &HashSet<String>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    // 1) Reject `.unwrap()` / `.expect()` chained directly on `KeyedTtlStore::try_new` / `KeyBlinder::try_new`.
    walk_prod_nodes(&parsed.file().items, &mut |node| {
        if let WalkNode::Expr(Expr::MethodCall(mc)) = node
            && (mc.method == "unwrap" || mc.method == "expect")
            && let Some(ctor) = expr_is_ttl_try_new_call(&mc.receiver)
        {
            let m = mc.method.to_string();
            findings.push(SecurityAuditFinding {
                line: line_of(mc.method.span()),
                kind: "ttl_try_new_unwrap_expect",
                item_name: format!("{ctor}.{m}"),
                detail: format!(
                    "TTL store constructor `{ctor}` must not chain `.{m}()` in production code"
                ),
                audit: "ttl_store_hygiene",
            });
        }
    });

    // 2) Reject empty `impl ZeroizeOnDrop for T {}` without `impl Drop for T`,
    //    and public methods taking `impl Into<String>` for hashed key params.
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
