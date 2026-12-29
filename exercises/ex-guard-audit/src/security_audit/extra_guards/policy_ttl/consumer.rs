//! فحص مستهلكي `KeyedTtlStore` و`ZeroizeOnDrop` الفارغ المستخرج من `policy_ttl.rs`.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{strip_raw_ident, with_raw_ident};
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, Item, Pat};

use super::super::ttl_try_new::scan_ttl_try_new_in_items;
use super::super::{is_skipped_prod_attrs, line_of, type_root_ident_str, walk_items_prod};
use super::{TTL_HASHED_KEY_PARAMS, type_is_impl_into_string, type_is_known_zeroizing_or_scalar};
use crate::security_audit::SecurityAuditFinding;

fn collect_pure_wrapper_types(
    parsed: &ParsedSource,
    manual_drop_types: &HashSet<String>,
) -> HashSet<String> {
    let resolver = parsed.local_type_resolver();
    let mut wrappers = HashSet::new();
    walk_items_prod(&parsed.file().items, &mut |item| match item {
        Item::Struct(s) if !s.fields.is_empty() => {
            let name = strip_raw_ident(&s.ident);
            if resolver.all_fields_satisfy(&name, &mut HashSet::new(), &mut |ft, v| {
                type_is_known_zeroizing_or_scalar(ft, resolver, manual_drop_types, v)
            }) == Some(true)
            {
                wrappers.insert(name);
            }
        }
        Item::Enum(e) if e.variants.iter().any(|v| !v.fields.is_empty()) => {
            let name = strip_raw_ident(&e.ident);
            if resolver.all_fields_satisfy(&name, &mut HashSet::new(), &mut |ft, v| {
                type_is_known_zeroizing_or_scalar(ft, resolver, manual_drop_types, v)
            }) == Some(true)
            {
                wrappers.insert(name);
            }
        }
        _ => {}
    });
    wrappers
}

pub(in crate::security_audit::extra_guards) fn scan_empty_zeroize_on_drop_without_drop(
    parsed: &ParsedSource,
    manual_drop_types: &HashSet<String>,
    is_ttl_consumer: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut empty_impls: Vec<(String, usize)> = Vec::new();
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
            {
                empty_impls.push((tname, line_of(imp.impl_token.span)));
            }
        },
    );
    if empty_impls.is_empty() {
        return;
    }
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
    for (tname, line) in empty_impls {
        if (!manual_drop_types.contains(&tname) || unscrubbed_drop_types.contains(&tname))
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
                line,
                kind: "ttl_empty_zeroize_on_drop_without_drop",
                item_name: tname,
                detail,
                audit: "ttl_store_hygiene",
            });
        }
    }
}

pub(in crate::security_audit::extra_guards) fn audit_ttl_consumer_hygiene(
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
    let resolver = parsed.local_type_resolver();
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
                with_raw_ident(&m.sig.ident, |mname| {
                    for input in &m.sig.inputs {
                        if let FnArg::Typed(pt) = input
                            && let Pat::Ident(pi) = pt.pat.as_ref()
                        {
                            with_raw_ident(&pi.ident, |pname| {
                                if TTL_HASHED_KEY_PARAMS.contains(&pname)
                                    && type_is_impl_into_string(
                                        &pt.ty,
                                        &m.sig.generics,
                                        &imp.generics,
                                        resolver,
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
                            });
                        }
                    }
                });
            }
        }
    });
}
