//! فحص مستهلكي `KeyedTtlStore` و`ZeroizeOnDrop` الفارغ المستخرج من `policy_ttl.rs`.

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, with_raw_ident, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, Item, Pat};

use super::super::ttl_try_new::scan_ttl_try_new_expanded;
use super::super::{is_skipped_attrs_cfg, line_of, type_root_ident_str, walk_items_prod};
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
            with_stripped_ident(&s.ident, |name| {
                if resolver.all_fields_satisfy(name, &mut HashSet::new(), &mut |ft, v| {
                    type_is_known_zeroizing_or_scalar(ft, resolver, manual_drop_types, v)
                }) == Some(true)
                {
                    wrappers.insert(name.to_owned());
                }
            });
        }
        Item::Enum(e) if e.variants.iter().any(|v| !v.fields.is_empty()) => {
            with_stripped_ident(&e.ident, |name| {
                if resolver.all_fields_satisfy(name, &mut HashSet::new(), &mut |ft, v| {
                    type_is_known_zeroizing_or_scalar(ft, resolver, manual_drop_types, v)
                }) == Some(true)
                {
                    wrappers.insert(name.to_owned());
                }
            });
        }
        _ => {}
    });
    wrappers
}

const ZEROIZE_MARKER_TRAIT_BOUNDS: &[&str] = &[
    "ZeroizeOnDrop",
    "KeyDomain",
    "NonceDomain",
    "NonEmptySecretDomain",
    "SessionState",
    "SessionAdapter",
];

fn bound_is_zeroize_or_marker(bound: &syn::TypeParamBound) -> bool {
    let syn::TypeParamBound::Trait(tb) = bound else {
        return false;
    };
    tb.path
        .segments
        .last()
        .is_some_and(|s| ident_in_raw(&s.ident, ZEROIZE_MARKER_TRAIT_BOUNDS))
}

fn type_param_has_zeroize_or_marker_bound(generics: &syn::Generics, param_name: &str) -> bool {
    for gp in &generics.params {
        if let syn::GenericParam::Type(tp) = gp
            && ident_eq_raw(&tp.ident, param_name)
            && tp.bounds.iter().any(bound_is_zeroize_or_marker)
        {
            return true;
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let syn::WherePredicate::Type(pt) = pred
                && let syn::Type::Path(tp) = &pt.bounded_ty
                && tp.qself.is_none()
                && tp
                    .path
                    .get_ident()
                    .is_some_and(|id| ident_eq_raw(id, param_name))
                && pt.bounds.iter().any(bound_is_zeroize_or_marker)
            {
                return true;
            }
        }
    }
    false
}

fn type_uses_param_outside_phantom(ty: &syn::Type, param_name: &str) -> bool {
    match ty {
        syn::Type::Path(tp) => {
            if let Some(qself) = &tp.qself
                && type_uses_param_outside_phantom(&qself.ty, param_name)
            {
                return true;
            }
            if tp.qself.is_none()
                && tp
                    .path
                    .get_ident()
                    .is_some_and(|id| ident_eq_raw(id, param_name))
            {
                return true;
            }
            if tp.qself.is_none()
                && tp
                    .path
                    .segments
                    .last()
                    .is_some_and(|last| ident_eq_raw(&last.ident, "PhantomData"))
            {
                return false;
            }
            tp.path.segments.iter().any(|seg| {
                if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                    ab.args.iter().any(|arg| match arg {
                        syn::GenericArgument::Type(inner) => {
                            type_uses_param_outside_phantom(inner, param_name)
                        }
                        syn::GenericArgument::AssocType(assoc) => {
                            type_uses_param_outside_phantom(&assoc.ty, param_name)
                        }
                        _ => false,
                    })
                } else {
                    false
                }
            })
        }
        syn::Type::Ptr(p) => type_uses_param_outside_phantom(&p.elem, param_name),
        syn::Type::Paren(p) => type_uses_param_outside_phantom(&p.elem, param_name),
        syn::Type::Group(g) => type_uses_param_outside_phantom(&g.elem, param_name),
        syn::Type::Reference(r) => type_uses_param_outside_phantom(&r.elem, param_name),
        syn::Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_uses_param_outside_phantom(e, param_name)),
        syn::Type::Array(a) => type_uses_param_outside_phantom(&a.elem, param_name),
        syn::Type::Slice(s) => type_uses_param_outside_phantom(&s.elem, param_name),
        _ => false,
    }
}

fn self_ty_non_lifetime_generic_args(ty: &syn::Type) -> Vec<&syn::GenericArgument> {
    match ty {
        syn::Type::Paren(p) => self_ty_non_lifetime_generic_args(&p.elem),
        syn::Type::Group(g) => self_ty_non_lifetime_generic_args(&g.elem),
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .and_then(|seg| match &seg.arguments {
                syn::PathArguments::AngleBracketed(ab) => Some(
                    ab.args
                        .iter()
                        .filter(|arg| {
                            matches!(
                                arg,
                                syn::GenericArgument::Type(_) | syn::GenericArgument::Const(_)
                            )
                        })
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn declared_param_indices_for_impl_param(self_ty: &syn::Type, impl_param_name: &str) -> Vec<usize> {
    self_ty_non_lifetime_generic_args(self_ty)
        .into_iter()
        .enumerate()
        .filter_map(|(idx, arg)| match arg {
            syn::GenericArgument::Type(arg_ty)
                if type_uses_param_outside_phantom(arg_ty, impl_param_name) =>
            {
                Some(idx)
            }
            _ => None,
        })
        .collect()
}

fn target_declared_type_param_at(generics: &syn::Generics, pos: usize) -> Option<String> {
    generics
        .params
        .iter()
        .filter(|gp| !matches!(gp, syn::GenericParam::Lifetime(_)))
        .nth(pos)
        .and_then(|gp| match gp {
            syn::GenericParam::Type(tp) => Some(ident_to_owned_stripped(&tp.ident)),
            _ => None,
        })
}

struct LocalTypeAlias<'a> {
    item: &'a syn::ItemType,
    root_ident: Option<String>,
}

fn collect_local_type_aliases_in_items<'a>(
    items: &'a [Item],
    aliases: &mut HashMap<String, LocalTypeAlias<'a>>,
) {
    for item in items {
        if is_skipped_attrs_cfg(ex_ast_core::shared::item_attrs(item), true) {
            continue;
        }
        match item {
            Item::Type(ty_alias) => {
                aliases.insert(
                    ident_to_owned_stripped(&ty_alias.ident),
                    LocalTypeAlias {
                        item: ty_alias,
                        root_ident: type_root_ident_str(&ty_alias.ty),
                    },
                );
            }
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    collect_local_type_aliases_in_items(sub, aliases);
                }
            }
            _ => {}
        }
    }
}

fn collect_local_type_aliases(parsed: &ParsedSource) -> HashMap<String, LocalTypeAlias<'_>> {
    let mut aliases = HashMap::new();
    collect_local_type_aliases_in_items(&parsed.file().items, &mut aliases);
    aliases
}

fn resolve_alias_root_name<'a>(
    type_name: &'a str,
    type_aliases: &'a HashMap<String, LocalTypeAlias<'a>>,
) -> &'a str {
    let mut current = type_name;
    let Some(first_alias) = type_aliases.get(current) else {
        return current;
    };
    let Some(next) = first_alias.root_ident.as_deref() else {
        return current;
    };
    let mut visited: HashSet<&'a str> = HashSet::new();
    visited.insert(current);
    current = next;
    while visited.insert(current) {
        let Some(alias) = type_aliases.get(current) else {
            break;
        };
        let Some(rhs) = alias.root_ident.as_deref() else {
            break;
        };
        current = rhs;
    }
    current
}

fn struct_or_enum_stores_param_inner<'a>(
    parsed: &'a ParsedSource,
    type_aliases: &'a HashMap<String, LocalTypeAlias<'a>>,
    type_name: &'a str,
    self_ty: &syn::Type,
    impl_param_name: &str,
    visited: &mut HashSet<&'a str>,
) -> bool {
    if !visited.insert(type_name) {
        return false;
    }
    let has_self_ty_args = !self_ty_non_lifetime_generic_args(self_ty).is_empty();
    let arg_positions = declared_param_indices_for_impl_param(self_ty, impl_param_name);

    if let Some(alias) = type_aliases.get(type_name) {
        let mapped_params: Vec<String> = if !has_self_ty_args {
            vec![impl_param_name.to_owned()]
        } else {
            arg_positions
                .iter()
                .filter_map(|&pos| target_declared_type_param_at(&alias.item.generics, pos))
                .collect()
        };
        for declared_param in &mapped_params {
            if let Some(rhs_name) = alias.root_ident.as_deref() {
                if struct_or_enum_stores_param_inner(
                    parsed,
                    type_aliases,
                    rhs_name,
                    &alias.item.ty,
                    declared_param,
                    visited,
                ) {
                    return true;
                }
            } else if type_uses_param_outside_phantom(&alias.item.ty, declared_param) {
                return true;
            }
        }
    }

    let mut stores = false;
    walk_items_prod(&parsed.file().items, &mut |item| match item {
        Item::Struct(s) if ident_eq_raw(&s.ident, type_name) => {
            let mapped_params: Vec<String> = if !has_self_ty_args {
                vec![impl_param_name.to_owned()]
            } else {
                arg_positions
                    .iter()
                    .filter_map(|&pos| target_declared_type_param_at(&s.generics, pos))
                    .collect()
            };
            if mapped_params.iter().any(|declared_param| {
                s.fields
                    .iter()
                    .any(|f| type_uses_param_outside_phantom(&f.ty, declared_param))
            }) {
                stores = true;
            }
        }
        Item::Enum(e) if ident_eq_raw(&e.ident, type_name) => {
            let mapped_params: Vec<String> = if !has_self_ty_args {
                vec![impl_param_name.to_owned()]
            } else {
                arg_positions
                    .iter()
                    .filter_map(|&pos| target_declared_type_param_at(&e.generics, pos))
                    .collect()
            };
            if mapped_params.iter().any(|declared_param| {
                e.variants
                    .iter()
                    .flat_map(|v| v.fields.iter())
                    .any(|f| type_uses_param_outside_phantom(&f.ty, declared_param))
            }) {
                stores = true;
            }
        }
        _ => {}
    });
    stores
}

fn struct_or_enum_stores_param<'a>(
    parsed: &'a ParsedSource,
    type_aliases: &'a HashMap<String, LocalTypeAlias<'a>>,
    type_name: &'a str,
    self_ty: &syn::Type,
    impl_param_name: &str,
) -> bool {
    let mut visited: HashSet<&'a str> = HashSet::new();
    struct_or_enum_stores_param_inner(
        parsed,
        type_aliases,
        type_name,
        self_ty,
        impl_param_name,
        &mut visited,
    )
}

pub(in crate::security_audit::extra_guards) fn scan_empty_zeroize_on_drop_without_drop(
    parsed: &ParsedSource,
    manual_drop_types: &HashSet<String>,
    is_ttl_consumer: bool,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let type_aliases = collect_local_type_aliases(parsed);
    let mut empty_impls: Vec<(String, usize)> = Vec::new();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test),
        &mut |item, walk_ctx| {
            let Item::Impl(imp) = item else {
                return;
            };
            if let Some((_, tp, _)) = &imp.trait_
                && tp
                    .segments
                    .last()
                    .is_some_and(|s| walk_ctx.use_table.ident_matches(&s.ident, "ZeroizeOnDrop"))
                && imp.items.is_empty()
                && let Some(tname) = type_root_ident_str(&imp.self_ty)
            {
                let line = line_of(imp.impl_token.span);
                for gp in &imp.generics.params {
                    if let syn::GenericParam::Type(type_param) = gp {
                        with_stripped_ident(&type_param.ident, |pname| {
                            if !type_param_has_zeroize_or_marker_bound(&imp.generics, pname)
                                && struct_or_enum_stores_param(
                                    parsed,
                                    &type_aliases,
                                    &tname,
                                    &imp.self_ty,
                                    pname,
                                )
                            {
                                findings.push(SecurityAuditFinding {
                                    line,
                                    kind: "unconditional_generic_zeroize_on_drop",
                                    item_name: format!("{tname}::{pname}"),
                                    detail: format!(
                                        "generic `impl ZeroizeOnDrop for {tname}` omits `{pname}: ZeroizeOnDrop` bound even though `{tname}` stores `{pname}`"
                                    ),
                                    audit: "ttl_store_hygiene",
                                });
                            }
                        });
                    }
                }
                empty_impls.push((tname, line));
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
    let unscrubbed_drop_types: HashSet<String> = crate::audit_parsed_verifiers(parsed)
        .into_iter()
        .filter(|f| f.kind == crate::VerifierAuditKind::MissingSecretDropScrubbing)
        .map(|f| f.item_name)
        .collect();
    for (tname, line) in empty_impls {
        let resolved_name = resolve_alias_root_name(&tname, &type_aliases);
        let has_manual_drop =
            manual_drop_types.contains(&tname) || manual_drop_types.contains(resolved_name);
        let has_unscrubbed_drop =
            unscrubbed_drop_types.contains(&tname) || unscrubbed_drop_types.contains(resolved_name);
        let is_pure_wrapper =
            pure_wrappers.contains(&tname) || pure_wrappers.contains(resolved_name);
        if (!has_manual_drop || has_unscrubbed_drop) && (is_ttl_consumer || !is_pure_wrapper) {
            let detail = if has_manual_drop {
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
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    // 1) Reject `.unwrap()` / `.expect()` / `.unwrap_unchecked()` chained directly
    //    or via local bindings on `KeyedTtlStore::try_new` / `KeyBlinder::try_new`.
    scan_ttl_try_new_expanded(parsed, skip_cfg_test, findings);

    // 2) Reject empty `impl ZeroizeOnDrop for T {}` without `impl Drop for T`.
    scan_empty_zeroize_on_drop_without_drop(
        parsed,
        manual_drop_types,
        true,
        skip_cfg_test,
        findings,
    );

    // 3) Reject public methods and free functions taking `impl Into<String>` or generic `S: Into<String>` for hashed key params.
    let resolver = parsed.local_type_resolver();
    let empty_generics = syn::Generics::default();
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    let check_sig = |sig: &syn::Signature,
                     impl_generics: &syn::Generics,
                     owner_prefix: Option<&str>,
                     findings: &mut Vec<SecurityAuditFinding>| {
        with_raw_ident(&sig.ident, |fname| {
            for input in &sig.inputs {
                if let FnArg::Typed(pt) = input
                    && let Pat::Ident(pi) = pt.pat.as_ref()
                {
                    with_raw_ident(&pi.ident, |pname| {
                        if TTL_HASHED_KEY_PARAMS.contains(&pname)
                            && type_is_impl_into_string(
                                &pt.ty,
                                &sig.generics,
                                impl_generics,
                                resolver,
                            )
                        {
                            let (item_name, detail) = match owner_prefix {
                                Some(owner) => (
                                    format!("{owner}::{fname}::{pname}"),
                                    format!(
                                        "public TTL method `{owner}::{fname}` takes `impl Into<String>` for hashed key `{pname}`; accept `&str` instead"
                                    ),
                                ),
                                None => (
                                    format!("{fname}::{pname}"),
                                    format!(
                                        "public TTL function `{fname}` takes `impl Into<String>` for hashed key `{pname}`; accept `&str` instead"
                                    ),
                                ),
                            };
                            findings.push(SecurityAuditFinding {
                                line: line_of(pt.span()),
                                kind: "ttl_hashed_key_impl_into_string",
                                item_name,
                                detail,
                                audit: "ttl_store_hygiene",
                            });
                        }
                    });
                }
            }
        });
    };
    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Impl(imp) => {
            let owner = type_root_ident_str(&imp.self_ty).unwrap_or_else(|| "impl".to_owned());
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && matches!(m.vis, syn::Visibility::Public(_))
                    && !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test)
                {
                    check_sig(&m.sig, &imp.generics, Some(&owner), findings);
                }
            }
        }
        Item::Fn(func)
            if matches!(func.vis, syn::Visibility::Public(_))
                && !is_skipped_attrs_cfg(&func.attrs, skip_cfg_test) =>
        {
            check_sig(&func.sig, &empty_generics, None, findings);
        }
        _ => {}
    });
}
