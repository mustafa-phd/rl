//! فحوصات `ttl_store_hygiene` و `prod_panics` المستخرجة من `extra_guards/rules.rs`.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{strip_raw_ident, with_raw_ident};
use syn::spanned::Spanned;
use syn::{Expr, Item};

use super::policy_ttl::{audit_ttl_consumer_hygiene, scan_empty_zeroize_on_drop_without_drop};
use super::{
    WalkNode, has_derive_ident, line_of, type_root_ident_str, walk_items_with_cfg,
    walk_nodes_with_cfg,
};
use crate::security_audit::SecurityAuditFinding;
use crate::security_audit::helpers::type_mentions_any_ident;

fn use_tree_mentions_ttl_consumer(tree: &syn::UseTree, under_ttl_store: bool) -> bool {
    match tree {
        syn::UseTree::Path(p) => {
            let is_ttl = p.ident == "ttl_store";
            let hit_keyed = under_ttl_store && p.ident == "keyed";
            hit_keyed
                || p.ident == "KeyedTtlStore"
                || p.ident == "KeyBlinder"
                || use_tree_mentions_ttl_consumer(&p.tree, is_ttl)
        }
        syn::UseTree::Name(n) => {
            n.ident == "KeyedTtlStore"
                || n.ident == "KeyBlinder"
                || (under_ttl_store && n.ident == "keyed")
        }
        syn::UseTree::Rename(r) => {
            r.ident == "KeyedTtlStore"
                || r.ident == "KeyBlinder"
                || r.rename == "KeyedTtlStore"
                || r.rename == "KeyBlinder"
                || (under_ttl_store && r.ident == "keyed")
        }
        syn::UseTree::Group(g) => g
            .items
            .iter()
            .any(|it| use_tree_mentions_ttl_consumer(it, under_ttl_store)),
        syn::UseTree::Glob(_) => false,
    }
}

/// 3) فحص نظافة مستهلكي `KeyedTtlStore` (`ttl_store_hygiene`).
#[must_use]
pub fn audit_ttl_store_hygiene(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_ttl_store_hygiene_with_cfg(parsed, true)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_ttl_store_hygiene`].
#[must_use]
pub fn audit_ttl_store_hygiene_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut manual_drop_types: HashSet<String> = HashSet::new();
    let mut is_consumer = false;

    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test),
        &mut |item, ctx| match item {
            Item::Impl(imp) => {
                if let Some((_, tp, _)) = &imp.trait_
                    && tp.segments.last().is_some_and(|s| s.ident == "Drop")
                    && let Some(tname) = type_root_ident_str(&imp.self_ty)
                {
                    manual_drop_types.insert(tname);
                }
            }
            Item::Use(u) => {
                if !is_consumer && use_tree_mentions_ttl_consumer(&u.tree, false) {
                    is_consumer = true;
                }
            }
            Item::Struct(st)
                if !is_consumer
                    && st.fields.iter().any(|f| {
                        type_mentions_any_ident(
                            &f.ty,
                            &["KeyedTtlStore", "KeyBlinder"],
                            ctx.aliases,
                        )
                    }) =>
            {
                is_consumer = true;
            }
            _ => {}
        },
    );

    if !is_consumer {
        let mut findings = Vec::new();
        super::ttl_try_new::scan_ttl_try_new_in_items(&parsed.file().items, &mut findings);
        scan_empty_zeroize_on_drop_without_drop(parsed, &manual_drop_types, false, &mut findings);
        return findings;
    }

    let mut findings = Vec::new();
    let aliases = parsed.use_aliases();
    walk_items_with_cfg(&parsed.file().items, skip_cfg_test, &mut |item| {
        if let Item::Struct(node) = item {
            with_raw_ident(&node.ident, |name| {
                let has_zeroize_on_drop = has_derive_ident(&node.attrs, "ZeroizeOnDrop")
                    || manual_drop_types.contains(name);
                let fields_iter: Vec<(String, &syn::Field)> = match &node.fields {
                    syn::Fields::Named(named) => named
                        .named
                        .iter()
                        .filter_map(|f| f.ident.as_ref().map(|id| (id.to_string(), f)))
                        .collect(),
                    syn::Fields::Unnamed(unnamed) => unnamed
                        .unnamed
                        .iter()
                        .enumerate()
                        .map(|(idx, f)| (idx.to_string(), f))
                        .collect(),
                    syn::Fields::Unit => Vec::new(),
                };
                for (fname, f) in fields_iter {
                    let has_blinder = type_mentions_any_ident(&f.ty, &["KeyBlinder"], aliases);
                    if has_blinder && !has_zeroize_on_drop {
                        findings.push(SecurityAuditFinding {
                            line: line_of(f.span()),
                            kind: "ttl_key_blinder_missing_zeroize_on_drop",
                            item_name: format!("{name}::{fname}"),
                            detail: format!(
                                "struct `{name}` holds `KeyBlinder` without `ZeroizeOnDrop`/`Drop`"
                            ),
                            audit: "ttl_store_hygiene",
                        });
                    }
                    if matches!(f.vis, syn::Visibility::Public(_))
                        && (has_blinder
                            || type_mentions_any_ident(&f.ty, &["KeyedTtlStore"], aliases))
                    {
                        findings.push(SecurityAuditFinding {
                            line: line_of(f.span()),
                            kind: "ttl_store_pub_field",
                            item_name: format!("{name}::{fname}"),
                            detail: format!("`{name}::{fname}` exposes TTL store field publicly"),
                            audit: "ttl_store_hygiene",
                        });
                    }
                }
            });
        }
    });

    audit_ttl_consumer_hygiene(parsed, &manual_drop_types, &mut findings);
    findings
}

fn ufcs_panic_call(ec: &syn::ExprCall) -> Option<(usize, &'static str, String)> {
    use ex_ast_core::shared::{ident_eq_raw, ident_in_raw};
    let Expr::Path(ep) = ec.func.as_ref() else {
        return None;
    };
    let last = ep.path.segments.last()?;
    if ident_eq_raw(&last.ident, "panic_any") {
        return Some((
            line_of(last.ident.span()),
            "prod_panic_call",
            "panic_any".to_owned(),
        ));
    }
    let kind = if ident_in_raw(&last.ident, &["unwrap", "unwrap_err", "unwrap_unchecked"]) {
        "prod_unwrap"
    } else if ident_in_raw(&last.ident, &["expect", "expect_err"]) {
        "prod_expect"
    } else {
        return None;
    };
    let is_option_or_result = ep.qself.is_some()
        || ep
            .path
            .segments
            .iter()
            .rev()
            .skip(1)
            .any(|seg| ident_in_raw(&seg.ident, &["Option", "Result"]));
    if !is_option_or_result {
        return None;
    }
    Some((
        line_of(last.ident.span()),
        kind,
        strip_raw_ident(&last.ident),
    ))
}

/// 4) فحص `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!` في الشيفرة الإنتاجية (`prod_panics`).
#[must_use]
pub fn audit_prod_panics(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_prod_panics_with_cfg(parsed, true)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_prod_panics`].
#[must_use]
pub fn audit_prod_panics_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    use ex_ast_core::shared::ident_in_raw;
    let mut findings = Vec::new();
    walk_nodes_with_cfg(
        &parsed.file().items,
        skip_cfg_test,
        &mut |node| match node {
            WalkNode::Expr(Expr::MethodCall(mc)) => {
                let kind =
                    if ident_in_raw(&mc.method, &["unwrap", "unwrap_err", "unwrap_unchecked"]) {
                        Some("prod_unwrap")
                    } else if ident_in_raw(&mc.method, &["expect", "expect_err"]) {
                        Some("prod_expect")
                    } else {
                        None
                    };
                if let Some(kind) = kind {
                    findings.push(SecurityAuditFinding {
                        line: line_of(mc.method.span()),
                        kind,
                        item_name: strip_raw_ident(&mc.method),
                        detail: "production panic-prone method call".to_owned(),
                        audit: "prod_panics",
                    });
                }
            }
            WalkNode::Expr(Expr::Call(ec)) => {
                if let Some((line, kind, item_name)) = ufcs_panic_call(ec) {
                    findings.push(SecurityAuditFinding {
                        line,
                        kind,
                        item_name,
                        detail: "production panic-prone UFCS call".to_owned(),
                        audit: "prod_panics",
                    });
                }
            }
            WalkNode::Macro(mac) => {
                if let Some(last) = mac.path.segments.last()
                    && ident_in_raw(
                        &last.ident,
                        &[
                            "panic",
                            "todo",
                            "unimplemented",
                            "unreachable",
                            "assert",
                            "assert_eq",
                            "assert_ne",
                        ],
                    )
                {
                    let name = strip_raw_ident(&last.ident);
                    findings.push(SecurityAuditFinding {
                        line: line_of(last.ident.span()),
                        kind: "prod_panic_macro",
                        item_name: format!("{name}!"),
                        detail: format!("production `{name}!` macro call"),
                        audit: "prod_panics",
                    });
                }
            }
            _ => {}
        },
    );
    findings
}
