//! فحوصات `ttl_store_hygiene` و `prod_panics` المستخرجة من `extra_guards/rules.rs`.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkContext, ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{
    LocalTypeResolver, attrs_have_derive_zeroize_on_drop, ident_eq_raw, ident_in_raw,
    with_raw_ident, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Expr, Item};

use super::policy_ttl::{audit_ttl_consumer_hygiene, scan_empty_zeroize_on_drop_without_drop};
use super::{WalkNode, line_of, type_root_ident_str, walk_expanded_nodes_with_ctx};
use crate::security_audit::SecurityAuditFinding;
use crate::security_audit::helpers::type_mentions_any_ident_with_aliases;

const PANIC_MACROS: &[&str] = &[
    "panic",
    "todo",
    "unimplemented",
    "unreachable",
    "assert",
    "assert_eq",
    "assert_ne",
];

fn use_tree_mentions_ttl_consumer(tree: &syn::UseTree, under_ttl_store: bool) -> bool {
    match tree {
        syn::UseTree::Path(p) => {
            let is_ttl = ident_eq_raw(&p.ident, "ttl_store");
            let hit_keyed = under_ttl_store && ident_eq_raw(&p.ident, "keyed");
            hit_keyed
                || ident_in_raw(&p.ident, &["KeyedTtlStore", "KeyBlinder"])
                || use_tree_mentions_ttl_consumer(&p.tree, is_ttl)
        }
        syn::UseTree::Name(n) => {
            ident_in_raw(&n.ident, &["KeyedTtlStore", "KeyBlinder"])
                || (under_ttl_store && ident_eq_raw(&n.ident, "keyed"))
        }
        syn::UseTree::Rename(r) => {
            ident_in_raw(&r.ident, &["KeyedTtlStore", "KeyBlinder"])
                || ident_in_raw(&r.rename, &["KeyedTtlStore", "KeyBlinder"])
                || (under_ttl_store && ident_eq_raw(&r.ident, "keyed"))
        }
        syn::UseTree::Group(g) => g
            .items
            .iter()
            .any(|it| use_tree_mentions_ttl_consumer(it, under_ttl_store)),
        syn::UseTree::Glob(_) => under_ttl_store,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_ttl_struct_field(
    name: &str,
    has_zeroize_on_drop: bool,
    f: &syn::Field,
    idx: usize,
    walk_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    resolver: &ex_ast_core::shared::LocalTypeResolver<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let has_blinder =
        type_mentions_any_ident_with_aliases(&f.ty, &["KeyBlinder"], walk_ctx.aliases)
            || resolver.type_resolves_to_ident_with_aliases(
                &f.ty,
                "KeyBlinder",
                walk_ctx.mod_path,
                walk_ctx.aliases,
            );
    let has_store =
        type_mentions_any_ident_with_aliases(&f.ty, &["KeyedTtlStore"], walk_ctx.aliases)
            || resolver.type_resolves_to_ident_with_aliases(
                &f.ty,
                "KeyedTtlStore",
                walk_ctx.mod_path,
                walk_ctx.aliases,
            );
    let needs_missing = has_blinder && !has_zeroize_on_drop;
    let needs_pub = matches!(f.vis, syn::Visibility::Public(_)) && (has_blinder || has_store);
    if !needs_missing && !needs_pub {
        return;
    }
    let mut emit = |fname: &str| {
        if needs_missing {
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
        if needs_pub {
            findings.push(SecurityAuditFinding {
                line: line_of(f.span()),
                kind: "ttl_store_pub_field",
                item_name: format!("{name}::{fname}"),
                detail: format!("`{name}::{fname}` exposes TTL store field publicly"),
                audit: "ttl_store_hygiene",
            });
        }
    };
    if let Some(id) = &f.ident {
        with_raw_ident(id, emit);
    } else {
        let idx_str = idx.to_string();
        emit(&idx_str);
    }
}

/// 3) فحص نظافة مستهلكي `KeyedTtlStore` (`ttl_store_hygiene`).
#[must_use]
pub fn audit_ttl_store_hygiene(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let resolver = parsed.local_type_resolver();
    let mut manual_drop_types: HashSet<String> = HashSet::new();
    let mut is_consumer = false;

    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test),
        &mut |item, walk_ctx| match item {
            Item::Impl(imp) => {
                if let Some((_, tp, _)) = &imp.trait_
                    && tp
                        .segments
                        .last()
                        .is_some_and(|s| walk_ctx.use_table.ident_matches(&s.ident, "Drop"))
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
                        type_mentions_any_ident_with_aliases(
                            &f.ty,
                            &["KeyedTtlStore", "KeyBlinder"],
                            walk_ctx.aliases,
                        ) || resolver.type_resolves_to_ident_with_aliases(
                            &f.ty,
                            "KeyedTtlStore",
                            walk_ctx.mod_path,
                            walk_ctx.aliases,
                        ) || resolver.type_resolves_to_ident_with_aliases(
                            &f.ty,
                            "KeyBlinder",
                            walk_ctx.mod_path,
                            walk_ctx.aliases,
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
        super::ttl_try_new::scan_ttl_try_new_expanded(parsed, skip_cfg_test, &mut findings);
        scan_empty_zeroize_on_drop_without_drop(
            parsed,
            &manual_drop_types,
            false,
            skip_cfg_test,
            &mut findings,
        );
        return findings;
    }

    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        if let Item::Struct(node) = item {
            with_raw_ident(&node.ident, |name| {
                let has_zeroize_on_drop =
                    attrs_have_derive_zeroize_on_drop(&node.attrs, walk_ctx.use_table)
                        || manual_drop_types.contains(name);
                match &node.fields {
                    syn::Fields::Named(named) => {
                        for (idx, f) in named.named.iter().enumerate() {
                            if f.ident.is_some() {
                                check_ttl_struct_field(
                                    name,
                                    has_zeroize_on_drop,
                                    f,
                                    idx,
                                    walk_ctx,
                                    resolver,
                                    &mut findings,
                                );
                            }
                        }
                    }
                    syn::Fields::Unnamed(unnamed) => {
                        for (idx, f) in unnamed.unnamed.iter().enumerate() {
                            check_ttl_struct_field(
                                name,
                                has_zeroize_on_drop,
                                f,
                                idx,
                                walk_ctx,
                                resolver,
                                &mut findings,
                            );
                        }
                    }
                    syn::Fields::Unit => {}
                }
            });
        }
    });

    audit_ttl_consumer_hygiene(parsed, &manual_drop_types, skip_cfg_test, &mut findings);
    findings
}

fn seg_resolves_to_option_or_result(
    seg: &syn::PathSegment,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
) -> bool {
    if ident_in_raw(&seg.ident, &["Option", "Result"])
        || walk_ctx.use_table.ident_matches(&seg.ident, "Option")
        || walk_ctx.use_table.ident_matches(&seg.ident, "Result")
    {
        return true;
    }
    with_stripped_ident(&seg.ident, |name| {
        if let Some(target_ty) = resolver.resolve_alias_in_scope(name, walk_ctx.mod_path) {
            return resolver.type_resolves_to_ident_with_aliases(
                target_ty,
                "Option",
                walk_ctx.mod_path,
                walk_ctx.aliases,
            ) || resolver.type_resolves_to_ident_with_aliases(
                target_ty,
                "Result",
                walk_ctx.mod_path,
                walk_ctx.aliases,
            );
        }
        false
    })
}

pub(super) fn path_panic_fn(
    ep: &syn::ExprPath,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
) -> Option<(usize, &'static str, &'static str)> {
    let last = ep.path.segments.last()?;
    if walk_ctx.use_table.ident_matches(&last.ident, "panic_any")
        || walk_ctx
            .use_table
            .path_resolves_to(&ep.path, "panic", "panic_any")
    {
        return Some((line_of(last.ident.span()), "prod_panic_call", "panic_any"));
    }
    let resolved_method = walk_ctx.use_table.resolved_ident_target(
        &last.ident,
        &[
            "unwrap",
            "unwrap_err",
            "unwrap_unchecked",
            "expect",
            "expect_err",
        ],
    )?;
    let kind = if matches!(
        resolved_method,
        "unwrap" | "unwrap_err" | "unwrap_unchecked"
    ) {
        "prod_unwrap"
    } else {
        "prod_expect"
    };
    let is_option_or_result = ep.qself.is_some()
        || ep
            .path
            .segments
            .iter()
            .rev()
            .skip(1)
            .any(|seg| seg_resolves_to_option_or_result(seg, resolver, walk_ctx))
        || (ep.path.segments.len() == 1
            && (walk_ctx
                .use_table
                .path_resolves_to(&ep.path, "Option", resolved_method)
                || walk_ctx
                    .use_table
                    .path_resolves_to(&ep.path, "Result", resolved_method)));
    if !is_option_or_result {
        return None;
    }
    Some((line_of(last.ident.span()), kind, resolved_method))
}

/// 4) فحص `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!` في الشيفرة الإنتاجية (`prod_panics`).
#[must_use]
pub fn audit_prod_panics(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let resolver = parsed.local_type_resolver();
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, &'static str, &'static str)> = HashSet::new();
    let mut push_unique =
        |line: usize, kind: &'static str, key: &'static str, item_name: String, detail: String| {
            if seen.insert((line, kind, key)) {
                findings.push(SecurityAuditFinding {
                    line,
                    kind,
                    item_name,
                    detail,
                    audit: "prod_panics",
                });
            }
        };
    walk_expanded_nodes_with_ctx(
        parsed,
        skip_cfg_test,
        true,
        &mut |node, walk_ctx| match node {
            WalkNode::Expr(Expr::MethodCall(mc)) => {
                let matched = with_stripped_ident(&mc.method, |name| match name {
                    "unwrap" => Some(("prod_unwrap", "unwrap")),
                    "unwrap_err" => Some(("prod_unwrap", "unwrap_err")),
                    "unwrap_unchecked" => Some(("prod_unwrap", "unwrap_unchecked")),
                    "expect" => Some(("prod_expect", "expect")),
                    "expect_err" => Some(("prod_expect", "expect_err")),
                    _ => None,
                });
                if let Some((kind, method_name)) = matched {
                    push_unique(
                        line_of(mc.method.span()),
                        kind,
                        method_name,
                        method_name.to_owned(),
                        "production panic-prone method call".to_owned(),
                    );
                }
            }
            WalkNode::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = ec.func.as_ref()
                    && let Some((line, kind, method_name)) = path_panic_fn(ep, resolver, walk_ctx)
                {
                    push_unique(
                        line,
                        kind,
                        method_name,
                        method_name.to_owned(),
                        "production panic-prone UFCS call".to_owned(),
                    );
                }
            }
            WalkNode::Expr(Expr::Path(ep)) => {
                if let Some((line, kind, method_name)) = path_panic_fn(ep, resolver, walk_ctx) {
                    push_unique(
                        line,
                        kind,
                        method_name,
                        method_name.to_owned(),
                        "production panic-prone function value".to_owned(),
                    );
                }
            }
            WalkNode::Macro(mac) => {
                if let Some(last) = mac.path.segments.last()
                    && let Some(resolved) = walk_ctx
                        .use_table
                        .resolved_ident_target(&last.ident, PANIC_MACROS)
                {
                    push_unique(
                        line_of(last.ident.span()),
                        "prod_panic_macro",
                        resolved,
                        format!("{resolved}!"),
                        format!("production `{resolved}!` macro call"),
                    );
                }
            }
            _ => {}
        },
    );
    findings
}

/// قاعدة تمرير سياقيّة موحّدة لفحص نظافة مستهلكي `KeyedTtlStore`.
#[cfg(feature = "cli")]
pub const TTL_STORE_HYGIENE_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_ttl_store_hygiene,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };

/// قاعدة تمرير سياقيّة موحّدة لفحص `unwrap`/`expect`/`panic!` في الشيفرة الإنتاجية.
#[cfg(feature = "cli")]
pub const PROD_PANICS_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_prod_panics,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
