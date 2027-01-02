//! AST-level guards for generic `ZeroizeOnDrop` impl bounds and primitive boilerplate hygiene.

use std::collections::HashMap;

use ex_ast_core::UseAliasTable;
use ex_ast_core::ast::{alias_resolves_to, attrs_is_test_only};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, last_type_ident, with_stripped_ident,
};
use syn::{
    Expr, GenericParam, ImplItem, Item, Lit, TraitItem, Type, TypeParamBound, WherePredicate,
};

use super::SecurityAuditFinding;
#[cfg(feature = "cli")]
use crate::audit_context::{AstPassCrateContext, ExpandedItemPassRule, run_ast_pass_rules};

const MARKER_TRAIT_NAMES: &[&str] = &[
    "ZeroizeOnDrop",
    "KeyDomain",
    "NonceDomain",
    "NonEmptySecretDomain",
    "SessionState",
    "SessionAdapter",
];

fn path_matches_trait(
    path: &syn::Path,
    target: &str,
    root_aliases: &UseAliasTable,
    scope_aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(seg) = path.segments.last() else {
        return false;
    };
    if path.segments.len() == 1 {
        root_aliases.ident_matches(&seg.ident, target)
            || with_stripped_ident(&seg.ident, |s| alias_resolves_to(s, target, scope_aliases))
    } else {
        ident_eq_raw(&seg.ident, target)
    }
}

fn trait_bound_is_marker(
    bound: &TypeParamBound,
    root_aliases: &UseAliasTable,
    scope_aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let TypeParamBound::Trait(tb) = bound else {
        return false;
    };
    MARKER_TRAIT_NAMES
        .iter()
        .any(|&target| path_matches_trait(&tb.path, target, root_aliases, scope_aliases))
}

fn where_clause_bounds_param(
    where_clause: &syn::WhereClause,
    pname: &str,
    root_aliases: &UseAliasTable,
    scope_aliases: &HashMap<String, Vec<String>>,
) -> bool {
    for pred in &where_clause.predicates {
        let WherePredicate::Type(pt) = pred else {
            continue;
        };
        let Type::Path(tp) = &pt.bounded_ty else {
            continue;
        };
        if tp.qself.is_some() || tp.path.segments.len() != 1 {
            continue;
        }
        let Some(seg) = tp.path.segments.first() else {
            continue;
        };
        if ex_ast_core::shared::with_stripped_ident(&seg.ident, |s| s == pname)
            && pt
                .bounds
                .iter()
                .any(|b| trait_bound_is_marker(b, root_aliases, scope_aliases))
        {
            return true;
        }
    }
    false
}

fn check_generic_zeroize_on_drop_item(
    item: &Item,
    vctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let Item::Impl(imp) = item else {
        return;
    };
    let Some((_, trait_path, _)) = &imp.trait_ else {
        return;
    };
    let root_aliases = ctx
        .parsed
        .expanded_index(ctx.skip_cfg_test())
        .root_aliases();
    let is_zod = path_matches_trait(trait_path, "ZeroizeOnDrop", root_aliases, vctx.aliases);
    if !is_zod || !imp.items.is_empty() {
        return;
    }
    let Some(type_ident) = last_type_ident(&imp.self_ty) else {
        return;
    };
    let line = imp.impl_token.span.start().line.max(1);
    ex_ast_core::shared::with_stripped_ident(type_ident, |type_name| {
        for param in &imp.generics.params {
            let GenericParam::Type(tp) = param else {
                continue;
            };
            if tp
                .bounds
                .iter()
                .any(|b| trait_bound_is_marker(b, root_aliases, vctx.aliases))
            {
                continue;
            }
            ex_ast_core::shared::with_stripped_ident(&tp.ident, |pname| {
                if let Some(wc) = &imp.generics.where_clause
                    && where_clause_bounds_param(wc, pname, root_aliases, vctx.aliases)
                {
                    return;
                }
                findings.push(SecurityAuditFinding {
                    audit: "generic_zeroize_on_drop",
                    kind: "unbounded_generic_zeroize_on_drop",
                    line,
                    item_name: type_name.to_owned(),
                    detail: format!(
                        "level06-crate-hygiene lint: generic `impl ZeroizeOnDrop for {type_name}` must bound `{pname}: ZeroizeOnDrop`"
                    ),
                });
            });
        }
    });
}

/// قاعدة تمرير AST موحّدة لرفض `impl<T> ZeroizeOnDrop` غير المقيّدة.
#[cfg(feature = "cli")]
pub const GENERIC_ZEROIZE_ON_DROP_RULE: ExpandedItemPassRule = ExpandedItemPassRule {
    on_item: check_generic_zeroize_on_drop_item,
    skip_fn_blocks: false,
    crate_context: AstPassCrateContext::None,
};

/// Rejects unconditional empty `impl<..., T> ZeroizeOnDrop for AnyType<...> {}`
/// where a generic type parameter `T` lacks a `ZeroizeOnDrop` (or domain marker) bound.
#[must_use]
pub fn audit_generic_zeroize_on_drop(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    #[cfg(feature = "cli")]
    {
        run_ast_pass_rules(ctx, &[&GENERIC_ZEROIZE_ON_DROP_RULE])
    }
    #[cfg(not(feature = "cli"))]
    {
        let mut findings = Vec::new();
        let opts =
            ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(ctx.skip_cfg_test());
        ex_ast_core::ast::walk_expanded_items(ctx.parsed, opts, &mut |item, vctx| {
            check_generic_zeroize_on_drop_item(item, vctx, ctx, &mut findings);
        });
        findings
    }
}

fn is_hex_const_name(name: &str) -> bool {
    name.starts_with("HEX")
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn is_u8_type(ty: &Type) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    tp.qself.is_none()
        && tp.path.segments.len() == 1
        && tp
            .path
            .segments
            .first()
            .is_some_and(|s| ex_ast_core::shared::ident_eq_raw(&s.ident, "u8"))
}

fn is_hex_table_type(ty: &Type) -> bool {
    match ty {
        Type::Array(arr) => {
            is_u8_type(&arr.elem)
                && matches!(
                    &arr.len,
                    Expr::Lit(el) if matches!(&el.lit, Lit::Int(li) if li.base10_digits() == "16")
                )
        }
        Type::Reference(tr) => match tr.elem.as_ref() {
            Type::Slice(sl) => is_u8_type(&sl.elem),
            Type::Array(_) => is_hex_table_type(&tr.elem),
            _ => false,
        },
        _ => false,
    }
}

fn check_hex_const(
    findings: &mut Vec<SecurityAuditFinding>,
    ident: &syn::Ident,
    ty: &Type,
    line: usize,
) {
    with_stripped_ident(ident, |name| {
        if is_hex_const_name(name) && is_hex_table_type(ty) {
            findings.push(SecurityAuditFinding {
                audit: "primitives_boilerplate",
                kind: "hand_rolled_hex_table",
                line,
                item_name: name.to_owned(),
                detail: "primitives-boilerplate lint: hand-rolled `const HEX` table is forbidden outside `examples/stack-buf-primitives/` and `examples/token-primitives/` (reuse `stack_buf_primitives::HEX_LOWER`, `HEX_UPPER`, `token_primitives::sha256_hex`, or `hex_encode_into` instead)".to_owned(),
            });
        }
    });
}

fn check_hex_nibble_fn(findings: &mut Vec<SecurityAuditFinding>, ident: &syn::Ident, line: usize) {
    if ident_eq_raw(ident, "hex_nibble") {
        findings.push(SecurityAuditFinding {
            audit: "primitives_boilerplate",
            kind: "hand_rolled_hex_nibble",
            line,
            item_name: "hex_nibble".to_owned(),
            detail: "primitives-boilerplate lint: hand-rolled `fn hex_nibble` helper is forbidden outside `examples/stack-buf-primitives/` and `examples/token-primitives/` (reuse `stack_buf_primitives::hex_digit_value` or `token_primitives::hex_digit_value` instead)".to_owned(),
        });
    }
}

fn check_primitives_boilerplate_item(
    item: &Item,
    _vctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let skip_cfg_test = ctx.skip_cfg_test();
    match item {
        Item::Const(node) => {
            if !(skip_cfg_test && attrs_is_test_only(&node.attrs)) {
                check_hex_const(
                    findings,
                    &node.ident,
                    &node.ty,
                    node.const_token.span.start().line.max(1),
                );
            }
        }
        Item::Fn(node) => {
            if !(skip_cfg_test && attrs_is_test_only(&node.attrs)) {
                check_hex_nibble_fn(
                    findings,
                    &node.sig.ident,
                    node.sig.fn_token.span.start().line.max(1),
                );
            }
        }
        Item::Static(node) => {
            if !(skip_cfg_test && attrs_is_test_only(&node.attrs))
                && let Some(attr) = node.attrs.iter().find(|a| {
                    super::attr_has_effective_ident(
                        a,
                        "global_allocator",
                        ex_ast_core::ast::cfg::CfgPolarity::MayHold,
                    )
                })
            {
                findings.push(SecurityAuditFinding {
                    audit: "primitives_boilerplate",
                    kind: "raw_global_allocator",
                    line: attr.pound_token.span.start().line.max(1),
                    item_name: ident_to_owned_stripped(&node.ident),
                    detail: "primitives-boilerplate lint: raw `#[global_allocator]` boilerplate in `allocation_budgets*.rs` is forbidden; use `rl_alloc_counter::allocation_budget_suite!` instead".to_owned(),
                });
            }
        }
        Item::Impl(imp) => {
            if skip_cfg_test && attrs_is_test_only(&imp.attrs) {
                return;
            }
            for ii in &imp.items {
                match ii {
                    ImplItem::Const(node)
                        if !(skip_cfg_test && attrs_is_test_only(&node.attrs)) =>
                    {
                        check_hex_const(
                            findings,
                            &node.ident,
                            &node.ty,
                            node.const_token.span.start().line.max(1),
                        );
                    }
                    ImplItem::Fn(node) if !(skip_cfg_test && attrs_is_test_only(&node.attrs)) => {
                        check_hex_nibble_fn(
                            findings,
                            &node.sig.ident,
                            node.sig.fn_token.span.start().line.max(1),
                        );
                    }
                    _ => {}
                }
            }
        }
        Item::Trait(tr) => {
            if skip_cfg_test && attrs_is_test_only(&tr.attrs) {
                return;
            }
            for ti in &tr.items {
                match ti {
                    TraitItem::Const(node)
                        if !(skip_cfg_test && attrs_is_test_only(&node.attrs)) =>
                    {
                        check_hex_const(
                            findings,
                            &node.ident,
                            &node.ty,
                            node.const_token.span.start().line.max(1),
                        );
                    }
                    TraitItem::Fn(node) if !(skip_cfg_test && attrs_is_test_only(&node.attrs)) => {
                        check_hex_nibble_fn(
                            findings,
                            &node.sig.ident,
                            node.sig.fn_token.span.start().line.max(1),
                        );
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// قاعدة تمرير AST موحّدة لرصد الجداول السداسية اليدوية و`#[global_allocator]` الخام.
#[cfg(feature = "cli")]
pub const PRIMITIVES_BOILERPLATE_RULE: ExpandedItemPassRule = ExpandedItemPassRule {
    on_item: check_primitives_boilerplate_item,
    skip_fn_blocks: false,
    crate_context: AstPassCrateContext::None,
};

/// Detects hand-rolled `const HEX*` tables, `fn hex_nibble` helpers, and raw `#[global_allocator]` statics.
#[must_use]
pub fn audit_primitives_boilerplate(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    #[cfg(feature = "cli")]
    {
        run_ast_pass_rules(ctx, &[&PRIMITIVES_BOILERPLATE_RULE])
    }
    #[cfg(not(feature = "cli"))]
    {
        let mut findings = Vec::new();
        let opts =
            ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(ctx.skip_cfg_test());
        ex_ast_core::ast::walk_expanded_items(ctx.parsed, opts, &mut |item, vctx| {
            check_primitives_boilerplate_item(item, vctx, ctx, &mut findings);
        });
        findings
    }
}
