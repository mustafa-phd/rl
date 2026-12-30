//! AST-level guards for generic `ZeroizeOnDrop` impl bounds and primitive boilerplate hygiene.

use std::collections::HashMap;

use ex_ast_core::UseAliasTable;
use ex_ast_core::ast::alias_resolves_to;
use ex_ast_core::shared::{last_type_ident, strip_raw_ident};
use syn::visit::{self, Visit};
use syn::{
    Expr, GenericParam, ItemConst, ItemFn, ItemStatic, Lit, Macro, Type, TypeParamBound,
    WherePredicate,
};

use super::SecurityAuditFinding;
use super::helpers::visit_impls;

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
            || alias_resolves_to(&strip_raw_ident(&seg.ident), target, scope_aliases)
    } else {
        strip_raw_ident(&seg.ident) == target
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
        if strip_raw_ident(&seg.ident) == pname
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

/// Rejects unconditional empty `impl<..., T> ZeroizeOnDrop for AnyType<...> {}`
/// where a generic type parameter `T` lacks a `ZeroizeOnDrop` (or domain marker) bound.
#[must_use]
pub fn audit_generic_zeroize_on_drop(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let root_aliases = ctx
        .parsed
        .expanded_index(ctx.skip_cfg_test())
        .root_aliases();
    visit_impls(ctx.parsed, ctx.skip_cfg_test(), &mut |imp, vctx| {
        let Some((_, trait_path, _)) = &imp.trait_ else {
            return;
        };
        let is_zod = path_matches_trait(trait_path, "ZeroizeOnDrop", root_aliases, vctx.aliases);
        if !is_zod || !imp.items.is_empty() {
            return;
        }
        let Some(type_ident) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let type_name = strip_raw_ident(type_ident);
        let line = imp.impl_token.span.start().line.max(1);
        for param in &imp.generics.params {
            let GenericParam::Type(tp) = param else {
                continue;
            };
            let pname = strip_raw_ident(&tp.ident);
            if tp
                .bounds
                .iter()
                .any(|b| trait_bound_is_marker(b, root_aliases, vctx.aliases))
            {
                continue;
            }
            if let Some(wc) = &imp.generics.where_clause
                && where_clause_bounds_param(wc, &pname, root_aliases, vctx.aliases)
            {
                continue;
            }
            findings.push(SecurityAuditFinding {
                audit: "generic_zeroize_on_drop",
                kind: "unbounded_generic_zeroize_on_drop",
                line,
                item_name: type_name.clone(),
                detail: format!(
                    "level06-crate-hygiene lint: generic `impl ZeroizeOnDrop for {type_name}` must bound `{pname}: ZeroizeOnDrop`"
                ),
            });
        }
    });
    findings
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
            .is_some_and(|s| strip_raw_ident(&s.ident) == "u8")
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

struct PrimitivesBoilerplateVisitor {
    findings: Vec<SecurityAuditFinding>,
}

impl<'ast> Visit<'ast> for PrimitivesBoilerplateVisitor {
    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        let name = strip_raw_ident(&node.ident);
        if is_hex_const_name(&name) && is_hex_table_type(&node.ty) {
            self.findings.push(SecurityAuditFinding {
                audit: "primitives_boilerplate",
                kind: "hand_rolled_hex_table",
                line: node.const_token.span.start().line.max(1),
                item_name: name,
                detail: "primitives-boilerplate lint: hand-rolled `const HEX` table is forbidden outside `examples/stack-buf-primitives/` and `examples/token-primitives/` (reuse `stack_buf_primitives::HEX_LOWER`, `HEX_UPPER`, `token_primitives::sha256_hex`, or `hex_encode_into` instead)".to_owned(),
            });
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let name = strip_raw_ident(&node.sig.ident);
        if name == "hex_nibble" {
            self.findings.push(SecurityAuditFinding {
                audit: "primitives_boilerplate",
                kind: "hand_rolled_hex_nibble",
                line: node.sig.fn_token.span.start().line.max(1),
                item_name: name,
                detail: "primitives-boilerplate lint: hand-rolled `fn hex_nibble` helper is forbidden outside `examples/stack-buf-primitives/` and `examples/token-primitives/` (reuse `stack_buf_primitives::hex_digit_value` or `token_primitives::hex_digit_value` instead)".to_owned(),
            });
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if let Some(attr) = node
            .attrs
            .iter()
            .find(|a| a.path().is_ident("global_allocator"))
        {
            self.findings.push(SecurityAuditFinding {
                audit: "primitives_boilerplate",
                kind: "raw_global_allocator",
                line: attr.pound_token.span.start().line.max(1),
                item_name: strip_raw_ident(&node.ident),
                detail: "primitives-boilerplate lint: raw `#[global_allocator]` boilerplate in `allocation_budgets*.rs` is forbidden; use `rl_alloc_counter::allocation_budget_suite!` instead".to_owned(),
            });
        }
        visit::visit_item_static(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        visit::visit_macro(self, node);
    }
}

/// Detects hand-rolled `const HEX*` tables, `fn hex_nibble` helpers, and raw `#[global_allocator]` statics.
#[must_use]
pub fn audit_primitives_boilerplate(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut visitor = PrimitivesBoilerplateVisitor {
        findings: Vec::new(),
    };
    visitor.visit_file(ctx.parsed.file());
    visitor.findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditContext, ParsedSource};

    #[test]
    fn flags_unbounded_generic_zeroize_on_drop_and_accepts_bounded() {
        let bad = r#"
            struct Store<D, V>(D, V);
            impl<D: KeyDomain, V> zeroize::ZeroizeOnDrop for Store<D, V> {}
        "#;
        let parsed = ParsedSource::parse_or_panic(bad);
        let ctx = AuditContext::new(&parsed);
        let findings = audit_generic_zeroize_on_drop(&ctx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, "unbounded_generic_zeroize_on_drop");
        assert!(findings[0].detail.contains("must bound `V: ZeroizeOnDrop`"));

        let good = r#"
            struct Store<D, V>(D, V);
            impl<D: KeyDomain, V> ZeroizeOnDrop for Store<D, V> where V: ZeroizeOnDrop {}
        "#;
        let parsed_good = ParsedSource::parse_or_panic(good);
        let ctx_good = AuditContext::new(&parsed_good);
        assert!(audit_generic_zeroize_on_drop(&ctx_good).is_empty());
    }

    #[test]
    fn flags_hand_rolled_hex_and_raw_global_allocator() {
        let src = r#"
            const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
            fn hex_nibble(b: u8) -> Option<u8> { None }
            #[global_allocator]
            static ALLOC: CountingAlloc = CountingAlloc;
        "#;
        let parsed = ParsedSource::parse_or_panic(src);
        let ctx = AuditContext::new(&parsed);
        let findings = audit_primitives_boilerplate(&ctx);
        let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            vec![
                "hand_rolled_hex_table",
                "hand_rolled_hex_nibble",
                "raw_global_allocator",
            ]
        );
    }
}
