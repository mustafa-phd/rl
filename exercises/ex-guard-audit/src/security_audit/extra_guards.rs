//! فحوصات أمنية إضافية مبنية على AST لتغطية القواعد المنقولة من Python regex
//! (`app_state_and_order_by`, `primitive_policy_enums`, `ttl_store_hygiene`,
//! `prod_panics`, `stack_buf_zeroize`) عبر `syn::visit::Visit` و`AstWalker`.

mod rules;
pub use rules::*;

use std::collections::HashSet;

use ex_guard_kit::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_guard_kit::ast::{ParsedSource, attrs_is_false_in_prod, attrs_is_test_only};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ImplItemFn, Item, TraitItemFn, Type};

use crate::security_audit::SecurityAuditFinding;

fn line_of(span: proc_macro2::Span) -> usize {
    span.start().line.max(1)
}

fn type_root_ident_str(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(r) => type_root_ident_str(&r.elem),
        Type::Group(g) => type_root_ident_str(&g.elem),
        Type::Paren(p) => type_root_ident_str(&p.elem),
        _ => None,
    }
}

fn has_derive_ident(attrs: &[syn::Attribute], target: &str) -> bool {
    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.segments.last().is_some_and(|s| s.ident == target) {
                found = true;
            }
            Ok(())
        });
        if found {
            return true;
        }
    }
    false
}

fn has_test_fn_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
    })
}

fn item_attrs(item: &Item) -> &[syn::Attribute] {
    match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

fn is_skipped_prod_attrs(attrs: &[syn::Attribute]) -> bool {
    attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || has_test_fn_attr(attrs)
}

fn walk_items_prod(items: &[Item], f: &mut impl FnMut(&Item)) {
    struct ProdModItemVisitor<'a, F> {
        f: &'a mut F,
    }

    impl<'ast, F: FnMut(&Item)> Visit<'ast> for ProdModItemVisitor<'_, F> {
        fn visit_item(&mut self, node: &'ast Item) {
            if is_skipped_prod_attrs(item_attrs(node)) {
                return;
            }
            (self.f)(node);
            if let Item::Mod(m) = node {
                visit::visit_item_mod(self, m);
            }
        }
    }

    let mut visitor = ProdModItemVisitor { f };
    for item in items {
        visitor.visit_item(item);
    }
}

enum WalkNode<'a> {
    Expr(&'a Expr),
    Macro(&'a syn::Macro),
}

fn walk_block_nodes(block: &Block, f: &mut impl FnMut(WalkNode<'_>)) {
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Local(l) => {
            if attrs_is_false_in_prod(&l.attrs) || attrs_is_test_only(&l.attrs) {
                WalkAction::SkipChildren
            } else {
                WalkAction::Continue
            }
        }
        AstEvent::Item(it) => match it {
            Item::Fn(inner) if !is_skipped_prod_attrs(&inner.attrs) => WalkAction::Continue,
            _ => WalkAction::SkipChildren,
        },
        AstEvent::Macro(mac) => {
            f(WalkNode::Macro(mac));
            WalkAction::SkipChildren
        }
        AstEvent::Expr(expr) => {
            if !matches!(expr, Expr::Macro(_)) {
                f(WalkNode::Expr(expr));
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}

fn walk_prod_fn_blocks(items: &[Item], f: &mut impl FnMut(&Block)) {
    struct ProdFnBlockVisitor<'a, F> {
        f: &'a mut F,
    }

    impl<'ast, F: FnMut(&Block)> Visit<'ast> for ProdFnBlockVisitor<'_, F> {
        fn visit_item(&mut self, node: &'ast Item) {
            if is_skipped_prod_attrs(item_attrs(node)) {
                return;
            }
            match node {
                Item::Fn(func) => (self.f)(&func.block),
                Item::Mod(m) => visit::visit_item_mod(self, m),
                Item::Impl(imp) => visit::visit_item_impl(self, imp),
                Item::Trait(tr) => visit::visit_item_trait(self, tr),
                _ => {}
            }
        }

        fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
            if !attrs_is_false_in_prod(&node.attrs) && !attrs_is_test_only(&node.attrs) {
                (self.f)(&node.block);
            }
        }

        fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
            if !attrs_is_false_in_prod(&node.attrs)
                && !attrs_is_test_only(&node.attrs)
                && let Some(b) = &node.default
            {
                (self.f)(b);
            }
        }
    }

    let mut visitor = ProdFnBlockVisitor { f };
    for item in items {
        visitor.visit_item(item);
    }
}
