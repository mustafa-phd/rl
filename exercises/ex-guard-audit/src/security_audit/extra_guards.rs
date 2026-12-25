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
    ex_guard_kit::shared::extract_type_ident(ty).map(ToString::to_string)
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

use ex_guard_kit::shared::{
    attrs_have_test_fn_attr as has_test_fn_attr, item_attrs,
    visit_prod_mod_items as walk_items_prod,
};

fn is_skipped_prod_attrs(attrs: &[syn::Attribute]) -> bool {
    attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || has_test_fn_attr(attrs)
}

enum WalkNode<'a> {
    Expr(&'a Expr),
    Macro(&'a syn::Macro),
}

fn walk_macro_tokens_for_nodes(tokens: proc_macro2::TokenStream, f: &mut impl FnMut(WalkNode<'_>)) {
    let trees: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
    if trees.is_empty() {
        return;
    }

    // Try parsing comma-separated argument expressions (e.g. `println!("{}", x.unwrap())`).
    let mut chunks: Vec<proc_macro2::TokenStream> = Vec::new();
    let mut cur: Vec<proc_macro2::TokenTree> = Vec::new();
    for tt in &trees {
        if let proc_macro2::TokenTree::Punct(p) = tt
            && p.as_char() == ','
        {
            if !cur.is_empty() {
                chunks.push(cur.drain(..).collect());
            }
        } else {
            cur.push(tt.clone());
        }
    }
    if !cur.is_empty() {
        chunks.push(cur.into_iter().collect());
    }

    let mut all_parsed = !chunks.is_empty();
    let mut parsed_exprs = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        if let Ok(expr) = syn::parse2::<Expr>(chunk) {
            parsed_exprs.push(expr);
        } else {
            all_parsed = false;
            break;
        }
    }
    if all_parsed {
        for expr in &parsed_exprs {
            walk_expr_nodes(expr, f);
        }
        return;
    }

    // Fallback: walk raw token trees for nested groups, `ident!(...)` macros, and `.method(...)` calls.
    for (idx, tt) in trees.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Group(g) => {
                if let Ok(block) = syn::parse2::<Block>(proc_macro2::TokenStream::from(tt.clone()))
                {
                    walk_block_nodes(&block, f);
                } else {
                    walk_macro_tokens_for_nodes(g.stream(), f);
                }
            }
            proc_macro2::TokenTree::Ident(id) => {
                if let Some(proc_macro2::TokenTree::Punct(p)) = trees.get(idx + 1)
                    && p.as_char() == '!'
                    && let Some(proc_macro2::TokenTree::Group(g)) = trees.get(idx + 2)
                {
                    let mac = syn::Macro {
                        path: syn::Path::from(id.clone()),
                        bang_token: syn::Token![!](p.span()),
                        delimiter: match g.delimiter() {
                            proc_macro2::Delimiter::Parenthesis => {
                                syn::MacroDelimiter::Paren(syn::token::Paren::default())
                            }
                            proc_macro2::Delimiter::Brace => {
                                syn::MacroDelimiter::Brace(syn::token::Brace::default())
                            }
                            proc_macro2::Delimiter::Bracket => {
                                syn::MacroDelimiter::Bracket(syn::token::Bracket::default())
                            }
                            proc_macro2::Delimiter::None => {
                                syn::MacroDelimiter::Paren(syn::token::Paren::default())
                            }
                        },
                        tokens: g.stream(),
                    };
                    f(WalkNode::Macro(&mac));
                }
            }
            _ => {}
        }
    }
}

fn walk_expr_nodes(expr: &Expr, f: &mut impl FnMut(WalkNode<'_>)) {
    let synthetic = Block {
        brace_token: syn::token::Brace::default(),
        stmts: vec![syn::Stmt::Expr(expr.clone(), None)],
    };
    walk_block_nodes(&synthetic, f);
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
            Item::Impl(imp) if !is_skipped_prod_attrs(&imp.attrs) => {
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(m) = ii
                        && !is_skipped_prod_attrs(&m.attrs)
                    {
                        walk_block_nodes(&m.block, f);
                    }
                }
                WalkAction::SkipChildren
            }
            Item::Mod(m) if !is_skipped_prod_attrs(&m.attrs) => {
                if let Some((_, inner_items)) = &m.content {
                    walk_prod_fn_blocks(inner_items, &mut |b| walk_block_nodes(b, f));
                }
                WalkAction::SkipChildren
            }
            _ => WalkAction::SkipChildren,
        },
        AstEvent::Macro(mac) => {
            f(WalkNode::Macro(mac));
            walk_macro_tokens_for_nodes(mac.tokens.clone(), f);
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
