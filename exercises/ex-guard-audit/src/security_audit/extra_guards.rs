//! فحوصات أمنية إضافية مبنية على AST لتغطية القواعد المنقولة من Python regex
//! (`app_state_and_order_by`, `primitive_policy_enums`, `ttl_store_hygiene`,
//! `prod_panics`, `stack_buf_zeroize`) عبر `syn::visit::Visit` و`AstWalker`.

mod audit_log_rule;
mod order_by;
mod policy_ttl;
mod raw_secret;
mod rules;
mod ttl_and_panics;
mod ttl_try_new;
mod zeroize_rule;
pub use audit_log_rule::audit_discarded_audit_log;
pub use rules::*;
pub use ttl_and_panics::{
    audit_prod_panics, audit_prod_panics_with_cfg, audit_ttl_store_hygiene,
    audit_ttl_store_hygiene_with_cfg,
};
pub use zeroize_rule::{audit_stack_buf_zeroize, audit_stack_buf_zeroize_with_cfg};

use std::collections::HashSet;
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_expr_prod_prunable,
};
use ex_ast_core::ast::{MacroTokenItem, MacroWalkOptions, ParsedSource, walk_macro_tokens};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Stmt, TraitItem, Type};

use crate::security_audit::SecurityAuditFinding;

use ex_ast_core::shared::line_of;

fn type_root_ident_str(ty: &Type) -> Option<String> {
    ex_ast_core::shared::extract_type_ident(ty).map(ToString::to_string)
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

use ex_ast_core::shared::{
    attrs_is_skipped_in_prod as is_skipped_prod_attrs, item_attrs,
    visit_prod_mod_items as walk_items_prod,
};

enum WalkNode<'a> {
    Expr(&'a Expr),
    Macro(&'a syn::Macro),
}

fn walk_macro_node(mac: &syn::Macro, f: &mut impl FnMut(WalkNode<'_>)) {
    f(WalkNode::Macro(mac));
    let _ = walk_macro_tokens(mac, MacroWalkOptions::FULL, &mut |item| {
        match item {
            MacroTokenItem::Expr(expr) => walk_expr_nodes(expr, f),
            MacroTokenItem::Block(block) => walk_block_nodes(&block, f),
            MacroTokenItem::Stmt(stmt) => match *stmt {
                Stmt::Local(loc) => {
                    if !is_skipped_prod_attrs(&loc.attrs)
                        && let Some(init) = loc.init
                    {
                        walk_expr_nodes(&init.expr, f);
                        if let Some((_, diverge)) = init.diverge {
                            walk_expr_nodes(&diverge, f);
                        }
                    }
                }
                Stmt::Item(it) => walk_prod_nodes(std::slice::from_ref(&it), f),
                Stmt::Expr(expr, _) => walk_expr_nodes(&expr, f),
                Stmt::Macro(sm) => {
                    if !is_skipped_prod_attrs(&sm.attrs) {
                        walk_macro_node(&sm.mac, f);
                    }
                }
            },
            MacroTokenItem::File(file) => walk_prod_nodes(&file.items, f),
            MacroTokenItem::TokenTrees(_) => {}
        }
        ControlFlow::Continue(())
    });
}

fn handle_walk_event(ev: AstEvent<'_>, f: &mut impl FnMut(WalkNode<'_>)) -> WalkAction {
    match ev {
        AstEvent::Item(it) => {
            if !is_skipped_prod_attrs(item_attrs(it)) {
                walk_prod_nodes(std::slice::from_ref(it), f);
            }
            WalkAction::SkipChildren
        }
        AstEvent::Macro(mac) => {
            walk_macro_node(mac, f);
            WalkAction::SkipChildren
        }
        AstEvent::Expr(expr) => {
            if !matches!(expr, Expr::Macro(_)) {
                f(WalkNode::Expr(expr));
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    }
}

fn walk_expr_nodes(expr: &Expr, f: &mut impl FnMut(WalkNode<'_>)) {
    let _ = walk_expr_prod_prunable(expr, true, |ev, _| handle_walk_event(ev, f));
}

fn walk_block_nodes(block: &Block, f: &mut impl FnMut(WalkNode<'_>)) {
    let _ = walk_block_prod_prunable(block, true, |ev, _| handle_walk_event(ev, f));
}

fn walk_prod_nodes(items: &[Item], f: &mut impl FnMut(WalkNode<'_>)) {
    walk_items_prod(items, &mut |item| match item {
        Item::Fn(func) => walk_block_nodes(&func.block, f),
        Item::Impl(imp) => {
            for ii in &imp.items {
                match ii {
                    ImplItem::Fn(m) if !is_skipped_prod_attrs(&m.attrs) => {
                        walk_block_nodes(&m.block, f);
                    }
                    ImplItem::Const(c) if !is_skipped_prod_attrs(&c.attrs) => {
                        walk_expr_nodes(&c.expr, f);
                    }
                    ImplItem::Macro(m) if !is_skipped_prod_attrs(&m.attrs) => {
                        walk_macro_node(&m.mac, f);
                    }
                    _ => {}
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                match ti {
                    TraitItem::Fn(m) if !is_skipped_prod_attrs(&m.attrs) => {
                        if let Some(b) = &m.default {
                            walk_block_nodes(b, f);
                        }
                    }
                    TraitItem::Const(c) if !is_skipped_prod_attrs(&c.attrs) => {
                        if let Some((_, expr)) = &c.default {
                            walk_expr_nodes(expr, f);
                        }
                    }
                    TraitItem::Macro(m) if !is_skipped_prod_attrs(&m.attrs) => {
                        walk_macro_node(&m.mac, f);
                    }
                    _ => {}
                }
            }
        }
        Item::Const(c) => walk_expr_nodes(&c.expr, f),
        Item::Static(s) => walk_expr_nodes(&s.expr, f),
        Item::Macro(im) => walk_macro_node(&im.mac, f),
        _ => {}
    });
}
