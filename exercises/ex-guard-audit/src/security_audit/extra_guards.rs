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

fn is_skipped_attrs_cfg(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    if skip_cfg_test {
        is_skipped_prod_attrs(attrs)
    } else {
        ex_ast_core::ast::attrs_is_false_in_prod(attrs)
            && !ex_ast_core::ast::attrs_is_test_only(attrs)
    }
}

fn walk_items_with_cfg(items: &[Item], skip_cfg_test: bool, f: &mut impl FnMut(&Item)) {
    for item in items {
        if is_skipped_attrs_cfg(item_attrs(item), skip_cfg_test) {
            continue;
        }
        f(item);
        if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            walk_items_with_cfg(inner, skip_cfg_test, f);
        }
    }
}

fn walk_macro_node(mac: &syn::Macro, skip_cfg_test: bool, f: &mut impl FnMut(WalkNode<'_>)) {
    f(WalkNode::Macro(mac));
    let _ = walk_macro_tokens(mac, MacroWalkOptions::FULL, &mut |item| {
        match item {
            MacroTokenItem::Expr(expr) => walk_expr_nodes(expr, skip_cfg_test, f),
            MacroTokenItem::Block(block) => walk_block_nodes(&block, skip_cfg_test, f),
            MacroTokenItem::Stmt(stmt) => match *stmt {
                Stmt::Local(loc) => {
                    if !is_skipped_attrs_cfg(&loc.attrs, skip_cfg_test)
                        && let Some(init) = loc.init
                    {
                        walk_expr_nodes(&init.expr, skip_cfg_test, f);
                        if let Some((_, diverge)) = init.diverge {
                            walk_expr_nodes(&diverge, skip_cfg_test, f);
                        }
                    }
                }
                Stmt::Item(it) => walk_nodes_with_cfg(std::slice::from_ref(&it), skip_cfg_test, f),
                Stmt::Expr(expr, _) => walk_expr_nodes(&expr, skip_cfg_test, f),
                Stmt::Macro(sm) => {
                    if !is_skipped_attrs_cfg(&sm.attrs, skip_cfg_test) {
                        walk_macro_node(&sm.mac, skip_cfg_test, f);
                    }
                }
            },
            MacroTokenItem::File(file) => walk_nodes_with_cfg(&file.items, skip_cfg_test, f),
            MacroTokenItem::TokenTrees(_) => {}
        }
        ControlFlow::Continue(())
    });
}

fn handle_walk_event(
    ev: AstEvent<'_>,
    skip_cfg_test: bool,
    f: &mut impl FnMut(WalkNode<'_>),
) -> WalkAction {
    match ev {
        AstEvent::Item(it) => {
            if !is_skipped_attrs_cfg(item_attrs(it), skip_cfg_test) {
                walk_nodes_with_cfg(std::slice::from_ref(it), skip_cfg_test, f);
            }
            WalkAction::SkipChildren
        }
        AstEvent::Macro(mac) => {
            walk_macro_node(mac, skip_cfg_test, f);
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

fn walk_expr_nodes(expr: &Expr, skip_cfg_test: bool, f: &mut impl FnMut(WalkNode<'_>)) {
    let _ = walk_expr_prod_prunable(expr, skip_cfg_test, |ev, _| {
        handle_walk_event(ev, skip_cfg_test, f)
    });
}

fn walk_block_nodes(block: &Block, skip_cfg_test: bool, f: &mut impl FnMut(WalkNode<'_>)) {
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        handle_walk_event(ev, skip_cfg_test, f)
    });
}

fn walk_prod_nodes(items: &[Item], f: &mut impl FnMut(WalkNode<'_>)) {
    walk_nodes_with_cfg(items, true, f);
}

fn walk_nodes_with_cfg(items: &[Item], skip_cfg_test: bool, f: &mut impl FnMut(WalkNode<'_>)) {
    walk_items_with_cfg(items, skip_cfg_test, &mut |item| match item {
        Item::Fn(func) => walk_block_nodes(&func.block, skip_cfg_test, f),
        Item::Impl(imp) => {
            for ii in &imp.items {
                match ii {
                    ImplItem::Fn(m) if !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) => {
                        walk_block_nodes(&m.block, skip_cfg_test, f);
                    }
                    ImplItem::Const(c) if !is_skipped_attrs_cfg(&c.attrs, skip_cfg_test) => {
                        walk_expr_nodes(&c.expr, skip_cfg_test, f);
                    }
                    ImplItem::Macro(m) if !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) => {
                        walk_macro_node(&m.mac, skip_cfg_test, f);
                    }
                    _ => {}
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                match ti {
                    TraitItem::Fn(m) if !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) => {
                        if let Some(b) = &m.default {
                            walk_block_nodes(b, skip_cfg_test, f);
                        }
                    }
                    TraitItem::Const(c) if !is_skipped_attrs_cfg(&c.attrs, skip_cfg_test) => {
                        if let Some((_, expr)) = &c.default {
                            walk_expr_nodes(expr, skip_cfg_test, f);
                        }
                    }
                    TraitItem::Macro(m) if !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) => {
                        walk_macro_node(&m.mac, skip_cfg_test, f);
                    }
                    _ => {}
                }
            }
        }
        Item::Const(c) => walk_expr_nodes(&c.expr, skip_cfg_test, f),
        Item::Static(s) => walk_expr_nodes(&s.expr, skip_cfg_test, f),
        Item::Macro(m) => walk_macro_node(&m.mac, skip_cfg_test, f),
        _ => {}
    });
}
