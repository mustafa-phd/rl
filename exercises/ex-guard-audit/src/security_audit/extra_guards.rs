//! فحوصات أمنية إضافية مبنية على AST لتغطية القواعد المنقولة من Python regex
//! (`app_state_and_order_by`, `primitive_policy_enums`, `ttl_store_hygiene`,
//! `prod_panics`, `stack_buf_zeroize`) عبر `syn::visit::Visit` و`AstWalker`.

mod audit_log_rule;
mod ctor_alloc;
mod ctor_safety;
mod order_by;
mod order_by_scan;
mod policy_ttl;
mod raw_secret;
mod rules;
mod ttl_and_panics;
mod ttl_try_new;
mod zeroize_rule;
pub use audit_log_rule::{DISCARDED_AUDIT_LOG_RULE, audit_discarded_audit_log};
pub use ctor_safety::{CTOR_SAFETY_RULE, audit_ctor_safety};
pub use rules::*;
pub use ttl_and_panics::{
    PROD_PANICS_RULE, TTL_STORE_HYGIENE_RULE, audit_prod_panics, audit_ttl_store_hygiene,
};
pub use zeroize_rule::{STACK_BUF_ZEROIZE_RULE, audit_stack_buf_zeroize};

use std::collections::HashSet;
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_expr_prod_prunable,
};
use ex_ast_core::ast::{MacroTokenItem, MacroWalkOptions, ParsedSource, walk_macro_tokens};
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Stmt, TraitItem, Type};

use crate::security_audit::SecurityAuditFinding;

use ex_ast_core::shared::line_of;

fn type_root_ident_str(ty: &Type) -> Option<String> {
    ex_ast_core::shared::extract_type_ident(ty).map(ToString::to_string)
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

fn walk_macro_node_with_index(
    mac: &syn::Macro,
    skip_cfg_test: bool,
    skip_const_blocks: bool,
    macro_index: Option<&ex_ast_core::ast::MacroIndex>,
    f: &mut impl FnMut(WalkNode<'_>),
) {
    if mac.path.is_ident("macro_rules") {
        return;
    }
    f(WalkNode::Macro(mac));
    let nested_index = None;
    let mut handle_token = |item: MacroTokenItem<'_>| {
        match item {
            MacroTokenItem::Expr(expr) => {
                walk_expr_nodes_with_index(expr, skip_cfg_test, skip_const_blocks, nested_index, f)
            }
            MacroTokenItem::Block(block) => {
                walk_block_nodes_with_index(
                    &block,
                    skip_cfg_test,
                    skip_const_blocks,
                    nested_index,
                    f,
                );
            }
            MacroTokenItem::Stmt(stmt) => match *stmt {
                Stmt::Local(loc) => {
                    if !is_skipped_attrs_cfg(&loc.attrs, skip_cfg_test)
                        && let Some(init) = loc.init
                    {
                        walk_expr_nodes_with_index(
                            &init.expr,
                            skip_cfg_test,
                            skip_const_blocks,
                            nested_index,
                            f,
                        );
                        if let Some((_, diverge)) = init.diverge {
                            walk_expr_nodes_with_index(
                                &diverge,
                                skip_cfg_test,
                                skip_const_blocks,
                                nested_index,
                                f,
                            );
                        }
                    }
                }
                Stmt::Item(it) => walk_item_nodes_with_index(
                    &it,
                    skip_cfg_test,
                    skip_const_blocks,
                    nested_index,
                    f,
                ),
                Stmt::Expr(expr, _) => {
                    walk_expr_nodes_with_index(
                        &expr,
                        skip_cfg_test,
                        skip_const_blocks,
                        nested_index,
                        f,
                    );
                }
                Stmt::Macro(sm) => {
                    if !is_skipped_attrs_cfg(&sm.attrs, skip_cfg_test) {
                        walk_macro_node_with_index(
                            &sm.mac,
                            skip_cfg_test,
                            skip_const_blocks,
                            nested_index,
                            f,
                        );
                    }
                }
            },
            MacroTokenItem::File(file) => {
                walk_items_with_cfg(&file.items, skip_cfg_test, &mut |it| {
                    walk_item_nodes_with_index(
                        it,
                        skip_cfg_test,
                        skip_const_blocks,
                        nested_index,
                        f,
                    );
                });
            }
            MacroTokenItem::TokenTrees(_) => {}
        }
        ControlFlow::Continue(())
    };
    if let Some(idx) = macro_index {
        let _ = idx.walk_expanded_expr_or_stmt_macro(mac, &mut handle_token);
    } else {
        let _ = walk_macro_tokens(mac, MacroWalkOptions::FULL, &mut handle_token);
    }
}

fn handle_walk_event(
    ev: AstEvent<'_>,
    skip_cfg_test: bool,
    skip_const_blocks: bool,
    macro_index: Option<&ex_ast_core::ast::MacroIndex>,
    f: &mut impl FnMut(WalkNode<'_>),
) -> WalkAction {
    match ev {
        AstEvent::Item(it) => {
            if !is_skipped_attrs_cfg(item_attrs(it), skip_cfg_test) {
                if let Item::Mod(m) = it {
                    if let Some((_, inner)) = &m.content {
                        walk_items_with_cfg(inner, skip_cfg_test, &mut |nested| {
                            walk_item_nodes_with_index(
                                nested,
                                skip_cfg_test,
                                skip_const_blocks,
                                macro_index,
                                f,
                            );
                        });
                    }
                } else {
                    walk_item_nodes_with_index(
                        it,
                        skip_cfg_test,
                        skip_const_blocks,
                        macro_index,
                        f,
                    );
                }
            }
            WalkAction::SkipChildren
        }
        AstEvent::Macro(mac) => {
            walk_macro_node_with_index(mac, skip_cfg_test, skip_const_blocks, macro_index, f);
            WalkAction::SkipChildren
        }
        AstEvent::Expr(expr) => {
            if skip_const_blocks && matches!(expr, Expr::Const(_)) {
                return WalkAction::SkipChildren;
            }
            if !matches!(expr, Expr::Macro(_)) {
                f(WalkNode::Expr(expr));
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    }
}

fn walk_expr_nodes_with_index(
    expr: &Expr,
    skip_cfg_test: bool,
    skip_const_blocks: bool,
    macro_index: Option<&ex_ast_core::ast::MacroIndex>,
    f: &mut impl FnMut(WalkNode<'_>),
) {
    let _ = walk_expr_prod_prunable(expr, skip_cfg_test, |ev, _| {
        handle_walk_event(ev, skip_cfg_test, skip_const_blocks, macro_index, f)
    });
}

fn walk_block_nodes(block: &Block, skip_cfg_test: bool, f: &mut impl FnMut(WalkNode<'_>)) {
    walk_block_nodes_with_index(block, skip_cfg_test, false, None, f);
}

fn walk_block_nodes_with_index(
    block: &Block,
    skip_cfg_test: bool,
    skip_const_blocks: bool,
    macro_index: Option<&ex_ast_core::ast::MacroIndex>,
    f: &mut impl FnMut(WalkNode<'_>),
) {
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        handle_walk_event(ev, skip_cfg_test, skip_const_blocks, macro_index, f)
    });
}

fn walk_item_nodes_with_index(
    item: &Item,
    skip_cfg_test: bool,
    skip_const_blocks: bool,
    macro_index: Option<&ex_ast_core::ast::MacroIndex>,
    f: &mut impl FnMut(WalkNode<'_>),
) {
    match item {
        Item::Fn(func) => walk_block_nodes_with_index(
            &func.block,
            skip_cfg_test,
            skip_const_blocks,
            macro_index,
            f,
        ),
        Item::Impl(imp) => {
            for ii in &imp.items {
                match ii {
                    ImplItem::Fn(m) if !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) => {
                        walk_block_nodes_with_index(
                            &m.block,
                            skip_cfg_test,
                            skip_const_blocks,
                            macro_index,
                            f,
                        );
                    }
                    ImplItem::Const(c) if !is_skipped_attrs_cfg(&c.attrs, skip_cfg_test) => {
                        walk_expr_nodes_with_index(
                            &c.expr,
                            skip_cfg_test,
                            skip_const_blocks,
                            macro_index,
                            f,
                        );
                    }
                    ImplItem::Macro(m) if !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) => {
                        walk_macro_node_with_index(
                            &m.mac,
                            skip_cfg_test,
                            skip_const_blocks,
                            macro_index,
                            f,
                        );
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
                            walk_block_nodes_with_index(
                                b,
                                skip_cfg_test,
                                skip_const_blocks,
                                macro_index,
                                f,
                            );
                        }
                    }
                    TraitItem::Const(c) if !is_skipped_attrs_cfg(&c.attrs, skip_cfg_test) => {
                        if let Some((_, expr)) = &c.default {
                            walk_expr_nodes_with_index(
                                expr,
                                skip_cfg_test,
                                skip_const_blocks,
                                macro_index,
                                f,
                            );
                        }
                    }
                    TraitItem::Macro(m) if !is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) => {
                        walk_macro_node_with_index(
                            &m.mac,
                            skip_cfg_test,
                            skip_const_blocks,
                            macro_index,
                            f,
                        );
                    }
                    _ => {}
                }
            }
        }
        Item::Const(c) => {
            walk_expr_nodes_with_index(&c.expr, skip_cfg_test, skip_const_blocks, macro_index, f)
        }
        Item::Static(s) => {
            walk_expr_nodes_with_index(&s.expr, skip_cfg_test, skip_const_blocks, macro_index, f)
        }
        Item::Macro(m) => {
            walk_macro_node_with_index(&m.mac, skip_cfg_test, skip_const_blocks, macro_index, f)
        }
        _ => {}
    }
}

fn walk_prod_nodes(items: &[Item], f: &mut impl FnMut(WalkNode<'_>)) {
    walk_items_with_cfg(items, true, &mut |item| {
        walk_item_nodes_with_index(item, true, false, None, f);
    });
}

fn walk_expanded_nodes_with_ctx<'a>(
    parsed: &'a ParsedSource,
    skip_cfg_test: bool,
    skip_const_blocks: bool,
    f: &mut impl FnMut(WalkNode<'_>, &ex_ast_core::ast::ItemWalkContext<'a>),
) {
    let macro_index = parsed.macro_index();
    let opts = ex_ast_core::ast::ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        if !is_skipped_attrs_cfg(item_attrs(item), skip_cfg_test) {
            walk_item_nodes_with_index(
                item,
                skip_cfg_test,
                skip_const_blocks,
                Some(macro_index),
                &mut |node| {
                    f(node, walk_ctx);
                },
            );
        }
    });
}
