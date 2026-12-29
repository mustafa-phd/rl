//! محمولات التحقّق من حراس التباعد (`diverging guards`) ورصد ذكر الاستدعاء المستهدف.

use syn::{Block, Expr, Item, Stmt};

use super::super::super::pat_expr::collect_pat_idents;
use super::super::super::symbol_resolver::{
    path_is_process_terminator, path_is_std_err, path_is_std_none,
};
use super::super::super::walker::{
    AstEvent, WalkAction, any_in_block, any_in_expr, walk_expr_prunable,
};
use super::super::super::{ParsedSource, ident_eq, ident_name, unwrap_transparent_expr};
use super::super::const_eval::macro_is_unconditional_terminator;
use super::super::reachability_helpers::expr_call_matches_callee;

pub(super) fn macro_is_safe_precondition_assert(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        crate::shared::with_raw_ident(&seg.ident, |name| {
            matches!(
                name,
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
            )
        })
    })
}

fn expr_contains_non_diagnostic_macro(expr: &Expr) -> bool {
    any_in_expr(expr, |ev| match ev {
        AstEvent::Macro(mac) => !macro_is_unconditional_terminator(mac),
        AstEvent::Item(Item::Macro(_)) => true,
        _ => false,
    })
}

fn block_contains_non_diagnostic_macro(block: &Block) -> bool {
    any_in_block(block, |ev| match ev {
        AstEvent::Macro(mac) => !macro_is_unconditional_terminator(mac),
        AstEvent::Item(Item::Macro(_)) => true,
        _ => false,
    })
}

fn expr_is_err_or_none_variant(
    expr: &Expr,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Path(ep) => path_is_std_none(ep, source, local_shadows),
        Expr::Call(ec) => matches!(
            unwrap_transparent_expr(&ec.func),
            Expr::Path(ep) if path_is_std_err(ep, source, local_shadows)
        ),
        _ => false,
    }
}

pub(super) fn expr_is_diverging_guard(
    expr: &Expr,
    block_labels: &mut Vec<String>,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(ret) => ret.expr.as_deref().is_some_and(|e| {
            expr_is_err_or_none_variant(e, source, local_shadows)
                && !expr_contains_non_diagnostic_macro(e)
        }),
        Expr::Break(brk) => {
            if let Some(lt) = &brk.label {
                let target = ident_name(&lt.ident);
                if block_labels.iter().any(|l| l == &target) {
                    return false;
                }
                return false;
            }
            brk.expr
                .as_deref()
                .is_none_or(|e| !expr_contains_non_diagnostic_macro(e))
        }
        Expr::Continue(_) => true,
        Expr::Macro(em) => {
            macro_is_unconditional_terminator(&em.mac) && !expr_contains_non_diagnostic_macro(expr)
        }
        Expr::Call(ec) => {
            !expr_contains_non_diagnostic_macro(expr)
                && matches!(
                    unwrap_transparent_expr(&ec.func),
                    Expr::Path(ep) if path_is_process_terminator(ep, source, local_shadows)
                )
        }
        Expr::Block(eb) => {
            if let Some(lbl) = &eb.label {
                block_labels.push(ident_name(&lbl.name.ident));
                let res = block_is_diverging_guard(&eb.block, block_labels, source, local_shadows);
                block_labels.pop();
                res
            } else {
                block_is_diverging_guard(&eb.block, block_labels, source, local_shadows)
            }
        }
        Expr::Unsafe(eu) => {
            block_is_diverging_guard(&eu.block, block_labels, source, local_shadows)
        }
        _ => false,
    }
}

pub(super) fn block_is_diverging_guard(
    block: &Block,
    block_labels: &mut Vec<String>,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    if block_contains_non_diagnostic_macro(block) {
        return false;
    }
    let mut shadows = local_shadows.to_vec();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Expr(expr, _) => {
                if expr_is_diverging_guard(expr, block_labels, source, &shadows) {
                    return true;
                }
            }
            Stmt::Macro(sm) => {
                if macro_is_unconditional_terminator(&sm.mac) {
                    return true;
                }
            }
            Stmt::Local(l) => collect_pat_idents(&l.pat, &mut shadows),
            Stmt::Item(item) => record_item_shadow(item, &mut shadows),
        }
    }
    false
}

pub(super) fn record_item_shadow(item: &Item, shadows: &mut Vec<String>) {
    let ident = match item {
        Item::Const(i) => Some(&i.ident),
        Item::Static(i) => Some(&i.ident),
        Item::Fn(i) => Some(&i.sig.ident),
        Item::Struct(i) => Some(&i.ident),
        Item::Enum(i) => Some(&i.ident),
        Item::Type(i) => Some(&i.ident),
        Item::Mod(i) => Some(&i.ident),
        Item::Trait(i) => Some(&i.ident),
        Item::Union(i) => Some(&i.ident),
        _ => None,
    };
    if let Some(id) = ident {
        shadows.push(ident_name(id));
    }
}

pub(super) fn block_mentions_callee(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callee: &str,
) -> bool {
    any_in_block(block, |ev| match ev {
        AstEvent::ExprCall(ec) => expr_call_matches_callee(ec, callee, file_source),
        AstEvent::ExprMethodCall(mc) => ident_eq(&mc.method, callee),
        _ => false,
    })
}

pub(super) fn expr_mentions_callee(
    expr: &Expr,
    file_source: Option<&ParsedSource>,
    callee: &str,
) -> bool {
    walk_expr_prunable(expr, true, |ev, _| match ev {
        AstEvent::ExprCall(ec) if expr_call_matches_callee(ec, callee, file_source) => {
            WalkAction::Break
        }
        AstEvent::ExprMethodCall(mc) if ident_eq(&mc.method, callee) => WalkAction::Break,
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        _ => WalkAction::Continue,
    })
}
