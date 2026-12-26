//! التحقّق من أن التفرّعات داخل دالة تقتصر على حراس شرطيّين مُتباعدين (diverging preconditions)
//! لا تُخفي الاستدعاء المستهدف (`callee`) داخل فرع شرطي.

use syn::{Block, Expr, Stmt};

use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::{ParsedSource, unwrap_transparent_expr};
use super::reachability_helpers::expr_call_matches_callee;

fn macro_is_diverging(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

fn expr_is_diverging_guard(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => macro_is_diverging(&em.mac),
        Expr::Call(ec) => matches!(
            unwrap_transparent_expr(&ec.func),
            Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "abort" || s.ident == "exit")
        ),
        Expr::Block(eb) => block_is_diverging_guard(&eb.block),
        Expr::Unsafe(eu) => block_is_diverging_guard(&eu.block),
        _ => false,
    }
}

fn block_is_diverging_guard(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(expr, _) => expr_is_diverging_guard(expr),
        Stmt::Macro(sm) => macro_is_diverging(&sm.mac),
        Stmt::Local(_) | Stmt::Item(_) => false,
    })
}

fn block_mentions_callee(block: &Block, file_source: Option<&ParsedSource>, callee: &str) -> bool {
    super::super::walker::any_in_block(block, |ev| match ev {
        AstEvent::ExprCall(ec) => expr_call_matches_callee(ec, callee, file_source),
        AstEvent::ExprMethodCall(mc) => mc.method == callee,
        _ => false,
    })
}

fn expr_mentions_callee(expr: &Expr, file_source: Option<&ParsedSource>, callee: &str) -> bool {
    walk_expr_children_prunable(expr, true, |ev, _| match ev {
        AstEvent::ExprCall(ec) if expr_call_matches_callee(ec, callee, file_source) => {
            WalkAction::Break
        }
        AstEvent::ExprMethodCall(mc) if mc.method == callee => WalkAction::Break,
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        _ => WalkAction::Continue,
    })
}

fn expr_has_only_diverging_preconditions(
    expr: &Expr,
    file_source: Option<&ParsedSource>,
    callee: &str,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::If(eif) => {
            eif.else_branch.is_none()
                && expr_has_only_diverging_preconditions(&eif.cond, file_source, callee)
                && block_is_diverging_guard(&eif.then_branch)
                && !block_mentions_callee(&eif.then_branch, file_source, callee)
        }
        Expr::Match(_) => false,
        Expr::Block(eb) => {
            block_has_only_diverging_preconditions_in_source(&eb.block, file_source, callee)
        }
        Expr::Unsafe(eu) => {
            block_has_only_diverging_preconditions_in_source(&eu.block, file_source, callee)
        }
        _ => !walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if expr_has_only_diverging_preconditions(child, file_source, callee) {
                    WalkAction::SkipChildren
                } else {
                    WalkAction::Break
                }
            }
            AstEvent::Block(b) => {
                if block_has_only_diverging_preconditions_in_source(b, file_source, callee) {
                    WalkAction::SkipChildren
                } else {
                    WalkAction::Break
                }
            }
            AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
            _ => WalkAction::Continue,
        }),
    }
}

/// يتحقق من أن أي تفرّع داخل الكتلة يقتصر على حراس شرطيّين مُتباعدين (diverging preconditions)
/// لا تُخفي استدعاء `callee` داخل فرع شرطي.
pub(in crate::ast) fn block_has_only_diverging_preconditions(block: &Block, callee: &str) -> bool {
    block_has_only_diverging_preconditions_in_source(block, None, callee)
}

/// نسخة واعية بالأسماء المستعارة (`use ... as`) من [`block_has_only_diverging_preconditions`].
pub(in crate::ast) fn block_has_only_diverging_preconditions_in_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callee: &str,
) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if !expr_has_only_diverging_preconditions(&init.expr, file_source, callee) {
                        return false;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && expr_mentions_callee(diverge, file_source, callee)
                    {
                        return false;
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                if !expr_has_only_diverging_preconditions(expr, file_source, callee) {
                    return false;
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    true
}
