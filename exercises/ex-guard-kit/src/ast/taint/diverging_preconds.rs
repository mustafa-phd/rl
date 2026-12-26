//! التحقّق من أن التفرّعات داخل دالة تقتصر على حراس شرطيّين مُتباعدين (diverging preconditions)
//! لا تُخفي الاستدعاء المستهدف (`callee`) داخل فرع شرطي.

use syn::{Block, Expr, Item, Stmt};

use super::super::walker::{
    AstEvent, WalkAction, any_in_block, any_in_expr, walk_expr_children_prunable,
    walk_expr_prunable,
};
use super::super::{ParsedSource, unwrap_transparent_expr};
use super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
};
use super::const_pat::{expr_const_val_in, pat_matches_const_val};
use super::reachability_helpers::expr_call_matches_callee;

fn macro_is_diverging(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

fn expr_contains_non_diagnostic_macro(expr: &Expr) -> bool {
    any_in_expr(expr, |ev| match ev {
        AstEvent::Macro(mac) => !macro_is_diverging(mac),
        AstEvent::Item(Item::Macro(_)) => true,
        _ => false,
    })
}

fn block_contains_non_diagnostic_macro(block: &Block) -> bool {
    any_in_block(block, |ev| match ev {
        AstEvent::Macro(mac) => !macro_is_diverging(mac),
        AstEvent::Item(Item::Macro(_)) => true,
        _ => false,
    })
}

fn expr_is_diverging_guard(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(ret) => ret
            .expr
            .as_deref()
            .is_none_or(|e| !expr_contains_non_diagnostic_macro(e)),
        Expr::Break(brk) => brk
            .expr
            .as_deref()
            .is_none_or(|e| !expr_contains_non_diagnostic_macro(e)),
        Expr::Continue(_) => true,
        Expr::Macro(em) => macro_is_diverging(&em.mac) && !expr_contains_non_diagnostic_macro(expr),
        Expr::Call(ec) => {
            !expr_contains_non_diagnostic_macro(expr)
                && matches!(
                    unwrap_transparent_expr(&ec.func),
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "abort" || s.ident == "exit")
                )
        }
        Expr::Block(eb) => block_is_diverging_guard(&eb.block),
        Expr::Unsafe(eu) => block_is_diverging_guard(&eu.block),
        _ => false,
    }
}

fn block_is_diverging_guard(block: &Block) -> bool {
    if block_contains_non_diagnostic_macro(block) {
        return false;
    }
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
    walk_expr_prunable(expr, true, |ev, _| match ev {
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
    const_bools: &mut ConstBoolScope,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::ForLoop(_) | Expr::While(_) | Expr::Loop(_) => false,
        Expr::If(eif) => {
            if !expr_has_only_diverging_preconditions(&eif.cond, file_source, callee, const_bools) {
                return false;
            }
            let cond_val = expr_const_bool_in(&eif.cond, const_bools);
            let Some((_, else_expr)) = &eif.else_branch else {
                if cond_val == Some(true) {
                    return false;
                }
                return block_is_diverging_guard(&eif.then_branch)
                    && !block_mentions_callee(&eif.then_branch, file_source, callee);
            };
            if block_mentions_callee(&eif.then_branch, file_source, callee)
                || expr_mentions_callee(else_expr, file_source, callee)
            {
                return false;
            }
            let then_div = block_is_diverging_guard(&eif.then_branch);
            let else_div = expr_is_diverging_guard(else_expr);
            if then_div == else_div {
                return false;
            }
            if (cond_val == Some(true) && then_div) || (cond_val == Some(false) && else_div) {
                return false;
            }
            if !then_div {
                block_has_only_diverging_preconditions_in_env(
                    &eif.then_branch,
                    file_source,
                    callee,
                    const_bools,
                )
            } else {
                expr_has_only_diverging_preconditions(else_expr, file_source, callee, const_bools)
            }
        }
        Expr::Match(em) => {
            if !expr_has_only_diverging_preconditions(&em.expr, file_source, callee, const_bools) {
                return false;
            }
            let scrutinee_val = expr_const_val_in(&em.expr, const_bools);
            let mut non_diverging_arm: Option<&syn::Arm> = None;
            for arm in &em.arms {
                if expr_mentions_callee(&arm.body, file_source, callee)
                    || arm
                        .guard
                        .as_ref()
                        .is_some_and(|(_, g)| expr_mentions_callee(g, file_source, callee))
                {
                    return false;
                }
                if expr_is_diverging_guard(&arm.body) {
                    continue;
                }
                if non_diverging_arm.is_some() {
                    return false;
                }
                non_diverging_arm = Some(arm);
            }
            let Some(arm) = non_diverging_arm else {
                return false;
            };
            if let Some(ref sv) = scrutinee_val
                && pat_matches_const_val(&arm.pat, sv) == Some(false)
            {
                return false;
            }
            if let Some((_, g)) = &arm.guard
                && !expr_has_only_diverging_preconditions(g, file_source, callee, const_bools)
            {
                return false;
            }
            expr_has_only_diverging_preconditions(&arm.body, file_source, callee, const_bools)
        }
        Expr::Block(eb) => block_has_only_diverging_preconditions_in_env(
            &eb.block,
            file_source,
            callee,
            const_bools,
        ),
        Expr::Unsafe(eu) => block_has_only_diverging_preconditions_in_env(
            &eu.block,
            file_source,
            callee,
            const_bools,
        ),
        _ => !walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if expr_has_only_diverging_preconditions(child, file_source, callee, const_bools) {
                    WalkAction::SkipChildren
                } else {
                    WalkAction::Break
                }
            }
            AstEvent::Block(b) => {
                if block_has_only_diverging_preconditions_in_env(
                    b,
                    file_source,
                    callee,
                    const_bools,
                ) {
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
    let mut const_bools = ConstBoolScope::for_block(block);
    block_has_only_diverging_preconditions_in_env(block, file_source, callee, &mut const_bools)
}

fn block_has_only_diverging_preconditions_in_env(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callee: &str,
    const_bools: &mut ConstBoolScope,
) -> bool {
    let cp = const_bools.enter_scope();
    let mut ok = true;
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if !expr_has_only_diverging_preconditions(
                        &init.expr,
                        file_source,
                        callee,
                        const_bools,
                    ) {
                        ok = false;
                        break;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && (expr_mentions_callee(diverge, file_source, callee)
                            || !expr_is_diverging_guard(diverge))
                    {
                        ok = false;
                        break;
                    }
                }
                bind_local_const_bool(
                    const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) => {
                if !expr_has_only_diverging_preconditions(expr, file_source, callee, const_bools) {
                    ok = false;
                    break;
                }
            }
            Stmt::Item(Item::Const(ic)) => {
                bind_const_item_bool(const_bools, ic);
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    const_bools.leave_scope(cp);
    ok
}
