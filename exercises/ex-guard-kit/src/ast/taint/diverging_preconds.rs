//! التحقّق من أن التفرّعات داخل دالة تقتصر على حراس شرطيّين مُتباعدين (diverging preconditions)
//! لا تُخفي الاستدعاء المستهدف (`callee`) داخل فرع شرطي.

use std::ops::ControlFlow;

use syn::parse::Parser;
use syn::{Block, Expr, Item, Stmt};

use super::super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroTokenItem, MacroWalkOptions, walk_macro_tokens,
};
use super::super::walker::{
    AstEvent, WalkAction, any_in_block, any_in_expr, walk_expr_children_prunable,
    walk_expr_prunable,
};
use super::super::{ParsedSource, ident_eq, ident_name, unwrap_transparent_expr};
use super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
    macro_is_unconditional_terminator,
};
use super::const_pat::{expr_const_val_in, pat_matches_const_val};
use super::reachability_helpers::expr_call_matches_callee;

fn macro_is_safe_precondition_assert(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
        )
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

fn expr_is_diverging_guard(expr: &Expr, block_labels: &mut Vec<String>) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(ret) => ret
            .expr
            .as_deref()
            .is_none_or(|e| !expr_contains_non_diagnostic_macro(e)),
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
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| ident_eq(&s.ident, "abort") || ident_eq(&s.ident, "exit"))
                )
        }
        Expr::Block(eb) => {
            if let Some(lbl) = &eb.label {
                block_labels.push(ident_name(&lbl.name.ident));
                let res = block_is_diverging_guard(&eb.block, block_labels);
                block_labels.pop();
                res
            } else {
                block_is_diverging_guard(&eb.block, block_labels)
            }
        }
        Expr::Unsafe(eu) => block_is_diverging_guard(&eu.block, block_labels),
        _ => false,
    }
}

fn block_is_diverging_guard(block: &Block, block_labels: &mut Vec<String>) -> bool {
    if block_contains_non_diagnostic_macro(block) {
        return false;
    }
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(expr, _) => expr_is_diverging_guard(expr, block_labels),
        Stmt::Macro(sm) => macro_is_unconditional_terminator(&sm.mac),
        Stmt::Local(_) | Stmt::Item(_) => false,
    })
}

fn block_mentions_callee(block: &Block, file_source: Option<&ParsedSource>, callee: &str) -> bool {
    super::super::walker::any_in_block(block, |ev| match ev {
        AstEvent::ExprCall(ec) => expr_call_matches_callee(ec, callee, file_source),
        AstEvent::ExprMethodCall(mc) => ident_eq(&mc.method, callee),
        _ => false,
    })
}

fn expr_mentions_callee(expr: &Expr, file_source: Option<&ParsedSource>, callee: &str) -> bool {
    walk_expr_prunable(expr, true, |ev, _| match ev {
        AstEvent::ExprCall(ec) if expr_call_matches_callee(ec, callee, file_source) => {
            WalkAction::Break
        }
        AstEvent::ExprMethodCall(mc) if ident_eq(&mc.method, callee) => WalkAction::Break,
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        _ => WalkAction::Continue,
    })
}

fn macro_has_only_diverging_preconditions(
    mac: &syn::Macro,
    file_source: Option<&ParsedSource>,
    callee: &str,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
    depth: usize,
) -> bool {
    if depth >= MAX_MACRO_RECURSION_DEPTH {
        return false;
    }
    let last_name = mac.path.segments.last().map(|s| ident_name(&s.ident));
    if let (Some(src), Some(name)) = (file_source, last_name.as_deref()) {
        let index = src.macro_index();
        if index.contains(name) {
            let streams = index.expand_invocation_streams(mac);
            if streams.is_empty() {
                return false;
            }
            return streams.into_iter().all(|stream| {
                let Ok(stmts) = Block::parse_within.parse2(stream) else {
                    return false;
                };
                let expanded_block = Block {
                    brace_token: syn::token::Brace::default(),
                    stmts,
                };
                block_has_only_diverging_preconditions_in_env_depth(
                    &expanded_block,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth + 1,
                )
            });
        }
    }
    if macro_is_unconditional_terminator(mac) || macro_is_safe_precondition_assert(mac) {
        let mut ok = true;
        let _ = walk_macro_tokens(mac, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
            let item_ok = match item {
                MacroTokenItem::Expr(e) => expr_has_only_diverging_preconditions_depth(
                    e,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth + 1,
                ),
                MacroTokenItem::Block(b) => block_has_only_diverging_preconditions_in_env_depth(
                    &b,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth + 1,
                ),
                MacroTokenItem::Stmt(s) => match *s {
                    Stmt::Expr(e, _) => expr_has_only_diverging_preconditions_depth(
                        &e,
                        file_source,
                        callee,
                        const_bools,
                        block_labels,
                        depth + 1,
                    ),
                    Stmt::Macro(sm) => macro_has_only_diverging_preconditions(
                        &sm.mac,
                        file_source,
                        callee,
                        const_bools,
                        block_labels,
                        depth + 1,
                    ),
                    Stmt::Local(_) | Stmt::Item(_) => true,
                },
                MacroTokenItem::File(_) | MacroTokenItem::TokenTrees(_) => true,
            };
            if !item_ok {
                ok = false;
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        return ok;
    }
    false
}

fn expr_has_only_diverging_preconditions_depth(
    expr: &Expr,
    file_source: Option<&ParsedSource>,
    callee: &str,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
    depth: usize,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::ForLoop(_) | Expr::While(_) | Expr::Loop(_) => false,
        Expr::Macro(em) => macro_has_only_diverging_preconditions(
            &em.mac,
            file_source,
            callee,
            const_bools,
            block_labels,
            depth,
        ),
        Expr::If(eif) => {
            if !expr_has_only_diverging_preconditions_depth(
                &eif.cond,
                file_source,
                callee,
                const_bools,
                block_labels,
                depth,
            ) {
                return false;
            }
            let cond_val = expr_const_bool_in(&eif.cond, const_bools);
            let Some((_, else_expr)) = &eif.else_branch else {
                if cond_val == Some(true) {
                    return false;
                }
                return block_is_diverging_guard(&eif.then_branch, block_labels)
                    && !block_mentions_callee(&eif.then_branch, file_source, callee);
            };
            if block_mentions_callee(&eif.then_branch, file_source, callee)
                || expr_mentions_callee(else_expr, file_source, callee)
            {
                return false;
            }
            let then_div = block_is_diverging_guard(&eif.then_branch, block_labels);
            let else_div = expr_is_diverging_guard(else_expr, block_labels);
            if then_div == else_div {
                return false;
            }
            if (cond_val == Some(true) && then_div) || (cond_val == Some(false) && else_div) {
                return false;
            }
            if !then_div {
                block_has_only_diverging_preconditions_in_env_depth(
                    &eif.then_branch,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
                )
            } else {
                expr_has_only_diverging_preconditions_depth(
                    else_expr,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
                )
            }
        }
        Expr::Match(em) => match_has_only_diverging_preconditions(
            em,
            file_source,
            callee,
            const_bools,
            block_labels,
            depth,
        ),
        Expr::Block(eb) => {
            if let Some(lbl) = &eb.label {
                block_labels.push(ident_name(&lbl.name.ident));
                let res = block_has_only_diverging_preconditions_in_env_depth(
                    &eb.block,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
                );
                block_labels.pop();
                res
            } else {
                block_has_only_diverging_preconditions_in_env_depth(
                    &eb.block,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
                )
            }
        }
        Expr::Unsafe(eu) => block_has_only_diverging_preconditions_in_env_depth(
            &eu.block,
            file_source,
            callee,
            const_bools,
            block_labels,
            depth,
        ),
        _ => !walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if expr_has_only_diverging_preconditions_depth(
                    child,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
                ) {
                    WalkAction::SkipChildren
                } else {
                    WalkAction::Break
                }
            }
            AstEvent::Block(b) => {
                if block_has_only_diverging_preconditions_in_env_depth(
                    b,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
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

/// يتحقق من أن أي تفرّع داخل تعبير `match` يقتصر على أذرع متباعدة ما عدا ذراع واحد.
fn match_has_only_diverging_preconditions(
    em: &syn::ExprMatch,
    file_source: Option<&ParsedSource>,
    callee: &str,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
    depth: usize,
) -> bool {
    if !expr_has_only_diverging_preconditions_depth(
        &em.expr,
        file_source,
        callee,
        const_bools,
        block_labels,
        depth,
    ) {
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
        if expr_is_diverging_guard(&arm.body, block_labels) {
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
        && !expr_has_only_diverging_preconditions_depth(
            g,
            file_source,
            callee,
            const_bools,
            block_labels,
            depth,
        )
    {
        return false;
    }
    expr_has_only_diverging_preconditions_depth(
        &arm.body,
        file_source,
        callee,
        const_bools,
        block_labels,
        depth,
    )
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
    let mut block_labels = Vec::new();
    block_has_only_diverging_preconditions_in_env_depth(
        block,
        file_source,
        callee,
        const_bools,
        &mut block_labels,
        0,
    )
}

fn block_has_only_diverging_preconditions_in_env_depth(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callee: &str,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
    depth: usize,
) -> bool {
    let cp = const_bools.enter_scope();
    let mut ok = true;
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if !expr_has_only_diverging_preconditions_depth(
                        &init.expr,
                        file_source,
                        callee,
                        const_bools,
                        block_labels,
                        depth,
                    ) {
                        ok = false;
                        break;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && (expr_mentions_callee(diverge, file_source, callee)
                            || !expr_is_diverging_guard(diverge, block_labels))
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
                if !expr_has_only_diverging_preconditions_depth(
                    expr,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
                ) {
                    ok = false;
                    break;
                }
            }
            Stmt::Item(Item::Const(ic)) => {
                bind_const_item_bool(const_bools, ic);
            }
            Stmt::Macro(sm) => {
                if !macro_has_only_diverging_preconditions(
                    &sm.mac,
                    file_source,
                    callee,
                    const_bools,
                    block_labels,
                    depth,
                ) {
                    ok = false;
                    break;
                }
            }
            Stmt::Item(_) => {}
        }
    }
    const_bools.leave_scope(cp);
    ok
}

#[cfg(test)]
mod tests {
    use crate::ast::ParsedSource;

    #[test]
    fn stmt_macro_skip_if_wrapping_volatile_write_is_rejected() {
        let src = r#"
            macro_rules! skip_if {
                ($cond:expr, $body:block) => {
                    if !$cond { $body }
                };
            }
            fn write_reg(reg: *mut u32, val: u32, skip: bool) {
                skip_if!(skip, {
                    unsafe { core::ptr::write_volatile(reg, val); }
                });
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let f = parsed.fn_body("write_reg").expect("fn write_reg");
        assert!(
            !f.has_only_diverging_preconditions_in_source(&parsed, "write_volatile"),
            "skip_if! wrapping volatile write in Stmt::Macro must be rejected"
        );
    }

    #[test]
    fn unexpanded_unknown_macro_stmt_is_rejected_and_assert_is_accepted() {
        let bad = r#"
            fn write_reg(reg: *mut u32, val: u32) {
                external_skip!(unsafe { core::ptr::write_volatile(reg, val); });
            }
        "#;
        let parsed_bad = ParsedSource::parse(bad).expect("parse bad");
        assert!(
            !parsed_bad
                .fn_body("write_reg")
                .expect("fn")
                .has_only_diverging_preconditions_in_source(&parsed_bad, "write_volatile")
        );

        let ok = r#"
            fn write_reg(reg: *mut u32, val: u32) {
                assert!(!reg.is_null());
                unsafe { core::ptr::write_volatile(reg, val); }
            }
        "#;
        let parsed_ok = ParsedSource::parse(ok).expect("parse ok");
        assert!(
            parsed_ok
                .fn_body("write_reg")
                .expect("fn")
                .has_only_diverging_preconditions_in_source(&parsed_ok, "write_volatile")
        );
    }
}
