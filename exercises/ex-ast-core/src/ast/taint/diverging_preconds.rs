//! التحقّق من أن التفرّعات داخل دالة تقتصر على حراس شرطيّين مُتباعدين (diverging preconditions)
//! لا تُخفي الاستدعاء المستهدف (`callee`) داخل فرع شرطي.

mod guards;
use guards::{
    block_is_diverging_guard, block_mentions_callee, expr_is_diverging_guard, expr_mentions_callee,
    macro_is_safe_precondition_assert, record_item_shadow,
};

use std::ops::ControlFlow;

use syn::parse::Parser;
use syn::{Block, Expr, Item, Stmt};

use super::super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroTokenItem, MacroWalkOptions, walk_macro_tokens,
};
use super::super::pat_expr::collect_pat_idents;
use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::{ParsedSource, ident_name, unwrap_transparent_expr};
use super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
    macro_is_unconditional_terminator,
};
use super::const_pat::{expr_const_val_in, pat_matches_const_val};

struct DivergingCtx<'a, 'b> {
    file_source: Option<&'a ParsedSource>,
    callee: &'a str,
    const_bools: &'b mut ConstBoolScope,
    block_labels: &'b mut Vec<String>,
    local_shadows: &'b mut Vec<String>,
}

impl DivergingCtx<'_, '_> {
    fn macro_ok(&mut self, mac: &syn::Macro, depth: usize) -> bool {
        if depth >= MAX_MACRO_RECURSION_DEPTH {
            return false;
        }
        let last_name = mac.path.segments.last().map(|s| ident_name(&s.ident));
        if let (Some(src), Some(name)) = (self.file_source, last_name.as_deref()) {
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
                    self.block_ok(&expanded_block, depth + 1)
                });
            }
        }
        if macro_is_unconditional_terminator(mac) || macro_is_safe_precondition_assert(mac) {
            let mut ok = true;
            let _ = walk_macro_tokens(mac, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
                let item_ok = match item {
                    MacroTokenItem::Expr(e) => self.expr_ok(e, depth + 1),
                    MacroTokenItem::Block(b) => self.block_ok(&b, depth + 1),
                    MacroTokenItem::Stmt(s) => match *s {
                        Stmt::Expr(e, _) => self.expr_ok(&e, depth + 1),
                        Stmt::Macro(sm) => self.macro_ok(&sm.mac, depth + 1),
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

    fn expr_if_ok(&mut self, eif: &syn::ExprIf, depth: usize) -> bool {
        if !self.expr_ok(&eif.cond, depth) {
            return false;
        }
        let cond_val = expr_const_bool_in(&eif.cond, self.const_bools);
        let Some((_, else_expr)) = &eif.else_branch else {
            if cond_val == Some(true) {
                return false;
            }
            return block_is_diverging_guard(
                &eif.then_branch,
                self.block_labels,
                self.file_source,
                self.local_shadows,
            ) && !block_mentions_callee(&eif.then_branch, self.file_source, self.callee);
        };
        if block_mentions_callee(&eif.then_branch, self.file_source, self.callee)
            || expr_mentions_callee(else_expr, self.file_source, self.callee)
        {
            return false;
        }
        let then_div = block_is_diverging_guard(
            &eif.then_branch,
            self.block_labels,
            self.file_source,
            self.local_shadows,
        );
        let else_div = expr_is_diverging_guard(
            else_expr,
            self.block_labels,
            self.file_source,
            self.local_shadows,
        );
        if then_div == else_div {
            return false;
        }
        if (cond_val == Some(true) && then_div) || (cond_val == Some(false) && else_div) {
            return false;
        }
        if !then_div {
            self.block_ok(&eif.then_branch, depth)
        } else {
            self.expr_ok(else_expr, depth)
        }
    }

    fn expr_ok(&mut self, expr: &Expr, depth: usize) -> bool {
        match unwrap_transparent_expr(expr) {
            Expr::ForLoop(_) | Expr::While(_) | Expr::Loop(_) => false,
            Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => {
                !expr_mentions_callee(&eb.right, self.file_source, self.callee)
                    && self.expr_ok(&eb.left, depth)
                    && self.expr_ok(&eb.right, depth)
            }
            Expr::Macro(em) => self.macro_ok(&em.mac, depth),
            Expr::If(eif) => self.expr_if_ok(eif, depth),
            Expr::Match(em) => self.match_ok(em, depth),
            Expr::Block(eb) => {
                if let Some(lbl) = &eb.label {
                    self.block_labels.push(ident_name(&lbl.name.ident));
                    let res = self.block_ok(&eb.block, depth);
                    self.block_labels.pop();
                    res
                } else {
                    self.block_ok(&eb.block, depth)
                }
            }
            Expr::Unsafe(eu) => self.block_ok(&eu.block, depth),
            _ => !walk_expr_children_prunable(expr, true, |ev, _| match ev {
                AstEvent::Expr(child) => {
                    if self.expr_ok(child, depth) {
                        WalkAction::SkipChildren
                    } else {
                        WalkAction::Break
                    }
                }
                AstEvent::Block(b) => {
                    if self.block_ok(b, depth) {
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
    fn match_ok(&mut self, em: &syn::ExprMatch, depth: usize) -> bool {
        if !self.expr_ok(&em.expr, depth) {
            return false;
        }
        let scrutinee_val = expr_const_val_in(&em.expr, self.const_bools);
        let mut non_diverging_arm: Option<&syn::Arm> = None;
        for arm in &em.arms {
            if expr_mentions_callee(&arm.body, self.file_source, self.callee)
                || arm
                    .guard
                    .as_ref()
                    .is_some_and(|(_, g)| expr_mentions_callee(g, self.file_source, self.callee))
            {
                return false;
            }
            if expr_is_diverging_guard(
                &arm.body,
                self.block_labels,
                self.file_source,
                self.local_shadows,
            ) {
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
            && !self.expr_ok(g, depth)
        {
            return false;
        }
        self.expr_ok(&arm.body, depth)
    }

    fn block_ok(&mut self, block: &Block, depth: usize) -> bool {
        let shadow_cp = self.local_shadows.len();
        let ok = ConstBoolScope::in_scope_with(
            self,
            |s| s.const_bools,
            |this| {
                for stmt in &block.stmts {
                    match stmt {
                        Stmt::Local(local) => {
                            if let Some(init) = &local.init {
                                if !this.expr_ok(&init.expr, depth) {
                                    return false;
                                }
                                if let Some((_, diverge)) = &init.diverge
                                    && (expr_mentions_callee(
                                        diverge,
                                        this.file_source,
                                        this.callee,
                                    ) || !expr_is_diverging_guard(
                                        diverge,
                                        this.block_labels,
                                        this.file_source,
                                        this.local_shadows,
                                    ))
                                {
                                    return false;
                                }
                            }
                            collect_pat_idents(&local.pat, this.local_shadows);
                            bind_local_const_bool(
                                this.const_bools,
                                &local.pat,
                                local.init.as_ref().map(|i| i.expr.as_ref()),
                            );
                        }
                        Stmt::Expr(expr, _) => {
                            if !this.expr_ok(expr, depth) {
                                return false;
                            }
                        }
                        Stmt::Item(item) => {
                            record_item_shadow(item, this.local_shadows);
                            if let Item::Const(ic) = item {
                                bind_const_item_bool(this.const_bools, ic);
                            }
                        }
                        Stmt::Macro(sm) => {
                            if !this.macro_ok(&sm.mac, depth) {
                                return false;
                            }
                        }
                    }
                }
                true
            },
        );
        self.local_shadows.truncate(shadow_cp);
        ok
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
    let mut block_labels = Vec::new();
    let mut local_shadows = Vec::new();
    let mut ctx = DivergingCtx {
        file_source,
        callee,
        const_bools: &mut const_bools,
        block_labels: &mut block_labels,
        local_shadows: &mut local_shadows,
    };
    ctx.block_ok(block, 0)
}
