//! فحص الاستدعاءات القابلة للوصول (ورفض الفروع الميتة ساكنًا مثل `if false` و`if 0 == 1`
//! و`while false` و`for _ in 0..0` و`for _ in []` و`core::iter::empty()` ودوائر القصر
//! المنطقية والإغلاقات غير المستدعاة).

mod calls;

use std::ops::ControlFlow;

use syn::{Block, Expr, Item, Stmt};

use super::super::macros::{
    MacroTokenItem, MacroWalkOptions, walk_macro_tokens, walk_macro_tokens_owned,
};
use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::{ParsedSource, collect_pat_idents};
use super::const_eval::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    expr_const_bool_in, expr_is_unconditional_terminator_in, macro_is_unconditional_terminator,
};
use super::const_pat::{bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::flow::expr_is_statically_empty_range;
use super::reachability_helpers::{LocalFnScope, ReachabilityCtx, collect_block_local_fns};

struct ReachableCallSearch<'a, 's> {
    callee: &'a str,
    require_active_loop: bool,
    local_fns: &'a LocalFnScope<'a>,
    ctx: &'a mut ReachabilityCtx<'s>,
}

impl ReachableCallSearch<'_, '_> {
    fn if_expr(&mut self, eif: &syn::ExprIf, loop_depth: usize, iter_consumed: bool) -> bool {
        if self.expr(&eif.cond, loop_depth, false) {
            return true;
        }
        let else_expr = eif.else_branch.as_ref().map(|(_, eb)| eb.as_ref());
        match expr_const_bool_in(&eif.cond, &self.ctx.const_bools) {
            Some(false) => else_expr.is_some_and(|eb| self.expr(eb, loop_depth, iter_consumed)),
            Some(true) => self.block(&eif.then_branch, loop_depth, iter_consumed),
            None => {
                self.block(&eif.then_branch, loop_depth, iter_consumed)
                    || else_expr.is_some_and(|eb| self.expr(eb, loop_depth, iter_consumed))
            }
        }
    }

    fn match_expr(&mut self, em: &syn::ExprMatch, loop_depth: usize, iter_consumed: bool) -> bool {
        if self.expr(&em.expr, loop_depth, false) {
            return true;
        }
        let scrutinee_val = expr_const_val_in(&em.expr, &self.ctx.const_bools);
        for arm in &em.arms {
            if let Some(ref sv) = scrutinee_val
                && pat_matches_const_val(&arm.pat, sv) == Some(false)
            {
                continue;
            }
            let hit = ConstBoolScope::in_scope_with(
                self,
                |s| &mut s.ctx.const_bools,
                |this| {
                    if let Some(ref sv) = scrutinee_val {
                        bind_pat_const_val_in(&mut this.ctx.const_bools, &arm.pat, sv);
                    } else {
                        let mut names = Vec::new();
                        collect_pat_idents(&arm.pat, &mut names);
                        for name in names {
                            this.ctx.const_bools.bind(name, None);
                        }
                    }
                    if let Some((_, guard)) = &arm.guard {
                        if this.expr(guard, loop_depth, false) {
                            return Some(true);
                        }
                        if expr_const_bool_in(guard, &this.ctx.const_bools) == Some(false) {
                            return None;
                        }
                    }
                    Some(this.expr(&arm.body, loop_depth, iter_consumed))
                },
            );
            let Some(hit) = hit else {
                continue;
            };
            if hit {
                return true;
            }
            if let Some(ref sv) = scrutinee_val
                && arm.guard.is_none()
                && pat_matches_const_val(&arm.pat, sv) == Some(true)
            {
                break;
            }
        }
        false
    }

    fn while_expr(&mut self, ew: &syn::ExprWhile, loop_depth: usize) -> bool {
        let cond_is_false = expr_const_bool_in(&ew.cond, &self.ctx.const_bools) == Some(false);
        let cond_depth = if cond_is_false {
            loop_depth
        } else {
            loop_depth + 1
        };
        if self.expr(&ew.cond, cond_depth, false) {
            return true;
        }
        !cond_is_false && self.block(&ew.body, loop_depth + 1, false)
    }

    fn for_expr(&mut self, ef: &syn::ExprForLoop, loop_depth: usize) -> bool {
        let non_empty = !expr_is_statically_empty_range(&ef.expr);
        if self.expr(&ef.expr, loop_depth, non_empty) {
            return true;
        }
        non_empty && self.block(&ef.body, loop_depth + 1, false)
    }

    fn macro_call(&mut self, mac: &syn::Macro, loop_depth: usize, iter_consumed: bool) -> bool {
        let expanded_streams = self
            .ctx
            .file_source
            .map(ParsedSource::macro_index)
            .filter(|m| !m.is_empty())
            .map(|idx| idx.expand_invocation_streams(mac))
            .unwrap_or_default();
        let mut handle_item = |item: MacroTokenItem<'_>| {
            let hit = match item {
                MacroTokenItem::Expr(expr) => self.expr(expr, loop_depth, iter_consumed),
                MacroTokenItem::Block(block) => self.block(&block, loop_depth, iter_consumed),
                MacroTokenItem::Stmt(stmt) => match *stmt {
                    Stmt::Expr(expr, _) => self.expr(&expr, loop_depth, false),
                    Stmt::Local(loc) => loc.init.as_ref().is_some_and(|init| {
                        self.expr(&init.expr, loop_depth, false)
                            || init
                                .diverge
                                .as_ref()
                                .is_some_and(|(_, d)| self.expr(d, loop_depth, false))
                    }),
                    Stmt::Macro(sm) => self.macro_call(&sm.mac, loop_depth, false),
                    Stmt::Item(_) => false,
                },
                MacroTokenItem::File(_) | MacroTokenItem::TokenTrees(_) => false,
            };
            if hit {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        if walk_macro_tokens(mac, MacroWalkOptions::EXPRS_AND_STMTS, &mut handle_item).is_break() {
            return true;
        }
        for stream in expanded_streams {
            if walk_macro_tokens_owned(
                stream,
                MacroWalkOptions::EXPRS_AND_STMTS,
                1,
                &mut handle_item,
            )
            .is_break()
            {
                return true;
            }
        }
        false
    }

    fn expr(&mut self, expr: &Expr, loop_depth: usize, iter_consumed: bool) -> bool {
        match expr {
            Expr::Paren(ep) => self.expr(&ep.expr, loop_depth, iter_consumed),
            Expr::Group(eg) => self.expr(&eg.expr, loop_depth, iter_consumed),
            Expr::Call(ec) => self.call_expr(ec, loop_depth, iter_consumed),
            Expr::MethodCall(mc) => self.method_call(mc, loop_depth, iter_consumed),
            Expr::If(eif) => self.if_expr(eif, loop_depth, iter_consumed),
            Expr::While(ew) => self.while_expr(ew, loop_depth),
            Expr::ForLoop(ef) => self.for_expr(ef, loop_depth),
            Expr::Loop(el) => self.block(&el.body, loop_depth + 1, false),
            Expr::Block(eb) => self.block(&eb.block, loop_depth, iter_consumed),
            Expr::Unsafe(eu) => self.block(&eu.block, loop_depth, iter_consumed),
            Expr::Match(em) => self.match_expr(em, loop_depth, iter_consumed),
            Expr::Binary(eb) => {
                if self.expr(&eb.left, loop_depth, false) {
                    return true;
                }
                if binary_rhs_is_dead(&self.ctx.const_bools, eb) {
                    return false;
                }
                self.expr(&eb.right, loop_depth, false)
            }
            // إغلاق غير مستدعى لا يمثّل استدعاءً قابلًا للوصول؛ تُفحص الإغلاقات فقط عند استدعائها الفعلي
            Expr::Closure(_) => false,
            Expr::Macro(em) => self.macro_call(&em.mac, loop_depth, iter_consumed),
            _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
                AstEvent::Expr(child) => {
                    if self.expr(child, loop_depth, false) {
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                AstEvent::Block(b) => {
                    if self.block(b, loop_depth, false) {
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
                _ => WalkAction::Continue,
            }),
        }
    }

    fn block(&mut self, block: &Block, loop_depth: usize, tail_iter_consumed: bool) -> bool {
        let block_fns = collect_block_local_fns(block);
        let frame = LocalFnScope::Frame {
            parent: self.local_fns,
            fns: &block_fns,
        };
        let mut inner = ReachableCallSearch {
            callee: self.callee,
            require_active_loop: self.require_active_loop,
            local_fns: if block_fns.is_empty() {
                self.local_fns
            } else {
                &frame
            },
            ctx: self.ctx,
        };
        ConstBoolScope::in_scope_with(
            &mut inner,
            |s| &mut s.ctx.const_bools,
            |inner| {
                let len = block.stmts.len();
                for (idx, stmt) in block.stmts.iter().enumerate() {
                    let is_last = idx + 1 == len;
                    match stmt {
                        Stmt::Local(local) => {
                            if let Some(init) = &local.init {
                                if inner.expr(&init.expr, loop_depth, false) {
                                    return true;
                                }
                                if let Some((_, diverge)) = &init.diverge
                                    && inner.expr(diverge, loop_depth, false)
                                {
                                    return true;
                                }
                            }
                            bind_local_const_bool(
                                &mut inner.ctx.const_bools,
                                &local.pat,
                                local.init.as_ref().map(|i| i.expr.as_ref()),
                            );
                        }
                        Stmt::Expr(expr, semi) => {
                            let expr_consumed = tail_iter_consumed && is_last && semi.is_none();
                            if inner.expr(expr, loop_depth, expr_consumed) {
                                return true;
                            }
                            if expr_is_unconditional_terminator_in(expr, &mut inner.ctx.const_bools)
                            {
                                break;
                            }
                        }
                        Stmt::Item(Item::Const(ic)) => {
                            bind_const_item_bool(&mut inner.ctx.const_bools, ic);
                        }
                        Stmt::Macro(sm) => {
                            if inner.macro_call(&sm.mac, loop_depth, false) {
                                return true;
                            }
                            if macro_is_unconditional_terminator(&sm.mac) {
                                break;
                            }
                        }
                        Stmt::Item(_) => {}
                    }
                }
                false
            },
        )
    }
}

pub(super) fn expr_contains_reachable_call(
    expr: &Expr,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
    iter_consumed: bool,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    ReachableCallSearch {
        callee,
        require_active_loop,
        local_fns,
        ctx,
    }
    .expr(expr, loop_depth, iter_consumed)
}

pub(super) fn block_contains_reachable_call_inner(
    block: &Block,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
    tail_iter_consumed: bool,
    parent_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    ReachableCallSearch {
        callee,
        require_active_loop,
        local_fns: parent_fns,
        ctx,
    }
    .block(block, loop_depth, tail_iter_consumed)
}

/// يتحقق من وجود استدعاء قابل للوصول للدالة/الأسلوب `callee` خارج الفروع الميتة ساكنًا
/// (مثل `if false` و`if 0 == 1` و`while false` و`for _ in 0..0` و`for _ in []` وما بعد
/// `return`/`break` والإغلاقات غير المستدعاة)، ومع خيار اشتراط وجود الاستدعاء داخل حلقة نشطة
/// (`require_active_loop = true`).
pub(in crate::ast) fn block_contains_reachable_call(
    block: &Block,
    callee: &str,
    require_active_loop: bool,
) -> bool {
    block_contains_reachable_call_with_source(block, None, callee, require_active_loop)
}

/// يتحقق من وجود استدعاء قابل للوصول للدالة/الأسلوب `callee` مع التحقّق من دوال المساعدة
/// المعرَّفة في نفس الملف (`file_source`) أو محليًا عند تمرير إغلاق إليها.
pub(in crate::ast) fn block_contains_reachable_call_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callee: &str,
    require_active_loop: bool,
) -> bool {
    let mut ctx = ReachabilityCtx::new(file_source, block);
    block_contains_reachable_call_inner(
        block,
        callee,
        require_active_loop,
        0,
        false,
        &LocalFnScope::Empty,
        &mut ctx,
    )
}
