//! مشّاء البحث عن الحلقات في `LoopSearch` المستخرج من `reachability_loops.rs`.

use syn::{Block, Expr, Item, Stmt};

use super::super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::super::{ParsedSource, unwrap_transparent_expr};
use super::super::const_eval::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    expr_const_bool_in, expr_is_unconditional_terminator_in, macro_is_unconditional_terminator,
};
use super::super::flow::expr_is_statically_empty_range;
use super::super::reachability_helpers::{LocalFnScope, ReachabilityCtx, collect_block_local_fns};
use super::LoopSearch;

impl<'a, 's> LoopSearch<'a, 's> {
    pub(super) fn expr(&mut self, expr: &Expr) -> bool {
        match unwrap_transparent_expr(expr) {
            Expr::Loop(el) => {
                self.all_reachable(Some(&el.body), [None, None]) || self.block(&el.body)
            }
            Expr::While(ew) => {
                expr_const_bool_in(&ew.cond, &self.ctx.const_bools) != Some(false)
                    && (self.all_reachable(Some(&ew.body), [Some(&ew.cond), None])
                        || self.expr(&ew.cond)
                        || self.block(&ew.body))
            }
            Expr::ForLoop(ef) => {
                if expr_is_statically_empty_range(&ef.expr) {
                    return false;
                }
                let repeat_body = self
                    .repeat_with_closure(&ef.expr)
                    .map(|rc| rc.body.as_ref());
                self.all_reachable(Some(&ef.body), [repeat_body, None])
                    || self.expr(&ef.expr)
                    || self.block(&ef.body)
            }
            Expr::MethodCall(mc) => self.method_call(mc),
            Expr::If(eif) => self.if_expr(eif),
            Expr::Block(eb) => self.block(&eb.block),
            Expr::Unsafe(eu) => self.block(&eu.block),
            Expr::Match(em) => self.match_expr(em),
            Expr::Binary(eb) => {
                if self.expr(&eb.left) {
                    return true;
                }
                if binary_rhs_is_dead(&self.ctx.const_bools, eb) {
                    return false;
                }
                self.expr(&eb.right)
            }
            Expr::Closure(_) => false,
            _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
                AstEvent::Expr(child) if self.expr(child) => WalkAction::Break,
                AstEvent::Block(b) if self.block(b) => WalkAction::Break,
                AstEvent::Expr(_) | AstEvent::Block(_) | AstEvent::Stmt(Stmt::Item(_)) => {
                    WalkAction::SkipChildren
                }
                _ => WalkAction::Continue,
            }),
        }
    }

    pub(super) fn block(&mut self, block: &Block) -> bool {
        let block_fns = collect_block_local_fns(block);
        let frame = LocalFnScope::Frame {
            parent: self.local_fns,
            fns: &block_fns,
        };
        let mut inner = LoopSearch {
            callees: self.callees,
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
                for stmt in &block.stmts {
                    match stmt {
                        Stmt::Local(local) => {
                            if let Some(init) = &local.init
                                && (inner.expr(&init.expr)
                                    || init.diverge.as_ref().is_some_and(|(_, d)| inner.expr(d)))
                            {
                                return true;
                            }
                            bind_local_const_bool(
                                &mut inner.ctx.const_bools,
                                &local.pat,
                                local.init.as_ref().map(|i| i.expr.as_ref()),
                            );
                        }
                        Stmt::Expr(expr, _) => {
                            if inner.expr(expr) {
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

/// يتحقق من وجود حلقة نشطة وقابلة للوصول تحتوي معًا على جميع الاستدعاءات المطلوبة في `callees`.
pub(in crate::ast) fn block_contains_all_reachable_calls_in_same_loop(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callees: &[&str],
) -> bool {
    if callees.is_empty() {
        return true;
    }
    let mut ctx = ReachabilityCtx::new(file_source, block);
    LoopSearch {
        callees,
        local_fns: &LocalFnScope::Empty,
        ctx: &mut ctx,
    }
    .block(block)
}
