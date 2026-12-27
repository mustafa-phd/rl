//! فحص الاستدعاءات القابلة للوصول (ورفض الفروع الميتة ساكنًا مثل `if false` و`if 0 == 1`
//! و`while false` و`for _ in 0..0` و`for _ in []` و`core::iter::empty()` ودوائر القصر
//! المنطقية والإغلاقات غير المستدعاة).

use std::ops::ControlFlow;

use syn::{Block, Expr, Item, Stmt};

use super::super::macros::{
    MacroTokenItem, MacroWalkOptions, walk_macro_tokens, walk_macro_tokens_owned,
};
use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::{ParsedSource, collect_pat_idents};
use super::const_eval::{
    binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
    expr_is_unconditional_terminator_in, macro_is_unconditional_terminator,
};
use super::const_pat::{bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::expr_taint::{expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::flow::expr_is_statically_empty_range;
use super::reachability_helpers::{
    LocalFnScope, ReachabilityCtx, call_invokes_closure_arg, collect_block_local_fns,
    expr_call_matches_callee,
};
use super::reachability_loops::{
    CONSUMING_ITER_METHODS, EAGER_CLOSURE_PRIMITIVES, EMPTY_PRUNABLE_ITER_METHODS,
    LAZY_ITER_ADAPTERS, LAZY_ITER_CONSTRUCTORS,
    expr_is_statically_dead_option_or_result_combinator as is_dead_combinator,
    expr_is_statically_live_option_or_result, iter_loop_closure_arg,
};

struct ReachableCallSearch<'a, 's> {
    callee: &'a str,
    require_active_loop: bool,
    local_fns: &'a LocalFnScope<'a>,
    ctx: &'a mut ReachabilityCtx<'s>,
}

impl ReachableCallSearch<'_, '_> {
    fn call_expr(&mut self, ec: &syn::ExprCall, loop_depth: usize, iter_consumed: bool) -> bool {
        let loop_ok = !self.require_active_loop || loop_depth > 0;
        if loop_ok && expr_call_matches_callee(ec, self.callee, self.ctx.file_source) {
            return true;
        }
        if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
            return ec.args.iter().any(|arg| self.expr(arg, loop_depth, false))
                || self.expr(&closure.body, loop_depth, false);
        }
        let is_consumed_repeat_with = iter_consumed
            && ec.args.len() == 1
            && expr_call_matches_callee(ec, "repeat_with", self.ctx.file_source);
        let allow_primitive = !self.require_active_loop
            && (expr_call_last_ident_in(ec, EAGER_CLOSURE_PRIMITIVES)
                || (iter_consumed && expr_call_last_ident_in(ec, LAZY_ITER_CONSTRUCTORS)));
        if self.expr(&ec.func, loop_depth, false) {
            return true;
        }
        for (arg_idx, arg) in ec.args.iter().enumerate() {
            if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg) {
                let helper = call_invokes_closure_arg(ec, arg_idx, self.local_fns, self.ctx);
                let next_depth = if is_consumed_repeat_with && arg_idx == 0 && helper.is_none() {
                    Some(loop_depth + 1)
                } else if !self.require_active_loop && helper.unwrap_or(allow_primitive) {
                    Some(loop_depth)
                } else {
                    None
                };
                if let Some(d) = next_depth
                    && self.expr(&closure.body, d, false)
                {
                    return true;
                }
            }
            if self.expr(arg, loop_depth, false) {
                return true;
            }
        }
        false
    }

    fn method_call(
        &mut self,
        mc: &syn::ExprMethodCall,
        loop_depth: usize,
        iter_consumed: bool,
    ) -> bool {
        let loop_ok = !self.require_active_loop || loop_depth > 0;
        if loop_ok && mc.method == self.callee {
            return true;
        }
        let is_consuming = CONSUMING_ITER_METHODS.iter().any(|&m| mc.method == m)
            && !(self.require_active_loop && loop_depth == 0 && mc.method == "next");
        let receiver_empty = expr_is_statically_empty_range(&mc.receiver);
        let receiver_consumed = (iter_consumed || is_consuming) && !receiver_empty;
        if let Some((init_arg, closure)) = iter_loop_closure_arg(mc) {
            if self.expr(&mc.receiver, loop_depth, receiver_consumed) {
                return true;
            }
            if init_arg.is_some_and(|init| self.expr(init, loop_depth, false)) {
                return true;
            }
            if receiver_empty {
                return false;
            }
            return self.expr(&closure.body, loop_depth + 1, false);
        }
        if self.expr(&mc.receiver, loop_depth, receiver_consumed) {
            return true;
        }
        let method_name = mc.method.to_string();
        let is_eager = EAGER_CLOSURE_PRIMITIVES.iter().any(|&m| mc.method == m);
        let is_lazy_adapter = LAZY_ITER_ADAPTERS.iter().any(|&m| mc.method == m);
        let is_invoking = is_eager
            || (is_lazy_adapter
                && (iter_consumed
                    || expr_is_statically_live_option_or_result(&mc.receiver, &method_name)));
        let empty_iter =
            EMPTY_PRUNABLE_ITER_METHODS.iter().any(|&m| mc.method == m) && receiver_empty;
        let allow_method_closures = is_invoking
            && !empty_iter
            && (!self.require_active_loop
                || matches!(
                    method_name.as_str(),
                    "and_then" | "or_else" | "unwrap_or_else" | "ok_or_else"
                ));
        mc.args.iter().enumerate().any(|(arg_idx, arg)| {
            let dead = is_dead_combinator(&mc.receiver, &method_name, arg_idx);
            if allow_method_closures
                && !dead
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
                && self.expr(&closure.body, loop_depth, false)
            {
                return true;
            }
            self.expr(arg, loop_depth, false)
        })
    }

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
            let cp = self.ctx.const_bools.enter_scope();
            if let Some(ref sv) = scrutinee_val {
                bind_pat_const_val_in(&mut self.ctx.const_bools, &arm.pat, sv);
            } else {
                let mut names = Vec::new();
                collect_pat_idents(&arm.pat, &mut names);
                for name in names {
                    self.ctx.const_bools.bind(name, None);
                }
            }
            if let Some((_, guard)) = &arm.guard {
                if self.expr(guard, loop_depth, false) {
                    self.ctx.const_bools.leave_scope(cp);
                    return true;
                }
                if expr_const_bool_in(guard, &self.ctx.const_bools) == Some(false) {
                    self.ctx.const_bools.leave_scope(cp);
                    continue;
                }
            }
            let hit = self.expr(&arm.body, loop_depth, iter_consumed);
            self.ctx.const_bools.leave_scope(cp);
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
        let bool_cp = inner.ctx.const_bools.enter_scope();
        let mut matched = false;
        let len = block.stmts.len();
        for (idx, stmt) in block.stmts.iter().enumerate() {
            let is_last = idx + 1 == len;
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        if inner.expr(&init.expr, loop_depth, false) {
                            matched = true;
                            break;
                        }
                        if let Some((_, diverge)) = &init.diverge
                            && inner.expr(diverge, loop_depth, false)
                        {
                            matched = true;
                            break;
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
                        matched = true;
                        break;
                    }
                    if expr_is_unconditional_terminator_in(expr, &mut inner.ctx.const_bools) {
                        break;
                    }
                }
                Stmt::Item(Item::Const(ic)) => {
                    bind_const_item_bool(&mut inner.ctx.const_bools, ic);
                }
                Stmt::Macro(sm) => {
                    if inner.macro_call(&sm.mac, loop_depth, false) {
                        matched = true;
                        break;
                    }
                    if macro_is_unconditional_terminator(&sm.mac) {
                        break;
                    }
                }
                Stmt::Item(_) => {}
            }
        }
        inner.ctx.const_bools.leave_scope(bool_cp);
        matched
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

#[cfg(test)]
mod tests {
    use crate::ast::ParsedSource;
    use crate::mmio_guard::{verify_volatile_read_write_guard, verify_volatile_wait_ready_guard};

    #[test]
    fn block_wrapped_diverging_macros_prune_following_volatile_and_zeroize() {
        for mac in ["panic!()", "unreachable!()", "todo!()", "unimplemented!()"] {
            let rw_src = format!(
                r#"
                pub fn read_reg(addr: *const u32) -> u32 {{
                    {{ {mac}; }}
                    unsafe {{ core::ptr::read_volatile(addr) }}
                }}
                pub fn write_reg(addr: *mut u32, val: u32) {{
                    {{ {mac}; }}
                    unsafe {{ core::ptr::write_volatile(addr, val) }}
                }}
                "#
            );
            let parsed = ParsedSource::parse(&rw_src).expect("parse rw");
            assert!(
                verify_volatile_read_write_guard("read_reg", &parsed).is_err(),
                "verify_volatile_read_write_guard must reject block-wrapped {mac}"
            );

            let wait_src = format!(
                r#"
                pub fn wait_ready(reg: *const u32, mask: u32) -> bool {{
                    {{ {mac}; }}
                    for _ in 0..10 {{
                        if unsafe {{ core::ptr::read_volatile(reg) }} & mask != 0 {{
                            return true;
                        }}
                        core::hint::spin_loop();
                    }}
                    false
                }}
                "#
            );
            let parsed_wait = ParsedSource::parse(&wait_src).expect("parse wait");
            assert!(
                verify_volatile_wait_ready_guard("wait_ready", &parsed_wait).is_err(),
                "verify_volatile_wait_ready_guard must reject block-wrapped {mac}"
            );

            let zeroize_src = format!(
                r#"
                pub fn wipe(buf: &mut [u8]) {{
                    {{ {mac}; }}
                    for b in buf.iter_mut() {{
                        unsafe {{ core::ptr::write_volatile(b, 0); }}
                    }}
                }}
                "#
            );
            let parsed_z = ParsedSource::parse(&zeroize_src).expect("parse zeroize");
            let f = parsed_z.fn_body("wipe").expect("fn wipe");
            assert!(
                !f.has_volatile_zeroize_in_loop("buf"),
                "has_volatile_zeroize_in_loop must reject block-wrapped {mac}"
            );
        }
    }
}
