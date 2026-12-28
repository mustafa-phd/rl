//! فحص استدعاءات الدوال والأساليب القابلة للوصول داخل `ReachableCallSearch`.

use syn::Expr;

use super::super::expr_taint::{expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::super::flow::expr_is_statically_empty_range;
use super::super::reachability_helpers::{call_invokes_closure_arg, expr_call_matches_callee};
use super::super::reachability_loops::{
    CONSUMING_ITER_METHODS, EAGER_CLOSURE_PRIMITIVES, EMPTY_PRUNABLE_ITER_METHODS,
    LAZY_ITER_ADAPTERS, LAZY_ITER_CONSTRUCTORS,
    expr_is_statically_dead_option_or_result_combinator as is_dead_combinator,
    expr_is_statically_live_option_or_result, iter_loop_closure_arg,
};
use super::ReachableCallSearch;

impl ReachableCallSearch<'_, '_> {
    pub(super) fn call_expr(
        &mut self,
        ec: &syn::ExprCall,
        loop_depth: usize,
        iter_consumed: bool,
    ) -> bool {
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

    pub(super) fn method_call(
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
}
