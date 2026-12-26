//! محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`).

use syn::{BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprMethodCall};

use super::super::collect_pat_idents;
use super::super::walker::ScopeStack;
use super::const_eval::{ConstBoolScope, expr_is_statically_empty_range};
use super::expr_taint::{
    NON_VOLATILE_WRITE_CALLS, TaintKind, TaintScope, bind_pat_taint, expr_call_last_ident_in,
    expr_is_len_call, expr_referenced_taint, unwrap_expr_and_single_tail_block,
};
use super::reachability_loops::{
    CONSUMING_ITER_METHODS, LAZY_ITER_ADAPTERS, iter_loop_closure_arg,
};
use super::walker::{ScopedExprPolicy, WalkEnv, walk_expr};

// ============================================================================
// محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`)
// ============================================================================

struct NonVolatileWritePolicy<'a> {
    iter_consumed: bool,
    zero_only: bool,
    local_seeds: &'a [&'a str],
}

fn expr_is_zero_value(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_zero_value(&p.expr),
        Expr::Group(g) => expr_is_zero_value(&g.expr),
        Expr::Cast(c) => expr_is_zero_value(&c.expr),
        Expr::Lit(el) => {
            matches!(
                &el.lit,
                syn::Lit::Int(li) if li.base10_digits() == "0"
            ) || matches!(&el.lit, syn::Lit::Byte(lb) if lb.value() == 0)
        }
        Expr::Repeat(rep) => expr_is_zero_value(&rep.expr),
        Expr::Array(arr) => !arr.elems.is_empty() && arr.elems.iter().all(expr_is_zero_value),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = ec.func.as_ref()
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "default")
                && ec.args.is_empty()
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

fn expr_is_non_volatile_write_lhs(lhs: &Expr, buf_locals: &TaintScope) -> bool {
    let mut cur = lhs;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Unary(syn::ExprUnary {
                op: syn::UnOp::Deref(_),
                expr,
                ..
            }) => {
                return expr_referenced_taint(expr, buf_locals, &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            Expr::Index(ix) => {
                return expr_referenced_taint(&ix.expr, buf_locals, &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            Expr::Field(ef) => {
                return expr_referenced_taint(&ef.base, buf_locals, &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            _ => return false,
        }
    }
}

impl NonVolatileWritePolicy<'_> {
    fn walk_iter_closure(
        &mut self,
        env: &mut WalkEnv<'_>,
        closure: &syn::ExprClosure,
        param_kind: Option<TaintKind>,
        has_acc_param: bool,
    ) -> bool {
        env.with_child_scope(env.loop_depth, |closure_env| {
            for (idx, pat) in closure.inputs.iter().enumerate() {
                let kind = if has_acc_param && idx == 0 {
                    None
                } else {
                    param_kind
                };
                bind_pat_taint(closure_env.taint, pat, kind, &[]);
            }
            walk_expr(self, closure_env, &closure.body)
        })
    }
}

impl ScopedExprPolicy for NonVolatileWritePolicy<'_> {
    fn on_local_post(&mut self, env: &mut WalkEnv<'_>, local: &syn::Local) {
        if self.local_seeds.is_empty() {
            return;
        }
        let mut idents = Vec::new();
        collect_pat_idents(&local.pat, &mut idents);
        for name in idents {
            if self.local_seeds.contains(&name.as_str()) {
                env.taint.bind(name, Some(TaintKind::SecretSlice));
            }
        }
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        (!expr_is_len_call(expr))
            .then(|| expr_referenced_taint(expr, taint, &[], &[], &[]))
            .flatten()
    }

    fn on_assign_pre(&self, assign: &ExprAssign, taint: &TaintScope, _loop_depth: usize) -> bool {
        if self.zero_only && !expr_is_zero_value(&assign.right) {
            return false;
        }
        expr_is_non_volatile_write_lhs(&assign.left, taint)
    }

    fn on_binary_pre(&self, bin: &ExprBinary, taint: &TaintScope, _loop_depth: usize) -> bool {
        if self.zero_only {
            return matches!(bin.op, BinOp::BitAndAssign(_))
                && expr_is_zero_value(&bin.right)
                && expr_is_non_volatile_write_lhs(&bin.left, taint);
        }
        matches!(
            bin.op,
            BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
                | BinOp::MulAssign(_)
                | BinOp::DivAssign(_)
                | BinOp::RemAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::BitOrAssign(_)
                | BinOp::ShlAssign(_)
                | BinOp::ShrAssign(_)
        ) && expr_is_non_volatile_write_lhs(&bin.left, taint)
    }

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        let call_matches = if self.zero_only {
            if expr_call_last_ident_in(ec, &["write_bytes"]) {
                ec.args.get(1).is_some_and(expr_is_zero_value)
            } else if expr_call_last_ident_in(ec, &["fill"]) {
                ec.args.last().is_some_and(expr_is_zero_value)
            } else {
                false
            }
        } else {
            expr_call_last_ident_in(ec, NON_VOLATILE_WRITE_CALLS)
        };
        if call_matches
            && ec.args.iter().any(|arg| {
                !expr_is_len_call(arg)
                    && expr_referenced_taint(arg, env.taint, &[], &[], &[])
                        == Some(TaintKind::SecretSlice)
            })
        {
            return true;
        }
        walk_expr(self, env, &ec.func) || ec.args.iter().any(|arg| walk_expr(self, env, arg))
    }

    fn on_method_call(&mut self, env: &mut WalkEnv<'_>, mc: &ExprMethodCall) -> bool {
        let method_matches = if self.zero_only {
            (mc.method == "fill" && mc.args.first().is_some_and(expr_is_zero_value))
                || (mc.method == "write_bytes" && mc.args.first().is_some_and(expr_is_zero_value))
        } else {
            NON_VOLATILE_WRITE_CALLS.iter().any(|&c| mc.method == c)
        };
        if method_matches
            && !expr_is_len_call(&mc.receiver)
            && expr_referenced_taint(&mc.receiver, env.taint, &[], &[], &[])
                == Some(TaintKind::SecretSlice)
        {
            return true;
        }
        let is_consuming = CONSUMING_ITER_METHODS.iter().any(|&m| mc.method == m);
        let receiver_empty = expr_is_statically_empty_range(&mc.receiver);
        let next_consumed = (self.iter_consumed || is_consuming) && !receiver_empty;
        let saved_consumed = self.iter_consumed;

        if let Some((init_arg, closure)) = iter_loop_closure_arg(mc) {
            self.iter_consumed = next_consumed;
            let recv_hit = walk_expr(self, env, &mc.receiver);
            self.iter_consumed = saved_consumed;
            if recv_hit {
                return true;
            }
            if let Some(init) = init_arg
                && walk_expr(self, env, init)
            {
                return true;
            }
            if receiver_empty {
                return false;
            }
            let param_kind = self.classify_taint(&mc.receiver, env.taint);
            return self.walk_iter_closure(env, closure, param_kind, init_arg.is_some());
        }

        if LAZY_ITER_ADAPTERS.iter().any(|&m| mc.method == m)
            && self.iter_consumed
            && !receiver_empty
            && let Some(arg) = mc.args.last()
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
        {
            self.iter_consumed = next_consumed;
            let recv_hit = walk_expr(self, env, &mc.receiver);
            self.iter_consumed = saved_consumed;
            if recv_hit {
                return true;
            }
            let param_kind = self.classify_taint(&mc.receiver, env.taint);
            return self.walk_iter_closure(env, closure, param_kind, mc.method == "scan");
        }

        self.iter_consumed = next_consumed;
        let recv_hit = walk_expr(self, env, &mc.receiver);
        self.iter_consumed = saved_consumed;
        recv_hit || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }
}

fn run_non_volatile_write_check(
    block: &Block,
    param_seeds: &[&str],
    local_seeds: &[&str],
    zero_only: bool,
) -> bool {
    let mut buf_locals: TaintScope = ScopeStack::new();
    let mut aux: ScopeStack<bool> = ScopeStack::new();
    let mut const_bools = ConstBoolScope::for_block(block);
    for &ident in param_seeds {
        buf_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut policy = NonVolatileWritePolicy {
        iter_consumed: false,
        zero_only,
        local_seeds,
    };
    let mut env = WalkEnv {
        taint: &mut buf_locals,
        aux: &mut aux,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    policy.walk_block(&mut env, block)
}

/// يتحقق من وجود كتابة غير متطايرة (تصفير عادي أو إسناد أو `write_bytes` أو حلقة مكرّر مستهلَكة)
/// على أي من المتغيّرات البذرية في `seed_idents`.
pub fn block_has_non_volatile_write_to_locals(block: &Block, seed_idents: &[&str]) -> bool {
    run_non_volatile_write_check(block, seed_idents, seed_idents, false)
}

/// يتحقق من وجود كتابة تصفير غير متطايرة (`0` / `fill(0)` / `write_bytes(..., 0, ...)` / حلقة `*b = 0`)
/// على أي من المتغيّرات البذرية في `seed_idents`.
pub fn block_has_non_volatile_zero_write_to_locals(block: &Block, seed_idents: &[&str]) -> bool {
    run_non_volatile_write_check(block, seed_idents, seed_idents, true)
}

pub(in crate::ast) fn block_has_non_volatile_write_to_buf(block: &Block, buf_param: &str) -> bool {
    run_non_volatile_write_check(block, &[buf_param], &[], false)
}
