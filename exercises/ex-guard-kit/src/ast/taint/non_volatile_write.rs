//! محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`).

use syn::{BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprMethodCall};

use super::super::walker::ScopeStack;
use super::expr_taint::{
    NON_VOLATILE_WRITE_CALLS, TaintKind, TaintScope, bind_pat_taint, expr_call_last_ident_in,
    expr_is_len_call, expr_referenced_taint, unwrap_expr_and_single_tail_block,
};
use super::walker::{ScopedExprPolicy, WalkEnv, walk_expr};

// ============================================================================
// محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`)
// ============================================================================

struct NonVolatileWritePolicy;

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

impl ScopedExprPolicy for NonVolatileWritePolicy {
    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        (!expr_is_len_call(expr))
            .then(|| expr_referenced_taint(expr, taint, &[], &[], &[]))
            .flatten()
    }

    fn on_assign_pre(&self, assign: &ExprAssign, taint: &TaintScope, _loop_depth: usize) -> bool {
        expr_is_non_volatile_write_lhs(&assign.left, taint)
    }

    fn on_binary_pre(&self, bin: &ExprBinary, taint: &TaintScope, _loop_depth: usize) -> bool {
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
        if expr_call_last_ident_in(ec, NON_VOLATILE_WRITE_CALLS)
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
        if NON_VOLATILE_WRITE_CALLS.iter().any(|&c| mc.method == c)
            && !expr_is_len_call(&mc.receiver)
            && expr_referenced_taint(&mc.receiver, env.taint, &[], &[], &[])
                == Some(TaintKind::SecretSlice)
        {
            return true;
        }
        if mc.method == "for_each"
            && mc.args.len() == 1
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
        {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let param_kind = self.classify_taint(&mc.receiver, env.taint);
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            for pat in &closure.inputs {
                bind_pat_taint(&mut closure_taint, pat, param_kind, &[]);
            }
            let mut closure_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: env.loop_depth,
            };
            return walk_expr(self, &mut closure_env, &closure.body);
        }
        walk_expr(self, env, &mc.receiver) || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }
}

pub(in crate::ast) fn block_has_non_volatile_write_to_buf(block: &Block, buf_param: &str) -> bool {
    let mut buf_locals: TaintScope = ScopeStack::new();
    let mut aux: ScopeStack<bool> = ScopeStack::new();
    buf_locals.bind(buf_param.to_string(), Some(TaintKind::SecretSlice));
    let mut policy = NonVolatileWritePolicy;
    let mut env = WalkEnv {
        taint: &mut buf_locals,
        aux: &mut aux,
        loop_depth: 0,
    };
    policy.walk_block(&mut env, block)
}
