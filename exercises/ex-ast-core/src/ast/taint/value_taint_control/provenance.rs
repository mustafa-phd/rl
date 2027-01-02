//! تقييم تلوّث الحلقات وهوية أصل المؤشّر الصارم المستخرج من `value_taint_control.rs`.

use syn::{Expr, ExprLoop, Member, Stmt};

use super::super::super::unwrap_transparent_expr;
use super::super::super::walker::ScopeStack;
use super::super::expr_taint::{
    TaintKind, TaintScope, bind_pat_taint, expr_call_last_ident_in,
    unwrap_expr_and_single_tail_block,
};
use super::super::value_taint::{
    IDENTITY_ADDR_OPS, TaintLookup, TaintQuerySpec, combine_taint_kinds,
    find_expr_referenced_taint_in, record_taint_kind,
};
use super::collect_block_loop_breaks;

pub(in crate::ast::taint) fn eval_loop_taint(
    el: &ExprLoop,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    let mut break_results = Vec::new();
    collect_block_loop_breaks(
        &el.body,
        el.label.as_ref(),
        0,
        locals,
        None,
        cfg,
        &mut break_results,
    );
    if break_results.is_empty() {
        return None;
    }
    if cfg.require_all_live_branches {
        let mut combined: Option<TaintKind> = None;
        for res in break_results {
            let k = res?;
            combined = Some(match combined {
                Some(prev) => combine_taint_kinds(prev, k),
                None => k,
            });
        }
        combined
    } else {
        let mut combined: Option<TaintKind> = None;
        for kind in break_results.into_iter().flatten() {
            record_taint_kind(&mut combined, kind);
        }
        combined
    }
}

/// يتحقق في وضع تتبّع أصل المؤشّر الصارم من أن تعبير العنوان يمثّل هوية العنوان الأصلية
/// غير المُعدَّلة (مثل `p.addr()` أو `a` داخل `|a| a` أو سلسلة `let` بسيطة) دون أي عمليات
/// حسابية/بتّية أو استدعاءات اعتباطية مثل `(&raw const decoy as usize) ^ a ^ a`.
pub(in crate::ast::taint) fn expr_is_unmodified_provenance_addr(
    expr: &Expr,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    match unwrap_transparent_expr(expr) {
        Expr::Cast(ec) => expr_is_unmodified_provenance_addr(&ec.expr, locals, cfg),
        Expr::Path(ep) => ep
            .path
            .get_ident()
            .and_then(|id| locals.lookup(id).flatten()),
        Expr::Field(ef) => {
            if let Member::Unnamed(idx) = &ef.member
                && let Expr::Tuple(tuple) = unwrap_expr_and_single_tail_block(&ef.base)
            {
                return tuple
                    .elems
                    .iter()
                    .nth(idx.index as usize)
                    .and_then(|elem| expr_is_unmodified_provenance_addr(elem, locals, cfg));
            }
            expr_is_unmodified_provenance_addr(&ef.base, locals, cfg)
        }
        Expr::MethodCall(mc)
            if mc.args.is_empty() && IDENTITY_ADDR_OPS.iter().any(|&op| mc.method == op) =>
        {
            find_expr_referenced_taint_in(&mc.receiver, locals, cfg)
        }
        Expr::Call(ec) if ec.args.len() == 1 && expr_call_last_ident_in(ec, IDENTITY_ADDR_OPS) => {
            ec.args
                .first()
                .and_then(|arg0| find_expr_referenced_taint_in(arg0, locals, cfg))
        }
        Expr::Block(eb) => {
            let mut local_scope: TaintScope = ScopeStack::new();
            let len = eb.block.stmts.len();
            for (idx, stmt) in eb.block.stmts.iter().enumerate() {
                let is_last = idx + 1 == len;
                match stmt {
                    Stmt::Local(local) => {
                        let kind = local.init.as_ref().and_then(|init| {
                            let view = TaintLookup::Child {
                                parent: locals,
                                locals: &local_scope,
                            };
                            expr_is_unmodified_provenance_addr(&init.expr, &view, cfg)
                        });
                        bind_pat_taint(&mut local_scope, &local.pat, kind, cfg.source_fields);
                    }
                    Stmt::Expr(tail, None) if is_last => {
                        let view = TaintLookup::Child {
                            parent: locals,
                            locals: &local_scope,
                        };
                        return expr_is_unmodified_provenance_addr(tail, &view, cfg);
                    }
                    _ => {}
                }
            }
            None
        }
        _ => None,
    }
}

pub(in crate::ast::taint) fn eval_map_addr_taint(
    ptr_expr: &Expr,
    mapper_expr: &Expr,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    let ptr_kind = find_expr_referenced_taint_in(ptr_expr, locals, cfg)?;
    let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(mapper_expr) else {
        return None;
    };
    let mut closure_locals: TaintScope = ScopeStack::new();
    if let Some(first_pat) = closure.inputs.first() {
        bind_pat_taint(
            &mut closure_locals,
            first_pat,
            Some(ptr_kind),
            cfg.source_fields,
        );
    }
    let view = TaintLookup::Child {
        parent: locals,
        locals: &closure_locals,
    };
    let ret_kind = expr_is_unmodified_provenance_addr(&closure.body, &view, cfg)?;
    Some(combine_taint_kinds(ptr_kind, ret_kind))
}
