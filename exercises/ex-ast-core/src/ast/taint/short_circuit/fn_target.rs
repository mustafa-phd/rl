//! اكتشاف مؤشّرات الدوال قصيرة الدائرة (`short_circuit_fns`) داخل التعبيرات.

use syn::{Expr, Stmt};

use super::super::super::walker::{AstEvent, ScopeStack, WalkAction, walk_expr_prunable};
use super::super::expr_taint::{
    is_short_circuit_qualified_path_with_aliases, unwrap_expr_and_single_tail_block,
};
use super::TaintAnalyzer;

impl TaintAnalyzer<'_> {
    pub(in super::super) fn expr_is_short_circuit_fn_target(
        &self,
        expr: &Expr,
        short_circuit_fns: &ScopeStack<bool>,
    ) -> bool {
        let unwrapped = unwrap_expr_and_single_tail_block(expr);
        if matches!(unwrapped, Expr::Closure(_)) {
            return false;
        }
        let Expr::Path(ep) = unwrapped else {
            return true;
        };
        if is_short_circuit_qualified_path_with_aliases(ep, self.use_aliases()) {
            return true;
        }
        ep.qself.is_none()
            && ep
                .path
                .get_ident()
                .is_some_and(|id| short_circuit_fns.is_ident_active(id))
    }

    pub(in super::super) fn expr_contains_short_circuit_fn_target(
        &self,
        expr: &Expr,
        short_circuit_fns: &ScopeStack<bool>,
    ) -> bool {
        let mut found = false;
        walk_expr_prunable(expr, true, |ev, _ctx| {
            let AstEvent::Expr(node) = ev else {
                return WalkAction::Continue;
            };
            match node {
                Expr::Paren(_)
                | Expr::Group(_)
                | Expr::Reference(_)
                | Expr::RawAddr(_)
                | Expr::Try(_)
                | Expr::Await(_)
                | Expr::Tuple(_)
                | Expr::Array(_)
                | Expr::Field(_)
                | Expr::Unary(_) => WalkAction::Continue,
                Expr::Path(ep) => {
                    if is_short_circuit_qualified_path_with_aliases(ep, self.use_aliases())
                        || (ep.qself.is_none()
                            && ep
                                .path
                                .get_ident()
                                .is_some_and(|id| short_circuit_fns.is_ident_active(id)))
                    {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Repeat(er) => {
                    if self.expr_contains_short_circuit_fn_target(&er.expr, short_circuit_fns) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Struct(es) => {
                    if es.fields.iter().any(|f| {
                        self.expr_contains_short_circuit_fn_target(&f.expr, short_circuit_fns)
                    }) || es.rest.as_deref().is_some_and(|r| {
                        self.expr_contains_short_circuit_fn_target(r, short_circuit_fns)
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Index(ei) => {
                    if self.expr_contains_short_circuit_fn_target(&ei.expr, short_circuit_fns) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Cast(ec) => {
                    if self.expr_contains_short_circuit_fn_target(&ec.expr, short_circuit_fns) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Call(ec) => {
                    if ec
                        .args
                        .iter()
                        .any(|a| self.expr_contains_short_circuit_fn_target(a, short_circuit_fns))
                    {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Block(eb) => {
                    if eb.block.stmts.last().is_some_and(|stmt| {
                        matches!(
                            stmt,
                            Stmt::Expr(tail, None)
                                if self.expr_contains_short_circuit_fn_target(tail, short_circuit_fns)
                        )
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::If(eif) => {
                    if eif.then_branch.stmts.last().is_some_and(|stmt| {
                        matches!(
                            stmt,
                            Stmt::Expr(tail, None)
                                if self.expr_contains_short_circuit_fn_target(tail, short_circuit_fns)
                        )
                    }) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                        self.expr_contains_short_circuit_fn_target(eb, short_circuit_fns)
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Match(em) => {
                    if em.arms.iter().any(|arm| {
                        self.expr_contains_short_circuit_fn_target(&arm.body, short_circuit_fns)
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                _ => WalkAction::SkipChildren,
            }
        });
        found
    }
}
