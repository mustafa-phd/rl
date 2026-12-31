//! نطاق تلويث مبني على `ScopeStack<bool>` لتتبّع المعرّفات الملوَّثة بمؤشر خام مع حفظ التلويث الخارجي عبر خروج الكتل.

use std::collections::HashSet;
use std::ops::ControlFlow;

use ex_ast_core::ast::{LexicalScopeStack, any_expr_child, walk_macro_cursor_tokens};
use ex_ast_core::shared::{
    ident_in_stripped_string_set, unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::{Expr, Stmt, UnOp};

/// نطاق تلويث للمعرّفات المشتقة من مؤشر خام مبني على [`LexicalScopeStack`].
pub(super) struct TaintScope {
    stack: LexicalScopeStack<bool>,
    outer_tainted: HashSet<String>,
}

impl TaintScope {
    pub(super) fn from_params(params: Vec<String>) -> Self {
        let mut stack = LexicalScopeStack::new();
        for name in params {
            stack.bind(name, true);
        }
        Self {
            stack,
            outer_tainted: HashSet::new(),
        }
    }

    fn is_ident_tainted(&self, ident: &syn::Ident) -> bool {
        self.stack.lookup(ident).unwrap_or_else(|| {
            !self.outer_tainted.is_empty()
                && ident_in_stripped_string_set(ident, &self.outer_tainted)
        })
    }

    pub(super) fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        ex_ast_core::ast::with_owner_scope(self, |s| &mut s.stack, f)
    }

    pub(super) fn bind_pat(&mut self, pat: &syn::Pat, tainted: bool) {
        self.stack.bind_pat(pat, tainted);
    }

    pub(super) fn macro_has_tainted(&self, mac: &syn::Macro) -> bool {
        walk_macro_cursor_tokens(mac, |cursor| {
            if let Some((ident, _)) = cursor.ident()
                && self.is_ident_tainted(&ident)
            {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        })
        .is_break()
    }

    pub(super) fn expr_references_tainted(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .is_some_and(|id| self.is_ident_tainted(id)),
            Expr::Macro(em) => self.macro_has_tainted(&em.mac),
            Expr::Block(syn::ExprBlock { block, .. })
            | Expr::Unsafe(syn::ExprUnsafe { block, .. })
            | Expr::Async(syn::ExprAsync { block, .. }) => {
                block.stmts.iter().any(|s| match s {
                    Stmt::Macro(m) => self.macro_has_tainted(&m.mac),
                    _ => false,
                }) || any_expr_child(expr, |child| self.expr_references_tainted(child))
            }
            _ => any_expr_child(expr, |child| self.expr_references_tainted(child)),
        }
    }

    pub(super) fn bind_cond_lets(&mut self, cond: &Expr) {
        match unwrap_expr_parens_groups(cond) {
            Expr::Let(el) => {
                let tainted = self.expr_references_tainted(&el.expr);
                self.bind_pat(&el.pat, tainted);
            }
            Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
                self.bind_cond_lets(&eb.left);
                self.bind_cond_lets(&eb.right);
            }
            _ => {}
        }
    }

    fn taint_existing_or_outer(&mut self, ident: &syn::Ident) {
        with_stripped_ident(ident, |name| {
            if let Some(slot) = self.stack.lookup_str_mut(name) {
                *slot = true;
            } else {
                self.outer_tainted.insert(name.to_owned());
            }
        });
    }

    pub(super) fn mark_assign_lhs_tainted(&mut self, lhs: &Expr) {
        match unwrap_expr_parens_groups(lhs) {
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident() {
                    self.taint_existing_or_outer(id);
                }
            }
            Expr::Tuple(syn::ExprTuple { elems, .. })
            | Expr::Array(syn::ExprArray { elems, .. }) => {
                for e in elems {
                    self.mark_assign_lhs_tainted(e);
                }
            }
            Expr::Field(ef) => self.mark_assign_lhs_tainted(&ef.base),
            Expr::Index(ei) => self.mark_assign_lhs_tainted(&ei.expr),
            Expr::Unary(eu) if matches!(eu.op, UnOp::Deref(_)) => {
                self.mark_assign_lhs_tainted(&eu.expr);
            }
            Expr::Reference(er) => self.mark_assign_lhs_tainted(&er.expr),
            Expr::RawAddr(er) => self.mark_assign_lhs_tainted(&er.expr),
            Expr::Struct(es) => {
                for f in &es.fields {
                    self.mark_assign_lhs_tainted(&f.expr);
                }
            }
            _ => {}
        }
    }
}
