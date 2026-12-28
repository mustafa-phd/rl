//! كدس نطاقات خفيف (`TaintScope`) لتتبّع المعرّفات الملوَّثة بمؤشر خام مع حفظ التلويث عبر خروج الكتل.

use ex_ast_core::ast::collect_pat_idents;
use ex_ast_core::shared::{strip_raw_ident, unwrap_expr_parens_groups};
use syn::buffer::Cursor;
use syn::parse::ParseStream;
use syn::{Expr, Stmt, UnOp};

/// كدس نطاقات خفيف (Delta / Undo Stack) لتتبّع المعرّفات الملوَّثة بمؤشر خام دون استنساخ خرائط.
pub(super) struct TaintScope {
    bindings: Vec<(String, bool)>,
}

impl TaintScope {
    pub(super) fn from_params(params: Vec<String>) -> Self {
        Self {
            bindings: params.into_iter().map(|p| (p, true)).collect(),
        }
    }

    pub(super) fn is_tainted(&self, ident: &str) -> bool {
        self.bindings
            .iter()
            .rev()
            .find_map(|(k, v)| (k == ident).then_some(*v))
            .unwrap_or(false)
    }

    pub(super) fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let mark = self.bindings.len();
        let out = f(self);
        self.bindings.truncate(mark);
        out
    }

    pub(super) fn bind_pat(&mut self, pat: &syn::Pat, tainted: bool) {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            self.bindings.push((name, tainted));
        }
    }

    pub(super) fn macro_has_tainted(&self, mac: &syn::Macro) -> bool {
        fn scan_cursor(mut cursor: Cursor<'_>, scope: &TaintScope) -> bool {
            while !cursor.eof() {
                if let Some((ident, next)) = cursor.ident() {
                    if scope.is_tainted(&strip_raw_ident(&ident)) {
                        return true;
                    }
                    cursor = next;
                } else if let Some((inner, _, _, next)) = cursor.any_group() {
                    if scan_cursor(inner, scope) {
                        return true;
                    }
                    cursor = next;
                } else if let Some((_, next)) = cursor.token_tree() {
                    cursor = next;
                } else {
                    break;
                }
            }
            false
        }
        mac.parse_body_with(|input: ParseStream<'_>| {
            input.step(|cursor| Ok((scan_cursor(*cursor, self), Cursor::empty())))
        })
        .unwrap_or(false)
    }

    pub(super) fn expr_references_tainted(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .is_some_and(|id| self.is_tainted(&strip_raw_ident(id))),
            Expr::Paren(syn::ExprParen { expr, .. })
            | Expr::Group(syn::ExprGroup { expr, .. })
            | Expr::Unary(syn::ExprUnary { expr, .. })
            | Expr::Reference(syn::ExprReference { expr, .. })
            | Expr::Cast(syn::ExprCast { expr, .. })
            | Expr::Try(syn::ExprTry { expr, .. })
            | Expr::RawAddr(syn::ExprRawAddr { expr, .. })
            | Expr::Repeat(syn::ExprRepeat { expr, .. }) => self.expr_references_tainted(expr),
            Expr::Field(e) => self.expr_references_tainted(&e.base),
            Expr::Binary(syn::ExprBinary { left, right, .. })
            | Expr::Assign(syn::ExprAssign { left, right, .. }) => {
                self.expr_references_tainted(left) || self.expr_references_tainted(right)
            }
            Expr::Index(e) => {
                self.expr_references_tainted(&e.expr) || self.expr_references_tainted(&e.index)
            }
            Expr::Call(ec) => {
                self.expr_references_tainted(&ec.func)
                    || ec.args.iter().any(|a| self.expr_references_tainted(a))
            }
            Expr::MethodCall(mc) => {
                self.expr_references_tainted(&mc.receiver)
                    || mc.args.iter().any(|a| self.expr_references_tainted(a))
            }
            Expr::Tuple(syn::ExprTuple { elems, .. })
            | Expr::Array(syn::ExprArray { elems, .. }) => {
                elems.iter().any(|e| self.expr_references_tainted(e))
            }
            Expr::Struct(s) => {
                s.fields
                    .iter()
                    .any(|f| self.expr_references_tainted(&f.expr))
                    || s.rest
                        .as_deref()
                        .is_some_and(|r| self.expr_references_tainted(r))
            }
            Expr::Macro(em) => self.macro_has_tainted(&em.mac),
            Expr::Block(syn::ExprBlock { block, .. })
            | Expr::Unsafe(syn::ExprUnsafe { block, .. })
            | Expr::Async(syn::ExprAsync { block, .. }) => block.stmts.iter().any(|s| match s {
                Stmt::Expr(e, _) => self.expr_references_tainted(e),
                Stmt::Local(l) => l
                    .init
                    .as_ref()
                    .is_some_and(|i| self.expr_references_tainted(&i.expr)),
                Stmt::Macro(m) => self.macro_has_tainted(&m.mac),
                Stmt::Item(_) => false,
            }),
            Expr::If(ei) => {
                self.expr_references_tainted(&ei.cond)
                    || ei.then_branch.stmts.iter().any(|s| match s {
                        Stmt::Expr(e, _) => self.expr_references_tainted(e),
                        Stmt::Local(l) => l
                            .init
                            .as_ref()
                            .is_some_and(|i| self.expr_references_tainted(&i.expr)),
                        _ => false,
                    })
                    || ei
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, e)| self.expr_references_tainted(e))
            }
            Expr::Match(em) => {
                self.expr_references_tainted(&em.expr)
                    || em
                        .arms
                        .iter()
                        .any(|a| self.expr_references_tainted(&a.body))
            }
            Expr::Await(ea) => self.expr_references_tainted(&ea.base),
            Expr::Let(el) => self.expr_references_tainted(&el.expr),
            Expr::Closure(ec) => self.expr_references_tainted(&ec.body),
            _ => false,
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

    fn taint_existing_or_outer(&mut self, name: String) {
        if let Some((_, tainted)) = self.bindings.iter_mut().rev().find(|(k, _)| k == &name) {
            *tainted = true;
        } else {
            self.bindings.insert(0, (name, true));
        }
    }

    pub(super) fn mark_assign_lhs_tainted(&mut self, lhs: &Expr) {
        match unwrap_expr_parens_groups(lhs) {
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident() {
                    self.taint_existing_or_outer(strip_raw_ident(id));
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
            Expr::Struct(es) => {
                for f in &es.fields {
                    self.mark_assign_lhs_tainted(&f.expr);
                }
            }
            _ => {}
        }
    }
}
