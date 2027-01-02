//! تتبّع ربط الإغلاقات المعجمي عبر النطاقات لخدمة `reachability_walk`.

use syn::{Expr, ExprClosure, Pat};

use super::super::aliases::ident_eq;
use super::super::collect_pat_idents;
use super::expr_taint::unwrap_expr_and_single_tail_block;

const CLOSURE_WRAPPER_CALLEES: &[&str] = &["new", "Some", "Ok"];

pub(super) struct ClosureParent<'a> {
    pub(super) parent: Option<&'a ClosureParent<'a>>,
    pub(super) bindings: &'a [(String, Option<&'a ExprClosure>)],
}

impl<'a> ClosureParent<'a> {
    pub(super) fn is_empty(&self) -> bool {
        self.bindings.is_empty() && self.parent.is_none_or(Self::is_empty)
    }

    pub(super) fn lookup(&self, ident: &proc_macro2::Ident) -> Option<Option<&'a ExprClosure>> {
        if let Some((_, closure)) = self
            .bindings
            .iter()
            .rev()
            .find(|(name, _)| ident_eq(ident, name))
        {
            return Some(*closure);
        }
        self.parent.and_then(|p| p.lookup(ident))
    }
}

pub(super) struct ClosureFrame<'p, 'ast> {
    pub(super) parent: Option<&'p ClosureParent<'p>>,
    pub(super) bindings: Vec<(String, Option<&'ast ExprClosure>)>,
    pub(super) scope_mark: usize,
}

impl<'p, 'ast> ClosureFrame<'p, 'ast> {
    pub(super) fn new(parent: Option<&'p ClosureParent<'p>>) -> Self {
        Self {
            parent,
            bindings: Vec::new(),
            scope_mark: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bindings.is_empty() && self.parent.is_none_or(ClosureParent::is_empty)
    }

    pub(super) fn lookup_closure(&self, ident: &proc_macro2::Ident) -> Option<&'ast ExprClosure>
    where
        'p: 'ast,
    {
        if let Some((_, closure)) = self
            .bindings
            .iter()
            .rev()
            .find(|(name, _)| ident_eq(ident, name))
        {
            return *closure;
        }
        self.parent.and_then(|p| p.lookup(ident)).flatten()
    }

    pub(super) fn resolve_bound_closure(&self, mut expr: &'ast Expr) -> Option<&'ast ExprClosure>
    where
        'p: 'ast,
    {
        loop {
            match unwrap_expr_and_single_tail_block(expr) {
                Expr::Closure(closure) => return Some(closure),
                Expr::Reference(er) => expr = &er.expr,
                Expr::Call(ec) if ec.args.len() == 1 => {
                    let is_wrapper = matches!(
                        unwrap_expr_and_single_tail_block(&ec.func),
                        Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| {
                            CLOSURE_WRAPPER_CALLEES.iter().any(|&w| ident_eq(&seg.ident, w))
                        })
                    );
                    if is_wrapper && let Some(arg0) = ec.args.first() {
                        expr = arg0;
                    } else {
                        return None;
                    }
                }
                Expr::Path(ep) if ep.qself.is_none() => {
                    return ep.path.get_ident().and_then(|id| self.lookup_closure(id));
                }
                _ => return None,
            }
        }
    }

    pub(super) fn shadow_pat_closures(&mut self, pat: &Pat) {
        if self.is_empty() {
            return;
        }
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            self.bindings.push((name, None));
        }
    }

    pub(super) fn bind_pat_closures(&mut self, pat: &Pat, init: Option<&'ast Expr>)
    where
        'p: 'ast,
    {
        match pat {
            Pat::Type(pt) => self.bind_pat_closures(&pt.pat, init),
            Pat::Paren(pp) => self.bind_pat_closures(&pp.pat, init),
            Pat::Reference(pr) => self.bind_pat_closures(&pr.pat, init),
            Pat::Ident(pi) => {
                let bound = init.and_then(|e| self.resolve_bound_closure(e));
                if bound.is_some() || !self.is_empty() {
                    let name = crate::shared::ident_to_owned(&pi.ident);
                    self.bindings.push((name, bound));
                }
                if let Some((_, subpat)) = &pi.subpat {
                    self.shadow_pat_closures(subpat);
                }
            }
            Pat::Tuple(pt) => {
                if let Some(Expr::Tuple(et)) = init.map(unwrap_expr_and_single_tail_block) {
                    for (idx, elem_pat) in pt.elems.iter().enumerate() {
                        self.bind_pat_closures(elem_pat, et.elems.get(idx));
                    }
                } else {
                    self.shadow_pat_closures(pat);
                }
            }
            _ => self.shadow_pat_closures(pat),
        }
    }

    pub(super) fn assign_closure(&mut self, lhs: &Expr, rhs: &'ast Expr)
    where
        'p: 'ast,
    {
        let Expr::Path(ep) = unwrap_expr_and_single_tail_block(lhs) else {
            return;
        };
        if ep.qself.is_some() {
            return;
        }
        let Some(ident) = ep.path.get_ident() else {
            return;
        };
        let bound = self.resolve_bound_closure(rhs);
        if bound.is_none() && self.is_empty() {
            return;
        }
        if let Some(idx) = self
            .bindings
            .iter()
            .enumerate()
            .rev()
            .find(|(_, (name, _))| ident_eq(ident, name))
            .map(|(idx, _)| idx)
            && let Some(slot) = self.bindings.get_mut(idx)
        {
            if idx >= self.scope_mark || bound.is_some() {
                slot.1 = bound;
            } else {
                self.bindings
                    .push((crate::shared::ident_to_owned(ident), None));
            }
        } else if bound.is_some() || !self.is_empty() {
            self.bindings
                .push((crate::shared::ident_to_owned(ident), bound));
        }
    }
}
