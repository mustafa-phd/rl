//! مكدس النطاقات لتتبّع الثوابت المنطقية والصحيحة المحلية (`ConstBoolScope` و`ConstBoolLookup`).

use std::cell::RefCell;
use std::collections::HashSet;

use syn::{Block, Expr};

use super::super::super::ident_eq;
use super::super::const_eval_mut::{
    collect_mutated_idents_in_block, collect_mutated_idents_in_expr,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConstScalar {
    Bool(bool),
    Int(i128),
}

/// مكدس خفيف لتتبّع الارتباطات المنطقية والصحيحة المحلية غير المتغيّرة (`let flag = false;`
/// أو `let zero = 0u8;` أو `const ZERO: u8 = 0;`) بنقاط استعادة `usize` دون أي نسخ للـ `Vec`.
#[derive(Clone, Default)]
pub struct ConstBoolScope {
    entries: RefCell<Vec<(String, Option<ConstScalar>)>>,
    mutated_idents: Option<HashSet<String>>,
}

pub(super) struct ScopeCheckpoint<'a> {
    scope: &'a ConstBoolScope,
    checkpoint: usize,
}

impl Drop for ScopeCheckpoint<'_> {
    fn drop(&mut self) {
        self.scope.leave_scope_shared(self.checkpoint);
    }
}

impl ConstBoolScope {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.borrow().is_empty()
    }

    #[must_use]
    pub fn for_block(block: &Block) -> Self {
        Self {
            entries: RefCell::new(Vec::new()),
            mutated_idents: Some(collect_mutated_idents_in_block(block)),
        }
    }

    #[must_use]
    pub fn for_expr(expr: &Expr) -> Self {
        Self {
            entries: RefCell::new(Vec::new()),
            mutated_idents: Some(collect_mutated_idents_in_expr(expr)),
        }
    }

    #[must_use]
    pub fn enter_scope(&self) -> usize {
        self.entries.borrow().len()
    }

    pub fn leave_scope(&mut self, checkpoint: usize) {
        self.entries.get_mut().truncate(checkpoint);
    }

    fn leave_scope_shared(&self, checkpoint: usize) {
        self.entries.borrow_mut().truncate(checkpoint);
    }

    pub(super) fn scoped(&self) -> ScopeCheckpoint<'_> {
        ScopeCheckpoint {
            scope: self,
            checkpoint: self.enter_scope(),
        }
    }

    pub fn bind(&mut self, name: String, value: Option<bool>) {
        self.entries
            .get_mut()
            .push((name, value.map(ConstScalar::Bool)));
    }

    pub(in super::super) fn bind_shared(&self, name: String, value: Option<bool>) {
        self.entries
            .borrow_mut()
            .push((name, value.map(ConstScalar::Bool)));
    }

    pub(super) fn bind_scalar_shared(&self, name: String, value: Option<ConstScalar>) {
        self.entries.borrow_mut().push((name, value));
    }

    #[must_use]
    pub fn is_unmutated_binding(&self, name: &str) -> bool {
        self.mutated_idents
            .as_ref()
            .is_some_and(|m| !m.contains(name))
    }

    pub fn invalidate(&mut self, name: &str) {
        if let Some(m) = self.mutated_idents.as_mut() {
            m.insert(name.to_string());
        }
        for (entry_name, value) in self.entries.get_mut().iter_mut().rev() {
            if entry_name == name {
                *value = None;
                break;
            }
        }
    }

    fn lookup_scalar(&self, ident: &proc_macro2::Ident) -> Option<Option<ConstScalar>> {
        self.entries
            .borrow()
            .iter()
            .rev()
            .find(|(n, _)| ident_eq(ident, n))
            .map(|(_, v)| *v)
    }

    #[must_use]
    pub fn lookup(&self, ident: &proc_macro2::Ident) -> Option<Option<bool>> {
        self.lookup_scalar(ident).map(|v| match v {
            Some(ConstScalar::Bool(b)) => Some(b),
            _ => None,
        })
    }

    #[must_use]
    pub(in super::super) fn lookup_int(&self, ident: &proc_macro2::Ident) -> Option<Option<i128>> {
        self.lookup_scalar(ident).map(|v| match v {
            Some(ConstScalar::Int(n)) => Some(n),
            _ => None,
        })
    }
}

/// عرض قرائي متسلسل لنطاق الثوابت المنطقية دون استنساخ عند دخول الكتل المتداخلة.
#[derive(Clone, Copy)]
pub enum ConstBoolLookup<'a> {
    Root(&'a ConstBoolScope),
    Child {
        parent: &'a ConstBoolLookup<'a>,
        locals: &'a ConstBoolScope,
    },
}

impl ConstBoolLookup<'_> {
    #[must_use]
    pub fn lookup(&self, ident: &proc_macro2::Ident) -> Option<Option<bool>> {
        match self {
            Self::Root(scope) => scope.lookup(ident),
            Self::Child { parent, locals } => locals.lookup(ident).or_else(|| parent.lookup(ident)),
        }
    }

    #[must_use]
    pub(in super::super) fn lookup_int(&self, ident: &proc_macro2::Ident) -> Option<Option<i128>> {
        match self {
            Self::Root(scope) => scope.lookup_int(ident),
            Self::Child { parent, locals } => locals
                .lookup_int(ident)
                .or_else(|| parent.lookup_int(ident)),
        }
    }

    pub(super) fn active_scope(&self) -> &ConstBoolScope {
        match self {
            Self::Root(scope) => scope,
            Self::Child { locals, .. } => locals,
        }
    }
}
