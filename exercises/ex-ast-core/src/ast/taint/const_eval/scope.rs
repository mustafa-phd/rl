//! مكدس النطاقات لتتبّع الثوابت المنطقية والصحيحة المحلية (`ConstBoolScope` و`ConstBoolLookup`).

use std::cell::RefCell;
use std::collections::HashSet;

use syn::{Block, Expr};

use super::super::super::{RefCellScopeGuard, ScopeStack, push_refcell_scope, with_owner_scope};
use super::super::const_eval_mut::{
    collect_mutated_idents_in_block, collect_mutated_idents_in_expr,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConstScalar {
    Bool(bool),
    Int(i128),
}

/// مكدس خفيف لتتبّع الارتباطات المنطقية والصحيحة المحلية غير المتغيّرة (`let flag = false;`
/// أو `let zero = 0u8;` أو `const ZERO: u8 = 0;`) مع حارس RAII دون أي نسخ للـ `Vec`.
#[derive(Clone, Default)]
pub struct ConstBoolScope {
    entries: RefCell<ScopeStack<Option<ConstScalar>>>,
    mutated_idents: Option<HashSet<String>>,
}

/// حارس RAII يقتطع [`ConstBoolScope`] عند الخروج من النطاق حتى مع العودة المبكرة أو `panic!`.
pub struct ConstBoolScopeGuard<'a> {
    _inner: RefCellScopeGuard<'a, Option<ConstScalar>>,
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
            entries: RefCell::new(ScopeStack::new()),
            mutated_idents: Some(collect_mutated_idents_in_block(block)),
        }
    }

    #[must_use]
    pub fn for_expr(expr: &Expr) -> Self {
        Self {
            entries: RefCell::new(ScopeStack::new()),
            mutated_idents: Some(collect_mutated_idents_in_expr(expr)),
        }
    }

    /// يفتح نطاقًا متداخلًا جديدًا يعيد الحالة تلقائيًا عند سقوط [`ConstBoolScopeGuard`].
    #[must_use]
    pub fn push_scope(&self) -> ConstBoolScopeGuard<'_> {
        ConstBoolScopeGuard {
            _inner: push_refcell_scope(&self.entries),
        }
    }

    /// ينفّذ الإغلاق `f` داخل نطاق متداخل مع اقتطاع تلقائي للارتباطات عند الخروج.
    pub fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        with_owner_scope(self, |s| s.entries.get_mut(), f)
    }

    /// ينفّذ الإغلاق `f` على البنية الحاملة `owner` مع فتح نطاق RAII على `ConstBoolScope` داخلها.
    pub fn in_scope_with<O, R>(
        owner: &mut O,
        scope: impl Fn(&mut O) -> &mut Self,
        f: impl FnOnce(&mut O) -> R,
    ) -> R {
        with_owner_scope(owner, |o| scope(o).entries.get_mut(), f)
    }

    pub(super) fn scoped(&self) -> ConstBoolScopeGuard<'_> {
        self.push_scope()
    }

    pub fn bind(&mut self, name: String, value: Option<bool>) {
        self.entries
            .get_mut()
            .bind(name, value.map(ConstScalar::Bool));
    }

    pub(in super::super) fn bind_shared(&self, name: String, value: Option<bool>) {
        self.entries
            .borrow_mut()
            .bind(name, value.map(ConstScalar::Bool));
    }

    pub(super) fn bind_scalar_shared(&self, name: String, value: Option<ConstScalar>) {
        self.entries.borrow_mut().bind(name, value);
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
        if let Some(slot) = self.entries.get_mut().lookup_str_mut(name) {
            *slot = None;
        }
    }

    fn lookup_scalar(&self, ident: &proc_macro2::Ident) -> Option<Option<ConstScalar>> {
        self.entries.borrow().lookup(ident)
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
