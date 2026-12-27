//! التقييم الساكن للقيم المنطقية والصحيحة مع تتبّع المتغيّرات المنطقية المحلية غير المتغيّرة
//! (`ConstBoolScope`) وتحديد العبارات المُنهية للتدفق دون شرط.

use std::cell::RefCell;
use std::collections::HashSet;

use syn::parse::{Parse, ParseStream};
use syn::{BinOp, Block, Expr, Item, Pat, Stmt, Token};

use super::super::{collect_pat_idents, ident_eq, ident_name, unwrap_transparent_expr};
use super::const_eval_mut::{collect_mutated_idents_in_block, collect_mutated_idents_in_expr};
use super::const_pat::ConstVal;
use super::expr_taint::expr_call_last_ident_in;
pub(super) use super::non_volatile_ptr::{
    block_has_non_volatile_ptr_access_in_unsafe_with_sig, expr_const_int_opt,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConstScalar {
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

struct ScopeCheckpoint<'a> {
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

    fn scoped(&self) -> ScopeCheckpoint<'_> {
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

    pub(super) fn bind_shared(&self, name: String, value: Option<bool>) {
        self.entries
            .borrow_mut()
            .push((name, value.map(ConstScalar::Bool)));
    }

    fn bind_scalar_shared(&self, name: String, value: Option<ConstScalar>) {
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
    pub(super) fn lookup_int(&self, ident: &proc_macro2::Ident) -> Option<Option<i128>> {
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
    pub(super) fn lookup_int(&self, ident: &proc_macro2::Ident) -> Option<Option<i128>> {
        match self {
            Self::Root(scope) => scope.lookup_int(ident),
            Self::Child { parent, locals } => locals
                .lookup_int(ident)
                .or_else(|| parent.lookup_int(ident)),
        }
    }

    fn active_scope(&self) -> &ConstBoolScope {
        match self {
            Self::Root(scope) => scope,
            Self::Child { locals, .. } => locals,
        }
    }
}

pub(super) fn expr_const_int(expr: &Expr) -> Option<i128> {
    expr_const_int_opt(expr, None)
}

pub(super) fn expr_const_int_in(expr: &Expr, env: &ConstBoolScope) -> Option<i128> {
    expr_const_int_opt(expr, Some(&ConstBoolLookup::Root(env)))
}

pub fn expr_is_statically_empty_range(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Range(range) => {
            if let (Some(start), Some(end)) = (
                range.start.as_deref().and_then(expr_const_int),
                range.end.as_deref().and_then(expr_const_int),
            ) {
                match range.limits {
                    syn::RangeLimits::HalfOpen(_) => start >= end,
                    syn::RangeLimits::Closed(_) => start > end,
                }
            } else {
                false
            }
        }
        Expr::Array(arr) => arr.elems.is_empty(),
        Expr::Repeat(rep) => expr_const_int(&rep.len) == Some(0),
        Expr::Call(ec) => ec.args.is_empty() && expr_call_last_ident_in(ec, &["empty"]),
        Expr::Path(ep)
            if ep.qself.is_none()
                && ep.path.segments.last().is_some_and(|s| s.ident == "None")
                && (ep.path.segments.len() == 1
                    || ep
                        .path
                        .segments
                        .iter()
                        .rev()
                        .nth(1)
                        .is_some_and(|s| s.ident == "Option")) =>
        {
            true
        }
        Expr::Reference(er) => expr_is_statically_empty_range(&er.expr),
        Expr::MethodCall(mc) => {
            (mc.method == "take" && mc.args.len() == 1 && expr_const_int(&mc.args[0]) == Some(0))
                || expr_is_statically_empty_range(&mc.receiver)
        }
        _ => false,
    }
}

fn pat_single_ident(mut pat: &Pat) -> Option<(&syn::Ident, bool)> {
    loop {
        match pat {
            Pat::Type(pt) => pat = &pt.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                return Some((&pi.ident, pi.mutability.is_some()));
            }
            _ => return None,
        }
    }
}

pub(super) fn bind_local_const_bool_in_lookup(
    env: &ConstBoolLookup<'_>,
    pat: &Pat,
    init_expr: Option<&Expr>,
) {
    let active = env.active_scope();
    if let Some((ident, is_mut)) = pat_single_ident(pat) {
        let name = ident_name(ident);
        let val = if is_mut && !active.is_unmutated_binding(&name) {
            None
        } else {
            init_expr.and_then(|e| {
                expr_const_bool_in_lookup(e, env)
                    .map(ConstScalar::Bool)
                    .or_else(|| expr_const_int_opt(e, Some(env)).map(ConstScalar::Int))
            })
        };
        active.bind_scalar_shared(name, val);
    } else {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            active.bind_scalar_shared(name, None);
        }
    }
}

pub fn bind_local_const_bool(env: &mut ConstBoolScope, pat: &Pat, init_expr: Option<&Expr>) {
    bind_local_const_bool_in_lookup(&ConstBoolLookup::Root(env), pat, init_expr);
}

pub(super) fn bind_const_item_bool_in_lookup(env: &ConstBoolLookup<'_>, item: &syn::ItemConst) {
    let val = expr_const_bool_in_lookup(&item.expr, env)
        .map(ConstScalar::Bool)
        .or_else(|| expr_const_int_opt(&item.expr, Some(env)).map(ConstScalar::Int));
    env.active_scope()
        .bind_scalar_shared(ident_name(&item.ident), val);
}

pub fn bind_const_item_bool(env: &mut ConstBoolScope, item: &syn::ItemConst) {
    bind_const_item_bool_in_lookup(&ConstBoolLookup::Root(env), item);
}

pub(super) fn bind_pat_const_val_shared(env: &ConstBoolScope, pat: &Pat, val: &ConstVal) {
    super::const_pat::bind_pat_const_val_shared(env, pat, val);
}

#[must_use]
pub fn binary_rhs_is_dead(env: &ConstBoolScope, bin: &syn::ExprBinary) -> bool {
    (matches!(bin.op, BinOp::And(_)) && expr_const_bool_in(&bin.left, env) == Some(false))
        || (matches!(bin.op, BinOp::Or(_)) && expr_const_bool_in(&bin.left, env) == Some(true))
}

struct MatchesMacroArgs {
    expr: Expr,
    pat: Pat,
    guard: Option<Expr>,
}

impl Parse for MatchesMacroArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let expr: Expr = input.parse()?;
        let _comma: Token![,] = input.parse()?;
        let pat = Pat::parse_multi_with_leading_vert(input)?;
        let guard = if input.peek(Token![if]) {
            let _if: Token![if] = input.parse()?;
            Some(input.parse()?)
        } else {
            None
        };
        if input.peek(Token![,]) {
            let _trailing: Token![,] = input.parse()?;
        }
        Ok(Self { expr, pat, guard })
    }
}

fn eval_block_const_bool(block: &Block, env: &ConstBoolLookup<'_>) -> Option<bool> {
    if block.stmts.len() == 1
        && let Some(Stmt::Expr(tail, None)) = block.stmts.first()
    {
        return expr_const_bool_in_lookup(tail, env);
    }
    let _guard = env.active_scope().scoped();
    let last_idx = block.stmts.len().checked_sub(1)?;
    for (idx, stmt) in block.stmts.iter().enumerate() {
        match stmt {
            Stmt::Local(local) => {
                bind_local_const_bool_in_lookup(
                    env,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Item(Item::Const(ic)) => {
                bind_const_item_bool_in_lookup(env, ic);
            }
            Stmt::Expr(e, None) if idx == last_idx => {
                return expr_const_bool_in_lookup(e, env);
            }
            Stmt::Expr(e, _) => {
                if expr_is_unconditional_terminator_shared(e, env) {
                    return None;
                }
            }
            Stmt::Macro(sm) if macro_is_unconditional_terminator(&sm.mac) => {
                return None;
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    None
}

#[must_use]
pub fn expr_const_bool_in(expr: &Expr, env: &ConstBoolScope) -> Option<bool> {
    expr_const_bool_in_lookup(expr, &ConstBoolLookup::Root(env))
}

#[must_use]
pub fn expr_const_bool_in_lookup(expr: &Expr, env: &ConstBoolLookup<'_>) -> Option<bool> {
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        Expr::Path(ep) if ep.qself.is_none() => {
            ep.path.get_ident().and_then(|id| env.lookup(id).flatten())
        }
        Expr::Block(eb) => eval_block_const_bool(&eb.block, env),
        Expr::If(eif) => match expr_const_bool_in_lookup(&eif.cond, env) {
            Some(true) => eval_block_const_bool(&eif.then_branch, env),
            Some(false) => eif
                .else_branch
                .as_ref()
                .and_then(|(_, eb)| expr_const_bool_in_lookup(eb, env)),
            None => {
                let t = eval_block_const_bool(&eif.then_branch, env)?;
                let e = eif
                    .else_branch
                    .as_ref()
                    .and_then(|(_, eb)| expr_const_bool_in_lookup(eb, env))?;
                (t == e).then_some(t)
            }
        },
        Expr::Macro(em)
            if em
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "matches") =>
        {
            let args: MatchesMacroArgs = em.mac.parse_body().ok()?;
            let val = super::const_pat::expr_const_val_in_lookup(&args.expr, env)?;
            match super::const_pat::pat_matches_const_val(&args.pat, &val)? {
                false => Some(false),
                true => match args.guard {
                    None => Some(true),
                    Some(guard) => {
                        let active = env.active_scope();
                        let _guard = active.scoped();
                        bind_pat_const_val_shared(active, &args.pat, &val);
                        expr_const_bool_in_lookup(&guard, env)
                    }
                },
            }
        }
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            expr_const_bool_in_lookup(&eu.expr, env).map(|b| !b)
        }
        Expr::Binary(eb) => match eb.op {
            BinOp::And(_) => match (
                expr_const_bool_in_lookup(&eb.left, env),
                expr_const_bool_in_lookup(&eb.right, env),
            ) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            BinOp::Or(_) => match (
                expr_const_bool_in_lookup(&eb.left, env),
                expr_const_bool_in_lookup(&eb.right, env),
            ) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
            BinOp::Eq(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l == r)
                } else if let (Some(l), Some(r)) = (
                    expr_const_bool_in_lookup(&eb.left, env),
                    expr_const_bool_in_lookup(&eb.right, env),
                ) {
                    Some(l == r)
                } else {
                    None
                }
            }
            BinOp::Ne(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l != r)
                } else if let (Some(l), Some(r)) = (
                    expr_const_bool_in_lookup(&eb.left, env),
                    expr_const_bool_in_lookup(&eb.right, env),
                ) {
                    Some(l != r)
                } else {
                    None
                }
            }
            BinOp::Lt(_) => Some(expr_const_int(&eb.left)? < expr_const_int(&eb.right)?),
            BinOp::Le(_) => Some(expr_const_int(&eb.left)? <= expr_const_int(&eb.right)?),
            BinOp::Gt(_) => Some(expr_const_int(&eb.left)? > expr_const_int(&eb.right)?),
            BinOp::Ge(_) => Some(expr_const_int(&eb.left)? >= expr_const_int(&eb.right)?),
            _ => None,
        },
        Expr::Let(el) => {
            let val = super::const_pat::expr_const_val_in_lookup(&el.expr, env)?;
            super::const_pat::pat_matches_const_val(&el.pat, &val)
        }
        _ => None,
    }
}

pub(super) fn macro_is_unconditional_terminator(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

fn block_is_unconditional_terminator_shared(block: &Block, env: &ConstBoolLookup<'_>) -> bool {
    let _guard = env.active_scope().scoped();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if local
                    .init
                    .as_ref()
                    .is_some_and(|i| expr_is_unconditional_terminator_shared(&i.expr, env))
                {
                    return true;
                }
                bind_local_const_bool_in_lookup(
                    env,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) if expr_is_unconditional_terminator_shared(expr, env) => {
                return true;
            }
            Stmt::Item(Item::Const(ic)) => bind_const_item_bool_in_lookup(env, ic),
            Stmt::Macro(sm) if macro_is_unconditional_terminator(&sm.mac) => return true,
            Stmt::Expr(..) | Stmt::Macro(_) | Stmt::Item(_) => {}
        }
    }
    false
}

pub(super) fn expr_is_unconditional_terminator(expr: &Expr) -> bool {
    let scope = ConstBoolScope::for_expr(expr);
    expr_is_unconditional_terminator_shared(expr, &ConstBoolLookup::Root(&scope))
}

pub(super) fn expr_is_unconditional_terminator_in(expr: &Expr, env: &mut ConstBoolScope) -> bool {
    expr_is_unconditional_terminator_shared(expr, &ConstBoolLookup::Root(env))
}

fn expr_is_unconditional_terminator_shared(expr: &Expr, env: &ConstBoolLookup<'_>) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => macro_is_unconditional_terminator(&em.mac),
        Expr::Block(eb) => block_is_unconditional_terminator_shared(&eb.block, env),
        Expr::Unsafe(eu) => block_is_unconditional_terminator_shared(&eu.block, env),
        Expr::If(eif) => match expr_const_bool_in_lookup(&eif.cond, env) {
            Some(true) => block_is_unconditional_terminator_shared(&eif.then_branch, env),
            Some(false) => eif
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| expr_is_unconditional_terminator_shared(eb, env)),
            None => {
                block_is_unconditional_terminator_shared(&eif.then_branch, env)
                    && eif
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, eb)| expr_is_unconditional_terminator_shared(eb, env))
            }
        },
        Expr::Match(em) => {
            if expr_is_unconditional_terminator_shared(&em.expr, env) {
                return true;
            }
            let scrutinee_val = super::const_pat::expr_const_val_in_lookup(&em.expr, env);
            let mut any_reachable = false;
            for arm in &em.arms {
                if let Some(ref sv) = scrutinee_val
                    && super::const_pat::pat_matches_const_val(&arm.pat, sv) == Some(false)
                {
                    continue;
                }
                let active = env.active_scope();
                let arm_guard = active.scoped();
                if let Some(ref sv) = scrutinee_val {
                    bind_pat_const_val_shared(active, &arm.pat, sv);
                } else {
                    let mut bound_names = Vec::new();
                    collect_pat_idents(&arm.pat, &mut bound_names);
                    for name in bound_names {
                        active.bind_shared(name, None);
                    }
                }
                if let Some((_, guard)) = &arm.guard {
                    if expr_is_unconditional_terminator_shared(guard, env) {
                        any_reachable = true;
                        drop(arm_guard);
                        continue;
                    }
                    if expr_const_bool_in_lookup(guard, env) == Some(false) {
                        drop(arm_guard);
                        continue;
                    }
                }
                any_reachable = true;
                let arm_terminates = expr_is_unconditional_terminator_shared(&arm.body, env);
                drop(arm_guard);
                if !arm_terminates {
                    return false;
                }
                if let Some(ref sv) = scrutinee_val
                    && arm.guard.is_none()
                    && super::const_pat::pat_matches_const_val(&arm.pat, sv) == Some(true)
                {
                    break;
                }
            }
            any_reachable
        }
        _ => false,
    }
}
