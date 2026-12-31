//! محرّك اجتياز AST قابل لإعادة الاستخدام للمسارات القابلة للوصول فقط
//! (`walk_reachable_block` و`walk_reachable_expr`).
//!
//! يُشذّب ساكنًا:
//! - الفروع الميتة في `if` / `while` / `match` باستخدام `ConstBoolScope` و`const_pat`.
//! - الحلقات الفارغة (`for _ in 0..0`, `[]`, `iter::empty()`, `None`).
//! - العبارات الواقعة بعد مُنهيات تدفّق غير مشروطة (`return`, `break`, `continue`, `panic!`).
//! - المعامل الأيمن الميت في دوائر القصر المنطقية (`false && ...`, `true || ...`).
//! - الإغلاقات غير المستدعاة (مع السماح بالإغلاقات الفورية عبر `EAGER_CLOSURE_PRIMITIVES`
//!   وحلقات المكرّرات المستهلَكة عبر `iter_loop_closure_arg` و`CONSUMING_ITER_METHODS`).

use std::collections::HashSet;

use syn::{Block, Expr, ExprClosure, Item, Pat, Stmt};

use super::super::aliases::ident_eq;
use super::super::collect_pat_idents;
use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::const_eval::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    expr_const_bool_in, expr_is_statically_empty_range, expr_is_unconditional_terminator_in,
    macro_is_unconditional_terminator,
};
use super::const_pat::{bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::expr_taint::{expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::reachability_loops::{
    CONSUMING_ITER_METHODS, EAGER_CLOSURE_PRIMITIVES, EMPTY_PRUNABLE_ITER_METHODS,
    LAZY_ITER_ADAPTERS, LAZY_ITER_CONSTRUCTORS,
    expr_is_statically_dead_option_or_result_combinator as is_dead_combinator,
    expr_is_statically_live_option_or_result, iter_loop_closure_arg,
};

const FN_TRAIT_CALL_METHODS: &[&str] = &["call_once", "call_mut", "call"];

/// الحدث المُرسَل إلى دالة النداء أثناء اجتياز العقد القابلة للوصول.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "extra-traits", derive(Debug))]
pub enum ReachableEvent<'ast> {
    Expr(&'ast Expr),
    Stmt(&'ast Stmt),
    Macro(&'ast syn::Macro),
}

struct ClosureParent<'a> {
    parent: Option<&'a ClosureParent<'a>>,
    bindings: &'a [(String, Option<&'a ExprClosure>)],
}

impl<'a> ClosureParent<'a> {
    fn is_empty(&self) -> bool {
        self.bindings.is_empty() && self.parent.is_none_or(Self::is_empty)
    }

    fn lookup(&self, ident: &proc_macro2::Ident) -> Option<Option<&'a ExprClosure>> {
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

struct ClosureFrame<'p, 'ast> {
    parent: Option<&'p ClosureParent<'p>>,
    bindings: Vec<(String, Option<&'ast ExprClosure>)>,
    scope_mark: usize,
}

impl<'p, 'ast> ClosureFrame<'p, 'ast> {
    fn new(parent: Option<&'p ClosureParent<'p>>) -> Self {
        Self {
            parent,
            bindings: Vec::new(),
            scope_mark: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.bindings.is_empty() && self.parent.is_none_or(ClosureParent::is_empty)
    }

    fn lookup_closure(&self, ident: &proc_macro2::Ident) -> Option<&'ast ExprClosure>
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

    fn resolve_bound_closure(&self, mut expr: &'ast Expr) -> Option<&'ast ExprClosure>
    where
        'p: 'ast,
    {
        loop {
            match unwrap_expr_and_single_tail_block(expr) {
                Expr::Closure(closure) => return Some(closure),
                Expr::Reference(er) => expr = &er.expr,
                Expr::Path(ep) if ep.qself.is_none() => {
                    return ep.path.get_ident().and_then(|id| self.lookup_closure(id));
                }
                _ => return None,
            }
        }
    }

    fn shadow_pat_closures(&mut self, pat: &Pat) {
        if self.is_empty() {
            return;
        }
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            self.bindings.push((name, None));
        }
    }

    fn bind_pat_closures(&mut self, pat: &Pat, init: Option<&'ast Expr>)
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

    fn assign_closure(&mut self, lhs: &Expr, rhs: &'ast Expr)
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
        {
            if idx >= self.scope_mark || bound.is_some() {
                self.bindings[idx].1 = bound;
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

struct WalkShared {
    const_bools: ConstBoolScope,
    visited_closures: HashSet<usize>,
}

struct ReachableWalker<'a, 'p, 'ast> {
    shared: &'a mut WalkShared,
    closures: &'a mut ClosureFrame<'p, 'ast>,
    f: &'a mut dyn FnMut(ReachableEvent<'_>, usize) -> WalkAction,
}

/// يجتاز الكتلة `block` عبر المسارات القابلة للوصول فقط، ويمرّر `(event, unsafe_depth)`
/// إلى دالة النداء. يرجع `true` إذا أرجعت الدالة [`WalkAction::Break`].
pub fn walk_reachable_block<F>(block: &Block, initial_unsafe_depth: usize, mut f: F) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    let mut shared = WalkShared {
        const_bools: ConstBoolScope::for_block(block),
        visited_closures: HashSet::new(),
    };
    let mut closures = ClosureFrame::new(None);
    ReachableWalker::new(&mut shared, &mut closures, &mut f).block(
        block,
        initial_unsafe_depth,
        false,
    )
}

/// يجتاز التعبير `expr` عبر المسارات القابلة للوصول فقط.
pub fn walk_reachable_expr<F>(expr: &Expr, initial_unsafe_depth: usize, mut f: F) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    let mut shared = WalkShared {
        const_bools: ConstBoolScope::for_expr(expr),
        visited_closures: HashSet::new(),
    };
    let mut closures = ClosureFrame::new(None);
    ReachableWalker::new(&mut shared, &mut closures, &mut f).expr(expr, initial_unsafe_depth, false)
}

impl<'a, 'p, 'ast> ReachableWalker<'a, 'p, 'ast>
where
    'p: 'ast,
{
    fn new(
        shared: &'a mut WalkShared,
        closures: &'a mut ClosureFrame<'p, 'ast>,
        f: &'a mut dyn FnMut(ReachableEvent<'_>, usize) -> WalkAction,
    ) -> Self {
        Self {
            shared,
            closures,
            f,
        }
    }
    fn in_both_scopes<R>(&mut self, body: impl FnOnce(&mut Self) -> R) -> R {
        let prev_mark = self.closures.scope_mark;
        let len = self.closures.bindings.len();
        self.closures.scope_mark = len;
        let res = ConstBoolScope::in_scope_with(self, |w| &mut w.shared.const_bools, body);
        self.closures.bindings.truncate(len);
        self.closures.scope_mark = prev_mark;
        res
    }

    fn closure_body(
        &mut self,
        closure: &'ast ExprClosure,
        unsafe_depth: usize,
        iter_consumed: bool,
    ) -> bool {
        let closure_addr = std::ptr::from_ref(closure) as usize;
        if !self.shared.visited_closures.insert(closure_addr) {
            return false;
        }
        self.in_both_scopes(|w| {
            for pat in &closure.inputs {
                w.closures.shadow_pat_closures(pat);
                let mut names = Vec::new();
                collect_pat_idents(pat, &mut names);
                for name in names {
                    w.shared.const_bools.bind(name, None);
                }
            }
            w.expr(&closure.body, unsafe_depth, iter_consumed)
        })
    }

    fn block(&mut self, block: &'ast Block, unsafe_depth: usize, iter_consumed: bool) -> bool {
        self.in_both_scopes(|w| {
            let last_idx = block.stmts.len().saturating_sub(1);
            for (idx, stmt) in block.stmts.iter().enumerate() {
                match (w.f)(ReachableEvent::Stmt(stmt), unsafe_depth) {
                    WalkAction::Break => return true,
                    WalkAction::SkipChildren => continue,
                    WalkAction::Continue => {}
                }
                match stmt {
                    Stmt::Local(local) => {
                        if let Some(init) = &local.init {
                            if w.expr(&init.expr, unsafe_depth, false) {
                                return true;
                            }
                            if let Some((_, diverge)) = &init.diverge
                                && w.expr(diverge, unsafe_depth, false)
                            {
                                return true;
                            }
                        }
                        let init_expr = local.init.as_ref().map(|i| i.expr.as_ref());
                        bind_local_const_bool(&mut w.shared.const_bools, &local.pat, init_expr);
                        w.closures.bind_pat_closures(&local.pat, init_expr);
                    }
                    Stmt::Expr(expr, semi) => {
                        let tail_consumed = iter_consumed && idx == last_idx && semi.is_none();
                        if w.expr(expr, unsafe_depth, tail_consumed) {
                            return true;
                        }
                        if expr_is_unconditional_terminator_in(expr, &mut w.shared.const_bools) {
                            break;
                        }
                    }
                    Stmt::Macro(sm) => {
                        if matches!(
                            (w.f)(ReachableEvent::Macro(&sm.mac), unsafe_depth),
                            WalkAction::Break
                        ) {
                            return true;
                        }
                        if macro_is_unconditional_terminator(&sm.mac) {
                            break;
                        }
                    }
                    Stmt::Item(Item::Const(ic)) => {
                        bind_const_item_bool(&mut w.shared.const_bools, ic);
                    }
                    Stmt::Item(_) => {}
                }
            }
            false
        })
    }

    fn closure_arg(
        &mut self,
        arg: &'ast Expr,
        closure: &'ast ExprClosure,
        unsafe_depth: usize,
    ) -> bool {
        let inline = matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_));
        (!inline && self.expr(arg, unsafe_depth, false))
            || self.closure_body(closure, unsafe_depth, false)
    }

    fn call(&mut self, ec: &'ast syn::ExprCall, unsafe_depth: usize, iter_consumed: bool) -> bool {
        if let Some(closure) = self.closures.resolve_bound_closure(&ec.func) {
            let inline = matches!(
                unwrap_expr_and_single_tail_block(&ec.func),
                Expr::Closure(_)
            );
            if (!inline && self.expr(&ec.func, unsafe_depth, false))
                || ec
                    .args
                    .iter()
                    .any(|arg| self.expr(arg, unsafe_depth, false))
            {
                return true;
            }
            return self.closure_body(closure, unsafe_depth, iter_consumed);
        }
        if self.expr(&ec.func, unsafe_depth, false) {
            return true;
        }
        let invokes_closure = expr_call_last_ident_in(ec, EAGER_CLOSURE_PRIMITIVES)
            || (iter_consumed && expr_call_last_ident_in(ec, LAZY_ITER_CONSTRUCTORS));
        ec.args.iter().any(|arg| {
            if invokes_closure && let Some(closure) = self.closures.resolve_bound_closure(arg) {
                self.closure_arg(arg, closure, unsafe_depth)
            } else {
                self.expr(arg, unsafe_depth, false)
            }
        })
    }

    fn method_call(
        &mut self,
        mc: &'ast syn::ExprMethodCall,
        unsafe_depth: usize,
        iter_consumed: bool,
    ) -> bool {
        if FN_TRAIT_CALL_METHODS.iter().any(|&m| mc.method == m)
            && let Some(closure) = self.closures.resolve_bound_closure(&mc.receiver)
        {
            if self.expr(&mc.receiver, unsafe_depth, false)
                || mc
                    .args
                    .iter()
                    .any(|arg| self.expr(arg, unsafe_depth, false))
            {
                return true;
            }
            return self.closure_body(closure, unsafe_depth, iter_consumed);
        }

        let is_consuming = CONSUMING_ITER_METHODS.iter().any(|&m| mc.method == m);
        let receiver_empty = expr_is_statically_empty_range(&mc.receiver);
        let receiver_consumed = (iter_consumed || is_consuming) && !receiver_empty;

        if let Some((init_arg, closure)) = iter_loop_closure_arg(mc) {
            if self.expr(&mc.receiver, unsafe_depth, receiver_consumed) {
                return true;
            }
            if init_arg.is_some_and(|init| self.expr(init, unsafe_depth, false)) {
                return true;
            }
            return !receiver_empty && self.closure_body(closure, unsafe_depth, false);
        }

        if self.expr(&mc.receiver, unsafe_depth, receiver_consumed) {
            return true;
        }

        let method_name = mc.method.to_string();
        let is_eager = EAGER_CLOSURE_PRIMITIVES.iter().any(|&m| mc.method == m);
        let is_lazy_adapter = LAZY_ITER_ADAPTERS.iter().any(|&m| mc.method == m);
        let is_invoking = is_eager
            || (is_lazy_adapter
                && (iter_consumed
                    || expr_is_statically_live_option_or_result(&mc.receiver, &method_name)));
        let empty_iter =
            EMPTY_PRUNABLE_ITER_METHODS.iter().any(|&m| mc.method == m) && receiver_empty;
        let allow_closures = is_invoking && !empty_iter;

        mc.args.iter().enumerate().any(|(arg_idx, arg)| {
            let dead = is_dead_combinator(&mc.receiver, &method_name, arg_idx);
            if allow_closures
                && !dead
                && let Some(closure) = self.closures.resolve_bound_closure(arg)
            {
                self.closure_arg(arg, closure, unsafe_depth)
            } else {
                self.expr(arg, unsafe_depth, false)
            }
        })
    }

    fn match_expr(
        &mut self,
        em: &'ast syn::ExprMatch,
        unsafe_depth: usize,
        iter_consumed: bool,
    ) -> bool {
        if self.expr(&em.expr, unsafe_depth, false) {
            return true;
        }
        let scrutinee_val = expr_const_val_in(&em.expr, &self.shared.const_bools);
        for arm in &em.arms {
            if let Some(ref sv) = scrutinee_val
                && pat_matches_const_val(&arm.pat, sv) == Some(false)
            {
                continue;
            }
            let hit = self.in_both_scopes(|w| {
                w.closures.shadow_pat_closures(&arm.pat);
                if let Some(ref sv) = scrutinee_val {
                    bind_pat_const_val_in(&mut w.shared.const_bools, &arm.pat, sv);
                } else {
                    let mut names = Vec::new();
                    collect_pat_idents(&arm.pat, &mut names);
                    for name in names {
                        w.shared.const_bools.bind(name, None);
                    }
                }
                if let Some((_, guard)) = &arm.guard {
                    if w.expr(guard, unsafe_depth, false) {
                        return Some(true);
                    }
                    if expr_const_bool_in(guard, &w.shared.const_bools) == Some(false) {
                        return None;
                    }
                }
                Some(w.expr(&arm.body, unsafe_depth, iter_consumed))
            });
            let Some(hit) = hit else {
                continue;
            };
            if hit {
                return true;
            }
            if let Some(ref sv) = scrutinee_val
                && arm.guard.is_none()
                && pat_matches_const_val(&arm.pat, sv) == Some(true)
            {
                break;
            }
        }
        false
    }

    fn expr(&mut self, expr: &'ast Expr, unsafe_depth: usize, iter_consumed: bool) -> bool {
        match (self.f)(ReachableEvent::Expr(expr), unsafe_depth) {
            WalkAction::Break => return true,
            WalkAction::SkipChildren => return false,
            WalkAction::Continue => {}
        }
        match expr {
            Expr::If(eif) => {
                if self.expr(&eif.cond, unsafe_depth, false) {
                    return true;
                }
                match expr_const_bool_in(&eif.cond, &self.shared.const_bools) {
                    Some(true) => self.block(&eif.then_branch, unsafe_depth, iter_consumed),
                    Some(false) => eif
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, eb)| self.expr(eb, unsafe_depth, iter_consumed)),
                    None => {
                        self.block(&eif.then_branch, unsafe_depth, iter_consumed)
                            || eif
                                .else_branch
                                .as_ref()
                                .is_some_and(|(_, eb)| self.expr(eb, unsafe_depth, iter_consumed))
                    }
                }
            }
            Expr::While(ew) => {
                if self.expr(&ew.cond, unsafe_depth, false) {
                    return true;
                }
                expr_const_bool_in(&ew.cond, &self.shared.const_bools) != Some(false)
                    && self.block(&ew.body, unsafe_depth, false)
            }
            Expr::ForLoop(ef) => {
                if self.expr(&ef.expr, unsafe_depth, true) {
                    return true;
                }
                if expr_is_statically_empty_range(&ef.expr) {
                    return false;
                }
                self.in_both_scopes(|w| {
                    w.closures.shadow_pat_closures(&ef.pat);
                    w.block(&ef.body, unsafe_depth, false)
                })
            }
            Expr::Match(em) => self.match_expr(em, unsafe_depth, iter_consumed),
            Expr::Binary(eb) => {
                if self.expr(&eb.left, unsafe_depth, false) {
                    return true;
                }
                !binary_rhs_is_dead(&self.shared.const_bools, eb)
                    && self.expr(&eb.right, unsafe_depth, false)
            }
            Expr::Assign(ea) => {
                if self.expr(&ea.left, unsafe_depth, false)
                    || self.expr(&ea.right, unsafe_depth, false)
                {
                    return true;
                }
                self.closures.assign_closure(&ea.left, &ea.right);
                false
            }
            Expr::Block(eb) => self.block(&eb.block, unsafe_depth, iter_consumed),
            Expr::Unsafe(eu) => self.block(&eu.block, unsafe_depth + 1, iter_consumed),
            Expr::Closure(_) => false,
            Expr::Call(ec) => self.call(ec, unsafe_depth, iter_consumed),
            Expr::MethodCall(mc) => self.method_call(mc, unsafe_depth, iter_consumed),
            Expr::Macro(em) => matches!(
                (self.f)(ReachableEvent::Macro(&em.mac), unsafe_depth),
                WalkAction::Break
            ),
            _ => {
                let parent = ClosureParent {
                    parent: self.closures.parent,
                    bindings: &self.closures.bindings,
                };
                walk_expr_children_prunable(expr, true, |ev, _| match ev {
                    AstEvent::Expr(child) => {
                        let mut child_closures = ClosureFrame::new(Some(&parent));
                        let mut w = ReachableWalker::new(self.shared, &mut child_closures, self.f);
                        if w.expr(child, unsafe_depth, false) {
                            WalkAction::Break
                        } else {
                            WalkAction::SkipChildren
                        }
                    }
                    AstEvent::Block(b) => {
                        let mut child_closures = ClosureFrame::new(Some(&parent));
                        let mut w = ReachableWalker::new(self.shared, &mut child_closures, self.f);
                        if w.block(b, unsafe_depth, false) {
                            WalkAction::Break
                        } else {
                            WalkAction::SkipChildren
                        }
                    }
                    AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
                    _ => WalkAction::Continue,
                })
            }
        }
    }
}
