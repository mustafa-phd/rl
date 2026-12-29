//! محرّك اجتياز التعبيرات والعبارات بوعي النطاقات الموحّد (`ScopedExprPolicy` / `ScopedExprWalker`).
//! يوحّد الهبوط البنيوي وإدارة نطاقات `TaintScope` و`ScopeStack` و`ConstBoolScope`
//! بين محلّل المقارنات قصيرة الدائرة ومحلّل تدفّق الأسرار ومحلّل الكتابات غير المتطايرة.

use std::ops::ControlFlow;

use syn::{
    Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprIndex, ExprMethodCall, ExprTry, Item,
    LocalInit, Stmt,
};

use super::super::collect_pat_idents;
use super::super::macro_index::MacroIndex;
use super::super::macros::{
    MacroTokenItem, MacroWalkOptions, walk_macro_tokens, walk_macro_tokens_owned,
};
use super::super::unwrap_transparent_expr;
use super::super::walker::{AstEvent, ScopeStack, WalkAction, walk_expr_children_prunable};
use super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool,
    expr_is_unconditional_terminator_in,
};
use super::expr_taint::{TaintKind, TaintScope, bind_pat_taint};

/// بيئة النطاق المشتركة أثناء الاجتياز (نطاق التلوّث، نطاق مساعد اختياري،
/// نطاق الثوابت المنطقية الحي، وعمق الحلقات).
pub(super) struct WalkEnv<'a> {
    pub(super) taint: &'a mut TaintScope,
    pub(super) aux: &'a mut ScopeStack<bool>,
    pub(super) const_bools: &'a mut ConstBoolScope,
    pub(super) loop_depth: usize,
}

impl WalkEnv<'_> {
    pub(super) fn with_child_scope<R>(
        &mut self,
        loop_depth: usize,
        f: impl FnOnce(&mut WalkEnv<'_>) -> R,
    ) -> R {
        let mut inner_taint = self.taint.push_scope();
        let mut inner_aux = self.aux.push_scope();
        self.const_bools.in_scope(|const_bools| {
            let mut inner_env = WalkEnv {
                taint: &mut inner_taint,
                aux: &mut inner_aux,
                const_bools,
                loop_depth,
            };
            f(&mut inner_env)
        })
    }
}

use super::const_eval::macro_is_unconditional_terminator;

/// سياسة قابلة للتخصيص تحدّد سلوك محلّل التلوّث فوق محرّك الاجتياز الموحّد [`ScopedExprWalker`].
pub(super) trait ScopedExprPolicy: Sized {
    fn source_fields(&self) -> &[&str] {
        &[]
    }

    fn closure_param_source_fields(&self) -> &[&str] {
        &[]
    }

    fn tracks_aux(&self) -> bool {
        false
    }

    fn macro_index(&self) -> Option<&MacroIndex> {
        None
    }

    fn tracks_aux_on_let_match(&self) -> bool {
        false
    }

    fn prune_dead_branches(&self) -> bool {
        false
    }

    fn skip_unpolled_async(&self) -> bool {
        false
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind>;

    fn classify_taint_in(
        &self,
        expr: &Expr,
        taint: &TaintScope,
        _const_bools: &ConstBoolScope,
    ) -> Option<TaintKind> {
        self.classify_taint(expr, taint)
    }

    fn classify_aux(&self, _expr: &Expr, _taint: &TaintScope, _aux: &ScopeStack<bool>) -> bool {
        false
    }

    fn classify_assign_rhs(
        &self,
        assign: &ExprAssign,
        taint: &TaintScope,
        _loop_depth: usize,
    ) -> Option<TaintKind> {
        self.classify_taint(&assign.right, taint)
    }

    fn walk_block(&mut self, env: &mut WalkEnv<'_>, block: &Block) -> bool {
        walk_block_default(self, env, block)
    }

    fn on_unsafe_block(&mut self, env: &mut WalkEnv<'_>, block: &Block) -> bool {
        env.with_child_scope(env.loop_depth, |inner| self.walk_block(inner, block))
    }

    fn on_closure_body(&mut self, env: &mut WalkEnv<'_>, body: &Expr) -> bool {
        walk_expr(self, env, body)
    }

    fn on_local_diverge(&self, _init: &LocalInit, _taint: &TaintScope) -> bool {
        false
    }

    fn on_item(&mut self, _env: &mut WalkEnv<'_>, _item: &Item) -> bool {
        false
    }

    fn on_if_cond(&self, _cond: &Expr, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_match_scrutinee(&self, _expr: &Expr, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_match_guard(&self, _guard: &Expr, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_while_cond(&self, _cond: &Expr, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_for_iter(&self, _iter: &Expr, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn next_depth_loop(
        &self,
        _body: &Block,
        _taint: &TaintScope,
        _aux: &ScopeStack<bool>,
        loop_depth: usize,
    ) -> usize {
        loop_depth + 1
    }

    fn next_depth_while(
        &self,
        _cond: &Expr,
        _taint: &TaintScope,
        _aux: &ScopeStack<bool>,
        loop_depth: usize,
    ) -> usize {
        loop_depth + 1
    }

    fn next_depth_for(
        &self,
        _iter: &Expr,
        _taint: &TaintScope,
        _aux: &ScopeStack<bool>,
        loop_depth: usize,
    ) -> usize {
        loop_depth + 1
    }

    fn on_assign_pre(&self, _assign: &ExprAssign, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_binary_pre(&self, _bin: &ExprBinary, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_binary_post(&self, _bin: &ExprBinary, _taint: &mut TaintScope, _loop_depth: usize) {}

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        walk_expr(self, env, &ec.func) || ec.args.iter().any(|arg| walk_expr(self, env, arg))
    }

    fn on_method_call(&mut self, env: &mut WalkEnv<'_>, mc: &ExprMethodCall) -> bool {
        walk_expr(self, env, &mc.receiver) || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }

    fn on_try_pre(&self, _et: &ExprTry, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_index_pre(&self, _ei: &ExprIndex, _taint: &TaintScope, _loop_depth: usize) -> bool {
        false
    }

    fn on_local_post(&mut self, _env: &mut WalkEnv<'_>, _local: &syn::Local) {}
}

pub(super) fn walk_block_default<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    block: &Block,
) -> bool {
    ConstBoolScope::in_scope_with(
        env,
        |e| e.const_bools,
        |env| {
            for stmt in &block.stmts {
                if walk_stmt(policy, env, stmt) {
                    return true;
                }
                if policy.prune_dead_branches() {
                    let term = match stmt {
                        Stmt::Expr(e, _) => expr_is_unconditional_terminator_in(e, env.const_bools),
                        Stmt::Macro(sm) => macro_is_unconditional_terminator(&sm.mac),
                        _ => false,
                    };
                    if term {
                        break;
                    }
                }
            }
            false
        },
    )
}

pub(super) fn walk_macro_tokens_scoped<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    mac: &syn::Macro,
) -> bool {
    let expanded = policy
        .macro_index()
        .filter(|m| !m.is_empty())
        .map(|idx| idx.expand_invocation_streams(mac))
        .unwrap_or_default();
    env.with_child_scope(env.loop_depth, |inner_env| {
        let mut handle = |item: MacroTokenItem<'_>| match item {
            MacroTokenItem::Expr(e) if walk_expr(policy, inner_env, e) => ControlFlow::Break(()),
            MacroTokenItem::Stmt(s) if walk_stmt(policy, inner_env, &s) => ControlFlow::Break(()),
            MacroTokenItem::Block(b) if policy.walk_block(inner_env, &b) => ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        };
        if walk_macro_tokens(mac, MacroWalkOptions::EXPRS_AND_STMTS, &mut handle).is_break() {
            return true;
        }
        expanded.into_iter().any(|s| {
            walk_macro_tokens_owned(s, MacroWalkOptions::EXPRS_AND_STMTS, 1, &mut handle).is_break()
        })
    })
}

pub(super) fn walk_stmt<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    stmt: &Stmt,
) -> bool {
    match stmt {
        Stmt::Local(local) => {
            if let Some(init) = &local.init {
                if walk_expr(policy, env, &init.expr) {
                    return true;
                }
                if let Some((_, diverge)) = &init.diverge {
                    if policy.on_local_diverge(init, env.taint) {
                        return true;
                    }
                    if env.with_child_scope(env.loop_depth, |diverge_env| {
                        walk_expr(policy, diverge_env, diverge)
                    }) {
                        return true;
                    }
                }
            }
            let kind = local
                .init
                .as_ref()
                .and_then(|init| policy.classify_taint_in(&init.expr, env.taint, env.const_bools));
            let aux_val = policy.tracks_aux()
                && local
                    .init
                    .as_ref()
                    .is_some_and(|init| policy.classify_aux(&init.expr, env.taint, env.aux));
            bind_pat_taint(env.taint, &local.pat, kind, policy.source_fields());
            policy.on_local_post(env, local);
            if policy.tracks_aux() {
                let mut bound_names = Vec::new();
                collect_pat_idents(&local.pat, &mut bound_names);
                for name in bound_names {
                    env.aux.bind(name, aux_val);
                }
            }
            bind_local_const_bool(
                env.const_bools,
                &local.pat,
                local.init.as_ref().map(|i| i.expr.as_ref()),
            );
            false
        }
        Stmt::Expr(expr, _) => walk_expr(policy, env, expr),
        Stmt::Macro(m) => walk_macro_tokens_scoped(policy, env, &m.mac),
        Stmt::Item(item) => {
            if let Item::Const(ic) = item {
                bind_const_item_bool(env.const_bools, ic);
            }
            policy.on_item(env, item)
        }
    }
}

mod control_flow;
mod expr;
use control_flow::{
    walk_expr_assign, walk_expr_for_loop, walk_expr_if, walk_expr_match, walk_expr_while,
};
pub(super) use expr::walk_expr;
