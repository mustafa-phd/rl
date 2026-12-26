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
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    expr_const_bool_in, expr_is_statically_empty_range, expr_is_unconditional_terminator_in,
};
use super::const_pat::{bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, collect_assign_lhs_idents,
};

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
        let cp = self.const_bools.enter_scope();
        let mut inner_env = WalkEnv {
            taint: &mut inner_taint,
            aux: &mut inner_aux,
            const_bools: self.const_bools,
            loop_depth,
        };
        let res = f(&mut inner_env);
        self.const_bools.leave_scope(cp);
        res
    }
}

fn macro_is_unconditional_terminator(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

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
    let cp = env.const_bools.enter_scope();
    let mut hit = false;
    for stmt in &block.stmts {
        if walk_stmt(policy, env, stmt) {
            hit = true;
            break;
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
    env.const_bools.leave_scope(cp);
    hit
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

fn walk_expr_if<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    eif: &syn::ExprIf,
) -> bool {
    let cond_const = if policy.prune_dead_branches() {
        expr_const_bool_in(&eif.cond, env.const_bools)
    } else {
        None
    };
    let then_hit = env.with_child_scope(env.loop_depth, |cond_env| {
        policy.on_if_cond(&eif.cond, cond_env.taint, cond_env.loop_depth)
            || walk_expr(policy, cond_env, &eif.cond)
            || (cond_const != Some(false) && policy.walk_block(cond_env, &eif.then_branch))
    });
    if then_hit {
        return true;
    }
    if cond_const != Some(true)
        && let Some((_, else_branch)) = &eif.else_branch
    {
        return env.with_child_scope(env.loop_depth, |else_env| {
            walk_expr(policy, else_env, else_branch)
        });
    }
    false
}

fn walk_expr_match<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    em: &syn::ExprMatch,
) -> bool {
    if policy.on_match_scrutinee(&em.expr, env.taint, env.loop_depth)
        || walk_expr(policy, env, &em.expr)
    {
        return true;
    }
    let scrutinee_kind = policy.classify_taint_in(&em.expr, env.taint, env.const_bools);
    let aux_val =
        policy.tracks_aux_on_let_match() && policy.classify_aux(&em.expr, env.taint, env.aux);
    let prune = policy.prune_dead_branches();
    let scrutinee_val = prune
        .then(|| expr_const_val_in(&em.expr, env.const_bools))
        .flatten();
    for arm in &em.arms {
        if let Some(ref sv) = scrutinee_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        let arm_hit = env.with_child_scope(env.loop_depth, |arm_env| {
            bind_pat_taint(
                arm_env.taint,
                &arm.pat,
                scrutinee_kind,
                policy.source_fields(),
            );
            if policy.tracks_aux_on_let_match() {
                let mut bound_names = Vec::new();
                collect_pat_idents(&arm.pat, &mut bound_names);
                for name in bound_names {
                    arm_env.aux.bind(name, aux_val);
                }
            }
            if let Some(ref sv) = scrutinee_val {
                bind_pat_const_val_in(arm_env.const_bools, &arm.pat, sv);
            } else {
                let mut bound_names = Vec::new();
                collect_pat_idents(&arm.pat, &mut bound_names);
                for name in bound_names {
                    arm_env.const_bools.bind(name, None);
                }
            }
            if let Some((_, guard)) = &arm.guard {
                if policy.on_match_guard(guard, arm_env.taint, arm_env.loop_depth)
                    || walk_expr(policy, arm_env, guard)
                {
                    return true;
                }
                if prune && expr_const_bool_in(guard, arm_env.const_bools) == Some(false) {
                    return false;
                }
            }
            walk_expr(policy, arm_env, &arm.body)
        });
        if arm_hit {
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

fn walk_expr_assign<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    assign: &syn::ExprAssign,
) -> bool {
    if policy.on_assign_pre(assign, env.taint, env.loop_depth)
        || walk_expr(policy, env, &assign.left)
        || walk_expr(policy, env, &assign.right)
    {
        return true;
    }
    let rhs_kind = policy.classify_assign_rhs(assign, env.taint, env.loop_depth);
    let aux_val = policy.tracks_aux() && policy.classify_aux(&assign.right, env.taint, env.aux);
    apply_assign_lhs_taint(env.taint, &assign.left, rhs_kind);
    if policy.tracks_aux() {
        let mut lhs_names = Vec::new();
        collect_assign_lhs_idents(&assign.left, &mut lhs_names);
        for name in lhs_names {
            env.aux.assign(&name, aux_val);
        }
    }
    false
}

fn walk_expr_while<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    ew: &syn::ExprWhile,
) -> bool {
    let cond_is_false = policy.prune_dead_branches()
        && expr_const_bool_in(&ew.cond, env.const_bools) == Some(false);
    if policy.on_while_cond(&ew.cond, env.taint, env.loop_depth) {
        return true;
    }
    let next_depth = policy.next_depth_while(&ew.cond, env.taint, env.aux, env.loop_depth);
    env.with_child_scope(next_depth, |cond_env| {
        walk_expr(policy, cond_env, &ew.cond)
            || (!cond_is_false && policy.walk_block(cond_env, &ew.body))
    })
}

fn walk_expr_for_loop<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    ef: &syn::ExprForLoop,
) -> bool {
    if policy.on_for_iter(&ef.expr, env.taint, env.loop_depth) || walk_expr(policy, env, &ef.expr) {
        return true;
    }
    if policy.prune_dead_branches() && expr_is_statically_empty_range(&ef.expr) {
        return false;
    }
    let iter_kind = policy.classify_taint_in(&ef.expr, env.taint, env.const_bools);
    let next_depth = policy.next_depth_for(&ef.expr, env.taint, env.aux, env.loop_depth);
    env.with_child_scope(next_depth, |body_env| {
        bind_pat_taint(body_env.taint, &ef.pat, iter_kind, policy.source_fields());
        policy.walk_block(body_env, &ef.body)
    })
}

fn walk_scoped_block<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    block: &Block,
) -> bool {
    env.with_child_scope(env.loop_depth, |inner_env| {
        policy.walk_block(inner_env, block)
    })
}

pub(super) fn walk_expr<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    expr: &Expr,
) -> bool {
    match expr {
        Expr::Block(eb) => walk_scoped_block(policy, env, &eb.block),
        Expr::Unsafe(eu) => policy.on_unsafe_block(env, &eu.block),
        Expr::Async(ea) => {
            !policy.skip_unpolled_async() && walk_scoped_block(policy, env, &ea.block)
        }
        Expr::Await(ea) => {
            if policy.skip_unpolled_async()
                && let Expr::Async(async_expr) = unwrap_transparent_expr(&ea.base)
            {
                walk_scoped_block(policy, env, &async_expr.block)
            } else {
                walk_expr(policy, env, &ea.base)
            }
        }
        Expr::If(eif) => walk_expr_if(policy, env, eif),
        Expr::Let(el) => {
            if walk_expr(policy, env, &el.expr) {
                return true;
            }
            let kind = policy.classify_taint_in(&el.expr, env.taint, env.const_bools);
            let aux_val = policy.tracks_aux_on_let_match()
                && policy.classify_aux(&el.expr, env.taint, env.aux);
            bind_pat_taint(env.taint, &el.pat, kind, policy.source_fields());
            if policy.tracks_aux_on_let_match() {
                let mut bound_names = Vec::new();
                collect_pat_idents(&el.pat, &mut bound_names);
                for name in bound_names {
                    env.aux.bind(name, aux_val);
                }
            }
            false
        }
        Expr::Match(em) => walk_expr_match(policy, env, em),
        Expr::Loop(el) => {
            let next_depth = policy.next_depth_loop(&el.body, env.taint, env.aux, env.loop_depth);
            env.with_child_scope(next_depth, |loop_env| policy.walk_block(loop_env, &el.body))
        }
        Expr::While(ew) => walk_expr_while(policy, env, ew),
        Expr::ForLoop(ef) => walk_expr_for_loop(policy, env, ef),
        Expr::Closure(ec) => env.with_child_scope(env.loop_depth, |closure_env| {
            let fields = policy.closure_param_source_fields();
            for pat in &ec.inputs {
                bind_pat_taint(closure_env.taint, pat, None, fields);
            }
            policy.on_closure_body(closure_env, &ec.body)
        }),
        Expr::Assign(assign) => walk_expr_assign(policy, env, assign),
        Expr::Binary(bin) => {
            if policy.on_binary_pre(bin, env.taint, env.loop_depth)
                || walk_expr(policy, env, &bin.left)
            {
                return true;
            }
            let rhs_dead = policy.prune_dead_branches() && binary_rhs_is_dead(env.const_bools, bin);
            if !rhs_dead && walk_expr(policy, env, &bin.right) {
                return true;
            }
            policy.on_binary_post(bin, env.taint, env.loop_depth);
            false
        }
        Expr::Call(ec) => policy.on_call(env, ec),
        Expr::MethodCall(mc) => policy.on_method_call(env, mc),
        Expr::Try(et) => {
            policy.on_try_pre(et, env.taint, env.loop_depth) || walk_expr(policy, env, &et.expr)
        }
        Expr::Index(ei) => {
            policy.on_index_pre(ei, env.taint, env.loop_depth)
                || walk_expr(policy, env, &ei.expr)
                || walk_expr(policy, env, &ei.index)
        }
        Expr::Macro(em) => walk_macro_tokens_scoped(policy, env, &em.mac),
        _ => walk_expr_children_prunable(expr, false, |ev, _| match ev {
            AstEvent::Expr(n) => hit_action(walk_expr(policy, env, n)),
            AstEvent::Block(n) => hit_action(walk_scoped_block(policy, env, n)),
            AstEvent::Stmt(n) => hit_action(walk_stmt(policy, env, n)),
            AstEvent::Item(n) => hit_action(policy.on_item(env, n)),
            AstEvent::Macro(n) => hit_action(walk_macro_tokens_scoped(policy, env, n)),
            _ => WalkAction::Continue,
        }),
    }
}

const fn hit_action(hit: bool) -> WalkAction {
    if hit {
        WalkAction::Break
    } else {
        WalkAction::SkipChildren
    }
}
