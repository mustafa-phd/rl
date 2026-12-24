//! محرّك اجتياز التعبيرات والعبارات بوعي النطاقات الموحّد (`ScopedExprPolicy` / `ScopedExprWalker`).
//! يوحّد الهبوط البنيوي وإدارة نطاقات `TaintScope` و`ScopeStack` و`ScopedExprDescender`
//! بين محلّل المقارنات قصيرة الدائرة ومحلّل تدفّق الأسرار ومحلّل الكتابات غير المتطايرة.

use std::ops::ControlFlow;

use proc_macro2::TokenStream;
use syn::visit::{self, Visit};
use syn::{
    Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprIndex, ExprMethodCall, ExprTry, Item,
    LocalInit, Macro, Stmt,
};

use super::super::collect_pat_idents;
use super::super::macros::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use super::super::walker::ScopeStack;
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, collect_assign_lhs_idents,
};

/// بيئة النطاق المشتركة أثناء الاجتياز (نطاق التلوّث، نطاق مساعد اختياري، وعمق الحلقات).
pub(super) struct WalkEnv<'a> {
    pub(super) taint: &'a mut TaintScope,
    pub(super) aux: &'a mut ScopeStack<bool>,
    pub(super) loop_depth: usize,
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

    fn tracks_aux_on_let_match(&self) -> bool {
        false
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind>;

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
        let mut inner_taint = env.taint.push_scope();
        let mut inner_aux = env.aux.push_scope();
        let mut inner_env = WalkEnv {
            taint: &mut inner_taint,
            aux: &mut inner_aux,
            loop_depth: env.loop_depth,
        };
        self.walk_block(&mut inner_env, block)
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
}

pub(super) fn walk_block_default<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    block: &Block,
) -> bool {
    for stmt in &block.stmts {
        if walk_stmt(policy, env, stmt) {
            return true;
        }
    }
    false
}

pub(super) fn walk_macro_tokens_scoped<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    tokens: &TokenStream,
) -> bool {
    let mut macro_taint = env.taint.push_scope();
    let mut macro_aux = env.aux.push_scope();
    let mut inner_env = WalkEnv {
        taint: &mut macro_taint,
        aux: &mut macro_aux,
        loop_depth: env.loop_depth,
    };
    walk_macro_tokens(tokens, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
        let matched = match item {
            MacroTokenItem::Expr(expr) => walk_expr(policy, &mut inner_env, expr),
            MacroTokenItem::Stmt(stmt) => walk_stmt(policy, &mut inner_env, stmt),
            MacroTokenItem::Block(_) | MacroTokenItem::File(_) | MacroTokenItem::TokenTrees(_) => {
                false
            }
        };
        if matched {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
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
                    let mut diverge_taint = env.taint.push_scope();
                    let mut diverge_aux = env.aux.push_scope();
                    let mut diverge_env = WalkEnv {
                        taint: &mut diverge_taint,
                        aux: &mut diverge_aux,
                        loop_depth: env.loop_depth,
                    };
                    if walk_expr(policy, &mut diverge_env, diverge) {
                        return true;
                    }
                }
            }
            let kind = local
                .init
                .as_ref()
                .and_then(|init| policy.classify_taint(&init.expr, env.taint));
            let aux_val = policy.tracks_aux()
                && local
                    .init
                    .as_ref()
                    .is_some_and(|init| policy.classify_aux(&init.expr, env.taint, env.aux));
            bind_pat_taint(env.taint, &local.pat, kind, policy.source_fields());
            if policy.tracks_aux() {
                let mut bound_names = Vec::new();
                collect_pat_idents(&local.pat, &mut bound_names);
                for name in bound_names {
                    env.aux.bind(name, aux_val);
                }
            }
            false
        }
        Stmt::Expr(expr, _) => walk_expr(policy, env, expr),
        Stmt::Macro(m) => walk_macro_tokens_scoped(policy, env, &m.mac.tokens),
        Stmt::Item(item) => policy.on_item(env, item),
    }
}

pub(super) fn walk_expr<P: ScopedExprPolicy>(
    policy: &mut P,
    env: &mut WalkEnv<'_>,
    expr: &Expr,
) -> bool {
    match expr {
        Expr::Block(eb) => {
            let mut inner_taint = env.taint.push_scope();
            let mut inner_aux = env.aux.push_scope();
            let mut inner_env = WalkEnv {
                taint: &mut inner_taint,
                aux: &mut inner_aux,
                loop_depth: env.loop_depth,
            };
            policy.walk_block(&mut inner_env, &eb.block)
        }
        Expr::Unsafe(eu) => policy.on_unsafe_block(env, &eu.block),
        Expr::If(eif) => {
            {
                let mut cond_taint = env.taint.push_scope();
                let mut cond_aux = env.aux.push_scope();
                let mut cond_env = WalkEnv {
                    taint: &mut cond_taint,
                    aux: &mut cond_aux,
                    loop_depth: env.loop_depth,
                };
                if policy.on_if_cond(&eif.cond, cond_env.taint, cond_env.loop_depth) {
                    return true;
                }
                if walk_expr(policy, &mut cond_env, &eif.cond) {
                    return true;
                }
                if policy.walk_block(&mut cond_env, &eif.then_branch) {
                    return true;
                }
            }
            if let Some((_, else_branch)) = &eif.else_branch {
                let mut else_taint = env.taint.push_scope();
                let mut else_aux = env.aux.push_scope();
                let mut else_env = WalkEnv {
                    taint: &mut else_taint,
                    aux: &mut else_aux,
                    loop_depth: env.loop_depth,
                };
                if walk_expr(policy, &mut else_env, else_branch) {
                    return true;
                }
            }
            false
        }
        Expr::Let(el) => {
            if walk_expr(policy, env, &el.expr) {
                return true;
            }
            let kind = policy.classify_taint(&el.expr, env.taint);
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
        Expr::Match(em) => {
            if policy.on_match_scrutinee(&em.expr, env.taint, env.loop_depth) {
                return true;
            }
            if walk_expr(policy, env, &em.expr) {
                return true;
            }
            let scrutinee_kind = policy.classify_taint(&em.expr, env.taint);
            let aux_val = policy.tracks_aux_on_let_match()
                && policy.classify_aux(&em.expr, env.taint, env.aux);
            for arm in &em.arms {
                let mut arm_taint = env.taint.push_scope();
                let mut arm_aux = env.aux.push_scope();
                bind_pat_taint(
                    &mut arm_taint,
                    &arm.pat,
                    scrutinee_kind,
                    policy.source_fields(),
                );
                if policy.tracks_aux_on_let_match() {
                    let mut bound_names = Vec::new();
                    collect_pat_idents(&arm.pat, &mut bound_names);
                    for name in bound_names {
                        arm_aux.bind(name, aux_val);
                    }
                }
                let mut arm_env = WalkEnv {
                    taint: &mut arm_taint,
                    aux: &mut arm_aux,
                    loop_depth: env.loop_depth,
                };
                if let Some((_, guard)) = &arm.guard {
                    if policy.on_match_guard(guard, arm_env.taint, arm_env.loop_depth) {
                        return true;
                    }
                    if walk_expr(policy, &mut arm_env, guard) {
                        return true;
                    }
                }
                if walk_expr(policy, &mut arm_env, &arm.body) {
                    return true;
                }
            }
            false
        }
        Expr::Loop(el) => {
            let mut loop_taint = env.taint.push_scope();
            let mut loop_aux = env.aux.push_scope();
            let next_depth =
                policy.next_depth_loop(&el.body, &loop_taint, &loop_aux, env.loop_depth);
            let mut loop_env = WalkEnv {
                taint: &mut loop_taint,
                aux: &mut loop_aux,
                loop_depth: next_depth,
            };
            policy.walk_block(&mut loop_env, &el.body)
        }
        Expr::While(ew) => {
            let mut cond_taint = env.taint.push_scope();
            let mut cond_aux = env.aux.push_scope();
            if policy.on_while_cond(&ew.cond, &cond_taint, env.loop_depth) {
                return true;
            }
            let next_depth =
                policy.next_depth_while(&ew.cond, &cond_taint, &cond_aux, env.loop_depth);
            let mut cond_env = WalkEnv {
                taint: &mut cond_taint,
                aux: &mut cond_aux,
                loop_depth: next_depth,
            };
            if walk_expr(policy, &mut cond_env, &ew.cond) {
                return true;
            }
            policy.walk_block(&mut cond_env, &ew.body)
        }
        Expr::ForLoop(ef) => {
            if policy.on_for_iter(&ef.expr, env.taint, env.loop_depth) {
                return true;
            }
            if walk_expr(policy, env, &ef.expr) {
                return true;
            }
            let iter_kind = policy.classify_taint(&ef.expr, env.taint);
            let next_depth = policy.next_depth_for(&ef.expr, env.taint, env.aux, env.loop_depth);
            let mut body_taint = env.taint.push_scope();
            let mut body_aux = env.aux.push_scope();
            bind_pat_taint(&mut body_taint, &ef.pat, iter_kind, policy.source_fields());
            let mut body_env = WalkEnv {
                taint: &mut body_taint,
                aux: &mut body_aux,
                loop_depth: next_depth,
            };
            policy.walk_block(&mut body_env, &ef.body)
        }
        Expr::Closure(ec) => {
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            let fields = policy.closure_param_source_fields();
            for pat in &ec.inputs {
                bind_pat_taint(&mut closure_taint, pat, None, fields);
            }
            let mut closure_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: env.loop_depth,
            };
            policy.on_closure_body(&mut closure_env, &ec.body)
        }
        Expr::Assign(assign) => {
            if policy.on_assign_pre(assign, env.taint, env.loop_depth) {
                return true;
            }
            if walk_expr(policy, env, &assign.left) || walk_expr(policy, env, &assign.right) {
                return true;
            }
            let rhs_kind = policy.classify_assign_rhs(assign, env.taint, env.loop_depth);
            let aux_val =
                policy.tracks_aux() && policy.classify_aux(&assign.right, env.taint, env.aux);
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
        Expr::Binary(bin) => {
            if policy.on_binary_pre(bin, env.taint, env.loop_depth) {
                return true;
            }
            if walk_expr(policy, env, &bin.left) || walk_expr(policy, env, &bin.right) {
                return true;
            }
            policy.on_binary_post(bin, env.taint, env.loop_depth);
            false
        }
        Expr::Call(ec) => policy.on_call(env, ec),
        Expr::MethodCall(mc) => policy.on_method_call(env, mc),
        Expr::Try(et) => {
            if policy.on_try_pre(et, env.taint, env.loop_depth) {
                return true;
            }
            walk_expr(policy, env, &et.expr)
        }
        Expr::Index(ei) => {
            if policy.on_index_pre(ei, env.taint, env.loop_depth) {
                return true;
            }
            walk_expr(policy, env, &ei.expr) || walk_expr(policy, env, &ei.index)
        }
        Expr::Macro(em) => walk_macro_tokens_scoped(policy, env, &em.mac.tokens),
        _ => {
            struct ScopedExprDescender<'a, 'b, P> {
                policy: &'a mut P,
                env: &'a mut WalkEnv<'b>,
                entered_root: bool,
                hit: bool,
            }

            impl<'ast, P: ScopedExprPolicy> Visit<'ast> for ScopedExprDescender<'_, '_, P> {
                fn visit_expr(&mut self, node: &'ast Expr) {
                    if self.hit {
                        return;
                    }
                    if !self.entered_root {
                        self.entered_root = true;
                        visit::visit_expr(self, node);
                        return;
                    }
                    if walk_expr(self.policy, self.env, node) {
                        self.hit = true;
                    }
                }

                fn visit_block(&mut self, node: &'ast Block) {
                    if self.hit {
                        return;
                    }
                    let mut inner_taint = self.env.taint.push_scope();
                    let mut inner_aux = self.env.aux.push_scope();
                    let mut inner_env = WalkEnv {
                        taint: &mut inner_taint,
                        aux: &mut inner_aux,
                        loop_depth: self.env.loop_depth,
                    };
                    if self.policy.walk_block(&mut inner_env, node) {
                        self.hit = true;
                    }
                }

                fn visit_stmt(&mut self, node: &'ast Stmt) {
                    if self.hit {
                        return;
                    }
                    if walk_stmt(self.policy, self.env, node) {
                        self.hit = true;
                    }
                }

                fn visit_item(&mut self, node: &'ast Item) {
                    if self.hit {
                        return;
                    }
                    if self.policy.on_item(self.env, node) {
                        self.hit = true;
                    }
                }

                fn visit_macro(&mut self, node: &'ast Macro) {
                    if self.hit {
                        return;
                    }
                    if walk_macro_tokens_scoped(self.policy, self.env, &node.tokens) {
                        self.hit = true;
                    }
                }
            }

            let mut descender = ScopedExprDescender {
                policy,
                env,
                entered_root: false,
                hit: false,
            };
            descender.visit_expr(expr);
            descender.hit
        }
    }
}
