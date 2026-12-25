//! محلّل المقارنات قصيرة الدائرة (`TaintAnalyzer`) المبني على `ScopedExprPolicy`.
//! يحافظ على دلالات التصنيف المطبوع (`SecretSlice` مقابل `BitwiseAccumulator`)،
//! وتتبع الإغلاقات ومؤشرات الدوال، واستدعاءات الدوال المساعدة داخل نفس الملف.

use std::collections::{HashMap, HashSet};

use syn::{
    BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprIndex, ExprMethodCall, ExprTry, Item,
    LocalInit, Member, Stmt,
};

use super::super::ParsedSource;
use super::super::unwrap_transparent_expr;
use super::super::walker::{
    AstEvent, ScopeStack, WalkAction, any_in_expr, expr_contains_ident, walk_expr_prunable,
};
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, expr_call_last_ident_in,
    expr_contains_bitwise_accum_op, expr_is_black_box_arg, expr_is_direct_safe_ct_call,
    expr_is_len_call, expr_referenced_taint, expr_target_plain_ident,
    is_short_circuit_method_ident, is_short_circuit_qualified_path_with_aliases,
    is_transparent_slice_method, unwrap_expr_and_single_tail_block,
};
use super::short_circuit_helpers::{
    item_has_short_circuit, same_file_helper_has_short_circuit, walk_block_with_closures,
};
use super::walker::{ScopedExprPolicy, WalkEnv, walk_expr};

/// محلّل تلوّث موحّد مقسّم النطاقات ومطبوع (`SecretSlice` مقابل `BitwiseAccumulator`)
/// يتتبّع المعاملات البذرية (`seed_idents`) ومصادر الأسرار (`source_calls`, `source_fields`)
/// ويستثني المصارف ثابتة الزمن (`safe_ct_calls`).
pub(super) struct TaintAnalyzer<'a> {
    pub(super) source_calls: &'a [&'a str],
    pub(super) source_fields: &'a [&'a str],
    pub(super) safe_ct_calls: &'a [&'a str],
    pub(super) file_source: Option<&'a ParsedSource>,
    pub(super) visited: HashSet<usize>,
    pub(super) helper_depth: usize,
}

impl<'a> TaintAnalyzer<'a> {
    fn new(
        source_calls: &'a [&'a str],
        source_fields: &'a [&'a str],
        safe_ct_calls: &'a [&'a str],
        file_source: Option<&'a ParsedSource>,
        root_block: &Block,
    ) -> Self {
        let mut visited = HashSet::new();
        visited.insert(std::ptr::from_ref(root_block) as usize);
        Self {
            source_calls,
            source_fields,
            safe_ct_calls,
            file_source,
            visited,
            helper_depth: 0,
        }
    }

    pub(super) fn classify_expr(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
    ) -> Option<TaintKind> {
        if expr_is_len_call(expr) || expr_is_direct_safe_ct_call(expr, self.safe_ct_calls) {
            return None;
        }
        let unwrapped = unwrap_transparent_expr(expr);
        if let Some(inner) = expr_is_black_box_arg(unwrapped) {
            return self.classify_expr(inner, secret_locals);
        }
        match unwrapped {
            Expr::Path(ep) => ep
                .path
                .get_ident()
                .and_then(|id| secret_locals.lookup(id).flatten()),
            Expr::Field(ef) => {
                if matches!(
                    &ef.member,
                    Member::Named(id) if self.source_fields.iter().any(|&f| id == f)
                ) {
                    Some(TaintKind::SecretSlice)
                } else {
                    self.classify_expr(&ef.base, secret_locals)
                }
            }
            Expr::Cast(ec) => self.classify_expr(&ec.expr, secret_locals),
            Expr::MethodCall(mc) => {
                if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty() {
                    return None;
                }
                if is_transparent_slice_method(&mc.method) {
                    return self.classify_expr(&mc.receiver, secret_locals);
                }
                if (mc.method == "fold" || mc.method == "rfold") && mc.args.len() == 2 {
                    let touches_taint = self.expr_references_taint(&mc.receiver, secret_locals)
                        || self.expr_references_taint(&mc.args[0], secret_locals)
                        || self.expr_references_taint(&mc.args[1], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&mc.args[1]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if mc.method == "reduce" && mc.args.len() == 1 {
                    let touches_taint = self.expr_references_taint(&mc.receiver, secret_locals)
                        || self.expr_references_taint(&mc.args[0], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&mc.args[0]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if (mc.method == "unwrap_or" && mc.args.len() == 1)
                    || (mc.method == "unwrap_or_default" && mc.args.is_empty())
                    || (mc.method == "unwrap_or_else" && mc.args.len() == 1)
                {
                    let recv_kind = self.classify_expr(&mc.receiver, secret_locals);
                    let default_is_secret = mc.args.first().is_some_and(|arg| {
                        self.classify_expr(arg, secret_locals) == Some(TaintKind::SecretSlice)
                    });
                    if recv_kind == Some(TaintKind::BitwiseAccumulator) && !default_is_secret {
                        return Some(TaintKind::BitwiseAccumulator);
                    }
                }
                if self.source_calls.iter().any(|&c| mc.method == c) {
                    return Some(TaintKind::SecretSlice);
                }
                expr_referenced_taint(
                    unwrapped,
                    secret_locals,
                    self.source_calls,
                    self.source_fields,
                    self.safe_ct_calls,
                )
            }
            Expr::Call(ec) => {
                if expr_call_last_ident_in(ec, &["fold", "rfold"]) && ec.args.len() == 3 {
                    let touches_taint = self.expr_references_taint(&ec.args[0], secret_locals)
                        || self.expr_references_taint(&ec.args[1], secret_locals)
                        || self.expr_references_taint(&ec.args[2], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&ec.args[2]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if expr_call_last_ident_in(ec, &["reduce"]) && ec.args.len() == 2 {
                    let touches_taint = self.expr_references_taint(&ec.args[0], secret_locals)
                        || self.expr_references_taint(&ec.args[1], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&ec.args[1]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if expr_call_last_ident_in(ec, self.source_calls) {
                    return Some(TaintKind::SecretSlice);
                }
                expr_referenced_taint(
                    unwrapped,
                    secret_locals,
                    self.source_calls,
                    self.source_fields,
                    self.safe_ct_calls,
                )
            }
            Expr::Binary(bin)
                if matches!(
                    bin.op,
                    BinOp::BitOr(_)
                        | BinOp::BitXor(_)
                        | BinOp::BitAnd(_)
                        | BinOp::Shl(_)
                        | BinOp::Shr(_)
                ) =>
            {
                let lhs = self.classify_expr(&bin.left, secret_locals);
                let rhs = self.classify_expr(&bin.right, secret_locals);
                match (lhs, rhs) {
                    (Some(TaintKind::SecretSlice), _) | (_, Some(TaintKind::SecretSlice)) => {
                        Some(TaintKind::SecretSlice)
                    }
                    (Some(TaintKind::BitwiseAccumulator), _)
                    | (_, Some(TaintKind::BitwiseAccumulator)) => {
                        Some(TaintKind::BitwiseAccumulator)
                    }
                    (None, None) => None,
                }
            }
            _ => expr_referenced_taint(
                unwrapped,
                secret_locals,
                self.source_calls,
                self.source_fields,
                self.safe_ct_calls,
            ),
        }
    }

    fn expr_referenced_taint_kind(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
    ) -> Option<TaintKind> {
        if let Expr::Let(el) = unwrap_transparent_expr(expr) {
            return self.expr_referenced_taint_kind(&el.expr, secret_locals);
        }
        expr_referenced_taint(
            expr,
            secret_locals,
            self.source_calls,
            self.source_fields,
            self.safe_ct_calls,
        )
    }

    fn expr_references_taint(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        self.expr_referenced_taint_kind(expr, secret_locals)
            .is_some()
    }

    fn use_aliases(&self) -> Option<&HashMap<String, Vec<String>>> {
        self.file_source.map(ParsedSource::use_aliases)
    }

    fn expr_is_short_circuit_fn_target(
        &self,
        expr: &Expr,
        short_circuit_fns: &ScopeStack<bool>,
    ) -> bool {
        let unwrapped = unwrap_expr_and_single_tail_block(expr);
        if matches!(unwrapped, Expr::Closure(_)) {
            return false;
        }
        let Expr::Path(ep) = unwrapped else {
            return true;
        };
        if is_short_circuit_qualified_path_with_aliases(ep, self.use_aliases()) {
            return true;
        }
        ep.qself.is_none()
            && ep
                .path
                .get_ident()
                .is_some_and(|id| short_circuit_fns.is_ident_active(id))
    }

    fn expr_contains_short_circuit_fn_target(
        &self,
        expr: &Expr,
        short_circuit_fns: &ScopeStack<bool>,
    ) -> bool {
        let mut found = false;
        walk_expr_prunable(expr, true, |ev, _ctx| {
            let AstEvent::Expr(node) = ev else {
                return WalkAction::Continue;
            };
            match node {
                Expr::Paren(_)
                | Expr::Group(_)
                | Expr::Reference(_)
                | Expr::RawAddr(_)
                | Expr::Try(_)
                | Expr::Await(_)
                | Expr::Tuple(_)
                | Expr::Array(_)
                | Expr::Field(_)
                | Expr::Unary(_) => WalkAction::Continue,
                Expr::Path(ep) => {
                    if is_short_circuit_qualified_path_with_aliases(ep, self.use_aliases())
                        || (ep.qself.is_none()
                            && ep
                                .path
                                .get_ident()
                                .is_some_and(|id| short_circuit_fns.is_ident_active(id)))
                    {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Repeat(er) => {
                    if self.expr_contains_short_circuit_fn_target(&er.expr, short_circuit_fns) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Struct(es) => {
                    if es.fields.iter().any(|f| {
                        self.expr_contains_short_circuit_fn_target(&f.expr, short_circuit_fns)
                    }) || es.rest.as_deref().is_some_and(|r| {
                        self.expr_contains_short_circuit_fn_target(r, short_circuit_fns)
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Index(ei) => {
                    if self.expr_contains_short_circuit_fn_target(&ei.expr, short_circuit_fns) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Cast(ec) => {
                    if self.expr_contains_short_circuit_fn_target(&ec.expr, short_circuit_fns) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Call(ec) => {
                    if ec
                        .args
                        .iter()
                        .any(|a| self.expr_contains_short_circuit_fn_target(a, short_circuit_fns))
                    {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Block(eb) => {
                    if eb.block.stmts.last().is_some_and(|stmt| {
                        matches!(
                            stmt,
                            Stmt::Expr(tail, None)
                                if self.expr_contains_short_circuit_fn_target(tail, short_circuit_fns)
                        )
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::If(eif) => {
                    if eif.then_branch.stmts.last().is_some_and(|stmt| {
                        matches!(
                            stmt,
                            Stmt::Expr(tail, None)
                                if self.expr_contains_short_circuit_fn_target(tail, short_circuit_fns)
                        )
                    }) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                        self.expr_contains_short_circuit_fn_target(eb, short_circuit_fns)
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                Expr::Match(em) => {
                    if em.arms.iter().any(|arm| {
                        self.expr_contains_short_circuit_fn_target(&arm.body, short_circuit_fns)
                    }) {
                        found = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                }
                _ => WalkAction::SkipChildren,
            }
        });
        found
    }

    fn is_disallowed_taint(kind: Option<TaintKind>, loop_depth: usize) -> bool {
        match kind {
            Some(TaintKind::SecretSlice) => true,
            Some(TaintKind::BitwiseAccumulator) => loop_depth > 0,
            None => false,
        }
    }

    fn expr_has_tainted_range(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        any_in_expr(expr, |ev| {
            let AstEvent::ExprRange(range) = ev else {
                return false;
            };
            range
                .start
                .as_deref()
                .is_some_and(|s| self.expr_references_taint(s, secret_locals))
                || range
                    .end
                    .as_deref()
                    .is_some_and(|e| self.expr_references_taint(e, secret_locals))
        })
    }

    fn check_iter_closure_body(
        &mut self,
        env: &mut WalkEnv<'_>,
        closure_expr: &Expr,
        iter_kind: Option<TaintKind>,
        has_acc_param: bool,
    ) -> bool {
        if let Expr::Closure(ec) = unwrap_expr_and_single_tail_block(closure_expr) {
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            for (idx, pat) in ec.inputs.iter().enumerate() {
                let param_kind = if has_acc_param && idx == 0 {
                    iter_kind.map(|_| TaintKind::BitwiseAccumulator)
                } else {
                    iter_kind
                };
                bind_pat_taint(&mut closure_taint, pat, param_kind, self.source_fields);
            }
            let inner_depth = if iter_kind.is_some() {
                env.loop_depth + 1
            } else {
                env.loop_depth
            };
            let mut inner_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: inner_depth,
            };
            walk_expr(self, &mut inner_env, &ec.body)
        } else {
            walk_expr(self, env, closure_expr)
        }
    }
}

impl ScopedExprPolicy for TaintAnalyzer<'_> {
    fn source_fields(&self) -> &[&str] {
        self.source_fields
    }

    fn closure_param_source_fields(&self) -> &[&str] {
        self.source_fields
    }

    fn tracks_aux(&self) -> bool {
        true
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        self.classify_expr(expr, taint)
    }

    fn classify_aux(&self, expr: &Expr, _taint: &TaintScope, aux: &ScopeStack<bool>) -> bool {
        self.expr_contains_short_circuit_fn_target(expr, aux)
    }

    fn classify_assign_rhs(
        &self,
        assign: &ExprAssign,
        taint: &TaintScope,
        loop_depth: usize,
    ) -> Option<TaintKind> {
        if loop_depth > 0
            && let Some(lhs_id) = expr_target_plain_ident(&assign.left)
            && expr_contains_bitwise_accum_op(&assign.right)
            && expr_contains_ident(&assign.right, &lhs_id.to_string())
            && self.expr_references_taint(&assign.right, taint)
        {
            Some(TaintKind::BitwiseAccumulator)
        } else {
            self.classify_expr(&assign.right, taint)
        }
    }

    fn walk_block(&mut self, env: &mut WalkEnv<'_>, block: &Block) -> bool {
        walk_block_with_closures(self, env, block)
    }

    fn on_local_diverge(&self, init: &LocalInit, taint: &TaintScope) -> bool {
        self.expr_references_taint(&init.expr, taint)
    }

    fn on_item(&mut self, env: &mut WalkEnv<'_>, item: &Item) -> bool {
        item_has_short_circuit(self, env, item)
    }

    fn on_if_cond(&self, cond: &Expr, taint: &TaintScope, loop_depth: usize) -> bool {
        Self::is_disallowed_taint(self.expr_referenced_taint_kind(cond, taint), loop_depth)
    }

    fn on_match_scrutinee(&self, expr: &Expr, taint: &TaintScope, loop_depth: usize) -> bool {
        Self::is_disallowed_taint(self.expr_referenced_taint_kind(expr, taint), loop_depth)
    }

    fn on_match_guard(&self, guard: &Expr, taint: &TaintScope, loop_depth: usize) -> bool {
        Self::is_disallowed_taint(self.expr_referenced_taint_kind(guard, taint), loop_depth)
    }

    fn on_while_cond(&self, cond: &Expr, taint: &TaintScope, _loop_depth: usize) -> bool {
        self.expr_references_taint(cond, taint)
    }

    fn on_for_iter(&self, iter: &Expr, taint: &TaintScope, _loop_depth: usize) -> bool {
        self.expr_has_tainted_range(iter, taint)
    }

    fn on_binary_pre(&self, bin: &ExprBinary, taint: &TaintScope, loop_depth: usize) -> bool {
        if !matches!(
            bin.op,
            BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
        ) {
            return false;
        }
        Self::is_disallowed_taint(self.classify_expr(&bin.left, taint), loop_depth)
            || Self::is_disallowed_taint(self.classify_expr(&bin.right, taint), loop_depth)
    }

    fn on_binary_post(&self, bin: &ExprBinary, taint: &mut TaintScope, loop_depth: usize) {
        if matches!(bin.op, BinOp::BitOrAssign(_) | BinOp::BitXorAssign(_))
            && self.classify_expr(&bin.right, taint).is_some()
        {
            let kind = if loop_depth > 0 {
                TaintKind::BitwiseAccumulator
            } else {
                TaintKind::SecretSlice
            };
            apply_assign_lhs_taint(taint, &bin.left, Some(kind));
        } else if matches!(bin.op, BinOp::BitAndAssign(_))
            && self.classify_expr(&bin.right, taint).is_some()
        {
            apply_assign_lhs_taint(taint, &bin.left, Some(TaintKind::SecretSlice));
        }
    }

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        if self.expr_is_short_circuit_fn_target(&ec.func, env.aux)
            && ec.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, env.taint), env.loop_depth)
            })
        {
            return true;
        }
        if expr_call_last_ident_in(ec, &["fold", "rfold"]) && ec.args.len() == 3 {
            if walk_expr(self, env, &ec.args[0]) || walk_expr(self, env, &ec.args[1]) {
                return true;
            }
            let iter_kind = self.classify_expr(&ec.args[0], env.taint);
            return self.check_iter_closure_body(env, &ec.args[2], iter_kind, true);
        }
        if expr_call_last_ident_in(ec, &["reduce"]) && ec.args.len() == 2 {
            if walk_expr(self, env, &ec.args[0]) {
                return true;
            }
            let iter_kind = self.classify_expr(&ec.args[0], env.taint);
            return self.check_iter_closure_body(env, &ec.args[1], iter_kind, true);
        }
        if expr_call_last_ident_in(ec, &["for_each"]) && ec.args.len() == 2 {
            if walk_expr(self, env, &ec.args[0]) {
                return true;
            }
            let iter_kind = self.classify_expr(&ec.args[0], env.taint);
            return self.check_iter_closure_body(env, &ec.args[1], iter_kind, false);
        }
        if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
            for arg in &ec.args {
                if walk_expr(self, env, arg) {
                    return true;
                }
            }
            let arg_kinds: Vec<Option<TaintKind>> = ec
                .args
                .iter()
                .map(|arg| self.classify_expr(arg, env.taint))
                .collect();
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            for (idx, pat) in closure.inputs.iter().enumerate() {
                let kind = arg_kinds.get(idx).copied().flatten();
                bind_pat_taint(&mut closure_taint, pat, kind, self.source_fields);
            }
            let mut closure_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: env.loop_depth,
            };
            return walk_expr(self, &mut closure_env, &closure.body);
        }
        if walk_expr(self, env, &ec.func) {
            return true;
        }
        let any_tainted_arg_kind = ec
            .args
            .iter()
            .filter(|arg| !matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_)))
            .find_map(|arg| self.classify_expr(arg, env.taint));
        for arg in &ec.args {
            let hit = if matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_)) {
                self.check_iter_closure_body(env, arg, any_tainted_arg_kind, false)
            } else {
                walk_expr(self, env, arg)
            };
            if hit {
                return true;
            }
        }
        if let Expr::Path(ep) = unwrap_expr_and_single_tail_block(&ec.func)
            && let Some(callee_seg) = ep.path.segments.last()
        {
            let arg_taints: Vec<bool> = ec
                .args
                .iter()
                .map(|arg| self.expr_references_taint(arg, env.taint))
                .collect();
            if same_file_helper_has_short_circuit(
                self,
                &callee_seg.ident.to_string(),
                false,
                &arg_taints,
            ) {
                return true;
            }
        }
        false
    }

    fn on_method_call(&mut self, env: &mut WalkEnv<'_>, mc: &ExprMethodCall) -> bool {
        if is_short_circuit_method_ident(&mc.method)
            && (Self::is_disallowed_taint(
                self.classify_expr(&mc.receiver, env.taint),
                env.loop_depth,
            ) || mc.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, env.taint), env.loop_depth)
            }))
        {
            return true;
        }
        if (mc.method == "fold" || mc.method == "rfold") && mc.args.len() == 2 {
            if walk_expr(self, env, &mc.receiver) || walk_expr(self, env, &mc.args[0]) {
                return true;
            }
            let iter_kind = self.classify_expr(&mc.receiver, env.taint);
            return self.check_iter_closure_body(env, &mc.args[1], iter_kind, true);
        }
        if mc.method == "reduce" && mc.args.len() == 1 {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let iter_kind = self.classify_expr(&mc.receiver, env.taint);
            return self.check_iter_closure_body(env, &mc.args[0], iter_kind, true);
        }
        if mc.method == "for_each" && mc.args.len() == 1 {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let iter_kind = self.classify_expr(&mc.receiver, env.taint);
            return self.check_iter_closure_body(env, &mc.args[0], iter_kind, false);
        }
        if walk_expr(self, env, &mc.receiver) {
            return true;
        }
        let receiver_kind = self.classify_expr(&mc.receiver, env.taint);
        for arg in &mc.args {
            let hit = if matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_)) {
                self.check_iter_closure_body(env, arg, receiver_kind, false)
            } else {
                walk_expr(self, env, arg)
            };
            if hit {
                return true;
            }
        }
        let receiver_tainted = self.expr_references_taint(&mc.receiver, env.taint);
        let arg_taints: Vec<bool> = mc
            .args
            .iter()
            .map(|arg| self.expr_references_taint(arg, env.taint))
            .collect();
        same_file_helper_has_short_circuit(
            self,
            &mc.method.to_string(),
            receiver_tainted,
            &arg_taints,
        )
    }

    fn on_try_pre(&self, et: &ExprTry, taint: &TaintScope, loop_depth: usize) -> bool {
        loop_depth > 0 && self.expr_references_taint(&et.expr, taint)
    }

    fn on_index_pre(&self, ei: &ExprIndex, taint: &TaintScope, _loop_depth: usize) -> bool {
        self.expr_references_taint(&ei.index, taint)
    }
}

pub(in crate::ast) fn has_short_circuit_on_tainted_bindings_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut short_circuit_fns: ScopeStack<bool> = ScopeStack::new();
    let mut analyzer = TaintAnalyzer::new(
        source_calls,
        source_fields,
        safe_ct_calls,
        file_source,
        block,
    );
    let mut env = WalkEnv {
        taint: &mut secret_locals,
        aux: &mut short_circuit_fns,
        loop_depth: 0,
    };
    analyzer.walk_block(&mut env, block)
}

pub(in crate::ast) fn has_short_circuit_on_tainted_bindings(
    block: &Block,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings_with_source(
        block,
        None,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
    )
}

pub(in crate::ast) fn has_short_circuit_on_secret_bindings(
    block: &Block,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings(block, &[], source_calls, source_fields, safe_ct_calls)
}
