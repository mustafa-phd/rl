//! محلّل المقارنات قصيرة الدائرة (`TaintAnalyzer`) المبني على `ScopedExprPolicy`.
//! يحافظ على دلالات التصنيف المطبوع (`SecretSlice` مقابل `BitwiseAccumulator`)،
//! وتتبع الإغلاقات ومؤشرات الدوال، واستدعاءات الدوال المساعدة داخل نفس الملف.

use std::collections::{HashMap, HashSet};

use syn::{BinOp, Block, Expr, Member, Stmt};

use super::super::ParsedSource;
use super::super::unwrap_transparent_expr;
use super::super::walker::{AstEvent, ScopeStack, WalkAction, any_in_expr, walk_expr_prunable};
use super::expr_taint::{
    TaintKind, TaintScope, bind_pat_taint, expr_call_last_ident_in, expr_contains_bitwise_accum_op,
    expr_is_black_box_arg, expr_is_direct_len_call, expr_is_direct_safe_ct_call,
    expr_is_direct_slice_len_receiver, is_short_circuit_qualified_path_with_aliases,
    is_transparent_slice_method, unwrap_expr_and_single_tail_block,
};
use super::value_taint::expr_referenced_taint_in_with_direct_len;
use super::walker::{WalkEnv, walk_expr};

/// محلّل تلوّث موحّد مقسّم النطاقات ومطبوع (`SecretSlice` مقابل `BitwiseAccumulator`)
/// يتتبّع المعاملات البذرية (`seed_idents`) ومصادر الأسرار (`source_calls`, `source_fields`)
/// ويستثني المصارف ثابتة الزمن (`safe_ct_calls`).
pub(super) struct TaintAnalyzer<'a> {
    pub(super) source_calls: &'a [&'a str],
    pub(super) source_fields: &'a [&'a str],
    pub(super) safe_ct_calls: &'a [&'a str],
    pub(super) direct_len_idents: Vec<String>,
    pub(super) file_source: Option<&'a ParsedSource>,
    pub(super) visited: HashSet<usize>,
    pub(super) helper_depth: usize,
    pub(super) prune_dead_branches: bool,
}

impl<'a> TaintAnalyzer<'a> {
    pub(super) fn new(
        seed_idents: &[&str],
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
            direct_len_idents: seed_idents.iter().map(|s| (*s).to_string()).collect(),
            file_source,
            visited,
            helper_depth: 0,
            prune_dead_branches: false,
        }
    }

    fn classify_method_call(
        &self,
        mc: &syn::ExprMethodCall,
        unwrapped: &Expr,
        secret_locals: &TaintScope,
    ) -> Option<TaintKind> {
        if (mc.method == "len" || mc.method == "is_empty")
            && mc.args.is_empty()
            && expr_is_direct_slice_len_receiver(
                &mc.receiver,
                &self.direct_len_idents,
                self.source_fields,
            )
        {
            return None;
        }
        if is_transparent_slice_method(&mc.method) {
            return self.classify_expr(&mc.receiver, secret_locals);
        }
        if (mc.method == "fold" || mc.method == "rfold") && mc.args.len() == 2 {
            let touches_taint = self.expr_references_taint(&mc.receiver, secret_locals)
                || self.expr_references_taint(&mc.args[0], secret_locals)
                || self.expr_references_taint(&mc.args[1], secret_locals);
            return touches_taint.then(|| {
                if expr_contains_bitwise_accum_op(&mc.args[1]) {
                    TaintKind::BitwiseAccumulator
                } else {
                    TaintKind::SecretSlice
                }
            });
        }
        if mc.method == "reduce" && mc.args.len() == 1 {
            let touches_taint = self.expr_references_taint(&mc.receiver, secret_locals)
                || self.expr_references_taint(&mc.args[0], secret_locals);
            return touches_taint.then(|| {
                if expr_contains_bitwise_accum_op(&mc.args[0]) {
                    TaintKind::BitwiseAccumulator
                } else {
                    TaintKind::SecretSlice
                }
            });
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
        expr_referenced_taint_in_with_direct_len(
            unwrapped,
            secret_locals,
            self.source_calls,
            self.source_fields,
            self.safe_ct_calls,
            &super::const_eval::ConstBoolScope::default(),
            Some(&self.direct_len_idents),
        )
    }

    fn classify_call(
        &self,
        ec: &syn::ExprCall,
        unwrapped: &Expr,
        secret_locals: &TaintScope,
    ) -> Option<TaintKind> {
        if expr_call_last_ident_in(ec, &["fold", "rfold"]) && ec.args.len() == 3 {
            let touches_taint = self.expr_references_taint(&ec.args[0], secret_locals)
                || self.expr_references_taint(&ec.args[1], secret_locals)
                || self.expr_references_taint(&ec.args[2], secret_locals);
            return touches_taint.then(|| {
                if expr_contains_bitwise_accum_op(&ec.args[2]) {
                    TaintKind::BitwiseAccumulator
                } else {
                    TaintKind::SecretSlice
                }
            });
        }
        if expr_call_last_ident_in(ec, &["reduce"]) && ec.args.len() == 2 {
            let touches_taint = self.expr_references_taint(&ec.args[0], secret_locals)
                || self.expr_references_taint(&ec.args[1], secret_locals);
            return touches_taint.then(|| {
                if expr_contains_bitwise_accum_op(&ec.args[1]) {
                    TaintKind::BitwiseAccumulator
                } else {
                    TaintKind::SecretSlice
                }
            });
        }
        if expr_call_last_ident_in(ec, self.source_calls) {
            return Some(TaintKind::SecretSlice);
        }
        expr_referenced_taint_in_with_direct_len(
            unwrapped,
            secret_locals,
            self.source_calls,
            self.source_fields,
            self.safe_ct_calls,
            &super::const_eval::ConstBoolScope::default(),
            Some(&self.direct_len_idents),
        )
    }

    pub(super) fn classify_expr(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
    ) -> Option<TaintKind> {
        self.classify_expr_in(
            expr,
            secret_locals,
            &super::const_eval::ConstBoolScope::default(),
        )
    }

    pub(super) fn classify_expr_in(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
        const_bools: &super::const_eval::ConstBoolScope,
    ) -> Option<TaintKind> {
        if expr_is_direct_len_call(expr, &self.direct_len_idents, self.source_fields)
            || expr_is_direct_safe_ct_call(expr, self.safe_ct_calls)
        {
            return None;
        }
        let unwrapped = unwrap_transparent_expr(expr);
        if let Some(inner) = expr_is_black_box_arg(unwrapped) {
            return self.classify_expr_in(inner, secret_locals, const_bools);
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
                    self.classify_expr_in(&ef.base, secret_locals, const_bools)
                }
            }
            Expr::Cast(ec) => self.classify_expr_in(&ec.expr, secret_locals, const_bools),
            Expr::MethodCall(mc) => self.classify_method_call(mc, unwrapped, secret_locals),
            Expr::Call(ec) => self.classify_call(ec, unwrapped, secret_locals),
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
                let lhs = self.classify_expr_in(&bin.left, secret_locals, const_bools);
                let rhs = self.classify_expr_in(&bin.right, secret_locals, const_bools);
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
            _ => expr_referenced_taint_in_with_direct_len(
                unwrapped,
                secret_locals,
                self.source_calls,
                self.source_fields,
                self.safe_ct_calls,
                const_bools,
                Some(&self.direct_len_idents),
            ),
        }
    }

    pub(super) fn expr_referenced_taint_kind(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
    ) -> Option<TaintKind> {
        if let Expr::Let(el) = unwrap_transparent_expr(expr) {
            return self.expr_referenced_taint_kind(&el.expr, secret_locals);
        }
        expr_referenced_taint_in_with_direct_len(
            expr,
            secret_locals,
            self.source_calls,
            self.source_fields,
            self.safe_ct_calls,
            &super::const_eval::ConstBoolScope::default(),
            Some(&self.direct_len_idents),
        )
    }

    pub(super) fn expr_references_taint(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        self.expr_referenced_taint_kind(expr, secret_locals)
            .is_some()
    }

    pub(super) fn use_aliases(&self) -> Option<&HashMap<String, Vec<String>>> {
        self.file_source.map(ParsedSource::use_aliases)
    }

    pub(super) fn expr_is_short_circuit_fn_target(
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

    pub(super) fn expr_contains_short_circuit_fn_target(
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

    pub(super) fn is_disallowed_taint(kind: Option<TaintKind>, loop_depth: usize) -> bool {
        match kind {
            Some(TaintKind::SecretSlice) => true,
            Some(TaintKind::BitwiseAccumulator) => loop_depth > 0,
            None => false,
        }
    }

    pub(super) fn expr_has_tainted_range(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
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

    pub(super) fn check_iter_closure_body(
        &mut self,
        env: &mut WalkEnv<'_>,
        closure_expr: &Expr,
        iter_kind: Option<TaintKind>,
        has_acc_param: bool,
    ) -> bool {
        if let Expr::Closure(ec) = unwrap_expr_and_single_tail_block(closure_expr) {
            let inner_depth = if iter_kind.is_some() {
                env.loop_depth + 1
            } else {
                env.loop_depth
            };
            env.with_child_scope(inner_depth, |inner_env| {
                for (idx, pat) in ec.inputs.iter().enumerate() {
                    let param_kind = if has_acc_param && idx == 0 {
                        iter_kind.map(|_| TaintKind::BitwiseAccumulator)
                    } else {
                        iter_kind
                    };
                    bind_pat_taint(inner_env.taint, pat, param_kind, self.source_fields);
                }
                walk_expr(self, inner_env, &ec.body)
            })
        } else {
            walk_expr(self, env, closure_expr)
        }
    }
}
