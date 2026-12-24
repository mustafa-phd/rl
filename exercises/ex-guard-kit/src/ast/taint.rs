//! فحص المقارنات قصيرة الدائرة على المعرّفات والمعاملات والأسرار بمحلّل تلوّث موحّد
//! مع تتبّع النطاقات المتداخلة عبر `ScopeStack` بصفر نسخ للـ `Vec` وتراجع تلقائي O(1).

use std::ops::ControlFlow;

use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, ExprCall, ExprField, ExprMethodCall, ExprPath, Member, Pat, Stmt};

use super::macros::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use super::walker::{AstEvent, CallCounter, ScopeStack, any_in_expr};
use super::{collect_pat_idents, path_ends_with, unwrap_transparent_expr};

const TRANSPARENT_SLICE_METHODS: &[&str] = &[
    "as_slice", "as_bytes", "as_ref", "to_vec", "to_owned", "clone",
];

const SHORT_CIRCUIT_METHODS: &[&str] = &[
    "eq",
    "ne",
    "cmp",
    "partial_cmp",
    "all",
    "any",
    "try_for_each",
    "try_fold",
    "find",
    "position",
];

const SHORT_CIRCUIT_QUALIFIED_CALLS: &[(&str, &str)] = &[
    ("PartialEq", "eq"),
    ("PartialEq", "ne"),
    ("Ord", "cmp"),
    ("PartialOrd", "partial_cmp"),
    ("Iterator", "all"),
    ("Iterator", "any"),
    ("Iterator", "try_for_each"),
    ("Iterator", "try_fold"),
    ("Iterator", "find"),
    ("Iterator", "position"),
];

fn expr_is_len_call(expr: &Expr) -> bool {
    matches!(unwrap_transparent_expr(expr), Expr::MethodCall(mc) if mc.method == "len" && mc.args.is_empty())
}

fn is_transparent_slice_method(ident: &proc_macro2::Ident) -> bool {
    TRANSPARENT_SLICE_METHODS.iter().any(|&m| ident == m)
}

fn is_short_circuit_method_ident(ident: &proc_macro2::Ident) -> bool {
    SHORT_CIRCUIT_METHODS.iter().any(|&m| ident == m)
}

fn is_short_circuit_qualified_path(ep: &ExprPath) -> bool {
    if SHORT_CIRCUIT_QUALIFIED_CALLS
        .iter()
        .any(|&(trait_name, method_name)| {
            path_ends_with(&ep.path, &[trait_name, method_name])
                || (ep.qself.is_some()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == method_name)
                    && ep.path.segments.iter().any(|s| s.ident == trait_name))
        })
    {
        return true;
    }

    ep.qself.is_some()
        && ep
            .path
            .segments
            .last()
            .is_some_and(|s| is_short_circuit_method_ident(&s.ident))
}

pub(super) fn expr_targets_ident(expr: &Expr, ident: &str, allow_field_access: bool) -> bool {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Path(ep) => ep.path.is_ident(ident),
        Expr::Field(ExprField { member, .. }) => {
            allow_field_access && matches!(member, Member::Named(id) if id == ident)
        }
        Expr::MethodCall(mc) => {
            if mc.method == "len" {
                false
            } else if is_transparent_slice_method(&mc.method) {
                expr_targets_ident(&mc.receiver, ident, allow_field_access)
            } else {
                false
            }
        }
        Expr::Index(ix) => expr_targets_ident(&ix.expr, ident, allow_field_access),
        _ => false,
    }
}

fn expr_target_plain_ident(expr: &Expr) -> Option<&proc_macro2::Ident> {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Path(ep) => ep.path.get_ident(),
        Expr::MethodCall(mc) => {
            if mc.method == "len" {
                None
            } else if is_transparent_slice_method(&mc.method) {
                expr_target_plain_ident(&mc.receiver)
            } else {
                None
            }
        }
        Expr::Index(ix) => expr_target_plain_ident(&ix.expr),
        _ => None,
    }
}

pub(super) fn expr_targets_call(expr: &Expr, callee: &str) -> bool {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Call(ec) => {
            matches!(
                ec.func.as_ref(),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| seg.ident == callee)
            )
        }
        Expr::MethodCall(mc) => {
            if mc.method == "len" {
                false
            } else if is_transparent_slice_method(&mc.method) {
                expr_targets_call(&mc.receiver, callee)
            } else {
                mc.method == callee
            }
        }
        Expr::Index(ix) => expr_targets_call(&ix.expr, callee),
        _ => false,
    }
}

fn expr_contains_any_call(expr: &Expr, callees: &[&str]) -> bool {
    for &callee in callees {
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_expr(expr);
        if counter.count > 0 {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy)]
enum LocalSet<'a> {
    Stack(&'a ScopeStack),
    Slice(&'a [&'a str]),
}

impl LocalSet<'_> {
    fn contains_ident(&self, ident: &proc_macro2::Ident) -> bool {
        match self {
            Self::Stack(stack) => stack.is_ident_active(ident),
            Self::Slice(slice) => slice.iter().any(|&name| ident == name),
        }
    }
}

struct SecretRefFinder<'a> {
    locals: LocalSet<'a>,
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
    found: bool,
}

impl<'ast> Visit<'ast> for SecretRefFinder<'_> {
    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if self.found {
            return;
        }
        if node
            .path
            .get_ident()
            .is_some_and(|id| self.locals.contains_ident(id))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if self.found {
            return;
        }
        if let Member::Named(id) = &node.member
            && self.source_fields.iter().any(|&f| id == f)
        {
            self.found = true;
            return;
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.found {
            return;
        }
        if let Expr::Path(ep) = node.func.as_ref()
            && ep
                .path
                .segments
                .last()
                .is_some_and(|seg| self.source_calls.iter().any(|&c| seg.ident == c))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.found {
            return;
        }
        // يُسمح دائمًا بفحص الطول `.len()` على المخازن السرّية ولا يُعدّ وصولًا إلى البايتات السرّية.
        if node.method == "len" && node.args.is_empty() {
            return;
        }
        if self.source_calls.iter().any(|&c| node.method == c) {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn expr_references_secret(
    expr: &Expr,
    locals: LocalSet<'_>,
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let mut finder = SecretRefFinder {
        locals,
        source_calls,
        source_fields,
        found: false,
    };
    finder.visit_expr(expr);
    finder.found
}

fn event_is_short_circuit_method_inner(
    ev: AstEvent<'_>,
    locals: LocalSet<'_>,
    allow_field_access: bool,
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let expr_matches = |expr: &Expr| -> bool {
        if expr_references_secret(expr, locals, source_calls, source_fields) {
            return true;
        }
        if allow_field_access && let LocalSet::Slice(idents) = locals {
            for &ident in idents {
                if expr_targets_ident(expr, ident, true) {
                    return true;
                }
            }
        }
        false
    };

    match ev {
        AstEvent::ExprMethodCall(node) => {
            is_short_circuit_method_ident(&node.method)
                && (expr_matches(&node.receiver) || node.args.iter().any(expr_matches))
        }
        AstEvent::ExprCall(node) => {
            let is_qualified_short_circuit = match node.func.as_ref() {
                Expr::Path(ep) => is_short_circuit_qualified_path(ep),
                _ => false,
            };
            is_qualified_short_circuit && node.args.iter().any(expr_matches)
        }
        _ => false,
    }
}

pub(super) fn event_is_short_circuit_method(
    ev: AstEvent<'_>,
    idents: &[&str],
    allow_field_access: bool,
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    event_is_short_circuit_method_inner(
        ev,
        LocalSet::Slice(idents),
        allow_field_access,
        source_calls,
        source_fields,
    )
}

fn update_secret_locals_for_pat(secret_locals: &mut ScopeStack, pat: &Pat, binds_secret: bool) {
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    for name in names {
        secret_locals.bind(name, binds_secret);
    }
}

/// يحدّث حالة التلوّث لهدف إسناد `Expr::Assign` (معرّف مباشر، تفكيك صف/مصفوفة/بنية، أو فهرسة).
fn apply_assign_lhs_taint(secret_locals: &mut ScopeStack, lhs: &Expr, rhs_is_secret: bool) {
    let lhs = unwrap_transparent_expr(lhs);
    match lhs {
        Expr::Path(ep) => {
            if let Some(id) = ep.path.get_ident() {
                secret_locals.assign(&id.to_string(), rhs_is_secret);
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                apply_assign_lhs_taint(secret_locals, elem, rhs_is_secret);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                apply_assign_lhs_taint(secret_locals, elem, rhs_is_secret);
            }
        }
        Expr::Struct(es) => {
            for field in &es.fields {
                apply_assign_lhs_taint(secret_locals, &field.expr, rhs_is_secret);
            }
        }
        Expr::Call(ec) => {
            // تفكيك بنية صفية في الإسناد مثل `Wrapper(x) = ...`
            for arg in &ec.args {
                apply_assign_lhs_taint(secret_locals, arg, rhs_is_secret);
            }
        }
        Expr::Index(ix) => {
            // كتابة عنصر سري في مصفوفة/شريحة (`buf[i] = secret`) تلوّث المخزن،
            // لكن كتابة قيمة غير سرية في عنصر واحد لا تطهّر بقية العناصر.
            if rhs_is_secret && let Some(id) = expr_target_plain_ident(&ix.expr) {
                secret_locals.assign(&id.to_string(), true);
            }
        }
        _ => {}
    }
}

/// محلّل تلوّث موحّد مقسّم النطاقات يتتبّع المعاملات البذرية (`seed_idents`) ومصادر الأسرار
/// (`source_calls`, `source_fields`) ويستثني المصارف ثابتة الزمن (`safe_ct_calls`).
struct TaintAnalyzer<'a> {
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
    safe_ct_calls: &'a [&'a str],
}

impl<'a> TaintAnalyzer<'a> {
    fn new(
        source_calls: &'a [&'a str],
        source_fields: &'a [&'a str],
        safe_ct_calls: &'a [&'a str],
    ) -> Self {
        Self {
            source_calls,
            source_fields,
            safe_ct_calls,
        }
    }

    fn expr_is_secret_value(&self, expr: &Expr, secret_locals: &ScopeStack) -> bool {
        let rhs_uses_source = expr_references_secret(
            expr,
            LocalSet::Stack(secret_locals),
            self.source_calls,
            self.source_fields,
        );
        let is_safe_ct_or_len =
            expr_contains_any_call(expr, self.safe_ct_calls) || expr_is_len_call(expr);
        rhs_uses_source && !is_safe_ct_or_len
    }

    fn binary_eq_hits_secret(&self, node: &syn::ExprBinary, secret_locals: &ScopeStack) -> bool {
        if !matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_)) {
            return false;
        }
        let hits_local = expr_target_plain_ident(&node.left)
            .is_some_and(|id| secret_locals.is_ident_active(id))
            || expr_target_plain_ident(&node.right)
                .is_some_and(|id| secret_locals.is_ident_active(id));
        let hits_field = self.source_fields.iter().any(|&field| {
            expr_targets_ident(&node.left, field, true)
                || expr_targets_ident(&node.right, field, true)
        });
        let hits_call = self.source_calls.iter().any(|&callee| {
            expr_targets_call(&node.left, callee) || expr_targets_call(&node.right, callee)
        });
        hits_local || hits_field || hits_call
    }

    fn expr_direct_short_circuit(&self, expr: &Expr, secret_locals: &ScopeStack) -> bool {
        any_in_expr(expr, |ev| {
            if let AstEvent::ExprBinary(node) = ev
                && self.binary_eq_hits_secret(node, secret_locals)
            {
                return true;
            }
            event_is_short_circuit_method_inner(
                ev,
                LocalSet::Stack(secret_locals),
                false,
                self.source_calls,
                self.source_fields,
            )
        })
    }

    fn macro_tokens_have_short_circuit(
        &self,
        tokens: &proc_macro2::TokenStream,
        secret_locals: &mut ScopeStack,
    ) -> bool {
        let mut macro_scope = secret_locals.push_scope();
        walk_macro_tokens(
            tokens,
            MacroWalkOptions {
                parse_stmts: true,
                fallback_chunks_and_trees: false,
            },
            &mut |item| {
                let matched = match item {
                    MacroTokenItem::Expr(expr) => {
                        self.expr_has_short_circuit(expr, &mut macro_scope)
                    }
                    MacroTokenItem::Stmt(stmt) => {
                        self.stmt_has_short_circuit(stmt, &mut macro_scope)
                    }
                    MacroTokenItem::TokenTrees(_) => false,
                };
                if matched {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )
        .is_break()
    }

    fn stmt_has_short_circuit(&self, stmt: &Stmt, secret_locals: &mut ScopeStack) -> bool {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if self.expr_has_short_circuit(&init.expr, secret_locals) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge {
                        let mut diverge_scope = secret_locals.push_scope();
                        if self.expr_has_short_circuit(diverge, &mut diverge_scope) {
                            return true;
                        }
                    }
                }
                let binds_secret = local
                    .init
                    .as_ref()
                    .is_some_and(|init| self.expr_is_secret_value(&init.expr, secret_locals));
                update_secret_locals_for_pat(secret_locals, &local.pat, binds_secret);
                false
            }
            Stmt::Expr(expr, _) => self.expr_has_short_circuit(expr, secret_locals),
            Stmt::Macro(m) => self.macro_tokens_have_short_circuit(&m.mac.tokens, secret_locals),
            Stmt::Item(_) => false,
        }
    }

    fn block_has_short_circuit(&self, block: &Block, secret_locals: &mut ScopeStack) -> bool {
        for stmt in &block.stmts {
            if self.stmt_has_short_circuit(stmt, secret_locals) {
                return true;
            }
        }
        false
    }

    fn expr_has_short_circuit(&self, expr: &Expr, secret_locals: &mut ScopeStack) -> bool {
        match expr {
            Expr::Block(eb) => {
                let mut inner_scope = secret_locals.push_scope();
                self.block_has_short_circuit(&eb.block, &mut inner_scope)
            }
            Expr::Unsafe(eu) => {
                let mut inner_scope = secret_locals.push_scope();
                self.block_has_short_circuit(&eu.block, &mut inner_scope)
            }
            Expr::If(eif) => {
                {
                    let mut cond_scope = secret_locals.push_scope();
                    if self.expr_has_short_circuit(&eif.cond, &mut cond_scope) {
                        return true;
                    }
                    if self.block_has_short_circuit(&eif.then_branch, &mut cond_scope) {
                        return true;
                    }
                }
                if let Some((_, else_branch)) = &eif.else_branch {
                    let mut else_scope = secret_locals.push_scope();
                    if self.expr_has_short_circuit(else_branch, &mut else_scope) {
                        return true;
                    }
                }
                false
            }
            Expr::Let(el) => {
                if self.expr_has_short_circuit(&el.expr, secret_locals) {
                    return true;
                }
                let binds_secret = self.expr_is_secret_value(&el.expr, secret_locals);
                update_secret_locals_for_pat(secret_locals, &el.pat, binds_secret);
                false
            }
            Expr::Match(em) => {
                if self.expr_has_short_circuit(&em.expr, secret_locals) {
                    return true;
                }
                let scrutinee_is_secret = self.expr_is_secret_value(&em.expr, secret_locals);
                for arm in &em.arms {
                    let mut arm_scope = secret_locals.push_scope();
                    update_secret_locals_for_pat(&mut arm_scope, &arm.pat, scrutinee_is_secret);
                    if let Some((_, guard)) = &arm.guard
                        && self.expr_has_short_circuit(guard, &mut arm_scope)
                    {
                        return true;
                    }
                    if self.expr_has_short_circuit(&arm.body, &mut arm_scope) {
                        return true;
                    }
                }
                false
            }
            Expr::Loop(el) => {
                let mut loop_scope = secret_locals.push_scope();
                self.block_has_short_circuit(&el.body, &mut loop_scope)
            }
            Expr::While(ew) => {
                let mut cond_scope = secret_locals.push_scope();
                if self.expr_has_short_circuit(&ew.cond, &mut cond_scope) {
                    return true;
                }
                self.block_has_short_circuit(&ew.body, &mut cond_scope)
            }
            Expr::ForLoop(ef) => {
                if self.expr_has_short_circuit(&ef.expr, secret_locals) {
                    return true;
                }
                let iter_is_secret = self.expr_is_secret_value(&ef.expr, secret_locals);
                let mut body_scope = secret_locals.push_scope();
                update_secret_locals_for_pat(&mut body_scope, &ef.pat, iter_is_secret);
                self.block_has_short_circuit(&ef.body, &mut body_scope)
            }
            Expr::Closure(ec) => {
                let mut closure_scope = secret_locals.push_scope();
                for pat in &ec.inputs {
                    update_secret_locals_for_pat(&mut closure_scope, pat, false);
                }
                self.expr_has_short_circuit(&ec.body, &mut closure_scope)
            }
            Expr::Assign(assign) => {
                if self.expr_has_short_circuit(&assign.left, secret_locals)
                    || self.expr_has_short_circuit(&assign.right, secret_locals)
                {
                    return true;
                }
                let rhs_is_secret = self.expr_is_secret_value(&assign.right, secret_locals);
                apply_assign_lhs_taint(secret_locals, &assign.left, rhs_is_secret);
                false
            }
            Expr::Binary(bin) => {
                if self.binary_eq_hits_secret(bin, secret_locals) {
                    return true;
                }
                self.expr_has_short_circuit(&bin.left, secret_locals)
                    || self.expr_has_short_circuit(&bin.right, secret_locals)
            }
            Expr::Call(ec) => {
                if event_is_short_circuit_method_inner(
                    AstEvent::ExprCall(ec),
                    LocalSet::Stack(secret_locals),
                    false,
                    self.source_calls,
                    self.source_fields,
                ) {
                    return true;
                }
                self.expr_has_short_circuit(&ec.func, secret_locals)
                    || ec
                        .args
                        .iter()
                        .any(|arg| self.expr_has_short_circuit(arg, secret_locals))
            }
            Expr::MethodCall(mc) => {
                if event_is_short_circuit_method_inner(
                    AstEvent::ExprMethodCall(mc),
                    LocalSet::Stack(secret_locals),
                    false,
                    self.source_calls,
                    self.source_fields,
                ) {
                    return true;
                }
                self.expr_has_short_circuit(&mc.receiver, secret_locals)
                    || mc
                        .args
                        .iter()
                        .any(|arg| self.expr_has_short_circuit(arg, secret_locals))
            }
            Expr::Paren(ep) => self.expr_has_short_circuit(&ep.expr, secret_locals),
            Expr::Group(eg) => self.expr_has_short_circuit(&eg.expr, secret_locals),
            Expr::Unary(eu) => self.expr_has_short_circuit(&eu.expr, secret_locals),
            Expr::Reference(er) => self.expr_has_short_circuit(&er.expr, secret_locals),
            Expr::Try(et) => self.expr_has_short_circuit(&et.expr, secret_locals),
            Expr::Cast(ec) => self.expr_has_short_circuit(&ec.expr, secret_locals),
            Expr::Return(er) => er
                .expr
                .as_deref()
                .is_some_and(|e| self.expr_has_short_circuit(e, secret_locals)),
            Expr::Break(eb) => eb
                .expr
                .as_deref()
                .is_some_and(|e| self.expr_has_short_circuit(e, secret_locals)),
            Expr::Field(ef) => self.expr_has_short_circuit(&ef.base, secret_locals),
            Expr::Index(ei) => {
                self.expr_has_short_circuit(&ei.expr, secret_locals)
                    || self.expr_has_short_circuit(&ei.index, secret_locals)
            }
            Expr::Tuple(et) => et
                .elems
                .iter()
                .any(|e| self.expr_has_short_circuit(e, secret_locals)),
            Expr::Array(ea) => ea
                .elems
                .iter()
                .any(|e| self.expr_has_short_circuit(e, secret_locals)),
            Expr::Macro(em) => self.macro_tokens_have_short_circuit(&em.mac.tokens, secret_locals),
            _ => self.expr_direct_short_circuit(expr, secret_locals),
        }
    }
}

pub(super) fn has_short_circuit_on_tainted_bindings(
    block: &Block,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    let mut secret_locals = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), true);
    }
    let analyzer = TaintAnalyzer::new(source_calls, source_fields, safe_ct_calls);
    analyzer.block_has_short_circuit(block, &mut secret_locals)
}

pub(super) fn has_short_circuit_on_secret_bindings(
    block: &Block,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings(block, &[], source_calls, source_fields, safe_ct_calls)
}
