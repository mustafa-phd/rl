//! فحص المقارنات قصيرة الدائرة على المعرّفات والأسرار مع تتبّع النطاقات المتداخلة عبر `ScopeStack`
//! بصفر نسخ للـ `Vec` وتراجع تلقائي O(1) عند الخروج من كل نطاق.

use std::ops::ControlFlow;

use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, ExprCall, ExprField, ExprPath, Member, Pat, Stmt};

use super::macros::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use super::walker::{AstEvent, CallCounter, ScopeStack, any_in_expr};
use super::{collect_pat_idents, path_ends_with, unwrap_transparent_expr};

fn expr_is_len_call(expr: &Expr) -> bool {
    matches!(unwrap_transparent_expr(expr), Expr::MethodCall(mc) if mc.method == "len" && mc.args.is_empty())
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
            } else if matches!(
                mc.method.to_string().as_str(),
                "as_slice" | "as_bytes" | "as_ref"
            ) {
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
            } else if matches!(
                mc.method.to_string().as_str(),
                "as_slice" | "as_bytes" | "as_ref"
            ) {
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
            } else if matches!(
                mc.method.to_string().as_str(),
                "as_slice" | "as_bytes" | "as_ref"
            ) {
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
            matches!(node.method.to_string().as_str(), "eq" | "all" | "any")
                && (expr_matches(&node.receiver) || node.args.iter().any(expr_matches))
        }
        AstEvent::ExprCall(node) => {
            let is_partial_eq = match node.func.as_ref() {
                Expr::Path(ep) => {
                    path_ends_with(&ep.path, &["PartialEq", "eq"])
                        || (ep.qself.is_some()
                            && ep.path.segments.last().is_some_and(|s| s.ident == "eq")
                            && ep.path.segments.iter().any(|s| s.ident == "PartialEq"))
                }
                _ => false,
            };
            is_partial_eq && node.args.iter().any(expr_matches)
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

fn expr_is_secret_value(
    expr: &Expr,
    secret_locals: &ScopeStack,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    let rhs_uses_source = expr_references_secret(
        expr,
        LocalSet::Stack(secret_locals),
        source_calls,
        source_fields,
    );
    let is_safe_ct_or_len = expr_contains_any_call(expr, safe_ct_calls) || expr_is_len_call(expr);
    rhs_uses_source && !is_safe_ct_or_len
}

fn update_secret_locals_for_pat(secret_locals: &mut ScopeStack, pat: &Pat, binds_secret: bool) {
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    for name in names {
        secret_locals.bind(name, binds_secret);
    }
}

fn expr_direct_short_circuit_on_secrets(
    expr: &Expr,
    secret_locals: &ScopeStack,
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    any_in_expr(expr, |ev| {
        if let AstEvent::ExprBinary(node) = ev
            && matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
        {
            let hits_local = expr_target_plain_ident(&node.left)
                .is_some_and(|id| secret_locals.is_ident_active(id))
                || expr_target_plain_ident(&node.right)
                    .is_some_and(|id| secret_locals.is_ident_active(id));
            let hits_field = source_fields.iter().any(|&field| {
                expr_targets_ident(&node.left, field, true)
                    || expr_targets_ident(&node.right, field, true)
            });
            let hits_call = source_calls.iter().any(|&callee| {
                expr_targets_call(&node.left, callee) || expr_targets_call(&node.right, callee)
            });
            if hits_local || hits_field || hits_call {
                return true;
            }
        }
        event_is_short_circuit_method_inner(
            ev,
            LocalSet::Stack(secret_locals),
            false,
            source_calls,
            source_fields,
        )
    })
}

pub(super) fn has_short_circuit_on_secret_bindings(
    block: &Block,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    let mut secret_locals = ScopeStack::new();
    block_has_short_circuit_on_secrets(
        block,
        &mut secret_locals,
        source_calls,
        source_fields,
        safe_ct_calls,
    )
}

fn macro_tokens_have_short_circuit_on_secrets(
    tokens: &proc_macro2::TokenStream,
    secret_locals: &mut ScopeStack,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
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
                MacroTokenItem::Expr(expr) => expr_has_short_circuit_on_secrets_scoped(
                    expr,
                    &mut macro_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ),
                MacroTokenItem::Stmt(stmt) => stmt_has_short_circuit_on_secrets(
                    stmt,
                    &mut macro_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ),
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

fn stmt_has_short_circuit_on_secrets(
    stmt: &Stmt,
    secret_locals: &mut ScopeStack,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    match stmt {
        Stmt::Local(local) => {
            if let Some(init) = &local.init {
                if expr_has_short_circuit_on_secrets_scoped(
                    &init.expr,
                    secret_locals,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
                if let Some((_, diverge)) = &init.diverge {
                    let mut diverge_scope = secret_locals.push_scope();
                    if expr_has_short_circuit_on_secrets_scoped(
                        diverge,
                        &mut diverge_scope,
                        source_calls,
                        source_fields,
                        safe_ct_calls,
                    ) {
                        return true;
                    }
                }
            }
            let binds_secret = local.init.as_ref().is_some_and(|init| {
                expr_is_secret_value(
                    &init.expr,
                    secret_locals,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                )
            });
            update_secret_locals_for_pat(secret_locals, &local.pat, binds_secret);
            false
        }
        Stmt::Expr(expr, _) => expr_has_short_circuit_on_secrets_scoped(
            expr,
            secret_locals,
            source_calls,
            source_fields,
            safe_ct_calls,
        ),
        Stmt::Macro(m) => macro_tokens_have_short_circuit_on_secrets(
            &m.mac.tokens,
            secret_locals,
            source_calls,
            source_fields,
            safe_ct_calls,
        ),
        Stmt::Item(_) => false,
    }
}

fn block_has_short_circuit_on_secrets(
    block: &Block,
    secret_locals: &mut ScopeStack,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    for stmt in &block.stmts {
        if stmt_has_short_circuit_on_secrets(
            stmt,
            secret_locals,
            source_calls,
            source_fields,
            safe_ct_calls,
        ) {
            return true;
        }
    }
    false
}

fn collect_if_let_secret_bindings(
    cond: &Expr,
    scope: &mut ScopeStack,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) {
    match cond {
        Expr::Let(expr_let) => {
            let binds_secret = expr_is_secret_value(
                &expr_let.expr,
                scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            update_secret_locals_for_pat(scope, &expr_let.pat, binds_secret);
        }
        Expr::Binary(bin) if matches!(bin.op, BinOp::And(_)) => {
            collect_if_let_secret_bindings(
                &bin.left,
                scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            collect_if_let_secret_bindings(
                &bin.right,
                scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
        }
        Expr::Paren(p) => collect_if_let_secret_bindings(
            &p.expr,
            scope,
            source_calls,
            source_fields,
            safe_ct_calls,
        ),
        Expr::Group(g) => collect_if_let_secret_bindings(
            &g.expr,
            scope,
            source_calls,
            source_fields,
            safe_ct_calls,
        ),
        _ => {}
    }
}

fn expr_has_short_circuit_on_secrets_scoped(
    expr: &Expr,
    secret_locals: &mut ScopeStack,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    match expr {
        Expr::Block(eb) => {
            let mut inner_scope = secret_locals.push_scope();
            block_has_short_circuit_on_secrets(
                &eb.block,
                &mut inner_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::Unsafe(eu) => {
            let mut inner_scope = secret_locals.push_scope();
            block_has_short_circuit_on_secrets(
                &eu.block,
                &mut inner_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::If(eif) => {
            {
                let mut cond_scope = secret_locals.push_scope();
                if expr_has_short_circuit_on_secrets_scoped(
                    &eif.cond,
                    &mut cond_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
                collect_if_let_secret_bindings(
                    &eif.cond,
                    &mut cond_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                );
                if block_has_short_circuit_on_secrets(
                    &eif.then_branch,
                    &mut cond_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
            }
            if let Some((_, else_branch)) = &eif.else_branch {
                let mut else_scope = secret_locals.push_scope();
                if expr_has_short_circuit_on_secrets_scoped(
                    else_branch,
                    &mut else_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
            }
            false
        }
        Expr::Match(em) => {
            if expr_has_short_circuit_on_secrets_scoped(
                &em.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            let scrutinee_is_secret = expr_is_secret_value(
                &em.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            for arm in &em.arms {
                let mut arm_scope = secret_locals.push_scope();
                update_secret_locals_for_pat(&mut arm_scope, &arm.pat, scrutinee_is_secret);
                if let Some((_, guard)) = &arm.guard
                    && expr_has_short_circuit_on_secrets_scoped(
                        guard,
                        &mut arm_scope,
                        source_calls,
                        source_fields,
                        safe_ct_calls,
                    )
                {
                    return true;
                }
                if expr_has_short_circuit_on_secrets_scoped(
                    &arm.body,
                    &mut arm_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
            }
            false
        }
        Expr::Loop(el) => {
            let mut loop_scope = secret_locals.push_scope();
            block_has_short_circuit_on_secrets(
                &el.body,
                &mut loop_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::While(ew) => {
            let mut cond_scope = secret_locals.push_scope();
            if expr_has_short_circuit_on_secrets_scoped(
                &ew.cond,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            collect_if_let_secret_bindings(
                &ew.cond,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            block_has_short_circuit_on_secrets(
                &ew.body,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::ForLoop(ef) => {
            if expr_has_short_circuit_on_secrets_scoped(
                &ef.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            let iter_is_secret = expr_is_secret_value(
                &ef.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            let mut body_scope = secret_locals.push_scope();
            update_secret_locals_for_pat(&mut body_scope, &ef.pat, iter_is_secret);
            block_has_short_circuit_on_secrets(
                &ef.body,
                &mut body_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::Closure(ec) => {
            let mut closure_scope = secret_locals.push_scope();
            for pat in &ec.inputs {
                update_secret_locals_for_pat(&mut closure_scope, pat, false);
            }
            expr_has_short_circuit_on_secrets_scoped(
                &ec.body,
                &mut closure_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::Macro(em) => macro_tokens_have_short_circuit_on_secrets(
            &em.mac.tokens,
            secret_locals,
            source_calls,
            source_fields,
            safe_ct_calls,
        ),
        _ => expr_direct_short_circuit_on_secrets(expr, secret_locals, source_calls, source_fields),
    }
}
