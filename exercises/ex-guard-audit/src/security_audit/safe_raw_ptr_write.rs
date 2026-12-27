//! تدقيق AST لمنع الدوال الآمنة (`fn` غير `unsafe fn`) التي تقبل مؤشرات خام
//! (`*const T` / `*mut T` / `NonNull<T>` أو أسماءها المستعارة المحلية أو عبر
//! `impl Trait` / `dyn Trait` / `fn(...)` / جمل `where`) وتمرّرها إلى عمليات
//! غير آمنة داخل `unsafe { ... }`.

mod type_params;

use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, collect_pat_idents,
    walk_expanded_items,
};
use ex_ast_core::shared::{
    LocalTypeResolver, attrs_have_test_fn_attr, strip_raw_ident, unwrap_expr_parens_groups,
};
use syn::buffer::Cursor;
use syn::parse::ParseStream;
use syn::{Block, Expr, ImplItem, Item, Stmt, TraitItem, UnOp};
use type_params::sig_raw_ptr_params;

use crate::security_audit::SecurityAuditFinding;

/// كدس نطاقات خفيف (Delta / Undo Stack) لتتبّع المعرّفات الملوَّثة بمؤشر خام دون استنساخ خرائط.
struct TaintScope {
    bindings: Vec<(String, bool)>,
}

impl TaintScope {
    fn from_params(params: Vec<String>) -> Self {
        Self {
            bindings: params.into_iter().map(|p| (p, true)).collect(),
        }
    }

    fn is_tainted(&self, ident: &str) -> bool {
        self.bindings
            .iter()
            .rev()
            .find_map(|(k, v)| (k == ident).then_some(*v))
            .unwrap_or(false)
    }

    fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let mark = self.bindings.len();
        let out = f(self);
        self.bindings.truncate(mark);
        out
    }

    fn bind_pat(&mut self, pat: &syn::Pat, tainted: bool) {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            self.bindings.push((name, tainted));
        }
    }

    fn macro_has_tainted(&self, mac: &syn::Macro) -> bool {
        fn scan_cursor(mut cursor: Cursor<'_>, scope: &TaintScope) -> bool {
            while !cursor.eof() {
                if let Some((ident, next)) = cursor.ident() {
                    if scope.is_tainted(&strip_raw_ident(&ident)) {
                        return true;
                    }
                    cursor = next;
                } else if let Some((inner, _, _, next)) = cursor.any_group() {
                    if scan_cursor(inner, scope) {
                        return true;
                    }
                    cursor = next;
                } else if let Some((_, next)) = cursor.token_tree() {
                    cursor = next;
                } else {
                    break;
                }
            }
            false
        }
        mac.parse_body_with(|input: ParseStream<'_>| {
            input.step(|cursor| Ok((scan_cursor(*cursor, self), Cursor::empty())))
        })
        .unwrap_or(false)
    }

    fn expr_references_tainted(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .is_some_and(|id| self.is_tainted(&strip_raw_ident(id))),
            Expr::Paren(syn::ExprParen { expr, .. })
            | Expr::Group(syn::ExprGroup { expr, .. })
            | Expr::Unary(syn::ExprUnary { expr, .. })
            | Expr::Reference(syn::ExprReference { expr, .. })
            | Expr::Cast(syn::ExprCast { expr, .. })
            | Expr::Try(syn::ExprTry { expr, .. })
            | Expr::RawAddr(syn::ExprRawAddr { expr, .. })
            | Expr::Repeat(syn::ExprRepeat { expr, .. }) => self.expr_references_tainted(expr),
            Expr::Field(e) => self.expr_references_tainted(&e.base),
            Expr::Binary(syn::ExprBinary { left, right, .. })
            | Expr::Assign(syn::ExprAssign { left, right, .. }) => {
                self.expr_references_tainted(left) || self.expr_references_tainted(right)
            }
            Expr::Index(e) => {
                self.expr_references_tainted(&e.expr) || self.expr_references_tainted(&e.index)
            }
            Expr::Call(ec) => {
                self.expr_references_tainted(&ec.func)
                    || ec.args.iter().any(|a| self.expr_references_tainted(a))
            }
            Expr::MethodCall(mc) => {
                self.expr_references_tainted(&mc.receiver)
                    || mc.args.iter().any(|a| self.expr_references_tainted(a))
            }
            Expr::Tuple(syn::ExprTuple { elems, .. })
            | Expr::Array(syn::ExprArray { elems, .. }) => {
                elems.iter().any(|e| self.expr_references_tainted(e))
            }
            Expr::Struct(s) => {
                s.fields
                    .iter()
                    .any(|f| self.expr_references_tainted(&f.expr))
                    || s.rest
                        .as_deref()
                        .is_some_and(|r| self.expr_references_tainted(r))
            }
            Expr::Macro(em) => self.macro_has_tainted(&em.mac),
            Expr::Block(syn::ExprBlock { block, .. })
            | Expr::Unsafe(syn::ExprUnsafe { block, .. })
            | Expr::Async(syn::ExprAsync { block, .. }) => block.stmts.iter().any(|s| match s {
                Stmt::Expr(e, _) => self.expr_references_tainted(e),
                Stmt::Local(l) => l
                    .init
                    .as_ref()
                    .is_some_and(|i| self.expr_references_tainted(&i.expr)),
                Stmt::Macro(m) => self.macro_has_tainted(&m.mac),
                Stmt::Item(_) => false,
            }),
            Expr::If(ei) => {
                self.expr_references_tainted(&ei.cond)
                    || ei.then_branch.stmts.iter().any(|s| match s {
                        Stmt::Expr(e, _) => self.expr_references_tainted(e),
                        Stmt::Local(l) => l
                            .init
                            .as_ref()
                            .is_some_and(|i| self.expr_references_tainted(&i.expr)),
                        _ => false,
                    })
                    || ei
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, e)| self.expr_references_tainted(e))
            }
            Expr::Match(em) => {
                self.expr_references_tainted(&em.expr)
                    || em
                        .arms
                        .iter()
                        .any(|a| self.expr_references_tainted(&a.body))
            }
            Expr::Await(ea) => self.expr_references_tainted(&ea.base),
            Expr::Let(el) => self.expr_references_tainted(&el.expr),
            Expr::Closure(ec) => self.expr_references_tainted(&ec.body),
            _ => false,
        }
    }

    fn bind_cond_lets(&mut self, cond: &Expr) {
        match unwrap_expr_parens_groups(cond) {
            Expr::Let(el) => {
                let tainted = self.expr_references_tainted(&el.expr);
                self.bind_pat(&el.pat, tainted);
            }
            Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
                self.bind_cond_lets(&eb.left);
                self.bind_cond_lets(&eb.right);
            }
            _ => {}
        }
    }

    fn mark_assign_lhs_tainted(&mut self, lhs: &Expr) {
        match unwrap_expr_parens_groups(lhs) {
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident() {
                    self.bindings.push((strip_raw_ident(id), true));
                }
            }
            Expr::Tuple(syn::ExprTuple { elems, .. })
            | Expr::Array(syn::ExprArray { elems, .. }) => {
                for e in elems {
                    self.mark_assign_lhs_tainted(e);
                }
            }
            Expr::Field(ef) => self.mark_assign_lhs_tainted(&ef.base),
            Expr::Index(ei) => self.mark_assign_lhs_tainted(&ei.expr),
            Expr::Unary(eu) if matches!(eu.op, UnOp::Deref(_)) => {
                self.mark_assign_lhs_tainted(&eu.expr);
            }
            Expr::Reference(er) => self.mark_assign_lhs_tainted(&er.expr),
            Expr::Struct(es) => {
                for f in &es.fields {
                    self.mark_assign_lhs_tainted(&f.expr);
                }
            }
            _ => {}
        }
    }
}

fn block_uses_tainted_in_unsafe(
    block: &Block,
    in_unsafe: bool,
    scope: &mut TaintScope,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    scope.in_scope(|sub| {
        for stmt in &block.stmts {
            let hit = match stmt {
                Stmt::Local(loc) => {
                    let expr_hit = loc.init.as_ref().is_some_and(|init| {
                        expr_uses_tainted_in_unsafe(&init.expr, in_unsafe, sub, resolver)
                            || init.diverge.as_ref().is_some_and(|(_, d)| {
                                expr_uses_tainted_in_unsafe(d, in_unsafe, sub, resolver)
                            })
                    });
                    let init_tainted = loc
                        .init
                        .as_ref()
                        .is_some_and(|init| sub.expr_references_tainted(&init.expr));
                    sub.bind_pat(&loc.pat, init_tainted);
                    expr_hit
                }
                Stmt::Expr(expr, _) => expr_uses_tainted_in_unsafe(expr, in_unsafe, sub, resolver),
                Stmt::Macro(sm) => in_unsafe && sub.macro_has_tainted(&sm.mac),
                Stmt::Item(Item::Fn(nested)) if nested.sig.unsafety.is_none() => {
                    let nested_params = sig_raw_ptr_params(&nested.sig, &[], resolver);
                    if nested_params.is_empty() {
                        false
                    } else {
                        let mut nested_scope = TaintScope::from_params(nested_params);
                        block_uses_tainted_in_unsafe(
                            &nested.block,
                            in_unsafe,
                            &mut nested_scope,
                            resolver,
                        )
                    }
                }
                Stmt::Item(Item::Impl(imp)) => imp.items.iter().any(|ii| {
                    if let ImplItem::Fn(m) = ii
                        && m.sig.unsafety.is_none()
                    {
                        let mp = sig_raw_ptr_params(&m.sig, &[&imp.generics], resolver);
                        if !mp.is_empty() {
                            let mut ms = TaintScope::from_params(mp);
                            return block_uses_tainted_in_unsafe(
                                &m.block, in_unsafe, &mut ms, resolver,
                            );
                        }
                    }
                    false
                }),
                Stmt::Item(_) => false,
            };
            if hit {
                return true;
            }
        }
        false
    })
}

fn unsafe_expr_directly_uses_tainted(expr: &Expr, scope: &TaintScope) -> bool {
    match expr {
        Expr::Unary(eu)
            if matches!(eu.op, UnOp::Deref(_)) && scope.expr_references_tainted(&eu.expr) =>
        {
            true
        }
        Expr::Call(ec)
            if scope.expr_references_tainted(&ec.func)
                || ec.args.iter().any(|a| scope.expr_references_tainted(a)) =>
        {
            true
        }
        Expr::MethodCall(mc)
            if scope.expr_references_tainted(&mc.receiver)
                || mc.args.iter().any(|a| scope.expr_references_tainted(a)) =>
        {
            true
        }
        Expr::Macro(em) if scope.macro_has_tainted(&em.mac) => true,
        _ => false,
    }
}

fn propagate_call_taint(ec: &syn::ExprCall, scope: &mut TaintScope) {
    if ec.args.len() == 2
        && let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
        && let Some(last) = ep.path.segments.last()
    {
        let callee = strip_raw_ident(&last.ident);
        if callee == "replace" && scope.expr_references_tainted(&ec.args[1]) {
            scope.mark_assign_lhs_tainted(&ec.args[0]);
        } else if callee == "swap" {
            let a_tainted = scope.expr_references_tainted(&ec.args[0]);
            let b_tainted = scope.expr_references_tainted(&ec.args[1]);
            if a_tainted {
                scope.mark_assign_lhs_tainted(&ec.args[1]);
            }
            if b_tainted {
                scope.mark_assign_lhs_tainted(&ec.args[0]);
            }
        }
    }
}

fn expr_uses_tainted_in_unsafe(
    expr: &Expr,
    in_unsafe: bool,
    scope: &mut TaintScope,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    if in_unsafe && unsafe_expr_directly_uses_tainted(expr, scope) {
        return true;
    }
    match expr {
        Expr::Unsafe(eu) => block_uses_tainted_in_unsafe(&eu.block, true, scope, resolver),
        Expr::Block(eb) => block_uses_tainted_in_unsafe(&eb.block, in_unsafe, scope, resolver),
        Expr::Paren(ep) => expr_uses_tainted_in_unsafe(&ep.expr, in_unsafe, scope, resolver),
        Expr::Group(eg) => expr_uses_tainted_in_unsafe(&eg.expr, in_unsafe, scope, resolver),
        Expr::Unary(eu) => expr_uses_tainted_in_unsafe(&eu.expr, in_unsafe, scope, resolver),
        Expr::Reference(er) => expr_uses_tainted_in_unsafe(&er.expr, in_unsafe, scope, resolver),
        Expr::Cast(ec) => expr_uses_tainted_in_unsafe(&ec.expr, in_unsafe, scope, resolver),
        Expr::Try(et) => expr_uses_tainted_in_unsafe(&et.expr, in_unsafe, scope, resolver),
        Expr::Field(ef) => expr_uses_tainted_in_unsafe(&ef.base, in_unsafe, scope, resolver),
        Expr::Binary(eb) => {
            expr_uses_tainted_in_unsafe(&eb.left, in_unsafe, scope, resolver)
                || expr_uses_tainted_in_unsafe(&eb.right, in_unsafe, scope, resolver)
        }
        Expr::Assign(ea) => {
            let hit = expr_uses_tainted_in_unsafe(&ea.left, in_unsafe, scope, resolver)
                || expr_uses_tainted_in_unsafe(&ea.right, in_unsafe, scope, resolver);
            if scope.expr_references_tainted(&ea.right) {
                scope.mark_assign_lhs_tainted(&ea.left);
            }
            hit
        }
        Expr::Index(ei) => {
            expr_uses_tainted_in_unsafe(&ei.expr, in_unsafe, scope, resolver)
                || expr_uses_tainted_in_unsafe(&ei.index, in_unsafe, scope, resolver)
        }
        Expr::Call(ec) => {
            let hit = expr_uses_tainted_in_unsafe(&ec.func, in_unsafe, scope, resolver)
                || ec
                    .args
                    .iter()
                    .any(|a| expr_uses_tainted_in_unsafe(a, in_unsafe, scope, resolver));
            propagate_call_taint(ec, scope);
            hit
        }
        Expr::MethodCall(mc) => {
            expr_uses_tainted_in_unsafe(&mc.receiver, in_unsafe, scope, resolver)
                || mc
                    .args
                    .iter()
                    .any(|a| expr_uses_tainted_in_unsafe(a, in_unsafe, scope, resolver))
        }
        Expr::If(ei) => {
            expr_uses_tainted_in_unsafe(&ei.cond, in_unsafe, scope, resolver)
                || scope.in_scope(|then_scope| {
                    then_scope.bind_cond_lets(&ei.cond);
                    block_uses_tainted_in_unsafe(&ei.then_branch, in_unsafe, then_scope, resolver)
                })
                || ei.else_branch.as_ref().is_some_and(|(_, e)| {
                    expr_uses_tainted_in_unsafe(e, in_unsafe, scope, resolver)
                })
        }
        Expr::Let(el) => expr_uses_tainted_in_unsafe(&el.expr, in_unsafe, scope, resolver),
        Expr::While(ew) => {
            expr_uses_tainted_in_unsafe(&ew.cond, in_unsafe, scope, resolver)
                || scope.in_scope(|body_scope| {
                    body_scope.bind_cond_lets(&ew.cond);
                    block_uses_tainted_in_unsafe(&ew.body, in_unsafe, body_scope, resolver)
                })
        }
        Expr::ForLoop(ef) => {
            let iter_tainted = scope.expr_references_tainted(&ef.expr);
            expr_uses_tainted_in_unsafe(&ef.expr, in_unsafe, scope, resolver)
                || scope.in_scope(|body_scope| {
                    body_scope.bind_pat(&ef.pat, iter_tainted);
                    block_uses_tainted_in_unsafe(&ef.body, in_unsafe, body_scope, resolver)
                })
        }
        Expr::Async(ea) => block_uses_tainted_in_unsafe(&ea.block, in_unsafe, scope, resolver),
        Expr::Await(ea) => expr_uses_tainted_in_unsafe(&ea.base, in_unsafe, scope, resolver),
        Expr::Loop(el) => block_uses_tainted_in_unsafe(&el.body, in_unsafe, scope, resolver),
        Expr::Match(em) => {
            expr_uses_tainted_in_unsafe(&em.expr, in_unsafe, scope, resolver)
                || em.arms.iter().any(|arm| {
                    let scrut_tainted = scope.expr_references_tainted(&em.expr);
                    scope.in_scope(|arm_scope| {
                        arm_scope.bind_pat(&arm.pat, scrut_tainted);
                        arm.guard.as_ref().is_some_and(|(_, g)| {
                            expr_uses_tainted_in_unsafe(g, in_unsafe, arm_scope, resolver)
                        }) || expr_uses_tainted_in_unsafe(&arm.body, in_unsafe, arm_scope, resolver)
                    })
                })
        }
        Expr::Closure(ec) => expr_uses_tainted_in_unsafe(&ec.body, in_unsafe, scope, resolver),
        Expr::Tuple(syn::ExprTuple { elems, .. }) | Expr::Array(syn::ExprArray { elems, .. }) => {
            elems
                .iter()
                .any(|e| expr_uses_tainted_in_unsafe(e, in_unsafe, scope, resolver))
        }
        Expr::Repeat(er) => {
            expr_uses_tainted_in_unsafe(&er.expr, in_unsafe, scope, resolver)
                || expr_uses_tainted_in_unsafe(&er.len, in_unsafe, scope, resolver)
        }
        Expr::Struct(es) => {
            es.fields
                .iter()
                .any(|f| expr_uses_tainted_in_unsafe(&f.expr, in_unsafe, scope, resolver))
                || es
                    .rest
                    .as_deref()
                    .is_some_and(|r| expr_uses_tainted_in_unsafe(r, in_unsafe, scope, resolver))
        }
        Expr::Return(syn::ExprReturn { expr, .. }) | Expr::Break(syn::ExprBreak { expr, .. }) => {
            expr.as_deref()
                .is_some_and(|e| expr_uses_tainted_in_unsafe(e, in_unsafe, scope, resolver))
        }
        _ => false,
    }
}

fn fn_is_skipped(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    attrs_is_false_in_prod(attrs)
        || attrs_have_test_fn_attr(attrs)
        || (skip_cfg_test && attrs_is_test_only(attrs))
}

fn check_safe_fn(
    sig: &syn::Signature,
    enclosing: &[&syn::Generics],
    attrs: &[syn::Attribute],
    block: &Block,
    skip_cfg_test: bool,
    resolver: &LocalTypeResolver<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if sig.unsafety.is_some() || fn_is_skipped(attrs, skip_cfg_test) {
        return;
    }
    let raw_ptr_params = sig_raw_ptr_params(sig, enclosing, resolver);
    if raw_ptr_params.is_empty() {
        return;
    }
    let mut scope = TaintScope::from_params(raw_ptr_params);
    if block_uses_tainted_in_unsafe(block, false, &mut scope, resolver) {
        let name = sig.ident.to_string();
        findings.push(SecurityAuditFinding {
            audit: "safe_raw_ptr_write",
            kind: "safe_raw_ptr_write",
            line: sig.ident.span().start().line.max(1),
            detail: format!(
                "safe-raw-ptr-write lint: safe `fn {name}` accepts a caller-supplied raw pointer (`*const T` / `*mut T` / `NonNull<T>`) and performs raw-pointer dereference/write/copy/offset inside `unsafe {{ ... }}`; either mark the function `unsafe fn` with a `# Safety` contract or accept a safe slice/reference (e.g. `&mut [MaybeUninit<u8>]`)"
            ),
            item_name: name,
        });
    }
}

/// يدقّق الدوال الآمنة لاكتشاف أي دالة تقبل مؤشرًا خامًا وتفكّ إشارته أو تمرّره إلى عملية غير آمنة داخل `unsafe { ... }`.
#[must_use]
pub fn audit_safe_raw_ptr_write(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let resolver = parsed.local_type_resolver();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut findings = Vec::new();
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Fn(f) => check_safe_fn(
            &f.sig,
            &[],
            &f.attrs,
            &f.block,
            skip_cfg_test,
            resolver,
            &mut findings,
        ),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_safe_fn(
                        &m.sig,
                        &[&imp.generics],
                        &m.attrs,
                        &m.block,
                        skip_cfg_test,
                        resolver,
                        &mut findings,
                    );
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    check_safe_fn(
                        &m.sig,
                        &[&tr.generics],
                        &m.attrs,
                        block,
                        skip_cfg_test,
                        resolver,
                        &mut findings,
                    );
                }
            }
        }
        _ => {}
    });
    findings
}
