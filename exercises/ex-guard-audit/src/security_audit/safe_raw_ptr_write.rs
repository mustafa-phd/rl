//! تدقيق AST لمنع الدوال الآمنة (`fn` غير `unsafe fn`) التي تقبل مؤشرات خام
//! (`*const T` / `*mut T` / `NonNull<T>` أو أسماءها المستعارة المحلية أو عبر
//! `impl Trait` / `dyn Trait` / `fn(...)` / جمل `where`) وتمرّرها إلى عمليات
//! غير آمنة داخل `unsafe { ... }`.

use std::collections::HashSet;

use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, collect_pat_idents,
    walk_expanded_items,
};
use ex_ast_core::shared::{
    LocalTypeResolver, attrs_have_test_fn_attr, strip_raw_ident, unwrap_type_parens_groups,
};
use proc_macro2::{TokenStream, TokenTree};
use syn::{
    Block, Expr, FnArg, GenericArgument, ImplItem, Item, PathArguments, ReturnType, Stmt,
    TraitItem, Type, TypeParamBound, UnOp,
};

use crate::security_audit::SecurityAuditFinding;

fn bound_contains_raw_ptr(
    bound: &TypeParamBound,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    let TypeParamBound::Trait(tb) = bound else {
        return false;
    };
    tb.path.segments.iter().any(|seg| match &seg.arguments {
        PathArguments::None => false,
        PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
            GenericArgument::Type(t) => type_contains_raw_ptr(t, resolver, visiting),
            GenericArgument::AssocType(at) => type_contains_raw_ptr(&at.ty, resolver, visiting),
            _ => false,
        }),
        PathArguments::Parenthesized(p) => {
            p.inputs
                .iter()
                .any(|t| type_contains_raw_ptr(t, resolver, visiting))
                || matches!(
                    &p.output,
                    ReturnType::Type(_, ret) if type_contains_raw_ptr(ret, resolver, visiting)
                )
        }
    })
}

fn type_contains_raw_ptr(
    ty: &Type,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    resolver.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
        Type::Ptr(_) => true,
        Type::Reference(r) => type_contains_raw_ptr(&r.elem, resolver, v),
        Type::Slice(s) => type_contains_raw_ptr(&s.elem, resolver, v),
        Type::Array(a) => type_contains_raw_ptr(&a.elem, resolver, v),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_raw_ptr(e, resolver, v)),
        Type::BareFn(bf) => {
            bf.inputs
                .iter()
                .any(|a| type_contains_raw_ptr(&a.ty, resolver, v))
                || matches!(
                    &bf.output,
                    ReturnType::Type(_, ret) if type_contains_raw_ptr(ret, resolver, v)
                )
        }
        Type::ImplTrait(it) => it
            .bounds
            .iter()
            .any(|b| bound_contains_raw_ptr(b, resolver, v)),
        Type::TraitObject(to) => to
            .bounds
            .iter()
            .any(|b| bound_contains_raw_ptr(b, resolver, v)),
        Type::Path(tp) => {
            if resolver.qself_matches(tp, v, &mut |q, qv| type_contains_raw_ptr(q, resolver, qv)) {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                strip_raw_ident(&seg.ident) == "NonNull"
                    || match &seg.arguments {
                        PathArguments::None => false,
                        PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                            GenericArgument::Type(arg_ty) => {
                                type_contains_raw_ptr(arg_ty, resolver, v)
                            }
                            GenericArgument::AssocType(at) => {
                                type_contains_raw_ptr(&at.ty, resolver, v)
                            }
                            _ => false,
                        }),
                        PathArguments::Parenthesized(p) => {
                            p.inputs.iter().any(|t| type_contains_raw_ptr(t, resolver, v))
                                || matches!(
                                    &p.output,
                                    ReturnType::Type(_, ret) if type_contains_raw_ptr(ret, resolver, v)
                                )
                        }
                    }
            })
        }
        _ => false,
    })
}

fn raw_ptr_generic_type_params(
    generics: &syn::Generics,
    resolver: &LocalTypeResolver<'_>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    for param in &generics.params {
        if let syn::GenericParam::Type(tp) = param {
            let mut visiting = HashSet::new();
            let has_ptr = tp
                .default
                .as_ref()
                .is_some_and(|d| type_contains_raw_ptr(d, resolver, &mut visiting))
                || tp
                    .bounds
                    .iter()
                    .any(|b| bound_contains_raw_ptr(b, resolver, &mut visiting));
            if has_ptr {
                out.insert(strip_raw_ident(&tp.ident));
            }
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let syn::WherePredicate::Type(pt) = pred {
                let mut visiting = HashSet::new();
                let bounds_have_ptr = pt
                    .bounds
                    .iter()
                    .any(|b| bound_contains_raw_ptr(b, resolver, &mut visiting));
                if bounds_have_ptr
                    && let Type::Path(tp) = unwrap_type_parens_groups(&pt.bounded_ty)
                    && tp.qself.is_none()
                    && let Some(id) = tp.path.get_ident()
                {
                    out.insert(strip_raw_ident(id));
                }
            }
        }
    }
    out
}

fn type_mentions_any_param(ty: &Type, params: &HashSet<String>) -> bool {
    if params.is_empty() {
        return false;
    }
    match unwrap_type_parens_groups(ty) {
        Type::Reference(r) => type_mentions_any_param(&r.elem, params),
        Type::Slice(s) => type_mentions_any_param(&s.elem, params),
        Type::Array(a) => type_mentions_any_param(&a.elem, params),
        Type::Tuple(t) => t.elems.iter().any(|e| type_mentions_any_param(e, params)),
        Type::Path(tp) => {
            if tp.qself.is_none()
                && let Some(id) = tp.path.get_ident()
                && params.contains(&strip_raw_ident(id))
            {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                matches!(
                    &seg.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|a| matches!(a, GenericArgument::Type(t) if type_mentions_any_param(t, params)))
                )
            })
        }
        _ => false,
    }
}

fn sig_raw_ptr_params(sig: &syn::Signature, resolver: &LocalTypeResolver<'_>) -> Vec<String> {
    let generic_ptr_params = raw_ptr_generic_type_params(&sig.generics, resolver);
    let mut tainted = Vec::new();
    for arg in &sig.inputs {
        match arg {
            FnArg::Typed(pt) => {
                let mut visiting = HashSet::new();
                if type_contains_raw_ptr(&pt.ty, resolver, &mut visiting)
                    || type_mentions_any_param(&pt.ty, &generic_ptr_params)
                {
                    collect_pat_idents(&pt.pat, &mut tainted);
                }
            }
            FnArg::Receiver(r) => {
                let mut visiting = HashSet::new();
                if type_contains_raw_ptr(&r.ty, resolver, &mut visiting) {
                    tainted.push("self".to_owned());
                }
            }
        }
    }
    tainted
}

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

    fn token_stream_has_tainted(&self, ts: &TokenStream) -> bool {
        fn scan(ts: TokenStream, scope: &TaintScope) -> bool {
            for tt in ts {
                match tt {
                    TokenTree::Ident(id) if scope.is_tainted(&strip_raw_ident(&id)) => {
                        return true;
                    }
                    TokenTree::Group(g) if scan(g.stream(), scope) => return true,
                    _ => {}
                }
            }
            false
        }
        scan(ts.clone(), self)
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
            Expr::Macro(em) => self.token_stream_has_tainted(&em.mac.tokens),
            Expr::Block(syn::ExprBlock { block, .. })
            | Expr::Unsafe(syn::ExprUnsafe { block, .. }) => block.stmts.iter().any(|s| match s {
                Stmt::Expr(e, _) => self.expr_references_tainted(e),
                Stmt::Local(l) => l
                    .init
                    .as_ref()
                    .is_some_and(|i| self.expr_references_tainted(&i.expr)),
                Stmt::Macro(m) => self.token_stream_has_tainted(&m.mac.tokens),
                Stmt::Item(_) => false,
            }),
            Expr::If(ei) => {
                self.expr_references_tainted(&ei.cond)
                    || ei.then_branch.stmts.iter().any(|s| match s {
                        Stmt::Expr(e, _) => self.expr_references_tainted(e),
                        _ => false,
                    })
                    || ei
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, e)| self.expr_references_tainted(e))
            }
            Expr::Closure(ec) => self.expr_references_tainted(&ec.body),
            _ => false,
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
                Stmt::Macro(sm) => in_unsafe && sub.token_stream_has_tainted(&sm.mac.tokens),
                Stmt::Item(Item::Fn(nested)) if nested.sig.unsafety.is_none() => {
                    let nested_params = sig_raw_ptr_params(&nested.sig, resolver);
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
                        let mp = sig_raw_ptr_params(&m.sig, resolver);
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

fn expr_uses_tainted_in_unsafe(
    expr: &Expr,
    in_unsafe: bool,
    scope: &mut TaintScope,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    if in_unsafe {
        match expr {
            Expr::Unary(eu)
                if matches!(eu.op, UnOp::Deref(_)) && scope.expr_references_tainted(&eu.expr) =>
            {
                return true;
            }
            Expr::Call(ec)
                if scope.expr_references_tainted(&ec.func)
                    || ec.args.iter().any(|a| scope.expr_references_tainted(a)) =>
            {
                return true;
            }
            Expr::MethodCall(mc)
                if scope.expr_references_tainted(&mc.receiver)
                    || mc.args.iter().any(|a| scope.expr_references_tainted(a)) =>
            {
                return true;
            }
            Expr::Macro(em) if scope.token_stream_has_tainted(&em.mac.tokens) => return true,
            _ => {}
        }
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
            expr_uses_tainted_in_unsafe(&ea.left, in_unsafe, scope, resolver)
                || expr_uses_tainted_in_unsafe(&ea.right, in_unsafe, scope, resolver)
        }
        Expr::Index(ei) => {
            expr_uses_tainted_in_unsafe(&ei.expr, in_unsafe, scope, resolver)
                || expr_uses_tainted_in_unsafe(&ei.index, in_unsafe, scope, resolver)
        }
        Expr::Call(ec) => {
            expr_uses_tainted_in_unsafe(&ec.func, in_unsafe, scope, resolver)
                || ec
                    .args
                    .iter()
                    .any(|a| expr_uses_tainted_in_unsafe(a, in_unsafe, scope, resolver))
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
                || block_uses_tainted_in_unsafe(&ei.then_branch, in_unsafe, scope, resolver)
                || ei.else_branch.as_ref().is_some_and(|(_, e)| {
                    expr_uses_tainted_in_unsafe(e, in_unsafe, scope, resolver)
                })
        }
        Expr::Let(el) => expr_uses_tainted_in_unsafe(&el.expr, in_unsafe, scope, resolver),
        Expr::While(ew) => {
            expr_uses_tainted_in_unsafe(&ew.cond, in_unsafe, scope, resolver)
                || block_uses_tainted_in_unsafe(&ew.body, in_unsafe, scope, resolver)
        }
        Expr::ForLoop(ef) => {
            expr_uses_tainted_in_unsafe(&ef.expr, in_unsafe, scope, resolver)
                || block_uses_tainted_in_unsafe(&ef.body, in_unsafe, scope, resolver)
        }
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
    attrs: &[syn::Attribute],
    block: &Block,
    skip_cfg_test: bool,
    resolver: &LocalTypeResolver<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if sig.unsafety.is_some() || fn_is_skipped(attrs, skip_cfg_test) {
        return;
    }
    let raw_ptr_params = sig_raw_ptr_params(sig, resolver);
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
    let resolver = LocalTypeResolver::from_file(parsed.file());
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut findings = Vec::new();
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Fn(f) => check_safe_fn(
            &f.sig,
            &f.attrs,
            &f.block,
            skip_cfg_test,
            &resolver,
            &mut findings,
        ),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_safe_fn(
                        &m.sig,
                        &m.attrs,
                        &m.block,
                        skip_cfg_test,
                        &resolver,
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
                        &m.attrs,
                        block,
                        skip_cfg_test,
                        &resolver,
                        &mut findings,
                    );
                }
            }
        }
        _ => {}
    });
    findings
}
