//! Scoped tracker for fallible `try_new` / `try_with_capacity` constructor results
//! (including `Self::try_new`, `Self::try_with_capacity`, `KeyedTtlStore::try_new`,
//! `KeyBlinder::try_new`, and any `Type::try_new`) unwrapped via `.unwrap()`,
//! `.expect()`, or `.unwrap_unchecked()` either directly or through local bindings.

use std::borrow::Cow;

use ex_ast_core::ast::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use syn::{Block, Expr, ImplItem, Item, Pat, Stmt, TraitItem};

use super::{is_skipped_prod_attrs, line_of, walk_items_prod};
use crate::security_audit::SecurityAuditFinding;

fn is_fallible_ctor_name(name: &str) -> bool {
    matches!(name, "try_new" | "try_with_capacity")
}

fn expr_is_ttl_try_new_call(expr: &Expr) -> Option<String> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Call(ec) => {
                let Expr::Path(ep) = ec.func.as_ref() else {
                    return None;
                };
                let n = ep.path.segments.len();
                if n == 0 {
                    return None;
                }
                let fn_name =
                    ex_ast_core::shared::with_raw_ident(&ep.path.segments[n - 1].ident, |name| {
                        is_fallible_ctor_name(name).then(|| name.to_string())
                    })?;
                if n >= 2 {
                    let ty_name = ex_ast_core::shared::with_raw_ident(
                        &ep.path.segments[n - 2].ident,
                        str::to_string,
                    );
                    return Some(format!("{ty_name}::{fn_name}"));
                }
                if ep.qself.is_some() {
                    return Some(format!("<_>::{fn_name}"));
                }
                return None;
            }
            _ => return None,
        }
    }
}

fn lookup_ttl_binding<'a>(
    bindings: &'a [(String, Option<String>)],
    ident: &syn::Ident,
) -> Option<&'a str> {
    for (name, val) in bindings.iter().rev() {
        if ident == name {
            return val.as_deref();
        }
    }
    None
}

use ex_ast_core::shared::pat_single_ident;

fn shadow_pat_idents(pat: &Pat, bindings: &mut Vec<(String, Option<String>)>) {
    match pat {
        Pat::Ident(pi) => {
            bindings.push((ex_ast_core::shared::ident_to_owned(&pi.ident), None));
            if let Some((_, sub)) = &pi.subpat {
                shadow_pat_idents(sub, bindings);
            }
        }
        Pat::Type(pt) => shadow_pat_idents(&pt.pat, bindings),
        Pat::Paren(pp) => shadow_pat_idents(&pp.pat, bindings),
        Pat::Reference(pr) => shadow_pat_idents(&pr.pat, bindings),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                shadow_pat_idents(elem, bindings);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                shadow_pat_idents(elem, bindings);
            }
        }
        Pat::Struct(ps) => {
            for fp in &ps.fields {
                shadow_pat_idents(&fp.pat, bindings);
            }
        }
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                shadow_pat_idents(elem, bindings);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                shadow_pat_idents(case, bindings);
            }
        }
        _ => {}
    }
}

fn expr_ttl_try_new_source<'a>(
    expr: &Expr,
    bindings: &'a [(String, Option<String>)],
) -> Option<Cow<'a, str>> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Reference(r) => cur = &r.expr,
            Expr::Block(eb) if eb.block.stmts.len() == 1 => {
                if let Some(Stmt::Expr(tail, None)) = eb.block.stmts.first() {
                    cur = tail;
                } else {
                    return None;
                }
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                return ep
                    .path
                    .get_ident()
                    .and_then(|id| lookup_ttl_binding(bindings, id))
                    .map(Cow::Borrowed);
            }
            _ => return expr_is_ttl_try_new_call(cur).map(Cow::Owned),
        }
    }
}

fn scan_ttl_try_new_in_block(
    block: &Block,
    bindings: &mut Vec<(String, Option<String>)>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let cp = bindings.len();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) if !is_skipped_prod_attrs(&loc.attrs) => {
                if let Some(init) = &loc.init {
                    scan_ttl_try_new_in_expr(&init.expr, bindings, findings);
                    if let Some((_, diverge)) = &init.diverge {
                        scan_ttl_try_new_in_expr(diverge, bindings, findings);
                    }
                }
                let src = loc
                    .init
                    .as_ref()
                    .and_then(|i| expr_ttl_try_new_source(&i.expr, bindings))
                    .map(Cow::into_owned);
                if let Some((ident, _)) = pat_single_ident(&loc.pat) {
                    bindings.push((ident.to_string(), src));
                } else {
                    shadow_pat_idents(&loc.pat, bindings);
                }
            }
            Stmt::Expr(expr, _) => scan_ttl_try_new_in_expr(expr, bindings, findings),
            Stmt::Item(item) => {
                scan_ttl_try_new_in_items(std::slice::from_ref(item), findings);
            }
            Stmt::Macro(sm) if !is_skipped_prod_attrs(&sm.attrs) => {
                scan_ttl_try_new_in_macro(&sm.mac, bindings, findings);
            }
            _ => {}
        }
    }
    bindings.truncate(cp);
}

fn scan_ttl_try_new_in_macro(
    mac: &syn::Macro,
    bindings: &mut Vec<(String, Option<String>)>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let _ = walk_macro_tokens(mac, MacroWalkOptions::FULL, &mut |item| {
        match item {
            MacroTokenItem::Expr(expr) => scan_ttl_try_new_in_expr(expr, bindings, findings),
            MacroTokenItem::Block(block) => scan_ttl_try_new_in_block(&block, bindings, findings),
            MacroTokenItem::Stmt(stmt) => match *stmt {
                Stmt::Expr(expr, _) => scan_ttl_try_new_in_expr(&expr, bindings, findings),
                Stmt::Item(it) => scan_ttl_try_new_in_items(std::slice::from_ref(&it), findings),
                Stmt::Local(loc) if !is_skipped_prod_attrs(&loc.attrs) => {
                    if let Some(init) = loc.init {
                        scan_ttl_try_new_in_expr(&init.expr, bindings, findings);
                        if let Some((_, div)) = init.diverge {
                            scan_ttl_try_new_in_expr(&div, bindings, findings);
                        }
                    }
                }
                Stmt::Macro(sm) if !is_skipped_prod_attrs(&sm.attrs) => {
                    scan_ttl_try_new_in_macro(&sm.mac, bindings, findings);
                }
                _ => {}
            },
            MacroTokenItem::File(file) => scan_ttl_try_new_in_items(&file.items, findings),
            MacroTokenItem::TokenTrees(_) => {}
        }
        std::ops::ControlFlow::Continue(())
    });
}

fn scan_ttl_try_new_in_expr(
    expr: &Expr,
    bindings: &mut Vec<(String, Option<String>)>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match expr {
        Expr::MethodCall(mc) => {
            scan_ttl_try_new_in_expr(&mc.receiver, bindings, findings);
            for arg in &mc.args {
                scan_ttl_try_new_in_expr(arg, bindings, findings);
            }
            ex_ast_core::shared::with_stripped_ident(&mc.method, |m| {
                if matches!(m, "unwrap" | "expect" | "unwrap_unchecked")
                    && let Some(ctor) = expr_ttl_try_new_source(&mc.receiver, bindings)
                {
                    findings.push(SecurityAuditFinding {
                        line: line_of(mc.method.span()),
                        kind: "ttl_try_new_unwrap_expect",
                        item_name: format!("{ctor}.{m}"),
                        detail: format!(
                            "TTL store constructor `{ctor}` must not chain `.{m}()` in production code"
                        ),
                        audit: "ttl_store_hygiene",
                    });
                }
            });
        }
        Expr::Call(ec) => {
            scan_ttl_try_new_in_expr(&ec.func, bindings, findings);
            for arg in &ec.args {
                scan_ttl_try_new_in_expr(arg, bindings, findings);
            }
        }
        Expr::Block(eb) => scan_ttl_try_new_in_block(&eb.block, bindings, findings),
        Expr::Unsafe(eu) => scan_ttl_try_new_in_block(&eu.block, bindings, findings),
        Expr::Async(ea) => scan_ttl_try_new_in_block(&ea.block, bindings, findings),
        Expr::Const(ec) => scan_ttl_try_new_in_block(&ec.block, bindings, findings),
        Expr::TryBlock(et) => scan_ttl_try_new_in_block(&et.block, bindings, findings),
        Expr::If(eif) => {
            let cp = bindings.len();
            scan_ttl_try_new_in_expr(&eif.cond, bindings, findings);
            scan_ttl_try_new_in_block(&eif.then_branch, bindings, findings);
            bindings.truncate(cp);
            if let Some((_, eb)) = &eif.else_branch {
                scan_ttl_try_new_in_expr(eb, bindings, findings);
            }
        }
        Expr::Match(em) => {
            scan_ttl_try_new_in_expr(&em.expr, bindings, findings);
            for arm in &em.arms {
                let cp = bindings.len();
                shadow_pat_idents(&arm.pat, bindings);
                if let Some((_, guard)) = &arm.guard {
                    scan_ttl_try_new_in_expr(guard, bindings, findings);
                }
                scan_ttl_try_new_in_expr(&arm.body, bindings, findings);
                bindings.truncate(cp);
            }
        }
        Expr::Loop(el) => scan_ttl_try_new_in_block(&el.body, bindings, findings),
        Expr::While(ew) => {
            let cp = bindings.len();
            scan_ttl_try_new_in_expr(&ew.cond, bindings, findings);
            scan_ttl_try_new_in_block(&ew.body, bindings, findings);
            bindings.truncate(cp);
        }
        Expr::ForLoop(ef) => {
            scan_ttl_try_new_in_expr(&ef.expr, bindings, findings);
            let cp = bindings.len();
            shadow_pat_idents(&ef.pat, bindings);
            scan_ttl_try_new_in_block(&ef.body, bindings, findings);
            bindings.truncate(cp);
        }
        Expr::Closure(ec) => {
            let cp = bindings.len();
            for pat in &ec.inputs {
                shadow_pat_idents(pat, bindings);
            }
            scan_ttl_try_new_in_expr(&ec.body, bindings, findings);
            bindings.truncate(cp);
        }
        Expr::Assign(assign) => {
            scan_ttl_try_new_in_expr(&assign.left, bindings, findings);
            scan_ttl_try_new_in_expr(&assign.right, bindings, findings);
            if let Expr::Path(ep) = assign.left.as_ref()
                && let Some(ident) = ep.path.get_ident()
            {
                let src = expr_ttl_try_new_source(&assign.right, bindings).map(Cow::into_owned);
                bindings.push((ident.to_string(), src));
            }
        }
        Expr::Paren(syn::ExprParen { expr, .. })
        | Expr::Group(syn::ExprGroup { expr, .. })
        | Expr::Reference(syn::ExprReference { expr, .. })
        | Expr::Unary(syn::ExprUnary { expr, .. })
        | Expr::Try(syn::ExprTry { expr, .. })
        | Expr::Cast(syn::ExprCast { expr, .. })
        | Expr::Let(syn::ExprLet { expr, .. }) => {
            scan_ttl_try_new_in_expr(expr, bindings, findings);
        }
        Expr::Await(syn::ExprAwait { base, .. }) | Expr::Field(syn::ExprField { base, .. }) => {
            scan_ttl_try_new_in_expr(base, bindings, findings);
        }
        Expr::Binary(syn::ExprBinary { left, right, .. }) => {
            scan_ttl_try_new_in_expr(left, bindings, findings);
            scan_ttl_try_new_in_expr(right, bindings, findings);
        }
        Expr::Index(syn::ExprIndex { expr, index, .. }) => {
            scan_ttl_try_new_in_expr(expr, bindings, findings);
            scan_ttl_try_new_in_expr(index, bindings, findings);
        }
        Expr::Tuple(syn::ExprTuple { elems, .. }) | Expr::Array(syn::ExprArray { elems, .. }) => {
            for elem in elems {
                scan_ttl_try_new_in_expr(elem, bindings, findings);
            }
        }
        Expr::Struct(e) => {
            for f in &e.fields {
                scan_ttl_try_new_in_expr(&f.expr, bindings, findings);
            }
            if let Some(rest) = &e.rest {
                scan_ttl_try_new_in_expr(rest, bindings, findings);
            }
        }
        Expr::Return(syn::ExprReturn {
            expr: Some(val), ..
        })
        | Expr::Break(syn::ExprBreak {
            expr: Some(val), ..
        }) => {
            scan_ttl_try_new_in_expr(val, bindings, findings);
        }
        Expr::Macro(em) => scan_ttl_try_new_in_macro(&em.mac, bindings, findings),
        _ => {}
    }
}

pub(super) fn scan_ttl_try_new_expanded(
    parsed: &ex_ast_core::ast::ParsedSource,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let opts = ex_ast_core::ast::ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, _| {
        if super::is_skipped_attrs_cfg(super::item_attrs(item), skip_cfg_test) {
            return;
        }
        let mut bindings = Vec::new();
        match item {
            Item::Fn(func) => scan_ttl_try_new_in_block(&func.block, &mut bindings, findings),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    bindings.clear();
                    match ii {
                        ImplItem::Fn(m)
                            if !super::is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) =>
                        {
                            scan_ttl_try_new_in_block(&m.block, &mut bindings, findings);
                        }
                        ImplItem::Const(c)
                            if !super::is_skipped_attrs_cfg(&c.attrs, skip_cfg_test) =>
                        {
                            scan_ttl_try_new_in_expr(&c.expr, &mut bindings, findings);
                        }
                        ImplItem::Macro(m)
                            if !super::is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) =>
                        {
                            scan_ttl_try_new_in_macro(&m.mac, &mut bindings, findings);
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    bindings.clear();
                    match ti {
                        TraitItem::Fn(m)
                            if !super::is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) =>
                        {
                            if let Some(b) = &m.default {
                                scan_ttl_try_new_in_block(b, &mut bindings, findings);
                            }
                        }
                        TraitItem::Const(c)
                            if !super::is_skipped_attrs_cfg(&c.attrs, skip_cfg_test) =>
                        {
                            if let Some((_, expr)) = &c.default {
                                scan_ttl_try_new_in_expr(expr, &mut bindings, findings);
                            }
                        }
                        TraitItem::Macro(m)
                            if !super::is_skipped_attrs_cfg(&m.attrs, skip_cfg_test) =>
                        {
                            scan_ttl_try_new_in_macro(&m.mac, &mut bindings, findings);
                        }
                        _ => {}
                    }
                }
            }
            Item::Const(c) => scan_ttl_try_new_in_expr(&c.expr, &mut bindings, findings),
            Item::Static(s) => scan_ttl_try_new_in_expr(&s.expr, &mut bindings, findings),
            Item::Macro(im) => scan_ttl_try_new_in_macro(&im.mac, &mut bindings, findings),
            _ => {}
        }
    });
}

pub(super) fn scan_ttl_try_new_in_items(items: &[Item], findings: &mut Vec<SecurityAuditFinding>) {
    walk_items_prod(items, &mut |item| {
        let mut bindings = Vec::new();
        match item {
            Item::Fn(func) => scan_ttl_try_new_in_block(&func.block, &mut bindings, findings),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    bindings.clear();
                    match ii {
                        ImplItem::Fn(m) if !is_skipped_prod_attrs(&m.attrs) => {
                            scan_ttl_try_new_in_block(&m.block, &mut bindings, findings);
                        }
                        ImplItem::Const(c) if !is_skipped_prod_attrs(&c.attrs) => {
                            scan_ttl_try_new_in_expr(&c.expr, &mut bindings, findings);
                        }
                        ImplItem::Macro(m) if !is_skipped_prod_attrs(&m.attrs) => {
                            scan_ttl_try_new_in_macro(&m.mac, &mut bindings, findings);
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    bindings.clear();
                    match ti {
                        TraitItem::Fn(m) if !is_skipped_prod_attrs(&m.attrs) => {
                            if let Some(b) = &m.default {
                                scan_ttl_try_new_in_block(b, &mut bindings, findings);
                            }
                        }
                        TraitItem::Const(c) if !is_skipped_prod_attrs(&c.attrs) => {
                            if let Some((_, expr)) = &c.default {
                                scan_ttl_try_new_in_expr(expr, &mut bindings, findings);
                            }
                        }
                        TraitItem::Macro(m) if !is_skipped_prod_attrs(&m.attrs) => {
                            scan_ttl_try_new_in_macro(&m.mac, &mut bindings, findings);
                        }
                        _ => {}
                    }
                }
            }
            Item::Const(c) => scan_ttl_try_new_in_expr(&c.expr, &mut bindings, findings),
            Item::Static(s) => scan_ttl_try_new_in_expr(&s.expr, &mut bindings, findings),
            Item::Macro(im) => scan_ttl_try_new_in_macro(&im.mac, &mut bindings, findings),
            _ => {}
        }
    });
}
