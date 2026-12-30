//! AST extractor for `ex-guard-kit` structural API guard calls (`assert_non_exhaustive`,
//! `type_has_non_exhaustive`, `assert_newtype_private`, `struct_all_fields_private`) across test
//! and `#[cfg(test)]` files.

use std::collections::HashMap;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{strip_raw_ident, unwrap_expr_ref_paren as unwrap_ref_paren};
use syn::{BinOp, Block, Expr, ImplItem, Item, Lit, Pat, Stmt, TraitItem};

use crate::security_audit::SecurityAuditFinding;

fn expr_bool_lit(expr: &Expr) -> Option<bool> {
    match unwrap_ref_paren(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        _ => None,
    }
}

fn unwrap_pat_transparent(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Type(pt) => pat = &pt.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            Pat::Reference(pr) => pat = &pr.pat,
            _ => return pat,
        }
    }
}

fn unwrap_iter_receiver(mut expr: &Expr) -> &Expr {
    loop {
        let cur = unwrap_ref_paren(expr);
        if let Expr::MethodCall(mc) = cur
            && mc.args.is_empty()
            && matches!(
                strip_raw_ident(&mc.method).as_str(),
                "iter" | "into_iter" | "copied" | "cloned"
            )
        {
            expr = &mc.receiver;
            continue;
        }
        return cur;
    }
}

fn pat_is_err_variant(pat: &Pat) -> bool {
    match unwrap_pat_transparent(pat) {
        Pat::TupleStruct(pts) => pts
            .path
            .segments
            .last()
            .is_some_and(|s| ex_ast_core::shared::ident_eq_raw(&s.ident, "Err")),
        Pat::Or(po) => po.cases.iter().any(pat_is_err_variant),
        _ => false,
    }
}

fn expr_is_panic_or_diverging(expr: &Expr) -> bool {
    match unwrap_ref_paren(expr) {
        Expr::Macro(em) => em.mac.path.segments.last().is_some_and(|s| {
            matches!(
                strip_raw_ident(&s.ident).as_str(),
                "panic" | "unreachable" | "todo" | "unimplemented"
            )
        }),
        Expr::Block(eb) => eb.block.stmts.iter().any(|s| match s {
            Stmt::Expr(e, _) => expr_is_panic_or_diverging(e),
            Stmt::Macro(sm) => sm.mac.path.segments.last().is_some_and(|s| {
                matches!(
                    strip_raw_ident(&s.ident).as_str(),
                    "panic" | "unreachable" | "todo" | "unimplemented"
                )
            }),
            _ => false,
        }),
        _ => false,
    }
}

fn expr_is_err_call(expr: &Expr) -> bool {
    match unwrap_ref_paren(expr) {
        Expr::Call(ec) => match unwrap_ref_paren(&ec.func) {
            Expr::Path(ep) => ep
                .path
                .segments
                .last()
                .is_some_and(|s| ex_ast_core::shared::ident_eq_raw(&s.ident, "Err")),
            _ => false,
        },
        _ => false,
    }
}

fn expr_is_return_err(expr: &Expr) -> bool {
    match unwrap_ref_paren(expr) {
        Expr::Return(ret) => ret.expr.as_deref().is_some_and(expr_is_err_call),
        _ => false,
    }
}

fn block_is_fail_closed_abort(block: &Block) -> bool {
    block.stmts.iter().any(|s| match s {
        Stmt::Expr(e, _) => expr_is_return_err(e) || expr_is_panic_or_diverging(e),
        Stmt::Macro(sm) => sm.mac.path.segments.last().is_some_and(|seg| {
            matches!(
                strip_raw_ident(&seg.ident).as_str(),
                "panic" | "unreachable" | "todo" | "unimplemented"
            )
        }),
        _ => false,
    })
}

fn match_expects_err(em: &syn::ExprMatch) -> bool {
    let has_non_panicking_err = em
        .arms
        .iter()
        .any(|a| pat_is_err_variant(&a.pat) && !expr_is_panic_or_diverging(&a.body));
    let all_non_err_panic = em
        .arms
        .iter()
        .filter(|a| !pat_is_err_variant(&a.pat))
        .all(|a| expr_is_panic_or_diverging(&a.body));
    has_non_panicking_err && all_non_err_panic
}

fn extract_str_lit(expr: &Expr) -> Option<String> {
    match unwrap_ref_paren(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Str(s) => Some(s.value()),
            _ => None,
        },
        _ => None,
    }
}

struct GuardCallCollector {
    consts: HashMap<String, Vec<String>>,
    locals: Vec<(String, Vec<String>)>,
    findings: Vec<SecurityAuditFinding>,
}

impl GuardCallCollector {
    fn lookup_env(&self, name: &str) -> Option<&[String]> {
        self.locals
            .iter()
            .rev()
            .find_map(|(k, v)| (k == name).then_some(v.as_slice()))
            .or_else(|| self.consts.get(name).map(Vec::as_slice))
    }

    fn extract_str_list(&self, expr: &Expr) -> Vec<String> {
        let cur = unwrap_ref_paren(expr);
        if let Some(s) = extract_str_lit(cur) {
            return vec![s];
        }
        match cur {
            Expr::Array(arr) => arr
                .elems
                .iter()
                .flat_map(|e| self.extract_str_list(e))
                .collect(),
            Expr::Tuple(tup) => tup.elems.iter().filter_map(extract_str_lit).collect(),
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .and_then(|id| self.lookup_env(&strip_raw_ident(id)))
                .map(<[String]>::to_vec)
                .unwrap_or_default(),
            Expr::MethodCall(mc)
                if matches!(
                    strip_raw_ident(&mc.method).as_str(),
                    "iter" | "into_iter" | "copied" | "cloned"
                ) =>
            {
                self.extract_str_list(&mc.receiver)
            }
            _ => Vec::new(),
        }
    }

    fn bind_local(&mut self, ident: &syn::Ident, expr: &Expr) {
        let vals = self.extract_str_list(expr);
        if !vals.is_empty() {
            self.locals.push((strip_raw_ident(ident), vals));
        }
    }

    fn bind_for_pat(&mut self, pat: &Pat, iter_expr: &Expr) {
        match unwrap_pat_transparent(pat) {
            Pat::Ident(pi) => self.bind_local(&pi.ident, iter_expr),
            Pat::Tuple(pt) => {
                if let Expr::Array(arr) = unwrap_iter_receiver(iter_expr) {
                    for (idx, sub_pat) in pt.elems.iter().enumerate() {
                        let Pat::Ident(pi) = unwrap_pat_transparent(sub_pat) else {
                            continue;
                        };
                        let vals: Vec<String> = arr
                            .elems
                            .iter()
                            .filter_map(|elem| match unwrap_ref_paren(elem) {
                                Expr::Tuple(t) => t.elems.iter().nth(idx).and_then(extract_str_lit),
                                _ => None,
                            })
                            .collect();
                        if !vals.is_empty() {
                            self.locals.push((strip_raw_ident(&pi.ident), vals));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn record(&mut self, kind: &'static str, name: String, line: usize) {
        if name.is_empty()
            || self
                .findings
                .iter()
                .any(|f| f.kind == kind && f.item_name == name)
        {
            return;
        }
        let detail = format!("api-guard-call: {kind}({name})");
        self.findings.push(SecurityAuditFinding {
            audit: "api_guard_calls",
            kind,
            line,
            item_name: name,
            detail,
        });
    }

    fn visit_block(&mut self, block: &Block) {
        let mark = self.locals.len();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(Item::Const(c)) => self.bind_local(&c.ident, &c.expr),
                Stmt::Item(Item::Static(s)) => self.bind_local(&s.ident, &s.expr),
                Stmt::Item(Item::Fn(f)) => self.visit_block(&f.block),
                Stmt::Local(loc) => {
                    if let Some(init) = &loc.init {
                        self.visit_expr(&init.expr, false);
                        if let Pat::Ident(pi) = unwrap_pat_transparent(&loc.pat) {
                            self.bind_local(&pi.ident, &init.expr);
                        }
                        if let Some((_, div)) = &init.diverge {
                            self.visit_expr(div, false);
                        }
                    }
                }
                Stmt::Expr(expr, _) => self.visit_expr(expr, false),
                Stmt::Macro(sm) => self.visit_macro(&sm.mac, false),
                _ => {}
            }
        }
        self.locals.truncate(mark);
    }

    fn visit_macro(&mut self, mac: &syn::Macro, negated: bool) {
        let mname = mac
            .path
            .segments
            .last()
            .map(|s| strip_raw_ident(&s.ident))
            .unwrap_or_default();
        if mname == "matches" {
            let parser = |input: syn::parse::ParseStream<'_>| -> syn::Result<(Expr, Pat)> {
                let expr: Expr = input.parse()?;
                let _comma: syn::Token![,] = input.parse()?;
                let pat = Pat::parse_multi_with_leading_vert(input)?;
                let _ = input.step(|cursor| {
                    let mut rest = *cursor;
                    while let Some((_, next)) = rest.token_tree() {
                        rest = next;
                    }
                    Ok(((), rest))
                });
                Ok((expr, pat))
            };
            if let Ok((expr, pat)) = mac.parse_body_with(parser) {
                self.visit_expr(&expr, negated || pat_is_err_variant(&pat));
            }
            return;
        }
        let Ok(args) = mac
            .parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        else {
            return;
        };
        let is_eq = matches!(mname.as_str(), "assert_eq" | "debug_assert_eq");
        let is_ne = matches!(mname.as_str(), "assert_ne" | "debug_assert_ne");
        if (is_eq || is_ne) && args.len() >= 2 {
            let a0 = &args[0];
            let a1 = &args[1];
            let flip = (is_eq
                && (expr_bool_lit(a0) == Some(false) || expr_bool_lit(a1) == Some(false)))
                || (is_ne && (expr_bool_lit(a0) == Some(true) || expr_bool_lit(a1) == Some(true)));
            let pol = if flip { !negated } else { negated };
            self.visit_expr(a0, pol);
            self.visit_expr(a1, pol);
            for extra in args.iter().skip(2) {
                self.visit_expr(extra, false);
            }
            return;
        }
        for arg in args {
            self.visit_expr(&arg, negated);
        }
    }

    fn visit_expr(&mut self, expr: &Expr, negated: bool) {
        match expr {
            Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
                self.visit_expr(&eu.expr, !negated);
            }
            Expr::MethodCall(mc) => {
                let mname = strip_raw_ident(&mc.method);
                let recv_negated = matches!(mname.as_str(), "is_err" | "unwrap_err" | "expect_err");
                self.visit_expr(&mc.receiver, negated || recv_negated);
                for arg in &mc.args {
                    self.visit_expr(arg, false);
                }
                if !negated {
                    let line = mc.method.span().start().line.max(1);
                    if mname == "assert_non_exhaustive" && mc.args.len() >= 2 {
                        for name in self.extract_str_list(&mc.args[1]) {
                            self.record("non_exhaustive", name, line);
                        }
                    } else if mname == "type_has_non_exhaustive" && !mc.args.is_empty() {
                        for name in self.extract_str_list(&mc.args[0]) {
                            self.record("non_exhaustive", name, line);
                        }
                    } else if mname == "assert_newtype_private" && mc.args.len() >= 2 {
                        for name in self.extract_str_list(&mc.args[1]) {
                            self.record("newtype_private", name, line);
                        }
                    } else if mname == "struct_all_fields_private" && !mc.args.is_empty() {
                        for name in self.extract_str_list(&mc.args[0]) {
                            self.record("newtype_private", name, line);
                        }
                    }
                }
            }
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, false);
                let mark = self.locals.len();
                self.bind_for_pat(&ef.pat, &ef.expr);
                self.visit_block(&ef.body);
                self.locals.truncate(mark);
            }
            Expr::Block(eb) => self.visit_block(&eb.block),
            Expr::Unsafe(eu) => self.visit_block(&eu.block),
            Expr::If(ei) => {
                let cond_negated =
                    block_is_fail_closed_abort(&ei.then_branch) && ei.else_branch.is_none();
                self.visit_expr(&ei.cond, cond_negated);
                self.visit_block(&ei.then_branch);
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb, false);
                }
            }
            Expr::Match(em) => {
                let err_match = match_expects_err(em);
                self.visit_expr(&em.expr, negated || err_match);
                for arm in &em.arms {
                    if let Some((_, g)) = &arm.guard {
                        self.visit_expr(g, false);
                    }
                    self.visit_expr(&arm.body, false);
                }
            }
            Expr::While(ew) => {
                self.visit_expr(&ew.cond, false);
                self.visit_block(&ew.body);
            }
            Expr::Loop(el) => self.visit_block(&el.body),
            Expr::Call(ec) => {
                self.visit_expr(&ec.func, false);
                for arg in &ec.args {
                    self.visit_expr(arg, false);
                }
            }
            Expr::Closure(ec) => self.visit_expr(&ec.body, false),
            Expr::Paren(ep) => self.visit_expr(&ep.expr, negated),
            Expr::Group(eg) => self.visit_expr(&eg.expr, negated),
            Expr::Try(et) => self.visit_expr(&et.expr, negated),
            Expr::Reference(er) => self.visit_expr(&er.expr, negated),
            Expr::Binary(eb) => {
                let is_eq = matches!(eb.op, BinOp::Eq(_));
                let is_ne = matches!(eb.op, BinOp::Ne(_));
                if is_eq || is_ne {
                    let flip = (is_eq
                        && (expr_bool_lit(&eb.left) == Some(false)
                            || expr_bool_lit(&eb.right) == Some(false)))
                        || (is_ne
                            && (expr_bool_lit(&eb.left) == Some(true)
                                || expr_bool_lit(&eb.right) == Some(true)));
                    let pol = if flip { !negated } else { negated };
                    self.visit_expr(&eb.left, pol);
                    self.visit_expr(&eb.right, pol);
                } else {
                    self.visit_expr(&eb.left, false);
                    self.visit_expr(&eb.right, false);
                }
            }
            Expr::Macro(em) => self.visit_macro(&em.mac, negated),
            _ => {}
        }
    }
}

/// Extracts all positive `assert_non_exhaustive`, `assert_newtype_private`, and
/// `struct_all_fields_private` guard target type names from a Rust source/test file.
#[must_use]
pub fn audit_api_guard_calls(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut collector = GuardCallCollector {
        consts: HashMap::new(),
        locals: Vec::new(),
        findings: Vec::new(),
    };
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Const(c) => {
            let vals = collector.extract_str_list(&c.expr);
            if !vals.is_empty() {
                collector.consts.insert(strip_raw_ident(&c.ident), vals);
            }
        }
        Item::Static(s) => {
            let vals = collector.extract_str_list(&s.expr);
            if !vals.is_empty() {
                collector.consts.insert(strip_raw_ident(&s.ident), vals);
            }
        }
        _ => {}
    });
    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Fn(f) => collector.visit_block(&f.block),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    collector.visit_block(&m.block);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    collector.visit_block(block);
                }
            }
        }
        _ => {}
    });
    collector.findings
}
