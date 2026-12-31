//! فحص استيفاء `ORDER BY` الديناميكي داخل `format!` و`format_args!` و`write!` و`writeln!` (مع `concat!` والتعليقات المضمّنة).

pub(super) use crate::security::format_macro::macro_is_format;
pub(super) use ex_ast_core::index::collect_full_path_use_aliases;

fn skip_sql_ws_and_comments(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        if let Some(after) = trimmed.strip_prefix("/*") {
            let Some(end) = after.find("*/") else {
                return "";
            };
            s = &after[end + 2..];
            continue;
        }
        if let Some(after) = trimmed.strip_prefix("--") {
            let Some(nl) = after.find('\n') else {
                return "";
            };
            s = &after[nl + 1..];
            continue;
        }
        return trimmed;
    }
}

fn contains_order_by_ws(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, _) in s.char_indices() {
        if i + 5 > bytes.len() {
            break;
        }
        if bytes[i..i + 5].eq_ignore_ascii_case(b"ORDER") {
            let rest = &s[i + 5..];
            let skipped = skip_sql_ws_and_comments(rest);
            if skipped.len() < rest.len()
                && skipped.len() >= 2
                && skipped.as_bytes()[..2].eq_ignore_ascii_case(b"BY")
            {
                return true;
            }
        }
    }
    false
}

fn collect_concat_literals_cursor(mut cursor: syn::buffer::Cursor<'_>, out: &mut String) {
    while !cursor.eof() {
        if let Some((lit, next)) = cursor.literal() {
            if let Ok(ls) = syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
            {
                out.push_str(&ls.value());
            }
            cursor = next;
        } else if let Some((id, next)) = cursor.ident() {
            if id == "concat"
                && let Some((p, after_bang)) = next.punct()
                && p.as_char() == '!'
                && let Some((inner, _, _, after_group)) = after_bang.any_group()
            {
                collect_concat_literals_cursor(inner, out);
                cursor = after_group;
                continue;
            }
            cursor = next;
        } else if let Some((inner, _, _, next)) = cursor.any_group() {
            collect_concat_literals_cursor(inner, out);
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
}

pub(super) fn format_macro_has_order_by_interpolation(mac: &syn::Macro) -> bool {
    fn scan_cursor(
        mut cursor: syn::buffer::Cursor<'_>,
        has_order_by: &mut bool,
        has_brace: &mut bool,
    ) {
        while !cursor.eof() {
            if let Some((lit, next)) = cursor.literal() {
                if let Ok(ls) =
                    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                {
                    let val = ls.value();
                    *has_brace |= val.contains('{');
                    *has_order_by |= contains_order_by_ws(&val);
                }
                cursor = next;
            } else if let Some((id, next)) = cursor.ident() {
                if id == "concat"
                    && let Some((p, after_bang)) = next.punct()
                    && p.as_char() == '!'
                    && let Some((inner, _, _, after_group)) = after_bang.any_group()
                {
                    let mut joined = String::new();
                    collect_concat_literals_cursor(inner, &mut joined);
                    *has_brace |= joined.contains('{');
                    *has_order_by |= contains_order_by_ws(&joined);
                    cursor = after_group;
                    if *has_order_by && *has_brace {
                        return;
                    }
                    continue;
                }
                cursor = next;
            } else if let Some((inner, _, _, next)) = cursor.any_group() {
                scan_cursor(inner, has_order_by, has_brace);
                cursor = next;
            } else if let Some((_, next)) = cursor.token_tree() {
                cursor = next;
            } else {
                break;
            }
            if *has_order_by && *has_brace {
                return;
            }
        }
    }
    let (mut has_order_by, mut has_brace) = (false, false);
    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        input.step(|cursor| {
            scan_cursor(*cursor, &mut has_order_by, &mut has_brace);
            Ok(((), syn::buffer::Cursor::empty()))
        })
    });
    has_order_by && has_brace
}

use std::collections::HashSet;

use ex_ast_core::ast::{ScopedAstWalker, collect_pat_idents};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, line_of, unwrap_expr, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, ImplItem, Item, Stmt, TraitItem};

use crate::security_audit::SecurityAuditFinding;

fn is_screaming_const_ident(s: &str) -> bool {
    let mut has_upper = false;
    for b in s.bytes() {
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if !b.is_ascii_digit() && b != b'_' {
            return false;
        }
    }
    has_upper
}

fn expr_contains_order_by_literal(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(ls),
            ..
        }) => contains_order_by_ws(&ls.value()),
        Expr::Macro(em)
            if em
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| ident_eq_raw(&s.ident, "concat")) =>
        {
            let mut joined = String::new();
            let _ = em
                .mac
                .parse_body_with(|input: syn::parse::ParseStream<'_>| {
                    input.step(|cursor| {
                        collect_concat_literals_cursor(*cursor, &mut joined);
                        Ok(((), syn::buffer::Cursor::empty()))
                    })
                });
            contains_order_by_ws(&joined)
        }
        Expr::MethodCall(mc) => {
            ident_in_raw(&mc.method, &["to_string", "to_owned", "into"])
                && expr_contains_order_by_literal(&mc.receiver)
        }
        Expr::Call(ec) => ec.args.iter().any(expr_contains_order_by_literal),
        Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
            expr_contains_order_by_literal(&eb.left) || expr_contains_order_by_literal(&eb.right)
        }
        Expr::Block(eb) => eb.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_contains_order_by_literal(e),
            _ => false,
        }),
        _ => false,
    }
}

#[derive(Default)]
struct ScopedNameSet {
    frames: Vec<HashSet<String>>,
}

impl ScopedNameSet {
    fn enter(&mut self) {
        self.frames.push(HashSet::new());
    }

    fn leave(&mut self) {
        self.frames.pop();
    }

    fn insert(&mut self, name: String) {
        if let Some(frame) = self.frames.last_mut() {
            frame.insert(name);
        }
    }

    fn insert_pat(&mut self, pat: &syn::Pat) {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        if let Some(frame) = self.frames.last_mut() {
            frame.extend(names);
        }
    }

    fn contains(&self, name: &str) -> bool {
        self.frames.iter().rev().any(|f| f.contains(name))
    }
}

fn expr_is_order_by_source(expr: &Expr, order_by_vars: &ScopedNameSet) -> bool {
    if expr_contains_order_by_literal(expr) {
        return true;
    }
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .is_some_and(|id| with_stripped_ident(id, |name| order_by_vars.contains(name))),
        Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
            expr_is_order_by_source(&eb.left, order_by_vars)
        }
        Expr::Block(eb) => eb.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_is_order_by_source(e, order_by_vars),
            _ => false,
        }),
        _ => false,
    }
}

fn collect_cond_let_idents(expr: &Expr, out: &mut ScopedNameSet) {
    match unwrap_expr(expr) {
        Expr::Let(el) => out.insert_pat(&el.pat),
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            collect_cond_let_idents(&eb.left, out);
            collect_cond_let_idents(&eb.right, out);
        }
        _ => {}
    }
}

fn mark_var_if_ident(expr: &Expr, order_by_vars: &mut ScopedNameSet) {
    if let Expr::Path(ep) = unwrap_expr(expr)
        && ep.qself.is_none()
        && let Some(id) = ep.path.get_ident()
        && !with_stripped_ident(id, |name| order_by_vars.contains(name))
    {
        order_by_vars.insert(ident_to_owned_stripped(id));
    }
}

fn push_order_by_concat_finding(
    line: usize,
    op_name: &str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    findings.push(SecurityAuditFinding {
        line,
        kind: "order_by_string_concat",
        item_name: op_name.to_owned(),
        detail: format!("dynamic `ORDER BY` SQL concatenation via `{op_name}`"),
        audit: "app_state_and_order_by",
    });
}

struct OrderByConcatCtx<'a> {
    file_consts: &'a HashSet<String>,
    local_consts: ScopedNameSet,
    local_bindings: ScopedNameSet,
    order_by_vars: ScopedNameSet,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl OrderByConcatCtx<'_> {
    fn is_static(&mut self, expr: &Expr) -> bool {
        match unwrap_expr(expr) {
            Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(_),
                ..
            }) => true,
            Expr::Macro(em)
                if em
                    .mac
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_eq_raw(&s.ident, "concat")) =>
            {
                true
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident() {
                    with_stripped_ident(id, |name| {
                        if self.local_bindings.contains(name) {
                            return false;
                        }
                        self.file_consts.contains(name)
                            || self.local_consts.contains(name)
                            || is_screaming_const_ident(name)
                    })
                } else {
                    ep.path
                        .segments
                        .last()
                        .is_some_and(|s| with_stripped_ident(&s.ident, is_screaming_const_ident))
                }
            }
            Expr::Index(ei) => self.is_static(&ei.expr),
            Expr::If(ei) => {
                let Some((_, else_expr)) = &ei.else_branch else {
                    return false;
                };
                self.local_bindings.enter();
                collect_cond_let_idents(&ei.cond, &mut self.local_bindings);
                let then_ok = self.block_tail_is_static(&ei.then_branch);
                self.local_bindings.leave();
                then_ok && self.is_static(else_expr)
            }
            Expr::Match(em) => {
                !em.arms.is_empty()
                    && em.arms.iter().all(|a| {
                        self.local_bindings.enter();
                        self.local_bindings.insert_pat(&a.pat);
                        let ok = self.is_static(&a.body);
                        self.local_bindings.leave();
                        ok
                    })
            }
            Expr::Block(eb) => self.block_tail_is_static(&eb.block),
            Expr::MethodCall(mc) => {
                ident_in_raw(&mc.method, &["as_str", "to_string", "to_owned", "trim"])
                    && self.is_static(&mc.receiver)
            }
            Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
                self.is_static(&eb.left) && self.is_static(&eb.right)
            }
            _ => false,
        }
    }

    fn block_tail_is_static(&mut self, block: &Block) -> bool {
        self.local_bindings.enter();
        for stmt in &block.stmts {
            if let Stmt::Local(loc) = stmt {
                self.local_bindings.insert_pat(&loc.pat);
            }
        }
        let ok = block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => self.is_static(e),
            _ => false,
        });
        self.local_bindings.leave();
        ok
    }

    fn check_append(&mut self, target: &Expr, rhs: &Expr, span: proc_macro2::Span, op_name: &str) {
        if expr_is_order_by_source(target, &self.order_by_vars) {
            if !self.is_static(rhs) {
                push_order_by_concat_finding(line_of(span), op_name, self.findings);
            }
        } else if expr_contains_order_by_literal(rhs) {
            mark_var_if_ident(target, &mut self.order_by_vars);
        }
    }

    fn scan_fn_body(&mut self, sig: &syn::Signature, block: &Block) {
        self.local_bindings.enter();
        for arg in &sig.inputs {
            match arg {
                syn::FnArg::Receiver(_) => self.local_bindings.insert("self".to_owned()),
                syn::FnArg::Typed(pt) => self.local_bindings.insert_pat(&pt.pat),
            }
        }
        self.walk_block(block, ());
        self.local_bindings.leave();
    }
}

impl<'ast> ScopedAstWalker<'ast> for OrderByConcatCtx<'_> {
    type Ctx = ();

    fn visit_block(&mut self, block: &'ast Block, _ctx: Self::Ctx) {
        self.local_consts.enter();
        self.local_bindings.enter();
        self.order_by_vars.enter();
        self.walk_block_default(block, ());
        self.order_by_vars.leave();
        self.local_bindings.leave();
        self.local_consts.leave();
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt, _ctx: Self::Ctx, _is_tail: bool) {
        match stmt {
            Stmt::Item(Item::Const(c)) => {
                self.local_consts.insert(ident_to_owned_stripped(&c.ident));
            }
            Stmt::Local(loc) => {
                self.walk_stmt_default(stmt, (), false);
                if let Some(init) = &loc.init
                    && expr_is_order_by_source(&init.expr, &self.order_by_vars)
                {
                    self.order_by_vars.insert_pat(&loc.pat);
                }
                self.local_bindings.insert_pat(&loc.pat);
            }
            Stmt::Expr(e, _) => self.visit_expr(e, ()),
            _ => {}
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr, _ctx: Self::Ctx) {
        match expr {
            Expr::MethodCall(mc) => {
                self.walk_expr_default(expr, ());
                if ident_eq_raw(&mc.method, "push_str") && mc.args.len() == 1 {
                    self.check_append(
                        &mc.receiver,
                        &mc.args[0],
                        mc.method.span(),
                        "String::push_str",
                    );
                }
            }
            Expr::Call(ec) => {
                self.walk_expr_default(expr, ());
                if ec.args.len() == 2
                    && let Expr::Path(ep) = unwrap_expr(&ec.func)
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| ident_eq_raw(&s.ident, "push_str"))
                {
                    self.check_append(&ec.args[0], &ec.args[1], ep.path.span(), "String::push_str");
                }
            }
            Expr::Binary(eb) if matches!(eb.op, BinOp::AddAssign(_)) => {
                self.walk_expr_default(expr, ());
                self.check_append(&eb.left, &eb.right, eb.op.span(), "+=");
            }
            Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
                self.walk_expr_default(expr, ());
                if expr_is_order_by_source(&eb.left, &self.order_by_vars)
                    && !self.is_static(&eb.right)
                {
                    push_order_by_concat_finding(line_of(eb.op.span()), "+", self.findings);
                }
            }
            Expr::While(ew) => {
                self.visit_expr(&ew.cond, ());
                self.local_bindings.enter();
                collect_cond_let_idents(&ew.cond, &mut self.local_bindings);
                self.visit_block(&ew.body, ());
                self.local_bindings.leave();
            }
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, ());
                self.local_bindings.enter();
                self.local_bindings.insert_pat(&ef.pat);
                self.visit_block(&ef.body, ());
                self.local_bindings.leave();
            }
            Expr::If(ei) => {
                self.visit_expr(&ei.cond, ());
                self.local_bindings.enter();
                collect_cond_let_idents(&ei.cond, &mut self.local_bindings);
                self.visit_block(&ei.then_branch, ());
                self.local_bindings.leave();
                if let Some((_, else_e)) = &ei.else_branch {
                    self.visit_expr(else_e, ());
                }
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr, ());
                for arm in &em.arms {
                    self.local_bindings.enter();
                    self.local_bindings.insert_pat(&arm.pat);
                    if let Some((_, g)) = &arm.guard {
                        self.visit_expr(g, ());
                    }
                    self.visit_expr(&arm.body, ());
                    self.local_bindings.leave();
                }
            }
            Expr::Closure(ec) => {
                self.local_bindings.enter();
                for pat in &ec.inputs {
                    self.local_bindings.insert_pat(pat);
                }
                self.visit_expr(&ec.body, ());
                self.local_bindings.leave();
            }
            Expr::Assign(ea) => {
                self.walk_expr_default(expr, ());
                if expr_is_order_by_source(&ea.right, &self.order_by_vars) {
                    mark_var_if_ident(&ea.left, &mut self.order_by_vars);
                }
            }
            _ => self.walk_expr_default(expr, ()),
        }
    }
}

pub(super) fn audit_item_order_by_concat(
    item: &Item,
    skip_cfg_test: bool,
    file_consts: &HashSet<String>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut ctx = OrderByConcatCtx {
        file_consts,
        local_consts: ScopedNameSet::default(),
        local_bindings: ScopedNameSet::default(),
        order_by_vars: ScopedNameSet::default(),
        findings,
    };
    match item {
        Item::Fn(f) => {
            if skip_cfg_test && ex_ast_core::shared::attrs_is_skipped_in_prod(&f.attrs) {
                return;
            }
            ctx.scan_fn_body(&f.sig, &f.block);
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    if skip_cfg_test && ex_ast_core::shared::attrs_is_skipped_in_prod(&m.attrs) {
                        continue;
                    }
                    ctx.scan_fn_body(&m.sig, &m.block);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(blk) = &m.default
                {
                    if skip_cfg_test && ex_ast_core::shared::attrs_is_skipped_in_prod(&m.attrs) {
                        continue;
                    }
                    ctx.scan_fn_body(&m.sig, blk);
                }
            }
        }
        _ => {}
    }
}
