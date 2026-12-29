//! فحص استيفاء `ORDER BY` الديناميكي داخل `format!` و`format_args!` و`write!` و`writeln!` (مع `concat!` والتعليقات المضمّنة).

pub(super) use ex_ast_core::index::collect_full_path_use_aliases;
pub(super) use ex_ast_core::security::format_macro::macro_is_format;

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

fn collect_concat_literals(stream: proc_macro2::TokenStream, out: &mut String) {
    let mut iter = stream.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            proc_macro2::TokenTree::Literal(lit) => {
                if let Ok(ls) =
                    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                {
                    out.push_str(&ls.value());
                }
            }
            proc_macro2::TokenTree::Ident(id) if id == "concat" => {
                if matches!(iter.peek(), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                {
                    iter.next();
                    if let Some(proc_macro2::TokenTree::Group(g)) = iter.next() {
                        collect_concat_literals(g.stream(), out);
                    }
                }
            }
            proc_macro2::TokenTree::Group(g) => collect_concat_literals(g.stream(), out),
            _ => {}
        }
    }
}

pub(super) fn format_macro_has_order_by_interpolation(tokens: &proc_macro2::TokenStream) -> bool {
    fn scan(stream: proc_macro2::TokenStream, has_order_by: &mut bool, has_brace: &mut bool) {
        let mut iter = stream.into_iter().peekable();
        while let Some(tt) = iter.next() {
            match tt {
                proc_macro2::TokenTree::Literal(lit) => {
                    if let Ok(ls) =
                        syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                    {
                        let val = ls.value();
                        *has_brace |= val.contains('{');
                        *has_order_by |= contains_order_by_ws(&val);
                    }
                }
                proc_macro2::TokenTree::Ident(id) if id == "concat" => {
                    if matches!(iter.peek(), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                    {
                        iter.next();
                        if let Some(proc_macro2::TokenTree::Group(g)) = iter.next() {
                            let mut joined = String::new();
                            collect_concat_literals(g.stream(), &mut joined);
                            *has_brace |= joined.contains('{');
                            *has_order_by |= contains_order_by_ws(&joined);
                        }
                    }
                }
                proc_macro2::TokenTree::Group(g) => scan(g.stream(), has_order_by, has_brace),
                _ => {}
            }
            if *has_order_by && *has_brace {
                return;
            }
        }
    }
    let (mut has_order_by, mut has_brace) = (false, false);
    scan(tokens.clone(), &mut has_order_by, &mut has_brace);
    has_order_by && has_brace
}

use ex_ast_core::ast::collect_pat_idents;
use ex_ast_core::shared::{ident_eq_raw, line_of, strip_raw_ident, unwrap_expr};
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
                    let ts: proc_macro2::TokenStream = input.parse()?;
                    collect_concat_literals(ts, &mut joined);
                    Ok(())
                });
            contains_order_by_ws(&joined)
        }
        Expr::MethodCall(mc) => {
            let m = strip_raw_ident(&mc.method);
            matches!(m.as_str(), "to_string" | "to_owned" | "into")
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

fn expr_is_order_by_source(expr: &Expr, order_by_vars: &[String]) -> bool {
    if expr_contains_order_by_literal(expr) {
        return true;
    }
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .is_some_and(|id| order_by_vars.iter().any(|v| ident_eq_raw(id, v))),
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

fn collect_cond_let_idents(expr: &Expr, out: &mut Vec<String>) {
    match unwrap_expr(expr) {
        Expr::Let(el) => collect_pat_idents(&el.pat, out),
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            collect_cond_let_idents(&eb.left, out);
            collect_cond_let_idents(&eb.right, out);
        }
        _ => {}
    }
}

fn mark_var_if_ident(expr: &Expr, order_by_vars: &mut Vec<String>) {
    if let Expr::Path(ep) = unwrap_expr(expr)
        && ep.qself.is_none()
        && let Some(id) = ep.path.get_ident()
    {
        let name = strip_raw_ident(id);
        if !order_by_vars.iter().any(|v| v == &name) {
            order_by_vars.push(name);
        }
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
    file_consts: &'a [String],
    local_consts: Vec<String>,
    local_bindings: Vec<String>,
    order_by_vars: Vec<String>,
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
                    let name = strip_raw_ident(id);
                    if self.local_bindings.iter().any(|b| b == &name) {
                        return false;
                    }
                    self.file_consts.iter().any(|c| c == &name)
                        || self.local_consts.iter().any(|c| c == &name)
                        || is_screaming_const_ident(&name)
                } else {
                    ep.path
                        .segments
                        .last()
                        .is_some_and(|s| is_screaming_const_ident(&strip_raw_ident(&s.ident)))
                }
            }
            Expr::Index(ei) => self.is_static(&ei.expr),
            Expr::If(ei) => {
                let Some((_, else_expr)) = &ei.else_branch else {
                    return false;
                };
                let mark = self.local_bindings.len();
                collect_cond_let_idents(&ei.cond, &mut self.local_bindings);
                let then_ok = self.block_tail_is_static(&ei.then_branch);
                self.local_bindings.truncate(mark);
                then_ok && self.is_static(else_expr)
            }
            Expr::Match(em) => {
                !em.arms.is_empty()
                    && em.arms.iter().all(|a| {
                        let mark = self.local_bindings.len();
                        collect_pat_idents(&a.pat, &mut self.local_bindings);
                        let ok = self.is_static(&a.body);
                        self.local_bindings.truncate(mark);
                        ok
                    })
            }
            Expr::Block(eb) => self.block_tail_is_static(&eb.block),
            Expr::MethodCall(mc) => {
                let m = strip_raw_ident(&mc.method);
                matches!(m.as_str(), "as_str" | "to_string" | "to_owned" | "trim")
                    && self.is_static(&mc.receiver)
            }
            Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
                self.is_static(&eb.left) && self.is_static(&eb.right)
            }
            _ => false,
        }
    }

    fn block_tail_is_static(&mut self, block: &Block) -> bool {
        let mark = self.local_bindings.len();
        for stmt in &block.stmts {
            if let Stmt::Local(loc) = stmt {
                collect_pat_idents(&loc.pat, &mut self.local_bindings);
            }
        }
        let ok = block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => self.is_static(e),
            _ => false,
        });
        self.local_bindings.truncate(mark);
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

    fn scan_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::MethodCall(mc) => {
                self.scan_expr(&mc.receiver);
                for arg in &mc.args {
                    self.scan_expr(arg);
                }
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
                self.scan_expr(&ec.func);
                for arg in &ec.args {
                    self.scan_expr(arg);
                }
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
                self.scan_expr(&eb.left);
                self.scan_expr(&eb.right);
                self.check_append(&eb.left, &eb.right, eb.op.span(), "+=");
            }
            Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
                self.scan_expr(&eb.left);
                self.scan_expr(&eb.right);
                if expr_is_order_by_source(&eb.left, &self.order_by_vars)
                    && !self.is_static(&eb.right)
                {
                    push_order_by_concat_finding(line_of(eb.op.span()), "+", self.findings);
                }
            }
            Expr::Block(eb) => self.scan_block(&eb.block),
            Expr::Unsafe(eu) => self.scan_block(&eu.block),
            Expr::Async(ea) => self.scan_block(&ea.block),
            Expr::Loop(el) => self.scan_block(&el.body),
            Expr::While(ew) => {
                self.scan_expr(&ew.cond);
                let mark = self.local_bindings.len();
                collect_cond_let_idents(&ew.cond, &mut self.local_bindings);
                self.scan_block(&ew.body);
                self.local_bindings.truncate(mark);
            }
            Expr::ForLoop(ef) => {
                self.scan_expr(&ef.expr);
                let mark = self.local_bindings.len();
                collect_pat_idents(&ef.pat, &mut self.local_bindings);
                self.scan_block(&ef.body);
                self.local_bindings.truncate(mark);
            }
            Expr::If(ei) => {
                self.scan_expr(&ei.cond);
                let mark = self.local_bindings.len();
                collect_cond_let_idents(&ei.cond, &mut self.local_bindings);
                self.scan_block(&ei.then_branch);
                self.local_bindings.truncate(mark);
                if let Some((_, else_e)) = &ei.else_branch {
                    self.scan_expr(else_e);
                }
            }
            Expr::Match(em) => {
                self.scan_expr(&em.expr);
                for arm in &em.arms {
                    let mark = self.local_bindings.len();
                    collect_pat_idents(&arm.pat, &mut self.local_bindings);
                    if let Some((_, g)) = &arm.guard {
                        self.scan_expr(g);
                    }
                    self.scan_expr(&arm.body);
                    self.local_bindings.truncate(mark);
                }
            }
            Expr::Closure(ec) => {
                let mark = self.local_bindings.len();
                for pat in &ec.inputs {
                    collect_pat_idents(pat, &mut self.local_bindings);
                }
                self.scan_expr(&ec.body);
                self.local_bindings.truncate(mark);
            }
            Expr::Let(el) => self.scan_expr(&el.expr),
            Expr::Paren(syn::ExprParen { expr: e, .. })
            | Expr::Group(syn::ExprGroup { expr: e, .. })
            | Expr::Unary(syn::ExprUnary { expr: e, .. })
            | Expr::Reference(syn::ExprReference { expr: e, .. })
            | Expr::Cast(syn::ExprCast { expr: e, .. })
            | Expr::Try(syn::ExprTry { expr: e, .. })
            | Expr::Await(syn::ExprAwait { base: e, .. })
            | Expr::Field(syn::ExprField { base: e, .. })
            | Expr::Return(syn::ExprReturn { expr: Some(e), .. })
            | Expr::Break(syn::ExprBreak { expr: Some(e), .. }) => self.scan_expr(e),
            Expr::Assign(ea) => {
                self.scan_expr(&ea.left);
                self.scan_expr(&ea.right);
                if expr_is_order_by_source(&ea.right, &self.order_by_vars) {
                    mark_var_if_ident(&ea.left, &mut self.order_by_vars);
                }
            }
            Expr::Binary(eb) => {
                self.scan_expr(&eb.left);
                self.scan_expr(&eb.right);
            }
            Expr::Tuple(syn::ExprTuple { elems, .. })
            | Expr::Array(syn::ExprArray { elems, .. }) => {
                for e in elems {
                    self.scan_expr(e);
                }
            }
            Expr::Struct(es) => {
                for f in &es.fields {
                    self.scan_expr(&f.expr);
                }
                if let Some(rest) = &es.rest {
                    self.scan_expr(rest);
                }
            }
            _ => {}
        }
    }

    fn scan_block(&mut self, block: &Block) {
        let const_mark = self.local_consts.len();
        let binding_mark = self.local_bindings.len();
        let var_mark = self.order_by_vars.len();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(Item::Const(c)) => {
                    self.local_consts.push(strip_raw_ident(&c.ident));
                }
                Stmt::Local(loc) => {
                    if let Some(init) = &loc.init {
                        self.scan_expr(&init.expr);
                        if let Some((_, div)) = &init.diverge {
                            self.scan_expr(div);
                        }
                        if expr_is_order_by_source(&init.expr, &self.order_by_vars) {
                            collect_pat_idents(&loc.pat, &mut self.order_by_vars);
                        }
                    }
                    collect_pat_idents(&loc.pat, &mut self.local_bindings);
                }
                Stmt::Expr(e, _) => self.scan_expr(e),
                _ => {}
            }
        }
        self.local_consts.truncate(const_mark);
        self.local_bindings.truncate(binding_mark);
        self.order_by_vars.truncate(var_mark);
    }

    fn scan_fn_body(&mut self, sig: &syn::Signature, block: &Block) {
        let mark = self.local_bindings.len();
        for arg in &sig.inputs {
            match arg {
                syn::FnArg::Receiver(_) => self.local_bindings.push("self".to_owned()),
                syn::FnArg::Typed(pt) => collect_pat_idents(&pt.pat, &mut self.local_bindings),
            }
        }
        self.scan_block(block);
        self.local_bindings.truncate(mark);
    }
}

pub(super) fn audit_item_order_by_concat(
    item: &Item,
    skip_cfg_test: bool,
    file_consts: &[String],
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut ctx = OrderByConcatCtx {
        file_consts,
        local_consts: Vec::new(),
        local_bindings: Vec::new(),
        order_by_vars: Vec::new(),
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
