//! فحص استيفاء `ORDER BY` الديناميكي داخل `format!` و`format_args!` و`write!` و`writeln!` (مع `concat!` والتعليقات المضمّنة).

use super::order_by_scan::contains_order_by_ws;
pub(super) use super::order_by_scan::format_macro_has_order_by_interpolation;
pub(super) use crate::security::format_macro::macro_is_format;
pub(super) use ex_ast_core::index::collect_full_path_use_aliases;

use std::collections::HashSet;

use ex_ast_core::ast::{ScopedAstWalker, collect_pat_idents};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_in_raw, ident_to_owned_stripped, item_attrs,
    line_of, unwrap_expr, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, ImplItem, Item, Stmt, TraitItem};

use crate::security_audit::{SecurityAuditFinding, collect_concat_literals_cursor};

fn is_screaming_const_ident(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn block_tail_expr(block: &Block) -> Option<&Expr> {
    match block.stmts.last()? {
        Stmt::Expr(e, None) => Some(e),
        _ => None,
    }
}

fn macro_is_concat(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|s| ident_eq_raw(&s.ident, "concat"))
}

fn expr_contains_order_by_literal(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(ls),
            ..
        }) => contains_order_by_ws(&ls.value()),
        Expr::Macro(em) if macro_is_concat(&em.mac) => {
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
        Expr::Block(eb) => block_tail_expr(&eb.block).is_some_and(expr_contains_order_by_literal),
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
        Expr::Block(eb) => {
            block_tail_expr(&eb.block).is_some_and(|e| expr_is_order_by_source(e, order_by_vars))
        }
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
    skip_cfg_test: bool,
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
            Expr::Macro(em) if macro_is_concat(&em.mac) => true,
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident() {
                    with_stripped_ident(id, |name| {
                        !self.local_bindings.contains(name)
                            && (self.file_consts.contains(name)
                                || self.local_consts.contains(name)
                                || is_screaming_const_ident(name))
                    })
                } else {
                    ep.path.segments.last().is_some_and(|s| {
                        with_stripped_ident(&s.ident, |n| self.file_consts.contains(n))
                    })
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
        let ok = block_tail_expr(block).is_some_and(|e| self.is_static(e));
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

    fn check_format_macro_order_by(&mut self, mac: &syn::Macro) {
        let Some(last) = mac.path.segments.last() else {
            return;
        };
        let is_write = ident_in_raw(&last.ident, &["write", "writeln"]);
        if !is_write && !ident_in_raw(&last.ident, &["format", "format_args"]) {
            return;
        }
        let Ok(args) = mac
            .parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        else {
            return;
        };
        let mut iter = args.iter();
        let (mut has_base, mut has_dynamic) = (false, false);
        let write_dst = if is_write {
            let Some(dst_arg) = iter.next() else {
                return;
            };
            let dst = match unwrap_expr(dst_arg) {
                Expr::Reference(er) => unwrap_expr(&er.expr),
                other => other,
            };
            if expr_is_order_by_source(dst, &self.order_by_vars) {
                has_base = true;
            }
            Some(dst)
        } else {
            None
        };
        let Some(fmt_arg) = iter.next() else {
            return;
        };
        if let Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(ls),
            ..
        }) = unwrap_expr(fmt_arg)
        {
            let s = ls.value();
            has_base |= contains_order_by_ws(&s);
            for part in s.replace("{{", "").split('{').skip(1) {
                if let Some((raw, _)) = part.split_once('}') {
                    let inner = raw.split(':').next().unwrap_or("").trim();
                    if !inner.is_empty()
                        && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        if self.order_by_vars.contains(inner) {
                            has_base = true;
                        } else if self.local_bindings.contains(inner)
                            || !(self.file_consts.contains(inner)
                                || self.local_consts.contains(inner))
                        {
                            has_dynamic = true;
                        }
                    }
                }
            }
        } else if expr_is_order_by_source(fmt_arg, &self.order_by_vars) {
            has_base = true;
        }
        for arg in iter {
            let val = match unwrap_expr(arg) {
                Expr::Assign(ea) => &ea.right,
                other => other,
            };
            if expr_is_order_by_source(val, &self.order_by_vars) {
                has_base = true;
            } else if !self.is_static(val) {
                has_dynamic = true;
            }
        }
        if has_base && has_dynamic {
            push_order_by_concat_finding(line_of(mac.path.span()), "format!", self.findings);
        } else if has_base && let Some(dst) = write_dst {
            mark_var_if_ident(dst, &mut self.order_by_vars);
        }
    }

    fn visit_cond_block(&mut self, cond: &Expr, body: &Block) {
        self.visit_expr(cond, ());
        self.local_bindings.enter();
        collect_cond_let_idents(cond, &mut self.local_bindings);
        self.visit_block(body, ());
        self.local_bindings.leave();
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

    fn scan_item(&mut self, item: &Item) {
        if self.skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        match item {
            Item::Fn(f) => self.scan_fn_body(&f.sig, &f.block),
            Item::Const(c) => self.visit_expr(&c.expr, ()),
            Item::Static(s) => self.visit_expr(&s.expr, ()),
            Item::Macro(m) => self.check_format_macro_order_by(&m.mac),
            Item::Mod(m) => {
                if let Some((_, items)) = &m.content {
                    for child in items {
                        self.scan_item(child);
                    }
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !(self.skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs))
                    {
                        self.scan_fn_body(&m.sig, &m.block);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                        && !(self.skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs))
                    {
                        self.scan_fn_body(&m.sig, blk);
                    }
                }
            }
            _ => {}
        }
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

    fn visit_macro(&mut self, mac: &'ast syn::Macro, _ctx: Self::Ctx) {
        self.check_format_macro_order_by(mac);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt, _ctx: Self::Ctx, _is_tail: bool) {
        match stmt {
            Stmt::Item(item) => {
                if let Item::Const(c) = item {
                    self.local_consts.insert(ident_to_owned_stripped(&c.ident));
                }
                self.scan_item(item);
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
            Stmt::Macro(sm) => self.visit_macro(&sm.mac, ()),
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
                } else if ident_eq_raw(&mc.method, "insert_str") && mc.args.len() == 2 {
                    self.check_append(
                        &mc.receiver,
                        &mc.args[1],
                        mc.method.span(),
                        "String::insert_str",
                    );
                } else if ident_in_raw(&mc.method, &["concat", "join"]) {
                    let recv = match unwrap_expr(&mc.receiver) {
                        Expr::Reference(er) => unwrap_expr(&er.expr),
                        other => other,
                    };
                    if let Expr::Array(arr) = recv
                        && arr
                            .elems
                            .iter()
                            .any(|e| expr_is_order_by_source(e, &self.order_by_vars))
                        && arr.elems.iter().any(|e| {
                            !expr_is_order_by_source(e, &self.order_by_vars) && !self.is_static(e)
                        })
                    {
                        push_order_by_concat_finding(
                            line_of(mc.method.span()),
                            "[...].concat",
                            self.findings,
                        );
                    }
                }
            }
            Expr::Macro(em) => {
                self.walk_expr_default(expr, ());
                self.check_format_macro_order_by(&em.mac);
            }
            Expr::Call(ec) => {
                self.walk_expr_default(expr, ());
                if let Expr::Path(ep) = unwrap_expr(&ec.func)
                    && let Some(last) = ep.path.segments.last()
                {
                    if ec.args.len() == 2 && ident_eq_raw(&last.ident, "push_str") {
                        self.check_append(
                            &ec.args[0],
                            &ec.args[1],
                            ep.path.span(),
                            "String::push_str",
                        );
                    } else if ec.args.len() == 3 && ident_eq_raw(&last.ident, "insert_str") {
                        self.check_append(
                            &ec.args[0],
                            &ec.args[2],
                            ep.path.span(),
                            "String::insert_str",
                        );
                    }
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
            Expr::While(ew) => self.visit_cond_block(&ew.cond, &ew.body),
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, ());
                self.local_bindings.enter();
                self.local_bindings.insert_pat(&ef.pat);
                self.visit_block(&ef.body, ());
                self.local_bindings.leave();
            }
            Expr::If(ei) => {
                self.visit_cond_block(&ei.cond, &ei.then_branch);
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
        skip_cfg_test,
        file_consts,
        local_consts: ScopedNameSet::default(),
        local_bindings: ScopedNameSet::default(),
        order_by_vars: ScopedNameSet::default(),
        findings,
    };
    ctx.scan_item(item);
}
