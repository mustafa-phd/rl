//! حارسان جديدان على مستوى شجرة `syn` 2 AST:
//! 1. `ebpf_unchecked_data_add`: يرفض الجمع غير المفحوص (`+` / `+=`) على `ctx.data()` في شيفرة eBPF.
//! 2. `extern_c_catch_unwind`: يرفض دوال `extern "C" fn` في بيئة `std` التي تفتقر إلى `std::panic::catch_unwind`.

mod ffi_unwind;
mod taint;

pub use ffi_unwind::audit_extern_c_requires_catch_unwind;

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::rc::Rc;

use ex_ast_core::ast::{
    ItemWalkOptions, LexicalScopeStack, MacroIndex, MacroTokenItem, attrs_is_false_in_prod,
    attrs_is_test_only, walk_expanded_items,
};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, ident_eq_raw, unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, ImplItem, Item, Stmt, TraitItem};

use super::SecurityAuditFinding;
use taint::{
    apply_ebpf_assign, bind_ebpf_pat, bind_ebpf_pat_opt, bind_pat_clean, expr_is_data_tainted,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum EbpfTaint {
    Clean,
    Tainted,
    Tuple(Rc<Vec<EbpfTaint>>),
}

impl EbpfTaint {
    pub(super) fn is_tainted(&self) -> bool {
        matches!(self, Self::Tainted)
    }

    pub(super) fn is_clean(&self) -> bool {
        match self {
            Self::Clean => true,
            Self::Tainted => false,
            Self::Tuple(elems) => elems.iter().all(Self::is_clean),
        }
    }

    pub(super) fn share(&self) -> Self {
        match self {
            Self::Clean => Self::Clean,
            Self::Tainted => Self::Tainted,
            Self::Tuple(elems) => Self::Tuple(Rc::clone(elems)),
        }
    }

    pub(super) fn merge(mut self, other: Self) -> Self {
        self.merge_in_place(other);
        self
    }

    pub(super) fn merge_in_place(&mut self, other: Self) {
        match (&mut *self, other) {
            (Self::Tainted, _) | (_, Self::Clean) => {}
            (_, Self::Tainted) => *self = Self::Tainted,
            (Self::Clean, Self::Tuple(b)) => *self = Self::Tuple(b),
            (Self::Tuple(a), Self::Tuple(b)) => {
                let a = Rc::make_mut(a);
                if b.len() > a.len() {
                    a.resize(b.len(), Self::Clean);
                }
                for (slot, val) in a.iter_mut().zip(b.iter()) {
                    slot.merge_in_place(val.share());
                }
            }
        }
    }
}

fn bind_cond_let_ebpf(
    cond: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: &MacroIndex,
) {
    bind_cond_let_ebpf_opt(cond, tainted, Some(macro_index));
}

fn bind_cond_let_ebpf_opt(
    cond: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Let(el) => bind_ebpf_pat_opt(&el.pat, &el.expr, tainted, macro_index),
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            bind_cond_let_ebpf_opt(&eb.left, tainted, macro_index);
            bind_cond_let_ebpf_opt(&eb.right, tainted, macro_index);
        }
        _ => {}
    }
}

pub(super) fn call_is_ufcs_data(func: &Expr) -> bool {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    ident_eq_raw(&last.ident, "data") && (ep.qself.is_some() || ep.path.segments.len() >= 2)
}

fn call_is_trait_method(func: &Expr, method: &str, trait_name: &str) -> bool {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    if !ident_eq_raw(&last.ident, method) {
        return false;
    }
    ep.qself.is_some()
        || ep
            .path
            .segments
            .iter()
            .rev()
            .skip(1)
            .any(|seg| ident_eq_raw(&seg.ident, trait_name))
}

pub(super) fn call_is_add_trait_method(func: &Expr) -> bool {
    call_is_trait_method(func, "add", "Add")
}

pub(super) fn call_is_unchecked_add_op(func: &Expr) -> Option<&'static str> {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return None;
    };
    let last = ep.path.segments.last()?;
    if ep.qself.is_none() && ep.path.segments.len() < 2 {
        return None;
    }
    if ident_eq_raw(&last.ident, "wrapping_add") {
        Some("wrapping_add")
    } else if ident_eq_raw(&last.ident, "unchecked_add") {
        Some("unchecked_add")
    } else {
        None
    }
}

pub(super) fn call_is_add_assign_trait_method(func: &Expr) -> bool {
    call_is_trait_method(func, "add_assign", "AddAssign")
}

struct EbpfScanCtx<'a> {
    macro_index: &'a MacroIndex,
    macro_depth: usize,
    branch_depth: usize,
    seen_lines: &'a mut HashSet<usize>,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl EbpfScanCtx<'_> {
    fn record(&mut self, line: usize, op_str: &str, item_name: &str) {
        if self.seen_lines.insert(line) {
            self.findings.push(SecurityAuditFinding {
                audit: "ebpf_unchecked_data_add",
                kind: "ebpf_unchecked_data_add",
                line,
                item_name: item_name.to_owned(),
                detail: format!(
                    "ebpf-bounds lint: unchecked `{op_str}` arithmetic on `ctx.data()` can overflow; use `checked_add(...)` before comparing against `ctx.data_end()`"
                ),
            });
        }
    }

    fn scan_expr(&mut self, expr: &Expr, tainted: &mut LexicalScopeStack<EbpfTaint>, item: &str) {
        match expr {
            Expr::Binary(eb) => {
                if matches!(eb.op, BinOp::Add(_))
                    && (expr_is_data_tainted(&eb.left, tainted, self.macro_index)
                        || expr_is_data_tainted(&eb.right, tainted, self.macro_index))
                {
                    self.record(eb.op.span().start().line.max(1), "+", item);
                } else if matches!(eb.op, BinOp::AddAssign(_))
                    && expr_is_data_tainted(&eb.left, tainted, self.macro_index)
                {
                    self.record(eb.op.span().start().line.max(1), "+=", item);
                }
                self.scan_expr(&eb.left, tainted, item);
                self.scan_expr(&eb.right, tainted, item);
            }
            Expr::Call(ec) => {
                if call_is_add_trait_method(&ec.func)
                    && ec.args.len() == 2
                    && (expr_is_data_tainted(&ec.args[0], tainted, self.macro_index)
                        || expr_is_data_tainted(&ec.args[1], tainted, self.macro_index))
                {
                    self.record(ec.func.span().start().line.max(1), "Add::add", item);
                } else if let Some(op_name) = call_is_unchecked_add_op(&ec.func)
                    && ec.args.len() == 2
                    && (expr_is_data_tainted(&ec.args[0], tainted, self.macro_index)
                        || expr_is_data_tainted(&ec.args[1], tainted, self.macro_index))
                {
                    self.record(ec.func.span().start().line.max(1), op_name, item);
                } else if call_is_add_assign_trait_method(&ec.func)
                    && ec.args.len() == 2
                    && expr_is_data_tainted(&ec.args[0], tainted, self.macro_index)
                {
                    self.record(
                        ec.func.span().start().line.max(1),
                        "AddAssign::add_assign",
                        item,
                    );
                }
                self.scan_expr(&ec.func, tainted, item);
                for arg in &ec.args {
                    self.scan_expr(arg, tainted, item);
                }
            }
            Expr::MethodCall(mc) => {
                let unchecked_method = if ident_eq_raw(&mc.method, "add") {
                    Some("add")
                } else if ident_eq_raw(&mc.method, "wrapping_add") {
                    Some("wrapping_add")
                } else if ident_eq_raw(&mc.method, "unchecked_add") {
                    Some("unchecked_add")
                } else {
                    None
                };
                if mc.args.len() == 1
                    && let Some(op_name) = unchecked_method
                    && (expr_is_data_tainted(&mc.receiver, tainted, self.macro_index)
                        || expr_is_data_tainted(&mc.args[0], tainted, self.macro_index))
                {
                    self.record(mc.method.span().start().line.max(1), op_name, item);
                } else if mc.args.len() == 1
                    && ident_eq_raw(&mc.method, "add_assign")
                    && expr_is_data_tainted(&mc.receiver, tainted, self.macro_index)
                {
                    self.record(mc.method.span().start().line.max(1), "add_assign", item);
                }
                self.scan_expr(&mc.receiver, tainted, item);
                for arg in &mc.args {
                    self.scan_expr(arg, tainted, item);
                }
            }
            Expr::Macro(em) => self.scan_macro(&em.mac, tainted, item),
            Expr::Assign(ea) => {
                self.scan_expr(&ea.right, tainted, item);
                self.scan_expr(&ea.left, tainted, item);
                apply_ebpf_assign(
                    &ea.left,
                    &ea.right,
                    tainted,
                    self.macro_index,
                    self.branch_depth > 0,
                );
            }
            Expr::Block(eb) => self.scan_block_scoped(&eb.block, tainted, item),
            Expr::Unsafe(eu) => self.scan_block_scoped(&eu.block, tainted, item),
            Expr::Async(ea) => self.scan_block_scoped(&ea.block, tainted, item),
            Expr::If(ei) => {
                self.scan_expr(&ei.cond, tainted, item);
                self.branch_depth += 1;
                tainted.in_scope(|sub| {
                    bind_cond_let_ebpf(&ei.cond, sub, self.macro_index);
                    self.scan_block_scoped(&ei.then_branch, sub, item);
                });
                if let Some((_, else_expr)) = &ei.else_branch {
                    tainted.in_scope(|sub| self.scan_expr(else_expr, sub, item));
                }
                self.branch_depth -= 1;
            }
            Expr::While(ew) => {
                self.scan_expr(&ew.cond, tainted, item);
                self.branch_depth += 1;
                tainted.in_scope(|sub| {
                    bind_cond_let_ebpf(&ew.cond, sub, self.macro_index);
                    self.scan_block_scoped(&ew.body, sub, item);
                });
                self.branch_depth -= 1;
            }
            Expr::Loop(el) => {
                self.branch_depth += 1;
                self.scan_block_scoped(&el.body, tainted, item);
                self.branch_depth -= 1;
            }
            Expr::ForLoop(ef) => {
                self.scan_expr(&ef.expr, tainted, item);
                self.branch_depth += 1;
                tainted.in_scope(|sub| {
                    bind_pat_clean(&ef.pat, sub);
                    self.scan_block_scoped(&ef.body, sub, item);
                });
                self.branch_depth -= 1;
            }
            Expr::Match(em) => {
                self.scan_expr(&em.expr, tainted, item);
                self.branch_depth += 1;
                for arm in &em.arms {
                    tainted.in_scope(|sub| {
                        bind_ebpf_pat(&arm.pat, &em.expr, sub, self.macro_index);
                        if let Some((_, g)) = &arm.guard {
                            self.scan_expr(g, sub, item);
                        }
                        self.scan_expr(&arm.body, sub, item);
                    });
                }
                self.branch_depth -= 1;
            }
            Expr::Closure(ec) => {
                tainted.in_scope(|sub| {
                    for pat in &ec.inputs {
                        bind_pat_clean(pat, sub);
                    }
                    self.scan_expr(&ec.body, sub, item);
                });
            }
            other => self.scan_expr_children(other, tainted, item),
        }
    }

    fn scan_expr_children(
        &mut self,
        expr: &Expr,
        tainted: &mut LexicalScopeStack<EbpfTaint>,
        item: &str,
    ) {
        match expr {
            Expr::Tuple(et) => et
                .elems
                .iter()
                .for_each(|e| self.scan_expr(e, tainted, item)),
            Expr::Array(ea) => ea
                .elems
                .iter()
                .for_each(|e| self.scan_expr(e, tainted, item)),
            Expr::Struct(es) => {
                es.fields
                    .iter()
                    .for_each(|f| self.scan_expr(&f.expr, tainted, item));
                if let Some(rest) = &es.rest {
                    self.scan_expr(rest, tainted, item);
                }
            }
            Expr::Field(ef) => self.scan_expr(&ef.base, tainted, item),
            Expr::Index(ei) => {
                self.scan_expr(&ei.expr, tainted, item);
                self.scan_expr(&ei.index, tainted, item);
            }
            Expr::Cast(e) => self.scan_expr(&e.expr, tainted, item),
            Expr::Reference(e) => self.scan_expr(&e.expr, tainted, item),
            Expr::Unary(e) => self.scan_expr(&e.expr, tainted, item),
            Expr::Paren(e) => self.scan_expr(&e.expr, tainted, item),
            Expr::Group(e) => self.scan_expr(&e.expr, tainted, item),
            Expr::Try(e) => self.scan_expr(&e.expr, tainted, item),
            Expr::Await(e) => self.scan_expr(&e.base, tainted, item),
            Expr::Let(e) => self.scan_expr(&e.expr, tainted, item),
            Expr::Return(e) => {
                if let Some(inner) = &e.expr {
                    self.scan_expr(inner, tainted, item);
                }
            }
            Expr::Break(e) => {
                if let Some(inner) = &e.expr {
                    self.scan_expr(inner, tainted, item);
                }
            }
            Expr::Range(e) => {
                if let Some(s) = &e.start {
                    self.scan_expr(s, tainted, item);
                }
                if let Some(end) = &e.end {
                    self.scan_expr(end, tainted, item);
                }
            }
            Expr::Repeat(e) => {
                self.scan_expr(&e.expr, tainted, item);
                self.scan_expr(&e.len, tainted, item);
            }
            Expr::RawAddr(e) => self.scan_expr(&e.expr, tainted, item),
            _ => {}
        }
    }

    fn scan_stmt(&mut self, stmt: &Stmt, sub: &mut LexicalScopeStack<EbpfTaint>, item: &str) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    self.scan_expr(&init.expr, sub, item);
                    if let Some((_, div)) = &init.diverge {
                        sub.in_scope(|div_sub| self.scan_expr(div, div_sub, item));
                    }
                    bind_ebpf_pat(&local.pat, &init.expr, sub, self.macro_index);
                } else {
                    bind_pat_clean(&local.pat, sub);
                }
            }
            Stmt::Expr(expr, _) => self.scan_expr(expr, sub, item),
            Stmt::Macro(sm) => self.scan_macro(&sm.mac, sub, item),
            Stmt::Item(_) => {}
        }
    }

    fn scan_macro(
        &mut self,
        mac: &syn::Macro,
        tainted: &mut LexicalScopeStack<EbpfTaint>,
        item: &str,
    ) {
        if self.macro_depth > 0 {
            return;
        }
        self.macro_depth += 1;
        let _ = self
            .macro_index
            .walk_expanded_expr_or_stmt_macro(mac, &mut |tok| {
                match tok {
                    MacroTokenItem::Expr(expr) => self.scan_expr(expr, tainted, item),
                    MacroTokenItem::Block(block) => self.scan_block_scoped(&block, tainted, item),
                    MacroTokenItem::Stmt(stmt) => self.scan_stmt(&stmt, tainted, item),
                    _ => {}
                }
                ControlFlow::Continue(())
            });
        self.macro_depth -= 1;
    }

    fn scan_block_scoped(
        &mut self,
        block: &Block,
        tainted: &mut LexicalScopeStack<EbpfTaint>,
        item: &str,
    ) {
        tainted.in_scope(|sub| {
            for stmt in &block.stmts {
                self.scan_stmt(stmt, sub, item);
            }
        });
    }

    fn scan_block(&mut self, block: &Block, item: &str) {
        let mut tainted = LexicalScopeStack::new();
        self.scan_block_scoped(block, &mut tainted, item);
    }

    fn scan_root_expr(&mut self, expr: &Expr, item: &str) {
        let mut tainted = LexicalScopeStack::new();
        self.scan_expr(expr, &mut tainted, item);
    }
}

/// يرصد الجمع غير المفحوص (`+` أو `+=`) على `ctx.data()` في شيفرة eBPF.
#[must_use]
pub fn audit_ebpf_unchecked_data_add(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    let mut seen_lines = HashSet::new();
    let mut scan = EbpfScanCtx {
        macro_index: parsed.macro_index(),
        macro_depth: 0,
        branch_depth: 0,
        seen_lines: &mut seen_lines,
        findings: &mut findings,
    };
    let opts = ItemWalkOptions::default()
        .with_fn_blocks(true)
        .with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _| {
        let is_skipped = |attrs: &[syn::Attribute]| {
            attrs_is_false_in_prod(attrs)
                || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
        };
        match item {
            Item::Fn(f) if !is_skipped(&f.attrs) => {
                with_stripped_ident(&f.sig.ident, |name| scan.scan_block(&f.block, name));
            }
            Item::Impl(imp) if !is_skipped(&imp.attrs) => {
                for ii in &imp.items {
                    match ii {
                        ImplItem::Fn(m) if !is_skipped(&m.attrs) => {
                            with_stripped_ident(&m.sig.ident, |name| {
                                scan.scan_block(&m.block, name);
                            });
                        }
                        ImplItem::Const(c) if !is_skipped(&c.attrs) => {
                            with_stripped_ident(&c.ident, |name| {
                                scan.scan_root_expr(&c.expr, name);
                            });
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) if !is_skipped(&tr.attrs) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && !is_skipped(&m.attrs)
                        && let Some(blk) = &m.default
                    {
                        with_stripped_ident(&m.sig.ident, |name| scan.scan_block(blk, name));
                    }
                }
            }
            Item::Const(c) if !is_skipped(&c.attrs) => {
                with_stripped_ident(&c.ident, |name| scan.scan_root_expr(&c.expr, name));
            }
            Item::Static(s) if !is_skipped(&s.attrs) => {
                with_stripped_ident(&s.ident, |name| scan.scan_root_expr(&s.expr, name));
            }
            _ => {}
        }
    });
    findings
}
