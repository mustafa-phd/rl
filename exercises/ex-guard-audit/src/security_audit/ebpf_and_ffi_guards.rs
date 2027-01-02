//! حارسان جديدان على مستوى شجرة `syn` 2 AST:
//! 1. `ebpf_unchecked_data_add`: يرفض الجمع غير المفحوص (`+` / `+=`) على `ctx.data()` في شيفرة eBPF.
//! 2. `extern_c_catch_unwind`: يرفض دوال `extern "C" fn` في بيئة `std` التي تفتقر إلى `std::panic::catch_unwind`.

mod ffi_unwind;
mod taint;

pub use ffi_unwind::{ExternCCatchUnwindRule, audit_extern_c_requires_catch_unwind};

use std::collections::HashSet;
use std::rc::Rc;

use ex_ast_core::ast::{
    LexicalScopeStack, MacroExpandConfig, MacroExpandingWalker, MacroIndex, attrs_is_false_in_prod,
    attrs_is_test_only, with_owner_scope,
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
    seen_lines: &'a mut HashSet<usize>,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl EbpfScanCtx<'_> {
    fn audit_block(&mut self, block: &Block, item: &str) {
        let mut walker = EbpfItemWalker {
            macro_index: self.macro_index,
            tainted: LexicalScopeStack::new(),
            macro_depth: 0,
            branch_depth: 0,
            item,
            seen_lines: self.seen_lines,
            findings: self.findings,
        };
        walker.walk_block(block, ());
    }

    fn audit_root_expr(&mut self, expr: &Expr, item: &str) {
        let mut walker = EbpfItemWalker {
            macro_index: self.macro_index,
            tainted: LexicalScopeStack::new(),
            macro_depth: 0,
            branch_depth: 0,
            item,
            seen_lines: self.seen_lines,
            findings: self.findings,
        };
        walker.walk_expr(expr, ());
    }
}

struct EbpfItemWalker<'idx, 'a> {
    macro_index: &'idx MacroIndex,
    tainted: LexicalScopeStack<EbpfTaint>,
    macro_depth: usize,
    branch_depth: usize,
    item: &'a str,
    seen_lines: &'a mut HashSet<usize>,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl EbpfItemWalker<'_, '_> {
    fn record(&mut self, line: usize, op_str: &str) {
        if self.seen_lines.insert(line) {
            super::FindingSink::new("ebpf_unchecked_data_add", self.findings).push(
                "ebpf_unchecked_data_add",
                line,
                self.item,
                format!(
                    "ebpf-bounds lint: unchecked `{op_str}` arithmetic on `ctx.data()` can overflow; use `checked_add(...)` before comparing against `ctx.data_end()`"
                ),
            );
        }
    }
}

impl<'idx> MacroExpandingWalker<'idx> for EbpfItemWalker<'idx, '_> {
    type Ctx = ();

    fn macro_index(&self) -> Option<&'idx MacroIndex> {
        Some(self.macro_index)
    }

    fn macro_expand_config(&self) -> MacroExpandConfig {
        MacroExpandConfig::new(1)
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn with_lexical_scope(&mut self, f: impl FnOnce(&mut Self)) {
        with_owner_scope(self, |s| &mut s.tainted, f);
    }

    fn visit_stmt(&mut self, stmt: &Stmt, (): (), is_tail: bool) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    self.visit_expr(&init.expr, ());
                    if let Some((_, div)) = &init.diverge {
                        self.with_lexical_scope(|sub| sub.visit_expr(div, ()));
                    }
                    bind_ebpf_pat(&local.pat, &init.expr, &mut self.tainted, self.macro_index);
                } else {
                    bind_pat_clean(&local.pat, &mut self.tainted);
                }
            }
            _ => self.walk_stmt_default(stmt, (), is_tail),
        }
    }

    fn visit_expr(&mut self, expr: &Expr, (): ()) {
        match expr {
            Expr::Binary(eb) => {
                if matches!(eb.op, BinOp::Add(_))
                    && (expr_is_data_tainted(&eb.left, &mut self.tainted, self.macro_index)
                        || expr_is_data_tainted(&eb.right, &mut self.tainted, self.macro_index))
                {
                    self.record(eb.op.span().start().line.max(1), "+");
                } else if matches!(eb.op, BinOp::AddAssign(_))
                    && expr_is_data_tainted(&eb.left, &mut self.tainted, self.macro_index)
                {
                    self.record(eb.op.span().start().line.max(1), "+=");
                }
                self.walk_expr_default(expr, ());
            }
            Expr::Call(ec) => {
                let mut args = ec.args.iter();
                if ec.args.len() == 2
                    && let (Some(arg0), Some(arg1)) = (args.next(), args.next())
                {
                    if call_is_add_trait_method(&ec.func)
                        && (expr_is_data_tainted(arg0, &mut self.tainted, self.macro_index)
                            || expr_is_data_tainted(arg1, &mut self.tainted, self.macro_index))
                    {
                        self.record(ec.func.span().start().line.max(1), "Add::add");
                    } else if let Some(op_name) = call_is_unchecked_add_op(&ec.func)
                        && (expr_is_data_tainted(arg0, &mut self.tainted, self.macro_index)
                            || expr_is_data_tainted(arg1, &mut self.tainted, self.macro_index))
                    {
                        self.record(ec.func.span().start().line.max(1), op_name);
                    } else if call_is_add_assign_trait_method(&ec.func)
                        && expr_is_data_tainted(arg0, &mut self.tainted, self.macro_index)
                    {
                        self.record(ec.func.span().start().line.max(1), "AddAssign::add_assign");
                    }
                }
                self.walk_expr_default(expr, ());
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
                    && let Some(arg0) = mc.args.first()
                    && let Some(op_name) = unchecked_method
                    && (expr_is_data_tainted(&mc.receiver, &mut self.tainted, self.macro_index)
                        || expr_is_data_tainted(arg0, &mut self.tainted, self.macro_index))
                {
                    self.record(mc.method.span().start().line.max(1), op_name);
                } else if mc.args.len() == 1
                    && ident_eq_raw(&mc.method, "add_assign")
                    && expr_is_data_tainted(&mc.receiver, &mut self.tainted, self.macro_index)
                {
                    self.record(mc.method.span().start().line.max(1), "add_assign");
                }
                self.walk_expr_default(expr, ());
            }
            Expr::Assign(ea) => {
                self.visit_expr(&ea.right, ());
                self.visit_expr(&ea.left, ());
                apply_ebpf_assign(
                    &ea.left,
                    &ea.right,
                    &mut self.tainted,
                    self.macro_index,
                    self.branch_depth > 0,
                );
            }
            Expr::If(ei) => {
                self.visit_expr(&ei.cond, ());
                self.branch_depth += 1;
                self.with_lexical_scope(|sub| {
                    bind_cond_let_ebpf(&ei.cond, &mut sub.tainted, sub.macro_index);
                    sub.visit_block(&ei.then_branch, ());
                });
                if let Some((_, else_expr)) = &ei.else_branch {
                    self.with_lexical_scope(|sub| sub.visit_expr(else_expr, ()));
                }
                self.branch_depth -= 1;
            }
            Expr::While(ew) => {
                self.visit_expr(&ew.cond, ());
                self.branch_depth += 1;
                self.with_lexical_scope(|sub| {
                    bind_cond_let_ebpf(&ew.cond, &mut sub.tainted, sub.macro_index);
                    sub.visit_block(&ew.body, ());
                });
                self.branch_depth -= 1;
            }
            Expr::Loop(el) => {
                self.branch_depth += 1;
                self.visit_block(&el.body, ());
                self.branch_depth -= 1;
            }
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, ());
                self.branch_depth += 1;
                self.with_lexical_scope(|sub| {
                    bind_pat_clean(&ef.pat, &mut sub.tainted);
                    sub.visit_block(&ef.body, ());
                });
                self.branch_depth -= 1;
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr, ());
                self.branch_depth += 1;
                for arm in &em.arms {
                    self.with_lexical_scope(|sub| {
                        bind_ebpf_pat(&arm.pat, &em.expr, &mut sub.tainted, sub.macro_index);
                        if let Some((_, g)) = &arm.guard {
                            sub.visit_expr(g, ());
                        }
                        sub.visit_expr(&arm.body, ());
                    });
                }
                self.branch_depth -= 1;
            }
            Expr::Closure(ec) => {
                self.with_lexical_scope(|sub| {
                    for pat in &ec.inputs {
                        bind_pat_clean(pat, &mut sub.tainted);
                    }
                    sub.visit_expr(&ec.body, ());
                });
            }
            _ => self.walk_expr_default(expr, ()),
        }
    }
}

#[derive(Default)]
struct EbpfUncheckedDataAddSession {
    seen_lines: HashSet<usize>,
}

impl<'ast> crate::AstPassSession<'ast> for EbpfUncheckedDataAddSession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &crate::AuditContext<'ast>,
        findings: &mut Vec<SecurityAuditFinding>,
    ) {
        let skip_cfg_test = ctx.skip_cfg_test();
        let mut scan = EbpfScanCtx {
            macro_index: ctx.parsed.macro_index(),
            seen_lines: &mut self.seen_lines,
            findings,
        };
        let is_skipped = |attrs: &[syn::Attribute]| {
            attrs_is_false_in_prod(attrs)
                || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
        };
        match item {
            Item::Fn(f) if !is_skipped(&f.attrs) => {
                with_stripped_ident(&f.sig.ident, |name| scan.audit_block(&f.block, name));
            }
            Item::Impl(imp) if !is_skipped(&imp.attrs) => {
                for ii in &imp.items {
                    match ii {
                        ImplItem::Fn(m) if !is_skipped(&m.attrs) => {
                            with_stripped_ident(&m.sig.ident, |name| {
                                scan.audit_block(&m.block, name);
                            });
                        }
                        ImplItem::Const(c) if !is_skipped(&c.attrs) => {
                            with_stripped_ident(&c.ident, |name| {
                                scan.audit_root_expr(&c.expr, name);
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
                        with_stripped_ident(&m.sig.ident, |name| scan.audit_block(blk, name));
                    }
                }
            }
            Item::Const(c) if !is_skipped(&c.attrs) => {
                with_stripped_ident(&c.ident, |name| scan.audit_root_expr(&c.expr, name));
            }
            Item::Static(s) if !is_skipped(&s.attrs) => {
                with_stripped_ident(&s.ident, |name| scan.audit_root_expr(&s.expr, name));
            }
            _ => {}
        }
    }
}

/// قاعدة [`crate::AstPassRule`] لرصد الجمع غير المفحوص على `ctx.data()` في شيفرة eBPF.
pub struct EbpfUncheckedDataAddRule;

impl crate::AstPassRule for EbpfUncheckedDataAddRule {
    fn pass_kind(&self) -> crate::AstPassKind {
        crate::AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        _ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn crate::AstPassSession<'ast> + 'ast> {
        Box::new(EbpfUncheckedDataAddSession::default())
    }
}

/// يرصد الجمع غير المفحوص (`+` أو `+=`) على `ctx.data()` في شيفرة eBPF.
#[must_use]
pub fn audit_ebpf_unchecked_data_add(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&EbpfUncheckedDataAddRule])
}
