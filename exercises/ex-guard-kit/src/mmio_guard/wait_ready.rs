//! فحص حلقة الاستطلاع النشطة في `VolatileReg::wait_ready`:
//! - التحقّق من وجود قراءة متطايرة قابلة للوصول عبر `self.read()` أو عبر أسلوب مساعد خاص
//!   على `self` (مثل `self.is_ready(mask)`) خالٍ من `unsafe` ومقيّد بـ `MAX_HELPER_DEPTH`.
//! - التحقّق من وقوع `core::hint::spin_loop()` على مسار الاستمرار غير المشروط في نفس
//!   الحلقة النشطة (ورفض الأغلفة الشرطية مثل `if max_polls == 0 { spin_loop(); }`).

use std::collections::HashSet;

use syn::{Block, Expr, ExprMethodCall, Item, Stmt};

use super::shadow::{
    call_matches_name, collect_while_exit_flags, macro_is_diverging, unwrap_transparent,
};
use super::spin_path::{IterExitKind, analyze_spin_block, analyze_spin_expr};
use super::{
    block_unconditionally_reads_self, expr_unconditionally_reads_self,
    while_cond_unconditionally_reads,
};
use crate::ParsedSource;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use ex_ast_core::ast::{
    ConstBoolScope, FnBody, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    bind_pat_const_val_in, collect_pat_idents, expr_const_bool_in, expr_const_val_in,
    expr_is_statically_empty_range, ident_eq, ident_name, pat_matches_const_val,
};

const CONSUMING_LOOP_METHODS: &[&str] = &[
    "for_each",
    "try_for_each",
    "collect",
    "count",
    "fold",
    "try_fold",
    "rfold",
    "try_rfold",
    "reduce",
    "try_reduce",
    "any",
    "all",
    "find",
    "find_map",
    "try_find",
    "position",
    "rposition",
    "sum",
    "product",
    "last",
    "nth",
];

fn iter_method_exit_kind(method: &str) -> IterExitKind {
    match method {
        "any" | "find" | "position" | "rposition" => IterExitKind::Bool(true),
        "all" => IterExitKind::Bool(false),
        "try_for_each" | "try_fold" | "try_rfold" | "try_reduce" | "try_find" => {
            IterExitKind::TryBreak
        }
        _ => IterExitKind::None,
    }
}

fn iter_method_closure(mc: &ExprMethodCall) -> Option<(&syn::ExprClosure, IterExitKind)> {
    let method = ident_name(&mc.method);
    let arg_idx = match method.as_str() {
        "any" | "all" | "for_each" | "try_for_each" | "find" | "find_map" | "try_find"
        | "position" | "rposition" | "reduce" | "try_reduce" => 0,
        "fold" | "try_fold" | "rfold" | "try_rfold" => 1,
        _ => return None,
    };
    let exit_kind = iter_method_exit_kind(method.as_str());
    let arg = mc.args.get(arg_idx)?;
    if let Expr::Closure(c) = unwrap_transparent(arg) {
        Some((c, exit_kind))
    } else {
        None
    }
}

mod repeat_exit;

use repeat_exit::{for_loop_repeat_with_exit_kind, repeat_with_consuming_exit_kind};

struct WaitReadyLoopScan<'a> {
    parsed: &'a ParsedSource,
    const_bools: ConstBoolScope,
    has_read_in_loop: bool,
    has_uncond_spin_in_loop: bool,
    has_colocated_pair: bool,
    has_unguarded_read_loop: bool,
}

impl WaitReadyLoopScan<'_> {
    fn record(&mut self, reads: bool, spins: bool) {
        self.has_read_in_loop |= reads;
        self.has_uncond_spin_in_loop |= spins;
        self.has_colocated_pair |= reads && spins;
        if reads && !spins {
            self.has_unguarded_read_loop = true;
        }
    }

    fn scan_method_call(&mut self, mc: &ExprMethodCall, visited: &mut HashSet<usize>) {
        self.expr(&mc.receiver);
        let is_consuming = CONSUMING_LOOP_METHODS
            .iter()
            .any(|&m| ident_eq(&mc.method, m));
        if is_consuming && !expr_is_statically_empty_range(&mc.receiver) {
            let parsed = self.parsed;
            let repeat = ex_ast_core::ast::iter_chain_repeat_with_closure(&mc.receiver, |ec| {
                call_matches_name(ec, "repeat_with", parsed)
            });
            let iter_cl = iter_method_closure(mc);
            if repeat.is_some() || iter_cl.is_some() {
                let reads = iter_cl.is_some_and(|(c, _)| {
                    expr_unconditionally_reads_self(
                        &c.body,
                        self.parsed,
                        &mut self.const_bools,
                        visited,
                    )
                }) || repeat.is_some_and(|rc| {
                    expr_unconditionally_reads_self(
                        &rc.body,
                        self.parsed,
                        &mut self.const_bools,
                        visited,
                    )
                });
                let spins = iter_cl.is_some_and(|(c, exit_kind)| {
                    analyze_spin_expr(&c.body, &[], exit_kind, self.parsed, &mut self.const_bools)
                        .is_unconditional_on_continue()
                }) || repeat.is_some_and(|rc| {
                    let exit_kind =
                        repeat_with_consuming_exit_kind(mc, iter_cl.map(|(c, _)| c), self.parsed);
                    analyze_spin_expr(&rc.body, &[], exit_kind, self.parsed, &mut self.const_bools)
                        .is_unconditional_on_continue()
                });
                self.record(reads, spins);
            }
        }
        for arg in &mc.args {
            self.expr(arg);
        }
    }

    fn scan_match(&mut self, em: &syn::ExprMatch) {
        self.expr(&em.expr);
        let scrut_val = expr_const_val_in(&em.expr, &self.const_bools);
        for arm in &em.arms {
            if let Some(ref sv) = scrut_val
                && pat_matches_const_val(&arm.pat, sv) == Some(false)
            {
                continue;
            }
            ConstBoolScope::in_scope_with(
                self,
                |s| &mut s.const_bools,
                |this| {
                    if let Some(ref sv) = scrut_val {
                        bind_pat_const_val_in(&mut this.const_bools, &arm.pat, sv);
                    } else {
                        let mut names = Vec::new();
                        collect_pat_idents(&arm.pat, &mut names);
                        for name in names {
                            this.const_bools.bind(name, None);
                        }
                    }
                    let dead_guard = arm.guard.as_ref().is_some_and(|(_, g)| {
                        this.expr(g);
                        expr_const_bool_in(g, &this.const_bools) == Some(false)
                    });
                    if !dead_guard {
                        this.expr(&arm.body);
                    }
                },
            );
            if let Some(ref sv) = scrut_val
                && arm.guard.is_none()
                && pat_matches_const_val(&arm.pat, sv) == Some(true)
            {
                break;
            }
        }
    }

    fn expr(&mut self, expr: &Expr) {
        match unwrap_transparent(expr) {
            Expr::Loop(el) => {
                let mut visited = HashSet::new();
                let reads = block_unconditionally_reads_self(
                    &el.body,
                    self.parsed,
                    &mut self.const_bools,
                    &mut visited,
                );
                let spins = analyze_spin_block(
                    &el.body,
                    &[],
                    IterExitKind::None,
                    self.parsed,
                    &mut self.const_bools,
                )
                .is_unconditional_on_continue();
                self.record(reads, spins);
                self.block(&el.body);
            }
            Expr::While(ew) => {
                self.expr(&ew.cond);
                if expr_const_bool_in(&ew.cond, &self.const_bools) == Some(false) {
                    return;
                }
                let mut visited = HashSet::new();
                let reads = while_cond_unconditionally_reads(
                    &ew.cond,
                    self.parsed,
                    &mut self.const_bools,
                    &mut visited,
                ) || block_unconditionally_reads_self(
                    &ew.body,
                    self.parsed,
                    &mut self.const_bools,
                    &mut visited,
                );
                let mut exit_flags = Vec::new();
                collect_while_exit_flags(&ew.cond, &mut exit_flags);
                let spins = analyze_spin_block(
                    &ew.body,
                    &exit_flags,
                    IterExitKind::None,
                    self.parsed,
                    &mut self.const_bools,
                )
                .is_unconditional_on_continue();
                self.record(reads, spins);
                self.block(&ew.body);
            }
            Expr::ForLoop(ef) => {
                self.expr(&ef.expr);
                if expr_is_statically_empty_range(&ef.expr) {
                    return;
                }
                let parsed = self.parsed;
                let repeat = ex_ast_core::ast::iter_chain_repeat_with_closure(&ef.expr, |ec| {
                    call_matches_name(ec, "repeat_with", parsed)
                });
                let mut visited = HashSet::new();
                let reads = block_unconditionally_reads_self(
                    &ef.body,
                    self.parsed,
                    &mut self.const_bools,
                    &mut visited,
                ) || repeat.is_some_and(|rc| {
                    expr_unconditionally_reads_self(
                        &rc.body,
                        self.parsed,
                        &mut self.const_bools,
                        &mut visited,
                    )
                });
                let spins = analyze_spin_block(
                    &ef.body,
                    &[],
                    IterExitKind::None,
                    self.parsed,
                    &mut self.const_bools,
                )
                .is_unconditional_on_continue()
                    || repeat.is_some_and(|rc| {
                        let exit_kind = for_loop_repeat_with_exit_kind(ef, self.parsed);
                        analyze_spin_expr(
                            &rc.body,
                            &[],
                            exit_kind,
                            self.parsed,
                            &mut self.const_bools,
                        )
                        .is_unconditional_on_continue()
                    });
                self.record(reads, spins);
                self.block(&ef.body);
            }
            Expr::MethodCall(mc) => {
                let mut visited = HashSet::new();
                self.scan_method_call(mc, &mut visited);
            }
            Expr::If(eif) => {
                self.expr(&eif.cond);
                let else_expr = eif.else_branch.as_ref().map(|(_, eb)| eb.as_ref());
                match expr_const_bool_in(&eif.cond, &self.const_bools) {
                    Some(true) => self.block(&eif.then_branch),
                    Some(false) => {
                        if let Some(eb) = else_expr {
                            self.expr(eb);
                        }
                    }
                    None => {
                        self.block(&eif.then_branch);
                        if let Some(eb) = else_expr {
                            self.expr(eb);
                        }
                    }
                }
            }
            Expr::Match(em) => self.scan_match(em),
            Expr::Block(eb) => self.block(&eb.block),
            Expr::Unsafe(eu) => self.block(&eu.block),
            Expr::Binary(eb) => {
                self.expr(&eb.left);
                if !binary_rhs_is_dead(&self.const_bools, eb) {
                    self.expr(&eb.right);
                }
            }
            Expr::Closure(_) => {}
            other => {
                let _ = walk_expr_children_prunable(other, true, |ev, _| match ev {
                    AstEvent::Expr(child) => {
                        self.expr(child);
                        WalkAction::SkipChildren
                    }
                    AstEvent::Block(b) => {
                        self.block(b);
                        WalkAction::SkipChildren
                    }
                    AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
                    _ => WalkAction::Continue,
                });
            }
        }
    }

    fn block(&mut self, block: &Block) {
        ConstBoolScope::in_scope_with(
            self,
            |s| &mut s.const_bools,
            |this| {
                for stmt in &block.stmts {
                    match stmt {
                        Stmt::Local(local) => {
                            if let Some(init) = &local.init {
                                this.expr(&init.expr);
                                if let Some((_, diverge)) = &init.diverge {
                                    this.expr(diverge);
                                }
                            }
                            bind_local_const_bool(
                                &mut this.const_bools,
                                &local.pat,
                                local.init.as_ref().map(|i| i.expr.as_ref()),
                            );
                        }
                        Stmt::Expr(expr, _) => {
                            this.expr(expr);
                            let terminates = matches!(
                                unwrap_transparent(expr),
                                Expr::Return(_) | Expr::Break(_) | Expr::Continue(_)
                            ) || matches!(
                                unwrap_transparent(expr),
                                Expr::Macro(em) if macro_is_diverging(&em.mac)
                            );
                            if terminates {
                                break;
                            }
                        }
                        Stmt::Macro(sm) if macro_is_diverging(&sm.mac) => break,
                        Stmt::Item(Item::Const(ic)) => {
                            bind_const_item_bool(&mut this.const_bools, ic);
                        }
                        Stmt::Item(_) | Stmt::Macro(_) => {}
                    }
                }
            },
        );
    }
}

pub(super) fn verify_wait_ready_polling_loop(
    body: &FnBody<'_>,
    parsed: &ParsedSource,
) -> Result<(), String> {
    let mut scan = WaitReadyLoopScan {
        parsed,
        const_bools: ConstBoolScope::for_block(body.block()),
        has_read_in_loop: false,
        has_uncond_spin_in_loop: false,
        has_colocated_pair: false,
        has_unguarded_read_loop: false,
    };
    scan.block(body.block());

    if !scan.has_read_in_loop {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::wait_ready` الدالة `self.read()` داخل حلقة استطلاع نشطة وقابلة للوصول."
                .to_string(),
        );
    }
    if !scan.has_uncond_spin_in_loop {
        return Err(
            "انتهاك الانتظار النشط: يجب استدعاء `core::hint::spin_loop()` على مسار الاستمرار غير المشروط داخل حلقة نشطة وقابلة للوصول في `VolatileReg::wait_ready` (وليس داخل فرع شرطي أو ميت مثل `if false` أو خارج الحلقة)."
                .to_string(),
        );
    }
    if !scan.has_colocated_pair || scan.has_unguarded_read_loop {
        return Err(
            "انتهاك الانتظار النشط: يجب أن تستدعي `VolatileReg::wait_ready` كلًا من `self.read()` و`core::hint::spin_loop()` على مسار الاستمرار غير المشروط في كل حلقة استطلاع قابلة للوصول (وليس في حلقتين منفصلتين أو حلقة إضافية ميتة)."
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
pub(super) struct ReadOutcome {
    pub(super) ft_no: bool,
    pub(super) ft_hit: bool,
    pub(super) cont_no: bool,
    pub(super) cont_hit: bool,
    pub(super) exit_no: bool,
    pub(super) exit_hit: bool,
    pub(super) brk_no: u32,
    pub(super) brk_hit: u32,
}

impl ReadOutcome {
    pub(super) const fn empty() -> Self {
        Self {
            ft_no: false,
            ft_hit: false,
            cont_no: false,
            cont_hit: false,
            exit_no: false,
            exit_hit: false,
            brk_no: 0,
            brk_hit: 0,
        }
    }
    pub(super) const fn exits() -> Self {
        let mut s = Self::empty();
        s.exit_no = true;
        s
    }
    pub(super) const fn no_read() -> Self {
        let mut s = Self::empty();
        s.ft_no = true;
        s
    }
    pub(super) const fn read() -> Self {
        let mut s = Self::empty();
        s.ft_hit = true;
        s
    }
    pub(super) const fn cont_no() -> Self {
        let mut s = Self::empty();
        s.cont_no = true;
        s
    }
    pub(super) const fn brk_no(mask: u32) -> Self {
        let mut s = Self::empty();
        s.brk_no = mask;
        s
    }
    pub(super) const fn seq(self, next: Self) -> Self {
        let mut o = Self {
            ft_no: false,
            ft_hit: false,
            ..self
        };
        if self.ft_no {
            o.ft_no |= next.ft_no;
            o.ft_hit |= next.ft_hit;
            o.cont_no |= next.cont_no;
            o.cont_hit |= next.cont_hit;
            o.exit_no |= next.exit_no;
            o.exit_hit |= next.exit_hit;
            o.brk_no |= next.brk_no;
            o.brk_hit |= next.brk_hit;
        }
        if self.ft_hit {
            o.ft_hit |= next.ft_no || next.ft_hit;
            o.cont_hit |= next.cont_no || next.cont_hit;
            o.exit_hit |= next.exit_no || next.exit_hit;
            o.brk_hit |= next.brk_no | next.brk_hit;
        }
        o
    }
    pub(super) const fn union(self, b: Self) -> Self {
        Self {
            ft_no: self.ft_no || b.ft_no,
            ft_hit: self.ft_hit || b.ft_hit,
            cont_no: self.cont_no || b.cont_no,
            cont_hit: self.cont_hit || b.cont_hit,
            exit_no: self.exit_no || b.exit_no,
            exit_hit: self.exit_hit || b.exit_hit,
            brk_no: self.brk_no | b.brk_no,
            brk_hit: self.brk_hit | b.brk_hit,
        }
    }
    pub(super) const fn is_unconditional_in_loop(self) -> bool {
        (self.ft_hit || self.cont_hit || self.exit_hit) && !self.ft_no && !self.cont_no
    }
    pub(super) const fn is_unconditional_helper(self) -> bool {
        (self.ft_hit || self.exit_hit) && !self.ft_no && !self.exit_no
    }
}
