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
use super::spin_path::{analyze_spin_block, analyze_spin_expr};
use super::{
    block_unconditionally_reads_self, expr_unconditionally_reads_self,
    while_cond_unconditionally_reads,
};
use crate::ParsedSource;
use crate::ast::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use crate::ast::{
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

fn iter_chain_repeat_with_closure<'a>(
    mut expr: &'a Expr,
    parsed: &ParsedSource,
) -> Option<&'a syn::ExprClosure> {
    loop {
        match unwrap_transparent(expr) {
            Expr::MethodCall(mc) => {
                if expr_is_statically_empty_range(expr) {
                    return None;
                }
                expr = &mc.receiver;
            }
            Expr::Call(ec) => {
                if ec.args.len() == 1
                    && call_matches_name(ec, "repeat_with", parsed)
                    && let Expr::Closure(closure) = unwrap_transparent(&ec.args[0])
                {
                    return Some(closure);
                }
                return None;
            }
            _ => return None,
        }
    }
}

fn iter_method_closure(mc: &ExprMethodCall) -> Option<(&syn::ExprClosure, Option<bool>)> {
    let method = ident_name(&mc.method);
    let (arg_idx, exit_val) = match method.as_str() {
        "any" => (0, Some(true)),
        "all" => (0, Some(false)),
        "for_each" | "try_for_each" | "find" | "find_map" | "try_find" | "position"
        | "rposition" | "reduce" | "try_reduce" => (0, None),
        "fold" | "try_fold" | "rfold" | "try_rfold" => (1, None),
        _ => return None,
    };
    let arg = mc.args.get(arg_idx)?;
    if let Expr::Closure(c) = unwrap_transparent(arg) {
        Some((c, exit_val))
    } else {
        None
    }
}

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
            let repeat = iter_chain_repeat_with_closure(&mc.receiver, self.parsed);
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
                let spins = iter_cl.is_some_and(|(c, exit_val)| {
                    analyze_spin_expr(&c.body, &[], exit_val, self.parsed, &mut self.const_bools)
                        .is_unconditional_on_continue()
                }) || repeat.is_some_and(|rc| {
                    let exit_val = if ident_eq(&mc.method, "any") {
                        Some(true)
                    } else if ident_eq(&mc.method, "all") {
                        Some(false)
                    } else {
                        None
                    };
                    analyze_spin_expr(&rc.body, &[], exit_val, self.parsed, &mut self.const_bools)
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
            let cp = self.const_bools.enter_scope();
            if let Some(ref sv) = scrut_val {
                bind_pat_const_val_in(&mut self.const_bools, &arm.pat, sv);
            } else {
                let mut names = Vec::new();
                collect_pat_idents(&arm.pat, &mut names);
                for name in names {
                    self.const_bools.bind(name, None);
                }
            }
            let dead_guard = arm.guard.as_ref().is_some_and(|(_, g)| {
                self.expr(g);
                expr_const_bool_in(g, &self.const_bools) == Some(false)
            });
            if !dead_guard {
                self.expr(&arm.body);
            }
            self.const_bools.leave_scope(cp);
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
                let spins =
                    analyze_spin_block(&el.body, &[], None, self.parsed, &mut self.const_bools)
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
                    None,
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
                let repeat = iter_chain_repeat_with_closure(&ef.expr, self.parsed);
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
                let spins =
                    analyze_spin_block(&ef.body, &[], None, self.parsed, &mut self.const_bools)
                        .is_unconditional_on_continue()
                        || repeat.is_some_and(|rc| {
                            analyze_spin_expr(
                                &rc.body,
                                &[],
                                Some(true),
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
        let cp = self.const_bools.enter_scope();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        self.expr(&init.expr);
                        if let Some((_, diverge)) = &init.diverge {
                            self.expr(diverge);
                        }
                    }
                    bind_local_const_bool(
                        &mut self.const_bools,
                        &local.pat,
                        local.init.as_ref().map(|i| i.expr.as_ref()),
                    );
                }
                Stmt::Expr(expr, _) => {
                    self.expr(expr);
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
                Stmt::Item(Item::Const(ic)) => bind_const_item_bool(&mut self.const_bools, ic),
                Stmt::Item(_) | Stmt::Macro(_) => {}
            }
        }
        self.const_bools.leave_scope(cp);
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

pub(super) fn analyze_fence_expr(
    expr: &Expr,
    source: Option<&ParsedSource>,
    labels: &mut Vec<String>,
) -> super::shadow::FenceOutcome {
    use super::shadow::{FenceOutcome, call_is_compiler_fence_seq_cst};
    match unwrap_transparent(expr) {
        Expr::Call(c) => {
            if call_is_compiler_fence_seq_cst(c, source) {
                return FenceOutcome::hit();
            }
            c.args
                .iter()
                .fold(analyze_fence_expr(&c.func, source, labels), |a, arg| {
                    a.seq(analyze_fence_expr(arg, source, labels))
                })
        }
        Expr::MethodCall(mc) => {
            let base = mc.args.iter().fold(
                analyze_fence_expr(&mc.receiver, source, labels),
                |a, arg| a.seq(analyze_fence_expr(arg, source, labels)),
            );
            if ident_eq(&mc.method, "for_each") {
                base.seq(FenceOutcome::dirty())
            } else {
                base
            }
        }
        Expr::ForLoop(_) | Expr::While(_) | Expr::Loop(_) => FenceOutcome::dirty(),
        Expr::Return(er) => er.expr.as_deref().map_or(FenceOutcome::ret_no_hit(), |e| {
            analyze_fence_expr(e, source, labels).seq(FenceOutcome::ret_no_hit())
        }),
        Expr::Break(eb) => {
            if let Some(lbl) = &eb.label
                && let Some(idx) = labels.iter().rposition(|l| l == &ident_name(&lbl.ident))
                && idx < 32
            {
                let mut o = eb.expr.as_ref().map_or(FenceOutcome::no_hit(), |e| {
                    analyze_fence_expr(e, source, labels)
                });
                let bit = 1u32 << idx;
                o.brk_no |= if (o.ft & 1) != 0 { bit } else { 0 };
                o.brk_dirty |= if (o.ft & 2) != 0 { bit } else { 0 };
                o.brk_hit |= if (o.ft & 4) != 0 { bit } else { 0 };
                o.ft &= !0b111;
                return o;
            }
            FenceOutcome::exits()
        }
        Expr::Block(eb) => {
            let Some(lbl) = &eb.label else {
                return super::analyze_fence_block(&eb.block, source, labels);
            };
            let idx = labels.len();
            labels.push(ident_name(&lbl.name.ident));
            let mut o = super::analyze_fence_block(&eb.block, source, labels);
            labels.pop();
            if idx < 32 {
                let bit = 1u32 << idx;
                for (brk, flag) in [
                    (&mut o.brk_no, 1),
                    (&mut o.brk_dirty, 2),
                    (&mut o.brk_hit, 4),
                ] {
                    if (*brk & bit) != 0 {
                        o.ft |= flag;
                        *brk &= !bit;
                    }
                }
            }
            o
        }
        Expr::Unsafe(eu) => super::analyze_fence_block(&eu.block, source, labels),
        Expr::If(eif) => {
            let co = analyze_fence_expr(&eif.cond, source, labels);
            let else_f = |lbls: &mut Vec<String>| {
                eif.else_branch
                    .as_ref()
                    .map_or(FenceOutcome::no_hit(), |(_, eb)| {
                        analyze_fence_expr(eb, source, lbls)
                    })
            };
            let bo = match expr_const_bool_in(&eif.cond, &ConstBoolScope::new()) {
                Some(true) => super::analyze_fence_block(&eif.then_branch, source, labels),
                Some(false) => else_f(labels),
                None => {
                    let t = super::analyze_fence_block(&eif.then_branch, source, labels);
                    t.union(else_f(labels))
                }
            };
            co.seq(bo)
        }
        Expr::Match(em) => analyze_fence_expr(&em.expr, source, labels).seq(
            em.arms.iter().fold(FenceOutcome::exits(), |a, arm| {
                a.union(analyze_fence_expr(&arm.body, source, labels))
            }),
        ),
        _ => FenceOutcome::no_hit(),
    }
}
