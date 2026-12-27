//! فحص حلقة الاستطلاع النشطة في `VolatileReg::wait_ready`:
//! - التحقّق من وجود قراءة متطايرة قابلة للوصول عبر `self.read()` أو عبر أسلوب مساعد خاص
//!   على `self` (مثل `self.is_ready(mask)`) خالٍ من `unsafe` ومقيّد بـ `MAX_HELPER_DEPTH`.
//! - التحقّق من وقوع `core::hint::spin_loop()` على مسار الاستمرار غير المشروط في نفس
//!   الحلقة النشطة (ورفض الأغلفة الشرطية مثل `if max_polls == 0 { spin_loop(); }`).

use std::collections::HashSet;

use syn::{Block, Expr, ExprMethodCall, Item, Stmt};

use super::spin_path::{
    analyze_spin_block, analyze_spin_expr, call_matches_name, collect_while_exit_flags,
    macro_is_diverging, unwrap_transparent,
};
use crate::ParsedSource;
use crate::ast::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use crate::ast::{
    ConstBoolScope, FnBody, ReachableEvent, binary_rhs_is_dead, bind_const_item_bool,
    bind_local_const_bool, bind_pat_const_val_in, collect_pat_idents, expr_const_bool_in,
    expr_const_val_in, expr_is_statically_empty_range, ident_eq, ident_name, pat_matches_const_val,
    walk_reachable_block, walk_reachable_expr,
};

const MAX_HELPER_DEPTH: usize = 16;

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

fn expr_is_self_ident(expr: &Expr) -> bool {
    matches!(
        unwrap_transparent(expr),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.is_ident("self")
    )
}

fn self_helper_reachably_reads(
    method_name: &str,
    parsed: &ParsedSource,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> bool {
    if depth >= MAX_HELPER_DEPTH {
        return false;
    }
    let bodies = parsed.fn_bodies(method_name);
    if bodies.is_empty() {
        return false;
    }
    bodies.into_iter().all(|helper| {
        if !helper.is_private()
            || helper.is_unsafe_fn()
            || helper.has_unsafe_block()
            || !helper.has_receiver_param()
        {
            return false;
        }
        let block_id = std::ptr::from_ref(helper.block()) as usize;
        if !visited.insert(block_id) {
            return false;
        }
        let ok = block_reachably_reads_self(helper.block(), parsed, visited, depth + 1);
        visited.remove(&block_id);
        ok
    })
}

fn event_reads_self(
    ev: ReachableEvent<'_>,
    parsed: &ParsedSource,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> WalkAction {
    match ev {
        ReachableEvent::Expr(Expr::MethodCall(mc)) if expr_is_self_ident(&mc.receiver) => {
            if ident_eq(&mc.method, "read")
                || self_helper_reachably_reads(&ident_name(&mc.method), parsed, visited, depth)
            {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        }
        ReachableEvent::Expr(Expr::Call(ec)) if ec.args.first().is_some_and(expr_is_self_ident) => {
            if call_matches_name(ec, "read", parsed) {
                return WalkAction::Break;
            }
            if let Expr::Path(ep) = unwrap_transparent(&ec.func)
                && let Some(seg) = ep.path.segments.last()
                && self_helper_reachably_reads(&ident_name(&seg.ident), parsed, visited, depth)
            {
                return WalkAction::Break;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    }
}

fn block_reachably_reads_self(
    block: &Block,
    parsed: &ParsedSource,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> bool {
    walk_reachable_block(block, 0, |ev, _| {
        event_reads_self(ev, parsed, visited, depth)
    })
}

fn expr_reachably_reads_self(
    expr: &Expr,
    parsed: &ParsedSource,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> bool {
    walk_reachable_expr(expr, 0, |ev, _| {
        event_reads_self(ev, parsed, visited, depth)
    })
}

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
                    expr_reachably_reads_self(&c.body, self.parsed, visited, 0)
                }) || repeat
                    .is_some_and(|rc| expr_reachably_reads_self(&rc.body, self.parsed, visited, 0));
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
                let reads = block_reachably_reads_self(&el.body, self.parsed, &mut visited, 0);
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
                let reads = expr_reachably_reads_self(&ew.cond, self.parsed, &mut visited, 0)
                    || block_reachably_reads_self(&ew.body, self.parsed, &mut visited, 0);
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
                let reads = block_reachably_reads_self(&ef.body, self.parsed, &mut visited, 0)
                    || repeat.is_some_and(|rc| {
                        expr_reachably_reads_self(&rc.body, self.parsed, &mut visited, 0)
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
