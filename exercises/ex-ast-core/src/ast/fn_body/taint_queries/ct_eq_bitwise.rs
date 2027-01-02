//! فحص تدفّق معاملات الدالة إلى عمليتَي `^`/`^=` و`|`/`|=` القابلتين للوصول في `ct_eq`.

use syn::{BinOp, Block, Expr, Item, Stmt};

use super::positional_ct_helpers::{
    ELEM_ITER_METHODS, FOLD_ITER_METHODS, TaintScopes, bind_for_loop_pat_taint,
    bind_local_pat_taint, expr_is_statically_empty_iterable, expr_is_tainted, expr_is_terminator,
    macro_is_terminator,
};
use super::unwrap_transparent_expr;
use crate::ast::walker::AstTraversalKernel;
use crate::ast::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    bind_pat_const_val_in, expr_const_bool_in, expr_const_val_in, ident_name,
    pat_matches_const_val,
};

struct DualTaintScopes {
    left: TaintScopes,
    right: TaintScopes,
}

impl DualTaintScopes {
    fn new(left: &str, right: &str) -> Self {
        Self {
            left: TaintScopes::new(left),
            right: TaintScopes::new(right),
        }
    }

    fn in_scope<R>(&mut self, f: impl FnOnce(&mut DualTaintScopesRef<'_>) -> R) -> R {
        self.left
            .in_scope(|l| self.right.in_scope(|r| f(&mut DualTaintScopesRef { l, r })))
    }
}

struct DualTaintScopesRef<'a> {
    l: &'a mut TaintScopes,
    r: &'a mut TaintScopes,
}

impl DualTaintScopesRef<'_> {
    fn in_scope<R>(&mut self, f: impl FnOnce(&mut DualTaintScopesRef<'_>) -> R) -> R {
        self.l
            .in_scope(|l| self.r.in_scope(|r| f(&mut DualTaintScopesRef { l, r })))
    }

    fn bind_pat(&mut self, pat: &syn::Pat, left: bool, right: bool) {
        self.l.bind_pat(pat, left);
        self.r.bind_pat(pat, right);
    }

    fn bind_local_pat(&mut self, pat: &syn::Pat, init: &Expr) {
        bind_local_pat_taint(pat, init, self.l);
        bind_local_pat_taint(pat, init, self.r);
    }

    fn bind_for_loop_pat(&mut self, pat: &syn::Pat, iter: &Expr) {
        bind_for_loop_pat_taint(pat, iter, self.l);
        bind_for_loop_pat_taint(pat, iter, self.r);
    }

    fn update_existing(&mut self, name: &str, left: bool, right: bool) {
        self.l.update_existing(name, left);
        self.r.update_existing(name, right);
    }

    fn expr_taint(&self, expr: &Expr) -> (bool, bool) {
        (expr_is_tainted(expr, self.l), expr_is_tainted(expr, self.r))
    }
}

#[derive(Default)]
struct CtEqBitwiseFlags {
    seen_xor: bool,
    seen_or: bool,
    loop_depth: usize,
}

impl CtEqBitwiseFlags {
    fn done(&self) -> bool {
        self.seen_xor && self.seen_or
    }

    fn record_xor(&mut self, both_tainted: bool) {
        if self.loop_depth > 0 && both_tainted {
            self.seen_xor = true;
        }
    }

    fn record_or(&mut self, both_tainted: bool) {
        if self.loop_depth > 0 && both_tainted {
            self.seen_or = true;
        }
    }

    fn in_loop(&mut self, f: impl FnOnce(&mut Self)) {
        self.loop_depth += 1;
        f(self);
        self.loop_depth -= 1;
    }
}

pub(super) fn block_has_tainted_ct_cmp_bitwise_ops(block: &Block, params: &[&str]) -> bool {
    let [first, second, ..] = params else {
        return false;
    };
    let mut scopes = DualTaintScopes::new(first, second);
    let mut const_bools = ConstBoolScope::for_block(block);
    let mut flags = CtEqBitwiseFlags::default();
    scopes.in_scope(|scopes| {
        let mut scanner = CtEqBitwiseScanner {
            scopes,
            const_bools: &mut const_bools,
            flags: &mut flags,
        };
        scanner.walk_block(block, ());
    });
    flags.done()
}

struct CtEqBitwiseScanner<'a, 'b> {
    scopes: &'a mut DualTaintScopesRef<'b>,
    const_bools: &'a mut ConstBoolScope,
    flags: &'a mut CtEqBitwiseFlags,
}

impl CtEqBitwiseScanner<'_, '_> {
    fn scan_binary(&mut self, bin: &syn::ExprBinary) {
        let (l1, r1) = self.scopes.expr_taint(&bin.left);
        let (l2, r2) = self.scopes.expr_taint(&bin.right);
        let both_tainted = (l1 || l2) && (r1 || r2);
        match bin.op {
            BinOp::BitXor(_) | BinOp::BitXorAssign(_) => self.flags.record_xor(both_tainted),
            BinOp::BitOr(_) | BinOp::BitOrAssign(_) => self.flags.record_or(both_tainted),
            _ => {}
        }
        self.visit_expr(&bin.left, ());
        if !binary_rhs_is_dead(self.const_bools, bin) {
            self.visit_expr(&bin.right, ());
        }
    }

    fn scan_call(&mut self, ec: &syn::ExprCall) {
        if let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
            && let Some(seg) = ep.path.segments.last()
        {
            let (mut has_left, mut has_right) = (false, false);
            for arg in &ec.args {
                let (al, ar) = self.scopes.expr_taint(arg);
                has_left |= al;
                has_right |= ar;
            }
            let both_tainted = has_left && has_right;
            match ident_name(&seg.ident).as_str() {
                "bitxor" | "bitxor_assign" => self.flags.record_xor(both_tainted),
                "bitor" | "bitor_assign" => self.flags.record_or(both_tainted),
                _ => {}
            }
        }
        self.visit_expr(&ec.func, ());
        for arg in &ec.args {
            self.visit_expr(arg, ());
        }
    }

    fn scan_method_call(&mut self, mc: &syn::ExprMethodCall) {
        let method = ident_name(&mc.method);
        let (mut has_left, mut has_right) = self.scopes.expr_taint(&mc.receiver);
        for arg in &mc.args {
            let (al, ar) = self.scopes.expr_taint(arg);
            has_left |= al;
            has_right |= ar;
        }
        let both_tainted = has_left && has_right;
        match method.as_str() {
            "bitxor" | "bitxor_assign" => self.flags.record_xor(both_tainted),
            "bitor" | "bitor_assign" => self.flags.record_or(both_tainted),
            _ => {}
        }
        self.visit_expr(&mc.receiver, ());
        let (recv_left, recv_right) = self.scopes.expr_taint(&mc.receiver);
        let is_fold = FOLD_ITER_METHODS.contains(&method.as_str());
        let is_elem = ELEM_ITER_METHODS.contains(&method.as_str());
        for (idx, arg) in mc.args.iter().enumerate() {
            if let Expr::Closure(cl) = unwrap_transparent_expr(arg)
                && (is_fold || is_elem)
            {
                if expr_is_statically_empty_iterable(&mc.receiver, self.const_bools) {
                    continue;
                }
                self.scopes.in_scope(|scopes| {
                    if is_fold && idx == 1 {
                        let (init_l, init_r) = mc
                            .args
                            .first()
                            .map_or((false, false), |i| scopes.expr_taint(i));
                        for (p_idx, p) in cl.inputs.iter().enumerate() {
                            if p_idx == 0 {
                                scopes.bind_pat(p, init_l, init_r);
                            } else {
                                scopes.bind_pat(p, recv_left, recv_right);
                            }
                        }
                    } else {
                        for p in &cl.inputs {
                            scopes.bind_pat(p, recv_left, recv_right);
                        }
                    }
                    self.flags.in_loop(|flags| {
                        let mut nested = CtEqBitwiseScanner {
                            scopes,
                            const_bools: self.const_bools,
                            flags,
                        };
                        nested.visit_expr(&cl.body, ());
                    });
                });
            } else {
                self.visit_expr(arg, ());
            }
        }
    }

    fn scan_match(&mut self, em: &syn::ExprMatch) {
        self.visit_expr(&em.expr, ());
        let (scrut_l, scrut_r) = self.scopes.expr_taint(&em.expr);
        let scrut_val = expr_const_val_in(&em.expr, self.const_bools);
        for arm in &em.arms {
            if let Some(ref sv) = scrut_val
                && pat_matches_const_val(&arm.pat, sv) == Some(false)
            {
                continue;
            }
            self.scopes.in_scope(|scopes| {
                self.const_bools.in_scope(|const_bools| {
                    scopes.bind_pat(&arm.pat, scrut_l, scrut_r);
                    if let Some(ref sv) = scrut_val {
                        bind_pat_const_val_in(const_bools, &arm.pat, sv);
                    }
                    let mut nested = CtEqBitwiseScanner {
                        scopes,
                        const_bools,
                        flags: self.flags,
                    };
                    let guard_false = arm.guard.as_ref().is_some_and(|(_, g)| {
                        nested.visit_expr(g, ());
                        expr_const_bool_in(g, nested.const_bools) == Some(false)
                    });
                    if !guard_false {
                        nested.visit_expr(&arm.body, ());
                    }
                });
            });
            if let Some(ref sv) = scrut_val
                && arm.guard.is_none()
                && pat_matches_const_val(&arm.pat, sv) == Some(true)
            {
                break;
            }
        }
    }

    fn scan_for_loop(&mut self, fl: &syn::ExprForLoop) {
        if expr_is_statically_empty_iterable(&fl.expr, self.const_bools) {
            return;
        }
        self.visit_expr(&fl.expr, ());
        self.scopes.in_scope(|scopes| {
            scopes.bind_for_loop_pat(&fl.pat, &fl.expr);
            self.flags.in_loop(|flags| {
                let mut nested = CtEqBitwiseScanner {
                    scopes,
                    const_bools: self.const_bools,
                    flags,
                };
                nested.visit_block(&fl.body, ());
            });
        });
    }

    fn scan_while_loop(&mut self, ew: &syn::ExprWhile) {
        if let Expr::Let(el) = unwrap_transparent_expr(&ew.cond) {
            self.visit_expr(&el.expr, ());
            let (el_l, el_r) = self.scopes.expr_taint(&el.expr);
            self.scopes.in_scope(|scopes| {
                scopes.bind_pat(&el.pat, el_l, el_r);
                self.flags.in_loop(|flags| {
                    let mut nested = CtEqBitwiseScanner {
                        scopes,
                        const_bools: self.const_bools,
                        flags,
                    };
                    nested.visit_block(&ew.body, ());
                });
            });
            return;
        }
        self.visit_expr(&ew.cond, ());
        if expr_const_bool_in(&ew.cond, self.const_bools) != Some(false) {
            self.flags.in_loop(|flags| {
                let mut nested = CtEqBitwiseScanner {
                    scopes: self.scopes,
                    const_bools: self.const_bools,
                    flags,
                };
                nested.visit_block(&ew.body, ());
            });
        }
    }

    fn scan_if_expr(&mut self, ei: &syn::ExprIf) {
        self.visit_expr(&ei.cond, ());
        match expr_const_bool_in(&ei.cond, self.const_bools) {
            Some(true) => self.visit_block(&ei.then_branch, ()),
            Some(false) => {
                if let Some((_, e)) = &ei.else_branch {
                    self.visit_expr(e, ());
                }
            }
            None => {
                self.visit_block(&ei.then_branch, ());
                if let Some((_, e)) = &ei.else_branch {
                    self.visit_expr(e, ());
                }
            }
        }
    }

    fn scan_assign(&mut self, assign: &syn::ExprAssign) {
        self.visit_expr(&assign.right, ());
        let (rhs_l, rhs_r) = self.scopes.expr_taint(&assign.right);
        if let Expr::Path(ep) = unwrap_transparent_expr(&assign.left)
            && ep.qself.is_none()
            && let Some(id) = ep.path.get_ident()
        {
            self.scopes.update_existing(&ident_name(id), rhs_l, rhs_r);
        }
        self.visit_expr(&assign.left, ());
    }
}

impl<'ast> AstTraversalKernel<'ast> for CtEqBitwiseScanner<'_, '_> {
    type Ctx = ();

    #[inline]
    fn should_stop(&self) -> bool {
        self.flags.done()
    }

    fn visit_block(&mut self, block: &'ast Block, _ctx: ()) {
        self.scopes.in_scope(|scopes| {
            self.const_bools.in_scope(|const_bools| {
                let mut nested = CtEqBitwiseScanner {
                    scopes,
                    const_bools,
                    flags: self.flags,
                };
                for stmt in &block.stmts {
                    if nested.should_stop() {
                        break;
                    }
                    match stmt {
                        Stmt::Local(local) => {
                            if let Some(init) = &local.init {
                                nested.visit_expr(&init.expr, ());
                                if let Some((_, diverge)) = &init.diverge {
                                    nested.visit_expr(diverge, ());
                                }
                                nested.scopes.bind_local_pat(&local.pat, &init.expr);
                            } else {
                                nested.scopes.bind_pat(&local.pat, false, false);
                            }
                            bind_local_const_bool(
                                nested.const_bools,
                                &local.pat,
                                local.init.as_ref().map(|i| i.expr.as_ref()),
                            );
                        }
                        Stmt::Expr(expr, _) => {
                            nested.visit_expr(expr, ());
                            if expr_is_terminator(expr, nested.const_bools) {
                                break;
                            }
                        }
                        Stmt::Macro(sm) if macro_is_terminator(&sm.mac) => break,
                        Stmt::Item(Item::Const(ic)) => bind_const_item_bool(nested.const_bools, ic),
                        Stmt::Macro(_) | Stmt::Item(_) => {}
                    }
                }
            });
        });
    }

    fn visit_expr(&mut self, expr: &'ast Expr, _ctx: ()) {
        if self.should_stop() {
            return;
        }
        match expr {
            Expr::Binary(bin) => self.scan_binary(bin),
            Expr::MethodCall(mc) => self.scan_method_call(mc),
            Expr::Call(ec) => self.scan_call(ec),
            Expr::ForLoop(fl) => self.scan_for_loop(fl),
            Expr::While(ew) => self.scan_while_loop(ew),
            Expr::Loop(el) => {
                self.flags.in_loop(|flags| {
                    let mut nested = CtEqBitwiseScanner {
                        scopes: self.scopes,
                        const_bools: self.const_bools,
                        flags,
                    };
                    nested.visit_block(&el.body, ());
                });
            }
            Expr::If(ei) => self.scan_if_expr(ei),
            Expr::Match(em) => self.scan_match(em),
            Expr::Assign(assign) => self.scan_assign(assign),
            Expr::Closure(_)
            | Expr::Async(_)
            | Expr::Const(_)
            | Expr::TryBlock(_)
            | Expr::Macro(_)
            | Expr::Let(_)
            | Expr::RawAddr(_)
            | Expr::Await(_)
            | Expr::Range(_)
            | Expr::Repeat(_)
            | Expr::Struct(_)
            | Expr::Yield(_) => {}
            _ => self.walk_expr_default(expr, ()),
        }
    }
}
