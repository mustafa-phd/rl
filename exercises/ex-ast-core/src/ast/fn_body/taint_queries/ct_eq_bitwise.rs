//! فحص تدفّق معاملات الدالة إلى عمليتَي `^`/`^=` و`|`/`|=` القابلتين للوصول في `ct_eq`.

use syn::{BinOp, Block, Expr, Item, Stmt};

use super::positional_ct_helpers::{
    ELEM_ITER_METHODS, FOLD_ITER_METHODS, TaintScopes, bind_for_loop_pat_taint,
    bind_local_pat_taint, expr_is_statically_empty_iterable, expr_is_tainted, expr_is_terminator,
    macro_is_terminator,
};
use super::unwrap_transparent_expr;
use crate::ast::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    bind_pat_const_val_in, expr_const_bool_in, expr_const_val_in, ident_name,
    pat_matches_const_val,
};

#[derive(Default)]
struct CtEqBitwiseFlags {
    seen_xor: bool,
    seen_or: bool,
}

impl CtEqBitwiseFlags {
    fn done(&self) -> bool {
        self.seen_xor && self.seen_or
    }
}

pub(super) fn block_has_tainted_ct_cmp_bitwise_ops(block: &Block, params: &[&str]) -> bool {
    if params.is_empty() {
        return false;
    }
    let mut scopes = TaintScopes::new_many(params);
    let mut const_bools = ConstBoolScope::for_block(block);
    let mut flags = CtEqBitwiseFlags::default();
    scan_block_for_ct_cmp_ops(block, &mut scopes, &mut const_bools, &mut flags);
    flags.done()
}

fn scan_block_for_ct_cmp_ops(
    block: &Block,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    flags: &mut CtEqBitwiseFlags,
) {
    scopes.in_scope(|scopes| {
        const_bools.in_scope(|const_bools| {
            for stmt in &block.stmts {
                if flags.done() {
                    break;
                }
                match stmt {
                    Stmt::Local(local) => {
                        if let Some(init) = &local.init {
                            scan_expr_for_ct_cmp_ops(&init.expr, scopes, const_bools, flags);
                            if let Some((_, diverge)) = &init.diverge {
                                scan_expr_for_ct_cmp_ops(diverge, scopes, const_bools, flags);
                            }
                            bind_local_pat_taint(&local.pat, &init.expr, scopes);
                        } else {
                            scopes.bind_pat(&local.pat, false);
                        }
                        bind_local_const_bool(
                            const_bools,
                            &local.pat,
                            local.init.as_ref().map(|i| i.expr.as_ref()),
                        );
                    }
                    Stmt::Expr(expr, _) => {
                        scan_expr_for_ct_cmp_ops(expr, scopes, const_bools, flags);
                        if expr_is_terminator(expr, const_bools) {
                            break;
                        }
                    }
                    Stmt::Macro(sm) if macro_is_terminator(&sm.mac) => break,
                    Stmt::Item(Item::Const(ic)) => bind_const_item_bool(const_bools, ic),
                    Stmt::Macro(_) | Stmt::Item(_) => {}
                }
            }
        });
    });
}

fn scan_method_call_for_ct_cmp_ops(
    mc: &syn::ExprMethodCall,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    flags: &mut CtEqBitwiseFlags,
) {
    let method = ident_name(&mc.method);
    let tainted =
        expr_is_tainted(&mc.receiver, scopes) || mc.args.iter().any(|a| expr_is_tainted(a, scopes));
    if tainted {
        match method.as_str() {
            "bitxor" | "bitxor_assign" => flags.seen_xor = true,
            "bitor" | "bitor_assign" => flags.seen_or = true,
            _ => {}
        }
    }
    scan_expr_for_ct_cmp_ops(&mc.receiver, scopes, const_bools, flags);
    let recv_tainted = expr_is_tainted(&mc.receiver, scopes);
    let is_fold = FOLD_ITER_METHODS.contains(&method.as_str());
    let is_elem = ELEM_ITER_METHODS.contains(&method.as_str());
    for (idx, arg) in mc.args.iter().enumerate() {
        if let Expr::Closure(cl) = unwrap_transparent_expr(arg)
            && (is_fold || is_elem)
        {
            if expr_is_statically_empty_iterable(&mc.receiver, const_bools) {
                continue;
            }
            scopes.in_scope(|scopes| {
                if is_fold && idx == 1 {
                    let init_tainted = mc.args.first().is_some_and(|i| expr_is_tainted(i, scopes));
                    for (p_idx, p) in cl.inputs.iter().enumerate() {
                        scopes.bind_pat(
                            p,
                            if p_idx == 0 {
                                init_tainted
                            } else {
                                recv_tainted
                            },
                        );
                    }
                } else {
                    for p in &cl.inputs {
                        scopes.bind_pat(p, recv_tainted);
                    }
                }
                scan_expr_for_ct_cmp_ops(&cl.body, scopes, const_bools, flags);
            });
        } else {
            scan_expr_for_ct_cmp_ops(arg, scopes, const_bools, flags);
        }
    }
}

fn scan_match_for_ct_cmp_ops(
    em: &syn::ExprMatch,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    flags: &mut CtEqBitwiseFlags,
) {
    scan_expr_for_ct_cmp_ops(&em.expr, scopes, const_bools, flags);
    let scrut_tainted = expr_is_tainted(&em.expr, scopes);
    let scrut_val = expr_const_val_in(&em.expr, const_bools);
    for arm in &em.arms {
        if let Some(ref sv) = scrut_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        scopes.in_scope(|scopes| {
            const_bools.in_scope(|const_bools| {
                scopes.bind_pat(&arm.pat, scrut_tainted);
                if let Some(ref sv) = scrut_val {
                    bind_pat_const_val_in(const_bools, &arm.pat, sv);
                }
                let guard_false = arm.guard.as_ref().is_some_and(|(_, g)| {
                    scan_expr_for_ct_cmp_ops(g, scopes, const_bools, flags);
                    expr_const_bool_in(g, const_bools) == Some(false)
                });
                if !guard_false {
                    scan_expr_for_ct_cmp_ops(&arm.body, scopes, const_bools, flags);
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

fn scan_expr_for_ct_cmp_ops(
    expr: &Expr,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    flags: &mut CtEqBitwiseFlags,
) {
    if flags.done() {
        return;
    }
    match expr {
        Expr::Binary(bin) => {
            if expr_is_tainted(&bin.left, scopes) || expr_is_tainted(&bin.right, scopes) {
                match bin.op {
                    BinOp::BitXor(_) | BinOp::BitXorAssign(_) => flags.seen_xor = true,
                    BinOp::BitOr(_) | BinOp::BitOrAssign(_) => flags.seen_or = true,
                    _ => {}
                }
            }
            scan_expr_for_ct_cmp_ops(&bin.left, scopes, const_bools, flags);
            if !binary_rhs_is_dead(const_bools, bin) {
                scan_expr_for_ct_cmp_ops(&bin.right, scopes, const_bools, flags);
            }
        }
        Expr::MethodCall(mc) => scan_method_call_for_ct_cmp_ops(mc, scopes, const_bools, flags),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
                && let Some(seg) = ep.path.segments.last()
                && ec.args.iter().any(|a| expr_is_tainted(a, scopes))
            {
                match ident_name(&seg.ident).as_str() {
                    "bitxor" | "bitxor_assign" => flags.seen_xor = true,
                    "bitor" | "bitor_assign" => flags.seen_or = true,
                    _ => {}
                }
            }
            scan_expr_for_ct_cmp_ops(&ec.func, scopes, const_bools, flags);
            for arg in &ec.args {
                scan_expr_for_ct_cmp_ops(arg, scopes, const_bools, flags);
            }
        }
        Expr::ForLoop(fl) => {
            if expr_is_statically_empty_iterable(&fl.expr, const_bools) {
                return;
            }
            scan_expr_for_ct_cmp_ops(&fl.expr, scopes, const_bools, flags);
            scopes.in_scope(|scopes| {
                bind_for_loop_pat_taint(&fl.pat, &fl.expr, scopes);
                scan_block_for_ct_cmp_ops(&fl.body, scopes, const_bools, flags);
            });
        }
        Expr::While(ew) => {
            if let Expr::Let(el) = unwrap_transparent_expr(&ew.cond) {
                scan_expr_for_ct_cmp_ops(&el.expr, scopes, const_bools, flags);
                scopes.in_scope(|scopes| {
                    scopes.bind_pat(&el.pat, expr_is_tainted(&el.expr, scopes));
                    scan_block_for_ct_cmp_ops(&ew.body, scopes, const_bools, flags);
                });
                return;
            }
            scan_expr_for_ct_cmp_ops(&ew.cond, scopes, const_bools, flags);
            if expr_const_bool_in(&ew.cond, const_bools) != Some(false) {
                scan_block_for_ct_cmp_ops(&ew.body, scopes, const_bools, flags);
            }
        }
        Expr::Loop(el) => scan_block_for_ct_cmp_ops(&el.body, scopes, const_bools, flags),
        Expr::If(ei) => {
            scan_expr_for_ct_cmp_ops(&ei.cond, scopes, const_bools, flags);
            match expr_const_bool_in(&ei.cond, const_bools) {
                Some(true) => {
                    scan_block_for_ct_cmp_ops(&ei.then_branch, scopes, const_bools, flags)
                }
                Some(false) => {
                    if let Some((_, e)) = &ei.else_branch {
                        scan_expr_for_ct_cmp_ops(e, scopes, const_bools, flags);
                    }
                }
                None => {
                    scan_block_for_ct_cmp_ops(&ei.then_branch, scopes, const_bools, flags);
                    if let Some((_, e)) = &ei.else_branch {
                        scan_expr_for_ct_cmp_ops(e, scopes, const_bools, flags);
                    }
                }
            }
        }
        Expr::Match(em) => scan_match_for_ct_cmp_ops(em, scopes, const_bools, flags),
        Expr::Assign(assign) => {
            scan_expr_for_ct_cmp_ops(&assign.right, scopes, const_bools, flags);
            let rhs_tainted = expr_is_tainted(&assign.right, scopes);
            if let Expr::Path(ep) = unwrap_transparent_expr(&assign.left)
                && ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
            {
                scopes.update_existing(&ident_name(id), rhs_tainted);
            }
            scan_expr_for_ct_cmp_ops(&assign.left, scopes, const_bools, flags);
        }
        Expr::Block(eb) => scan_block_for_ct_cmp_ops(&eb.block, scopes, const_bools, flags),
        Expr::Unsafe(eu) => scan_block_for_ct_cmp_ops(&eu.block, scopes, const_bools, flags),
        Expr::Paren(ep) => scan_expr_for_ct_cmp_ops(&ep.expr, scopes, const_bools, flags),
        Expr::Group(eg) => scan_expr_for_ct_cmp_ops(&eg.expr, scopes, const_bools, flags),
        Expr::Reference(er) => scan_expr_for_ct_cmp_ops(&er.expr, scopes, const_bools, flags),
        Expr::Unary(eu) => scan_expr_for_ct_cmp_ops(&eu.expr, scopes, const_bools, flags),
        Expr::Cast(ec) => scan_expr_for_ct_cmp_ops(&ec.expr, scopes, const_bools, flags),
        Expr::Try(et) => scan_expr_for_ct_cmp_ops(&et.expr, scopes, const_bools, flags),
        Expr::Index(ei) => {
            scan_expr_for_ct_cmp_ops(&ei.expr, scopes, const_bools, flags);
            scan_expr_for_ct_cmp_ops(&ei.index, scopes, const_bools, flags);
        }
        Expr::Field(ef) => scan_expr_for_ct_cmp_ops(&ef.base, scopes, const_bools, flags),
        Expr::Tuple(et) => {
            for e in &et.elems {
                scan_expr_for_ct_cmp_ops(e, scopes, const_bools, flags);
            }
        }
        Expr::Array(ea) => {
            for e in &ea.elems {
                scan_expr_for_ct_cmp_ops(e, scopes, const_bools, flags);
            }
        }
        Expr::Return(er) => {
            if let Some(e) = &er.expr {
                scan_expr_for_ct_cmp_ops(e, scopes, const_bools, flags);
            }
        }
        Expr::Break(eb) => {
            if let Some(e) = &eb.expr {
                scan_expr_for_ct_cmp_ops(e, scopes, const_bools, flags);
            }
        }
        _ => {}
    }
}
