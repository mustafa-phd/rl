//! دوال مساعدة لأقنعة أعلام الخروج والاستعارة القابلة للتعديل في `spin_path`.

use syn::{Expr, ExprMatch, PointerMutability};

use super::super::shadow::{call_matches_name, unwrap_transparent};
use super::{SpinOutcome, analyze_spin_expr_ctx};
use crate::ParsedSource;
use ex_ast_core::ast::{
    ConstBoolScope, bind_pat_const_val_in, collect_pat_idents, expr_const_bool_in,
    expr_const_val_in, ident_eq, ident_name, pat_matches_const_val, visit_value_expr_children,
};

pub(super) fn analyze_spin_composite_expr(
    expr: &Expr,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    parsed: &ParsedSource,
    sub: &mut impl FnMut(&Expr) -> SpinOutcome,
) -> SpinOutcome {
    match expr {
        Expr::Call(ec) => {
            let acc = ec.args.iter().fold(sub(&ec.func), |a, arg| a.seq(sub(arg)));
            if call_matches_name(ec, "spin_loop", parsed) {
                acc.seq(SpinOutcome::spun())
            } else {
                acc
            }
        }
        Expr::MethodCall(mc) => mc
            .args
            .iter()
            .fold(sub(&mc.receiver), |a, arg| a.seq(sub(arg))),
        Expr::Reference(er) => {
            let mut out = sub(&er.expr);
            if er.mutability.is_some() {
                out.may_clear_mask |=
                    mut_borrowed_exit_flag_mask(&er.expr, exit_flags, shadowed_exit_mask);
            }
            out
        }
        Expr::RawAddr(er) => {
            let mut out = sub(&er.expr);
            if matches!(er.mutability, PointerMutability::Mut(_)) {
                out.may_clear_mask |=
                    mut_borrowed_exit_flag_mask(&er.expr, exit_flags, shadowed_exit_mask);
            }
            out
        }
        Expr::Binary(eb) => {
            let (l, r) = (sub(&eb.left), sub(&eb.right));
            let mut out = if matches!(eb.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) {
                l.seq(SpinOutcome::no_spin().union(r))
            } else {
                l.seq(r)
            };
            if matches!(
                eb.op,
                syn::BinOp::BitAndAssign(_)
                    | syn::BinOp::BitOrAssign(_)
                    | syn::BinOp::BitXorAssign(_)
            ) {
                out.may_clear_mask |=
                    mut_borrowed_exit_flag_mask(&eb.left, exit_flags, shadowed_exit_mask);
            }
            out
        }
        other => {
            let mut acc = SpinOutcome::no_spin();
            visit_value_expr_children(other, |child| {
                acc = acc.seq(sub(child));
            });
            acc
        }
    }
}

pub(super) fn analyze_spin_break(
    brk: &syn::ExprBreak,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let expr_out = brk.expr.as_deref().map_or(SpinOutcome::no_spin(), |e| {
        analyze_spin_expr_ctx(
            e,
            exit_flags,
            shadowed_exit_mask,
            None,
            parsed,
            const_bools,
            block_labels,
        )
    });
    if let Some(lt) = &brk.label {
        let target = ident_name(&lt.ident);
        if let Some(idx) = block_labels.iter().rposition(|l| l == &target) {
            return if idx < 32 {
                expr_out.seq(SpinOutcome::block_breaks_no_spin(1u32 << idx))
            } else {
                expr_out.seq(SpinOutcome::no_spin())
            };
        }
    }
    expr_out.seq(SpinOutcome::exits())
}

pub(super) fn mut_borrowed_exit_flag_mask(
    expr: &Expr,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
) -> u32 {
    if exit_flags.is_empty() {
        return 0;
    }
    let Expr::Path(ep) = unwrap_transparent(expr) else {
        return 0;
    };
    if ep.qself.is_some() {
        return 0;
    }
    let Some(id) = ep.path.get_ident() else {
        return 0;
    };
    let mut mask = 0u32;
    for (idx, (name, _)) in exit_flags.iter().enumerate() {
        if idx < 32 && (shadowed_exit_mask & (1u32 << idx)) == 0 && ident_eq(id, name) {
            mask |= 1u32 << idx;
        }
    }
    mask
}

pub(super) fn pat_exit_flag_mask(pat: &syn::Pat, exit_flags: &[(String, bool)]) -> u32 {
    if exit_flags.is_empty() {
        return 0;
    }
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    let mut mask = 0u32;
    for (idx, (flag_name, _)) in exit_flags.iter().enumerate() {
        if idx < 32
            && names
                .iter()
                .any(|n| n.strip_prefix("r#").unwrap_or(n) == flag_name)
        {
            mask |= 1u32 << idx;
        }
    }
    mask
}

pub(super) fn cond_let_exit_flag_mask(cond: &Expr, exit_flags: &[(String, bool)]) -> u32 {
    match unwrap_transparent(cond) {
        Expr::Let(el) => pat_exit_flag_mask(&el.pat, exit_flags),
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
            cond_let_exit_flag_mask(&eb.left, exit_flags)
                | cond_let_exit_flag_mask(&eb.right, exit_flags)
        }
        _ => 0,
    }
}

pub(super) fn analyze_spin_match(
    em: &ExprMatch,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let scrut_out = analyze_spin_expr_ctx(
        &em.expr,
        exit_flags,
        shadowed_exit_mask,
        None,
        parsed,
        const_bools,
        block_labels,
    );
    let scrut_val = expr_const_val_in(&em.expr, const_bools);
    let mut arms_out = SpinOutcome::exits();
    for arm in &em.arms {
        if let Some(ref sv) = scrut_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        let cp = const_bools.enter_scope();
        if let Some(ref sv) = scrut_val {
            bind_pat_const_val_in(const_bools, &arm.pat, sv);
        } else {
            let mut names = Vec::new();
            collect_pat_idents(&arm.pat, &mut names);
            for name in names {
                const_bools.bind(name, None);
            }
        }
        let arm_shadowed = shadowed_exit_mask | pat_exit_flag_mask(&arm.pat, exit_flags);
        let dead_guard = arm
            .guard
            .as_ref()
            .is_some_and(|(_, g)| expr_const_bool_in(g, const_bools) == Some(false));
        if !dead_guard {
            let arm_out = analyze_spin_expr_ctx(
                &arm.body,
                exit_flags,
                arm_shadowed,
                bool_exit_val,
                parsed,
                const_bools,
                block_labels,
            );
            arms_out = arms_out.union(arm_out);
        }
        const_bools.leave_scope(cp);
        if let Some(ref sv) = scrut_val
            && arm.guard.is_none()
            && pat_matches_const_val(&arm.pat, sv) == Some(true)
        {
            break;
        }
    }
    scrut_out.seq(arms_out)
}
