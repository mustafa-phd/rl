//! دوال مساعدة لأقنعة أعلام الخروج والاستعارة القابلة للتعديل في `spin_path`.

use syn::{Block, Expr, ExprMatch, PointerMutability};

use super::super::shadow::{
    ExitFlagAssign, assign_exit_flag_effect, call_matches_name, unwrap_transparent,
};
use super::{IterExitKind, SpinOutcome, analyze_spin_block_ctx, analyze_spin_expr_ctx};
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
        Expr::MethodCall(mc) => {
            let mut out = mc
                .args
                .iter()
                .fold(sub(&mc.receiver), |a, arg| a.seq(sub(arg)));
            out.may_clear_mask |=
                mut_borrowed_exit_flag_mask(&mc.receiver, exit_flags, shadowed_exit_mask);
            out
        }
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
        Expr::Path(_) | Expr::Infer(_) | Expr::Lit(_) | Expr::Const(_) => SpinOutcome::no_spin(),
        Expr::Await(ea) => sub(&ea.base),
        Expr::Yield(ey) => ey.expr.as_deref().map_or(SpinOutcome::no_spin(), sub),
        Expr::Paren(_)
        | Expr::Group(_)
        | Expr::Range(_)
        | Expr::Repeat(_)
        | Expr::Struct(_)
        | Expr::Tuple(_)
        | Expr::Array(_)
        | Expr::Assign(_)
        | Expr::Unary(_)
        | Expr::Let(_)
        | Expr::Cast(_)
        | Expr::Field(_)
        | Expr::Index(_)
        | Expr::Try(_) => {
            let mut acc = SpinOutcome::no_spin();
            visit_value_expr_children(expr, |child| {
                acc = acc.seq(sub(child));
            });
            acc
        }
        // Fail closed on deferred/unhandled/future `#[non_exhaustive]` `syn::Expr` variants
        // so exit-flag clears are never silently missed.
        Expr::Async(_)
        | Expr::TryBlock(_)
        | Expr::Verbatim(_)
        | Expr::Block(_)
        | Expr::Break(_)
        | Expr::Closure(_)
        | Expr::Continue(_)
        | Expr::ForLoop(_)
        | Expr::If(_)
        | Expr::Loop(_)
        | Expr::Macro(_)
        | Expr::Match(_)
        | Expr::Return(_)
        | Expr::Unsafe(_)
        | Expr::While(_) => SpinOutcome::exit_flag_cleared(!0u32),
        _ => SpinOutcome::exit_flag_cleared(!0u32),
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
            IterExitKind::None,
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
    exit_kind: IterExitKind,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let scrut_out = analyze_spin_expr_ctx(
        &em.expr,
        exit_flags,
        shadowed_exit_mask,
        IterExitKind::None,
        parsed,
        const_bools,
        block_labels,
    );
    let scrut_val = expr_const_val_in(&em.expr, const_bools);
    let mut arms_out = SpinOutcome::exits();
    let mut running_guard = SpinOutcome::no_spin();
    for arm in &em.arms {
        if let Some(ref sv) = scrut_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        const_bools.in_scope(|const_bools| {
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
            let guard_out = arm.guard.as_ref().map_or(SpinOutcome::no_spin(), |(_, g)| {
                analyze_spin_expr_ctx(
                    g,
                    exit_flags,
                    arm_shadowed,
                    IterExitKind::None,
                    parsed,
                    const_bools,
                    block_labels,
                )
            });
            let after_guard = running_guard.seq(guard_out);
            let dead_guard = arm
                .guard
                .as_ref()
                .is_some_and(|(_, g)| expr_const_bool_in(g, const_bools) == Some(false));
            if !dead_guard {
                let arm_out = analyze_spin_expr_ctx(
                    &arm.body,
                    exit_flags,
                    arm_shadowed,
                    exit_kind,
                    parsed,
                    const_bools,
                    block_labels,
                );
                arms_out = arms_out.union(after_guard.seq(arm_out));
            } else {
                arms_out.may_clear_mask |= after_guard.may_clear_mask;
                arms_out.continue_no_spin |= after_guard.continue_no_spin;
                arms_out.block_break_no_spin |= after_guard.block_break_no_spin;
            }
            if arm.guard.is_some() {
                running_guard = running_guard.union(after_guard);
            }
        });
        if let Some(ref sv) = scrut_val
            && arm.guard.is_none()
            && pat_matches_const_val(&arm.pat, sv) == Some(true)
        {
            break;
        }
    }
    scrut_out.seq(arms_out)
}

pub(super) fn analyze_spin_nested_or_closure(
    expr: &Expr,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    match expr {
        Expr::Closure(ec) => analyze_spin_closure(
            ec,
            exit_flags,
            shadowed_exit_mask,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::ForLoop(ef) => analyze_spin_nested_loop(
            Some(&ef.expr),
            ef.label.as_ref(),
            &ef.body,
            exit_flags,
            shadowed_exit_mask,
            pat_exit_flag_mask(&ef.pat, exit_flags),
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::While(ew) => analyze_spin_nested_loop(
            Some(&ew.cond),
            ew.label.as_ref(),
            &ew.body,
            exit_flags,
            shadowed_exit_mask,
            cond_let_exit_flag_mask(&ew.cond, exit_flags),
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Loop(el) => analyze_spin_nested_loop(
            None,
            el.label.as_ref(),
            &el.body,
            exit_flags,
            shadowed_exit_mask,
            0,
            parsed,
            const_bools,
            block_labels,
        ),
        _ => SpinOutcome::exit_flag_cleared(!0u32),
    }
}

fn analyze_spin_closure(
    ec: &syn::ExprClosure,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let mut cl_shadowed = shadowed_exit_mask;
    for pat in &ec.inputs {
        cl_shadowed |= pat_exit_flag_mask(pat, exit_flags);
    }
    let body_out = analyze_spin_expr_ctx(
        &ec.body,
        exit_flags,
        cl_shadowed,
        IterExitKind::None,
        parsed,
        const_bools,
        block_labels,
    );
    // Do not credit deferred `spin_loop()` or `return` inside a closure to the outer loop,
    // but conservatively propagate `may_clear_mask` for any exit flag mutated/borrowed by it.
    SpinOutcome {
        fallthrough_no_spin: true,
        may_clear_mask: body_out.may_clear_mask,
        ..SpinOutcome::exits()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_spin_nested_loop(
    header: Option<&Expr>,
    label: Option<&syn::Label>,
    body: &Block,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    body_pat_shadow: u32,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let header_out = header.map_or(SpinOutcome::no_spin(), |h| {
        analyze_spin_expr_ctx(
            h,
            exit_flags,
            shadowed_exit_mask,
            IterExitKind::None,
            parsed,
            const_bools,
            block_labels,
        )
    });
    let idx = label.map(|lbl| {
        let i = block_labels.len();
        block_labels.push(ident_name(&lbl.name.ident));
        i
    });
    let mut body_out = analyze_spin_block_ctx(
        body,
        exit_flags,
        shadowed_exit_mask | body_pat_shadow,
        IterExitKind::None,
        parsed,
        const_bools,
        block_labels,
    );
    if let Some(i) = idx {
        block_labels.pop();
        if i < 32 {
            let bit = 1u32 << i;
            body_out.block_break_no_spin &= !bit;
            body_out.block_break_with_spin &= !bit;
        }
    }
    // Never credit inner `continue`/`break`/`spin_loop()` as outer loop exits or spins;
    // propagate `may_clear_mask` and outer labeled block breaks conservatively.
    let nested_effect = SpinOutcome {
        fallthrough_no_spin: true,
        may_clear_mask: body_out.may_clear_mask,
        block_break_no_spin: body_out.block_break_no_spin | body_out.block_break_with_spin,
        ..SpinOutcome::exits()
    };
    header_out.seq(nested_effect)
}

pub(super) fn analyze_spin_return(
    ret: &syn::ExprReturn,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let expr_out = ret.expr.as_deref().map_or(SpinOutcome::no_spin(), |e| {
        analyze_spin_expr_ctx(
            e,
            exit_flags,
            shadowed_exit_mask,
            IterExitKind::None,
            parsed,
            const_bools,
            block_labels,
        )
    });
    expr_out.seq(SpinOutcome::exits())
}

pub(super) fn analyze_spin_try_break_call(
    ec: &syn::ExprCall,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let args_out = ec.args.iter().fold(SpinOutcome::no_spin(), |a, arg| {
        a.seq(analyze_spin_expr_ctx(
            arg,
            exit_flags,
            shadowed_exit_mask,
            IterExitKind::None,
            parsed,
            const_bools,
            block_labels,
        ))
    });
    args_out.seq(SpinOutcome::exits())
}

pub(super) fn analyze_spin_assign(
    ea: &syn::ExprAssign,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let pre = analyze_spin_expr_ctx(
        &ea.right,
        exit_flags,
        shadowed_exit_mask,
        IterExitKind::None,
        parsed,
        const_bools,
        block_labels,
    )
    .seq(analyze_spin_expr_ctx(
        &ea.left,
        exit_flags,
        shadowed_exit_mask,
        IterExitKind::None,
        parsed,
        const_bools,
        block_labels,
    ));
    let eff = match assign_exit_flag_effect(ea, exit_flags, shadowed_exit_mask) {
        Some(ExitFlagAssign::Triggers(mask)) => SpinOutcome::exit_flag_triggered(mask),
        Some(ExitFlagAssign::Clears(mask)) => SpinOutcome::exit_flag_cleared(mask),
        None => SpinOutcome::no_spin(),
    };
    pre.seq(eff)
}
