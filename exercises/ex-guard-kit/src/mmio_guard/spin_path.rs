//! تحليل مسار الاستمرار غير المشروط لاستدعاء `core::hint::spin_loop()` داخل حلقة الاستطلاع.

use syn::{Block, Expr, Item, Lit, Stmt};

use super::shadow::{
    ExitFlagAssign, assign_exit_flag_effect, call_matches_name, macro_is_diverging,
    unwrap_transparent,
};
use crate::ParsedSource;
use crate::ast::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, bind_pat_const_val_in,
    collect_pat_idents, expr_const_bool_in, expr_const_val_in, ident_name, pat_matches_const_val,
};

#[derive(Clone, Copy, Default)]
pub(super) struct SpinOutcome {
    fallthrough_no_spin: bool,
    fallthrough_with_spin: bool,
    continue_no_spin: bool,
    continue_with_spin: bool,
    /// قناع أعلام الخروج المضمون تفعيلها على مسار الهبوط بلا `spin_loop` ما لم يُعَد تعيينها لاحقًا.
    fallthrough_exit_mask: u32,
    /// قناع أعلام الخروج التي قد يُبطِلها هذا التعبير/الكتلة بإعادة تعيين غير مُخرِجة.
    may_clear_mask: u32,
    block_break_no_spin: u32,
    block_break_with_spin: u32,
}

impl SpinOutcome {
    const fn exits() -> Self {
        Self {
            fallthrough_no_spin: false,
            fallthrough_with_spin: false,
            continue_no_spin: false,
            continue_with_spin: false,
            fallthrough_exit_mask: 0,
            may_clear_mask: 0,
            block_break_no_spin: 0,
            block_break_with_spin: 0,
        }
    }
    const fn no_spin() -> Self {
        Self {
            fallthrough_no_spin: true,
            ..Self::exits()
        }
    }
    const fn spun() -> Self {
        Self {
            fallthrough_with_spin: true,
            ..Self::exits()
        }
    }
    const fn exit_flag_triggered(mask: u32) -> Self {
        Self {
            fallthrough_exit_mask: mask,
            ..Self::exits()
        }
    }
    const fn exit_flag_cleared(mask: u32) -> Self {
        Self {
            fallthrough_no_spin: true,
            may_clear_mask: mask,
            ..Self::exits()
        }
    }
    const fn continues_no_spin() -> Self {
        Self {
            continue_no_spin: true,
            ..Self::exits()
        }
    }
    const fn block_breaks_no_spin(mask: u32) -> Self {
        Self {
            block_break_no_spin: mask,
            ..Self::exits()
        }
    }

    const fn seq(self, next: Self) -> Self {
        let mut out = Self {
            fallthrough_no_spin: false,
            fallthrough_with_spin: false,
            continue_no_spin: self.continue_no_spin,
            continue_with_spin: self.continue_with_spin,
            fallthrough_exit_mask: 0,
            may_clear_mask: self.may_clear_mask,
            block_break_no_spin: self.block_break_no_spin,
            block_break_with_spin: self.block_break_with_spin,
        };
        if self.fallthrough_no_spin {
            out.fallthrough_no_spin |= next.fallthrough_no_spin;
            out.fallthrough_with_spin |= next.fallthrough_with_spin;
            out.continue_no_spin |= next.continue_no_spin;
            out.continue_with_spin |= next.continue_with_spin;
            out.fallthrough_exit_mask |= next.fallthrough_exit_mask;
            out.may_clear_mask |= next.may_clear_mask;
            out.block_break_no_spin |= next.block_break_no_spin;
            out.block_break_with_spin |= next.block_break_with_spin;
        }
        if self.fallthrough_exit_mask != 0 {
            let rem = self.fallthrough_exit_mask & !next.may_clear_mask;
            out.may_clear_mask |= next.may_clear_mask;
            if rem == 0 {
                out.fallthrough_no_spin |= next.fallthrough_no_spin;
                out.fallthrough_with_spin |= next.fallthrough_with_spin;
                out.continue_no_spin |= next.continue_no_spin;
                out.continue_with_spin |= next.continue_with_spin;
                out.fallthrough_exit_mask |= next.fallthrough_exit_mask;
                out.block_break_no_spin |= next.block_break_no_spin;
                out.block_break_with_spin |= next.block_break_with_spin;
            } else {
                out.fallthrough_with_spin |= next.fallthrough_with_spin;
                out.continue_with_spin |= next.continue_with_spin;
                out.block_break_no_spin |= next.block_break_no_spin;
                out.block_break_with_spin |= next.block_break_with_spin;
                if next.fallthrough_no_spin || next.fallthrough_exit_mask != 0 {
                    out.fallthrough_exit_mask |= rem | next.fallthrough_exit_mask;
                }
            }
        }
        if self.fallthrough_with_spin {
            out.fallthrough_with_spin |= next.fallthrough_no_spin
                || next.fallthrough_with_spin
                || next.fallthrough_exit_mask != 0;
            out.continue_with_spin |= next.continue_no_spin || next.continue_with_spin;
            out.block_break_with_spin |= next.block_break_no_spin | next.block_break_with_spin;
            out.may_clear_mask |= next.may_clear_mask;
        }
        out
    }

    const fn union(self, other: Self) -> Self {
        let exit_mask = if self.fallthrough_exit_mask != 0 && other.fallthrough_exit_mask != 0 {
            self.fallthrough_exit_mask & other.fallthrough_exit_mask
        } else {
            self.fallthrough_exit_mask | other.fallthrough_exit_mask
        };
        Self {
            fallthrough_no_spin: self.fallthrough_no_spin || other.fallthrough_no_spin,
            fallthrough_with_spin: self.fallthrough_with_spin || other.fallthrough_with_spin,
            continue_no_spin: self.continue_no_spin || other.continue_no_spin,
            continue_with_spin: self.continue_with_spin || other.continue_with_spin,
            fallthrough_exit_mask: exit_mask,
            may_clear_mask: self.may_clear_mask | other.may_clear_mask,
            block_break_no_spin: self.block_break_no_spin | other.block_break_no_spin,
            block_break_with_spin: self.block_break_with_spin | other.block_break_with_spin,
        }
    }

    pub(super) const fn is_unconditional_on_continue(self) -> bool {
        (self.fallthrough_with_spin || self.continue_with_spin)
            && !self.fallthrough_no_spin
            && !self.continue_no_spin
    }
}

pub(super) fn analyze_spin_expr(
    expr: &Expr,
    exit_flags: &[(String, bool)],
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
) -> SpinOutcome {
    let mut block_labels = Vec::new();
    analyze_spin_expr_ctx(
        expr,
        exit_flags,
        0,
        bool_exit_val,
        parsed,
        const_bools,
        &mut block_labels,
    )
}

fn analyze_spin_expr_ctx(
    expr: &Expr,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    match unwrap_transparent(expr) {
        Expr::Call(ec) if call_matches_name(ec, "spin_loop", parsed) => SpinOutcome::spun(),
        Expr::Return(ret) => {
            let expr_out = ret.expr.as_deref().map_or(SpinOutcome::no_spin(), |e| {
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
            expr_out.seq(SpinOutcome::exits())
        }
        Expr::Break(brk) => {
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
        Expr::Continue(_) => SpinOutcome::continues_no_spin(),
        Expr::Macro(em) if macro_is_diverging(&em.mac) => SpinOutcome::exits(),
        Expr::Lit(el) => {
            if let Some(exit_b) = bool_exit_val
                && matches!(&el.lit, Lit::Bool(lb) if lb.value == exit_b)
            {
                SpinOutcome::exits()
            } else {
                SpinOutcome::no_spin()
            }
        }
        Expr::Assign(ea) => match assign_exit_flag_effect(ea, exit_flags, shadowed_exit_mask) {
            Some(ExitFlagAssign::Triggers(mask)) => SpinOutcome::exit_flag_triggered(mask),
            Some(ExitFlagAssign::Clears(mask)) => SpinOutcome::exit_flag_cleared(mask),
            None => SpinOutcome::no_spin(),
        },
        Expr::Block(eb) => {
            if let Some(lbl) = &eb.label {
                let idx = block_labels.len();
                block_labels.push(ident_name(&lbl.name.ident));
                let mut res = analyze_spin_block_ctx(
                    &eb.block,
                    exit_flags,
                    shadowed_exit_mask,
                    bool_exit_val,
                    parsed,
                    const_bools,
                    block_labels,
                );
                block_labels.pop();
                if idx < 32 {
                    let bit = 1u32 << idx;
                    if (res.block_break_no_spin & bit) != 0 {
                        res.fallthrough_no_spin = true;
                        res.block_break_no_spin &= !bit;
                    }
                    if (res.block_break_with_spin & bit) != 0 {
                        res.fallthrough_with_spin = true;
                        res.block_break_with_spin &= !bit;
                    }
                }
                res
            } else {
                analyze_spin_block_ctx(
                    &eb.block,
                    exit_flags,
                    shadowed_exit_mask,
                    bool_exit_val,
                    parsed,
                    const_bools,
                    block_labels,
                )
            }
        }
        Expr::Unsafe(eu) => analyze_spin_block_ctx(
            &eu.block,
            exit_flags,
            shadowed_exit_mask,
            bool_exit_val,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::If(eif) => analyze_spin_if(
            eif,
            exit_flags,
            shadowed_exit_mask,
            bool_exit_val,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Match(em) => analyze_spin_match(
            em,
            exit_flags,
            shadowed_exit_mask,
            bool_exit_val,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Try(et) => analyze_spin_expr_ctx(
            &et.expr,
            exit_flags,
            shadowed_exit_mask,
            None,
            parsed,
            const_bools,
            block_labels,
        ),
        _ => SpinOutcome::no_spin(),
    }
}

fn analyze_spin_if(
    eif: &syn::ExprIf,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let cond_out = analyze_spin_expr_ctx(
        &eif.cond,
        exit_flags,
        shadowed_exit_mask,
        None,
        parsed,
        const_bools,
        block_labels,
    );
    let then_shadowed = shadowed_exit_mask | cond_let_exit_flag_mask(&eif.cond, exit_flags);
    let branch_out = match expr_const_bool_in(&eif.cond, const_bools) {
        Some(true) => analyze_spin_block_ctx(
            &eif.then_branch,
            exit_flags,
            then_shadowed,
            bool_exit_val,
            parsed,
            const_bools,
            block_labels,
        ),
        Some(false) => eif
            .else_branch
            .as_ref()
            .map_or(SpinOutcome::no_spin(), |(_, eb)| {
                analyze_spin_expr_ctx(
                    eb,
                    exit_flags,
                    shadowed_exit_mask,
                    bool_exit_val,
                    parsed,
                    const_bools,
                    block_labels,
                )
            }),
        None => {
            let then_out = analyze_spin_block_ctx(
                &eif.then_branch,
                exit_flags,
                then_shadowed,
                bool_exit_val,
                parsed,
                const_bools,
                block_labels,
            );
            let else_out = eif
                .else_branch
                .as_ref()
                .map_or(SpinOutcome::no_spin(), |(_, eb)| {
                    analyze_spin_expr_ctx(
                        eb,
                        exit_flags,
                        shadowed_exit_mask,
                        bool_exit_val,
                        parsed,
                        const_bools,
                        block_labels,
                    )
                });
            then_out.union(else_out)
        }
    };
    cond_out.seq(branch_out)
}

fn analyze_spin_match(
    em: &syn::ExprMatch,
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

pub(super) fn analyze_spin_block(
    block: &Block,
    exit_flags: &[(String, bool)],
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
) -> SpinOutcome {
    let mut block_labels = Vec::new();
    analyze_spin_block_ctx(
        block,
        exit_flags,
        0,
        bool_exit_val,
        parsed,
        const_bools,
        &mut block_labels,
    )
}

fn analyze_spin_block_ctx(
    block: &Block,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let cp = const_bools.enter_scope();
    let mut block_shadowed = shadowed_exit_mask;
    let mut acc = SpinOutcome::no_spin();
    let last_idx = block.stmts.len().saturating_sub(1);
    for (idx, stmt) in block.stmts.iter().enumerate() {
        let is_tail = idx == last_idx;
        let stmt_out = match stmt {
            Stmt::Local(local) => {
                let init_out = local.init.as_ref().map_or(SpinOutcome::no_spin(), |init| {
                    let expr_out = analyze_spin_expr_ctx(
                        &init.expr,
                        exit_flags,
                        block_shadowed,
                        None,
                        parsed,
                        const_bools,
                        block_labels,
                    );
                    if let Some((_, diverge)) = &init.diverge {
                        let div_out = analyze_spin_expr_ctx(
                            diverge,
                            exit_flags,
                            block_shadowed,
                            None,
                            parsed,
                            const_bools,
                            block_labels,
                        );
                        expr_out.seq(SpinOutcome::no_spin().union(div_out))
                    } else {
                        expr_out
                    }
                });
                block_shadowed |= pat_exit_flag_mask(&local.pat, exit_flags);
                bind_local_const_bool(
                    const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
                init_out
            }
            Stmt::Expr(expr, semi) => {
                let tail_exit = if is_tail && semi.is_none() {
                    bool_exit_val
                } else {
                    None
                };
                analyze_spin_expr_ctx(
                    expr,
                    exit_flags,
                    block_shadowed,
                    tail_exit,
                    parsed,
                    const_bools,
                    block_labels,
                )
            }
            Stmt::Macro(sm) if macro_is_diverging(&sm.mac) => SpinOutcome::exits(),
            Stmt::Item(Item::Const(ic)) => {
                bind_const_item_bool(const_bools, ic);
                SpinOutcome::no_spin()
            }
            Stmt::Item(_) | Stmt::Macro(_) => SpinOutcome::no_spin(),
        };
        acc = acc.seq(stmt_out);
        if !acc.fallthrough_no_spin && !acc.fallthrough_with_spin && acc.fallthrough_exit_mask == 0
        {
            break;
        }
    }
    const_bools.leave_scope(cp);
    acc
}

fn pat_exit_flag_mask(pat: &syn::Pat, exit_flags: &[(String, bool)]) -> u32 {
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

fn cond_let_exit_flag_mask(cond: &Expr, exit_flags: &[(String, bool)]) -> u32 {
    match unwrap_transparent(cond) {
        Expr::Let(el) => pat_exit_flag_mask(&el.pat, exit_flags),
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
            cond_let_exit_flag_mask(&eb.left, exit_flags)
                | cond_let_exit_flag_mask(&eb.right, exit_flags)
        }
        _ => 0,
    }
}
