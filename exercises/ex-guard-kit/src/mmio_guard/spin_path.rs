//! تحليل مسار الاستمرار غير المشروط لاستدعاء `core::hint::spin_loop()` داخل حلقة الاستطلاع.

#[path = "spin_path_helpers.rs"]
mod helpers;

use syn::{Block, Expr, Item, Lit, Stmt};

use self::helpers::{
    analyze_spin_break, analyze_spin_composite_expr, analyze_spin_match,
    analyze_spin_nested_or_closure, cond_let_exit_flag_mask, pat_exit_flag_mask,
};
use super::shadow::{
    ExitFlagAssign, assign_exit_flag_effect, macro_is_diverging, unwrap_transparent,
};
use crate::ParsedSource;
use ex_ast_core::ast::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in, ident_eq,
    ident_name,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IterExitKind {
    None,
    Bool(bool),
    TryBreak,
}

fn path_is_try_break_none(ep: &syn::ExprPath) -> bool {
    ep.qself.is_none()
        && ep
            .path
            .segments
            .last()
            .is_some_and(|s| ident_eq(&s.ident, "None"))
}

fn call_is_try_break_exit(ec: &syn::ExprCall) -> bool {
    matches!(
        unwrap_transparent(&ec.func),
        Expr::Path(ep)
            if ep.qself.is_none()
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_eq(&s.ident, "Break") || ident_eq(&s.ident, "Err"))
    )
}

#[derive(Clone, Copy, Default)]
pub(super) struct SpinOutcome {
    fallthrough_no_spin: bool,
    fallthrough_with_spin: bool,
    continue_no_spin: bool,
    continue_with_spin: bool,
    /// قناع أعلام الخروج المرشَّحة للخروج على مسار الهبوط بلا `spin_loop` ما لم يُبطَل أيّ منها لاحقًا.
    may_exit_mask: u32,
    /// قناع أعلام الخروج التي قد يُبطِلها هذا التعبير/الكتلة بإعادة تعيين غير مُخرِجة أو استعارة `&mut`.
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
            may_exit_mask: 0,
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
            may_exit_mask: mask,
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
            may_exit_mask: 0,
            may_clear_mask: self.may_clear_mask,
            block_break_no_spin: self.block_break_no_spin,
            block_break_with_spin: self.block_break_with_spin,
        };
        if self.fallthrough_no_spin {
            out.fallthrough_no_spin |= next.fallthrough_no_spin;
            out.fallthrough_with_spin |= next.fallthrough_with_spin;
            out.continue_no_spin |= next.continue_no_spin;
            out.continue_with_spin |= next.continue_with_spin;
            out.may_exit_mask |= next.may_exit_mask;
            out.may_clear_mask |= next.may_clear_mask;
            out.block_break_no_spin |= next.block_break_no_spin;
            out.block_break_with_spin |= next.block_break_with_spin;
        }
        if self.may_exit_mask != 0 {
            let cleared_any = (self.may_exit_mask & next.may_clear_mask) != 0;
            let rem = self.may_exit_mask & !next.may_clear_mask;
            out.may_clear_mask |= next.may_clear_mask;
            if cleared_any || rem == 0 {
                out.fallthrough_no_spin |= next.fallthrough_no_spin;
                out.fallthrough_with_spin |= next.fallthrough_with_spin;
                out.continue_no_spin |= next.continue_no_spin;
                out.continue_with_spin |= next.continue_with_spin;
                out.may_exit_mask |= next.may_exit_mask;
                out.block_break_no_spin |= next.block_break_no_spin;
                out.block_break_with_spin |= next.block_break_with_spin;
            } else {
                out.fallthrough_with_spin |= next.fallthrough_with_spin;
                out.continue_with_spin |= next.continue_with_spin;
                out.block_break_no_spin |= next.block_break_no_spin;
                out.block_break_with_spin |= next.block_break_with_spin;
                if next.fallthrough_no_spin || next.may_exit_mask != 0 {
                    out.may_exit_mask |= rem | next.may_exit_mask;
                }
            }
        }
        if self.fallthrough_with_spin {
            out.fallthrough_with_spin |=
                next.fallthrough_no_spin || next.fallthrough_with_spin || next.may_exit_mask != 0;
            out.continue_with_spin |= next.continue_no_spin || next.continue_with_spin;
            out.block_break_with_spin |= next.block_break_no_spin | next.block_break_with_spin;
            out.may_clear_mask |= next.may_clear_mask;
        }
        out
    }

    const fn union(self, other: Self) -> Self {
        Self {
            fallthrough_no_spin: self.fallthrough_no_spin || other.fallthrough_no_spin,
            fallthrough_with_spin: self.fallthrough_with_spin || other.fallthrough_with_spin,
            continue_no_spin: self.continue_no_spin || other.continue_no_spin,
            continue_with_spin: self.continue_with_spin || other.continue_with_spin,
            may_exit_mask: self.may_exit_mask | other.may_exit_mask,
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
    exit_kind: IterExitKind,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
) -> SpinOutcome {
    let mut block_labels = Vec::new();
    analyze_spin_expr_ctx(
        expr,
        exit_flags,
        0,
        exit_kind,
        parsed,
        const_bools,
        &mut block_labels,
    )
}

fn analyze_spin_expr_ctx(
    expr: &Expr,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    exit_kind: IterExitKind,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let inner = unwrap_transparent(expr);
    match inner {
        Expr::Return(ret) => {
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
        Expr::Break(brk) => analyze_spin_break(
            brk,
            exit_flags,
            shadowed_exit_mask,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Continue(_) => SpinOutcome::continues_no_spin(),
        Expr::Macro(em) if macro_is_diverging(&em.mac) => SpinOutcome::exits(),
        Expr::Macro(_) => SpinOutcome::no_spin().union(SpinOutcome::continues_no_spin()),
        Expr::Lit(el) => {
            if let IterExitKind::Bool(exit_b) = exit_kind
                && matches!(&el.lit, Lit::Bool(lb) if lb.value == exit_b)
            {
                SpinOutcome::exits()
            } else {
                SpinOutcome::no_spin()
            }
        }
        Expr::Path(ep) if exit_kind == IterExitKind::TryBreak && path_is_try_break_none(ep) => {
            SpinOutcome::exits()
        }
        Expr::Call(ec) if exit_kind == IterExitKind::TryBreak && call_is_try_break_exit(ec) => {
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
        Expr::Assign(ea) => {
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
        Expr::Block(eb) => analyze_spin_expr_block(
            eb,
            exit_flags,
            shadowed_exit_mask,
            exit_kind,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Unsafe(eu) => analyze_spin_block_ctx(
            &eu.block,
            exit_flags,
            shadowed_exit_mask,
            exit_kind,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::If(eif) => analyze_spin_if(
            eif,
            exit_flags,
            shadowed_exit_mask,
            exit_kind,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Match(em) => analyze_spin_match(
            em,
            exit_flags,
            shadowed_exit_mask,
            exit_kind,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Try(et) => analyze_spin_expr_ctx(
            &et.expr,
            exit_flags,
            shadowed_exit_mask,
            IterExitKind::None,
            parsed,
            const_bools,
            block_labels,
        ),
        Expr::Closure(_) | Expr::ForLoop(_) | Expr::While(_) | Expr::Loop(_) => {
            analyze_spin_nested_or_closure(
                expr,
                exit_flags,
                shadowed_exit_mask,
                parsed,
                const_bools,
                block_labels,
            )
        }
        other => {
            analyze_spin_composite_expr(other, exit_flags, shadowed_exit_mask, parsed, &mut |e| {
                analyze_spin_expr_ctx(
                    e,
                    exit_flags,
                    shadowed_exit_mask,
                    IterExitKind::None,
                    parsed,
                    const_bools,
                    block_labels,
                )
            })
        }
    }
}

fn analyze_spin_expr_block(
    eb: &syn::ExprBlock,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    exit_kind: IterExitKind,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let Some(lbl) = &eb.label else {
        return analyze_spin_block_ctx(
            &eb.block,
            exit_flags,
            shadowed_exit_mask,
            exit_kind,
            parsed,
            const_bools,
            block_labels,
        );
    };
    let idx = block_labels.len();
    block_labels.push(ident_name(&lbl.name.ident));
    let mut res = analyze_spin_block_ctx(
        &eb.block,
        exit_flags,
        shadowed_exit_mask,
        exit_kind,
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
}

fn analyze_spin_if(
    eif: &syn::ExprIf,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    exit_kind: IterExitKind,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
    block_labels: &mut Vec<String>,
) -> SpinOutcome {
    let cond_out = analyze_spin_expr_ctx(
        &eif.cond,
        exit_flags,
        shadowed_exit_mask,
        IterExitKind::None,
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
            exit_kind,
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
                    exit_kind,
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
                exit_kind,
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
                        exit_kind,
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

pub(super) fn analyze_spin_block(
    block: &Block,
    exit_flags: &[(String, bool)],
    exit_kind: IterExitKind,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
) -> SpinOutcome {
    let mut block_labels = Vec::new();
    analyze_spin_block_ctx(
        block,
        exit_flags,
        0,
        exit_kind,
        parsed,
        const_bools,
        &mut block_labels,
    )
}

pub(super) fn analyze_spin_block_ctx(
    block: &Block,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
    exit_kind: IterExitKind,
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
                        IterExitKind::None,
                        parsed,
                        const_bools,
                        block_labels,
                    );
                    if let Some((_, diverge)) = &init.diverge {
                        let div_out = analyze_spin_expr_ctx(
                            diverge,
                            exit_flags,
                            block_shadowed,
                            IterExitKind::None,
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
                    exit_kind
                } else {
                    IterExitKind::None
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
            Stmt::Macro(_) => SpinOutcome::no_spin().union(SpinOutcome::continues_no_spin()),
            Stmt::Item(Item::Const(ic)) => {
                bind_const_item_bool(const_bools, ic);
                SpinOutcome::no_spin()
            }
            Stmt::Item(_) => SpinOutcome::no_spin(),
        };
        acc = acc.seq(stmt_out);
        if !acc.fallthrough_no_spin && !acc.fallthrough_with_spin && acc.may_exit_mask == 0 {
            break;
        }
    }
    const_bools.leave_scope(cp);
    acc
}
