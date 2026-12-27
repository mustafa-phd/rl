//! تحليل مسار الاستمرار غير المشروط لاستدعاء `core::hint::spin_loop()` داخل حلقة الاستطلاع.

use syn::{BinOp, Block, Expr, ExprAssign, ExprCall, Item, Lit, Stmt, UnOp};

use crate::ParsedSource;
use crate::ast::{
    ConstBoolScope, alias_resolves_to, bind_const_item_bool, bind_local_const_bool,
    bind_pat_const_val_in, collect_pat_idents, expr_const_bool_in, expr_const_val_in, ident_eq,
    ident_name, pat_matches_const_val,
};

pub(super) fn unwrap_transparent(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Block(eb) if eb.attrs.is_empty() && eb.label.is_none() => {
                if let [Stmt::Expr(inner, None)] = eb.block.stmts.as_slice() {
                    expr = inner;
                } else {
                    return expr;
                }
            }
            _ => return expr,
        }
    }
}

pub(super) fn call_matches_name(ec: &ExprCall, target: &str, parsed: &ParsedSource) -> bool {
    let Expr::Path(ep) = unwrap_transparent(&ec.func) else {
        return false;
    };
    let Some(seg) = ep.path.segments.last() else {
        return false;
    };
    let name = ident_name(&seg.ident);
    name == target || alias_resolves_to(&name, target, parsed.use_aliases())
}

pub(super) fn macro_is_diverging(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            ident_name(&seg.ident).as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

pub(super) fn collect_while_exit_flags(cond: &Expr, out: &mut Vec<(String, bool)>) {
    match unwrap_transparent(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            collect_while_exit_flags(&eb.left, out);
            collect_while_exit_flags(&eb.right, out);
        }
        Expr::Unary(eu) if matches!(eu.op, UnOp::Not(_)) => {
            if let Expr::Path(ep) = unwrap_transparent(&eu.expr)
                && ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
            {
                out.push((ident_name(id), true));
            }
        }
        Expr::Path(ep) if ep.qself.is_none() => {
            if let Some(id) = ep.path.get_ident() {
                out.push((ident_name(id), false));
            }
        }
        _ => {}
    }
}

enum ExitFlagAssign {
    Triggers(u32),
    Clears(u32),
}

fn assign_exit_flag_effect(
    assign: &ExprAssign,
    exit_flags: &[(String, bool)],
) -> Option<ExitFlagAssign> {
    let Expr::Path(lhs) = unwrap_transparent(&assign.left) else {
        return None;
    };
    if lhs.qself.is_some() {
        return None;
    }
    let id = lhs.path.get_ident()?;
    let mut trigger_mask = 0u32;
    let mut clear_mask = 0u32;
    let rhs_bool = match unwrap_transparent(&assign.right) {
        Expr::Lit(rhs) => match &rhs.lit {
            Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        _ => None,
    };
    for (idx, (name, exit_val)) in exit_flags.iter().enumerate() {
        if idx >= 32 || !ident_eq(id, name) {
            continue;
        }
        let bit = 1u32 << idx;
        if rhs_bool == Some(*exit_val) {
            trigger_mask |= bit;
        } else {
            clear_mask |= bit;
        }
    }
    if trigger_mask != 0 && clear_mask == 0 {
        Some(ExitFlagAssign::Triggers(trigger_mask))
    } else if clear_mask != 0 {
        Some(ExitFlagAssign::Clears(clear_mask))
    } else {
        None
    }
}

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
}

impl SpinOutcome {
    const fn no_spin() -> Self {
        Self {
            fallthrough_no_spin: true,
            fallthrough_with_spin: false,
            continue_no_spin: false,
            continue_with_spin: false,
            fallthrough_exit_mask: 0,
            may_clear_mask: 0,
        }
    }

    const fn spun() -> Self {
        Self {
            fallthrough_no_spin: false,
            fallthrough_with_spin: true,
            continue_no_spin: false,
            continue_with_spin: false,
            fallthrough_exit_mask: 0,
            may_clear_mask: 0,
        }
    }

    const fn exits() -> Self {
        Self {
            fallthrough_no_spin: false,
            fallthrough_with_spin: false,
            continue_no_spin: false,
            continue_with_spin: false,
            fallthrough_exit_mask: 0,
            may_clear_mask: 0,
        }
    }

    const fn exit_flag_triggered(mask: u32) -> Self {
        Self {
            fallthrough_no_spin: false,
            fallthrough_with_spin: false,
            continue_no_spin: false,
            continue_with_spin: false,
            fallthrough_exit_mask: mask,
            may_clear_mask: 0,
        }
    }

    const fn exit_flag_cleared(mask: u32) -> Self {
        Self {
            fallthrough_no_spin: true,
            fallthrough_with_spin: false,
            continue_no_spin: false,
            continue_with_spin: false,
            fallthrough_exit_mask: 0,
            may_clear_mask: mask,
        }
    }

    const fn continues_no_spin() -> Self {
        Self {
            fallthrough_no_spin: false,
            fallthrough_with_spin: false,
            continue_no_spin: true,
            continue_with_spin: false,
            fallthrough_exit_mask: 0,
            may_clear_mask: 0,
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
        };
        if self.fallthrough_no_spin {
            out.fallthrough_no_spin |= next.fallthrough_no_spin;
            out.fallthrough_with_spin |= next.fallthrough_with_spin;
            out.continue_no_spin |= next.continue_no_spin;
            out.continue_with_spin |= next.continue_with_spin;
            out.fallthrough_exit_mask |= next.fallthrough_exit_mask;
            out.may_clear_mask |= next.may_clear_mask;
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
            } else {
                out.fallthrough_with_spin |= next.fallthrough_with_spin;
                out.continue_with_spin |= next.continue_with_spin;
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
    match unwrap_transparent(expr) {
        Expr::Call(ec) if call_matches_name(ec, "spin_loop", parsed) => SpinOutcome::spun(),
        Expr::Return(_) | Expr::Break(_) => SpinOutcome::exits(),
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
        Expr::Assign(ea) => match assign_exit_flag_effect(ea, exit_flags) {
            Some(ExitFlagAssign::Triggers(mask)) => SpinOutcome::exit_flag_triggered(mask),
            Some(ExitFlagAssign::Clears(mask)) => SpinOutcome::exit_flag_cleared(mask),
            None => SpinOutcome::no_spin(),
        },
        Expr::Block(eb) => {
            analyze_spin_block(&eb.block, exit_flags, bool_exit_val, parsed, const_bools)
        }
        Expr::Unsafe(eu) => {
            analyze_spin_block(&eu.block, exit_flags, bool_exit_val, parsed, const_bools)
        }
        Expr::If(eif) => analyze_spin_if(eif, exit_flags, bool_exit_val, parsed, const_bools),
        Expr::Match(em) => analyze_spin_match(em, exit_flags, bool_exit_val, parsed, const_bools),
        Expr::Try(et) => analyze_spin_expr(&et.expr, exit_flags, None, parsed, const_bools),
        _ => SpinOutcome::no_spin(),
    }
}

fn analyze_spin_if(
    eif: &syn::ExprIf,
    exit_flags: &[(String, bool)],
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
) -> SpinOutcome {
    let cond_out = analyze_spin_expr(&eif.cond, exit_flags, None, parsed, const_bools);
    let branch_out = match expr_const_bool_in(&eif.cond, const_bools) {
        Some(true) => analyze_spin_block(
            &eif.then_branch,
            exit_flags,
            bool_exit_val,
            parsed,
            const_bools,
        ),
        Some(false) => eif
            .else_branch
            .as_ref()
            .map_or(SpinOutcome::no_spin(), |(_, eb)| {
                analyze_spin_expr(eb, exit_flags, bool_exit_val, parsed, const_bools)
            }),
        None => {
            let then_out = analyze_spin_block(
                &eif.then_branch,
                exit_flags,
                bool_exit_val,
                parsed,
                const_bools,
            );
            let else_out = eif
                .else_branch
                .as_ref()
                .map_or(SpinOutcome::no_spin(), |(_, eb)| {
                    analyze_spin_expr(eb, exit_flags, bool_exit_val, parsed, const_bools)
                });
            then_out.union(else_out)
        }
    };
    cond_out.seq(branch_out)
}

fn analyze_spin_match(
    em: &syn::ExprMatch,
    exit_flags: &[(String, bool)],
    bool_exit_val: Option<bool>,
    parsed: &ParsedSource,
    const_bools: &mut ConstBoolScope,
) -> SpinOutcome {
    let scrut_out = analyze_spin_expr(&em.expr, exit_flags, None, parsed, const_bools);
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
        let dead_guard = arm
            .guard
            .as_ref()
            .is_some_and(|(_, g)| expr_const_bool_in(g, const_bools) == Some(false));
        if !dead_guard {
            let arm_out =
                analyze_spin_expr(&arm.body, exit_flags, bool_exit_val, parsed, const_bools);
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
    let cp = const_bools.enter_scope();
    let mut acc = SpinOutcome::no_spin();
    let last_idx = block.stmts.len().saturating_sub(1);
    for (idx, stmt) in block.stmts.iter().enumerate() {
        let is_tail = idx == last_idx;
        let stmt_out = match stmt {
            Stmt::Local(local) => {
                let init_out = local.init.as_ref().map_or(SpinOutcome::no_spin(), |init| {
                    let expr_out =
                        analyze_spin_expr(&init.expr, exit_flags, None, parsed, const_bools);
                    if let Some((_, diverge)) = &init.diverge {
                        let div_out =
                            analyze_spin_expr(diverge, exit_flags, None, parsed, const_bools);
                        expr_out.seq(SpinOutcome::no_spin().union(div_out))
                    } else {
                        expr_out
                    }
                });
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
                analyze_spin_expr(expr, exit_flags, tail_exit, parsed, const_bools)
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
