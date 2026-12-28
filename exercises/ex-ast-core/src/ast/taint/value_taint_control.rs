//! دوال التحكم بالتدفّق لتقييم التلوّث (`Expr::Match` و`Expr::Loop` وهوية أصل المؤشّر الصارم).

mod provenance;
pub(super) use provenance::{
    eval_loop_taint, eval_map_addr_taint, expr_is_unmodified_provenance_addr,
};

use syn::{BinOp, Block, Expr, ExprMatch, Pat, Stmt};

use super::super::unwrap_transparent_expr;
use super::super::walker::ScopeStack;
use super::const_eval::{
    ConstBoolLookup, expr_const_bool_in_lookup, expr_const_int, expr_is_unconditional_terminator,
};
use super::expr_taint::{TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint};
use super::value_taint::{
    TaintLookup, TaintQuerySpec, combine_taint_kinds, find_expr_referenced_taint_in,
    record_taint_kind,
};

fn expr_option_or_result_variant(expr: &Expr) -> Option<&'static str> {
    match unwrap_transparent_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => {
            if ep.path.segments.last().is_some_and(|s| s.ident == "None") {
                Some("None")
            } else {
                None
            }
        }
        Expr::Call(ec) => {
            let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
                return None;
            };
            if ep.qself.is_some() {
                return None;
            }
            let last = &ep.path.segments.last()?.ident;
            if last == "Some" {
                Some("Some")
            } else if last == "Ok" {
                Some("Ok")
            } else if last == "Err" {
                Some("Err")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn pat_static_match_for_scrutinee(
    pat: &Pat,
    scrutinee: &Expr,
    const_bools: &ConstBoolLookup<'_>,
) -> Option<bool> {
    match pat {
        Pat::Paren(p) => pat_static_match_for_scrutinee(&p.pat, scrutinee, const_bools),
        Pat::Reference(r) => pat_static_match_for_scrutinee(&r.pat, scrutinee, const_bools),
        Pat::Wild(_) => Some(true),
        Pat::Ident(pi) => {
            if let Some((_, sub)) = &pi.subpat {
                pat_static_match_for_scrutinee(sub, scrutinee, const_bools)
            } else {
                Some(true)
            }
        }
        Pat::Or(po) => {
            let mut all_false = !po.cases.is_empty();
            for case in &po.cases {
                match pat_static_match_for_scrutinee(case, scrutinee, const_bools) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => all_false = false,
                }
            }
            all_false.then_some(false)
        }
        Pat::Lit(pl) => match &pl.lit {
            syn::Lit::Bool(lb) => {
                expr_const_bool_in_lookup(scrutinee, const_bools).map(|sv| sv == lb.value)
            }
            syn::Lit::Int(li) => expr_const_int(scrutinee)
                .and_then(|sv| li.base10_parse::<i128>().ok().map(|pv| sv == pv)),
            _ => None,
        },
        Pat::Range(pr) => {
            let sv = expr_const_int(scrutinee)?;
            let start = pr.start.as_deref().and_then(expr_const_int);
            let end = pr.end.as_deref().and_then(expr_const_int);
            if start.is_some_and(|s| sv < s) {
                return Some(false);
            }
            if end.is_some_and(|e| match pr.limits {
                syn::RangeLimits::HalfOpen(_) => sv >= e,
                syn::RangeLimits::Closed(_) => sv > e,
            }) {
                return Some(false);
            }
            if (pr.start.is_none() || start.is_some()) && (pr.end.is_none() || end.is_some()) {
                Some(true)
            } else {
                None
            }
        }
        Pat::Path(pp) if pp.qself.is_none() => {
            let last = &pp.path.segments.last()?.ident;
            if last == "None" {
                match expr_option_or_result_variant(scrutinee) {
                    Some("None") => Some(true),
                    Some("Some") => Some(false),
                    _ => None,
                }
            } else {
                None
            }
        }
        Pat::TupleStruct(pts) if pts.qself.is_none() => {
            let last = &pts.path.segments.last()?.ident;
            match (
                last.to_string().as_str(),
                expr_option_or_result_variant(scrutinee),
            ) {
                ("Some", Some("None")) | ("Ok", Some("Err")) | ("Err", Some("Ok")) => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn eval_match_taint(
    em: &ExprMatch,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    let scrutinee_kind = find_expr_referenced_taint_in(&em.expr, locals, cfg);
    let mut live_results: Vec<Option<TaintKind>> = Vec::new();

    for arm in &em.arms {
        let pat_match = pat_static_match_for_scrutinee(&arm.pat, &em.expr, &cfg.const_bools);
        if pat_match == Some(false) {
            continue;
        }
        if let Some((_, guard)) = &arm.guard
            && expr_const_bool_in_lookup(guard, &cfg.const_bools) == Some(false)
        {
            continue;
        }
        let mut arm_locals: TaintScope = ScopeStack::new();
        bind_pat_taint(&mut arm_locals, &arm.pat, scrutinee_kind, cfg.source_fields);
        let view = TaintLookup::Child {
            parent: locals,
            locals: &arm_locals,
        };
        live_results.push(find_expr_referenced_taint_in(&arm.body, &view, cfg));
        if arm.guard.is_none() && pat_match == Some(true) {
            break;
        }
    }

    if live_results.is_empty() {
        return None;
    }
    if cfg.require_all_live_branches {
        let mut combined: Option<TaintKind> = None;
        for res in live_results {
            let k = res?;
            combined = Some(match combined {
                Some(prev) => combine_taint_kinds(prev, k),
                None => k,
            });
        }
        combined
    } else {
        let mut combined: Option<TaintKind> = None;
        for kind in live_results.into_iter().flatten() {
            record_taint_kind(&mut combined, kind);
        }
        combined
    }
}

fn collect_expr_loop_breaks(
    expr: &Expr,
    loop_label: Option<&syn::Label>,
    inner_loop_depth: usize,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
    out: &mut Vec<Option<TaintKind>>,
) {
    match unwrap_transparent_expr(expr) {
        Expr::Break(eb) => {
            let targets_this_loop = match (&eb.label, loop_label) {
                (None, _) => inner_loop_depth == 0,
                (Some(bl), Some(ll)) => bl.ident == ll.name.ident,
                (Some(_), None) => false,
            };
            if targets_this_loop {
                let kind = eb
                    .expr
                    .as_deref()
                    .and_then(|e| find_expr_referenced_taint_in(e, locals, cfg));
                out.push(kind);
            }
        }
        Expr::Block(eb) => {
            collect_block_loop_breaks(
                &eb.block,
                loop_label,
                inner_loop_depth,
                locals,
                None,
                cfg,
                out,
            );
        }
        Expr::Unsafe(eu) => {
            collect_block_loop_breaks(
                &eu.block,
                loop_label,
                inner_loop_depth,
                locals,
                None,
                cfg,
                out,
            );
        }
        Expr::If(eif) => match expr_const_bool_in_lookup(&eif.cond, &cfg.const_bools) {
            Some(true) => collect_block_loop_breaks(
                &eif.then_branch,
                loop_label,
                inner_loop_depth,
                locals,
                None,
                cfg,
                out,
            ),
            Some(false) => {
                if let Some((_, eb)) = &eif.else_branch {
                    collect_expr_loop_breaks(eb, loop_label, inner_loop_depth, locals, cfg, out);
                }
            }
            None => {
                let then_initial = if let Expr::Let(el) = unwrap_transparent_expr(&eif.cond) {
                    let mut scope: TaintScope = ScopeStack::new();
                    let kind = find_expr_referenced_taint_in(&el.expr, locals, cfg);
                    bind_pat_taint(&mut scope, &el.pat, kind, cfg.source_fields);
                    Some(scope)
                } else {
                    None
                };
                collect_block_loop_breaks(
                    &eif.then_branch,
                    loop_label,
                    inner_loop_depth,
                    locals,
                    then_initial,
                    cfg,
                    out,
                );
                if let Some((_, eb)) = &eif.else_branch {
                    collect_expr_loop_breaks(eb, loop_label, inner_loop_depth, locals, cfg, out);
                }
            }
        },
        Expr::Match(em) => {
            let scrutinee_kind = find_expr_referenced_taint_in(&em.expr, locals, cfg);
            for arm in &em.arms {
                let pat_match =
                    pat_static_match_for_scrutinee(&arm.pat, &em.expr, &cfg.const_bools);
                if pat_match == Some(false) {
                    continue;
                }
                if let Some((_, guard)) = &arm.guard
                    && expr_const_bool_in_lookup(guard, &cfg.const_bools) == Some(false)
                {
                    continue;
                }
                let mut arm_locals: TaintScope = ScopeStack::new();
                bind_pat_taint(&mut arm_locals, &arm.pat, scrutinee_kind, cfg.source_fields);
                let view = TaintLookup::Child {
                    parent: locals,
                    locals: &arm_locals,
                };
                collect_expr_loop_breaks(&arm.body, loop_label, inner_loop_depth, &view, cfg, out);
                if arm.guard.is_none() && pat_match == Some(true) {
                    break;
                }
            }
        }
        Expr::Loop(inner) => {
            collect_block_loop_breaks(
                &inner.body,
                loop_label,
                inner_loop_depth + 1,
                locals,
                None,
                cfg,
                out,
            );
        }
        Expr::While(ew) if expr_const_bool_in_lookup(&ew.cond, &cfg.const_bools) != Some(false) => {
            collect_block_loop_breaks(
                &ew.body,
                loop_label,
                inner_loop_depth + 1,
                locals,
                None,
                cfg,
                out,
            );
        }
        Expr::ForLoop(ef) => {
            collect_block_loop_breaks(
                &ef.body,
                loop_label,
                inner_loop_depth + 1,
                locals,
                None,
                cfg,
                out,
            );
        }
        _ => {}
    }
}

fn collect_block_loop_breaks(
    block: &Block,
    loop_label: Option<&syn::Label>,
    inner_loop_depth: usize,
    parent: &TaintLookup<'_>,
    initial_locals: Option<TaintScope>,
    cfg: &TaintQuerySpec<'_>,
    out: &mut Vec<Option<TaintKind>>,
) {
    let mut local_scope = initial_locals.unwrap_or_default();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                let kind = local.init.as_ref().and_then(|init| {
                    let view = TaintLookup::Child {
                        parent,
                        locals: &local_scope,
                    };
                    find_expr_referenced_taint_in(&init.expr, &view, cfg)
                });
                if let Some(init) = &local.init
                    && let Some((_, diverge)) = &init.diverge
                {
                    let view = TaintLookup::Child {
                        parent,
                        locals: &local_scope,
                    };
                    collect_expr_loop_breaks(
                        diverge,
                        loop_label,
                        inner_loop_depth,
                        &view,
                        cfg,
                        out,
                    );
                }
                bind_pat_taint(&mut local_scope, &local.pat, kind, cfg.source_fields);
            }
            Stmt::Expr(expr, _) => {
                {
                    let view = TaintLookup::Child {
                        parent,
                        locals: &local_scope,
                    };
                    collect_expr_loop_breaks(expr, loop_label, inner_loop_depth, &view, cfg, out);
                }
                if let Expr::Assign(assign) = unwrap_transparent_expr(expr) {
                    let rhs_kind = {
                        let view = TaintLookup::Child {
                            parent,
                            locals: &local_scope,
                        };
                        find_expr_referenced_taint_in(&assign.right, &view, cfg)
                    };
                    apply_assign_lhs_taint(&mut local_scope, &assign.left, rhs_kind);
                } else if let Expr::Binary(bin) = unwrap_transparent_expr(expr)
                    && matches!(
                        bin.op,
                        BinOp::BitOrAssign(_)
                            | BinOp::BitXorAssign(_)
                            | BinOp::BitAndAssign(_)
                            | BinOp::AddAssign(_)
                            | BinOp::SubAssign(_)
                    )
                {
                    let rhs_kind = {
                        let view = TaintLookup::Child {
                            parent,
                            locals: &local_scope,
                        };
                        find_expr_referenced_taint_in(&bin.right, &view, cfg)
                    };
                    if rhs_kind.is_some() {
                        apply_assign_lhs_taint(&mut local_scope, &bin.left, rhs_kind);
                    }
                }
                if expr_is_unconditional_terminator(expr) {
                    break;
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}
