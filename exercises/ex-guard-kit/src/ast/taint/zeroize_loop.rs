//! تحليل التصفير المتطاير غير المشروط داخل الحلقات المرتبطة بالمخزن (`has_volatile_zeroize_in_loop`).
//!
//! يتحقّق من وجود حلقة نشطة وقابلة للوصول ومرتبطة بالمخزن `buf_param` (أو طوله) تنفّذ
//! استدعاء `write_volatile` (حرّ أو أسلوب مؤشّر) بقيمة صفرية (`0` / `0u8` / `b'\0'` / `default()`)
//! على مسار غير مشروط في كل تكرار مستمر للحلقة، مع رفض القيم غير الصفرية أو الاستدعاءات
//! المشروطة أو المتجاوزة عبر `continue` مبكر.

use syn::{Block, Expr, ExprCall, ExprMethodCall, Item, Lit, Pat, Stmt};

use super::super::aliases::{ident_eq, ident_name};
use super::super::source::ParsedSource;
use super::super::walker::{AstEvent, ScopeStack, any_in_block, any_in_expr};
use super::super::{collect_pat_idents, unwrap_transparent_expr};
use super::const_eval::{
    ConstBoolScope, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
    expr_const_int_in, expr_is_statically_empty_range, expr_is_unconditional_terminator_in,
    macro_is_unconditional_terminator,
};
use super::const_pat::{ConstVal, bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, collect_assign_lhs_idents,
    expr_is_len_call, expr_referenced_taint_must, unwrap_expr_and_single_tail_block,
};
use super::non_volatile_ptr::{call_matches_write_volatile, is_std_default_zero_call};
use super::walker::WalkEnv;
use crate::mmio_guard::ZeroizeOutcome;

struct ZeroizeCtx<'a> {
    file_source: Option<&'a ParsedSource>,
    block_labels: Vec<String>,
}

fn expr_is_secret(expr: &Expr, taint: &TaintScope, const_bools: &ConstBoolScope) -> bool {
    !expr_is_len_call(expr)
        && expr_referenced_taint_must(expr, taint, &[], &[], &[], const_bools)
            == Some(TaintKind::SecretSlice)
}

fn expr_references_buf_or_len(expr: &Expr, env: &WalkEnv<'_>) -> bool {
    any_in_expr(expr, |ev| match ev {
        AstEvent::Path(path) => path.get_ident().is_some_and(|id| {
            env.taint.lookup(id).flatten().is_some() || env.aux.is_ident_active(id)
        }),
        _ => false,
    })
}

fn loop_body_has_buf_bound_exit(block: &Block, env: &WalkEnv<'_>) -> bool {
    any_in_block(block, |ev| match ev {
        AstEvent::ExprIf(node) => expr_references_buf_or_len(&node.cond, env),
        AstEvent::ExprMatch(node) => expr_references_buf_or_len(&node.expr, env),
        AstEvent::Local(node) => node.init.as_ref().is_some_and(|init| {
            init.diverge.is_some() && expr_references_buf_or_len(&init.expr, env)
        }),
        _ => false,
    })
}

fn expr_is_zero_val(
    expr: &Expr,
    const_bools: &ConstBoolScope,
    file_source: Option<&ParsedSource>,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Cast(c) => expr_is_zero_val(&c.expr, const_bools, file_source),
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => li.base10_parse::<u128>().ok() == Some(0),
            Lit::Byte(lb) => lb.value() == 0,
            _ => false,
        },
        Expr::Call(ec) => is_std_default_zero_call(ec, file_source),
        other => {
            expr_const_int_in(other, const_bools) == Some(0)
                || expr_const_val_in(other, const_bools) == Some(ConstVal::Int(0))
        }
    }
}

fn call_is_volatile_zero_write(ec: &ExprCall, env: &WalkEnv<'_>, ctx: &ZeroizeCtx<'_>) -> bool {
    call_matches_write_volatile(ec, ctx.file_source)
        && ec.args.len() == 2
        && expr_is_secret(&ec.args[0], env.taint, env.const_bools)
        && expr_is_zero_val(&ec.args[1], env.const_bools, ctx.file_source)
}

fn method_call_is_volatile_zero_write(
    mc: &ExprMethodCall,
    env: &WalkEnv<'_>,
    ctx: &ZeroizeCtx<'_>,
) -> bool {
    ident_eq(&mc.method, "write_volatile")
        && mc.args.len() == 1
        && expr_is_secret(&mc.receiver, env.taint, env.const_bools)
        && expr_is_zero_val(&mc.args[0], env.const_bools, ctx.file_source)
}

fn analyze_zeroize_expr(
    expr: &Expr,
    env: &mut WalkEnv<'_>,
    ctx: &mut ZeroizeCtx<'_>,
) -> ZeroizeOutcome {
    match unwrap_transparent_expr(expr) {
        Expr::Call(ec) => {
            if call_is_volatile_zero_write(ec, env, ctx) {
                return ZeroizeOutcome::hit();
            }
            if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
                let acc = ec.args.iter().fold(ZeroizeOutcome::no_hit(), |a, arg| {
                    a.seq(analyze_zeroize_expr(arg, env, ctx))
                });
                let arg_taints: Vec<_> = (0..closure.inputs.len())
                    .map(|idx| {
                        ec.args.get(idx).and_then(|a| {
                            expr_is_secret(a, env.taint, env.const_bools)
                                .then_some(TaintKind::SecretSlice)
                        })
                    })
                    .collect();
                let body_out = env.with_child_scope(env.loop_depth, |inner| {
                    for (pat, kind) in closure.inputs.iter().zip(arg_taints) {
                        bind_pat_taint(inner.taint, pat, kind, &[]);
                    }
                    analyze_zeroize_expr(&closure.body, inner, ctx)
                });
                return acc.seq(body_out);
            }
            ec.args
                .iter()
                .fold(analyze_zeroize_expr(&ec.func, env, ctx), |a, arg| {
                    a.seq(analyze_zeroize_expr(arg, env, ctx))
                })
        }
        Expr::MethodCall(mc) => {
            if method_call_is_volatile_zero_write(mc, env, ctx) {
                return ZeroizeOutcome::hit();
            }
            mc.args
                .iter()
                .fold(analyze_zeroize_expr(&mc.receiver, env, ctx), |a, arg| {
                    a.seq(analyze_zeroize_expr(arg, env, ctx))
                })
        }
        Expr::Return(_) => ZeroizeOutcome::exits(),
        Expr::Break(eb) => {
            if let Some(lbl) = &eb.label {
                let name = ident_name(&lbl.ident);
                if let Some(idx) = ctx.block_labels.iter().rposition(|l| l == &name)
                    && idx < 32
                {
                    let mut out = eb.expr.as_ref().map_or(ZeroizeOutcome::no_hit(), |e| {
                        analyze_zeroize_expr(e, env, ctx)
                    });
                    let bit = 1u32 << idx;
                    if out.fallthrough_no_hit {
                        out.block_break_no_hit |= bit;
                    }
                    if out.fallthrough_with_hit {
                        out.block_break_with_hit |= bit;
                    }
                    out.fallthrough_no_hit = false;
                    out.fallthrough_with_hit = false;
                    return out;
                }
            }
            ZeroizeOutcome::exits()
        }
        Expr::Continue(_) => ZeroizeOutcome::continues_no_hit(),
        Expr::Macro(em) if macro_is_unconditional_terminator(&em.mac) => ZeroizeOutcome::exits(),
        Expr::Block(eb) => {
            if let Some(lbl) = &eb.label {
                let idx = ctx.block_labels.len();
                ctx.block_labels.push(ident_name(&lbl.name.ident));
                let mut out = analyze_zeroize_block(&eb.block, env, ctx);
                ctx.block_labels.pop();
                if idx < 32 {
                    let bit = 1u32 << idx;
                    if (out.block_break_no_hit & bit) != 0 {
                        out.fallthrough_no_hit = true;
                        out.block_break_no_hit &= !bit;
                    }
                    if (out.block_break_with_hit & bit) != 0 {
                        out.fallthrough_with_hit = true;
                        out.block_break_with_hit &= !bit;
                    }
                }
                out
            } else {
                analyze_zeroize_block(&eb.block, env, ctx)
            }
        }
        Expr::Unsafe(eu) => analyze_zeroize_block(&eu.block, env, ctx),
        Expr::If(eif) => analyze_zeroize_if(eif, env, ctx),
        Expr::Match(em) => analyze_zeroize_match(em, env, ctx),
        Expr::Let(el) => {
            let out = analyze_zeroize_expr(&el.expr, env, ctx);
            let kind = expr_is_secret(&el.expr, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            bind_pat_taint(env.taint, &el.pat, kind, &[]);
            out
        }
        Expr::Assign(assign) => {
            let out = analyze_zeroize_expr(&assign.left, env, ctx).seq(analyze_zeroize_expr(
                &assign.right,
                env,
                ctx,
            ));
            let rhs_kind = expr_is_secret(&assign.right, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            apply_assign_lhs_taint(env.taint, &assign.left, rhs_kind);
            out
        }
        Expr::Try(et) => analyze_zeroize_expr(&et.expr, env, ctx),
        _ => ZeroizeOutcome::no_hit(),
    }
}

fn analyze_zeroize_if(
    eif: &syn::ExprIf,
    env: &mut WalkEnv<'_>,
    ctx: &mut ZeroizeCtx<'_>,
) -> ZeroizeOutcome {
    let (cond_out, cond_const, then_out) = env.with_child_scope(env.loop_depth, |cond_env| {
        let co = analyze_zeroize_expr(&eif.cond, cond_env, ctx);
        let cc = expr_const_bool_in(&eif.cond, cond_env.const_bools);
        let to =
            (cc != Some(false)).then(|| analyze_zeroize_block(&eif.then_branch, cond_env, ctx));
        (co, cc, to)
    });
    let eval_else = |env: &mut WalkEnv<'_>, ctx: &mut ZeroizeCtx<'_>| {
        eif.else_branch
            .as_ref()
            .map_or(ZeroizeOutcome::no_hit(), |(_, eb)| {
                env.with_child_scope(env.loop_depth, |else_env| {
                    analyze_zeroize_expr(eb, else_env, ctx)
                })
            })
    };
    let branch_out = match (cond_const, then_out) {
        (Some(true), Some(t)) => t,
        (Some(false), _) => eval_else(env, ctx),
        (_, Some(t)) => t.union(eval_else(env, ctx)),
        _ => ZeroizeOutcome::no_hit(),
    };
    cond_out.seq(branch_out)
}

fn analyze_zeroize_match(
    em: &syn::ExprMatch,
    env: &mut WalkEnv<'_>,
    ctx: &mut ZeroizeCtx<'_>,
) -> ZeroizeOutcome {
    let scrut_out = analyze_zeroize_expr(&em.expr, env, ctx);
    let scrut_kind =
        expr_is_secret(&em.expr, env.taint, env.const_bools).then_some(TaintKind::SecretSlice);
    let scrut_val = expr_const_val_in(&em.expr, env.const_bools);
    let mut arms_out = ZeroizeOutcome::exits();
    for arm in &em.arms {
        if let Some(ref sv) = scrut_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        let arm_out = env.with_child_scope(env.loop_depth, |arm_env| {
            bind_pat_taint(arm_env.taint, &arm.pat, scrut_kind, &[]);
            if let Some(ref sv) = scrut_val {
                bind_pat_const_val_in(arm_env.const_bools, &arm.pat, sv);
            } else {
                let mut names = Vec::new();
                collect_pat_idents(&arm.pat, &mut names);
                for name in names {
                    arm_env.const_bools.bind(name, None);
                }
            }
            let dead_guard = arm
                .guard
                .as_ref()
                .is_some_and(|(_, g)| expr_const_bool_in(g, arm_env.const_bools) == Some(false));
            if dead_guard {
                None
            } else {
                Some(analyze_zeroize_expr(&arm.body, arm_env, ctx))
            }
        });
        if let Some(out) = arm_out {
            arms_out = arms_out.union(out);
        }
        if let Some(ref sv) = scrut_val
            && arm.guard.is_none()
            && pat_matches_const_val(&arm.pat, sv) == Some(true)
        {
            break;
        }
    }
    scrut_out.seq(arms_out)
}

fn analyze_zeroize_block(
    block: &Block,
    env: &mut WalkEnv<'_>,
    ctx: &mut ZeroizeCtx<'_>,
) -> ZeroizeOutcome {
    env.with_child_scope(env.loop_depth, |inner| {
        let mut acc = ZeroizeOutcome::no_hit();
        for stmt in &block.stmts {
            let stmt_out = match stmt {
                Stmt::Local(local) => {
                    let init_out = local
                        .init
                        .as_ref()
                        .map_or(ZeroizeOutcome::no_hit(), |init| {
                            let expr_out = analyze_zeroize_expr(&init.expr, inner, ctx);
                            if let Some((_, diverge)) = &init.diverge {
                                expr_out.seq(
                                    ZeroizeOutcome::no_hit()
                                        .union(analyze_zeroize_expr(diverge, inner, ctx)),
                                )
                            } else {
                                expr_out
                            }
                        });
                    let kind = local.init.as_ref().and_then(|init| {
                        expr_is_secret(&init.expr, inner.taint, inner.const_bools)
                            .then_some(TaintKind::SecretSlice)
                    });
                    bind_pat_taint(inner.taint, &local.pat, kind, &[]);
                    bind_local_const_bool(
                        inner.const_bools,
                        &local.pat,
                        local.init.as_ref().map(|i| i.expr.as_ref()),
                    );
                    init_out
                }
                Stmt::Expr(expr, _) => analyze_zeroize_expr(expr, inner, ctx),
                Stmt::Macro(sm) if macro_is_unconditional_terminator(&sm.mac) => {
                    ZeroizeOutcome::exits()
                }
                Stmt::Item(Item::Const(ic)) => {
                    bind_const_item_bool(inner.const_bools, ic);
                    ZeroizeOutcome::no_hit()
                }
                Stmt::Item(_) | Stmt::Macro(_) => ZeroizeOutcome::no_hit(),
            };
            acc = acc.seq(stmt_out);
            if !acc.fallthrough_no_hit && !acc.fallthrough_with_hit {
                break;
            }
        }
        acc
    })
}

fn bind_pat_aux(aux: &mut ScopeStack<bool>, pat: &Pat, val: bool) {
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    for name in names {
        aux.bind(name, val);
    }
}

fn check_loop_body(
    body: &Block,
    buf_bound: bool,
    env: &mut WalkEnv<'_>,
    ctx: &mut ZeroizeCtx<'_>,
) -> bool {
    (buf_bound && analyze_zeroize_block(body, env, ctx).is_unconditional_on_continue())
        || find_loop_in_block(body, env, ctx)
}

fn find_loop_in_block(block: &Block, env: &mut WalkEnv<'_>, ctx: &mut ZeroizeCtx<'_>) -> bool {
    env.with_child_scope(env.loop_depth, |inner| {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        let has_loop = find_loop_in_expr(&init.expr, inner, ctx)
                            || init
                                .diverge
                                .as_ref()
                                .is_some_and(|(_, d)| find_loop_in_expr(d, inner, ctx));
                        if has_loop {
                            return true;
                        }
                        if super::zeroize_return::local_init_may_return(init, inner.const_bools) {
                            return false;
                        }
                    }
                    let init_expr = local.init.as_ref().map(|i| i.expr.as_ref());
                    let kind = init_expr.and_then(|e| {
                        expr_is_secret(e, inner.taint, inner.const_bools)
                            .then_some(TaintKind::SecretSlice)
                    });
                    let aux_val = init_expr.is_some_and(|e| expr_references_buf_or_len(e, inner));
                    bind_pat_taint(inner.taint, &local.pat, kind, &[]);
                    bind_pat_aux(inner.aux, &local.pat, aux_val);
                    bind_local_const_bool(inner.const_bools, &local.pat, init_expr);
                }
                Stmt::Expr(expr, _) => {
                    if find_loop_in_expr(expr, inner, ctx) {
                        return true;
                    }
                    if super::zeroize_return::expr_may_return_in(expr, inner.const_bools) {
                        return false;
                    }
                    if expr_is_unconditional_terminator_in(expr, inner.const_bools) {
                        break;
                    }
                }
                Stmt::Macro(sm) if macro_is_unconditional_terminator(&sm.mac) => break,
                Stmt::Item(Item::Const(ic)) => bind_const_item_bool(inner.const_bools, ic),
                Stmt::Item(_) | Stmt::Macro(_) => {}
            }
        }
        false
    })
}

fn find_loop_in_expr(expr: &Expr, env: &mut WalkEnv<'_>, ctx: &mut ZeroizeCtx<'_>) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Block(eb) => find_loop_in_block(&eb.block, env, ctx),
        Expr::Unsafe(eu) => find_loop_in_block(&eu.block, env, ctx),
        Expr::If(eif) => {
            if find_loop_in_expr(&eif.cond, env, ctx) {
                return true;
            }
            match expr_const_bool_in(&eif.cond, env.const_bools) {
                Some(true) => env.with_child_scope(env.loop_depth, |then_env| {
                    find_loop_in_block(&eif.then_branch, then_env, ctx)
                }),
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    env.with_child_scope(env.loop_depth, |else_env| {
                        find_loop_in_expr(eb, else_env, ctx)
                    })
                }),
                None => {
                    let Some((_, else_expr)) = &eif.else_branch else {
                        return false;
                    };
                    let then_ok = env.with_child_scope(env.loop_depth, |then_env| {
                        find_loop_in_block(&eif.then_branch, then_env, ctx)
                    });
                    if !then_ok {
                        return false;
                    }
                    env.with_child_scope(env.loop_depth, |else_env| {
                        find_loop_in_expr(else_expr, else_env, ctx)
                    })
                }
            }
        }
        Expr::Match(em) => {
            if find_loop_in_expr(&em.expr, env, ctx) {
                return true;
            }
            let scrut_kind = expr_is_secret(&em.expr, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            let scrut_val = expr_const_val_in(&em.expr, env.const_bools);
            let mut found_live_arm = false;
            for arm in &em.arms {
                if let Some(ref sv) = scrut_val
                    && pat_matches_const_val(&arm.pat, sv) == Some(false)
                {
                    continue;
                }
                let arm_res = env.with_child_scope(env.loop_depth, |arm_env| {
                    bind_pat_taint(arm_env.taint, &arm.pat, scrut_kind, &[]);
                    if let Some(ref sv) = scrut_val {
                        bind_pat_const_val_in(arm_env.const_bools, &arm.pat, sv);
                    }
                    let dead_guard = arm.guard.as_ref().is_some_and(|(_, g)| {
                        expr_const_bool_in(g, arm_env.const_bools) == Some(false)
                    });
                    if dead_guard {
                        None
                    } else {
                        Some(find_loop_in_expr(&arm.body, arm_env, ctx))
                    }
                });
                if let Some(ok) = arm_res {
                    found_live_arm = true;
                    if !ok {
                        return false;
                    }
                }
                if let Some(ref sv) = scrut_val
                    && arm.guard.is_none()
                    && pat_matches_const_val(&arm.pat, sv) == Some(true)
                {
                    break;
                }
            }
            found_live_arm
        }
        Expr::ForLoop(ef) => {
            if expr_is_statically_empty_range(&ef.expr) {
                return false;
            }
            let iter_kind = expr_is_secret(&ef.expr, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            let buf_bound = expr_references_buf_or_len(&ef.expr, env);
            env.with_child_scope(env.loop_depth + 1, |body_env| {
                bind_pat_taint(body_env.taint, &ef.pat, iter_kind, &[]);
                check_loop_body(&ef.body, buf_bound, body_env, ctx)
            })
        }
        Expr::While(ew) => {
            if expr_const_bool_in(&ew.cond, env.const_bools) == Some(false) {
                return false;
            }
            let buf_bound = expr_references_buf_or_len(&ew.cond, env);
            env.with_child_scope(env.loop_depth + 1, |body_env| {
                if let Expr::Let(el) = unwrap_transparent_expr(&ew.cond) {
                    let kind = expr_is_secret(&el.expr, body_env.taint, body_env.const_bools)
                        .then_some(TaintKind::SecretSlice);
                    bind_pat_taint(body_env.taint, &el.pat, kind, &[]);
                }
                check_loop_body(&ew.body, buf_bound, body_env, ctx)
            })
        }
        Expr::Loop(el) => {
            let buf_bound = loop_body_has_buf_bound_exit(&el.body, env);
            env.with_child_scope(env.loop_depth + 1, |body_env| {
                check_loop_body(&el.body, buf_bound, body_env, ctx)
            })
        }
        Expr::MethodCall(mc)
            if ident_eq(&mc.method, "for_each")
                && mc.args.len() == 1
                && !expr_is_statically_empty_range(&mc.receiver)
                && expr_references_buf_or_len(&mc.receiver, env) =>
        {
            if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0]) {
                let param_kind = expr_is_secret(&mc.receiver, env.taint, env.const_bools)
                    .then_some(TaintKind::SecretSlice);
                return env.with_child_scope(env.loop_depth + 1, |closure_env| {
                    for pat in &closure.inputs {
                        bind_pat_taint(closure_env.taint, pat, param_kind, &[]);
                    }
                    analyze_zeroize_expr(&closure.body, closure_env, ctx)
                        .is_unconditional_on_continue()
                });
            }
            false
        }
        Expr::Assign(assign) => {
            let rhs_kind = expr_is_secret(&assign.right, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            let aux_val = expr_references_buf_or_len(&assign.right, env);
            apply_assign_lhs_taint(env.taint, &assign.left, rhs_kind);
            let mut lhs_names = Vec::new();
            collect_assign_lhs_idents(&assign.left, &mut lhs_names);
            for name in lhs_names {
                env.aux.assign(&name, aux_val);
            }
            false
        }
        Expr::Let(el) => {
            let kind = expr_is_secret(&el.expr, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            let aux_val = expr_references_buf_or_len(&el.expr, env);
            bind_pat_taint(env.taint, &el.pat, kind, &[]);
            bind_pat_aux(env.aux, &el.pat, aux_val);
            false
        }
        _ => false,
    }
}

/// يتحقق من وجود حلقة مرتبطة بالمخزن `buf_param` تنفّذ `write_volatile` بقيمة صفرية
/// على مسار غير مشروط داخل جسم الحلقة.
pub(in crate::ast) fn block_has_unconditional_volatile_zeroize_in_loop(
    block: &Block,
    buf_param: &str,
    file_source: Option<&ParsedSource>,
) -> bool {
    let mut taint: TaintScope = ScopeStack::new();
    let mut aux: ScopeStack<bool> = ScopeStack::new();
    let mut const_bools = ConstBoolScope::for_block(block);
    if let Some(src) = file_source {
        for item in &src.file().items {
            if let Item::Const(ic) = item {
                bind_const_item_bool(&mut const_bools, ic);
            }
        }
    }
    taint.bind(buf_param.to_string(), Some(TaintKind::SecretSlice));
    let mut env = WalkEnv {
        taint: &mut taint,
        aux: &mut aux,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    let mut ctx = ZeroizeCtx {
        file_source,
        block_labels: Vec::new(),
    };
    find_loop_in_block(block, &mut env, &mut ctx)
}
