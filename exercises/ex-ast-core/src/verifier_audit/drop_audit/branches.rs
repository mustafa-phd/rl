//! تحليل فروع `if` و`match` داخل تطبيقات `Drop` لتحديد التصفير غير المشروط للأسرار.

use syn::Block;

use super::*;

pub(super) fn analyze_if<'a>(eif: &syn::ExprIf, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    // دعم `if let Some(x) = &mut self.secret { x.zeroize(); }` لحقول `Option<Secret>`.
    if let Expr::Let(el) = unwrap_expr(&eif.cond)
        && let Some(field) = env.expr_secret_field(&el.expr)
        && env.field_is_option(field)
        && pat_is_option_some(&el.pat)
        && eif.else_branch.is_none()
    {
        return env.in_scope(|sub| {
            sub.bind_pat_to_field(&el.pat, field);
            analyze_block(&eif.then_branch, sub)
        });
    }

    let Some((_, else_expr)) = &eif.else_branch else {
        // `if cond { ... }` بلا `else` (بما في ذلك `if std::thread::panicking()`) ليس غير مشروط،
        // لكن نفحص الكتلة لتسجيل أي تسريب لأغلفة `Zeroizing` أو خروج مبكر من حلقة (`break`/`continue`/`return`).
        let then_out = env.in_scope(|then_env| analyze_block(&eif.then_branch, then_env));
        return DropOutcome {
            may_exit_loop: then_out.may_exit_loop || then_out.exits_early,
            ..DropOutcome::default()
        };
    };
    let then_out = env.in_scope(|then_env| analyze_block(&eif.then_branch, then_env));
    let else_out = env.in_scope(|else_env| analyze_expr(else_expr, else_env));
    then_out.intersect(else_out)
}

pub(super) fn analyze_match<'a>(em: &syn::ExprMatch, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    if em.arms.is_empty() {
        return DropOutcome::default();
    }
    // تفكيك تعداد (`match self { Variant::A { raw_key } => raw_key.zeroize(), ... }`):
    if env.expr_is_self(&em.expr) {
        let mut combined = DropOutcome::default();
        let mut all_arms_fence = true;
        for arm in &em.arms {
            let binding_mark = env.bindings.len();
            env.in_scope(|arm_env| {
                arm_env.bind_destructured_pat(&arm.pat);
                let arm_out = analyze_expr(&arm.body, arm_env);
                if arm.guard.is_none() {
                    let (prev_vals, new_vals) = arm_env.bindings.values().split_at(binding_mark);
                    for val in new_vals {
                        let DropBinding::Field(f) = *val else {
                            continue;
                        };
                        if prev_vals.contains(&DropBinding::Field(f)) {
                            continue;
                        }
                        combined.set_state(f, arm_out.state(f));
                    }
                }
                all_arms_fence &= arm_out.has_fence;
                combined.may_exit_loop |= arm_out.may_exit_loop || arm_out.exits_early;
            });
        }
        combined.has_fence = all_arms_fence;
        return combined;
    }

    let mut acc: Option<DropOutcome<'a>> = None;
    let secret_scrut = env.expr_secret_field(&em.expr);
    let scrut_is_option = secret_scrut.is_some_and(|f| env.field_is_option(f));
    let mut saw_guarded_arm = false;
    for arm in &em.arms {
        let is_guarded = arm.guard.is_some();
        if scrut_is_option && !is_guarded && pat_is_option_none(&arm.pat, !saw_guarded_arm) {
            continue;
        }
        saw_guarded_arm |= is_guarded;
        let arm_out = env.in_scope(|arm_env| {
            if let Some(field) = secret_scrut {
                arm_env.bind_pat_to_field(&arm.pat, field);
            }
            analyze_expr(&arm.body, arm_env)
        });
        acc = Some(match acc {
            None => arm_out,
            Some(prev) => prev.intersect(arm_out),
        });
    }
    acc.unwrap_or_default()
}

fn pat_is_option_some(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => pts.path.segments.last().is_some_and(|s| s.ident == "Some"),
        Pat::Reference(r) => pat_is_option_some(&r.pat),
        Pat::Paren(p) => pat_is_option_some(&p.pat),
        _ => false,
    }
}

fn pat_is_option_none(pat: &Pat, allow_wild: bool) -> bool {
    match pat {
        Pat::Path(pp) => pp.path.segments.last().is_some_and(|s| s.ident == "None"),
        Pat::Ident(pi) => pi.ident == "None",
        Pat::Wild(_) => allow_wild,
        _ => false,
    }
}

pub(super) fn analyze_for_loop<'a>(
    ef: &syn::ExprForLoop,
    env: &mut DropEnv<'a>,
) -> DropOutcome<'a> {
    let direct_field = env.expr_secret_field(&ef.expr);
    let range_field = if direct_field.is_none() {
        env.for_range_full_field(&ef.expr)
    } else {
        None
    };
    let Some(target_field) = direct_field.or(range_field) else {
        return DropOutcome::default();
    };
    let body_out = env.in_scope(|sub| {
        if let Some(field) = direct_field {
            sub.bind_pat_to_loop_elem(&ef.pat, field);
        } else if let Some(field) = range_field {
            sub.bind_pat_to_loop_index(&ef.pat, field);
        }
        analyze_block(&ef.body, sub)
    });
    if body_out.may_exit_loop || body_out.exits_early {
        return DropOutcome::default();
    }
    let mut out = DropOutcome::default();
    out.set_state(target_field, body_out.state(target_field));
    out
}

fn expr_is_int_one(expr: &Expr) -> bool {
    matches!(
        unwrap_expr(expr),
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(li),
            ..
        }) if li.base10_parse::<u128>().ok() == Some(1)
    )
}

fn expr_is_ident(expr: &Expr, name: &str) -> bool {
    matches!(
        unwrap_expr(expr),
        Expr::Path(ep) if ep.qself.is_none()
            && ep.path.get_ident().is_some_and(|id| crate::shared::ident_eq_raw(id, name))
    )
}

fn expr_is_unit_increment_of(expr: &Expr, idx_name: &str) -> bool {
    match unwrap_expr(expr) {
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::AddAssign(_)) => {
            expr_is_ident(&eb.left, idx_name) && expr_is_int_one(&eb.right)
        }
        Expr::Assign(ea) if expr_is_ident(&ea.left, idx_name) => match unwrap_expr(&ea.right) {
            Expr::Binary(eb) if matches!(eb.op, syn::BinOp::Add(_)) => {
                (expr_is_ident(&eb.left, idx_name) && expr_is_int_one(&eb.right))
                    || (expr_is_int_one(&eb.left) && expr_is_ident(&eb.right, idx_name))
            }
            Expr::MethodCall(mc)
                if mc.args.len() == 1
                    && expr_is_ident(&mc.receiver, idx_name)
                    && expr_is_int_one(&mc.args[0]) =>
            {
                let m = crate::shared::strip_raw_ident(&mc.method);
                matches!(m.as_str(), "wrapping_add" | "saturating_add")
            }
            _ => false,
        },
        _ => false,
    }
}

fn expr_mutates_ident_other_than_unit_inc(expr: &Expr, idx_name: &str) -> bool {
    match unwrap_expr(expr) {
        Expr::Binary(eb)
            if matches!(
                eb.op,
                syn::BinOp::AddAssign(_)
                    | syn::BinOp::SubAssign(_)
                    | syn::BinOp::MulAssign(_)
                    | syn::BinOp::DivAssign(_)
                    | syn::BinOp::RemAssign(_)
                    | syn::BinOp::BitXorAssign(_)
                    | syn::BinOp::BitAndAssign(_)
                    | syn::BinOp::BitOrAssign(_)
                    | syn::BinOp::ShlAssign(_)
                    | syn::BinOp::ShrAssign(_)
            ) && expr_is_ident(&eb.left, idx_name) =>
        {
            !expr_is_unit_increment_of(expr, idx_name)
        }
        Expr::Assign(ea) if expr_is_ident(&ea.left, idx_name) => {
            !expr_is_unit_increment_of(expr, idx_name)
        }
        Expr::Block(eb) => block_mutates_ident_other_than_unit_inc(&eb.block, idx_name),
        Expr::Unsafe(eu) => block_mutates_ident_other_than_unit_inc(&eu.block, idx_name),
        Expr::If(ei) => {
            block_mutates_ident_other_than_unit_inc(&ei.then_branch, idx_name)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_mutates_ident_other_than_unit_inc(e, idx_name))
        }
        Expr::Match(em) => em
            .arms
            .iter()
            .any(|a| expr_mutates_ident_other_than_unit_inc(&a.body, idx_name)),
        _ => false,
    }
}

fn block_mutates_ident_other_than_unit_inc(block: &Block, idx_name: &str) -> bool {
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Local(loc) => {
                if let Some(init) = &loc.init
                    && expr_mutates_ident_other_than_unit_inc(&init.expr, idx_name)
                {
                    return true;
                }
                let mut bound = Vec::new();
                crate::ast::collect_pat_idents(&loc.pat, &mut bound);
                if bound.iter().any(|b| b == idx_name) {
                    return false;
                }
            }
            syn::Stmt::Expr(e, _) if expr_mutates_ident_other_than_unit_inc(e, idx_name) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn expr_unconditionally_advances_index(expr: &Expr, idx_name: &str) -> bool {
    if expr_is_unit_increment_of(expr, idx_name) {
        return true;
    }
    match unwrap_expr(expr) {
        Expr::Block(eb) => block_unconditionally_advances_index(&eb.block, idx_name),
        Expr::Unsafe(eu) => block_unconditionally_advances_index(&eu.block, idx_name),
        Expr::If(ei) => {
            let Some((_, else_expr)) = &ei.else_branch else {
                return false;
            };
            block_unconditionally_advances_index(&ei.then_branch, idx_name)
                && expr_unconditionally_advances_index(else_expr, idx_name)
        }
        Expr::Match(em) => {
            !em.arms.is_empty()
                && em
                    .arms
                    .iter()
                    .all(|a| expr_unconditionally_advances_index(&a.body, idx_name))
        }
        _ => false,
    }
}

/// يتحقق من أن جميع مسارات جسم حلقة `while` تزيد متغير الفهرس `idx_name` بمقدار `1` دون شروط ودون طفرات أخرى.
pub(super) fn block_unconditionally_advances_index(block: &Block, idx_name: &str) -> bool {
    if block_mutates_ident_other_than_unit_inc(block, idx_name) {
        return false;
    }
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Local(loc) => {
                let mut bound = Vec::new();
                crate::ast::collect_pat_idents(&loc.pat, &mut bound);
                if bound.iter().any(|b| b == idx_name) {
                    return false;
                }
            }
            syn::Stmt::Expr(e, _) if expr_unconditionally_advances_index(e, idx_name) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

const DEFAULT_PREFIXES: &[&[&str]] = &[
    &["Default"],
    &["default", "Default"],
    &["core", "default", "Default"],
    &["std", "default", "Default"],
];

/// يتحقق من أن التعبير يمثّل قيمة صفرية مُثبتة (`0`, `0u8`, `0.0`, `false`, `'\0'`, `Default::default()`, `[0; N]`).
pub(super) fn expr_is_proven_zero(expr: &Expr, env: &DropEnv<'_>) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_proven_zero(&p.expr, env),
        Expr::Group(g) => expr_is_proven_zero(&g.expr, env),
        Expr::Cast(c) => expr_is_proven_zero(&c.expr, env),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => expr_is_proven_zero(&u.expr, env),
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<u128>().ok() == Some(0),
            syn::Lit::Float(lf) => lf.base10_parse::<f64>().ok() == Some(0.0),
            syn::Lit::Bool(lb) => !lb.value,
            syn::Lit::Char(lc) => lc.value() == '\0',
            _ => false,
        },
        Expr::Repeat(er) => expr_is_proven_zero(&er.expr, env),
        Expr::Array(ea) => ea.elems.iter().all(|e| expr_is_proven_zero(e, env)),
        Expr::Tuple(et) => et.elems.iter().all(|e| expr_is_proven_zero(e, env)),
        Expr::Call(ec) if ec.args.is_empty() => match unwrap_expr(&ec.func) {
            Expr::Path(ep) => {
                !env.helpers.has_local_default_impl
                    && !crate::ast::symbol_resolver::file_shadows_value_or_type(env.file, "default")
                    && env.path_matches_canonical(ep, DEFAULT_PREFIXES, "default")
            }
            _ => false,
        },
        _ => false,
    }
}
