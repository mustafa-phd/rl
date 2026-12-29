//! تحليل فروع `if` و`match` داخل تطبيقات `Drop` لتحديد التصفير غير المشروط للأسرار.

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
        // لكن نفحص الكتلة لتسجيل أي تسريب لأغلفة `Zeroizing` عبر `mem::forget`/`ManuallyDrop`/`Box::leak`.
        let _ = env.in_scope(|then_env| analyze_block(&eif.then_branch, then_env));
        return DropOutcome::default();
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
    let mut out = DropOutcome::default();
    out.set_state(target_field, body_out.state(target_field));
    out
}

/// يتحقق من أن التعبير يمثّل قيمة صفرية مُثبتة (`0`, `0u8`, `0.0`, `false`, `'\0'`, `Default::default()`, `[0; N]`).
pub(super) fn expr_is_proven_zero(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_proven_zero(&p.expr),
        Expr::Group(g) => expr_is_proven_zero(&g.expr),
        Expr::Cast(c) => expr_is_proven_zero(&c.expr),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => expr_is_proven_zero(&u.expr),
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<u128>().ok() == Some(0),
            syn::Lit::Float(lf) => lf.base10_parse::<f64>().ok() == Some(0.0),
            syn::Lit::Bool(lb) => !lb.value,
            syn::Lit::Char(lc) => lc.value() == '\0',
            _ => false,
        },
        Expr::Repeat(er) => expr_is_proven_zero(&er.expr),
        Expr::Array(ea) => ea.elems.iter().all(expr_is_proven_zero),
        Expr::Tuple(et) => et.elems.iter().all(expr_is_proven_zero),
        Expr::Call(ec) if ec.args.is_empty() => match unwrap_expr(&ec.func) {
            Expr::Path(ep) => ep
                .path
                .segments
                .last()
                .is_some_and(|s| crate::shared::ident_eq_raw(&s.ident, "default")),
            _ => false,
        },
        _ => false,
    }
}
