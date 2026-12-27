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
        // `if cond { ... }` بلا `else` (بما في ذلك `if std::thread::panicking()`) ليس غير مشروط.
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
            let binding_mark = env.field_bindings.len();
            env.in_scope(|arm_env| {
                arm_env.bind_destructured_pat(&arm.pat);
                let arm_out = analyze_expr(&arm.body, arm_env);
                if arm.guard.is_none() {
                    let (prev_bindings, new_bindings) =
                        arm_env.field_bindings.split_at(binding_mark);
                    for &(_, f) in new_bindings {
                        if prev_bindings.iter().any(|&(_, old)| old == f) {
                            continue;
                        }
                        if arm_out.scrubbed.contains(f) {
                            combined.scrubbed.insert(f);
                        }
                        if arm_out.volatile_written.contains(f) {
                            combined.volatile_written.insert(f);
                        }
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
