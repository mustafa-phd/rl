//! تحليل فروع `if` و`match` داخل تطبيقات `Drop` لتحديد التصفير غير المشروط للأسرار.

use super::*;

pub(super) fn analyze_if(eif: &syn::ExprIf, env: &mut DropEnv<'_>) -> DropOutcome {
    // دعم `if let Some(x) = &mut self.secret { x.zeroize(); }` لحقول `Option<Secret>`.
    if let Expr::Let(el) = unwrap_expr(&eif.cond)
        && let Some(field) = env.expr_secret_field(&el.expr)
        && pat_is_option_some(&el.pat)
        && eif.else_branch.is_none()
    {
        let mut sub = env.clone_scope();
        let mut names = Vec::new();
        collect_pat_idents(&el.pat, &mut names);
        for name in names {
            sub.field_bindings.insert(name, field.clone());
        }
        return analyze_block(&eif.then_branch, &mut sub);
    }

    let Some((_, else_expr)) = &eif.else_branch else {
        // `if cond { ... }` بلا `else` (بما في ذلك `if std::thread::panicking()`) ليس غير مشروط.
        return DropOutcome::default();
    };
    let mut then_env = env.clone_scope();
    let then_out = analyze_block(&eif.then_branch, &mut then_env);
    let mut else_env = env.clone_scope();
    let else_out = analyze_expr(else_expr, &mut else_env);
    then_out.intersect(else_out)
}

pub(super) fn analyze_match(em: &syn::ExprMatch, env: &mut DropEnv<'_>) -> DropOutcome {
    if em.arms.is_empty() {
        return DropOutcome::default();
    }
    // تفكيك تعداد (`match self { Variant::A { raw_key } => raw_key.zeroize(), ... }`):
    if env.expr_is_self(&em.expr) {
        let mut combined = DropOutcome::default();
        let mut all_arms_fence = true;
        for arm in &em.arms {
            let mut arm_env = env.clone_scope();
            arm_env.bind_destructured_pat(&arm.pat);
            let arm_out = analyze_expr(&arm.body, &mut arm_env);
            let bound_fields: HashSet<String> = arm_env
                .field_bindings
                .values()
                .filter(|f| !env.field_bindings.values().any(|old| old == *f))
                .cloned()
                .collect();
            for f in &bound_fields {
                if arm_out.scrubbed.contains(f) {
                    combined.scrubbed.insert(f.clone());
                }
                if arm_out.volatile_written.contains(f) {
                    combined.volatile_written.insert(f.clone());
                }
            }
            all_arms_fence &= arm_out.has_fence;
        }
        combined.has_fence = all_arms_fence;
        return combined;
    }

    let mut acc: Option<DropOutcome> = None;
    let secret_scrut = env.expr_secret_field(&em.expr);
    for arm in &em.arms {
        if secret_scrut.is_some() && pat_is_option_none(&arm.pat) {
            continue;
        }
        let mut arm_env = env.clone_scope();
        if let Some(ref field) = secret_scrut {
            let mut names = Vec::new();
            collect_pat_idents(&arm.pat, &mut names);
            for name in names {
                arm_env.field_bindings.insert(name, field.clone());
            }
        }
        let arm_out = analyze_expr(&arm.body, &mut arm_env);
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

fn pat_is_option_none(pat: &Pat) -> bool {
    match pat {
        Pat::Path(pp) => pp.path.segments.last().is_some_and(|s| s.ident == "None"),
        Pat::Ident(pi) => pi.ident == "None",
        Pat::Wild(_) => true,
        _ => false,
    }
}
