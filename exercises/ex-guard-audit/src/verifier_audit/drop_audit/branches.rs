//! تحليل فروع `if` و`match` داخل تطبيقات `Drop` لتحديد التصفير غير المشروط للأسرار.

use syn::Block;

use super::*;

pub(super) fn analyze_if<'a>(eif: &'a syn::ExprIf, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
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

    let cond_out = analyze_expr(&eif.cond, env);
    let Some((_, else_expr)) = &eif.else_branch else {
        // `if cond { ... }` بلا `else` (بما في ذلك `if std::thread::panicking()`) ليس غير مشروط،
        // لكن نفحص الكتلة لتسجيل أي تسريب لأغلفة `Zeroizing` أو خروج مبكر من حلقة (`break`/`continue`/`return`).
        let then_out = env.in_scope(|then_env| analyze_block(&eif.then_branch, then_env));
        return cond_out.seq(DropOutcome {
            may_exit_loop: then_out.may_exit_loop || then_out.exits_early,
            early_return: then_out.early_return,
            ..DropOutcome::default()
        });
    };
    let then_out = env.in_scope(|then_env| analyze_block(&eif.then_branch, then_env));
    let else_out = env.in_scope(|else_env| analyze_expr(else_expr, else_env));
    cond_out.seq(then_out.intersect(else_out))
}

fn collect_or_subpats<'p>(pat: &'p Pat, out: &mut Vec<&'p Pat>) {
    match pat {
        Pat::Or(po) => {
            for case in &po.cases {
                collect_or_subpats(case, out);
            }
        }
        Pat::Paren(pp) => collect_or_subpats(&pp.pat, out),
        Pat::Reference(pr) => collect_or_subpats(&pr.pat, out),
        _ => out.push(pat),
    }
}

pub(super) fn analyze_match<'a>(em: &'a syn::ExprMatch, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    if em.arms.is_empty() {
        return DropOutcome::default();
    }
    // تفكيك تعداد (`match self { Variant::A { raw_key } => raw_key.zeroize(), ... }`):
    if env.expr_is_self(&em.expr) {
        let mut combined = DropOutcome::default();
        let mut all_arms_fence = true;
        let mut unguarded_fields: HashMap<&'a str, FieldScrubState> = HashMap::new();
        let mut guarded_min: HashMap<&'a str, FieldScrubState> = HashMap::new();
        for arm in &em.arms {
            let mut subpats = Vec::new();
            collect_or_subpats(&arm.pat, &mut subpats);
            for subpat in subpats {
                let binding_mark = env.bindings.len();
                env.in_scope(|arm_env| {
                    arm_env.bind_destructured_pat(subpat);
                    if let Some((_, g)) = &arm.guard {
                        let _ = analyze_expr(g, arm_env);
                    }
                    let arm_out = analyze_expr(&arm.body, arm_env);
                    let (prev_vals, new_vals) = arm_env.bindings.values().split_at(binding_mark);
                    for val in new_vals {
                        let DropBinding::Field(f) = *val else {
                            continue;
                        };
                        if prev_vals.contains(&DropBinding::Field(f)) {
                            continue;
                        }
                        let st = arm_out.match_arm_state(f);
                        let map = if arm.guard.is_none() {
                            &mut unguarded_fields
                        } else {
                            &mut guarded_min
                        };
                        map.entry(f)
                            .and_modify(|cur| *cur = (*cur).min(st))
                            .or_insert(st);
                    }
                    all_arms_fence &= arm_out.has_fence;
                    combined.may_exit_loop |= arm_out.may_exit_loop || arm_out.exits_early;
                });
            }
        }
        for (f, st) in unguarded_fields {
            let final_st = guarded_min.get(f).map_or(st, |&g| st.min(g));
            combined.set_state(f, final_st);
        }
        combined.has_fence = all_arms_fence;
        return combined;
    }

    let scrut_out = analyze_expr(&em.expr, env);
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
            if let Some((_, g)) = &arm.guard {
                let _ = analyze_expr(g, arm_env);
            }
            analyze_expr(&arm.body, arm_env)
        });
        acc = Some(match acc {
            None => arm_out,
            Some(prev) => prev.intersect(arm_out),
        });
    }
    scrut_out.seq(acc.unwrap_or_default())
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
    ef: &'a syn::ExprForLoop,
    env: &mut DropEnv<'a>,
) -> DropOutcome<'a> {
    let direct_field = env.expr_secret_field(&ef.expr);
    let range_field = if direct_field.is_none() {
        env.for_range_full_field(&ef.expr)
    } else {
        None
    };
    let Some(target_field) = direct_field.or(range_field) else {
        let iter_out = analyze_expr(&ef.expr, env);
        let body_out = env.in_scope(|sub| {
            sub.bindings.bind_pat(&ef.pat, DropBinding::Other);
            analyze_block(&ef.body, sub)
        });
        return DropOutcome {
            early_return: merge_early_returns(
                iter_out.early_return,
                body_out
                    .early_return
                    .map(|er| er.after_prefix(&iter_out.fields, iter_out.has_fence)),
            ),
            ..DropOutcome::default()
        };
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
        return DropOutcome {
            early_return: body_out.early_return,
            ..DropOutcome::default()
        };
    }
    let st = body_out.state(target_field);
    let mut out = DropOutcome {
        early_return: body_out.early_return,
        ..DropOutcome::default()
    };
    out.set_state(target_field, st);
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
            && ep.path.get_ident().is_some_and(|id| ex_ast_core::shared::ident_eq_raw(id, name))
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
                let m = ex_ast_core::shared::strip_raw_ident(&mc.method);
                matches!(m.as_str(), "wrapping_add" | "saturating_add")
            }
            _ => false,
        },
        _ => false,
    }
}

fn pat_binds_ident(pat: &Pat, name: &str) -> bool {
    let mut bound = Vec::new();
    ex_ast_core::ast::collect_pat_idents(pat, &mut bound);
    bound.iter().any(|b| b == name)
}

fn sum_expr_increments<'a>(
    exprs: impl IntoIterator<Item = &'a Expr>,
    idx_name: &str,
) -> Option<usize> {
    let mut total: usize = 0;
    for e in exprs {
        total = total.checked_add(expr_unit_increment_count(e, idx_name)?)?;
    }
    Some(total)
}

fn expr_unit_increment_count(expr: &Expr, idx_name: &str) -> Option<usize> {
    match ex_ast_core::shared::unwrap_expr_parens_groups(expr) {
        Expr::Reference(er) => {
            if er.mutability.is_some() && expr_is_ident(&er.expr, idx_name) {
                return None;
            }
            expr_unit_increment_count(&er.expr, idx_name)
        }
        Expr::RawAddr(ra) => {
            if matches!(ra.mutability, syn::PointerMutability::Mut(_))
                && expr_is_ident(&ra.expr, idx_name)
            {
                return None;
            }
            expr_unit_increment_count(&ra.expr, idx_name)
        }
        Expr::Binary(eb) if is_compound_assign_op(&eb.op) && expr_is_ident(&eb.left, idx_name) => {
            expr_is_unit_increment_of(expr, idx_name).then_some(1)
        }
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => {
            let l = expr_unit_increment_count(&eb.left, idx_name)?;
            let r = expr_unit_increment_count(&eb.right, idx_name)?;
            (r == 0).then_some(l)
        }
        Expr::Binary(eb) => expr_unit_increment_count(&eb.left, idx_name)?
            .checked_add(expr_unit_increment_count(&eb.right, idx_name)?),
        Expr::Assign(ea) if expr_is_ident(&ea.left, idx_name) => {
            expr_is_unit_increment_of(expr, idx_name).then_some(1)
        }
        Expr::Assign(ea) => expr_unit_increment_count(&ea.left, idx_name)?
            .checked_add(expr_unit_increment_count(&ea.right, idx_name)?),
        Expr::Block(eb) => block_unit_increment_count(&eb.block, idx_name),
        Expr::Unsafe(eu) => block_unit_increment_count(&eu.block, idx_name),
        Expr::Let(el) => expr_unit_increment_count(&el.expr, idx_name),
        Expr::If(ei) => {
            let cond_c = expr_unit_increment_count(&ei.cond, idx_name)?;
            let then_c = block_unit_increment_count(&ei.then_branch, idx_name)?;
            let else_c = match &ei.else_branch {
                Some((_, e)) => expr_unit_increment_count(e, idx_name)?,
                None => 0,
            };
            (then_c == else_c).then_some(())?;
            cond_c.checked_add(then_c)
        }
        Expr::Match(em) => {
            let scrut_c = expr_unit_increment_count(&em.expr, idx_name)?;
            let mut expected: Option<usize> = None;
            for arm in &em.arms {
                if let Some((_, g)) = &arm.guard
                    && expr_unit_increment_count(g, idx_name)? != 0
                {
                    return None;
                }
                let arm_c = if pat_binds_ident(&arm.pat, idx_name) {
                    0
                } else {
                    expr_unit_increment_count(&arm.body, idx_name)?
                };
                match expected {
                    None => expected = Some(arm_c),
                    Some(prev) if prev == arm_c => {}
                    Some(_) => return None,
                }
            }
            scrut_c.checked_add(expected?)
        }
        Expr::Call(ec) => expr_unit_increment_count(&ec.func, idx_name)?
            .checked_add(sum_expr_increments(&ec.args, idx_name)?),
        Expr::MethodCall(mc) => expr_unit_increment_count(&mc.receiver, idx_name)?
            .checked_add(sum_expr_increments(&mc.args, idx_name)?),
        Expr::Unary(eu) => expr_unit_increment_count(&eu.expr, idx_name),
        Expr::Cast(ec) => expr_unit_increment_count(&ec.expr, idx_name),
        Expr::Index(ei) => expr_unit_increment_count(&ei.expr, idx_name)?
            .checked_add(expr_unit_increment_count(&ei.index, idx_name)?),
        Expr::Field(ef) => expr_unit_increment_count(&ef.base, idx_name),
        Expr::Tuple(et) => sum_expr_increments(&et.elems, idx_name),
        Expr::Array(ea) => sum_expr_increments(&ea.elems, idx_name),
        Expr::Struct(es) => {
            let mut total = sum_expr_increments(es.fields.iter().map(|f| &f.expr), idx_name)?;
            if let Some(rest) = &es.rest {
                total = total.checked_add(expr_unit_increment_count(rest, idx_name)?)?;
            }
            Some(total)
        }
        Expr::ForLoop(ef) => {
            let iter_c = expr_unit_increment_count(&ef.expr, idx_name)?;
            if !pat_binds_ident(&ef.pat, idx_name)
                && block_unit_increment_count(&ef.body, idx_name)? != 0
            {
                return None;
            }
            Some(iter_c)
        }
        Expr::While(ew) => {
            if expr_unit_increment_count(&ew.cond, idx_name)? != 0
                || block_unit_increment_count(&ew.body, idx_name)? != 0
            {
                return None;
            }
            Some(0)
        }
        Expr::Loop(el) => (block_unit_increment_count(&el.body, idx_name)? == 0).then_some(0),
        Expr::Return(er) => match &er.expr {
            Some(e) => expr_unit_increment_count(e, idx_name),
            None => Some(0),
        },
        Expr::Break(eb) => match &eb.expr {
            Some(e) => expr_unit_increment_count(e, idx_name),
            None => Some(0),
        },
        _ => Some(0),
    }
}

fn block_unit_increment_count(block: &Block, idx_name: &str) -> Option<usize> {
    let mut total: usize = 0;
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    total = total.checked_add(expr_unit_increment_count(&init.expr, idx_name)?)?;
                    if let Some((_, div)) = &init.diverge {
                        let _ = expr_unit_increment_count(div, idx_name)?;
                    }
                }
                if pat_binds_ident(&loc.pat, idx_name) {
                    return Some(total);
                }
            }
            syn::Stmt::Expr(e, _) => {
                total = total.checked_add(expr_unit_increment_count(e, idx_name)?)?;
            }
            _ => {}
        }
    }
    Some(total)
}

/// يتحقق من أن جميع مسارات جسم حلقة `while` تزيد متغير الفهرس `idx_name` بمقدار `1` بالضبط دون طفرات أخرى.
pub(super) fn block_unconditionally_advances_index(block: &Block, idx_name: &str) -> bool {
    block_unit_increment_count(block, idx_name) == Some(1)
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
                    && !ex_ast_core::ast::symbol_resolver::file_shadows_value_or_type(
                        env.file, "default",
                    )
                    && env.path_matches_canonical(ep, DEFAULT_PREFIXES, "default")
            }
            _ => false,
        },
        _ => false,
    }
}
