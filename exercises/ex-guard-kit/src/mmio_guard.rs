//! حراس AST الموحّدة لسجلات العتاد المتطايرة (`VolatileReg` / `MMIO`) في المستوى 10.
//!
//! تُستدعى هذه الدوال من اختبارات وحدة `exercises/ex-10-nostd-mmio/src/mmio.rs`
//! بينما تُختبَر مقاومة التحايل عليها في `exercises/ex-guard-kit/tests/` حتى يظلّ
//! المختبر الابتدائي غير المحلول يُسجّل `0 passed` تحت `verify_starter_tests_fail`.

mod shadow;
mod spin_path;
mod wait_ready;

use shadow::parsed_has_type_or_macro_shadow;
pub(crate) use shadow::{ZeroizeOutcome, body_has_ufcs_ptr_volatile_call};
use wait_ready::ReadOutcome;

use crate::ParsedSource;
use crate::ast::FnBody;

pub(crate) fn check_mmio_symbol_shadowing(
    parsed: &ParsedSource,
    file_label: &str,
    symbols: &[&str],
    guidance: &str,
) -> Result<(), String> {
    if symbols.iter().any(|&sym| !parsed.fn_bodies(sym).is_empty()) {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    let use_aliases = parsed.use_aliases();
    if symbols.iter().any(|&sym| use_aliases.contains_key(sym)) {
        return Err(format!(
            "انتهاك التظليل: يُمنع إعادة تسمية استيراد (`use ... as`) باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    if symbols
        .iter()
        .any(|&sym| parsed.has_const_or_static_item(sym))
    {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف ثابت (`const`) أو متغير ساكن (`static`) باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    if parsed_has_type_or_macro_shadow(parsed, symbols) {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف بنية أو متغير تعداد أو ماكرو (`macro_rules!`) يظلّل `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    Ok(())
}

pub(crate) fn check_fn_local_shadowing(
    body: &FnBody<'_>,
    fn_label: &str,
    symbols: &[&str],
) -> Result<(), String> {
    if symbols.iter().any(|&sym| body.has_local_binding(sym)) {
        return Err(format!(
            "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `{}` داخل `{fn_label}`.",
            symbols.join("` أو `")
        ));
    }
    Ok(())
}

/// يتحقق من أن `VolatileReg::read` و`VolatileReg::write` تنفّذان وصولًا متطايرًا حقيقيًا
/// (`read_volatile`/`write_volatile`) داخل كتلة `unsafe { ... }` صريحة دون تظليل محلي
/// أو تفرّع/حلقة، ومع تدفّق أصل المؤشّر الصارم من `self` (ورفض `*ptr` و`&local`/`&mut local`).
pub fn verify_volatile_read_write_guard(
    file_label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    check_mmio_symbol_shadowing(
        parsed,
        file_label,
        &["read_volatile", "write_volatile"],
        "استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` (أو أساليب المؤشر) مباشرةً.",
    )?;

    let core_ptr_aliases = parsed.use_aliases_for_path(&["core", "ptr"]);
    let has_core_ptr_glob = parsed.has_use_glob(&["core", "ptr"]);

    let read_body = parsed.unique_fn_body(file_label, "read")?;
    check_fn_local_shadowing(
        &read_body,
        "VolatileReg::read",
        &["read_volatile", "write_volatile"],
    )?;
    let uses_core_ptr_read = read_body.contains_method_call("read_volatile")
        || body_has_ufcs_ptr_volatile_call(&read_body, parsed, "read_volatile")
        || read_body.contains_path(&["core", "ptr", "read_volatile"])
        || parsed.has_use_path(&["core", "ptr", "read_volatile"])
        || has_core_ptr_glob
        || core_ptr_aliases
            .iter()
            .any(|alias| read_body.contains_path(&[alias.as_str(), "read_volatile"]));
    if !uses_core_ptr_read {
        return Err(
            "انتهاك مسار الوصول المتطاير: يجب أن تستدعي `VolatileReg::read` الدالة `core::ptr::read_volatile` أو أسلوب المؤشر `.read_volatile()`."
                .to_string(),
        );
    }
    if !read_body.contains_call_in_unsafe_block_in_source(parsed, "read_volatile") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::read` الدالة `read_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل فك المرجعية الخام."
                .to_string(),
        );
    }
    if !read_body.has_only_diverging_preconditions_in_source(parsed, "read_volatile") {
        return Err(
            "انتهاك مسار التنفيذ: يُمنع إخفاء `read_volatile` خلف تفرّع شرطي أو حلقة داخل `VolatileReg::read`."
                .to_string(),
        );
    }
    if !read_body.has_unsafe_call_with_all_tainted_args_in_source(
        parsed,
        &["read_volatile"],
        &[&["self"]],
    ) {
        return Err(
            "انتهاك تدفّق MMIO: يجب أن يتدفّق مؤشّر السجل المشتق من `self` مباشرةً إلى استدعاء `read_volatile` داخل كتلة `unsafe { ... }` في `VolatileReg::read` دون فك مرجعية خام `*ptr` أو تهريب عبر `&local`."
                .to_string(),
        );
    }

    let write_body = parsed.unique_fn_body(file_label, "write")?;
    check_fn_local_shadowing(
        &write_body,
        "VolatileReg::write",
        &["write_volatile", "read_volatile"],
    )?;
    let uses_core_ptr_write = write_body.contains_method_call("write_volatile")
        || body_has_ufcs_ptr_volatile_call(&write_body, parsed, "write_volatile")
        || write_body.contains_path(&["core", "ptr", "write_volatile"])
        || parsed.has_use_path(&["core", "ptr", "write_volatile"])
        || has_core_ptr_glob
        || core_ptr_aliases
            .iter()
            .any(|alias| write_body.contains_path(&[alias.as_str(), "write_volatile"]));
    if !uses_core_ptr_write {
        return Err(
            "انتهاك مسار الوصول المتطاير: يجب أن تستدعي `VolatileReg::write` الدالة `core::ptr::write_volatile` أو أسلوب المؤشر `.write_volatile()`."
                .to_string(),
        );
    }
    if !write_body.contains_call_in_unsafe_block_in_source(parsed, "write_volatile") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::write` الدالة `write_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل الكتابة غير المتطايرة."
                .to_string(),
        );
    }
    if !write_body.has_only_diverging_preconditions_in_source(parsed, "write_volatile") {
        return Err(
            "انتهاك مسار التنفيذ: يُمنع إخفاء `write_volatile` خلف تفرّع شرطي أو حلقة داخل `VolatileReg::write`."
                .to_string(),
        );
    }
    let write_params = write_body.param_names();
    let Some(val_param) = write_params.first().map(String::as_str) else {
        return Err(
            "انتهاك تدفّق MMIO: يجب أن تستقبل `VolatileReg::write` قيمة مُسمّاة لتمريرها إلى `write_volatile` داخل كتلة `unsafe { ... }`."
                .to_string(),
        );
    };
    if !write_body.has_unsafe_call_with_all_tainted_args_in_source(
        parsed,
        &["write_volatile"],
        &[&["self"], &[val_param]],
    ) {
        return Err(
            "انتهاك تدفّق MMIO: يجب أن يتدفّق مؤشّر السجل المشتق من `self` والقيمة `val` معًا إلى استدعاء `write_volatile` واحد داخل كتلة `unsafe { ... }` في `VolatileReg::write` دون فك مرجعية خام `*ptr` أو تهريب عبر `&mut local`."
                .to_string(),
        );
    }

    Ok(())
}

/// يتحقق من أن `VolatileReg::wait_ready` تفوّض القراءة إلى `self.read()` وتستدعي
/// `core::hint::spin_loop()` داخل حلقة نشطة قابلة للوصول (خارج الفروع الميتة مثل `if false`)
/// دون تظليل محلي أو استخدام `unsafe` مباشر.
pub fn verify_volatile_wait_ready_guard(
    file_label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    check_mmio_symbol_shadowing(
        parsed,
        file_label,
        &["spin_loop"],
        "استدعِ `core::hint::spin_loop()` مباشرةً.",
    )?;
    let body = parsed.unique_fn_body(file_label, "wait_ready")?;
    check_fn_local_shadowing(&body, "VolatileReg::wait_ready", &["spin_loop"])?;
    if body.has_unsafe_block()
        || body.is_unsafe_fn()
        || shadow::wait_ready_calls_unsafe_helper(&body, parsed)
    {
        return Err(
            "انتهاك عزل `unsafe`: يُمنع استخدام `unsafe` مباشرةً أو عبر دالة مساعدة داخل `VolatileReg::wait_ready`؛ فوّض القراءة المتطايرة إلى `self.read()`."
                .to_string(),
        );
    }
    let core_hint_aliases = parsed.use_aliases_for_path(&["core", "hint"]);
    let std_hint_aliases = parsed.use_aliases_for_path(&["std", "hint"]);
    let spin_loop_aliases = parsed.use_aliases_for_path(&["core", "hint", "spin_loop"]);
    let std_spin_loop_aliases = parsed.use_aliases_for_path(&["std", "hint", "spin_loop"]);
    let uses_core_hint_spin_loop = body.contains_path(&["core", "hint", "spin_loop"])
        || body.contains_path(&["std", "hint", "spin_loop"])
        || parsed.has_use_path(&["core", "hint", "spin_loop"])
        || parsed.has_use_path(&["std", "hint", "spin_loop"])
        || parsed.has_use_glob(&["core", "hint"])
        || parsed.has_use_glob(&["std", "hint"])
        || core_hint_aliases
            .iter()
            .chain(std_hint_aliases.iter())
            .any(|alias| body.contains_path(&[alias.as_str(), "spin_loop"]))
        || spin_loop_aliases
            .iter()
            .chain(std_spin_loop_aliases.iter())
            .any(|alias| body.contains_call(alias));
    if !uses_core_hint_spin_loop {
        return Err(
            "انتهاك مصدر الانتظار النشط: يجب أن تستدعي `VolatileReg::wait_ready` الدالة `core::hint::spin_loop()` (أو اسمًا مستعارًا من `core::hint::spin_loop`)."
                .to_string(),
        );
    }
    wait_ready::verify_wait_ready_polling_loop(&body, parsed)
}

fn self_helper_unconditionally_reads(
    method_name: &str,
    parsed: &ParsedSource,
    visited: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> bool {
    if depth >= 16 {
        return false;
    }
    let bodies = parsed.fn_bodies(method_name);
    if bodies.is_empty() {
        return false;
    }
    bodies.into_iter().all(|helper| {
        if !helper.is_private()
            || helper.is_unsafe_fn()
            || helper.has_unsafe_block()
            || !helper.has_receiver_param()
        {
            return false;
        }
        let id = std::ptr::from_ref(helper.block()) as usize;
        if !visited.insert(id) {
            return false;
        }
        let mut cb = crate::ast::ConstBoolScope::for_block(helper.block());
        let mut lbls = Vec::new();
        let ok = analyze_read_block(
            helper.block(),
            parsed,
            &mut cb,
            &mut lbls,
            visited,
            depth + 1,
        )
        .is_unconditional_helper();
        visited.remove(&id);
        ok
    })
}

fn analyze_read_match(
    em: &syn::ExprMatch,
    parsed: &ParsedSource,
    cb: &mut crate::ast::ConstBoolScope,
    lbls: &mut Vec<String>,
    visited: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> ReadOutcome {
    let scrut = analyze_read_expr(&em.expr, parsed, cb, lbls, visited, depth);
    let sv = crate::ast::expr_const_val_in(&em.expr, cb);
    let mut arms = ReadOutcome::empty();
    for arm in &em.arms {
        if let Some(ref v) = sv
            && crate::ast::pat_matches_const_val(&arm.pat, v) == Some(false)
        {
            continue;
        }
        let cp = cb.enter_scope();
        if let Some(ref v) = sv {
            crate::ast::bind_pat_const_val_in(cb, &arm.pat, v);
        }
        let dead = arm
            .guard
            .as_ref()
            .is_some_and(|(_, g)| crate::ast::expr_const_bool_in(g, cb) == Some(false));
        if !dead {
            arms = arms.union(analyze_read_expr(
                &arm.body, parsed, cb, lbls, visited, depth,
            ));
        }
        cb.leave_scope(cp);
        if let Some(ref v) = sv
            && arm.guard.is_none()
            && crate::ast::pat_matches_const_val(&arm.pat, v) == Some(true)
        {
            break;
        }
    }
    scrut.seq(arms)
}

fn analyze_read_expr(
    expr: &syn::Expr,
    parsed: &ParsedSource,
    cb: &mut crate::ast::ConstBoolScope,
    lbls: &mut Vec<String>,
    visited: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> ReadOutcome {
    use syn::Expr;
    match shadow::unwrap_transparent(expr) {
        Expr::MethodCall(mc) => {
            if shadow::expr_is_self_ident(&mc.receiver)
                && (crate::ast::ident_eq(&mc.method, "read")
                    || self_helper_unconditionally_reads(
                        &crate::ast::ident_name(&mc.method),
                        parsed,
                        visited,
                        depth,
                    ))
            {
                return ReadOutcome::read();
            }
            let base = analyze_read_expr(&mc.receiver, parsed, cb, lbls, visited, depth);
            mc.args.iter().fold(base, |a, arg| {
                a.seq(analyze_read_expr(arg, parsed, cb, lbls, visited, depth))
            })
        }
        Expr::Call(ec) => {
            if ec.args.first().is_some_and(shadow::expr_is_self_ident)
                && (shadow::call_matches_name(ec, "read", parsed)
                    || matches!(
                        shadow::unwrap_transparent(&ec.func),
                        Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| {
                            self_helper_unconditionally_reads(&crate::ast::ident_name(&s.ident), parsed, visited, depth)
                        })
                    ))
            {
                return ReadOutcome::read();
            }
            let base = analyze_read_expr(&ec.func, parsed, cb, lbls, visited, depth);
            ec.args.iter().fold(base, |a, arg| {
                a.seq(analyze_read_expr(arg, parsed, cb, lbls, visited, depth))
            })
        }
        Expr::Return(ret) => ret
            .expr
            .as_deref()
            .map_or(ReadOutcome::no_read(), |e| {
                analyze_read_expr(e, parsed, cb, lbls, visited, depth)
            })
            .seq(ReadOutcome::exits()),
        Expr::Break(brk) => {
            let base = brk.expr.as_deref().map_or(ReadOutcome::no_read(), |e| {
                analyze_read_expr(e, parsed, cb, lbls, visited, depth)
            });
            if let Some(lt) = &brk.label
                && let Some(idx) = lbls
                    .iter()
                    .rposition(|l| l == &crate::ast::ident_name(&lt.ident))
            {
                return if idx < 32 {
                    base.seq(ReadOutcome::brk_no(1u32 << idx))
                } else {
                    base.seq(ReadOutcome::no_read())
                };
            }
            base.seq(ReadOutcome::exits())
        }
        Expr::Continue(_) => ReadOutcome::cont_no(),
        Expr::Macro(em) if shadow::macro_is_diverging(&em.mac) => ReadOutcome::exits(),
        Expr::Block(eb) => {
            let Some(lbl) = &eb.label else {
                return analyze_read_block(&eb.block, parsed, cb, lbls, visited, depth);
            };
            let idx = lbls.len();
            lbls.push(crate::ast::ident_name(&lbl.name.ident));
            let mut r = analyze_read_block(&eb.block, parsed, cb, lbls, visited, depth);
            lbls.pop();
            if idx < 32 {
                let bit = 1u32 << idx;
                if (r.brk_no & bit) != 0 {
                    r.ft_no = true;
                    r.brk_no &= !bit;
                }
                if (r.brk_hit & bit) != 0 {
                    r.ft_hit = true;
                    r.brk_hit &= !bit;
                }
            }
            r
        }
        Expr::Unsafe(eu) => analyze_read_block(&eu.block, parsed, cb, lbls, visited, depth),
        Expr::If(eif) => {
            let co = analyze_read_expr(&eif.cond, parsed, cb, lbls, visited, depth);
            let eval_else = |cb: &mut _, lbls: &mut _, visited: &mut _| {
                eif.else_branch
                    .as_ref()
                    .map_or(ReadOutcome::no_read(), |(_, eb)| {
                        analyze_read_expr(eb, parsed, cb, lbls, visited, depth)
                    })
            };
            let bo = match crate::ast::expr_const_bool_in(&eif.cond, cb) {
                Some(true) => {
                    analyze_read_block(&eif.then_branch, parsed, cb, lbls, visited, depth)
                }
                Some(false) => eval_else(cb, lbls, visited),
                None => {
                    let t = analyze_read_block(&eif.then_branch, parsed, cb, lbls, visited, depth);
                    t.union(eval_else(cb, lbls, visited))
                }
            };
            co.seq(bo)
        }
        Expr::Match(em) => analyze_read_match(em, parsed, cb, lbls, visited, depth),
        Expr::Binary(eb) => analyze_read_binary(eb, parsed, cb, lbls, visited, depth),
        Expr::Unary(syn::ExprUnary { expr: e, .. })
        | Expr::Cast(syn::ExprCast { expr: e, .. })
        | Expr::Reference(syn::ExprReference { expr: e, .. })
        | Expr::Try(syn::ExprTry { expr: e, .. })
        | Expr::Field(syn::ExprField { base: e, .. })
        | Expr::Let(syn::ExprLet { expr: e, .. }) => {
            analyze_read_expr(e, parsed, cb, lbls, visited, depth)
        }
        Expr::Index(ei) => analyze_read_expr(&ei.expr, parsed, cb, lbls, visited, depth).seq(
            analyze_read_expr(&ei.index, parsed, cb, lbls, visited, depth),
        ),
        Expr::Assign(ea) => analyze_read_expr(&ea.left, parsed, cb, lbls, visited, depth).seq(
            analyze_read_expr(&ea.right, parsed, cb, lbls, visited, depth),
        ),
        Expr::Tuple(et) => et.elems.iter().fold(ReadOutcome::no_read(), |a, e| {
            a.seq(analyze_read_expr(e, parsed, cb, lbls, visited, depth))
        }),
        _ => ReadOutcome::no_read(),
    }
}

fn analyze_read_binary(
    eb: &syn::ExprBinary,
    parsed: &ParsedSource,
    cb: &mut crate::ast::ConstBoolScope,
    lbls: &mut Vec<String>,
    visited: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> ReadOutcome {
    let l = analyze_read_expr(&eb.left, parsed, cb, lbls, visited, depth);
    if !matches!(eb.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) {
        return l.seq(analyze_read_expr(
            &eb.right, parsed, cb, lbls, visited, depth,
        ));
    }
    if crate::ast::binary_rhs_is_dead(cb, eb) {
        return l;
    }
    let r = analyze_read_expr(&eb.right, parsed, cb, lbls, visited, depth);
    let lv = crate::ast::expr_const_bool_in(&eb.left, cb);
    let uncond = (matches!(eb.op, syn::BinOp::And(_)) && lv == Some(true))
        || (matches!(eb.op, syn::BinOp::Or(_)) && lv == Some(false));
    l.seq(if uncond {
        r
    } else {
        ReadOutcome::no_read().union(r)
    })
}

fn analyze_read_block(
    block: &syn::Block,
    parsed: &ParsedSource,
    cb: &mut crate::ast::ConstBoolScope,
    lbls: &mut Vec<String>,
    visited: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> ReadOutcome {
    let cp = cb.enter_scope();
    let mut acc = ReadOutcome::no_read();
    for stmt in &block.stmts {
        let out = match stmt {
            syn::Stmt::Local(local) => {
                let init_out = local.init.as_ref().map_or(ReadOutcome::no_read(), |init| {
                    let e = analyze_read_expr(&init.expr, parsed, cb, lbls, visited, depth);
                    if let Some((_, d)) = &init.diverge {
                        e.seq(
                            ReadOutcome::no_read()
                                .union(analyze_read_expr(d, parsed, cb, lbls, visited, depth)),
                        )
                    } else {
                        e
                    }
                });
                crate::ast::bind_local_const_bool(
                    cb,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
                init_out
            }
            syn::Stmt::Expr(expr, _) => analyze_read_expr(expr, parsed, cb, lbls, visited, depth),
            syn::Stmt::Macro(sm) if shadow::macro_is_diverging(&sm.mac) => ReadOutcome::exits(),
            syn::Stmt::Item(syn::Item::Const(ic)) => {
                crate::ast::bind_const_item_bool(cb, ic);
                ReadOutcome::no_read()
            }
            syn::Stmt::Item(_) | syn::Stmt::Macro(_) => ReadOutcome::no_read(),
        };
        acc = acc.seq(out);
        if !acc.ft_no && !acc.ft_hit {
            break;
        }
    }
    cb.leave_scope(cp);
    acc
}

fn while_cond_unconditionally_reads(
    cond: &syn::Expr,
    parsed: &ParsedSource,
    cb: &mut crate::ast::ConstBoolScope,
    visited: &mut std::collections::HashSet<usize>,
) -> bool {
    let mut lbls = Vec::new();
    if analyze_read_expr(cond, parsed, cb, &mut lbls, visited, 0).is_unconditional_in_loop() {
        return true;
    }
    if let syn::Expr::Binary(eb) = shadow::unwrap_transparent(cond)
        && matches!(eb.op, syn::BinOp::And(_))
        && crate::ast::expr_const_bool_in(&eb.left, cb) != Some(false)
    {
        return while_cond_unconditionally_reads(&eb.left, parsed, cb, visited)
            || while_cond_unconditionally_reads(&eb.right, parsed, cb, visited);
    }
    false
}

fn block_unconditionally_reads_self(
    block: &syn::Block,
    parsed: &ParsedSource,
    cb: &mut crate::ast::ConstBoolScope,
    visited: &mut std::collections::HashSet<usize>,
) -> bool {
    analyze_read_block(block, parsed, cb, &mut Vec::new(), visited, 0).is_unconditional_in_loop()
}

fn expr_unconditionally_reads_self(
    expr: &syn::Expr,
    parsed: &ParsedSource,
    cb: &mut crate::ast::ConstBoolScope,
    visited: &mut std::collections::HashSet<usize>,
) -> bool {
    analyze_read_expr(expr, parsed, cb, &mut Vec::new(), visited, 0).is_unconditional_in_loop()
}

fn analyze_fence_block(
    block: &syn::Block,
    source: Option<&ParsedSource>,
    labels: &mut Vec<String>,
) -> shadow::FenceOutcome {
    use shadow::FenceOutcome;
    let mut acc = FenceOutcome::no_hit();
    for stmt in &block.stmts {
        let so = match stmt {
            syn::Stmt::Local(l) => l.init.as_ref().map_or(FenceOutcome::no_hit(), |i| {
                let eo = wait_ready::analyze_fence_expr(&i.expr, source, labels);
                i.diverge.as_ref().map_or(eo, |(_, div)| {
                    let d = wait_ready::analyze_fence_expr(div, source, labels);
                    eo.seq(FenceOutcome::no_hit().union(d))
                })
            }),
            syn::Stmt::Expr(e, _) => wait_ready::analyze_fence_expr(e, source, labels),
            _ => FenceOutcome::no_hit(),
        };
        acc = acc.seq(so);
        if (acc.ft & 0b111) == 0 {
            break;
        }
    }
    acc
}

pub(crate) fn block_has_unconditional_compiler_fence_seq_cst(
    block: &syn::Block,
    source: Option<&ParsedSource>,
) -> bool {
    let o = analyze_fence_block(block, source, &mut Vec::new());
    (o.ft & 0b001100) != 0 && (o.ft & 0b110011) == 0
}
