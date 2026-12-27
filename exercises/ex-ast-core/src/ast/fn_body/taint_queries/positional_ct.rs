//! استخراج المعاملات السرية بالموضع والتحقق من تدفّقها إلى تراكم بتّي قابل للوصول
//! داخل حلقة نشطة أو `fold`/`reduce`/`for_each` مع تقليم الفروع والحلقات الميتة واجتياز الدوال المساعدة.

use syn::{Block, Expr, FnArg, Item, Pat, Stmt};

use super::ct_eq_bitwise::block_has_tainted_ct_cmp_bitwise_ops;
use super::positional_ct_calls::{walk_call_for_accum, walk_method_call_for_accum};
use super::positional_ct_helpers::{
    AccumContext, TaintScopes, bind_for_loop_pat_taint, bind_local_pat_taint, expr_is_live_target,
    expr_is_statically_empty_iterable, expr_is_tainted, expr_is_terminator,
    fn_sig_returns_scalar_or_bool, is_bitwise_assign_binop, is_bitwise_value_binop,
    macro_is_terminator, pat_has_live_binding, unwrap_pat_parens,
};
use super::{FnBody, unwrap_transparent_expr};
use crate::ast::{
    ConstBoolScope, ParsedSource, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    bind_pat_const_val_in, collect_pat_idents, expr_const_bool_in, expr_const_val_in, ident_name,
    pat_matches_const_val,
};

impl<'a> FnBody<'a> {
    /// يستخرج أسماء المعاملات السرية حسب مواضعها الصريحة في توقيع الدالة (`FnBody::sig()`).
    /// يرفض أي موضع مفقود أو `self` أو نمط `_` أو نمط مفكَّك/فرعي على مواضع الأسرار المطلوبة.
    pub fn resolve_positional_param_idents(
        &self,
        indices: &[usize],
    ) -> Result<Vec<String>, String> {
        let Some(sig) = self.sig else {
            return Err("تعذّر قراءة توقيع الدالة لاستخراج المعاملات السرية بالموضع".to_string());
        };
        let mut resolved = Vec::with_capacity(indices.len());
        for &idx in indices {
            let Some(arg) = sig.inputs.iter().nth(idx) else {
                return Err(format!(
                    "المعامل السري المطلوب عند الموضع {idx} غير موجود في توقيع الدالة"
                ));
            };
            let FnArg::Typed(pat_ty) = arg else {
                return Err(format!(
                    "لا يمكن أن يكون المعامل السري عند الموضع {idx} هو `self`"
                ));
            };
            match unwrap_pat_parens(&pat_ty.pat) {
                Pat::Ident(pi) if pi.subpat.is_none() => {
                    let name = ident_name(&pi.ident);
                    if name == "_" {
                        return Err(format!(
                            "يُمنع استخدام النمط الشامل `_` للمعامل السري عند الموضع {idx}"
                        ));
                    }
                    resolved.push(name);
                }
                Pat::Wild(_) => {
                    return Err(format!(
                        "يُمنع استخدام النمط الشامل `_` للمعامل السري عند الموضع {idx}"
                    ));
                }
                _ => {
                    return Err(format!(
                        "يُمنع تفكيك أو إعادة ربط نمط المعامل السري عند الموضع {idx}؛ يجب استخدام معرّف بسيط"
                    ));
                }
            }
        }
        Ok(resolved)
    }

    /// يتحقق من تدفّق المعرّف السري `seed_ident` عبر مسار قابل للوصول إلى عملية تراكم بتّي
    /// حيّة داخل حلقة نشطة أو `fold`/`reduce`/`for_each`.
    pub fn has_reachable_bitwise_accum_from(&self, seed_ident: &str) -> bool {
        self.has_reachable_bitwise_accum_with_source(None, seed_ident)
    }

    /// نسخة واعية بسياق الملف (`ParsedSource`) تجتاز الدوال المساعدة داخل نفس الملف وتقبل `ct_eq` / `crate::ct_eq`.
    pub fn has_reachable_bitwise_accum_from_in_source(
        &self,
        source: &ParsedSource,
        seed_ident: &str,
    ) -> bool {
        self.has_reachable_bitwise_accum_with_source(Some(source), seed_ident)
    }

    fn has_reachable_bitwise_accum_with_source(
        &self,
        source: Option<&ParsedSource>,
        seed_ident: &str,
    ) -> bool {
        let mut scopes = TaintScopes::new(seed_ident);
        let mut const_bools = ConstBoolScope::for_block(self.block);
        let mut ctx = AccumContext::new(source, self.block);
        ctx.live_binding = true;
        walk_block_for_accum(self.block, &mut scopes, &mut const_bools, &mut ctx)
    }

    /// يتحقق من وجود عمليتَي `^`/`^=` و`|`/`|=` قابلتين للوصول تستهلكان قيمًا مشتقة من معاملات الدالة.
    pub fn has_tainted_param_ct_cmp_bitwise_ops(&self) -> bool {
        let mut params = self.param_names();
        if self.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        block_has_tainted_ct_cmp_bitwise_ops(self.block, &param_refs)
    }

    pub fn returns_scalar_or_bool(&self) -> bool {
        self.sig.is_some_and(fn_sig_returns_scalar_or_bool)
    }
}

pub(super) fn walk_block_for_accum(
    block: &Block,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    scopes.push();
    let cp = const_bools.enter_scope();
    let block_live = ctx.live_binding;
    let last_idx = block.stmts.len().saturating_sub(1);
    let mut found = false;

    for (idx, stmt) in block.stmts.iter().enumerate() {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    let prev_live = ctx.live_binding;
                    ctx.live_binding = pat_has_live_binding(&local.pat);
                    let init_hit = walk_expr_for_accum(&init.expr, scopes, const_bools, ctx);
                    ctx.live_binding = prev_live;
                    if init_hit {
                        found = true;
                        break;
                    }
                    if expr_is_terminator(&init.expr, const_bools) {
                        break;
                    }
                    if let Some((_, diverge)) = &init.diverge {
                        let prev = ctx.live_binding;
                        ctx.live_binding = false;
                        let div_hit = walk_expr_for_accum(diverge, scopes, const_bools, ctx);
                        ctx.live_binding = prev;
                        if div_hit {
                            found = true;
                            break;
                        }
                    }
                    bind_local_pat_taint(&local.pat, &init.expr, scopes);
                } else {
                    scopes.bind_pat(&local.pat, false);
                }
                bind_local_const_bool(
                    const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, semi) => {
                let is_tail = semi.is_none() && idx == last_idx;
                let prev_live = ctx.live_binding;
                ctx.live_binding = if is_tail { block_live } else { false };
                let expr_hit = walk_expr_for_accum(expr, scopes, const_bools, ctx);
                ctx.live_binding = prev_live;
                if expr_hit {
                    found = true;
                    break;
                }
                if expr_is_terminator(expr, const_bools) {
                    break;
                }
            }
            Stmt::Macro(sm) => {
                if macro_is_terminator(&sm.mac) {
                    break;
                }
            }
            Stmt::Item(Item::Const(ic)) => {
                bind_const_item_bool(const_bools, ic);
            }
            Stmt::Item(_) => {}
        }
    }

    const_bools.leave_scope(cp);
    scopes.pop();
    found
}

fn walk_while_for_accum(
    ew: &syn::ExprWhile,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    if let Expr::Let(el) = unwrap_transparent_expr(&ew.cond) {
        let prev_live = ctx.live_binding;
        ctx.live_binding = true;
        let cond_hit = walk_expr_for_accum(&el.expr, scopes, const_bools, ctx);
        ctx.live_binding = prev_live;
        if cond_hit {
            return true;
        }
        if expr_const_bool_in(&ew.cond, const_bools) == Some(false) {
            return false;
        }
        scopes.push();
        scopes.bind_pat(&el.pat, expr_is_tainted(&el.expr, scopes));
        let prev = ctx.live_binding;
        ctx.loop_depth += 1;
        ctx.live_binding = false;
        let hit = walk_block_for_accum(&ew.body, scopes, const_bools, ctx);
        ctx.loop_depth -= 1;
        ctx.live_binding = prev;
        scopes.pop();
        return hit;
    }
    let prev_live = ctx.live_binding;
    ctx.live_binding = true;
    let cond_hit = walk_expr_for_accum(&ew.cond, scopes, const_bools, ctx);
    ctx.live_binding = prev_live;
    if cond_hit {
        return true;
    }
    if expr_const_bool_in(&ew.cond, const_bools) == Some(false) {
        return false;
    }
    let prev = ctx.live_binding;
    ctx.loop_depth += 1;
    ctx.live_binding = false;
    let hit = walk_block_for_accum(&ew.body, scopes, const_bools, ctx);
    ctx.loop_depth -= 1;
    ctx.live_binding = prev;
    hit
}

fn walk_match_for_accum(
    em: &syn::ExprMatch,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    let prev_live = ctx.live_binding;
    ctx.live_binding = true;
    let scrut_hit = walk_expr_for_accum(&em.expr, scopes, const_bools, ctx);
    ctx.live_binding = prev_live;
    if scrut_hit {
        return true;
    }
    let scrut_tainted = expr_is_tainted(&em.expr, scopes);
    let scrutinee_val = expr_const_val_in(&em.expr, const_bools);
    for arm in &em.arms {
        if let Some(ref sv) = scrutinee_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        scopes.push();
        let cp = const_bools.enter_scope();
        scopes.bind_pat(&arm.pat, scrut_tainted);
        if let Some(ref sv) = scrutinee_val {
            bind_pat_const_val_in(const_bools, &arm.pat, sv);
        } else {
            let mut bound_names = Vec::new();
            collect_pat_idents(&arm.pat, &mut bound_names);
            for name in bound_names {
                const_bools.bind(name, None);
            }
        }
        let mut hit = false;
        let mut guard_false = false;
        if let Some((_, guard)) = &arm.guard {
            let p_live = ctx.live_binding;
            ctx.live_binding = true;
            hit = walk_expr_for_accum(guard, scopes, const_bools, ctx);
            ctx.live_binding = p_live;
            if !hit && expr_const_bool_in(guard, const_bools) == Some(false) {
                guard_false = true;
            }
        }
        if !hit && !guard_false {
            hit = walk_expr_for_accum(&arm.body, scopes, const_bools, ctx);
        }
        const_bools.leave_scope(cp);
        scopes.pop();
        if hit {
            return true;
        }
        if let Some(ref sv) = scrutinee_val
            && arm.guard.is_none()
            && pat_matches_const_val(&arm.pat, sv) == Some(true)
        {
            break;
        }
    }
    false
}

pub(super) fn walk_expr_for_accum(
    expr: &Expr,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    match expr {
        Expr::Binary(bin) => {
            let touches_taint =
                expr_is_tainted(&bin.left, scopes) || expr_is_tainted(&bin.right, scopes);
            if ctx.loop_depth > 0 && touches_taint {
                if is_bitwise_assign_binop(&bin.op) && expr_is_live_target(&bin.left) {
                    return true;
                }
                if is_bitwise_value_binop(&bin.op) && ctx.live_binding {
                    return true;
                }
            }
            if walk_expr_for_accum(&bin.left, scopes, const_bools, ctx) {
                return true;
            }
            !binary_rhs_is_dead(const_bools, bin)
                && walk_expr_for_accum(&bin.right, scopes, const_bools, ctx)
        }
        Expr::MethodCall(mc) => walk_method_call_for_accum(mc, scopes, const_bools, ctx),
        Expr::Call(ec) => walk_call_for_accum(ec, scopes, const_bools, ctx),
        Expr::ForLoop(fl) => {
            if expr_is_statically_empty_iterable(&fl.expr, const_bools) {
                return false;
            }
            let prev_live = ctx.live_binding;
            ctx.live_binding = true;
            let iter_hit = walk_expr_for_accum(&fl.expr, scopes, const_bools, ctx);
            ctx.live_binding = prev_live;
            if iter_hit {
                return true;
            }
            scopes.push();
            bind_for_loop_pat_taint(&fl.pat, &fl.expr, scopes);
            let prev = ctx.live_binding;
            ctx.loop_depth += 1;
            ctx.live_binding = false;
            let hit = walk_block_for_accum(&fl.body, scopes, const_bools, ctx);
            ctx.loop_depth -= 1;
            ctx.live_binding = prev;
            scopes.pop();
            hit
        }
        Expr::If(ei) => walk_if_for_accum(ei, scopes, const_bools, ctx),
        Expr::While(ew) => walk_while_for_accum(ew, scopes, const_bools, ctx),
        Expr::Loop(el) => {
            let prev = ctx.live_binding;
            ctx.loop_depth += 1;
            ctx.live_binding = false;
            let hit = walk_block_for_accum(&el.body, scopes, const_bools, ctx);
            ctx.loop_depth -= 1;
            ctx.live_binding = prev;
            hit
        }
        Expr::Match(em) => walk_match_for_accum(em, scopes, const_bools, ctx),
        Expr::Assign(assign) => {
            let prev_live = ctx.live_binding;
            ctx.live_binding = expr_is_live_target(&assign.left);
            let rhs_hit = walk_expr_for_accum(&assign.right, scopes, const_bools, ctx);
            ctx.live_binding = prev_live;
            if rhs_hit {
                return true;
            }
            let rhs_tainted = expr_is_tainted(&assign.right, scopes);
            if let Expr::Path(ep) = unwrap_transparent_expr(&assign.left)
                && ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
            {
                scopes.update_existing(&ident_name(id), rhs_tainted);
            }
            walk_expr_for_accum(&assign.left, scopes, const_bools, ctx)
        }
        Expr::Block(eb) => walk_block_for_accum(&eb.block, scopes, const_bools, ctx),
        Expr::Unsafe(eu) => walk_block_for_accum(&eu.block, scopes, const_bools, ctx),
        Expr::Closure(_) => false,
        Expr::Paren(ep) => walk_expr_for_accum(&ep.expr, scopes, const_bools, ctx),
        Expr::Group(eg) => walk_expr_for_accum(&eg.expr, scopes, const_bools, ctx),
        Expr::Reference(er) => walk_expr_for_accum(&er.expr, scopes, const_bools, ctx),
        Expr::Unary(eu) => walk_expr_for_accum(&eu.expr, scopes, const_bools, ctx),
        Expr::Cast(ec) => walk_expr_for_accum(&ec.expr, scopes, const_bools, ctx),
        Expr::Try(et) => walk_expr_for_accum(&et.expr, scopes, const_bools, ctx),
        Expr::Index(ei) => {
            walk_expr_for_accum(&ei.expr, scopes, const_bools, ctx)
                || walk_expr_for_accum(&ei.index, scopes, const_bools, ctx)
        }
        Expr::Field(ef) => walk_expr_for_accum(&ef.base, scopes, const_bools, ctx),
        Expr::Tuple(et) => et
            .elems
            .iter()
            .any(|e| walk_expr_for_accum(e, scopes, const_bools, ctx)),
        Expr::Array(ea) => ea
            .elems
            .iter()
            .any(|e| walk_expr_for_accum(e, scopes, const_bools, ctx)),
        Expr::Return(er) => er.expr.as_deref().is_some_and(|e| {
            let prev = ctx.live_binding;
            ctx.live_binding = true;
            let hit = walk_expr_for_accum(e, scopes, const_bools, ctx);
            ctx.live_binding = prev;
            hit
        }),
        Expr::Break(eb) => eb.expr.as_deref().is_some_and(|e| {
            let prev = ctx.live_binding;
            ctx.live_binding = true;
            let hit = walk_expr_for_accum(e, scopes, const_bools, ctx);
            ctx.live_binding = prev;
            hit
        }),
        _ => false,
    }
}

fn walk_if_for_accum(
    ei: &syn::ExprIf,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    if let Expr::Let(el) = unwrap_transparent_expr(&ei.cond) {
        let prev_live = ctx.live_binding;
        ctx.live_binding = true;
        let cond_hit = walk_expr_for_accum(&el.expr, scopes, const_bools, ctx);
        ctx.live_binding = prev_live;
        if cond_hit {
            return true;
        }
        let cond_const = expr_const_bool_in(&ei.cond, const_bools);
        if cond_const != Some(false) {
            scopes.push();
            scopes.bind_pat(&el.pat, expr_is_tainted(&el.expr, scopes));
            let then_hit = walk_block_for_accum(&ei.then_branch, scopes, const_bools, ctx);
            scopes.pop();
            if then_hit {
                return true;
            }
        }
        return cond_const != Some(true)
            && ei
                .else_branch
                .as_ref()
                .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools, ctx));
    }
    let prev_live = ctx.live_binding;
    ctx.live_binding = true;
    let cond_hit = walk_expr_for_accum(&ei.cond, scopes, const_bools, ctx);
    ctx.live_binding = prev_live;
    if cond_hit {
        return true;
    }
    match expr_const_bool_in(&ei.cond, const_bools) {
        Some(true) => walk_block_for_accum(&ei.then_branch, scopes, const_bools, ctx),
        Some(false) => ei
            .else_branch
            .as_ref()
            .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools, ctx)),
        None => {
            walk_block_for_accum(&ei.then_branch, scopes, const_bools, ctx)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools, ctx))
        }
    }
}
