//! تحليل كتل وتعبيرات `Drop::drop` المستخرج من `verifier_audit/drop_audit.rs`.

use syn::{Block, Expr, FnArg, Member, Stmt};

use super::branches::{
    analyze_for_loop, analyze_if, analyze_match, block_unconditionally_advances_index,
    expr_is_proven_zero,
};
use super::helpers::prescan_block_items;
use super::wrapper_guards::{ATOMIC_PREFIXES, PTR_PREFIXES};
use super::{
    DropBinding, DropEnv, DropOutcome, VolatileTargetGranularity, is_compound_assign_op,
    merge_early_returns,
};
use crate::verifier_audit::{expr_root_ident, unwrap_expr};
use ex_ast_core::ast::ident_matches_with_aliases;
use ex_ast_core::ast::symbol_resolver::file_shadows_value_or_type;
use ex_ast_core::shared::{unwrap_expr_parens_groups, with_stripped_ident};

const MAX_HELPER_RECURSION_DEPTH: usize = 4;
const ZEROIZE_FNS: &[&str] = &[
    "zeroize",
    "zeroize_slice",
    "zeroize_bytes",
    "volatile_zeroize",
];

impl<'a> DropEnv<'a> {
    fn expr_uses_loop_index_for(&self, expr: &Expr, field: &str) -> bool {
        match unwrap_expr(expr) {
            Expr::Path(ep) if ep.qself.is_none() => {
                ep.path
                    .get_ident()
                    .and_then(|id| self.lookup_loop_index_field(id))
                    == Some(field)
            }
            Expr::Cast(ec) => self.expr_uses_loop_index_for(&ec.expr, field),
            _ => false,
        }
    }
    /// يعيد الحقل السري ومستوى دقّة الهدف لتعبير مؤشر/شريحة (`WholeField` مقابل `LoopElement` مقابل `FixedElement`).
    pub(super) fn expr_volatile_target(
        &self,
        expr: &Expr,
    ) -> Option<(&'a str, VolatileTargetGranularity)> {
        match unwrap_expr(expr) {
            Expr::Field(ef) => {
                if !self.expr_is_self(&ef.base) {
                    return None;
                }
                let field = match &ef.member {
                    Member::Named(id) => {
                        with_stripped_ident(id, |key| self.owned_secret_field(key))
                    }
                    Member::Unnamed(idx) => {
                        super::super::guarded::with_tuple_index_key(idx.index as usize, |key| {
                            self.owned_secret_field(key)
                        })
                    }
                };
                field.map(|f| (f, VolatileTargetGranularity::WholeField))
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                match self.bindings.lookup(ep.path.get_ident()?) {
                    Some(DropBinding::Field(f)) => Some((f, VolatileTargetGranularity::WholeField)),
                    Some(DropBinding::FieldPtr(f)) => {
                        Some((f, VolatileTargetGranularity::FixedElement))
                    }
                    Some(DropBinding::LoopElem(f)) => {
                        Some((f, VolatileTargetGranularity::LoopElement))
                    }
                    _ => None,
                }
            }
            Expr::MethodCall(mc) => with_stripped_ident(&mc.method, |m| match m {
                "as_mut_slice" | "as_bytes_mut" | "as_mut" | "as_mut_vec" | "iter_mut"
                | "deref_mut" | "cast" => self.expr_volatile_target(&mc.receiver),
                "as_mut_ptr" => self
                    .expr_volatile_target(&mc.receiver)
                    .map(|(f, _)| (f, VolatileTargetGranularity::FixedElement)),
                "add" | "offset" | "wrapping_add" => {
                    let (field, _) = self.expr_volatile_target(&mc.receiver)?;
                    let gran = if mc
                        .args
                        .first()
                        .is_some_and(|arg| self.expr_uses_loop_index_for(arg, field))
                    {
                        VolatileTargetGranularity::LoopElement
                    } else {
                        VolatileTargetGranularity::FixedElement
                    };
                    Some((field, gran))
                }
                _ => None,
            }),
            Expr::Index(ei) => {
                let (field, base_gran) = self.expr_volatile_target(&ei.expr)?;
                let gran = if base_gran == VolatileTargetGranularity::WholeField
                    && matches!(
                        unwrap_expr(&ei.index),
                        Expr::Range(er)
                            if er.start.is_none()
                                && er.end.is_none()
                                && matches!(er.limits, syn::RangeLimits::HalfOpen(_))
                    ) {
                    VolatileTargetGranularity::WholeField
                } else if self.expr_uses_loop_index_for(&ei.index, field) {
                    VolatileTargetGranularity::LoopElement
                } else {
                    VolatileTargetGranularity::FixedElement
                };
                Some((field, gran))
            }
            Expr::Cast(ec) => self.expr_volatile_target(&ec.expr),
            Expr::RawAddr(ra) => self.expr_volatile_target(&ra.expr),
            Expr::Unsafe(syn::ExprUnsafe { block, .. })
            | Expr::Block(syn::ExprBlock { block, .. })
                if block.stmts.len() == 1 =>
            {
                match block.stmts.first() {
                    Some(Stmt::Expr(e, None)) => self.expr_volatile_target(e),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    /// يعيد اسم الحقل السري الخام الذي يشير إليه التعبير (على مستوى الحقل الكامل فقط).
    pub(super) fn expr_secret_field(&self, expr: &Expr) -> Option<&'a str> {
        self.expr_volatile_target(expr)
            .and_then(|(f, gran)| (gran == VolatileTargetGranularity::WholeField).then_some(f))
    }

    pub(super) fn expr_is_self(&self, expr: &Expr) -> bool {
        expr_root_ident(expr).is_some_and(|id| self.is_self_alias(&id))
    }

    pub(super) fn path_matches(&self, path: &syn::Path, target: &str) -> bool {
        path.segments
            .last()
            .is_some_and(|s| ident_matches_with_aliases(&s.ident, target, self.aliases))
    }
}

pub(super) fn analyze_block<'a>(block: &'a Block, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    prescan_block_items(block, env);
    let mut acc = DropOutcome::default();
    for stmt in &block.stmts {
        let so = match stmt {
            Stmt::Local(local) => {
                let mut init_out = DropOutcome::default();
                if let Some(init) = &local.init {
                    init_out = analyze_expr(&init.expr, env);
                    if let Some(field) = env.expr_zeroizing_wrapper_field(&init.expr) {
                        env.bindings
                            .bind_pat(&local.pat, DropBinding::ZeroizingWrapper(field));
                    } else if env.expr_is_self(&init.expr) {
                        env.bindings.bind_pat(&local.pat, DropBinding::SelfAlias);
                        env.bind_destructured_pat(&local.pat);
                    } else if let Some((field, gran)) = env.expr_volatile_target(&init.expr) {
                        match gran {
                            VolatileTargetGranularity::WholeField => {
                                env.bind_pat_to_field(&local.pat, field)
                            }
                            VolatileTargetGranularity::LoopElement => {
                                env.bind_pat_to_loop_elem(&local.pat, field)
                            }
                            VolatileTargetGranularity::FixedElement => {
                                env.bind_pat_to_field_ptr(&local.pat, field)
                            }
                        }
                    } else if let Some(field) = env.expr_is_field_len(&init.expr) {
                        env.bind_pat_to_len(&local.pat, field);
                    } else if expr_is_proven_zero(&init.expr, env) {
                        env.bindings.bind_pat(&local.pat, DropBinding::ZeroInit);
                    } else {
                        env.bindings.bind_pat(&local.pat, DropBinding::Other);
                    }
                    if let Some((_, div)) = &init.diverge {
                        analyze_expr(div, env);
                    }
                } else {
                    env.bindings.bind_pat(&local.pat, DropBinding::Other);
                }
                env.shadows.push_pat(&local.pat);
                init_out
            }
            Stmt::Expr(expr, _) => analyze_expr(expr, env),
            Stmt::Item(_) | Stmt::Macro(_) => DropOutcome::default(),
        };
        acc = acc.seq(so);
        if acc.exits_early {
            break;
        }
    }
    acc
}

pub(super) fn analyze_expr<'a>(expr: &'a Expr, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    if let Expr::Reference(er) = unwrap_expr_parens_groups(expr) {
        if er.mutability.is_some()
            && let Some(id) = expr_root_ident(&er.expr)
        {
            env.invalidate_zero_init(&id);
        }
        return analyze_expr(&er.expr, env);
    }
    match unwrap_expr(expr) {
        Expr::Return(er) => {
            let mut out = er
                .expr
                .as_deref()
                .map_or_else(DropOutcome::default, |e| analyze_expr(e, env));
            out.record_return_exit();
            out
        }
        Expr::Break(eb) => {
            eb.expr.iter().for_each(|e| env.scan_expr_for_leaks(e));
            DropOutcome {
                exits_early: true,
                may_exit_loop: true,
                ..DropOutcome::default()
            }
        }
        Expr::Continue(_) => DropOutcome {
            exits_early: true,
            may_exit_loop: true,
            ..DropOutcome::default()
        },
        Expr::RawAddr(ra) => {
            if matches!(ra.mutability, syn::PointerMutability::Mut(_))
                && let Some(id) = expr_root_ident(&ra.expr)
            {
                env.invalidate_zero_init(&id);
            }
            analyze_expr(&ra.expr, env)
        }
        Expr::Assign(ea) => {
            let out = analyze_expr(&ea.right, env).seq(analyze_expr(&ea.left, env));
            if let Some(id) = expr_root_ident(&ea.left) {
                env.invalidate_zero_init(&id);
            }
            out
        }
        Expr::Binary(eb) => {
            let left_out = analyze_expr(&eb.left, env);
            if is_compound_assign_op(&eb.op)
                && let Some(id) = expr_root_ident(&eb.left)
            {
                env.invalidate_zero_init(&id);
            }
            if matches!(eb.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) {
                let right_out = analyze_expr(&eb.right, env);
                let mut out = left_out;
                out.may_exit_loop |= right_out.may_exit_loop || right_out.exits_early;
                out.early_return = merge_early_returns(
                    out.early_return,
                    right_out
                        .early_return
                        .map(|er| er.after_prefix(&out.fields, out.has_fence)),
                );
                out
            } else {
                left_out.seq(analyze_expr(&eb.right, env))
            }
        }
        Expr::Let(el) => analyze_expr(&el.expr, env),
        Expr::Block(eb) => env.in_scope(|sub| analyze_block(&eb.block, sub)),
        Expr::Unsafe(eu) => env.in_scope(|sub| analyze_block(&eu.block, sub)),
        Expr::MethodCall(mc) => analyze_method_call(mc, env),
        Expr::Call(ec) => analyze_call(ec, env),
        Expr::ForLoop(ef) => analyze_for_loop(ef, env),
        Expr::Loop(el) => DropOutcome {
            early_return: env
                .in_scope(|sub| analyze_block(&el.body, sub))
                .early_return,
            ..DropOutcome::default()
        },
        Expr::While(ew) => {
            if let Some((idx_name, field)) = env.while_cond_full_field(&ew.cond) {
                let advances_idx = block_unconditionally_advances_index(&ew.body, &idx_name);
                env.invalidate_zero_init(&idx_name);
                let body_out = env.in_scope(|sub| {
                    sub.bindings.bind(idx_name, DropBinding::LoopIndex(field));
                    analyze_block(&ew.body, sub)
                });
                let st = (!body_out.may_exit_loop && !body_out.exits_early && advances_idx)
                    .then(|| body_out.state(field));
                let mut out = DropOutcome {
                    early_return: body_out.early_return,
                    ..DropOutcome::default()
                };
                if let Some(st) = st {
                    out.set_state(field, st);
                }
                out
            } else {
                let cond_out = analyze_expr(&ew.cond, env);
                let body_out = env.in_scope(|sub| analyze_block(&ew.body, sub));
                DropOutcome {
                    early_return: merge_early_returns(
                        cond_out.early_return,
                        body_out
                            .early_return
                            .map(|er| er.after_prefix(&cond_out.fields, cond_out.has_fence)),
                    ),
                    ..DropOutcome::default()
                }
            }
        }
        Expr::If(eif) => analyze_if(eif, env),
        Expr::Match(em) => analyze_match(em, env),
        _ => {
            env.scan_expr_for_leaks(expr);
            DropOutcome::default()
        }
    }
}

#[derive(Clone, Copy)]
enum ActiveHelperKey<'a> {
    SelfMethod(&'a str),
    FreeFn(&'a str),
    FieldMethod(&'a str),
}

type ActiveSlot = (u8, [u8; 64], u8, Option<Box<str>>);

thread_local! {
    static ACTIVE_HELPERS: std::cell::RefCell<Vec<ActiveSlot>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn run_self_block<'a>(
    env: &mut DropEnv<'a>,
    block: &'a Block,
    binding: DropBinding<'a>,
) -> DropOutcome<'a> {
    env.in_scope(|sub| {
        sub.bindings.bind("self".to_owned(), binding);
        analyze_block(block, sub)
    })
}

fn with_active_helper<'a>(
    env: &mut DropEnv<'a>,
    key: ActiveHelperKey<'_>,
    f: impl FnOnce(&mut DropEnv<'a>) -> DropOutcome<'a>,
) -> DropOutcome<'a> {
    let (tag, name) = match key {
        ActiveHelperKey::SelfMethod(s) => (0u8, s),
        ActiveHelperKey::FreeFn(s) => (1, s),
        ActiveHelperKey::FieldMethod(s) => (2, s),
    };
    let entered = ACTIVE_HELPERS.with(|cell| {
        let mut stack = cell.borrow_mut();
        if stack.len() + env.active_helpers.len() >= MAX_HELPER_RECURSION_DEPTH
            || stack.iter().any(|(t, buf, len, ov)| {
                *t == tag
                    && ov
                        .as_deref()
                        .map_or(buf.get(..*len as usize) == Some(name.as_bytes()), |s| {
                            s == name
                        })
            })
        {
            return false;
        }
        let mut buf = [0u8; 64];
        let (len, ov) = if let Some(dst) = buf.get_mut(..name.len()) {
            dst.copy_from_slice(name.as_bytes());
            (name.len() as u8, None)
        } else {
            (0, Some(Box::from(name)))
        };
        stack.push((tag, buf, len, ov));
        true
    });
    if !entered {
        return DropOutcome::default();
    }
    let out = f(env);
    ACTIVE_HELPERS.with(|c| c.borrow_mut().pop());
    out
}

fn analyze_self_zeroize_method<'a>(method_name: &str, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    with_active_helper(env, ActiveHelperKey::SelfMethod(method_name), |env| {
        let block = env
            .helpers
            .inherent_zeroize_methods
            .iter()
            .find_map(|((ty, m), &b)| (ty == env.struct_name && m == method_name).then_some(b))
            .or_else(|| {
                (method_name == "zeroize")
                    .then(|| {
                        env.helpers
                            .trait_zeroize_impls
                            .get(env.struct_name)
                            .copied()
                    })
                    .flatten()
            });
        if let Some(block) = block {
            run_self_block(env, block, DropBinding::SelfAlias)
        } else if method_name == "zeroize"
            && env.helpers.derive_zeroize_types.contains(env.struct_name)
            && !file_shadows_value_or_type(env.file, "Zeroize")
        {
            let mut out = DropOutcome::default();
            env.info
                .unwrapped_owned_fields()
                .for_each(|f| out.mark_scrubbed(f));
            out
        } else {
            DropOutcome::default()
        }
    })
    .into_callee_outcome()
}

fn analyze_free_zeroize_call<'a>(
    fn_name: &str,
    arg0: &'a Expr,
    first_seg_shadowed: bool,
    env: &mut DropEnv<'a>,
) -> DropOutcome<'a> {
    if let Some((sig, block)) = env
        .lookup_local_free_zeroize_fn(fn_name)
        .or_else(|| env.helpers.local_free_zeroize_fns.get(fn_name).copied())
    {
        let Some(param_binding) = env
            .expr_volatile_target(arg0)
            .map(|(f, g)| match g {
                VolatileTargetGranularity::WholeField => DropBinding::Field(f),
                VolatileTargetGranularity::LoopElement => DropBinding::LoopElem(f),
                VolatileTargetGranularity::FixedElement => DropBinding::FieldPtr(f),
            })
            .or_else(|| env.expr_is_self(arg0).then_some(DropBinding::SelfAlias))
        else {
            return DropOutcome::default();
        };
        return with_active_helper(env, ActiveHelperKey::FreeFn(fn_name), |env| {
            env.in_scope(|sub| {
                if let Some(FnArg::Typed(pt)) = sig.inputs.first() {
                    sub.bindings.bind_pat(&pt.pat, param_binding);
                }
                analyze_block(block, sub)
            })
        })
        .into_callee_outcome();
    }
    if first_seg_shadowed {
        return DropOutcome::default();
    }
    let mut out = DropOutcome::default();
    if let Some(field) = env.expr_secret_field(arg0) {
        out.mark_scrubbed(field);
    } else if env.expr_is_self(arg0) && fn_name == "zeroize" {
        return analyze_self_zeroize_method("zeroize", env);
    }
    out
}

fn analyze_field_zeroize_method<'a>(
    method_name: &str,
    field: &'a str,
    env: &mut DropEnv<'a>,
) -> DropOutcome<'a> {
    let zeroize_shadowed = method_name == "zeroize"
        && (file_shadows_value_or_type(env.file, "Zeroize") || env.shadows.contains("Zeroize"));
    let has_local_trait = env
        .helpers
        .local_zeroize_trait_methods
        .contains(method_name)
        || env.has_local_zeroize_trait_method(method_name);
    let mut blocks: Vec<&'a Block> = Vec::new();
    env.collect_local_field_zeroize_impls(method_name, &mut blocks);
    if let Some(block) = env.helpers.local_field_zeroize_impls.get(method_name) {
        blocks.extend(block.iter().copied());
    }
    if !zeroize_shadowed && !has_local_trait && blocks.is_empty() {
        let mut out = DropOutcome::default();
        out.mark_scrubbed(field);
        return out;
    }
    if blocks.is_empty() {
        return DropOutcome::default();
    }
    with_active_helper(env, ActiveHelperKey::FieldMethod(method_name), |env| {
        let mut out = DropOutcome::default();
        if let Some(res) = blocks
            .into_iter()
            .map(|b| run_self_block(env, b, DropBinding::Field(field)))
            .reduce(DropOutcome::intersect)
        {
            out.set_state(field, res.into_callee_outcome().state(field));
        }
        out
    })
}

fn analyze_method_call<'a>(mc: &'a syn::ExprMethodCall, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    let mut out = mc
        .args
        .iter()
        .fold(analyze_expr(&mc.receiver, env), |a, arg| {
            a.seq(analyze_expr(arg, env))
        });
    let extra = with_stripped_ident(&mc.method, |m| {
        if matches!(
            m,
            "zeroize" | "zeroize_slice" | "volatile_zeroize" | "zeroize_bytes"
        ) || (env.expr_is_self(&mc.receiver)
            && (m.starts_with("zeroize_") || m.starts_with("volatile_zeroize_")))
        {
            if let Some(field) = env.expr_secret_field(&mc.receiver) {
                return Some(analyze_field_zeroize_method(m, field, env));
            } else if env.expr_is_self(&mc.receiver) {
                return Some(analyze_self_zeroize_method(m, env));
            }
        } else if m == "write_volatile"
            && mc.args.len() == 1
            && mc.args.first().is_some_and(|a| expr_is_proven_zero(a, env))
            && let Some((field, gran)) = env.expr_volatile_target(&mc.receiver)
            && gran != VolatileTargetGranularity::FixedElement
        {
            out.mark_pending_volatile(field);
        }
        None
    });
    if let Some(next) = extra {
        out.seq(next)
    } else {
        out
    }
}

fn analyze_call<'a>(ec: &'a syn::ExprCall, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    if let Expr::Path(ep) = unwrap_expr(&ec.func)
        && env.is_drop_suppressing_call(ep)
    {
        ec.args.iter().for_each(|a| env.record_leaked_wrappers(a));
        return DropOutcome::default();
    }
    let mut out = ec.args.iter().fold(DropOutcome::default(), |acc, arg| {
        acc.seq(analyze_expr(arg, env))
    });
    let Expr::Path(ep) = unwrap_expr(&ec.func) else {
        return out;
    };
    if env.path_matches_canonical(ep, ATOMIC_PREFIXES, "compiler_fence") {
        out.promote_pending();
        out.has_fence = true;
        return out;
    }
    if let Some(last) = ep.path.segments.last() {
        let handled = with_stripped_ident(&last.ident, |called_name| {
            let has_local_free_fn = env.lookup_local_free_zeroize_fn(called_name).is_some()
                || env.helpers.local_free_zeroize_fns.contains_key(called_name);
            let is_zeroize_call =
                has_local_free_fn || ZEROIZE_FNS.iter().any(|&n| env.path_matches(&ep.path, n));
            if is_zeroize_call {
                return Some(ec.args.first().map(|first| {
                    let target_name = if !has_local_free_fn && env.path_matches(&ep.path, "zeroize")
                    {
                        "zeroize"
                    } else {
                        called_name
                    };
                    let first_seg_shadowed = ep.path.segments.first().is_some_and(|s| {
                        with_stripped_ident(&s.ident, |name| env.shadows.contains(name))
                    });
                    analyze_free_zeroize_call(target_name, first, first_seg_shadowed, env)
                }));
            }
            None
        });
        if let Some(extra) = handled {
            return if let Some(next) = extra {
                out.seq(next)
            } else {
                out
            };
        }
    }
    if env.path_matches_canonical(ep, PTR_PREFIXES, "write_volatile")
        && ec.args.len() == 2
        && let (Some(a0), Some(a1)) = (ec.args.first(), ec.args.iter().nth(1))
        && expr_is_proven_zero(a1, env)
        && let Some((field, gran)) = env.expr_volatile_target(a0)
        && gran != VolatileTargetGranularity::FixedElement
    {
        out.mark_pending_volatile(field);
    }
    if let Some(field) = env.zeroizing_take_move_only_field(ec) {
        out.mark_scrubbed(field);
    }
    out
}
