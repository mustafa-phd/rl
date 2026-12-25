//! فحص الوصول غير المتطاير داخل `unsafe`، التقييم الساكن للشروط و`Option`/`Result`،
//! وفحص تزامن الاستدعاءات داخل نفس الحلقة النشطة.

use syn::{Block, Expr, Stmt};

use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::{ParsedSource, unwrap_transparent_expr};
use super::const_eval::{
    bind_local_const_bool, expr_const_bool_in, expr_is_unconditional_terminator_in,
};
use super::expr_taint::unwrap_expr_and_single_tail_block;
use super::flow::expr_is_statically_empty_range;
use super::reachability::{block_contains_reachable_call_inner, expr_contains_reachable_call};
use super::reachability_helpers::{LocalFnScope, ReachabilityCtx, collect_block_local_fns};

/// قائمة السماح المغلقة فشلًا (fail-closed) للبدائيات الفورية (eager) المعروفة باستدعاء الإغلاق الممرَّر إليها مباشرةً.
/// أي غلاف لا يستدعي الإغلاق (`ManuallyDrop::new`, `Box::new`, `Arc::new`, `Cell::new`,
/// `RefCell::new`, `drop`, `forget`, `Some`, `Ok`, `Err`, `black_box` أو أي دالة خارجية مجهولة)
/// يُرفض تلقائيًا ما لم تكن دالة مساعدة محلية أو في نفس الملف يثبت استدعاؤها لمعامل الإغلاق.
pub(super) const EAGER_CLOSURE_PRIMITIVES: &[&str] = &[
    // الخيوط، الـ panic، سمات Fn، المتغيّرات المحلية للخيط، والتهيئة الكسولة
    "spawn",
    "scope",
    "catch_unwind",
    "call_once",
    "call_mut",
    "call",
    "with",
    "try_with",
    "with_borrow",
    "with_borrow_mut",
    "call_once_force",
    "get_or_init",
    "get_or_try_init",
    "get_or_insert_with",
    // مُركِّبات Option وResult والمدخلات والشرائح والمستهلكات الفورية للمكرّرات
    "map_or_else",
    "map_err",
    "and_then",
    "or_else",
    "unwrap_or_else",
    "ok_or_else",
    "is_some_and",
    "is_none_or",
    "is_ok_and",
    "is_err_and",
    "inspect_err",
    "for_each",
    "try_for_each",
    "fold",
    "try_fold",
    "rfold",
    "try_rfold",
    "reduce",
    "try_reduce",
    "any",
    "all",
    "find",
    "find_map",
    "try_find",
    "position",
    "rposition",
    "or_insert_with",
    "or_insert_with_key",
    "and_modify",
    "retain",
    "retain_mut",
    "sort_by",
    "sort_by_key",
    "sort_unstable_by",
    "sort_unstable_by_key",
    "resize_with",
    "fill_with",
];

/// مُنشِئات المكرّرات الكسولة التي لا تُنفِّذ إغلاقها إلا عند استهلاك المكرّر.
pub(super) const LAZY_ITER_CONSTRUCTORS: &[&str] = &["from_fn", "repeat_with", "successors"];

/// مُحوِّلات المكرّرات الكسولة التي لا تُنفِّذ إغلاقها إلا عند استهلاك المكرّر (أو على `Some(_)`/`Ok(_)` لـ `map`/`inspect`).
pub(super) const LAZY_ITER_ADAPTERS: &[&str] = &[
    "map",
    "filter",
    "filter_map",
    "flat_map",
    "inspect",
    "take_while",
    "skip_while",
    "map_while",
    "scan",
];

/// الأساليب المستهلِكة (terminal) التي تُشغِّل سلسلة المكرّرات الكسولة.
pub(super) const CONSUMING_ITER_METHODS: &[&str] = &[
    "next",
    "for_each",
    "try_for_each",
    "collect",
    "count",
    "fold",
    "try_fold",
    "rfold",
    "try_rfold",
    "reduce",
    "try_reduce",
    "any",
    "all",
    "find",
    "find_map",
    "try_find",
    "position",
    "rposition",
    "sum",
    "product",
    "last",
    "nth",
];

/// أساليب مكرّرات لا تستدعي إغلاقها أبدًا عندما يكون المُستقبِل نطاقًا أو مصفوفةً فارغةً ساكنًا.
pub(super) const EMPTY_PRUNABLE_ITER_METHODS: &[&str] = &[
    "for_each",
    "try_for_each",
    "map",
    "filter",
    "filter_map",
    "flat_map",
    "fold",
    "try_fold",
    "rfold",
    "try_rfold",
    "reduce",
    "try_reduce",
    "any",
    "all",
    "find",
    "find_map",
    "try_find",
    "position",
    "rposition",
    "inspect",
    "take_while",
    "skip_while",
    "map_while",
    "scan",
];

fn expr_known_option_or_result_variant(expr: &Expr) -> Option<&'static str> {
    match unwrap_transparent_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "None")
            .then_some("None"),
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

/// يتحقق مما إذا كان مُركِّب `Option`/`Result` ميتًا ساكنًا بناءً على المُستقبِل المعروف (`None`, `Some(_)`, `Ok(_)`, `Err(_)`).
pub(super) fn expr_is_statically_dead_option_or_result_combinator(
    receiver: &Expr,
    method: &str,
) -> bool {
    match expr_known_option_or_result_variant(receiver) {
        Some("None") => matches!(method, "map" | "and_then" | "inspect" | "is_some_and"),
        Some("Some") => matches!(method, "unwrap_or_else" | "or_else" | "is_none_or"),
        Some("Ok") => matches!(
            method,
            "map_err" | "or_else" | "inspect_err" | "unwrap_or_else" | "is_err_and"
        ),
        Some("Err") => matches!(method, "map" | "and_then" | "inspect" | "is_ok_and"),
        _ => false,
    }
}

/// يتحقق مما إذا كان المُستقبِل قيمة `Some(_)` أو `Ok(_)` فورية لأساليب `map`/`inspect`
/// (التي تكون فورية على `Option`/`Result` وكسولة على `Iterator`).
pub(super) fn expr_is_statically_live_option_or_result(receiver: &Expr, method: &str) -> bool {
    matches!(
        (expr_known_option_or_result_variant(receiver), method),
        (Some("Some") | Some("Ok"), "map" | "inspect")
    )
}

fn expr_contains_all_calls_in_same_loop(
    expr: &Expr,
    callees: &[&str],
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Loop(el) => {
            if callees.iter().all(|&c| {
                block_contains_reachable_call_inner(&el.body, c, false, 1, false, local_fns, ctx)
            }) {
                return true;
            }
            block_contains_all_calls_in_same_loop(&el.body, callees, local_fns, ctx)
        }
        Expr::While(ew) => {
            if expr_const_bool_in(&ew.cond, &ctx.const_bools) == Some(false) {
                return false;
            }
            if callees.iter().all(|&c| {
                expr_contains_reachable_call(&ew.cond, c, false, 1, false, local_fns, ctx)
                    || block_contains_reachable_call_inner(
                        &ew.body, c, false, 1, false, local_fns, ctx,
                    )
            }) {
                return true;
            }
            expr_contains_all_calls_in_same_loop(&ew.cond, callees, local_fns, ctx)
                || block_contains_all_calls_in_same_loop(&ew.body, callees, local_fns, ctx)
        }
        Expr::ForLoop(ef) => {
            if expr_is_statically_empty_range(&ef.expr) {
                return false;
            }
            if callees.iter().all(|&c| {
                block_contains_reachable_call_inner(&ef.body, c, false, 1, false, local_fns, ctx)
            }) {
                return true;
            }
            expr_contains_all_calls_in_same_loop(&ef.expr, callees, local_fns, ctx)
                || block_contains_all_calls_in_same_loop(&ef.body, callees, local_fns, ctx)
        }
        Expr::MethodCall(mc) => {
            if (mc.method == "for_each" || mc.method == "try_for_each")
                && mc.args.len() == 1
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
            {
                if expr_contains_all_calls_in_same_loop(&mc.receiver, callees, local_fns, ctx) {
                    return true;
                }
                if expr_is_statically_empty_range(&mc.receiver) {
                    return false;
                }
                if callees.iter().all(|&c| {
                    expr_contains_reachable_call(&closure.body, c, false, 1, false, local_fns, ctx)
                }) {
                    return true;
                }
                return expr_contains_all_calls_in_same_loop(
                    &closure.body,
                    callees,
                    local_fns,
                    ctx,
                );
            }
            expr_contains_all_calls_in_same_loop(&mc.receiver, callees, local_fns, ctx)
                || mc
                    .args
                    .iter()
                    .any(|arg| expr_contains_all_calls_in_same_loop(arg, callees, local_fns, ctx))
        }
        Expr::If(eif) => {
            if expr_contains_all_calls_in_same_loop(&eif.cond, callees, local_fns, ctx) {
                return true;
            }
            match expr_const_bool_in(&eif.cond, &ctx.const_bools) {
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_contains_all_calls_in_same_loop(eb, callees, local_fns, ctx)
                }),
                Some(true) => {
                    block_contains_all_calls_in_same_loop(&eif.then_branch, callees, local_fns, ctx)
                }
                None => {
                    block_contains_all_calls_in_same_loop(&eif.then_branch, callees, local_fns, ctx)
                        || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                            expr_contains_all_calls_in_same_loop(eb, callees, local_fns, ctx)
                        })
                }
            }
        }
        Expr::Block(eb) => {
            block_contains_all_calls_in_same_loop(&eb.block, callees, local_fns, ctx)
        }
        Expr::Unsafe(eu) => {
            block_contains_all_calls_in_same_loop(&eu.block, callees, local_fns, ctx)
        }
        Expr::Match(em) => {
            expr_contains_all_calls_in_same_loop(&em.expr, callees, local_fns, ctx)
                || em.arms.iter().any(|arm| {
                    if let Some((_, guard)) = &arm.guard {
                        if expr_contains_all_calls_in_same_loop(guard, callees, local_fns, ctx) {
                            return true;
                        }
                        if expr_const_bool_in(guard, &ctx.const_bools) == Some(false) {
                            return false;
                        }
                    }
                    expr_contains_all_calls_in_same_loop(&arm.body, callees, local_fns, ctx)
                })
        }
        Expr::Closure(_) => false,
        _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if expr_contains_all_calls_in_same_loop(child, callees, local_fns, ctx) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Block(b) => {
                if block_contains_all_calls_in_same_loop(b, callees, local_fns, ctx) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
            _ => WalkAction::Continue,
        }),
    }
}

fn block_contains_all_calls_in_same_loop(
    block: &Block,
    callees: &[&str],
    parent_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    let block_fns = collect_block_local_fns(block);
    let local_fns = if block_fns.is_empty() {
        parent_fns
    } else {
        &LocalFnScope::Frame {
            parent: parent_fns,
            fns: &block_fns,
        }
    };
    let bool_cp = ctx.const_bools.enter_scope();
    let mut matched = false;
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if expr_contains_all_calls_in_same_loop(&init.expr, callees, local_fns, ctx) {
                        matched = true;
                        break;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && expr_contains_all_calls_in_same_loop(diverge, callees, local_fns, ctx)
                    {
                        matched = true;
                        break;
                    }
                }
                bind_local_const_bool(
                    &mut ctx.const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) => {
                if expr_contains_all_calls_in_same_loop(expr, callees, local_fns, ctx) {
                    matched = true;
                    break;
                }
                if expr_is_unconditional_terminator_in(expr, &mut ctx.const_bools) {
                    break;
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    ctx.const_bools.leave_scope(bool_cp);
    matched
}

/// يتحقق من وجود حلقة نشطة وقابلة للوصول تحتوي معًا على جميع الاستدعاءات المطلوبة في `callees`.
pub(in crate::ast) fn block_contains_all_reachable_calls_in_same_loop(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callees: &[&str],
) -> bool {
    if callees.is_empty() {
        return true;
    }
    let mut ctx = ReachabilityCtx::new(file_source, block);
    block_contains_all_calls_in_same_loop(block, callees, &LocalFnScope::Empty, &mut ctx)
}
