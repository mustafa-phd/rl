//! فحص الوصول غير المتطاير داخل `unsafe`، التقييم الساكن للشروط و`Option`/`Result`،
//! وفحص تزامن الاستدعاءات داخل نفس الحلقة النشطة.

use syn::{Block, Expr, Item, Stmt};

use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::super::{ParsedSource, collect_pat_idents, unwrap_transparent_expr};
use super::const_eval::{
    binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool, expr_const_bool_in,
    expr_is_unconditional_terminator_in, macro_is_unconditional_terminator,
};
use super::const_pat::{bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::expr_taint::unwrap_expr_and_single_tail_block;
use super::flow::expr_is_statically_empty_range;
use super::reachability::{block_contains_reachable_call_inner, expr_contains_reachable_call};
use super::reachability_helpers::{
    LocalFnScope, ReachabilityCtx, call_invokes_closure_arg, collect_block_local_fns,
    expr_call_matches_callee,
};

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

/// يرجع `true` للأساليب المستهلِكة التي تُنفِّذ حلقة تكرارية حقيقية (باستثناء `.next()` أحادية الخطوة).
pub(super) fn is_consuming_iter_loop_method(ident: &proc_macro2::Ident) -> bool {
    ident != "next" && CONSUMING_ITER_METHODS.iter().any(|&m| ident == m)
}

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

/// يتحقق مما إذا كان وسيط مُركِّب `Option`/`Result` عند الفهرس `arg_idx` ميتًا ساكنًا
/// بناءً على المُستقبِل المعروف (`None`, `Some(_)`, `Ok(_)`, `Err(_)`).
pub(super) fn expr_is_statically_dead_option_or_result_combinator(
    receiver: &Expr,
    method: &str,
    arg_idx: usize,
) -> bool {
    match expr_known_option_or_result_variant(receiver) {
        Some("None") => {
            matches!(method, "map" | "and_then" | "inspect" | "is_some_and")
                || (method == "map_or_else" && arg_idx == 1)
        }
        Some("Some") => {
            matches!(
                method,
                "unwrap_or_else" | "or_else" | "is_none_or" | "ok_or_else" | "get_or_insert_with"
            ) || (method == "map_or_else" && arg_idx == 0)
        }
        Some("Ok") => {
            matches!(
                method,
                "map_err" | "or_else" | "inspect_err" | "unwrap_or_else" | "is_err_and"
            ) || (method == "map_or_else" && arg_idx == 0)
        }
        Some("Err") => {
            matches!(method, "map" | "and_then" | "inspect" | "is_ok_and")
                || (method == "map_or_else" && arg_idx == 1)
        }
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

/// يرجع `(init_arg_opt, closure)` عندما يمثّل استدعاء الأسلوب حلقة مكرّر مستهلِكة
/// مثل `.for_each(...)`, `.try_for_each(...)`, `.any(...)`, `.find(...)`, `.fold(...)`.
pub(super) fn iter_loop_closure_arg(
    mc: &syn::ExprMethodCall,
) -> Option<(Option<&Expr>, &syn::ExprClosure)> {
    const ONE_ARG_ITER_LOOPS: &[&str] = &[
        "for_each",
        "try_for_each",
        "any",
        "all",
        "find",
        "find_map",
        "try_find",
        "position",
        "rposition",
        "reduce",
        "try_reduce",
    ];
    const TWO_ARG_ITER_LOOPS: &[&str] = &["fold", "try_fold", "rfold", "try_rfold"];

    if mc.args.len() == 1
        && ONE_ARG_ITER_LOOPS.iter().any(|&m| mc.method == m)
        && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
    {
        return Some((None, closure));
    }
    if mc.args.len() == 2
        && TWO_ARG_ITER_LOOPS.iter().any(|&m| mc.method == m)
        && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[1])
    {
        return Some((Some(&mc.args[0]), closure));
    }
    None
}

/// يستخرج إغلاق `repeat_with(|| ...)` غير المظلَّل من سلسلة مكرّرات غير فارغة ساكنًا
/// (مثل `core::iter::repeat_with(|| ...).take(max_polls)`).
pub fn iter_chain_repeat_with_closure(
    mut expr: &Expr,
    mut is_repeat_with_call: impl FnMut(&syn::ExprCall) -> bool,
) -> Option<&syn::ExprClosure> {
    loop {
        match unwrap_transparent_expr(expr) {
            Expr::MethodCall(mc) => {
                if expr_is_statically_empty_range(expr) {
                    return None;
                }
                expr = &mc.receiver;
            }
            Expr::Call(ec) => {
                if ec.args.len() == 1
                    && is_repeat_with_call(ec)
                    && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.args[0])
                {
                    return Some(closure);
                }
                return None;
            }
            _ => return None,
        }
    }
}

struct LoopSearch<'a, 's> {
    callees: &'a [&'a str],
    local_fns: &'a LocalFnScope<'a>,
    ctx: &'a mut ReachabilityCtx<'s>,
}

impl LoopSearch<'_, '_> {
    fn repeat_with_closure<'e>(&mut self, expr: &'e Expr) -> Option<&'e syn::ExprClosure> {
        let local_fns = self.local_fns;
        let ctx = &mut *self.ctx;
        iter_chain_repeat_with_closure(expr, |ec| {
            expr_call_matches_callee(ec, "repeat_with", ctx.file_source)
                && call_invokes_closure_arg(ec, 0, local_fns, ctx).is_none()
        })
    }

    fn all_reachable(&mut self, block: Option<&Block>, exprs: [Option<&Expr>; 2]) -> bool {
        self.callees.iter().all(|&c| {
            block.is_some_and(|b| {
                block_contains_reachable_call_inner(b, c, false, 1, false, self.local_fns, self.ctx)
            }) || exprs.into_iter().flatten().any(|e| {
                expr_contains_reachable_call(e, c, false, 1, false, self.local_fns, self.ctx)
            })
        })
    }

    fn method_call(&mut self, mc: &syn::ExprMethodCall) -> bool {
        if let Some((init_arg, closure)) = iter_loop_closure_arg(mc) {
            if self.expr(&mc.receiver) || init_arg.is_some_and(|init| self.expr(init)) {
                return true;
            }
            if expr_is_statically_empty_range(&mc.receiver) {
                return false;
            }
            let repeat_body = self
                .repeat_with_closure(&mc.receiver)
                .map(|rc| rc.body.as_ref());
            return self.all_reachable(None, [Some(&closure.body), repeat_body])
                || self.expr(&closure.body);
        }
        if is_consuming_iter_loop_method(&mc.method)
            && !expr_is_statically_empty_range(&mc.receiver)
            && let Some(rc) = self.repeat_with_closure(&mc.receiver)
            && self.all_reachable(None, [Some(&rc.body), None])
        {
            return true;
        }
        self.expr(&mc.receiver) || mc.args.iter().any(|arg| self.expr(arg))
    }

    fn if_expr(&mut self, eif: &syn::ExprIf) -> bool {
        if self.expr(&eif.cond) {
            return true;
        }
        let else_expr = eif.else_branch.as_ref().map(|(_, eb)| eb.as_ref());
        match expr_const_bool_in(&eif.cond, &self.ctx.const_bools) {
            Some(false) => else_expr.is_some_and(|eb| self.expr(eb)),
            Some(true) => self.block(&eif.then_branch),
            None => self.block(&eif.then_branch) || else_expr.is_some_and(|eb| self.expr(eb)),
        }
    }

    fn match_expr(&mut self, em: &syn::ExprMatch) -> bool {
        if self.expr(&em.expr) {
            return true;
        }
        let scrutinee_val = expr_const_val_in(&em.expr, &self.ctx.const_bools);
        for arm in &em.arms {
            if let Some(ref sv) = scrutinee_val
                && pat_matches_const_val(&arm.pat, sv) == Some(false)
            {
                continue;
            }
            let cp = self.ctx.const_bools.enter_scope();
            if let Some(ref sv) = scrutinee_val {
                bind_pat_const_val_in(&mut self.ctx.const_bools, &arm.pat, sv);
            } else {
                let mut names = Vec::new();
                collect_pat_idents(&arm.pat, &mut names);
                for name in names {
                    self.ctx.const_bools.bind(name, None);
                }
            }
            if let Some((_, guard)) = &arm.guard {
                if self.expr(guard) {
                    self.ctx.const_bools.leave_scope(cp);
                    return true;
                }
                if expr_const_bool_in(guard, &self.ctx.const_bools) == Some(false) {
                    self.ctx.const_bools.leave_scope(cp);
                    continue;
                }
            }
            let hit = self.expr(&arm.body);
            self.ctx.const_bools.leave_scope(cp);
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

    fn expr(&mut self, expr: &Expr) -> bool {
        match unwrap_transparent_expr(expr) {
            Expr::Loop(el) => {
                self.all_reachable(Some(&el.body), [None, None]) || self.block(&el.body)
            }
            Expr::While(ew) => {
                expr_const_bool_in(&ew.cond, &self.ctx.const_bools) != Some(false)
                    && (self.all_reachable(Some(&ew.body), [Some(&ew.cond), None])
                        || self.expr(&ew.cond)
                        || self.block(&ew.body))
            }
            Expr::ForLoop(ef) => {
                if expr_is_statically_empty_range(&ef.expr) {
                    return false;
                }
                let repeat_body = self
                    .repeat_with_closure(&ef.expr)
                    .map(|rc| rc.body.as_ref());
                self.all_reachable(Some(&ef.body), [repeat_body, None])
                    || self.expr(&ef.expr)
                    || self.block(&ef.body)
            }
            Expr::MethodCall(mc) => self.method_call(mc),
            Expr::If(eif) => self.if_expr(eif),
            Expr::Block(eb) => self.block(&eb.block),
            Expr::Unsafe(eu) => self.block(&eu.block),
            Expr::Match(em) => self.match_expr(em),
            Expr::Binary(eb) => {
                if self.expr(&eb.left) {
                    return true;
                }
                if binary_rhs_is_dead(&self.ctx.const_bools, eb) {
                    return false;
                }
                self.expr(&eb.right)
            }
            Expr::Closure(_) => false,
            _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
                AstEvent::Expr(child) if self.expr(child) => WalkAction::Break,
                AstEvent::Block(b) if self.block(b) => WalkAction::Break,
                AstEvent::Expr(_) | AstEvent::Block(_) | AstEvent::Stmt(Stmt::Item(_)) => {
                    WalkAction::SkipChildren
                }
                _ => WalkAction::Continue,
            }),
        }
    }

    fn block(&mut self, block: &Block) -> bool {
        let block_fns = collect_block_local_fns(block);
        let frame = LocalFnScope::Frame {
            parent: self.local_fns,
            fns: &block_fns,
        };
        let mut inner = LoopSearch {
            callees: self.callees,
            local_fns: if block_fns.is_empty() {
                self.local_fns
            } else {
                &frame
            },
            ctx: self.ctx,
        };
        let bool_cp = inner.ctx.const_bools.enter_scope();
        let mut matched = false;
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init
                        && (inner.expr(&init.expr)
                            || init.diverge.as_ref().is_some_and(|(_, d)| inner.expr(d)))
                    {
                        matched = true;
                        break;
                    }
                    bind_local_const_bool(
                        &mut inner.ctx.const_bools,
                        &local.pat,
                        local.init.as_ref().map(|i| i.expr.as_ref()),
                    );
                }
                Stmt::Expr(expr, _) => {
                    if inner.expr(expr) {
                        matched = true;
                        break;
                    }
                    if expr_is_unconditional_terminator_in(expr, &mut inner.ctx.const_bools) {
                        break;
                    }
                }
                Stmt::Item(Item::Const(ic)) => {
                    bind_const_item_bool(&mut inner.ctx.const_bools, ic);
                }
                Stmt::Macro(sm) => {
                    if macro_is_unconditional_terminator(&sm.mac) {
                        break;
                    }
                }
                Stmt::Item(_) => {}
            }
        }
        inner.ctx.const_bools.leave_scope(bool_cp);
        matched
    }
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
    LoopSearch {
        callees,
        local_fns: &LocalFnScope::Empty,
        ctx: &mut ctx,
    }
    .block(block)
}
