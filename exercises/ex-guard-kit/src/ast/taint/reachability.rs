//! فحص الوصول غير المتطاير للمؤشرات داخل `unsafe` وفحص الاستدعاءات القابلة للوصول
//! (ورفض الفروع الميتة ساكنًا مثل `if false` و`if 0 == 1` و`while false` و`for _ in 0..0`
//! و`for _ in []` و`core::iter::empty()` والإغلاقات غير المستدعاة).

use syn::{BinOp, Block, Expr, Stmt};

use super::super::walker::{
    AstEvent, WalkAction, WalkContext, walk_block_prunable_with_ctx, walk_expr_children_prunable,
};
use super::super::{ParsedSource, unwrap_transparent_expr};
use super::expr_taint::{expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::flow::expr_is_statically_empty_range;
use super::reachability_helpers::{
    LocalFnScope, ReachabilityCtx, call_invokes_closure_arg, collect_block_local_fns,
};

const NON_VOLATILE_PTR_FREE_CALLS: &[&str] = &[
    "read",
    "write",
    "read_unaligned",
    "write_unaligned",
    "copy",
    "copy_nonoverlapping",
    "replace",
    "swap",
];

const NON_VOLATILE_PTR_METHOD_CALLS: &[&str] = &[
    "read",
    "write",
    "read_unaligned",
    "write_unaligned",
    "copy_to",
    "copy_to_nonoverlapping",
    "copy_from",
    "copy_from_nonoverlapping",
    "replace",
    "swap",
    "as_ref",
    "as_mut",
    "as_ref_unchecked",
    "as_mut_unchecked",
];

/// قائمة السماح المغلقة فشلًا (fail-closed) للبدائيات القياسية المعروفة باستدعاء الإغلاق الممرَّر إليها.
/// أي غلاف لا يستدعي الإغلاق (`ManuallyDrop::new`, `Box::new`, `Arc::new`, `Cell::new`,
/// `RefCell::new`, `drop`, `forget`, `Some`, `Ok`, `Err`, `black_box` أو أي دالة خارجية مجهولة)
/// يُرفض تلقائيًا ما لم تكن دالة مساعدة محلية أو في نفس الملف يثبت استدعاؤها لمعامل الإغلاق.
pub(super) const INVOKING_CLOSURE_PRIMITIVES: &[&str] = &[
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
    // مُركِّبات المكرّرات وOption وResult والمدخلات والشرائح
    "from_fn",
    "repeat_with",
    "successors",
    "map",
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
    "inspect",
    "inspect_err",
    "for_each",
    "try_for_each",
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
    "take_while",
    "skip_while",
    "map_while",
    "scan",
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

pub(super) fn block_has_non_volatile_ptr_access_in_unsafe(block: &Block, in_unsafe: bool) -> bool {
    let initial_ctx = WalkContext {
        unsafe_depth: usize::from(in_unsafe),
        ..WalkContext::default()
    };
    walk_block_prunable_with_ctx(block, initial_ctx, true, |ev, ctx| match ev {
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::ExprUnary(eu) if ctx.unsafe_depth > 0 && matches!(eu.op, syn::UnOp::Deref(_)) => {
            WalkAction::Break
        }
        AstEvent::ExprCall(ec)
            if ctx.unsafe_depth > 0 && expr_call_last_ident_in(ec, NON_VOLATILE_PTR_FREE_CALLS) =>
        {
            WalkAction::Break
        }
        AstEvent::ExprMethodCall(mc)
            if ctx.unsafe_depth > 0
                && NON_VOLATILE_PTR_METHOD_CALLS
                    .iter()
                    .any(|&name| mc.method == name) =>
        {
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    })
}

fn expr_const_int(expr: &Expr) -> Option<i128> {
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<i128>().ok(),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            expr_const_int(&eu.expr).and_then(i128::checked_neg)
        }
        _ => None,
    }
}

pub(super) fn expr_const_bool(expr: &Expr) -> Option<bool> {
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            expr_const_bool(&eu.expr).map(|b| !b)
        }
        Expr::Binary(eb) => match eb.op {
            BinOp::And(_) => match (expr_const_bool(&eb.left), expr_const_bool(&eb.right)) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            BinOp::Or(_) => match (expr_const_bool(&eb.left), expr_const_bool(&eb.right)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
            BinOp::Eq(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l == r)
                } else if let (Some(l), Some(r)) =
                    (expr_const_bool(&eb.left), expr_const_bool(&eb.right))
                {
                    Some(l == r)
                } else {
                    None
                }
            }
            BinOp::Ne(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l != r)
                } else if let (Some(l), Some(r)) =
                    (expr_const_bool(&eb.left), expr_const_bool(&eb.right))
                {
                    Some(l != r)
                } else {
                    None
                }
            }
            BinOp::Lt(_) => Some(expr_const_int(&eb.left)? < expr_const_int(&eb.right)?),
            BinOp::Le(_) => Some(expr_const_int(&eb.left)? <= expr_const_int(&eb.right)?),
            BinOp::Gt(_) => Some(expr_const_int(&eb.left)? > expr_const_int(&eb.right)?),
            BinOp::Ge(_) => Some(expr_const_int(&eb.left)? >= expr_const_int(&eb.right)?),
            _ => None,
        },
        _ => None,
    }
}

fn block_is_unconditional_terminator(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(expr, _) => expr_is_unconditional_terminator(expr),
        _ => false,
    })
}

pub(super) fn expr_is_unconditional_terminator(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Block(eb) => block_is_unconditional_terminator(&eb.block),
        Expr::Unsafe(eu) => block_is_unconditional_terminator(&eu.block),
        Expr::If(eif) => match expr_const_bool(&eif.cond) {
            Some(true) => block_is_unconditional_terminator(&eif.then_branch),
            Some(false) => eif
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| expr_is_unconditional_terminator(eb)),
            None => {
                block_is_unconditional_terminator(&eif.then_branch)
                    && eif
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, eb)| expr_is_unconditional_terminator(eb))
            }
        },
        _ => false,
    }
}

fn expr_contains_reachable_call(
    expr: &Expr,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
    local_fns: &LocalFnScope<'_>,
    ctx: &mut ReachabilityCtx<'_>,
) -> bool {
    match expr {
        Expr::Call(ec) => {
            let loop_ok = !require_active_loop || loop_depth > 0;
            if loop_ok && expr_call_last_ident_in(ec, &[callee]) {
                return true;
            }
            if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
                return ec.args.iter().any(|arg| {
                    expr_contains_reachable_call(
                        arg,
                        callee,
                        require_active_loop,
                        loop_depth,
                        local_fns,
                        ctx,
                    )
                }) || expr_contains_reachable_call(
                    &closure.body,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                );
            }
            let allow_primitive_closures =
                !require_active_loop && expr_call_last_ident_in(ec, INVOKING_CLOSURE_PRIMITIVES);
            if expr_contains_reachable_call(
                &ec.func,
                callee,
                require_active_loop,
                loop_depth,
                local_fns,
                ctx,
            ) {
                return true;
            }
            for (arg_idx, arg) in ec.args.iter().enumerate() {
                if !require_active_loop
                    && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
                    && (allow_primitive_closures
                        || call_invokes_closure_arg(ec, arg_idx, local_fns, ctx))
                    && expr_contains_reachable_call(
                        &closure.body,
                        callee,
                        require_active_loop,
                        loop_depth,
                        local_fns,
                        ctx,
                    )
                {
                    return true;
                }
                if expr_contains_reachable_call(
                    arg,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                ) {
                    return true;
                }
            }
            false
        }
        Expr::MethodCall(mc) => {
            let loop_ok = !require_active_loop || loop_depth > 0;
            if loop_ok && mc.method == callee {
                return true;
            }
            if (mc.method == "for_each" || mc.method == "try_for_each")
                && mc.args.len() == 1
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
            {
                if expr_contains_reachable_call(
                    &mc.receiver,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                ) {
                    return true;
                }
                if expr_is_statically_empty_range(&mc.receiver) {
                    return false;
                }
                return expr_contains_reachable_call(
                    &closure.body,
                    callee,
                    require_active_loop,
                    loop_depth + 1,
                    local_fns,
                    ctx,
                );
            }
            if expr_contains_reachable_call(
                &mc.receiver,
                callee,
                require_active_loop,
                loop_depth,
                local_fns,
                ctx,
            ) {
                return true;
            }
            let is_allowlisted = INVOKING_CLOSURE_PRIMITIVES.iter().any(|&m| mc.method == m);
            let empty_iter = EMPTY_PRUNABLE_ITER_METHODS.iter().any(|&m| mc.method == m)
                && expr_is_statically_empty_range(&mc.receiver);
            let allow_method_closures = is_allowlisted
                && !empty_iter
                && (!require_active_loop
                    || matches!(
                        mc.method.to_string().as_str(),
                        "and_then" | "or_else" | "unwrap_or_else" | "ok_or_else"
                    ));
            mc.args.iter().any(|arg| {
                if allow_method_closures
                    && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
                    && expr_contains_reachable_call(
                        &closure.body,
                        callee,
                        require_active_loop,
                        loop_depth,
                        local_fns,
                        ctx,
                    )
                {
                    return true;
                }
                expr_contains_reachable_call(
                    arg,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                )
            })
        }
        Expr::If(eif) => {
            if expr_contains_reachable_call(
                &eif.cond,
                callee,
                require_active_loop,
                loop_depth,
                local_fns,
                ctx,
            ) {
                return true;
            }
            match expr_const_bool(&eif.cond) {
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_contains_reachable_call(
                        eb,
                        callee,
                        require_active_loop,
                        loop_depth,
                        local_fns,
                        ctx,
                    )
                }),
                Some(true) => block_contains_reachable_call_inner(
                    &eif.then_branch,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                ),
                None => {
                    block_contains_reachable_call_inner(
                        &eif.then_branch,
                        callee,
                        require_active_loop,
                        loop_depth,
                        local_fns,
                        ctx,
                    ) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                        expr_contains_reachable_call(
                            eb,
                            callee,
                            require_active_loop,
                            loop_depth,
                            local_fns,
                            ctx,
                        )
                    })
                }
            }
        }
        Expr::While(ew) => {
            if expr_contains_reachable_call(
                &ew.cond,
                callee,
                require_active_loop,
                loop_depth,
                local_fns,
                ctx,
            ) {
                return true;
            }
            if expr_const_bool(&ew.cond) == Some(false) {
                return false;
            }
            block_contains_reachable_call_inner(
                &ew.body,
                callee,
                require_active_loop,
                loop_depth + 1,
                local_fns,
                ctx,
            )
        }
        Expr::ForLoop(ef) => {
            if expr_contains_reachable_call(
                &ef.expr,
                callee,
                require_active_loop,
                loop_depth,
                local_fns,
                ctx,
            ) {
                return true;
            }
            if expr_is_statically_empty_range(&ef.expr) {
                return false;
            }
            block_contains_reachable_call_inner(
                &ef.body,
                callee,
                require_active_loop,
                loop_depth + 1,
                local_fns,
                ctx,
            )
        }
        Expr::Loop(el) => block_contains_reachable_call_inner(
            &el.body,
            callee,
            require_active_loop,
            loop_depth + 1,
            local_fns,
            ctx,
        ),
        Expr::Block(eb) => block_contains_reachable_call_inner(
            &eb.block,
            callee,
            require_active_loop,
            loop_depth,
            local_fns,
            ctx,
        ),
        Expr::Unsafe(eu) => block_contains_reachable_call_inner(
            &eu.block,
            callee,
            require_active_loop,
            loop_depth,
            local_fns,
            ctx,
        ),
        Expr::Match(em) => {
            expr_contains_reachable_call(
                &em.expr,
                callee,
                require_active_loop,
                loop_depth,
                local_fns,
                ctx,
            ) || em.arms.iter().any(|arm| {
                if let Some((_, guard)) = &arm.guard {
                    if expr_contains_reachable_call(
                        guard,
                        callee,
                        require_active_loop,
                        loop_depth,
                        local_fns,
                        ctx,
                    ) {
                        return true;
                    }
                    if expr_const_bool(guard) == Some(false) {
                        return false;
                    }
                }
                expr_contains_reachable_call(
                    &arm.body,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                )
            })
        }
        // إغلاق غير مستدعى لا يمثّل استدعاءً قابلًا للوصول؛ تُفحص الإغلاقات فقط عند استدعائها الفعلي
        Expr::Closure(_) => false,
        _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if expr_contains_reachable_call(
                    child,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                ) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Block(b) => {
                if block_contains_reachable_call_inner(
                    b,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                ) {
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

fn block_contains_reachable_call_inner(
    block: &Block,
    callee: &str,
    require_active_loop: bool,
    loop_depth: usize,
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

    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if expr_contains_reachable_call(
                        &init.expr,
                        callee,
                        require_active_loop,
                        loop_depth,
                        local_fns,
                        ctx,
                    ) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && expr_contains_reachable_call(
                            diverge,
                            callee,
                            require_active_loop,
                            loop_depth,
                            local_fns,
                            ctx,
                        )
                    {
                        return true;
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                if expr_contains_reachable_call(
                    expr,
                    callee,
                    require_active_loop,
                    loop_depth,
                    local_fns,
                    ctx,
                ) {
                    return true;
                }
                if expr_is_unconditional_terminator(expr) {
                    break;
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    false
}

/// يتحقق من وجود استدعاء قابل للوصول للدالة/الأسلوب `callee` خارج الفروع الميتة ساكنًا
/// (مثل `if false` و`if 0 == 1` و`while false` و`for _ in 0..0` و`for _ in []` وما بعد
/// `return`/`break` والإغلاقات غير المستدعاة)، ومع خيار اشتراط وجود الاستدعاء داخل حلقة نشطة
/// (`require_active_loop = true`).
pub(in crate::ast) fn block_contains_reachable_call(
    block: &Block,
    callee: &str,
    require_active_loop: bool,
) -> bool {
    block_contains_reachable_call_with_source(block, None, callee, require_active_loop)
}

/// يتحقق من وجود استدعاء قابل للوصول للدالة/الأسلوب `callee` مع التحقّق من دوال المساعدة
/// المعرَّفة في نفس الملف (`file_source`) أو محليًا عند تمرير إغلاق إليها.
pub(in crate::ast) fn block_contains_reachable_call_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    callee: &str,
    require_active_loop: bool,
) -> bool {
    let mut ctx = ReachabilityCtx::new(file_source, block);
    block_contains_reachable_call_inner(
        block,
        callee,
        require_active_loop,
        0,
        &LocalFnScope::Empty,
        &mut ctx,
    )
}
