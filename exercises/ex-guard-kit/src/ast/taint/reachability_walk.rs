//! محرّك اجتياز AST قابل لإعادة الاستخدام للمسارات القابلة للوصول فقط
//! (`walk_reachable_block` و`walk_reachable_expr`).
//!
//! يُشذّب ساكنًا:
//! - الفروع الميتة في `if` / `while` / `match` باستخدام `ConstBoolScope` و`const_pat`.
//! - الحلقات الفارغة (`for _ in 0..0`, `[]`, `iter::empty()`, `None`).
//! - العبارات الواقعة بعد مُنهيات تدفّق غير مشروطة (`return`, `break`, `continue`, `panic!`).
//! - المعامل الأيمن الميت في دوائر القصر المنطقية (`false && ...`, `true || ...`).
//! - الإغلاقات غير المستدعاة (مع السماح بالإغلاقات الفورية عبر `EAGER_CLOSURE_PRIMITIVES`
//!   وحلقات المكرّرات المستهلَكة عبر `iter_loop_closure_arg` و`CONSUMING_ITER_METHODS`).

use syn::{Block, Expr, Item, Stmt};

use super::super::collect_pat_idents;
use super::super::walker::{AstEvent, WalkAction, walk_expr_children_prunable};
use super::const_eval::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    expr_const_bool_in, expr_is_statically_empty_range, expr_is_unconditional_terminator_in,
};
use super::const_pat::{bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
use super::expr_taint::{expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::reachability_loops::{
    CONSUMING_ITER_METHODS, EAGER_CLOSURE_PRIMITIVES, EMPTY_PRUNABLE_ITER_METHODS,
    LAZY_ITER_ADAPTERS, LAZY_ITER_CONSTRUCTORS,
    expr_is_statically_dead_option_or_result_combinator as is_dead_combinator,
    expr_is_statically_live_option_or_result, iter_loop_closure_arg,
};

/// الحدث المُرسَل إلى دالة النداء أثناء اجتياز العقد القابلة للوصول.
#[derive(Debug, Clone, Copy)]
pub enum ReachableEvent<'ast> {
    Expr(&'ast Expr),
    Stmt(&'ast Stmt),
    Macro(&'ast syn::Macro),
}

fn macro_is_unconditional_terminator(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

/// يجتاز الكتلة `block` عبر المسارات القابلة للوصول فقط، ويمرّر `(event, unsafe_depth)`
/// إلى دالة النداء. يرجع `true` إذا أرجعت الدالة [`WalkAction::Break`].
pub fn walk_reachable_block<F>(block: &Block, initial_unsafe_depth: usize, mut f: F) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    let mut const_bools = ConstBoolScope::for_block(block);
    walk_reachable_block_in(block, &mut const_bools, initial_unsafe_depth, false, &mut f)
}

/// يجتاز التعبير `expr` عبر المسارات القابلة للوصول فقط.
pub fn walk_reachable_expr<F>(expr: &Expr, initial_unsafe_depth: usize, mut f: F) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    let mut const_bools = ConstBoolScope::for_expr(expr);
    walk_reachable_expr_in(expr, &mut const_bools, initial_unsafe_depth, false, &mut f)
}

fn walk_reachable_block_in<F>(
    block: &Block,
    const_bools: &mut ConstBoolScope,
    unsafe_depth: usize,
    iter_consumed: bool,
    f: &mut F,
) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    let cp = const_bools.enter_scope();
    let last_idx = block.stmts.len().saturating_sub(1);
    let mut broken = false;

    for (idx, stmt) in block.stmts.iter().enumerate() {
        match f(ReachableEvent::Stmt(stmt), unsafe_depth) {
            WalkAction::Break => {
                broken = true;
                break;
            }
            WalkAction::SkipChildren => continue,
            WalkAction::Continue => {}
        }
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if walk_reachable_expr_in(&init.expr, const_bools, unsafe_depth, false, f) {
                        broken = true;
                        break;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && walk_reachable_expr_in(diverge, const_bools, unsafe_depth, false, f)
                    {
                        broken = true;
                        break;
                    }
                }
                bind_local_const_bool(
                    const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, semi) => {
                let tail_consumed = iter_consumed && idx == last_idx && semi.is_none();
                if walk_reachable_expr_in(expr, const_bools, unsafe_depth, tail_consumed, f) {
                    broken = true;
                    break;
                }
                if expr_is_unconditional_terminator_in(expr, const_bools) {
                    break;
                }
            }
            Stmt::Macro(sm) => {
                if matches!(
                    f(ReachableEvent::Macro(&sm.mac), unsafe_depth),
                    WalkAction::Break
                ) {
                    broken = true;
                    break;
                }
                if macro_is_unconditional_terminator(&sm.mac) {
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
    broken
}

fn walk_reachable_call_in<F>(
    ec: &syn::ExprCall,
    const_bools: &mut ConstBoolScope,
    unsafe_depth: usize,
    iter_consumed: bool,
    f: &mut F,
) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
        if ec
            .args
            .iter()
            .any(|arg| walk_reachable_expr_in(arg, const_bools, unsafe_depth, false, f))
        {
            return true;
        }
        return walk_reachable_expr_in(&closure.body, const_bools, unsafe_depth, iter_consumed, f);
    }
    if walk_reachable_expr_in(&ec.func, const_bools, unsafe_depth, false, f) {
        return true;
    }
    let invokes_closure = expr_call_last_ident_in(ec, EAGER_CLOSURE_PRIMITIVES)
        || (iter_consumed && expr_call_last_ident_in(ec, LAZY_ITER_CONSTRUCTORS));
    for arg in &ec.args {
        if invokes_closure && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg) {
            if walk_reachable_expr_in(&closure.body, const_bools, unsafe_depth, false, f) {
                return true;
            }
            continue;
        }
        if walk_reachable_expr_in(arg, const_bools, unsafe_depth, false, f) {
            return true;
        }
    }
    false
}

fn walk_reachable_method_call_in<F>(
    mc: &syn::ExprMethodCall,
    const_bools: &mut ConstBoolScope,
    unsafe_depth: usize,
    iter_consumed: bool,
    f: &mut F,
) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    let is_consuming = CONSUMING_ITER_METHODS.iter().any(|&m| mc.method == m);
    let receiver_empty = expr_is_statically_empty_range(&mc.receiver);
    let receiver_consumed = (iter_consumed || is_consuming) && !receiver_empty;

    if let Some((init_arg, closure)) = iter_loop_closure_arg(mc) {
        if walk_reachable_expr_in(
            &mc.receiver,
            const_bools,
            unsafe_depth,
            receiver_consumed,
            f,
        ) {
            return true;
        }
        if let Some(init) = init_arg
            && walk_reachable_expr_in(init, const_bools, unsafe_depth, false, f)
        {
            return true;
        }
        if receiver_empty {
            return false;
        }
        return walk_reachable_expr_in(&closure.body, const_bools, unsafe_depth, false, f);
    }

    if walk_reachable_expr_in(
        &mc.receiver,
        const_bools,
        unsafe_depth,
        receiver_consumed,
        f,
    ) {
        return true;
    }

    let method_name = mc.method.to_string();
    let is_eager = EAGER_CLOSURE_PRIMITIVES.iter().any(|&m| mc.method == m);
    let is_lazy_adapter = LAZY_ITER_ADAPTERS.iter().any(|&m| mc.method == m);
    let is_invoking = is_eager
        || (is_lazy_adapter
            && (iter_consumed
                || expr_is_statically_live_option_or_result(&mc.receiver, &method_name)));
    let empty_iter = EMPTY_PRUNABLE_ITER_METHODS.iter().any(|&m| mc.method == m) && receiver_empty;
    let allow_closures = is_invoking && !empty_iter;

    for (arg_idx, arg) in mc.args.iter().enumerate() {
        let dead = is_dead_combinator(&mc.receiver, &method_name, arg_idx);
        if allow_closures
            && !dead
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
        {
            if walk_reachable_expr_in(&closure.body, const_bools, unsafe_depth, false, f) {
                return true;
            }
            continue;
        }
        if walk_reachable_expr_in(arg, const_bools, unsafe_depth, false, f) {
            return true;
        }
    }
    false
}

fn walk_reachable_match_in<F>(
    em: &syn::ExprMatch,
    const_bools: &mut ConstBoolScope,
    unsafe_depth: usize,
    iter_consumed: bool,
    f: &mut F,
) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    if walk_reachable_expr_in(&em.expr, const_bools, unsafe_depth, false, f) {
        return true;
    }
    let scrutinee_val = expr_const_val_in(&em.expr, const_bools);
    for arm in &em.arms {
        if let Some(ref sv) = scrutinee_val
            && pat_matches_const_val(&arm.pat, sv) == Some(false)
        {
            continue;
        }
        let cp = const_bools.enter_scope();
        if let Some(ref sv) = scrutinee_val {
            bind_pat_const_val_in(const_bools, &arm.pat, sv);
        } else {
            let mut names = Vec::new();
            collect_pat_idents(&arm.pat, &mut names);
            for name in names {
                const_bools.bind(name, None);
            }
        }
        if let Some((_, guard)) = &arm.guard {
            if walk_reachable_expr_in(guard, const_bools, unsafe_depth, false, f) {
                const_bools.leave_scope(cp);
                return true;
            }
            if expr_const_bool_in(guard, const_bools) == Some(false) {
                const_bools.leave_scope(cp);
                continue;
            }
        }
        let hit = walk_reachable_expr_in(&arm.body, const_bools, unsafe_depth, iter_consumed, f);
        const_bools.leave_scope(cp);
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

fn walk_reachable_expr_in<F>(
    expr: &Expr,
    const_bools: &mut ConstBoolScope,
    unsafe_depth: usize,
    iter_consumed: bool,
    f: &mut F,
) -> bool
where
    F: FnMut(ReachableEvent<'_>, usize) -> WalkAction,
{
    match f(ReachableEvent::Expr(expr), unsafe_depth) {
        WalkAction::Break => return true,
        WalkAction::SkipChildren => return false,
        WalkAction::Continue => {}
    }
    match expr {
        Expr::If(eif) => {
            if walk_reachable_expr_in(&eif.cond, const_bools, unsafe_depth, false, f) {
                return true;
            }
            match expr_const_bool_in(&eif.cond, const_bools) {
                Some(true) => walk_reachable_block_in(
                    &eif.then_branch,
                    const_bools,
                    unsafe_depth,
                    iter_consumed,
                    f,
                ),
                Some(false) => eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    walk_reachable_expr_in(eb, const_bools, unsafe_depth, iter_consumed, f)
                }),
                None => {
                    walk_reachable_block_in(
                        &eif.then_branch,
                        const_bools,
                        unsafe_depth,
                        iter_consumed,
                        f,
                    ) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                        walk_reachable_expr_in(eb, const_bools, unsafe_depth, iter_consumed, f)
                    })
                }
            }
        }
        Expr::While(ew) => {
            if walk_reachable_expr_in(&ew.cond, const_bools, unsafe_depth, false, f) {
                return true;
            }
            if expr_const_bool_in(&ew.cond, const_bools) == Some(false) {
                return false;
            }
            walk_reachable_block_in(&ew.body, const_bools, unsafe_depth, false, f)
        }
        Expr::ForLoop(ef) => {
            if walk_reachable_expr_in(&ef.expr, const_bools, unsafe_depth, true, f) {
                return true;
            }
            if expr_is_statically_empty_range(&ef.expr) {
                return false;
            }
            walk_reachable_block_in(&ef.body, const_bools, unsafe_depth, false, f)
        }
        Expr::Match(em) => walk_reachable_match_in(em, const_bools, unsafe_depth, iter_consumed, f),
        Expr::Binary(eb) => {
            if walk_reachable_expr_in(&eb.left, const_bools, unsafe_depth, false, f) {
                return true;
            }
            if binary_rhs_is_dead(const_bools, eb) {
                return false;
            }
            walk_reachable_expr_in(&eb.right, const_bools, unsafe_depth, false, f)
        }
        Expr::Block(eb) => {
            walk_reachable_block_in(&eb.block, const_bools, unsafe_depth, iter_consumed, f)
        }
        Expr::Unsafe(eu) => {
            walk_reachable_block_in(&eu.block, const_bools, unsafe_depth + 1, iter_consumed, f)
        }
        Expr::Closure(_) => false,
        Expr::Call(ec) => walk_reachable_call_in(ec, const_bools, unsafe_depth, iter_consumed, f),
        Expr::MethodCall(mc) => {
            walk_reachable_method_call_in(mc, const_bools, unsafe_depth, iter_consumed, f)
        }
        Expr::Macro(em) => matches!(
            f(ReachableEvent::Macro(&em.mac), unsafe_depth),
            WalkAction::Break
        ),
        _ => walk_expr_children_prunable(expr, true, |ev, _| match ev {
            AstEvent::Expr(child) => {
                if walk_reachable_expr_in(child, const_bools, unsafe_depth, false, f) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Block(b) => {
                if walk_reachable_block_in(b, const_bools, unsafe_depth, false, f) {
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
