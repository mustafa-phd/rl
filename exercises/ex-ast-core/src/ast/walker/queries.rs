//! دوال الاستعلام القياسية وبوعي السياق والتقليم فوق `AstWalker`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};
use syn::visit::Visit;
use syn::{Block, Expr, ExprCall, File, ItemImpl, Signature, Type};

use super::super::{ident_matches_with_aliases, unwrap_transparent_expr};
use super::{AstEvent, AstWalker, WalkAction, WalkContext};

#[inline]
fn bool_to_action(matched: bool) -> WalkAction {
    if matched {
        WalkAction::Break
    } else {
        WalkAction::Continue
    }
}

/// يجتاز ملفًا عبر [`AstWalker`] مع دعم تقليم الأشجار الفرعية (`WalkAction::SkipChildren`)
/// والإيقاف المبكر (`WalkAction::Break`).
pub fn walk_file_prunable<F>(file: &File, skip_non_executing_macros: bool, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        &mut predicate,
        WalkContext::default(),
        true,
        skip_non_executing_macros,
    );
    walker.visit_file(file);
    walker.matched
}

/// يجتاز كتلة عبر [`AstWalker`] مع دعم تقليم الأشجار الفرعية (`WalkAction::SkipChildren`)
/// والإيقاف المبكر (`WalkAction::Break`).
pub fn walk_block_prunable<F>(block: &Block, skip_non_executing_macros: bool, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    walk_block_prunable_with_ctx(
        block,
        WalkContext::default(),
        skip_non_executing_macros,
        predicate,
    )
}

/// يجتاز كتلة عبر [`AstWalker`] بسياق ابتدائي (`initial_ctx`) مع دعم التقليم والإيقاف المبكر.
pub fn walk_block_prunable_with_ctx<F>(
    block: &Block,
    initial_ctx: WalkContext,
    skip_non_executing_macros: bool,
    mut predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker =
        AstWalker::new_prunable(&mut predicate, initial_ctx, true, skip_non_executing_macros);
    walker.visit_block(block);
    walker.matched
}

/// يجتاز كتلة عبر [`AstWalker`] مع تشذيب العقد المعطّلة في الإنتاج (`#[cfg(false)]` / `#[cfg(test)]`)
/// تلقائيًا على الجمل والارتباطات والتعابير والعناصر، مع دعم التقليم والإيقاف المبكر.
pub fn walk_block_prod_prunable<F>(
    block: &Block,
    skip_non_executing_macros: bool,
    mut predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        &mut predicate,
        WalkContext::default(),
        true,
        skip_non_executing_macros,
    );
    walker.prune_disabled_prod = true;
    walker.visit_block(block);
    walker.matched
}

/// يجتاز تعبيرًا عبر [`AstWalker`] مع دعم تقليم الأشجار الفرعية والإيقاف المبكر.
pub fn walk_expr_prunable<F>(expr: &Expr, skip_non_executing_macros: bool, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        &mut predicate,
        WalkContext::default(),
        true,
        skip_non_executing_macros,
    );
    walker.visit_expr(expr);
    walker.matched
}

/// يجتاز تعبيرًا عبر [`AstWalker`] مع تشذيب العقد المعطّلة في الإنتاج (`#[cfg(false)]` / `#[cfg(test)]`)
/// تلقائيًا على الجمل والارتباطات والتعابير والعناصر، مع دعم التقليم والإيقاف المبكر.
pub fn walk_expr_prod_prunable<F>(
    expr: &Expr,
    skip_non_executing_macros: bool,
    mut predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        &mut predicate,
        WalkContext::default(),
        true,
        skip_non_executing_macros,
    );
    walker.prune_disabled_prod = true;
    walker.visit_expr(expr);
    walker.matched
}

/// يجتاز الأبناء المباشرين لتعبير جذري عبر [`AstWalker`] دون إطلاق حدث `AstEvent::Expr` على الجذر نفسه،
/// مما يسمح للمحلّلات المقسّمة النطاقات بتفويض الهبوط العام (`_ =>`) إلى [`AstWalker`].
pub fn walk_expr_children_prunable<F>(
    expr: &Expr,
    skip_non_executing_macros: bool,
    mut predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        &mut predicate,
        WalkContext::default(),
        true,
        skip_non_executing_macros,
    );
    walker.skip_root_expr = true;
    walker.visit_expr(expr);
    walker.matched
}

pub fn any_in_file<F>(file: &File, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, _: WalkContext| bool_to_action(predicate(ev));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_file(file);
    walker.matched
}

pub(in crate::ast) fn any_in_file_ctx<F>(file: &File, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, ctx: WalkContext| bool_to_action(predicate(ev, ctx));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_file(file);
    walker.matched
}

pub(in crate::ast) fn any_in_type<F>(ty: &Type, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, _: WalkContext| bool_to_action(predicate(ev));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_type(ty);
    walker.matched
}

pub(in crate::ast) fn any_in_block<F>(block: &Block, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, _: WalkContext| bool_to_action(predicate(ev));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_block(block);
    walker.matched
}

#[cfg(feature = "taint")]
pub(in crate::ast) fn any_in_block_ctx<F>(block: &Block, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, ctx: WalkContext| bool_to_action(predicate(ev, ctx));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_block(block);
    walker.matched
}

pub(in crate::ast) fn any_in_impl<F>(item: &ItemImpl, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, _: WalkContext| bool_to_action(predicate(ev));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_item_impl(item);
    walker.matched
}

pub(in crate::ast) fn any_in_signature<F>(sig: &Signature, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, _: WalkContext| bool_to_action(predicate(ev));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_signature(sig);
    walker.matched
}

pub(in crate::ast) fn any_in_expr<F>(expr: &Expr, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut adapter = |ev: AstEvent<'_>, _: WalkContext| bool_to_action(predicate(ev));
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, false);
    walker.visit_expr(expr);
    walker.matched
}

pub(in crate::ast) fn expr_contains_ident(expr: &Expr, ident: &str) -> bool {
    any_in_expr(
        expr,
        |ev| matches!(ev, AstEvent::Ident(id) if crate::ast::ident_eq(id, ident)),
    )
}

fn expr_call_matches_with_aliases(
    node: &ExprCall,
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    let Expr::Path(ep) = unwrap_transparent_expr(node.func.as_ref()) else {
        return false;
    };
    let Some(seg) = ep.path.segments.last() else {
        return false;
    };
    if crate::ast::ident_eq(&seg.ident, callee) {
        return true;
    }
    aliases.is_some_and(|map| ident_matches_with_aliases(&seg.ident, callee, map))
}

fn count_token_tree_calls_with_aliases(
    trees: &[TokenTree],
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> usize {
    let mut count = 0;
    for (idx, tt) in trees.iter().enumerate() {
        let TokenTree::Ident(ident) = tt else {
            continue;
        };
        let matched = crate::ast::ident_eq(ident, callee)
            || aliases.is_some_and(|map| ident_matches_with_aliases(ident, callee, map));
        if matched {
            let preceded_by_fn = idx
                .checked_sub(1)
                .and_then(|prev| trees.get(prev))
                .is_some_and(|tt| matches!(tt, TokenTree::Ident(prev) if prev == "fn"));
            let followed_by_parens = matches!(
                trees.get(idx + 1),
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
            );
            if !preceded_by_fn && followed_by_parens {
                count += 1;
            }
        }
    }
    count
}

fn event_call_count_with_aliases(
    ev: AstEvent<'_>,
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> usize {
    match ev {
        AstEvent::ExprCall(ec) if expr_call_matches_with_aliases(ec, callee, aliases) => 1,
        AstEvent::ExprMethodCall(mc) if crate::ast::ident_eq(&mc.method, callee) => 1,
        AstEvent::TokenTrees(trees) => count_token_tree_calls_with_aliases(trees, callee, aliases),
        _ => 0,
    }
}

fn event_call_count(ev: AstEvent<'_>, callee: &str) -> usize {
    event_call_count_with_aliases(ev, callee, None)
}

/// يحسب عدد استدعاءات `callee` (دالة أو أسلوب أو داخل ماكرو تنفيذي) داخل كتلة عبر `AstWalker`.
pub fn count_calls_in_block(block: &Block, callee: &str) -> usize {
    let mut count = 0usize;
    {
        let mut adapter = |ev: AstEvent<'_>, _: WalkContext| {
            count += event_call_count(ev, callee);
            WalkAction::Continue
        };
        let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), false, true);
        walker.visit_block(block);
    }
    count
}

/// يحسب عدد استدعاءات `callee` داخل ملف كامل عبر `AstWalker`.
pub(in crate::ast) fn count_calls_in_file(file: &File, callee: &str) -> usize {
    let mut count = 0usize;
    {
        let mut adapter = |ev: AstEvent<'_>, _: WalkContext| {
            count += event_call_count(ev, callee);
            WalkAction::Continue
        };
        let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), false, true);
        walker.visit_file(file);
    }
    count
}

/// يتحقق من وجود استدعاء لـ `callee` داخل كتلة `impl` عبر `AstWalker`.
pub(in crate::ast) fn has_call_in_impl(item: &ItemImpl, callee: &str) -> bool {
    let mut adapter =
        |ev: AstEvent<'_>, _: WalkContext| bool_to_action(event_call_count(ev, callee) > 0);
    let mut walker = AstWalker::new_prunable(&mut adapter, WalkContext::default(), true, true);
    walker.visit_item_impl(item);
    walker.matched
}

/// يتحقق من وجود استدعاء لـ `callee` داخل كتلة `unsafe { ... }` فعلية عبر `AstWalker` بوعي `unsafe_depth`.
#[cfg(feature = "taint")]
pub(in crate::ast) fn has_call_in_unsafe_block(block: &Block, callee: &str) -> bool {
    has_call_in_unsafe_block_with_aliases(block, callee, None)
}

/// يتحقق من وجود استدعاء قابل للوصول لـ `callee` (مع حلّ الأسماء المستعارة `use ... as` اختياريًا)
/// داخل كتلة `unsafe { ... }` فعلية عبر `walk_reachable_block` مع تشذيب الفروع الميتة ساكنًا.
#[cfg(feature = "taint")]
pub(in crate::ast) fn has_call_in_unsafe_block_with_aliases(
    block: &Block,
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    use super::super::taint::{ReachableEvent, walk_reachable_block, walk_reachable_expr};
    fn expr_has_call_in_unsafe(
        expr: &Expr,
        initial_unsafe: usize,
        callee: &str,
        aliases: Option<&HashMap<String, Vec<String>>>,
    ) -> bool {
        walk_reachable_expr(expr, initial_unsafe, |ev, unsafe_depth| {
            check_event(ev, unsafe_depth, callee, aliases)
        })
    }
    fn check_event(
        ev: ReachableEvent<'_>,
        unsafe_depth: usize,
        callee: &str,
        aliases: Option<&HashMap<String, Vec<String>>>,
    ) -> WalkAction {
        let matched = match ev {
            ReachableEvent::Expr(Expr::Call(ec)) if unsafe_depth > 0 => {
                expr_call_matches_with_aliases(ec, callee, aliases)
            }
            ReachableEvent::Expr(Expr::MethodCall(mc)) if unsafe_depth > 0 => {
                crate::shared::ident_eq_raw(&mc.method, callee)
            }
            ReachableEvent::Macro(mac) => {
                if super::super::macros::is_non_executing_builtin_macro(&mac.path) {
                    return WalkAction::Continue;
                }
                let mut hit = false;
                let _ = super::super::macros::walk_macro_tokens(
                    mac,
                    super::super::macros::MacroWalkOptions::EXPRS_AND_STMTS,
                    &mut |item| {
                        let found = match item {
                            super::super::macros::MacroTokenItem::Expr(e) => {
                                expr_has_call_in_unsafe(e, unsafe_depth, callee, aliases)
                            }
                            super::super::macros::MacroTokenItem::Stmt(stmt) => {
                                match stmt.as_ref() {
                                    syn::Stmt::Expr(e, _) => {
                                        expr_has_call_in_unsafe(e, unsafe_depth, callee, aliases)
                                    }
                                    syn::Stmt::Local(l) => l.init.as_ref().is_some_and(|i| {
                                        expr_has_call_in_unsafe(
                                            &i.expr,
                                            unsafe_depth,
                                            callee,
                                            aliases,
                                        )
                                    }),
                                    _ => false,
                                }
                            }
                            _ => false,
                        };
                        if found {
                            hit = true;
                            std::ops::ControlFlow::Break(())
                        } else {
                            std::ops::ControlFlow::Continue(())
                        }
                    },
                );
                hit
            }
            _ => false,
        };
        bool_to_action(matched)
    }
    walk_reachable_block(block, 0, |ev, unsafe_depth| {
        check_event(ev, unsafe_depth, callee, aliases)
    })
}

/// يتحقق من وجود خروج مبكر (`return` أو `break` أو `continue` أو `?`) داخل حلقة عبر `AstWalker`.
#[cfg(feature = "taint")]
pub(in crate::ast) fn has_loop_early_exit_in_block(block: &Block) -> bool {
    any_in_block_ctx(block, |ev, ctx| {
        ctx.loop_depth > 0
            && matches!(
                ev,
                AstEvent::ExprReturn
                    | AstEvent::ExprBreak
                    | AstEvent::ExprContinue
                    | AstEvent::ExprTry
            )
    })
}
