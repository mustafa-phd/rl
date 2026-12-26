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
pub fn walk_file_prunable<F>(file: &File, skip_non_executing_macros: bool, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        predicate,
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
    predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker =
        AstWalker::new_prunable(predicate, initial_ctx, true, skip_non_executing_macros);
    walker.visit_block(block);
    walker.matched
}

/// يجتاز كتلة عبر [`AstWalker`] مع تشذيب العقد المعطّلة في الإنتاج (`#[cfg(false)]` / `#[cfg(test)]`)
/// تلقائيًا على الجمل والارتباطات والتعابير والعناصر، مع دعم التقليم والإيقاف المبكر.
pub fn walk_block_prod_prunable<F>(
    block: &Block,
    skip_non_executing_macros: bool,
    predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        predicate,
        WalkContext::default(),
        true,
        skip_non_executing_macros,
    );
    walker.prune_disabled_prod = true;
    walker.visit_block(block);
    walker.matched
}

/// يجتاز تعبيرًا عبر [`AstWalker`] مع دعم تقليم الأشجار الفرعية والإيقاف المبكر.
pub fn walk_expr_prunable<F>(expr: &Expr, skip_non_executing_macros: bool, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        predicate,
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
    predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        predicate,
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
    predicate: F,
) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    let mut walker = AstWalker::new_prunable(
        predicate,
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
    let mut walker = AstWalker::new_prunable(
        |ev, _| bool_to_action(predicate(ev)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_file(file);
    walker.matched
}

pub(in crate::ast) fn any_in_file_ctx<F>(file: &File, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    let mut walker = AstWalker::new_prunable(
        |ev, ctx| bool_to_action(predicate(ev, ctx)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_file(file);
    walker.matched
}

pub(in crate::ast) fn any_in_type<F>(ty: &Type, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new_prunable(
        |ev, _| bool_to_action(predicate(ev)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_type(ty);
    walker.matched
}

pub(in crate::ast) fn any_in_block<F>(block: &Block, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new_prunable(
        |ev, _| bool_to_action(predicate(ev)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_block(block);
    walker.matched
}

pub(in crate::ast) fn any_in_block_ctx<F>(block: &Block, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    let mut walker = AstWalker::new_prunable(
        |ev, ctx| bool_to_action(predicate(ev, ctx)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_block(block);
    walker.matched
}

pub(in crate::ast) fn any_in_impl<F>(item: &ItemImpl, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new_prunable(
        |ev, _| bool_to_action(predicate(ev)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_item_impl(item);
    walker.matched
}

pub(in crate::ast) fn any_in_signature<F>(sig: &Signature, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new_prunable(
        |ev, _| bool_to_action(predicate(ev)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_signature(sig);
    walker.matched
}

pub(in crate::ast) fn any_in_expr<F>(expr: &Expr, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new_prunable(
        |ev, _| bool_to_action(predicate(ev)),
        WalkContext::default(),
        true,
        false,
    );
    walker.visit_expr(expr);
    walker.matched
}

pub(in crate::ast) fn expr_contains_ident(expr: &Expr, ident: &str) -> bool {
    any_in_expr(expr, |ev| matches!(ev, AstEvent::Ident(id) if id == ident))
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
    if seg.ident == callee {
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
        let matched = ident == callee
            || aliases.is_some_and(|map| ident_matches_with_aliases(ident, callee, map));
        if matched {
            let preceded_by_fn =
                idx > 0 && matches!(&trees[idx - 1], TokenTree::Ident(prev) if prev == "fn");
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
        AstEvent::ExprMethodCall(mc) if mc.method == callee => 1,
        AstEvent::TokenTrees(trees) => count_token_tree_calls_with_aliases(trees, callee, aliases),
        _ => 0,
    }
}

fn event_call_count(ev: AstEvent<'_>, callee: &str) -> usize {
    event_call_count_with_aliases(ev, callee, None)
}

/// يحسب عدد استدعاءات `callee` (دالة أو أسلوب أو داخل ماكرو تنفيذي) داخل كتلة عبر `AstWalker`.
pub(in crate::ast) fn count_calls_in_block(block: &Block, callee: &str) -> usize {
    let mut count = 0usize;
    let mut walker = AstWalker::new_prunable(
        |ev, _| {
            count += event_call_count(ev, callee);
            WalkAction::Continue
        },
        WalkContext::default(),
        false,
        true,
    );
    walker.visit_block(block);
    count
}

/// يحسب عدد استدعاءات `callee` داخل ملف كامل عبر `AstWalker`.
pub(in crate::ast) fn count_calls_in_file(file: &File, callee: &str) -> usize {
    let mut count = 0usize;
    let mut walker = AstWalker::new_prunable(
        |ev, _| {
            count += event_call_count(ev, callee);
            WalkAction::Continue
        },
        WalkContext::default(),
        false,
        true,
    );
    walker.visit_file(file);
    count
}

/// يتحقق من وجود استدعاء لـ `callee` داخل كتلة `impl` عبر `AstWalker`.
pub(in crate::ast) fn has_call_in_impl(item: &ItemImpl, callee: &str) -> bool {
    let mut walker = AstWalker::new_prunable(
        |ev, _| bool_to_action(event_call_count(ev, callee) > 0),
        WalkContext::default(),
        true,
        true,
    );
    walker.visit_item_impl(item);
    walker.matched
}

/// يتحقق من وجود استدعاء لـ `callee` داخل كتلة `unsafe { ... }` فعلية عبر `AstWalker` بوعي `unsafe_depth`.
pub(in crate::ast) fn has_call_in_unsafe_block(block: &Block, callee: &str) -> bool {
    has_call_in_unsafe_block_with_aliases(block, callee, None)
}

/// يتحقق من وجود استدعاء لـ `callee` (مع حلّ الأسماء المستعارة `use ... as` اختياريًا)
/// داخل كتلة `unsafe { ... }` فعلية عبر `AstWalker` بوعي `unsafe_depth`.
pub(in crate::ast) fn has_call_in_unsafe_block_with_aliases(
    block: &Block,
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    let mut walker = AstWalker::new_prunable(
        |ev, ctx| {
            bool_to_action(
                ctx.unsafe_depth > 0 && event_call_count_with_aliases(ev, callee, aliases) > 0,
            )
        },
        WalkContext::default(),
        true,
        true,
    );
    walker.visit_block(block);
    walker.matched
}

/// يتحقق من وجود خروج مبكر (`return` أو `break` أو `continue` أو `?`) داخل حلقة عبر `AstWalker`.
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
