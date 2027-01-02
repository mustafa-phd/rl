//! المشّاء الموحّد بوعي السياق (`AstWalker`) لأحداث شجرة الصياغة المجردة (`syn` 2).

mod kernel;
mod macro_expand;
mod queries;
mod scoped;
mod visit_impl;

pub use kernel::AstTraversalKernel;
pub use macro_expand::{MacroExpandConfig, MacroExpandingWalker, expand_macro_into_walker};
pub use scoped::ScopedAstWalker;

use std::ops::ControlFlow;

use proc_macro2::TokenTree;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Block, Expr, ExprAssign, ExprAsync, ExprBinary, ExprBlock, ExprBreak, ExprCall,
    ExprCast, ExprClosure, ExprConst, ExprContinue, ExprField, ExprForLoop, ExprIf, ExprIndex,
    ExprLet, ExprLit, ExprLoop, ExprMatch, ExprMethodCall, ExprPath, ExprRange, ExprRawAddr,
    ExprReference, ExprRepeat, ExprReturn, ExprTry, ExprTryBlock, ExprUnary, ExprUnsafe, ExprWhile,
    ImplItemFn, Item, ItemConst, ItemEnum, ItemExternCrate, ItemFn, ItemForeignMod, ItemImpl,
    ItemMacro, ItemMod, ItemStatic, ItemStruct, ItemTrait, ItemTraitAlias, ItemType, ItemUnion,
    ItemUse, Lifetime, Local, Macro, Pat, Path, Stmt, TraitItemFn, TypeArray, TypeParamBound,
    TypePtr,
};

use super::cfg::{attrs_is_false_in_prod, attrs_is_test_only, expr_attrs, item_attrs, stmt_attrs};
use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroTokenItem, MacroWalkOptions, is_non_executing_builtin_macro,
    parse_macro_rules_arms_from_stream, try_parse_fallback_as_cast, walk_macro_tokens_from_depth,
};
#[cfg(feature = "taint")]
pub(super) use super::scope::ScopeStack;
pub(super) use super::walker_queries::{
    collect_fns_in_file, collect_inherent_impls_in_file, find_drop_impl_in_file,
    has_other_drop_impl_in_file,
};
pub(in crate::ast) use queries::{
    any_in_block, any_in_file_ctx, any_in_impl, any_in_signature, any_in_type, count_calls_in_file,
    expr_contains_ident, has_call_in_impl,
};
#[cfg(feature = "taint")]
pub(in crate::ast) use queries::{
    any_in_expr, has_call_in_unsafe_block, has_call_in_unsafe_block_with_aliases,
    has_loop_early_exit_in_block,
};
pub use queries::{
    any_in_file, count_calls_in_block, walk_block_prod_prunable, walk_block_prunable,
    walk_block_prunable_with_ctx, walk_expr_children_prunable, walk_expr_prod_prunable,
    walk_expr_prunable, walk_file_prunable,
};

// ============================================================================
// المشّاء الموحّد بوعي السياق (`AstWalker`) لأحداث الـ AST
// ============================================================================

/// سياق اجتياز خفيف يرافق أحداث [`AstWalker`] (عمق `unsafe`، عمق الحلقات، وسياق ماكرو `assert*`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WalkContext {
    pub unsafe_depth: usize,
    pub loop_depth: usize,
    pub mod_depth: usize,
    pub in_assert_macro: bool,
}

/// إجراء التحكم في الهبوط عند كل حدث في [`AstWalker`] (استمرار، تقليم الشجرة الفرعية، أو إيقاف فوري).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkAction {
    Continue,
    SkipChildren,
    Break,
}

#[allow(dead_code)]
pub enum AstEvent<'ast> {
    Attribute(&'ast Attribute),
    Block(&'ast Block),
    Stmt(&'ast Stmt),
    Item(&'ast Item),
    Expr(&'ast Expr),
    ItemStruct(&'ast ItemStruct),
    ItemEnum(&'ast ItemEnum),
    ItemUnion(&'ast ItemUnion),
    ItemType(&'ast ItemType),
    ItemTrait(&'ast ItemTrait),
    ItemTraitAlias(&'ast ItemTraitAlias),
    ItemImpl(&'ast ItemImpl),
    ItemFn(&'ast ItemFn),
    ImplItemFn(&'ast ImplItemFn),
    TraitItemFn(&'ast TraitItemFn),
    ItemConst(&'ast ItemConst),
    ItemMod(&'ast ItemMod),
    ItemForeignMod(&'ast ItemForeignMod),
    ItemMacro(&'ast ItemMacro),
    ItemStatic(&'ast ItemStatic),
    ItemExternCrate(&'ast ItemExternCrate),
    ItemUse(&'ast ItemUse),
    Ident(&'ast proc_macro2::Ident),
    Path(&'ast Path),
    Macro(&'ast Macro),
    TokenTrees(&'ast [TokenTree]),
    Local(&'ast Local),
    Arm(&'ast Arm),
    Pat(&'ast Pat),
    ExprAssign(&'ast ExprAssign),
    ExprForLoop,
    ExprWhile,
    ExprLoop,
    ExprIf(&'ast ExprIf),
    ExprLet(&'ast ExprLet),
    ExprMatch(&'ast ExprMatch),
    LocalDiverge,
    ExprUnsafe(proc_macro2::Span),
    ExprAsync(&'ast ExprAsync),
    ExprTryBlock(&'ast ExprTryBlock),
    ExprConst(&'ast ExprConst),
    ExprBlock(&'ast ExprBlock),
    ExprClosure(&'ast ExprClosure),
    ExprUnary(&'ast ExprUnary),
    ExprPath(&'ast ExprPath),
    ExprField(&'ast ExprField),
    ExprTry,
    ExprReturn,
    ExprBreak,
    ExprContinue,
    ExprLit(&'ast ExprLit),
    ExprRepeat(&'ast ExprRepeat),
    ExprReference(&'ast ExprReference),
    ExprCast(&'ast ExprCast),
    ExprBinary(&'ast ExprBinary),
    ExprIndex(&'ast ExprIndex),
    ExprRange(&'ast ExprRange),
    ExprCall(&'ast ExprCall),
    ExprMethodCall(&'ast ExprMethodCall),
    ExprRawAddr(&'ast ExprRawAddr),
    LitStr(&'ast syn::LitStr),
    Lifetime(&'ast Lifetime),
    TypeArray(&'ast TypeArray),
    TypeParamBound(&'ast TypeParamBound),
    TypePtr(&'ast TypePtr),
}

struct AstWalker<'p> {
    matched: bool,
    short_circuit: bool,
    skip_non_executing_macros: bool,
    prune_disabled_prod: bool,
    skip_root_expr: bool,
    macro_depth: usize,
    ctx: WalkContext,
    predicate: &'p mut dyn FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
}

impl<'p> AstWalker<'p> {
    fn new_prunable(
        predicate: &'p mut dyn FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
        initial_ctx: WalkContext,
        short_circuit: bool,
        skip_non_executing_macros: bool,
    ) -> Self {
        Self {
            matched: false,
            short_circuit,
            skip_non_executing_macros,
            prune_disabled_prod: false,
            skip_root_expr: false,
            macro_depth: 0,
            ctx: initial_ctx,
            predicate,
        }
    }

    #[inline]
    fn is_disabled_in_prod(&self, attrs: &[Attribute]) -> bool {
        self.prune_disabled_prod && (attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs))
    }

    #[inline]
    fn check<'ast>(&mut self, event: AstEvent<'ast>) -> WalkAction {
        if self.short_circuit && self.matched {
            return WalkAction::Break;
        }
        let action = (self.predicate)(event, self.ctx);
        if action == WalkAction::Break && self.short_circuit {
            self.matched = true;
        }
        if self.short_circuit && self.matched {
            WalkAction::Break
        } else {
            action
        }
    }

    fn scan_macro_tokens(&mut self, mac: &Macro) {
        if (self.short_circuit && self.matched)
            || mac.tokens.is_empty()
            || self.macro_depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let depth = self.macro_depth;
        self.macro_depth += 1;

        let _ = walk_macro_tokens_from_depth(mac, MacroWalkOptions::FULL, depth, &mut |item| {
            match item {
                MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                MacroTokenItem::Block(block) => self.visit_block(&block),
                MacroTokenItem::Stmt(stmt) => self.visit_stmt(&stmt),
                MacroTokenItem::File(file) => self.visit_file(&file),
                MacroTokenItem::TokenTrees(trees) => {
                    if self.check(AstEvent::TokenTrees(trees)) != WalkAction::Continue {
                        return if self.short_circuit && self.matched {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        };
                    }
                    let fallback_ts: proc_macro2::TokenStream = trees.iter().cloned().collect();
                    let _ = syn::parse::Parser::parse2(
                        |input: syn::parse::ParseStream<'_>| {
                            self.scan_parse_stream_for_attrs_and_directives(
                                input, depth, false, false,
                            );
                            Ok(())
                        },
                        fallback_ts,
                    );
                    for (idx, tt) in trees.iter().enumerate() {
                        if self.short_circuit && self.matched {
                            break;
                        }
                        if let TokenTree::Ident(id) = tt
                            && id == "as"
                            && let Some(cast) = try_parse_fallback_as_cast(trees, idx)
                        {
                            self.visit_expr_cast(&cast);
                        }
                    }
                }
            }
            if self.short_circuit && self.matched {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });

        self.macro_depth -= 1;
    }

    fn scan_macro_rules_transcribers(&mut self, mac: &Macro) {
        if (self.short_circuit && self.matched)
            || mac.tokens.is_empty()
            || self.macro_depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let depth = self.macro_depth;
        self.macro_depth += 1;
        let _ = super::macros::parse_macro_body_with(mac, |input: syn::parse::ParseStream<'_>| {
            let fork = input.fork();
            if let Ok(arms) = parse_macro_rules_arms_from_stream(&fork) {
                let _ = input.parse::<proc_macro2::TokenStream>();
                for arm in arms {
                    if self.short_circuit && self.matched {
                        break;
                    }
                    self.scan_token_stream_for_attrs_and_directives(arm.transcriber, depth, true);
                }
            } else {
                self.scan_parse_stream_for_attrs_and_directives(input, depth, true, true);
            }
            Ok(())
        });
        self.macro_depth -= 1;
    }

    fn scan_token_stream_for_attrs_and_directives(
        &mut self,
        tokens: proc_macro2::TokenStream,
        depth: usize,
        scan_type_items: bool,
    ) {
        if (self.short_circuit && self.matched)
            || tokens.is_empty()
            || depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let _ = syn::parse::Parser::parse2(
            |input: syn::parse::ParseStream<'_>| {
                self.scan_parse_stream_for_attrs_and_directives(
                    input,
                    depth,
                    true,
                    scan_type_items,
                );
                Ok(())
            },
            tokens,
        );
    }

    fn scan_parse_stream_for_attrs_and_directives(
        &mut self,
        input: syn::parse::ParseStream<'_>,
        depth: usize,
        recurse_groups: bool,
        scan_type_items: bool,
    ) {
        use syn::ext::IdentExt;
        use syn::parse::discouraged::Speculative;

        while !input.is_empty() {
            if self.short_circuit && self.matched {
                break;
            }
            if scan_type_items
                && let Some((parsed_item, after_fork)) = try_parse_concrete_type_item(input)
            {
                input.advance_to(&after_fork);
                match parsed_item {
                    ConcreteTypeItem::Struct(s) => {
                        if !self.is_disabled_in_prod(&s.attrs) {
                            self.visit_item_struct(&s);
                        }
                    }
                    ConcreteTypeItem::Enum(e) => {
                        if !self.is_disabled_in_prod(&e.attrs) {
                            self.visit_item_enum(&e);
                        }
                    }
                    ConcreteTypeItem::Union(u) => {
                        if !self.is_disabled_in_prod(&u.attrs) {
                            self.visit_item_union(&u);
                        }
                    }
                }
                continue;
            }
            if input.peek(syn::Token![#]) {
                if let Some(attr) = try_parse_attr_from_stream(input) {
                    let _ = self.check(AstEvent::Attribute(&attr));
                }
            } else if input.peek(syn::token::Unsafe) && input.peek2(syn::token::Brace) {
                let unsafe_span = input.span();
                let _ = self.check(AstEvent::ExprUnsafe(unsafe_span));
            } else if input.peek(proc_macro2::Ident::peek_any) && input.peek2(syn::Token![!]) {
                let fork = input.fork();
                if let Ok(mac) = fork.parse::<Macro>() {
                    let _ = self.check(AstEvent::Macro(&mac));
                }
            }

            let Ok(tt) = input.parse::<TokenTree>() else {
                break;
            };
            if recurse_groups
                && !(self.short_circuit && self.matched)
                && let TokenTree::Group(group) = tt
            {
                self.scan_token_stream_for_attrs_and_directives(
                    group.stream(),
                    depth + 1,
                    scan_type_items,
                );
            }
        }
    }
}

enum ConcreteTypeItem {
    Struct(ItemStruct),
    Enum(ItemEnum),
    Union(ItemUnion),
}

fn try_parse_concrete_type_item<'a>(
    input: syn::parse::ParseStream<'a>,
) -> Option<(ConcreteTypeItem, syn::parse::ParseBuffer<'a>)> {
    if !(input.peek(syn::Token![#])
        || input.peek(syn::Token![pub])
        || input.peek(syn::Token![struct])
        || input.peek(syn::Token![enum])
        || input.peek(syn::Token![union]))
    {
        return None;
    }
    let probe = input.fork();
    let _ = Attribute::parse_outer(&probe).ok()?;
    let _ = probe.parse::<syn::Visibility>().ok()?;
    let item_fork = input.fork();
    if probe.peek(syn::Token![struct]) {
        item_fork
            .parse::<ItemStruct>()
            .ok()
            .map(|s| (ConcreteTypeItem::Struct(s), item_fork))
    } else if probe.peek(syn::Token![enum]) {
        item_fork
            .parse::<ItemEnum>()
            .ok()
            .map(|e| (ConcreteTypeItem::Enum(e), item_fork))
    } else if probe.peek(syn::Token![union]) {
        item_fork
            .parse::<ItemUnion>()
            .ok()
            .map(|u| (ConcreteTypeItem::Union(u), item_fork))
    } else {
        None
    }
}

fn try_parse_attr_from_stream(input: syn::parse::ParseStream<'_>) -> Option<Attribute> {
    if input.peek2(syn::token::Bracket) {
        let fork = input.fork();
        Attribute::parse_outer(&fork)
            .ok()
            .and_then(|v| v.into_iter().next())
    } else if input.peek2(syn::Token![!]) {
        let fork = input.fork();
        Attribute::parse_inner(&fork)
            .ok()
            .and_then(|v| v.into_iter().next())
    } else {
        None
    }
}

fn is_assert_macro_path(path: &Path) -> bool {
    path.segments.last().is_some_and(|seg| {
        crate::shared::with_raw_ident(&seg.ident, |name| {
            matches!(
                name,
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
            )
        })
    })
}

/// يجتاز تعبيرًا لجمع العناصر المتداخلة (`Stmt::Item`) على المستوى المباشر وتمرير كل عنصر إلى `on_item`.
pub fn collect_nested_items_in_expr<F>(expr: &Expr, mut on_item: F)
where
    F: FnMut(&syn::Item),
{
    let _ = walk_expr_prunable(expr, true, |ev, _| match ev {
        AstEvent::Stmt(syn::Stmt::Item(it)) => {
            on_item(it);
            WalkAction::SkipChildren
        }
        _ => WalkAction::Continue,
    });
}
