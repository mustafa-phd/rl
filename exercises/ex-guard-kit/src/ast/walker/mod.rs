//! المشّاء الموحّد بوعي السياق (`AstWalker`) لأحداث شجرة الصياغة المجردة (`syn` 2).

mod queries;

use std::ops::ControlFlow;

use proc_macro2::TokenTree;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprAsync, ExprBinary, ExprBlock, ExprBreak, ExprCall, ExprCast,
    ExprClosure, ExprConst, ExprContinue, ExprField, ExprForLoop, ExprIf, ExprIndex, ExprLet,
    ExprLit, ExprLoop, ExprMatch, ExprMethodCall, ExprPath, ExprRange, ExprRawAddr, ExprReference,
    ExprRepeat, ExprReturn, ExprTry, ExprTryBlock, ExprUnary, ExprUnsafe, ExprWhile, ImplItemFn,
    Item, ItemConst, ItemEnum, ItemExternCrate, ItemFn, ItemForeignMod, ItemImpl, ItemMacro,
    ItemMod, ItemStatic, ItemStruct, ItemTrait, ItemTraitAlias, ItemType, ItemUnion, ItemUse,
    Lifetime, Local, Macro, Path, Stmt, TraitItemFn, TypeArray, TypeParamBound, TypePtr,
};

use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroTokenItem, MacroWalkOptions, is_non_executing_builtin_macro,
    parse_macro_rules_arms, try_parse_fallback_as_cast, walk_macro_tokens_from_depth,
};
pub(super) use super::scope::ScopeStack;
pub(super) use super::walker_queries::{
    collect_fns_in_file, collect_inherent_impls_in_file, find_drop_impl_in_file,
    has_other_drop_impl_in_file,
};
pub(in crate::ast) use queries::{
    any_in_block, any_in_expr, any_in_file_ctx, any_in_impl, any_in_signature, any_in_type,
    count_calls_in_block, count_calls_in_file, expr_contains_ident, has_call_in_impl,
    has_call_in_unsafe_block, has_loop_early_exit_in_block,
};
pub(crate) use queries::{
    any_in_file, walk_block_prunable, walk_block_prunable_with_ctx, walk_expr_children_prunable,
    walk_expr_prunable,
};

// ============================================================================
// المشّاء الموحّد بوعي السياق (`AstWalker`) لأحداث الـ AST
// ============================================================================

/// سياق اجتياز خفيف يرافق أحداث [`AstWalker`] (عمق `unsafe`، عمق الحلقات، وسياق ماكرو `assert*`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WalkContext {
    pub(crate) unsafe_depth: usize,
    pub(crate) loop_depth: usize,
    pub(crate) mod_depth: usize,
    pub(crate) in_assert_macro: bool,
}

/// إجراء التحكم في الهبوط عند كل حدث في [`AstWalker`] (استمرار، تقليم الشجرة الفرعية، أو إيقاف فوري).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalkAction {
    Continue,
    SkipChildren,
    Break,
}

#[allow(dead_code)]
pub(crate) enum AstEvent<'ast> {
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
    ExprForLoop,
    ExprWhile,
    ExprLoop,
    ExprIf(&'ast ExprIf),
    ExprLet(&'ast ExprLet),
    ExprMatch(&'ast ExprMatch),
    LocalDiverge,
    ExprUnsafe,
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

struct AstWalker<F> {
    matched: bool,
    short_circuit: bool,
    skip_non_executing_macros: bool,
    skip_root_expr: bool,
    macro_depth: usize,
    ctx: WalkContext,
    predicate: F,
}

impl<F> AstWalker<F>
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    fn new_prunable(
        predicate: F,
        initial_ctx: WalkContext,
        short_circuit: bool,
        skip_non_executing_macros: bool,
    ) -> Self {
        Self {
            matched: false,
            short_circuit,
            skip_non_executing_macros,
            skip_root_expr: false,
            macro_depth: 0,
            ctx: initial_ctx,
            predicate,
        }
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

    fn scan_macro_tokens(&mut self, tokens: &proc_macro2::TokenStream) {
        if (self.short_circuit && self.matched)
            || tokens.is_empty()
            || self.macro_depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let depth = self.macro_depth;
        self.macro_depth += 1;

        let _ = walk_macro_tokens_from_depth(tokens, MacroWalkOptions::FULL, depth, &mut |item| {
            match item {
                MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                MacroTokenItem::Block(block) => self.visit_block(block),
                MacroTokenItem::Stmt(stmt) => self.visit_stmt(stmt),
                MacroTokenItem::File(file) => self.visit_file(file),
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
                            self.scan_parse_stream_for_attrs_and_directives(input, depth, false);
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

    fn scan_macro_rules_transcribers(&mut self, tokens: &proc_macro2::TokenStream) {
        if (self.short_circuit && self.matched)
            || tokens.is_empty()
            || self.macro_depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let Some(arms) = parse_macro_rules_arms(tokens) else {
            self.scan_token_stream_for_attrs_and_directives(tokens.clone(), self.macro_depth);
            return;
        };
        let depth = self.macro_depth;
        self.macro_depth += 1;
        for arm in arms {
            if self.short_circuit && self.matched {
                break;
            }
            self.scan_token_stream_for_attrs_and_directives(arm.transcriber, depth);
        }
        self.macro_depth -= 1;
    }

    fn scan_token_stream_for_attrs_and_directives(
        &mut self,
        tokens: proc_macro2::TokenStream,
        depth: usize,
    ) {
        if (self.short_circuit && self.matched)
            || tokens.is_empty()
            || depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let _ = syn::parse::Parser::parse2(
            |input: syn::parse::ParseStream<'_>| {
                self.scan_parse_stream_for_attrs_and_directives(input, depth, true);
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
    ) {
        use syn::ext::IdentExt;

        while !input.is_empty() {
            if self.short_circuit && self.matched {
                break;
            }
            if input.peek(syn::Token![#]) {
                if let Some(attr) = try_parse_attr_from_stream(input) {
                    let _ = self.check(AstEvent::Attribute(&attr));
                }
            } else if input.peek(syn::Token![unsafe]) && input.peek2(syn::token::Brace) {
                let _ = self.check(AstEvent::ExprUnsafe);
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
                self.scan_token_stream_for_attrs_and_directives(group.stream(), depth + 1);
            }
        }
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
        matches!(
            seg.ident.to_string().as_str(),
            "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
        )
    })
}

impl<'ast, F> Visit<'ast> for AstWalker<F>
where
    F: FnMut(AstEvent<'_>, WalkContext) -> WalkAction,
{
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if self.check(AstEvent::Attribute(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_attribute(self, node);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        if self.check(AstEvent::Block(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_block(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if self.check(AstEvent::Stmt(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_stmt(self, node);
    }

    fn visit_item(&mut self, node: &'ast Item) {
        if self.check(AstEvent::Item(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if self.short_circuit && self.matched {
            return;
        }
        if self.skip_root_expr {
            self.skip_root_expr = false;
            visit::visit_expr(self, node);
            return;
        }
        if self.check(AstEvent::Expr(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.check(AstEvent::ItemStruct(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if self.check(AstEvent::ItemEnum(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        if self.check(AstEvent::ItemUnion(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_union(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if self.check(AstEvent::ItemType(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_type(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if self.check(AstEvent::ItemTrait(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        if self.check(AstEvent::ItemTraitAlias(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_trait_alias(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if self.check(AstEvent::ItemImpl(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if self.check(AstEvent::ItemFn(node)) != WalkAction::Continue {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_item_fn(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if self.short_circuit && self.matched {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_impl_item_fn(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if self.short_circuit && self.matched {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_trait_item_fn(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        if self.check(AstEvent::ExprClosure(node)) != WalkAction::Continue {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_expr_closure(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if self.check(AstEvent::ItemConst(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if self.check(AstEvent::ItemMod(node)) != WalkAction::Continue {
            return;
        }
        self.ctx.mod_depth += 1;
        visit::visit_item_mod(self, node);
        self.ctx.mod_depth -= 1;
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        if self.check(AstEvent::ItemForeignMod(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if self.check(AstEvent::ItemMacro(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if self.check(AstEvent::ItemStatic(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        if self.check(AstEvent::ItemExternCrate(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if self.check(AstEvent::ItemUse(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_use(self, node);
    }

    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        let _ = self.check(AstEvent::Ident(node));
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if self.check(AstEvent::Path(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.check(AstEvent::Macro(node)) != WalkAction::Continue {
            return;
        }
        if self.skip_non_executing_macros && is_non_executing_builtin_macro(&node.path) {
            return;
        }
        visit::visit_macro(self, node);
        if !(self.short_circuit && self.matched) {
            if node.path.is_ident("macro_rules") {
                self.scan_macro_rules_transcribers(&node.tokens);
            } else {
                let prev_assert = self.ctx.in_assert_macro;
                if is_assert_macro_path(&node.path) {
                    self.ctx.in_assert_macro = true;
                }
                self.scan_macro_tokens(&node.tokens);
                self.ctx.in_assert_macro = prev_assert;
            }
        }
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if self.check(AstEvent::Local(node)) != WalkAction::Continue {
            return;
        }
        if node
            .init
            .as_ref()
            .is_some_and(|init| init.diverge.is_some())
            && self.check(AstEvent::LocalDiverge) != WalkAction::Continue
        {
            return;
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if self.check(AstEvent::ExprForLoop) != WalkAction::Continue {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_for_loop(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if self.check(AstEvent::ExprWhile) != WalkAction::Continue {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.check(AstEvent::ExprLoop) != WalkAction::Continue {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        if self.check(AstEvent::ExprIf(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast ExprLet) {
        if self.check(AstEvent::ExprLet(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        if self.check(AstEvent::ExprMatch(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if self.check(AstEvent::ExprUnsafe) != WalkAction::Continue {
            return;
        }
        self.ctx.unsafe_depth += 1;
        visit::visit_expr_unsafe(self, node);
        self.ctx.unsafe_depth -= 1;
    }

    fn visit_expr_async(&mut self, node: &'ast ExprAsync) {
        if self.check(AstEvent::ExprAsync(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_async(self, node);
    }

    fn visit_expr_try_block(&mut self, node: &'ast ExprTryBlock) {
        if self.check(AstEvent::ExprTryBlock(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_try_block(self, node);
    }

    fn visit_expr_const(&mut self, node: &'ast ExprConst) {
        if self.check(AstEvent::ExprConst(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_const(self, node);
    }

    fn visit_expr_block(&mut self, node: &'ast ExprBlock) {
        if self.check(AstEvent::ExprBlock(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_block(self, node);
    }

    fn visit_expr_unary(&mut self, node: &'ast ExprUnary) {
        if self.check(AstEvent::ExprUnary(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_unary(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if self.check(AstEvent::ExprPath(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if self.check(AstEvent::ExprField(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_try(&mut self, node: &'ast ExprTry) {
        if self.check(AstEvent::ExprTry) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_try(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast ExprReturn) {
        if self.check(AstEvent::ExprReturn) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_break(&mut self, node: &'ast ExprBreak) {
        if self.check(AstEvent::ExprBreak) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_break(self, node);
    }

    fn visit_expr_continue(&mut self, node: &'ast ExprContinue) {
        if self.check(AstEvent::ExprContinue) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_continue(self, node);
    }

    fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
        if self.check(AstEvent::ExprLit(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_lit(self, node);
    }

    fn visit_expr_repeat(&mut self, node: &'ast ExprRepeat) {
        if self.check(AstEvent::ExprRepeat(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_repeat(self, node);
    }

    fn visit_expr_reference(&mut self, node: &'ast ExprReference) {
        if self.check(AstEvent::ExprReference(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
        if self.check(AstEvent::ExprCast(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_cast(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if self.check(AstEvent::ExprBinary(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast ExprIndex) {
        if self.check(AstEvent::ExprIndex(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_index(self, node);
    }

    fn visit_expr_range(&mut self, node: &'ast ExprRange) {
        if self.check(AstEvent::ExprRange(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_range(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.check(AstEvent::ExprCall(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.check(AstEvent::ExprMethodCall(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_raw_addr(&mut self, node: &'ast ExprRawAddr) {
        if self.check(AstEvent::ExprRawAddr(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_raw_addr(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        let _ = self.check(AstEvent::LitStr(node));
    }

    fn visit_lifetime(&mut self, node: &'ast Lifetime) {
        let _ = self.check(AstEvent::Lifetime(node));
    }

    fn visit_type_array(&mut self, node: &'ast TypeArray) {
        if self.check(AstEvent::TypeArray(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_type_array(self, node);
    }

    fn visit_type_param_bound(&mut self, node: &'ast TypeParamBound) {
        if self.check(AstEvent::TypeParamBound(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_type_param_bound(self, node);
    }

    fn visit_type_ptr(&mut self, node: &'ast TypePtr) {
        if self.check(AstEvent::TypePtr(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_type_ptr(self, node);
    }
}
