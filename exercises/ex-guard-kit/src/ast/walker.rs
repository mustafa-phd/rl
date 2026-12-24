//! المشّاء الموحّد بوعي السياق (`AstWalker`) لأحداث شجرة الصياغة المجردة (`syn` 2).

use std::ops::ControlFlow;

use proc_macro2::{Delimiter, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprBinary, ExprBreak, ExprCall, ExprCast, ExprClosure, ExprContinue,
    ExprForLoop, ExprIf, ExprIndex, ExprLet, ExprLit, ExprLoop, ExprMatch, ExprMethodCall,
    ExprRange, ExprRawAddr, ExprReference, ExprRepeat, ExprReturn, ExprTry, ExprUnsafe, ExprWhile,
    File, ImplItemFn, ItemConst, ItemEnum, ItemExternCrate, ItemFn, ItemForeignMod, ItemImpl,
    ItemMacro, ItemMod, ItemStatic, ItemStruct, ItemTrait, ItemTraitAlias, ItemType, ItemUnion,
    ItemUse, Lifetime, Local, Macro, Path, Signature, TraitItemFn, Type, TypeArray, TypeParamBound,
    TypePtr,
};

use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroTokenItem, MacroWalkOptions, is_non_executing_builtin_macro,
    parse_macro_rules_arms, try_parse_fallback_as_cast, unsafe_block_start_ident,
    walk_macro_tokens_from_depth,
};
pub(super) use super::scope::ScopeStack;
pub(super) use super::walker_queries::{
    collect_fns_in_file, collect_inherent_impls_in_file, find_drop_impl_in_file,
    has_other_drop_impl_in_file,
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

pub(crate) enum AstEvent<'ast> {
    Attribute(&'ast Attribute),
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
    macro_depth: usize,
    ctx: WalkContext,
    predicate: F,
}

impl<F> AstWalker<F>
where
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    fn new(predicate: F) -> Self {
        Self {
            matched: false,
            short_circuit: true,
            skip_non_executing_macros: false,
            macro_depth: 0,
            ctx: WalkContext::default(),
            predicate,
        }
    }

    fn with_options(predicate: F, short_circuit: bool, skip_non_executing_macros: bool) -> Self {
        Self {
            matched: false,
            short_circuit,
            skip_non_executing_macros,
            macro_depth: 0,
            ctx: WalkContext::default(),
            predicate,
        }
    }

    #[inline]
    fn check<'ast>(&mut self, event: AstEvent<'ast>) -> bool {
        if self.short_circuit && self.matched {
            return true;
        }
        if (self.predicate)(event, self.ctx) && self.short_circuit {
            self.matched = true;
        }
        self.short_circuit && self.matched
    }

    fn scan_macro_tokens(&mut self, tokens: &proc_macro2::TokenStream)
    where
        F: FnMut(AstEvent<'_>, WalkContext) -> bool,
    {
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
                    if self.check(AstEvent::TokenTrees(trees)) {
                        return ControlFlow::Break(());
                    }
                    for (idx, tt) in trees.iter().enumerate() {
                        if self.short_circuit && self.matched {
                            break;
                        }
                        if let Some(attr) = try_parse_attr_at(trees, idx) {
                            let _ = self.check(AstEvent::Attribute(&attr));
                        } else if unsafe_block_start_ident(trees, idx).is_some() {
                            let _ = self.check(AstEvent::ExprUnsafe);
                        } else if let TokenTree::Ident(id) = tt
                            && id == "as"
                            && let Some(cast) = try_parse_fallback_as_cast(trees, idx)
                        {
                            self.visit_expr_cast(&cast);
                        } else if let Some(mac) = try_parse_macro_call_at(trees, idx) {
                            let _ = self.check(AstEvent::Macro(&mac));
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

    fn scan_macro_rules_transcribers(&mut self, tokens: &proc_macro2::TokenStream)
    where
        F: FnMut(AstEvent<'_>, WalkContext) -> bool,
    {
        if (self.short_circuit && self.matched)
            || tokens.is_empty()
            || self.macro_depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let Some(arms) = parse_macro_rules_arms(tokens) else {
            self.scan_token_trees_for_attrs_and_directives(tokens, self.macro_depth);
            return;
        };
        let depth = self.macro_depth;
        self.macro_depth += 1;
        for arm in &arms {
            if self.short_circuit && self.matched {
                break;
            }
            self.scan_token_trees_for_attrs_and_directives(&arm.transcriber, depth);
        }
        self.macro_depth -= 1;
    }

    fn scan_token_trees_for_attrs_and_directives(
        &mut self,
        tokens: &proc_macro2::TokenStream,
        depth: usize,
    ) where
        F: FnMut(AstEvent<'_>, WalkContext) -> bool,
    {
        if (self.short_circuit && self.matched)
            || tokens.is_empty()
            || depth >= MAX_MACRO_RECURSION_DEPTH
        {
            return;
        }
        let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
        for (idx, tt) in trees.iter().enumerate() {
            if self.short_circuit && self.matched {
                break;
            }
            if let Some(attr) = try_parse_attr_at(&trees, idx) {
                let _ = self.check(AstEvent::Attribute(&attr));
            } else if unsafe_block_start_ident(&trees, idx).is_some() {
                let _ = self.check(AstEvent::ExprUnsafe);
            } else if let Some(mac) = try_parse_macro_call_at(&trees, idx) {
                let _ = self.check(AstEvent::Macro(&mac));
            }
            if !(self.short_circuit && self.matched)
                && let TokenTree::Group(group) = tt
            {
                let inner = group.stream();
                self.scan_token_trees_for_attrs_and_directives(&inner, depth + 1);
            }
        }
    }
}

fn try_parse_attr_at(trees: &[TokenTree], idx: usize) -> Option<Attribute> {
    let TokenTree::Punct(hash) = trees.get(idx)? else {
        return None;
    };
    if hash.as_char() != '#' {
        return None;
    }
    match trees.get(idx + 1)? {
        TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket => {
            let mut ts = proc_macro2::TokenStream::new();
            ts.extend([trees[idx].clone(), trees[idx + 1].clone()]);
            syn::parse::Parser::parse2(Attribute::parse_outer, ts)
                .ok()
                .and_then(|mut v| v.pop())
        }
        TokenTree::Punct(bang) if bang.as_char() == '!' => {
            let TokenTree::Group(g) = trees.get(idx + 2)? else {
                return None;
            };
            if g.delimiter() != Delimiter::Bracket {
                return None;
            }
            let mut ts = proc_macro2::TokenStream::new();
            ts.extend([
                trees[idx].clone(),
                trees[idx + 1].clone(),
                trees[idx + 2].clone(),
            ]);
            syn::parse::Parser::parse2(Attribute::parse_inner, ts)
                .ok()
                .and_then(|mut v| v.pop())
        }
        _ => None,
    }
}

fn try_parse_macro_call_at(trees: &[TokenTree], idx: usize) -> Option<Macro> {
    let TokenTree::Ident(_) = trees.get(idx)? else {
        return None;
    };
    let TokenTree::Punct(bang) = trees.get(idx + 1)? else {
        return None;
    };
    if bang.as_char() != '!' {
        return None;
    }
    let TokenTree::Group(_) = trees.get(idx + 2)? else {
        return None;
    };
    let mut ts = proc_macro2::TokenStream::new();
    ts.extend([
        trees[idx].clone(),
        trees[idx + 1].clone(),
        trees[idx + 2].clone(),
    ]);
    syn::parse2::<Macro>(ts).ok()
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
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if self.check(AstEvent::Attribute(node)) {
            return;
        }
        visit::visit_attribute(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.check(AstEvent::ItemStruct(node)) {
            return;
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if self.check(AstEvent::ItemEnum(node)) {
            return;
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        if self.check(AstEvent::ItemUnion(node)) {
            return;
        }
        visit::visit_item_union(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if self.check(AstEvent::ItemType(node)) {
            return;
        }
        visit::visit_item_type(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if self.check(AstEvent::ItemTrait(node)) {
            return;
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        if self.check(AstEvent::ItemTraitAlias(node)) {
            return;
        }
        visit::visit_item_trait_alias(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if self.check(AstEvent::ItemImpl(node)) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if self.check(AstEvent::ItemFn(node)) {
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
        if self.short_circuit && self.matched {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_expr_closure(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if self.check(AstEvent::ItemConst(node)) {
            return;
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if self.check(AstEvent::ItemMod(node)) {
            return;
        }
        self.ctx.mod_depth += 1;
        visit::visit_item_mod(self, node);
        self.ctx.mod_depth -= 1;
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        if self.check(AstEvent::ItemForeignMod(node)) {
            return;
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if self.check(AstEvent::ItemMacro(node)) {
            return;
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if self.check(AstEvent::ItemStatic(node)) {
            return;
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        if self.check(AstEvent::ItemExternCrate(node)) {
            return;
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if self.check(AstEvent::ItemUse(node)) {
            return;
        }
        visit::visit_item_use(self, node);
    }

    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        let _ = self.check(AstEvent::Ident(node));
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if self.check(AstEvent::Path(node)) {
            return;
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.check(AstEvent::Macro(node)) {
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
        if self.check(AstEvent::Local(node)) {
            return;
        }
        if node
            .init
            .as_ref()
            .is_some_and(|init| init.diverge.is_some())
            && self.check(AstEvent::LocalDiverge)
        {
            return;
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if self.check(AstEvent::ExprForLoop) {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_for_loop(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if self.check(AstEvent::ExprWhile) {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.check(AstEvent::ExprLoop) {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        if self.check(AstEvent::ExprIf(node)) {
            return;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast ExprLet) {
        if self.check(AstEvent::ExprLet(node)) {
            return;
        }
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        if self.check(AstEvent::ExprMatch(node)) {
            return;
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if self.check(AstEvent::ExprUnsafe) {
            return;
        }
        self.ctx.unsafe_depth += 1;
        visit::visit_expr_unsafe(self, node);
        self.ctx.unsafe_depth -= 1;
    }

    fn visit_expr_try(&mut self, node: &'ast ExprTry) {
        if self.check(AstEvent::ExprTry) {
            return;
        }
        visit::visit_expr_try(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast ExprReturn) {
        if self.check(AstEvent::ExprReturn) {
            return;
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_break(&mut self, node: &'ast ExprBreak) {
        if self.check(AstEvent::ExprBreak) {
            return;
        }
        visit::visit_expr_break(self, node);
    }

    fn visit_expr_continue(&mut self, node: &'ast ExprContinue) {
        if self.check(AstEvent::ExprContinue) {
            return;
        }
        visit::visit_expr_continue(self, node);
    }

    fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
        if self.check(AstEvent::ExprLit(node)) {
            return;
        }
        visit::visit_expr_lit(self, node);
    }

    fn visit_expr_repeat(&mut self, node: &'ast ExprRepeat) {
        if self.check(AstEvent::ExprRepeat(node)) {
            return;
        }
        visit::visit_expr_repeat(self, node);
    }

    fn visit_expr_reference(&mut self, node: &'ast ExprReference) {
        if self.check(AstEvent::ExprReference(node)) {
            return;
        }
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
        if self.check(AstEvent::ExprCast(node)) {
            return;
        }
        visit::visit_expr_cast(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if self.check(AstEvent::ExprBinary(node)) {
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast ExprIndex) {
        if self.check(AstEvent::ExprIndex(node)) {
            return;
        }
        visit::visit_expr_index(self, node);
    }

    fn visit_expr_range(&mut self, node: &'ast ExprRange) {
        if self.check(AstEvent::ExprRange(node)) {
            return;
        }
        visit::visit_expr_range(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.check(AstEvent::ExprCall(node)) {
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.check(AstEvent::ExprMethodCall(node)) {
            return;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_raw_addr(&mut self, node: &'ast ExprRawAddr) {
        if self.check(AstEvent::ExprRawAddr(node)) {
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
        if self.check(AstEvent::TypeArray(node)) {
            return;
        }
        visit::visit_type_array(self, node);
    }

    fn visit_type_param_bound(&mut self, node: &'ast TypeParamBound) {
        if self.check(AstEvent::TypeParamBound(node)) {
            return;
        }
        visit::visit_type_param_bound(self, node);
    }

    fn visit_type_ptr(&mut self, node: &'ast TypePtr) {
        if self.check(AstEvent::TypePtr(node)) {
            return;
        }
        visit::visit_type_ptr(self, node);
    }
}

// ============================================================================
// دوال الاستعلام القياسية وبوعي السياق فوق `AstWalker`
// ============================================================================

pub(crate) fn any_in_file<F>(file: &File, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(|ev, _| predicate(ev));
    walker.visit_file(file);
    walker.matched
}

pub(super) fn any_in_file_ctx<F>(file: &File, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_file(file);
    walker.matched
}

pub(super) fn any_in_type<F>(ty: &Type, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(|ev, _| predicate(ev));
    walker.visit_type(ty);
    walker.matched
}

pub(super) fn any_in_block<F>(block: &Block, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(|ev, _| predicate(ev));
    walker.visit_block(block);
    walker.matched
}

pub(super) fn any_in_block_ctx<F>(block: &Block, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>, WalkContext) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_block(block);
    walker.matched
}

pub(super) fn any_in_impl<F>(item: &ItemImpl, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(|ev, _| predicate(ev));
    walker.visit_item_impl(item);
    walker.matched
}

pub(super) fn any_in_signature<F>(sig: &Signature, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(|ev, _| predicate(ev));
    walker.visit_signature(sig);
    walker.matched
}

pub(super) fn any_in_expr<F>(expr: &Expr, mut predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(|ev, _| predicate(ev));
    walker.visit_expr(expr);
    walker.matched
}

pub(super) fn expr_contains_ident(expr: &Expr, ident: &str) -> bool {
    any_in_expr(expr, |ev| matches!(ev, AstEvent::Ident(id) if id == ident))
}

fn expr_call_matches(node: &ExprCall, callee: &str) -> bool {
    matches!(
        node.func.as_ref(),
        Expr::Path(ep)
            if ep
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == callee)
    )
}

fn count_token_tree_calls(trees: &[TokenTree], callee: &str) -> usize {
    let mut count = 0;
    for (idx, tt) in trees.iter().enumerate() {
        if let TokenTree::Ident(ident) = tt
            && ident == callee
        {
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

fn event_call_count(ev: AstEvent<'_>, callee: &str) -> usize {
    match ev {
        AstEvent::ExprCall(ec) if expr_call_matches(ec, callee) => 1,
        AstEvent::ExprMethodCall(mc) if mc.method == callee => 1,
        AstEvent::TokenTrees(trees) => count_token_tree_calls(trees, callee),
        _ => 0,
    }
}

/// يحسب عدد استدعاءات `callee` (دالة أو أسلوب أو داخل ماكرو تنفيذي) داخل كتلة عبر `AstWalker`.
pub(super) fn count_calls_in_block(block: &Block, callee: &str) -> usize {
    let mut count = 0usize;
    let mut walker = AstWalker::with_options(
        |ev, _| {
            count += event_call_count(ev, callee);
            false
        },
        false,
        true,
    );
    walker.visit_block(block);
    count
}

/// يحسب عدد استدعاءات `callee` داخل ملف كامل عبر `AstWalker`.
pub(super) fn count_calls_in_file(file: &File, callee: &str) -> usize {
    let mut count = 0usize;
    let mut walker = AstWalker::with_options(
        |ev, _| {
            count += event_call_count(ev, callee);
            false
        },
        false,
        true,
    );
    walker.visit_file(file);
    count
}

/// يتحقق من وجود استدعاء لـ `callee` داخل كتلة `impl` عبر `AstWalker`.
pub(super) fn has_call_in_impl(item: &ItemImpl, callee: &str) -> bool {
    let mut walker = AstWalker::with_options(|ev, _| event_call_count(ev, callee) > 0, true, true);
    walker.visit_item_impl(item);
    walker.matched
}

/// يتحقق من وجود استدعاء لـ `callee` داخل كتلة `unsafe { ... }` فعلية عبر `AstWalker` بوعي `unsafe_depth`.
pub(super) fn has_call_in_unsafe_block(block: &Block, callee: &str) -> bool {
    let mut walker = AstWalker::with_options(
        |ev, ctx| ctx.unsafe_depth > 0 && event_call_count(ev, callee) > 0,
        true,
        true,
    );
    walker.visit_block(block);
    walker.matched
}

/// يتحقق من وجود خروج مبكر (`return` أو `break` أو `continue` أو `?`) داخل حلقة عبر `AstWalker`.
pub(super) fn has_loop_early_exit_in_block(block: &Block) -> bool {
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
