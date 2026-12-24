//! المشّاء الموحّد قصير الدائرة (`AstWalker`) والجامعات ذات الحالة ومكدس النطاقات الخالي من النسخ (`ScopeStack`).

use std::ops::{ControlFlow, Deref, DerefMut};

use proc_macro2::{Delimiter, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprBinary, ExprCall, ExprCast, ExprForLoop, ExprIndex, ExprLoop,
    ExprMatch, ExprMethodCall, ExprRawAddr, ExprUnsafe, ExprWhile, File, ImplItem, ImplItemFn,
    ItemFn, ItemForeignMod, ItemImpl, ItemMacro, ItemStatic, ItemStruct, ItemTrait, ItemUse,
    Lifetime, Macro, Path, Signature, TraitItemFn, Type, TypeParamBound,
};

use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroTokenItem, MacroWalkOptions, try_parse_fallback_as_cast,
    walk_macro_tokens,
};
use super::{FnBody, ImplQuery, type_root_ident};

// ============================================================================
// مكدس النطاقات الخالي من النسخ مع حارس RAII (`ScopeStack` / `ScopeGuard`)
// ============================================================================

/// مكدس نطاقات بإضافة فقط (append-only) لتتبّع الارتباطات النشطة أو المظلَّلة `(name, value)`
/// دون أي نسخ للـ `Vec` عند دخول الكتل المتداخلة.
pub(super) struct ScopeStack<T = bool> {
    entries: Vec<(String, T)>,
    scope_checkpoints: Vec<usize>,
}

impl<T> Default for ScopeStack<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            scope_checkpoints: Vec::new(),
        }
    }
}

/// حارس RAII يقتطع [`ScopeStack`] عند الخروج من النطاق في زمن O(1) حتى مع العودة المبكرة.
pub(super) struct ScopeGuard<'a, T = bool> {
    stack: &'a mut ScopeStack<T>,
    checkpoint: usize,
}

impl<T> ScopeStack<T> {
    pub(super) fn new() -> Self {
        Self {
            entries: Vec::new(),
            scope_checkpoints: vec![0],
        }
    }

    /// يفتح نطاقًا متداخلًا جديدًا يعيد الحالة تلقائيًا عند سقوط [`ScopeGuard`].
    pub(super) fn push_scope(&mut self) -> ScopeGuard<'_, T> {
        let checkpoint = self.entries.len();
        self.scope_checkpoints.push(checkpoint);
        ScopeGuard {
            stack: self,
            checkpoint,
        }
    }

    fn current_checkpoint(&self) -> usize {
        self.scope_checkpoints.last().copied().unwrap_or(0)
    }

    /// يسجّل ربطًا جديدًا في قمة المكدس.
    pub(super) fn bind(&mut self, name: String, value: T) {
        self.entries.push((name, value));
    }
}

impl<T: Copy> ScopeStack<T> {
    /// يحدّث قيمة متغيّر مُعاد تعيينه (`Expr::Assign`):
    /// - إن كان الربط في النطاق الحالي، يحدّثه في مكانه دائمًا.
    /// - إن كان الربط في نطاق خارجي وقرّرت الدالة `should_update_outer(old, new)` نفوذ التحديث،
    ///   يحدّثه في مكانه؛ وإلا يضيف تظليلًا موضعيًا داخل النطاق الحالي.
    pub(super) fn assign_with<F>(&mut self, name: &str, value: T, should_update_outer: F)
    where
        F: FnOnce(T, T) -> bool,
    {
        let current_cp = self.current_checkpoint();
        if let Some((idx, (_, entry_val))) = self
            .entries
            .iter_mut()
            .enumerate()
            .rev()
            .find(|(_, (entry_name, _))| entry_name == name)
        {
            if idx >= current_cp || should_update_outer(*entry_val, value) {
                *entry_val = value;
            } else {
                self.entries.push((name.to_string(), value));
            }
        } else {
            self.entries.push((name.to_string(), value));
        }
    }

    /// يستعلم عن أحدث قيمة مسجّلة للمعرّف في المكدس.
    pub(super) fn lookup(&self, ident: &proc_macro2::Ident) -> Option<T> {
        for (entry_name, value) in self.entries.iter().rev() {
            if ident == entry_name {
                return Some(*value);
            }
        }
        None
    }
}

impl ScopeStack<bool> {
    /// يحدّث حالة التلوّث الثنائية لمتغيّر مُعاد تعيينه (`Expr::Assign`).
    pub(super) fn assign(&mut self, name: &str, active: bool) {
        self.assign_with(name, active, |_, new_active| new_active);
    }

    /// يتحقق مما إذا كان المعرّف نشطًا حاليًا وفق أحدث ربط غير مظلَّل في المكدس.
    pub(super) fn is_ident_active(&self, ident: &proc_macro2::Ident) -> bool {
        self.lookup(ident).unwrap_or(false)
    }
}

impl<T> Deref for ScopeGuard<'_, T> {
    type Target = ScopeStack<T>;

    fn deref(&self) -> &Self::Target {
        self.stack
    }
}

impl<T> DerefMut for ScopeGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.stack
    }
}

impl<T> Drop for ScopeGuard<'_, T> {
    fn drop(&mut self) {
        self.stack.entries.truncate(self.checkpoint);
        self.stack.scope_checkpoints.pop();
    }
}

// ============================================================================
// المشّاء الموحّد قصير الدائرة (`AstWalker`) لأحداث الـ AST عديمة الحالة
// ============================================================================

pub(super) enum AstEvent<'ast> {
    Attribute(&'ast Attribute),
    ItemStruct(&'ast ItemStruct),
    ItemTrait(&'ast ItemTrait),
    ItemImpl(&'ast ItemImpl),
    ItemFn(&'ast ItemFn),
    ItemForeignMod(&'ast ItemForeignMod),
    ItemMacro(&'ast ItemMacro),
    ItemStatic,
    ItemUse(&'ast ItemUse),
    Ident(&'ast proc_macro2::Ident),
    Path(&'ast Path),
    Macro(&'ast Macro),
    ExprForLoop,
    ExprWhile,
    ExprLoop,
    ExprIf,
    ExprMatch(&'ast ExprMatch),
    ExprUnsafe,
    ExprCast(&'ast ExprCast),
    ExprBinary(&'ast ExprBinary),
    ExprIndex(&'ast ExprIndex),
    ExprCall(&'ast ExprCall),
    ExprMethodCall(&'ast ExprMethodCall),
    ExprRawAddr(&'ast ExprRawAddr),
    LitStr(&'ast syn::LitStr),
    LitByteStr(&'ast syn::LitByteStr),
    Lifetime(&'ast Lifetime),
    TypeParamBound(&'ast TypeParamBound),
}

struct AstWalker<F> {
    matched: bool,
    macro_depth: usize,
    predicate: F,
}

impl<F> AstWalker<F> {
    fn new(predicate: F) -> Self {
        Self {
            matched: false,
            macro_depth: 0,
            predicate,
        }
    }

    #[inline]
    fn check<'ast>(&mut self, event: AstEvent<'ast>) -> bool
    where
        F: FnMut(AstEvent<'_>) -> bool,
    {
        if !self.matched && (self.predicate)(event) {
            self.matched = true;
        }
        self.matched
    }

    fn scan_macro_tokens(&mut self, tokens: &proc_macro2::TokenStream)
    where
        F: FnMut(AstEvent<'_>) -> bool,
    {
        if self.matched || tokens.is_empty() || self.macro_depth >= MAX_MACRO_RECURSION_DEPTH {
            return;
        }
        self.macro_depth += 1;

        if let Ok(expr) = syn::parse2::<Expr>(tokens.clone()) {
            self.visit_expr(&expr);
        } else if let Ok(block) = syn::parse2::<Block>(tokens.clone()) {
            self.visit_block(&block);
        } else if let Ok(file) = syn::parse2::<File>(tokens.clone()) {
            self.visit_file(&file);
        } else {
            let _ = walk_macro_tokens(
                tokens,
                MacroWalkOptions {
                    parse_stmts: true,
                    fallback_chunks_and_trees: true,
                },
                &mut |item| {
                    match item {
                        MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                        MacroTokenItem::Stmt(stmt) => self.visit_stmt(stmt),
                        MacroTokenItem::TokenTrees(trees) => {
                            for (idx, tt) in trees.iter().enumerate() {
                                if self.matched {
                                    break;
                                }
                                if let TokenTree::Ident(id) = tt {
                                    if id == "unsafe"
                                        && matches!(
                                            trees.get(idx + 1),
                                            Some(TokenTree::Group(g))
                                                if g.delimiter() == Delimiter::Brace
                                        )
                                    {
                                        let _ = self.check(AstEvent::ExprUnsafe);
                                    } else if id == "as"
                                        && let Some(cast) = try_parse_fallback_as_cast(trees, idx)
                                    {
                                        self.visit_expr_cast(&cast);
                                    }
                                }
                            }
                        }
                    }
                    if self.matched {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                },
            );
        }

        self.macro_depth -= 1;
    }
}

impl<'ast, F> Visit<'ast> for AstWalker<F>
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if self.matched || self.check(AstEvent::Attribute(node)) {
            return;
        }
        visit::visit_attribute(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.matched || self.check(AstEvent::ItemStruct(node)) {
            return;
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if self.matched || self.check(AstEvent::ItemTrait(node)) {
            return;
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if self.matched || self.check(AstEvent::ItemImpl(node)) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if self.matched || self.check(AstEvent::ItemFn(node)) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        if self.matched || self.check(AstEvent::ItemForeignMod(node)) {
            return;
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if self.matched || self.check(AstEvent::ItemMacro(node)) {
            return;
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if self.matched || self.check(AstEvent::ItemStatic) {
            return;
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if self.matched || self.check(AstEvent::ItemUse(node)) {
            return;
        }
        visit::visit_item_use(self, node);
    }

    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        let _ = self.check(AstEvent::Ident(node));
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if self.matched || self.check(AstEvent::Path(node)) {
            return;
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.matched || self.check(AstEvent::Macro(node)) {
            return;
        }
        visit::visit_macro(self, node);
        if !self.matched && !node.path.is_ident("macro_rules") {
            self.scan_macro_tokens(&node.tokens);
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if self.matched || self.check(AstEvent::ExprForLoop) {
            return;
        }
        visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if self.matched || self.check(AstEvent::ExprWhile) {
            return;
        }
        visit::visit_expr_while(self, node);
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.matched || self.check(AstEvent::ExprLoop) {
            return;
        }
        visit::visit_expr_loop(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if self.matched || self.check(AstEvent::ExprIf) {
            return;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        if self.matched || self.check(AstEvent::ExprMatch(node)) {
            return;
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if self.matched || self.check(AstEvent::ExprUnsafe) {
            return;
        }
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
        if self.matched || self.check(AstEvent::ExprCast(node)) {
            return;
        }
        visit::visit_expr_cast(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if self.matched || self.check(AstEvent::ExprBinary(node)) {
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast ExprIndex) {
        if self.matched || self.check(AstEvent::ExprIndex(node)) {
            return;
        }
        visit::visit_expr_index(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.matched || self.check(AstEvent::ExprCall(node)) {
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.matched || self.check(AstEvent::ExprMethodCall(node)) {
            return;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_raw_addr(&mut self, node: &'ast ExprRawAddr) {
        if self.matched || self.check(AstEvent::ExprRawAddr(node)) {
            return;
        }
        visit::visit_expr_raw_addr(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        let _ = self.check(AstEvent::LitStr(node));
    }

    fn visit_lit_byte_str(&mut self, node: &'ast syn::LitByteStr) {
        let _ = self.check(AstEvent::LitByteStr(node));
    }

    fn visit_lifetime(&mut self, node: &'ast Lifetime) {
        let _ = self.check(AstEvent::Lifetime(node));
    }

    fn visit_type_param_bound(&mut self, node: &'ast TypeParamBound) {
        if self.matched || self.check(AstEvent::TypeParamBound(node)) {
            return;
        }
        visit::visit_type_param_bound(self, node);
    }
}

pub(super) fn any_in_file<F>(file: &File, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_file(file);
    walker.matched
}

pub(super) fn any_in_block<F>(block: &Block, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_block(block);
    walker.matched
}

pub(super) fn any_in_impl<F>(item: &ItemImpl, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_item_impl(item);
    walker.matched
}

pub(super) fn any_in_signature<F>(sig: &Signature, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_signature(sig);
    walker.matched
}

pub(super) fn any_in_type<F>(ty: &Type, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_type(ty);
    walker.matched
}

pub(super) fn any_in_expr<F>(expr: &Expr, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_expr(expr);
    walker.matched
}

pub(super) fn expr_contains_ident(expr: &Expr, ident: &str) -> bool {
    any_in_expr(expr, |ev| matches!(ev, AstEvent::Ident(id) if id == ident))
}

// ============================================================================
// الجامعات والزوّار ذوو الحالة المحدّدة (صفر نسخ لعقد الـ AST)
// ============================================================================

pub(super) struct FnCollector<'q, 'ast> {
    pub(super) target: &'q str,
    pub(super) found: Vec<FnBody<'ast>>,
}

impl<'ast> Visit<'ast> for FnCollector<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if node.sig.ident == self.target {
            self.found.push(FnBody {
                vis: Some(&node.vis),
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block: &node.block,
            });
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if node.sig.ident == self.target {
            self.found.push(FnBody {
                vis: Some(&node.vis),
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block: &node.block,
            });
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if node.sig.ident == self.target
            && let Some(block) = &node.default
        {
            self.found.push(FnBody {
                vis: None,
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block,
            });
        }
        visit::visit_trait_item_fn(self, node);
    }
}

pub(super) struct InherentImplCollector<'q, 'ast> {
    pub(super) target: &'q str,
    pub(super) found: Vec<ImplQuery<'ast>>,
}

impl<'ast> Visit<'ast> for InherentImplCollector<'_, 'ast> {
    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if node.trait_.is_none() && type_root_ident(&node.self_ty).as_deref() == Some(self.target) {
            self.found.push(ImplQuery { item: node });
        }
        visit::visit_item_impl(self, node);
    }
}

pub(super) struct DropImplCollector<'q, 'ast> {
    pub(super) target: Option<&'q str>,
    pub(super) excluded: Option<&'q str>,
    pub(super) found_body: Option<FnBody<'ast>>,
    pub(super) found_other: bool,
}

impl<'ast> Visit<'ast> for DropImplCollector<'_, 'ast> {
    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if let Some((_, trait_path, _)) = &node.trait_
            && trait_path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "Drop")
            && let Some(self_name) = type_root_ident(&node.self_ty)
        {
            if let Some(target) = self.target
                && self_name == target
                && self.found_body.is_none()
            {
                for item in &node.items {
                    if let ImplItem::Fn(m) = item
                        && m.sig.ident == "drop"
                    {
                        self.found_body = Some(FnBody {
                            vis: Some(&m.vis),
                            sig: Some(&m.sig),
                            attrs: &m.attrs,
                            block: &m.block,
                        });
                        break;
                    }
                }
            }
            if let Some(excluded) = self.excluded
                && self_name != excluded
            {
                self.found_other = true;
            }
        }
        visit::visit_item_impl(self, node);
    }
}

pub(super) struct CallCounter<'a> {
    pub(super) callee: &'a str,
    pub(super) count: usize,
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

impl<'ast> Visit<'ast> for CallCounter<'_> {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if expr_call_matches(node, self.callee) {
            self.count += 1;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == self.callee {
            self.count += 1;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let _ = walk_macro_tokens(
            &node.tokens,
            MacroWalkOptions {
                parse_stmts: true,
                fallback_chunks_and_trees: true,
            },
            &mut |item| {
                match item {
                    MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                    MacroTokenItem::Stmt(stmt) => self.visit_stmt(stmt),
                    MacroTokenItem::TokenTrees(trees) => {
                        self.count += count_token_tree_calls(trees, self.callee);
                    }
                }
                ControlFlow::Continue(())
            },
        );
        visit::visit_macro(self, node);
    }
}

pub(super) struct UnsafeBlockCallFinder<'a> {
    pub(super) callee: &'a str,
    pub(super) unsafe_depth: usize,
    pub(super) found: bool,
}

impl<'ast> Visit<'ast> for UnsafeBlockCallFinder<'_> {
    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if self.found {
            return;
        }
        self.unsafe_depth += 1;
        visit::visit_expr_unsafe(self, node);
        self.unsafe_depth -= 1;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if self.found {
            return;
        }
        let prev = self.unsafe_depth;
        self.unsafe_depth = 0;
        visit::visit_item_fn(self, node);
        self.unsafe_depth = prev;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if self.found {
            return;
        }
        let prev = self.unsafe_depth;
        self.unsafe_depth = 0;
        visit::visit_impl_item_fn(self, node);
        self.unsafe_depth = prev;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if self.found {
            return;
        }
        let prev = self.unsafe_depth;
        self.unsafe_depth = 0;
        visit::visit_trait_item_fn(self, node);
        self.unsafe_depth = prev;
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        if self.found {
            return;
        }
        let prev = self.unsafe_depth;
        self.unsafe_depth = 0;
        visit::visit_expr_closure(self, node);
        self.unsafe_depth = prev;
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.found {
            return;
        }
        if self.unsafe_depth > 0 && expr_call_matches(node, self.callee) {
            self.found = true;
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.found {
            return;
        }
        if self.unsafe_depth > 0 && node.method == self.callee {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.found {
            return;
        }
        let _ = walk_macro_tokens(
            &node.tokens,
            MacroWalkOptions {
                parse_stmts: true,
                fallback_chunks_and_trees: true,
            },
            &mut |item| {
                match item {
                    MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                    MacroTokenItem::Stmt(stmt) => self.visit_stmt(stmt),
                    MacroTokenItem::TokenTrees(trees) => {
                        if self.unsafe_depth > 0 && count_token_tree_calls(trees, self.callee) > 0 {
                            self.found = true;
                        }
                    }
                }
                if self.found {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        if !self.found {
            visit::visit_macro(self, node);
        }
    }
}

pub(super) struct LoopEarlyExitFinder {
    pub(super) loop_depth: usize,
    pub(super) found: bool,
}

impl<'ast> Visit<'ast> for LoopEarlyExitFinder {
    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if self.found {
            return;
        }
        self.loop_depth += 1;
        visit::visit_expr_for_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if self.found {
            return;
        }
        self.loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.found {
            return;
        }
        self.loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if self.loop_depth > 0 {
            self.found = true;
            return;
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_break(&mut self, node: &'ast syn::ExprBreak) {
        if self.loop_depth > 0 {
            self.found = true;
            return;
        }
        visit::visit_expr_break(self, node);
    }
}

fn unwrap_paren_group(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn expr_is_shared_slice_borrow_of(expr: &Expr, source_idents: &[&str]) -> bool {
    let Expr::Reference(er) = unwrap_paren_group(expr) else {
        return false;
    };
    if er.mutability.is_some() {
        return false;
    }
    let Expr::Index(ix) = unwrap_paren_group(&er.expr) else {
        return false;
    };
    let base_ok = super::expr_plain_ident(&ix.expr)
        .is_some_and(|id| source_idents.iter().any(|&src| id == src));
    let index_is_range = matches!(unwrap_paren_group(&ix.index), Expr::Range(_));
    base_ok && index_is_range
}

struct SliceBorrowAssertFinder<'a, 's> {
    source_idents: &'a [&'a str],
    bound_locals: &'s mut ScopeStack,
    found: &'s mut bool,
}

impl<'a> SliceBorrowAssertFinder<'a, '_> {
    fn with_scoped(&mut self, f: impl FnOnce(&mut SliceBorrowAssertFinder<'a, '_>)) {
        let mut guard = self.bound_locals.push_scope();
        let mut inner = SliceBorrowAssertFinder {
            source_idents: self.source_idents,
            bound_locals: &mut guard,
            found: self.found,
        };
        f(&mut inner);
    }
}

impl<'ast> Visit<'ast> for SliceBorrowAssertFinder<'_, '_> {
    fn visit_block(&mut self, node: &'ast Block) {
        if *self.found {
            return;
        }
        self.with_scoped(|inner| visit::visit_block(inner, node));
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        if *self.found {
            return;
        }
        self.with_scoped(|inner| {
            let mut names = Vec::new();
            super::collect_pat_idents(&node.pat, &mut names);
            for name in names {
                inner.bound_locals.bind(name, false);
            }
            visit::visit_arm(inner, node);
        });
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        if *self.found {
            return;
        }
        self.with_scoped(|inner| {
            let mut names = Vec::new();
            for pat in &node.inputs {
                super::collect_pat_idents(pat, &mut names);
            }
            for name in names {
                inner.bound_locals.bind(name, false);
            }
            inner.visit_expr(&node.body);
        });
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if *self.found {
            return;
        }
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if *self.found {
                return;
            }
            if let Some((_, diverge)) = &init.diverge {
                self.with_scoped(|inner| inner.visit_expr(diverge));
                if *self.found {
                    return;
                }
            }
        }
        let binds_slice = node
            .init
            .as_ref()
            .is_some_and(|init| expr_is_shared_slice_borrow_of(&init.expr, self.source_idents));
        let mut names = Vec::new();
        super::collect_pat_idents(&node.pat, &mut names);
        for name in names {
            self.bound_locals.bind(name, binds_slice);
        }
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if *self.found {
            return;
        }
        self.visit_expr(&node.right);
        if *self.found {
            return;
        }
        if let Some(id) = super::expr_plain_ident(&node.left) {
            let is_slice = expr_is_shared_slice_borrow_of(&node.right, self.source_idents);
            self.bound_locals.assign(&id.to_string(), is_slice);
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if *self.found {
            return;
        }
        if node
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "assert_eq")
        {
            let _ = walk_macro_tokens(
                &node.tokens,
                MacroWalkOptions {
                    parse_stmts: false,
                    fallback_chunks_and_trees: false,
                },
                &mut |item| {
                    if let MacroTokenItem::Expr(expr) = item {
                        let uses_bound = any_in_expr(expr, |ev| {
                            matches!(
                                ev,
                                AstEvent::Path(p)
                                    if p.get_ident()
                                        .is_some_and(|id| self.bound_locals.is_ident_active(id))
                            )
                        });
                        if uses_bound {
                            *self.found = true;
                            return ControlFlow::Break(());
                        }
                    }
                    ControlFlow::Continue(())
                },
            );
            if *self.found {
                return;
            }
        }
        visit::visit_macro(self, node);
    }
}

/// يتحقق من أن الكتلة تنشئ ربطًا لاستعارة شريحة مشتركة من أحد المعرّفات في `source_idents`
/// (مثل `let prefix = &r[..4];` أو `let p = &log[0..4];`) وتستخدم ذلك المتغيّر المربوط
/// داخل استدعاء `assert_eq!` ضمن نطاقه النشط.
pub(super) fn block_has_shared_slice_borrow_in_assert_eq(
    block: &Block,
    source_idents: &[&str],
) -> bool {
    if source_idents.is_empty() {
        return false;
    }
    let mut bound_locals = ScopeStack::new();
    let mut found = false;
    let mut finder = SliceBorrowAssertFinder {
        source_idents,
        bound_locals: &mut bound_locals,
        found: &mut found,
    };
    finder.visit_block(block);
    found
}
