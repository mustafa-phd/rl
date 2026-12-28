//! مدقّق أنماط ضغط الشيفرة (Anti-Golfing AST Hooks — Wave 24B + Wave 28C) عبر `syn` 2 AST وبيانات الأسطر (`Span`):
//! - `anti_golfing_single_line_match`: تعبير `match` بذراعين أو أكثر على سطر واحد.
//! - `anti_golfing_multi_stmt_block`: كتلة أو إغلاق يحتوي على عبارتين أو أكثر على سطر واحد.
//! - `anti_golfing_compressed_if_else`: تعبير `if`/`else` مضغوط على سطر واحد بفرع متعدد العبارات أو سلسلة `else if` أو فواصل منقوطة.
//! - `anti_golfing_compressed_impl_trait`: `impl` أو `trait` غير فارغ مضغوط على سطر واحد.
//! - `anti_golfing_compressed_item`: دالة متعددة العبارات أو `struct` بثلاثة حقول أو `enum` بثلاثة متغيرات على سطر واحد.
//! - `anti_golfing_tuple_golf`: فهرسة صفّ حرفي `(e1, e2).N` أو وجود إسناد داخل عنصر صفّ.
//! - `anti_golfing_bool_let_else`: حارس `let true/false = ... else { ... }` على سطر واحد (Rule A).
//! - `anti_golfing_then_some_guard`: سلسلة حراسة `.then_some(())` أو `(!(...)).then_some(...)` (Rule B).
//! - `anti_golfing_single_line_for` / `anti_golfing_semicolon_closure`: حلقة `for` على سطر واحد أو إغلاق بكتلة ذات فاصلة منقوطة على سطر واحد (Rule C).
//! - `anti_golfing_multi_mut_tuple`: تهيئة صفّية تعرّف متغيّرين `mut` أو أكثر في سطر واحد (Rule D).

mod predicates;

use std::collections::HashSet;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, walk_expanded_items,
};
use ex_ast_core::shared::{last_type_ident, unwrap_expr_parens_groups};
use predicates::{
    expr_is_assign_or_compound, is_compressed_if_else, is_destructuring_tuple_golf,
    is_multi_mut_tuple_local, is_semicolon_packed_closure, is_single_line,
    is_single_line_bool_let_else, is_single_line_for_loop, is_then_some_guard_chain,
};
use syn::spanned::Spanned;
use syn::{Block, Expr, Fields, ImplItem, Item, Stmt, TraitItem};

use super::SecurityAuditFinding;

struct AntiGolfingCollector {
    seen: HashSet<(&'static str, usize)>,
    findings: Vec<SecurityAuditFinding>,
}

impl AntiGolfingCollector {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            findings: Vec::new(),
        }
    }

    fn push(&mut self, kind: &'static str, line: usize, item_name: &str, detail: String) {
        let line = line.max(1);
        if self.seen.insert((kind, line)) {
            self.findings.push(SecurityAuditFinding {
                audit: "anti_golfing",
                kind,
                line,
                item_name: item_name.to_owned(),
                detail,
            });
        }
    }

    fn check_impl_item(&mut self, imp: &syn::ItemImpl) {
        let name =
            last_type_ident(&imp.self_ty).map_or_else(|| "impl".to_owned(), ToString::to_string);
        if !imp.items.is_empty() && is_single_line(imp.span()) {
            self.push(
                "anti_golfing_compressed_impl_trait",
                imp.impl_token.span.start().line,
                &name,
                format!(
                    "anti-golfing lint: `impl` block for `{name}` with {} item(s) is compressed onto a single line; expand across multiple lines",
                    imp.items.len()
                ),
            );
        }
        for ii in &imp.items {
            match ii {
                ImplItem::Fn(m) => {
                    if attrs_is_false_in_prod(&m.attrs) {
                        continue;
                    }
                    let mname = m.sig.ident.to_string();
                    if m.block.stmts.len() >= 2 && is_single_line(m.span()) {
                        self.push(
                            "anti_golfing_compressed_item",
                            m.sig.ident.span().start().line,
                            &mname,
                            format!(
                                "anti-golfing lint: method `{mname}` packs {} statements onto a single line; format across multiple lines",
                                m.block.stmts.len()
                            ),
                        );
                    }
                    self.scan_block(&m.block, &mname);
                }
                ImplItem::Const(c) => {
                    if attrs_is_false_in_prod(&c.attrs) {
                        continue;
                    }
                    let cname = c.ident.to_string();
                    self.scan_expr(&c.expr, &cname);
                }
                _ => {}
            }
        }
    }

    fn check_trait_item(&mut self, tr: &syn::ItemTrait) {
        let name = tr.ident.to_string();
        if !tr.items.is_empty() && is_single_line(tr.span()) {
            self.push(
                "anti_golfing_compressed_impl_trait",
                tr.ident.span().start().line,
                &name,
                format!(
                    "anti-golfing lint: `trait {name}` with {} item(s) is compressed onto a single line; expand across multiple lines",
                    tr.items.len()
                ),
            );
        }
        for ti in &tr.items {
            match ti {
                TraitItem::Fn(m) => {
                    if attrs_is_false_in_prod(&m.attrs) {
                        continue;
                    }
                    if let Some(blk) = &m.default {
                        let mname = m.sig.ident.to_string();
                        if blk.stmts.len() >= 2 && is_single_line(m.span()) {
                            self.push(
                                "anti_golfing_compressed_item",
                                m.sig.ident.span().start().line,
                                &mname,
                                format!(
                                    "anti-golfing lint: default trait method `{mname}` packs {} statements onto a single line; format across multiple lines",
                                    blk.stmts.len()
                                ),
                            );
                        }
                        self.scan_block(blk, &mname);
                    }
                }
                TraitItem::Const(c) => {
                    if attrs_is_false_in_prod(&c.attrs) {
                        continue;
                    }
                    if let Some((_, expr)) = &c.default {
                        let cname = c.ident.to_string();
                        self.scan_expr(expr, &cname);
                    }
                }
                _ => {}
            }
        }
    }

    fn check_item(&mut self, item: &Item) {
        if attrs_is_false_in_prod(ex_ast_core::shared::item_attrs(item)) {
            return;
        }
        match item {
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                if f.block.stmts.len() >= 2 && is_single_line(f.span()) {
                    self.push(
                        "anti_golfing_compressed_item",
                        f.sig.ident.span().start().line,
                        &name,
                        format!(
                            "anti-golfing lint: function `{name}` packs {} statements onto a single line; format across multiple lines for readability",
                            f.block.stmts.len()
                        ),
                    );
                }
                self.scan_block(&f.block, &name);
            }
            Item::Impl(imp) => self.check_impl_item(imp),
            Item::Trait(tr) => self.check_trait_item(tr),
            Item::Struct(st) => {
                if let Fields::Named(named) = &st.fields
                    && named.named.len() >= 3
                    && is_single_line(st.span())
                {
                    let name = st.ident.to_string();
                    self.push(
                        "anti_golfing_compressed_item",
                        st.ident.span().start().line,
                        &name,
                        format!(
                            "anti-golfing lint: `struct {name}` with {} named fields is compressed onto a single line; format each field on its own line",
                            named.named.len()
                        ),
                    );
                }
            }
            Item::Enum(en) => {
                if en.variants.len() >= 3 && is_single_line(en.span()) {
                    let name = en.ident.to_string();
                    self.push(
                        "anti_golfing_compressed_item",
                        en.ident.span().start().line,
                        &name,
                        format!(
                            "anti-golfing lint: `enum {name}` with {} variants is compressed onto a single line; format each variant on its own line",
                            en.variants.len()
                        ),
                    );
                }
            }
            Item::Const(c) => {
                let name = c.ident.to_string();
                self.scan_expr(&c.expr, &name);
            }
            Item::Static(s) => {
                let name = s.ident.to_string();
                self.scan_expr(&s.expr, &name);
            }
            _ => {}
        }
    }

    fn handle_event(&mut self, ev: AstEvent<'_>, item_name: &str) -> WalkAction {
        match ev {
            AstEvent::Stmt(Stmt::Item(it)) => {
                self.check_item(it);
                WalkAction::SkipChildren
            }
            AstEvent::Local(local) => {
                if is_single_line_bool_let_else(local) {
                    self.push(
                        "anti_golfing_bool_let_else",
                        local.let_token.span.start().line,
                        item_name,
                        "anti-golfing lint: single-line boolean `let true/false = ... else` guard compresses control flow; use an explicit multi-line `if` statement instead".to_owned(),
                    );
                }
                if is_multi_mut_tuple_local(local) {
                    self.push(
                        "anti_golfing_multi_mut_tuple",
                        local.let_token.span.start().line,
                        item_name,
                        "anti-golfing lint: tuple initializer declares multiple `mut` bindings on one line; split into separate `let mut` declarations".to_owned(),
                    );
                }
                WalkAction::Continue
            }
            AstEvent::ExprMatch(m) => {
                if m.arms.len() >= 2 && is_single_line(m.span()) {
                    self.push(
                        "anti_golfing_single_line_match",
                        m.match_token.span.start().line,
                        item_name,
                        format!(
                            "anti-golfing lint: `match` expression with {} arms is compressed onto a single line; put each arm on its own line",
                            m.arms.len()
                        ),
                    );
                }
                WalkAction::Continue
            }
            AstEvent::ExprBlock(eb) => {
                self.check_multi_stmt_block(&eb.block, item_name);
                WalkAction::Continue
            }
            AstEvent::Expr(Expr::Unsafe(eu)) => {
                self.check_multi_stmt_block(&eu.block, item_name);
                WalkAction::Continue
            }
            AstEvent::Expr(Expr::Async(ea)) => {
                self.check_multi_stmt_block(&ea.block, item_name);
                WalkAction::Continue
            }
            AstEvent::Expr(Expr::Loop(el)) => {
                self.check_multi_stmt_block(&el.body, item_name);
                WalkAction::Continue
            }
            AstEvent::Expr(Expr::While(ew)) => {
                self.check_multi_stmt_block(&ew.body, item_name);
                WalkAction::Continue
            }
            AstEvent::Expr(Expr::ForLoop(ef)) => {
                if is_single_line_for_loop(ef) {
                    self.push(
                        "anti_golfing_single_line_for",
                        ef.for_token.span.start().line,
                        item_name,
                        "anti-golfing lint: `for` loop body is compressed onto a single line; expand the loop body across multiple lines".to_owned(),
                    );
                } else {
                    self.check_multi_stmt_block(&ef.body, item_name);
                }
                WalkAction::Continue
            }
            AstEvent::ExprClosure(ec) => {
                if let Some(line) = is_semicolon_packed_closure(ec) {
                    self.push(
                        "anti_golfing_semicolon_closure",
                        line,
                        item_name,
                        "anti-golfing lint: closure packs statements/semicolons into a single-line block; expand the closure body across multiple lines".to_owned(),
                    );
                }
                WalkAction::Continue
            }
            AstEvent::ExprMethodCall(mc) => {
                if is_then_some_guard_chain(mc) {
                    self.push(
                        "anti_golfing_then_some_guard",
                        mc.method.span().start().line,
                        item_name,
                        "anti-golfing lint: `.then_some(...)` control-flow guard chain obscures branching; use an explicit multi-line `if` statement instead".to_owned(),
                    );
                }
                WalkAction::Continue
            }
            AstEvent::ExprIf(ei) => {
                if is_compressed_if_else(ei) {
                    self.push(
                        "anti_golfing_compressed_if_else",
                        ei.if_token.span.start().line,
                        item_name,
                        "anti-golfing lint: `if`/`else` expression with multi-statement or chained branches is compressed onto a single line; format across multiple lines".to_owned(),
                    );
                }
                WalkAction::Continue
            }
            AstEvent::ExprField(ef) => {
                if matches!(unwrap_expr_parens_groups(&ef.base), Expr::Tuple(_)) {
                    self.push(
                        "anti_golfing_tuple_golf",
                        ef.dot_token.span.start().line,
                        item_name,
                        "anti-golfing lint: indexing a tuple literal `(e1, e2).N` compresses multiple expressions into a single expression; use separate statements instead".to_owned(),
                    );
                }
                WalkAction::Continue
            }
            AstEvent::ExprAssign(ea) => {
                if is_destructuring_tuple_golf(ea) {
                    self.push(
                        "anti_golfing_tuple_golf",
                        ea.eq_token.span.start().line,
                        item_name,
                        "anti-golfing lint: destructuring tuple assignment `(_, ...) = (...)` or side-effecting tuple assignment is expression golfing; split into separate statements".to_owned(),
                    );
                }
                WalkAction::Continue
            }
            AstEvent::Expr(Expr::Tuple(t)) => {
                if t.elems.iter().any(expr_is_assign_or_compound) {
                    self.push(
                        "anti_golfing_tuple_golf",
                        t.paren_token.span.open().start().line,
                        item_name,
                        "anti-golfing lint: assignment inside a tuple expression `(x = ..., ...)` is expression golfing; split into separate statements".to_owned(),
                    );
                }
                WalkAction::Continue
            }
            _ => WalkAction::Continue,
        }
    }

    fn check_multi_stmt_block(&mut self, block: &Block, item_name: &str) {
        if block.stmts.len() >= 2 && is_single_line(block.span()) {
            self.push(
                "anti_golfing_multi_stmt_block",
                block.brace_token.span.open().start().line,
                item_name,
                format!(
                    "anti-golfing lint: block expression packs {} statements onto a single line; format across multiple lines",
                    block.stmts.len()
                ),
            );
        }
    }

    fn scan_block(&mut self, block: &Block, item_name: &str) {
        let _ = walk_block_prunable(block, true, |ev, _| self.handle_event(ev, item_name));
    }

    fn scan_expr(&mut self, expr: &Expr, item_name: &str) {
        let _ = walk_expr_prunable(expr, true, |ev, _| self.handle_event(ev, item_name));
    }
}

/// يرصد أنماط ضغط الشيفرة (Anti-Golfing) البنيوية عبر `syn` 2 AST وبيانات الأسطر.
#[must_use]
pub fn audit_anti_golfing(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut collector = AntiGolfingCollector::new();
    let opts = ItemWalkOptions::default().with_fn_blocks(false);
    walk_expanded_items(parsed, opts, &mut |item, _ctx| {
        collector.check_item(item);
    });
    collector.findings
}
