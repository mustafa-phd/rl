//! مدقّق أنماط ضغط الشيفرة (Anti-Golfing AST Hooks — Wave 24B + Wave 28C) عبر `syn` 2 AST وبيانات الأسطر (`Span`):
//! - `anti_golfing_single_line_match`: تعبير `match` بذراع واحدة أو أكثر على سطر واحد.
//! - `anti_golfing_multi_stmt_block`: كتلة أو إغلاق يحتوي على عبارتين أو أكثر على سطر واحد.
//! - `anti_golfing_compressed_if_else`: عبارة `if` أحادية السطر بمحتوى معدِّل أو تعبير `if`/`else` مضغوط.
//! - `anti_golfing_compressed_impl_trait` / `anti_golfing_compressed_item`: `impl`/`trait`/دالة/`struct`/`enum` مضغوطة.
//! - `anti_golfing_tuple_golf` / `anti_golfing_tuple_literal_packing`: فهرسة صفّ حرفي أو تكديس `let (a, b) = (e1, e2)`.
//! - `anti_golfing_bool_let_else` / `anti_golfing_then_some_guard`: حراس التحكم المضغوطة.
//! - `anti_golfing_single_line_for` / `anti_golfing_single_line_while` / `anti_golfing_semicolon_closure`: حلقات أو إغلاقات أحادية السطر.
//! - `anti_golfing_chained_assert`: استدعاء `assert!` أو `debug_assert!` يدمج 3 شروط فأكثر عبر `&&` في سطر واحد.

mod event_rules;
mod extended_rules;
mod predicates;
mod then_guards;

use std::collections::HashSet;

use event_rules::classify_single_event;
use ex_ast_core::ast::walker::{AstEvent, ScopedAstWalker};
use ex_ast_core::ast::{attrs_is_false_in_prod, attrs_is_test_only};
use ex_ast_core::shared::last_type_ident;
use extended_rules::{
    check_single_letter_bindings, count_bool_chain, find_trivial_impl_wrappers,
    opaque_tuple_alias_arity,
};
use predicates::{
    ItemName, block_is_single_line, find_inline_outer_attr_line, is_discard_bool_then_local,
    is_single_char_err_method_call, is_single_line_bool_let_else, is_single_line_for_loop,
    is_single_line_while_loop, is_then_some_guard_chain, is_tuple_literal_packing_local,
    item_decl_line_and_name, lines_are_single_line,
};
use syn::{Block, Expr, Fields, ImplItem, Item, Stmt, TraitItem};

use super::{FindingSink, SecurityAuditFinding};

struct AntiGolfingCollector {
    skip_cfg_test: bool,
    seen: HashSet<(&'static str, usize)>,
    findings: Vec<SecurityAuditFinding>,
}

impl AntiGolfingCollector {
    fn new(skip_cfg_test: bool) -> Self {
        Self {
            skip_cfg_test,
            seen: HashSet::new(),
            findings: Vec::new(),
        }
    }

    fn is_skipped(&self, attrs: &[syn::Attribute]) -> bool {
        attrs_is_false_in_prod(attrs) || (self.skip_cfg_test && attrs_is_test_only(attrs))
    }

    fn check_inline_attrs(
        &mut self,
        attrs: &[syn::Attribute],
        decl_line: usize,
        item_name: ItemName<'_>,
    ) {
        if let Some(line) = find_inline_outer_attr_line(attrs, decl_line) {
            self.push(
                "anti_golfing_inline_attr",
                line,
                item_name,
                format!(
                    "anti-golfing lint: outer attribute on `{item_name}` is placed inline on the same line as the item declaration; put attributes on their own line"
                ),
            );
        }
    }

    fn push(&mut self, kind: &'static str, line: usize, item_name: ItemName<'_>, detail: String) {
        let line = line.max(1);
        if self.seen.insert((kind, line)) {
            FindingSink::new("anti_golfing", &mut self.findings).push(
                kind,
                line,
                item_name.to_owned_name(),
                detail,
            );
        }
    }

    fn check_fn_body(
        &mut self,
        attrs: &[syn::Attribute],
        sig: &syn::Signature,
        block: &Block,
        label: &str,
    ) {
        if self.is_skipped(attrs) {
            return;
        }
        let mname = ItemName::Ident(&sig.ident);
        self.check_inline_attrs(attrs, sig.fn_token.span.start().line, mname);
        if block.stmts.len() >= 2
            && lines_are_single_line(
                sig.fn_token.span.start().line,
                block.brace_token.span.close().end().line,
            )
        {
            self.push(
                "anti_golfing_compressed_item",
                sig.ident.span().start().line,
                mname,
                format!(
                    "anti-golfing lint: {label} `{mname}` packs {} statements onto a single line; format across multiple lines",
                    block.stmts.len()
                ),
            );
        }
        if let Some((line, detail)) = check_single_letter_bindings(sig, block) {
            self.push("anti_golfing_single_letter_bindings", line, mname, detail);
        }
        self.walk_block(block, mname);
    }

    fn check_impl_item(&mut self, imp: &syn::ItemImpl) {
        let name = last_type_ident(&imp.self_ty).map_or(ItemName::Static("impl"), ItemName::Ident);
        if !imp.items.is_empty()
            && lines_are_single_line(
                imp.impl_token.span.start().line,
                imp.brace_token.span.close().end().line,
            )
        {
            self.push(
                "anti_golfing_compressed_impl_trait",
                imp.impl_token.span.start().line,
                name,
                format!(
                    "anti-golfing lint: `impl` block for `{name}` with {} item(s) is compressed onto a single line; expand across multiple lines",
                    imp.items.len()
                ),
            );
        }
        for ii in &imp.items {
            match ii {
                ImplItem::Fn(m) => {
                    self.check_fn_body(&m.attrs, &m.sig, &m.block, "method");
                }
                ImplItem::Const(c) if !self.is_skipped(&c.attrs) => {
                    let cname = ItemName::Ident(&c.ident);
                    self.check_inline_attrs(&c.attrs, c.const_token.span.start().line, cname);
                    self.walk_expr(&c.expr, cname);
                }
                ImplItem::Type(t) if !self.is_skipped(&t.attrs) => {
                    let tname = ItemName::Ident(&t.ident);
                    self.check_inline_attrs(&t.attrs, t.type_token.span.start().line, tname);
                    if let Some(arity) = opaque_tuple_alias_arity(&t.ty) {
                        self.push(
                            "anti_golfing_opaque_tuple_alias",
                            t.ident.span().start().line,
                            tname,
                            format!(
                                "anti-golfing lint: associated type alias `{tname}` is an opaque {arity}-element tuple; use a named struct with descriptive fields"
                            ),
                        );
                    }
                }
                _ => {}
            }
        }
        for (line, wrapper, target) in find_trivial_impl_wrappers(imp) {
            self.push(
                "anti_golfing_trivial_wrapper",
                line,
                name,
                format!(
                    "anti-golfing lint: method `{wrapper}` is a trivial forwarding wrapper around `{target}` in the same `impl`; call `{target}` directly"
                ),
            );
        }
    }

    fn check_trait_item(&mut self, tr: &syn::ItemTrait) {
        let name = ItemName::Ident(&tr.ident);
        if !tr.items.is_empty()
            && lines_are_single_line(
                tr.trait_token.span.start().line,
                tr.brace_token.span.close().end().line,
            )
        {
            self.push(
                "anti_golfing_compressed_impl_trait",
                tr.ident.span().start().line,
                name,
                format!(
                    "anti-golfing lint: `trait {name}` with {} item(s) is compressed onto a single line; expand across multiple lines",
                    tr.items.len()
                ),
            );
        }
        for ti in &tr.items {
            match ti {
                TraitItem::Fn(m) => {
                    if let Some(blk) = &m.default {
                        self.check_fn_body(&m.attrs, &m.sig, blk, "default trait method");
                    } else if !self.is_skipped(&m.attrs) {
                        self.check_inline_attrs(
                            &m.attrs,
                            m.sig.fn_token.span.start().line,
                            ItemName::Ident(&m.sig.ident),
                        );
                    }
                }
                TraitItem::Const(c) if !self.is_skipped(&c.attrs) => {
                    let cname = ItemName::Ident(&c.ident);
                    self.check_inline_attrs(&c.attrs, c.const_token.span.start().line, cname);
                    if let Some((_, expr)) = &c.default {
                        self.walk_expr(expr, cname);
                    }
                }
                TraitItem::Type(t) if !self.is_skipped(&t.attrs) => {
                    self.check_inline_attrs(
                        &t.attrs,
                        t.type_token.span.start().line,
                        ItemName::Ident(&t.ident),
                    );
                }
                _ => {}
            }
        }
    }

    fn check_nested_item(&mut self, item: &Item) {
        if self.is_skipped(ex_ast_core::shared::item_attrs(item)) {
            return;
        }
        if let Item::Mod(m) = item {
            self.check_inline_attrs(
                &m.attrs,
                m.mod_token.span.start().line,
                ItemName::Ident(&m.ident),
            );
            if let Some((_, items)) = &m.content {
                for sub in items {
                    self.check_nested_item(sub);
                }
            }
            return;
        }
        self.check_item(item);
    }

    fn check_item(&mut self, item: &Item) {
        let attrs = ex_ast_core::shared::item_attrs(item);
        if self.is_skipped(attrs) {
            return;
        }
        if let Some((decl_line, item_name)) = item_decl_line_and_name(item) {
            self.check_inline_attrs(attrs, decl_line, item_name);
        }
        match item {
            Item::Fn(f) => {
                self.check_fn_body(&f.attrs, &f.sig, &f.block, "function");
            }
            Item::Impl(imp) => self.check_impl_item(imp),
            Item::Trait(tr) => self.check_trait_item(tr),
            Item::Struct(st) => {
                if let Fields::Named(named) = &st.fields
                    && named.named.len() >= 3
                    && lines_are_single_line(
                        st.struct_token.span.start().line,
                        named.brace_token.span.close().end().line,
                    )
                {
                    let name = ItemName::Ident(&st.ident);
                    self.push(
                        "anti_golfing_compressed_item",
                        st.ident.span().start().line,
                        name,
                        format!(
                            "anti-golfing lint: `struct {name}` with {} named fields is compressed onto a single line; format each field on its own line",
                            named.named.len()
                        ),
                    );
                }
            }
            Item::Enum(en) => {
                if en.variants.len() >= 3
                    && lines_are_single_line(
                        en.enum_token.span.start().line,
                        en.brace_token.span.close().end().line,
                    )
                {
                    let name = ItemName::Ident(&en.ident);
                    self.push(
                        "anti_golfing_compressed_item",
                        en.ident.span().start().line,
                        name,
                        format!(
                            "anti-golfing lint: `enum {name}` with {} variants is compressed onto a single line; format each variant on its own line",
                            en.variants.len()
                        ),
                    );
                }
            }
            Item::Type(t) => {
                if let Some(arity) = opaque_tuple_alias_arity(&t.ty) {
                    let tname = ItemName::Ident(&t.ident);
                    self.push(
                        "anti_golfing_opaque_tuple_alias",
                        t.ident.span().start().line,
                        tname,
                        format!(
                            "anti-golfing lint: type alias `{tname}` is an opaque {arity}-element tuple; use a named struct with descriptive fields"
                        ),
                    );
                }
            }
            Item::Const(c) => self.walk_expr(&c.expr, ItemName::Ident(&c.ident)),
            Item::Static(s) => self.walk_expr(&s.expr, ItemName::Ident(&s.ident)),
            _ => {}
        }
    }

    fn check_event(&mut self, ev: AstEvent<'_>, item_name: ItemName<'_>) {
        match ev {
            AstEvent::Local(local) => {
                if is_single_line_bool_let_else(local) {
                    self.push(
                        "anti_golfing_bool_let_else",
                        local.let_token.span.start().line,
                        item_name,
                        "anti-golfing lint: single-line boolean `let true/false = ... else` guard compresses control flow; use an explicit multi-line `if` statement instead".to_owned(),
                    );
                }
                if is_tuple_literal_packing_local(local) {
                    self.push(
                        "anti_golfing_tuple_literal_packing",
                        local.let_token.span.start().line,
                        item_name,
                        "anti-golfing lint: tuple-literal `let` binding packs multiple declarations on one line; split into separate `let` statements".to_owned(),
                    );
                }
                if let Some(line) = is_discard_bool_then_local(local) {
                    self.push(
                        "anti_golfing_then_stmt",
                        line,
                        item_name,
                        "anti-golfing lint: `let _ = cond.then(|| ...);` abuses option combinators for side effects; use an explicit `if` statement instead".to_owned(),
                    );
                }
                if let Some(init) = &local.init {
                    let count = count_bool_chain(&init.expr);
                    if count >= 4 {
                        self.push(
                            "anti_golfing_chained_bool_guard",
                            local.let_token.span.start().line,
                            item_name,
                            format!(
                                "anti-golfing lint: boolean binding chains {count} conditions together; split into separate guard clauses with clear errors"
                            ),
                        );
                    }
                }
            }
            AstEvent::ExprBlock(eb) => self.check_multi_stmt_block(&eb.block, item_name),
            AstEvent::Expr(
                Expr::Unsafe(syn::ExprUnsafe { block, .. })
                | Expr::Async(syn::ExprAsync { block, .. })
                | Expr::Loop(syn::ExprLoop { body: block, .. }),
            ) => self.check_multi_stmt_block(block, item_name),
            AstEvent::Expr(Expr::ForLoop(ef)) => self.check_single_line_loop(
                is_single_line_for_loop(ef),
                ef.for_token.span.start().line,
                "anti_golfing_single_line_for",
                "for",
                &ef.body,
                item_name,
            ),
            AstEvent::Expr(Expr::While(ew)) => self.check_single_line_loop(
                is_single_line_while_loop(ew),
                ew.while_token.span.start().line,
                "anti_golfing_single_line_while",
                "while",
                &ew.body,
                item_name,
            ),
            AstEvent::ExprMethodCall(mc) => {
                if is_then_some_guard_chain(mc) {
                    self.push(
                        "anti_golfing_then_some_guard",
                        mc.method.span().start().line,
                        item_name,
                        "anti-golfing lint: `.then_some(...)` control-flow guard chain obscures branching; use an explicit multi-line `if` statement instead".to_owned(),
                    );
                }
                if let Some(line) = is_single_char_err_method_call(mc) {
                    self.push(
                        "anti_golfing_single_char_error",
                        line,
                        item_name,
                        "anti-golfing lint: single-character string error literal obscures diagnostics; use a descriptive error message or typed error variant".to_owned(),
                    );
                }
            }
            other => {
                if let Some((kind, line, detail)) = classify_single_event(other) {
                    self.push(kind, line, item_name, detail);
                }
            }
        }
    }

    fn check_single_line_loop(
        &mut self,
        single_line: bool,
        line: usize,
        kind: &'static str,
        kw: &str,
        body: &Block,
        item_name: ItemName<'_>,
    ) {
        if single_line {
            self.push(
                kind,
                line,
                item_name,
                format!(
                    "anti-golfing lint: `{kw}` loop body is compressed onto a single line; expand the loop body across multiple lines"
                ),
            );
        } else {
            self.check_multi_stmt_block(body, item_name);
        }
    }

    fn check_multi_stmt_block(&mut self, block: &Block, item_name: ItemName<'_>) {
        if block.stmts.len() >= 2 && block_is_single_line(block) {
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
}

impl<'ast> ScopedAstWalker<'ast> for AntiGolfingCollector {
    type Ctx = ItemName<'ast>;

    fn visit_stmt(&mut self, stmt: &'ast Stmt, ctx: Self::Ctx, is_tail: bool) {
        match stmt {
            Stmt::Item(it) => {
                self.check_nested_item(it);
                return;
            }
            Stmt::Local(local) => self.check_event(AstEvent::Local(local), ctx),
            Stmt::Expr(_, _) => self.check_event(AstEvent::Stmt(stmt), ctx),
            Stmt::Macro(sm) => self.check_event(AstEvent::Macro(&sm.mac), ctx),
        }
        self.walk_stmt_default(stmt, ctx, is_tail);
    }

    fn visit_expr(&mut self, expr: &'ast Expr, ctx: Self::Ctx) {
        match expr {
            Expr::Block(eb) => self.check_event(AstEvent::ExprBlock(eb), ctx),
            Expr::MethodCall(mc) => self.check_event(AstEvent::ExprMethodCall(mc), ctx),
            Expr::Match(em) => self.check_event(AstEvent::ExprMatch(em), ctx),
            Expr::Closure(ec) => self.check_event(AstEvent::ExprClosure(ec), ctx),
            Expr::Call(ec) => self.check_event(AstEvent::ExprCall(ec), ctx),
            Expr::If(ei) => self.check_event(AstEvent::ExprIf(ei), ctx),
            Expr::Field(ef) => self.check_event(AstEvent::ExprField(ef), ctx),
            Expr::Assign(ea) => self.check_event(AstEvent::ExprAssign(ea), ctx),
            Expr::Macro(em) => self.check_event(AstEvent::Macro(&em.mac), ctx),
            other => self.check_event(AstEvent::Expr(other), ctx),
        }
        self.walk_expr_default(expr, ctx);
    }
}

struct AntiGolfingSession {
    collector: AntiGolfingCollector,
}

impl<'ast> crate::AstPassSession<'ast> for AntiGolfingSession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        _ctx: &crate::AuditContext<'ast>,
        _out: &mut Vec<SecurityAuditFinding>,
    ) {
        if !item_ctx.in_fn_block {
            self.collector.check_item(item);
        }
    }

    fn on_finish(&mut self, _ctx: &crate::AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        out.append(&mut self.collector.findings);
    }
}

/// قاعدة [`crate::AstPassRule`] لرصد أنماط ضغط الشيفرة (Anti-Golfing).
pub struct AntiGolfingRule;

impl crate::AstPassRule for AntiGolfingRule {
    fn pass_kind(&self) -> crate::AstPassKind {
        crate::AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn crate::AstPassSession<'ast> + 'ast> {
        Box::new(AntiGolfingSession {
            collector: AntiGolfingCollector::new(ctx.skip_cfg_test()),
        })
    }
}

/// يرصد أنماط ضغط الشيفرة (Anti-Golfing) البنيوية عبر `syn` 2 AST وبيانات الأسطر.
#[must_use]
pub fn audit_anti_golfing(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&AntiGolfingRule])
}
