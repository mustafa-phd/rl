//! AST-backed guard rejecting saturating/wrapping arithmetic on monotonic
//! protocol and persistence counters (`monotonic_counter_arithmetic`).
//!
//! Ensures `wal_seq`, `next_lease_token`, `ack_seq`, `next_seq`, and
//! `current_term` cannot silently clamp or wrap at `u64::MAX` via
//! `saturating_add` or `wrapping_add` in production code.

use ex_ast_core::ast::item_walker::normalize_method_or_ufcs_call;
use ex_ast_core::ast::{
    ItemWalkOptions, LexicalScopeStack, MacroExpandConfig, MacroExpandingWalker, MacroIndex,
    ParsedSource, collect_pat_idents, walk_expanded_items, with_owner_scope,
};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_to_owned_stripped, item_attrs, line_of,
    unwrap_expr, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ImplItem, Item, Macro, Member, Stmt, TraitItem};

use crate::security_audit::{FindingSink, SecurityAuditFinding};
use crate::{AstPassKind, AstPassRule, AstPassSession, AuditContext};

const AUDIT: &str = "monotonic_counter_arithmetic";

const MONOTONIC_COUNTER_FIELDS: &[&str] = &[
    "wal_seq",
    "next_lease_token",
    "ack_seq",
    "next_seq",
    "current_term",
];

const FORBIDDEN_ADD_METHODS: &[&str] = &[
    "saturating_add",
    "wrapping_add",
    "overflowing_add",
    "unchecked_add",
    "saturating_add_signed",
    "wrapping_add_signed",
    "overflowing_add_signed",
];

#[derive(Clone, Copy)]
enum CounterTrack {
    Alias(&'static str),
    UncheckedAdd(&'static str),
}

fn match_monotonic_field_ident(id: &syn::Ident) -> Option<&'static str> {
    MONOTONIC_COUNTER_FIELDS
        .iter()
        .copied()
        .find(|&field| ident_eq_raw(id, field))
}

struct CounterGuardWalker<'idx, 'a> {
    skip_cfg_test: bool,
    macro_index: &'idx MacroIndex,
    macro_depth: usize,
    aliases: LexicalScopeStack<Option<CounterTrack>>,
    sink: FindingSink<'a>,
}

fn is_wrapping_ctor_call(ec: &syn::ExprCall) -> Option<&Expr> {
    if ec.args.len() != 1 {
        return None;
    }
    let Expr::Path(ep) = unwrap_expr(&ec.func) else {
        return None;
    };
    let last = ep.path.segments.last()?;
    ident_eq_raw(&last.ident, "Wrapping")
        .then(|| ec.args.first())
        .flatten()
}

impl CounterGuardWalker<'_, '_> {
    fn counter_field_name(&self, expr: &Expr) -> Option<&'static str> {
        match unwrap_expr(expr) {
            Expr::Call(ec) => {
                is_wrapping_ctor_call(ec).and_then(|arg| self.counter_field_name(arg))
            }
            Expr::Field(ef) => match &ef.member {
                Member::Named(id) => match_monotonic_field_ident(id),
                Member::Unnamed(idx) if idx.index == 0 => self.counter_field_name(&ef.base),
                Member::Unnamed(_) => None,
            },
            Expr::Path(ep) if ep.qself.is_none() => {
                let id = ep.path.get_ident()?;
                if let Some(tracked) = with_stripped_ident(id, |name| self.aliases.lookup_str(name))
                {
                    return match tracked {
                        Some(CounterTrack::Alias(counter)) => Some(counter),
                        Some(CounterTrack::UncheckedAdd(_)) | None => None,
                    };
                }
                match_monotonic_field_ident(id)
            }
            _ => None,
        }
    }

    fn expr_is_unchecked_counter_add(&self, expr: &Expr) -> Option<&'static str> {
        let Expr::Binary(eb) = unwrap_expr(expr) else {
            return None;
        };
        if !matches!(eb.op, BinOp::Add(_)) {
            return None;
        }
        self.counter_field_name(&eb.left)
            .or_else(|| self.counter_field_name(&eb.right))
    }

    fn expr_is_tracked_unchecked_add(&self, expr: &Expr) -> Option<&'static str> {
        let Expr::Path(ep) = unwrap_expr(expr) else {
            return None;
        };
        if ep.qself.is_some() {
            return None;
        }
        let id = ep.path.get_ident()?;
        with_stripped_ident(id, |name| match self.aliases.lookup_str(name).flatten() {
            Some(CounterTrack::UncheckedAdd(counter)) => Some(counter),
            _ => None,
        })
    }

    fn emit_forbidden(&mut self, line: usize, counter: &'static str, op_label: &str) {
        let detail = format!(
            "forbidden `{op_label}` on monotonic counter `{counter}`; use `CheckedMonotonicCounter` or checked arithmetic that fails closed at `u64::MAX`"
        );
        self.sink
            .push("forbidden_monotonic_counter_add", line, counter, detail);
    }

    fn scan_item_non_recursive(&mut self, item: &Item) {
        if self.skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        match item {
            Item::Fn(f) => self.walk_block(&f.block, ()),
            Item::Impl(imp) => {
                for member in &imp.items {
                    match member {
                        ImplItem::Fn(f)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs)) =>
                        {
                            self.walk_block(&f.block, ());
                        }
                        ImplItem::Const(c)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&c.attrs)) =>
                        {
                            self.walk_expr(&c.expr, ());
                        }
                        ImplItem::Macro(m)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs)) =>
                        {
                            self.visit_macro(&m.mac, ());
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) => {
                for member in &tr.items {
                    match member {
                        TraitItem::Fn(f)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs)) =>
                        {
                            if let Some(blk) = &f.default {
                                self.walk_block(blk, ());
                            }
                        }
                        TraitItem::Const(c)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&c.attrs)) =>
                        {
                            if let Some((_, expr)) = &c.default {
                                self.walk_expr(expr, ());
                            }
                        }
                        TraitItem::Macro(m)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs)) =>
                        {
                            self.visit_macro(&m.mac, ());
                        }
                        _ => {}
                    }
                }
            }
            Item::Const(c) => self.walk_expr(&c.expr, ()),
            Item::Static(s) => self.walk_expr(&s.expr, ()),
            Item::Macro(m) => self.visit_macro(&m.mac, ()),
            _ => {}
        }
    }
}

impl<'idx> MacroExpandingWalker<'idx> for CounterGuardWalker<'idx, '_> {
    type Ctx = ();

    fn macro_index(&self) -> Option<&'idx MacroIndex> {
        Some(self.macro_index)
    }

    fn macro_expand_config(&self) -> MacroExpandConfig {
        MacroExpandConfig::default()
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn with_lexical_scope(&mut self, f: impl FnOnce(&mut Self)) {
        with_owner_scope(self, |w| &mut w.aliases, f);
    }

    fn visit_stmt(&mut self, stmt: &Stmt, (): (), is_tail: bool) {
        match stmt {
            Stmt::Local(loc) => {
                if self.skip_cfg_test && attrs_is_skipped_in_prod(&loc.attrs) {
                    return;
                }
                if let Some(init) = &loc.init {
                    self.visit_expr(&init.expr, ());
                    if let Some((_, div)) = &init.diverge {
                        self.with_lexical_scope(|this| this.visit_expr(div, ()));
                    }
                    let track = self
                        .counter_field_name(&init.expr)
                        .map(CounterTrack::Alias)
                        .or_else(|| {
                            self.expr_is_unchecked_counter_add(&init.expr)
                                .map(CounterTrack::UncheckedAdd)
                        });
                    if track.is_some() || !self.aliases.is_empty() {
                        let mut idents = Vec::new();
                        collect_pat_idents(&loc.pat, &mut idents);
                        for id in idents {
                            self.aliases.bind(id, track);
                        }
                    }
                } else if !self.aliases.is_empty() {
                    let mut idents = Vec::new();
                    collect_pat_idents(&loc.pat, &mut idents);
                    for id in idents {
                        self.aliases.bind(id, None);
                    }
                }
            }
            Stmt::Macro(sm) => {
                if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&sm.attrs)) {
                    self.visit_macro(&sm.mac, ());
                }
            }
            _ => self.walk_stmt_default(stmt, (), is_tail),
        }
    }

    fn visit_expr(&mut self, expr: &Expr, (): ()) {
        if let Some(call) = normalize_method_or_ufcs_call(expr)
            && call.method_in(FORBIDDEN_ADD_METHODS)
            && let Some(counter) = self.counter_field_name(call.receiver)
        {
            let method = ident_to_owned_stripped(call.method);
            self.emit_forbidden(line_of(call.method.span()), counter, &method);
        }
        match expr {
            Expr::Call(ec) => {
                if let Some(arg) = is_wrapping_ctor_call(ec)
                    && let Some(counter) = self.counter_field_name(arg)
                {
                    self.emit_forbidden(line_of(ec.func.span()), counter, "Wrapping");
                }
            }
            Expr::Binary(eb) if matches!(eb.op, BinOp::AddAssign(_)) => {
                if let Some(counter) = self.counter_field_name(&eb.left) {
                    self.emit_forbidden(line_of(eb.op.span()), counter, "+=");
                }
            }
            Expr::Assign(ea) => {
                if let Some(counter) = self.counter_field_name(&ea.left)
                    && (self.expr_is_unchecked_counter_add(&ea.right).is_some()
                        || self.expr_is_tracked_unchecked_add(&ea.right).is_some())
                {
                    self.emit_forbidden(line_of(ea.eq_token.span()), counter, "+");
                }
            }
            _ => {}
        }
        self.walk_expr_default(expr, ());
    }

    fn visit_item(&mut self, item: &Item, (): ()) {
        if self.skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        self.with_lexical_scope(|this| this.scan_item_non_recursive(item));
    }

    fn visit_macro(&mut self, mac: &Macro, (): ()) {
        let _ = self.walk_macro_tokens_default(mac, ());
    }
}

pub(super) fn collect_monotonic_counter_findings(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
    audit: &'static str,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    let mut walker = CounterGuardWalker {
        skip_cfg_test,
        macro_index: parsed.macro_index(),
        macro_depth: 0,
        aliases: LexicalScopeStack::default(),
        sink: FindingSink::new(audit, findings),
    };
    walk_expanded_items(parsed, opts, &mut |item, _| {
        walker.scan_item_non_recursive(item);
    });
}

struct MonotonicCounterSession;

impl<'ast> AstPassSession<'ast> for MonotonicCounterSession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &AuditContext<'ast>,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        let mut walker = CounterGuardWalker {
            skip_cfg_test: ctx.skip_cfg_test(),
            macro_index: ctx.parsed.macro_index(),
            macro_depth: 0,
            aliases: LexicalScopeStack::default(),
            sink: FindingSink::new(AUDIT, out),
        };
        walker.scan_item_non_recursive(item);
    }
}

/// قاعدة [`AstPassRule`] أحادية التمرير لرفض `saturating_add` و`wrapping_add` على العدادات الرتيبة.
pub struct MonotonicCounterRule;

impl AstPassRule for MonotonicCounterRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(MonotonicCounterSession)
    }
}

/// Audits production code for `saturating_add` / `wrapping_add` on monotonic
/// protocol and persistence counters (`wal_seq`, `next_lease_token`, `ack_seq`,
/// `next_seq`, `current_term`).
#[must_use]
pub fn audit_monotonic_counter_arithmetic(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&MonotonicCounterRule])
}
