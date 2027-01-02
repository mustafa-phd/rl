//! فحص إسقاط نتيجة `append_audit_log(...)` صمتًا عبر `let _ = ...` في مسارات الإنتاج.

use ex_ast_core::ast::item_walker::normalize_method_or_ufcs_call;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_expr_prunable};
use ex_ast_core::ast::{MacroExpandConfig, MacroExpandingWalker, MacroIndex};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, attrs_is_skipped_in_prod, ident_eq_raw, item_attrs, line_of,
    unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Macro, Pat, Stmt, TraitItem};

use crate::security_audit::SecurityAuditFinding;
use crate::security_audit::helpers::pat_is_ok_or_some;

fn pat_is_discard_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => with_stripped_ident(&pi.ident, |name| name.starts_with('_')),
        Pat::Type(pt) => pat_is_discard_wildcard(&pt.pat),
        Pat::Paren(pp) => pat_is_discard_wildcard(&pp.pat),
        Pat::Tuple(pt) => !pt.elems.is_empty() && pt.elems.iter().all(pat_is_discard_wildcard),
        _ => false,
    }
}

fn expr_is_discard_lhs(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Infer(_) => true,
        Expr::Tuple(t) => !t.elems.is_empty() && t.elems.iter().all(expr_is_discard_lhs),
        _ => false,
    }
}

fn expr_calls_append_audit_log(expr: &Expr) -> bool {
    let mut found = false;
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        if found {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Expr(Expr::MethodCall(mc))
                if ident_eq_raw(&mc.method, "append_audit_log") =>
            {
                found = true;
                WalkAction::SkipChildren
            }
            AstEvent::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = unwrap_expr_parens_groups(ec.func.as_ref())
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| ident_eq_raw(&s.ident, "append_audit_log"))
                {
                    found = true;
                    return WalkAction::SkipChildren;
                }
                WalkAction::Continue
            }
            _ => WalkAction::Continue,
        }
    });
    found
}

fn expr_is_audit_log_or_var(
    expr: &Expr,
    tracked: &ex_ast_core::ast::LexicalScopeStack<bool>,
) -> bool {
    let inner = unwrap_expr_parens_groups(expr);
    if matches!(inner, Expr::Try(_)) {
        return false;
    }
    if expr_calls_append_audit_log(inner) {
        return true;
    }
    match inner {
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .is_some_and(|id| tracked.is_ident_active(id)),
        Expr::Reference(er) => expr_is_audit_log_or_var(&er.expr, tracked),
        _ => false,
    }
}

fn arm_block_is_noop(block: &Block) -> bool {
    block
        .stmts
        .iter()
        .all(|s| matches!(s, Stmt::Expr(inner, _) if expr_is_noop_arm_body(inner)))
}

fn expr_is_noop_arm_body(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Tuple(t) => t.elems.is_empty(),
        Expr::Block(b) => arm_block_is_noop(&b.block),
        _ => false,
    }
}

fn else_is_missing_or_noop(else_branch: &Option<(syn::token::Else, Box<Expr>)>) -> bool {
    match else_branch {
        None => true,
        Some((_, expr)) => expr_is_noop_arm_body(expr),
    }
}

fn pat_covers_err_or_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) | Pat::Ident(_) => true,
        Pat::TupleStruct(pts) => pts
            .path
            .segments
            .last()
            .is_some_and(|s| ident_eq_raw(&s.ident, "Err")),
        Pat::Or(po) => po.cases.iter().any(pat_covers_err_or_wildcard),
        Pat::Paren(pp) => pat_covers_err_or_wildcard(&pp.pat),
        _ => false,
    }
}

fn expr_discards_audit_log_stmt(
    expr: &Expr,
    has_semi: bool,
    tracked: &ex_ast_core::ast::LexicalScopeStack<bool>,
) -> Option<&'static str> {
    let inner = unwrap_expr_parens_groups(expr);
    if let Some(call) = normalize_method_or_ufcs_call(inner)
        && call.arg_len() == 0
        && expr_is_audit_log_or_var(call.receiver, tracked)
    {
        let matched = with_stripped_ident(call.method, |m| match m {
            "unwrap_or_default" => Some(".unwrap_or_default()"),
            "ok" if has_semi => Some(".ok();"),
            "is_ok" if has_semi => Some(".is_ok();"),
            "is_err" if has_semi => Some(".is_err();"),
            _ => None,
        });
        if matched.is_some() {
            return matched;
        }
    }
    match inner {
        Expr::Assign(ea)
            if expr_is_discard_lhs(&ea.left) && expr_is_audit_log_or_var(&ea.right, tracked) =>
        {
            Some("_ = ...")
        }
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_eq_raw(&s.ident, "drop"))
                && ec.args.iter().any(|a| expr_is_audit_log_or_var(a, tracked))
            {
                return Some("drop(...)");
            }
            None
        }
        Expr::Match(em)
            if expr_is_audit_log_or_var(&em.expr, tracked)
                && !em.arms.is_empty()
                && em.arms.iter().any(|a| {
                    pat_covers_err_or_wildcard(&a.pat) && expr_is_noop_arm_body(&a.body)
                }) =>
        {
            Some("match ... { _ => {} }")
        }
        Expr::If(ei) => {
            let cond = unwrap_expr_parens_groups(&ei.cond);
            if let Expr::Let(el) = cond
                && expr_is_audit_log_or_var(&el.expr, tracked)
            {
                if pat_is_ok_or_some(&el.pat) && else_is_missing_or_noop(&ei.else_branch) {
                    return Some("if let Ok(_) = ... {}");
                }
                if pat_covers_err_or_wildcard(&el.pat) && arm_block_is_noop(&ei.then_branch) {
                    return Some("if let Err(_) = ... {}");
                }
            }
            if let Some(call) = normalize_method_or_ufcs_call(cond)
                && call.arg_len() == 0
                && expr_is_audit_log_or_var(call.receiver, tracked)
            {
                if call.method_eq("is_ok") && else_is_missing_or_noop(&ei.else_branch) {
                    return Some("if ...is_ok() {}");
                }
                if call.method_eq("is_err") && arm_block_is_noop(&ei.then_branch) {
                    return Some("if ...is_err() {}");
                }
            }
            None
        }
        _ => None,
    }
}

struct AuditLogScanner<'idx, 'a> {
    skip_cfg_test: bool,
    macro_index: &'idx MacroIndex,
    macro_depth: usize,
    tracked: ex_ast_core::ast::LexicalScopeStack<bool>,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl AuditLogScanner<'_, '_> {
    fn emit_discard(&mut self, line: usize, form: &str) {
        self.findings.push(SecurityAuditFinding {
            audit: "discarded_audit_log",
            kind: "discarded_audit_log",
            line,
            item_name: "append_audit_log".to_owned(),
            detail: format!(
                "audit-log-discard lint: silently discarding `append_audit_log(...)` result with `{form}` swallows audit write failures; propagate or handle the error explicitly"
            ),
        });
    }

    fn scan_item_entry(&mut self, item: &Item) {
        if self.skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        match item {
            Item::Fn(func) => {
                if !(self.skip_cfg_test && attrs_have_test_fn_attr(&func.attrs)) {
                    self.walk_block(&func.block, ());
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !(self.skip_cfg_test
                            && (attrs_is_skipped_in_prod(&m.attrs)
                                || attrs_have_test_fn_attr(&m.attrs)))
                    {
                        self.walk_block(&m.block, ());
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                        && !(self.skip_cfg_test
                            && (attrs_is_skipped_in_prod(&m.attrs)
                                || attrs_have_test_fn_attr(&m.attrs)))
                    {
                        self.walk_block(blk, ());
                    }
                }
            }
            Item::Const(c) => self.walk_expr(&c.expr, ()),
            Item::Static(s) => self.walk_expr(&s.expr, ()),
            _ => {}
        }
    }
}

impl<'idx> MacroExpandingWalker<'idx> for AuditLogScanner<'idx, '_> {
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

    fn on_scope_enter(&mut self) {
        self.tracked.push_frame();
    }

    fn on_scope_exit(&mut self) {
        self.tracked.pop_frame();
    }

    fn visit_stmt(&mut self, stmt: &Stmt, (): (), is_tail: bool) {
        match stmt {
            Stmt::Local(loc) => {
                if self.skip_cfg_test && attrs_is_skipped_in_prod(&loc.attrs) {
                    return;
                }
                if let Some(init) = &loc.init {
                    self.visit_expr(&init.expr, ());
                    if let Some((_, diverge)) = &init.diverge {
                        self.with_lexical_scope(|this| this.visit_expr(diverge, ()));
                    }
                    if expr_is_audit_log_or_var(&init.expr, &self.tracked) {
                        if pat_is_discard_wildcard(&loc.pat) {
                            self.emit_discard(line_of(loc.let_token.span()), "let _ = ...");
                        } else {
                            self.tracked.bind_pat(&loc.pat, true);
                        }
                    } else if !self.tracked.is_empty() {
                        self.tracked.bind_pat(&loc.pat, false);
                    }
                }
            }
            Stmt::Expr(expr, semi) => {
                if let Some(form) =
                    expr_discards_audit_log_stmt(expr, semi.is_some(), &self.tracked)
                {
                    self.emit_discard(line_of(expr.span()), form);
                }
                self.walk_expr_default(expr, ());
            }
            Stmt::Macro(sm) => {
                if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&sm.attrs)) {
                    self.visit_macro(&sm.mac, ());
                }
            }
            Stmt::Item(item) => self.visit_item(item, ()),
        }
        let _ = is_tail;
    }

    fn visit_expr(&mut self, expr: &Expr, (): ()) {
        if let Some(form) = expr_discards_audit_log_stmt(expr, false, &self.tracked) {
            self.emit_discard(line_of(expr.span()), form);
        }
        self.walk_expr_default(expr, ());
    }

    fn visit_item(&mut self, item: &Item, (): ()) {
        if self.skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        self.with_lexical_scope(|this| this.scan_item_entry(item));
    }

    fn visit_macro(&mut self, mac: &Macro, (): ()) {
        let _ = self.walk_macro_tokens_default(mac, ());
    }
}

fn check_discarded_audit_log_item(
    item: &Item,
    _item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut scanner = AuditLogScanner {
        skip_cfg_test: ctx.skip_cfg_test(),
        macro_index: ctx.parsed.macro_index(),
        macro_depth: 0,
        tracked: ex_ast_core::ast::LexicalScopeStack::new(),
        findings,
    };
    scanner.scan_item_entry(item);
}

/// قاعدة [`crate::AstPassRule`] لرصد إسقاط نتيجة `append_audit_log(...)`.
pub const DISCARDED_AUDIT_LOG_RULE: crate::ExpandedItemPassRule = crate::ExpandedItemPassRule {
    on_item: check_discarded_audit_log_item,
    skip_fn_blocks: true,
    crate_context: crate::AstPassCrateContext::None,
};

/// يرصد `let _ = ...append_audit_log(...)` في شيفرة الإنتاج.
#[must_use]
pub fn audit_discarded_audit_log(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&DISCARDED_AUDIT_LOG_RULE])
}
