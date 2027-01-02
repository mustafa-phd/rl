//! منفّذ تمريرات الـ AST المشتركة (`run_ast_pass_rules`) وقواعد التغليف الخفيفة.

use super::{
    AstPassCrateContext, AstPassKind, AstPassRule, AstPassSession, AstScopeKind, AuditContext,
};
use crate::security_audit::SecurityAuditFinding;

fn is_test_only_file_event(ev: &ex_ast_core::ast::walker::AstEvent<'_>) -> bool {
    use ex_ast_core::ast::walker::AstEvent;
    use ex_ast_core::shared::{attrs_is_skipped_in_prod, item_attrs};

    match ev {
        AstEvent::Item(it) => attrs_is_skipped_in_prod(item_attrs(it)),
        AstEvent::ImplItemFn(m) => attrs_is_skipped_in_prod(&m.attrs),
        AstEvent::TraitItemFn(m) => attrs_is_skipped_in_prod(&m.attrs),
        _ => false,
    }
}

fn event_macro<'a>(ev: &'a ex_ast_core::ast::walker::AstEvent<'a>) -> Option<&'a syn::Macro> {
    use ex_ast_core::ast::walker::AstEvent;
    match ev {
        AstEvent::Macro(m) => Some(m),
        AstEvent::Item(syn::Item::Macro(im)) => Some(&im.mac),
        AstEvent::Expr(syn::Expr::Macro(em)) => Some(&em.mac),
        AstEvent::Stmt(syn::Stmt::Macro(sm)) => Some(&sm.mac),
        _ => None,
    }
}

struct ActivePassSession<'ast> {
    kind: AstPassKind,
    wants_scope: bool,
    wants_macro: bool,
    session: Box<dyn AstPassSession<'ast> + 'ast>,
}

fn dispatch_scope_events_for_item<'ast>(
    item: &syn::Item,
    sessions: &mut [ActivePassSession<'ast>],
    ctx: &AuditContext<'ast>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let scope_kind = match item {
        syn::Item::Mod(_) => Some(AstScopeKind::Module),
        syn::Item::Fn(_) => Some(AstScopeKind::Function),
        _ => None,
    };
    if let Some(kind) = scope_kind {
        for s in sessions.iter_mut() {
            if s.wants_scope {
                s.session.on_enter_scope(kind, ctx, findings);
            }
        }
        if let syn::Item::Fn(f) = item {
            dispatch_scope_events_for_block(&f.block, sessions, ctx, findings);
        }
        for s in sessions.iter_mut() {
            if s.wants_scope {
                s.session.on_leave_scope(kind, ctx, findings);
            }
        }
    } else if let syn::Item::Impl(imp) = item {
        let skip = ctx.skip_cfg_test();
        for ii in &imp.items {
            if let syn::ImplItem::Fn(m) = ii
                && !(skip && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
            {
                for s in sessions.iter_mut() {
                    if s.wants_scope {
                        s.session
                            .on_enter_scope(AstScopeKind::Function, ctx, findings);
                    }
                }
                dispatch_scope_events_for_block(&m.block, sessions, ctx, findings);
                for s in sessions.iter_mut() {
                    if s.wants_scope {
                        s.session
                            .on_leave_scope(AstScopeKind::Function, ctx, findings);
                    }
                }
            }
        }
    } else if let syn::Item::Trait(tr) = item {
        let skip = ctx.skip_cfg_test();
        for ti in &tr.items {
            if let syn::TraitItem::Fn(m) = ti
                && let Some(blk) = &m.default
                && !(skip && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
            {
                for s in sessions.iter_mut() {
                    if s.wants_scope {
                        s.session
                            .on_enter_scope(AstScopeKind::Function, ctx, findings);
                    }
                }
                dispatch_scope_events_for_block(blk, sessions, ctx, findings);
                for s in sessions.iter_mut() {
                    if s.wants_scope {
                        s.session
                            .on_leave_scope(AstScopeKind::Function, ctx, findings);
                    }
                }
            }
        }
    }
}

fn dispatch_scope_events_for_block<'ast>(
    block: &syn::Block,
    sessions: &mut [ActivePassSession<'ast>],
    ctx: &AuditContext<'ast>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for s in sessions.iter_mut() {
        if s.wants_scope {
            s.session.on_enter_scope(AstScopeKind::Block, ctx, findings);
        }
    }
    for stmt in &block.stmts {
        if let syn::Stmt::Expr(syn::Expr::Closure(_), _) = stmt {
            for s in sessions.iter_mut() {
                if s.wants_scope {
                    s.session
                        .on_enter_scope(AstScopeKind::Closure, ctx, findings);
                    s.session
                        .on_leave_scope(AstScopeKind::Closure, ctx, findings);
                }
            }
        }
    }
    for s in sessions.iter_mut() {
        if s.wants_scope {
            s.session.on_leave_scope(AstScopeKind::Block, ctx, findings);
        }
    }
}

/// قاعدة [`AstPassRule`] خفيفة لتمريرة `ContextPass` المعتمدة على سياق التدقيق مباشرة.
#[derive(Clone, Copy)]
pub struct ContextPassRule {
    pub run_fn: fn(&AuditContext<'_>) -> Vec<SecurityAuditFinding>,
    pub crate_context: AstPassCrateContext,
}

struct ContextPassSession {
    run_fn: fn(&AuditContext<'_>) -> Vec<SecurityAuditFinding>,
}

impl<'ast> AstPassSession<'ast> for ContextPassSession {
    fn on_start(&mut self, ctx: &AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        out.extend((self.run_fn)(ctx));
    }
}

impl AstPassRule for ContextPassRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::ContextPass
    }

    fn crate_context_kind(&self) -> AstPassCrateContext {
        self.crate_context
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(ContextPassSession {
            run_fn: self.run_fn,
        })
    }
}

/// قاعدة [`AstPassRule`] خفيفة للتجوال المشترك على العناصر الموسّعة (`AstPassKind::ExpandedItems`).
#[derive(Clone, Copy)]
pub struct ExpandedItemPassRule {
    pub on_item: fn(
        &syn::Item,
        &ex_ast_core::ast::ItemWalkContext<'_>,
        &AuditContext<'_>,
        &mut Vec<SecurityAuditFinding>,
    ),
    pub skip_fn_blocks: bool,
    pub crate_context: AstPassCrateContext,
}

struct ExpandedItemPassSession {
    on_item: fn(
        &syn::Item,
        &ex_ast_core::ast::ItemWalkContext<'_>,
        &AuditContext<'_>,
        &mut Vec<SecurityAuditFinding>,
    ),
    skip_fn_blocks: bool,
}

impl<'ast> AstPassSession<'ast> for ExpandedItemPassSession {
    fn on_expanded_item(
        &mut self,
        item: &syn::Item,
        item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &AuditContext<'ast>,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        if self.skip_fn_blocks && item_ctx.in_fn_block {
            return;
        }
        (self.on_item)(item, item_ctx, ctx, out);
    }
}

impl AstPassRule for ExpandedItemPassRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::ExpandedItems
    }

    fn crate_context_kind(&self) -> AstPassCrateContext {
        self.crate_context
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(ExpandedItemPassSession {
            on_item: self.on_item,
            skip_fn_blocks: self.skip_fn_blocks,
        })
    }
}

/// ينفّذ مجموعة من قواعد [`AstPassRule`] في تمريرة AST مشتركة واحدة لكل نوع تجوال.
#[must_use]
pub fn run_ast_pass_rules<'ast>(
    ctx: &AuditContext<'ast>,
    rules: &[&'static dyn AstPassRule],
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    if rules.is_empty() {
        return findings;
    }

    let mut sessions = Vec::with_capacity(rules.len());
    let mut has_file_events = false;
    let mut has_expanded_items = false;
    let mut has_scope_lifecycle = false;
    let mut has_macro_body_events = false;

    for &rule in rules {
        let kind = rule.pass_kind();
        let wants_scope = rule.needs_scope_lifecycle();
        let wants_macro = rule.needs_macro_body_events();
        has_file_events |= kind.uses_file_events() || wants_macro;
        has_expanded_items |= kind.uses_expanded_items() || wants_scope;
        has_scope_lifecycle |= wants_scope;
        has_macro_body_events |= wants_macro;
        sessions.push(ActivePassSession {
            kind,
            wants_scope,
            wants_macro,
            session: rule.new_session(ctx),
        });
    }

    for active in &mut sessions {
        active.session.on_start(ctx, &mut findings);
    }

    let skip_cfg_test = ctx.skip_cfg_test();
    if has_file_events {
        let _ = ex_ast_core::ast::walker::walk_file_prunable(ctx.parsed.file(), false, |ev, _| {
            if skip_cfg_test && is_test_only_file_event(&ev) {
                return ex_ast_core::ast::walker::WalkAction::SkipChildren;
            }
            let mac = if has_macro_body_events {
                event_macro(&ev)
            } else {
                None
            };
            for active in &mut sessions {
                if active.kind.uses_file_events() {
                    active.session.on_event(&ev, ctx, &mut findings);
                }
                if active.wants_macro
                    && let Some(m) = mac
                {
                    active.session.on_macro_body(m, ctx, &mut findings);
                }
            }
            ex_ast_core::ast::walker::WalkAction::Continue
        });
    }

    if has_expanded_items {
        let opts = ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
        ex_ast_core::ast::walk_expanded_items(ctx.parsed, opts, &mut |item, item_ctx| {
            if has_scope_lifecycle {
                dispatch_scope_events_for_item(item, &mut sessions, ctx, &mut findings);
            }
            for active in &mut sessions {
                if active.kind.uses_expanded_items() {
                    active
                        .session
                        .on_expanded_item(item, item_ctx, ctx, &mut findings);
                }
            }
        });
    }

    for active in &mut sessions {
        active.session.on_finish(ctx, &mut findings);
    }

    findings
}
