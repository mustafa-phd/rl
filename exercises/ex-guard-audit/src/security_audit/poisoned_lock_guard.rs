//! قاعدة تدقيق AST تمنع ابتلاع تسمّم الأقفال (`PoisonError::into_inner`) في شيفرة الإنتاج
//! وتفرض الفشل المغلق (`Fail-Closed`) عبر إعادة خطأ نوعي (`StatePoisoned`) بدل إزالة تغليف حالة قد تكون ممزّقة.

use std::collections::BTreeSet;

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_block_prunable, walk_expr_prod_prunable,
    walk_expr_prunable,
};
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned_stripped};
use syn::spanned::Spanned;
use syn::{
    Block, Expr, ExprClosure, ExprMatch, ExprMethodCall, ExprPath, ImplItem, Item, Pat, TraitItem,
};

use super::SecurityAuditFinding;
#[cfg(feature = "cli")]
use crate::audit_context::{AstPassKind, AstPassRule, AstPassSession, run_ast_pass_rules};

const LOCK_ACQUIRE_METHODS: &[&str] = &[
    "lock",
    "try_lock",
    "read",
    "try_read",
    "write",
    "try_write",
    "wait",
    "wait_while",
    "wait_timeout",
    "wait_timeout_while",
    "get_mut",
];

fn is_poison_error_into_inner_path(path: &syn::Path) -> bool {
    let segs: Vec<_> = path.segments.iter().collect();
    if segs.len() < 2 {
        return false;
    }
    let last = &segs[segs.len() - 1].ident;
    let prev = &segs[segs.len() - 2].ident;
    ident_eq_raw(prev, "PoisonError") && ident_eq_raw(last, "into_inner")
}

fn unwrap_paren_and_group(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn is_lock_acquire_expr(expr: &Expr) -> bool {
    match unwrap_paren_and_group(expr) {
        Expr::MethodCall(call) => {
            let name = ident_to_owned_stripped(&call.method);
            LOCK_ACQUIRE_METHODS.contains(&name.as_str())
        }
        _ => false,
    }
}

fn first_pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(ident_to_owned_stripped(&pi.ident)),
        Pat::Type(pt) => first_pat_ident(&pt.pat),
        Pat::Paren(pp) => first_pat_ident(&pp.pat),
        Pat::Reference(pr) => first_pat_ident(&pr.pat),
        _ => None,
    }
}

fn expr_calls_into_inner_on_ident(expr: &Expr, target: &str) -> bool {
    walk_expr_prunable(expr, true, |ev, _| {
        if let AstEvent::Expr(Expr::MethodCall(node)) = ev
            && ident_eq_raw(&node.method, "into_inner")
            && let Expr::Path(ep) = unwrap_paren_and_group(&node.receiver)
            && ep.qself.is_none()
            && ep.path.segments.len() == 1
            && let Some(seg) = ep.path.segments.first()
            && ident_eq_raw(&seg.ident, target)
        {
            return WalkAction::Break;
        }
        WalkAction::Continue
    })
}

fn closure_calls_into_inner_on_param(expr: &Expr) -> bool {
    let Expr::Closure(ExprClosure { inputs, body, .. }) = unwrap_paren_and_group(expr) else {
        return false;
    };
    let Some(first_param) = inputs.first() else {
        return false;
    };
    let Some(param_name) = first_pat_ident(first_param) else {
        return false;
    };
    expr_calls_into_inner_on_ident(body, &param_name)
}

fn err_pat_binding(pat: &Pat) -> Option<String> {
    match pat {
        Pat::TupleStruct(pts) => {
            let last = pts.path.segments.last()?;
            if !ident_eq_raw(&last.ident, "Err") {
                return None;
            }
            let inner = pts.elems.first()?;
            first_pat_ident(inner)
        }
        Pat::Or(po) => po.cases.iter().find_map(err_pat_binding),
        Pat::Paren(pp) => err_pat_binding(&pp.pat),
        _ => None,
    }
}

struct PoisonedLockCollector {
    findings: Vec<SecurityAuditFinding>,
    seen: BTreeSet<(usize, &'static str)>,
}

impl PoisonedLockCollector {
    fn record(&mut self, line: usize, kind: &'static str, item_name: &str, detail: String) {
        let line = line.max(1);
        if self.seen.insert((line, kind)) {
            super::FindingSink::new("poisoned_lock_guard", &mut self.findings)
                .push(kind, line, item_name, detail);
        }
    }

    fn check_expr_path(&mut self, node: &ExprPath) {
        if node.qself.is_none() && is_poison_error_into_inner_path(&node.path) {
            let line = node.span().start().line;
            self.record(
                line,
                "poison_error_into_inner",
                "PoisonError::into_inner",
                "poisoned-lock-guard lint: `PoisonError::into_inner` silently ignores poisoned lock state and exposes torn invariants; fail closed with a typed `StatePoisoned` error instead".to_owned(),
            );
        }
    }

    fn check_method_call(&mut self, node: &ExprMethodCall) {
        let method = ident_to_owned_stripped(&node.method);
        if (method == "unwrap_or_else" || method == "map_or_else")
            && is_lock_acquire_expr(&node.receiver)
            && let Some(first_arg) = node.args.first()
            && closure_calls_into_inner_on_param(first_arg)
        {
            let line = node.method.span().start().line;
            self.record(
                line,
                "poison_closure_into_inner",
                &method,
                format!(
                    "poisoned-lock-guard lint: `.{method}(|e| e.into_inner())` on a lock acquisition silently swallows `PoisonError`; fail closed with a typed `StatePoisoned` error instead"
                ),
            );
        }
    }

    fn check_match(&mut self, node: &ExprMatch) {
        if is_lock_acquire_expr(&node.expr) {
            for arm in &node.arms {
                if let Some(binding) = err_pat_binding(&arm.pat)
                    && expr_calls_into_inner_on_ident(&arm.body, &binding)
                {
                    let line = arm.pat.span().start().line;
                    self.record(
                        line,
                        "poison_match_into_inner",
                        "match",
                        format!(
                            "poisoned-lock-guard lint: `Err({binding}) => {binding}.into_inner()` on a lock acquisition silently swallows `PoisonError`; fail closed with a typed `StatePoisoned` error instead"
                        ),
                    );
                }
            }
        }
    }

    fn inspect_event(&mut self, ev: AstEvent<'_>) -> WalkAction {
        if let AstEvent::Expr(expr) = ev {
            match expr {
                Expr::Path(node) => self.check_expr_path(node),
                Expr::MethodCall(node) => self.check_method_call(node),
                Expr::Match(node) => self.check_match(node),
                _ => {}
            }
        }
        WalkAction::Continue
    }

    fn inspect_block(&mut self, block: &Block, skip_cfg_test: bool) {
        if skip_cfg_test {
            let _ = walk_block_prod_prunable(block, true, |ev, _| self.inspect_event(ev));
        } else {
            let _ = walk_block_prunable(block, true, |ev, _| self.inspect_event(ev));
        }
    }

    fn inspect_expr(&mut self, expr: &Expr, skip_cfg_test: bool) {
        if skip_cfg_test {
            let _ = walk_expr_prod_prunable(expr, true, |ev, _| self.inspect_event(ev));
        } else {
            let _ = walk_expr_prunable(expr, true, |ev, _| self.inspect_event(ev));
        }
    }
    fn inspect_item(&mut self, item: &Item, skip_cfg_test: bool) {
        match item {
            Item::Fn(func) => self.inspect_block(&func.block, skip_cfg_test),
            Item::Impl(imp) => {
                for impl_item in &imp.items {
                    if let ImplItem::Fn(method) = impl_item {
                        self.inspect_block(&method.block, skip_cfg_test);
                    } else if let ImplItem::Const(c) = impl_item {
                        self.inspect_expr(&c.expr, skip_cfg_test);
                    }
                }
            }
            Item::Trait(tr) => {
                for trait_item in &tr.items {
                    if let TraitItem::Fn(method) = trait_item
                        && let Some(block) = &method.default
                    {
                        self.inspect_block(block, skip_cfg_test);
                    } else if let TraitItem::Const(c) = trait_item
                        && let Some((_, expr)) = &c.default
                    {
                        self.inspect_expr(expr, skip_cfg_test);
                    }
                }
            }
            Item::Const(c) => self.inspect_expr(&c.expr, skip_cfg_test),
            Item::Static(s) => self.inspect_expr(&s.expr, skip_cfg_test),
            _ => {}
        }
    }
}

/// قاعدة تمرير AST موحّدة لمنع ابتلاع تسمّم الأقفال (`PoisonError::into_inner`).
#[cfg(feature = "cli")]
pub struct PoisonedLockGuardRule;

#[cfg(feature = "cli")]
impl<'ast> AstPassSession<'ast> for PoisonedLockCollector {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &crate::AuditContext<'ast>,
        _out: &mut Vec<SecurityAuditFinding>,
    ) {
        self.inspect_item(item, ctx.skip_cfg_test());
    }

    fn on_finish(&mut self, _ctx: &crate::AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        out.append(&mut self.findings);
    }
}

#[cfg(feature = "cli")]
impl AstPassRule for PoisonedLockGuardRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        _ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(PoisonedLockCollector {
            findings: Vec::new(),
            seen: BTreeSet::new(),
        })
    }
}

/// يدقّق شجرة AST لرصد استدعاءات `PoisonError::into_inner` أو ابتلاع تسمّم الأقفال عبر `.unwrap_or_else` / `match`.
#[must_use]
pub fn audit_poisoned_lock_guard(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    #[cfg(feature = "cli")]
    {
        run_ast_pass_rules(ctx, &[&PoisonedLockGuardRule])
    }
    #[cfg(not(feature = "cli"))]
    {
        let mut collector = PoisonedLockCollector {
            findings: Vec::new(),
            seen: BTreeSet::new(),
        };
        let skip_cfg_test = ctx.skip_cfg_test();
        ex_ast_core::ast::walk_expanded_items(
            ctx.parsed,
            ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test),
            &mut |item, _| collector.inspect_item(item, skip_cfg_test),
        );
        collector.findings
    }
}
