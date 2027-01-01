//! فحص إسقاط نتيجة `append_audit_log(...)` صمتًا عبر `let _ = ...` في مسارات الإنتاج.

use std::collections::HashSet;

use ex_ast_core::ast::collect_pat_idents;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_expr_prunable};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, attrs_is_skipped_in_prod, line_of, unwrap_expr_parens_groups,
    with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Pat, Stmt, TraitItem};

use crate::security_audit::SecurityAuditFinding;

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
            AstEvent::Expr(Expr::MethodCall(mc)) if mc.method == "append_audit_log" => {
                found = true;
                WalkAction::SkipChildren
            }
            AstEvent::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = ec.func.as_ref()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "append_audit_log")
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

fn tracked_contains(tracked: &[HashSet<String>], name: &str) -> bool {
    tracked.iter().rev().any(|frame| frame.contains(name))
}

fn expr_is_audit_log_or_var(expr: &Expr, tracked: &[HashSet<String>]) -> bool {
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
            .is_some_and(|id| with_stripped_ident(id, |name| tracked_contains(tracked, name))),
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

fn pat_is_ok_or_some(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => {
            pts.path.segments.last().is_some_and(|s| {
                with_stripped_ident(&s.ident, |name| name == "Ok" || name == "Some")
            })
        }
        Pat::Or(po) => po.cases.iter().any(pat_is_ok_or_some),
        Pat::Paren(pp) => pat_is_ok_or_some(&pp.pat),
        Pat::Reference(pr) => pat_is_ok_or_some(&pr.pat),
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
            .is_some_and(|s| with_stripped_ident(&s.ident, |name| name == "Err")),
        Pat::Or(po) => po.cases.iter().any(pat_covers_err_or_wildcard),
        Pat::Paren(pp) => pat_covers_err_or_wildcard(&pp.pat),
        _ => false,
    }
}

fn expr_discards_audit_log_stmt(
    expr: &Expr,
    has_semi: bool,
    tracked: &[HashSet<String>],
) -> Option<&'static str> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Assign(ea)
            if expr_is_discard_lhs(&ea.left) && expr_is_audit_log_or_var(&ea.right, tracked) =>
        {
            Some("_ = ...")
        }
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                && ep.path.segments.last().is_some_and(|s| s.ident == "drop")
                && ec.args.iter().any(|a| expr_is_audit_log_or_var(a, tracked))
            {
                return Some("drop(...)");
            }
            None
        }
        Expr::MethodCall(mc) if has_semi && expr_is_audit_log_or_var(&mc.receiver, tracked) => {
            if mc.method == "ok" {
                Some(".ok();")
            } else if mc.method == "is_ok" {
                Some(".is_ok();")
            } else if mc.method == "is_err" {
                Some(".is_err();")
            } else {
                None
            }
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
            if let Expr::MethodCall(mc) = cond
                && expr_is_audit_log_or_var(&mc.receiver, tracked)
            {
                if mc.method == "is_ok" && else_is_missing_or_noop(&ei.else_branch) {
                    return Some("if ...is_ok() {}");
                }
                if mc.method == "is_err" && arm_block_is_noop(&ei.then_branch) {
                    return Some("if ...is_err() {}");
                }
            }
            None
        }
        _ => None,
    }
}

fn scan_expr_nested_blocks(
    expr: &Expr,
    skip_cfg_test: bool,
    tracked: &mut Vec<HashSet<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match unwrap_expr_parens_groups(expr) {
        Expr::Block(eb) => scan_block_scoped(&eb.block, skip_cfg_test, tracked, findings),
        Expr::Async(ea) => scan_block_scoped(&ea.block, skip_cfg_test, tracked, findings),
        Expr::Unsafe(eu) => scan_block_scoped(&eu.block, skip_cfg_test, tracked, findings),
        Expr::Loop(el) => scan_block_scoped(&el.body, skip_cfg_test, tracked, findings),
        Expr::While(ew) => {
            scan_expr_nested_blocks(&ew.cond, skip_cfg_test, tracked, findings);
            scan_block_scoped(&ew.body, skip_cfg_test, tracked, findings);
        }
        Expr::ForLoop(ef) => {
            scan_expr_nested_blocks(&ef.expr, skip_cfg_test, tracked, findings);
            scan_block_scoped(&ef.body, skip_cfg_test, tracked, findings);
        }
        Expr::If(ei) => {
            scan_expr_nested_blocks(&ei.cond, skip_cfg_test, tracked, findings);
            scan_block_scoped(&ei.then_branch, skip_cfg_test, tracked, findings);
            if let Some((_, else_e)) = &ei.else_branch {
                scan_expr_nested_blocks(else_e, skip_cfg_test, tracked, findings);
            }
        }
        Expr::Match(em) => {
            scan_expr_nested_blocks(&em.expr, skip_cfg_test, tracked, findings);
            for arm in &em.arms {
                if let Some((_, g)) = &arm.guard {
                    scan_expr_nested_blocks(g, skip_cfg_test, tracked, findings);
                }
                scan_expr_nested_blocks(&arm.body, skip_cfg_test, tracked, findings);
            }
        }
        Expr::Closure(ec) => scan_expr_nested_blocks(&ec.body, skip_cfg_test, tracked, findings),
        _ => {}
    }
}

fn scan_block_scoped(
    block: &Block,
    skip_cfg_test: bool,
    tracked: &mut Vec<HashSet<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    tracked.push(HashSet::new());
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&loc.attrs) {
                    continue;
                }
                if let Some(init) = &loc.init {
                    scan_expr_nested_blocks(&init.expr, skip_cfg_test, tracked, findings);
                    if let Some((_, diverge)) = &init.diverge {
                        scan_expr_nested_blocks(diverge, skip_cfg_test, tracked, findings);
                    }
                    if expr_is_audit_log_or_var(&init.expr, tracked) {
                        if pat_is_discard_wildcard(&loc.pat) {
                            findings.push(SecurityAuditFinding {
                                audit: "discarded_audit_log",
                                kind: "discarded_audit_log",
                                line: line_of(loc.let_token.span()),
                                item_name: "append_audit_log".to_owned(),
                                detail: "audit-log-discard lint: silently discarding `append_audit_log(...)` result with `let _ = ...` swallows audit write failures; propagate or handle the error explicitly".to_owned(),
                            });
                        } else {
                            let mut idents = Vec::new();
                            collect_pat_idents(&loc.pat, &mut idents);
                            if let Some(frame) = tracked.last_mut() {
                                frame.extend(idents);
                            }
                        }
                    } else {
                        let mut idents = Vec::new();
                        collect_pat_idents(&loc.pat, &mut idents);
                        if let Some(frame) = tracked.last_mut() {
                            for id in idents {
                                frame.remove(&id);
                            }
                        }
                    }
                }
            }
            Stmt::Expr(expr, semi) => {
                if let Some(form) = expr_discards_audit_log_stmt(expr, semi.is_some(), tracked) {
                    findings.push(SecurityAuditFinding {
                        audit: "discarded_audit_log",
                        kind: "discarded_audit_log",
                        line: line_of(expr.span()),
                        item_name: "append_audit_log".to_owned(),
                        detail: format!(
                            "audit-log-discard lint: silently discarding `append_audit_log(...)` result with `{form}` swallows audit write failures; propagate or handle the error explicitly"
                        ),
                    });
                } else {
                    scan_expr_nested_blocks(expr, skip_cfg_test, tracked, findings);
                }
            }
            Stmt::Item(item) => {
                walk_items_discarded_audit_log(std::slice::from_ref(item), skip_cfg_test, findings);
            }
            Stmt::Macro(_) => {}
        }
    }
    tracked.pop();
}

fn scan_block_discarded_audit_log(
    block: &Block,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut tracked = Vec::new();
    scan_block_scoped(block, skip_cfg_test, &mut tracked, findings);
}

fn walk_items_discarded_audit_log(
    items: &[Item],
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for item in items {
        if skip_cfg_test && attrs_is_skipped_in_prod(ex_ast_core::shared::item_attrs(item)) {
            continue;
        }
        match item {
            Item::Fn(func) => {
                if !(skip_cfg_test && attrs_have_test_fn_attr(&func.attrs)) {
                    scan_block_discarded_audit_log(&func.block, skip_cfg_test, findings);
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !(skip_cfg_test
                            && (attrs_is_skipped_in_prod(&m.attrs)
                                || attrs_have_test_fn_attr(&m.attrs)))
                    {
                        scan_block_discarded_audit_log(&m.block, skip_cfg_test, findings);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                        && !(skip_cfg_test
                            && (attrs_is_skipped_in_prod(&m.attrs)
                                || attrs_have_test_fn_attr(&m.attrs)))
                    {
                        scan_block_discarded_audit_log(blk, skip_cfg_test, findings);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    walk_items_discarded_audit_log(sub, skip_cfg_test, findings);
                }
            }
            _ => {}
        }
    }
}

/// يرصد `let _ = ...append_audit_log(...)` في شيفرة الإنتاج.
#[must_use]
pub fn audit_discarded_audit_log(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    walk_items_discarded_audit_log(&parsed.file().items, skip_cfg_test, &mut findings);
    findings
}
