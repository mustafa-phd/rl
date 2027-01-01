//! AST-backed fail-closed clock and checked `Instant` arithmetic audit (`fail_closed_clock`).

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_file_prunable,
};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_in_raw, ident_to_owned_stripped, item_attrs,
    line_of,
};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ExprCall, ExprMethodCall, Pat};

use crate::security_audit::SecurityAuditFinding;

const DURATION_IDENT_NAMES: &[&str] = &[
    "lease_duration",
    "backoff_delay",
    "duration",
    "delta",
    "timeout",
    "ttl",
];

const ZERO_DURATION_CTORS: &[&str] = &["from_secs", "from_millis", "from_micros", "from_nanos"];

const FAIL_OPEN_METHODS: &[&str] = &[
    "unwrap_or_default",
    "unwrap_or_else",
    "unwrap_or",
    "unwrap",
    "expect",
];

fn strip_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn path_last_ident_eq(path: &syn::Path, target: &str) -> bool {
    path.segments
        .last()
        .is_some_and(|s| ident_eq_raw(&s.ident, target))
}

fn expr_is_zero_int(expr: &Expr) -> bool {
    matches!(
        strip_parens(expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. }) if li.base10_digits() == "0"
    )
}

pub(super) fn expr_is_zero_fallback(expr: &Expr) -> bool {
    let inner = match strip_parens(expr) {
        Expr::Closure(cl) => return expr_is_zero_fallback(&cl.body),
        Expr::Block(eb) if eb.block.stmts.len() == 1 => match eb.block.stmts.first() {
            Some(syn::Stmt::Expr(e, None)) => strip_parens(e),
            _ => return false,
        },
        other => other,
    };
    if expr_is_zero_int(inner) {
        return true;
    }
    match inner {
        Expr::Path(ep) => {
            let segs = &ep.path.segments;
            segs.len() >= 2
                && ident_eq_raw(&segs[segs.len() - 2].ident, "Duration")
                && ident_eq_raw(&segs[segs.len() - 1].ident, "ZERO")
        }
        Expr::Call(ec) => {
            let Expr::Path(ep) = strip_parens(&ec.func) else {
                return false;
            };
            let segs = &ep.path.segments;
            if segs.len() < 2 {
                return false;
            }
            let ty = &segs[segs.len() - 2].ident;
            let func = &segs[segs.len() - 1].ident;
            if ident_eq_raw(ty, "Default") && ident_eq_raw(func, "default") && ec.args.is_empty() {
                return true;
            }
            if ident_eq_raw(ty, "Duration") {
                if ident_eq_raw(func, "default") && ec.args.is_empty() {
                    return true;
                }
                if ident_in_raw(func, ZERO_DURATION_CTORS)
                    && ec.args.len() == 1
                    && ec.args.first().is_some_and(expr_is_zero_int)
                {
                    return true;
                }
                if ident_eq_raw(func, "new")
                    && ec.args.len() == 2
                    && ec.args.iter().all(expr_is_zero_int)
                {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn expr_is_unix_epoch(expr: &Expr) -> bool {
    let inner = match strip_parens(expr) {
        Expr::Reference(er) => strip_parens(&er.expr),
        other => other,
    };
    matches!(inner, Expr::Path(ep) if path_last_ident_eq(&ep.path, "UNIX_EPOCH"))
}

fn is_duration_since_unix_epoch_method(mc: &ExprMethodCall) -> bool {
    ident_eq_raw(&mc.method, "duration_since")
        && mc.args.len() == 1
        && mc.args.first().is_some_and(expr_is_unix_epoch)
}

fn is_unix_epoch_elapsed_method(mc: &ExprMethodCall) -> bool {
    ident_eq_raw(&mc.method, "elapsed") && mc.args.is_empty() && expr_is_unix_epoch(&mc.receiver)
}

fn ufcs_clock_unix_epoch_call_line(ec: &ExprCall) -> Option<usize> {
    let Expr::Path(ep) = strip_parens(&ec.func) else {
        return None;
    };
    let last = ep.path.segments.last()?;
    if ident_eq_raw(&last.ident, "duration_since")
        && ec.args.len() == 2
        && ec.args.get(1).is_some_and(expr_is_unix_epoch)
    {
        return Some(line_of(last.ident.span()));
    }
    if ident_eq_raw(&last.ident, "elapsed")
        && ec.args.len() == 1
        && ec.args.first().is_some_and(expr_is_unix_epoch)
    {
        return Some(line_of(last.ident.span()));
    }
    None
}

pub(super) fn clock_unix_epoch_call_line(expr: &Expr) -> Option<usize> {
    let mut cur = strip_parens(expr);
    loop {
        match cur {
            Expr::MethodCall(mc) => {
                if is_duration_since_unix_epoch_method(mc) || is_unix_epoch_elapsed_method(mc) {
                    return Some(line_of(mc.method.span()));
                }
                if ident_in_raw(&mc.method, &["ok", "map", "and_then"]) {
                    cur = strip_parens(&mc.receiver);
                    continue;
                }
                return None;
            }
            Expr::Call(ec) => return ufcs_clock_unix_epoch_call_line(ec),
            _ => return None,
        }
    }
}

pub(super) fn is_zero_fallback_method_call(
    method: &str,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> bool {
    match method {
        "unwrap_or_default" => true,
        "map_or" | "map_or_else" | "unwrap_or" | "unwrap_or_else" => {
            args.first().is_some_and(expr_is_zero_fallback)
        }
        _ => false,
    }
}

fn pat_is_err_or_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::TupleStruct(pts) => path_last_ident_eq(&pts.path, "Err"),
        Pat::Ident(pi) => pi.ident == "Err",
        Pat::Or(po) => po.cases.iter().any(pat_is_err_or_wildcard),
        Pat::Paren(pp) => pat_is_err_or_wildcard(&pp.pat),
        Pat::Reference(pr) => pat_is_err_or_wildcard(&pr.pat),
        _ => false,
    }
}

fn is_instant_now_call(expr: &Expr) -> bool {
    let Expr::Call(ec) = strip_parens(expr) else {
        return false;
    };
    let Expr::Path(ep) = strip_parens(&ec.func) else {
        return false;
    };
    let segs = &ep.path.segments;
    segs.len() >= 2
        && segs[segs.len() - 2].ident == "Instant"
        && segs[segs.len() - 1].ident == "now"
        && ec.args.is_empty()
}

fn is_duration_ctor_call(expr: &Expr) -> bool {
    let Expr::Call(ec) = strip_parens(expr) else {
        return false;
    };
    let Expr::Path(ep) = strip_parens(&ec.func) else {
        return false;
    };
    let segs = &ep.path.segments;
    if segs.len() < 2 || segs[segs.len() - 2].ident != "Duration" {
        return false;
    }
    matches!(
        ident_to_owned_stripped(&segs[segs.len() - 1].ident).as_str(),
        "from_millis" | "from_secs" | "from_micros" | "from_nanos" | "new"
    )
}

fn expr_single_ident(expr: &Expr) -> Option<String> {
    let Expr::Path(ep) = strip_parens(expr) else {
        return None;
    };
    ep.path.get_ident().map(ident_to_owned_stripped)
}

fn block_has_checked_add(block: &syn::Block, skip_cfg_test: bool) -> bool {
    let mut found = false;
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        if let AstEvent::Expr(Expr::MethodCall(mc)) = ev
            && mc.method == "checked_add"
        {
            found = true;
            return WalkAction::Break;
        }
        WalkAction::Continue
    });
    found
}

fn check_wal_fn(
    sig_ident: &syn::Ident,
    block: &syn::Block,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let name = ident_to_owned_stripped(sig_ident);
    let line = line_of(sig_ident.span());
    if name == "now_epoch_ms" || name == "epoch_ms_to_instant" {
        findings.push(SecurityAuditFinding {
            audit: "fail_closed_clock",
            kind: "wal_legacy_fn",
            line,
            item_name: name,
            detail: String::new(),
        });
    } else if name == "try_now_epoch_ms" {
        findings.push(SecurityAuditFinding {
            audit: "fail_closed_clock",
            kind: "wal_has_try_now_epoch_ms",
            line,
            item_name: name,
            detail: String::new(),
        });
    } else if name == "try_epoch_ms_to_instant" {
        let checked = block_has_checked_add(block, skip_cfg_test);
        findings.push(SecurityAuditFinding {
            audit: "fail_closed_clock",
            kind: "wal_has_try_epoch_ms_to_instant",
            line,
            item_name: if checked {
                "checked_add".to_owned()
            } else {
                "missing_checked_add".to_owned()
            },
            detail: String::new(),
        });
    }
}

/// Audits fail-closed `duration_since(UNIX_EPOCH)`, unchecked `Instant + Duration`, and WAL helpers.
#[must_use]
pub fn audit_fail_closed_clock(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    let _ = walk_file_prunable(ctx.parsed.file(), false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemFn(f) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs) {
                    return WalkAction::SkipChildren;
                }
                check_wal_fn(&f.sig.ident, &f.block, skip_cfg_test, &mut findings);
            }
            AstEvent::ImplItemFn(f) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs) {
                    return WalkAction::SkipChildren;
                }
                check_wal_fn(&f.sig.ident, &f.block, skip_cfg_test, &mut findings);
            }
            AstEvent::Expr(Expr::MethodCall(node)) => {
                let method = ident_to_owned_stripped(&node.method);
                let is_fail_open = FAIL_OPEN_METHODS.contains(&method.as_str())
                    || is_zero_fallback_method_call(&method, &node.args);
                if is_fail_open && let Some(line) = clock_unix_epoch_call_line(&node.receiver) {
                    findings.push(SecurityAuditFinding {
                        audit: "fail_closed_clock",
                        kind: "fail_open_duration_since",
                        line,
                        item_name: method,
                        detail: String::new(),
                    });
                }
            }
            AstEvent::Expr(Expr::Match(node)) => {
                if let Some(line) = clock_unix_epoch_call_line(&node.expr) {
                    let has_zero_err_arm = node.arms.iter().any(|arm| {
                        pat_is_err_or_wildcard(&arm.pat) && expr_is_zero_fallback(&arm.body)
                    });
                    if has_zero_err_arm {
                        findings.push(SecurityAuditFinding {
                            audit: "fail_closed_clock",
                            kind: "fail_open_duration_since",
                            line,
                            item_name: "match".to_owned(),
                            detail: String::new(),
                        });
                    }
                }
            }
            AstEvent::Expr(Expr::Binary(node))
                if matches!(node.op, BinOp::Add(_) | BinOp::AddAssign(_)) =>
            {
                let left_id = expr_single_ident(&node.left);
                let right_id = expr_single_ident(&node.right);
                let flagged = left_id.as_deref() == Some("now_instant")
                    || is_instant_now_call(&node.left)
                    || is_duration_ctor_call(&node.right)
                    || (left_id.as_deref() == Some("now")
                        && right_id
                            .as_deref()
                            .is_some_and(|r| DURATION_IDENT_NAMES.contains(&r)));
                if flagged {
                    findings.push(SecurityAuditFinding {
                        audit: "fail_closed_clock",
                        kind: "unchecked_instant_add",
                        line: line_of(node.left.span()),
                        item_name: String::new(),
                        detail: String::new(),
                    });
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    findings
}
