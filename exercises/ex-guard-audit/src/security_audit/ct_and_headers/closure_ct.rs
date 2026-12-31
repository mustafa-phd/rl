//! فحص الإغلاقات (`let ct_eq = |a, b| ...`) التي تطبّق مقارنة XOR ساذجة بلا `black_box` أو `subtle`.

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, unwrap_expr, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, Pat, Stmt};

use super::scan_helpers::CtImports;
use super::{
    CtBodySignals, classify_ct_call, is_ct_equality_helper_name, signals_use_valid_black_box,
};
use crate::security_audit::SecurityAuditFinding;

fn pat_bound_ident(pat: &Pat) -> Option<&syn::Ident> {
    match pat {
        Pat::Ident(pi) => Some(&pi.ident),
        Pat::Type(pt) => pat_bound_ident(&pt.pat),
        Pat::Paren(pp) => pat_bound_ident(&pp.pat),
        Pat::Reference(pr) => pat_bound_ident(&pr.pat),
        _ => None,
    }
}

fn unwrap_closure_expr(mut expr: &Expr) -> Option<&syn::ExprClosure> {
    loop {
        match expr {
            Expr::Closure(cl) => return Some(cl),
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Cast(c) => expr = &c.expr,
            _ => return None,
        }
    }
}

fn scan_closure_ct_expr(
    expr: &Expr,
    aliases: &HashMap<String, Vec<String>>,
    sig: &mut CtBodySignals,
    has_fold_or_bitor: &mut bool,
) {
    let _ = walk_expr_prunable(expr, true, |ev, _| match ev {
        AstEvent::Expr(Expr::Binary(b)) => {
            if matches!(b.op, BinOp::BitXor(_) | BinOp::BitXorAssign(_)) {
                sig.has_xor = true;
            }
            if matches!(b.op, BinOp::BitOr(_) | BinOp::BitOrAssign(_)) {
                *has_fold_or_bitor = true;
            }
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::Call(c)) => {
            if let Expr::Path(ep) = unwrap_expr(&c.func) {
                classify_ct_call(c, &ep.path, aliases, sig);
            }
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::MethodCall(mc)) => {
            with_stripped_ident(&mc.method, |mname| {
                if mname == "ct_eq" {
                    sig.has_method_ct_eq = true;
                } else if matches!(mname, "fold" | "try_fold" | "reduce") {
                    *has_fold_or_bitor = true;
                }
            });
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::Path(ep)) => {
            let segs = &ep.path.segments;
            if segs.len() >= 2
                && ident_eq_raw(&segs[0].ident, "subtle")
                && ident_eq_raw(&segs[1].ident, "ConstantTimeEq")
            {
                sig.has_subtle_ct_eq_path = true;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}

/// يرصد الإغلاقات المرتبطة بـ `ct_eq*` أو مقارنة XOR-fold الساذجة بلا `black_box` أو `subtle`.
pub(super) fn check_ct_closures_in_block(
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    imports: &CtImports,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut seen_closure_spans: HashSet<(usize, usize)> = HashSet::new();
    let _ = walk_block_prunable(block, true, |ev, _| {
        match ev {
            AstEvent::Stmt(Stmt::Local(loc)) => {
                if let Some(init) = &loc.init
                    && let Some(cl) = unwrap_closure_expr(&init.expr)
                {
                    let start = cl.span().start();
                    seen_closure_spans.insert((start.line, start.column));
                    let bound_ident = pat_bound_ident(&loc.pat);
                    let is_ct_named = bound_ident
                        .is_some_and(|id| with_stripped_ident(id, is_ct_equality_helper_name));
                    let mut sig = CtBodySignals::default();
                    let mut has_fold_or_bitor = false;
                    scan_closure_ct_expr(&cl.body, aliases, &mut sig, &mut has_fold_or_bitor);
                    let uses_black_box = signals_use_valid_black_box(&sig, imports);
                    let uses_subtle =
                        sig.has_subtle_ct_eq_path || (imports.subtle_ct_eq && sig.has_method_ct_eq);
                    if !(uses_black_box || uses_subtle)
                        && (is_ct_named || (sig.has_xor && has_fold_or_bitor))
                    {
                        let item_name = bound_ident
                            .map_or_else(|| "<closure>".to_owned(), ident_to_owned_stripped);
                        let line = loc.let_token.span().start().line;
                        let detail = format!(
                            "security-drift lint: closure-bound constant-time comparison `{item_name}` uses naive XOR-fold without `std::hint::black_box` or `subtle::ConstantTimeEq`"
                        );
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "ct_eq_unhardened",
                            line,
                            item_name,
                            detail,
                        });
                    }
                }
            }
            AstEvent::Expr(Expr::MethodCall(mc)) => {
                let is_fold_method = with_stripped_ident(&mc.method, |mname| {
                    matches!(mname, "fold" | "try_fold" | "reduce")
                });
                if is_fold_method {
                    for arg in &mc.args {
                        if let Some(cl) = unwrap_closure_expr(arg) {
                            let start = cl.span().start();
                            seen_closure_spans.insert((start.line, start.column));
                        }
                    }
                }
            }
            AstEvent::Expr(Expr::Closure(cl)) => {
                let start = cl.span().start();
                if !seen_closure_spans.insert((start.line, start.column)) {
                    return WalkAction::Continue;
                }
                let mut sig = CtBodySignals::default();
                let mut has_fold_or_bitor = false;
                scan_closure_ct_expr(&cl.body, aliases, &mut sig, &mut has_fold_or_bitor);
                let uses_black_box = signals_use_valid_black_box(&sig, imports);
                let uses_subtle =
                    sig.has_subtle_ct_eq_path || (imports.subtle_ct_eq && sig.has_method_ct_eq);
                if !(uses_black_box || uses_subtle) && (sig.has_xor && has_fold_or_bitor) {
                    let line = start.line.max(1);
                    let detail = "security-drift lint: inline closure constant-time comparison uses naive XOR-fold without `std::hint::black_box` or `subtle::ConstantTimeEq`".to_owned();
                    findings.push(SecurityAuditFinding {
                        audit: "security",
                        kind: "ct_eq_unhardened",
                        line,
                        item_name: "<closure>".to_owned(),
                        detail,
                    });
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
}
