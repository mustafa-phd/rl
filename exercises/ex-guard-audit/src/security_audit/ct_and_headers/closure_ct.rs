//! فحص الإغلاقات (`let ct_eq = |a, b| ...`) التي تطبّق مقارنة XOR ساذجة بلا `black_box` أو `subtle`.

use std::collections::HashMap;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::shared::{strip_raw_ident, unwrap_expr};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, Pat, Stmt};

use super::scan_helpers::CtImports;
use super::{
    CtBodySignals, classify_ct_call, is_ct_equality_helper_name, signals_use_valid_black_box,
};
use crate::security_audit::SecurityAuditFinding;

fn pat_bound_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(strip_raw_ident(&pi.ident)),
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
            let mname = strip_raw_ident(&mc.method);
            if mname == "ct_eq" {
                sig.has_method_ct_eq = true;
            } else if matches!(mname.as_str(), "fold" | "try_fold" | "reduce") {
                *has_fold_or_bitor = true;
            }
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::Path(ep)) => {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| strip_raw_ident(&s.ident))
                .collect();
            if segs.len() >= 2 && segs[0] == "subtle" && segs[1] == "ConstantTimeEq" {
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
    let _ = walk_block_prunable(block, true, |ev, _| {
        if let AstEvent::Stmt(Stmt::Local(loc)) = ev
            && let Some(init) = &loc.init
            && let Some(cl) = unwrap_closure_expr(&init.expr)
        {
            let bound_name = pat_bound_ident(&loc.pat);
            let is_ct_named = bound_name
                .as_deref()
                .is_some_and(is_ct_equality_helper_name);
            let mut sig = CtBodySignals::default();
            let mut has_fold_or_bitor = false;
            scan_closure_ct_expr(&cl.body, aliases, &mut sig, &mut has_fold_or_bitor);
            let uses_black_box = signals_use_valid_black_box(&sig, imports);
            let uses_subtle =
                sig.has_subtle_ct_eq_path || (imports.subtle_ct_eq && sig.has_method_ct_eq);
            if !(uses_black_box || uses_subtle)
                && (is_ct_named || (sig.has_xor && has_fold_or_bitor))
            {
                let item_name = bound_name.unwrap_or_else(|| "<closure>".to_owned());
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
        WalkAction::Continue
    });
}
