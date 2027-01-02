//! نقطة الدخول وفحص أجزاء `traceparent` لمدقّق `audit_level11_traceparent`.

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::shared::{line_of, unwrap_expr};
use syn::Expr;
use syn::spanned::Spanned;

use super::super::{expr_last_ident, expr_simple_ident, pat_ident, walk_all_fn_bodies};
use super::{
    block_has_reject_return, closure_body_checks_part_nonzero, closure_body_checks_part_zero,
    cond_rejects_zero_field, has_traceparent_context, is_version_or_flags_ident,
    match_arm_rejects_header, pat_matches_zero_field,
};
use crate::security_audit::SecurityAuditFinding;

fn is_parts_iter_receiver(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(_) => expr_simple_ident(expr).as_deref() == Some("parts"),
        Expr::MethodCall(mc)
            if ex_ast_core::shared::ident_in_raw(&mc.method, &["iter", "into_iter"]) =>
        {
            expr_simple_ident(&mc.receiver).as_deref() == Some("parts")
        }
        _ => false,
    }
}

fn expr_requires_all_parts_nonzero(expr: &Expr) -> bool {
    let Expr::MethodCall(mc) = unwrap_expr(expr) else {
        return false;
    };
    let is_all = ex_ast_core::shared::ident_eq_raw(&mc.method, "all");
    if (!is_all && !ex_ast_core::shared::ident_eq_raw(&mc.method, "any"))
        || mc.args.len() != 1
        || !is_parts_iter_receiver(&mc.receiver)
    {
        return false;
    }
    let Some(Expr::Closure(cl)) = mc.args.first().map(unwrap_expr) else {
        return false;
    };
    let Some(param) = cl.inputs.first().and_then(pat_ident) else {
        return false;
    };
    if is_all {
        closure_body_checks_part_nonzero(&cl.body, &param)
    } else {
        closure_body_checks_part_zero(&cl.body, &param)
    }
}

/// يدقّق مواصفة W3C `traceparent` عبر `syn` 2 AST.
#[must_use]
pub fn audit_level11_traceparent(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    if !has_traceparent_context(parsed, skip_cfg_test) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        if !findings.is_empty() {
            return;
        }
        let fn_name = ex_ast_core::shared::ident_to_owned(&sig.ident);
        let mut hit_line: Option<usize> = None;
        let _ = walk_block_prunable(block, true, |ev, _| {
            if hit_line.is_some() {
                return WalkAction::SkipChildren;
            }
            if let AstEvent::Expr(expr) = ev {
                match expr {
                    Expr::If(eif) => {
                        if cond_rejects_zero_field(&eif.cond)
                            && block_has_reject_return(&eif.then_branch)
                        {
                            hit_line = Some(line_of(eif.if_token.span));
                        }
                    }
                    Expr::Match(em) => {
                        if expr_last_ident(&em.expr)
                            .is_some_and(|id| is_version_or_flags_ident(&id))
                            && em.arms.iter().any(|arm| {
                                arm.guard.is_none()
                                    && pat_matches_zero_field(&arm.pat)
                                    && match_arm_rejects_header(&arm.body)
                            })
                        {
                            hit_line = Some(line_of(em.match_token.span));
                        }
                    }
                    _ if expr_requires_all_parts_nonzero(expr) => {
                        hit_line = Some(line_of(expr.span()));
                    }
                    _ => {}
                }
            }
            WalkAction::Continue
        });
        if let Some(line) = hit_line {
            findings.push(SecurityAuditFinding {
                audit: "level11_traceparent",
                kind: "w3c_traceparent_reject_zero",
                line,
                item_name: fn_name,
                detail: "w3c-traceparent-spec lint: Rust `traceparent` code must not reject `version == \"00\"` or `trace_flags == \"00\"` (or require all 4 fields to be non-zero); per W3C Trace Context Level 1, only `trace_id` and `parent_id` must be non-zero".to_owned(),
            });
        }
    });
    findings
}

/// قاعدة تمرير سياقيّة موحّدة لفحص مواصفة W3C `traceparent`.
#[cfg(feature = "cli")]
pub const LEVEL11_TRACEPARENT_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_level11_traceparent,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
