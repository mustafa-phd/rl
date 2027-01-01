//! Expression-level helpers for `guard_hygiene_extra`.

use std::collections::HashSet;

use ex_ast_core::shared::{ident_eq_raw, with_stripped_ident};
use syn::spanned::Spanned;
use syn::{Expr, ExprLit, Lit, Member};

use super::SecurityAuditFinding;
use super::guard_hygiene_extra::{
    block_has_idx_assign_val_start_plus_1, expr_is_bytes_val_start_eq_lbrace,
    has_unquoted_json_redacted, is_self_clone, is_single_ident_expr, path_last_ident, push,
    scan_macro_for_raw_auth_header, scan_macro_for_unquoted_redacted,
};

fn inspect_method_call(
    mc: &syn::ExprMethodCall,
    findings: &mut Vec<SecurityAuditFinding>,
    has_crypto_verify: &mut bool,
) {
    with_stripped_ident(&mc.method, |mname| {
        let line = mc.method.span().start().line;
        match mname {
            "enter_scope" | "leave_scope" => {
                push(
                    findings,
                    "manual_scope_token",
                    line,
                    mname,
                    "manual scope token",
                );
            }
            "to_string" if mc.args.is_empty() => {
                if let Expr::Field(ef) = mc.receiver.as_ref()
                    && let Member::Named(ref id) = ef.member
                    && ident_eq_raw(id, "ident")
                {
                    push(
                        findings,
                        "ident_to_string",
                        id.span().start().line,
                        ".ident.to_string()",
                        "forbidden .ident.to_string()",
                    );
                }
            }
            "clone" if mc.args.is_empty() => {
                if is_single_ident_expr(&mc.receiver, "bounded") {
                    push(
                        findings,
                        "bounded_clone",
                        mc.receiver.span().start().line,
                        "bounded",
                        "forbidden clone on bounded",
                    );
                }
            }
            "cloned" if mc.args.is_empty() => {
                push(
                    findings,
                    "dot_cloned",
                    line,
                    "cloned",
                    "forbidden cloned adapter",
                );
            }
            "get_or_insert_with" if mc.args.len() == 1 => {
                if let Expr::Closure(cl) = &mc.args[0]
                    && cl.inputs.is_empty()
                    && is_self_clone(&cl.body)
                {
                    push(
                        findings,
                        "get_or_insert_with_self_clone",
                        line,
                        "get_or_insert_with",
                        "forbidden self clone",
                    );
                }
            }
            "expect" | "unwrap" => {
                if let Expr::Call(call) = mc.receiver.as_ref()
                    && let Expr::Path(ep) = call.func.as_ref()
                    && let Some(last) = path_last_ident(&ep.path)
                    && (ident_eq_raw(last, "from_utf8") || ident_eq_raw(last, "from_utf8_mut"))
                {
                    push(
                        findings,
                        "from_utf8_panic_chain",
                        last.span().start().line,
                        mname,
                        "from_utf8 panic chain",
                    );
                }
            }
            "verify_slice" | "authenticate" | "authenticate_at" | "verify_token" | "verify_mac" => {
                *has_crypto_verify = true;
            }
            _ => {}
        }
    });
}

pub(super) fn inspect_expr(
    expr: &Expr,
    seen_redacted: &mut HashSet<(usize, usize)>,
    findings: &mut Vec<SecurityAuditFinding>,
    has_axum_ctx: &mut bool,
    has_crypto_verify: &mut bool,
    raw_auth_header: &mut Option<(String, usize)>,
) {
    match expr {
        Expr::Unsafe(u) => {
            push(
                findings,
                "production_unsafe",
                u.unsafe_token.span.start().line,
                "unsafe",
                "unsafe block",
            );
        }
        Expr::Lit(ExprLit {
            lit: Lit::Str(ls), ..
        }) => {
            let val = ls.value();
            let start = ls.span().start();
            if has_unquoted_json_redacted(&val) && seen_redacted.insert((start.line, start.column))
            {
                push(
                    findings,
                    "unquoted_json_redacted",
                    start.line,
                    "",
                    "unquoted `[REDACTED]`",
                );
            }
            if raw_auth_header.is_none() {
                let lower = val.to_ascii_lowercase();
                if matches!(lower.as_str(), "x-tenant-id" | "x-user-id" | "x-role") {
                    *raw_auth_header = Some((lower, start.line));
                }
            }
        }
        Expr::Macro(em) => {
            if let Some(last) = path_last_ident(&em.mac.path)
                && ident_eq_raw(last, "allocation_budget_suite")
            {
                push(
                    findings,
                    "has_alloc_budget_suite_macro",
                    last.span().start().line,
                    "allocation_budget_suite!",
                    "present",
                );
            }
            scan_macro_for_unquoted_redacted(&em.mac, seen_redacted, findings);
            scan_macro_for_raw_auth_header(&em.mac, raw_auth_header);
        }
        Expr::If(eif) => {
            if expr_is_bytes_val_start_eq_lbrace(&eif.cond)
                && block_has_idx_assign_val_start_plus_1(&eif.then_branch)
            {
                push(
                    findings,
                    "unredacted_sensitive_obj_descent",
                    eif.if_token.span.start().line,
                    "",
                    "unredacted descent into sensitive `{` JSON object",
                );
            }
        }
        Expr::Path(ep) => {
            for seg in &ep.path.segments {
                with_stripped_ident(&seg.ident, |name| match name {
                    "enter_scope" | "leave_scope" => {
                        push(
                            findings,
                            "manual_scope_token",
                            seg.ident.span().start().line,
                            name,
                            "manual scope token",
                        );
                    }
                    "struct_arc_only" => {
                        push(
                            findings,
                            "struct_arc_only_ident",
                            seg.ident.span().start().line,
                            name,
                            "duplicate map",
                        );
                    }
                    "axum" | "HeaderMap" | "FromRequestParts" => *has_axum_ctx = true,
                    "verify_slice" | "HmacSha256" | "Hmac" | "authenticate" | "authenticate_at"
                    | "AuthIssuer" | "verify_token" | "verify_mac" => *has_crypto_verify = true,
                    _ => {}
                });
            }
        }
        Expr::MethodCall(mc) => inspect_method_call(mc, findings, has_crypto_verify),
        _ => {}
    }
}
