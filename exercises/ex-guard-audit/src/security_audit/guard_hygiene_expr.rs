//! Expression-level helpers for `guard_hygiene_extra`.

use std::collections::HashSet;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, is_single_ident_expr, path_last_ident, unwrap_expr, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Expr, ExprLit, Lit, Member};

use super::FindingSink;
use super::guard_hygiene_extra::{
    block_has_idx_assign_val_start_plus_1, expr_is_bytes_val_start_eq_lbrace,
    has_unquoted_json_redacted, is_self_clone, scan_macro_tokens_single_pass,
};

fn path_is_o1_refcount_type(path: &syn::Path) -> bool {
    path.segments.iter().any(|seg| {
        with_stripped_ident(&seg.ident, |name| {
            matches!(name, "Arc" | "Rc" | "Bytes" | "HeaderValue")
        })
    })
}

fn is_o1_refcount_clone_receiver(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Call(call) => {
            matches!(call.func.as_ref(), Expr::Path(ep) if path_is_o1_refcount_type(&ep.path))
        }
        Expr::MethodCall(mc) => is_o1_refcount_clone_receiver(&mc.receiver),
        _ => false,
    }
}

fn scan_loop_block_to_string(
    fn_name: &str,
    body: &syn::Block,
    seen: &mut HashSet<(usize, usize)>,
    sink: &mut FindingSink<'_>,
) {
    walk_block_prod_prunable(body, false, |ev, _| {
        if let AstEvent::Expr(Expr::MethodCall(mc)) = ev
            && mc.args.is_empty()
            && ident_eq_raw(&mc.method, "to_string")
        {
            let start = mc.method.span().start();
            if seen.insert((start.line, start.column)) {
                sink.push(
                    "loop_to_string",
                    start.line,
                    fn_name,
                    "per-iteration `.to_string()` inside loop",
                );
            }
        }
        WalkAction::Continue
    });
}

pub(super) fn scan_fn_hot_audit(fn_name: &str, block: &syn::Block, sink: &mut FindingSink<'_>) {
    let mut get_ref_count = 0usize;
    let mut first_get_ref_line = 0usize;
    let mut has_insert_and_get_ref = false;
    let mut has_contains_or_ensure = false;
    let mut seen_loop_to_string: HashSet<(usize, usize)> = HashSet::new();

    walk_block_prod_prunable(block, false, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::ForLoop(fl)) => {
                scan_loop_block_to_string(fn_name, &fl.body, &mut seen_loop_to_string, sink);
            }
            AstEvent::Expr(Expr::While(w)) => {
                scan_loop_block_to_string(fn_name, &w.body, &mut seen_loop_to_string, sink);
            }
            AstEvent::Expr(Expr::Loop(l)) => {
                scan_loop_block_to_string(fn_name, &l.body, &mut seen_loop_to_string, sink);
            }
            AstEvent::Expr(Expr::MethodCall(mc)) => {
                with_stripped_ident(&mc.method, |mname| {
                    let line = mc.method.span().start().line;
                    match mname {
                        "clone" if mc.args.is_empty() => match unwrap_expr(&mc.receiver) {
                            Expr::Index(_) => sink.push(
                                "indexed_hot_clone",
                                line,
                                fn_name,
                                "indexed hot-path `.clone()`",
                            ),
                            recv @ (Expr::Call(_) | Expr::MethodCall(_))
                                if !is_o1_refcount_clone_receiver(recv) =>
                            {
                                sink.push(
                                    "chained_hot_clone",
                                    line,
                                    fn_name,
                                    "chained hot-path `.clone()`",
                                );
                            }
                            _ => {}
                        },
                        "get_ref" => {
                            if get_ref_count == 0 {
                                first_get_ref_line = line;
                            }
                            get_ref_count += 1;
                        }
                        "insert_and_get_ref" => has_insert_and_get_ref = true,
                        "contains_key" | "ensure_cached" => has_contains_or_ensure = true,
                        _ => {}
                    }
                });
            }
            _ => {}
        }
        WalkAction::Continue
    });

    if fn_name == "get_or_insert_ref_with" && get_ref_count >= 2 {
        sink.push(
            "dataloader_double_probe",
            first_get_ref_line,
            fn_name,
            "multiple `get_ref` probes inside `get_or_insert_ref_with`",
        );
    } else if fn_name == "load_one" && get_ref_count >= 1 && has_insert_and_get_ref {
        sink.push(
            "dataloader_double_probe",
            first_get_ref_line,
            fn_name,
            "separate `get_ref` and `insert_and_get_ref` probes inside `load_one`",
        );
    } else if fn_name == "load_many_refs_into" && has_contains_or_ensure && get_ref_count >= 1 {
        sink.push(
            "dataloader_double_probe",
            first_get_ref_line,
            fn_name,
            "separate `contains_key`/`ensure_cached` and `get_ref` probes inside `load_many_refs_into`",
        );
    }
}

fn inspect_method_call(
    mc: &syn::ExprMethodCall,
    sink: &mut FindingSink<'_>,
    has_crypto_verify: &mut bool,
) {
    with_stripped_ident(&mc.method, |mname| {
        let line = mc.method.span().start().line;
        match mname {
            "enter_scope" | "leave_scope" => {
                sink.push("manual_scope_token", line, mname, "manual scope token");
            }
            "to_string" if mc.args.is_empty() => {
                if let Expr::Field(ef) = mc.receiver.as_ref()
                    && let Member::Named(ref id) = ef.member
                    && ident_eq_raw(id, "ident")
                {
                    sink.push(
                        "ident_to_string",
                        id.span().start().line,
                        ".ident.to_string()",
                        "forbidden .ident.to_string()",
                    );
                }
            }
            "clone" if mc.args.is_empty() => {
                if is_single_ident_expr(&mc.receiver, "bounded") {
                    sink.push(
                        "bounded_clone",
                        mc.receiver.span().start().line,
                        "bounded",
                        "forbidden clone on bounded",
                    );
                }
            }
            "cloned" if mc.args.is_empty() => {
                sink.push("dot_cloned", line, "cloned", "forbidden cloned adapter");
            }
            "get_or_insert_with" if mc.args.len() == 1 => {
                if let Some(Expr::Closure(cl)) = mc.args.first()
                    && cl.inputs.is_empty()
                    && is_self_clone(&cl.body)
                {
                    sink.push(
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
                    sink.push(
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
    sink: &mut FindingSink<'_>,
    has_axum_ctx: &mut bool,
    has_crypto_verify: &mut bool,
    raw_auth_header: &mut Option<(String, usize)>,
) {
    match expr {
        Expr::Unsafe(u) => {
            sink.push(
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
                sink.push(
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
                sink.push(
                    "has_alloc_budget_suite_macro",
                    last.span().start().line,
                    "allocation_budget_suite!",
                    "present",
                );
            }
            scan_macro_tokens_single_pass(&em.mac, seen_redacted, raw_auth_header, sink);
        }
        Expr::If(eif) => {
            if expr_is_bytes_val_start_eq_lbrace(&eif.cond)
                && block_has_idx_assign_val_start_plus_1(&eif.then_branch)
            {
                sink.push(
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
                        sink.push(
                            "manual_scope_token",
                            seg.ident.span().start().line,
                            name,
                            "manual scope token",
                        );
                    }
                    "struct_arc_only" => {
                        sink.push(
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
        Expr::MethodCall(mc) => inspect_method_call(mc, sink, has_crypto_verify),
        _ => {}
    }
}
