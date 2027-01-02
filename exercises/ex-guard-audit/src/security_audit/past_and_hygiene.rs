//! AST-backed rules for hardcoded 2023 timestamps, per-route `ConcurrencyLimitLayer`,
//! BFT hardcoded `safety_preserved: true`, hand-formatted `Max-Age=0` cookies, and
//! hand-rolled `BinaryHeap` expiry queues.

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_expr_prod_prunable, walk_file_prunable};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_to_owned_stripped, item_attrs, line_of,
    path_last_ident_eq, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Expr, ExprLit, Lit, Pat, Stmt, Type};

use super::clock_guards::{clock_unix_epoch_call_line, is_zero_fallback_method_call};
use crate::security_audit::SecurityAuditFinding;

const AUTH_CONTEXT_IDENTS: &[&str] = &[
    "auth", "token", "jwt", "paseto", "oauth", "oidc", "claims", "exp", "iat", "nbf", "now_unix",
    "bearer", "session",
];

const PAGINATION_IDENTS: &[&str] = &[
    "next_cursor",
    "page_cursor",
    "pagination",
    "decode_cursor",
    "encode_cursor",
];

fn is_hardcoded_2023_digits(digits: &str) -> bool {
    (digits.len() == 7 || digits.len() == 10) && digits.starts_with("1700000")
}

fn expr_contains_ident(expr: &Expr, target: &str) -> bool {
    let mut found = false;
    let _ = walk_expr_prod_prunable(expr, false, |ev, _| {
        if let AstEvent::Ident(id) = ev
            && ident_eq_raw(id, target)
        {
            found = true;
            return WalkAction::Break;
        }
        WalkAction::Continue
    });
    found
}

fn is_router_new(expr: &Expr) -> bool {
    let Expr::Call(ec) = expr else {
        return false;
    };
    let Expr::Path(ep) = ec.func.as_ref() else {
        return false;
    };
    let segs = &ep.path.segments;
    segs.len() >= 2
        && ident_eq_raw(&segs[segs.len() - 2].ident, "Router")
        && ident_eq_raw(&segs[segs.len() - 1].ident, "new")
}

fn is_service_builder_new(expr: &Expr) -> bool {
    let Expr::Call(ec) = expr else {
        return false;
    };
    let Expr::Path(ep) = ec.func.as_ref() else {
        return false;
    };
    let segs = &ep.path.segments;
    segs.len() >= 2
        && ident_eq_raw(&segs[segs.len() - 2].ident, "ServiceBuilder")
        && ident_eq_raw(&segs[segs.len() - 1].ident, "new")
}

fn check_test_attrs(attrs: &[syn::Attribute], has_test_attr: &mut bool) {
    for attr in attrs {
        if path_last_ident_eq(attr.path(), "test")
            || attrs_is_skipped_in_prod(std::slice::from_ref(attr))
        {
            *has_test_attr = true;
        }
    }
}

fn check_past_method_call(node: &syn::ExprMethodCall, findings: &mut Vec<SecurityAuditFinding>) {
    with_stripped_ident(&node.method, |m| {
        if clock_unix_epoch_call_line(&node.receiver).is_some()
            && is_zero_fallback_method_call(m, &node.args)
        {
            findings.push(SecurityAuditFinding {
                audit: "hardcoded_past_and_router",
                kind: "unix_epoch_fail_open_zero",
                line: line_of(node.method.span()),
                item_name: m.to_owned(),
                detail: String::new(),
            });
        }
        if m == "layer"
            && node
                .args
                .iter()
                .any(|a| expr_contains_ident(a, "ConcurrencyLimitLayer"))
        {
            let mut routes = 0usize;
            let mut cur = node.receiver.as_ref();
            let rooted_at_router = loop {
                match cur {
                    Expr::Paren(p) => cur = &p.expr,
                    Expr::MethodCall(inner) => {
                        if ident_eq_raw(&inner.method, "route") {
                            routes += 1;
                        }
                        cur = &inner.receiver;
                    }
                    other => break is_router_new(other),
                }
            };
            if rooted_at_router && routes >= 2 {
                findings.push(SecurityAuditFinding {
                    audit: "hardcoded_past_and_router",
                    kind: "per_route_concurrency_limit",
                    line: line_of(node.method.span()),
                    item_name: "ConcurrencyLimitLayer".to_owned(),
                    detail: String::new(),
                });
            }
        }
        if m == "service" {
            let mut has_concurrency_layer = false;
            let mut cur = node.receiver.as_ref();
            let rooted_at_service_builder = loop {
                match cur {
                    Expr::Paren(p) => cur = &p.expr,
                    Expr::MethodCall(inner) => {
                        if (ident_eq_raw(&inner.method, "layer")
                            || ident_eq_raw(&inner.method, "layer_fn"))
                            && inner
                                .args
                                .iter()
                                .any(|a| expr_contains_ident(a, "ConcurrencyLimitLayer"))
                        {
                            has_concurrency_layer = true;
                        }
                        cur = &inner.receiver;
                    }
                    other => break is_service_builder_new(other),
                }
            };
            if rooted_at_service_builder && has_concurrency_layer {
                findings.push(SecurityAuditFinding {
                    audit: "hardcoded_past_and_router",
                    kind: "server_wide_service_builder_concurrency_limit",
                    line: line_of(node.method.span()),
                    item_name: "ServiceBuilder".to_owned(),
                    detail: String::new(),
                });
            }
        }
    });
}

/// Audits hardcoded 2023 timestamps, fail-open `UNIX_EPOCH` fallbacks, per-route
/// `ConcurrencyLimitLayer`, and hardcoded BFT `safety_preserved: true`.
#[must_use]
pub fn audit_hardcoded_past_and_router(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut has_test_attr = false;
    let mut has_auth_context = false;
    let mut has_pagination_context = false;
    let mut findings = Vec::new();

    let _ = walk_file_prunable(ctx.parsed.file(), false, |ev, _| {
        match ev {
            AstEvent::Attribute(attr) => {
                check_test_attrs(std::slice::from_ref(attr), &mut has_test_attr)
            }
            AstEvent::Item(it) => {
                check_test_attrs(item_attrs(it), &mut has_test_attr);
                if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) {
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::Ident(id) => {
                let lower = ident_to_owned_stripped(id).to_ascii_lowercase();
                if AUTH_CONTEXT_IDENTS.contains(&lower.as_str()) {
                    has_auth_context = true;
                }
                if PAGINATION_IDENTS.contains(&lower.as_str()) {
                    has_pagination_context = true;
                }
            }
            AstEvent::Expr(Expr::Lit(ExprLit {
                lit: Lit::Int(li), ..
            })) if is_hardcoded_2023_digits(li.base10_digits()) => {
                findings.push(SecurityAuditFinding {
                    audit: "hardcoded_past_and_router",
                    kind: "hardcoded_2023_timestamp",
                    line: line_of(li.span()),
                    item_name: li.to_string(),
                    detail: String::new(),
                });
            }
            AstEvent::Expr(Expr::MethodCall(node)) => check_past_method_call(node, &mut findings),
            AstEvent::Expr(Expr::Struct(es)) => {
                for fv in &es.fields {
                    if let syn::Member::Named(id) = &fv.member
                        && ident_eq_raw(id, "safety_preserved")
                        && matches!(
                            &fv.expr,
                            Expr::Lit(ExprLit {
                                lit: Lit::Bool(lb), ..
                            }) if lb.value
                        )
                    {
                        findings.push(SecurityAuditFinding {
                            audit: "hardcoded_past_and_router",
                            kind: "bft_hardcoded_safety_preserved",
                            line: line_of(id.span()),
                            item_name: "safety_preserved".to_owned(),
                            detail: String::new(),
                        });
                    }
                }
            }
            AstEvent::Stmt(Stmt::Local(loc)) => {
                if let Some(init) = &loc.init
                    && matches!(
                        init.expr.as_ref(),
                        Expr::Lit(ExprLit {
                            lit: Lit::Bool(lb), ..
                        }) if lb.value
                    )
                {
                    let is_sp = match &loc.pat {
                        Pat::Ident(pi) => {
                            ident_eq_raw(&pi.ident, "safety_preserved") && pi.mutability.is_none()
                        }
                        Pat::Type(pt) => {
                            matches!(
                                pt.pat.as_ref(),
                                Pat::Ident(pi)
                                    if ident_eq_raw(&pi.ident, "safety_preserved")
                                        && pi.mutability.is_none()
                            )
                        }
                        _ => false,
                    };
                    if is_sp {
                        findings.push(SecurityAuditFinding {
                            audit: "hardcoded_past_and_router",
                            kind: "bft_hardcoded_safety_preserved",
                            line: line_of(loc.pat.span()),
                            item_name: "safety_preserved".to_owned(),
                            detail: String::new(),
                        });
                    }
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });

    for (flag, kind) in [
        (has_test_attr, "has_test_attr"),
        (has_auth_context, "has_auth_context"),
        (has_pagination_context, "has_pagination_context"),
    ] {
        if flag {
            findings.push(SecurityAuditFinding {
                audit: "hardcoded_past_and_router",
                kind,
                line: 1,
                item_name: String::new(),
                detail: String::new(),
            });
        }
    }
    findings
}

fn type_mentions_binary_heap(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            ident_eq_raw(&seg.ident, "BinaryHeap")
                || match &seg.arguments {
                    syn::PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| {
                        matches!(arg, syn::GenericArgument::Type(inner) if type_mentions_binary_heap(inner))
                    }),
                    _ => false,
                }
        }),
        Type::Reference(r) => type_mentions_binary_heap(&r.elem),
        Type::Paren(p) => type_mentions_binary_heap(&p.elem),
        Type::Group(g) => type_mentions_binary_heap(&g.elem),
        Type::Slice(s) => type_mentions_binary_heap(&s.elem),
        Type::Array(a) => type_mentions_binary_heap(&a.elem),
        Type::Tuple(t) => t.elems.iter().any(type_mentions_binary_heap),
        _ => false,
    }
}

/// Audits hand-formatted `Max-Age=0` cookies and hand-rolled `BinaryHeap` expiry queues.
fn record_ttl_fn_name(
    ident: &syn::Ident,
    findings: &mut Vec<SecurityAuditFinding>,
    evict_expired_line: &mut Option<usize>,
) {
    let name = ident_to_owned_stripped(ident);
    if name == "compact_expiry_heap" {
        super::FindingSink::new("ttl_and_cookie_extra", findings).push(
            "hand_rolled_expiry_heap",
            line_of(ident.span()),
            name,
            "",
        );
    } else if name == "evict_expired" && evict_expired_line.is_none() {
        *evict_expired_line = Some(line_of(ident.span()));
    }
}

#[must_use]
pub fn audit_ttl_and_cookie_extra(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut has_binary_heap = false;
    let mut evict_expired_line: Option<usize> = None;
    let mut findings = Vec::new();

    let _ = walk_file_prunable(ctx.parsed.file(), false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemStruct(st) => {
                for f in &st.fields {
                    if let Some(fid) = &f.ident {
                        let fname = ident_to_owned_stripped(fid);
                        if (fname == "expiry_heap" || fname == "expiry_queue")
                            && type_mentions_binary_heap(&f.ty)
                        {
                            findings.push(SecurityAuditFinding {
                                audit: "ttl_and_cookie_extra",
                                kind: "hand_rolled_expiry_heap",
                                line: line_of(fid.span()),
                                item_name: fname,
                                detail: String::new(),
                            });
                        }
                    }
                }
            }
            AstEvent::ItemFn(f) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs) {
                    return WalkAction::SkipChildren;
                }
                record_ttl_fn_name(&f.sig.ident, &mut findings, &mut evict_expired_line);
            }
            AstEvent::ImplItemFn(f) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs) {
                    return WalkAction::SkipChildren;
                }
                record_ttl_fn_name(&f.sig.ident, &mut findings, &mut evict_expired_line);
            }
            AstEvent::Ident(id) if ident_eq_raw(id, "BinaryHeap") => has_binary_heap = true,
            AstEvent::Expr(Expr::Lit(ExprLit {
                lit: Lit::Str(ls), ..
            })) => {
                let val = ls.value();
                if val.contains("Max-Age=0")
                    && (val.contains("Path=/")
                        || val.contains("HttpOnly")
                        || val.contains("SameSite="))
                {
                    findings.push(SecurityAuditFinding {
                        audit: "ttl_and_cookie_extra",
                        kind: "hand_formatted_clear_cookie",
                        line: line_of(ls.span()),
                        item_name: String::new(),
                        detail: String::new(),
                    });
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });

    if has_binary_heap
        && let Some(line) = evict_expired_line
        && !findings.iter().any(|f| f.kind == "hand_rolled_expiry_heap")
    {
        findings.push(SecurityAuditFinding {
            audit: "ttl_and_cookie_extra",
            kind: "binary_heap_with_evict_expired",
            line,
            item_name: "evict_expired".to_owned(),
            detail: String::new(),
        });
    }
    findings
}
