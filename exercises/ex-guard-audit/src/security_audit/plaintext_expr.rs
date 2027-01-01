//! Expression-level helpers for `plaintext_and_ssrf`.

use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, path_last_ident, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ExprLit, GenericArgument, Lit, Type};

use super::FindingSink;
use super::plaintext_and_ssrf::{
    SsrfState, check_format_macro, expr_is_digest_field_or_var, expr_is_secret_var,
    is_plaintext_digest_literal, is_plaintext_len_prefixed_key,
};

pub(super) fn emit_ssrf_findings(s: &SsrfState, sink: &mut FindingSink<'_>) {
    let has_fetch_or_resolve = s.has_fetch_webhook || (s.has_resolve_call && s.has_http_client_ctx);
    let has_validator = s.has_validate_pinned || s.has_validate_webhook || s.has_verify_pinned_url;
    if !has_fetch_or_resolve && !has_validator {
        return;
    }
    let stub_tag = if s.has_todo { "todo_stub" } else { "" };
    if !s.has_numeric_ip_guard {
        let numip_tag = if s.has_todo && !has_fetch_or_resolve {
            "todo_stub"
        } else {
            ""
        };
        sink.push(
            "ssrf_missing_numeric_ip_guard",
            1,
            numip_tag,
            "security-drift lint: SSRF pinning (`fetch_webhook_safely` / `validate_pinned_webhook_target` / `validate_webhook_target` / `verify_pinned_url` / `.resolve(...)`) must explicitly reject or validate numeric IP literal hosts (e.g., `host.parse::<IpAddr>()` + `is_public_ip` / `Host::Ipv4` / `Host::Ipv6`) because numeric IP literals bypass DNS `.resolve()` pinning",
        );
    }
    if s.has_validate_pinned && !s.has_legacy_ipv4_guard {
        sink.push(
            "ssrf_missing_legacy_ipv4_guard",
            1,
            stub_tag,
            "security-drift lint: host-level SSRF pinning (`validate_pinned_webhook_target`) must also reject legacy numeric IPv4 encodings (`looks_like_legacy_numeric_ipv4`, e.g. hex `0x7f000001`, octal `0177.0.0.1`, or integer `2130706433`)",
        );
    }
    if (s.has_validate_pinned || s.has_validate_webhook) && !s.has_localhost_subdomain {
        sink.push(
            "ssrf_missing_localhost_subdomain_guard",
            1,
            stub_tag,
            "security-drift lint: host-level SSRF validator must reject `*.localhost` subdomains (e.g., `ends_with(\".localhost\")`), not only exact `\"localhost\"`",
        );
    }
    if has_validator && !s.has_port_pin_parity {
        sink.push(
            "ssrf_missing_port_pin_parity",
            1,
            stub_tag,
            "security-drift lint: pinned SSRF helper must verify port parity against `pin.port()` / `port_or_known_default()`",
        );
    }
}

fn inspect_plaintext_call(call: &syn::ExprCall, sink: &mut FindingSink<'_>, ssrf: &mut SsrfState) {
    let Expr::Path(ep) = call.func.as_ref() else {
        return;
    };
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| ident_to_owned_stripped(&s.ident))
        .collect();
    if segs.len() >= 2 && segs[segs.len() - 2] == "AuthIssuer" && segs[segs.len() - 1] == "new" {
        sink.push(
            "l6_drifted_auth_issuer_new",
            ep.path.span().start().line,
            "AuthIssuer::new",
            "drifted AuthIssuer::new()",
        );
    }
    if segs.len() >= 2 && segs[segs.len() - 2] == "Client" && segs[segs.len() - 1] == "builder" {
        ssrf.has_http_client_ctx = true;
    }
    if segs.len() >= 2
        && matches!(
            segs[segs.len() - 2].as_str(),
            "IpAddr" | "Ipv4Addr" | "Ipv6Addr"
        )
        && segs[segs.len() - 1] == "from_str"
    {
        ssrf.has_numeric_ip_guard = true;
    }
    if segs.last().is_some_and(|s| s == "reject_ip_literal") {
        ssrf.has_numeric_ip_guard = true;
    }
    if segs
        .last()
        .is_some_and(|s| s == "looks_like_legacy_numeric_ipv4")
    {
        ssrf.has_legacy_ipv4_guard = true;
    }
    if segs.last().is_some_and(|s| s == "port_or_known_default") {
        ssrf.has_port_pin_parity = true;
    }
}

fn inspect_plaintext_method_call(
    mc: &syn::ExprMethodCall,
    sink: &mut FindingSink<'_>,
    ssrf: &mut SsrfState,
) {
    let line = mc.method.span().start().line;
    with_stripped_ident(&mc.method, |mname| {
        if mname == "unwrap_or_default"
            && mc.args.is_empty()
            && let Expr::Call(call) = mc.receiver.as_ref()
            && let Expr::Path(ep) = call.func.as_ref()
            && ep.path.segments.len() >= 2
            && ident_eq_raw(
                &ep.path.segments[ep.path.segments.len() - 1].ident,
                "try_new",
            )
        {
            let ty = ident_to_owned_stripped(&ep.path.segments[ep.path.segments.len() - 2].ident);
            sink.push(
                "try_new_unwrap_or_default",
                line,
                ty,
                "try_new().unwrap_or_default()",
            );
        }
        if mname == "resolve" {
            ssrf.has_resolve_call = true;
        }
        if mname == "port" && mc.args.is_empty() || mname == "port_or_known_default" {
            ssrf.has_port_pin_parity = true;
        }
        if mname == "parse"
            && let Some(tb) = &mc.turbofish
            && tb.args.iter().any(|a| {
                matches!(a, GenericArgument::Type(Type::Path(tp))
                    if path_last_ident(&tp.path).is_some_and(|id| with_stripped_ident(id, |n| matches!(n, "IpAddr" | "Ipv4Addr" | "Ipv6Addr"))))
            })
        {
            ssrf.has_numeric_ip_guard = true;
        }
    });
}

pub(super) fn inspect_plaintext_expr(
    expr: &Expr,
    sink: &mut FindingSink<'_>,
    ssrf: &mut SsrfState,
) {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(ls), ..
        }) => {
            let val = ls.value();
            if is_plaintext_len_prefixed_key(&val) {
                sink.push(
                    "plaintext_len_prefixed_key",
                    ls.span().start().line,
                    "",
                    "plaintext len-prefixed key",
                );
            }
            if val == ".localhost" {
                ssrf.has_localhost_subdomain = true;
            }
        }
        Expr::Lit(ExprLit {
            lit: Lit::ByteStr(lbs),
            ..
        }) => {
            if lbs.value() == b".localhost" {
                ssrf.has_localhost_subdomain = true;
            }
        }
        Expr::Macro(em) => {
            check_format_macro(&em.mac, sink);
            if let Some(last) = path_last_ident(&em.mac.path) {
                with_stripped_ident(last, |m| {
                    if m == "todo" {
                        ssrf.has_todo = true;
                    } else if m == "addr_of" || m == "addr_of_mut" {
                        sink.push(
                            "rust2024_legacy_addr_of",
                            last.span().start().line,
                            format!("{m}!"),
                            "legacy addr_of!",
                        );
                    }
                });
            }
        }
        Expr::Struct(es) => {
            if path_last_ident(&es.path).is_some_and(|id| ident_eq_raw(id, "StoredPasskey")) {
                sink.push(
                    "l6_drifted_stored_passkey_lit",
                    es.path.span().start().line,
                    "StoredPasskey",
                    "public struct literal",
                );
            }
            for f in &es.fields {
                if let syn::Member::Named(id) = &f.member
                    && with_stripped_ident(id, |n| {
                        matches!(
                            n,
                            "digest"
                                | "stored_digest"
                                | "fingerprint"
                                | "mac_digest"
                                | "secret_hash"
                                | "token_hash"
                        )
                    })
                    && let Expr::Lit(ExprLit {
                        lit: Lit::Str(ls), ..
                    }) = &f.expr
                    && is_plaintext_digest_literal(&ls.value())
                {
                    sink.push(
                        "plaintext_digest_field_literal",
                        id.span().start().line,
                        ident_to_owned_stripped(id),
                        "plaintext digest literal",
                    );
                }
            }
        }
        Expr::Binary(bin) if matches!(bin.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
            if (expr_is_secret_var(&bin.left) && expr_is_digest_field_or_var(&bin.right))
                || (expr_is_digest_field_or_var(&bin.left) && expr_is_secret_var(&bin.right))
            {
                sink.push(
                    "plaintext_secret_digest_cmp",
                    bin.left.span().start().line,
                    "",
                    "direct secret==digest cmp",
                );
            }
        }
        Expr::Call(call) => inspect_plaintext_call(call, sink, ssrf),
        Expr::MethodCall(mc) => inspect_plaintext_method_call(mc, sink, ssrf),
        Expr::Path(ep) => {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| ident_to_owned_stripped(&s.ident))
                .collect();
            for s in &segs {
                if matches!(
                    s.as_str(),
                    "reqwest" | "ClientBuilder" | "SocketAddr" | "pinned"
                ) {
                    ssrf.has_http_client_ctx = true;
                }
                if s == "looks_like_legacy_numeric_ipv4" {
                    ssrf.has_legacy_ipv4_guard = true;
                }
                if s == "reject_ip_literal" {
                    ssrf.has_numeric_ip_guard = true;
                }
            }
            if segs.len() >= 2
                && segs[segs.len() - 2] == "Host"
                && matches!(segs[segs.len() - 1].as_str(), "Ipv4" | "Ipv6")
            {
                ssrf.has_numeric_ip_guard = true;
            }
        }
        _ => {}
    }
}
