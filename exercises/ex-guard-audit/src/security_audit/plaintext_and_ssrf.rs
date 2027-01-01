//! AST rules for plaintext secret / forgeable fingerprint guards, SSRF / HTTP/2 downgrade
//! guardrails, pre-auth error zero-alloc checks, legacy `addr_of!`, and ReBAC visited-before-depth.

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_file_prunable};
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned_stripped, with_stripped_ident};
use proc_macro2::TokenTree;
use quote::ToTokens;
use syn::{
    Expr, Fields, GenericArgument, GenericParam, Item, PathArguments, ReturnType, Stmt, Type,
    Visibility,
};

use super::plaintext_expr::{emit_ssrf_findings, inspect_plaintext_expr};
use super::preauth_and_ssrf::{
    check_h2_downgrade_fn, check_preauth_error_items, check_rebac_check_access,
    collect_heap_aliases, is_test_only_event,
};
use super::{SecurityAuditFinding, path_last};

const AUDIT: &str = "plaintext_and_ssrf";

pub(super) fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    out.push(SecurityAuditFinding {
        audit: AUDIT,
        kind,
        line: line.max(1),
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

pub(super) fn is_plaintext_len_prefixed_key(s: &str) -> bool {
    let mut w = [""; 6];
    let mut filled = 0usize;
    for part in s.split(':') {
        if filled < 6 {
            w[filled] = part;
            filled += 1;
            if filled < 6 {
                continue;
            }
        } else {
            w.copy_within(1..6, 0);
            w[5] = part;
        }
        if !w[0].is_empty()
            && w[0].bytes().all(|b| b.is_ascii_digit())
            && matches!(w[1], "sk_live" | "sk_test")
            && !w[2].is_empty()
            && w[2].bytes().all(|b| b.is_ascii_digit())
            && !w[3].is_empty()
            && !w[4].is_empty()
            && w[4].bytes().all(|b| b.is_ascii_digit())
            && !w[5].is_empty()
        {
            return true;
        }
    }
    false
}

pub(super) fn is_plaintext_digest_literal(val: &str) -> bool {
    if let Some(rest) = val.strip_prefix("sec_v") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if val.starts_with("sk_live_") || val.starts_with("sk_test_") {
        return val.len() > 8;
    }
    val.starts_with("secret")
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_forgeable_sig_fmt(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    for prefix in ["sig", "mac", "tag", "hmac", "digest", "fp", "fingerprint"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let trimmed = rest.trim_start();
            if let Some(after_sep) = trimmed.strip_prefix([':', '=', '_', '-'])
                && after_sep.trim() == "{}"
            {
                return true;
            }
        }
    }
    false
}

fn has_6_colon_placeholders(val: &str) -> bool {
    let mut count = 0usize;
    let mut rest = val;
    while let Some(idx) = rest.find("{}") {
        count += 1;
        rest = &rest[idx + 2..];
        let trimmed = rest.trim_start();
        if count == 6 {
            return true;
        }
        if let Some(after) = trimmed.strip_prefix(':') {
            rest = after;
        } else {
            count = 0;
        }
    }
    false
}

pub(super) fn check_format_macro(mac: &syn::Macro, out: &mut Vec<SecurityAuditFinding>) {
    let Some(last) = path_last(&mac.path) else {
        return;
    };
    if !ident_eq_raw(last, "format") {
        return;
    }
    let line = last.span().start().line;
    let mut first_lit: Option<String> = None;
    let mut has_secret_arg = false;
    let mut has_len_call = false;
    let tokens_str = mac.tokens.to_string();
    if tokens_str.contains(". len ()") || tokens_str.contains(".len()") {
        has_len_call = true;
    }
    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        while !input.is_empty() {
            let tt: TokenTree = input.parse()?;
            match tt {
                TokenTree::Literal(lit) if first_lit.is_none() => {
                    if let Ok(ls) = syn::parse2::<syn::LitStr>(TokenTree::Literal(lit).into()) {
                        first_lit = Some(ls.value());
                    }
                }
                TokenTree::Ident(id)
                    if with_stripped_ident(&id, |n| {
                        matches!(n, "secret" | "raw_secret" | "api_key")
                    }) =>
                {
                    has_secret_arg = true;
                }
                _ => {}
            }
        }
        Ok(())
    });
    if let Some(fmt) = first_lit {
        if has_6_colon_placeholders(&fmt) && has_secret_arg {
            push(
                out,
                "plaintext_len_prefixed_key",
                line,
                "format!",
                "6-part length-prefixed secret",
            );
        }
        if is_forgeable_sig_fmt(&fmt) && has_len_call {
            push(
                out,
                "forgeable_len_only_fingerprint",
                line,
                "format!",
                "key-length-only sig format",
            );
        }
    }
}

pub(super) fn expr_is_secret_var(expr: &Expr) -> bool {
    matches!(expr, Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1
        && with_stripped_ident(&ep.path.segments[0].ident, |n| matches!(n, "secret" | "raw_secret")))
}

pub(super) fn expr_is_digest_field_or_var(expr: &Expr) -> bool {
    match expr {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            with_stripped_ident(&ep.path.segments[0].ident, |n| {
                matches!(
                    n,
                    "digest" | "stored_digest" | "fingerprint" | "mac_digest" | "secret_hash"
                )
            })
        }
        Expr::Field(ef) => matches!(
            &ef.member,
            syn::Member::Named(id) if with_stripped_ident(id, |n| {
                matches!(n, "digest" | "stored_digest" | "fingerprint" | "mac_digest" | "secret_hash")
            })
        ),
        _ => false,
    }
}

fn expr_is_secret_len_to_bytes(expr: &Expr) -> bool {
    let Expr::MethodCall(mc) = expr else {
        return false;
    };
    if !with_stripped_ident(&mc.method, |m| {
        matches!(m, "to_le_bytes" | "to_be_bytes" | "to_ne_bytes")
    }) {
        return false;
    }
    let Expr::MethodCall(inner) = mc.receiver.as_ref() else {
        return false;
    };
    if !ident_eq_raw(&inner.method, "len") || !inner.args.is_empty() {
        return false;
    }
    matches!(
        inner.receiver.as_ref(),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1
            && with_stripped_ident(&ep.path.segments[0].ident, |n| {
                matches!(n, "key" | "secret" | "token" | "raw" | "api_key")
            })
    )
}

fn check_forgeable_one_liner_fn(
    sig: &syn::Signature,
    block: &syn::Block,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let name = ident_to_owned_stripped(&sig.ident);
    let stripped = name.strip_prefix("compute_").unwrap_or(&name);
    let stripped = stripped.strip_prefix("api_key_").unwrap_or(stripped);
    if !matches!(
        stripped,
        "mac" | "hmac" | "sig" | "signature" | "digest" | "fingerprint"
    ) {
        return;
    }
    if block.stmts.len() != 1 {
        return;
    }
    let Stmt::Expr(expr, None) = &block.stmts[0] else {
        return;
    };
    let s = expr.to_token_stream().to_string();
    let is_fmt_len = matches!(expr, Expr::Macro(em) if path_last(&em.mac.path).is_some_and(|id| ident_eq_raw(id, "format")))
        && (s.contains(". len ()") || s.contains(".len()"));
    let is_bytes_len = s.contains(". len () . to_le_bytes ()")
        || s.contains(". len () . to_be_bytes ()")
        || s.contains(". len () . to_ne_bytes ()");
    if is_fmt_len || is_bytes_len {
        push(
            out,
            "forgeable_len_only_fingerprint",
            sig.ident.span().start().line,
            name,
            "one-liner len-only fingerprint",
        );
    }
}

fn check_format_set_cookie_sig(sig: &syn::Signature, out: &mut Vec<SecurityAuditFinding>) {
    if !ident_eq_raw(&sig.ident, "format_set_cookie") {
        return;
    }
    let line = sig.ident.span().start().line;
    let valid = match &sig.output {
        ReturnType::Default => false,
        ReturnType::Type(_, ty) => {
            if let Type::Path(tp) = ty.as_ref()
                && let Some(last) = tp.path.segments.last()
                && ident_eq_raw(&last.ident, "Result")
                && let PathArguments::AngleBracketed(ab) = &last.arguments
                && let Some(GenericArgument::Type(Type::Path(ok_tp))) = ab.args.first()
                && let Some(ok_last) = ok_tp.path.segments.last()
            {
                ident_eq_raw(&ok_last.ident, "SecretString")
            } else {
                false
            }
        }
    };
    if !valid {
        let shown = match &sig.output {
            ReturnType::Default => "()".to_owned(),
            ReturnType::Type(_, ty) => ty.to_token_stream().to_string(),
        };
        push(
            out,
            "format_set_cookie_bad_ret",
            line,
            "format_set_cookie",
            shown,
        );
    }
}

fn check_ex05_verify_sig(sig: &syn::Signature, is_pub: bool, out: &mut Vec<SecurityAuditFinding>) {
    if !is_pub || !ident_eq_raw(&sig.ident, "verify") {
        return;
    }
    let ok = if let ReturnType::Type(_, ty) = &sig.output {
        let compact: String = ty
            .to_token_stream()
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        compact.starts_with("Result<VerifiedApiKey<'") && compact.ends_with(">,ApiKeyError>")
    } else {
        false
    };
    if ok {
        push(
            out,
            "ex05_verify_sig_ok",
            sig.ident.span().start().line,
            "verify",
            "valid",
        );
    }
}

#[derive(Default)]
pub(super) struct SsrfState {
    pub(super) has_todo: bool,
    pub(super) has_fetch_webhook: bool,
    pub(super) has_validate_pinned: bool,
    pub(super) has_validate_webhook: bool,
    pub(super) has_verify_pinned_url: bool,
    pub(super) has_resolve_call: bool,
    pub(super) has_http_client_ctx: bool,
    pub(super) has_numeric_ip_guard: bool,
    pub(super) has_legacy_ipv4_guard: bool,
    pub(super) has_localhost_subdomain: bool,
    pub(super) has_port_pin_parity: bool,
}

/// Audits plaintext secrets, forgeable fingerprints, SSRF/H2 downgrade, preauth error allocs,
/// legacy `addr_of!`, and ReBAC `check_access` visited-before-depth.
#[must_use]
pub fn audit_plaintext_and_ssrf(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let skip_cfg_test = ctx.skip_cfg_test();
    let file = ctx.parsed.file();
    let mut ssrf = SsrfState::default();

    let aliases = collect_heap_aliases(file, skip_cfg_test);
    check_preauth_error_items(file, skip_cfg_test, &aliases, &mut findings);

    walk_file_prunable(file, false, |ev, _| {
        if skip_cfg_test && is_test_only_event(&ev) {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Item(Item::Struct(st))
                if ident_eq_raw(&st.ident, "VerifiedApiKey")
                    && matches!(st.vis, Visibility::Public(_)) =>
            {
                let has_lt = st
                    .generics
                    .params
                    .iter()
                    .any(|p| matches!(p, GenericParam::Lifetime(_)));
                let mut has_borrowed_lt = false;
                let mut has_owned_string = false;
                if let Fields::Named(named) = &st.fields {
                    for f in &named.named {
                        let ts = f.ty.to_token_stream().to_string();
                        if ts.contains("& '") || ts.contains("&'") {
                            has_borrowed_lt = true;
                        }
                        if matches!(&f.ty, Type::Path(tp) if path_last(&tp.path).is_some_and(|id| ident_eq_raw(id, "String")))
                        {
                            has_owned_string = true;
                        }
                    }
                }
                if has_lt && has_borrowed_lt && !has_owned_string {
                    push(
                        &mut findings,
                        "ex05_verified_api_key_ok",
                        st.ident.span().start().line,
                        "VerifiedApiKey",
                        "valid",
                    );
                }
            }
            AstEvent::Item(Item::Fn(f)) => {
                let name = ident_to_owned_stripped(&f.sig.ident);
                let line = f.sig.ident.span().start().line;
                match name.as_str() {
                    "fetch_webhook_safely" => ssrf.has_fetch_webhook = true,
                    "validate_pinned_webhook_target" => ssrf.has_validate_pinned = true,
                    "validate_webhook_target" => ssrf.has_validate_webhook = true,
                    "verify_pinned_url" => ssrf.has_verify_pinned_url = true,
                    _ => {}
                }
                check_format_set_cookie_sig(&f.sig, &mut findings);
                check_forgeable_one_liner_fn(&f.sig, &f.block, &mut findings);
                check_ex05_verify_sig(
                    &f.sig,
                    matches!(f.vis, Visibility::Public(_)),
                    &mut findings,
                );
                check_h2_downgrade_fn(&name, line, &f.block, &mut findings);
                check_rebac_check_access(&name, line, &f.block, &mut findings);
            }
            AstEvent::ImplItemFn(m) => {
                let name = ident_to_owned_stripped(&m.sig.ident);
                let line = m.sig.ident.span().start().line;
                check_format_set_cookie_sig(&m.sig, &mut findings);
                check_forgeable_one_liner_fn(&m.sig, &m.block, &mut findings);
                check_ex05_verify_sig(
                    &m.sig,
                    matches!(m.vis, Visibility::Public(_)),
                    &mut findings,
                );
                check_h2_downgrade_fn(&name, line, &m.block, &mut findings);
                check_rebac_check_access(&name, line, &m.block, &mut findings);
            }
            AstEvent::Item(Item::Use(iu)) => {
                let s = iu.tree.to_token_stream().to_string();
                if s.contains("reqwest") || s.contains("ClientBuilder") || s.contains("SocketAddr")
                {
                    ssrf.has_http_client_ctx = true;
                }
            }
            AstEvent::Stmt(Stmt::Local(loc)) => {
                let pat_s = loc.pat.to_token_stream().to_string();
                let is_sig_var = [
                    "sig",
                    "signature",
                    "mac",
                    "tag",
                    "hmac",
                    "digest",
                    "fingerprint",
                ]
                .iter()
                .any(|k| {
                    pat_s
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .any(|tok| tok == *k)
                });
                if is_sig_var
                    && let Some(init) = &loc.init
                    && expr_is_secret_len_to_bytes(&init.expr)
                {
                    push(
                        &mut findings,
                        "forgeable_len_only_fingerprint",
                        loc.let_token.span.start().line,
                        "",
                        "len().to_*_bytes()",
                    );
                }
            }
            AstEvent::Stmt(Stmt::Macro(sm)) => {
                check_format_macro(&sm.mac, &mut findings);
                if let Some(last) = path_last(&sm.mac.path)
                    && with_stripped_ident(last, |m| matches!(m, "addr_of" | "addr_of_mut"))
                {
                    let name = ident_to_owned_stripped(last);
                    push(
                        &mut findings,
                        "rust2024_legacy_addr_of",
                        last.span().start().line,
                        format!("{name}!"),
                        "legacy addr_of!",
                    );
                }
            }
            AstEvent::Expr(expr) => {
                inspect_plaintext_expr(expr, &mut findings, &mut ssrf);
            }
            _ => {}
        }
        WalkAction::Continue
    });

    emit_ssrf_findings(&ssrf, &mut findings);
    findings
}
