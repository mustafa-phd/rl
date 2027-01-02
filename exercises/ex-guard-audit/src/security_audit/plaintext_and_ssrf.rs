//! AST rules for plaintext secret / forgeable fingerprint guards, SSRF / HTTP/2 downgrade
//! guardrails, pre-auth error zero-alloc checks, legacy `addr_of!`, and ReBAC visited-before-depth.

use std::collections::HashMap;

use ex_ast_core::ast::walker::AstEvent;
use ex_ast_core::shared::{
    expr_has_method_chain, format_tokens_display, ident_eq_raw, ident_to_owned_stripped,
    macro_has_zero_arg_method, pat_mentions_any_ident, path_last_ident, path_last_ident_eq,
    type_has_borrowed_lifetime, use_tree_mentions_any_ident, with_stripped_ident,
};
use proc_macro2::TokenTree;
use syn::{
    Expr, Fields, GenericArgument, GenericParam, Item, PathArguments, ReturnType, Stmt, Type,
    Visibility,
};

use super::plaintext_expr::{emit_ssrf_findings, inspect_plaintext_expr};
use super::preauth_and_ssrf::{
    PreauthCandidate, check_h2_downgrade_fn, check_preauth_candidates, check_rebac_check_access,
    collect_use_tree_aliases, is_preauth_error_name, preauth_candidate_from_enum,
    preauth_candidate_from_struct, record_type_alias, resolve_heap_aliases,
};
use super::{FindingSink, SecurityAuditFinding};
use crate::{AstPassKind, AstPassRule, AstPassSession, AuditContext};

const AUDIT: &str = "plaintext_and_ssrf";

pub(super) fn is_plaintext_len_prefixed_key(s: &str) -> bool {
    let mut w = [""; 6];
    let mut filled = 0usize;
    for part in s.split(':') {
        if let Some(slot) = w.get_mut(filled) {
            *slot = part;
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
        let Some(after_ph) = rest.get(idx + 2..) else {
            break;
        };
        rest = after_ph;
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

pub(super) fn check_format_macro(mac: &syn::Macro, sink: &mut FindingSink<'_>) {
    let Some(last) = path_last_ident(&mac.path) else {
        return;
    };
    if !ident_eq_raw(last, "format") {
        return;
    }
    let line = last.span().start().line;
    let mut first_lit: Option<String> = None;
    let mut has_secret_arg = false;
    let has_len_call = macro_has_zero_arg_method(mac, "len");
    let _ = ex_ast_core::ast::parse_macro_body_with(mac, |input: syn::parse::ParseStream<'_>| {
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
            sink.push(
                "plaintext_len_prefixed_key",
                line,
                "format!",
                "6-part length-prefixed secret",
            );
        }
        if is_forgeable_sig_fmt(&fmt) && has_len_call {
            sink.push(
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
        && ep.path.segments.first().is_some_and(|s| with_stripped_ident(&s.ident, |n| matches!(n, "secret" | "raw_secret"))))
}

pub(super) fn expr_is_digest_field_or_var(expr: &Expr) -> bool {
    match expr {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            ep.path.segments.first().is_some_and(|s| {
                with_stripped_ident(&s.ident, |n| {
                    matches!(
                        n,
                        "digest" | "stored_digest" | "fingerprint" | "mac_digest" | "secret_hash"
                    )
                })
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
            && ep.path.segments.first().is_some_and(|s| with_stripped_ident(&s.ident, |n| {
                matches!(n, "key" | "secret" | "token" | "raw" | "api_key")
            }))
    )
}

fn check_forgeable_one_liner_fn(
    sig: &syn::Signature,
    block: &syn::Block,
    sink: &mut FindingSink<'_>,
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
    let [Stmt::Expr(expr, None)] = block.stmts.as_slice() else {
        return;
    };
    let is_fmt_len = matches!(
        expr,
        Expr::Macro(em) if path_last_ident_eq(&em.mac.path, "format") && macro_has_zero_arg_method(&em.mac, "len")
    );
    let is_bytes_len =
        expr_has_method_chain(expr, "len", &["to_le_bytes", "to_be_bytes", "to_ne_bytes"]);
    if is_fmt_len || is_bytes_len {
        sink.push(
            "forgeable_len_only_fingerprint",
            sig.ident.span().start().line,
            name,
            "one-liner len-only fingerprint",
        );
    }
}

fn check_format_set_cookie_sig(sig: &syn::Signature, sink: &mut FindingSink<'_>) {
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
            ReturnType::Type(_, ty) => format_tokens_display(ty),
        };
        sink.push(
            "format_set_cookie_bad_ret",
            line,
            "format_set_cookie",
            shown,
        );
    }
}

fn is_ex05_verify_return_type(ty: &Type) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    if tp.qself.is_some() || tp.path.segments.len() != 1 {
        return false;
    }
    let Some(res_seg) = tp.path.segments.first() else {
        return false;
    };
    if !ident_eq_raw(&res_seg.ident, "Result") {
        return false;
    }
    let PathArguments::AngleBracketed(ab) = &res_seg.arguments else {
        return false;
    };
    if ab.args.len() != 2 {
        return false;
    }
    let Some(GenericArgument::Type(Type::Path(ok_tp))) = ab.args.first() else {
        return false;
    };
    let Some(GenericArgument::Type(Type::Path(err_tp))) = ab.args.iter().nth(1) else {
        return false;
    };
    let Some(ok_seg) = ok_tp.path.segments.first() else {
        return false;
    };
    if ok_tp.qself.is_some()
        || ok_tp.path.segments.len() != 1
        || !ident_eq_raw(&ok_seg.ident, "VerifiedApiKey")
    {
        return false;
    }
    let PathArguments::AngleBracketed(ok_ab) = &ok_seg.arguments else {
        return false;
    };
    if !matches!(ok_ab.args.first(), Some(GenericArgument::Lifetime(_))) {
        return false;
    }
    err_tp.qself.is_none()
        && err_tp.path.segments.len() == 1
        && err_tp
            .path
            .segments
            .first()
            .is_some_and(|s| ident_eq_raw(&s.ident, "ApiKeyError") && s.arguments.is_empty())
}

fn check_ex05_verify_sig(sig: &syn::Signature, is_pub: bool, sink: &mut FindingSink<'_>) {
    if !is_pub || !ident_eq_raw(&sig.ident, "verify") {
        return;
    }
    let ok = matches!(&sig.output, ReturnType::Type(_, ty) if is_ex05_verify_return_type(ty));
    if ok {
        sink.push(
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

#[derive(Default)]
struct PlaintextAndSsrfSession {
    ssrf: SsrfState,
    direct_aliases: HashMap<String, String>,
    preauth_candidates: Vec<PreauthCandidate>,
}

impl<'ast> AstPassSession<'ast> for PlaintextAndSsrfSession {
    fn on_event(
        &mut self,
        ev: &AstEvent<'_>,
        _ctx: &AuditContext<'ast>,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        let mut sink = FindingSink::new(AUDIT, out);
        match *ev {
            AstEvent::Item(Item::Type(it)) => {
                record_type_alias(it, &mut self.direct_aliases);
            }
            AstEvent::Item(Item::Enum(en)) => {
                if is_preauth_error_name(&en.ident) {
                    self.preauth_candidates
                        .push(preauth_candidate_from_enum(en));
                }
            }
            AstEvent::Item(Item::Struct(st)) => {
                if is_preauth_error_name(&st.ident) {
                    self.preauth_candidates
                        .push(preauth_candidate_from_struct(st));
                }
                if ident_eq_raw(&st.ident, "VerifiedApiKey")
                    && matches!(st.vis, Visibility::Public(_))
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
                            if type_has_borrowed_lifetime(&f.ty) {
                                has_borrowed_lt = true;
                            }
                            if matches!(&f.ty, Type::Path(tp) if path_last_ident_eq(&tp.path, "String"))
                            {
                                has_owned_string = true;
                            }
                        }
                    }
                    if has_lt && has_borrowed_lt && !has_owned_string {
                        sink.push(
                            "ex05_verified_api_key_ok",
                            st.ident.span().start().line,
                            "VerifiedApiKey",
                            "valid",
                        );
                    }
                }
            }
            AstEvent::Item(Item::Fn(f)) => {
                let name = ident_to_owned_stripped(&f.sig.ident);
                let line = f.sig.ident.span().start().line;
                match name.as_str() {
                    "fetch_webhook_safely" => self.ssrf.has_fetch_webhook = true,
                    "validate_pinned_webhook_target" => self.ssrf.has_validate_pinned = true,
                    "validate_webhook_target" => self.ssrf.has_validate_webhook = true,
                    "verify_pinned_url" => self.ssrf.has_verify_pinned_url = true,
                    _ => {}
                }
                check_format_set_cookie_sig(&f.sig, &mut sink);
                check_forgeable_one_liner_fn(&f.sig, &f.block, &mut sink);
                check_ex05_verify_sig(&f.sig, matches!(f.vis, Visibility::Public(_)), &mut sink);
                check_h2_downgrade_fn(&name, line, &f.block, &mut sink);
                check_rebac_check_access(&name, line, &f.block, &mut sink);
            }
            AstEvent::ImplItemFn(m) => {
                let name = ident_to_owned_stripped(&m.sig.ident);
                let line = m.sig.ident.span().start().line;
                check_format_set_cookie_sig(&m.sig, &mut sink);
                check_forgeable_one_liner_fn(&m.sig, &m.block, &mut sink);
                check_ex05_verify_sig(&m.sig, matches!(m.vis, Visibility::Public(_)), &mut sink);
                check_h2_downgrade_fn(&name, line, &m.block, &mut sink);
                check_rebac_check_access(&name, line, &m.block, &mut sink);
            }
            AstEvent::Item(Item::Use(iu)) => {
                collect_use_tree_aliases(&iu.tree, &mut self.direct_aliases);
                if use_tree_mentions_any_ident(
                    &iu.tree,
                    &["reqwest", "ClientBuilder", "SocketAddr"],
                ) {
                    self.ssrf.has_http_client_ctx = true;
                }
            }
            AstEvent::Stmt(Stmt::Local(loc)) => {
                let is_sig_var = pat_mentions_any_ident(
                    &loc.pat,
                    &[
                        "sig",
                        "signature",
                        "mac",
                        "tag",
                        "hmac",
                        "digest",
                        "fingerprint",
                    ],
                );
                if is_sig_var
                    && let Some(init) = &loc.init
                    && expr_is_secret_len_to_bytes(&init.expr)
                {
                    sink.push(
                        "forgeable_len_only_fingerprint",
                        loc.let_token.span.start().line,
                        "",
                        "len().to_*_bytes()",
                    );
                }
            }
            AstEvent::Stmt(Stmt::Macro(sm)) => {
                check_format_macro(&sm.mac, &mut sink);
                if let Some(last) = path_last_ident(&sm.mac.path)
                    && with_stripped_ident(last, |m| matches!(m, "addr_of" | "addr_of_mut"))
                {
                    let name = ident_to_owned_stripped(last);
                    sink.push(
                        "rust2024_legacy_addr_of",
                        last.span().start().line,
                        format!("{name}!"),
                        "legacy addr_of!",
                    );
                }
            }
            AstEvent::Expr(expr) => {
                inspect_plaintext_expr(expr, &mut sink, &mut self.ssrf);
            }
            _ => {}
        }
    }

    fn on_finish(&mut self, _ctx: &AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        let mut sink = FindingSink::new(AUDIT, out);
        let aliases = resolve_heap_aliases(&self.direct_aliases);
        check_preauth_candidates(&self.preauth_candidates, &aliases, &mut sink);
        emit_ssrf_findings(&self.ssrf, &mut sink);
    }
}

/// قاعدة [`AstPassRule`] أحادية التمرير لتدقيق الأسرار النصية والبصمات القابلة للتزوير وSSRF وH2 وReBAC.
pub struct PlaintextAndSsrfRule;

impl AstPassRule for PlaintextAndSsrfRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::FileEvents
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(PlaintextAndSsrfSession::default())
    }
}

/// Audits plaintext secrets, forgeable fingerprints, SSRF/H2 downgrade, preauth error allocs,
/// legacy `addr_of!`, and ReBAC `check_access` visited-before-depth.
#[must_use]
pub fn audit_plaintext_and_ssrf(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&PlaintextAndSsrfRule])
}
