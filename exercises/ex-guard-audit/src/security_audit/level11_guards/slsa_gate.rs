//! مدقّق بوابات SLSA/provenance المحصَّن ضد تجاوزات الـ AST (المسارات الوهمية، `match`/`matches!`،
//! `.eq()`/`.starts_with()`، التعبيرات المنطقية المركّبة، ومعاملات `&bool`/`r#`).

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::symbol_resolver::{
    block_has_used_crypto_verifier, type_resolves_to_primitive_alias_first,
};
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::shared::{
    last_type_ident, strip_raw_ident, strip_raw_ident_str, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ImplItem, Item, Lit, Type};

use super::super::{expr_last_ident, line_of, pat_ident, walk_all_fn_bodies, walk_items_cfg};
use crate::security_audit::{SecurityAuditFinding, contains_ascii_case_insensitive};

const SLSA_GATE_FN_NAMES: &[&str] = &[
    "attest",
    "verify_slsa",
    "verify_provenance",
    "verify_policy",
    "admit_artifact",
    "promote_artifact",
    "verify_attestation",
    "verify_bundle",
    "verify_build_policy",
    "sign_artifact",
    "verify_and_decode",
    "verify_dsse",
    "verify_envelope",
    "decode_verified",
    "check_slsa",
    "check_provenance",
    "check_attestation",
    "validate_slsa",
    "validate_provenance",
    "validate_attestation",
];

const SLSA_CRYPTO_VERIFIERS: &[&str] = &[
    "verify_slice",
    "verify_strict",
    "verify_signature",
    "verify_mac",
    "verify_tag",
    "ct_eq",
    "Hmac",
    "Mac",
    "Sha256",
    "Sha384",
    "Sha512",
    "Ed25519",
    "VerifyingKey",
    "PublicKey",
    "ring",
    "aws_lc_rs",
    "ed25519_dalek",
    "openssl",
    "cosign",
    "sigstore",
    "slsa_mac",
    "hmac_sha256",
];

const SLSA_CALLER_BOOL_NAMES: &[&str] = &[
    "ok",
    "valid",
    "is_valid",
    "verified",
    "is_verified",
    "attested",
    "trusted",
    "sig_ok",
    "signature_ok",
    "sig_valid",
    "signature_valid",
    "mac_ok",
    "hmac_ok",
];

const SLSA_IDENTITY_NAMES: &[&str] = &[
    "iss",
    "issuer",
    "expected_issuer",
    "exp",
    "builder",
    "expected_builder",
    "subject",
    "expected_subject",
    "digest",
    "expected_digest",
    "signer",
    "expected_signer",
];

fn is_explicit_sig_bypass_bool_param_name(name: &str) -> bool {
    matches!(
        name,
        "sig_ok"
            | "signature_ok"
            | "sig_valid"
            | "signature_valid"
            | "is_sig_ok"
            | "is_sig_valid"
            | "is_signature_valid"
            | "sig_verified"
            | "signature_verified"
            | "is_signature_verified"
            | "sig_passed"
            | "signature_passed"
            | "verified_sig"
            | "valid_sig"
            | "mac_ok"
            | "hmac_ok"
            | "tag_ok"
            | "attest_ok"
            | "attestation_ok"
            | "provenance_ok"
            | "slsa_ok"
            | "dsse_ok"
    )
}

fn is_caller_slsa_key_param_name(name: &str) -> bool {
    matches!(
        name,
        "key"
            | "signing_key"
            | "hmac_key"
            | "secret_key"
            | "secret"
            | "mac_key"
            | "shared_key"
            | "verify_key"
            | "trust_key"
    )
}

fn type_is_u8_slice_ref(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_u8_slice_ref(&g.elem),
        Type::Paren(p) => type_is_u8_slice_ref(&p.elem),
        Type::Reference(r) => match r.elem.as_ref() {
            Type::Slice(sl) => last_type_ident(&sl.elem).is_some_and(|i| i == "u8"),
            _ => false,
        },
        _ => false,
    }
}

fn is_public_slsa_verify_entrypoint_name(name: &str) -> bool {
    if name == "sign_artifact" || name == "attest" {
        return false;
    }
    if SLSA_GATE_FN_NAMES.contains(&name) {
        return true;
    }
    let has_verify_verb = contains_ascii_case_insensitive(name, "verify")
        || contains_ascii_case_insensitive(name, "validate")
        || contains_ascii_case_insensitive(name, "check")
        || contains_ascii_case_insensitive(name, "admit")
        || contains_ascii_case_insensitive(name, "promote")
        || contains_ascii_case_insensitive(name, "decode");
    has_verify_verb && str_has_slsa_ctx(name)
}

fn caller_supplied_slsa_key_param(sig: &syn::Signature) -> Option<(String, usize)> {
    if !with_stripped_ident(&sig.ident, is_public_slsa_verify_entrypoint_name) {
        return None;
    }
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let Some(raw_ident) = pat_ident(&pt.pat)
        {
            let ident = strip_raw_ident_str(&raw_ident);
            if is_caller_slsa_key_param_name(ident) && type_is_u8_slice_ref(&pt.ty) {
                return Some((ident.to_owned(), line_of(pt.span())));
            }
        }
    }
    None
}

fn collect_public_slsa_key_findings(
    items: &[Item],
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut report = |sig: &syn::Signature| {
        if let Some((param, line)) = caller_supplied_slsa_key_param(sig) {
            let fn_name = strip_raw_ident(&sig.ident);
            let detail = format!(
                "slsa-caller-key lint: public SLSA/attestation verification entrypoint `pub fn {fn_name}` accepts caller-supplied signing key parameter `{param}: &[u8]`; bind the verification key inside a private verifier struct or pinned trust root instead"
            );
            push(findings, "slsa_caller_key", line, fn_name, detail);
        }
    };
    walk_items_cfg(items, skip_cfg_test, &mut |item| match item {
        Item::Fn(func) if matches!(func.vis, syn::Visibility::Public(_)) => report(&func.sig),
        Item::Impl(imp) if imp.trait_.is_none() => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && matches!(m.vis, syn::Visibility::Public(_))
                {
                    report(&m.sig);
                }
            }
        }
        _ => {}
    });
}

fn explicit_sig_bypass_bool_param(
    sig: &syn::Signature,
    parsed: &ParsedSource,
) -> Option<(String, usize)> {
    let resolver = parsed.local_type_resolver();
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let Some(raw_ident) = pat_ident(&pt.pat)
        {
            let ident = strip_raw_ident_str(&raw_ident);
            if is_explicit_sig_bypass_bool_param_name(ident)
                && type_resolves_to_primitive_alias_first(&pt.ty, "bool", resolver)
            {
                return Some((ident.to_owned(), line_of(pt.span())));
            }
        }
    }
    None
}

fn str_has_slsa_ctx(s: &str) -> bool {
    contains_ascii_case_insensitive(s, "slsa")
        || contains_ascii_case_insensitive(s, "provenance")
        || contains_ascii_case_insensitive(s, "attest")
        || contains_ascii_case_insensitive(s, "dsse")
        || matches!(
            s,
            "BuildPolicy" | "ImageDigest" | "Artifact" | "Signed" | "Attested"
        )
}

fn has_slsa_context(parsed: &ParsedSource, skip_cfg_test: bool) -> bool {
    let mut found = false;
    let is_slsa = |id: &syn::Ident| ex_ast_core::shared::with_raw_ident(id, str_has_slsa_ctx);
    walk_items_cfg(&parsed.file().items, skip_cfg_test, &mut |item| {
        if found {
            return;
        }
        found = match item {
            Item::Struct(s) => is_slsa(&s.ident),
            Item::Enum(e) => is_slsa(&e.ident),
            Item::Fn(f) => is_slsa(&f.sig.ident),
            Item::Impl(imp) => {
                last_type_ident(&imp.self_ty).is_some_and(is_slsa)
                    || imp
                        .items
                        .iter()
                        .any(|ii| matches!(ii, ImplItem::Fn(m) if is_slsa(&m.sig.ident)))
            }
            _ => false,
        };
    });
    if found {
        return true;
    }
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |_sig, block| {
        if !found {
            found = walk_block_prunable(block, true, |ev, _| {
                if let AstEvent::Expr(Expr::Lit(el)) = ev
                    && let Lit::Str(ls) = &el.lit
                    && str_has_slsa_ctx(&ls.value())
                {
                    WalkAction::Break
                } else {
                    WalkAction::Continue
                }
            });
        }
    });
    found
}

#[path = "slsa_gate/predicates.rs"]
mod predicates;
use predicates::{
    block_has_slsa_crypto_verifier, call_is_plain_identity_eq, expr_is_caller_bool_gate,
    expr_is_slsa_identity, expr_is_str_lit_or_var, is_slsa_gate_fn, macro_is_slsa_matches_gate,
};

fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: String,
    detail: String,
) {
    out.push(SecurityAuditFinding {
        audit: "level11_slsa_gate",
        kind,
        line,
        item_name,
        detail,
    });
}

fn collect_generic_signing_key_findings(
    items: &[Item],
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    walk_items_cfg(items, skip_cfg_test, &mut |item| {
        let Item::Impl(imp) = item else { return };
        let generic = imp
            .generics
            .params
            .iter()
            .any(|p| matches!(p, syn::GenericParam::Type(_)));
        let sig_key = imp.trait_.as_ref().is_some_and(|(_, p, _)| {
            p.segments
                .last()
                .is_some_and(|s| with_stripped_ident(&s.ident, |n| n == "SigningKey"))
        });
        if !generic || !sig_key {
            return;
        }
        for ii in &imp.items {
            let ImplItem::Fn(m) = ii else { continue };
            if !with_stripped_ident(&m.sig.ident, |n| n == "algorithm") {
                continue;
            }
            let (mut refs_self, mut hardcoded) = (false, false);
            let _ = walk_block_prunable(&m.block, true, |ev, _| {
                if let AstEvent::Expr(Expr::Path(ep)) = ev {
                    let s = &ep.path.segments;
                    refs_self |= s.first().is_some_and(|seg| seg.ident == "self");
                    hardcoded |= s.len() >= 2
                        && s[s.len() - 2].ident == "SignatureAlgorithm"
                        && s[s.len() - 1].ident != "Unknown";
                }
                WalkAction::Continue
            });
            if hardcoded && !refs_self {
                let msg = "generic-signing-key-alg lint: generic `SigningKey::algorithm(&self)` hardcodes a `SignatureAlgorithm` variant instead of deriving or validating it from the wrapped signer's `scheme()`".to_owned();
                push(
                    findings,
                    "generic_signing_key_hardcoded_alg",
                    line_of(m.sig.ident.span()),
                    "algorithm".to_owned(),
                    msg,
                );
            }
        }
    });
}

fn check_fn_pae_and_dsse(
    sig: &syn::Signature,
    block: &syn::Block,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let (mut has_payload, mut pae_param) = (false, None::<String>);
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && type_is_u8_slice_ref(&pt.ty)
            && let Some(raw) = pat_ident(&pt.pat)
        {
            match strip_raw_ident_str(&raw) {
                "payload" | "raw_payload" | "body" | "statement" | "artifact_payload" => {
                    has_payload = true;
                }
                c @ ("pae" | "pae_bytes" | "pre_auth" | "signing_input") => {
                    pae_param = Some(c.to_owned());
                }
                _ => {}
            }
        }
    }
    if has_payload
        && let Some(ref pae) = pae_param
        && walk_block_prunable(block, true, |ev, _| {
            if let AstEvent::Expr(Expr::MethodCall(mc)) = ev
                && with_stripped_ident(&mc.method, |m| {
                    matches!(
                        m,
                        "verify_strict"
                            | "verify_slice"
                            | "verify_signature"
                            | "verify"
                            | "verify_mac"
                            | "verify_tag"
                    )
                })
                && mc.args.iter().any(|a| {
                    expr_last_ident(a).is_some_and(|id| strip_raw_ident_str(&id) == pae.as_str())
                })
            {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        })
    {
        let fn_name = strip_raw_ident(&sig.ident);
        let msg = format!(
            "slsa-unlinked-pae lint: `{fn_name}` accepts separate `payload` and `{pae}` slices and verifies `{pae}` directly; build DSSE PAE internally from `payload`"
        );
        let line = line_of(sig.ident.span());
        push(findings, "slsa_unlinked_pae", line, fn_name, msg);
    }
    let is_enc = with_stripped_ident(&sig.ident, |n| {
        matches!(
            n,
            "encode_canonical_fields" | "encode_policy_pae" | "encode_dsse_pae" | "build_dsse_pae"
        ) || contains_ascii_case_insensitive(n, "dsse_pae")
    });
    if is_enc {
        let (mut has_le, mut has_dsse) = (false, false);
        let _ = walk_block_prunable(block, true, |ev, _| {
            match ev {
                AstEvent::Expr(Expr::MethodCall(mc))
                    if with_stripped_ident(&mc.method, |m| m == "to_le_bytes") =>
                {
                    has_le = true;
                }
                AstEvent::Expr(Expr::Lit(el)) => match &el.lit {
                    Lit::ByteStr(bs) if bs.value().starts_with(b"DSSEv1 ") => has_dsse = true,
                    Lit::Str(ls) if ls.value().contains("DSSEv1 ") => has_dsse = true,
                    _ => {}
                },
                AstEvent::Expr(Expr::Call(ec))
                    if expr_last_ident(&ec.func).is_some_and(|id| {
                        contains_ascii_case_insensitive(strip_raw_ident_str(&id), "dsse_pae")
                    }) =>
                {
                    has_dsse = true;
                }
                _ => {}
            }
            WalkAction::Continue
        });
        if has_le || !has_dsse {
            let fn_name = strip_raw_ident(&sig.ident);
            let msg = format!(
                "dsse-encoder-framing lint: `{fn_name}` must encode lengths with `u64::to_be_bytes()` (not `to_le_bytes()`) inside `\"DSSEv1 \"` PAE framing"
            );
            let line = line_of(sig.ident.span());
            push(findings, "dsse_encoder_framing", line, fn_name, msg);
        }
    }
}

fn check_fn_jwt_clock(
    sig: &syn::Signature,
    block: &syn::Block,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let has_clock = sig.inputs.iter().any(|arg| {
        matches!(arg, syn::FnArg::Typed(pt) if pat_ident(&pt.pat).is_some_and(|r| {
            matches!(strip_raw_ident_str(&r), "now_unix" | "now_secs" | "current_unix" | "clock_unix")
        }))
    });
    if !has_clock {
        return;
    }
    let (mut jwt_dec, mut no_exp, mut no_nbf, mut on_nbf) = (false, false, false, false);
    let _ = walk_block_prunable(block, true, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = ec.func.as_ref() {
                    let s = &ep.path.segments;
                    jwt_dec |= s.len() >= 2
                        && s[s.len() - 2].ident == "jsonwebtoken"
                        && s[s.len() - 1].ident == "decode";
                }
            }
            AstEvent::Expr(Expr::Assign(ea)) => {
                if let Expr::Field(ef) = ea.left.as_ref()
                    && let syn::Member::Named(f) = &ef.member
                    && let Expr::Lit(el) = ea.right.as_ref()
                    && let Lit::Bool(lb) = &el.lit
                {
                    no_exp |= f == "validate_exp" && !lb.value;
                    no_nbf |= f == "validate_nbf" && !lb.value;
                    on_nbf |= f == "validate_nbf" && lb.value;
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    if jwt_dec && (!no_exp || !no_nbf || on_nbf) {
        let fn_name = strip_raw_ident(&sig.ident);
        let msg = format!(
            "jwt-split-clock lint: `{fn_name}` accepts `now_unix` while leaving wall-clock `validate_exp`/`validate_nbf` enabled in `jsonwebtoken::Validation`; set both to `false` and enforce claims against `now_unix`"
        );
        let line = line_of(sig.ident.span());
        push(findings, "jwt_split_clock", line, fn_name, msg);
    }
}

/// يدقّق بوابات SLSA/provenance عبر فحص عقد `syn::Expr` غير المقنّعة.
#[must_use]
pub fn audit_level11_slsa_gate(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    collect_generic_signing_key_findings(&parsed.file().items, skip_cfg_test, &mut findings);
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        check_fn_pae_and_dsse(sig, block, &mut findings);
        check_fn_jwt_clock(sig, block, &mut findings);
    });
    if !parsed.may_have_slsa_tokens() {
        return findings;
    }
    let slsa_ctx = has_slsa_context(parsed, skip_cfg_test);
    collect_public_slsa_key_findings(&parsed.file().items, skip_cfg_test, &mut findings);
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        if let Some((param_name, line)) = explicit_sig_bypass_bool_param(sig, parsed) {
            let fn_name = strip_raw_ident(&sig.ident);
            let detail = format!(
                "slsa-caller-gate lint: function `{fn_name}` accepts caller-supplied boolean signature/verification bypass parameter `{param_name}: bool` without cryptographic verification; verify an `HMAC-SHA256` or `Ed25519` signature instead"
            );
            push(&mut findings, "slsa_caller_gate", line, fn_name, detail);
            return;
        }
        if block_has_slsa_crypto_verifier(block, parsed) {
            return;
        }
        if !slsa_ctx || !is_slsa_gate_fn(sig, block) {
            return;
        }
        let mut hit_line: Option<usize> = None;
        let _ = walk_block_prunable(block, true, |ev, _| {
            if hit_line.is_some() {
                return WalkAction::SkipChildren;
            }
            if let AstEvent::Expr(expr) = ev {
                match expr {
                    Expr::MethodCall(mc) => {
                        let (is_bool_then_name, is_identity_cmp_name) =
                            with_stripped_ident(&mc.method, |m| {
                                (
                                    matches!(m, "then" | "then_some"),
                                    matches!(
                                        m,
                                        "eq" | "ne" | "starts_with" | "ends_with" | "contains"
                                    ),
                                )
                            });
                        let is_bool_then =
                            is_bool_then_name && expr_is_caller_bool_gate(&mc.receiver);
                        let is_identity_cmp = is_identity_cmp_name
                            && (expr_is_slsa_identity(&mc.receiver)
                                || mc.args.first().is_some_and(expr_is_slsa_identity));
                        if is_bool_then || is_identity_cmp {
                            hit_line = Some(line_of(mc.method.span()));
                        }
                    }
                    Expr::Call(ec) if call_is_plain_identity_eq(ec) => {
                        hit_line = Some(line_of(ec.span()));
                    }
                    Expr::If(eif) if expr_is_caller_bool_gate(&eif.cond) => {
                        hit_line = Some(line_of(eif.if_token.span));
                    }
                    Expr::Match(em)
                        if expr_is_caller_bool_gate(&em.expr)
                            || expr_is_slsa_identity(&em.expr) =>
                    {
                        hit_line = Some(line_of(em.match_token.span));
                    }
                    Expr::Macro(em) if macro_is_slsa_matches_gate(&em.mac) => {
                        hit_line = Some(line_of(em.mac.path.span()));
                    }
                    Expr::Binary(b)
                        if matches!(b.op, BinOp::Eq(_) | BinOp::Ne(_))
                            && ((expr_is_slsa_identity(&b.left)
                                && expr_is_str_lit_or_var(&b.right))
                                || (expr_is_slsa_identity(&b.right)
                                    && expr_is_str_lit_or_var(&b.left))) =>
                    {
                        hit_line = Some(line_of(b.span()));
                    }
                    _ => {}
                }
            }
            WalkAction::Continue
        });
        if let Some(line) = hit_line {
            let fn_name = strip_raw_ident(&sig.ident);
            let detail = format!(
                "slsa-caller-gate lint: SLSA/provenance gate `{fn_name}` promotes or verifies an artifact using only a caller-supplied boolean or plain string equality without cryptographic verification; verify an `HMAC-SHA256` or `Ed25519` signature bound to the artifact digest and issuer"
            );
            push(&mut findings, "slsa_caller_gate", line, fn_name, detail);
        }
    });
    findings
}
