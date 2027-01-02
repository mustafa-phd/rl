//! مدقّق بوابات SLSA/provenance المحصَّن ضد تجاوزات الـ AST (المسارات الوهمية، `match`/`matches!`،
//! `.eq()`/`.starts_with()`، التعبيرات المنطقية المركّبة، ومعاملات `&bool`/`r#`).

use ex_ast_core::ast::symbol_resolver::{
    block_has_used_crypto_verifier, type_resolves_to_primitive_alias_first,
};
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_to_owned_stripped, last_type_ident, strip_raw_ident_str,
    with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ImplItem, Item, Lit, TraitItem, Type};

use super::super::{expr_last_ident, line_of, pat_ident, walk_all_fn_bodies, walk_items_cfg};
use crate::security_audit::{FindingSink, SecurityAuditFinding, contains_ascii_case_insensitive};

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
    sink: &mut FindingSink<'_>,
) {
    let mut report = |sig: &syn::Signature| {
        if let Some((param, line)) = caller_supplied_slsa_key_param(sig) {
            let fn_name = ident_to_owned_stripped(&sig.ident);
            let detail = format!(
                "slsa-caller-key lint: public SLSA/attestation verification entrypoint `pub fn {fn_name}` accepts caller-supplied signing key parameter `{param}: &[u8]`; bind the verification key inside a private verifier struct or pinned trust root instead"
            );
            sink.push("slsa_caller_key", line, fn_name, detail);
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

#[path = "slsa_gate/checks.rs"]
mod checks;
#[path = "slsa_gate/predicates.rs"]
mod predicates;
use checks::{check_fn_jwt_clock, check_fn_pae_and_dsse, collect_generic_signing_key_findings};
use predicates::{
    block_has_slsa_crypto_verifier, call_is_plain_identity_eq, expr_is_caller_bool_gate,
    expr_is_slsa_identity, expr_is_str_lit_or_var, is_slsa_gate_fn, macro_is_slsa_matches_gate,
};

/// يدقّق بوابات SLSA/provenance عبر فحص عقد `syn::Expr` غير المقنّعة.
#[must_use]
pub fn audit_level11_slsa_gate(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    let mut sink = FindingSink::new("level11_slsa_gate", &mut findings);
    collect_generic_signing_key_findings(parsed, skip_cfg_test, &mut sink);
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| match item {
        Item::Fn(func) => {
            check_fn_pae_and_dsse(&func.sig, &func.block, walk_ctx.use_table, &mut sink);
            check_fn_jwt_clock(&func.sig, &func.block, walk_ctx.use_table, &mut sink);
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs))
                {
                    check_fn_pae_and_dsse(&m.sig, &m.block, walk_ctx.use_table, &mut sink);
                    check_fn_jwt_clock(&m.sig, &m.block, walk_ctx.use_table, &mut sink);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs))
                    && let Some(blk) = &m.default
                {
                    check_fn_pae_and_dsse(&m.sig, blk, walk_ctx.use_table, &mut sink);
                    check_fn_jwt_clock(&m.sig, blk, walk_ctx.use_table, &mut sink);
                }
            }
        }
        _ => {}
    });
    if !parsed.may_have_slsa_tokens() {
        return findings;
    }
    let slsa_ctx = has_slsa_context(parsed, skip_cfg_test);
    collect_public_slsa_key_findings(&parsed.file().items, skip_cfg_test, &mut sink);
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        if let Some((param_name, line)) = explicit_sig_bypass_bool_param(sig, parsed) {
            let fn_name = ident_to_owned_stripped(&sig.ident);
            let detail = format!(
                "slsa-caller-gate lint: function `{fn_name}` accepts caller-supplied boolean signature/verification bypass parameter `{param_name}: bool` without cryptographic verification; verify an `HMAC-SHA256` or `Ed25519` signature instead"
            );
            sink.push("slsa_caller_gate", line, fn_name, detail);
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
            let fn_name = ident_to_owned_stripped(&sig.ident);
            let detail = format!(
                "slsa-caller-gate lint: SLSA/provenance gate `{fn_name}` promotes or verifies an artifact using only a caller-supplied boolean or plain string equality without cryptographic verification; verify an `HMAC-SHA256` or `Ed25519` signature bound to the artifact digest and issuer"
            );
            sink.push("slsa_caller_gate", line, fn_name, detail);
        }
    });
    findings
}

/// قاعدة تمرير سياقيّة موحّدة لفحص بوابات SLSA/provenance.
#[cfg(feature = "cli")]
pub const LEVEL11_SLSA_GATE_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_level11_slsa_gate,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
