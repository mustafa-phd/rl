//! مدقّقا تسريب مفاتيح الخزائن/HSM عبر XOR/rotate وبوابات SLSA/provenance عبر `syn` 2 AST.

use std::collections::HashSet;

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::shared::last_type_ident;
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, ImplItem, Item, Lit, Member, Stmt, UnOp};

use super::{
    expr_last_ident, expr_simple_ident, line_of, pat_ident, unwrap_expr, walk_all_fn_bodies,
    walk_items_cfg,
};
use crate::security_audit::async_blocking::attrs_have_cfg_test;
use crate::security_audit::{SecurityAuditFinding, contains_ascii_case_insensitive};

// ---------------------------------------------------------------------------
// 3. Reversible XOR/rotate Vault/HSM key-leak AST audit
// ---------------------------------------------------------------------------

const VAULT_REAL_CRYPTO_IDENTS: &[&str] = &[
    "Hmac",
    "Sha256",
    "Sha384",
    "Sha512",
    "Ed25519",
    "SigningKey",
    "sign_with",
    "cryptoki",
    "pkcs11",
    "ring",
    "aws_lc_rs",
    "ed25519_dalek",
    "p256",
    "ecdsa",
    "ml_dsa",
];

fn is_vault_or_hsm_name(name: &str) -> bool {
    contains_ascii_case_insensitive(name, "vault") || contains_ascii_case_insensitive(name, "hsm")
}

fn is_vault_signing_method(name: &str) -> bool {
    name == "sign" || name.starts_with("sign_") || name == "compute_mac" || name == "mac"
}

fn expr_references_vault_secret(expr: &Expr, secret_locals: &HashSet<String>) -> bool {
    let mut found = false;
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        if found {
            return WalkAction::SkipChildren;
        }
        if let AstEvent::Expr(e) = ev {
            match e {
                Expr::Field(ef) if expr_simple_ident(&ef.base).as_deref() == Some("self") => {
                    match &ef.member {
                        Member::Named(id)
                            if matches!(
                                id.to_string().as_str(),
                                "secret" | "key" | "secret_key" | "master_key"
                            ) =>
                        {
                            found = true;
                        }
                        Member::Unnamed(idx) if idx.index == 0 => {
                            found = true;
                        }
                        _ => {}
                    }
                }
                Expr::Path(_)
                    if expr_simple_ident(e).is_some_and(|id| secret_locals.contains(&id)) =>
                {
                    found = true;
                }
                _ => {}
            }
        }
        WalkAction::Continue
    });
    found
}

fn block_has_real_crypto_sign(block: &Block) -> bool {
    let mut has_crypto = false;
    let _ = walk_block_prunable(block, true, |ev, _| {
        if has_crypto {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Expr(Expr::Path(ep)) => {
                if ep
                    .path
                    .segments
                    .iter()
                    .any(|s| VAULT_REAL_CRYPTO_IDENTS.contains(&s.ident.to_string().as_str()))
                {
                    has_crypto = true;
                }
            }
            AstEvent::Expr(Expr::MethodCall(mc)) => {
                let m = mc.method.to_string();
                if VAULT_REAL_CRYPTO_IDENTS.contains(&m.as_str())
                    || (m == "sign"
                        && expr_last_ident(&mc.receiver)
                            .is_some_and(|r| r == "session" || r.contains("signing_key")))
                {
                    has_crypto = true;
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    has_crypto
}

fn find_toy_vault_magic_literal(parsed: &ParsedSource, skip_cfg_test: bool) -> Option<usize> {
    let mut magic_line: Option<usize> = None;
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |_sig, block| {
        if magic_line.is_some() {
            return;
        }
        let _ = walk_block_prunable(block, true, |ev, _| {
            if let AstEvent::Expr(Expr::Lit(el)) = ev
                && let Lit::Int(li) = &el.lit
                && matches!(
                    li.base10_parse::<u128>().ok(),
                    Some(0xCAFE_1337 | 0xCAFE_BABE)
                )
            {
                magic_line = Some(line_of(li.span()));
            }
            WalkAction::Continue
        });
    });
    if magic_line.is_some() {
        return magic_line;
    }
    walk_items_cfg(&parsed.file().items, skip_cfg_test, &mut |item| {
        if magic_line.is_some() {
            return;
        }
        let expr = match item {
            Item::Const(c) => Some(&*c.expr),
            Item::Static(s) => Some(&*s.expr),
            _ => None,
        };
        if let Some(e) = expr {
            let _ = walk_expr_prunable(e, true, |ev, _| {
                if let AstEvent::Expr(Expr::Lit(el)) = ev
                    && let Lit::Int(li) = &el.lit
                    && matches!(
                        li.base10_parse::<u128>().ok(),
                        Some(0xCAFE_1337 | 0xCAFE_BABE)
                    )
                {
                    magic_line = Some(line_of(li.span()));
                }
                WalkAction::Continue
            });
        }
    });
    magic_line
}

/// يدقّق تسريب المفاتيح عبر XOR/rotate أو الثوابت الوهمية في أنواع `*Vault*`/`*Hsm*`.
#[must_use]
pub fn audit_level11_vault_xor(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut has_vault_type = false;
    walk_items_cfg(
        &parsed.file().items,
        skip_cfg_test,
        &mut |item| match item {
            Item::Struct(s) if is_vault_or_hsm_name(&s.ident.to_string()) => has_vault_type = true,
            Item::Impl(imp)
                if last_type_ident(&imp.self_ty)
                    .is_some_and(|id| is_vault_or_hsm_name(&id.to_string())) =>
            {
                has_vault_type = true;
            }
            _ => {}
        },
    );
    if !has_vault_type {
        return Vec::new();
    }

    let mut findings = Vec::new();
    if let Some(line) = find_toy_vault_magic_literal(parsed, skip_cfg_test) {
        findings.push(SecurityAuditFinding {
            audit: "level11_vault_xor",
            kind: "toy_vault_magic_secret",
            line,
            item_name: "0xCAFE".to_owned(),
            detail: "reversible-vault-xor lint: toy magic secret literal (`0xCAFE_1337` / `0xCAFE_BABE`) in Vault/HSM code; use a real 256-bit key with `HMAC-SHA256` or `Ed25519`".to_owned(),
        });
        return findings;
    }

    walk_items_cfg(&parsed.file().items, skip_cfg_test, &mut |item| {
        if !findings.is_empty() {
            return;
        }
        let Item::Impl(imp) = item else {
            return;
        };
        let Some(ty_id) = last_type_ident(&imp.self_ty) else {
            return;
        };
        if !is_vault_or_hsm_name(&ty_id.to_string()) {
            return;
        }
        for ii in &imp.items {
            let ImplItem::Fn(m) = ii else {
                continue;
            };
            if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                continue;
            }
            let mname = m.sig.ident.to_string();
            if !is_vault_signing_method(&mname) || block_has_real_crypto_sign(&m.block) {
                continue;
            }
            let mut secret_locals: HashSet<String> = HashSet::new();
            let mut has_rotate = false;
            let mut has_xor = false;
            let mut has_secret_xor = false;
            for stmt in &m.block.stmts {
                if let Stmt::Local(loc) = stmt
                    && let Some(init) = &loc.init
                    && let Some(id) = pat_ident(&loc.pat)
                    && expr_references_vault_secret(&init.expr, &secret_locals)
                {
                    secret_locals.insert(id);
                }
            }
            let _ = walk_block_prunable(&m.block, true, |ev, _| {
                if let AstEvent::Expr(e) = ev {
                    match e {
                        Expr::MethodCall(mc)
                            if matches!(
                                mc.method.to_string().as_str(),
                                "rotate_left" | "rotate_right"
                            ) =>
                        {
                            has_rotate = true;
                        }
                        Expr::Binary(b)
                            if matches!(b.op, BinOp::BitXor(_) | BinOp::BitXorAssign(_)) =>
                        {
                            has_xor = true;
                            if expr_references_vault_secret(&b.left, &secret_locals)
                                || expr_references_vault_secret(&b.right, &secret_locals)
                            {
                                has_secret_xor = true;
                            }
                        }
                        _ => {}
                    }
                }
                WalkAction::Continue
            });
            if (has_rotate && has_xor) || has_secret_xor {
                findings.push(SecurityAuditFinding {
                    audit: "level11_vault_xor",
                    kind: "reversible_vault_xor",
                    line: line_of(m.sig.ident.span()),
                    item_name: mname,
                    detail: "reversible-vault-xor lint: Vault/HSM signing/MAC method computes a trivial reversible XOR/rotate over the secret key (`rotate_left` + `^` / `self.secret ^` / `self.0 ^`), leaking key material; use `HMAC-SHA256` or `Ed25519` instead".to_owned(),
                });
                return;
            }
        }
    });
    findings
}

// ---------------------------------------------------------------------------
// 4. Caller-string / caller-bool SLSA / provenance gate AST audit
// ---------------------------------------------------------------------------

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

const EXPLICIT_SIG_BYPASS_BOOL_PARAMS: &[&str] = &[
    "sig_ok",
    "signature_ok",
    "sig_valid",
    "signature_valid",
    "is_sig_valid",
    "sig_verified",
    "signature_verified",
    "mac_ok",
    "hmac_ok",
    "tag_ok",
    "attest_ok",
    "attestation_ok",
    "provenance_ok",
    "slsa_ok",
    "dsse_ok",
];

fn explicit_sig_bypass_bool_param(sig: &syn::Signature) -> Option<(String, usize)> {
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let Some(ident) = pat_ident(&pt.pat)
            && EXPLICIT_SIG_BYPASS_BOOL_PARAMS.contains(&ident.as_str())
            && last_type_ident(&pt.ty).is_some_and(|t| t == "bool")
        {
            return Some((ident, line_of(pt.span())));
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
    walk_items_cfg(&parsed.file().items, skip_cfg_test, &mut |item| {
        if found {
            return;
        }
        match item {
            Item::Struct(s) if str_has_slsa_ctx(&s.ident.to_string()) => found = true,
            Item::Enum(e) if str_has_slsa_ctx(&e.ident.to_string()) => found = true,
            Item::Fn(f) if str_has_slsa_ctx(&f.sig.ident.to_string()) => found = true,
            Item::Impl(imp) => {
                if last_type_ident(&imp.self_ty).is_some_and(|id| str_has_slsa_ctx(&id.to_string()))
                {
                    found = true;
                }
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && str_has_slsa_ctx(&m.sig.ident.to_string())
                    {
                        found = true;
                    }
                }
            }
            _ => {}
        }
    });
    if found {
        return true;
    }
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |_sig, block| {
        if found {
            return;
        }
        let _ = walk_block_prunable(block, true, |ev, _| {
            if let AstEvent::Expr(Expr::Lit(el)) = ev
                && let Lit::Str(ls) = &el.lit
                && str_has_slsa_ctx(&ls.value())
            {
                found = true;
            }
            WalkAction::Continue
        });
    });
    found
}

fn is_slsa_gate_fn(sig: &syn::Signature, block: &Block) -> bool {
    let name = sig.ident.to_string();
    if SLSA_GATE_FN_NAMES.contains(&name.as_str()) {
        return true;
    }
    if !matches!(name.as_str(), "verify" | "admit" | "promote") {
        return false;
    }
    let sig_str = quote::ToTokens::to_token_stream(&sig.output).to_string();
    let body_str = quote::ToTokens::to_token_stream(block).to_string();
    ["Signed", "Attested", "Verified", "Admitted"]
        .iter()
        .any(|t| sig_str.contains(t) || body_str.contains(t))
        || sig_str.contains("Result < ()")
}

fn block_has_slsa_crypto_verifier(block: &Block) -> bool {
    let mut found = false;
    let _ = walk_block_prunable(block, true, |ev, _| {
        if found {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Expr(Expr::Path(ep)) => {
                if ep
                    .path
                    .segments
                    .iter()
                    .any(|s| SLSA_CRYPTO_VERIFIERS.contains(&s.ident.to_string().as_str()))
                {
                    found = true;
                }
            }
            AstEvent::Expr(Expr::MethodCall(mc))
                if SLSA_CRYPTO_VERIFIERS.contains(&mc.method.to_string().as_str()) =>
            {
                found = true;
            }
            _ => {}
        }
        WalkAction::Continue
    });
    found
}

fn expr_is_slsa_identity(expr: &Expr) -> bool {
    expr_last_ident(expr).is_some_and(|id| SLSA_IDENTITY_NAMES.contains(&id.as_str()))
}

fn expr_is_str_lit_or_var(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(el) => matches!(el.lit, Lit::Str(_)),
        Expr::Path(_) | Expr::Field(_) => true,
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "as_str" | "trim" | "to_string" | "to_owned"
        ),
        _ => false,
    }
}

fn expr_is_caller_bool_gate(expr: &Expr) -> bool {
    let inner = match unwrap_expr(expr) {
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => &u.expr,
        other => other,
    };
    expr_last_ident(inner).is_some_and(|id| SLSA_CALLER_BOOL_NAMES.contains(&id.as_str()))
}

/// يدقّق بوابات SLSA/provenance عبر فحص عقد `syn::Expr` غير المقنّعة.
#[must_use]
pub fn audit_level11_slsa_gate(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let slsa_ctx = has_slsa_context(parsed, skip_cfg_test);
    let mut findings = Vec::new();
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        if block_has_slsa_crypto_verifier(block) {
            return;
        }
        let fn_name = sig.ident.to_string();
        if let Some((param_name, line)) = explicit_sig_bypass_bool_param(sig) {
            let detail = format!(
                "slsa-caller-gate lint: function `{fn_name}` accepts caller-supplied boolean signature/verification bypass parameter `{param_name}: bool` without cryptographic verification; verify an `HMAC-SHA256` or `Ed25519` signature instead"
            );
            findings.push(SecurityAuditFinding {
                audit: "level11_slsa_gate",
                kind: "slsa_caller_gate",
                line,
                item_name: fn_name,
                detail,
            });
            return;
        }
        if !slsa_ctx || !findings.is_empty() || !is_slsa_gate_fn(sig, block) {
            return;
        }
        let mut hit_line: Option<usize> = None;
        let _ = walk_block_prunable(block, true, |ev, _| {
            if hit_line.is_some() {
                return WalkAction::SkipChildren;
            }
            if let AstEvent::Expr(expr) = ev {
                match expr {
                    Expr::MethodCall(mc)
                        if matches!(mc.method.to_string().as_str(), "then" | "then_some")
                            && expr_is_caller_bool_gate(&mc.receiver) =>
                    {
                        hit_line = Some(line_of(mc.method.span()));
                    }
                    Expr::If(eif) if expr_is_caller_bool_gate(&eif.cond) => {
                        hit_line = Some(line_of(eif.if_token.span));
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
            let detail = format!(
                "slsa-caller-gate lint: SLSA/provenance gate `{fn_name}` promotes or verifies an artifact using only a caller-supplied boolean or plain string equality without cryptographic verification; verify an `HMAC-SHA256` or `Ed25519` signature bound to the artifact digest and issuer"
            );
            findings.push(SecurityAuditFinding {
                audit: "level11_slsa_gate",
                kind: "slsa_caller_gate",
                line,
                item_name: fn_name,
                detail,
            });
        }
    });
    findings
}
