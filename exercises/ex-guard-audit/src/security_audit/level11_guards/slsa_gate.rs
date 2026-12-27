//! مدقّق بوابات SLSA/provenance المحصَّن ضد تجاوزات الـ AST (المسارات الوهمية، `match`/`matches!`،
//! `.eq()`/`.starts_with()`، التعبيرات المنطقية المركّبة، ومعاملات `&bool`/`r#`).

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{ParsedSource, ReachableEvent, walk_reachable_block};
use ex_ast_core::shared::{extract_type_ident, last_type_ident, strip_raw_ident_str};
use syn::spanned::Spanned;
use syn::{
    BinOp, Block, Expr, GenericArgument, ImplItem, Item, Lit, PathArguments, ReturnType, Type, UnOp,
};

use super::super::{
    expr_last_ident, line_of, pat_ident, unwrap_expr, walk_all_fn_bodies, walk_items_cfg,
};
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

const EXPLICIT_SIG_BYPASS_BOOL_PARAMS: &[&str] = &[
    "sig_ok",
    "signature_ok",
    "sig_valid",
    "signature_valid",
    "is_sig_ok",
    "is_sig_valid",
    "is_signature_valid",
    "sig_verified",
    "signature_verified",
    "is_signature_verified",
    "sig_passed",
    "signature_passed",
    "verified_sig",
    "valid_sig",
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
            && let Some(raw_ident) = pat_ident(&pt.pat)
        {
            let ident = strip_raw_ident_str(&raw_ident);
            if EXPLICIT_SIG_BYPASS_BOOL_PARAMS.contains(&ident)
                && extract_type_ident(&pt.ty).is_some_and(|t| t == "bool")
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

const SLSA_GATE_MARKERS: &[&str] = &["Signed", "Attested", "Verified", "Admitted"];

fn type_has_slsa_gate_marker(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            let id = seg.ident.to_string();
            let clean = strip_raw_ident_str(&id);
            if SLSA_GATE_MARKERS.contains(&clean) {
                return true;
            }
            if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                if clean == "Result"
                    && matches!(
                        ab.args.first(),
                        Some(GenericArgument::Type(Type::Tuple(t))) if t.elems.is_empty()
                    )
                {
                    return true;
                }
                return ab.args.iter().any(|arg| match arg {
                    GenericArgument::Type(t) => type_has_slsa_gate_marker(t),
                    GenericArgument::AssocType(at) => type_has_slsa_gate_marker(&at.ty),
                    _ => false,
                });
            }
            false
        }),
        Type::Reference(r) => type_has_slsa_gate_marker(&r.elem),
        Type::Paren(p) => type_has_slsa_gate_marker(&p.elem),
        Type::Group(g) => type_has_slsa_gate_marker(&g.elem),
        Type::Tuple(t) => t.elems.iter().any(type_has_slsa_gate_marker),
        Type::Slice(s) => type_has_slsa_gate_marker(&s.elem),
        Type::Array(a) => type_has_slsa_gate_marker(&a.elem),
        _ => false,
    }
}

fn block_has_slsa_gate_marker(block: &Block) -> bool {
    walk_block_prunable(block, true, |ev, _| {
        let hit =
            match ev {
                AstEvent::Expr(Expr::Path(ep)) => ep.path.segments.iter().any(|s| {
                    SLSA_GATE_MARKERS.contains(&strip_raw_ident_str(&s.ident.to_string()))
                }),
                AstEvent::Expr(Expr::Struct(es)) => es.path.segments.iter().any(|s| {
                    SLSA_GATE_MARKERS.contains(&strip_raw_ident_str(&s.ident.to_string()))
                }),
                _ => false,
            };
        if hit {
            WalkAction::Break
        } else {
            WalkAction::Continue
        }
    })
}

fn is_slsa_gate_fn(sig: &syn::Signature, block: &Block) -> bool {
    let name = sig.ident.to_string();
    if SLSA_GATE_FN_NAMES.contains(&name.as_str()) {
        return true;
    }
    if !matches!(name.as_str(), "verify" | "admit" | "promote") {
        return false;
    }
    matches!(&sig.output, ReturnType::Type(_, ty) if type_has_slsa_gate_marker(ty))
        || block_has_slsa_gate_marker(block)
}

fn path_has_slsa_verifier_ident(ep: &syn::ExprPath) -> bool {
    ep.path
        .segments
        .iter()
        .any(|s| SLSA_CRYPTO_VERIFIERS.contains(&strip_raw_ident_str(&s.ident.to_string())))
}

/// يتطلب استدعاء دالة أو أسلوب تحقق تشفيري فعلي قابل للوصول (`Expr::Call`/`Expr::MethodCall`)
/// ويرفض المسارات الوهمية غير المُستدعاة (`let _ = Sha256;`) والفروع الميتة (`if !true`, `if 1 == 2`)
/// والإغلاقات غير المُستدعاة (`let _ = || { verify_signature(...); };`).
fn block_has_slsa_crypto_verifier(block: &Block) -> bool {
    walk_reachable_block(block, 0, |ev, _| match ev {
        ReachableEvent::Expr(Expr::Closure(_)) => WalkAction::SkipChildren,
        ReachableEvent::Expr(Expr::Call(ec)) => {
            if matches!(unwrap_expr(&ec.func), Expr::Path(ep) if path_has_slsa_verifier_ident(ep)) {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        }
        ReachableEvent::Expr(Expr::MethodCall(mc))
            if SLSA_CRYPTO_VERIFIERS.contains(&strip_raw_ident_str(&mc.method.to_string())) =>
        {
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    })
}

fn expr_is_slsa_identity(expr: &Expr) -> bool {
    expr_last_ident(expr).is_some_and(|id| SLSA_IDENTITY_NAMES.contains(&strip_raw_ident_str(&id)))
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
    match unwrap_expr(expr) {
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => expr_is_caller_bool_gate(&u.expr),
        Expr::Binary(b) if matches!(b.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
            (expr_is_caller_bool_gate(&b.left)
                && matches!(unwrap_expr(&b.right), Expr::Lit(el) if matches!(el.lit, Lit::Bool(_))))
                || (expr_is_caller_bool_gate(&b.right)
                    && matches!(unwrap_expr(&b.left), Expr::Lit(el) if matches!(el.lit, Lit::Bool(_))))
        }
        Expr::Binary(b) if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) => {
            expr_is_caller_bool_gate(&b.left) || expr_is_caller_bool_gate(&b.right)
        }
        other => expr_last_ident(other)
            .is_some_and(|id| SLSA_CALLER_BOOL_NAMES.contains(&strip_raw_ident_str(&id))),
    }
}

fn macro_is_slsa_matches_gate(mac: &syn::Macro) -> bool {
    if !mac
        .path
        .segments
        .last()
        .is_some_and(|s| s.ident == "matches")
    {
        return false;
    }
    let parse_first_expr = |input: syn::parse::ParseStream<'_>| -> syn::Result<Expr> {
        let expr: Expr = input.parse()?;
        let _ = input.step(|cursor| {
            let mut rest = *cursor;
            while let Some((_, next)) = rest.token_tree() {
                rest = next;
            }
            Ok(((), rest))
        });
        Ok(expr)
    };
    syn::parse::Parser::parse2(parse_first_expr, mac.tokens.clone())
        .is_ok_and(|e| expr_is_slsa_identity(&e) || expr_is_caller_bool_gate(&e))
}

fn call_is_plain_identity_eq(ec: &syn::ExprCall) -> bool {
    let is_eq = matches!(
        unwrap_expr(&ec.func),
        Expr::Path(ep)
            if ep
                .path
                .segments
                .last()
                .is_some_and(|s| matches!(s.ident.to_string().as_str(), "eq" | "ne"))
    );
    if !is_eq || ec.args.len() < 2 {
        return false;
    }
    let a = &ec.args[0];
    let b = &ec.args[1];
    (expr_is_slsa_identity(a) && expr_is_str_lit_or_var(b))
        || (expr_is_slsa_identity(b) && expr_is_str_lit_or_var(a))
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
        if block_has_slsa_crypto_verifier(block) {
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
                        let m = mc.method.to_string();
                        let is_bool_then = matches!(m.as_str(), "then" | "then_some")
                            && expr_is_caller_bool_gate(&mc.receiver);
                        let is_identity_cmp = matches!(
                            m.as_str(),
                            "eq" | "ne" | "starts_with" | "ends_with" | "contains"
                        ) && (expr_is_slsa_identity(&mc.receiver)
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
