//! Extra SLSA/signing/JWT clock checks extracted from `slsa_gate.rs` to stay under the 600-line cap.

use std::borrow::Cow;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::index::UseAliasTable;
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_to_owned_stripped, strip_raw_ident_str, with_stripped_ident,
};
use syn::{Expr, ImplItem, Item, Lit, Stmt};

use super::super::super::{expr_last_ident, line_of, pat_ident};
use super::{push, type_is_u8_slice_ref};
use crate::security_audit::{SecurityAuditFinding, contains_ascii_case_insensitive};

pub(super) fn effective_block_use_table<'a>(
    base: &'a UseAliasTable,
    block: &syn::Block,
) -> Cow<'a, UseAliasTable> {
    let mut local: Option<UseAliasTable> = None;
    for stmt in &block.stmts {
        if let Stmt::Item(Item::Use(u)) = stmt {
            local
                .get_or_insert_with(|| base.clone())
                .record_use_tree(&u.tree);
        }
    }
    match local {
        Some(t) => Cow::Owned(t),
        None => Cow::Borrowed(base),
    }
}

pub(super) fn collect_generic_signing_key_findings(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        let Item::Impl(imp) = item else { return };
        let generic = imp
            .generics
            .params
            .iter()
            .any(|p| matches!(p, syn::GenericParam::Type(_)));
        let sig_key = imp.trait_.as_ref().is_some_and(|(_, p, _)| {
            p.segments
                .last()
                .is_some_and(|s| walk_ctx.use_table.ident_matches(&s.ident, "SigningKey"))
        });
        if !generic || !sig_key {
            return;
        }
        for ii in &imp.items {
            let ImplItem::Fn(m) = ii else { continue };
            if skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs) {
                continue;
            }
            if !with_stripped_ident(&m.sig.ident, |n| n == "algorithm") {
                continue;
            }
            let use_table = effective_block_use_table(walk_ctx.use_table, &m.block);
            let (mut refs_self, mut hardcoded) = (false, false);
            let _ = walk_block_prunable(&m.block, true, |ev, _| {
                if let AstEvent::Expr(Expr::Path(ep)) = ev {
                    let s = &ep.path.segments;
                    refs_self |= s.first().is_some_and(|seg| seg.ident == "self");
                    if let Some(variant) =
                        use_table.path_resolves_enum_variant(&ep.path, "SignatureAlgorithm")
                    {
                        hardcoded |= variant != "Unknown";
                    }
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

pub(super) fn check_fn_pae_and_dsse(
    sig: &syn::Signature,
    block: &syn::Block,
    use_table: &UseAliasTable,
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
        let fn_name = ident_to_owned_stripped(&sig.ident);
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
        let local_uses = effective_block_use_table(use_table, block);
        let (mut has_le, mut has_dsse) = (false, false);
        let _ = walk_block_prunable(block, true, |ev, _| {
            match ev {
                AstEvent::Expr(Expr::MethodCall(mc))
                    if with_stripped_ident(&mc.method, |m| m == "to_le_bytes") =>
                {
                    has_le = true;
                }
                AstEvent::Expr(Expr::Call(ec)) => {
                    if let Expr::Path(ep) = ec.func.as_ref()
                        && ep
                            .path
                            .segments
                            .last()
                            .is_some_and(|s| local_uses.ident_matches(&s.ident, "to_le_bytes"))
                    {
                        has_le = true;
                    }
                    if expr_last_ident(&ec.func).is_some_and(|id| {
                        contains_ascii_case_insensitive(strip_raw_ident_str(&id), "dsse_pae")
                    }) {
                        has_dsse = true;
                    }
                }
                AstEvent::Expr(Expr::Lit(el)) => match &el.lit {
                    Lit::ByteStr(bs) if bs.value().starts_with(b"DSSEv1 ") => has_dsse = true,
                    Lit::Str(ls) if ls.value().contains("DSSEv1 ") => has_dsse = true,
                    _ => {}
                },
                _ => {}
            }
            WalkAction::Continue
        });
        if has_le || !has_dsse {
            let fn_name = ident_to_owned_stripped(&sig.ident);
            let msg = format!(
                "dsse-encoder-framing lint: `{fn_name}` must encode lengths with `u64::to_be_bytes()` (not `to_le_bytes()`) inside `\"DSSEv1 \"` PAE framing"
            );
            let line = line_of(sig.ident.span());
            push(findings, "dsse_encoder_framing", line, fn_name, msg);
        }
    }
}

pub(super) fn check_fn_jwt_clock(
    sig: &syn::Signature,
    block: &syn::Block,
    use_table: &UseAliasTable,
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
    let local_uses = effective_block_use_table(use_table, block);
    let (mut jwt_dec, mut no_exp, mut no_nbf, mut on_nbf) = (false, false, false, false);
    let _ = walk_block_prunable(block, true, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = ec.func.as_ref() {
                    jwt_dec |= local_uses.path_resolves_to(&ep.path, "jsonwebtoken", "decode");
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
        let fn_name = ident_to_owned_stripped(&sig.ident);
        let msg = format!(
            "jwt-split-clock lint: `{fn_name}` accepts `now_unix` while leaving wall-clock `validate_exp`/`validate_nbf` enabled in `jsonwebtoken::Validation`; set both to `false` and enforce claims against `now_unix`"
        );
        let line = line_of(sig.ident.span());
        push(findings, "jwt_split_clock", line, fn_name, msg);
    }
}
