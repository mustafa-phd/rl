//! مدقّقا تسريب مفاتيح الخزائن/HSM عبر XOR/rotate وبوابات SLSA/provenance عبر `syn` 2 AST.

#[path = "slsa_gate.rs"]
mod slsa_gate;
#[cfg(feature = "cli")]
pub use slsa_gate::LEVEL11_SLSA_GATE_RULE;
pub use slsa_gate::audit_level11_slsa_gate;

use std::collections::HashSet;

use crate::secret_taxonomy::is_secret_field_name;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::ast::{ParsedSource, collect_pat_idents};
use ex_ast_core::shared::{last_type_ident, strip_raw_ident_str};
use syn::{BinOp, Block, Expr, ImplItem, Item, Lit, Member};

use super::{
    expr_last_ident, expr_simple_ident, line_of, unwrap_expr, walk_all_fn_bodies, walk_items_cfg,
};
use crate::security_audit::async_blocking::attrs_have_cfg_test;
use crate::security_audit::{SecurityAuditFinding, contains_ascii_case_insensitive};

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
    let name = strip_raw_ident_str(name);
    matches!(
        name,
        "sign" | "compute_mac" | "mac" | "seal" | "attest" | "authenticate" | "derive_tag"
    ) || name.starts_with("sign_")
        || name.starts_with("seal_")
}

fn expr_base_is_self(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(_) => expr_simple_ident(expr).as_deref() == Some("self"),
        Expr::Field(ef) => expr_base_is_self(&ef.base),
        _ => false,
    }
}

fn expr_references_vault_secret(expr: &Expr, secret_locals: &HashSet<String>) -> bool {
    let mut found = false;
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        if found {
            return WalkAction::SkipChildren;
        }
        if let AstEvent::Expr(e) = ev {
            match e {
                Expr::Field(ef) if expr_base_is_self(&ef.base) => match &ef.member {
                    Member::Named(id) => {
                        if ex_ast_core::shared::with_stripped_ident(id, |name| {
                            name == "key" || is_secret_field_name(name)
                        }) {
                            found = true;
                        }
                    }
                    Member::Unnamed(idx) if idx.index == 0 => {
                        found = true;
                    }
                    _ => {}
                },
                Expr::Path(_)
                    if expr_simple_ident(e)
                        .is_some_and(|id| secret_locals.contains(strip_raw_ident_str(&id))) =>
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

fn expr_is_bool_lit(expr: &Expr, expected: bool) -> bool {
    matches!(unwrap_expr(expr), Expr::Lit(el) if matches!(&el.lit, Lit::Bool(lb) if lb.value == expected))
}

fn path_has_real_crypto_ident(ep: &syn::ExprPath) -> bool {
    ep.path
        .segments
        .iter()
        .any(|s| ex_ast_core::shared::ident_in_raw(&s.ident, VAULT_REAL_CRYPTO_IDENTS))
}

fn method_call_is_real_crypto(mc: &syn::ExprMethodCall) -> bool {
    ex_ast_core::shared::with_stripped_ident(&mc.method, |m| {
        VAULT_REAL_CRYPTO_IDENTS.contains(&m)
            || (m == "sign"
                && expr_last_ident(&mc.receiver)
                    .is_some_and(|r| r == "session" || r.contains("signing_key")))
    })
}

/// يتطلب استدعاء دالة أو أسلوب تشفير حقيقي فعليًا ويرفض المسارات الوهمية (`let _ = Sha256;`)
/// والفروع الميتة (`if false { ... }`).
fn block_has_real_crypto_sign(block: &Block) -> bool {
    let mut has_crypto = false;
    let _ = walk_block_prunable(block, true, |ev, _| {
        if has_crypto {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Expr(Expr::If(eif)) if expr_is_bool_lit(&eif.cond, false) => {
                if let Some((_, else_expr)) = &eif.else_branch {
                    let _ = walk_expr_prunable(else_expr, true, |inner_ev, _| {
                        match inner_ev {
                            AstEvent::Expr(Expr::Call(ec)) if matches!(unwrap_expr(&ec.func), Expr::Path(ep) if path_has_real_crypto_ident(ep)) =>
                            {
                                has_crypto = true;
                            }
                            AstEvent::Expr(Expr::MethodCall(mc))
                                if method_call_is_real_crypto(mc) =>
                            {
                                has_crypto = true;
                            }
                            _ => {}
                        }
                        if has_crypto {
                            WalkAction::SkipChildren
                        } else {
                            WalkAction::Continue
                        }
                    });
                }
                return WalkAction::SkipChildren;
            }
            AstEvent::Expr(Expr::Call(ec)) => {
                if matches!(unwrap_expr(&ec.func), Expr::Path(ep) if path_has_real_crypto_ident(ep))
                {
                    has_crypto = true;
                }
            }
            AstEvent::Expr(Expr::MethodCall(mc)) if method_call_is_real_crypto(mc) => {
                has_crypto = true;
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

fn call_is_bitxor(ec: &syn::ExprCall) -> bool {
    matches!(
        unwrap_expr(&ec.func),
        Expr::Path(ep)
            if ep
                .path
                .segments
                .last()
                .is_some_and(|s| ex_ast_core::shared::ident_in_raw(&s.ident, &["bitxor", "bitxor_assign"]))
    )
}

/// يدقّق تسريب المفاتيح عبر XOR/rotate أو الثوابت الوهمية في أنواع `*Vault*`/`*Hsm*`.
#[must_use]
pub fn audit_level11_vault_xor(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut has_vault_type = false;
    walk_items_cfg(
        &parsed.file().items,
        skip_cfg_test,
        &mut |item| match item {
            Item::Struct(s)
                if ex_ast_core::shared::with_raw_ident(&s.ident, is_vault_or_hsm_name) =>
            {
                has_vault_type = true;
            }
            Item::Impl(imp)
                if last_type_ident(&imp.self_ty).is_some_and(|id| {
                    ex_ast_core::shared::with_raw_ident(id, is_vault_or_hsm_name)
                }) =>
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
        if !ex_ast_core::shared::with_raw_ident(ty_id, is_vault_or_hsm_name) {
            return;
        }
        for ii in &imp.items {
            let ImplItem::Fn(m) = ii else {
                continue;
            };
            if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                continue;
            }
            if !ex_ast_core::shared::with_raw_ident(&m.sig.ident, is_vault_signing_method)
                || block_has_real_crypto_sign(&m.block)
            {
                continue;
            }
            let mname = ex_ast_core::shared::ident_to_owned(&m.sig.ident);
            let mut secret_locals: HashSet<String> = HashSet::new();
            let mut has_rotate = false;
            let mut has_xor = false;
            let mut has_secret_xor = false;
            let _ = walk_block_prunable(&m.block, true, |ev, _| {
                match ev {
                    AstEvent::Local(loc) => {
                        if let Some(init) = &loc.init
                            && expr_references_vault_secret(&init.expr, &secret_locals)
                        {
                            let mut names = Vec::new();
                            collect_pat_idents(&loc.pat, &mut names);
                            for name in names {
                                secret_locals.insert(strip_raw_ident_str(&name).to_owned());
                            }
                        }
                    }
                    AstEvent::Expr(e) => match e {
                        Expr::MethodCall(mc) => {
                            ex_ast_core::shared::with_stripped_ident(&mc.method, |method| {
                                if matches!(method, "rotate_left" | "rotate_right") {
                                    has_rotate = true;
                                } else if matches!(method, "bitxor" | "bitxor_assign") {
                                    has_xor = true;
                                    if expr_references_vault_secret(&mc.receiver, &secret_locals)
                                        || mc.args.iter().any(|a| {
                                            expr_references_vault_secret(a, &secret_locals)
                                        })
                                    {
                                        has_secret_xor = true;
                                    }
                                }
                            });
                        }
                        Expr::Call(ec) if call_is_bitxor(ec) => {
                            has_xor = true;
                            if ec
                                .args
                                .iter()
                                .any(|a| expr_references_vault_secret(a, &secret_locals))
                            {
                                has_secret_xor = true;
                            }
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
                    },
                    _ => {}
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

/// قاعدة تمرير سياقيّة موحّدة لفحص تسريب مفاتيح الخزائن/HSM عبر XOR/rotate.
#[cfg(feature = "cli")]
pub const LEVEL11_VAULT_XOR_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_level11_vault_xor,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
