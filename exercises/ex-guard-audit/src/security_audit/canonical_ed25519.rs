//! تدقيق AST لتوقيعات دوال التحقق من Ed25519/EdDSA (`canonical_ed25519_key`).
//!
//! يفرض قبول `&CanonicalEd25519Key` بدلاً من `VerifyingKey` أو `Ed25519VerifyingKey`
//! أو `[u8; 32]` الخام (بما في ذلك المراجع ذات العمر `&'a VerifyingKey` والمراجع المتغيّرة
//! `&mut VerifyingKey` والحاويات مثل `Option<&VerifyingKey>`).

use std::collections::HashMap;

use ex_ast_core::ast::{alias_resolves_to, attrs_is_false_in_prod, attrs_is_test_only};
use ex_ast_core::shared::{attrs_have_test_fn_attr, ident_in_raw, ident_to_owned, with_raw_ident};
use syn::{Expr, FnArg, GenericArgument, ImplItem, Item, Lit, PathArguments, TraitItem, Type};

use crate::security_audit::SecurityAuditFinding;

fn is_skipped_attrs(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    attrs_is_false_in_prod(attrs)
        || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
}

fn type_contains_ident_resolved(
    ty: &Type,
    targets: &[&str],
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    match ty {
        Type::Group(g) => type_contains_ident_resolved(&g.elem, targets, aliases),
        Type::Paren(p) => type_contains_ident_resolved(&p.elem, targets, aliases),
        Type::Reference(r) => type_contains_ident_resolved(&r.elem, targets, aliases),
        Type::Ptr(p) => type_contains_ident_resolved(&p.elem, targets, aliases),
        Type::Slice(s) => type_contains_ident_resolved(&s.elem, targets, aliases),
        Type::Array(a) => type_contains_ident_resolved(&a.elem, targets, aliases),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_ident_resolved(e, targets, aliases)),
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            let direct_hit = with_raw_ident(&seg.ident, |ident| {
                targets.contains(&ident)
                    || (tp.path.segments.len() == 1
                        && targets
                            .iter()
                            .any(|&t| alias_resolves_to(ident, t, aliases)))
            });
            if direct_hit {
                return true;
            }
            match &seg.arguments {
                PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                    GenericArgument::Type(inner) => {
                        type_contains_ident_resolved(inner, targets, aliases)
                    }
                    GenericArgument::AssocType(assoc) => {
                        type_contains_ident_resolved(&assoc.ty, targets, aliases)
                    }
                    _ => false,
                }),
                PathArguments::Parenthesized(p) => {
                    p.inputs
                        .iter()
                        .any(|i| type_contains_ident_resolved(i, targets, aliases))
                        || matches!(
                            &p.output,
                            syn::ReturnType::Type(_, out)
                                if type_contains_ident_resolved(out, targets, aliases)
                        )
                }
                PathArguments::None => false,
            }
        }),
        Type::ImplTrait(it) => it.bounds.iter().any(|b| {
            if let syn::TypeParamBound::Trait(tb) = b {
                tb.path.segments.iter().any(|seg| {
                    ident_in_raw(&seg.ident, targets)
                        || matches!(
                            &seg.arguments,
                            PathArguments::AngleBracketed(ab)
                                if ab.args.iter().any(|arg| matches!(
                                    arg,
                                    GenericArgument::Type(inner)
                                        if type_contains_ident_resolved(inner, targets, aliases)
                                ))
                        )
                })
            } else {
                false
            }
        }),
        Type::TraitObject(to) => to.bounds.iter().any(|b| {
            if let syn::TypeParamBound::Trait(tb) = b {
                tb.path.segments.iter().any(|seg| {
                    ident_in_raw(&seg.ident, targets)
                        || matches!(
                            &seg.arguments,
                            PathArguments::AngleBracketed(ab)
                                if ab.args.iter().any(|arg| matches!(
                                    arg,
                                    GenericArgument::Type(inner)
                                        if type_contains_ident_resolved(inner, targets, aliases)
                                ))
                        )
                })
            } else {
                false
            }
        }),
        _ => false,
    }
}

fn expr_is_usize_32(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_usize_32(&p.expr),
        Expr::Group(g) => expr_is_usize_32(&g.expr),
        Expr::Lit(el) => matches!(
            &el.lit,
            Lit::Int(li) if li.base10_parse::<usize>().ok() == Some(32)
        ),
        _ => false,
    }
}

fn type_is_u8(ty: &Type, aliases: &HashMap<String, Vec<String>>) -> bool {
    match ty {
        Type::Group(g) => type_is_u8(&g.elem, aliases),
        Type::Paren(p) => type_is_u8(&p.elem, aliases),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            with_raw_ident(&seg.ident, |ident| {
                ident == "u8"
                    || (tp.path.segments.len() == 1 && alias_resolves_to(ident, "u8", aliases))
            })
        }),
        _ => false,
    }
}

fn type_contains_bytes32(ty: &Type, aliases: &HashMap<String, Vec<String>>) -> bool {
    match ty {
        Type::Group(g) => type_contains_bytes32(&g.elem, aliases),
        Type::Paren(p) => type_contains_bytes32(&p.elem, aliases),
        Type::Reference(r) => type_contains_bytes32(&r.elem, aliases),
        Type::Ptr(p) => type_contains_bytes32(&p.elem, aliases),
        Type::Slice(s) => type_contains_bytes32(&s.elem, aliases),
        Type::Array(a) => {
            (type_is_u8(&a.elem, aliases) && expr_is_usize_32(&a.len))
                || type_contains_bytes32(&a.elem, aliases)
        }
        Type::Tuple(t) => t.elems.iter().any(|e| type_contains_bytes32(e, aliases)),
        Type::Path(tp) => tp.path.segments.iter().any(|seg| match &seg.arguments {
            PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                GenericArgument::Type(inner) => type_contains_bytes32(inner, aliases),
                GenericArgument::AssocType(assoc) => type_contains_bytes32(&assoc.ty, aliases),
                _ => false,
            }),
            PathArguments::Parenthesized(p) => {
                p.inputs.iter().any(|i| type_contains_bytes32(i, aliases))
                    || matches!(
                        &p.output,
                        syn::ReturnType::Type(_, out) if type_contains_bytes32(out, aliases)
                    )
            }
            PathArguments::None => false,
        }),
        _ => false,
    }
}

fn check_fn_sig(
    sig: &syn::Signature,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let fn_name = ident_to_owned(&sig.ident);
    let low_name = fn_name.to_ascii_lowercase();
    let is_eddsa_verify =
        (low_name.contains("eddsa") || low_name.contains("ed25519")) && low_name.contains("verify");
    let is_eddsa_fuzz = low_name.starts_with("fuzz_eddsa");
    if !(is_eddsa_verify || is_eddsa_fuzz) {
        return;
    }

    let mut has_raw_verifying_key = false;
    let mut has_raw_bytes32 = false;
    let mut has_canonical_key = false;

    for input in &sig.inputs {
        if let FnArg::Typed(pt) = input {
            if type_contains_ident_resolved(
                &pt.ty,
                &["VerifyingKey", "Ed25519VerifyingKey"],
                aliases,
            ) {
                has_raw_verifying_key = true;
            }
            if type_contains_bytes32(&pt.ty, aliases) {
                has_raw_bytes32 = true;
            }
            if type_contains_ident_resolved(&pt.ty, &["CanonicalEd25519Key"], aliases) {
                has_canonical_key = true;
            }
        }
    }

    let line = sig.ident.span().start().line.max(1);
    if has_raw_verifying_key {
        let detail = format!(
            "canonical-ed25519-key lint: `fn {fn_name}` accepts raw `VerifyingKey` instead of `&CanonicalEd25519Key`; enforce RFC 8032 canonical non-weak key validation at the type boundary"
        );
        findings.push(SecurityAuditFinding {
            audit: "canonical_ed25519_key",
            kind: "raw_ed25519_verifying_key_param",
            line,
            item_name: fn_name,
            detail,
        });
    } else if has_raw_bytes32 {
        let detail = format!(
            "canonical-ed25519-key lint: `fn {fn_name}` accepts raw `[u8; 32]` key bytes instead of `&CanonicalEd25519Key`; parse via `CanonicalEd25519Key::try_from_bytes` first"
        );
        findings.push(SecurityAuditFinding {
            audit: "canonical_ed25519_key",
            kind: "raw_ed25519_bytes32_param",
            line,
            item_name: fn_name,
            detail,
        });
    } else if is_eddsa_verify && !has_canonical_key {
        let detail = format!(
            "canonical-ed25519-key lint: EdDSA verification function `fn {fn_name}` must accept `&CanonicalEd25519Key` in its signature"
        );
        findings.push(SecurityAuditFinding {
            audit: "canonical_ed25519_key",
            kind: "missing_canonical_ed25519_key_param",
            line,
            item_name: fn_name,
            detail,
        });
    }
}

fn check_canonical_ed25519_item(
    item: &Item,
    item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let skip_cfg_test = ctx.skip_cfg_test();
    match item {
        Item::Fn(func) if !is_skipped_attrs(&func.attrs, skip_cfg_test) => {
            check_fn_sig(&func.sig, item_ctx.aliases, findings);
        }
        Item::Impl(imp) if !is_skipped_attrs(&imp.attrs, skip_cfg_test) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !is_skipped_attrs(&m.attrs, skip_cfg_test)
                {
                    check_fn_sig(&m.sig, item_ctx.aliases, findings);
                }
            }
        }
        Item::Trait(tr) if !is_skipped_attrs(&tr.attrs, skip_cfg_test) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && !is_skipped_attrs(&m.attrs, skip_cfg_test)
                {
                    check_fn_sig(&m.sig, item_ctx.aliases, findings);
                }
            }
        }
        _ => {}
    }
}

/// قاعدة [`crate::AstPassRule`] لتدقيق مفاتيح `CanonicalEd25519Key`.
pub const CANONICAL_ED25519_KEY_RULE: crate::ExpandedItemPassRule = crate::ExpandedItemPassRule {
    on_item: check_canonical_ed25519_item,
    skip_fn_blocks: false,
    crate_context: crate::AstPassCrateContext::None,
};

/// يدقّق دوال التحقق من Ed25519/EdDSA للتأكّد من قبولها `&CanonicalEd25519Key`
/// بدلاً من `VerifyingKey` أو `[u8; 32]` الخام.
#[must_use]
pub fn audit_canonical_ed25519_key(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&CANONICAL_ED25519_KEY_RULE])
}
