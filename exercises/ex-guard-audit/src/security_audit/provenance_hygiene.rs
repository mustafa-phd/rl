//! تدقيق AST لنظافة مفاتيح إثبات المصدر (`provenance_hygiene`):
//! 1. رفض اشتقاق `Debug` أو `Copy` أو `PartialEq` (بما في ذلك عبر `#[cfg_attr]`) على البنى
//!    الحاملة للأسرار أو المفاتيح المتماثلة.
//! 2. رفض تسمية مفتاح `HMAC` متماثل خام باسم `VerifyingKey` (تضليل المفتاح المشترك كمفتاح عام).

use ex_ast_core::ast::attrs::attrs_derive_line_with_polarity;
use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, path_is_ident_raw,
    unwrap_type_parens_groups, with_stripped_ident,
};
use syn::{Expr, Fields, ImplItem, Item, ItemStruct, Type};

use super::SecurityAuditFinding;
use crate::secret_taxonomy::{is_explicit_secret_name, is_unconditional_non_secret_type_name};

const FORBIDDEN_SECRET_DERIVES: &[&str] = &["Debug", "Copy", "PartialEq"];

const RAW_SECRET_FIELD_NAMES: &[&str] = &[
    "hmac_key",
    "symmetric_key",
    "shared_secret",
    "signing_key",
    "secret_key",
    "master_key",
    "mac_key",
    "raw_secret",
    "secret_bytes",
    "key_bytes",
    "private_key",
];

const SECRET_WRAPPER_TYPES: &[&str] = &[
    "Secret",
    "SecretKeyBytes",
    "SecretBuffer",
    "SecretString",
    "SigningKey",
];

const HMAC_SYMBOL_INDICATORS: &[&str] = &[
    "compute_hs256_mac",
    "compute_hs256_mac_framed",
    "hmac_framing",
    "Hmac",
    "HmacSha256",
    "SLSA_HMAC_DOMAIN",
    "signature_mac",
];

const NON_SECRET_STRUCT_SUFFIXES: &[&str] = &[
    "Handle",
    "Policy",
    "Config",
    "Options",
    "Error",
    "Receipt",
    "Header",
    "Context",
    "Claims",
    "Envelope",
    "Provenance",
    "Spec",
    "Report",
    "Summary",
    "Metrics",
    "Stats",
    "Budget",
    "State",
    "Guard",
];

fn type_is_raw_byte_or_string_container(ty: &Type) -> bool {
    match unwrap_type_parens_groups(ty) {
        Type::Array(arr) => matches!(
            unwrap_type_parens_groups(&arr.elem),
            Type::Path(tp) if path_is_ident_raw(&tp.path, "u8")
        ),
        Type::Slice(sl) => matches!(
            unwrap_type_parens_groups(&sl.elem),
            Type::Path(tp) if path_is_ident_raw(&tp.path, "u8")
        ),
        Type::Reference(rf) => type_is_raw_byte_or_string_container(&rf.elem),
        Type::Path(tp) if tp.qself.is_none() => tp.path.segments.last().is_some_and(|seg| {
            ident_in_raw(&seg.ident, &["Vec", "String", "str", "Box"])
                || ident_in_raw(&seg.ident, SECRET_WRAPPER_TYPES)
        }),
        _ => false,
    }
}

fn type_is_raw_byte_array_or_vec(ty: &Type) -> bool {
    match unwrap_type_parens_groups(ty) {
        Type::Array(arr) => matches!(
            unwrap_type_parens_groups(&arr.elem),
            Type::Path(tp) if path_is_ident_raw(&tp.path, "u8")
        ),
        Type::Path(tp) if tp.qself.is_none() => tp
            .path
            .segments
            .last()
            .is_some_and(|seg| ident_eq_raw(&seg.ident, "Vec")),
        _ => false,
    }
}

fn struct_wraps_raw_bytes(st: &ItemStruct) -> bool {
    match &st.fields {
        Fields::Unnamed(unnamed) => unnamed
            .unnamed
            .iter()
            .any(|field| type_is_raw_byte_array_or_vec(&field.ty)),
        Fields::Named(named) => named
            .named
            .iter()
            .any(|field| type_is_raw_byte_array_or_vec(&field.ty)),
        Fields::Unit => false,
    }
}

const METADATA_FIELD_EXACT: &[&str] = &[
    "id",
    "key_id",
    "owner_id",
    "user_id",
    "tenant_id",
    "actor_id",
    "scopes",
    "roles",
    "role",
    "name",
    "label",
    "version",
];

fn field_is_non_secret_metadata(field: &syn::Field) -> bool {
    field.ident.as_ref().is_some_and(|id| {
        ident_in_raw(id, METADATA_FIELD_EXACT)
            || with_stripped_ident(id, |name| {
                name.ends_with("_id") || name.ends_with("_at") || name.ends_with("_name")
            })
    })
}

fn struct_has_secret_backing_field(st: &ItemStruct) -> bool {
    match &st.fields {
        Fields::Unnamed(unnamed) => unnamed
            .unnamed
            .iter()
            .any(|field| type_is_raw_byte_or_string_container(&field.ty)),
        Fields::Named(named) => named.named.iter().any(|field| {
            !field_is_non_secret_metadata(field) && type_is_raw_byte_or_string_container(&field.ty)
        }),
        Fields::Unit => false,
    }
}

fn struct_has_explicit_secret_field(st: &ItemStruct) -> bool {
    let Fields::Named(named) = &st.fields else {
        return false;
    };
    named.named.iter().any(|field| {
        field
            .ident
            .as_ref()
            .is_some_and(|id| ident_in_raw(id, RAW_SECRET_FIELD_NAMES))
            && type_is_raw_byte_or_string_container(&field.ty)
    })
}

fn collect_leaky_derives(attrs: &[syn::Attribute]) -> (Vec<&'static str>, Option<usize>) {
    let mut found = Vec::new();
    let mut first_line: Option<usize> = None;
    for &trait_name in FORBIDDEN_SECRET_DERIVES {
        if let Some(line) = attrs_derive_line_with_polarity(attrs, trait_name, CfgPolarity::MayHold)
        {
            found.push(trait_name);
            first_line = Some(match first_line {
                Some(prev) => prev.min(line),
                None => line,
            });
        }
    }
    (found, first_line)
}

fn block_mentions_hmac(block: &syn::Block, skip_cfg_test: bool) -> bool {
    let mut hit = false;
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |event, _| {
        match event {
            AstEvent::Expr(Expr::Path(ep)) => {
                if ep
                    .path
                    .segments
                    .iter()
                    .any(|seg| ident_in_raw(&seg.ident, HMAC_SYMBOL_INDICATORS))
                {
                    hit = true;
                    return WalkAction::Break;
                }
            }
            AstEvent::Expr(Expr::MethodCall(mc))
                if ident_in_raw(&mc.method, HMAC_SYMBOL_INDICATORS) =>
            {
                hit = true;
                return WalkAction::Break;
            }
            _ => {}
        }
        WalkAction::Continue
    });
    hit
}

fn file_mentions_hmac(parsed: &ex_ast_core::ParsedSource, skip_cfg_test: bool) -> bool {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut hit = false;
    walk_expanded_items(parsed, opts, &mut |item, _| {
        if hit {
            return;
        }
        match item {
            Item::Const(ic) if ident_in_raw(&ic.ident, HMAC_SYMBOL_INDICATORS) => {
                hit = true;
            }
            Item::Struct(st) => {
                if let Fields::Named(named) = &st.fields
                    && named.named.iter().any(|field| {
                        field
                            .ident
                            .as_ref()
                            .is_some_and(|id| ident_in_raw(id, HMAC_SYMBOL_INDICATORS))
                    })
                {
                    hit = true;
                }
            }
            Item::Fn(func) => {
                if block_mentions_hmac(&func.block, skip_cfg_test) {
                    hit = true;
                }
            }
            Item::Impl(imp) => {
                for member in &imp.items {
                    if let ImplItem::Fn(method) = member
                        && block_mentions_hmac(&method.block, skip_cfg_test)
                    {
                        hit = true;
                        break;
                    }
                }
            }
            _ => {}
        }
    });
    hit
}

fn is_secret_bearing_struct(st: &ItemStruct) -> bool {
    if struct_has_explicit_secret_field(st) {
        return true;
    }
    let name_is_secret = with_stripped_ident(&st.ident, |name| {
        if is_unconditional_non_secret_type_name(name)
            || NON_SECRET_STRUCT_SUFFIXES
                .iter()
                .any(|suffix| name.ends_with(suffix))
        {
            return false;
        }
        is_explicit_secret_name(name)
    });
    name_is_secret && struct_has_secret_backing_field(st)
}

/// يدقّق البنى الحاملة للأسرار ومفاتيح التحقق بحثًا عن:
/// - اشتقاق `Debug` أو `Copy` أو `PartialEq` على البنى الحاملة للأسرار (`secret_struct_leaky_derive`).
/// - تعريف `struct VerifyingKey` يغلف بايتات متماثلة خام بدل مفتاح `Ed25519` عام (`symmetric_verifying_key_misnamed`).
#[must_use]
pub fn audit_provenance_hygiene(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let has_hmac = file_mentions_hmac(parsed, skip_cfg_test);
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut findings = Vec::new();

    walk_expanded_items(parsed, opts, &mut |item, _| {
        let Item::Struct(st) = item else {
            return;
        };
        let (leaky_derives, derive_line) = collect_leaky_derives(&st.attrs);
        let struct_line = st.ident.span().start().line.max(1);

        if ident_eq_raw(&st.ident, "VerifyingKey") && struct_wraps_raw_bytes(st) {
            if has_hmac || !leaky_derives.is_empty() {
                let derives_note = if leaky_derives.is_empty() {
                    String::new()
                } else {
                    format!(" with leaky derives ({})", leaky_derives.join(", "))
                };
                findings.push(SecurityAuditFinding {
                    audit: "provenance_hygiene",
                    kind: "symmetric_verifying_key_misnamed",
                    line: derive_line.unwrap_or(struct_line).max(1),
                    item_name: ident_to_owned_stripped(&st.ident),
                    detail: format!(
                        "provenance-hygiene lint: `struct VerifyingKey` wraps raw byte material{derives_note} instead of an asymmetric `ed25519_dalek::VerifyingKey`; do not disguise symmetric HMAC keys as public verifying keys"
                    ),
                });
            }
            return;
        }

        if !leaky_derives.is_empty() && is_secret_bearing_struct(st) {
            let item_name = ident_to_owned_stripped(&st.ident);
            let joined = leaky_derives.join(", ");
            findings.push(SecurityAuditFinding {
                audit: "provenance_hygiene",
                kind: "secret_struct_leaky_derive",
                line: derive_line.unwrap_or(struct_line).max(1),
                item_name: ident_to_owned_stripped(&st.ident),
                detail: format!(
                    "provenance-hygiene lint: secret-bearing struct `{item_name}` derives forbidden trait(s) `{joined}`; omit `Debug`, `Copy`, and `PartialEq` on secret types and use `ZeroizeOnDrop` with constant-time comparison"
                ),
            });
        }
    });

    findings
}
