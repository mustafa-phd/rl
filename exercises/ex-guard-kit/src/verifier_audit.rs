//! مدقّق ختم سمات التحقق (`*Verifier`) واشتقاقات البنى الحاملة للأسرار عبر `syn` 2 AST.
//!
//! يفحص شيفرة Rust 2024 المحلَّلة لرصد:
//! 1. أي سمة عامة غير مختومة تنتهي بـ `Verifier` (`pub trait *Verifier` بلا سمة أب `Sealed`)
//!    تفتح باب التزوير الخارجي لآلات الحالة المختومة.
//! 2. أي اشتقاق محظور (`Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` — بما في ذلك عبر `cfg_attr`)
//!    على بنية حاملة للأسرار أو بنية تحقق تحتوي حقول أسرار خام غير مغلَّفة بأنواع `secret-primitives`
//!    المحجوبة (`Secret`, `SecretKeyBytes`, `SecretBuffer`, `MinLenSecret`, `SecretString`, `CtDigest32`).

use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{GenericArgument, ItemStruct, ItemTrait, PathArguments, Type, Visibility};

use crate::ast::{ParsedSource, attrs_have_derive};

/// السمات المحظور اشتقاقها تلقائيًا على البنى الحاملة لمواد سرية خام.
const FORBIDDEN_SECRET_DERIVES: &[&str] = &["Debug", "Clone", "Copy", "PartialEq", "Eq"];

/// أسماء أنواع التغليف المحجوبة (من `secret-primitives` ومغلّفات التصفير القياسية)
/// التي تُعفي الحقل من الإنذار لأنها تطبّق الحجب والتصفير بأمان.
const REDACTED_SECRET_WRAPPERS: &[&str] = &[
    "Secret",
    "SecretKeyBytes",
    "SecretBuffer",
    "MinLenSecret",
    "SecretString",
    "CtDigest32",
    "Zeroizing",
    "SecretBox",
    "SecretSlice",
];

/// أسماء الحقول الحاملة لمواد سرية خام (مطابقة دقيقة لمنع الإنذارات الكاذبة على حقول مثل `key_id` أو `allow_credentials` أو `max_keys`).
const RAW_SECRET_FIELD_NAMES: &[&str] = &[
    "secret",
    "secret_key",
    "private_key",
    "signing_key",
    "hmac_key",
    "mac_key",
    "master_key",
    "session_secret",
    "password",
    "passwd",
    "passphrase",
    "pepper",
    "shared_secret",
    "bearer_token",
    "raw_secret",
    "key_bytes",
    "secret_bytes",
    "expected_password",
    "expected_otp",
    "expected_mac",
    "api_secret",
    "token_secret",
    "signing_secret",
    "digest",
    "hmac",
    "salt",
    "seed",
];

/// مؤشرات أسماء البنى الحاملة للأسرار (تُستخدم خاصةً لبنى الصفوف بلا أسماء حقول).
const SECRET_STRUCT_KEYWORDS: &[&str] = &[
    "verifier",
    "secret",
    "key",
    "token",
    "credential",
    "signer",
    "hmac",
];

/// نوع المخالفة التي يرصدها مدقّق سمات التحقق واشتقاقات الأسرار.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierAuditKind {
    /// سمة عامة `pub trait *Verifier` تفتقد سمة أب مختومة (`Sealed`).
    UnsealedVerifierTrait,
    /// اشتقاق محظور (`Debug`/`Clone`/`Copy`/`PartialEq`/`Eq`) على بنية تحمل حقول أسرار خام.
    ForbiddenSecretDerive,
}

/// نتيجة تدقيق واحدة على عنصر في شجرة الـ AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierAuditFinding {
    /// تصنيف المخالفة.
    pub kind: VerifierAuditKind,
    /// اسم السمة أو البنية المخالفة.
    pub item_name: String,
    /// وصف تفصيلي للمخالفة.
    pub detail: String,
}

/// يفحص شجرة [`ParsedSource`] ويعيد جميع مخالفات ختم `*Verifier` واشتقاقات الأسرار المحظورة.
#[must_use]
pub fn audit_parsed_verifiers(parsed: &ParsedSource) -> Vec<VerifierAuditFinding> {
    let mut visitor = VerifierAuditVisitor {
        findings: Vec::new(),
    };
    visitor.visit_file(parsed.file());
    visitor.findings
}

/// يحلّل شيفرة Rust 2024 ثم يعيد قائمة مخالفات ختم `*Verifier` واشتقاقات الأسرار المحظورة.
pub fn audit_verifier_sealing(raw_src: &str) -> Result<Vec<VerifierAuditFinding>, String> {
    let parsed = ParsedSource::parse(raw_src)?;
    Ok(audit_parsed_verifiers(&parsed))
}

/// يتحقق من خلو الشيفرة من أي `pub trait *Verifier` غير مختوم أو اشتقاق محظور على بنى الأسرار الخام.
pub fn check_verifier_sealing(raw_src: &str) -> Result<(), String> {
    let findings = audit_verifier_sealing(raw_src)?;
    if findings.is_empty() {
        return Ok(());
    }
    let summary = findings
        .iter()
        .map(|f| format!("- [{}] {}", f.item_name, f.detail))
        .collect::<Vec<_>>()
        .join("\n");
    Err(format!("انتهاك تدقيق ختم التحقق وحجب الأسرار:\n{summary}"))
}

struct VerifierAuditVisitor {
    findings: Vec<VerifierAuditFinding>,
}

impl<'ast> Visit<'ast> for VerifierAuditVisitor {
    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        let name = node.ident.to_string();
        if matches!(node.vis, Visibility::Public(_))
            && name.ends_with("Verifier")
            && !trait_has_sealed_supertrait(node)
        {
            self.findings.push(VerifierAuditFinding {
                kind: VerifierAuditKind::UnsealedVerifierTrait,
                item_name: name.clone(),
                detail: format!(
                    "السمة العامة `pub trait {name}` غير مختومة؛ أضف قيد سمة أب مختومة مثل `sealed::Sealed` لمنع التزوير الخارجي."
                ),
            });
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let forbidden: Vec<&str> = FORBIDDEN_SECRET_DERIVES
            .iter()
            .copied()
            .filter(|&tr| attrs_have_derive(&node.attrs, tr))
            .collect();

        if !forbidden.is_empty() && struct_has_raw_secret_field(node) {
            let name = node.ident.to_string();
            self.findings.push(VerifierAuditFinding {
                kind: VerifierAuditKind::ForbiddenSecretDerive,
                item_name: name.clone(),
                detail: format!(
                    "البنية الحاملة للأسرار `{name}` تشتق سمات محظورة ({}) مع حقل سري خام غير مغلَّف بنوع محجوب من `secret-primitives`.",
                    forbidden.join(", ")
                ),
            });
        }
        visit::visit_item_struct(self, node);
    }
}

fn trait_has_sealed_supertrait(node: &ItemTrait) -> bool {
    node.supertraits.iter().any(|bound| {
        if let syn::TypeParamBound::Trait(tb) = bound {
            tb.path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "Sealed")
        } else {
            let compact: String = bound
                .to_token_stream()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            compact.ends_with("::Sealed") || compact == "Sealed"
        }
    })
}

fn struct_has_raw_secret_field(node: &ItemStruct) -> bool {
    let struct_name_lower = node.ident.to_string().to_ascii_lowercase();
    let struct_looks_secret = SECRET_STRUCT_KEYWORDS
        .iter()
        .any(|kw| struct_name_lower.contains(kw));

    match &node.fields {
        syn::Fields::Named(fields) => fields.named.iter().any(|field| {
            let Some(ident) = &field.ident else {
                return false;
            };
            if type_is_phantom_data(&field.ty) || type_is_redacted_wrapper(&field.ty) {
                return false;
            }
            let field_lower = ident.to_string().to_ascii_lowercase();
            let field_is_secret = RAW_SECRET_FIELD_NAMES.contains(&field_lower.as_str());
            field_is_secret && type_is_raw_secret_material(&field.ty)
        }),
        syn::Fields::Unnamed(fields) => {
            if !struct_looks_secret {
                return false;
            }
            fields.unnamed.iter().any(|field| {
                !type_is_phantom_data(&field.ty)
                    && !type_is_redacted_wrapper(&field.ty)
                    && type_is_raw_secret_material(&field.ty)
            })
        }
        syn::Fields::Unit => false,
    }
}

fn type_is_raw_secret_material(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_raw_secret_material(&g.elem),
        Type::Paren(p) => type_is_raw_secret_material(&p.elem),
        Type::Reference(tr) => type_is_raw_secret_material(&tr.elem),
        Type::Slice(ts) => type_is_u8(&ts.elem),
        Type::Array(ta) => type_is_u8(&ta.elem),
        Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            let ident = last.ident.to_string();
            match ident.as_str() {
                "str" | "String" => true,
                "Vec" => {
                    let PathArguments::AngleBracketed(ab) = &last.arguments else {
                        return false;
                    };
                    ab.args
                        .iter()
                        .any(|arg| matches!(arg, GenericArgument::Type(inner) if type_is_u8(inner)))
                }
                "Option" | "Box" | "Arc" | "Rc" => {
                    let PathArguments::AngleBracketed(ab) = &last.arguments else {
                        return false;
                    };
                    ab.args.iter().any(|arg| {
                        matches!(arg, GenericArgument::Type(inner) if type_is_raw_secret_material(inner))
                    })
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn type_is_u8(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_u8(&g.elem),
        Type::Paren(p) => type_is_u8(&p.elem),
        Type::Path(tp) => tp.path.is_ident("u8"),
        _ => false,
    }
}

fn type_is_phantom_data(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_phantom_data(&g.elem),
        Type::Paren(p) => type_is_phantom_data(&p.elem),
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "PhantomData"),
        _ => false,
    }
}

fn type_is_redacted_wrapper(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_redacted_wrapper(&g.elem),
        Type::Paren(p) => type_is_redacted_wrapper(&p.elem),
        Type::Reference(tr) => type_is_redacted_wrapper(&tr.elem),
        Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            if REDACTED_SECRET_WRAPPERS.iter().any(|&w| last.ident == w) {
                return true;
            }
            if matches!(
                last.ident.to_string().as_str(),
                "Option" | "Box" | "Arc" | "Rc"
            ) && let PathArguments::AngleBracketed(ab) = &last.arguments
            {
                return ab.args.iter().any(|arg| {
                    matches!(arg, GenericArgument::Type(inner) if type_is_redacted_wrapper(inner))
                });
            }
            false
        }
        _ => false,
    }
}
