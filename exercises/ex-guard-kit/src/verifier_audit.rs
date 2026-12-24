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
use syn::{
    GenericArgument, Item, ItemMod, ItemStruct, ItemTrait, ItemUse, PathArguments, Type, UseTree,
    Visibility,
};

use crate::ast::{ParsedSource, attrs_have_derive_with_aliases};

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
        parsed,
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

struct VerifierAuditVisitor<'a> {
    parsed: &'a ParsedSource,
    findings: Vec<VerifierAuditFinding>,
}

impl<'ast> Visit<'ast> for VerifierAuditVisitor<'_> {
    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        let name = node.ident.to_string();
        if matches!(node.vis, Visibility::Public(_))
            && name.ends_with("Verifier")
            && !trait_has_private_sealed_supertrait(self.parsed, node)
        {
            self.findings.push(VerifierAuditFinding {
                kind: VerifierAuditKind::UnsealedVerifierTrait,
                item_name: name.clone(),
                detail: format!(
                    "السمة العامة `pub trait {name}` غير مختومة بوحدة خاصة؛ أضف قيد سمة أب مختومة مثل `sealed::Sealed` داخل وحدة `mod sealed` خاصة تمامًا (دون `pub` أو `pub(crate)`) لمنع التزوير الخارجي."
                ),
            });
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let forbidden: Vec<&str> = FORBIDDEN_SECRET_DERIVES
            .iter()
            .copied()
            .filter(|&tr| attrs_have_derive_with_aliases(&node.attrs, tr, self.parsed.use_aliases()))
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

fn trait_has_private_sealed_supertrait(parsed: &ParsedSource, node: &ItemTrait) -> bool {
    node.supertraits.iter().any(|bound| {
        if let syn::TypeParamBound::Trait(tb) = bound {
            let Some(last) = tb.path.segments.last() else {
                return false;
            };
            if last.ident != "Sealed" {
                return false;
            }
            let segs: Vec<String> = tb
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if segs.len() >= 2 {
                let mod_name = &segs[segs.len() - 2];
                return parsed.has_private_mod_with_pub_trait(mod_name, "Sealed")
                    && !file_publicly_reexports_sealed(
                        parsed.file(),
                        std::slice::from_ref(mod_name),
                        "Sealed",
                    );
            }
            // Bare `Sealed`: require a private sealing module defining `pub trait Sealed`,
            // reject any non-private/top-level `pub trait Sealed`, and reject any public
            // re-export of `Sealed` or glob re-export of the sealing module.
            let private_mods = collect_private_mods_with_pub_trait(parsed.file(), "Sealed");
            !file_has_outer_pub_trait(parsed.file(), "Sealed")
                && !private_mods.is_empty()
                && file_has_any_private_mod_with_pub_trait(parsed.file(), "Sealed")
                && !file_publicly_reexports_sealed(parsed.file(), &private_mods, "Sealed")
        } else {
            let compact: String = bound
                .to_token_stream()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if compact == "Sealed" {
                let private_mods = collect_private_mods_with_pub_trait(parsed.file(), "Sealed");
                !file_has_outer_pub_trait(parsed.file(), "Sealed")
                    && !private_mods.is_empty()
                    && file_has_any_private_mod_with_pub_trait(parsed.file(), "Sealed")
                    && !file_publicly_reexports_sealed(parsed.file(), &private_mods, "Sealed")
            } else if let Some(prefix) = compact.strip_suffix("::Sealed")
                && let Some(mod_name) = prefix.rsplit("::").next()
                && !mod_name.is_empty()
            {
                parsed.has_private_mod_with_pub_trait(mod_name, "Sealed")
                    && !file_publicly_reexports_sealed(
                        parsed.file(),
                        &[mod_name.to_owned()],
                        "Sealed",
                    )
            } else {
                false
            }
        }
    })
}

fn collect_private_mods_with_pub_trait(file: &syn::File, trait_name: &str) -> Vec<String> {
    struct Collector<'a> {
        trait_name: &'a str,
        mods: Vec<String>,
    }

    impl<'ast> Visit<'ast> for Collector<'_> {
        fn visit_item_mod(&mut self, node: &'ast ItemMod) {
            if matches!(node.vis, Visibility::Inherited)
                && let Some((_, items)) = &node.content
            {
                let defines_pub_trait = items.iter().any(|item| {
                    matches!(
                        item,
                        Item::Trait(tr)
                            if tr.ident == self.trait_name
                                && matches!(tr.vis, Visibility::Public(_))
                    )
                });
                if defines_pub_trait {
                    self.mods.push(node.ident.to_string());
                }
            }
            visit::visit_item_mod(self, node);
        }
    }

    let mut collector = Collector {
        trait_name,
        mods: Vec::new(),
    };
    collector.visit_file(file);
    collector.mods
}

fn use_tree_leaks_sealed(
    tree: &UseTree,
    target_mods: &[String],
    trait_name: &str,
    matched_mod: bool,
) -> bool {
    match tree {
        UseTree::Path(p) => {
            let now_matched = matched_mod || target_mods.iter().any(|m| p.ident == m.as_str());
            use_tree_leaks_sealed(&p.tree, target_mods, trait_name, now_matched)
        }
        UseTree::Name(n) => n.ident == trait_name,
        UseTree::Rename(r) => r.ident == trait_name,
        UseTree::Glob(_) => matched_mod,
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|sub| use_tree_leaks_sealed(sub, target_mods, trait_name, matched_mod)),
    }
}

fn file_publicly_reexports_sealed(
    file: &syn::File,
    target_mods: &[String],
    trait_name: &str,
) -> bool {
    struct SealedReexportFinder<'a> {
        target_mods: &'a [String],
        trait_name: &'a str,
        private_mod_depth: usize,
        found_reexport: bool,
    }

    impl<'ast> Visit<'ast> for SealedReexportFinder<'_> {
        fn visit_item_mod(&mut self, node: &'ast ItemMod) {
            if self.found_reexport {
                return;
            }
            let is_private = matches!(node.vis, Visibility::Inherited);
            if is_private {
                self.private_mod_depth += 1;
            }
            visit::visit_item_mod(self, node);
            if is_private {
                self.private_mod_depth -= 1;
            }
        }

        fn visit_item_use(&mut self, node: &'ast ItemUse) {
            if self.found_reexport {
                return;
            }
            if self.private_mod_depth == 0
                && !matches!(node.vis, Visibility::Inherited)
                && use_tree_leaks_sealed(&node.tree, self.target_mods, self.trait_name, false)
            {
                self.found_reexport = true;
            }
        }
    }

    let mut finder = SealedReexportFinder {
        target_mods,
        trait_name,
        private_mod_depth: 0,
        found_reexport: false,
    };
    finder.visit_file(file);
    finder.found_reexport
}

fn file_has_outer_pub_trait(file: &syn::File, trait_name: &str) -> bool {
    file.items.iter().any(|item| {
        matches!(
            item,
            Item::Trait(tr)
                if tr.ident == trait_name && !matches!(tr.vis, Visibility::Inherited)
        )
    })
}

fn file_has_any_private_mod_with_pub_trait(file: &syn::File, trait_name: &str) -> bool {
    struct PrivateSealedModFinder<'a> {
        trait_name: &'a str,
        found_private: bool,
        found_non_private: bool,
    }

    impl<'ast> Visit<'ast> for PrivateSealedModFinder<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if let Some((_, items)) = &node.content {
                let defines_pub_sealed = items.iter().any(|item| {
                    matches!(
                        item,
                        Item::Trait(tr)
                            if tr.ident == self.trait_name
                                && matches!(tr.vis, Visibility::Public(_))
                    )
                });
                if defines_pub_sealed {
                    if matches!(node.vis, Visibility::Inherited) {
                        self.found_private = true;
                    } else {
                        self.found_non_private = true;
                    }
                }
            }
            visit::visit_item_mod(self, node);
        }
    }

    let mut finder = PrivateSealedModFinder {
        trait_name,
        found_private: false,
        found_non_private: false,
    };
    finder.visit_file(file);
    finder.found_private && !finder.found_non_private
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
