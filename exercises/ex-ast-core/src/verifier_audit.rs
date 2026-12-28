//! مدقّق ختم سمات التحقق (`*Verifier`) واشتقاقات البنى الحاملة للأسرار عبر `syn` 2 AST.
//!
//! يفحص شيفرة Rust 2024 المحلَّلة لرصد:
//! 1. أي سمة عامة غير مختومة تنتهي بـ `Verifier` (`pub trait *Verifier` بلا سمة أب `Sealed`)
//!    تفتح باب التزوير الخارجي لآلات الحالة المختومة.
//! 2. أي اشتقاق محظور (`Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` — بما في ذلك عبر `cfg_attr`)
//!    على بنية حاملة للأسرار أو بنية تحقق تحتوي حقول أسرار خام غير مغلَّفة بأنواع `secret-primitives`
//!    المحجوبة (`Secret`, `SecretKeyBytes`, `SecretBuffer`, `MinLenSecret`, `SecretString`, `CtDigest32`).

mod drop_audit;
mod guarded;
mod helpers;
use drop_audit::{audit_drop_scrubbing, manual_secret_trait_detail, resolve_audited_secret_trait};
use guarded::{
    FIELD_OPTION, FIELD_SECRET, FIELD_UNWRAPPED_OWNED, GuardedStructInfo, RawSecretKind,
    audit_guarded_item, file_publicly_reexports_sealed,
};
use helpers::*;

use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::{
    Expr, Fields, GenericArgument, Item, ItemTrait, Member, Pat, Path, PathArguments, Type,
    Visibility,
};

use crate::ast::walker::{AstEvent, WalkAction, walk_file_prunable};
use crate::ast::{
    FilteredAstView, ParsedSource, attrs_is_false_in_prod, collect_pat_idents, visit_prod_items,
};

/// السمات المحظور اشتقاقها تلقائيًا على البنى الحاملة لمواد سرية خام مملوكة أو بنى التحقق.
#[rustfmt::skip]
const FORBIDDEN_SECRET_DERIVES: &[&str] = &[
    "Clone", "Copy", "Debug", "Eq", "Hash", "PartialEq", "Serialize",
];

/// السمات المحظور اشتقاقها تلقائيًا على البنى الحاملة لمراجع أسرار مستعارة (`&str` أو `&[u8]`).
#[rustfmt::skip]
const BORROWED_SECRET_FORBIDDEN_DERIVES: &[&str] = &[
    "Debug", "Eq", "Hash", "PartialEq", "Serialize",
];

/// أسماء أنواع التغليف المحجوبة (من `secret-primitives` ومغلّفات التصفير القياسية)
/// التي تُعفي الحقل من الإنذار لأنها تطبّق الحجب والتصفير بأمان.
const REDACTED_SECRET_WRAPPERS: &[&str] = &[
    "Secret",
    "SecretKeyBytes",
    "DomainSecretKey",
    "SecretBuffer",
    "MinLenSecret",
    "SecretString",
    "CtDigest32",
    "Zeroizing",
    "SecretBox",
    "SecretSlice",
    "BlindedKey",
    "KeyBlinder",
    "BlindedSessionRegistry",
    "KeyedTtlStore",
];

/// لواحق أسماء بنى الصفوف غير الحاملة لأسرار (مثل `PublicKey` و`TokenError`).
#[rustfmt::skip]
const NON_SECRET_STRUCT_SUFFIXES: &[&str] = &[
    "PublicKey", "Error", "Scope", "Policy", "ParamSizes",
    "AuditFinding", "Verified", "ReplayGuard", "KeyId", "LevelToken", "GqlToken",
];

/// مؤشرات أسماء البنى الحاملة للأسرار (تُستخدم خاصةً لبنى الصفوف بلا أسماء حقول).
#[rustfmt::skip]
const SECRET_STRUCT_KEYWORDS: &[&str] = &[
    "verifier", "secret", "key", "token", "credential", "signer", "hmac",
];

/// نوع المخالفة التي يرصدها مدقّق سمات التحقق واشتقاقات الأسرار.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierAuditKind {
    /// سمة عامة `pub trait *Verifier` تفتقد سمة أب مختومة (`Sealed`).
    UnsealedVerifierTrait,
    /// اشتقاق محظور (`Debug`/`Clone`/`Copy`/`PartialEq`/`Eq`) على بنية أو تعداد يحمل حقول أسرار خام.
    ForbiddenSecretDerive,
    /// تنفيذ يدوي محظور أو غير آمن لسمة (`Copy`/`Clone`/`Debug`/`PartialEq`/`Eq`) على بنية أو تعداد يحمل حقول أسرار خام أو بنية تحقق.
    ForbiddenSecretTraitImpl,
    /// بنية أو تعداد يحمل حقل سرّ مملوكًا غير مغلَّف دون تنفيذ `Drop` أو `ZeroizeOnDrop` لتصفير الذاكرة عند الإسقاط.
    MissingSecretDropScrubbing,
}

/// نتيجة تدقيق واحدة على عنصر في شجرة الـ AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierAuditFinding {
    /// تصنيف المخالفة.
    pub kind: VerifierAuditKind,
    /// رقم السطر (1-based).
    pub line: usize,
    /// اسم السمة أو البنية المخالفة.
    pub item_name: String,
    /// قائمة السمات المحظورة المشتقة (تُملأ عند `ForbiddenSecretDerive`).
    pub forbidden_derives: Vec<String>,
    /// وصف تفصيلي للمخالفة.
    pub detail: String,
}

/// يفحص شجرة [`ParsedSource`] ويعيد جميع مخالفات ختم `*Verifier` واشتقاقات الأسرار المحظورة (مخبّأة عبر `OnceLock`).
#[must_use]
pub fn audit_parsed_verifiers(parsed: &ParsedSource) -> Vec<VerifierAuditFinding> {
    parsed
        .cached_verifier_findings(|| {
            audit_filtered_verifiers(&FilteredAstView::from_normalized(parsed))
        })
        .to_vec()
}

/// يفحص عرضًا قرائيًا صفري النسخ ([`FilteredAstView`]) ويعيد جميع مخالفات ختم `*Verifier`
/// واشتقاقات الأسرار المحظورة مع تخطي عناصر `#[cfg(test)]` دون استنساخ `syn::File`.
#[must_use]
pub fn audit_filtered_verifiers(view: &FilteredAstView<'_>) -> Vec<VerifierAuditFinding> {
    let verifier_impl_structs = collect_verifier_impl_structs(view.file());
    let guarded_structs = collect_guarded_structs_with_resolver(
        view.file(),
        &verifier_impl_structs,
        view.local_type_resolver(),
    );
    let drop_audit = audit_drop_scrubbing(view.file(), &guarded_structs, view.use_aliases());
    let safe_partial_eq_structs =
        collect_safe_partial_eq_structs(view.file(), &guarded_structs, view.use_aliases());
    let mut findings = Vec::new();
    let _ = walk_file_prunable(view.file(), false, |ev, _| match ev {
        AstEvent::ItemMod(node) => {
            if view.is_prod_item(&node.attrs) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        AstEvent::ItemFn(node) => {
            if view.is_prod_item(&node.attrs) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        AstEvent::ItemTrait(node) => {
            if !view.is_prod_item(&node.attrs) {
                return WalkAction::SkipChildren;
            }
            let name = node.ident.to_string();
            if matches!(node.vis, Visibility::Public(_))
                && name.ends_with("Verifier")
                && !trait_has_private_sealed_supertrait(view, node)
            {
                let detail = format!(
                    "السمة العامة `pub trait {name}` غير مختومة بوحدة خاصة؛ أضف قيد سمة أب مختومة مثل `sealed::Sealed` داخل وحدة `mod sealed` خاصة تمامًا (دون `pub` أو `pub(crate)`) لمنع التزوير الخارجي."
                );
                findings.push(VerifierAuditFinding {
                    kind: VerifierAuditKind::UnsealedVerifierTrait,
                    line: node.ident.span().start().line,
                    item_name: name,
                    forbidden_derives: Vec::new(),
                    detail,
                });
            }
            WalkAction::Continue
        }
        AstEvent::ItemStruct(node) => {
            if !view.is_prod_item(&node.attrs) {
                return WalkAction::SkipChildren;
            }
            audit_guarded_item(
                view,
                &node.ident.to_string(),
                node.ident.span().start().line,
                &node.attrs,
                &guarded_structs,
                &drop_audit,
                &mut findings,
            );
            WalkAction::Continue
        }
        AstEvent::ItemEnum(node) => {
            if !view.is_prod_item(&node.attrs) {
                return WalkAction::SkipChildren;
            }
            audit_guarded_item(
                view,
                &node.ident.to_string(),
                node.ident.span().start().line,
                &node.attrs,
                &guarded_structs,
                &drop_audit,
                &mut findings,
            );
            WalkAction::Continue
        }
        AstEvent::ItemImpl(node) => {
            if !view.is_prod_item(&node.attrs) {
                return WalkAction::SkipChildren;
            }
            if let Some((None, trait_path, _)) = &node.trait_
                && let Some(struct_name) =
                    crate::shared::last_type_ident(&node.self_ty).map(ToString::to_string)
                && let Some(info) = guarded_structs.get(&struct_name)
                && let Some(tr) = resolve_audited_secret_trait(trait_path, view.use_aliases())
            {
                let detail = manual_secret_trait_detail(
                    tr,
                    &struct_name,
                    node,
                    info,
                    &safe_partial_eq_structs,
                );
                if let Some(detail) = detail {
                    findings.push(VerifierAuditFinding {
                        kind: VerifierAuditKind::ForbiddenSecretTraitImpl,
                        line: node.impl_token.span.start().line,
                        item_name: struct_name,
                        forbidden_derives: vec![tr.to_owned()],
                        detail,
                    });
                }
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
    findings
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

fn collect_verifier_impl_structs(file: &syn::File) -> HashSet<String> {
    let mut structs = HashSet::new();
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((_, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && last.ident.to_string().ends_with("Verifier")
            && let Some(self_name) =
                crate::shared::last_type_ident(&node.self_ty).map(ToString::to_string)
        {
            structs.insert(self_name);
        }
    });
    structs
}

fn type_is_self(ty: &Type) -> bool {
    matches!(
        crate::shared::unwrap_type_parens_groups(ty),
        Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident("Self")
    )
}

fn bare_sealed_is_valid(file: &syn::File) -> bool {
    let has_outer = file.items.iter().any(|i| {
        matches!(i, Item::Trait(tr) if !attrs_is_false_in_prod(&tr.attrs) && tr.ident == "Sealed" && !matches!(tr.vis, Visibility::Inherited))
    });
    if has_outer {
        return false;
    }
    let (mut private_mods, mut found_non_private) = (Vec::new(), false);
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Mod(node) = item
            && let Some((_, items)) = &node.content
            && items.iter().any(|i| {
                matches!(i, Item::Trait(tr) if !attrs_is_false_in_prod(&tr.attrs) && tr.ident == "Sealed" && matches!(tr.vis, Visibility::Public(_)))
            })
        {
            if matches!(node.vis, Visibility::Inherited) {
                private_mods.push(node.ident.to_string());
            } else {
                found_non_private = true;
            }
        }
    });
    !private_mods.is_empty()
        && !found_non_private
        && !file_publicly_reexports_sealed(&file.items, &private_mods, "Sealed")
}

fn bound_is_private_sealed(view: &FilteredAstView<'_>, bound: &syn::TypeParamBound) -> bool {
    let mod_opt: Option<Option<String>> = if let syn::TypeParamBound::Trait(tb) = bound {
        if tb.path.segments.last().is_none_or(|s| s.ident != "Sealed") {
            None
        } else {
            let n = tb.path.segments.len();
            Some((n >= 2).then(|| tb.path.segments[n - 2].ident.to_string()))
        }
    } else {
        let compact: String = bound
            .to_token_stream()
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if compact == "Sealed" {
            Some(None)
        } else {
            compact
                .strip_suffix("::Sealed")
                .and_then(|p| p.rsplit("::").next())
                .filter(|m| !m.is_empty())
                .map(|m| Some(m.to_owned()))
        }
    };
    match mod_opt {
        None => false,
        Some(None) => bare_sealed_is_valid(view.file()),
        Some(Some(m)) => {
            view.has_private_mod_with_pub_trait(&m, "Sealed")
                && !file_publicly_reexports_sealed(&view.file().items, &[m], "Sealed")
        }
    }
}

fn trait_has_private_sealed_supertrait(view: &FilteredAstView<'_>, node: &ItemTrait) -> bool {
    node.supertraits
        .iter()
        .any(|b| bound_is_private_sealed(view, b))
        || node.generics.where_clause.as_ref().is_some_and(|wc| {
            wc.predicates.iter().any(|p| {
                matches!(p, syn::WherePredicate::Type(pt) if type_is_self(&pt.bounded_ty)
                    && pt.bounds.iter().any(|b| bound_is_private_sealed(view, b)))
            })
        })
}
