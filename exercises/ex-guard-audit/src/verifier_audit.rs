//! مدقّق ختم سمات التحقق (`*Verifier`) واشتقاقات البنى الحاملة للأسرار عبر `syn` 2 AST.
//!
//! يفحص شيفرة Rust 2024 المحلَّلة لرصد:
//! 1. أي سمة عامة غير مختومة تنتهي بـ `Verifier` (`pub trait *Verifier` بلا سمة أب `Sealed`)
//!    تفتح باب التزوير الخارجي لآلات الحالة المختومة.
//! 2. أي اشتقاق محظور (`Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` — بما في ذلك عبر `cfg_attr`)
//!    على بنية حاملة للأسرار أو بنية تحقق تحتوي حقول أسرار خام غير مغلَّفة بأنواع `secret-primitives`
//!    المحجوبة (`Secret`, `SecretKeyBytes`, `SecretBuffer`, `MinLenSecret`, `SecretString`, `SecretStr`, `CtDigest32`).

mod drop_audit;
mod guarded;
mod helpers;
use drop_audit::{audit_drop_scrubbing, manual_secret_trait_detail, resolve_audited_secret_trait};
use guarded::{
    FIELD_MOVE_ONLY_HEAP, FIELD_OPTION, FIELD_SECRET, FIELD_UNWRAPPED_OWNED, GuardedStructInfo,
    RawSecretKind, audit_guarded_item,
};
use helpers::*;

use std::collections::{HashMap, HashSet};

use syn::{
    Expr, Fields, GenericArgument, Item, ItemTrait, Member, Pat, Path, PathArguments, Type,
    Visibility,
};

use crate::secret_taxonomy::is_sealed_security_trait_name;
use crate::security::sealed::file_publicly_reexports_sealed;
use ex_ast_core::ast::{
    FilteredAstView, ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, collect_pat_idents,
    visit_prod_items, walk_expanded_items,
};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned, ident_to_owned_stripped, item_attrs, with_raw_ident,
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
        .cached_ext(|| audit_filtered_verifiers(&FilteredAstView::from_normalized(parsed)))
        .cloned()
        .unwrap_or_else(|| audit_filtered_verifiers(&FilteredAstView::from_normalized(parsed)))
}

pub(super) fn visit_view_prod_items<F>(view: &FilteredAstView<'_>, f: &mut F)
where
    F: FnMut(&Item, &HashMap<String, Vec<String>>),
{
    if let Some(parsed) = view.parsed() {
        let opts = ItemWalkOptions::default()
            .with_skip_cfg_test(true)
            .with_fn_blocks(true);
        walk_expanded_items(parsed, opts, &mut |item, ctx| {
            if view.is_prod_item(item_attrs(item)) {
                f(item, ctx.aliases);
            }
        });
    } else {
        let aliases = view.use_aliases();
        visit_prod_items(&view.file().items, &mut |item| {
            if view.is_prod_item(item_attrs(item)) {
                f(item, aliases);
            }
        });
    }
}

/// يفحص عرضًا قرائيًا صفري النسخ ([`FilteredAstView`]) ويعيد جميع مخالفات ختم `*Verifier`
/// واشتقاقات الأسرار المحظورة مع تخطي عناصر `#[cfg(test)]` دون استنساخ `syn::File`.
#[must_use]
pub fn audit_filtered_verifiers(view: &FilteredAstView<'_>) -> Vec<VerifierAuditFinding> {
    let verifier_impl_structs = collect_verifier_impl_structs(view);
    let guarded_structs = collect_guarded_structs_with_resolver(
        view,
        &verifier_impl_structs,
        view.local_type_resolver(),
    );
    let drop_audit = audit_drop_scrubbing(view, &guarded_structs);
    let safe_partial_eq_structs = collect_safe_partial_eq_structs(view, &guarded_structs);
    let mut findings = Vec::new();
    visit_view_prod_items(view, &mut |item, aliases| match item {
        Item::Trait(node) => {
            if matches!(node.vis, Visibility::Public(_))
                && with_raw_ident(&node.ident, is_sealed_security_trait_name)
                && !trait_has_private_sealed_supertrait(view, node)
            {
                let name = ident_to_owned(&node.ident);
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
        }
        Item::Struct(node) => {
            with_raw_ident(&node.ident, |name| {
                audit_guarded_item(
                    view,
                    name,
                    node.ident.span().start().line,
                    &node.attrs,
                    &guarded_structs,
                    &drop_audit,
                    &mut findings,
                );
            });
        }
        Item::Enum(node) => {
            with_raw_ident(&node.ident, |name| {
                audit_guarded_item(
                    view,
                    name,
                    node.ident.span().start().line,
                    &node.attrs,
                    &guarded_structs,
                    &drop_audit,
                    &mut findings,
                );
            });
        }
        Item::Impl(node) => {
            if let Some((None, trait_path, _)) = &node.trait_
                && let Some(struct_name) =
                    ex_ast_core::shared::last_type_ident(&node.self_ty).map(ToString::to_string)
                && let Some(info) = guarded_structs.get(&struct_name)
                && let Some(tr) = resolve_audited_secret_trait(trait_path, aliases)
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
        }
        _ => {}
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

fn collect_verifier_impl_structs(view: &FilteredAstView<'_>) -> HashSet<String> {
    let mut structs = HashSet::new();
    visit_view_prod_items(view, &mut |item, _| {
        if let Item::Impl(node) = item
            && let Some((_, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && with_raw_ident(&last.ident, is_sealed_security_trait_name)
            && let Some(self_name) =
                ex_ast_core::shared::last_type_ident(&node.self_ty).map(ToString::to_string)
        {
            structs.insert(self_name);
        }
    });
    structs
}

fn type_is_self(ty: &Type) -> bool {
    matches!(
        ex_ast_core::shared::unwrap_type_parens_groups(ty),
        Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident("Self")
    )
}

fn is_sealed_supertrait_name(name: &str) -> bool {
    name.contains("Sealed")
}

fn bare_sealed_is_valid(file: &syn::File, trait_name: &str) -> bool {
    let has_outer = file.items.iter().any(|i| {
        matches!(i, Item::Trait(tr) if !attrs_is_false_in_prod(&tr.attrs) && ident_eq_raw(&tr.ident, trait_name) && !matches!(tr.vis, Visibility::Inherited))
    });
    if has_outer {
        return false;
    }
    let (mut private_mods, mut found_non_private) = (Vec::new(), false);
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Mod(node) = item
            && let Some((_, items)) = &node.content
            && items.iter().any(|i| {
                matches!(i, Item::Trait(tr) if !attrs_is_false_in_prod(&tr.attrs) && ident_eq_raw(&tr.ident, trait_name) && matches!(tr.vis, Visibility::Public(_)))
            })
        {
            if matches!(node.vis, Visibility::Inherited) {
                private_mods.push(ident_to_owned(&node.ident));
            } else {
                found_non_private = true;
            }
        }
    });
    !private_mods.is_empty()
        && !found_non_private
        && !file_publicly_reexports_sealed(&file.items, &private_mods, trait_name)
}

fn bound_is_private_sealed(view: &FilteredAstView<'_>, bound: &syn::TypeParamBound) -> bool {
    let parsed_bound: Option<(Option<String>, String)> =
        if let syn::TypeParamBound::Trait(tb) = bound {
            tb.path.segments.last().and_then(|last| {
                let trait_name = ident_to_owned_stripped(&last.ident);
                is_sealed_supertrait_name(&trait_name).then(|| {
                    let mod_name = tb
                        .path
                        .segments
                        .iter()
                        .rev()
                        .nth(1)
                        .map(|s| ident_to_owned_stripped(&s.ident));
                    (mod_name, trait_name)
                })
            })
        } else {
            let compact: String = ex_ast_core::shared::format_tokens_display(bound)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let mut parts = compact.rsplit("::");
            parts.next().and_then(|raw_trait| {
                let trait_name = raw_trait.strip_prefix("r#").unwrap_or(raw_trait);
                is_sealed_supertrait_name(trait_name).then(|| {
                    let mod_name = parts
                        .next()
                        .filter(|m| !m.is_empty())
                        .map(|m| m.strip_prefix("r#").unwrap_or(m).to_owned());
                    (mod_name, trait_name.to_owned())
                })
            })
        };
    match parsed_bound {
        None => false,
        Some((None, trait_name)) => bare_sealed_is_valid(view.file(), &trait_name),
        Some((Some(m), trait_name)) => {
            view.has_private_mod_with_pub_trait(&m, &trait_name)
                && !file_publicly_reexports_sealed(&view.file().items, &[m], &trait_name)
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
