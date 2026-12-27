//! مدقّق ختم سمات التحقق (`*Verifier`) واشتقاقات البنى الحاملة للأسرار عبر `syn` 2 AST.
//!
//! يفحص شيفرة Rust 2024 المحلَّلة لرصد:
//! 1. أي سمة عامة غير مختومة تنتهي بـ `Verifier` (`pub trait *Verifier` بلا سمة أب `Sealed`)
//!    تفتح باب التزوير الخارجي لآلات الحالة المختومة.
//! 2. أي اشتقاق محظور (`Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` — بما في ذلك عبر `cfg_attr`)
//!    على بنية حاملة للأسرار أو بنية تحقق تحتوي حقول أسرار خام غير مغلَّفة بأنواع `secret-primitives`
//!    المحجوبة (`Secret`, `SecretKeyBytes`, `SecretBuffer`, `MinLenSecret`, `SecretString`, `CtDigest32`).

mod helpers;
use helpers::*;

use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::{
    Attribute, BinOp, Expr, Fields, GenericArgument, ImplItem, Item, ItemEnum, ItemImpl,
    ItemStruct, ItemTrait, Member, Pat, Path, PathArguments, Type, UnOp, UseName, UseRename,
    UseTree, Visibility,
};

use crate::ast::walker::{
    AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable, walk_file_prunable,
};
use crate::ast::{
    FilteredAstView, ParsedSource, attrs_is_false_in_prod, attrs_may_have_derive_with_aliases,
    collect_pat_idents, ident_matches_with_aliases, visit_prod_items,
};

/// السمات المحظور اشتقاقها تلقائيًا على البنى الحاملة لمواد سرية خام مملوكة أو بنى التحقق.
const FORBIDDEN_SECRET_DERIVES: &[&str] = &["Clone", "Copy", "Debug", "Eq", "PartialEq"];

/// السمات المحظور اشتقاقها تلقائيًا على البنى الحاملة لمراجع أسرار مستعارة (`&str` أو `&[u8]`).
const BORROWED_SECRET_FORBIDDEN_DERIVES: &[&str] = &["Debug", "Eq", "PartialEq"];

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

/// أسماء الحقول الحاملة لمواد سرية خام (مطابقة دقيقة لمنع الإنذارات الكاذبة).
#[rustfmt::skip]
const RAW_SECRET_FIELD_NAMES: &[&str] = &[
    "secret", "secret_key", "private_key", "signing_key", "hmac_key", "mac_key",
    "master_key", "session_secret", "password", "passwd", "passphrase", "pepper",
    "shared_secret", "bearer_token", "raw_secret", "key_bytes", "secret_bytes",
    "expected_password", "expected_otp", "expected_code", "expected_mac",
    "raw_key", "mac", "api_key", "api_secret", "token_secret", "otp_code",
    "otp_secret", "totp_secret", "raw_token", "auth_token", "access_token",
    "refresh_token", "signing_secret", "digest", "hmac", "salt", "seed",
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

/// يفحص شجرة [`ParsedSource`] ويعيد جميع مخالفات ختم `*Verifier` واشتقاقات الأسرار المحظورة.
#[must_use]
pub fn audit_parsed_verifiers(parsed: &ParsedSource) -> Vec<VerifierAuditFinding> {
    audit_filtered_verifiers(&FilteredAstView::from_normalized(parsed))
}

/// يفحص عرضًا قرائيًا صفري النسخ ([`FilteredAstView`]) ويعيد جميع مخالفات ختم `*Verifier`
/// واشتقاقات الأسرار المحظورة مع تخطي عناصر `#[cfg(test)]` دون استنساخ `syn::File`.
#[must_use]
pub fn audit_filtered_verifiers(view: &FilteredAstView<'_>) -> Vec<VerifierAuditFinding> {
    let verifier_impl_structs = collect_verifier_impl_structs(view.file());
    let guarded_structs = collect_guarded_structs(view.file(), &verifier_impl_structs);
    let drop_scrubbed_types = collect_drop_scrubbed_types(view.file(), view.use_aliases());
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
                &drop_scrubbed_types,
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
                &drop_scrubbed_types,
                &mut findings,
            );
            WalkAction::Continue
        }
        AstEvent::ItemImpl(node) => {
            if !view.is_prod_item(&node.attrs) {
                return WalkAction::SkipChildren;
            }
            if let Some((None, trait_path, _)) = &node.trait_
                && let Some(struct_name) = extract_type_ident(&node.self_ty)
                && let Some(info) = guarded_structs.get(&struct_name)
                && let Some(tr) = resolve_audited_secret_trait(trait_path, view.use_aliases())
            {
                let detail = match tr {
                    "Copy" | "Clone" if info.secret_kind.has_owned => Some(format!(
                        "البنية الحاملة للأسرار `{struct_name}` تنفّذ `{tr}` يدويًا مع حقل سري خام؛ يؤدي النسخ إلى مضاعفة المادة السرية في الذاكرة وإفشال التصفير الحتمي."
                    )),
                    "Debug" if debug_impl_reads_secret_field(node, info) => Some(format!(
                        "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Debug` يدويًا مع قراءة حقل سري خام داخل `fmt`؛ احجب الحقول السرية بـ `\"[REDACTED]\"` دون قراءة قيمتها."
                    )),
                    "PartialEq" if partial_eq_impl_has_short_circuit_secret_cmp(node, info) => {
                        Some(format!(
                            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `PartialEq` يدويًا بمقارنة غير ثابتة الزمن (`==`/`!=`/`.eq`/`.ne`) على حقل سري خام؛ استخدم دالة مقارنة ثابتة الزمن."
                        ))
                    }
                    "Eq" if !safe_partial_eq_structs.contains(&struct_name) => Some(format!(
                        "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Eq` يدويًا دون تنفيذ `PartialEq` ثابت الزمن وآمن في نفس الملف."
                    )),
                    _ => None,
                };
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
            && let Some(self_name) = extract_type_ident(&node.self_ty)
        {
            structs.insert(self_name);
        }
    });
    structs
}

fn unwrap_type(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

fn extract_type_ident(ty: &Type) -> Option<String> {
    crate::shared::last_type_ident(ty).map(ToString::to_string)
}

fn type_is_self(ty: &Type) -> bool {
    matches!(unwrap_type(ty), Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident("Self"))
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

fn use_tree_leaks_sealed(
    tree: &UseTree,
    target_mods: &[String],
    trait_name: &str,
    matched_mod: bool,
) -> bool {
    match tree {
        UseTree::Path(p) => {
            let matched = matched_mod || target_mods.iter().any(|m| p.ident == m.as_str());
            use_tree_leaks_sealed(&p.tree, target_mods, trait_name, matched)
        }
        UseTree::Name(UseName { ident }) | UseTree::Rename(UseRename { ident, .. }) => {
            ident == trait_name
                || target_mods.iter().any(|m| ident == m.as_str())
                || (matched_mod && ident == "self")
        }
        UseTree::Glob(_) => matched_mod,
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|sub| use_tree_leaks_sealed(sub, target_mods, trait_name, matched_mod)),
    }
}

fn file_publicly_reexports_sealed(
    items: &[Item],
    target_mods: &[String],
    trait_name: &str,
) -> bool {
    items.iter().any(|item| match item {
        Item::Use(u)
            if !attrs_is_false_in_prod(&u.attrs) && !matches!(u.vis, Visibility::Inherited) =>
        {
            use_tree_leaks_sealed(&u.tree, target_mods, trait_name, false)
        }
        Item::Mod(m)
            if !attrs_is_false_in_prod(&m.attrs) && !matches!(m.vis, Visibility::Inherited) =>
        {
            m.content.as_ref().is_some_and(|(_, sub)| {
                file_publicly_reexports_sealed(sub, target_mods, trait_name)
            })
        }
        _ => false,
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct RawSecretKind {
    has_owned: bool,
    has_borrowed: bool,
}

impl RawSecretKind {
    const fn is_guarded(self) -> bool {
        self.has_owned || self.has_borrowed
    }
    const fn record(&mut self, under_ref: bool) {
        self.has_borrowed |= under_ref;
        self.has_owned |= !under_ref;
    }
}

#[derive(Clone, Debug, Default)]
struct GuardedStructInfo {
    secret_kind: RawSecretKind,
    /// هل يحتوي النوع مباشرةً على حقل سري خام مملوك غير مغلَّف بنوع محجوب من `secret-primitives`.
    has_unwrapped_owned_secret: bool,
    /// أسماء الحقول السرية الخام أو فهارسها النصية لبنى الصفوف (`"0"`, `"1"`).
    secret_fields: HashSet<String>,
}

fn audit_guarded_item(
    view: &FilteredAstView<'_>,
    name: &str,
    line: usize,
    attrs: &[Attribute],
    guarded_structs: &HashMap<String, GuardedStructInfo>,
    drop_scrubbed_types: &HashSet<String>,
    findings: &mut Vec<VerifierAuditFinding>,
) {
    let Some(info) = guarded_structs.get(name) else {
        return;
    };
    let check_derives = if info.secret_kind.has_owned {
        FORBIDDEN_SECRET_DERIVES
    } else if info.secret_kind.has_borrowed {
        BORROWED_SECRET_FORBIDDEN_DERIVES
    } else {
        &[]
    };
    let mut forbidden: Vec<String> = check_derives
        .iter()
        .filter(|&&tr| attrs_may_have_derive_with_aliases(attrs, tr, view.use_aliases()))
        .map(|&tr| tr.to_owned())
        .collect();

    if !forbidden.is_empty() {
        forbidden.sort();
        forbidden.dedup();
        let detail = format!(
            "النوع الحامل للأسرار `{name}` يشتق سمات محظورة ({}) مع حقل سري خام غير مغلَّف بنوع محجوب من `secret-primitives`.",
            forbidden.join(", ")
        );
        findings.push(VerifierAuditFinding {
            kind: VerifierAuditKind::ForbiddenSecretDerive,
            line,
            item_name: name.to_owned(),
            detail,
            forbidden_derives: forbidden,
        });
    }

    if info.has_unwrapped_owned_secret
        && !drop_scrubbed_types.contains(name)
        && !attrs_have_prod_derive(attrs, "ZeroizeOnDrop", view.use_aliases())
    {
        let detail = format!(
            "النوع الحامل للأسرار `{name}` يخزّن حقل سرّ مملوكًا خامًا دون `Drop` أو `ZeroizeOnDrop`؛ غلّف الحقل بنوع من `secret-primitives` أو نفّذ تصفير الذاكرة عند الإسقاط."
        );
        findings.push(VerifierAuditFinding {
            kind: VerifierAuditKind::MissingSecretDropScrubbing,
            line,
            item_name: name.to_owned(),
            forbidden_derives: Vec::new(),
            detail,
        });
    }
}

fn collect_drop_scrubbed_types(
    file: &syn::File,
    aliases: &HashMap<String, Vec<String>>,
) -> HashSet<String> {
    let mut scrubbed = HashSet::new();
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && let Some(name) = extract_type_ident(&node.self_ty)
        {
            let is_zod = ident_matches_with_aliases(&last.ident, "ZeroizeOnDrop", aliases);
            let is_drop = ident_matches_with_aliases(&last.ident, "Drop", aliases)
                && node.items.iter().any(|ii| {
                    matches!(ii, ImplItem::Fn(m) if m.sig.ident == "drop"
                        && m.block.stmts.iter().any(|s| !matches!(s, syn::Stmt::Expr(Expr::Block(b), _) if b.block.stmts.is_empty())))
                });
            if is_zod || is_drop {
                scrubbed.insert(name);
            }
        }
    });
    scrubbed
}

fn attrs_have_prod_derive(
    attrs: &[Attribute],
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    attrs.iter().any(|attr| {
        let mut hit = false;
        if attr.path().is_ident("derive") {
            let _ = attr.parse_nested_meta(|n| {
                hit |= n
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_matches_with_aliases(&s.ident, target, aliases));
                Ok(())
            });
        }
        hit
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_secret_enum_derives_transitive_struct_and_missing_drop() {
        let src = r#"
            #[derive(Debug, Clone, PartialEq, Eq)]
            pub enum GatewayAuth { ApiKey { raw_key: String, scope: String }, BearerToken { mac: [u8; 32] } }
            #[derive(Clone, PartialEq, Eq)]
            pub struct GatewayRequest { pub auth: GatewayAuth }
            #[derive(Debug, Clone)]
            pub enum SecretPayload { ApiKey(String), None }
            pub struct OtpVerifier { expected_code: String }
        "#;
        let fs = audit_verifier_sealing(src).expect("parse");
        let has =
            |n: &str, k: VerifierAuditKind| fs.iter().any(|f| f.item_name == n && f.kind == k);
        let auth = fs
            .iter()
            .find(|f| {
                f.item_name == "GatewayAuth" && f.kind == VerifierAuditKind::ForbiddenSecretDerive
            })
            .expect("GatewayAuth ForbiddenSecretDerive");
        assert_eq!(
            auth.forbidden_derives,
            vec!["Clone", "Debug", "Eq", "PartialEq"]
        );
        assert!(has(
            "GatewayAuth",
            VerifierAuditKind::MissingSecretDropScrubbing
        ));
        assert!(has(
            "GatewayRequest",
            VerifierAuditKind::ForbiddenSecretDerive
        ));
        assert!(has(
            "SecretPayload",
            VerifierAuditKind::ForbiddenSecretDerive
        ));
        assert!(has(
            "SecretPayload",
            VerifierAuditKind::MissingSecretDropScrubbing
        ));
        assert!(has(
            "OtpVerifier",
            VerifierAuditKind::MissingSecretDropScrubbing
        ));
    }

    #[test]
    fn accepts_wrapped_secrets_and_drop_or_zeroize_on_drop_scrubbing() {
        let src = r#"
            pub enum SafeAuth { ApiKey { raw_key: SecretString }, Bearer { mac: CtDigest32 } }
            #[derive(ZeroizeOnDrop)]
            pub struct ScrubbedKey { raw_key: String }
            pub struct ManualDropOtp { expected_code: String }
            impl Drop for ManualDropOtp { fn drop(&mut self) { self.expected_code.clear(); } }
        "#;
        let findings = audit_verifier_sealing(src).expect("parse");
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }
}
