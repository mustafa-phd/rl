//! مدقّق ختم سمات التحقق (`*Verifier`) واشتقاقات البنى الحاملة للأسرار عبر `syn` 2 AST.
//!
//! يفحص شيفرة Rust 2024 المحلَّلة لرصد:
//! 1. أي سمة عامة غير مختومة تنتهي بـ `Verifier` (`pub trait *Verifier` بلا سمة أب `Sealed`)
//!    تفتح باب التزوير الخارجي لآلات الحالة المختومة.
//! 2. أي اشتقاق محظور (`Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` — بما في ذلك عبر `cfg_attr`)
//!    على بنية حاملة للأسرار أو بنية تحقق تحتوي حقول أسرار خام غير مغلَّفة بأنواع `secret-primitives`
//!    المحجوبة (`Secret`, `SecretKeyBytes`, `SecretBuffer`, `MinLenSecret`, `SecretString`, `CtDigest32`).

use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Expr, GenericArgument, ImplItem, Item, ItemImpl, ItemStruct, ItemTrait, Local, Member,
    Pat, Path, PathArguments, Token, Type, UnOp, UseName, UseRename, UseTree, Visibility,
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
    "AuditFinding", "Verified", "ReplayGuard", "KeyId", "LevelToken",
];

/// أسماء الحقول الحاملة لمواد سرية خام (مطابقة دقيقة لمنع الإنذارات الكاذبة).
#[rustfmt::skip]
const RAW_SECRET_FIELD_NAMES: &[&str] = &[
    "secret", "secret_key", "private_key", "signing_key", "hmac_key", "mac_key",
    "master_key", "session_secret", "password", "passwd", "passphrase", "pepper",
    "shared_secret", "bearer_token", "raw_secret", "key_bytes", "secret_bytes",
    "expected_password", "expected_otp", "expected_mac", "api_secret", "token_secret",
    "signing_secret", "digest", "hmac", "salt", "seed",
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
    /// اشتقاق محظور (`Debug`/`Clone`/`Copy`/`PartialEq`/`Eq`) على بنية تحمل حقول أسرار خام.
    ForbiddenSecretDerive,
    /// تنفيذ يدوي محظور أو غير آمن لسمة (`Copy`/`Clone`/`Debug`/`PartialEq`/`Eq`) على بنية تحمل حقول أسرار خام أو بنية تحقق.
    ForbiddenSecretTraitImpl,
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
    let safe_partial_eq_structs =
        collect_safe_partial_eq_structs(view.file(), &guarded_structs, view.use_aliases());
    let mut visitor = VerifierAuditVisitor {
        view,
        guarded_structs,
        safe_partial_eq_structs,
        findings: Vec::new(),
    };
    visitor.visit_file(view.file());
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
    match unwrap_type(ty) {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

struct VerifierAuditVisitor<'a> {
    view: &'a FilteredAstView<'a>,
    guarded_structs: HashMap<String, GuardedStructInfo>,
    safe_partial_eq_structs: HashSet<String>,
    findings: Vec<VerifierAuditFinding>,
}

impl<'ast> Visit<'ast> for VerifierAuditVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !self.view.is_prod_item(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !self.view.is_prod_item(&node.attrs) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if !self.view.is_prod_item(&node.attrs) {
            return;
        }
        let name = node.ident.to_string();
        if matches!(node.vis, Visibility::Public(_))
            && name.ends_with("Verifier")
            && !trait_has_private_sealed_supertrait(self.view, node)
        {
            let detail = format!(
                "السمة العامة `pub trait {name}` غير مختومة بوحدة خاصة؛ أضف قيد سمة أب مختومة مثل `sealed::Sealed` داخل وحدة `mod sealed` خاصة تمامًا (دون `pub` أو `pub(crate)`) لمنع التزوير الخارجي."
            );
            self.findings.push(VerifierAuditFinding {
                kind: VerifierAuditKind::UnsealedVerifierTrait,
                line: node.ident.span().start().line,
                item_name: name,
                forbidden_derives: Vec::new(),
                detail,
            });
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if !self.view.is_prod_item(&node.attrs) {
            return;
        }
        let name = node.ident.to_string();
        let line = node.ident.span().start().line;
        let secret_kind = self
            .guarded_structs
            .get(&name)
            .map_or_else(RawSecretKind::default, |info| info.secret_kind);

        let check_derives = if secret_kind.has_owned {
            FORBIDDEN_SECRET_DERIVES
        } else if secret_kind.has_borrowed {
            BORROWED_SECRET_FORBIDDEN_DERIVES
        } else {
            &[]
        };
        let mut forbidden: Vec<String> = check_derives
            .iter()
            .filter(|&&tr| {
                attrs_may_have_derive_with_aliases(&node.attrs, tr, self.view.use_aliases())
            })
            .map(|&tr| tr.to_owned())
            .collect();

        if !forbidden.is_empty() {
            forbidden.sort();
            forbidden.dedup();
            let detail = format!(
                "البنية الحاملة للأسرار `{name}` تشتق سمات محظورة ({}) مع حقل سري خام غير مغلَّف بنوع محجوب من `secret-primitives`.",
                forbidden.join(", ")
            );
            self.findings.push(VerifierAuditFinding {
                kind: VerifierAuditKind::ForbiddenSecretDerive,
                line,
                item_name: name,
                detail,
                forbidden_derives: forbidden,
            });
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if !self.view.is_prod_item(&node.attrs) {
            return;
        }
        if let Some((None, trait_path, _)) = &node.trait_
            && let Some(struct_name) = extract_type_ident(&node.self_ty)
            && let Some(info) = self.guarded_structs.get(&struct_name)
            && let Some(tr) = resolve_audited_secret_trait(trait_path, self.view.use_aliases())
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
                "Eq" if !self.safe_partial_eq_structs.contains(&struct_name) => Some(format!(
                    "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Eq` يدويًا دون تنفيذ `PartialEq` ثابت الزمن وآمن في نفس الملف."
                )),
                _ => None,
            };
            if let Some(detail) = detail {
                self.findings.push(VerifierAuditFinding {
                    kind: VerifierAuditKind::ForbiddenSecretTraitImpl,
                    line: node.impl_token.span.start().line,
                    item_name: struct_name,
                    forbidden_derives: vec![tr.to_owned()],
                    detail,
                });
            }
        }
        visit::visit_item_impl(self, node);
    }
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
    /// أسماء الحقول السرية الخام أو فهارسها النصية لبنى الصفوف (`"0"`, `"1"`).
    secret_fields: HashSet<String>,
}

fn resolve_audited_secret_trait(
    trait_path: &Path,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<&'static str> {
    let ident = &trait_path.segments.last()?.ident;
    ["Copy", "Clone", "Debug", "PartialEq", "Eq"]
        .into_iter()
        .find(|&tr| ident_matches_with_aliases(ident, tr, aliases))
}

fn collect_guarded_structs(
    file: &syn::File,
    verifier_impl_structs: &HashSet<String>,
) -> HashMap<String, GuardedStructInfo> {
    let mut guarded: HashMap<String, GuardedStructInfo> = HashMap::new();
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Struct(node) = item {
            let name = node.ident.to_string();
            let info = struct_raw_secret_info(node, verifier_impl_structs.contains(&name));
            if info.secret_kind.is_guarded() {
                if let Some(e) = guarded.get_mut(&name) {
                    e.secret_kind.has_owned |= info.secret_kind.has_owned;
                    e.secret_kind.has_borrowed |= info.secret_kind.has_borrowed;
                    e.secret_fields.extend(info.secret_fields);
                } else {
                    guarded.insert(name, info);
                }
            }
        }
    });
    guarded
}

fn partial_eq_is_for_self(trait_path: &Path, struct_name: &str) -> bool {
    match trait_path.segments.last().map(|s| &s.arguments) {
        Some(PathArguments::None) => true,
        Some(PathArguments::AngleBracketed(ab)) => {
            let mut tys = ab.args.iter().filter_map(|a| match a {
                GenericArgument::Type(ty) => Some(ty),
                _ => None,
            });
            match (tys.next(), tys.next()) {
                (None, _) => true,
                (Some(ty), None) => {
                    type_is_self(ty) || extract_type_ident(ty).is_some_and(|id| id == struct_name)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn collect_safe_partial_eq_structs(
    file: &syn::File,
    guarded_structs: &HashMap<String, GuardedStructInfo>,
    aliases: &HashMap<String, Vec<String>>,
) -> HashSet<String> {
    let (mut safe, mut unsafe_set) = (HashSet::new(), HashSet::new());
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && resolve_audited_secret_trait(trait_path, aliases) == Some("PartialEq")
            && let Some(name) = extract_type_ident(&node.self_ty)
            && let Some(info) = guarded_structs.get(&name)
            && partial_eq_is_for_self(trait_path, &name)
        {
            if partial_eq_impl_has_short_circuit_secret_cmp(node, info) {
                unsafe_set.insert(name);
            } else {
                safe.insert(name);
            }
        }
    });
    safe.retain(|name| !unsafe_set.contains(name));
    safe
}

fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Group(g) => expr = &g.expr,
            Expr::Paren(p) => expr = &p.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

fn expr_root_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

fn field_access_is_secret(
    ef: &syn::ExprField,
    info: &GuardedStructInfo,
    allowed_bases: Option<&HashSet<String>>,
) -> bool {
    let base_ok = allowed_bases
        .is_none_or(|bases| expr_root_ident(&ef.base).is_some_and(|id| bases.contains(&id)));
    base_ok
        && match &ef.member {
            Member::Named(id) => info.secret_fields.contains(&id.to_string()),
            Member::Unnamed(idx) => info.secret_fields.contains(&idx.index.to_string()),
        }
}

fn extend_pat_idents(pat: &Pat, out: &mut HashSet<String>) {
    let mut bound = Vec::new();
    collect_pat_idents(pat, &mut bound);
    out.extend(bound);
}

enum ScanMode<'a> {
    DebugRead(HashSet<String>),
    SecretRef(&'a HashSet<String>, &'a HashSet<String>),
    ShortCircuitCmp(HashSet<String>, HashSet<String>),
}

struct SecretBodyScan<'a> {
    info: &'a GuardedStructInfo,
    mode: ScanMode<'a>,
    found: bool,
}

impl SecretBodyScan<'_> {
    fn visit_mac(&mut self, mac: &syn::Macro) {
        if !self.found
            && matches!(self.mode, ScanMode::DebugRead(_))
            && let Ok(es) = mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
        {
            es.iter().for_each(|e| self.visit_expr(e));
        }
    }
    fn run_block(info: &GuardedStructInfo, mode: ScanMode<'_>, block: &syn::Block) -> bool {
        let mut s = SecretBodyScan {
            info,
            mode,
            found: false,
        };
        s.visit_block(block);
        s.found
    }
}

impl<'ast> Visit<'ast> for SecretBodyScan<'_> {
    fn visit_local(&mut self, local: &'ast Local) {
        if !self.found {
            match &mut self.mode {
                ScanMode::DebugRead(aliases) => {
                    if local.init.as_ref().is_some_and(|i| {
                        expr_root_ident(&i.expr).is_some_and(|id| aliases.contains(&id))
                    }) {
                        extend_pat_idents(&local.pat, aliases);
                    }
                }
                ScanMode::ShortCircuitCmp(params, tainted) => {
                    collect_destructured_secret_idents(&local.pat, self.info, tainted);
                    if local.init.as_ref().is_some_and(|i| {
                        expr_references_secret(&i.expr, self.info, params, tainted)
                    }) {
                        extend_pat_idents(&local.pat, tainted);
                    }
                }
                ScanMode::SecretRef(_, _) => {}
            }
            visit::visit_local(self, local);
        }
    }
    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if !self.found {
            if let ScanMode::ShortCircuitCmp(_, tainted) = &mut self.mode {
                collect_destructured_secret_idents(&arm.pat, self.info, tainted);
            }
            visit::visit_arm(self, arm);
        }
    }
    fn visit_expr_method_call(&mut self, mc: &'ast syn::ExprMethodCall) {
        if !self.found
            && !(matches!(self.mode, ScanMode::DebugRead(_))
                && matches!(
                    mc.method.to_string().as_str(),
                    "len" | "is_empty" | "capacity"
                )
                && mc.args.is_empty())
        {
            visit::visit_expr_method_call(self, mc);
        }
    }
    fn visit_expr_field(&mut self, ef: &'ast syn::ExprField) {
        if !self.found {
            let hit = match &self.mode {
                ScanMode::DebugRead(a) => field_access_is_secret(ef, self.info, Some(a)),
                ScanMode::SecretRef(p, _) => field_access_is_secret(
                    ef,
                    self.info,
                    matches!(ef.member, Member::Unnamed(_)).then_some(*p),
                ),
                ScanMode::ShortCircuitCmp(_, _) => false,
            };
            if hit {
                self.found = true;
            } else {
                visit::visit_expr_field(self, ef);
            }
        }
    }
    fn visit_expr_path(&mut self, ep: &'ast syn::ExprPath) {
        if !self.found
            && let ScanMode::SecretRef(_, tainted) = &self.mode
            && ep.qself.is_none()
            && ep
                .path
                .get_ident()
                .is_some_and(|id| tainted.contains(&id.to_string()))
        {
            self.found = true;
        }
    }
    fn visit_pat(&mut self, pat: &'ast Pat) {
        if !self.found {
            let hit = matches!(self.mode, ScanMode::DebugRead(_))
                && match pat {
                    Pat::Struct(ps) => ps.fields.iter().any(|fp| {
                        matches!(&fp.member, Member::Named(id) if self.info.secret_fields.contains(&id.to_string()))
                            && !matches!(fp.pat.as_ref(), Pat::Wild(_))
                    }),
                    Pat::TupleStruct(pts) => pts.elems.iter().enumerate().any(|(i, e)| {
                        self.info.secret_fields.contains(&i.to_string())
                            && !matches!(e, Pat::Wild(_) | Pat::Rest(_))
                    }),
                    _ => false,
                };
            if hit {
                self.found = true;
            } else {
                visit::visit_pat(self, pat);
            }
        }
    }
    fn visit_expr_macro(&mut self, em: &'ast syn::ExprMacro) {
        self.visit_mac(&em.mac);
    }
    fn visit_stmt_macro(&mut self, sm: &'ast syn::StmtMacro) {
        self.visit_mac(&sm.mac);
    }
    fn visit_expr(&mut self, expr: &'ast Expr) {
        if !self.found {
            if let ScanMode::ShortCircuitCmp(params, tainted) = &self.mode {
                let has = |e: &Expr| expr_references_secret(e, self.info, params, tainted);
                let is_unsafe = match expr {
                    Expr::Binary(eb) if matches!(eb.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
                        has(&eb.left) || has(&eb.right)
                    }
                    Expr::MethodCall(mc) if mc.method == "eq" || mc.method == "ne" => {
                        has(&mc.receiver) || mc.args.iter().any(has)
                    }
                    Expr::Call(ec) => {
                        matches!(unwrap_expr(&ec.func), Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "eq" || s.ident == "ne"))
                            && ec.args.iter().any(has)
                    }
                    _ => false,
                };
                if is_unsafe {
                    self.found = true;
                    return;
                }
            }
            visit::visit_expr(self, expr);
        }
    }
}

fn debug_impl_reads_secret_field(node: &ItemImpl, info: &GuardedStructInfo) -> bool {
    node.items.iter().any(|item| {
        matches!(item, ImplItem::Fn(m) if SecretBodyScan::run_block(info, ScanMode::DebugRead(HashSet::from(["self".to_owned()])), &m.block))
    })
}

fn expr_references_secret(
    expr: &Expr,
    info: &GuardedStructInfo,
    params: &HashSet<String>,
    tainted: &HashSet<String>,
) -> bool {
    let mut s = SecretBodyScan {
        info,
        mode: ScanMode::SecretRef(params, tainted),
        found: false,
    };
    s.visit_expr(expr);
    s.found
}

fn collect_destructured_secret_idents(
    pat: &Pat,
    info: &GuardedStructInfo,
    out: &mut HashSet<String>,
) {
    match pat {
        Pat::Reference(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Paren(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Type(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Tuple(p) => p
            .elems
            .iter()
            .for_each(|e| collect_destructured_secret_idents(e, info, out)),
        Pat::Struct(ps) => ps.fields.iter().for_each(|fp| {
            if matches!(&fp.member, Member::Named(id) if info.secret_fields.contains(&id.to_string()))
            {
                extend_pat_idents(&fp.pat, out);
            }
        }),
        Pat::TupleStruct(pts) => pts.elems.iter().enumerate().for_each(|(i, e)| {
            if info.secret_fields.contains(&i.to_string()) {
                extend_pat_idents(e, out);
            }
        }),
        _ => {}
    }
}

fn partial_eq_impl_has_short_circuit_secret_cmp(node: &ItemImpl, info: &GuardedStructInfo) -> bool {
    node.items.iter().any(|item| {
        let ImplItem::Fn(m) = item else { return false };
        let mut params = HashSet::from(["self".to_owned()]);
        m.sig.inputs.iter().for_each(|i| {
            if let syn::FnArg::Typed(pt) = i {
                extend_pat_idents(&pt.pat, &mut params);
            }
        });
        SecretBodyScan::run_block(
            info,
            ScanMode::ShortCircuitCmp(params, HashSet::new()),
            &m.block,
        )
    })
}

fn struct_raw_secret_info(node: &ItemStruct, is_verifier_impl: bool) -> GuardedStructInfo {
    let name = node.ident.to_string();
    let looks_secret = SECRET_STRUCT_KEYWORDS
        .iter()
        .any(|kw| crate::security_audit::contains_ascii_case_insensitive(&name, kw))
        && !NON_SECRET_STRUCT_SUFFIXES.iter().any(|s| name.ends_with(s));
    let field_key = |i: usize, f: &syn::Field| {
        f.ident
            .as_ref()
            .map_or_else(|| i.to_string(), ToString::to_string)
    };
    let is_plain =
        |f: &syn::Field| !type_is_phantom_data(&f.ty) && !type_is_redacted_wrapper(&f.ty);
    let mut info = GuardedStructInfo::default();
    for (idx, field) in node.fields.iter().enumerate().filter(|(_, f)| is_plain(f)) {
        let check = field.ident.as_ref().map_or(looks_secret, |id| {
            let id_str = id.to_string();
            RAW_SECRET_FIELD_NAMES
                .iter()
                .any(|kw| id_str.eq_ignore_ascii_case(kw))
        });
        let mut fk = RawSecretKind::default();
        if check {
            classify_raw_secret_type(&field.ty, false, &mut fk);
        }
        if fk.is_guarded() {
            info.secret_kind.has_owned |= fk.has_owned;
            info.secret_kind.has_borrowed |= fk.has_borrowed;
            info.secret_fields.insert(field_key(idx, field));
        }
    }
    if is_verifier_impl {
        info.secret_kind.has_owned = true;
        if info.secret_fields.is_empty() {
            info.secret_fields.extend(
                node.fields
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| is_plain(f))
                    .map(|(i, f)| field_key(i, f)),
            );
        }
    }
    info
}

fn classify_raw_secret_type(ty: &Type, under_ref: bool, out: &mut RawSecretKind) {
    match unwrap_type(ty) {
        Type::Reference(tr) => classify_raw_secret_type(&tr.elem, true, out),
        Type::Slice(ts) if type_is_u8(&ts.elem) => out.record(under_ref),
        Type::Array(ta) if type_is_u8(&ta.elem) => out.record(under_ref),
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            match last.ident.to_string().as_str() {
                "str" | "String" => out.record(under_ref),
                "Vec" => {
                    if let PathArguments::AngleBracketed(ab) = &last.arguments
                        && ab
                            .args
                            .iter()
                            .any(|a| matches!(a, GenericArgument::Type(i) if type_is_u8(i)))
                    {
                        out.record(under_ref);
                    }
                }
                "Option" | "Box" | "Arc" | "Rc" => {
                    if let PathArguments::AngleBracketed(ab) = &last.arguments {
                        for arg in &ab.args {
                            if let GenericArgument::Type(inner) = arg {
                                classify_raw_secret_type(inner, under_ref, out);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn type_is_u8(ty: &Type) -> bool {
    matches!(unwrap_type(ty), Type::Path(tp) if tp.path.is_ident("u8"))
}

fn type_is_phantom_data(ty: &Type) -> bool {
    matches!(unwrap_type(ty), Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "PhantomData"))
}

fn type_is_redacted_wrapper(ty: &Type) -> bool {
    match unwrap_type(ty) {
        Type::Reference(tr) => type_is_redacted_wrapper(&tr.elem),
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            REDACTED_SECRET_WRAPPERS.iter().any(|&w| last.ident == w)
                || (matches!(
                    last.ident.to_string().as_str(),
                    "Option" | "Box" | "Arc" | "Rc"
                ) && matches!(
                    &last.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|a| matches!(a, GenericArgument::Type(i) if type_is_redacted_wrapper(i)))
                ))
        }
        _ => false,
    }
}
