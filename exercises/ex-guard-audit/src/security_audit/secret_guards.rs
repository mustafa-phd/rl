//! مدقّقات أمان الأسرار والرموز عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر إرجاع `String` خام من دوال إصدار الرموز/ملفات الارتباط/CSRF العامة (`SecretString` بدلًا منه).
//! - حظر `impl Zeroize` أو `#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء (`Drop` + `ZeroizeOnDrop` بدلًا منه).

use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::{
    GenericArgument, ImplItem, Item, ItemStruct, PathArguments, ReturnType, TraitItem, Type,
    Visibility,
};

use super::SecurityAuditFinding;
use super::async_blocking::attrs_have_cfg_test;
use ex_guard_kit::ast::{
    ItemWalkOptions, ParsedSource, alias_resolves_to, attrs_may_have_derive_with_aliases,
    collect_alias_candidates, walk_expanded_items,
};
use ex_guard_kit::shared::last_type_ident;

// ---------------------------------------------------------------------------
// 9. Public token/cookie/CSRF issuers returning raw `String` (`token_issuer_secret`)
// ---------------------------------------------------------------------------

const SIGN_ISSUER_TARGETS: &[&str] =
    &["jws", "jwt", "paseto", "token", "cookie", "csrf", "session"];
const SEAL_ISSUER_TARGETS: &[&str] = &["paseto", "token", "cookie", "session"];
const ISSUE_VERB_PREFIXES: &[&str] = &[
    "issue_",
    "mint_",
    "create_",
    "generate_",
    "rotate_",
    "verify_and_rotate_",
];
const ISSUE_OBJECT_SUBSTRINGS: &[&str] = &[
    "token",
    "jwt",
    "jws",
    "paseto",
    "cookie",
    "csrf",
    "api_key",
    "remember_me",
    "session_id",
    "recovery",
    "bearer",
];
const ISSUER_IMPL_TYPE_KEYWORDS: &[&str] = &[
    "token",
    "cookie",
    "csrf",
    "rememberme",
    "apikey",
    "session",
    "recovery",
    "jwt",
    "jws",
    "paseto",
];
const ISSUER_METHOD_EXACT_OR_PREFIX: &[&str] = &[
    "issue",
    "mint",
    "generate",
    "rotate",
    "verify_and_rotate",
    "sign",
    "seal",
];

fn matches_ident_or_prefix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
}

pub(crate) use ex_guard_kit::shared::contains_ascii_case_insensitive;

fn is_token_issuer_fn_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("sign_") {
        return SIGN_ISSUER_TARGETS
            .iter()
            .any(|t| matches_ident_or_prefix(rest, t));
    }
    if let Some(rest) = name.strip_prefix("seal_") {
        return SEAL_ISSUER_TARGETS
            .iter()
            .any(|t| matches_ident_or_prefix(rest, t));
    }
    if let Some(rest) = ISSUE_VERB_PREFIXES
        .iter()
        .find_map(|p| name.strip_prefix(p))
    {
        return ISSUE_OBJECT_SUBSTRINGS.iter().any(|kw| rest.contains(kw));
    }
    false
}

fn is_token_issuer_impl_type(type_name: &str) -> bool {
    ISSUER_IMPL_TYPE_KEYWORDS
        .iter()
        .any(|kw| contains_ascii_case_insensitive(type_name, kw))
}

fn is_token_issuer_method_name(name: &str) -> bool {
    ISSUER_METHOD_EXACT_OR_PREFIX
        .iter()
        .any(|p| matches_ident_or_prefix(name, p))
}

#[derive(Default)]
struct TypeAliasScope {
    scopes: HashMap<usize, (Option<usize>, HashMap<String, Type>)>,
}

/// سياق أسماء الأنواع العامة (`pub type`) عبر وحدات الحزمة الواحدة لكشف إرجاع `String` خام عبر الوحدات.
#[derive(Clone, Debug, Default)]
pub struct CrateStringAliasContext {
    pub_type_aliases: HashMap<String, Type>,
}

impl CrateStringAliasContext {
    /// يجمع جميع تعريفات `pub type` الإنتاجية عبر ملفات الحزمة.
    #[must_use]
    pub fn from_parsed_files<'a>(files: impl IntoIterator<Item = &'a ParsedSource>) -> Self {
        let mut pub_type_aliases = HashMap::new();
        let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
        for parsed in files {
            walk_expanded_items(parsed, opts, &mut |item, _ctx| {
                if let Item::Type(ty_item) = item
                    && !matches!(ty_item.vis, Visibility::Inherited)
                {
                    pub_type_aliases.insert(ty_item.ident.to_string(), (*ty_item.ty).clone());
                }
            });
        }
        Self { pub_type_aliases }
    }

    fn get(&self, name: &str) -> Option<(&str, &Type)> {
        self.pub_type_aliases
            .get_key_value(name)
            .map(|(k, v)| (k.as_str(), v))
    }
}

impl TypeAliasScope {
    fn record_scope(&mut self, scope_id: usize, parent_scope_id: Option<usize>) {
        self.scopes
            .entry(scope_id)
            .or_insert_with(|| (parent_scope_id, HashMap::new()));
    }

    fn insert(&mut self, scope_id: usize, parent_scope_id: Option<usize>, ty_item: &syn::ItemType) {
        let entry = self
            .scopes
            .entry(scope_id)
            .or_insert_with(|| (parent_scope_id, HashMap::new()));
        entry
            .1
            .insert(ty_item.ident.to_string(), (*ty_item.ty).clone());
    }

    fn get(&self, scope_id: usize, name: &str) -> Option<(&str, &Type)> {
        let mut cur = Some(scope_id);
        let mut steps = 0usize;
        while let Some(id) = cur {
            if steps >= 64 {
                break;
            }
            steps += 1;
            if let Some((parent, map)) = self.scopes.get(&id) {
                if let Some((k, v)) = map.get_key_value(name) {
                    return Some((k.as_str(), v));
                }
                cur = *parent;
            } else {
                break;
            }
        }
        None
    }
}

fn lookup_type_alias<'a>(
    name: &str,
    is_single_segment: bool,
    scope_id: usize,
    type_aliases: &'a TypeAliasScope,
    crate_aliases: Option<&'a CrateStringAliasContext>,
) -> Option<(&'a str, &'a Type)> {
    if is_single_segment && let Some(hit) = type_aliases.get(scope_id, name) {
        return Some(hit);
    }
    crate_aliases.and_then(|ctx| ctx.get(name))
}

fn unwrap_result_ok_type<'a>(
    ty: &'a Type,
    scope_id: usize,
    aliases: &HashMap<String, Vec<String>>,
    type_aliases: &'a TypeAliasScope,
    crate_aliases: Option<&'a CrateStringAliasContext>,
    visiting: &mut HashSet<&'a str>,
) -> &'a Type {
    match ty {
        Type::Group(g) => unwrap_result_ok_type(
            &g.elem,
            scope_id,
            aliases,
            type_aliases,
            crate_aliases,
            visiting,
        ),
        Type::Paren(p) => unwrap_result_ok_type(
            &p.elem,
            scope_id,
            aliases,
            type_aliases,
            crate_aliases,
            visiting,
        ),
        Type::Path(tp) => {
            if let Some(last) = tp.path.segments.last() {
                let name = last.ident.to_string();
                let is_single = tp.path.segments.len() == 1;
                let is_result =
                    name == "Result" || (is_single && alias_resolves_to(&name, "Result", aliases));
                if is_result
                    && let PathArguments::AngleBracketed(ab) = &last.arguments
                    && let Some(GenericArgument::Type(ok_ty)) = ab.args.first()
                {
                    return unwrap_result_ok_type(
                        ok_ty,
                        scope_id,
                        aliases,
                        type_aliases,
                        crate_aliases,
                        visiting,
                    );
                }
                if let Some((alias_key, target)) =
                    lookup_type_alias(&name, is_single, scope_id, type_aliases, crate_aliases)
                    && visiting.insert(alias_key)
                {
                    let res = unwrap_result_ok_type(
                        target,
                        scope_id,
                        aliases,
                        type_aliases,
                        crate_aliases,
                        visiting,
                    );
                    visiting.remove(alias_key);
                    return res;
                }
            }
            ty
        }
        _ => ty,
    }
}

fn type_contains_raw_string<'a>(
    ty: &'a Type,
    scope_id: usize,
    aliases: &HashMap<String, Vec<String>>,
    type_aliases: &'a TypeAliasScope,
    crate_aliases: Option<&'a CrateStringAliasContext>,
    visiting: &mut HashSet<&'a str>,
) -> bool {
    match ty {
        Type::Group(g) => type_contains_raw_string(
            &g.elem,
            scope_id,
            aliases,
            type_aliases,
            crate_aliases,
            visiting,
        ),
        Type::Paren(p) => type_contains_raw_string(
            &p.elem,
            scope_id,
            aliases,
            type_aliases,
            crate_aliases,
            visiting,
        ),
        Type::Reference(r) => type_contains_raw_string(
            &r.elem,
            scope_id,
            aliases,
            type_aliases,
            crate_aliases,
            visiting,
        ),
        Type::Slice(s) => type_contains_raw_string(
            &s.elem,
            scope_id,
            aliases,
            type_aliases,
            crate_aliases,
            visiting,
        ),
        Type::Array(a) => type_contains_raw_string(
            &a.elem,
            scope_id,
            aliases,
            type_aliases,
            crate_aliases,
            visiting,
        ),
        Type::Tuple(t) => t.elems.iter().any(|e| {
            type_contains_raw_string(e, scope_id, aliases, type_aliases, crate_aliases, visiting)
        }),
        Type::Path(tp) => {
            if let Some(last) = tp.path.segments.last() {
                let name = last.ident.to_string();
                let is_single = tp.path.segments.len() == 1;
                if name == "String" || (is_single && alias_resolves_to(&name, "String", aliases)) {
                    return true;
                }
                if let Some((alias_key, target)) =
                    lookup_type_alias(&name, is_single, scope_id, type_aliases, crate_aliases)
                    && visiting.insert(alias_key)
                {
                    let hit = type_contains_raw_string(
                        target,
                        scope_id,
                        aliases,
                        type_aliases,
                        crate_aliases,
                        visiting,
                    );
                    visiting.remove(alias_key);
                    if hit {
                        return true;
                    }
                }
                if let PathArguments::AngleBracketed(ab) = &last.arguments {
                    return ab.args.iter().any(|arg| {
                        matches!(arg, GenericArgument::Type(inner) if type_contains_raw_string(inner, scope_id, aliases, type_aliases, crate_aliases, visiting))
                    });
                }
            }
            false
        }
        _ => false,
    }
}

fn compact_type_display(ty: &Type) -> String {
    let raw = ty.to_token_stream().to_string();
    raw.replace(" < ", "<")
        .replace(" >", ">")
        .replace(" , ", ", ")
        .replace(" :: ", "::")
        .replace("( ", "(")
        .replace(" )", ")")
}

struct IssuerAliasCtx<'a> {
    scope_id: usize,
    use_aliases: &'a HashMap<String, Vec<String>>,
    type_aliases: &'a TypeAliasScope,
    crate_aliases: Option<&'a CrateStringAliasContext>,
}

fn name_matches_issuer_impl_type(name: &str, aliases: &HashMap<String, Vec<String>>) -> bool {
    collect_alias_candidates(name, aliases)
        .into_iter()
        .any(is_token_issuer_impl_type)
}

fn check_issuer_fn(
    vis: &Visibility,
    allow_inherited_vis: bool,
    sig: &syn::Signature,
    enclosing_impl: Option<&str>,
    enclosing_trait: Option<&str>,
    ctx: &IssuerAliasCtx<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if !allow_inherited_vis && matches!(vis, Visibility::Inherited) {
        return;
    }
    let fn_name = sig.ident.to_string();
    let is_issuer = is_token_issuer_fn_name(&fn_name)
        || (is_token_issuer_method_name(&fn_name)
            && (enclosing_impl.is_some_and(|n| name_matches_issuer_impl_type(n, ctx.use_aliases))
                || enclosing_trait
                    .is_some_and(|n| name_matches_issuer_impl_type(n, ctx.use_aliases))));
    if !is_issuer {
        return;
    }
    let ReturnType::Type(_, ret_ty) = &sig.output else {
        return;
    };
    let mut unwrap_visiting = HashSet::new();
    let ok_ty = unwrap_result_ok_type(
        ret_ty,
        ctx.scope_id,
        ctx.use_aliases,
        ctx.type_aliases,
        ctx.crate_aliases,
        &mut unwrap_visiting,
    );
    let mut check_visiting = HashSet::new();
    if type_contains_raw_string(
        ok_ty,
        ctx.scope_id,
        ctx.use_aliases,
        ctx.type_aliases,
        ctx.crate_aliases,
        &mut check_visiting,
    ) {
        let qual_name = match enclosing_impl.or(enclosing_trait) {
            Some(ty) => format!("{ty}::{fn_name}"),
            None => fn_name,
        };
        let ret_compact = compact_type_display(ret_ty);
        let detail = format!(
            "token-issuer-secret-string lint: public issuer `{qual_name}` returns raw `String` (`{ret_compact}`); wrap issued credentials in `SecretString` (or an explicit `SecretString` newtype such as `IssuedApiKey`)"
        );
        findings.push(SecurityAuditFinding {
            audit: "security",
            kind: "token_issuer_secret",
            line: sig.ident.span().start().line,
            item_name: qual_name,
            detail,
        });
    }
}

/// يرصد دوال إصدار الرموز وملفات الارتباط وCSRF العامة التي تُرجع `String` خامًا بدل `SecretString`.
#[must_use]
pub fn audit_token_issuer_secret(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_token_issuer_secret_with_context(parsed, None)
}

/// نسخة واعية بسياق `pub type` عبر وحدات الحزمة من [`audit_token_issuer_secret`].
#[must_use]
pub fn audit_token_issuer_secret_with_context(
    parsed: &ParsedSource,
    crate_aliases: Option<&CrateStringAliasContext>,
) -> Vec<SecurityAuditFinding> {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    let mut type_aliases = TypeAliasScope::default();
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        type_aliases.record_scope(ctx.scope_id, ctx.parent_scope_id);
        if let Item::Type(ty_item) = item {
            type_aliases.insert(ctx.scope_id, ctx.parent_scope_id, ty_item);
        }
    });

    let mut findings = Vec::new();
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        let ctx = IssuerAliasCtx {
            scope_id: walk_ctx.scope_id,
            use_aliases: walk_ctx.aliases,
            type_aliases: &type_aliases,
            crate_aliases,
        };
        match item {
            Item::Fn(f) => {
                check_issuer_fn(&f.vis, false, &f.sig, None, None, &ctx, &mut findings);
            }
            Item::Impl(imp) => {
                let impl_ty = last_type_ident(&imp.self_ty).map(ToString::to_string);
                let trait_name = imp
                    .trait_
                    .as_ref()
                    .and_then(|(_, path, _)| path.segments.last().map(|s| s.ident.to_string()));
                let is_trait_impl = imp.trait_.is_some();
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        if attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        check_issuer_fn(
                            &m.vis,
                            is_trait_impl,
                            &m.sig,
                            impl_ty.as_deref(),
                            trait_name.as_deref(),
                            &ctx,
                            &mut findings,
                        );
                    }
                }
            }
            Item::Trait(tr) if !matches!(tr.vis, Visibility::Inherited) => {
                let trait_name = tr.ident.to_string();
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti {
                        if attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        check_issuer_fn(
                            &tr.vis,
                            true,
                            &m.sig,
                            None,
                            Some(&trait_name),
                            &ctx,
                            &mut findings,
                        );
                    }
                }
            }
            _ => {}
        }
    });
    findings
}

// ---------------------------------------------------------------------------
// 10. Invariant-bearing secret types must not implement or derive `Zeroize`
// ---------------------------------------------------------------------------

const PROTECTED_INVARIANT_SECRET_TYPES: &[&str] = &[
    "OutboundNonce",
    "MinLenSecret",
    "AesGcmNonceCounter",
    "KeyBlinder",
    "ScopedToken",
    "ConstantTimePasswordVerifier",
    "ConstantTimeOtpVerifier",
];

/// يرفض `impl Zeroize` و`#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء الحرجة.
#[must_use]
pub fn audit_invariant_zeroize_guard(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        let aliases = ctx.aliases;
        match item {
            Item::Impl(imp) => {
                if let Some((None, trait_path, _)) = &imp.trait_
                    && let Some(last) = trait_path.segments.last()
                {
                    let tr_name = last.ident.to_string();
                    let is_zeroize = tr_name == "Zeroize"
                        || (trait_path.segments.len() == 1
                            && alias_resolves_to(&tr_name, "Zeroize", aliases));
                    if is_zeroize
                        && let Some(raw_type_ident) = last_type_ident(&imp.self_ty)
                        && let Some(protected_name) =
                            collect_alias_candidates(&raw_type_ident.to_string(), aliases)
                                .into_iter()
                                .find(|cand| PROTECTED_INVARIANT_SECRET_TYPES.contains(cand))
                    {
                        let type_name = protected_name.to_owned();
                        let detail = format!(
                            "invariant-zeroize-guard lint: protected invariant-bearing type `{type_name}` must not implement `Zeroize` (live-mutation zeroing breaks construction invariants); use `Drop` and `ZeroizeOnDrop` instead"
                        );
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "invariant_zeroize_impl",
                            line: imp.impl_token.span.start().line,
                            item_name: type_name,
                            detail,
                        });
                    }
                }
            }
            Item::Struct(ItemStruct { attrs, ident, .. })
            | Item::Enum(syn::ItemEnum { attrs, ident, .. }) => {
                let type_name = ident.to_string();
                if PROTECTED_INVARIANT_SECRET_TYPES.contains(&type_name.as_str())
                    && attrs_may_have_derive_with_aliases(attrs, "Zeroize", aliases)
                {
                    let detail = format!(
                        "invariant-zeroize-guard lint: protected invariant-bearing type `{type_name}` must not derive `Zeroize` (live-mutation zeroing breaks construction invariants); use `Drop` and `ZeroizeOnDrop` instead"
                    );
                    findings.push(SecurityAuditFinding {
                        audit: "security",
                        kind: "invariant_zeroize_derive",
                        line: ident.span().start().line,
                        item_name: type_name,
                        detail,
                    });
                }
            }
            _ => {}
        }
    });
    findings
}
