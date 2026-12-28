//! مدقّقات أمان الأسرار والرموز عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر إرجاع `String` خام من دوال إصدار الرموز/ملفات الارتباط/CSRF العامة (`SecretString` بدلًا منه).
//! - حظر `impl Zeroize` أو `#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء (`Drop` + `ZeroizeOnDrop` بدلًا منه).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::{
    GenericArgument, ImplItem, Item, ItemStruct, PathArguments, ReturnType, TraitItem, Type,
    TypeParamBound, Visibility,
};

use super::SecurityAuditFinding;
use super::async_blocking::attrs_have_cfg_test;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, alias_resolves_to, attrs_may_have_derive_with_aliases,
    collect_alias_candidates, walk_expanded_items,
};
use ex_ast_core::shared::{
    LocalTypeResolver, compact_type_display, last_type_ident, strip_raw_ident,
    unwrap_type_parens_groups,
};

// ---------------------------------------------------------------------------
// 9. Public token/cookie/CSRF issuers returning raw `String` (`token_issuer_secret`)
// ---------------------------------------------------------------------------

use ex_ast_core::secret_taxonomy::{
    is_token_issuer_fn_name, is_token_issuer_impl_type, is_token_issuer_method_name,
};
pub(crate) use ex_ast_core::shared::contains_ascii_case_insensitive;

/// سياق أسماء الأنواع العامة (`pub type`) عبر وحدات الحزمة الواحدة لكشف إرجاع `String` خام عبر الوحدات.
#[derive(Clone, Debug, Default)]
pub struct CrateStringAliasContext<'a> {
    resolver: LocalTypeResolver<'a>,
}

impl<'a> CrateStringAliasContext<'a> {
    /// يجمع جميع تعريفات `pub type` الإنتاجية عبر ملفات الحزمة.
    #[must_use]
    pub fn from_parsed_files(files: impl IntoIterator<Item = &'a ParsedSource>) -> Self {
        Self {
            resolver: LocalTypeResolver::from_pub_files(files.into_iter().map(ParsedSource::file)),
        }
    }
}

#[derive(Clone, Copy)]
struct IssuerAliasCtx<'a> {
    use_aliases: &'a HashMap<String, Vec<String>>,
    local_resolver: &'a LocalTypeResolver<'static>,
    mod_path: &'a [String],
    crate_aliases: Option<&'a CrateStringAliasContext<'a>>,
}

impl<'a> IssuerAliasCtx<'a> {
    const fn with_mod_path(self, mod_path: &'a [String]) -> Self {
        Self { mod_path, ..self }
    }
}

fn resolve_alias_in_ctx<'a>(
    ty: &Type,
    ctx: &'a IssuerAliasCtx<'a>,
    visiting: &mut HashSet<usize>,
) -> Option<(usize, &'a [String], Cow<'a, Type>)> {
    if let Some(hit) =
        ctx.local_resolver
            .resolve_alias_type_in_scope_with_mod(ty, ctx.mod_path, visiting)
    {
        return Some(hit);
    }
    ctx.crate_aliases.and_then(|c| {
        c.resolver
            .resolve_alias_last_segment(ty, visiting)
            .map(|(k, t)| (k, &[][..], t))
    })
}

fn unwrap_result_ok_type<'a>(
    ty: &'a Type,
    ctx: &'a IssuerAliasCtx<'a>,
    visiting: &mut HashSet<usize>,
) -> Cow<'a, Type> {
    let inner = unwrap_type_parens_groups(ty);
    if let Type::Path(tp) = inner
        && let Some(last) = tp.path.segments.last()
    {
        let name = strip_raw_ident(&last.ident);
        let is_single = tp.path.segments.len() == 1;
        let is_result =
            name == "Result" || (is_single && alias_resolves_to(&name, "Result", ctx.use_aliases));
        if is_result
            && let PathArguments::AngleBracketed(ab) = &last.arguments
            && let Some(GenericArgument::Type(ok_ty)) = ab.args.first()
        {
            return unwrap_result_ok_type(ok_ty, ctx, visiting);
        }
        if let Some((alias_key, def_mod, target)) = resolve_alias_in_ctx(inner, ctx, visiting) {
            let next_ctx = ctx.with_mod_path(def_mod);
            let res = unwrap_result_ok_type(target.as_ref(), &next_ctx, visiting).into_owned();
            visiting.remove(&alias_key);
            return Cow::Owned(res);
        }
    }
    Cow::Borrowed(inner)
}

fn bound_contains_raw_string(
    bound: &TypeParamBound,
    ctx: &IssuerAliasCtx<'_>,
    visiting: &mut HashSet<usize>,
) -> bool {
    let TypeParamBound::Trait(tb) = bound else {
        return false;
    };
    tb.path.segments.iter().any(|seg| {
        let PathArguments::AngleBracketed(ab) = &seg.arguments else {
            return false;
        };
        ab.args.iter().any(|arg| match arg {
            GenericArgument::Type(inner) => {
                type_contains_raw_string_inner(inner, ctx, visiting, true)
            }
            GenericArgument::AssocType(at) => {
                type_contains_raw_string_inner(&at.ty, ctx, visiting, true)
            }
            _ => false,
        })
    })
}

fn type_contains_raw_string(
    ty: &Type,
    ctx: &IssuerAliasCtx<'_>,
    visiting: &mut HashSet<usize>,
) -> bool {
    type_contains_raw_string_inner(ty, ctx, visiting, false)
}

fn type_contains_raw_string_inner(
    ty: &Type,
    ctx: &IssuerAliasCtx<'_>,
    visiting: &mut HashSet<usize>,
    include_str_slice: bool,
) -> bool {
    match unwrap_type_parens_groups(ty) {
        Type::Reference(r) => {
            type_contains_raw_string_inner(&r.elem, ctx, visiting, include_str_slice)
        }
        Type::Slice(s) => type_contains_raw_string_inner(&s.elem, ctx, visiting, include_str_slice),
        Type::Array(a) => type_contains_raw_string_inner(&a.elem, ctx, visiting, include_str_slice),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_raw_string_inner(e, ctx, visiting, include_str_slice)),
        Type::ImplTrait(it) => it
            .bounds
            .iter()
            .any(|b| bound_contains_raw_string(b, ctx, visiting)),
        Type::TraitObject(to) => to
            .bounds
            .iter()
            .any(|b| bound_contains_raw_string(b, ctx, visiting)),
        ty @ Type::Path(tp) => {
            if let Some(qself) = &tp.qself
                && type_contains_raw_string_inner(&qself.ty, ctx, visiting, include_str_slice)
            {
                return true;
            }
            if let Some(last) = tp.path.segments.last() {
                let name = strip_raw_ident(&last.ident);
                let is_single = tp.path.segments.len() == 1;
                if name == "String"
                    || (is_single && alias_resolves_to(&name, "String", ctx.use_aliases))
                    || (include_str_slice
                        && (name == "str"
                            || (is_single && alias_resolves_to(&name, "str", ctx.use_aliases))))
                {
                    return true;
                }
                if let Some((alias_key, def_mod, target)) = resolve_alias_in_ctx(ty, ctx, visiting)
                {
                    let next_ctx = ctx.with_mod_path(def_mod);
                    let hit = type_contains_raw_string_inner(
                        target.as_ref(),
                        &next_ctx,
                        visiting,
                        include_str_slice,
                    );
                    visiting.remove(&alias_key);
                    if hit {
                        return true;
                    }
                }
                if let PathArguments::AngleBracketed(ab) = &last.arguments {
                    return ab.args.iter().any(|arg| match arg {
                        GenericArgument::Type(inner) => {
                            type_contains_raw_string_inner(inner, ctx, visiting, include_str_slice)
                        }
                        GenericArgument::AssocType(at) => {
                            type_contains_raw_string_inner(&at.ty, ctx, visiting, include_str_slice)
                        }
                        _ => false,
                    });
                }
            }
            false
        }
        _ => false,
    }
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
    let fn_name = strip_raw_ident(&sig.ident);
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
    let ok_ty = unwrap_result_ok_type(ret_ty, ctx, &mut unwrap_visiting);
    let mut check_visiting = HashSet::new();
    if type_contains_raw_string(ok_ty.as_ref(), ctx, &mut check_visiting) {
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
    crate_aliases: Option<&CrateStringAliasContext<'_>>,
) -> Vec<SecurityAuditFinding> {
    audit_token_issuer_secret_with_context_and_cfg(parsed, crate_aliases, true)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_token_issuer_secret_with_context`].
#[must_use]
pub fn audit_token_issuer_secret_with_context_and_cfg(
    parsed: &ParsedSource,
    crate_aliases: Option<&CrateStringAliasContext<'_>>,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let local_resolver = parsed.local_type_resolver();

    let mut findings = Vec::new();
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        let ctx = IssuerAliasCtx {
            use_aliases: walk_ctx.aliases,
            local_resolver,
            mod_path: walk_ctx.mod_path,
            crate_aliases,
        };
        match item {
            Item::Fn(f) => {
                check_issuer_fn(&f.vis, false, &f.sig, None, None, &ctx, &mut findings);
            }
            Item::Impl(imp) => {
                let impl_ty = last_type_ident(&imp.self_ty).map(strip_raw_ident);
                let trait_name = imp
                    .trait_
                    .as_ref()
                    .and_then(|(_, p, _)| p.segments.last().map(|s| strip_raw_ident(&s.ident)));
                let is_trait_impl = imp.trait_.is_some();
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                    {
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
                let trait_name = strip_raw_ident(&tr.ident);
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                    {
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

fn resolve_protected_secret_type(
    ty: &Type,
    ctx: &IssuerAliasCtx<'_>,
    visiting: &mut HashSet<usize>,
) -> Option<&'static str> {
    let inner = unwrap_type_parens_groups(ty);
    let Type::Path(tp) = inner else {
        return None;
    };
    let last = tp.path.segments.last()?;
    let name = strip_raw_ident(&last.ident);
    for cand in collect_alias_candidates(&name, ctx.use_aliases) {
        if let Some(&protected) = PROTECTED_INVARIANT_SECRET_TYPES
            .iter()
            .find(|&&p| p == cand)
        {
            return Some(protected);
        }
    }
    if let Some((alias_key, def_mod, target)) = resolve_alias_in_ctx(inner, ctx, visiting) {
        let next_ctx = ctx.with_mod_path(def_mod);
        let res = resolve_protected_secret_type(target.as_ref(), &next_ctx, visiting);
        visiting.remove(&alias_key);
        if res.is_some() {
            return res;
        }
    }
    None
}

/// يرفض `impl Zeroize` و`#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء الحرجة.
#[must_use]
pub fn audit_invariant_zeroize_guard(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    audit_invariant_zeroize_guard_with_context(parsed, skip_cfg_test, None)
}

/// نسخة واعية بسياق `pub type` عبر وحدات الحزمة من [`audit_invariant_zeroize_guard`].
#[must_use]
pub fn audit_invariant_zeroize_guard_with_context(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
    crate_aliases: Option<&CrateStringAliasContext<'_>>,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let local_resolver = parsed.local_type_resolver();
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        let aliases = walk_ctx.aliases;
        let ctx = IssuerAliasCtx {
            use_aliases: aliases,
            local_resolver,
            mod_path: walk_ctx.mod_path,
            crate_aliases,
        };
        match item {
            Item::Impl(imp) => {
                if let Some((None, trait_path, _)) = &imp.trait_
                    && let Some(last) = trait_path.segments.last()
                {
                    let tr_name = strip_raw_ident(&last.ident);
                    let is_zeroize = tr_name == "Zeroize"
                        || (trait_path.segments.len() == 1
                            && alias_resolves_to(&tr_name, "Zeroize", aliases));
                    let mut visiting = HashSet::new();
                    if is_zeroize
                        && let Some(protected_name) =
                            resolve_protected_secret_type(&imp.self_ty, &ctx, &mut visiting)
                    {
                        let type_name = protected_name.to_owned();
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "invariant_zeroize_impl",
                            line: imp.impl_token.span.start().line,
                            detail: format!("invariant-zeroize-guard lint: protected invariant-bearing type `{type_name}` must not implement `Zeroize` (live-mutation zeroing breaks construction invariants); use `Drop` and `ZeroizeOnDrop` instead"),
                            item_name: type_name,
                        });
                    }
                }
            }
            Item::Struct(ItemStruct { attrs, ident, .. })
            | Item::Enum(syn::ItemEnum { attrs, ident, .. }) => {
                let type_name = strip_raw_ident(ident);
                if PROTECTED_INVARIANT_SECRET_TYPES.contains(&type_name.as_str())
                    && attrs_may_have_derive_with_aliases(attrs, "Zeroize", aliases)
                {
                    findings.push(SecurityAuditFinding {
                        audit: "security",
                        kind: "invariant_zeroize_derive",
                        line: ident.span().start().line,
                        detail: format!("invariant-zeroize-guard lint: protected invariant-bearing type `{type_name}` must not derive `Zeroize` (live-mutation zeroing breaks construction invariants); use `Drop` and `ZeroizeOnDrop` instead"),
                        item_name: type_name,
                    });
                }
            }
            _ => {}
        }
    });
    findings
}
