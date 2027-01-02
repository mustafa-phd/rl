//! مدقّقات أمان الأسرار والرموز عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر إرجاع `String` خام من دوال إصدار الرموز/ملفات الارتباط/CSRF العامة (`SecretString` بدلًا منه).
//! - حظر `impl Zeroize` أو `#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء (`Drop` + `ZeroizeOnDrop` بدلًا منه).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::{
    GenericArgument, ImplItem, Item, ItemStruct, PathArguments, ReturnType, TraitItem, Type,
    Visibility,
};

use super::SecurityAuditFinding;
use super::async_blocking::attrs_have_cfg_test;
use crate::audit_context::{AstPassCrateContext, ExpandedItemPassRule, run_ast_pass_rules};
use ex_ast_core::ast::{
    ParsedSource, alias_resolves_to, attrs_may_have_derive_with_aliases, collect_alias_candidates,
};
use ex_ast_core::shared::{
    LocalTypeResolver, compact_type_display, ident_in_raw, ident_to_owned_stripped,
    last_type_ident, unwrap_type_parens_groups, with_stripped_ident,
};

// ---------------------------------------------------------------------------
// 9. Public token/cookie/CSRF issuers returning raw `String` (`token_issuer_secret`)
// ---------------------------------------------------------------------------

use crate::secret_taxonomy::{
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
        let is_single = tp.path.segments.len() == 1;
        let is_result = with_stripped_ident(&last.ident, |name| {
            name == "Result" || (is_single && alias_resolves_to(name, "Result", ctx.use_aliases))
        });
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

fn type_contains_raw_string(
    ty: &Type,
    ctx: &IssuerAliasCtx<'_>,
    visiting: &mut HashSet<usize>,
) -> bool {
    let crate_res = ctx.crate_aliases.map(|c| &c.resolver);
    crate::security::secret::SecretTypeClassifier::new(ctx.local_resolver).type_contains_raw_string(
        ty,
        ctx.use_aliases,
        ctx.mod_path,
        crate_res,
        visiting,
    )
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
    enclosing_impl: Option<&syn::Ident>,
    enclosing_trait: Option<&syn::Ident>,
    ctx: &IssuerAliasCtx<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if !allow_inherited_vis && matches!(vis, Visibility::Inherited) {
        return;
    }
    let is_issuer = with_stripped_ident(&sig.ident, |fn_name| {
        is_token_issuer_fn_name(fn_name)
            || (is_token_issuer_method_name(fn_name)
                && (enclosing_impl.is_some_and(|id| {
                    with_stripped_ident(id, |n| name_matches_issuer_impl_type(n, ctx.use_aliases))
                }) || enclosing_trait.is_some_and(|id| {
                    with_stripped_ident(id, |n| name_matches_issuer_impl_type(n, ctx.use_aliases))
                })))
    });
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
            Some(ty_id) => with_stripped_ident(ty_id, |ty| {
                with_stripped_ident(&sig.ident, |fn_name| format!("{ty}::{fn_name}"))
            }),
            None => ident_to_owned_stripped(&sig.ident),
        };
        let ret_compact = compact_type_display(ret_ty);
        let detail = format!(
            "token-issuer-secret-string lint: public issuer `{qual_name}` returns raw `String` (`{ret_compact}`); wrap issued credentials in `SecretString` (or an explicit `SecretString` newtype such as `IssuedApiKey`)"
        );
        findings.push(SecurityAuditFinding {
            audit: "token_issuer_secret",
            kind: "token_issuer_secret",
            line: sig.ident.span().start().line,
            item_name: qual_name,
            detail,
        });
    }
}

fn check_token_issuer_secret_item(
    item: &Item,
    walk_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    audit_ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let skip_cfg_test = audit_ctx.skip_cfg_test();
    let ctx = IssuerAliasCtx {
        use_aliases: walk_ctx.aliases,
        local_resolver: audit_ctx.parsed.local_type_resolver(),
        mod_path: walk_ctx.mod_path,
        crate_aliases: audit_ctx.string_aliases(),
    };
    match item {
        Item::Fn(f) => {
            check_issuer_fn(&f.vis, false, &f.sig, None, None, &ctx, findings);
        }
        Item::Impl(imp) => {
            let impl_ty = last_type_ident(&imp.self_ty);
            let trait_name = imp
                .trait_
                .as_ref()
                .and_then(|(_, p, _)| p.segments.last().map(|s| &s.ident));
            let is_trait_impl = imp.trait_.is_some();
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                {
                    check_issuer_fn(
                        &m.vis,
                        is_trait_impl,
                        &m.sig,
                        impl_ty,
                        trait_name,
                        &ctx,
                        findings,
                    );
                }
            }
        }
        Item::Trait(tr) if !matches!(tr.vis, Visibility::Inherited) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                {
                    check_issuer_fn(&tr.vis, true, &m.sig, None, Some(&tr.ident), &ctx, findings);
                }
            }
        }
        _ => {}
    }
}

/// قاعدة تمرير AST موحّدة لرصد دوال إصدار الرموز العامة التي تُرجع `String` خامًا.
pub const TOKEN_ISSUER_SECRET_RULE: ExpandedItemPassRule = ExpandedItemPassRule {
    on_item: check_token_issuer_secret_item,
    skip_fn_blocks: false,
    crate_context: AstPassCrateContext::StringAliases,
};

/// يرصد دوال إصدار الرموز وملفات الارتباط وCSRF العامة التي تُرجع `String` خامًا بدل `SecretString`.
#[must_use]
pub fn audit_token_issuer_secret(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    run_ast_pass_rules(ctx, &[&TOKEN_ISSUER_SECRET_RULE])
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
    if let Some(protected) = with_stripped_ident(&last.ident, |name| {
        collect_alias_candidates(name, ctx.use_aliases)
            .into_iter()
            .find_map(|cand| {
                PROTECTED_INVARIANT_SECRET_TYPES
                    .iter()
                    .copied()
                    .find(|&p| p == cand)
            })
    }) {
        return Some(protected);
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

fn check_invariant_zeroize_guard_item(
    item: &Item,
    walk_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    audit_ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let aliases = walk_ctx.aliases;
    let ctx = IssuerAliasCtx {
        use_aliases: aliases,
        local_resolver: audit_ctx.parsed.local_type_resolver(),
        mod_path: walk_ctx.mod_path,
        crate_aliases: audit_ctx.string_aliases(),
    };
    match item {
        Item::Impl(imp) => {
            if let Some((None, trait_path, _)) = &imp.trait_
                && let Some(last) = trait_path.segments.last()
            {
                let is_zeroize = with_stripped_ident(&last.ident, |tr_name| {
                    tr_name == "Zeroize"
                        || (trait_path.segments.len() == 1
                            && alias_resolves_to(tr_name, "Zeroize", aliases))
                });
                let mut visiting = HashSet::new();
                if is_zeroize
                    && let Some(protected_name) =
                        resolve_protected_secret_type(&imp.self_ty, &ctx, &mut visiting)
                {
                    let type_name = protected_name.to_owned();
                    findings.push(SecurityAuditFinding {
                        audit: "invariant_zeroize_guard",
                        kind: "invariant_zeroize_impl",
                        line: imp.impl_token.span.start().line,
                        detail: format!("invariant-zeroize-guard lint: protected invariant-bearing type `{type_name}` must not implement `Zeroize` (live-mutation zeroing breaks construction invariants); use `Drop` and `ZeroizeOnDrop` instead"),
                        item_name: type_name,
                    });
                }
            }
        }
        Item::Struct(ItemStruct { attrs, ident, .. })
        | Item::Enum(syn::ItemEnum { attrs, ident, .. })
            if ident_in_raw(ident, PROTECTED_INVARIANT_SECRET_TYPES)
                && attrs_may_have_derive_with_aliases(attrs, "Zeroize", aliases) =>
        {
            let type_name = ident_to_owned_stripped(ident);
            findings.push(SecurityAuditFinding {
                audit: "invariant_zeroize_guard",
                kind: "invariant_zeroize_derive",
                line: ident.span().start().line,
                detail: format!("invariant-zeroize-guard lint: protected invariant-bearing type `{type_name}` must not derive `Zeroize` (live-mutation zeroing breaks construction invariants); use `Drop` and `ZeroizeOnDrop` instead"),
                item_name: type_name,
            });
        }
        _ => {}
    }
}

/// قاعدة تمرير AST موحّدة لرفض `impl Zeroize` و`#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء.
pub const INVARIANT_ZEROIZE_GUARD_RULE: ExpandedItemPassRule = ExpandedItemPassRule {
    on_item: check_invariant_zeroize_guard_item,
    skip_fn_blocks: false,
    crate_context: AstPassCrateContext::StringAliases,
};

/// يرفض `impl Zeroize` و`#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء الحرجة.
#[must_use]
pub fn audit_invariant_zeroize_guard(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    run_ast_pass_rules(ctx, &[&INVARIANT_ZEROIZE_GUARD_RULE])
}
