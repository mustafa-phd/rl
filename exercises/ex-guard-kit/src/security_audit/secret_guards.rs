//! مدقّقات أمان الأسرار والرموز عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر إرجاع `String` خام من دوال إصدار الرموز/ملفات الارتباط/CSRF العامة (`SecretString` بدلًا منه).
//! - حظر `impl Zeroize` أو `#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء (`Drop` + `ZeroizeOnDrop` بدلًا منه).

use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::{
    GenericArgument, ImplItem, Item, ItemStruct, PathArguments, ReturnType, Stmt, TraitItem, Type,
    Visibility,
};

use super::async_blocking::{attrs_have_cfg_test, item_has_cfg_test};
use super::{SecurityAuditFinding, last_type_ident};
use crate::ast::{ParsedSource, alias_resolves_to, attrs_may_have_derive_with_aliases};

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

fn is_token_issuer_fn_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("sign_") {
        return SIGN_ISSUER_TARGETS
            .iter()
            .any(|t| rest == *t || rest.starts_with(&format!("{t}_")));
    }
    if let Some(rest) = name.strip_prefix("seal_") {
        return SEAL_ISSUER_TARGETS
            .iter()
            .any(|t| rest == *t || rest.starts_with(&format!("{t}_")));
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
    let lower = type_name.to_ascii_lowercase();
    ISSUER_IMPL_TYPE_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
}

fn is_token_issuer_method_name(name: &str) -> bool {
    ISSUER_METHOD_EXACT_OR_PREFIX
        .iter()
        .any(|p| name == *p || name.starts_with(&format!("{p}_")))
}

#[derive(Default)]
struct TypeAliasScope<'a> {
    frames: Vec<HashMap<String, &'a Type>>,
}

impl<'a> TypeAliasScope<'a> {
    fn get(&self, name: &str) -> Option<(&str, &'a Type)> {
        self.frames
            .iter()
            .rev()
            .find_map(|frame| frame.get_key_value(name).map(|(k, &v)| (k.as_str(), v)))
    }

    fn push_items(&mut self, items: &'a [Item]) -> bool {
        let mut frame: Option<HashMap<String, &'a Type>> = None;
        for item in items {
            if item_has_cfg_test(item) {
                continue;
            }
            if let Item::Type(ty_item) = item {
                frame
                    .get_or_insert_with(HashMap::new)
                    .insert(ty_item.ident.to_string(), ty_item.ty.as_ref());
            }
        }
        if let Some(f) = frame {
            self.frames.push(f);
            true
        } else {
            false
        }
    }

    fn push_block_stmts(&mut self, stmts: &'a [Stmt]) -> bool {
        let mut frame: Option<HashMap<String, &'a Type>> = None;
        for stmt in stmts {
            if let Stmt::Item(Item::Type(ty_item)) = stmt {
                frame
                    .get_or_insert_with(HashMap::new)
                    .insert(ty_item.ident.to_string(), ty_item.ty.as_ref());
            }
        }
        if let Some(f) = frame {
            self.frames.push(f);
            true
        } else {
            false
        }
    }

    fn pop_if(&mut self, pushed: bool) {
        if pushed {
            self.frames.pop();
        }
    }
}

fn unwrap_result_ok_type<'a, 'b>(
    ty: &'a Type,
    type_aliases: &'b TypeAliasScope<'a>,
    visiting: &mut HashSet<&'b str>,
) -> &'a Type {
    match ty {
        Type::Group(g) => unwrap_result_ok_type(&g.elem, type_aliases, visiting),
        Type::Paren(p) => unwrap_result_ok_type(&p.elem, type_aliases, visiting),
        Type::Path(tp) => {
            if let Some(last) = tp.path.segments.last() {
                if last.ident == "Result"
                    && let PathArguments::AngleBracketed(ab) = &last.arguments
                    && let Some(GenericArgument::Type(ok_ty)) = ab.args.first()
                {
                    return unwrap_result_ok_type(ok_ty, type_aliases, visiting);
                }
                if tp.path.segments.len() == 1 {
                    let name = last.ident.to_string();
                    if let Some((alias_key, target)) = type_aliases.get(&name)
                        && visiting.insert(alias_key)
                    {
                        let res = unwrap_result_ok_type(target, type_aliases, visiting);
                        visiting.remove(alias_key);
                        return res;
                    }
                }
            }
            ty
        }
        _ => ty,
    }
}

fn type_contains_raw_string<'a, 'b>(
    ty: &'a Type,
    aliases: &HashMap<String, Vec<String>>,
    type_aliases: &'b TypeAliasScope<'a>,
    visiting: &mut HashSet<&'b str>,
) -> bool {
    match ty {
        Type::Group(g) => type_contains_raw_string(&g.elem, aliases, type_aliases, visiting),
        Type::Paren(p) => type_contains_raw_string(&p.elem, aliases, type_aliases, visiting),
        Type::Reference(r) => type_contains_raw_string(&r.elem, aliases, type_aliases, visiting),
        Type::Slice(s) => type_contains_raw_string(&s.elem, aliases, type_aliases, visiting),
        Type::Array(a) => type_contains_raw_string(&a.elem, aliases, type_aliases, visiting),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_raw_string(e, aliases, type_aliases, visiting)),
        Type::Path(tp) => {
            if let Some(last) = tp.path.segments.last() {
                let name = last.ident.to_string();
                if name == "String"
                    || (tp.path.segments.len() == 1 && alias_resolves_to(&name, "String", aliases))
                {
                    return true;
                }
                if tp.path.segments.len() == 1
                    && let Some((alias_key, target)) = type_aliases.get(&name)
                    && visiting.insert(alias_key)
                {
                    let hit = type_contains_raw_string(target, aliases, type_aliases, visiting);
                    visiting.remove(alias_key);
                    if hit {
                        return true;
                    }
                }
                if let PathArguments::AngleBracketed(ab) = &last.arguments {
                    return ab.args.iter().any(|arg| {
                        matches!(arg, GenericArgument::Type(inner) if type_contains_raw_string(inner, aliases, type_aliases, visiting))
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

struct IssuerAliasCtx<'a, 'b> {
    use_aliases: &'b HashMap<String, Vec<String>>,
    type_aliases: &'b TypeAliasScope<'a>,
}

fn check_issuer_fn(
    vis: &Visibility,
    allow_inherited_vis: bool,
    sig: &syn::Signature,
    enclosing_impl: Option<&str>,
    enclosing_trait: Option<&str>,
    ctx: &IssuerAliasCtx<'_, '_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if !allow_inherited_vis && matches!(vis, Visibility::Inherited) {
        return;
    }
    let fn_name = sig.ident.to_string();
    let is_issuer = is_token_issuer_fn_name(&fn_name)
        || (is_token_issuer_method_name(&fn_name)
            && (enclosing_impl.is_some_and(is_token_issuer_impl_type)
                || enclosing_trait.is_some_and(is_token_issuer_impl_type)));
    if !is_issuer {
        return;
    }
    let ReturnType::Type(_, ret_ty) = &sig.output else {
        return;
    };
    let mut unwrap_visiting = HashSet::new();
    let ok_ty = unwrap_result_ok_type(ret_ty, ctx.type_aliases, &mut unwrap_visiting);
    let mut check_visiting = HashSet::new();
    if type_contains_raw_string(
        ok_ty,
        ctx.use_aliases,
        ctx.type_aliases,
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

fn scan_token_issuers_in_items<'a>(
    items: &'a [Item],
    aliases: &HashMap<String, Vec<String>>,
    type_aliases: &mut TypeAliasScope<'a>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let pushed_scope = type_aliases.push_items(items);

    for item in items {
        if item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Fn(f) => {
                let ctx = IssuerAliasCtx {
                    use_aliases: aliases,
                    type_aliases,
                };
                check_issuer_fn(&f.vis, false, &f.sig, None, None, &ctx, findings);
                let pushed_block = type_aliases.push_block_stmts(&f.block.stmts);
                for stmt in &f.block.stmts {
                    if let Stmt::Item(it) = stmt {
                        scan_token_issuers_in_items(
                            std::slice::from_ref(it),
                            aliases,
                            type_aliases,
                            findings,
                        );
                    }
                }
                type_aliases.pop_if(pushed_block);
            }
            Item::Impl(imp) => {
                let ctx = IssuerAliasCtx {
                    use_aliases: aliases,
                    type_aliases,
                };
                let impl_ty = last_type_ident(&imp.self_ty);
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
                            findings,
                        );
                    }
                }
            }
            Item::Trait(tr) => {
                if !matches!(tr.vis, Visibility::Inherited) {
                    let ctx = IssuerAliasCtx {
                        use_aliases: aliases,
                        type_aliases,
                    };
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
                                findings,
                            );
                        }
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    scan_token_issuers_in_items(inner, aliases, type_aliases, findings);
                }
            }
            _ => {}
        }
    }

    type_aliases.pop_if(pushed_scope);
}

/// يرصد دوال إصدار الرموز وملفات الارتباط وCSRF العامة التي تُرجع `String` خامًا بدل `SecretString`.
#[must_use]
pub fn audit_token_issuer_secret(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let mut type_aliases = TypeAliasScope::default();
    scan_token_issuers_in_items(
        &parsed.file().items,
        parsed.use_aliases(),
        &mut type_aliases,
        &mut findings,
    );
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

fn scan_invariant_zeroize_in_items(
    items: &[Item],
    skip_cfg_test: bool,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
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
                        && let Some(type_name) = last_type_ident(&imp.self_ty)
                        && PROTECTED_INVARIANT_SECRET_TYPES.contains(&type_name.as_str())
                    {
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
            Item::Struct(ItemStruct { attrs, ident, .. }) => {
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
            Item::Enum(en) => {
                let type_name = en.ident.to_string();
                if PROTECTED_INVARIANT_SECRET_TYPES.contains(&type_name.as_str())
                    && attrs_may_have_derive_with_aliases(&en.attrs, "Zeroize", aliases)
                {
                    let detail = format!(
                        "invariant-zeroize-guard lint: protected invariant-bearing type `{type_name}` must not derive `Zeroize` (live-mutation zeroing breaks construction invariants); use `Drop` and `ZeroizeOnDrop` instead"
                    );
                    findings.push(SecurityAuditFinding {
                        audit: "security",
                        kind: "invariant_zeroize_derive",
                        line: en.ident.span().start().line,
                        item_name: type_name,
                        detail,
                    });
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    scan_invariant_zeroize_in_items(inner, skip_cfg_test, aliases, findings);
                }
            }
            Item::Fn(f) => {
                for stmt in &f.block.stmts {
                    if let Stmt::Item(it) = stmt {
                        scan_invariant_zeroize_in_items(
                            std::slice::from_ref(it),
                            skip_cfg_test,
                            aliases,
                            findings,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// يرفض `impl Zeroize` و`#[derive(Zeroize)]` على الأنواع الحاملة لثوابت البناء الحرجة.
#[must_use]
pub fn audit_invariant_zeroize_guard(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    scan_invariant_zeroize_in_items(
        &parsed.file().items,
        skip_cfg_test,
        parsed.use_aliases(),
        &mut findings,
    );
    findings
}
