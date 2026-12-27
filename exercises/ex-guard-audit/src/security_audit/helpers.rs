//! وحدة فرعية مستخرجة من `mod.rs` للحفاظ على حدّ 600 سطر.

use super::*;
use ex_ast_core::ast::{ItemWalkContext, ItemWalkOptions, walk_expanded_items};

pub(super) fn visit_type_aliases(
    parsed: &ParsedSource,
    f: &mut impl FnMut(&syn::ItemType, &ItemWalkContext<'_>),
) {
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Type(ta) = item {
            f(ta, ctx);
        }
    });
}

// ---------------------------------------------------------------------------
// Shared AST helpers (backed by unified item-expansion & scoped-alias walker)
// ---------------------------------------------------------------------------

pub(super) fn visit_structs(
    parsed: &ParsedSource,
    f: &mut impl FnMut(&ItemStruct, &ItemWalkContext<'_>),
) {
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Struct(st) = item {
            f(st, ctx);
        }
    });
}

pub(super) fn visit_impls(
    parsed: &ParsedSource,
    f: &mut impl FnMut(&ItemImpl, &ItemWalkContext<'_>),
) {
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Impl(imp) = item {
            f(imp, ctx);
        }
    });
}

pub(super) fn visit_all_fn_sigs(
    parsed: &ParsedSource,
    f: &mut impl FnMut(&syn::Signature, &ItemWalkContext<'_>),
) {
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default(),
        &mut |item, ctx| match item {
            Item::Fn(ItemFn { sig, .. }) => f(sig, ctx),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        f(&m.sig, ctx);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti {
                        f(&m.sig, ctx);
                    }
                }
            }
            _ => {}
        },
    );
}

pub(super) fn impl_is_from_request_parts(
    imp: &ItemImpl,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    imp.trait_.as_ref().is_some_and(|(_, path, _)| {
        path.segments.last().is_some_and(|s| {
            let name = s.ident.to_string();
            name == "FromRequestParts"
                || (path.segments.len() == 1
                    && ex_ast_core::ast::alias_resolves_to(&name, "FromRequestParts", aliases))
        })
    })
}

pub(super) use ex_ast_core::shared::type_is_ident_with_aliases as type_is_ident_resolved;

pub(super) fn type_is_string_or_str_ref(ty: &Type, aliases: &HashMap<String, Vec<String>>) -> bool {
    match ty {
        Type::Group(g) => type_is_string_or_str_ref(&g.elem, aliases),
        Type::Paren(p) => type_is_string_or_str_ref(&p.elem, aliases),
        Type::Reference(r) => type_is_ident_resolved(&r.elem, "str", aliases),
        Type::Path(_) => type_is_ident_resolved(ty, "String", aliases),
        _ => false,
    }
}

pub(super) fn type_is_string_slice_or_vec(
    ty: &Type,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    match ty {
        Type::Group(g) => type_is_string_slice_or_vec(&g.elem, aliases),
        Type::Paren(p) => type_is_string_slice_or_vec(&p.elem, aliases),
        Type::Reference(r) => matches!(
            r.elem.as_ref(),
            Type::Slice(s) if type_is_string_or_str_ref(&s.elem, aliases)
        ),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            let name = seg.ident.to_string();
            if (name == "Vec"
                || (tp.path.segments.len() == 1
                    && ex_ast_core::ast::alias_resolves_to(&name, "Vec", aliases)))
                && let PathArguments::AngleBracketed(ab) = &seg.arguments
            {
                return ab.args.iter().any(|arg| {
                    matches!(arg, GenericArgument::Type(inner) if type_is_ident_resolved(inner, "String", aliases))
                });
            }
            false
        }),
        _ => false,
    }
}

pub(super) fn type_is_refcell_vec_string(
    ty: &Type,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    match ty {
        Type::Group(g) => type_is_refcell_vec_string(&g.elem, aliases),
        Type::Paren(p) => type_is_refcell_vec_string(&p.elem, aliases),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            let name = seg.ident.to_string();
            let is_refcell = name == "RefCell"
                || (tp.path.segments.len() == 1
                    && ex_ast_core::ast::alias_resolves_to(&name, "RefCell", aliases));
            if is_refcell && let PathArguments::AngleBracketed(ab) = &seg.arguments {
                return ab.args.iter().any(|arg| {
                    matches!(arg, GenericArgument::Type(inner) if type_is_string_slice_or_vec(inner, aliases))
                });
            }
            false
        }),
        _ => false,
    }
}

pub(super) fn pat_simple_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Reference(r) => pat_simple_ident(&r.pat),
        Pat::Type(t) => pat_simple_ident(&t.pat),
        Pat::Paren(p) => pat_simple_ident(&p.pat),
        _ => None,
    }
}

pub(super) fn is_auth_fn_name(name: &str) -> bool {
    matches!(
        name,
        "authenticate" | "verify" | "login" | "sign_in" | "authorize"
    ) || name.starts_with("verify_")
        || name.starts_with("authorize_")
}

pub(super) fn is_auth_transition_fn_name(name: &str) -> bool {
    matches!(
        name,
        "pass_primary"
            | "elevate"
            | "verify_mfa"
            | "verify_password"
            | "verify_totp"
            | "verify_otp"
            | "complete_mfa"
            | "grant_admin"
            | "authenticate"
    ) || name.starts_with("pass_primary_")
        || name.starts_with("elevate_")
        || name.starts_with("verify_password_")
        || name.starts_with("verify_mfa_")
        || name.starts_with("grant_admin_")
}

pub(super) fn is_scope_authz_fn_name(name: &str) -> bool {
    name == "authorize"
        || name.starts_with("authorize_")
        || (name.starts_with("require_") && (name.ends_with("scope") || name.ends_with("scopes")))
}

pub(super) fn fn_params_have_role(
    inputs: &syn::punctuated::Punctuated<FnArg, syn::token::Comma>,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    inputs.iter().any(|arg| {
        matches!(
            arg,
            FnArg::Typed(pt)
                if type_is_ident_resolved(&pt.ty, "Role", aliases)
                    || type_is_ident_resolved(&pt.ty, "ActorRole", aliases)
        )
    })
}

pub(super) fn fn_params_have_verifier(
    inputs: &syn::punctuated::Punctuated<FnArg, syn::token::Comma>,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    inputs.iter().any(|arg| {
        matches!(arg, FnArg::Typed(pt) if type_mentions_any_ident(&pt.ty, VERIFIER_PARAM_TYPES, aliases))
    })
}

pub(super) fn type_mentions_any_ident(
    ty: &Type,
    targets: &[&str],
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let matches_target = |ident: &str, single_seg: bool| {
        targets.contains(&ident)
            || (single_seg
                && targets
                    .iter()
                    .any(|&t| ex_ast_core::ast::alias_resolves_to(ident, t, aliases)))
    };
    match ty {
        Type::Group(g) => type_mentions_any_ident(&g.elem, targets, aliases),
        Type::Paren(p) => type_mentions_any_ident(&p.elem, targets, aliases),
        Type::Reference(r) => type_mentions_any_ident(&r.elem, targets, aliases),
        Type::Slice(s) => type_mentions_any_ident(&s.elem, targets, aliases),
        Type::Array(a) => type_mentions_any_ident(&a.elem, targets, aliases),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_mentions_any_ident(e, targets, aliases)),
        Type::ImplTrait(it) => {
            it.bounds.iter().any(|b| match b {
                syn::TypeParamBound::Trait(tb) => tb.path.segments.last().is_some_and(|s| {
                    matches_target(&s.ident.to_string(), tb.path.segments.len() == 1)
                }),
                _ => false,
            })
        }
        Type::TraitObject(to) => {
            to.bounds.iter().any(|b| match b {
                syn::TypeParamBound::Trait(tb) => tb.path.segments.last().is_some_and(|s| {
                    matches_target(&s.ident.to_string(), tb.path.segments.len() == 1)
                }),
                _ => false,
            })
        }
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            matches_target(&seg.ident.to_string(), tp.path.segments.len() == 1)
                || match &seg.arguments {
                    PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                        GenericArgument::Type(inner) => {
                            type_mentions_any_ident(inner, targets, aliases)
                        }
                        GenericArgument::AssocType(at) => {
                            type_mentions_any_ident(&at.ty, targets, aliases)
                        }
                        _ => false,
                    }),
                    PathArguments::Parenthesized(p) => {
                        p.inputs
                            .iter()
                            .any(|i| type_mentions_any_ident(i, targets, aliases))
                            || matches!(
                                &p.output,
                                syn::ReturnType::Type(_, r)
                                    if type_mentions_any_ident(r, targets, aliases)
                            )
                    }
                    PathArguments::None => false,
                }
        }),
        _ => false,
    }
}

pub(super) fn impl_self_type_args_mention(ty: &Type, needle: &str) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    ab.args.iter().any(|arg| {
        matches!(arg, GenericArgument::Type(inner) if ex_ast_core::shared::last_type_ident(inner).is_some_and(|n| n.to_string().contains(needle)))
    })
}

pub(super) fn matches_expected_secret_suffix(name: &str) -> bool {
    CALLER_EXPECTED_SECRET_SUFFIXES.iter().any(|suffix| {
        name == *suffix
            || name
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('_'))
    })
}

pub(super) fn trait_path_is_resolved(
    path: &syn::Path,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    path.segments.last().is_some_and(|seg| {
        let name = seg.ident.to_string();
        name == target
            || (path.segments.len() == 1
                && ex_ast_core::ast::alias_resolves_to(&name, target, aliases))
    })
}

pub(super) fn trait_path_args_mention_any(
    path: &syn::Path,
    targets: &[&str],
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    path.segments.last().is_some_and(|seg| {
        if let PathArguments::AngleBracketed(ab) = &seg.arguments {
            ab.args.iter().any(|arg| {
                matches!(arg, GenericArgument::Type(inner) if type_mentions_any_ident(inner, targets, aliases))
            })
        } else {
            false
        }
    })
}

pub(super) fn audit_session_and_actor_impl(
    imp: &ItemImpl,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let trait_kind = imp.trait_.as_ref().map(|(_, path, _)| {
        if trait_path_is_resolved(path, "From", aliases) {
            Some(("from", path))
        } else if trait_path_is_resolved(path, "TryFrom", aliases) {
            Some(("try_from", path))
        } else if trait_path_is_resolved(path, "Default", aliases) {
            Some(("default", path))
        } else {
            None
        }
    });
    // Skip unrelated trait impls (e.g. Debug, Display, FromRequestParts, internal helpers).
    if matches!(trait_kind, Some(None)) {
        return;
    }
    let Some(raw_self_name) =
        ex_ast_core::shared::last_type_ident(&imp.self_ty).map(ToString::to_string)
    else {
        return;
    };
    let is_session =
        raw_self_name == "Session" || alias_resolves_to(&raw_self_name, "Session", aliases);
    if is_session {
        audit_session_impl(imp, trait_kind, aliases, findings);
    }
    let resolved_actor =
        if raw_self_name == "Actor" || alias_resolves_to(&raw_self_name, "Actor", aliases) {
            Some("Actor")
        } else if raw_self_name == "ActorContext"
            || alias_resolves_to(&raw_self_name, "ActorContext", aliases)
        {
            Some("ActorContext")
        } else {
            None
        };
    if let Some(self_name) = resolved_actor {
        audit_actor_impl(imp, self_name, trait_kind, aliases, findings);
    }
}

fn audit_session_impl(
    imp: &ItemImpl,
    trait_kind: Option<Option<(&'static str, &syn::Path)>>,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let state_is_authenticated = impl_self_type_args_mention(&imp.self_ty, "Authenticated")
        && !impl_self_type_args_mention(&imp.self_ty, "Unauthenticated");
    if state_is_authenticated {
        return;
    }
    match trait_kind {
        None => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    let cname = m.sig.ident.to_string();
                    if matches!(
                        cname.as_str(),
                        "new" | "new_unauthenticated" | "unauthenticated"
                    ) && fn_params_have_role(&m.sig.inputs, aliases)
                    {
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "unauthenticated_session_role_ctor",
                            line: m.sig.ident.span().start().line,
                            item_name: format!("Session::{cname}"),
                            detail: format!(
                                "security-drift lint: unauthenticated `Session::{cname}` must not accept caller-supplied `Role`; assign authoritative roles only after credential verification"
                            ),
                        });
                    }
                }
            }
        }
        Some(Some((tname @ ("from" | "try_from"), tpath))) => {
            let args_have_role =
                trait_path_args_mention_any(tpath, &["Role", "ActorRole"], aliases);
            let args_have_verifier =
                trait_path_args_mention_any(tpath, VERIFIER_PARAM_TYPES, aliases);
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    let cname = m.sig.ident.to_string();
                    if cname == tname
                        && !args_have_verifier
                        && !fn_params_have_verifier(&m.sig.inputs, aliases)
                        && (args_have_role || fn_params_have_role(&m.sig.inputs, aliases))
                    {
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "unauthenticated_session_role_ctor",
                            line: m.sig.ident.span().start().line,
                            item_name: format!("Session::{cname}"),
                            detail: format!(
                                "security-drift lint: unauthenticated `Session::{cname}` must not accept caller-supplied `Role`; assign authoritative roles only after credential verification"
                            ),
                        });
                    }
                }
            }
        }
        Some(_) => {}
    }
}

fn audit_actor_impl(
    imp: &ItemImpl,
    self_name: &str,
    trait_kind: Option<Option<(&'static str, &syn::Path)>>,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match trait_kind {
        None => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    let fname = m.sig.ident.to_string();
                    if fn_params_have_verifier(&m.sig.inputs, aliases) {
                        continue;
                    }
                    let is_flagged = match &m.vis {
                        Visibility::Public(_) => {
                            fn_params_have_role(&m.sig.inputs, aliases)
                                || ACTOR_PRIVILEGED_CTORS.contains(&fname.as_str())
                        }
                        Visibility::Restricted(_) => {
                            ACTOR_PRIVILEGED_CTORS.contains(&fname.as_str())
                                || (fname == "new" && fn_params_have_role(&m.sig.inputs, aliases))
                        }
                        Visibility::Inherited => false,
                    };
                    if is_flagged {
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "unauthenticated_actor_role_mint",
                            line: m.sig.ident.span().start().line,
                            item_name: format!("{self_name}::{fname}"),
                            detail: format!(
                                "security-drift lint: unauthenticated `{self_name}::{fname}` must not mint `Role`/`ActorRole` privileges publicly; mint authenticated actors only through a sealed `SessionVerifier` or `AuthIssuer` boundary"
                            ),
                        });
                    }
                }
            }
        }
        Some(Some((tname, tpath))) => {
            let args_have_verifier =
                trait_path_args_mention_any(tpath, VERIFIER_PARAM_TYPES, aliases);
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    let fname = m.sig.ident.to_string();
                    if fname == tname
                        && !args_have_verifier
                        && !fn_params_have_verifier(&m.sig.inputs, aliases)
                    {
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "unauthenticated_actor_role_mint",
                            line: m.sig.ident.span().start().line,
                            item_name: format!("{self_name}::{fname}"),
                            detail: format!(
                                "security-drift lint: unauthenticated `{self_name}::{fname}` must not mint `Role`/`ActorRole` privileges via `{tname}`; mint authenticated actors only through a sealed `SessionVerifier` or `AuthIssuer` boundary"
                            ),
                        });
                    }
                }
            }
        }
        Some(None) => {}
    }
}
