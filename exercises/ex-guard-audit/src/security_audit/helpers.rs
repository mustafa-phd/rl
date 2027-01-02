//! وحدة فرعية مستخرجة من `mod.rs` للحفاظ على حدّ 600 سطر.

use super::*;
use ex_ast_core::ast::{ItemWalkContext, ItemWalkOptions, walk_expanded_items};

// ---------------------------------------------------------------------------
// Shared AST helpers (backed by unified item-expansion & scoped-alias walker)
// ---------------------------------------------------------------------------

pub(super) fn visit_structs(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
    f: &mut impl FnMut(&ItemStruct, &ItemWalkContext<'_>),
) {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Struct(st) = item {
            f(st, ctx);
        }
    });
}

pub(super) fn visit_impls(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
    f: &mut impl FnMut(&ItemImpl, &ItemWalkContext<'_>),
) {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Impl(imp) = item {
            f(imp, ctx);
        }
    });
}

pub(super) fn visit_all_fn_sigs_with_impl_and_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
    f: &mut impl FnMut(&syn::Signature, Option<&Type>, &ItemWalkContext<'_>),
) {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
        Item::Fn(ItemFn { sig, .. }) => f(sig, None, ctx),
        Item::Impl(imp) => {
            let inherent_self = imp.trait_.is_none().then_some(imp.self_ty.as_ref());
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    f(&m.sig, inherent_self, ctx);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let syn::TraitItem::Fn(m) = ti
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    f(&m.sig, None, ctx);
                }
            }
        }
        _ => {}
    });
}

pub(super) fn is_authoritative_verifier_ctor(
    sig: &syn::Signature,
    impl_self_ty: Option<&Type>,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(self_ty) = impl_self_ty else {
        return false;
    };
    if sig.receiver().is_some() {
        return false;
    }
    let is_ctor_name = ex_ast_core::shared::with_stripped_ident(&sig.ident, |fn_name| {
        matches!(fn_name, "new" | "try_new")
            || fn_name.starts_with("with_")
            || fn_name.starts_with("from_")
    });
    if !is_ctor_name {
        return false;
    }
    let Some(self_ident) = ex_ast_core::shared::last_type_ident(self_ty) else {
        return false;
    };
    ex_ast_core::shared::with_stripped_ident(self_ident, |self_name| {
        let is_authoritative_type = self_name.ends_with("Verifier")
            || self_name.ends_with("Store")
            || self_name.ends_with("Issuer");
        if !is_authoritative_type {
            return false;
        }
        matches!(
            &sig.output,
            syn::ReturnType::Type(_, ret_ty)
                if type_mentions_any_ident_with_aliases(ret_ty, &["Self", self_name], aliases)
        )
    })
}

pub(super) fn impl_is_from_request_parts(
    imp: &ItemImpl,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    imp.trait_.as_ref().is_some_and(|(_, path, _)| {
        path.segments.last().is_some_and(|s| {
            ex_ast_core::shared::with_raw_ident(&s.ident, |name| {
                name == "FromRequestParts"
                    || (path.segments.len() == 1
                        && ex_ast_core::ast::alias_resolves_to(name, "FromRequestParts", aliases))
            })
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

pub(super) fn type_is_ident_in_scope(
    ty: &Type,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &ex_ast_core::shared::LocalTypeResolver<'_>,
    mod_path: &[String],
    visiting: &mut std::collections::HashSet<usize>,
) -> bool {
    resolver.type_matches_resolved_in_scope(ty, mod_path, visiting, &mut |inner, _, _| {
        type_is_ident_resolved(inner, target, aliases)
    })
}

pub(super) fn type_is_string_or_str_ref_resolved(
    ty: &Type,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &ex_ast_core::shared::LocalTypeResolver<'_>,
    mod_path: &[String],
    visiting: &mut std::collections::HashSet<usize>,
) -> bool {
    resolver.type_matches_resolved_in_scope(ty, mod_path, visiting, &mut |inner, def_mod, v| {
        match inner {
            Type::Reference(r) => {
                type_is_ident_in_scope(&r.elem, "str", aliases, resolver, def_mod, v)
            }
            Type::Path(_) => type_is_ident_resolved(inner, "String", aliases),
            _ => false,
        }
    })
}

pub(super) fn type_is_string_slice_or_vec(
    ty: &Type,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &ex_ast_core::shared::LocalTypeResolver<'_>,
    mod_path: &[String],
) -> bool {
    fn inner_check(
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        resolver: &ex_ast_core::shared::LocalTypeResolver<'_>,
        mod_path: &[String],
        visiting: &mut std::collections::HashSet<usize>,
    ) -> bool {
        resolver.type_matches_resolved_in_scope(
            ty,
            mod_path,
            visiting,
            &mut |inner, def_mod, v| match inner {
                Type::Reference(r) => matches!(
                    r.elem.as_ref(),
                    Type::Slice(s)
                        if type_is_string_or_str_ref_resolved(&s.elem, aliases, resolver, def_mod, v)
                ),
                Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
                    let is_vec = ex_ast_core::shared::with_raw_ident(&seg.ident, |name| {
                        name == "Vec"
                            || (tp.path.segments.len() == 1
                                && ex_ast_core::ast::alias_resolves_to(name, "Vec", aliases))
                    });
                    if is_vec && let PathArguments::AngleBracketed(ab) = &seg.arguments {
                        return ab.args.iter().any(|arg| {
                            matches!(
                                arg,
                                GenericArgument::Type(inner_ty)
                                    if type_is_ident_in_scope(
                                        inner_ty, "String", aliases, resolver, def_mod, v,
                                    )
                            )
                        });
                    }
                    false
                }),
                _ => false,
            },
        )
    }
    inner_check(
        ty,
        aliases,
        resolver,
        mod_path,
        &mut std::collections::HashSet::new(),
    )
}

pub(super) fn type_is_refcell_vec_string(
    ty: &Type,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &ex_ast_core::shared::LocalTypeResolver<'_>,
    mod_path: &[String],
) -> bool {
    let mut visiting = std::collections::HashSet::new();
    resolver.type_matches_resolved_in_scope(
        ty,
        mod_path,
        &mut visiting,
        &mut |inner, def_mod, _| {
            let Type::Path(tp) = inner else {
                return false;
            };
            tp.path.segments.last().is_some_and(|seg| {
                let is_refcell = ex_ast_core::shared::with_raw_ident(&seg.ident, |name| {
                    name == "RefCell"
                        || (tp.path.segments.len() == 1
                            && ex_ast_core::ast::alias_resolves_to(name, "RefCell", aliases))
                });
                if is_refcell && let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    return ab.args.iter().any(|arg| {
                        matches!(
                            arg,
                            GenericArgument::Type(inner_ty)
                                if type_is_string_slice_or_vec(inner_ty, aliases, resolver, def_mod)
                        )
                    });
                }
                false
            })
        },
    )
}

pub(crate) fn pat_ident_ref(pat: &Pat) -> Option<&syn::Ident> {
    match pat {
        Pat::Ident(pi) => Some(&pi.ident),
        Pat::Reference(r) => pat_ident_ref(&r.pat),
        Pat::Type(t) => pat_ident_ref(&t.pat),
        Pat::Paren(p) => pat_ident_ref(&p.pat),
        _ => None,
    }
}

pub(crate) fn pat_ident_name(pat: &Pat) -> Option<String> {
    pat_ident_ref(pat).map(ident_to_owned_stripped)
}

pub(super) fn pat_simple_ident(pat: &Pat) -> Option<String> {
    pat_ident_ref(pat).map(ex_ast_core::shared::ident_to_owned)
}

pub(crate) fn pat_is_ok_or_some(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => pts
            .path
            .segments
            .last()
            .is_some_and(|s| ex_ast_core::shared::ident_in_raw(&s.ident, &["Ok", "Some"])),
        Pat::Or(po) => po.cases.iter().any(pat_is_ok_or_some),
        Pat::Paren(pp) => pat_is_ok_or_some(&pp.pat),
        Pat::Reference(pr) => pat_is_ok_or_some(&pr.pat),
        _ => false,
    }
}

pub(crate) fn pat_is_bool_lit(mut pat: &Pat) -> Option<bool> {
    loop {
        match pat {
            Pat::Type(pt) => pat = &pt.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            Pat::Reference(pr) => pat = &pr.pat,
            Pat::Lit(pl) => {
                return match &pl.lit {
                    syn::Lit::Bool(lb) => Some(lb.value),
                    _ => None,
                };
            }
            _ => return None,
        }
    }
}

pub(crate) fn expr_single_ident(expr: &syn::Expr) -> Option<&syn::Ident> {
    let syn::Expr::Path(ep) = ex_ast_core::shared::unwrap_expr_parens_groups(expr) else {
        return None;
    };
    if ep.qself.is_some() {
        return None;
    }
    ep.path.get_ident()
}

pub(crate) fn is_instant_now_call(expr: &syn::Expr) -> bool {
    let syn::Expr::Call(ec) = ex_ast_core::shared::unwrap_expr_parens_groups(expr) else {
        return false;
    };
    let syn::Expr::Path(ep) = ex_ast_core::shared::unwrap_expr_parens_groups(&ec.func) else {
        return false;
    };
    let mut rev = ep.path.segments.iter().rev();
    ec.args.is_empty()
        && matches!(
            (rev.next(), rev.next()),
            (Some(last), Some(prev))
                if ex_ast_core::shared::ident_eq_raw(&prev.ident, "Instant")
                    && ex_ast_core::shared::ident_eq_raw(&last.ident, "now")
        )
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
        matches!(arg, FnArg::Typed(pt) if type_mentions_any_ident_with_aliases(&pt.ty, VERIFIER_PARAM_TYPES, aliases))
    })
}

pub(super) fn type_mentions_any_ident_with_aliases(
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
        Type::Group(g) => type_mentions_any_ident_with_aliases(&g.elem, targets, aliases),
        Type::Paren(p) => type_mentions_any_ident_with_aliases(&p.elem, targets, aliases),
        Type::Reference(r) => type_mentions_any_ident_with_aliases(&r.elem, targets, aliases),
        Type::Slice(s) => type_mentions_any_ident_with_aliases(&s.elem, targets, aliases),
        Type::Array(a) => type_mentions_any_ident_with_aliases(&a.elem, targets, aliases),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_mentions_any_ident_with_aliases(e, targets, aliases)),
        Type::ImplTrait(it) => it.bounds.iter().any(|b| match b {
            syn::TypeParamBound::Trait(tb) => tb.path.segments.last().is_some_and(|s| {
                ex_ast_core::shared::with_raw_ident(&s.ident, |name| {
                    matches_target(name, tb.path.segments.len() == 1)
                })
            }),
            _ => false,
        }),
        Type::TraitObject(to) => to.bounds.iter().any(|b| match b {
            syn::TypeParamBound::Trait(tb) => tb.path.segments.last().is_some_and(|s| {
                ex_ast_core::shared::with_raw_ident(&s.ident, |name| {
                    matches_target(name, tb.path.segments.len() == 1)
                })
            }),
            _ => false,
        }),
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            ex_ast_core::shared::with_raw_ident(&seg.ident, |name| {
                matches_target(name, tp.path.segments.len() == 1)
            }) || match &seg.arguments {
                PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                    GenericArgument::Type(inner) => {
                        type_mentions_any_ident_with_aliases(inner, targets, aliases)
                    }
                    GenericArgument::AssocType(at) => {
                        type_mentions_any_ident_with_aliases(&at.ty, targets, aliases)
                    }
                    _ => false,
                }),
                PathArguments::Parenthesized(p) => {
                    p.inputs
                        .iter()
                        .any(|i| type_mentions_any_ident_with_aliases(i, targets, aliases))
                        || matches!(
                            &p.output,
                            syn::ReturnType::Type(_, r)
                                if type_mentions_any_ident_with_aliases(r, targets, aliases)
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
        matches!(
            arg,
            GenericArgument::Type(inner)
                if ex_ast_core::shared::last_type_ident(inner)
                    .is_some_and(|n| ex_ast_core::shared::with_stripped_ident(n, |s| s.contains(needle)))
        )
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
        ex_ast_core::shared::with_raw_ident(&seg.ident, |name| {
            name == target
                || (path.segments.len() == 1
                    && ex_ast_core::ast::alias_resolves_to(name, target, aliases))
        })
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
                matches!(arg, GenericArgument::Type(inner) if type_mentions_any_ident_with_aliases(inner, targets, aliases))
            })
        } else {
            false
        }
    })
}

mod session_impl;
pub(super) use session_impl::audit_session_and_actor_impl;
