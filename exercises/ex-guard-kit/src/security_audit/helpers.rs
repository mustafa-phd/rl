//! وحدة فرعية مستخرجة من `mod.rs` للحفاظ على حدّ 600 سطر.

use super::*;

pub(super) fn visit_type_aliases_in_items(items: &[Item], f: &mut impl FnMut(&syn::ItemType)) {
    for item in items {
        match item {
            Item::Type(ta) => f(ta),
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    visit_type_aliases_in_items(inner, f);
                }
            }
            Item::Fn(func) => {
                for stmt in &func.block.stmts {
                    if let Stmt::Item(it) = stmt {
                        visit_type_aliases_in_items(std::slice::from_ref(it), f);
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Shared AST helpers (zero Visit impls)
// ---------------------------------------------------------------------------

pub(super) fn visit_structs_in_items(items: &[Item], f: &mut impl FnMut(&ItemStruct)) {
    for item in items {
        match item {
            Item::Struct(st) => f(st),
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    visit_structs_in_items(inner, f);
                }
            }
            Item::Fn(func) => visit_structs_in_block(&func.block, f),
            _ => {}
        }
    }
}

pub(super) fn visit_structs_in_block(block: &Block, f: &mut impl FnMut(&ItemStruct)) {
    for stmt in &block.stmts {
        if let Stmt::Item(item) = stmt {
            visit_structs_in_items(std::slice::from_ref(item), f);
        }
    }
}

pub(super) fn visit_impls_in_items(items: &[Item], f: &mut impl FnMut(&ItemImpl)) {
    for item in items {
        match item {
            Item::Impl(imp) => f(imp),
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    visit_impls_in_items(inner, f);
                }
            }
            Item::Fn(func) => {
                for stmt in &func.block.stmts {
                    if let Stmt::Item(it) = stmt {
                        visit_impls_in_items(std::slice::from_ref(it), f);
                    }
                }
            }
            _ => {}
        }
    }
}

pub(super) fn visit_all_fn_sigs(items: &[Item], f: &mut impl FnMut(&syn::Signature)) {
    for item in items {
        match item {
            Item::Fn(ItemFn { sig, block, .. }) => {
                f(sig);
                for stmt in &block.stmts {
                    if let Stmt::Item(it) = stmt {
                        visit_all_fn_sigs(std::slice::from_ref(it), f);
                    }
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        f(&m.sig);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti {
                        f(&m.sig);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    visit_all_fn_sigs(inner, f);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn impl_is_from_request_parts(imp: &ItemImpl) -> bool {
    imp.trait_.as_ref().is_some_and(|(_, path, _)| {
        path.segments
            .last()
            .is_some_and(|s| s.ident == "FromRequestParts")
    })
}

pub(super) fn last_type_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Group(g) => last_type_ident(&g.elem),
        Type::Paren(p) => last_type_ident(&p.elem),
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

pub(super) fn type_is_ident_resolved(
    ty: &Type,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    match ty {
        Type::Group(g) => type_is_ident_resolved(&g.elem, target, aliases),
        Type::Paren(p) => type_is_ident_resolved(&p.elem, target, aliases),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            let name = seg.ident.to_string();
            name == target
                || (tp.path.segments.len() == 1
                    && crate::ast::alias_resolves_to(&name, target, aliases))
        }),
        _ => false,
    }
}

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
                    && crate::ast::alias_resolves_to(&name, "Vec", aliases)))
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
                    && crate::ast::alias_resolves_to(&name, "RefCell", aliases));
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
        "pass_primary" | "elevate" | "verify_mfa" | "grant_admin" | "authenticate"
    ) || name.starts_with("pass_primary_")
        || name.starts_with("elevate_")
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
) -> bool {
    inputs.iter().any(|arg| {
        matches!(arg, FnArg::Typed(pt) if type_mentions_any_ident(&pt.ty, VERIFIER_PARAM_TYPES))
    })
}

pub(super) fn type_mentions_any_ident(ty: &Type, targets: &[&str]) -> bool {
    match ty {
        Type::Group(g) => type_mentions_any_ident(&g.elem, targets),
        Type::Paren(p) => type_mentions_any_ident(&p.elem, targets),
        Type::Reference(r) => type_mentions_any_ident(&r.elem, targets),
        Type::ImplTrait(it) => it.bounds.iter().any(|b| match b {
            syn::TypeParamBound::Trait(tb) => tb
                .path
                .segments
                .last()
                .is_some_and(|s| targets.contains(&s.ident.to_string().as_str())),
            _ => false,
        }),
        Type::TraitObject(to) => to.bounds.iter().any(|b| match b {
            syn::TypeParamBound::Trait(tb) => tb
                .path
                .segments
                .last()
                .is_some_and(|s| targets.contains(&s.ident.to_string().as_str())),
            _ => false,
        }),
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            targets.contains(&seg.ident.to_string().as_str())
                || match &seg.arguments {
                    PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| {
                        matches!(arg, GenericArgument::Type(inner) if type_mentions_any_ident(inner, targets))
                    }),
                    _ => false,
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
        matches!(arg, GenericArgument::Type(inner) if last_type_ident(inner).is_some_and(|n| n.contains(needle)))
    })
}
