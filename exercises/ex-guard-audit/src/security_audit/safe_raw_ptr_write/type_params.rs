//! فحص معاملات الدوال والمعاملات العامة المحيطة (`impl` / `trait`) للبحث عن المؤشرات الخام.

use std::collections::HashSet;

use ex_ast_core::ast::collect_pat_idents;
use ex_ast_core::shared::{LocalTypeResolver, strip_raw_ident, unwrap_type_parens_groups};
use syn::{FnArg, GenericArgument, PathArguments, ReturnType, Type, TypeParamBound};

fn bound_contains_raw_ptr(
    bound: &TypeParamBound,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    let TypeParamBound::Trait(tb) = bound else {
        return false;
    };
    tb.path.segments.iter().any(|seg| match &seg.arguments {
        PathArguments::None => false,
        PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
            GenericArgument::Type(t) => type_contains_raw_ptr(t, resolver, visiting),
            GenericArgument::AssocType(at) => type_contains_raw_ptr(&at.ty, resolver, visiting),
            _ => false,
        }),
        PathArguments::Parenthesized(p) => {
            p.inputs
                .iter()
                .any(|t| type_contains_raw_ptr(t, resolver, visiting))
                || matches!(
                    &p.output,
                    ReturnType::Type(_, ret) if type_contains_raw_ptr(ret, resolver, visiting)
                )
        }
    })
}

fn type_contains_raw_ptr(
    ty: &Type,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    resolver.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
        Type::Ptr(_) => true,
        Type::Reference(r) => type_contains_raw_ptr(&r.elem, resolver, v),
        Type::Slice(s) => type_contains_raw_ptr(&s.elem, resolver, v),
        Type::Array(a) => type_contains_raw_ptr(&a.elem, resolver, v),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_raw_ptr(e, resolver, v)),
        Type::BareFn(bf) => {
            bf.inputs
                .iter()
                .any(|a| type_contains_raw_ptr(&a.ty, resolver, v))
                || matches!(
                    &bf.output,
                    ReturnType::Type(_, ret) if type_contains_raw_ptr(ret, resolver, v)
                )
        }
        Type::ImplTrait(it) => it
            .bounds
            .iter()
            .any(|b| bound_contains_raw_ptr(b, resolver, v)),
        Type::TraitObject(to) => to
            .bounds
            .iter()
            .any(|b| bound_contains_raw_ptr(b, resolver, v)),
        Type::Path(tp) => {
            if resolver.qself_matches(tp, v, &mut |q, qv| type_contains_raw_ptr(q, resolver, qv)) {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                strip_raw_ident(&seg.ident) == "NonNull"
                    || match &seg.arguments {
                        PathArguments::None => false,
                        PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                            GenericArgument::Type(arg_ty) => {
                                type_contains_raw_ptr(arg_ty, resolver, v)
                            }
                            GenericArgument::AssocType(at) => {
                                type_contains_raw_ptr(&at.ty, resolver, v)
                            }
                            _ => false,
                        }),
                        PathArguments::Parenthesized(p) => {
                            p.inputs.iter().any(|t| type_contains_raw_ptr(t, resolver, v))
                                || matches!(
                                    &p.output,
                                    ReturnType::Type(_, ret) if type_contains_raw_ptr(ret, resolver, v)
                                )
                        }
                    }
            })
        }
        _ => false,
    })
}

fn collect_raw_ptr_generic_params(
    generics: &syn::Generics,
    resolver: &LocalTypeResolver<'_>,
    out: &mut HashSet<String>,
) {
    for param in &generics.params {
        if let syn::GenericParam::Type(tp) = param {
            let mut visiting = HashSet::new();
            let has_ptr = tp
                .default
                .as_ref()
                .is_some_and(|d| type_contains_raw_ptr(d, resolver, &mut visiting))
                || tp
                    .bounds
                    .iter()
                    .any(|b| bound_contains_raw_ptr(b, resolver, &mut visiting));
            if has_ptr {
                out.insert(strip_raw_ident(&tp.ident));
            }
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let syn::WherePredicate::Type(pt) = pred {
                let mut visiting = HashSet::new();
                let bounds_have_ptr = pt
                    .bounds
                    .iter()
                    .any(|b| bound_contains_raw_ptr(b, resolver, &mut visiting));
                if bounds_have_ptr
                    && let Type::Path(tp) = unwrap_type_parens_groups(&pt.bounded_ty)
                    && tp.qself.is_none()
                    && let Some(id) = tp.path.get_ident()
                {
                    out.insert(strip_raw_ident(id));
                }
            }
        }
    }
}

fn type_mentions_any_param(ty: &Type, params: &HashSet<String>) -> bool {
    if params.is_empty() {
        return false;
    }
    match unwrap_type_parens_groups(ty) {
        Type::Reference(r) => type_mentions_any_param(&r.elem, params),
        Type::Slice(s) => type_mentions_any_param(&s.elem, params),
        Type::Array(a) => type_mentions_any_param(&a.elem, params),
        Type::Tuple(t) => t.elems.iter().any(|e| type_mentions_any_param(e, params)),
        Type::Path(tp) => {
            if tp.qself.is_none()
                && let Some(id) = tp.path.get_ident()
                && params.contains(&strip_raw_ident(id))
            {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                matches!(
                    &seg.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|a| matches!(a, GenericArgument::Type(t) if type_mentions_any_param(t, params)))
                )
            })
        }
        _ => false,
    }
}

pub(super) fn sig_raw_ptr_params(
    sig: &syn::Signature,
    enclosing: &[&syn::Generics],
    resolver: &LocalTypeResolver<'_>,
) -> Vec<String> {
    let mut generic_ptr_params = HashSet::new();
    collect_raw_ptr_generic_params(&sig.generics, resolver, &mut generic_ptr_params);
    for g in enclosing {
        collect_raw_ptr_generic_params(g, resolver, &mut generic_ptr_params);
    }
    let mut tainted = Vec::new();
    for arg in &sig.inputs {
        match arg {
            FnArg::Typed(pt) => {
                let mut visiting = HashSet::new();
                if type_contains_raw_ptr(&pt.ty, resolver, &mut visiting)
                    || type_mentions_any_param(&pt.ty, &generic_ptr_params)
                {
                    collect_pat_idents(&pt.pat, &mut tainted);
                }
            }
            FnArg::Receiver(r) => {
                let mut visiting = HashSet::new();
                if type_contains_raw_ptr(&r.ty, resolver, &mut visiting) {
                    tainted.push("self".to_owned());
                }
            }
        }
    }
    tainted
}
