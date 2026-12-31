//! فحص معاملات الدوال والمعاملات العامة المحيطة (`impl` / `trait`) للبحث عن المؤشرات الخام
//! عبر `crate::security::pointer::TypeCapabilityScanner`.

use std::collections::HashSet;

use crate::security::pointer::{TypeCapabilityScanner, TypeResolutionCtx};
use ex_ast_core::ast::collect_pat_idents;
use ex_ast_core::shared::{
    LocalTypeResolver, ident_in_stripped_string_set, ident_to_owned_stripped,
    unwrap_type_parens_groups,
};
use syn::{FnArg, GenericArgument, PathArguments, Type};

fn collect_raw_ptr_generic_params(
    generics: &syn::Generics,
    type_ctx: TypeResolutionCtx<'_>,
    scanner: &TypeCapabilityScanner<'_>,
    out: &mut HashSet<String>,
) {
    for param in &generics.params {
        if let syn::GenericParam::Type(tp) = param {
            let has_ptr = tp
                .default
                .as_ref()
                .is_some_and(|d| scanner.type_contains_raw_ptr_in_ctx(d, type_ctx))
                || tp
                    .bounds
                    .iter()
                    .any(|b| scanner.bound_contains_raw_ptr_in_ctx(b, type_ctx));
            if has_ptr {
                out.insert(ident_to_owned_stripped(&tp.ident));
            }
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let syn::WherePredicate::Type(pt) = pred {
                let bounds_have_ptr = pt
                    .bounds
                    .iter()
                    .any(|b| scanner.bound_contains_raw_ptr_in_ctx(b, type_ctx));
                if bounds_have_ptr
                    && let Type::Path(tp) = unwrap_type_parens_groups(&pt.bounded_ty)
                    && tp.qself.is_none()
                    && let Some(id) = tp.path.get_ident()
                {
                    out.insert(ident_to_owned_stripped(id));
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
                && ident_in_stripped_string_set(id, params)
            {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                matches!(
                    &seg.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|a| {
                            matches!(a, GenericArgument::Type(t) if type_mentions_any_param(t, params))
                        })
                )
            })
        }
        _ => false,
    }
}

pub(super) fn struct_raw_ptr_fields_are_private(
    st: &syn::ItemStruct,
    mod_path: &[String],
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    let scanner = TypeCapabilityScanner::new(resolver);
    st.fields.iter().all(|f| {
        matches!(f.vis, syn::Visibility::Inherited)
            || !scanner.type_contains_raw_ptr(&f.ty, mod_path)
    })
}

pub(super) fn sig_raw_ptr_params(
    sig: &syn::Signature,
    enclosing: &[&syn::Generics],
    type_ctx: TypeResolutionCtx<'_>,
    resolver: &LocalTypeResolver<'_>,
    exempt_receiver: bool,
) -> Vec<String> {
    let scanner = TypeCapabilityScanner::new(resolver);
    let mut generic_ptr_params = HashSet::new();
    collect_raw_ptr_generic_params(&sig.generics, type_ctx, &scanner, &mut generic_ptr_params);
    for g in enclosing {
        collect_raw_ptr_generic_params(g, type_ctx, &scanner, &mut generic_ptr_params);
    }
    let mut tainted = Vec::new();
    for arg in &sig.inputs {
        match arg {
            FnArg::Typed(pt) => {
                if scanner.type_contains_raw_ptr_in_ctx(&pt.ty, type_ctx)
                    || type_mentions_any_param(&pt.ty, &generic_ptr_params)
                {
                    collect_pat_idents(&pt.pat, &mut tainted);
                }
            }
            FnArg::Receiver(r) => {
                if !exempt_receiver && scanner.type_contains_raw_ptr_in_ctx(&r.ty, type_ctx) {
                    tainted.push("self".to_owned());
                }
            }
        }
    }
    tainted
}
