//! استبدال معاملات الأنواع العامة (`type Alias<T> = Vec<T>`) بعمق محدود وتكلفة صفرية عند غياب الاستبدال.

use std::borrow::Cow;
use std::collections::HashMap;

use syn::{GenericArgument, PathArguments, ReturnType, Type, TypeParamBound};

use crate::shared::strip_raw_ident;

const MAX_SUBST_DEPTH: usize = 16;

/// يستبدل معاملات النوع العام داخل `ty` وفق خريطة `subst` بعمق محدود.
/// يعيد `Cow::Borrowed(ty)` دون أي تخصيص على الكومة إذا لم يحدث أي استبدال.
pub(super) fn substitute_type_params<'a>(
    ty: &'a Type,
    subst: &HashMap<&str, &Type>,
    depth: usize,
) -> Cow<'a, Type> {
    if depth >= MAX_SUBST_DEPTH || subst.is_empty() {
        return Cow::Borrowed(ty);
    }
    match ty {
        Type::Path(tp) => substitute_type_path(ty, tp, subst, depth),
        Type::Reference(tr) => match substitute_type_params(&tr.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => {
                let mut out = tr.clone();
                *out.elem = elem;
                Cow::Owned(Type::Reference(out))
            }
        },
        Type::Slice(ts) => match substitute_type_params(&ts.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => {
                let mut out = ts.clone();
                *out.elem = elem;
                Cow::Owned(Type::Slice(out))
            }
        },
        Type::Array(ta) => match substitute_type_params(&ta.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => {
                let mut out = ta.clone();
                *out.elem = elem;
                Cow::Owned(Type::Array(out))
            }
        },
        Type::Paren(tp) => match substitute_type_params(&tp.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => {
                let mut out = tp.clone();
                *out.elem = elem;
                Cow::Owned(Type::Paren(out))
            }
        },
        Type::Group(tg) => match substitute_type_params(&tg.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => {
                let mut out = tg.clone();
                *out.elem = elem;
                Cow::Owned(Type::Group(out))
            }
        },
        Type::Ptr(tp) => match substitute_type_params(&tp.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => {
                let mut out = tp.clone();
                *out.elem = elem;
                Cow::Owned(Type::Ptr(out))
            }
        },
        Type::Tuple(tt) => {
            let mut changed = false;
            let elems: Vec<Type> = tt
                .elems
                .iter()
                .map(|e| match substitute_type_params(e, subst, depth + 1) {
                    Cow::Borrowed(b) => b.clone(),
                    Cow::Owned(o) => {
                        changed = true;
                        o
                    }
                })
                .collect();
            if !changed {
                return Cow::Borrowed(ty);
            }
            let mut out = tt.clone();
            out.elems = elems.into_iter().collect();
            Cow::Owned(Type::Tuple(out))
        }
        Type::ImplTrait(it) => {
            let mut out = it.clone();
            if substitute_bounds(&mut out.bounds, subst, depth + 1) {
                Cow::Owned(Type::ImplTrait(out))
            } else {
                Cow::Borrowed(ty)
            }
        }
        Type::TraitObject(to) => {
            let mut out = to.clone();
            if substitute_bounds(&mut out.bounds, subst, depth + 1) {
                Cow::Owned(Type::TraitObject(out))
            } else {
                Cow::Borrowed(ty)
            }
        }
        Type::BareFn(bf) => {
            let mut out = bf.clone();
            let mut changed = false;
            for input in &mut out.inputs {
                if let Cow::Owned(new_ty) = substitute_type_params(&input.ty, subst, depth + 1) {
                    input.ty = new_ty;
                    changed = true;
                }
            }
            if let ReturnType::Type(_, ret) = &mut out.output
                && let Cow::Owned(new_ret) = substitute_type_params(ret, subst, depth + 1)
            {
                **ret = new_ret;
                changed = true;
            }
            if changed {
                Cow::Owned(Type::BareFn(out))
            } else {
                Cow::Borrowed(ty)
            }
        }
        _ => Cow::Borrowed(ty),
    }
}

fn substitute_type_path<'a>(
    orig: &'a Type,
    tp: &'a syn::TypePath,
    subst: &HashMap<&str, &Type>,
    depth: usize,
) -> Cow<'a, Type> {
    if tp.qself.is_none()
        && tp.path.leading_colon.is_none()
        && tp.path.segments.len() == 1
        && matches!(tp.path.segments[0].arguments, PathArguments::None)
    {
        let name = strip_raw_ident(&tp.path.segments[0].ident);
        if let Some(&replacement) = subst.get(name.as_str()) {
            return Cow::Owned(replacement.clone());
        }
        return Cow::Borrowed(orig);
    }

    let mut out = tp.clone();
    let mut changed = false;
    if let Some(qself) = &mut out.qself
        && let Cow::Owned(new_ty) = substitute_type_params(&qself.ty, subst, depth + 1)
    {
        *qself.ty = new_ty;
        changed = true;
    }
    if substitute_path_args(&mut out.path, subst, depth + 1) {
        changed = true;
    }
    if changed {
        Cow::Owned(Type::Path(out))
    } else {
        Cow::Borrowed(orig)
    }
}

fn substitute_path_args(path: &mut syn::Path, subst: &HashMap<&str, &Type>, depth: usize) -> bool {
    let mut changed = false;
    for seg in &mut path.segments {
        match &mut seg.arguments {
            PathArguments::AngleBracketed(ab) => {
                for arg in &mut ab.args {
                    match arg {
                        GenericArgument::Type(inner) => {
                            if let Cow::Owned(new_ty) =
                                substitute_type_params(inner, subst, depth + 1)
                            {
                                *inner = new_ty;
                                changed = true;
                            }
                        }
                        GenericArgument::AssocType(assoc) => {
                            if let Cow::Owned(new_ty) =
                                substitute_type_params(&assoc.ty, subst, depth + 1)
                            {
                                assoc.ty = new_ty;
                                changed = true;
                            }
                        }
                        GenericArgument::Constraint(constraint) => {
                            if substitute_bounds(&mut constraint.bounds, subst, depth + 1) {
                                changed = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            PathArguments::Parenthesized(paren) => {
                for input in &mut paren.inputs {
                    if let Cow::Owned(new_ty) = substitute_type_params(input, subst, depth + 1) {
                        *input = new_ty;
                        changed = true;
                    }
                }
                if let ReturnType::Type(_, ret) = &mut paren.output
                    && let Cow::Owned(new_ret) = substitute_type_params(ret, subst, depth + 1)
                {
                    **ret = new_ret;
                    changed = true;
                }
            }
            PathArguments::None => {}
        }
    }
    changed
}

fn substitute_bounds(
    bounds: &mut syn::punctuated::Punctuated<TypeParamBound, syn::Token![+]>,
    subst: &HashMap<&str, &Type>,
    depth: usize,
) -> bool {
    let mut changed = false;
    for bound in bounds.iter_mut() {
        if let TypeParamBound::Trait(tb) = bound
            && substitute_path_args(&mut tb.path, subst, depth + 1)
        {
            changed = true;
        }
    }
    changed
}
