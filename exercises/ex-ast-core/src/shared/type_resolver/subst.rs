//! استبدال معاملات الأنواع العامة (`type Alias<T> = Vec<T>`) بعمق محدود وتكلفة صفرية عند غياب الاستبدال.

use std::borrow::Cow;
use std::collections::HashMap;

use syn::punctuated::Punctuated;
use syn::{GenericArgument, PathArguments, ReturnType, Type, TypeParamBound};

use crate::shared::strip_raw_ident;

pub(super) const MAX_SUBST_DEPTH: usize = 16;

/// يستبدل معاملات النوع العام داخل `ty` وفق خريطة `subst` بعمق محدود.
/// يعيد `Cow::Borrowed(ty)` دون أي تخصيص على الكومة إذا لم يحدث أي استبدال.
pub(super) fn substitute_type_params<'a>(
    ty: &'a Type,
    subst: &HashMap<&str, Cow<'_, Type>>,
    depth: usize,
) -> Cow<'a, Type> {
    if depth >= MAX_SUBST_DEPTH || subst.is_empty() {
        return Cow::Borrowed(ty);
    }
    match ty {
        Type::Path(tp) => substitute_type_path(ty, tp, subst, depth),
        Type::Reference(tr) => match substitute_type_params(&tr.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Reference(syn::TypeReference {
                and_token: tr.and_token,
                lifetime: tr.lifetime.clone(),
                mutability: tr.mutability,
                elem: Box::new(elem),
            })),
        },
        Type::Slice(ts) => match substitute_type_params(&ts.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Slice(syn::TypeSlice {
                bracket_token: ts.bracket_token,
                elem: Box::new(elem),
            })),
        },
        Type::Array(ta) => match substitute_type_params(&ta.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Array(syn::TypeArray {
                bracket_token: ta.bracket_token,
                elem: Box::new(elem),
                semi_token: ta.semi_token,
                len: ta.len.clone(),
            })),
        },
        Type::Paren(tp) => match substitute_type_params(&tp.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Paren(syn::TypeParen {
                paren_token: tp.paren_token,
                elem: Box::new(elem),
            })),
        },
        Type::Group(tg) => match substitute_type_params(&tg.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Group(syn::TypeGroup {
                group_token: tg.group_token,
                elem: Box::new(elem),
            })),
        },
        Type::Ptr(tp) => match substitute_type_params(&tp.elem, subst, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Ptr(syn::TypePtr {
                star_token: tp.star_token,
                const_token: tp.const_token,
                mutability: tp.mutability,
                elem: Box::new(elem),
            })),
        },
        Type::Tuple(tt) => {
            match substitute_punctuated(&tt.elems, |e| substitute_type_params(e, subst, depth + 1))
            {
                None => Cow::Borrowed(ty),
                Some(elems) => Cow::Owned(Type::Tuple(syn::TypeTuple {
                    paren_token: tt.paren_token,
                    elems,
                })),
            }
        }
        Type::ImplTrait(it) => match substitute_bounds_cow(&it.bounds, subst, depth + 1) {
            None => Cow::Borrowed(ty),
            Some(bounds) => Cow::Owned(Type::ImplTrait(syn::TypeImplTrait {
                impl_token: it.impl_token,
                bounds,
            })),
        },
        Type::TraitObject(to) => match substitute_bounds_cow(&to.bounds, subst, depth + 1) {
            None => Cow::Borrowed(ty),
            Some(bounds) => Cow::Owned(Type::TraitObject(syn::TypeTraitObject {
                dyn_token: to.dyn_token,
                bounds,
            })),
        },
        Type::BareFn(bf) => {
            let new_inputs =
                substitute_punctuated(&bf.inputs, |arg| {
                    match substitute_type_params(&arg.ty, subst, depth + 1) {
                        Cow::Borrowed(_) => Cow::Borrowed(arg),
                        Cow::Owned(new_ty) => Cow::Owned(syn::BareFnArg {
                            attrs: arg.attrs.clone(),
                            name: arg.name.clone(),
                            ty: new_ty,
                        }),
                    }
                });
            let new_output = substitute_return_type(&bf.output, subst, depth + 1);
            if new_inputs.is_none() && new_output.is_none() {
                return Cow::Borrowed(ty);
            }
            Cow::Owned(Type::BareFn(syn::TypeBareFn {
                lifetimes: bf.lifetimes.clone(),
                unsafety: bf.unsafety,
                abi: bf.abi.clone(),
                fn_token: bf.fn_token,
                paren_token: bf.paren_token,
                inputs: new_inputs.unwrap_or_else(|| bf.inputs.clone()),
                variadic: bf.variadic.clone(),
                output: new_output.unwrap_or_else(|| bf.output.clone()),
            }))
        }
        _ => Cow::Borrowed(ty),
    }
}

fn push_cloned_pair<T: Clone, P: Copy>(out: &mut Punctuated<T, P>, val: &T, sep: Option<&P>) {
    out.push_value(val.clone());
    if let Some(p) = sep {
        out.push_punct(*p);
    }
}

fn substitute_punctuated<'a, T: Clone, P: Copy>(
    punct: &'a Punctuated<T, P>,
    mut f: impl FnMut(&'a T) -> Cow<'a, T>,
) -> Option<Punctuated<T, P>> {
    let mut out: Option<Punctuated<T, P>> = None;
    for (idx, pair) in punct.pairs().enumerate() {
        let (val, sep) = pair.into_tuple();
        match f(val) {
            Cow::Borrowed(_) => {
                if let Some(ref mut acc) = out {
                    push_cloned_pair(acc, val, sep);
                }
            }
            Cow::Owned(new_val) => {
                let acc = out.get_or_insert_with(|| {
                    let mut built = Punctuated::new();
                    for prev in punct.pairs().take(idx) {
                        let (pval, psep) = prev.into_tuple();
                        push_cloned_pair(&mut built, pval, psep);
                    }
                    built
                });
                acc.push_value(new_val);
                if let Some(p) = sep {
                    acc.push_punct(*p);
                }
            }
        }
    }
    out
}

fn substitute_return_type(
    output: &ReturnType,
    subst: &HashMap<&str, Cow<'_, Type>>,
    depth: usize,
) -> Option<ReturnType> {
    let ReturnType::Type(arrow, ret) = output else {
        return None;
    };
    match substitute_type_params(ret, subst, depth) {
        Cow::Borrowed(_) => None,
        Cow::Owned(new_ret) => Some(ReturnType::Type(*arrow, Box::new(new_ret))),
    }
}

fn substitute_type_path<'a>(
    orig: &'a Type,
    tp: &'a syn::TypePath,
    subst: &HashMap<&str, Cow<'_, Type>>,
    depth: usize,
) -> Cow<'a, Type> {
    if tp.qself.is_none()
        && tp.path.leading_colon.is_none()
        && tp.path.segments.len() == 1
        && matches!(tp.path.segments[0].arguments, PathArguments::None)
    {
        let name = strip_raw_ident(&tp.path.segments[0].ident);
        if let Some(replacement) = subst.get(name.as_str()) {
            return Cow::Owned(replacement.as_ref().clone());
        }
        return Cow::Borrowed(orig);
    }

    let new_qself =
        tp.qself.as_ref().and_then(
            |qs| match substitute_type_params(&qs.ty, subst, depth + 1) {
                Cow::Borrowed(_) => None,
                Cow::Owned(new_ty) => Some(syn::QSelf {
                    lt_token: qs.lt_token,
                    ty: Box::new(new_ty),
                    position: qs.position,
                    as_token: qs.as_token,
                    gt_token: qs.gt_token,
                }),
            },
        );
    let new_path = substitute_path_cow(&tp.path, subst, depth + 1);
    if new_qself.is_none() && new_path.is_none() {
        return Cow::Borrowed(orig);
    }
    Cow::Owned(Type::Path(syn::TypePath {
        qself: new_qself.or_else(|| tp.qself.clone()),
        path: new_path.unwrap_or_else(|| tp.path.clone()),
    }))
}

fn substitute_path_cow(
    path: &syn::Path,
    subst: &HashMap<&str, Cow<'_, Type>>,
    depth: usize,
) -> Option<syn::Path> {
    if depth >= MAX_SUBST_DEPTH {
        return None;
    }
    let segments = substitute_punctuated(&path.segments, |seg| {
        match substitute_path_args_cow(&seg.arguments, subst, depth) {
            None => Cow::Borrowed(seg),
            Some(arguments) => Cow::Owned(syn::PathSegment {
                ident: seg.ident.clone(),
                arguments,
            }),
        }
    })?;
    Some(syn::Path {
        leading_colon: path.leading_colon,
        segments,
    })
}

fn substitute_path_args_cow(
    arguments: &PathArguments,
    subst: &HashMap<&str, Cow<'_, Type>>,
    depth: usize,
) -> Option<PathArguments> {
    match arguments {
        PathArguments::AngleBracketed(ab) => {
            let args = substitute_punctuated(&ab.args, |arg| match arg {
                GenericArgument::Type(inner) => {
                    match substitute_type_params(inner, subst, depth + 1) {
                        Cow::Borrowed(_) => Cow::Borrowed(arg),
                        Cow::Owned(new_ty) => Cow::Owned(GenericArgument::Type(new_ty)),
                    }
                }
                GenericArgument::AssocType(assoc) => {
                    match substitute_type_params(&assoc.ty, subst, depth + 1) {
                        Cow::Borrowed(_) => Cow::Borrowed(arg),
                        Cow::Owned(new_ty) => Cow::Owned(GenericArgument::AssocType(
                            syn::AssocType {
                                ident: assoc.ident.clone(),
                                generics: assoc.generics.clone(),
                                eq_token: assoc.eq_token,
                                ty: new_ty,
                            },
                        )),
                    }
                }
                GenericArgument::Constraint(constraint) => {
                    match substitute_bounds_cow(&constraint.bounds, subst, depth + 1) {
                        None => Cow::Borrowed(arg),
                        Some(bounds) => Cow::Owned(GenericArgument::Constraint(syn::Constraint {
                            ident: constraint.ident.clone(),
                            generics: constraint.generics.clone(),
                            colon_token: constraint.colon_token,
                            bounds,
                        })),
                    }
                }
                _ => Cow::Borrowed(arg),
            })?;
            Some(PathArguments::AngleBracketed(
                syn::AngleBracketedGenericArguments {
                    colon2_token: ab.colon2_token,
                    lt_token: ab.lt_token,
                    args,
                    gt_token: ab.gt_token,
                },
            ))
        }
        PathArguments::Parenthesized(paren) => {
            let new_inputs = substitute_punctuated(&paren.inputs, |input| {
                substitute_type_params(input, subst, depth + 1)
            });
            let new_output = substitute_return_type(&paren.output, subst, depth + 1);
            if new_inputs.is_none() && new_output.is_none() {
                return None;
            }
            Some(PathArguments::Parenthesized(
                syn::ParenthesizedGenericArguments {
                    paren_token: paren.paren_token,
                    inputs: new_inputs.unwrap_or_else(|| paren.inputs.clone()),
                    output: new_output.unwrap_or_else(|| paren.output.clone()),
                },
            ))
        }
        PathArguments::None => None,
    }
}

fn substitute_bounds_cow(
    bounds: &Punctuated<TypeParamBound, syn::Token![+]>,
    subst: &HashMap<&str, Cow<'_, Type>>,
    depth: usize,
) -> Option<Punctuated<TypeParamBound, syn::Token![+]>> {
    if depth >= MAX_SUBST_DEPTH {
        return None;
    }
    substitute_punctuated(bounds, |bound| match bound {
        TypeParamBound::Trait(tb) => match substitute_path_cow(&tb.path, subst, depth + 1) {
            None => Cow::Borrowed(bound),
            Some(path) => Cow::Owned(TypeParamBound::Trait(syn::TraitBound {
                paren_token: tb.paren_token,
                modifier: tb.modifier,
                lifetimes: tb.lifetimes.clone(),
                path,
            })),
        },
        _ => Cow::Borrowed(bound),
    })
}

#[cfg(all(test, any(feature = "quote-display", feature = "verifier-audit")))]
mod tests {
    use super::*;
    use quote::ToTokens;

    fn parse_ty(src: &str) -> Type {
        syn::parse_str(src).expect("valid Rust type")
    }

    #[test]
    fn no_substitution_returns_borrowed_for_all_compound_variants() {
        let replacement = parse_ty("u64");
        let subst = HashMap::from([("T", Cow::Borrowed(&replacement))]);

        let cases = [
            "Vec<String>",
            "std::collections::HashMap<String, Vec<u8>>",
            "<String as Iterator>::Item",
            "impl Fn(u8, String) -> bool",
            "(u8, String, Option<bool>)",
            "()",
            "impl Iterator<Item = u8> + Send",
            "dyn Fn(u8) -> String + Sync",
            "fn(u8, &str) -> Option<bool>",
        ];

        for src in cases {
            let ty = parse_ty(src);
            let out = substitute_type_params(&ty, &subst, 0);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "expected Cow::Borrowed for `{src}` when `T` does not appear"
            );
        }
    }

    #[test]
    fn matching_substitution_returns_owned_with_replaced_types() {
        let replacement = parse_ty("u64");
        let subst = HashMap::from([("T", Cow::Borrowed(&replacement))]);

        let cases = [
            ("Vec<T>", "Vec < u64 >"),
            ("<T as Iterator>::Item", "< u64 as Iterator > :: Item"),
            ("(u8, T, bool)", "(u8 , u64 , bool)"),
            (
                "impl Iterator<Item = T> + Send",
                "impl Iterator < Item = u64 > + Send",
            ),
            ("dyn Fn(T) -> bool + Sync", "dyn Fn (u64) -> bool + Sync"),
            ("fn(u8, T) -> Option<T>", "fn (u8 , u64) -> Option < u64 >"),
        ];

        for (src, expected) in cases {
            let ty = parse_ty(src);
            let out = substitute_type_params(&ty, &subst, 0);
            assert!(
                matches!(out, Cow::Owned(_)),
                "expected Cow::Owned for `{src}` when `T` is substituted"
            );
            assert_eq!(out.to_token_stream().to_string(), expected);
        }
    }
}
