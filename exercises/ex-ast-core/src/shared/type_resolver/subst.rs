//! محوّل الأنواع الكسول الموحّد (`Cow<'t, Type>`) لاستبدال معاملات الأنواع العامة وتوسيع الأسماء المستعارة
//! بعمق محدود وتكلفة تخصيص صفرية عند عدم حدوث أي تغيير.

use std::borrow::Cow;
use std::collections::HashMap;

use syn::punctuated::Punctuated;
use syn::{GenericArgument, PathArguments, ReturnType, Type, TypeParamBound};

use crate::shared::with_stripped_ident;

pub(super) const MAX_SUBST_DEPTH: usize = 16;

/// خطّاف إعادة كتابة مخصّص يُطبَّق على كل `syn::Type` قبل النزول البنيوي إلى مركّباته الفرعية.
pub(super) trait TypeRewriter {
    /// يعيد `Some(new_ty)` عند الاستبدال أو التوسيع، و`None` لمتابعة الاجتياز الكسول لمركّبات النوع.
    fn try_rewrite(&mut self, ty: &Type, depth: usize) -> Option<Type>;
}

/// يحوّل `ty` عوديًا عبر `rewriter` بعمق محدود، ويعيد `Cow::Borrowed(ty)` دون أي تخصيص إذا لم يتغيّر شيء.
pub(super) fn rewrite_type_cow<'t, R: TypeRewriter>(
    ty: &'t Type,
    rewriter: &mut R,
    depth: usize,
) -> Cow<'t, Type> {
    if depth >= MAX_SUBST_DEPTH {
        return Cow::Borrowed(ty);
    }
    if let Some(rewritten) = rewriter.try_rewrite(ty, depth) {
        return Cow::Owned(rewritten);
    }
    match ty {
        Type::Path(tp) => rewrite_type_path(ty, tp, rewriter, depth),
        Type::Reference(tr) => match rewrite_type_cow(&tr.elem, rewriter, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Reference(syn::TypeReference {
                and_token: tr.and_token,
                lifetime: tr.lifetime.clone(),
                mutability: tr.mutability,
                elem: Box::new(elem),
            })),
        },
        Type::Slice(ts) => match rewrite_type_cow(&ts.elem, rewriter, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Slice(syn::TypeSlice {
                bracket_token: ts.bracket_token,
                elem: Box::new(elem),
            })),
        },
        Type::Array(ta) => match rewrite_type_cow(&ta.elem, rewriter, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Array(syn::TypeArray {
                bracket_token: ta.bracket_token,
                elem: Box::new(elem),
                semi_token: ta.semi_token,
                len: ta.len.clone(),
            })),
        },
        Type::Paren(tp) => match rewrite_type_cow(&tp.elem, rewriter, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Paren(syn::TypeParen {
                paren_token: tp.paren_token,
                elem: Box::new(elem),
            })),
        },
        Type::Group(tg) => match rewrite_type_cow(&tg.elem, rewriter, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Group(syn::TypeGroup {
                group_token: tg.group_token,
                elem: Box::new(elem),
            })),
        },
        Type::Ptr(tp) => match rewrite_type_cow(&tp.elem, rewriter, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(ty),
            Cow::Owned(elem) => Cow::Owned(Type::Ptr(syn::TypePtr {
                star_token: tp.star_token,
                const_token: tp.const_token,
                mutability: tp.mutability,
                elem: Box::new(elem),
            })),
        },
        Type::Tuple(tt) => {
            match rewrite_punctuated(&tt.elems, |e| rewrite_type_cow(e, rewriter, depth + 1)) {
                None => Cow::Borrowed(ty),
                Some(elems) => Cow::Owned(Type::Tuple(syn::TypeTuple {
                    paren_token: tt.paren_token,
                    elems,
                })),
            }
        }
        Type::ImplTrait(it) => match rewrite_bounds_cow(&it.bounds, rewriter, depth + 1) {
            None => Cow::Borrowed(ty),
            Some(bounds) => Cow::Owned(Type::ImplTrait(syn::TypeImplTrait {
                impl_token: it.impl_token,
                bounds,
            })),
        },
        Type::TraitObject(to) => match rewrite_bounds_cow(&to.bounds, rewriter, depth + 1) {
            None => Cow::Borrowed(ty),
            Some(bounds) => Cow::Owned(Type::TraitObject(syn::TypeTraitObject {
                dyn_token: to.dyn_token,
                bounds,
            })),
        },
        Type::BareFn(bf) => rewrite_bare_fn(ty, bf, rewriter, depth),
        _ => Cow::Borrowed(ty),
    }
}

fn rewrite_bare_fn<'t, R: TypeRewriter>(
    orig: &'t Type,
    bf: &syn::TypeBareFn,
    rewriter: &mut R,
    depth: usize,
) -> Cow<'t, Type> {
    let new_inputs = rewrite_punctuated(&bf.inputs, |arg| {
        match rewrite_type_cow(&arg.ty, rewriter, depth + 1) {
            Cow::Borrowed(_) => Cow::Borrowed(arg),
            Cow::Owned(new_ty) => Cow::Owned(syn::BareFnArg {
                attrs: arg.attrs.clone(),
                name: arg.name.clone(),
                ty: new_ty,
            }),
        }
    });
    let new_output = rewrite_return_type(&bf.output, rewriter, depth + 1);
    if new_inputs.is_none() && new_output.is_none() {
        return Cow::Borrowed(orig);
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

fn push_cloned_pair<T: Clone, P: Copy>(out: &mut Punctuated<T, P>, val: &T, sep: Option<&P>) {
    out.push_value(val.clone());
    if let Some(p) = sep {
        out.push_punct(*p);
    }
}

fn rewrite_punctuated<'a, T: Clone, P: Copy>(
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

fn rewrite_return_type<R: TypeRewriter>(
    output: &ReturnType,
    rewriter: &mut R,
    depth: usize,
) -> Option<ReturnType> {
    let ReturnType::Type(arrow, ret) = output else {
        return None;
    };
    match rewrite_type_cow(ret, rewriter, depth) {
        Cow::Borrowed(_) => None,
        Cow::Owned(new_ret) => Some(ReturnType::Type(*arrow, Box::new(new_ret))),
    }
}

fn rewrite_type_path<'t, R: TypeRewriter>(
    orig: &'t Type,
    tp: &'t syn::TypePath,
    rewriter: &mut R,
    depth: usize,
) -> Cow<'t, Type> {
    let new_qself =
        tp.qself
            .as_ref()
            .and_then(|qs| match rewrite_type_cow(&qs.ty, rewriter, depth + 1) {
                Cow::Borrowed(_) => None,
                Cow::Owned(new_ty) => Some(syn::QSelf {
                    lt_token: qs.lt_token,
                    ty: Box::new(new_ty),
                    position: qs.position,
                    as_token: qs.as_token,
                    gt_token: qs.gt_token,
                }),
            });
    let new_path = rewrite_path_cow(&tp.path, rewriter, depth + 1);
    if new_qself.is_none() && new_path.is_none() {
        return Cow::Borrowed(orig);
    }
    Cow::Owned(Type::Path(syn::TypePath {
        qself: new_qself.or_else(|| tp.qself.clone()),
        path: new_path.unwrap_or_else(|| tp.path.clone()),
    }))
}

fn rewrite_path_cow<R: TypeRewriter>(
    path: &syn::Path,
    rewriter: &mut R,
    depth: usize,
) -> Option<syn::Path> {
    if depth >= MAX_SUBST_DEPTH {
        return None;
    }
    let segments = rewrite_punctuated(&path.segments, |seg| {
        match rewrite_path_args_cow(&seg.arguments, rewriter, depth) {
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

fn rewrite_path_args_cow<R: TypeRewriter>(
    arguments: &PathArguments,
    rewriter: &mut R,
    depth: usize,
) -> Option<PathArguments> {
    match arguments {
        PathArguments::AngleBracketed(ab) => {
            let args = rewrite_punctuated(&ab.args, |arg| match arg {
                GenericArgument::Type(inner) => {
                    match rewrite_type_cow(inner, rewriter, depth + 1) {
                        Cow::Borrowed(_) => Cow::Borrowed(arg),
                        Cow::Owned(new_ty) => Cow::Owned(GenericArgument::Type(new_ty)),
                    }
                }
                GenericArgument::AssocType(assoc) => {
                    match rewrite_type_cow(&assoc.ty, rewriter, depth + 1) {
                        Cow::Borrowed(_) => Cow::Borrowed(arg),
                        Cow::Owned(new_ty) => {
                            Cow::Owned(GenericArgument::AssocType(syn::AssocType {
                                ident: assoc.ident.clone(),
                                generics: assoc.generics.clone(),
                                eq_token: assoc.eq_token,
                                ty: new_ty,
                            }))
                        }
                    }
                }
                GenericArgument::Constraint(constraint) => {
                    match rewrite_bounds_cow(&constraint.bounds, rewriter, depth + 1) {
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
            let new_inputs = rewrite_punctuated(&paren.inputs, |input| {
                rewrite_type_cow(input, rewriter, depth + 1)
            });
            let new_output = rewrite_return_type(&paren.output, rewriter, depth + 1);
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

fn rewrite_bounds_cow<R: TypeRewriter>(
    bounds: &Punctuated<TypeParamBound, syn::Token![+]>,
    rewriter: &mut R,
    depth: usize,
) -> Option<Punctuated<TypeParamBound, syn::Token![+]>> {
    if depth >= MAX_SUBST_DEPTH {
        return None;
    }
    rewrite_punctuated(bounds, |bound| match bound {
        TypeParamBound::Trait(tb) => match rewrite_path_cow(&tb.path, rewriter, depth + 1) {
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

struct ParamSubstRewriter<'m, 'k, 'v> {
    subst: &'m HashMap<&'k str, Cow<'v, Type>>,
}

impl TypeRewriter for ParamSubstRewriter<'_, '_, '_> {
    fn try_rewrite(&mut self, ty: &Type, _depth: usize) -> Option<Type> {
        let Type::Path(tp) = ty else {
            return None;
        };
        if tp.qself.is_none()
            && tp.path.leading_colon.is_none()
            && tp.path.segments.len() == 1
            && let Some(seg) = tp.path.segments.first()
            && matches!(seg.arguments, PathArguments::None)
        {
            return with_stripped_ident(&seg.ident, |name| {
                self.subst.get(name).map(|rep| rep.as_ref().clone())
            });
        }
        None
    }
}

/// يستبدل معاملات النوع العام داخل `ty` وفق خريطة `subst` بعمق محدود.
/// يعيد `Cow::Borrowed(ty)` دون أي تخصيص على الكومة إذا لم يحدث أي استبدال.
pub(super) fn substitute_type_params<'a>(
    ty: &'a Type,
    subst: &HashMap<&str, Cow<'_, Type>>,
    depth: usize,
) -> Cow<'a, Type> {
    if subst.is_empty() {
        return Cow::Borrowed(ty);
    }
    let mut rewriter = ParamSubstRewriter { subst };
    rewrite_type_cow(ty, &mut rewriter, depth)
}
