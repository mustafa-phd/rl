//! توسيع الأسماء المستعارة عوديًا عبر جميع بدائل `syn::Type` داخل معاملات الأنواع العامة.

use std::borrow::Cow;
use std::collections::HashSet;

use syn::{BareFnArg, GenericArgument, PathArguments, QSelf, ReturnType, Type, TypeParamBound};

use super::scope::AliasScope;
use super::subst::MAX_SUBST_DEPTH;

impl<'a> AliasScope<'a> {
    pub(super) fn expand_aliases_in_arg<'t>(
        &self,
        ty: &'t Type,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Cow<'t, Type> {
        if depth >= MAX_SUBST_DEPTH {
            return Cow::Borrowed(ty);
        }
        if let Some((id, def_mod_path, expanded)) =
            self.expand_alias_type(ty, mod_path, allow_multi_segment, visiting, depth)
        {
            let fully = self
                .expand_aliases_in_arg(
                    expanded.as_ref(),
                    def_mod_path,
                    allow_multi_segment,
                    visiting,
                    depth + 1,
                )
                .into_owned();
            visiting.remove(&id);
            return Cow::Owned(fully);
        }
        let next = depth + 1;
        match ty {
            Type::Array(ta) => self.map_single_elem(
                ty,
                &ta.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                next,
                |elem| {
                    Type::Array(syn::TypeArray {
                        bracket_token: ta.bracket_token,
                        elem,
                        semi_token: ta.semi_token,
                        len: ta.len.clone(),
                    })
                },
            ),
            Type::Reference(tr) => self.map_single_elem(
                ty,
                &tr.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                next,
                |elem| {
                    Type::Reference(syn::TypeReference {
                        and_token: tr.and_token,
                        lifetime: tr.lifetime.clone(),
                        mutability: tr.mutability,
                        elem,
                    })
                },
            ),
            Type::Ptr(tp) => self.map_single_elem(
                ty,
                &tp.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                next,
                |elem| {
                    Type::Ptr(syn::TypePtr {
                        star_token: tp.star_token,
                        const_token: tp.const_token,
                        mutability: tp.mutability,
                        elem,
                    })
                },
            ),
            Type::Slice(ts) => self.map_single_elem(
                ty,
                &ts.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                next,
                |elem| {
                    Type::Slice(syn::TypeSlice {
                        bracket_token: ts.bracket_token,
                        elem,
                    })
                },
            ),
            Type::Paren(tp) => self.map_single_elem(
                ty,
                &tp.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                next,
                |elem| {
                    Type::Paren(syn::TypeParen {
                        paren_token: tp.paren_token,
                        elem,
                    })
                },
            ),
            Type::Group(tg) => self.map_single_elem(
                ty,
                &tg.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                next,
                |elem| {
                    Type::Group(syn::TypeGroup {
                        group_token: tg.group_token,
                        elem,
                    })
                },
            ),
            Type::Tuple(tt) => {
                let mut changed = false;
                let mut elems = syn::punctuated::Punctuated::new();
                for pair in tt.elems.pairs() {
                    let expanded = self.expand_aliases_in_arg(
                        pair.value(),
                        mod_path,
                        allow_multi_segment,
                        visiting,
                        next,
                    );
                    changed |= matches!(expanded, Cow::Owned(_));
                    elems.push_value(expanded.into_owned());
                    if let Some(p) = pair.punct() {
                        elems.push_punct(**p);
                    }
                }
                if !changed {
                    return Cow::Borrowed(ty);
                }
                Cow::Owned(Type::Tuple(syn::TypeTuple {
                    paren_token: tt.paren_token,
                    elems,
                }))
            }
            Type::BareFn(bf) => {
                self.expand_bare_fn(ty, bf, mod_path, allow_multi_segment, visiting, next)
            }
            Type::Path(tp) => {
                self.expand_type_path(ty, tp, mod_path, allow_multi_segment, visiting, next)
            }
            Type::ImplTrait(it) => {
                let (changed, bounds) =
                    self.expand_bounds(&it.bounds, mod_path, allow_multi_segment, visiting, next);
                if !changed {
                    return Cow::Borrowed(ty);
                }
                Cow::Owned(Type::ImplTrait(syn::TypeImplTrait {
                    impl_token: it.impl_token,
                    bounds,
                }))
            }
            Type::TraitObject(to) => {
                let (changed, bounds) =
                    self.expand_bounds(&to.bounds, mod_path, allow_multi_segment, visiting, next);
                if !changed {
                    return Cow::Borrowed(ty);
                }
                Cow::Owned(Type::TraitObject(syn::TypeTraitObject {
                    dyn_token: to.dyn_token,
                    bounds,
                }))
            }
            _ => Cow::Borrowed(ty),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn map_single_elem<'t>(
        &self,
        orig: &'t Type,
        elem: &'t Type,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<usize>,
        depth: usize,
        rebuild: impl FnOnce(Box<Type>) -> Type,
    ) -> Cow<'t, Type> {
        let Cow::Owned(new_elem) =
            self.expand_aliases_in_arg(elem, mod_path, allow_multi_segment, visiting, depth)
        else {
            return Cow::Borrowed(orig);
        };
        Cow::Owned(rebuild(Box::new(new_elem)))
    }

    fn expand_bare_fn<'t>(
        &self,
        orig: &'t Type,
        bf: &syn::TypeBareFn,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Cow<'t, Type> {
        let mut changed = false;
        let mut inputs = syn::punctuated::Punctuated::new();
        for pair in bf.inputs.pairs() {
            let arg = pair.value();
            let expanded =
                self.expand_aliases_in_arg(&arg.ty, mod_path, allow_multi_segment, visiting, depth);
            changed |= matches!(expanded, Cow::Owned(_));
            inputs.push_value(BareFnArg {
                attrs: arg.attrs.clone(),
                name: arg.name.clone(),
                ty: expanded.into_owned(),
            });
            if let Some(p) = pair.punct() {
                inputs.push_punct(**p);
            }
        }
        let output = match &bf.output {
            ReturnType::Default => ReturnType::Default,
            ReturnType::Type(arrow, ret) => {
                let exp =
                    self.expand_aliases_in_arg(ret, mod_path, allow_multi_segment, visiting, depth);
                changed |= matches!(exp, Cow::Owned(_));
                ReturnType::Type(*arrow, Box::new(exp.into_owned()))
            }
        };
        if !changed {
            return Cow::Borrowed(orig);
        }
        Cow::Owned(Type::BareFn(syn::TypeBareFn {
            lifetimes: bf.lifetimes.clone(),
            unsafety: bf.unsafety,
            abi: bf.abi.clone(),
            fn_token: bf.fn_token,
            paren_token: bf.paren_token,
            inputs,
            variadic: bf.variadic.clone(),
            output,
        }))
    }

    fn expand_type_path<'t>(
        &self,
        orig: &'t Type,
        tp: &syn::TypePath,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Cow<'t, Type> {
        let mut changed = false;
        let qself = tp.qself.as_ref().map(|qs| {
            let exp =
                self.expand_aliases_in_arg(&qs.ty, mod_path, allow_multi_segment, visiting, depth);
            changed |= matches!(exp, Cow::Owned(_));
            QSelf {
                lt_token: qs.lt_token,
                ty: Box::new(exp.into_owned()),
                position: qs.position,
                as_token: qs.as_token,
                gt_token: qs.gt_token,
            }
        });
        let (path_changed, path) =
            self.expand_path(&tp.path, mod_path, allow_multi_segment, visiting, depth);
        if !changed && !path_changed {
            return Cow::Borrowed(orig);
        }
        Cow::Owned(Type::Path(syn::TypePath { qself, path }))
    }

    fn expand_path(
        &self,
        path: &syn::Path,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> (bool, syn::Path) {
        let mut changed = false;
        let mut segments = syn::punctuated::Punctuated::new();
        for pair in path.segments.pairs() {
            let seg = pair.value();
            let (seg_changed, arguments) = self.expand_path_args(
                &seg.arguments,
                mod_path,
                allow_multi_segment,
                visiting,
                depth,
            );
            changed |= seg_changed;
            segments.push_value(syn::PathSegment {
                ident: seg.ident.clone(),
                arguments,
            });
            if let Some(p) = pair.punct() {
                segments.push_punct(**p);
            }
        }
        (
            changed,
            syn::Path {
                leading_colon: path.leading_colon,
                segments,
            },
        )
    }

    fn expand_path_args(
        &self,
        args: &PathArguments,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> (bool, PathArguments) {
        match args {
            PathArguments::None => (false, PathArguments::None),
            PathArguments::AngleBracketed(ab) => {
                let mut changed = false;
                let mut new_args = syn::punctuated::Punctuated::new();
                for pair in ab.args.pairs() {
                    let new_arg = match pair.value() {
                        GenericArgument::Type(t) => {
                            let exp = self.expand_aliases_in_arg(
                                t,
                                mod_path,
                                allow_multi_segment,
                                visiting,
                                depth,
                            );
                            changed |= matches!(exp, Cow::Owned(_));
                            GenericArgument::Type(exp.into_owned())
                        }
                        GenericArgument::AssocType(at) => {
                            let exp = self.expand_aliases_in_arg(
                                &at.ty,
                                mod_path,
                                allow_multi_segment,
                                visiting,
                                depth,
                            );
                            changed |= matches!(exp, Cow::Owned(_));
                            let mut cloned = at.clone();
                            cloned.ty = exp.into_owned();
                            GenericArgument::AssocType(cloned)
                        }
                        GenericArgument::Constraint(c) => {
                            let (bc, bounds) = self.expand_bounds(
                                &c.bounds,
                                mod_path,
                                allow_multi_segment,
                                visiting,
                                depth,
                            );
                            changed |= bc;
                            let mut cloned = c.clone();
                            cloned.bounds = bounds;
                            GenericArgument::Constraint(cloned)
                        }
                        other => (*other).clone(),
                    };
                    new_args.push_value(new_arg);
                    if let Some(p) = pair.punct() {
                        new_args.push_punct(**p);
                    }
                }
                (
                    changed,
                    PathArguments::AngleBracketed(syn::AngleBracketedGenericArguments {
                        colon2_token: ab.colon2_token,
                        lt_token: ab.lt_token,
                        args: new_args,
                        gt_token: ab.gt_token,
                    }),
                )
            }
            PathArguments::Parenthesized(p) => {
                let mut changed = false;
                let mut inputs = syn::punctuated::Punctuated::new();
                for pair in p.inputs.pairs() {
                    let exp = self.expand_aliases_in_arg(
                        pair.value(),
                        mod_path,
                        allow_multi_segment,
                        visiting,
                        depth,
                    );
                    changed |= matches!(exp, Cow::Owned(_));
                    inputs.push_value(exp.into_owned());
                    if let Some(punct) = pair.punct() {
                        inputs.push_punct(**punct);
                    }
                }
                let output = match &p.output {
                    ReturnType::Default => ReturnType::Default,
                    ReturnType::Type(arrow, ret) => {
                        let exp = self.expand_aliases_in_arg(
                            ret,
                            mod_path,
                            allow_multi_segment,
                            visiting,
                            depth,
                        );
                        changed |= matches!(exp, Cow::Owned(_));
                        ReturnType::Type(*arrow, Box::new(exp.into_owned()))
                    }
                };
                (
                    changed,
                    PathArguments::Parenthesized(syn::ParenthesizedGenericArguments {
                        paren_token: p.paren_token,
                        inputs,
                        output,
                    }),
                )
            }
        }
    }

    fn expand_bounds(
        &self,
        bounds: &syn::punctuated::Punctuated<TypeParamBound, syn::Token![+]>,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> (
        bool,
        syn::punctuated::Punctuated<TypeParamBound, syn::Token![+]>,
    ) {
        let mut changed = false;
        let mut out = syn::punctuated::Punctuated::new();
        for pair in bounds.pairs() {
            let new_bound = match pair.value() {
                TypeParamBound::Trait(tb) => {
                    let (pc, path) =
                        self.expand_path(&tb.path, mod_path, allow_multi_segment, visiting, depth);
                    changed |= pc;
                    TypeParamBound::Trait(syn::TraitBound {
                        paren_token: tb.paren_token,
                        modifier: tb.modifier,
                        lifetimes: tb.lifetimes.clone(),
                        path,
                    })
                }
                other => (*other).clone(),
            };
            out.push_value(new_bound);
            if let Some(p) = pair.punct() {
                out.push_punct(**p);
            }
        }
        (changed, out)
    }
}
