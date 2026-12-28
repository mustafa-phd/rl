//! توسيع الأسماء المستعارة عوديًا عبر جميع بدائل `syn::Type` داخل معاملات الأنواع العامة.

use std::borrow::Cow;
use std::collections::HashSet;

use syn::{BareFnArg, ReturnType, Type};

use super::scope::{AliasScope, ExpandCtx};
use super::subst::MAX_SUBST_DEPTH;

impl<'a> AliasScope<'a> {
    pub(super) fn expand_aliases_in_arg<'t>(
        &self,
        ty: &'t Type,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Cow<'t, Type> {
        if depth >= MAX_SUBST_DEPTH {
            return Cow::Borrowed(ty);
        }
        if let Some((id, def_mod_id, expanded)) = self.expand_alias_type(ty, ctx, visiting, depth) {
            let def_ctx = ctx.with_mod_path(ctx.mods.path_of(def_mod_id));
            let fully = self
                .expand_aliases_in_arg(expanded.as_ref(), def_ctx, visiting, depth + 1)
                .into_owned();
            visiting.remove(&id);
            return Cow::Owned(fully);
        }
        let next = depth + 1;
        match ty {
            Type::Array(_)
            | Type::Reference(_)
            | Type::Ptr(_)
            | Type::Slice(_)
            | Type::Paren(_)
            | Type::Group(_) => self.expand_wrapped_type(ty, ctx, visiting, next),
            Type::Tuple(tt) => {
                let (changed, elems) = self.expand_type_list(&tt.elems, ctx, visiting, next);
                if !changed {
                    return Cow::Borrowed(ty);
                }
                Cow::Owned(Type::Tuple(syn::TypeTuple {
                    paren_token: tt.paren_token,
                    elems,
                }))
            }
            Type::BareFn(bf) => self.expand_bare_fn(ty, bf, ctx, visiting, next),
            Type::Path(tp) => self.expand_type_path(ty, tp, ctx, visiting, next),
            Type::ImplTrait(it) => {
                let (changed, bounds) = self.expand_bounds(&it.bounds, ctx, visiting, next);
                if !changed {
                    return Cow::Borrowed(ty);
                }
                Cow::Owned(Type::ImplTrait(syn::TypeImplTrait {
                    impl_token: it.impl_token,
                    bounds,
                }))
            }
            Type::TraitObject(to) => {
                let (changed, bounds) = self.expand_bounds(&to.bounds, ctx, visiting, next);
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

    fn expand_wrapped_type<'t>(
        &self,
        ty: &'t Type,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        next: usize,
    ) -> Cow<'t, Type> {
        match ty {
            Type::Array(ta) => self.map_single_elem(ty, &ta.elem, ctx, visiting, next, |elem| {
                Type::Array(syn::TypeArray {
                    bracket_token: ta.bracket_token,
                    elem,
                    semi_token: ta.semi_token,
                    len: ta.len.clone(),
                })
            }),
            Type::Reference(tr) => {
                self.map_single_elem(ty, &tr.elem, ctx, visiting, next, |elem| {
                    Type::Reference(syn::TypeReference {
                        and_token: tr.and_token,
                        lifetime: tr.lifetime.clone(),
                        mutability: tr.mutability,
                        elem,
                    })
                })
            }
            Type::Ptr(tp) => self.map_single_elem(ty, &tp.elem, ctx, visiting, next, |elem| {
                Type::Ptr(syn::TypePtr {
                    star_token: tp.star_token,
                    const_token: tp.const_token,
                    mutability: tp.mutability,
                    elem,
                })
            }),
            Type::Slice(ts) => self.map_single_elem(ty, &ts.elem, ctx, visiting, next, |elem| {
                Type::Slice(syn::TypeSlice {
                    bracket_token: ts.bracket_token,
                    elem,
                })
            }),
            Type::Paren(tp) => self.map_single_elem(ty, &tp.elem, ctx, visiting, next, |elem| {
                Type::Paren(syn::TypeParen {
                    paren_token: tp.paren_token,
                    elem,
                })
            }),
            Type::Group(tg) => self.map_single_elem(ty, &tg.elem, ctx, visiting, next, |elem| {
                Type::Group(syn::TypeGroup {
                    group_token: tg.group_token,
                    elem,
                })
            }),
            _ => Cow::Borrowed(ty),
        }
    }

    fn map_single_elem<'t>(
        &self,
        orig: &'t Type,
        elem: &'t Type,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
        rebuild: impl FnOnce(Box<Type>) -> Type,
    ) -> Cow<'t, Type> {
        let Cow::Owned(new_elem) = self.expand_aliases_in_arg(elem, ctx, visiting, depth) else {
            return Cow::Borrowed(orig);
        };
        Cow::Owned(rebuild(Box::new(new_elem)))
    }

    fn expand_bare_fn<'t>(
        &self,
        orig: &'t Type,
        bf: &syn::TypeBareFn,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Cow<'t, Type> {
        let mut changed = false;
        let mut inputs = syn::punctuated::Punctuated::new();
        for pair in bf.inputs.pairs() {
            let arg = pair.value();
            let expanded = self.expand_aliases_in_arg(&arg.ty, ctx, visiting, depth);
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
        let (out_changed, output) = self.expand_return_type(&bf.output, ctx, visiting, depth);
        if !changed && !out_changed {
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

    pub(super) fn expand_type_list<P: Copy>(
        &self,
        list: &syn::punctuated::Punctuated<Type, P>,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> (bool, syn::punctuated::Punctuated<Type, P>) {
        let mut changed = false;
        let mut out = syn::punctuated::Punctuated::new();
        for pair in list.pairs() {
            let exp = self.expand_aliases_in_arg(pair.value(), ctx, visiting, depth);
            changed |= matches!(exp, Cow::Owned(_));
            out.push_value(exp.into_owned());
            if let Some(p) = pair.punct() {
                out.push_punct(**p);
            }
        }
        (changed, out)
    }

    pub(super) fn expand_return_type(
        &self,
        output: &ReturnType,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> (bool, ReturnType) {
        match output {
            ReturnType::Default => (false, ReturnType::Default),
            ReturnType::Type(arrow, ret) => {
                let exp = self.expand_aliases_in_arg(ret, ctx, visiting, depth);
                let changed = matches!(exp, Cow::Owned(_));
                (
                    changed,
                    ReturnType::Type(*arrow, Box::new(exp.into_owned())),
                )
            }
        }
    }
}
