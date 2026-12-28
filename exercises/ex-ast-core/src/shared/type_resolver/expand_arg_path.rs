//! توسيع الأسماء المستعارة داخل مسارات الأنواع (`TypePath` و`Path` و`PathArguments` و`TypeParamBound`).

use std::borrow::Cow;
use std::collections::HashSet;

use syn::{GenericArgument, PathArguments, QSelf, Type, TypeParamBound};

use super::scope::AliasScope;

impl<'a> AliasScope<'a> {
    pub(super) fn expand_type_path<'t>(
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

    pub(super) fn expand_path(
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
                let (in_changed, inputs) = self.expand_type_list(
                    &p.inputs,
                    mod_path,
                    allow_multi_segment,
                    visiting,
                    depth,
                );
                let (out_changed, output) = self.expand_return_type(
                    &p.output,
                    mod_path,
                    allow_multi_segment,
                    visiting,
                    depth,
                );
                (
                    in_changed || out_changed,
                    PathArguments::Parenthesized(syn::ParenthesizedGenericArguments {
                        paren_token: p.paren_token,
                        inputs,
                        output,
                    }),
                )
            }
        }
    }

    pub(super) fn expand_bounds(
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
