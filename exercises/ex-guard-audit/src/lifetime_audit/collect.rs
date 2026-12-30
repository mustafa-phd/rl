//! جمع مدد الصلاحية من أنواع المدخلات والمخرجات مع احترام تظليل `for<'a>`.

use std::collections::HashSet;

use syn::{
    GenericArgument, GenericParam, Lifetime, PathArguments, ReturnType, Type, TypeParamBound,
};

pub(super) fn record_bound_lt(lt: &Lifetime, shadowed: &[String], bound: &mut HashSet<String>) {
    let name = format!("'{}", lt.ident);
    if name != "'static" && name != "'_" && !shadowed.iter().any(|s| s == &name) {
        bound.insert(name);
    }
}

fn push_shadow(shadowed: &mut Vec<String>, lifetimes: Option<&syn::BoundLifetimes>) -> usize {
    let saved = shadowed.len();
    if let Some(bl) = lifetimes {
        for param in &bl.lifetimes {
            if let GenericParam::Lifetime(lp) = param {
                shadowed.push(format!("'{}", lp.lifetime.ident));
            }
        }
    }
    saved
}

pub(super) fn collect_input_lifetimes(
    ty: &Type,
    shadowed: &mut Vec<String>,
    bound: &mut HashSet<String>,
    has_elided_ref: &mut bool,
) {
    match ty {
        Type::Reference(r) => {
            if let Some(lt) = &r.lifetime {
                if lt.ident == "_" {
                    *has_elided_ref = true;
                } else {
                    record_bound_lt(lt, shadowed, bound);
                }
            } else {
                *has_elided_ref = true;
            }
            collect_input_lifetimes(&r.elem, shadowed, bound, has_elided_ref);
        }
        Type::Path(tp) => {
            if let Some(qself) = &tp.qself {
                collect_input_lifetimes(&qself.ty, shadowed, bound, has_elided_ref);
            }
            for seg in &tp.path.segments {
                collect_input_path_args(&seg.arguments, shadowed, bound, has_elided_ref);
            }
        }
        Type::Slice(s) => collect_input_lifetimes(&s.elem, shadowed, bound, has_elided_ref),
        Type::Array(a) => collect_input_lifetimes(&a.elem, shadowed, bound, has_elided_ref),
        Type::Ptr(p) => collect_input_lifetimes(&p.elem, shadowed, bound, has_elided_ref),
        Type::Paren(p) => collect_input_lifetimes(&p.elem, shadowed, bound, has_elided_ref),
        Type::Group(g) => collect_input_lifetimes(&g.elem, shadowed, bound, has_elided_ref),
        Type::Tuple(t) => {
            for elem in &t.elems {
                collect_input_lifetimes(elem, shadowed, bound, has_elided_ref);
            }
        }
        Type::ImplTrait(it) => {
            for b in &it.bounds {
                collect_input_bound(b, shadowed, bound, has_elided_ref);
            }
        }
        Type::TraitObject(to) => {
            for b in &to.bounds {
                collect_input_bound(b, shadowed, bound, has_elided_ref);
            }
        }
        Type::BareFn(bf) => {
            let saved = push_shadow(shadowed, bf.lifetimes.as_ref());
            for input in &bf.inputs {
                collect_input_lifetimes(&input.ty, shadowed, bound, has_elided_ref);
            }
            if let ReturnType::Type(_, out_ty) = &bf.output {
                collect_input_lifetimes(out_ty, shadowed, bound, has_elided_ref);
            }
            shadowed.truncate(saved);
        }
        _ => {}
    }
}

fn collect_input_bound(
    bound_item: &TypeParamBound,
    shadowed: &mut Vec<String>,
    bound: &mut HashSet<String>,
    has_elided_ref: &mut bool,
) {
    match bound_item {
        TypeParamBound::Lifetime(lt) => record_bound_lt(lt, shadowed, bound),
        TypeParamBound::Trait(tb) => {
            let saved = push_shadow(shadowed, tb.lifetimes.as_ref());
            for seg in &tb.path.segments {
                collect_input_path_args(&seg.arguments, shadowed, bound, has_elided_ref);
            }
            shadowed.truncate(saved);
        }
        _ => {}
    }
}

fn collect_input_path_args(
    args: &PathArguments,
    shadowed: &mut Vec<String>,
    bound: &mut HashSet<String>,
    has_elided_ref: &mut bool,
) {
    match args {
        PathArguments::AngleBracketed(ab) => {
            for arg in &ab.args {
                match arg {
                    GenericArgument::Lifetime(lt) => record_bound_lt(lt, shadowed, bound),
                    GenericArgument::Type(t) => {
                        collect_input_lifetimes(t, shadowed, bound, has_elided_ref);
                    }
                    GenericArgument::AssocType(at) => {
                        collect_input_lifetimes(&at.ty, shadowed, bound, has_elided_ref);
                    }
                    _ => {}
                }
            }
        }
        PathArguments::Parenthesized(par) => {
            for input in &par.inputs {
                collect_input_lifetimes(input, shadowed, bound, has_elided_ref);
            }
            if let ReturnType::Type(_, out_ty) = &par.output {
                collect_input_lifetimes(out_ty, shadowed, bound, has_elided_ref);
            }
        }
        PathArguments::None => {}
    }
}

fn record_return_lt(lt: &Lifetime, shadowed: &[String], out: &mut Vec<String>) {
    let name = format!("'{}", lt.ident);
    if name != "'static" && name != "'_" && !shadowed.iter().any(|s| s == &name) {
        out.push(name);
    }
}

pub(super) fn collect_return_lifetimes(
    ty: &Type,
    shadowed: &mut Vec<String>,
    out: &mut Vec<String>,
    has_elided_ref: &mut bool,
) {
    match ty {
        Type::Reference(r) => {
            if let Some(lt) = &r.lifetime {
                if lt.ident == "_" {
                    *has_elided_ref = true;
                } else {
                    record_return_lt(lt, shadowed, out);
                }
            } else {
                *has_elided_ref = true;
            }
            collect_return_lifetimes(&r.elem, shadowed, out, has_elided_ref);
        }
        Type::Path(tp) => {
            if let Some(qself) = &tp.qself {
                collect_return_lifetimes(&qself.ty, shadowed, out, has_elided_ref);
            }
            for seg in &tp.path.segments {
                collect_return_path_args(&seg.arguments, shadowed, out, has_elided_ref);
            }
        }
        Type::Slice(s) => collect_return_lifetimes(&s.elem, shadowed, out, has_elided_ref),
        Type::Array(a) => collect_return_lifetimes(&a.elem, shadowed, out, has_elided_ref),
        Type::Ptr(p) => collect_return_lifetimes(&p.elem, shadowed, out, has_elided_ref),
        Type::Paren(p) => collect_return_lifetimes(&p.elem, shadowed, out, has_elided_ref),
        Type::Group(g) => collect_return_lifetimes(&g.elem, shadowed, out, has_elided_ref),
        Type::Tuple(t) => {
            for elem in &t.elems {
                collect_return_lifetimes(elem, shadowed, out, has_elided_ref);
            }
        }
        Type::ImplTrait(it) => {
            for b in &it.bounds {
                collect_return_bound(b, shadowed, out, has_elided_ref);
            }
        }
        Type::TraitObject(to) => {
            for b in &to.bounds {
                collect_return_bound(b, shadowed, out, has_elided_ref);
            }
        }
        Type::BareFn(bf) => {
            let saved = push_shadow(shadowed, bf.lifetimes.as_ref());
            for input in &bf.inputs {
                collect_return_lifetimes(&input.ty, shadowed, out, has_elided_ref);
            }
            if let ReturnType::Type(_, out_ty) = &bf.output {
                collect_return_lifetimes(out_ty, shadowed, out, has_elided_ref);
            }
            shadowed.truncate(saved);
        }
        _ => {}
    }
}

fn collect_return_bound(
    bound_item: &TypeParamBound,
    shadowed: &mut Vec<String>,
    out: &mut Vec<String>,
    has_elided_ref: &mut bool,
) {
    match bound_item {
        TypeParamBound::Lifetime(lt) => record_return_lt(lt, shadowed, out),
        TypeParamBound::Trait(tb) => {
            let saved = push_shadow(shadowed, tb.lifetimes.as_ref());
            for seg in &tb.path.segments {
                collect_return_path_args(&seg.arguments, shadowed, out, has_elided_ref);
            }
            shadowed.truncate(saved);
        }
        _ => {}
    }
}

fn collect_return_path_args(
    args: &PathArguments,
    shadowed: &mut Vec<String>,
    out: &mut Vec<String>,
    has_elided_ref: &mut bool,
) {
    match args {
        PathArguments::AngleBracketed(ab) => {
            for arg in &ab.args {
                match arg {
                    GenericArgument::Lifetime(lt) => {
                        if lt.ident == "_" {
                            *has_elided_ref = true;
                        } else {
                            record_return_lt(lt, shadowed, out);
                        }
                    }
                    GenericArgument::Type(t) => {
                        collect_return_lifetimes(t, shadowed, out, has_elided_ref);
                    }
                    GenericArgument::AssocType(at) => {
                        collect_return_lifetimes(&at.ty, shadowed, out, has_elided_ref);
                    }
                    _ => {}
                }
            }
        }
        PathArguments::Parenthesized(par) => {
            for input in &par.inputs {
                collect_return_lifetimes(input, shadowed, out, has_elided_ref);
            }
            if let ReturnType::Type(_, out_ty) = &par.output {
                collect_return_lifetimes(out_ty, shadowed, out, has_elided_ref);
            }
        }
        PathArguments::None => {}
    }
}
