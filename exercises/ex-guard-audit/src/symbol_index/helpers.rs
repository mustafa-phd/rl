//! دوال مساعدة لتنسيق الأنواع والسمات والرؤية واستخراج أسماء `use` في `symbol_index`.

mod body_checks;

pub(super) use body_checks::{block_has_todo_or_unimplemented, fn_is_infallible_result_main};

use syn::{
    Attribute, Expr, FnArg, GenericArgument, GenericParam, Generics, Meta, PathArguments,
    ReturnType, Signature, Type, TypeParamBound, UseTree, Visibility, WherePredicate,
};

use ex_ast_core::ast::attrs_is_test_only;
use ex_ast_core::shared::{
    format_tokens_display, ident_to_owned_stripped, path_is_ident_raw, path_last_ident_eq,
    push_stripped_ident,
};

pub(super) fn adjust_line(line: usize, offset: usize) -> usize {
    line.saturating_sub(offset).max(1)
}

pub(super) fn format_visibility(vis: &Visibility) -> String {
    match vis {
        Visibility::Public(_) => "pub".to_owned(),
        Visibility::Restricted(r) => {
            let path = normalize_tokens(&format_tokens_display(&r.path));
            if r.in_token.is_some() {
                format!("pub(in {path})")
            } else {
                format!("pub({path})")
            }
        }
        Visibility::Inherited => "private".to_owned(),
    }
}

pub(super) fn normalize_tokens(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let ch = chars[i];
        if ch.is_whitespace() {
            let prev = out.chars().next_back();
            let mut j = i;
            while j < n && chars[j].is_whitespace() {
                j += 1;
            }
            let next = chars.get(j).copied();
            i = j;
            let (Some(p), Some(nx)) = (prev, next) else {
                continue;
            };
            let glue = matches!(
                (p, nx),
                (':', ':')
                    | (_, ':')
                    | (':', _)
                    | ('<', _)
                    | (_, '<')
                    | (_, '>')
                    | ('(', _)
                    | (_, ')')
                    | ('[', _)
                    | (_, ']')
                    | ('&', _)
                    | ('\'', _)
                    | (_, ',')
                    | (_, ';')
                    | ('!', _)
                    | ('.', _)
                    | (_, '.')
            );
            if !glue {
                out.push(' ');
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

pub(super) fn format_type(ty: &Type) -> String {
    normalize_tokens(&format_tokens_display(ty))
}

pub(super) fn extract_param_types(sig: &Signature) -> Vec<String> {
    sig.inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Receiver(r) => normalize_tokens(&format_tokens_display(r)),
            FnArg::Typed(pt) => format_type(&pt.ty),
        })
        .collect()
}

pub(super) fn extract_return_type(sig: &Signature) -> Option<String> {
    match &sig.output {
        ReturnType::Default => None,
        ReturnType::Type(_, ty) => Some(format_type(ty)),
    }
}

pub(super) fn format_expr(expr: &Expr) -> String {
    normalize_tokens(&format_tokens_display(expr))
}

pub(super) fn extract_type_name(ty: &Type) -> String {
    match ty {
        Type::Group(g) => extract_type_name(&g.elem),
        Type::Paren(p) => extract_type_name(&p.elem),
        Type::Reference(r) => extract_type_name(&r.elem),
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| format_type(ty), |s| ident_to_owned_stripped(&s.ident)),
        _ => format_type(ty),
    }
}

pub(super) fn attrs_is_cfg_test_or_kani(attrs: &[Attribute]) -> bool {
    if attrs_is_test_only(attrs) {
        return true;
    }
    attrs.iter().any(|attr| {
        if !path_is_ident_raw(attr.path(), "cfg") {
            return false;
        }
        let mut has_kani = false;
        let _ = attr.parse_nested_meta(|meta| {
            if path_is_ident_raw(&meta.path, "kani") {
                has_kani = true;
            }
            Ok(())
        });
        has_kani
    })
}

pub(super) fn attrs_has_cfg_not_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !path_is_ident_raw(attr.path(), "cfg") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if path_is_ident_raw(&meta.path, "not") {
                let _ = meta.parse_nested_meta(|inner| {
                    if path_is_ident_raw(&inner.path, "test") {
                        found = true;
                    }
                    Ok(())
                });
            }
            Ok(())
        });
        found
    })
}

pub(super) fn attrs_has_ident(attrs: &[Attribute], ident: &str) -> bool {
    attrs.iter().any(|a| path_is_ident_raw(a.path(), ident))
}

pub(super) fn attrs_has_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| path_last_ident_eq(a.path(), "test"))
}

pub(super) fn attrs_is_proc_macro(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        path_is_ident_raw(a.path(), "proc_macro")
            || path_is_ident_raw(a.path(), "proc_macro_derive")
            || path_is_ident_raw(a.path(), "proc_macro_attribute")
    })
}

pub(super) fn attrs_extract_list_idents(attrs: &[Attribute], attr_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in attrs {
        if !path_is_ident_raw(attr.path(), attr_name) {
            continue;
        }
        let _ = attr.parse_nested_meta(|meta| {
            let mut p = String::new();
            if meta.path.leading_colon.is_some() {
                p.push_str("::");
            }
            for (idx, seg) in meta.path.segments.iter().enumerate() {
                if idx > 0 {
                    p.push_str("::");
                }
                push_stripped_ident(&seg.ident, &mut p);
            }
            if !p.is_empty() {
                out.push(p);
            }
            if meta.input.peek(syn::token::Paren) {
                let _content;
                let _ = syn::parenthesized!(_content in meta.input);
            } else if meta.input.peek(syn::Token![=]) {
                let _ = meta.value().and_then(|v| v.parse::<syn::Expr>());
            }
            Ok(())
        });
    }
    out
}

pub(super) fn attrs_has_lint(attrs: &[Attribute], attr_name: &str, lint: &str) -> bool {
    attrs_extract_list_idents(attrs, attr_name)
        .iter()
        .any(|entry| entry == lint)
}

pub(super) fn attrs_extract_path_value(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if !path_is_ident_raw(attr.path(), "path") {
            continue;
        }
        if let Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(el) = &nv.value
            && let syn::Lit::Str(ls) = &el.lit
        {
            return Some(ls.value());
        }
    }
    None
}

pub(super) fn collect_use_tree_names(tree: &UseTree, out: &mut Vec<String>) {
    collect_use_tree_names_inner(tree, None, out);
}

fn collect_use_tree_names_inner(tree: &UseTree, parent: Option<&str>, out: &mut Vec<String>) {
    match tree {
        UseTree::Path(p) => {
            ex_ast_core::shared::with_raw_ident(&p.ident, |seg| {
                collect_use_tree_names_inner(&p.tree, Some(seg), out);
            });
        }
        UseTree::Name(n) => {
            if n.ident == "self" {
                if let Some(p) = parent
                    && !matches!(p, "self" | "super" | "crate")
                {
                    out.push(p.to_owned());
                }
            } else {
                out.push(ident_to_owned_stripped(&n.ident));
            }
        }
        UseTree::Rename(r) => {
            let name = ident_to_owned_stripped(&r.rename);
            if name != "_" && name != "self" {
                out.push(name);
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_names_inner(item, parent, out);
            }
        }
        UseTree::Glob(_) => {}
    }
}

pub(super) fn collect_generic_param_names(generics: &Generics) -> Vec<String> {
    generics
        .params
        .iter()
        .map(|p| match p {
            GenericParam::Lifetime(lt) => lt.lifetime.to_string(),
            GenericParam::Type(tp) => ident_to_owned_stripped(&tp.ident),
            GenericParam::Const(cp) => ident_to_owned_stripped(&cp.ident),
        })
        .collect()
}

pub(super) fn sig_has_hrtb(sig: &Signature) -> bool {
    if generics_has_hrtb(&sig.generics) {
        return true;
    }
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pt) = input
            && type_has_hrtb(&pt.ty)
        {
            return true;
        }
    }
    if let ReturnType::Type(_, ty) = &sig.output
        && type_has_hrtb(ty)
    {
        return true;
    }
    false
}

fn generics_has_hrtb(generics: &Generics) -> bool {
    for param in &generics.params {
        if let GenericParam::Type(tp) = param
            && tp.bounds.iter().any(bound_has_hrtb)
        {
            return true;
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let WherePredicate::Type(pt) = pred
                && (pt.lifetimes.is_some()
                    || type_has_hrtb(&pt.bounded_ty)
                    || pt.bounds.iter().any(bound_has_hrtb))
            {
                return true;
            }
        }
    }
    false
}

fn bound_has_hrtb(bound: &TypeParamBound) -> bool {
    match bound {
        TypeParamBound::Trait(tb) => {
            tb.lifetimes.is_some() || path_args_have_hrtb(&tb.path.segments)
        }
        _ => false,
    }
}

fn path_args_have_hrtb(
    segments: &syn::punctuated::Punctuated<syn::PathSegment, syn::token::PathSep>,
) -> bool {
    segments.iter().any(|seg| match &seg.arguments {
        PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
            GenericArgument::Type(t) => type_has_hrtb(t),
            GenericArgument::AssocType(at) => type_has_hrtb(&at.ty),
            GenericArgument::Constraint(c) => c.bounds.iter().any(bound_has_hrtb),
            _ => false,
        }),
        PathArguments::Parenthesized(p) => {
            p.inputs.iter().any(type_has_hrtb)
                || matches!(&p.output, ReturnType::Type(_, t) if type_has_hrtb(t))
        }
        PathArguments::None => false,
    })
}

fn type_has_hrtb(ty: &Type) -> bool {
    match ty {
        Type::BareFn(bf) => {
            bf.lifetimes.is_some()
                || bf.inputs.iter().any(|a| type_has_hrtb(&a.ty))
                || matches!(&bf.output, ReturnType::Type(_, t) if type_has_hrtb(t))
        }
        Type::TraitObject(to) => to.bounds.iter().any(bound_has_hrtb),
        Type::ImplTrait(it) => it.bounds.iter().any(bound_has_hrtb),
        Type::Path(tp) => path_args_have_hrtb(&tp.path.segments),
        Type::Reference(r) => type_has_hrtb(&r.elem),
        Type::Ptr(p) => type_has_hrtb(&p.elem),
        Type::Slice(s) => type_has_hrtb(&s.elem),
        Type::Array(a) => type_has_hrtb(&a.elem),
        Type::Tuple(t) => t.elems.iter().any(type_has_hrtb),
        Type::Paren(p) => type_has_hrtb(&p.elem),
        Type::Group(g) => type_has_hrtb(&g.elem),
        _ => false,
    }
}
