//! دوال فحص بنيوية صفرية التخصيص لعقد `syn` 2 (`Path`, `Expr`, `Type`, `Pat`, `UseTree`, `Attribute`, `Signature`).
//!
//! تُصدَّر جميع هذه الدوال من [`crate::shared`] لتوحيد المنطق المشترك عبر `ex-guard-kit`
//! و`ex-guard-audit` والقضاء على استدعاءات `.to_token_stream().to_string()` المكلفة.

use proc_macro2::{Delimiter, TokenTree};
use syn::{
    Attribute, Expr, FnArg, GenericArgument, Meta, Pat, Path, PathArguments, ReturnType, Signature,
    Type, UseTree,
};

use crate::ast::walker::{AstEvent, WalkAction, walk_expr_prunable};
use crate::shared::{ident_eq_raw, ident_in_raw, unwrap_expr_parens_groups, with_stripped_ident};

/// يعيد آخر معرّف في مسار `syn::Path` إن وُجد.
#[must_use]
pub fn path_last_ident(path: &Path) -> Option<&syn::Ident> {
    path.segments.last().map(|s| &s.ident)
}

/// يتحقق مما إذا كان المسار `syn::Path` معرّفًا مفردًا غير مؤهَّل وبلا وسائط يطابق `target` (مع تجريد `r#`).
#[must_use]
pub fn path_is_ident_raw(path: &Path, target: &str) -> bool {
    path.leading_colon.is_none()
        && path.segments.len() == 1
        && path.segments.first().is_some_and(|seg| {
            matches!(seg.arguments, PathArguments::None) && ident_eq_raw(&seg.ident, target)
        })
}

/// يتحقق مما إذا كان آخر معرّف في مسار `syn::Path` يطابق `target` (مع تجريد `r#`).
#[must_use]
pub fn path_last_ident_eq(path: &Path, target: &str) -> bool {
    path_last_ident(path).is_some_and(|id| ident_eq_raw(id, target))
}

/// يتحقق مما إذا كان التعبير مسارًا مفردًا غير مؤهَّل يطابق `target` (مع تجريد `r#`).
#[must_use]
pub fn is_single_ident_expr(expr: &Expr, target: &str) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Path(ep)
            if ep.qself.is_none()
                && ep.path.segments.len() == 1
                && ep
                    .path
                    .segments
                    .first()
                    .is_some_and(|seg| ident_eq_raw(&seg.ident, target))
    )
}

/// يتحقق مما إذا كان التعبير وصولًا إلى حقل `self.<field>`.
#[must_use]
pub fn is_self_field_expr(expr: &Expr, field: &str) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Field(ef)
            if is_single_ident_expr(&ef.base, "self")
                && matches!(&ef.member, syn::Member::Named(id) if ident_eq_raw(id, field))
    )
}

/// يتحقق مما إذا كان التعبير نداء أسلوب بلا وسائط `<receiver_ident>.<method>()`.
#[must_use]
pub fn is_method_chain_on_ident(expr: &Expr, receiver_ident: &str, method: &str) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::MethodCall(mc)
            if mc.args.is_empty()
                && ident_eq_raw(&mc.method, method)
                && is_single_ident_expr(&mc.receiver, receiver_ident)
    )
}

/// يتحقق مما إذا كان التعبير (أو أي تعبير فرعي داخله) يحتوي سلسلة أساليب `<x>.<first_method>().<second_method>()`.
#[must_use]
pub fn expr_has_method_chain(expr: &Expr, first_method: &str, second_methods: &[&str]) -> bool {
    let mut found = false;
    let _ = walk_expr_prunable(expr, false, |ev, _| {
        if let AstEvent::Expr(Expr::MethodCall(outer)) = ev
            && outer.args.is_empty()
            && ident_in_raw(&outer.method, second_methods)
            && let Expr::MethodCall(inner) = unwrap_expr_parens_groups(&outer.receiver)
            && inner.args.is_empty()
            && ident_eq_raw(&inner.method, first_method)
        {
            found = true;
            return WalkAction::Break;
        }
        WalkAction::Continue
    });
    found
}

fn parse_stream_has_zero_arg_method(
    input: syn::parse::ParseStream<'_>,
    method: &str,
) -> syn::Result<bool> {
    let mut prev_dot = false;
    let mut prev_method = false;
    while !input.is_empty() {
        let tt: TokenTree = input.parse()?;
        match tt {
            TokenTree::Punct(p) if p.as_char() == '.' => {
                prev_dot = true;
                prev_method = false;
            }
            TokenTree::Ident(id) if prev_dot => {
                prev_dot = false;
                prev_method = ident_eq_raw(&id, method);
            }
            TokenTree::Group(g) => {
                if prev_method && g.delimiter() == Delimiter::Parenthesis && g.stream().is_empty() {
                    return Ok(true);
                }
                prev_dot = false;
                prev_method = false;
                let inner_hit = syn::parse::Parser::parse2(
                    |inner: syn::parse::ParseStream<'_>| {
                        parse_stream_has_zero_arg_method(inner, method)
                    },
                    g.stream(),
                )
                .unwrap_or(false);
                if inner_hit {
                    return Ok(true);
                }
            }
            _ => {
                prev_dot = false;
                prev_method = false;
            }
        }
    }
    Ok(false)
}

/// يتحقق بنيويًا دون نسخ دفق الرموز من احتواء متن ماكرو على نداء أسلوب صفري الوسائط `.<method>()`.
#[must_use]
pub fn macro_has_zero_arg_method(mac: &syn::Macro, method: &str) -> bool {
    crate::ast::macros::parse_macro_body_with(mac, |input: syn::parse::ParseStream<'_>| {
        parse_stream_has_zero_arg_method(input, method)
    })
    .unwrap_or(false)
}

fn meta_has_derive_ident(meta: &Meta, target: &str) -> bool {
    let Meta::List(list) = meta else {
        return false;
    };
    if path_is_ident_raw(&list.path, "derive") {
        let mut found = false;
        let _ = list.parse_nested_meta(|nested| {
            if path_last_ident_eq(&nested.path, target) {
                found = true;
            }
            Ok(())
        });
        return found;
    }
    if path_is_ident_raw(&list.path, "cfg_attr") {
        let Ok(metas) = list
            .parse_args_with(syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated)
        else {
            return false;
        };
        return metas
            .iter()
            .skip(1)
            .any(|m| meta_has_derive_ident(m, target));
    }
    false
}

/// يتحقق مما إذا كانت السمات تشتق السمة `target` عبر `#[derive(...)]` أو `#[cfg_attr(..., derive(...))]`.
#[must_use]
pub fn has_derive_attr(attrs: &[Attribute], target: &str) -> bool {
    attrs
        .iter()
        .any(|attr| meta_has_derive_ident(&attr.meta, target))
}

/// يتحقق مما إذا كانت شجرة `use` تذكر المعرّف `target`.
#[must_use]
pub fn use_tree_mentions_ident(tree: &UseTree, target: &str) -> bool {
    use_tree_mentions_any_ident(tree, &[target])
}

/// يتحقق مما إذا كانت شجرة `use` تذكر أي معرّف من `targets`.
#[must_use]
pub fn use_tree_mentions_any_ident(tree: &UseTree, targets: &[&str]) -> bool {
    match tree {
        UseTree::Path(p) => {
            ident_in_raw(&p.ident, targets) || use_tree_mentions_any_ident(&p.tree, targets)
        }
        UseTree::Name(n) => ident_in_raw(&n.ident, targets),
        UseTree::Rename(r) => ident_in_raw(&r.ident, targets) || ident_in_raw(&r.rename, targets),
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| use_tree_mentions_any_ident(item, targets)),
        UseTree::Glob(_) => false,
    }
}

/// يتحقق مما إذا كان أي معرّف داخل نوع `syn::Type` يحقق الشرط `pred` (بعد تجريد `r#`).
#[must_use]
pub fn type_has_ident_matching(ty: &Type, pred: &mut impl FnMut(&str) -> bool) -> bool {
    match ty {
        Type::Path(tp) => {
            if let Some(qself) = &tp.qself
                && type_has_ident_matching(&qself.ty, pred)
            {
                return true;
            }
            path_has_ident_matching(&tp.path, pred)
        }
        Type::Reference(r) => type_has_ident_matching(&r.elem, pred),
        Type::Slice(s) => type_has_ident_matching(&s.elem, pred),
        Type::Array(a) => type_has_ident_matching(&a.elem, pred),
        Type::Ptr(p) => type_has_ident_matching(&p.elem, pred),
        Type::Paren(p) => type_has_ident_matching(&p.elem, pred),
        Type::Group(g) => type_has_ident_matching(&g.elem, pred),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|elem| type_has_ident_matching(elem, pred)),
        Type::BareFn(bf) => {
            bf.inputs
                .iter()
                .any(|arg| type_has_ident_matching(&arg.ty, pred))
                || matches!(&bf.output, ReturnType::Type(_, ret) if type_has_ident_matching(ret, pred))
        }
        Type::ImplTrait(it) => bounds_have_ident_matching(&it.bounds, pred),
        Type::TraitObject(to) => bounds_have_ident_matching(&to.bounds, pred),
        _ => false,
    }
}

fn path_has_ident_matching(path: &Path, pred: &mut impl FnMut(&str) -> bool) -> bool {
    for seg in &path.segments {
        if with_stripped_ident(&seg.ident, &mut *pred) {
            return true;
        }
        match &seg.arguments {
            PathArguments::AngleBracketed(ab) => {
                for arg in &ab.args {
                    match arg {
                        GenericArgument::Type(inner) if type_has_ident_matching(inner, pred) => {
                            return true;
                        }
                        GenericArgument::AssocType(assoc)
                            if type_has_ident_matching(&assoc.ty, pred) =>
                        {
                            return true;
                        }
                        GenericArgument::Constraint(c)
                            if bounds_have_ident_matching(&c.bounds, pred) =>
                        {
                            return true;
                        }
                        _ => {}
                    }
                }
            }
            PathArguments::Parenthesized(p) => {
                if p.inputs.iter().any(|t| type_has_ident_matching(t, pred)) {
                    return true;
                }
                if let ReturnType::Type(_, ret) = &p.output
                    && type_has_ident_matching(ret, pred)
                {
                    return true;
                }
            }
            PathArguments::None => {}
        }
    }
    false
}

fn bounds_have_ident_matching(
    bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
    pred: &mut impl FnMut(&str) -> bool,
) -> bool {
    bounds.iter().any(|b| match b {
        syn::TypeParamBound::Trait(tb) => path_has_ident_matching(&tb.path, pred),
        _ => false,
    })
}

/// يتحقق مما إذا كان نوع `syn::Type` يذكر المعرّف `target` في أي موضع بنيوي.
#[must_use]
pub fn type_mentions_ident(ty: &Type, target: &str) -> bool {
    type_has_ident_matching(ty, &mut |name| name == target)
}

/// يتحقق مما إذا كان نوع `syn::Type` يذكر أي معرّف من `targets` في أي موضع بنيوي.
#[must_use]
pub fn type_mentions_any_ident(ty: &Type, targets: &[&str]) -> bool {
    type_has_ident_matching(ty, &mut |name| targets.contains(&name))
}

/// يتحقق مما إذا كان نوع `syn::Type` يحتوي مرجعًا بعمر صريح (`&'a T`).
#[must_use]
pub fn type_has_borrowed_lifetime(ty: &Type) -> bool {
    match ty {
        Type::Reference(r) => r.lifetime.is_some() || type_has_borrowed_lifetime(&r.elem),
        Type::Group(g) => type_has_borrowed_lifetime(&g.elem),
        Type::Paren(p) => type_has_borrowed_lifetime(&p.elem),
        Type::Slice(s) => type_has_borrowed_lifetime(&s.elem),
        Type::Array(a) => type_has_borrowed_lifetime(&a.elem),
        Type::Tuple(t) => t.elems.iter().any(type_has_borrowed_lifetime),
        Type::Path(tp) => tp.path.segments.iter().any(|seg| match &seg.arguments {
            PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                GenericArgument::Type(inner) => type_has_borrowed_lifetime(inner),
                GenericArgument::AssocType(assoc) => type_has_borrowed_lifetime(&assoc.ty),
                _ => false,
            }),
            _ => false,
        }),
        _ => false,
    }
}

/// يتحقق مما إذا كان نمط `syn::Pat` يذكر أي معرّف من `targets`.
#[must_use]
pub fn pat_mentions_any_ident(pat: &Pat, targets: &[&str]) -> bool {
    match pat {
        Pat::Ident(pi) => {
            ident_in_raw(&pi.ident, targets)
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, sub)| pat_mentions_any_ident(sub, targets))
        }
        Pat::Type(pt) => pat_mentions_any_ident(&pt.pat, targets),
        Pat::Paren(pp) => pat_mentions_any_ident(&pp.pat, targets),
        Pat::Reference(pr) => pat_mentions_any_ident(&pr.pat, targets),
        Pat::Tuple(pt) => pt.elems.iter().any(|p| pat_mentions_any_ident(p, targets)),
        Pat::Slice(ps) => ps.elems.iter().any(|p| pat_mentions_any_ident(p, targets)),
        Pat::TupleStruct(pts) => pts.elems.iter().any(|p| pat_mentions_any_ident(p, targets)),
        Pat::Struct(ps) => ps
            .fields
            .iter()
            .any(|fp| pat_mentions_any_ident(&fp.pat, targets)),
        Pat::Or(po) => po.cases.iter().any(|p| pat_mentions_any_ident(p, targets)),
        _ => false,
    }
}

/// يتحقق مما إذا كانت بصمة دالة `syn::Signature` (المعاملات أو نوع الإرجاع أو قيود `where`) تذكر أي معرّف من `targets`.
#[must_use]
pub fn sig_mentions_any_ident(sig: &Signature, targets: &[&str]) -> bool {
    if ident_in_raw(&sig.ident, targets) {
        return true;
    }
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg
            && (type_mentions_any_ident(&pt.ty, targets)
                || pat_mentions_any_ident(&pt.pat, targets))
        {
            return true;
        }
    }
    if let ReturnType::Type(_, ret) = &sig.output
        && type_mentions_any_ident(ret, targets)
    {
        return true;
    }
    for gp in &sig.generics.params {
        if let syn::GenericParam::Type(tp) = gp
            && (ident_in_raw(&tp.ident, targets)
                || bounds_have_ident_matching(&tp.bounds, &mut |n| targets.contains(&n)))
        {
            return true;
        }
    }
    if let Some(wc) = &sig.generics.where_clause {
        for pred in &wc.predicates {
            if let syn::WherePredicate::Type(pt) = pred
                && (type_mentions_any_ident(&pt.bounded_ty, targets)
                    || bounds_have_ident_matching(&pt.bounds, &mut |n| targets.contains(&n)))
            {
                return true;
            }
        }
    }
    false
}

/// يحوّل عقدة `syn` إلى تمثيل نصي قياسي للعرض التشخيصي أو الفهرسة (غير مخصّص للمسارات الشرطية).
#[cfg(feature = "quote-display")]
#[must_use]
pub fn format_tokens_display(node: &impl quote::ToTokens) -> String {
    let mut ts = proc_macro2::TokenStream::new();
    node.to_tokens(&mut ts);
    ts.to_string()
}
