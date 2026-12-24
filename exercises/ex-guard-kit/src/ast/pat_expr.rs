//! أدوات بنيوية مشتركة لفحص الأنماط (`syn::Pat`) والأنواع (`syn::Type`) والتعابير (`syn::Expr`) والمسارات (`syn::Path`).

use std::fmt::Write;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::{
    Expr, ExprLit, ExprPath, ExprReference, ExprUnary, GenericArgument, Lit, Pat, Path,
    PathArguments, Type, UnOp,
};

pub(super) fn unwrap_transparent_type(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

pub(super) fn type_contains_reference_to(ty: &Type, type_name: &str, inside_ref: bool) -> bool {
    match ty {
        Type::Group(g) => type_contains_reference_to(&g.elem, type_name, inside_ref),
        Type::Paren(p) => type_contains_reference_to(&p.elem, type_name, inside_ref),
        Type::Reference(tr) => type_contains_reference_to(&tr.elem, type_name, true),
        Type::Path(tp) => {
            if inside_ref
                && tp
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == type_name)
            {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    ab.args.iter().any(|arg| {
                        matches!(arg, GenericArgument::Type(inner) if type_contains_reference_to(inner, type_name, inside_ref))
                    })
                } else {
                    false
                }
            })
        }
        Type::Tuple(tt) => tt
            .elems
            .iter()
            .any(|elem| type_contains_reference_to(elem, type_name, inside_ref)),
        Type::Slice(ts) => type_contains_reference_to(&ts.elem, type_name, inside_ref),
        Type::Array(ta) => type_contains_reference_to(&ta.elem, type_name, inside_ref),
        Type::Ptr(tp) => type_contains_reference_to(&tp.elem, type_name, inside_ref),
        _ => false,
    }
}

pub(super) fn type_root_ident(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = unwrap_transparent_type(ty) {
        tp.path.segments.last().map(|seg| seg.ident.to_string())
    } else {
        None
    }
}

/// يستخرج جميع المعرّفات المربوطة في نمط `syn::Pat` بشكل عودي
/// (يشمل Tuple وTupleStruct وStruct وSlice وReference وType وParen وOr).
pub(super) fn collect_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            let s = pi.ident.to_string();
            if s != "_" && !out.contains(&s) {
                out.push(s);
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        Pat::Paren(pp) => collect_pat_idents(&pp.pat, out),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Struct(ps) => {
            for field in &ps.fields {
                collect_pat_idents(&field.pat, out);
            }
        }
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_idents(case, out);
            }
        }
        _ => {}
    }
}

pub(super) fn path_ends_with(path: &Path, segments: &[&str]) -> bool {
    if segments.is_empty() || path.segments.len() < segments.len() {
        return false;
    }
    let start = path.segments.len() - segments.len();
    path.segments
        .iter()
        .skip(start)
        .zip(segments.iter())
        .all(|(seg, expected)| seg.ident == expected)
}

pub(super) fn path_starts_with(path: &Path, prefix: &[&str]) -> bool {
    if prefix.is_empty() || path.segments.len() < prefix.len() {
        return false;
    }
    path.segments
        .iter()
        .zip(prefix.iter())
        .all(|(seg, expected)| seg.ident == expected)
}

pub(super) fn pat_binds_ident(pat: &Pat, name: &str) -> bool {
    match pat {
        Pat::Ident(pi) => {
            pi.ident == name
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, sub)| pat_binds_ident(sub, name))
        }
        Pat::Tuple(pt) => pt.elems.iter().any(|p| pat_binds_ident(p, name)),
        Pat::TupleStruct(pts) => pts.elems.iter().any(|p| pat_binds_ident(p, name)),
        Pat::Struct(ps) => ps.fields.iter().any(|f| pat_binds_ident(&f.pat, name)),
        Pat::Slice(ps) => ps.elems.iter().any(|p| pat_binds_ident(p, name)),
        Pat::Reference(pr) => pat_binds_ident(&pr.pat, name),
        Pat::Type(pt) => pat_binds_ident(&pt.pat, name),
        Pat::Paren(pp) => pat_binds_ident(&pp.pat, name),
        Pat::Or(po) => po.cases.iter().any(|p| pat_binds_ident(p, name)),
        _ => false,
    }
}

pub(super) fn pat_is_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => {
            if let Some((_, sub)) = &pi.subpat {
                return pat_is_wildcard(sub);
            }
            let name = pi.ident.to_string();
            name.starts_with('_') || name.chars().next().is_some_and(char::is_lowercase)
        }
        Pat::Or(po) => po.cases.iter().any(pat_is_wildcard),
        Pat::Paren(pp) => pat_is_wildcard(&pp.pat),
        Pat::Reference(pr) => pat_is_wildcard(&pr.pat),
        Pat::Type(pt) => pat_is_wildcard(&pt.pat),
        _ => false,
    }
}

pub(super) fn unwrap_transparent_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(ExprReference { expr: inner, .. }) => expr = inner,
            Expr::Unary(ExprUnary {
                op: UnOp::Deref(_),
                expr: inner,
                ..
            }) => expr = inner,
            _ => return expr,
        }
    }
}

pub(super) fn expr_plain_ident(expr: &Expr) -> Option<&proc_macro2::Ident> {
    match unwrap_transparent_expr(expr) {
        Expr::Path(ExprPath { path, .. }) => path.get_ident(),
        _ => None,
    }
}

pub(super) fn expr_is_plain_ident(expr: &Expr, ident: &str) -> bool {
    expr_plain_ident(expr).is_some_and(|id| id == ident)
}

pub(super) fn unwrap_parens_and_groups(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

pub(super) fn expr_int_literal(expr: &Expr) -> Option<u128> {
    match unwrap_parens_and_groups(expr) {
        Expr::Lit(ExprLit {
            lit: Lit::Int(li), ..
        }) => li.base10_parse::<u128>().ok(),
        _ => None,
    }
}

pub(super) fn path_args_have_type_root(args: &PathArguments, type_name: &str) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    ab.args.iter().any(|arg| {
        matches!(
            arg,
            GenericArgument::Type(ty) if type_root_ident(ty).as_deref() == Some(type_name)
        )
    })
}

pub(super) fn path_args_have_const_int(args: &PathArguments, value: u128) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    ab.args.iter().any(|arg| {
        matches!(
            arg,
            GenericArgument::Const(expr) if expr_int_literal(expr) == Some(value)
        )
    })
}

pub(super) fn pat_has_mut_binding(pat: &Pat, ident: &str) -> bool {
    match pat {
        Pat::Ident(pi) => {
            (pi.mutability.is_some() && pi.ident == ident)
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, sub)| pat_has_mut_binding(sub, ident))
        }
        Pat::Type(pt) => pat_has_mut_binding(&pt.pat, ident),
        Pat::Reference(pr) => pat_has_mut_binding(&pr.pat, ident),
        Pat::Paren(pp) => pat_has_mut_binding(&pp.pat, ident),
        Pat::Tuple(pt) => pt.elems.iter().any(|e| pat_has_mut_binding(e, ident)),
        Pat::TupleStruct(pts) => pts.elems.iter().any(|e| pat_has_mut_binding(e, ident)),
        Pat::Struct(ps) => ps.fields.iter().any(|f| pat_has_mut_binding(&f.pat, ident)),
        Pat::Slice(ps) => ps.elems.iter().any(|e| pat_has_mut_binding(e, ident)),
        Pat::Or(po) => po.cases.iter().any(|c| pat_has_mut_binding(c, ident)),
        _ => false,
    }
}

pub(super) fn pat_is_slice_with_named_bindings(pat: &Pat, min_bindings: usize) -> bool {
    match pat {
        Pat::Type(pt) => pat_is_slice_with_named_bindings(&pt.pat, min_bindings),
        Pat::Reference(pr) => pat_is_slice_with_named_bindings(&pr.pat, min_bindings),
        Pat::Paren(pp) => pat_is_slice_with_named_bindings(&pp.pat, min_bindings),
        Pat::Slice(ps) => {
            let mut named = Vec::new();
            for elem in &ps.elems {
                collect_pat_idents(elem, &mut named);
            }
            named.len() >= min_bindings
        }
        Pat::Or(po) => po
            .cases
            .iter()
            .any(|c| pat_is_slice_with_named_bindings(c, min_bindings)),
        _ => false,
    }
}

fn collect_ref_mut_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            if pi.by_ref.is_some() && pi.mutability.is_some() {
                let s = pi.ident.to_string();
                if s != "_" && !out.contains(&s) {
                    out.push(s);
                }
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_ref_mut_pat_idents(sub, out);
            }
        }
        Pat::Type(pt) => collect_ref_mut_pat_idents(&pt.pat, out),
        Pat::Reference(pr) => collect_ref_mut_pat_idents(&pr.pat, out),
        Pat::Paren(pp) => collect_ref_mut_pat_idents(&pp.pat, out),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_ref_mut_pat_idents(elem, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_ref_mut_pat_idents(elem, out);
            }
        }
        Pat::Struct(ps) => {
            for field in &ps.fields {
                collect_ref_mut_pat_idents(&field.pat, out);
            }
        }
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_ref_mut_pat_idents(elem, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_ref_mut_pat_idents(case, out);
            }
        }
        _ => {}
    }
}

pub(super) fn pat_is_slice_with_ref_mut_bindings(pat: &Pat, min_bindings: usize) -> bool {
    match pat {
        Pat::Type(pt) => pat_is_slice_with_ref_mut_bindings(&pt.pat, min_bindings),
        Pat::Reference(pr) => pat_is_slice_with_ref_mut_bindings(&pr.pat, min_bindings),
        Pat::Paren(pp) => pat_is_slice_with_ref_mut_bindings(&pp.pat, min_bindings),
        Pat::Slice(ps) => {
            let mut named = Vec::new();
            for elem in &ps.elems {
                collect_ref_mut_pat_idents(elem, &mut named);
            }
            named.len() >= min_bindings
        }
        Pat::Or(po) => po
            .cases
            .iter()
            .any(|c| pat_is_slice_with_ref_mut_bindings(c, min_bindings)),
        _ => false,
    }
}

pub(super) fn expr_is_mut_slice_borrow_of(expr: &Expr, target_ident: &str) -> bool {
    match unwrap_parens_and_groups(expr) {
        Expr::Reference(er) if er.mutability.is_some() => {
            match unwrap_parens_and_groups(&er.expr) {
                Expr::Path(ep) => ep.path.is_ident(target_ident),
                Expr::Index(idx) => {
                    matches!(
                        unwrap_parens_and_groups(&idx.expr),
                        Expr::Path(ep) if ep.path.is_ident(target_ident)
                    ) && matches!(unwrap_parens_and_groups(&idx.index), Expr::Range(_))
                }
                _ => false,
            }
        }
        Expr::MethodCall(mc) if mc.method == "as_mut_slice" && mc.args.is_empty() => {
            expr_is_plain_ident(&mc.receiver, target_ident)
        }
        _ => false,
    }
}

/// يكتب تيار الرموز مباشرةً في `String` مضغوط دون مسافات ودون إنشاء سلسلة وسيطة.
pub(super) fn format_tokens_compact(tokens: TokenStream) -> String {
    fn write_stream(ts: TokenStream, out: &mut String) {
        for tt in ts {
            match tt {
                TokenTree::Group(g) => {
                    let (open, close) = match g.delimiter() {
                        Delimiter::Parenthesis => ("(", ")"),
                        Delimiter::Brace => ("{", "}"),
                        Delimiter::Bracket => ("[", "]"),
                        Delimiter::None => ("", ""),
                    };
                    out.push_str(open);
                    write_stream(g.stream(), out);
                    out.push_str(close);
                }
                TokenTree::Ident(id) => {
                    let _ = write!(out, "{id}");
                }
                TokenTree::Punct(p) => out.push(p.as_char()),
                TokenTree::Literal(l) => {
                    let _ = write!(out, "{l}");
                }
            }
        }
    }
    let mut out = String::new();
    write_stream(tokens, &mut out);
    out
}

fn is_split_api(ident: &proc_macro2::Ident, split_apis: &[&str]) -> bool {
    split_apis.iter().any(|&api| ident == api)
}

fn expr_is_bare_split_call(expr: &Expr, split_apis: &[&str]) -> bool {
    match unwrap_parens_and_groups(expr) {
        Expr::MethodCall(mc) => is_split_api(&mc.method, split_apis),
        Expr::Call(c) => matches!(
            unwrap_parens_and_groups(&c.func),
            Expr::Path(ep)
                if ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| is_split_api(&seg.ident, split_apis))
        ),
        _ => false,
    }
}

fn expr_has_split_api_call(expr: &Expr, split_apis: &[&str]) -> bool {
    super::walker::any_in_expr(expr, |ev| match ev {
        super::walker::AstEvent::ExprMethodCall(mc) => is_split_api(&mc.method, split_apis),
        super::walker::AstEvent::ExprCall(c) => matches!(
            unwrap_parens_and_groups(&c.func),
            Expr::Path(ep)
                if ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| is_split_api(&seg.ident, split_apis))
        ),
        _ => false,
    })
}

pub(super) fn block_has_non_wildcard_slice_split(block: &syn::Block, split_apis: &[&str]) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        syn::Stmt::Local(local) => {
            let mut names = Vec::new();
            collect_pat_idents(&local.pat, &mut names);
            if !names.iter().any(|n| !n.starts_with('_')) {
                return false;
            }
            local.init.as_ref().is_some_and(|init| {
                expr_has_split_api_call(&init.expr, split_apis)
                    || init
                        .diverge
                        .as_ref()
                        .is_some_and(|(_, d)| expr_has_split_api_call(d, split_apis))
            })
        }
        syn::Stmt::Expr(expr, Some(_semi)) => {
            if expr_is_bare_split_call(expr, split_apis) {
                return false;
            }
            match expr {
                Expr::Block(eb) => block_has_non_wildcard_slice_split(&eb.block, split_apis),
                Expr::Unsafe(eu) => block_has_non_wildcard_slice_split(&eu.block, split_apis),
                Expr::If(ei) => {
                    expr_has_split_api_call(&ei.cond, split_apis)
                        || block_has_non_wildcard_slice_split(&ei.then_branch, split_apis)
                        || ei
                            .else_branch
                            .as_ref()
                            .is_some_and(|(_, e)| expr_has_split_api_call(e, split_apis))
                }
                Expr::ForLoop(ef) => {
                    expr_has_split_api_call(&ef.expr, split_apis)
                        || block_has_non_wildcard_slice_split(&ef.body, split_apis)
                }
                Expr::While(ew) => {
                    expr_has_split_api_call(&ew.cond, split_apis)
                        || block_has_non_wildcard_slice_split(&ew.body, split_apis)
                }
                Expr::Loop(el) => block_has_non_wildcard_slice_split(&el.body, split_apis),
                _ => expr_has_split_api_call(expr, split_apis),
            }
        }
        syn::Stmt::Expr(expr, None) => expr_has_split_api_call(expr, split_apis),
        syn::Stmt::Macro(sm) => split_apis.iter().any(|&api| {
            super::walker::any_in_block(
                &syn::Block {
                    brace_token: Default::default(),
                    stmts: vec![syn::Stmt::Macro(sm.clone())],
                },
                |ev| match ev {
                    super::walker::AstEvent::ExprMethodCall(mc) => mc.method == api,
                    super::walker::AstEvent::ExprCall(c) => matches!(
                        unwrap_parens_and_groups(&c.func),
                        Expr::Path(ep)
                            if ep.path.segments.last().is_some_and(|seg| seg.ident == api)
                    ),
                    _ => false,
                },
            )
        }),
        syn::Stmt::Item(_) => false,
    })
}
