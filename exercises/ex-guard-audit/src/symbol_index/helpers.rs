//! دوال مساعدة لتنسيق الأنواع والسمات والرؤية واستخراج أسماء `use` في `symbol_index`.

use quote::ToTokens;
use syn::{
    Attribute, Block, Expr, FnArg, GenericArgument, GenericParam, Generics, Meta, PathArguments,
    ReturnType, Signature, Stmt, Type, TypeParamBound, UseTree, Visibility, WherePredicate,
};

use ex_guard_kit::ast::attrs_is_test_only;

pub(super) fn adjust_line(line: usize, offset: usize) -> usize {
    line.saturating_sub(offset).max(1)
}

pub(super) fn format_visibility(vis: &Visibility) -> String {
    match vis {
        Visibility::Public(_) => "pub".to_owned(),
        Visibility::Restricted(r) => {
            let path = normalize_tokens(&r.path.to_token_stream().to_string());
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
    normalize_tokens(&ty.to_token_stream().to_string())
}

pub(super) fn extract_param_types(sig: &Signature) -> Vec<String> {
    sig.inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Receiver(r) => normalize_tokens(&r.to_token_stream().to_string()),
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
    normalize_tokens(&expr.to_token_stream().to_string())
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
            .map_or_else(|| format_type(ty), |s| s.ident.to_string()),
        _ => format_type(ty),
    }
}

pub(super) fn attrs_is_cfg_test_or_kani(attrs: &[Attribute]) -> bool {
    if attrs_is_test_only(attrs) {
        return true;
    }
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut has_kani = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("kani") {
                has_kani = true;
            }
            Ok(())
        });
        has_kani
    })
}

pub(super) fn attrs_has_cfg_not_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("not") {
                let _ = meta.parse_nested_meta(|inner| {
                    if inner.path.is_ident("test") {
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
    attrs.iter().any(|a| a.path().is_ident(ident))
}

pub(super) fn attrs_has_test(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"))
}

pub(super) fn attrs_is_proc_macro(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("proc_macro")
            || a.path().is_ident("proc_macro_derive")
            || a.path().is_ident("proc_macro_attribute")
    })
}

pub(super) fn attrs_extract_list_idents(attrs: &[Attribute], attr_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident(attr_name) {
            continue;
        }
        let _ = attr.parse_nested_meta(|meta| {
            let p = normalize_tokens(&meta.path.to_token_stream().to_string());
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
        if !attr.path().is_ident("path") {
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
            let seg = p.ident.to_string();
            collect_use_tree_names_inner(&p.tree, Some(seg.as_str()), out);
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            if name == "self" {
                if let Some(p) = parent
                    && !matches!(p, "self" | "super" | "crate")
                {
                    out.push(p.to_owned());
                }
            } else {
                out.push(name);
            }
        }
        UseTree::Rename(r) => {
            let name = r.rename.to_string();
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
            GenericParam::Type(tp) => tp.ident.to_string(),
            GenericParam::Const(cp) => cp.ident.to_string(),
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

pub(super) fn block_has_todo_or_unimplemented(block: &Block) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    if expr_has_todo_or_unimplemented(&init.expr) {
                        return true;
                    }
                    if let Some((_, d)) = &init.diverge
                        && expr_has_todo_or_unimplemented(d)
                    {
                        return true;
                    }
                }
            }
            Stmt::Expr(e, _) => {
                if expr_has_todo_or_unimplemented(e) {
                    return true;
                }
            }
            Stmt::Macro(m) => {
                if mac_is_todo_or_unimplemented(&m.mac) {
                    return true;
                }
            }
            Stmt::Item(_) => {}
        }
    }
    false
}

fn expr_has_todo_or_unimplemented(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(m) => mac_is_todo_or_unimplemented(&m.mac),
        Expr::Block(b) => block_has_todo_or_unimplemented(&b.block),
        Expr::Unsafe(u) => block_has_todo_or_unimplemented(&u.block),
        Expr::Async(a) => block_has_todo_or_unimplemented(&a.block),
        Expr::If(i) => {
            expr_has_todo_or_unimplemented(&i.cond)
                || block_has_todo_or_unimplemented(&i.then_branch)
                || i.else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_todo_or_unimplemented(e))
        }
        Expr::Match(m) => {
            expr_has_todo_or_unimplemented(&m.expr)
                || m.arms
                    .iter()
                    .any(|a| expr_has_todo_or_unimplemented(&a.body))
        }
        Expr::Loop(l) => block_has_todo_or_unimplemented(&l.body),
        Expr::While(w) => {
            expr_has_todo_or_unimplemented(&w.cond) || block_has_todo_or_unimplemented(&w.body)
        }
        Expr::ForLoop(f) => {
            expr_has_todo_or_unimplemented(&f.expr) || block_has_todo_or_unimplemented(&f.body)
        }
        Expr::Closure(cl) => expr_has_todo_or_unimplemented(&cl.body),
        Expr::Call(c) => {
            expr_has_todo_or_unimplemented(&c.func)
                || c.args.iter().any(expr_has_todo_or_unimplemented)
        }
        Expr::MethodCall(mc) => {
            expr_has_todo_or_unimplemented(&mc.receiver)
                || mc.args.iter().any(expr_has_todo_or_unimplemented)
        }
        Expr::Return(r) => r
            .expr
            .as_deref()
            .is_some_and(expr_has_todo_or_unimplemented),
        Expr::Paren(p) => expr_has_todo_or_unimplemented(&p.expr),
        Expr::Group(g) => expr_has_todo_or_unimplemented(&g.expr),
        Expr::Try(t) => expr_has_todo_or_unimplemented(&t.expr),
        Expr::Await(a) => expr_has_todo_or_unimplemented(&a.base),
        Expr::Reference(r) => expr_has_todo_or_unimplemented(&r.expr),
        Expr::Unary(u) => expr_has_todo_or_unimplemented(&u.expr),
        Expr::Binary(b) => {
            expr_has_todo_or_unimplemented(&b.left) || expr_has_todo_or_unimplemented(&b.right)
        }
        _ => false,
    }
}

fn mac_is_todo_or_unimplemented(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|s| s.ident == "todo" || s.ident == "unimplemented")
}

fn type_contains_result(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.iter().any(|s| s.ident == "Result"),
        Type::Paren(p) => type_contains_result(&p.elem),
        Type::Group(g) => type_contains_result(&g.elem),
        _ => false,
    }
}

fn expr_is_ok_unit(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_ok_unit(&p.expr),
        Expr::Group(g) => expr_is_ok_unit(&g.expr),
        Expr::Call(call) => {
            let Expr::Path(ep) = call.func.as_ref() else {
                return false;
            };
            if ep.path.segments.last().is_none_or(|s| s.ident != "Ok") || call.args.len() != 1 {
                return false;
            }
            let mut arg = &call.args[0];
            loop {
                match arg {
                    Expr::Paren(p) => arg = &p.expr,
                    Expr::Group(g) => arg = &g.expr,
                    Expr::Tuple(t) => return t.elems.is_empty(),
                    _ => return false,
                }
            }
        }
        _ => false,
    }
}

fn macro_path_is_fallible(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|s| s.ident == "bail" || s.ident == "ensure")
}

pub(super) fn fn_is_infallible_result_main(
    sig: &Signature,
    block: Option<&Block>,
    in_fn_body: bool,
) -> bool {
    if in_fn_body || sig.ident != "main" {
        return false;
    }
    let ReturnType::Type(_, ret_ty) = &sig.output else {
        return false;
    };
    if !type_contains_result(ret_ty) {
        return false;
    }
    let Some(block) = block else {
        return false;
    };
    let tail_is_ok_unit = match block.stmts.last() {
        Some(Stmt::Expr(expr, None)) => expr_is_ok_unit(expr),
        Some(Stmt::Expr(Expr::Return(ret), _)) => ret.expr.as_deref().is_some_and(expr_is_ok_unit),
        _ => false,
    };
    if !tail_is_ok_unit {
        return false;
    }
    let mut fallible = false;
    let _ = ex_guard_kit::ast::walker::walk_block_prunable(block, true, |ev, _| {
        if fallible {
            return ex_guard_kit::ast::walker::WalkAction::SkipChildren;
        }
        match ev {
            ex_guard_kit::ast::walker::AstEvent::Item(_)
            | ex_guard_kit::ast::walker::AstEvent::Expr(Expr::Closure(_) | Expr::Async(_)) => {
                ex_guard_kit::ast::walker::WalkAction::SkipChildren
            }
            ex_guard_kit::ast::walker::AstEvent::Expr(Expr::Try(_)) => {
                fallible = true;
                ex_guard_kit::ast::walker::WalkAction::SkipChildren
            }
            ex_guard_kit::ast::walker::AstEvent::Stmt(Stmt::Macro(sm))
                if macro_path_is_fallible(&sm.mac.path) =>
            {
                fallible = true;
                ex_guard_kit::ast::walker::WalkAction::SkipChildren
            }
            ex_guard_kit::ast::walker::AstEvent::Expr(Expr::Macro(em))
                if macro_path_is_fallible(&em.mac.path) =>
            {
                fallible = true;
                ex_guard_kit::ast::walker::WalkAction::SkipChildren
            }
            ex_guard_kit::ast::walker::AstEvent::Expr(Expr::Call(call)) => {
                if let Expr::Path(ep) = call.func.as_ref()
                    && ep.path.segments.last().is_some_and(|s| s.ident == "Err")
                {
                    fallible = true;
                    return ex_guard_kit::ast::walker::WalkAction::SkipChildren;
                }
                ex_guard_kit::ast::walker::WalkAction::Continue
            }
            ex_guard_kit::ast::walker::AstEvent::Expr(Expr::Return(ret)) => {
                if !ret.expr.as_deref().is_some_and(expr_is_ok_unit) {
                    fallible = true;
                    return ex_guard_kit::ast::walker::WalkAction::SkipChildren;
                }
                ex_guard_kit::ast::walker::WalkAction::Continue
            }
            _ => ex_guard_kit::ast::walker::WalkAction::Continue,
        }
    });
    !fallible
}
