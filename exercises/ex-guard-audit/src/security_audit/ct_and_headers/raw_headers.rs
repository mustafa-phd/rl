//! تدقيق `impl FromRequestParts` الذي يثق بترويسات الهوية الخام دون استدعاء `Actor::authenticate`/`AuthIssuer`.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{
    ReachableEvent, alias_resolves_to, walk_macro_cursor_tokens, walk_reachable_block,
};
use ex_ast_core::shared::{
    ident_in_raw, ident_to_owned_stripped, last_type_ident, unwrap_expr_parens_groups,
    with_stripped_ident,
};
use syn::{Block, Expr, ImplItem, Item, Lit, Pat, Stmt, Type};

use super::super::{
    SecurityAuditFinding, contains_ascii_case_insensitive, impl_is_from_request_parts, visit_impls,
};

const RAW_IDENTITY_HEADERS: &[&str] = &["x-user-id", "x-tenant-id", "x-role"];
const VERIFIED_AUTH_TYPE_SUFFIXES: &[&str] = &[
    "AuthIssuer",
    "Authenticator",
    "AuthVerifier",
    "TokenVerifier",
    "SessionVerifier",
    "SessionIssuer",
];

fn match_raw_headers_in_str(text: &str, out: &mut HashSet<&'static str>) {
    for &hdr in RAW_IDENTITY_HEADERS {
        if contains_ascii_case_insensitive(text, hdr) {
            out.insert(hdr);
        }
    }
}

fn collect_concat_literals_cursor(mut cursor: syn::buffer::Cursor<'_>, out: &mut String) {
    while !cursor.eof() {
        if let Some((lit, next)) = cursor.literal() {
            if let Ok(ls) = syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
            {
                out.push_str(&ls.value());
            }
            cursor = next;
        } else if let Some((id, next)) = cursor.ident() {
            if id == "concat"
                && let Some((p, after_bang)) = next.punct()
                && p.as_char() == '!'
                && let Some((inner, _, _, after_group)) = after_bang.any_group()
            {
                collect_concat_literals_cursor(inner, out);
                cursor = after_group;
                continue;
            }
            cursor = next;
        } else if let Some((inner, _, _, next)) = cursor.any_group() {
            collect_concat_literals_cursor(inner, out);
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
}

fn collect_headers_in_macro(m: &syn::Macro, skip_stringify: bool, out: &mut HashSet<&'static str>) {
    if skip_stringify
        && m.path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "stringify")
    {
        return;
    }
    if m.path
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "concat")
    {
        let mut joined = String::new();
        let _ = m.parse_body_with(|input: syn::parse::ParseStream<'_>| {
            input.step(|cursor| {
                collect_concat_literals_cursor(*cursor, &mut joined);
                Ok(((), syn::buffer::Cursor::empty()))
            })
        });
        match_raw_headers_in_str(&joined, out);
        return;
    }
    let _ = walk_macro_cursor_tokens(m, |cursor| {
        if let Some((id, next)) = cursor.ident()
            && id == "concat"
            && let Some((p, after_bang)) = next.punct()
            && p.as_char() == '!'
            && let Some((inner, _, _, _)) = after_bang.any_group()
        {
            let mut joined = String::new();
            collect_concat_literals_cursor(inner, &mut joined);
            match_raw_headers_in_str(&joined, out);
        } else if let Some((lit, _)) = cursor.literal() {
            match_raw_headers_in_str(&lit.to_string(), out);
        }
        ControlFlow::Continue::<()>(())
    });
}

fn collect_headers_in_expr(expr: &Expr, out: &mut HashSet<&'static str>) {
    let _ = ex_ast_core::ast::walker::walk_expr_prunable(expr, false, |ev, _| match ev {
        AstEvent::LitStr(ls) => {
            match_raw_headers_in_str(&ls.value(), out);
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::Lit(el)) => {
            if let Lit::ByteStr(bs) = &el.lit {
                let bytes = bs.value();
                let lossy = String::from_utf8_lossy(&bytes);
                match_raw_headers_in_str(&lossy, out);
            }
            WalkAction::Continue
        }
        AstEvent::Macro(m) => {
            collect_headers_in_macro(m, false, out);
            WalkAction::SkipChildren
        }
        _ => WalkAction::Continue,
    });
}

fn is_verified_auth_type_name(name: &str, aliases: &HashMap<String, Vec<String>>) -> bool {
    name == "Actor"
        || name == "ActorContext"
        || name == "AuthIssuer"
        || alias_resolves_to(name, "Actor", aliases)
        || alias_resolves_to(name, "AuthIssuer", aliases)
        || VERIFIED_AUTH_TYPE_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

fn type_contains_verified_auth_name(ty: &Type, aliases: &HashMap<String, Vec<String>>) -> bool {
    match ty {
        Type::Path(tp) => {
            if tp.path.segments.iter().any(|seg| {
                with_stripped_ident(&seg.ident, |name| is_verified_auth_type_name(name, aliases))
            }) {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                    ab.args.iter().any(|arg| {
                        matches!(
                            arg,
                            syn::GenericArgument::Type(inner)
                                if type_contains_verified_auth_name(inner, aliases)
                        )
                    })
                } else {
                    false
                }
            })
        }
        Type::Reference(r) => type_contains_verified_auth_name(&r.elem, aliases),
        Type::Paren(p) => type_contains_verified_auth_name(&p.elem, aliases),
        Type::Group(g) => type_contains_verified_auth_name(&g.elem, aliases),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_verified_auth_name(e, aliases)),
        _ => false,
    }
}

fn collect_file_const_headers_and_auth_fields(
    parsed: &ex_ast_core::ast::ParsedSource,
    skip_cfg_test: bool,
) -> (
    HashMap<String, Vec<&'static str>>,
    HashSet<String>,
    HashSet<String>,
) {
    let mut const_headers: HashMap<String, Vec<&'static str>> = HashMap::new();
    let mut verified_auth_fields: HashSet<String> = HashSet::new();
    let mut verified_auth_methods: HashSet<String> = HashSet::new();
    let opts = ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, walk_ctx| match item {
        Item::Const(c) => {
            let mut hdrs = HashSet::new();
            collect_headers_in_expr(&c.expr, &mut hdrs);
            if !hdrs.is_empty() {
                let mut vec: Vec<&'static str> = hdrs.into_iter().collect();
                vec.sort_unstable();
                const_headers.insert(ident_to_owned_stripped(&c.ident), vec);
            }
        }
        Item::Static(s) => {
            let mut hdrs = HashSet::new();
            collect_headers_in_expr(&s.expr, &mut hdrs);
            if !hdrs.is_empty() {
                let mut vec: Vec<&'static str> = hdrs.into_iter().collect();
                vec.sort_unstable();
                const_headers.insert(ident_to_owned_stripped(&s.ident), vec);
            }
        }
        Item::Struct(s) => {
            if let syn::Fields::Named(named) = &s.fields {
                for field in &named.named {
                    if let Some(ident) = &field.ident
                        && type_contains_verified_auth_name(&field.ty, walk_ctx.aliases)
                    {
                        verified_auth_fields.insert(ident_to_owned_stripped(ident));
                    }
                }
            }
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && let syn::ReturnType::Type(_, ret_ty) = &m.sig.output
                    && type_contains_verified_auth_name(ret_ty, walk_ctx.aliases)
                {
                    verified_auth_methods.insert(ident_to_owned_stripped(&m.sig.ident));
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let syn::TraitItem::Fn(m) = ti
                    && let syn::ReturnType::Type(_, ret_ty) = &m.sig.output
                    && type_contains_verified_auth_name(ret_ty, walk_ctx.aliases)
                {
                    verified_auth_methods.insert(ident_to_owned_stripped(&m.sig.ident));
                }
            }
        }
        _ => {}
    });
    (const_headers, verified_auth_fields, verified_auth_methods)
}

fn expr_resolves_to_verified_auth(
    expr: &Expr,
    verified_locals: &HashSet<String>,
    verified_auth_fields: &HashSet<String>,
    verified_auth_methods: &HashSet<String>,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let inner = unwrap_expr_parens_groups(expr);
    match inner {
        Expr::Reference(r) => expr_resolves_to_verified_auth(
            &r.expr,
            verified_locals,
            verified_auth_fields,
            verified_auth_methods,
            aliases,
        ),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr_resolves_to_verified_auth(
            &u.expr,
            verified_locals,
            verified_auth_fields,
            verified_auth_methods,
            aliases,
        ),
        Expr::Try(t) => expr_resolves_to_verified_auth(
            &t.expr,
            verified_locals,
            verified_auth_fields,
            verified_auth_methods,
            aliases,
        ),
        Expr::Await(a) => expr_resolves_to_verified_auth(
            &a.base,
            verified_locals,
            verified_auth_fields,
            verified_auth_methods,
            aliases,
        ),
        Expr::Path(ep) => {
            if ep.path.segments.iter().any(|seg| {
                with_stripped_ident(&seg.ident, |name| is_verified_auth_type_name(name, aliases))
            }) {
                return true;
            }
            ep.path
                .get_ident()
                .is_some_and(|id| with_stripped_ident(id, |name| verified_locals.contains(name)))
        }
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) {
                return ep.path.segments.iter().any(|seg| {
                    with_stripped_ident(&seg.ident, |name| {
                        is_verified_auth_type_name(name, aliases)
                    })
                });
            }
            false
        }
        Expr::Field(ef) => match &ef.member {
            syn::Member::Named(ident) => {
                with_stripped_ident(ident, |name| verified_auth_fields.contains(name))
                    || expr_resolves_to_verified_auth(
                        &ef.base,
                        verified_locals,
                        verified_auth_fields,
                        verified_auth_methods,
                        aliases,
                    )
            }
            syn::Member::Unnamed(_) => expr_resolves_to_verified_auth(
                &ef.base,
                verified_locals,
                verified_auth_fields,
                verified_auth_methods,
                aliases,
            ),
        },
        Expr::MethodCall(mc) => {
            if ident_in_raw(
                &mc.method,
                &[
                    "as_ref", "as_mut", "clone", "deref", "borrow", "unwrap", "expect",
                ],
            ) {
                return expr_resolves_to_verified_auth(
                    &mc.receiver,
                    verified_locals,
                    verified_auth_fields,
                    verified_auth_methods,
                    aliases,
                );
            }
            with_stripped_ident(&mc.method, |name| verified_auth_methods.contains(name))
        }
        _ => false,
    }
}

fn collect_verified_locals_from_pat(pat: &Pat, out: &mut HashSet<String>) {
    match pat {
        Pat::Ident(pi) => {
            out.insert(ident_to_owned_stripped(&pi.ident));
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_verified_locals_from_pat(elem, out);
            }
        }
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_verified_locals_from_pat(elem, out);
            }
        }
        Pat::Reference(pr) => collect_verified_locals_from_pat(&pr.pat, out),
        Pat::Type(pt) => collect_verified_locals_from_pat(&pt.pat, out),
        Pat::Paren(pp) => collect_verified_locals_from_pat(&pp.pat, out),
        _ => {}
    }
}

fn collect_verified_locals(
    sig: &syn::Signature,
    block: &Block,
    verified_auth_fields: &HashSet<String>,
    verified_auth_methods: &HashSet<String>,
    aliases: &HashMap<String, Vec<String>>,
) -> HashSet<String> {
    let mut verified = HashSet::new();
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && type_contains_verified_auth_name(&pt.ty, aliases)
        {
            collect_verified_locals_from_pat(&pt.pat, &mut verified);
        }
    }
    let _ = walk_block_prunable(block, false, |ev, _| {
        if let AstEvent::Stmt(Stmt::Local(loc)) = ev {
            let mut is_verified = false;
            if let Pat::Type(pt) = &loc.pat
                && type_contains_verified_auth_name(&pt.ty, aliases)
            {
                is_verified = true;
            }
            if !is_verified
                && let Some(init) = &loc.init
                && expr_resolves_to_verified_auth(
                    &init.expr,
                    &verified,
                    verified_auth_fields,
                    verified_auth_methods,
                    aliases,
                )
            {
                is_verified = true;
            }
            if is_verified {
                collect_verified_locals_from_pat(&loc.pat, &mut verified);
            }
        }
        WalkAction::Continue
    });
    verified
}

/// يرفض كتل `impl FromRequestParts` التي تقرأ ترويسات هوية خام دون استدعاء `Actor::authenticate`/`AuthIssuer`.
#[must_use]
pub fn audit_from_request_parts_raw_headers(
    ctx: &crate::AuditContext<'_>,
) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let (const_headers, verified_auth_fields, verified_auth_methods) =
        collect_file_const_headers_and_auth_fields(parsed, skip_cfg_test);
    let mut findings = Vec::new();
    visit_impls(parsed, skip_cfg_test, &mut |imp, ctx| {
        if !impl_is_from_request_parts(imp, ctx.aliases) {
            return;
        }
        let Some(extractor_ident) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let extractor_name = ident_to_owned_stripped(extractor_ident);
        let mut found_headers: HashSet<&'static str> = HashSet::new();
        let mut has_auth_call = false;
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii {
                scan_from_request_parts_block(
                    &m.sig,
                    &m.block,
                    ctx.aliases,
                    &const_headers,
                    &verified_auth_fields,
                    &verified_auth_methods,
                    &mut found_headers,
                    &mut has_auth_call,
                );
            }
        }
        if !found_headers.is_empty() && !has_auth_call {
            let mut sorted: Vec<&str> = found_headers.into_iter().collect();
            sorted.sort_unstable();
            let headers_str = sorted
                .iter()
                .map(|h| format!("`{h}`"))
                .collect::<Vec<_>>()
                .join(", ");
            let detail = format!(
                "security-drift lint: `impl FromRequestParts` for `{extractor_name}` trusts raw identity header(s) ({headers_str}) without calling `Actor::authenticate` / `Actor::authenticate_at` / `AuthIssuer` verification"
            );
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "from_request_parts_raw_header",
                line: imp.impl_token.span.start().line,
                item_name: extractor_name,
                detail,
            });
        }
    });
    findings
}

#[allow(clippy::too_many_arguments)]
fn scan_from_request_parts_block(
    sig: &syn::Signature,
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    const_headers: &HashMap<String, Vec<&'static str>>,
    verified_auth_fields: &HashSet<String>,
    verified_auth_methods: &HashSet<String>,
    found_headers: &mut HashSet<&'static str>,
    has_auth_call: &mut bool,
) {
    // 1) مسح محافظ لاكتشاف أي قراءة محتملة لترويسات الهوية الخام.
    let _ = walk_block_prunable(block, false, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(item)) => {
            if matches!(item, Item::Const(_) | Item::Static(_)) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        AstEvent::Macro(m) => {
            collect_headers_in_macro(m, true, found_headers);
            WalkAction::SkipChildren
        }
        AstEvent::LitStr(ls) => {
            match_raw_headers_in_str(&ls.value(), found_headers);
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::Lit(el)) => {
            if let Lit::ByteStr(bs) = &el.lit {
                let bytes = bs.value();
                let lossy = String::from_utf8_lossy(&bytes);
                match_raw_headers_in_str(&lossy, found_headers);
            }
            WalkAction::Continue
        }
        AstEvent::Expr(Expr::Path(ep)) => {
            if let Some(last) = ep.path.segments.last() {
                with_stripped_ident(&last.ident, |name| {
                    if let Some(hdrs) = const_headers.get(name) {
                        for &hdr in hdrs {
                            found_headers.insert(hdr);
                        }
                    }
                });
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });

    // 2) لا يُقبل `Actor::authenticate` / `AuthIssuer` إلا عبر استدعاء فعلي قابل للوصول.
    if *has_auth_call {
        return;
    }
    let verified_locals = collect_verified_locals(
        sig,
        block,
        verified_auth_fields,
        verified_auth_methods,
        aliases,
    );
    let _ = walk_reachable_block(block, 0, |ev, _| match ev {
        ReachableEvent::Stmt(Stmt::Item(item)) => {
            if matches!(item, Item::Const(_)) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        ReachableEvent::Expr(Expr::Call(ec)) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) {
                let len = ep.path.segments.len();
                if len >= 2 {
                    let is_actor = with_stripped_ident(&ep.path.segments[len - 2].ident, |prev| {
                        prev == "Actor" || alias_resolves_to(prev, "Actor", aliases)
                    });
                    let is_auth_fn = ident_in_raw(
                        &ep.path.segments[len - 1].ident,
                        &["authenticate", "authenticate_at"],
                    );
                    let is_issuer = ep.path.segments.iter().any(|s| {
                        with_stripped_ident(&s.ident, |name| {
                            name == "AuthIssuer" || alias_resolves_to(name, "AuthIssuer", aliases)
                        })
                    });
                    if (is_actor && is_auth_fn) || is_issuer {
                        *has_auth_call = true;
                        return WalkAction::Break;
                    }
                }
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::MethodCall(mc)) => {
            if ident_in_raw(&mc.method, &["authenticate", "authenticate_at"])
                && expr_resolves_to_verified_auth(
                    &mc.receiver,
                    &verified_locals,
                    verified_auth_fields,
                    verified_auth_methods,
                    aliases,
                )
            {
                *has_auth_call = true;
                return WalkAction::Break;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}
