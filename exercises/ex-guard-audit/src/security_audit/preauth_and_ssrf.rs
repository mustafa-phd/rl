//! Pre-auth error heap-payload detection, SSRF summary, HTTP/2 downgrade, and ReBAC helpers
//! for `plaintext_and_ssrf`.

use std::collections::HashMap;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, path_last_ident, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ExprLit, GenericArgument, Lit, PathArguments, Type};

use super::FindingSink;

const PREAUTH_HEAP_TYPES: &[&str] = &[
    "String",
    "Box",
    "Cow",
    "Vec",
    "Arc",
    "Rc",
    "HashMap",
    "BTreeMap",
    "HashSet",
    "BTreeSet",
    "VecDeque",
    "LinkedList",
    "PathBuf",
    "OsString",
    "CString",
];
const PREAUTH_GENERIC_TYPES: &[&str] = &[
    "Box",
    "Cow",
    "Vec",
    "Arc",
    "Rc",
    "HashMap",
    "BTreeMap",
    "HashSet",
    "BTreeSet",
    "VecDeque",
    "LinkedList",
];

pub(super) fn check_h2_downgrade_fn(
    fn_name: &str,
    line: usize,
    block: &syn::Block,
    sink: &mut FindingSink<'_>,
) {
    if !fn_name.starts_with("validate_h2") {
        return;
    }
    let mut has_method_lit = false;
    let mut has_auth_lit = false;
    let mut has_tchar = false;
    let mut has_auth_parse = false;
    walk_block_prod_prunable(block, false, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::Lit(ExprLit {
                lit: Lit::Str(ls), ..
            })) => match ls.value().as_str() {
                ":method" => has_method_lit = true,
                ":authority" => has_auth_lit = true,
                _ => {}
            },
            AstEvent::Expr(Expr::Path(ep)) => {
                for seg in &ep.path.segments {
                    with_stripped_ident(&seg.ident, |n| {
                        if matches!(
                            n,
                            "is_tchar"
                                | "tchar"
                                | "is_http_token"
                                | "is_valid_h2_method"
                                | "is_ascii_alphanumeric"
                        ) {
                            has_tchar = true;
                        }
                        if matches!(
                            n,
                            "parse_auth"
                                | "parse_authority"
                                | "ValidatedAuthority"
                                | "AuthorityHost"
                        ) {
                            has_auth_parse = true;
                        }
                    });
                }
            }
            AstEvent::Expr(Expr::MethodCall(mc)) => {
                with_stripped_ident(&mc.method, |n| {
                    if matches!(
                        n,
                        "is_tchar"
                            | "tchar"
                            | "is_http_token"
                            | "is_valid_h2_method"
                            | "is_ascii_alphanumeric"
                    ) {
                        has_tchar = true;
                    }
                    if matches!(n, "parse_auth" | "parse_authority") {
                        has_auth_parse = true;
                    }
                    if n == "split_once"
                        && mc.args.len() == 1
                        && mc.args.first().is_some_and(|a| {
                            matches!(a, Expr::Lit(ExprLit { lit: Lit::Char(c), .. }) if c.value() == ':')
                        })
                    {
                        has_auth_parse = true;
                    }
                });
            }
            _ => {}
        }
        WalkAction::Continue
    });
    if has_method_lit && has_auth_lit {
        if !has_tchar {
            sink.push(
                "h2_downgrade_missing_tchar",
                line,
                fn_name,
                format!(
                    "security-drift lint: HTTP/2 downgrade validator `{fn_name}` handles `:method` without RFC 9110 `tchar` token validation"
                ),
            );
        }
        if !has_auth_parse {
            sink.push(
                "h2_downgrade_missing_authority_parse",
                line,
                fn_name,
                format!(
                    "security-drift lint: HTTP/2 downgrade validator `{fn_name}` handles `:authority` without structural authority/host parsing (`parse_auth` / `parse_authority` / `ValidatedAuthority`)"
                ),
            );
        }
    }
}

pub(super) fn check_rebac_check_access(
    fn_name: &str,
    line: usize,
    block: &syn::Block,
    sink: &mut FindingSink<'_>,
) {
    if fn_name != "check_access" {
        return;
    }
    let mut flagged = false;
    walk_block_prod_prunable(block, false, |ev, _| {
        if flagged {
            return WalkAction::SkipChildren;
        }
        let loop_body = match ev {
            AstEvent::Expr(Expr::While(w)) => Some(&w.body),
            AstEvent::Expr(Expr::ForLoop(f)) => Some(&f.body),
            AstEvent::Expr(Expr::Loop(l)) => Some(&l.body),
            _ => None,
        };
        if let Some(body) = loop_body {
            let mut seq = 0usize;
            let mut visited_pos: Option<usize> = None;
            let mut depth_pos: Option<usize> = None;
            walk_block_prod_prunable(body, false, |lev, _| {
                seq += 1;
                match lev {
                    AstEvent::Expr(Expr::MethodCall(mc))
                        if with_stripped_ident(&mc.method, |m| {
                            matches!(m, "contains_key" | "contains" | "entry")
                        }) =>
                    {
                        if let Expr::Path(ep) = mc.receiver.as_ref()
                            && ep.path.segments.len() == 1
                            && ep.path.segments.first().is_some_and(|s| {
                                with_stripped_ident(&s.ident, |r| {
                                    matches!(r, "principal_depths" | "visited_objects" | "visited")
                                })
                            })
                        {
                            visited_pos.get_or_insert(seq);
                        }
                    }
                    AstEvent::Expr(Expr::Binary(bin)) if matches!(bin.op, BinOp::Ge(_)) => {
                        let lhs_depth = matches!(bin.left.as_ref(), Expr::Path(ep) if ep.path.segments.len() == 1
                            && ep.path.segments.first().is_some_and(|s| with_stripped_ident(&s.ident, |n| matches!(n, "depth" | "obj_depth"))));
                        let rhs_max = matches!(bin.right.as_ref(), Expr::Path(ep) if ep.path.segments.len() == 1
                            && ep.path.segments.first().is_some_and(|s| with_stripped_ident(&s.ident, |n| matches!(n, "effective_max_depth" | "max_depth"))));
                        if lhs_depth && rhs_max {
                            depth_pos.get_or_insert(seq);
                        }
                    }
                    _ => {}
                }
                WalkAction::Continue
            });
            if let Some(d) = depth_pos
                && visited_pos.is_none_or(|v| v > d)
            {
                flagged = true;
                sink.push(
                    "rebac_depth_before_visited",
                    line,
                    "check_access",
                    "depth check before visited check",
                );
                return WalkAction::SkipChildren;
            }
        }
        WalkAction::Continue
    });
}

fn find_heap_payload_in_type(ty: &Type, aliases: &HashMap<String, String>) -> Option<String> {
    match ty {
        Type::Path(tp) => {
            for seg in &tp.path.segments {
                let name = ident_to_owned_stripped(&seg.ident);
                let canon = if PREAUTH_HEAP_TYPES.contains(&name.as_str()) {
                    Some(name.as_str())
                } else {
                    aliases.get(&name).map(String::as_str)
                };
                if let Some(c) = canon {
                    if c == "Box" {
                        if let PathArguments::AngleBracketed(ab) = &seg.arguments
                            && let Some(GenericArgument::Type(Type::Path(inner))) = ab.args.first()
                            && path_last_ident(&inner.path)
                                .is_some_and(|id| ident_eq_raw(id, "str"))
                        {
                            return Some("Box<str>".to_owned());
                        }
                        return Some("Box<...>".to_owned());
                    }
                    if c == "Vec" {
                        if let PathArguments::AngleBracketed(ab) = &seg.arguments
                            && let Some(GenericArgument::Type(Type::Path(inner))) = ab.args.first()
                            && path_last_ident(&inner.path).is_some_and(|id| ident_eq_raw(id, "u8"))
                        {
                            return Some("Vec<u8>".to_owned());
                        }
                        return Some("Vec<...>".to_owned());
                    }
                    if PREAUTH_GENERIC_TYPES.contains(&c) {
                        return Some(format!("{c}<...>"));
                    }
                    return Some(c.to_owned());
                }
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    for arg in &ab.args {
                        if let GenericArgument::Type(inner) = arg
                            && let Some(found) = find_heap_payload_in_type(inner, aliases)
                        {
                            return Some(found);
                        }
                    }
                }
            }
            None
        }
        Type::Reference(tr) => find_heap_payload_in_type(&tr.elem, aliases),
        Type::Tuple(tt) => tt
            .elems
            .iter()
            .find_map(|e| find_heap_payload_in_type(e, aliases)),
        Type::Array(ta) => find_heap_payload_in_type(&ta.elem, aliases),
        Type::Slice(ts) => find_heap_payload_in_type(&ts.elem, aliases),
        Type::Group(tg) => find_heap_payload_in_type(&tg.elem, aliases),
        Type::Paren(tp) => find_heap_payload_in_type(&tp.elem, aliases),
        _ => None,
    }
}

pub(super) fn collect_use_tree_aliases(tree: &syn::UseTree, map: &mut HashMap<String, String>) {
    match tree {
        syn::UseTree::Rename(r) => {
            map.insert(
                ident_to_owned_stripped(&r.rename),
                ident_to_owned_stripped(&r.ident),
            );
        }
        syn::UseTree::Path(p) => collect_use_tree_aliases(&p.tree, map),
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_aliases(item, map);
            }
        }
        _ => {}
    }
}

pub(super) fn record_type_alias(it: &syn::ItemType, direct: &mut HashMap<String, String>) {
    let alias = ident_to_owned_stripped(&it.ident);
    if let Some(canon) = find_heap_payload_in_type(&it.ty, direct) {
        let base = canon.split('<').next().unwrap_or(&canon).to_owned();
        direct.insert(alias, base);
    } else if let Type::Path(tp) = it.ty.as_ref()
        && let Some(last) = path_last_ident(&tp.path)
    {
        direct.insert(alias, ident_to_owned_stripped(last));
    }
}

pub(super) fn resolve_heap_aliases(direct: &HashMap<String, String>) -> HashMap<String, String> {
    let mut resolved = HashMap::new();
    for (alias, target) in direct {
        let mut cur = target.as_str();
        for _ in 0..=4 {
            if let Some(&canon) = PREAUTH_HEAP_TYPES.iter().find(|&&t| t == cur) {
                resolved.insert(alias.to_owned(), canon.to_owned());
                break;
            }
            let Some(next) = direct.get(cur) else {
                break;
            };
            cur = next.as_str();
        }
    }
    resolved
}

pub(super) fn is_preauth_error_name(ident: &syn::Ident) -> bool {
    with_stripped_ident(ident, |name| {
        name.ends_with("Error")
            || name.ends_with("Err")
            || name.ends_with("Rejection")
            || name.ends_with("Violation")
    })
}

struct PreauthFieldIdent {
    ident: String,
    first_arg: Option<&'static str>,
}

pub(super) struct PreauthCandidate {
    name: String,
    kind_prefix: &'static str,
    fields: Vec<(usize, Vec<PreauthFieldIdent>)>,
}

fn collect_type_idents_for_preauth(ty: &Type, out: &mut Vec<PreauthFieldIdent>) {
    match ty {
        Type::Path(tp) => {
            if let Some(last) = path_last_ident(&tp.path)
                && ident_eq_raw(last, "PhantomData")
            {
                return;
            }
            for seg in &tp.path.segments {
                let first_arg = if let PathArguments::AngleBracketed(ab) = &seg.arguments
                    && let Some(GenericArgument::Type(Type::Path(inner))) = ab.args.first()
                {
                    path_last_ident(&inner.path).and_then(|id| {
                        if ident_eq_raw(id, "u8") {
                            Some("u8")
                        } else if ident_eq_raw(id, "str") {
                            Some("str")
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                out.push(PreauthFieldIdent {
                    ident: ident_to_owned_stripped(&seg.ident),
                    first_arg,
                });
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    for arg in &ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            collect_type_idents_for_preauth(inner, out);
                        }
                    }
                }
            }
        }
        Type::Reference(tr) => collect_type_idents_for_preauth(&tr.elem, out),
        Type::Tuple(tt) => {
            for e in &tt.elems {
                collect_type_idents_for_preauth(e, out);
            }
        }
        Type::Array(ta) => collect_type_idents_for_preauth(&ta.elem, out),
        Type::Slice(ts) => collect_type_idents_for_preauth(&ts.elem, out),
        Type::Group(tg) => collect_type_idents_for_preauth(&tg.elem, out),
        Type::Paren(tp) => collect_type_idents_for_preauth(&tp.elem, out),
        _ => {}
    }
}

pub(super) fn preauth_candidate_from_enum(en: &syn::ItemEnum) -> PreauthCandidate {
    let mut fields = Vec::new();
    for v in &en.variants {
        for f in &v.fields {
            let mut idents = Vec::new();
            collect_type_idents_for_preauth(&f.ty, &mut idents);
            fields.push((f.ty.span().start().line, idents));
        }
    }
    PreauthCandidate {
        name: ident_to_owned_stripped(&en.ident),
        kind_prefix: "enum",
        fields,
    }
}

pub(super) fn preauth_candidate_from_struct(st: &syn::ItemStruct) -> PreauthCandidate {
    let line = st.ident.span().start().line;
    let mut fields = Vec::new();
    for f in &st.fields {
        let mut idents = Vec::new();
        collect_type_idents_for_preauth(&f.ty, &mut idents);
        fields.push((line, idents));
    }
    PreauthCandidate {
        name: ident_to_owned_stripped(&st.ident),
        kind_prefix: "struct",
        fields,
    }
}

pub(super) fn check_preauth_candidates(
    candidates: &[PreauthCandidate],
    aliases: &HashMap<String, String>,
    sink: &mut FindingSink<'_>,
) {
    for candidate in candidates {
        'fields: for (line, idents) in &candidate.fields {
            for field_ident in idents {
                let ident = &field_ident.ident;
                let first_arg = &field_ident.first_arg;
                let canon = if PREAUTH_HEAP_TYPES.contains(&ident.as_str()) {
                    Some(ident.as_str())
                } else {
                    aliases.get(ident.as_str()).map(String::as_str)
                };
                if let Some(c) = canon {
                    let label = if c == "Box" && *first_arg == Some("str") {
                        "Box<str>".to_owned()
                    } else if c == "Vec" && *first_arg == Some("u8") {
                        "Vec<u8>".to_owned()
                    } else if PREAUTH_GENERIC_TYPES.contains(&c) {
                        format!("{c}<...>")
                    } else {
                        c.to_owned()
                    };
                    sink.push(
                        "preauth_error_heap_payload",
                        *line,
                        &candidate.name,
                        format!("{}:{label}", candidate.kind_prefix),
                    );
                    break 'fields;
                }
            }
        }
    }
}
