//! Pre-auth error heap-payload detection, SSRF summary, HTTP/2 downgrade, and ReBAC helpers
//! for `plaintext_and_ssrf`.

use std::collections::HashMap;

use ex_ast_core::ast::attrs_is_test_only;
use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_file_prunable,
};
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned_stripped, with_stripped_ident};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ExprLit, GenericArgument, Item, Lit, PathArguments, Type};

use super::SecurityAuditFinding;

const AUDIT: &str = "plaintext_and_ssrf";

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

pub(crate) fn is_test_only_event(ev: &AstEvent<'_>) -> bool {
    match ev {
        AstEvent::Item(Item::Mod(m)) => attrs_is_test_only(&m.attrs),
        AstEvent::Item(Item::Fn(f)) => attrs_is_test_only(&f.attrs),
        AstEvent::Item(Item::Struct(s)) => attrs_is_test_only(&s.attrs),
        AstEvent::Item(Item::Enum(e)) => attrs_is_test_only(&e.attrs),
        AstEvent::Item(Item::Impl(i)) => attrs_is_test_only(&i.attrs),
        AstEvent::Item(Item::Trait(t)) => attrs_is_test_only(&t.attrs),
        AstEvent::Item(Item::Const(c)) => attrs_is_test_only(&c.attrs),
        AstEvent::Item(Item::Static(s)) => attrs_is_test_only(&s.attrs),
        AstEvent::Item(Item::Type(t)) => attrs_is_test_only(&t.attrs),
        AstEvent::Item(Item::Use(u)) => attrs_is_test_only(&u.attrs),
        AstEvent::ImplItemFn(m) => attrs_is_test_only(&m.attrs),
        _ => false,
    }
}

fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    out.push(SecurityAuditFinding {
        audit: AUDIT,
        kind,
        line: line.max(1),
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

fn path_last(path: &syn::Path) -> Option<&syn::Ident> {
    path.segments.last().map(|s| &s.ident)
}

pub(super) fn check_h2_downgrade_fn(
    fn_name: &str,
    line: usize,
    block: &syn::Block,
    out: &mut Vec<SecurityAuditFinding>,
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
                        && matches!(&mc.args[0], Expr::Lit(ExprLit { lit: Lit::Char(c), .. }) if c.value() == ':')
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
            push(
                out,
                "h2_downgrade_missing_tchar",
                line,
                fn_name,
                "missing tchar validation",
            );
        }
        if !has_auth_parse {
            push(
                out,
                "h2_downgrade_missing_authority_parse",
                line,
                fn_name,
                "missing authority parse",
            );
        }
    }
}

pub(super) fn check_rebac_check_access(
    fn_name: &str,
    line: usize,
    block: &syn::Block,
    out: &mut Vec<SecurityAuditFinding>,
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
                            && with_stripped_ident(&ep.path.segments[0].ident, |r| {
                                matches!(r, "principal_depths" | "visited_objects" | "visited")
                            })
                        {
                            visited_pos.get_or_insert(seq);
                        }
                    }
                    AstEvent::Expr(Expr::Binary(bin)) if matches!(bin.op, BinOp::Ge(_)) => {
                        let lhs_depth = matches!(bin.left.as_ref(), Expr::Path(ep) if ep.path.segments.len() == 1
                            && with_stripped_ident(&ep.path.segments[0].ident, |n| matches!(n, "depth" | "obj_depth")));
                        let rhs_max = matches!(bin.right.as_ref(), Expr::Path(ep) if ep.path.segments.len() == 1
                            && with_stripped_ident(&ep.path.segments[0].ident, |n| matches!(n, "effective_max_depth" | "max_depth")));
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
                push(
                    out,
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
                            && path_last(&inner.path).is_some_and(|id| ident_eq_raw(id, "str"))
                        {
                            return Some("Box<str>".to_owned());
                        }
                        return Some("Box<...>".to_owned());
                    }
                    if c == "Vec" {
                        if let PathArguments::AngleBracketed(ab) = &seg.arguments
                            && let Some(GenericArgument::Type(Type::Path(inner))) = ab.args.first()
                            && path_last(&inner.path).is_some_and(|id| ident_eq_raw(id, "u8"))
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

fn collect_use_tree_aliases(tree: &syn::UseTree, map: &mut HashMap<String, String>) {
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

pub(super) fn collect_heap_aliases(
    file: &syn::File,
    skip_cfg_test: bool,
) -> HashMap<String, String> {
    let mut direct: HashMap<String, String> = HashMap::new();
    walk_file_prunable(file, false, |ev, _| {
        if skip_cfg_test && is_test_only_event(&ev) {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Item(Item::Type(it)) => {
                let alias = ident_to_owned_stripped(&it.ident);
                if let Some(canon) = find_heap_payload_in_type(&it.ty, &direct) {
                    let base = canon.split('<').next().unwrap_or(&canon).to_owned();
                    direct.insert(alias, base);
                } else if let Type::Path(tp) = it.ty.as_ref()
                    && let Some(last) = path_last(&tp.path)
                {
                    direct.insert(alias, ident_to_owned_stripped(last));
                }
            }
            AstEvent::Item(Item::Use(iu)) => {
                collect_use_tree_aliases(&iu.tree, &mut direct);
            }
            _ => {}
        }
        WalkAction::Continue
    });
    let mut resolved = HashMap::new();
    for (alias, target) in &direct {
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

pub(super) fn check_preauth_error_items(
    file: &syn::File,
    skip_cfg_test: bool,
    aliases: &HashMap<String, String>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    walk_file_prunable(file, false, |ev, _| {
        if skip_cfg_test && is_test_only_event(&ev) {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Item(Item::Enum(en)) => {
                let name = ident_to_owned_stripped(&en.ident);
                if name.ends_with("Error")
                    || name.ends_with("Err")
                    || name.ends_with("Rejection")
                    || name.ends_with("Violation")
                {
                    for v in &en.variants {
                        for f in &v.fields {
                            if let Some(label) = find_heap_payload_in_type(&f.ty, aliases) {
                                push(
                                    out,
                                    "preauth_error_heap_payload",
                                    f.ty.span().start().line,
                                    &name,
                                    format!("enum:{label}"),
                                );
                                return WalkAction::Continue;
                            }
                        }
                    }
                }
            }
            AstEvent::Item(Item::Struct(st)) => {
                let name = ident_to_owned_stripped(&st.ident);
                if name.ends_with("Error")
                    || name.ends_with("Err")
                    || name.ends_with("Rejection")
                    || name.ends_with("Violation")
                {
                    for f in &st.fields {
                        if let Some(label) = find_heap_payload_in_type(&f.ty, aliases) {
                            push(
                                out,
                                "preauth_error_heap_payload",
                                st.ident.span().start().line,
                                &name,
                                format!("struct:{label}"),
                            );
                            return WalkAction::Continue;
                        }
                    }
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
}
