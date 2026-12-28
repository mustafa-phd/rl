//! مساعدات مطابقة المسارات والثوابت العددية واستدعاءات `Default::default` و`write_volatile`.

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::*;

fn is_unary_deref_star(trees: &[TokenTree], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    match &trees[idx - 1] {
        TokenTree::Punct(p) => !matches!(p.as_char(), '?' | ')'),
        TokenTree::Ident(id) => matches!(
            id.to_string().as_str(),
            "return" | "let" | "unsafe" | "in" | "if" | "match" | "while" | "as"
        ),
        TokenTree::Group(g) => g.delimiter() == Delimiter::Brace,
        TokenTree::Literal(_) => false,
    }
}

pub(super) fn parse_token_trees(input: syn::parse::ParseStream<'_>) -> syn::Result<Vec<TokenTree>> {
    let mut trees = Vec::new();
    while !input.is_empty() {
        trees.push(input.parse::<TokenTree>()?);
    }
    Ok(trees)
}

pub(super) fn token_trees_have_non_volatile_ptr_access(
    trees: &[TokenTree],
    in_unsafe: bool,
) -> bool {
    let mut idx = 0;
    while idx < trees.len() {
        match &trees[idx] {
            TokenTree::Ident(id) if id == "unsafe" => {
                if let Some(TokenTree::Group(g)) = trees.get(idx + 1)
                    && g.delimiter() == Delimiter::Brace
                {
                    if tokens_have_non_volatile_ptr_access(g.stream(), true) {
                        return true;
                    }
                    idx += 2;
                    continue;
                }
            }
            TokenTree::Punct(p) if in_unsafe && p.as_char() == '*' => {
                if is_unary_deref_star(trees, idx) {
                    return true;
                }
            }
            TokenTree::Ident(id) if in_unsafe => {
                let name = ident_name(id);
                let is_call_like = matches!(
                    trees.get(idx + 1),
                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                ) || matches!(
                    (trees.get(idx + 1), trees.get(idx + 2)),
                    (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)))
                        if p1.as_char() == ':' && p2.as_char() == ':'
                );
                if is_call_like {
                    let preceded_by_dot = idx > 0
                        && matches!(&trees[idx - 1], TokenTree::Punct(p) if p.as_char() == '.');
                    if (preceded_by_dot && NON_VOLATILE_PTR_METHOD_CALLS.iter().any(|&m| m == name))
                        || (!preceded_by_dot
                            && NON_VOLATILE_PTR_FREE_CALLS.iter().any(|&f| f == name))
                    {
                        return true;
                    }
                }
            }
            TokenTree::Group(g) if tokens_have_non_volatile_ptr_access(g.stream(), in_unsafe) => {
                return true;
            }
            _ => {}
        }
        idx += 1;
    }
    false
}

pub(super) fn tokens_have_non_volatile_ptr_access(tokens: TokenStream, in_unsafe: bool) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    token_trees_have_non_volatile_ptr_access(&trees, in_unsafe)
}

fn path_matches_segs(path: &syn::Path, expected: &[&str]) -> bool {
    path.segments.len() == expected.len()
        && path
            .segments
            .iter()
            .zip(expected.iter())
            .all(|(s, &e)| ident_eq(&s.ident, e))
}

fn file_shadows_default(src: &ParsedSource) -> bool {
    src.file().items.iter().any(|item| match item {
        Item::Trait(i) => ident_eq(&i.ident, "Default"),
        Item::Struct(i) => ident_eq(&i.ident, "Default"),
        Item::Enum(i) => ident_eq(&i.ident, "Default"),
        Item::Type(i) => ident_eq(&i.ident, "Default"),
        Item::Mod(i) => ident_eq(&i.ident, "Default"),
        Item::Fn(i) => ident_eq(&i.sig.ident, "Default"),
        _ => false,
    }) || src.use_aliases().contains_key("Default")
}

pub(in crate::ast::taint) fn is_std_default_zero_call(
    ec: &syn::ExprCall,
    file_source: Option<&ParsedSource>,
) -> bool {
    if !ec.args.is_empty() {
        return false;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    let shadowed = file_source.is_some_and(file_shadows_default);
    if let Some(qself) = &ep.qself {
        let is_u8 = matches!(
            crate::ast::pat_expr::unwrap_transparent_type(&qself.ty),
            syn::Type::Path(tp) if tp.qself.is_none() && path_matches_segs(&tp.path, &["u8"])
        );
        return is_u8
            && (path_matches_segs(&ep.path, &["core", "default", "Default", "default"])
                || path_matches_segs(&ep.path, &["std", "default", "Default", "default"])
                || (!shadowed && path_matches_segs(&ep.path, &["Default", "default"])));
    }
    path_matches_segs(&ep.path, &["core", "default", "Default", "default"])
        || path_matches_segs(&ep.path, &["std", "default", "Default", "default"])
        || (!shadowed
            && (path_matches_segs(&ep.path, &["Default", "default"])
                || path_matches_segs(&ep.path, &["u8", "default"])))
}

pub(in crate::ast::taint) fn call_matches_write_volatile(
    ec: &syn::ExprCall,
    file_source: Option<&ParsedSource>,
) -> bool {
    if crate::ast::taint::expr_taint::expr_call_last_ident_in(ec, &["write_volatile"]) {
        return true;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    ep.path.segments.last().is_some_and(|seg| {
        ident_eq(&seg.ident, "write_volatile")
            || file_source.is_some_and(|s| {
                crate::ast::aliases::ident_matches_with_aliases(
                    &seg.ident,
                    "write_volatile",
                    s.use_aliases(),
                )
            })
    })
}

pub(in crate::ast::taint) fn expr_const_int_opt(
    expr: &Expr,
    env: Option<&crate::ast::taint::const_eval::ConstBoolLookup<'_>>,
) -> Option<i128> {
    use syn::BinOp;
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<i128>().ok(),
            syn::Lit::Byte(lb) => Some(i128::from(lb.value())),
            _ => None,
        },
        Expr::Cast(c) => expr_const_int_opt(&c.expr, env),
        Expr::Path(ep) if ep.qself.is_none() => env.and_then(|e| {
            ep.path
                .get_ident()
                .and_then(|id| e.lookup_int(id).flatten())
        }),
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            expr_const_int_opt(&eu.expr, env).and_then(i128::checked_neg)
        }
        Expr::Binary(eb) => {
            let l = expr_const_int_opt(&eb.left, env)?;
            let r = expr_const_int_opt(&eb.right, env)?;
            match eb.op {
                BinOp::Add(_) => l.checked_add(r),
                BinOp::Sub(_) => l.checked_sub(r),
                BinOp::Mul(_) => l.checked_mul(r),
                BinOp::Div(_) => l.checked_div(r),
                BinOp::Rem(_) => l.checked_rem(r),
                BinOp::BitAnd(_) => Some(l & r),
                BinOp::BitOr(_) => Some(l | r),
                BinOp::BitXor(_) => Some(l ^ r),
                BinOp::Shl(_) => u32::try_from(r).ok().and_then(|s| l.checked_shl(s)),
                BinOp::Shr(_) => u32::try_from(r).ok().and_then(|s| l.checked_shr(s)),
                _ => None,
            }
        }
        _ => None,
    }
}
