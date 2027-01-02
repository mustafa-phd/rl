//! أدوات تحليل رموز الماكرو وقيم الصفر لمحلّل الكتابات غير المتطايرة.

use std::collections::HashSet;

use proc_macro2::{Delimiter, Group, Ident, Span, TokenStream, TokenTree};
use syn::Expr;

use super::super::super::ident_name;
use super::super::expr_taint::NON_VOLATILE_WRITE_CALLS;

pub(super) fn rewrite_macro_metavars(
    tokens: TokenStream,
    param_names: &mut HashSet<String>,
) -> TokenStream {
    let mut out = Vec::new();
    let mut iter = tokens.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '$' => match iter.peek() {
                Some(TokenTree::Ident(_)) => {
                    if let Some(TokenTree::Ident(id)) = iter.next() {
                        let synth = format!("__macro_param_{id}");
                        out.push(TokenTree::Ident(Ident::new(&synth, Span::call_site())));
                        param_names.insert(synth);
                    }
                }
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                    if let Some(TokenTree::Group(g)) = iter.next() {
                        out.extend(rewrite_macro_metavars(g.stream(), param_names));
                        if matches!(
                            iter.peek(),
                            Some(TokenTree::Punct(sep))
                                if !matches!(sep.as_char(), '*' | '+' | '?')
                        ) {
                            let _ = iter.next();
                        }
                        if matches!(
                            iter.peek(),
                            Some(TokenTree::Punct(rep))
                                if matches!(rep.as_char(), '*' | '+' | '?')
                        ) {
                            let _ = iter.next();
                        }
                    }
                }
                _ => out.push(TokenTree::Punct(p)),
            },
            TokenTree::Group(g) => {
                let delim = g.delimiter();
                let inner = rewrite_macro_metavars(g.stream(), param_names);
                out.push(TokenTree::Group(Group::new(delim, inner)));
            }
            other => out.push(other),
        }
    }
    out.into_iter().collect()
}

pub(super) fn tokens_fallback_has_non_volatile_write(tokens: TokenStream, zero_only: bool) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (idx, tt) in trees.iter().enumerate() {
        match tt {
            TokenTree::Group(g) => {
                if tokens_fallback_has_non_volatile_write(g.stream(), zero_only) {
                    return true;
                }
            }
            TokenTree::Ident(id) => {
                let name = ident_name(id);
                let is_write_call = if zero_only {
                    matches!(name.as_str(), "fill" | "write_bytes")
                } else {
                    NON_VOLATILE_WRITE_CALLS.iter().any(|&c| c == name)
                };
                if is_write_call
                    && matches!(
                        trees.get(idx + 1),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    )
                {
                    return true;
                }
            }
            TokenTree::Punct(p) if p.as_char() == '=' => {
                let prev_is_punct = idx
                    .checked_sub(1)
                    .and_then(|prev| trees.get(prev))
                    .is_some_and(|tt| {
                        matches!(
                            tt,
                            TokenTree::Punct(prev) if matches!(prev.as_char(), '=' | '!' | '<' | '>')
                        )
                    });
                let next_is_eq_or_gt = matches!(
                    trees.get(idx + 1),
                    Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')
                );
                if !prev_is_punct && !next_is_eq_or_gt {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub(super) fn expr_is_zero_value(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_zero_value(&p.expr),
        Expr::Group(g) => expr_is_zero_value(&g.expr),
        Expr::Cast(c) => expr_is_zero_value(&c.expr),
        Expr::Lit(el) => {
            matches!(
                &el.lit,
                syn::Lit::Int(li) if li.base10_digits() == "0"
            ) || matches!(&el.lit, syn::Lit::Byte(lb) if lb.value() == 0)
        }
        Expr::Repeat(rep) => expr_is_zero_value(&rep.expr),
        Expr::Array(arr) => !arr.elems.is_empty() && arr.elems.iter().all(expr_is_zero_value),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = ec.func.as_ref()
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "default")
                && ec.args.is_empty()
            {
                return true;
            }
            false
        }
        _ => false,
    }
}
