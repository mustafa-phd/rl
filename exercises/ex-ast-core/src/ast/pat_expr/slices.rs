//! فحص استعارة الشرائح القابلة للتعديل وتقسيمها وتنسيق تيار الرموز المضغوط.

#[cfg(feature = "quote-display")]
use std::fmt::Write;

#[cfg(feature = "quote-display")]
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::Expr;

use super::super::walker::{AstEvent, WalkAction, walk_block_prunable};
use super::{collect_pat_idents, expr_is_plain_ident, unwrap_parens_and_groups};

pub(in crate::ast) fn expr_is_mut_slice_borrow_of(expr: &Expr, target_ident: &str) -> bool {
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
#[cfg(feature = "quote-display")]
pub(in crate::ast) fn format_tokens_compact(tokens: TokenStream) -> String {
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

pub(in crate::ast) fn block_has_non_wildcard_slice_split(
    block: &syn::Block,
    split_apis: &[&str],
) -> bool {
    walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Stmt(syn::Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::Stmt(syn::Stmt::Local(local)) => {
            let mut names = Vec::new();
            collect_pat_idents(&local.pat, &mut names);
            if !names.iter().any(|n| !n.starts_with('_')) {
                return WalkAction::SkipChildren;
            }
            WalkAction::Continue
        }
        AstEvent::Stmt(syn::Stmt::Expr(expr, Some(_semi)))
            if expr_is_bare_split_call(expr, split_apis) =>
        {
            WalkAction::SkipChildren
        }
        AstEvent::ExprMethodCall(mc) if is_split_api(&mc.method, split_apis) => WalkAction::Break,
        AstEvent::ExprCall(c)
            if matches!(
                unwrap_parens_and_groups(&c.func),
                Expr::Path(ep)
                    if ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|seg| is_split_api(&seg.ident, split_apis))
            ) =>
        {
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    })
}
