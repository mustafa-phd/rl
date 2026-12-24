//! أدوات مسح رموز الماكرو الموحّدة (`proc_macro2::TokenStream`) مع استعارة `&TokenStream`
//! وتفادي تكرار حلقات `Punctuated::<Expr, Token![,]>::parse_terminated`.

use std::ops::ControlFlow;

use proc_macro2::{Literal, TokenStream, TokenTree};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::{Block, Expr, Stmt, Token};

/// عنصر مستخرج أثناء اجتياز جسم ماكرو عبر [`walk_macro_tokens`].
pub(super) enum MacroTokenItem<'a> {
    /// تعبير مفرد محلَّل ضمن قائمة تعابير مفصولة بفواصل.
    Expr(&'a Expr),
    /// جملة مفردة محلَّلة عبر `Block::parse_within`.
    Stmt(&'a Stmt),
    /// شريحة رموز خام لكتلة لم تُحلَّل كتعابير أو جمل (تُستخدم للتحليل المعجمي الاحتياطي).
    TokenTrees(&'a [TokenTree]),
}

/// خيارات اجتياز رموز الماكرو في [`walk_macro_tokens`].
#[derive(Clone, Copy)]
pub(super) struct MacroWalkOptions {
    /// محاولة تحليل جسم الماكرو كسلسلة جمل (`Block::parse_within`) عند فشل التحليل كتعابير.
    pub(super) parse_stmts: bool,
    /// تقسيم الرموز على الفواصل/الفواصل المنقوطة والنزول إلى `TokenTree` والمجموعات المتداخلة.
    pub(super) fallback_chunks_and_trees: bool,
}

/// المشّاء الموحّد لرموز الماكرو: يحلّل الرموز مرة واحدة في كل خطوة ويوزّع التعابير أو الجمل
/// أو المقاطع أو شرائح `TokenTree` على المستدعي مع دعم الإيقاف المبكر عبر [`ControlFlow`].
pub(super) fn walk_macro_tokens<F>(
    tokens: &TokenStream,
    options: MacroWalkOptions,
    visitor: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
{
    if tokens.is_empty() {
        return ControlFlow::Continue(());
    }

    if let Ok(exprs) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone()) {
        for expr in &exprs {
            visitor(MacroTokenItem::Expr(expr))?;
        }
        return ControlFlow::Continue(());
    }

    if options.parse_stmts
        && let Ok(stmts) = Block::parse_within.parse2(tokens.clone())
    {
        for stmt in &stmts {
            visitor(MacroTokenItem::Stmt(stmt))?;
        }
        return ControlFlow::Continue(());
    }

    if !options.fallback_chunks_and_trees {
        return ControlFlow::Continue(());
    }

    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let has_separator = trees
        .iter()
        .any(|tt| matches!(tt, TokenTree::Punct(p) if p.as_char() == ',' || p.as_char() == ';'));
    if has_separator {
        let chunks = split_token_trees_on_separators(&trees);
        if chunks.len() > 1 {
            for chunk in &chunks {
                walk_macro_tokens(chunk, options, visitor)?;
            }
            return ControlFlow::Continue(());
        }
    }

    visitor(MacroTokenItem::TokenTrees(&trees))?;
    for tt in &trees {
        if let TokenTree::Group(group) = tt {
            let inner = group.stream();
            walk_macro_tokens(&inner, options, visitor)?;
        }
    }

    ControlFlow::Continue(())
}

fn token_tree_matches_str(tt: &TokenTree, expected: &str) -> bool {
    match tt {
        TokenTree::Ident(id) => id == expected,
        TokenTree::Punct(p) => expected.len() == 1 && expected.as_bytes()[0] == p.as_char() as u8,
        TokenTree::Group(_) | TokenTree::Literal(_) => false,
    }
}

/// يتحقق من وجود تسلسل رموز متتالية `expected` داخل `&TokenStream` (بما في ذلك المجموعات المتداخلة).
pub(super) fn token_stream_contains_sequence(tokens: &TokenStream, expected: &[&str]) -> bool {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    if !expected.is_empty() && trees.len() >= expected.len() {
        for window in trees.windows(expected.len()) {
            if window
                .iter()
                .zip(expected.iter())
                .all(|(tt, want)| token_tree_matches_str(tt, want))
            {
                return true;
            }
        }
    }
    for tt in &trees {
        if let TokenTree::Group(group) = tt {
            let inner = group.stream();
            if token_stream_contains_sequence(&inner, expected) {
                return true;
            }
        }
    }
    false
}

fn split_token_trees_on_separators(trees: &[TokenTree]) -> Vec<TokenStream> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    for tt in trees {
        if matches!(tt, TokenTree::Punct(p) if p.as_char() == ',' || p.as_char() == ';') {
            if !current.is_empty() {
                chunks.push(current.drain(..).collect());
            }
        } else {
            current.push(tt.clone());
        }
    }
    if !current.is_empty() {
        chunks.push(current.into_iter().collect());
    }
    chunks
}

fn tokens_contain_literal(tokens: &TokenStream, matches: &impl Fn(Literal) -> bool) -> bool {
    for tt in tokens.clone() {
        match tt {
            TokenTree::Group(group) => {
                let inner = group.stream();
                if tokens_contain_literal(&inner, matches) {
                    return true;
                }
            }
            TokenTree::Literal(lit) => {
                if matches(lit) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` داخل `&TokenStream`.
pub(super) fn tokens_contain_lit_str(tokens: &TokenStream, expected: &str) -> bool {
    tokens_contain_literal(tokens, &|lit| {
        syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(lit)))
            .is_ok_and(|lit_str| lit_str.value() == expected)
    })
}

/// يتحقق من وجود سلسلة بايتات حرفية `b"..."` تساوي `expected` داخل `&TokenStream`.
pub(super) fn tokens_contain_lit_byte_str(tokens: &TokenStream, expected: &[u8]) -> bool {
    tokens_contain_literal(tokens, &|lit| {
        syn::parse2::<syn::LitByteStr>(TokenStream::from(TokenTree::Literal(lit)))
            .is_ok_and(|lit_bstr| lit_bstr.value() == expected)
    })
}
