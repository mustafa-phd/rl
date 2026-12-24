//! أدوات مسح رموز الماكرو الموحّدة (`proc_macro2::TokenStream`) مع استعارة `&TokenStream`
//! وتفادي تكرار حلقات `Punctuated::<Expr, Token![,]>::parse_terminated`.

use std::ops::ControlFlow;

use proc_macro2::{Literal, TokenStream, TokenTree};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::{Block, Expr, Stmt, Token};

/// الحد الأقصى الثابت لعمق النزول العودي داخل رموز الماكرو لمنع تجاوز المكدس في الماكروات المخصّصة.
pub(crate) const MAX_MACRO_RECURSION_DEPTH: usize = 16;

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
/// أو المقاطع أو شرائح `TokenTree` على المستدعي مع دعم الإيقاف المبكر عبر [`ControlFlow`]
/// وتحديد عمق العودة بحد ثابت [`MAX_MACRO_RECURSION_DEPTH`].
pub(super) fn walk_macro_tokens<F>(
    tokens: &TokenStream,
    options: MacroWalkOptions,
    visitor: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
{
    walk_macro_tokens_bounded(tokens, options, 0, visitor)
}

fn walk_macro_tokens_bounded<F>(
    tokens: &TokenStream,
    options: MacroWalkOptions,
    depth: usize,
    visitor: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
{
    if tokens.is_empty() || depth >= MAX_MACRO_RECURSION_DEPTH {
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
                walk_macro_tokens_bounded(chunk, options, depth + 1, visitor)?;
            }
            return ControlFlow::Continue(());
        }
    }

    visitor(MacroTokenItem::TokenTrees(&trees))?;
    for tt in &trees {
        if let TokenTree::Group(group) = tt {
            let inner = group.stream();
            walk_macro_tokens_bounded(&inner, options, depth + 1, visitor)?;
        }
    }

    ControlFlow::Continue(())
}

/// يحاول تحليل تحويل `as <Type>` ابتداءً من موضع الكلمة المفتاحية `as` داخل شريحة `TokenTree` خام.
pub(super) fn try_parse_fallback_as_cast(
    trees: &[TokenTree],
    as_idx: usize,
) -> Option<syn::ExprCast> {
    let TokenTree::Ident(as_ident) = trees.get(as_idx)? else {
        return None;
    };
    if as_ident != "as" {
        return None;
    }
    let rest = &trees[as_idx + 1..];
    if rest.is_empty() {
        return None;
    }
    let end = rest
        .iter()
        .position(|tt| matches!(tt, TokenTree::Punct(p) if matches!(p.as_char(), ',' | ';')))
        .unwrap_or(rest.len());
    let max_len = end.min(8);
    for len in (1..=max_len).rev() {
        let mut ts = TokenStream::new();
        ts.extend([
            TokenTree::Ident(proc_macro2::Ident::new("_", as_ident.span())),
            trees[as_idx].clone(),
        ]);
        ts.extend(rest[..len].iter().cloned());
        if let Ok(cast) = syn::parse2::<syn::ExprCast>(ts) {
            return Some(cast);
        }
    }
    None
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

/// ذراع واحدة على المستوى الأعلى داخل `macro_rules!`: `(matcher) => { transcriber };`.
pub(super) struct MacroRuleArm {
    pub(super) matcher: TokenStream,
    pub(super) transcriber: TokenStream,
}

/// يحلّل أذرع `macro_rules!` على المستوى الأعلى من شريحة `proc_macro2::TokenTree`
/// (دون التأثر بالتعليقات أو السلاسل النصية).
pub(super) fn parse_macro_rules_arms(tokens: &TokenStream) -> Option<Vec<MacroRuleArm>> {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut arms = Vec::new();
    let mut idx = 0;

    while idx < trees.len() {
        let TokenTree::Group(matcher_group) = trees.get(idx)? else {
            return None;
        };
        idx += 1;

        let TokenTree::Punct(eq) = trees.get(idx)? else {
            return None;
        };
        let TokenTree::Punct(gt) = trees.get(idx + 1)? else {
            return None;
        };
        if eq.as_char() != '=' || gt.as_char() != '>' {
            return None;
        }
        idx += 2;

        let TokenTree::Group(transcriber_group) = trees.get(idx)? else {
            return None;
        };
        idx += 1;

        if matches!(trees.get(idx), Some(TokenTree::Punct(p)) if p.as_char() == ';') {
            idx += 1;
        }

        arms.push(MacroRuleArm {
            matcher: matcher_group.stream(),
            transcriber: transcriber_group.stream(),
        });
    }

    if arms.is_empty() { None } else { Some(arms) }
}

/// يتحقق مما إذا كان نمط ذراع `macro_rules!` ذراعًا شاملة تلتهم أي رموز
/// مثل `($($tokens:tt)*)` أو `($($t:tt)+)` دون بادئة رمزية ثابتة.
pub(super) fn arm_matcher_is_catchall(matcher: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = matcher.clone().into_iter().collect();
    if trees.len() != 3 {
        return false;
    }
    let TokenTree::Punct(dollar) = &trees[0] else {
        return false;
    };
    let TokenTree::Group(group) = &trees[1] else {
        return false;
    };
    let TokenTree::Punct(rep) = &trees[2] else {
        return false;
    };
    if dollar.as_char() != '$'
        || group.delimiter() != proc_macro2::Delimiter::Parenthesis
        || !matches!(rep.as_char(), '*' | '+')
    {
        return false;
    }

    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
    matches!(
        inner.as_slice(),
        [
            TokenTree::Punct(inner_dollar),
            TokenTree::Ident(_),
            TokenTree::Punct(colon),
            TokenTree::Ident(frag),
        ] if inner_dollar.as_char() == '$' && colon.as_char() == ':' && frag == "tt"
    )
}

/// يتحقق من أن جميع الأذرع التي يطابق نمطها التسلسل `required_matcher_tokens` تسبق
/// أول ذراع شاملة (`$($t:tt)*` أو `$($t:tt)+`)، وأن ذراعًا واحدًا على الأقل من تلك الأذرع
/// يحتوي التسلسل `required_transcriber_tokens` في جسم التحويل (إن كان غير فارغ).
pub(super) fn macro_rules_tokens_arm_precedes_catchall(
    tokens: &TokenStream,
    required_matcher_tokens: &[&str],
    required_transcriber_tokens: &[&str],
) -> bool {
    if required_matcher_tokens.is_empty() {
        return false;
    }
    let Some(arms) = parse_macro_rules_arms(tokens) else {
        return false;
    };

    let Some(first_catchall_idx) = arms
        .iter()
        .position(|arm| arm_matcher_is_catchall(&arm.matcher))
    else {
        return false;
    };

    let mut matched_count = 0usize;
    let mut transcriber_ok = required_transcriber_tokens.is_empty();

    for (idx, arm) in arms.iter().enumerate() {
        if token_stream_contains_sequence(&arm.matcher, required_matcher_tokens) {
            if idx >= first_catchall_idx {
                return false;
            }
            matched_count += 1;
            if !transcriber_ok
                && token_stream_contains_sequence(&arm.transcriber, required_transcriber_tokens)
            {
                transcriber_ok = true;
            }
        }
    }

    matched_count > 0 && transcriber_ok
}
