//! تحليل تسلسلات الرموز وأذرع `macro_rules!` المستخرج من `ast/macros.rs`.

use proc_macro2::{Ident, Literal, TokenStream, TokenTree};
use syn::Token;
use syn::parse::{ParseStream, Parser};

use super::{NON_EXECUTING_BUILTIN_MACROS, parse_stream_contains_sequence, token_tree_matches_str};

pub(super) fn token_stream_owned_contains_sequence(tokens: TokenStream, expected: &[&str]) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    token_trees_contain_sequence(&trees, expected)
}

pub(super) fn token_trees_contain_sequence(trees: &[TokenTree], expected: &[&str]) -> bool {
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
    for (idx, tt) in trees.iter().enumerate() {
        if let TokenTree::Group(group) = tt {
            let is_non_exec_macro_arg = idx
                .checked_sub(2)
                .and_then(|start| trees.get(start..idx))
                .is_some_and(|pair| {
                    matches!(
                        pair,
                        [TokenTree::Ident(id), TokenTree::Punct(p)]
                            if p.as_char() == '!'
                                && NON_EXECUTING_BUILTIN_MACROS
                                    .iter()
                                    .any(|&name| id == name)
                    )
                });
            if is_non_exec_macro_arg {
                continue;
            }
            if token_stream_owned_contains_sequence(group.stream(), expected) {
                return true;
            }
        }
    }
    false
}

pub(super) fn split_token_trees_on_separators(trees: Vec<TokenTree>) -> Vec<TokenStream> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    for tt in trees {
        if matches!(&tt, TokenTree::Punct(p) if p.as_char() == ',' || p.as_char() == ';') {
            if !current.is_empty() {
                chunks.push(current.drain(..).collect());
            }
        } else {
            current.push(tt);
        }
    }
    if !current.is_empty() {
        chunks.push(current.into_iter().collect());
    }
    chunks
}

fn tokens_contain_literal(tokens: TokenStream, matches: &impl Fn(Literal) -> bool) -> bool {
    for tt in tokens {
        match tt {
            TokenTree::Group(group) => {
                if tokens_contain_literal(group.stream(), matches) {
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

/// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` داخل جسم `&syn::Macro`.
pub(in crate::ast) fn tokens_contain_lit_str(mac: &syn::Macro, expected: &str) -> bool {
    if mac.tokens.is_empty() {
        return false;
    }
    super::parse_macro_body_with(mac, |input: ParseStream<'_>| {
        let mut found = false;
        while !input.is_empty() {
            let Ok(tt) = input.parse::<TokenTree>() else {
                break;
            };
            match tt {
                TokenTree::Group(group) => {
                    if tokens_contain_literal(group.stream(), &|lit| {
                        syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(lit)))
                            .is_ok_and(|lit_str| lit_str.value() == expected)
                    }) {
                        found = true;
                        let _ = input.parse::<TokenStream>();
                        break;
                    }
                }
                TokenTree::Literal(lit) => {
                    if syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(lit)))
                        .is_ok_and(|lit_str| lit_str.value() == expected)
                    {
                        found = true;
                        let _ = input.parse::<TokenStream>();
                        break;
                    }
                }
                _ => {}
            }
        }
        Ok(found)
    })
    .unwrap_or(false)
}

/// ذراع واحدة على المستوى الأعلى داخل `macro_rules!`: `(matcher) => { transcriber };`.
pub(crate) struct MacroRuleArm {
    pub(crate) matcher: TokenStream,
    pub(crate) transcriber: TokenStream,
}

/// يحلّل أذرع `macro_rules!` على المستوى الأعلى مباشرةً من `ParseStream`
/// (دون التأثر بالتعليقات أو السلاسل النصية ودون استنساخ `TokenStream`).
pub(crate) fn parse_macro_rules_arms_from_stream(
    input: ParseStream<'_>,
) -> syn::Result<Vec<MacroRuleArm>> {
    let mut arms = Vec::new();
    while !input.is_empty() {
        let TokenTree::Group(matcher_group) = input.parse::<TokenTree>()? else {
            return Err(input.error("expected macro_rules! matcher group"));
        };
        input.parse::<Token![=>]>()?;
        let TokenTree::Group(transcriber_group) = input.parse::<TokenTree>()? else {
            return Err(input.error("expected macro_rules! transcriber group"));
        };
        let _ = input.parse::<Token![;]>();
        arms.push(MacroRuleArm {
            matcher: matcher_group.stream(),
            transcriber: transcriber_group.stream(),
        });
    }
    if arms.is_empty() {
        Err(input.error("empty macro_rules! body"))
    } else {
        Ok(arms)
    }
}

/// يتحقق مما إذا كان نمط ذراع `macro_rules!` ذراعًا شاملة تلتهم أي رموز
/// مثل `($($tokens:tt)*)` أو `($($t:tt)+)` دون بادئة رمزية ثابتة.
fn arm_matcher_stream_is_catchall(input: ParseStream<'_>) -> syn::Result<()> {
    use syn::ext::IdentExt;

    input.parse::<Token![$]>()?;
    let inner;
    syn::parenthesized!(inner in input);
    if input.parse::<Token![*]>().is_err() {
        input.parse::<Token![+]>()?;
    }
    if !input.is_empty() {
        return Err(input.error("trailing tokens in catchall matcher"));
    }
    inner.parse::<Token![$]>()?;
    let _ = Ident::parse_any(&inner)?;
    inner.parse::<Token![:]>()?;
    let frag = Ident::parse_any(&inner)?;
    if frag != "tt" || !inner.is_empty() {
        return Err(inner.error("expected :tt fragment"));
    }
    Ok(())
}

/// يتحقق من أن جميع الأذرع التي يطابق نمطها التسلسل `required_matcher_tokens` تسبق
/// أول ذراع شاملة (`$($t:tt)*` أو `$($t:tt)+`)، وأن ذراعًا واحدًا على الأقل من تلك الأذرع
/// يحتوي التسلسل `required_transcriber_tokens` في جسم التحويل (إن كان غير فارغ).
pub(in crate::ast) fn macro_rules_tokens_arm_precedes_catchall(
    mac: &syn::Macro,
    required_matcher_tokens: &[&str],
    required_transcriber_tokens: &[&str],
) -> bool {
    if required_matcher_tokens.is_empty() || mac.tokens.is_empty() {
        return false;
    }
    let Ok(arms) = super::parse_macro_rules_arms(mac) else {
        return false;
    };

    let mut analyzed = Vec::with_capacity(arms.len());
    for arm in arms {
        let mut is_catchall = false;
        let mut matches_required = false;
        let _ = Parser::parse2(
            |input: ParseStream<'_>| {
                let fork = input.fork();
                is_catchall = arm_matcher_stream_is_catchall(&fork).is_ok();
                matches_required = parse_stream_contains_sequence(input, required_matcher_tokens);
                Ok(())
            },
            arm.matcher,
        );
        analyzed.push((is_catchall, matches_required, arm.transcriber));
    }

    let Some(first_catchall_idx) = analyzed.iter().position(|(is_catchall, _, _)| *is_catchall)
    else {
        return false;
    };

    let mut matched_count = 0usize;
    let mut transcriber_ok = required_transcriber_tokens.is_empty();

    for (idx, (_, matches_required, transcriber)) in analyzed.into_iter().enumerate() {
        if matches_required {
            if idx >= first_catchall_idx {
                return false;
            }
            matched_count += 1;
            if !transcriber_ok
                && token_stream_owned_contains_sequence(transcriber, required_transcriber_tokens)
            {
                transcriber_ok = true;
            }
        }
    }

    matched_count > 0 && transcriber_ok
}
