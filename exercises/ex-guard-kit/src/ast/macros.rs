//! أدوات مسح رموز الماكرو الموحّدة (`proc_macro2::TokenStream`) مع استعارة `&TokenStream`
//! وتفادي تكرار حلقات `Punctuated::<Expr, Token![,]>::parse_terminated`.

use std::ops::ControlFlow;

use proc_macro2::{Delimiter, Ident, Literal, TokenStream, TokenTree};
use syn::parse::{Parse, ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::{Block, Expr, File, Stmt, Token};

/// قائمة الماكروات المدمجة غير المنفِّذة التي تحوّل وسائطها إلى نصوص أو ثوابت وقت الترجمة
/// دون تنفيذ أي استدعاءات داخلها (`stringify!`, `concat!`, `env!`, ...).
pub(super) const NON_EXECUTING_BUILTIN_MACROS: &[&str] = &[
    "stringify",
    "concat",
    "env",
    "option_env",
    "include_str",
    "include_bytes",
    "module_path",
    "file",
    "line",
    "column",
];

/// يعيد `true` إذا كان مسار الماكرو ينتهي بأحد الماكروات المدمجة غير المنفِّذة.
pub(super) fn is_non_executing_builtin_macro(path: &syn::Path) -> bool {
    path.segments.last().is_some_and(|seg| {
        NON_EXECUTING_BUILTIN_MACROS
            .iter()
            .any(|&name| seg.ident == name)
    })
}

/// الحد الأقصى الثابت لعمق النزول العودي داخل رموز الماكرو لمنع تجاوز المكدس في الماكروات المخصّصة.
pub(crate) const MAX_MACRO_RECURSION_DEPTH: usize = 16;

/// عنصر مستخرج أثناء اجتياز جسم ماكرو عبر [`walk_macro_tokens`].
pub(crate) enum MacroTokenItem<'a> {
    /// تعبير مفرد محلَّل ضمن قائمة تعابير مفصولة بفواصل.
    Expr(&'a Expr),
    /// كتلة مفردة محلَّلة عبر `syn::Block`.
    Block(&'a Block),
    /// جملة مفردة محلَّلة عبر `Block::parse_within`.
    Stmt(&'a Stmt),
    /// ملف/مجموعة عناصر محلَّلة عبر `syn::File`.
    File(&'a File),
    /// شريحة رموز خام لكتلة لم تُحلَّل كتعابير أو جمل أو عناصر (تُستخدم للتحليل المعجمي الاحتياطي).
    TokenTrees(&'a [TokenTree]),
}

/// خيارات اجتياز رموز الماكرو في [`walk_macro_tokens`].
#[derive(Clone, Copy)]
pub(crate) struct MacroWalkOptions {
    parse_block: bool,
    parse_stmts: bool,
    parse_file: bool,
    fallback_chunks_and_trees: bool,
}

impl MacroWalkOptions {
    const fn new(
        parse_block: bool,
        parse_stmts: bool,
        parse_file: bool,
        fallback_chunks_and_trees: bool,
    ) -> Self {
        Self {
            parse_block,
            parse_stmts,
            parse_file,
            fallback_chunks_and_trees,
        }
    }

    pub(crate) const EXPRS_AND_STMTS: Self = Self::new(false, true, false, false);
    pub(crate) const FULL: Self = Self::new(true, true, true, true);
}

fn try_fork_parse<T, P>(input: ParseStream<'_>, parser: P) -> Option<T>
where
    P: FnOnce(ParseStream<'_>) -> syn::Result<T>,
{
    let fork = input.fork();
    let parsed = parser(&fork).ok()?;
    fork.is_empty().then_some(parsed)
}

/// المشّاء الموحّد لرموز الماكرو: يحلّل الرموز مرة واحدة في كل خطوة ويوزّع التعابير أو الكتل
/// أو الجمل أو الملفات أو شرائح `TokenTree` على المستدعي مع دعم الإيقاف المبكر عبر [`ControlFlow`]
/// وتحديد عمق العودة بحد ثابت [`MAX_MACRO_RECURSION_DEPTH`].
pub(crate) fn walk_macro_tokens<F>(
    tokens: &TokenStream,
    options: MacroWalkOptions,
    visitor: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
{
    walk_macro_tokens_from_depth(tokens, options, 0, visitor)
}

/// نسخة مقيّدة بعمق ابتدائي للمشّاءات التي تتداخل فيها الماكروات عبر عقد الـ AST.
pub(crate) fn walk_macro_tokens_from_depth<F>(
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
    walk_macro_tokens_owned(tokens.clone(), options, depth, visitor)
}

fn walk_macro_tokens_owned<F>(
    tokens: TokenStream,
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

    let mut flow = ControlFlow::Continue(());
    let _ = Parser::parse2(
        |input: ParseStream<'_>| {
            if let Some(exprs) =
                try_fork_parse(input, Punctuated::<Expr, Token![,]>::parse_terminated)
            {
                for expr in &exprs {
                    if visitor(MacroTokenItem::Expr(expr)).is_break() {
                        flow = ControlFlow::Break(());
                        break;
                    }
                }
                let _ = input.parse::<TokenStream>();
                return Ok(());
            }

            if options.parse_block
                && let Some(block) = try_fork_parse(input, Block::parse)
            {
                flow = visitor(MacroTokenItem::Block(&block));
                let _ = input.parse::<TokenStream>();
                return Ok(());
            }

            if options.parse_stmts
                && let Some(stmts) = try_fork_parse(input, Block::parse_within)
            {
                for stmt in &stmts {
                    if visitor(MacroTokenItem::Stmt(stmt)).is_break() {
                        flow = ControlFlow::Break(());
                        break;
                    }
                }
                let _ = input.parse::<TokenStream>();
                return Ok(());
            }

            if options.parse_file
                && let Some(file) = try_fork_parse(input, File::parse)
            {
                flow = visitor(MacroTokenItem::File(&file));
                let _ = input.parse::<TokenStream>();
                return Ok(());
            }

            if !options.fallback_chunks_and_trees {
                let _ = input.parse::<TokenStream>();
                return Ok(());
            }

            let mut trees = Vec::new();
            let mut has_separator = false;
            while !input.is_empty() {
                let Ok(tt) = input.parse::<TokenTree>() else {
                    break;
                };
                if matches!(&tt, TokenTree::Punct(p) if p.as_char() == ',' || p.as_char() == ';') {
                    has_separator = true;
                }
                trees.push(tt);
            }

            if has_separator {
                let chunks = split_token_trees_on_separators(trees);
                if chunks.len() > 1 {
                    for chunk in chunks {
                        if walk_macro_tokens_owned(chunk, options, depth + 1, visitor).is_break() {
                            flow = ControlFlow::Break(());
                            break;
                        }
                    }
                    return Ok(());
                }
                // Single non-empty chunk: recover trees for raw fallback below.
                trees = chunks
                    .into_iter()
                    .next()
                    .map(|c| c.into_iter().collect())
                    .unwrap_or_default();
            }

            if visitor(MacroTokenItem::TokenTrees(&trees)).is_break() {
                flow = ControlFlow::Break(());
                return Ok(());
            }
            for tt in trees {
                if let TokenTree::Group(group) = tt
                    && walk_macro_tokens_owned(group.stream(), options, depth + 1, visitor)
                        .is_break()
                {
                    flow = ControlFlow::Break(());
                    break;
                }
            }
            Ok(())
        },
        tokens,
    );

    flow
}

/// يتحقق مما إذا كان العنصر عند `idx` يبدأ كتلة `unsafe { ... }` ويعيد معرّف `unsafe` للحفاظ على موقعه.
pub(crate) fn unsafe_block_start_ident(trees: &[TokenTree], idx: usize) -> Option<&Ident> {
    let TokenTree::Ident(id) = trees.get(idx)? else {
        return None;
    };
    if id == "unsafe"
        && matches!(
            trees.get(idx + 1),
            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace
        )
    {
        Some(id)
    } else {
        None
    }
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
            TokenTree::Ident(proc_macro2::Ident::new("as", as_ident.span())),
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
    token_stream_owned_contains_sequence(tokens.clone(), expected)
}

fn token_stream_owned_contains_sequence(tokens: TokenStream, expected: &[&str]) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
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
            let is_non_exec_macro_arg = idx >= 2
                && matches!(&trees[idx - 1], TokenTree::Punct(p) if p.as_char() == '!')
                && matches!(
                    &trees[idx - 2],
                    TokenTree::Ident(id)
                        if NON_EXECUTING_BUILTIN_MACROS
                            .iter()
                            .any(|&name| id == name)
                );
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

fn split_token_trees_on_separators(trees: Vec<TokenTree>) -> Vec<TokenStream> {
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

/// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` داخل `&TokenStream`.
pub(super) fn tokens_contain_lit_str(tokens: &TokenStream, expected: &str) -> bool {
    tokens_contain_literal(tokens.clone(), &|lit| {
        syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(lit)))
            .is_ok_and(|lit_str| lit_str.value() == expected)
    })
}

/// ذراع واحدة على المستوى الأعلى داخل `macro_rules!`: `(matcher) => { transcriber };`.
pub(crate) struct MacroRuleArm {
    pub(crate) matcher: TokenStream,
    pub(crate) transcriber: TokenStream,
}

/// يحلّل أذرع `macro_rules!` على المستوى الأعلى عبر `ParseStream`
/// (دون التأثر بالتعليقات أو السلاسل النصية ودون بناء `Vec<TokenTree>`).
pub(crate) fn parse_macro_rules_arms(tokens: &TokenStream) -> Option<Vec<MacroRuleArm>> {
    Parser::parse2(
        |input: ParseStream<'_>| {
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
        },
        tokens.clone(),
    )
    .ok()
}

/// يتحقق مما إذا كان نمط ذراع `macro_rules!` ذراعًا شاملة تلتهم أي رموز
/// مثل `($($tokens:tt)*)` أو `($($t:tt)+)` دون بادئة رمزية ثابتة.
pub(super) fn arm_matcher_is_catchall(matcher: &TokenStream) -> bool {
    use syn::ext::IdentExt;

    Parser::parse2(
        |input: ParseStream<'_>| {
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
        },
        matcher.clone(),
    )
    .is_ok()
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

    for (idx, arm) in arms.into_iter().enumerate() {
        if token_stream_owned_contains_sequence(arm.matcher, required_matcher_tokens) {
            if idx >= first_catchall_idx {
                return false;
            }
            matched_count += 1;
            if !transcriber_ok
                && token_stream_owned_contains_sequence(
                    arm.transcriber,
                    required_transcriber_tokens,
                )
            {
                transcriber_ok = true;
            }
        }
    }

    matched_count > 0 && transcriber_ok
}
