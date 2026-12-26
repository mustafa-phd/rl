//! أدوات مسح رموز الماكرو الموحّدة (`proc_macro2::TokenStream`) مع استعارة `&TokenStream`
//! وتفادي تكرار حلقات `Punctuated::<Expr, Token![,]>::parse_terminated`.

use std::ops::ControlFlow;

use proc_macro2::{Ident, Literal, TokenStream, TokenTree};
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
pub enum MacroTokenItem<'a> {
    /// تعبير مفرد محلَّل ضمن قائمة تعابير مفصولة بفواصل.
    Expr(&'a Expr),
    /// كتلة مفردة محلَّلة عبر `syn::Block`.
    Block(Block),
    /// جملة مفردة محلَّلة عبر `Block::parse_within`.
    Stmt(Box<Stmt>),
    /// ملف/مجموعة عناصر محلَّلة عبر `syn::File`.
    File(File),
    /// شريحة رموز خام لكتلة لم تُحلَّل كتعابير أو جمل أو عناصر (تُستخدم للتحليل المعجمي الاحتياطي).
    TokenTrees(&'a [TokenTree]),
}

/// خيارات اجتياز رموز الماكرو في [`walk_macro_tokens`].
#[derive(Clone, Copy)]
pub struct MacroWalkOptions {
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

    pub const EXPRS_AND_STMTS: Self = Self::new(false, true, false, false);
    pub const FULL: Self = Self::new(true, true, true, true);
}

fn try_fork_parse<T, P>(input: ParseStream<'_>, parser: P) -> Option<T>
where
    P: FnOnce(ParseStream<'_>) -> syn::Result<T>,
{
    let fork = input.fork();
    let parsed = parser(&fork).ok()?;
    fork.is_empty().then_some(parsed)
}

/// المشّاء الموحّد لرموز الماكرو: يحلّل الرموز مرة واحدة في كل خطوة عبر `syn::Macro::parse_body_with`
/// ويوزّع التعابير أو الكتل أو الجمل أو الملفات أو شرائح `TokenTree` على المستدعي مع دعم الإيقاف المبكر
/// عبر [`ControlFlow`] وتحديد عمق العودة بحد ثابت [`MAX_MACRO_RECURSION_DEPTH`].
pub fn walk_macro_tokens<F>(
    mac: &syn::Macro,
    options: MacroWalkOptions,
    visitor: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
{
    walk_macro_tokens_from_depth(mac, options, 0, visitor)
}

/// نسخة مقيّدة بعمق ابتدائي للمشّاءات التي تتداخل فيها الماكروات عبر عقد الـ AST.
pub(crate) fn walk_macro_tokens_from_depth<F>(
    mac: &syn::Macro,
    options: MacroWalkOptions,
    depth: usize,
    visitor: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
{
    if mac.tokens.is_empty() || depth >= MAX_MACRO_RECURSION_DEPTH {
        return ControlFlow::Continue(());
    }
    let mut flow = ControlFlow::Continue(());
    let _ = mac.parse_body_with(|input: ParseStream<'_>| {
        flow = walk_macro_parse_stream(input, options, depth, visitor);
        Ok(())
    });
    flow
}

pub(super) fn walk_macro_tokens_owned<F>(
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
            flow = walk_macro_parse_stream(input, options, depth, visitor);
            Ok(())
        },
        tokens,
    );
    flow
}

fn walk_macro_parse_stream<F>(
    input: ParseStream<'_>,
    options: MacroWalkOptions,
    depth: usize,
    visitor: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
{
    let mut flow = ControlFlow::Continue(());
    if let Some(exprs) = try_fork_parse(input, Punctuated::<Expr, Token![,]>::parse_terminated) {
        for expr in &exprs {
            if visitor(MacroTokenItem::Expr(expr)).is_break() {
                flow = ControlFlow::Break(());
                break;
            }
        }
        let _ = input.parse::<TokenStream>();
        return flow;
    }

    if options.parse_block
        && let Some(block) = try_fork_parse(input, Block::parse)
    {
        flow = visitor(MacroTokenItem::Block(block));
        let _ = input.parse::<TokenStream>();
        return flow;
    }

    if options.parse_stmts
        && let Some(stmts) = try_fork_parse(input, Block::parse_within)
    {
        for stmt in stmts {
            if visitor(MacroTokenItem::Stmt(Box::new(stmt))).is_break() {
                flow = ControlFlow::Break(());
                break;
            }
        }
        let _ = input.parse::<TokenStream>();
        return flow;
    }

    if options.parse_file
        && let Some(file) = try_fork_parse(input, File::parse)
    {
        flow = visitor(MacroTokenItem::File(file));
        let _ = input.parse::<TokenStream>();
        return flow;
    }

    if !options.fallback_chunks_and_trees {
        let _ = input.parse::<TokenStream>();
        return flow;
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
                    return ControlFlow::Break(());
                }
            }
            return ControlFlow::Continue(());
        }
        trees = chunks
            .into_iter()
            .next()
            .map(|c| c.into_iter().collect())
            .unwrap_or_default();
    }

    if visitor(MacroTokenItem::TokenTrees(&trees)).is_break() {
        return ControlFlow::Break(());
    }
    for tt in trees {
        if let TokenTree::Group(group) = tt
            && walk_macro_tokens_owned(group.stream(), options, depth + 1, visitor).is_break()
        {
            return ControlFlow::Break(());
        }
    }
    ControlFlow::Continue(())
}

/// تصنيف سياقي لظهور الكلمة المفتاحية `unsafe` داخل تيار رموز ماكرو خام.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsafeTokenKind {
    /// كتلة `unsafe { ... }` أو رمز `unsafe` مهرَّب داخل استدعاء ماكرو.
    Block,
    /// تصريح دالة `unsafe fn`.
    Fn,
    /// تصريح سمة `unsafe trait`.
    Trait,
    /// تنفيذ `unsafe impl`.
    Impl,
    /// كتلة `unsafe extern`.
    Extern,
    /// سمة `#[unsafe(...)]`.
    Attr,
}

/// يصنّف الكلمة المفتاحية `unsafe` عند الفهرس `idx` داخل شريحة `TokenTree` خام
/// مع إرجاع معرّف `unsafe` للحفاظ على موقعه.
pub(crate) fn classify_unsafe_token(
    trees: &[TokenTree],
    idx: usize,
) -> Option<(&Ident, UnsafeTokenKind)> {
    let TokenTree::Ident(id) = trees.get(idx)? else {
        return None;
    };
    if id != "unsafe" {
        return None;
    }
    let kind = match trees.get(idx + 1) {
        Some(TokenTree::Ident(next)) if next == "fn" => UnsafeTokenKind::Fn,
        Some(TokenTree::Ident(next)) if next == "trait" => UnsafeTokenKind::Trait,
        Some(TokenTree::Ident(next)) if next == "impl" => UnsafeTokenKind::Impl,
        Some(TokenTree::Ident(next)) if next == "extern" => UnsafeTokenKind::Extern,
        Some(TokenTree::Group(g))
            if matches!(g.delimiter(), proc_macro2::Delimiter::Parenthesis) =>
        {
            if idx > 0
                && matches!(
                    trees.get(idx - 1),
                    Some(TokenTree::Punct(p)) if p.as_char() == '#'
                )
            {
                UnsafeTokenKind::Attr
            } else {
                UnsafeTokenKind::Block
            }
        }
        _ => UnsafeTokenKind::Block,
    };
    Some((id, kind))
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

/// يتحقق من وجود تسلسل رموز متتالية `expected` داخل جسم `&syn::Macro` (بما في ذلك المجموعات المتداخلة).
pub(super) fn token_stream_contains_sequence(mac: &syn::Macro, expected: &[&str]) -> bool {
    if expected.is_empty() || mac.tokens.is_empty() {
        return false;
    }
    mac.parse_body_with(|input: ParseStream<'_>| {
        Ok(parse_stream_contains_sequence(input, expected))
    })
    .unwrap_or(false)
}

fn parse_stream_contains_sequence(input: ParseStream<'_>, expected: &[&str]) -> bool {
    let mut trees = Vec::new();
    while !input.is_empty() {
        let Ok(tt) = input.parse::<TokenTree>() else {
            break;
        };
        trees.push(tt);
    }
    token_trees_contain_sequence(&trees, expected)
}

fn token_stream_owned_contains_sequence(tokens: TokenStream, expected: &[&str]) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    token_trees_contain_sequence(&trees, expected)
}

fn token_trees_contain_sequence(trees: &[TokenTree], expected: &[&str]) -> bool {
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

/// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` داخل جسم `&syn::Macro`.
pub(super) fn tokens_contain_lit_str(mac: &syn::Macro, expected: &str) -> bool {
    if mac.tokens.is_empty() {
        return false;
    }
    mac.parse_body_with(|input: ParseStream<'_>| {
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
pub(super) fn macro_rules_tokens_arm_precedes_catchall(
    mac: &syn::Macro,
    required_matcher_tokens: &[&str],
    required_transcriber_tokens: &[&str],
) -> bool {
    if required_matcher_tokens.is_empty() || mac.tokens.is_empty() {
        return false;
    }
    let Ok(arms) = mac.parse_body_with(parse_macro_rules_arms_from_stream) else {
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
