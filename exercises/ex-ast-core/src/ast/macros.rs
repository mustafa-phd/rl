//! أدوات مسح رموز الماكرو الموحّدة (`proc_macro2::TokenStream`) مع استعارة `&TokenStream`
//! وتفادي تكرار حلقات `Punctuated::<Expr, Token![,]>::parse_terminated`.

mod rules;

pub(crate) use rules::{MacroRuleArm, parse_macro_rules_arms_from_stream};
pub(super) use rules::{macro_rules_tokens_arm_precedes_catchall, tokens_contain_lit_str};
use rules::{split_token_trees_on_separators, token_trees_contain_sequence};

use std::ops::ControlFlow;

use proc_macro2::{Ident, TokenStream, TokenTree};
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
pub fn is_non_executing_builtin_macro(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|seg| crate::shared::ident_in_raw(&seg.ident, NON_EXECUTING_BUILTIN_MACROS))
}

/// الحد الأقصى الثابت لعمق النزول العودي داخل رموز الماكرو لمنع تجاوز المكدس في الماكروات المخصّصة.
pub const MAX_MACRO_RECURSION_DEPTH: usize = 16;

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

/// نقطة الدخول القانونية الوحيدة لتحليل جسم ماكرو عبر محلّل `ParseStream`.
pub fn parse_macro_body_with<T, P>(mac: &syn::Macro, parser: P) -> syn::Result<T>
where
    P: FnOnce(ParseStream<'_>) -> syn::Result<T>,
{
    mac.parse_body_with(parser)
}

/// يحلّل جسم الماكرو بوصفه قائمة تعابير مفصولة بفواصل (`Punctuated<Expr, Token![,]>`).
pub fn parse_macro_expr_args(mac: &syn::Macro) -> syn::Result<Punctuated<Expr, Token![,]>> {
    parse_macro_body_with(mac, Punctuated::<Expr, Token![,]>::parse_terminated)
}

/// يحلّل جسم الماكرو بوصفه قائمة جمل Rust عبر `Block::parse_within`.
pub fn parse_macro_stmts(mac: &syn::Macro) -> syn::Result<Vec<Stmt>> {
    parse_macro_body_with(mac, Block::parse_within)
}

/// يحلّل أول تعبير في جسم الماكرو ويتجاهل بقية الرموز اللاحقة.
pub fn parse_macro_first_expr(mac: &syn::Macro) -> syn::Result<Expr> {
    parse_macro_body_with(mac, |input: ParseStream<'_>| {
        let expr: Expr = input.parse()?;
        let _ = input.parse::<TokenStream>();
        Ok(expr)
    })
}

/// يحلّل أذرع `macro_rules!` من جسم `&syn::Macro`.
pub(crate) fn parse_macro_rules_arms(mac: &syn::Macro) -> syn::Result<Vec<MacroRuleArm>> {
    parse_macro_body_with(mac, parse_macro_rules_arms_from_stream)
}

/// يمرّر مؤشر [`syn::buffer::Cursor`] لبداية جسم الماكرو دون تخصيص أو نسخ للرموز.
pub fn with_macro_cursor<R>(
    mac: &syn::Macro,
    f: impl FnOnce(syn::buffer::Cursor<'_>) -> R,
) -> Option<R> {
    if mac.tokens.is_empty() {
        return None;
    }
    let mut result = None;
    let _ = parse_macro_body_with(mac, |input: ParseStream<'_>| {
        input.step(|cursor| {
            result = Some(f(*cursor));
            Ok(((), syn::buffer::Cursor::empty()))
        })
    });
    result
}

/// يمرّر كل `TokenTree` في المستوى الأعلى لجسم الماكرو إلى الإغلاق `f` مع دعم الإيقاف المبكر.
pub fn walk_macro_token_trees<B>(
    mac: &syn::Macro,
    mut f: impl FnMut(TokenTree) -> ControlFlow<B>,
) -> ControlFlow<B> {
    if mac.tokens.is_empty() {
        return ControlFlow::Continue(());
    }
    let mut flow = ControlFlow::Continue(());
    let _ = parse_macro_body_with(mac, |input: ParseStream<'_>| {
        while !input.is_empty() {
            let tt: TokenTree = input.parse()?;
            let step = f(tt);
            if step.is_break() {
                flow = step;
                let _ = input.parse::<TokenStream>();
                break;
            }
        }
        Ok(())
    });
    flow
}

/// يجمع جميع عناصر `TokenTree` في المستوى الأعلى لجسم الماكرو في متجه.
#[must_use]
pub fn collect_macro_token_trees(mac: &syn::Macro) -> Vec<TokenTree> {
    let mut out = Vec::new();
    let _ = walk_macro_token_trees(mac, |tt| {
        out.push(tt);
        ControlFlow::<()>::Continue(())
    });
    out
}

/// المشّاء الموحّد لرموز الماكرو: يحلّل الرموز مرة واحدة في كل خطوة عبر [`parse_macro_body_with`]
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
pub(crate) fn walk_macro_tokens_from_depth(
    mac: &syn::Macro,
    options: MacroWalkOptions,
    depth: usize,
    visitor: &mut dyn FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if mac.tokens.is_empty() || depth >= MAX_MACRO_RECURSION_DEPTH {
        return ControlFlow::Continue(());
    }
    let mut flow = ControlFlow::Continue(());
    let _ = parse_macro_body_with(mac, |input: ParseStream<'_>| {
        flow = walk_macro_parse_stream(input, options, depth, visitor);
        Ok(())
    });
    flow
}

pub(crate) fn walk_macro_tokens_owned(
    tokens: TokenStream,
    options: MacroWalkOptions,
    depth: usize,
    visitor: &mut dyn FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
) -> ControlFlow<()> {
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

fn walk_macro_parse_stream(
    input: ParseStream<'_>,
    options: MacroWalkOptions,
    depth: usize,
    visitor: &mut dyn FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
) -> ControlFlow<()> {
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
pub fn classify_unsafe_token(trees: &[TokenTree], idx: usize) -> Option<(&Ident, UnsafeTokenKind)> {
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
    let rest = trees.get(as_idx + 1..)?;
    if rest.is_empty() {
        return None;
    }
    let end = rest
        .iter()
        .position(|tt| matches!(tt, TokenTree::Punct(p) if matches!(p.as_char(), ',' | ';')))
        .unwrap_or(rest.len());
    let max_len = end.min(8);
    for len in (1..=max_len).rev() {
        let Some(prefix) = rest.get(..len) else {
            continue;
        };
        let mut ts = TokenStream::new();
        ts.extend([
            TokenTree::Ident(proc_macro2::Ident::new("_", as_ident.span())),
            TokenTree::Ident(proc_macro2::Ident::new("as", as_ident.span())),
        ]);
        ts.extend(prefix.iter().cloned());
        if let Ok(cast) = syn::parse2::<syn::ExprCast>(ts) {
            return Some(cast);
        }
    }
    None
}

/// يمشي عبر جميع الرموز داخل `syn::buffer::Cursor` بالتدفق المباشر (بما في ذلك المجموعات المتداخلة)
/// دون تخصيص `Vec<TokenTree>` مع دعم الإيقاف المبكر عبر [`ControlFlow`].
pub fn walk_cursor_tokens<B>(
    mut cursor: syn::buffer::Cursor<'_>,
    visitor: &mut impl FnMut(syn::buffer::Cursor<'_>) -> ControlFlow<B>,
) -> ControlFlow<B> {
    while !cursor.eof() {
        visitor(cursor)?;
        if let Some((inner, _, _, next)) = cursor.any_group() {
            walk_cursor_tokens(inner, visitor)?;
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
    ControlFlow::Continue(())
}

/// يمسح جسم `&syn::Macro` بالتدفق المباشر عبر `syn::buffer::Cursor` دون تخصيص `Vec<TokenTree>`
/// أو استنساخ `mac.tokens` مع دعم الإيقاف المبكر عبر [`ControlFlow`].
pub fn walk_macro_cursor_tokens<B>(
    mac: &syn::Macro,
    mut visitor: impl FnMut(syn::buffer::Cursor<'_>) -> ControlFlow<B>,
) -> ControlFlow<B> {
    if mac.tokens.is_empty() {
        return ControlFlow::Continue(());
    }
    let mut flow = ControlFlow::Continue(());
    let _ = with_macro_cursor(mac, |cursor| {
        flow = walk_cursor_tokens(cursor, &mut visitor);
    });
    flow
}

/// يمسح `TokenStream` مملوكًا بالتدفق المباشر عبر `syn::buffer::Cursor` مع الإيقاف المبكر.
pub fn walk_token_stream_cursor<B>(
    tokens: TokenStream,
    mut visitor: impl FnMut(syn::buffer::Cursor<'_>) -> ControlFlow<B>,
) -> ControlFlow<B> {
    if tokens.is_empty() {
        return ControlFlow::Continue(());
    }
    let buf = syn::buffer::TokenBuffer::new2(tokens);
    walk_cursor_tokens(buf.begin(), &mut visitor)
}

fn token_tree_matches_str(tt: &TokenTree, expected: &str) -> bool {
    match tt {
        TokenTree::Ident(id) => crate::shared::ident_eq_raw(id, expected),
        TokenTree::Punct(p) => matches!(expected.as_bytes(), [b] if *b == p.as_char() as u8),
        TokenTree::Group(_) | TokenTree::Literal(_) => false,
    }
}

/// يتحقق من وجود تسلسل رموز متتالية `expected` داخل جسم `&syn::Macro` (بما في ذلك المجموعات المتداخلة).
pub(super) fn token_stream_contains_sequence(mac: &syn::Macro, expected: &[&str]) -> bool {
    if expected.is_empty() || mac.tokens.is_empty() {
        return false;
    }
    parse_macro_body_with(mac, |input: ParseStream<'_>| {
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
