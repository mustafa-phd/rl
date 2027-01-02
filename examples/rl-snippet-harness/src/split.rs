//! تقسيم مقتطفات Rust 2024 تلقائيًا بين العناصر العليا والجمل التنفيذية اللاحقة
//! والتحقق من خلو رأس `ModuleAndRunFrom` من الجمل غير العنصرية وقت البناء.

use crate::lexer::{Token, TokenKind, tokenize};
use crate::visibility::{
    HeaderScanControl, is_fn_item_start, scan_generic_header, skip_attributes, skip_balanced,
    skip_to_item_end, skip_to_semicolon, skip_visibility, tok_is_ident, tok_is_punct,
};

const STATEMENT_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "dbg",
    "eprint",
    "eprintln",
    "format",
    "matches",
    "panic",
    "print",
    "println",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

fn skip_impl_or_struct_end(tokens: &[Token], i: usize) -> usize {
    scan_generic_header(tokens, i, |idx| {
        if tok_is_punct(tokens, idx, '(') || tok_is_punct(tokens, idx, '[') {
            return HeaderScanControl::SkipGroup;
        }
        if tok_is_punct(tokens, idx, '{') {
            return HeaderScanControl::Stop(skip_balanced(tokens, idx, '{', '}'));
        }
        if tok_is_punct(tokens, idx, ';') {
            return HeaderScanControl::Stop(idx + 1);
        }
        HeaderScanControl::Continue
    })
}

fn try_skip_macro_item(src: &str, tokens: &[Token], item_start: usize) -> Option<usize> {
    let mut i = item_start;
    if tok_is_punct(tokens, i, ':') && tok_is_punct(tokens, i + 1, ':') {
        i += 2;
    }
    let first = tokens.get(i).filter(|t| t.kind == TokenKind::Ident)?;
    let mut last_ident = first.text(src);
    i += 1;
    while tok_is_punct(tokens, i, ':')
        && tok_is_punct(tokens, i + 1, ':')
        && let Some(seg) = tokens.get(i + 2).filter(|t| t.kind == TokenKind::Ident)
    {
        last_ident = seg.text(src);
        i += 3;
    }
    if !tok_is_punct(tokens, i, '!') {
        return None;
    }
    let after_bang = i + 1;
    if last_ident == "macro_rules" {
        if !tokens
            .get(after_bang)
            .is_some_and(|t| t.kind == TokenKind::Ident)
        {
            return None;
        }
        let body_idx = after_bang + 1;
        if tok_is_punct(tokens, body_idx, '{') {
            return Some(skip_balanced(tokens, body_idx, '{', '}'));
        }
        if tok_is_punct(tokens, body_idx, '(') {
            let after = skip_balanced(tokens, body_idx, '(', ')');
            return Some(skip_optional_semi(tokens, after));
        }
        if tok_is_punct(tokens, body_idx, '[') {
            let after = skip_balanced(tokens, body_idx, '[', ']');
            return Some(skip_optional_semi(tokens, after));
        }
        return None;
    }
    if STATEMENT_MACROS.contains(&last_ident) {
        return None;
    }
    if tok_is_punct(tokens, after_bang, '{') {
        let after = skip_balanced(tokens, after_bang, '{', '}');
        return Some(skip_optional_semi(tokens, after));
    }
    None
}

fn skip_optional_semi(tokens: &[Token], idx: usize) -> usize {
    if tok_is_punct(tokens, idx, ';') {
        idx + 1
    } else {
        idx
    }
}

fn try_skip_top_level_item(src: &str, tokens: &[Token], item_start: usize) -> Option<usize> {
    let &tok = tokens.get(item_start)?;

    if is_fn_item_start(src, tokens, item_start) {
        return Some(skip_impl_or_struct_end(tokens, item_start));
    }
    if tok.is_ident(src, "struct") {
        return Some(skip_impl_or_struct_end(tokens, item_start + 1));
    }
    if tok.is_ident(src, "enum")
        || tok.is_ident(src, "mod")
        || (tok.is_ident(src, "union")
            && tokens
                .get(item_start + 1)
                .is_some_and(|t| t.kind == TokenKind::Ident))
    {
        return Some(skip_to_item_end(tokens, item_start + 1));
    }
    if tok.is_ident(src, "trait") {
        return Some(skip_to_item_end(tokens, item_start + 1));
    }
    if tok.is_ident(src, "auto") && tok_is_ident(src, tokens, item_start + 1, "trait") {
        return Some(skip_to_item_end(tokens, item_start + 2));
    }
    if tok.is_ident(src, "unsafe")
        && let Some(&next) = tokens.get(item_start + 1)
    {
        if next.is_ident(src, "trait") || next.is_ident(src, "extern") {
            return Some(skip_to_item_end(tokens, item_start + 2));
        }
        if next.is_ident(src, "auto") && tok_is_ident(src, tokens, item_start + 2, "trait") {
            return Some(skip_to_item_end(tokens, item_start + 3));
        }
        if next.is_ident(src, "impl") {
            return Some(skip_impl_or_struct_end(tokens, item_start + 2));
        }
    }
    if tok.is_ident(src, "default")
        && let Some(&next) = tokens.get(item_start + 1)
    {
        if next.is_ident(src, "impl") {
            return Some(skip_impl_or_struct_end(tokens, item_start + 2));
        }
        if next.is_ident(src, "unsafe") && tok_is_ident(src, tokens, item_start + 2, "impl") {
            return Some(skip_impl_or_struct_end(tokens, item_start + 3));
        }
    }
    if tok.is_ident(src, "impl") {
        return Some(skip_impl_or_struct_end(tokens, item_start + 1));
    }
    if tok.is_ident(src, "type") || tok.is_ident(src, "static") || tok.is_ident(src, "use") {
        return Some(skip_to_semicolon(tokens, item_start + 1));
    }
    if tok.is_ident(src, "const")
        && tokens
            .get(item_start + 1)
            .is_some_and(|t| t.kind == TokenKind::Ident)
    {
        return Some(skip_to_semicolon(tokens, item_start + 1));
    }
    if tok.is_ident(src, "extern") {
        if tok_is_ident(src, tokens, item_start + 1, "crate") {
            return Some(skip_to_semicolon(tokens, item_start + 2));
        }
        return Some(skip_to_item_end(tokens, item_start + 1));
    }
    if tok.is_punct(';') {
        return Some(item_start + 1);
    }
    try_skip_macro_item(src, tokens, item_start)
}

/// يعيد موضع البايت لأول جملة غير عنصرية على المستوى الأعلى (بما يشمل سماتها السابقة)،
/// أو `None` إذا كان النص مكوّنًا بالكامل من عناصر وحدة صالحة في Rust 2024.
pub(crate) fn find_first_non_item_byte(src: &str) -> Option<usize> {
    let tokens = tokenize(src);
    let mut i = 0usize;
    while let Some(begin_tok) = tokens.get(i) {
        let after_attrs = skip_attributes(&tokens, i);
        if after_attrs >= tokens.len() {
            return None;
        }
        let (_, item_start) = skip_visibility(src, &tokens, after_attrs);
        if item_start >= tokens.len() {
            return Some(begin_tok.start);
        }
        let Some(next_i) = try_skip_top_level_item(src, &tokens, item_start) else {
            return Some(begin_tok.start);
        };
        if next_i <= item_start {
            return Some(begin_tok.start);
        }
        i = next_i;
    }
    None
}

fn align_to_line_start(src: &str, byte_idx: usize) -> usize {
    let bytes = src.as_bytes();
    let mut pos = byte_idx;
    while pos > 0 && matches!(bytes.get(pos - 1), Some(b' ' | b'\t')) {
        pos -= 1;
    }
    pos
}

/// يفصل تلقائيًا عناصر الوحدة العليا عن الجمل التنفيذية اللاحقة لصالح `auto_module_and_run`.
#[expect(
    clippy::panic,
    reason = "build-script harness fails the build explicitly when auto_module_and_run finds no statements"
)]
pub(crate) fn split_auto_module_and_run<'a>(source: &'a str, label: &str) -> (&'a str, &'a str) {
    let Some(first_stmt_byte) = find_first_non_item_byte(source) else {
        panic!(
            "rl-snippet-harness: `auto_module_and_run` found no executable statements in `{label}` (use `wrapper = \"module\"` instead)"
        );
    };
    let split_idx = align_to_line_start(source, first_stmt_byte);
    source.split_at(split_idx)
}

/// يتحقق وقت البناء من خلو الرأس السابق لعلامة `run_from` من أي جمل غير عنصرية.
#[expect(
    clippy::panic,
    reason = "build-script harness fails the build explicitly when non-item statement precedes run_from"
)]
pub(crate) fn validate_module_head(head: &str, label: &str) {
    if let Some(offending_byte) = find_first_non_item_byte(head) {
        let prefix = head.get(..offending_byte).unwrap_or(head);
        let line_no = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let line_start = prefix.rfind('\n').map_or(0, |p| p + 1);
        let line_end = head
            .get(offending_byte..)
            .and_then(|s| s.find('\n'))
            .map_or(head.len(), |p| offending_byte + p);
        let offending_line = head.get(line_start..line_end).unwrap_or("").trim();
        panic!(
            "rl-snippet-harness: non-item statement found before `run_from` in `{label}` at line {line_no}: `{offending_line}` (update `run_from` or switch to `wrapper = \"auto_module_and_run\"`)"
        );
    }
}
