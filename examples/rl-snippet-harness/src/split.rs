//! تقسيم مقتطفات Rust 2024 تلقائيًا بين العناصر العليا والجمل التنفيذية اللاحقة
//! والتحقق من خلو رأس `ModuleAndRunFrom` من الجمل غير العنصرية وقت البناء.

use crate::lexer::{Token, TokenKind, tokenize};
use crate::visibility::{
    is_fn_item_start, skip_attributes, skip_balanced, skip_to_item_end, skip_to_semicolon,
    skip_visibility,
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

fn skip_impl_or_struct_end(tokens: &[Token], mut i: usize) -> usize {
    let mut angle_depth = 0usize;
    while i < tokens.len() {
        if tokens[i].is_punct('<') {
            angle_depth += 1;
            i += 1;
            continue;
        }
        if tokens[i].is_punct('>') {
            angle_depth = angle_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if tokens[i].is_punct('(') {
            i = skip_balanced(tokens, i, '(', ')');
            continue;
        }
        if tokens[i].is_punct('[') {
            i = skip_balanced(tokens, i, '[', ']');
            continue;
        }
        if angle_depth == 0 {
            if tokens[i].is_punct('{') {
                return skip_balanced(tokens, i, '{', '}');
            }
            if tokens[i].is_punct(';') {
                return i + 1;
            }
        }
        i += 1;
    }
    tokens.len()
}

fn try_skip_macro_item(src: &str, tokens: &[Token], item_start: usize) -> Option<usize> {
    let mut i = item_start;
    if i < tokens.len()
        && tokens[i].is_punct(':')
        && i + 1 < tokens.len()
        && tokens[i + 1].is_punct(':')
    {
        i += 2;
    }
    if i >= tokens.len() || tokens[i].kind != TokenKind::Ident {
        return None;
    }
    let mut last_ident = tokens[i].text(src);
    i += 1;
    while i + 2 < tokens.len()
        && tokens[i].is_punct(':')
        && tokens[i + 1].is_punct(':')
        && tokens[i + 2].kind == TokenKind::Ident
    {
        last_ident = tokens[i + 2].text(src);
        i += 3;
    }
    if i >= tokens.len() || !tokens[i].is_punct('!') {
        return None;
    }
    let after_bang = i + 1;
    if last_ident == "macro_rules" {
        if after_bang + 1 >= tokens.len() || tokens[after_bang].kind != TokenKind::Ident {
            return None;
        }
        let body_idx = after_bang + 1;
        if tokens[body_idx].is_punct('{') {
            return Some(skip_balanced(tokens, body_idx, '{', '}'));
        }
        if tokens[body_idx].is_punct('(') {
            let after = skip_balanced(tokens, body_idx, '(', ')');
            return Some(skip_optional_semi(tokens, after));
        }
        if tokens[body_idx].is_punct('[') {
            let after = skip_balanced(tokens, body_idx, '[', ']');
            return Some(skip_optional_semi(tokens, after));
        }
        return None;
    }
    if STATEMENT_MACROS.contains(&last_ident) {
        return None;
    }
    if after_bang < tokens.len() && tokens[after_bang].is_punct('{') {
        let after = skip_balanced(tokens, after_bang, '{', '}');
        return Some(skip_optional_semi(tokens, after));
    }
    None
}

fn skip_optional_semi(tokens: &[Token], idx: usize) -> usize {
    if idx < tokens.len() && tokens[idx].is_punct(';') {
        idx + 1
    } else {
        idx
    }
}

fn try_skip_top_level_item(src: &str, tokens: &[Token], item_start: usize) -> Option<usize> {
    let tok = tokens[item_start];

    if is_fn_item_start(src, tokens, item_start) {
        return Some(skip_impl_or_struct_end(tokens, item_start));
    }
    if tok.is_ident(src, "struct") {
        return Some(skip_impl_or_struct_end(tokens, item_start + 1));
    }
    if tok.is_ident(src, "enum")
        || tok.is_ident(src, "mod")
        || (tok.is_ident(src, "union")
            && item_start + 1 < tokens.len()
            && tokens[item_start + 1].kind == TokenKind::Ident)
    {
        return Some(skip_to_item_end(tokens, item_start + 1));
    }
    if tok.is_ident(src, "trait") {
        return Some(skip_to_item_end(tokens, item_start + 1));
    }
    if tok.is_ident(src, "auto")
        && item_start + 1 < tokens.len()
        && tokens[item_start + 1].is_ident(src, "trait")
    {
        return Some(skip_to_item_end(tokens, item_start + 2));
    }
    if tok.is_ident(src, "unsafe") && item_start + 1 < tokens.len() {
        let next = tokens[item_start + 1];
        if next.is_ident(src, "trait") || next.is_ident(src, "extern") {
            return Some(skip_to_item_end(tokens, item_start + 2));
        }
        if next.is_ident(src, "auto")
            && item_start + 2 < tokens.len()
            && tokens[item_start + 2].is_ident(src, "trait")
        {
            return Some(skip_to_item_end(tokens, item_start + 3));
        }
        if next.is_ident(src, "impl") {
            return Some(skip_impl_or_struct_end(tokens, item_start + 2));
        }
    }
    if tok.is_ident(src, "default") && item_start + 1 < tokens.len() {
        let next = tokens[item_start + 1];
        if next.is_ident(src, "impl") {
            return Some(skip_impl_or_struct_end(tokens, item_start + 2));
        }
        if next.is_ident(src, "unsafe")
            && item_start + 2 < tokens.len()
            && tokens[item_start + 2].is_ident(src, "impl")
        {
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
        && item_start + 1 < tokens.len()
        && tokens[item_start + 1].kind == TokenKind::Ident
    {
        return Some(skip_to_semicolon(tokens, item_start + 1));
    }
    if tok.is_ident(src, "extern") {
        if item_start + 1 < tokens.len() && tokens[item_start + 1].is_ident(src, "crate") {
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
    while i < tokens.len() {
        let item_begin = i;
        let after_attrs = skip_attributes(&tokens, i);
        if after_attrs >= tokens.len() {
            return None;
        }
        let (_, item_start) = skip_visibility(src, &tokens, after_attrs);
        if item_start >= tokens.len() {
            return Some(tokens[item_begin].start);
        }
        let Some(next_i) = try_skip_top_level_item(src, &tokens, item_start) else {
            return Some(tokens[item_begin].start);
        };
        if next_i <= item_start {
            return Some(tokens[item_begin].start);
        }
        i = next_i;
    }
    None
}

fn align_to_line_start(src: &str, byte_idx: usize) -> usize {
    let bytes = src.as_bytes();
    let mut pos = byte_idx;
    while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
        pos -= 1;
    }
    pos
}

/// يفصل تلقائيًا عناصر الوحدة العليا عن الجمل التنفيذية اللاحقة لصالح `auto_module_and_run`.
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
pub(crate) fn validate_module_head(head: &str, label: &str) {
    if let Some(offending_byte) = find_first_non_item_byte(head) {
        let line_no = head[..offending_byte]
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
            + 1;
        let line_start = head[..offending_byte].rfind('\n').map_or(0, |p| p + 1);
        let line_end = head[offending_byte..]
            .find('\n')
            .map_or(head.len(), |p| offending_byte + p);
        let offending_line = head[line_start..line_end].trim();
        panic!(
            "rl-snippet-harness: non-item statement found before `run_from` in `{label}` at line {line_no}: `{offending_line}` (update `run_from` or switch to `wrapper = \"auto_module_and_run\"`)"
        );
    }
}
