//! ترقية الرؤية التلقائية إلى `pub(crate)` لعناصر Rust العليا والحقول وطرق `impl` الذاتية.

use crate::lexer::{Token, TokenKind, tokenize};

pub(crate) fn tok_is_punct(tokens: &[Token], idx: usize, ch: char) -> bool {
    tokens.get(idx).is_some_and(|t| t.is_punct(ch))
}

pub(crate) fn tok_is_ident(src: &str, tokens: &[Token], idx: usize, kw: &str) -> bool {
    tokens.get(idx).is_some_and(|t| t.is_ident(src, kw))
}

pub(crate) fn skip_balanced(tokens: &[Token], mut i: usize, open: char, close: char) -> usize {
    if !tok_is_punct(tokens, i, open) {
        return i;
    }
    let mut depth = 0usize;
    while let Some(tok) = tokens.get(i) {
        if tok.is_punct(open) {
            depth += 1;
        } else if tok.is_punct(close) {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    tokens.len()
}

pub(crate) fn skip_attributes(tokens: &[Token], mut i: usize) -> usize {
    while tok_is_punct(tokens, i, '#') {
        let mut next = i + 1;
        if tok_is_punct(tokens, next, '!') {
            next += 1;
        }
        if tok_is_punct(tokens, next, '[') {
            i = skip_balanced(tokens, next, '[', ']');
        } else {
            break;
        }
    }
    i
}

pub(crate) fn skip_visibility(src: &str, tokens: &[Token], i: usize) -> (bool, usize) {
    if tok_is_ident(src, tokens, i, "pub") {
        let mut next = i + 1;
        if tok_is_punct(tokens, next, '(') {
            next = skip_balanced(tokens, next, '(', ')');
        }
        (true, next)
    } else {
        (false, i)
    }
}

pub(crate) fn skip_to_item_end(tokens: &[Token], mut i: usize) -> usize {
    while let Some(tok) = tokens.get(i) {
        if tok.is_punct('{') {
            return skip_balanced(tokens, i, '{', '}');
        }
        if tok.is_punct('(') {
            i = skip_balanced(tokens, i, '(', ')');
            continue;
        }
        if tok.is_punct('[') {
            i = skip_balanced(tokens, i, '[', ']');
            continue;
        }
        if tok.is_punct(';') {
            return i + 1;
        }
        if tok.is_punct('}') {
            return i;
        }
        i += 1;
    }
    tokens.len()
}

pub(crate) fn skip_to_semicolon(tokens: &[Token], mut i: usize) -> usize {
    while let Some(tok) = tokens.get(i) {
        if tok.is_punct('{') {
            i = skip_balanced(tokens, i, '{', '}');
            continue;
        }
        if tok.is_punct('(') {
            i = skip_balanced(tokens, i, '(', ')');
            continue;
        }
        if tok.is_punct('[') {
            i = skip_balanced(tokens, i, '[', ']');
            continue;
        }
        if tok.is_punct(';') {
            return i + 1;
        }
        if tok.is_punct('}') {
            return i;
        }
        i += 1;
    }
    tokens.len()
}

pub(crate) enum HeaderScanControl {
    Continue,
    SkipGroup,
    Stop(usize),
}

fn is_return_arrow_gt(tokens: &[Token], idx: usize) -> bool {
    let Some(prev_idx) = idx.checked_sub(1) else {
        return false;
    };
    let (Some(prev), Some(curr)) = (tokens.get(prev_idx), tokens.get(idx)) else {
        return false;
    };
    curr.is_punct('>') && prev.is_punct('-') && prev.end == curr.start
}

pub(crate) fn scan_generic_header(
    tokens: &[Token],
    mut i: usize,
    mut on_top_level: impl FnMut(usize) -> HeaderScanControl,
) -> usize {
    let mut angle_depth = 0usize;
    while let Some(tok) = tokens.get(i) {
        if tok.is_punct('<') {
            angle_depth += 1;
            i += 1;
            continue;
        }
        if tok.is_punct('>') {
            if !is_return_arrow_gt(tokens, i) {
                angle_depth = angle_depth.saturating_sub(1);
            }
            i += 1;
            continue;
        }
        if angle_depth > 0 {
            if tok.is_punct('(') {
                i = skip_balanced(tokens, i, '(', ')');
            } else if tok.is_punct('[') {
                i = skip_balanced(tokens, i, '[', ']');
            } else if tok.is_punct('{') {
                i = skip_balanced(tokens, i, '{', '}');
            } else {
                i += 1;
            }
            continue;
        }
        match on_top_level(i) {
            HeaderScanControl::Continue => i += 1,
            HeaderScanControl::SkipGroup => {
                i = if tok.is_punct('(') {
                    skip_balanced(tokens, i, '(', ')')
                } else if tok.is_punct('[') {
                    skip_balanced(tokens, i, '[', ']')
                } else if tok.is_punct('{') {
                    skip_balanced(tokens, i, '{', '}')
                } else {
                    i + 1
                };
            }
            HeaderScanControl::Stop(result) => return result,
        }
    }
    tokens.len()
}

fn skip_field_tail(tokens: &[Token], i: usize, close: char) -> usize {
    scan_generic_header(tokens, i, |idx| {
        if tok_is_punct(tokens, idx, '(')
            || tok_is_punct(tokens, idx, '[')
            || tok_is_punct(tokens, idx, '{')
        {
            return HeaderScanControl::SkipGroup;
        }
        if tok_is_punct(tokens, idx, ',') {
            return HeaderScanControl::Stop(idx + 1);
        }
        if tok_is_punct(tokens, idx, close) {
            return HeaderScanControl::Stop(idx);
        }
        HeaderScanControl::Continue
    })
}

fn promote_struct_fields(
    src: &str,
    tokens: &[Token],
    open_idx: usize,
    close: char,
    insertions: &mut Vec<usize>,
) -> usize {
    let end_idx = skip_balanced(
        tokens,
        open_idx,
        if close == '}' { '{' } else { '(' },
        close,
    );
    let mut i = open_idx + 1;
    let body_end = end_idx.saturating_sub(1);
    while i < body_end {
        i = skip_attributes(tokens, i);
        let Some(tok) = tokens.get(i) else {
            break;
        };
        if i >= body_end || tok.is_punct(close) {
            break;
        }
        let (has_vis, after_vis) = skip_visibility(src, tokens, i);
        if !has_vis {
            insertions.push(tok.start);
        }
        i = skip_field_tail(tokens, after_vis, close);
    }
    end_idx
}

fn handle_struct_item(src: &str, tokens: &[Token], i: usize, insertions: &mut Vec<usize>) -> usize {
    let mut seen_where = false;
    scan_generic_header(tokens, i, |idx| {
        if tok_is_ident(src, tokens, idx, "where") {
            seen_where = true;
            return HeaderScanControl::Continue;
        }
        if tok_is_punct(tokens, idx, '{') {
            return HeaderScanControl::Stop(promote_struct_fields(
                src, tokens, idx, '}', insertions,
            ));
        }
        if tok_is_punct(tokens, idx, '(') {
            if seen_where {
                return HeaderScanControl::SkipGroup;
            }
            let after_tuple = promote_struct_fields(src, tokens, idx, ')', insertions);
            return HeaderScanControl::Stop(skip_to_semicolon(tokens, after_tuple));
        }
        if tok_is_punct(tokens, idx, '[') {
            return HeaderScanControl::SkipGroup;
        }
        if tok_is_punct(tokens, idx, ';') {
            return HeaderScanControl::Stop(idx + 1);
        }
        HeaderScanControl::Continue
    })
}

pub(crate) fn is_fn_item_start(src: &str, tokens: &[Token], mut i: usize) -> bool {
    if tok_is_ident(src, tokens, i, "default") {
        i += 1;
    }
    if tok_is_ident(src, tokens, i, "const") {
        i += 1;
    }
    if tok_is_ident(src, tokens, i, "async") {
        i += 1;
    }
    if tok_is_ident(src, tokens, i, "unsafe") {
        i += 1;
    }
    if tok_is_ident(src, tokens, i, "extern") {
        i += 1;
        if tokens.get(i).is_some_and(|t| t.kind == TokenKind::Other) {
            i += 1;
        }
    }
    tok_is_ident(src, tokens, i, "fn")
}

fn is_promotable_use(src: &str, tokens: &[Token], use_idx: usize) -> bool {
    let end = skip_to_semicolon(tokens, use_idx + 1);
    for idx in (use_idx + 1)..end {
        if tok_is_punct(tokens, idx, '*') {
            return false;
        }
        if tok_is_ident(src, tokens, idx, "as")
            && idx + 1 < end
            && tok_is_ident(src, tokens, idx + 1, "_")
        {
            return false;
        }
    }
    true
}

fn handle_impl_block(src: &str, tokens: &[Token], i: usize, insertions: &mut Vec<usize>) -> usize {
    let mut seen_where = false;
    let mut is_trait_impl = false;
    scan_generic_header(tokens, i, |idx| {
        if tok_is_punct(tokens, idx, '(') || tok_is_punct(tokens, idx, '[') {
            return HeaderScanControl::SkipGroup;
        }
        if tok_is_ident(src, tokens, idx, "where") {
            seen_where = true;
        } else if !seen_where && tok_is_ident(src, tokens, idx, "for") {
            is_trait_impl = true;
        } else if tok_is_punct(tokens, idx, '{') {
            let end = skip_balanced(tokens, idx, '{', '}');
            if !is_trait_impl {
                walk_inherent_impl(src, tokens, idx + 1, end.saturating_sub(1), insertions);
            }
            return HeaderScanControl::Stop(end);
        }
        HeaderScanControl::Continue
    })
}

fn walk_inherent_impl(
    src: &str,
    tokens: &[Token],
    mut i: usize,
    end: usize,
    insertions: &mut Vec<usize>,
) {
    while i < end {
        i = skip_attributes(tokens, i);
        if i >= end {
            break;
        }
        let (has_vis, item_start) = skip_visibility(src, tokens, i);
        if item_start >= end {
            break;
        }
        let Some(tok) = tokens.get(item_start) else {
            break;
        };
        if is_fn_item_start(src, tokens, item_start) {
            if !has_vis {
                insertions.push(tok.start);
            }
            i = skip_to_item_end(tokens, item_start);
        } else if tok.is_ident(src, "const") || tok.is_ident(src, "type") {
            if !has_vis {
                insertions.push(tok.start);
            }
            i = skip_to_semicolon(tokens, item_start);
        } else {
            i = skip_to_item_end(tokens, item_start + 1);
        }
    }
}

fn walk_module_items(
    src: &str,
    tokens: &[Token],
    mut i: usize,
    end: usize,
    insertions: &mut Vec<usize>,
) {
    while i < end {
        i = skip_attributes(tokens, i);
        if i >= end {
            break;
        }
        let (has_vis, item_start) = skip_visibility(src, tokens, i);
        if item_start >= end {
            break;
        }
        let Some(&tok) = tokens.get(item_start) else {
            break;
        };

        if tok.is_ident(src, "impl")
            || (tok.is_ident(src, "unsafe")
                && item_start + 1 < end
                && tok_is_ident(src, tokens, item_start + 1, "impl"))
        {
            let impl_idx = if tok.is_ident(src, "impl") {
                item_start + 1
            } else {
                item_start + 2
            };
            i = handle_impl_block(src, tokens, impl_idx, insertions);
            continue;
        }

        if is_fn_item_start(src, tokens, item_start) {
            if !has_vis {
                insertions.push(tok.start);
            }
            i = skip_to_item_end(tokens, item_start);
            continue;
        }

        if tok.is_ident(src, "struct") {
            if !has_vis {
                insertions.push(tok.start);
            }
            i = handle_struct_item(src, tokens, item_start + 1, insertions);
            continue;
        }

        if tok.is_ident(src, "enum")
            || tok.is_ident(src, "union")
            || tok.is_ident(src, "trait")
            || (tok.is_ident(src, "unsafe")
                && item_start + 1 < end
                && tok_is_ident(src, tokens, item_start + 1, "trait"))
        {
            if !has_vis {
                insertions.push(tok.start);
            }
            i = skip_to_item_end(tokens, item_start + 1);
            continue;
        }

        if tok.is_ident(src, "type") || tok.is_ident(src, "static") {
            if !has_vis {
                insertions.push(tok.start);
            }
            i = skip_to_semicolon(tokens, item_start + 1);
            continue;
        }

        if tok.is_ident(src, "const") {
            let is_anon = item_start + 1 < end && tok_is_ident(src, tokens, item_start + 1, "_");
            if !has_vis && !is_anon {
                insertions.push(tok.start);
            }
            i = skip_to_semicolon(tokens, item_start + 1);
            continue;
        }

        if tok.is_ident(src, "mod") {
            if !has_vis {
                insertions.push(tok.start);
            }
            let next = item_start + 2;
            if next < end && tok_is_punct(tokens, next, '{') {
                let block_end = skip_balanced(tokens, next, '{', '}');
                walk_module_items(
                    src,
                    tokens,
                    next + 1,
                    block_end.saturating_sub(1),
                    insertions,
                );
                i = block_end;
            } else {
                i = skip_to_semicolon(tokens, item_start + 1);
            }
            continue;
        }

        if tok.is_ident(src, "use") {
            if !has_vis && is_promotable_use(src, tokens, item_start) {
                insertions.push(tok.start);
            }
            i = skip_to_semicolon(tokens, item_start + 1);
            continue;
        }

        i = skip_to_item_end(tokens, item_start);
        if i <= item_start {
            i = item_start + 1;
        }
    }
}

/// يرقّي العناصر الخاصة على مستوى الوحدة (وحقول `struct` وطرق `impl` الذاتية) إلى `pub(crate)`.
///
/// يتجاهل التعليقات (السطرية والكتلية المتداخلة)، والسلاسل النصية والخام، وكتل `impl Trait for T`،
/// والعناصر المعلنة أصلًا برؤية `pub` أو `pub(...)`، والعناصر المتداخلة داخل أجسام الدوال.
pub fn promote_pub_crate(source: &str) -> String {
    let tokens = tokenize(source);
    let mut insertions = Vec::new();
    walk_module_items(source, &tokens, 0, tokens.len(), &mut insertions);
    if insertions.is_empty() {
        return source.to_owned();
    }
    insertions.sort_unstable();
    insertions.dedup();

    let mut out = String::with_capacity(source.len() + insertions.len() * 11);
    let mut last = 0usize;
    for pos in insertions {
        if let Some(chunk) = source.get(last..pos) {
            out.push_str(chunk);
        }
        out.push_str("pub(crate) ");
        last = pos;
    }
    if let Some(tail) = source.get(last..) {
        out.push_str(tail);
    }
    out
}

/// يحوّل سمات `#[macro_export]` على مستوى الوحدة إلى إعادة تصدير حديثة (`pub(crate) use`)
/// لتجنّب تحذير عدم التوافق المستقبلي `macro_expanded_macro_exports_accessed_by_absolute_paths`
/// (Rust #52234) عند تضمين الوحدة عبر `include!`.
///
/// يعيد النص المعدّل مع قائمة أسماء الماكروز التي يجب إعادة تصديرها على جذر الحزمة في
/// `lesson_snippets_gen.rs`.
pub fn hoist_macro_exports_for_include(source: &str) -> (String, Vec<String>) {
    let tokens = tokenize(source);
    let mut removals: Vec<(usize, usize)> = Vec::new();
    let mut exported: Vec<String> = Vec::new();

    let mut i = 0usize;
    while let Some(&tok) = tokens.get(i) {
        if tok.is_punct('{') {
            i = skip_balanced(&tokens, i, '{', '}');
            continue;
        }
        if tok.is_punct('(') {
            i = skip_balanced(&tokens, i, '(', ')');
            continue;
        }
        if tok.is_punct('[') {
            i = skip_balanced(&tokens, i, '[', ']');
            continue;
        }
        if tok.is_punct('#')
            && tok_is_punct(&tokens, i + 1, '[')
            && tok_is_ident(source, &tokens, i + 2, "macro_export")
        {
            let attr_end = skip_balanced(&tokens, i + 1, '[', ']');
            let after_attrs = skip_attributes(&tokens, attr_end);
            if tok_is_ident(source, &tokens, after_attrs, "macro_rules")
                && tok_is_punct(&tokens, after_attrs + 1, '!')
                && let Some(name_tok) = tokens
                    .get(after_attrs + 2)
                    .filter(|t| t.kind == TokenKind::Ident)
                && let Some(close_tok) = attr_end.checked_sub(1).and_then(|idx| tokens.get(idx))
            {
                let mut remove_end = close_tok.end;
                let bytes = source.as_bytes();
                while matches!(bytes.get(remove_end), Some(b' ' | b'\t')) {
                    remove_end += 1;
                }
                if bytes.get(remove_end) == Some(&b'\r') {
                    remove_end += 1;
                }
                if bytes.get(remove_end) == Some(&b'\n') {
                    remove_end += 1;
                }
                removals.push((tok.start, remove_end));
                exported.push(name_tok.text(source).to_owned());
                i = after_attrs + 3;
                continue;
            }
            i = attr_end;
            continue;
        }
        i += 1;
    }

    if exported.is_empty() {
        return (source.to_owned(), exported);
    }

    let mut out = String::with_capacity(source.len() + exported.len() * 48);
    let mut last = 0usize;
    for (start, end) in removals {
        if let Some(chunk) = source.get(last..start) {
            out.push_str(chunk);
        }
        last = end;
    }
    if let Some(tail) = source.get(last..) {
        out.push_str(tail);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    for name in &exported {
        out.push_str("#[allow(unused_imports)]\npub(crate) use ");
        out.push_str(name);
        out.push_str(";\n");
    }
    (out, exported)
}
