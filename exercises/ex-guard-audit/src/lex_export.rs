//! مُخرِج التحليل المعجمي لـ Rust 2024 بإزاحات محارف Unicode (`char`) متزامنة
//! لاستبدال المحلّل المعجمي المكتوب بلغة Python (`_scan_rust2024_source`) داخل `scripts/verifier/`.

use crate::safety::{
    is_ident_continue, is_ident_start, scan_block_comment, try_scan_string_or_char_literal,
};

/// نطاق تعليق مفرد مع مواضع محارف Unicode ورقم السطر والعمود.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedCommentSpan {
    pub start: usize,
    pub end: usize,
    pub line_no: usize,
    pub col_start: usize,
    pub end_line_no: usize,
    pub col_end: usize,
    pub is_block: bool,
    pub in_attr: bool,
}

/// ناتج التحليل المعجمي الكامل لملف أو مقطع Rust 2024.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustLexExport {
    pub masked_code: String,
    pub comment_spans: Vec<ExportedCommentSpan>,
    pub literal_spans: Vec<(usize, usize)>,
    pub attr_spans: Vec<(usize, usize)>,
}

/// يحلّل نص Rust 2024 بمرور واحد ويعيد الشيفرة المقنَّعة ونطاقات التعليقات
/// والسلاسل الحرفية والسمات الخارجية بإزاحات محارف (`char` indices) متطابقة مع فهرسة Python.
#[must_use]
pub fn lex_rust2024_for_export(src: &str) -> RustLexExport {
    let b = src.as_bytes();
    let len = b.len();
    let (byte_to_char, byte_to_line, byte_to_col) = build_utf8_offset_maps(src);

    let mut masked = String::with_capacity(src.len());
    let mut comment_spans = Vec::new();
    let mut literal_spans = Vec::new();
    let mut attr_spans = Vec::new();

    let mut i = 0usize;
    let mut attr_start_byte: Option<usize> = None;
    let mut attr_is_outer = false;
    let mut attr_bracket_depth = 0usize;

    let at = |map: &[usize], idx: usize| map.get(idx).copied().unwrap_or(0);

    while let Some(&byte) = b.get(i) {
        // 1. Line comment `// ...`
        if b.get(i..i + 2) == Some(b"//") {
            let start = i;
            i += 2;
            while b.get(i).is_some_and(|&c| c != b'\n') {
                i += 1;
            }
            comment_spans.push(ExportedCommentSpan {
                start: at(&byte_to_char, start),
                end: at(&byte_to_char, i),
                line_no: at(&byte_to_line, start),
                col_start: at(&byte_to_col, start),
                end_line_no: at(&byte_to_line, i),
                col_end: at(&byte_to_col, i),
                is_block: false,
                in_attr: attr_start_byte.is_some(),
            });
            push_masked_segment(&mut masked, src.get(start..i).unwrap_or(""));
            continue;
        }

        // 2. Nested block comment `/* ... */`
        if b.get(i..i + 2) == Some(b"/*") {
            let start = i;
            i = scan_block_comment(b, i);
            comment_spans.push(ExportedCommentSpan {
                start: at(&byte_to_char, start),
                end: at(&byte_to_char, i),
                line_no: at(&byte_to_line, start),
                col_start: at(&byte_to_col, start),
                end_line_no: at(&byte_to_line, i),
                col_end: at(&byte_to_col, i),
                is_block: true,
                in_attr: attr_start_byte.is_some(),
            });
            push_masked_segment(&mut masked, src.get(start..i).unwrap_or(""));
            continue;
        }

        // 3. Outer (`#[`) and inner (`#![`) attribute tracking
        if attr_start_byte.is_none()
            && let Some(prefix) = try_start_attr(b, i)
        {
            attr_start_byte = Some(i);
            attr_is_outer = prefix == "#[";
            attr_bracket_depth = 1;
            masked.push_str(prefix);
            i += prefix.len();
            continue;
        }
        if attr_start_byte.is_some() {
            if byte == b'[' {
                attr_bracket_depth += 1;
                masked.push('[');
                i += 1;
                continue;
            }
            if byte == b']' {
                attr_bracket_depth -= 1;
                masked.push(']');
                i += 1;
                if attr_bracket_depth == 0
                    && let Some(a_start) = attr_start_byte.take()
                {
                    if attr_is_outer {
                        attr_spans.push((at(&byte_to_char, a_start), at(&byte_to_char, i)));
                    }
                    attr_is_outer = false;
                }
                continue;
            }
        }

        // 4. String / raw / byte / c-string / char literals (respecting preceding ident boundary)
        let prev_is_ident = i > 0 && {
            let prev_ch = src
                .get(..i)
                .and_then(|s| s.chars().next_back())
                .unwrap_or(' ');
            prev_ch == '_' || prev_ch.is_alphanumeric()
        };
        let is_prefixed_lit_start = matches!(byte, b'r' | b'b' | b'c');
        if !(prev_is_ident && is_prefixed_lit_start)
            && let Some(end) = try_scan_string_or_char_literal(src, i)
        {
            literal_spans.push((at(&byte_to_char, i), at(&byte_to_char, end)));
            push_masked_segment(&mut masked, src.get(i..end).unwrap_or(""));
            i = end;
            continue;
        }

        // 5. Identifiers (keep intact so `foo_br"..."` doesn't treat `br"` as a raw byte string)
        if is_ident_start(src, i) {
            let start = i;
            while i < len && is_ident_continue(src, i) {
                let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
                i += ch.len_utf8();
            }
            masked.push_str(src.get(start..i).unwrap_or(""));
            continue;
        }

        // 6. Any other code character
        let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
        masked.push(ch);
        i += ch.len_utf8();
    }

    RustLexExport {
        masked_code: masked,
        comment_spans,
        literal_spans,
        attr_spans,
    }
}

fn build_utf8_offset_maps(src: &str) -> (Vec<usize>, Vec<usize>, Vec<usize>) {
    let len = src.len();
    let mut byte_to_char = vec![0usize; len + 1];
    let mut byte_to_line = vec![1usize; len + 1];
    let mut byte_to_col = vec![0usize; len + 1];
    let mut c_idx = 0usize;
    let mut l_no = 1usize;
    let mut col = 0usize;
    for (b_idx, ch) in src.char_indices() {
        if let Some(slot) = byte_to_char.get_mut(b_idx) {
            *slot = c_idx;
        }
        if let Some(slot) = byte_to_line.get_mut(b_idx) {
            *slot = l_no;
        }
        if let Some(slot) = byte_to_col.get_mut(b_idx) {
            *slot = col;
        }
        c_idx += 1;
        if ch == '\n' {
            l_no += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    if let Some(slot) = byte_to_char.get_mut(len) {
        *slot = c_idx;
    }
    if let Some(slot) = byte_to_line.get_mut(len) {
        *slot = l_no;
    }
    if let Some(slot) = byte_to_col.get_mut(len) {
        *slot = col;
    }
    (byte_to_char, byte_to_line, byte_to_col)
}

fn try_start_attr(b: &[u8], i: usize) -> Option<&'static str> {
    if b.get(i) != Some(&b'#') {
        return None;
    }
    if b.get(i + 1) == Some(&b'[') {
        return Some("#[");
    }
    if b.get(i + 1) == Some(&b'!') && b.get(i + 2) == Some(&b'[') {
        return Some("#![");
    }
    None
}

fn push_masked_segment(out: &mut String, seg: &str) {
    for ch in seg.chars() {
        if ch == '\n' {
            out.push('\n');
        } else {
            out.push(' ');
        }
    }
}
