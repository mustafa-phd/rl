//! مُخرِج التحليل المعجمي لـ Rust 2024 بإزاحات محارف Unicode (`char`) متزامنة
//! لاستبدال المحلّل المعجمي المكتوب بلغة Python (`_scan_rust2024_source`) داخل `scripts/verifier/`.

use ex_guard_kit::safety::{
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

    while i < len {
        // 1. Line comment `// ...`
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && b[i] != b'\n' {
                i += 1;
            }
            comment_spans.push(ExportedCommentSpan {
                start: byte_to_char[start],
                end: byte_to_char[i],
                line_no: byte_to_line[start],
                col_start: byte_to_col[start],
                end_line_no: byte_to_line[i],
                col_end: byte_to_col[i],
                is_block: false,
                in_attr: attr_start_byte.is_some(),
            });
            push_masked_segment(&mut masked, &src[start..i]);
            continue;
        }

        // 2. Nested block comment `/* ... */`
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
            let start = i;
            i = scan_block_comment(b, i);
            comment_spans.push(ExportedCommentSpan {
                start: byte_to_char[start],
                end: byte_to_char[i],
                line_no: byte_to_line[start],
                col_start: byte_to_col[start],
                end_line_no: byte_to_line[i],
                col_end: byte_to_col[i],
                is_block: true,
                in_attr: attr_start_byte.is_some(),
            });
            push_masked_segment(&mut masked, &src[start..i]);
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
            if b[i] == b'[' {
                attr_bracket_depth += 1;
                masked.push('[');
                i += 1;
                continue;
            }
            if b[i] == b']' {
                attr_bracket_depth -= 1;
                masked.push(']');
                i += 1;
                if attr_bracket_depth == 0
                    && let Some(a_start) = attr_start_byte.take()
                {
                    if attr_is_outer {
                        attr_spans.push((byte_to_char[a_start], byte_to_char[i]));
                    }
                    attr_is_outer = false;
                }
                continue;
            }
        }

        // 4. String / raw / byte / c-string / char literals (respecting preceding ident boundary)
        let prev_is_ident = i > 0 && {
            let prev_ch = src[..i].chars().next_back().unwrap_or(' ');
            prev_ch == '_' || prev_ch.is_alphanumeric()
        };
        let is_prefixed_lit_start = matches!(b[i], b'r' | b'b' | b'c');
        if !(prev_is_ident && is_prefixed_lit_start)
            && let Some(end) = try_scan_string_or_char_literal(src, i)
        {
            literal_spans.push((byte_to_char[i], byte_to_char[end]));
            push_masked_segment(&mut masked, &src[i..end]);
            i = end;
            continue;
        }

        // 5. Identifiers (keep intact so `foo_br"..."` doesn't treat `br"` as a raw byte string)
        if is_ident_start(src, i) {
            let start = i;
            while i < len && is_ident_continue(src, i) {
                let ch = src[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            masked.push_str(&src[start..i]);
            continue;
        }

        // 6. Any other code character
        let ch = src[i..].chars().next().unwrap_or(' ');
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
        byte_to_char[b_idx] = c_idx;
        byte_to_line[b_idx] = l_no;
        byte_to_col[b_idx] = col;
        c_idx += 1;
        if ch == '\n' {
            l_no += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    byte_to_char[len] = c_idx;
    byte_to_line[len] = l_no;
    byte_to_col[len] = col;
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
