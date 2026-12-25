//! محلّل معجمي لشفرة Rust 2024 لاستخراج التعليقات والسلاسل النصية في فحص `SAFETY`.

use super::*;

/// محلّل معجمي خفيف بمرور واحد لإصدار Rust 2024:
/// يصنّف التعليقات (`//`, `/* /* ... */ */`)، والسمات (`#[...]`)، والسلاسل/المحارف الحرفية
/// (`"..."`, `b"..."`, `c"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`, `'...'`, `b'...'`)
/// مقابل رموز الشيفرة الأخرى، مع التمييز الدقيق بين المحارف ومدد الصلاحية (`'a`, `'static`).
pub(super) fn lex_rust2024(src: &str) -> Vec<LexSpan> {
    let b = src.as_bytes();
    let len = b.len();
    let mut i = 0;
    let mut out = Vec::new();

    while i < len {
        // تخطّي المسافات البيضاء
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if !b[i].is_ascii() {
            let ch = src[i..].chars().next().unwrap_or(' ');
            if ch.is_whitespace() {
                i += ch.len_utf8();
                continue;
            }
        }

        // تعليق سطري `// ...`
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && b[i] != b'\n' {
                i += 1;
            }
            out.push(LexSpan {
                start,
                end: i,
                kind: LexKind::Comment,
            });
            continue;
        }

        // تعليق كتلي متداخل `/* ... */`
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
            let start = i;
            i = scan_block_comment(b, i);
            out.push(LexSpan {
                start,
                end: i,
                kind: LexKind::Comment,
            });
            continue;
        }

        // سمة خارجية `#[...]`
        if i + 1 < len && b[i] == b'#' && b[i + 1] == b'[' {
            let start = i;
            i = scan_outer_attr(src, i);
            out.push(LexSpan {
                start,
                end: i,
                kind: LexKind::Attr,
            });
            continue;
        }

        // سلاسل نصية خام أو بايتية أو C-string أو عادية
        if let Some(end) = try_scan_string_or_char_literal(src, i) {
            out.push(LexSpan {
                start: i,
                end,
                kind: LexKind::Literal,
            });
            i = end;
            continue;
        }

        // معرّفات (حتى لا نخطئ في لاحقة مثل `foo_r#"..."` أو `abc"..."`)
        if is_ident_start(src, i) {
            let start = i;
            while i < len && is_ident_continue(src, i) {
                let ch = src[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            out.push(LexSpan {
                start,
                end: i,
                kind: LexKind::Code,
            });
            continue;
        }

        // أي رمز شيفرة آخر
        let start = i;
        let ch = src[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        out.push(LexSpan {
            start,
            end: i,
            kind: LexKind::Code,
        });
    }

    out
}

pub(crate) fn scan_block_comment(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    let mut depth = 1usize;
    i += 2;
    while i < len && depth > 0 {
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < len && b[i] == b'*' && b[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

pub(super) fn scan_outer_attr(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    let len = b.len();
    // تخطّي `#[`
    i += 2;
    let mut bracket_depth = 1usize;
    while i < len && bracket_depth > 0 {
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'/' {
            while i < len && b[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
            i = scan_block_comment(b, i);
        } else if let Some(end) = try_scan_string_or_char_literal(src, i) {
            i = end;
        } else if b[i] == b'[' {
            bracket_depth += 1;
            i += 1;
        } else if b[i] == b']' {
            bracket_depth -= 1;
            i += 1;
        } else {
            let ch = src[i..].chars().next().unwrap_or(' ');
            i += ch.len_utf8();
        }
    }
    i
}

pub(crate) fn try_scan_string_or_char_literal(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    let len = b.len();

    // سلسلة عادية `"..."`
    if b[i] == b'"' {
        return Some(scan_quoted(b, i + 1, b'"'));
    }

    // سلسلة بايتية `b"..."` أو محرف بايتي `b'...'` أو خام `br#"..."#`
    if b[i] == b'b' {
        if i + 1 < len && b[i + 1] == b'"' {
            return Some(scan_quoted(b, i + 2, b'"'));
        }
        if i + 1 < len && b[i + 1] == b'\'' {
            return Some(scan_quoted(b, i + 2, b'\''));
        }
        if i + 1 < len
            && b[i + 1] == b'r'
            && let Some(end) = try_scan_raw_string(b, i + 2)
        {
            return Some(end);
        }
    }

    // سلسلة C `c"..."` أو خام `cr#"..."#` (Rust 2021/2024)
    if b[i] == b'c' {
        if i + 1 < len && b[i + 1] == b'"' {
            return Some(scan_quoted(b, i + 2, b'"'));
        }
        if i + 1 < len
            && b[i + 1] == b'r'
            && let Some(end) = try_scan_raw_string(b, i + 2)
        {
            return Some(end);
        }
    }

    // سلسلة خام `r"..."` أو `r#"..."#`
    if b[i] == b'r'
        && let Some(end) = try_scan_raw_string(b, i + 1)
    {
        return Some(end);
    }

    // محرف حرفي `'x'`, `'\n'`, `'\u{22}'`, `'🦀'` (مع التمييز عن مدة الصلاحية `'a`, `'static`)
    if b[i] == b'\'' {
        return try_scan_char_literal(src, i);
    }

    None
}

pub(super) fn scan_quoted(b: &[u8], mut i: usize, quote: u8) -> usize {
    let len = b.len();
    while i < len {
        if b[i] == b'\\' {
            i = (i + 2).min(len);
        } else if b[i] == quote {
            return i + 1;
        } else {
            i += 1;
        }
    }
    len
}

pub(super) fn try_scan_raw_string(b: &[u8], mut i: usize) -> Option<usize> {
    let len = b.len();
    let mut hashes = 0usize;
    while i < len && b[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= len || b[i] != b'"' {
        return None;
    }
    i += 1;
    while i < len {
        if b[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && i + 1 + matched < len && b[i + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(len)
}

pub(super) fn try_scan_char_literal(src: &str, i: usize) -> Option<usize> {
    let rest = &src[i + 1..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        // هروب محرف مثل `'\''` أو `'\n'` أو `'\x7f'` أو `'\u{22}'`
        let b = src.as_bytes();
        let mut j = i + 2;
        if j < b.len() {
            j += 1;
        }
        while j < b.len() && b[j] != b'\'' && b[j] != b'\n' {
            j += 1;
        }
        if j < b.len() && b[j] == b'\'' {
            return Some(j + 1);
        }
        return None;
    }
    if first == '\'' || first == '\n' {
        return None;
    }
    let (next_rel, second) = chars.next()?;
    if second == '\'' {
        return Some(i + 1 + next_rel + 1);
    }
    None
}

pub(crate) fn is_ident_start(src: &str, i: usize) -> bool {
    let ch = src[i..].chars().next().unwrap_or(' ');
    ch == '_' || ch.is_alphabetic()
}

pub(crate) fn is_ident_continue(src: &str, i: usize) -> bool {
    let ch = src[i..].chars().next().unwrap_or(' ');
    ch == '_' || ch.is_alphanumeric()
}
