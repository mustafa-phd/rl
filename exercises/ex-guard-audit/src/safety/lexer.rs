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

    while let Some(&byte) = b.get(i) {
        // تخطّي المسافات البيضاء
        if byte.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if !byte.is_ascii() {
            let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
            if ch.is_whitespace() {
                i += ch.len_utf8();
                continue;
            }
        }

        // تعليق سطري `// ...`
        if b.get(i..i + 2) == Some(b"//") {
            let start = i;
            i += 2;
            while b.get(i).is_some_and(|&c| c != b'\n') {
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
        if b.get(i..i + 2) == Some(b"/*") {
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
        if b.get(i..i + 2) == Some(b"#[") {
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
                let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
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
        let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
        i += ch.len_utf8();
        out.push(LexSpan {
            start,
            end: i,
            kind: LexKind::Code,
        });
    }

    out
}

pub fn scan_block_comment(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    let mut depth = 1usize;
    i += 2;
    while i < len && depth > 0 {
        if b.get(i..i + 2) == Some(b"/*") {
            depth += 1;
            i += 2;
        } else if b.get(i..i + 2) == Some(b"*/") {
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
    // تخطّي `#[`
    i += 2;
    let mut bracket_depth = 1usize;
    while bracket_depth > 0
        && let Some(&byte) = b.get(i)
    {
        if b.get(i..i + 2) == Some(b"//") {
            while b.get(i).is_some_and(|&c| c != b'\n') {
                i += 1;
            }
        } else if b.get(i..i + 2) == Some(b"/*") {
            i = scan_block_comment(b, i);
        } else if let Some(end) = try_scan_string_or_char_literal(src, i) {
            i = end;
        } else if byte == b'[' {
            bracket_depth += 1;
            i += 1;
        } else if byte == b']' {
            bracket_depth -= 1;
            i += 1;
        } else {
            let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
            i += ch.len_utf8();
        }
    }
    i
}

pub fn try_scan_string_or_char_literal(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    let &byte = b.get(i)?;

    // سلسلة عادية `"..."`
    if byte == b'"' {
        return Some(scan_quoted(b, i + 1, b'"'));
    }

    // سلسلة بايتية `b"..."` أو محرف بايتي `b'...'` أو خام `br#"..."#`
    if byte == b'b' {
        let next = b.get(i + 1).copied();
        if next == Some(b'"') {
            return Some(scan_quoted(b, i + 2, b'"'));
        }
        if next == Some(b'\'') {
            return Some(scan_quoted(b, i + 2, b'\''));
        }
        if next == Some(b'r')
            && let Some(end) = try_scan_raw_string(b, i + 2)
        {
            return Some(end);
        }
    }

    // سلسلة C `c"..."` أو خام `cr#"..."#` (Rust 2024)
    if byte == b'c' {
        let next = b.get(i + 1).copied();
        if next == Some(b'"') {
            return Some(scan_quoted(b, i + 2, b'"'));
        }
        if next == Some(b'r')
            && let Some(end) = try_scan_raw_string(b, i + 2)
        {
            return Some(end);
        }
    }

    // سلسلة خام `r"..."` أو `r#"..."#`
    if byte == b'r'
        && let Some(end) = try_scan_raw_string(b, i + 1)
    {
        return Some(end);
    }

    // محرف حرفي `'x'`, `'\n'`, `'\u{22}'`, `'🦀'` (مع التمييز عن مدة الصلاحية `'a`, `'static`)
    if byte == b'\'' {
        return try_scan_char_literal(src, i);
    }

    None
}

pub(super) fn scan_quoted(b: &[u8], mut i: usize, quote: u8) -> usize {
    let len = b.len();
    while let Some(&byte) = b.get(i) {
        if byte == b'\\' {
            i = (i + 2).min(len);
        } else if byte == quote {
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
    while b.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if b.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while let Some(&byte) = b.get(i) {
        if byte == b'"' {
            let mut matched = 0usize;
            while matched < hashes && b.get(i + 1 + matched) == Some(&b'#') {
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
    let rest = src.get(i + 1..)?;
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        // هروب محرف مثل `'\''` أو `'\n'` أو `'\x7f'` أو `'\u{22}'`
        let b = src.as_bytes();
        let mut j = i + 2;
        if j < b.len() {
            j += 1;
        }
        while b.get(j).is_some_and(|&c| c != b'\'' && c != b'\n') {
            j += 1;
        }
        if b.get(j) == Some(&b'\'') {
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

pub fn is_ident_start(src: &str, i: usize) -> bool {
    let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
    ch == '_' || ch.is_alphabetic()
}

pub fn is_ident_continue(src: &str, i: usize) -> bool {
    let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
    ch == '_' || ch.is_alphanumeric()
}
