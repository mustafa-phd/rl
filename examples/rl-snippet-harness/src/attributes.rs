//! تحليل السمات الداخلية (`#![...]`) وسمات نقطة الدخول (`#[tokio::main]`, `#[test]`,
//! `#[unsafe(no_mangle)]`) بالاعتماد على ماسح الرموز الصفري التبعيات.

use crate::lexer::{Token, tokenize};
use crate::visibility::skip_balanced;

/// نتيجة تحليل السمات الداخلية المستخرجة من بداية المقتطف.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedAttributes {
    /// نص المقتطف بعد فصل السمات الداخلية المرفوعة وسمات `no_std` على مستوى الحزمة.
    pub body: String,
    /// السمات الداخلية الصالحة على مستوى الوحدة (مثل `#![forbid(unsafe_code)]`) لرفعها على `mod`.
    pub hoisted_module_attrs: Vec<String>,
    /// هل يحتوي المقتطف على `#![no_std]` أو `#![cfg_attr(..., no_std)]`؟
    pub has_no_std: bool,
}

fn extend_to_line_end(bytes: &[u8], mut end: usize) -> usize {
    while end < bytes.len() && matches!(bytes[end], b' ' | b'\t') {
        end += 1;
    }
    if end < bytes.len() && bytes[end] == b'\r' {
        end += 1;
    }
    if end < bytes.len() && bytes[end] == b'\n' {
        end += 1;
    }
    end
}

fn apply_removals(src: &str, removals: &[(usize, usize)]) -> String {
    if removals.is_empty() {
        return src.to_owned();
    }
    let mut out = String::with_capacity(src.len());
    let mut last = 0usize;
    for &(start, end) in removals {
        if start >= last {
            out.push_str(&src[last..start]);
            last = end;
        }
    }
    out.push_str(&src[last..]);
    out
}

fn is_no_std_inner_attr(src: &str, inner_tokens: &[Token]) -> bool {
    if inner_tokens.is_empty() {
        return false;
    }
    if inner_tokens.len() == 1 && inner_tokens[0].is_ident(src, "no_std") {
        return true;
    }
    if inner_tokens[0].is_ident(src, "cfg_attr") {
        return inner_tokens.iter().any(|tok| tok.is_ident(src, "no_std"));
    }
    false
}

fn is_module_hoistable_inner_attr(src: &str, inner_tokens: &[Token]) -> bool {
    let Some(first) = inner_tokens.first() else {
        return false;
    };
    first.is_ident(src, "forbid")
        || first.is_ident(src, "deny")
        || first.is_ident(src, "warn")
        || first.is_ident(src, "allow")
        || first.is_ident(src, "expect")
}

/// يفصل السمات الداخلية العليا (`#![...]`) في المقتطف باستخدام ماسح الرموز:
/// - يرفع السمات الصالحة على مستوى الوحدة (مثل `#![forbid(unsafe_code)]`) إلى `hoisted_module_attrs`.
/// - يرصد `#![no_std]` و`#![cfg_attr(..., no_std)]` ويزيلها من النسخة المضمّنة فقط (مع إبقائها
///   للتحقق المستقل عبر `rustc --edition=2024`).
pub fn extract_inner_attributes(source: &str) -> ExtractedAttributes {
    let tokens = tokenize(source);
    let bytes = source.as_bytes();
    let mut removals: Vec<(usize, usize)> = Vec::new();
    let mut hoisted_module_attrs: Vec<String> = Vec::new();
    let mut has_no_std = false;

    let mut i = 0usize;
    while i + 2 < tokens.len()
        && tokens[i].is_punct('#')
        && tokens[i + 1].is_punct('!')
        && tokens[i + 2].is_punct('[')
    {
        let attr_end = skip_balanced(&tokens, i + 2, '[', ']');
        let inner = &tokens[(i + 3)..attr_end.saturating_sub(1)];
        let span_start = tokens[i].start;
        let span_end = tokens[attr_end - 1].end;
        let raw_attr = source[span_start..span_end].trim().to_owned();

        if is_no_std_inner_attr(source, inner) {
            has_no_std = true;
            removals.push((span_start, extend_to_line_end(bytes, span_end)));
        } else if is_module_hoistable_inner_attr(source, inner) {
            hoisted_module_attrs.push(raw_attr);
            removals.push((span_start, extend_to_line_end(bytes, span_end)));
        }
        i = attr_end;
    }

    ExtractedAttributes {
        body: apply_removals(source, &removals),
        hoisted_module_attrs,
        has_no_std,
    }
}

fn is_unsafe_no_mangle_attr(src: &str, inner_tokens: &[Token]) -> bool {
    // Matches `#[unsafe(no_mangle)]` or legacy `#[no_mangle]`.
    if inner_tokens.len() == 1 && inner_tokens[0].is_ident(src, "no_mangle") {
        return true;
    }
    inner_tokens.len() == 4
        && inner_tokens[0].is_ident(src, "unsafe")
        && inner_tokens[1].is_punct('(')
        && inner_tokens[2].is_ident(src, "no_mangle")
        && inner_tokens[3].is_punct(')')
}

/// يرصد وجود سمة `#[unsafe(no_mangle)]` على مستوى العناصر، ويعيد `(النص_المضمّن_بدونها, هل_وُجدت)`
/// حتى تحافظ ملفات الاختبار المحمية بـ `#![forbid(unsafe_code)]` على صرامتها بينما يُتحقَّق من
/// المقتطف الأصلي كاملًا في حزمة مستقلة عبر `rustc --edition=2024`.
pub fn detect_and_strip_no_mangle_for_in_process(source: &str) -> (String, bool) {
    let tokens = tokenize(source);
    let bytes = source.as_bytes();
    let mut removals: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        if tokens[i].is_punct('#') && i + 1 < tokens.len() && tokens[i + 1].is_punct('[') {
            let attr_end = skip_balanced(&tokens, i + 1, '[', ']');
            let inner = &tokens[(i + 2)..attr_end.saturating_sub(1)];
            if is_unsafe_no_mangle_attr(source, inner) {
                let start = tokens[i].start;
                let end = extend_to_line_end(bytes, tokens[attr_end - 1].end);
                removals.push((start, end));
            }
            i = attr_end;
            continue;
        }
        i += 1;
    }

    let found = !removals.is_empty();
    (apply_removals(source, &removals), found)
}

fn is_tokio_main_attr(src: &str, inner_tokens: &[Token]) -> bool {
    // Matches `#[tokio::main]` and `#[tokio::main(...)]`
    inner_tokens.len() >= 4
        && inner_tokens[0].is_ident(src, "tokio")
        && inner_tokens[1].is_punct(':')
        && inner_tokens[2].is_punct(':')
        && inner_tokens[3].is_ident(src, "main")
}

fn is_test_attr(src: &str, inner_tokens: &[Token]) -> bool {
    // Matches `#[test]`
    inner_tokens.len() == 1 && inner_tokens[0].is_ident(src, "test")
}

/// يزيل سمات `#[tokio::main]` و`#[test]` (بناءً على الرموز لا المطابقة النصية) مع الإبقاء على
/// الدوال نفسها سليمة للتضمين داخل وحدة الاختبار.
pub fn strip_entry_attributes(source: &str, strip_tokio_main: bool, strip_test: bool) -> String {
    if !strip_tokio_main && !strip_test {
        return source.to_owned();
    }
    let tokens = tokenize(source);
    let bytes = source.as_bytes();
    let mut removals: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        if tokens[i].is_punct('{') {
            i = skip_balanced(&tokens, i, '{', '}');
            continue;
        }
        if tokens[i].is_punct('#') && i + 1 < tokens.len() && tokens[i + 1].is_punct('[') {
            let attr_end = skip_balanced(&tokens, i + 1, '[', ']');
            let inner = &tokens[(i + 2)..attr_end.saturating_sub(1)];
            if (strip_tokio_main && is_tokio_main_attr(source, inner))
                || (strip_test && is_test_attr(source, inner))
            {
                let start = tokens[i].start;
                let end = extend_to_line_end(bytes, tokens[attr_end - 1].end);
                removals.push((start, end));
            }
            i = attr_end;
            continue;
        }
        i += 1;
    }

    apply_removals(source, &removals)
}

fn skip_outer_attrs(tokens: &[Token], mut i: usize) -> usize {
    while i < tokens.len() && tokens[i].is_punct('#') {
        let mut next = i + 1;
        if next < tokens.len() && tokens[next].is_punct('!') {
            next += 1;
        }
        if next < tokens.len() && tokens[next].is_punct('[') {
            i = skip_balanced(tokens, next, '[', ']');
        } else {
            break;
        }
    }
    i
}

/// يبحث عن دالة `fn main(...)` (أو `async fn main(...)`) على المستوى الأعلى للوحدة:
/// - إذا أُعطي `rename_to = Some(name)` يعيد تسميتها ويضمن رؤيتها `pub(crate)`.
/// - إذا كان `promote_main == true` يضمن رؤيتها `pub(crate)` مع الإبقاء على اسمها `main`.
///
/// يعيد `(النص_المعدّل, هل_وُجدت_main, هل_هي_async)`.
pub fn rewrite_main_entrypoint(
    source: &str,
    rename_to: Option<&str>,
    promote_main: bool,
) -> (String, bool, bool) {
    let tokens = tokenize(source);
    let mut i = 0usize;

    while i < tokens.len() {
        i = skip_outer_attrs(&tokens, i);
        if i >= tokens.len() {
            break;
        }
        let vis_start = i;
        let has_vis = tokens[i].is_ident(source, "pub");
        if has_vis {
            i += 1;
            if i < tokens.len() && tokens[i].is_punct('(') {
                i = skip_balanced(&tokens, i, '(', ')');
            }
        }
        let item_start = i;
        let mut is_async = false;
        if i < tokens.len() && tokens[i].is_ident(source, "const") {
            i += 1;
        }
        if i < tokens.len() && tokens[i].is_ident(source, "async") {
            is_async = true;
            i += 1;
        }
        if i < tokens.len() && tokens[i].is_ident(source, "unsafe") {
            i += 1;
        }
        if i + 2 < tokens.len()
            && tokens[i].is_ident(source, "fn")
            && tokens[i + 1].is_ident(source, "main")
            && tokens[i + 2].is_punct('(')
        {
            let name_tok = tokens[i + 1];
            let mut out = String::with_capacity(source.len() + 32);
            let need_vis = !has_vis && (rename_to.is_some() || promote_main);
            if let Some(new_name) = rename_to {
                if need_vis {
                    out.push_str(&source[..tokens[vis_start].start]);
                    out.push_str("pub(crate) ");
                    out.push_str(&source[tokens[item_start].start..name_tok.start]);
                } else {
                    out.push_str(&source[..name_tok.start]);
                }
                out.push_str(new_name);
                out.push_str(&source[name_tok.end..]);
                return (out, true, is_async);
            }
            if need_vis {
                out.push_str(&source[..tokens[vis_start].start]);
                out.push_str("pub(crate) ");
                out.push_str(&source[tokens[item_start].start..]);
                return (out, true, is_async);
            }
            return (source.to_owned(), true, is_async);
        }

        // Skip past the current top-level item.
        while i < tokens.len() {
            if tokens[i].is_punct('{') {
                i = skip_balanced(&tokens, i, '{', '}');
                break;
            }
            if tokens[i].is_punct('(') {
                i = skip_balanced(&tokens, i, '(', ')');
                continue;
            }
            if tokens[i].is_punct('[') {
                i = skip_balanced(&tokens, i, '[', ']');
                continue;
            }
            if tokens[i].is_punct(';') {
                i += 1;
                break;
            }
            i += 1;
        }
    }

    (source.to_owned(), false, false)
}

#[derive(Default)]
struct ProtectedAttrCounts {
    no_std: usize,
    forbid_unsafe_code: usize,
    no_mangle: usize,
}

fn is_forbid_unsafe_code_attr(src: &str, inner_tokens: &[Token]) -> bool {
    if inner_tokens.len() < 4
        || !inner_tokens[0].is_ident(src, "forbid")
        || !inner_tokens[1].is_punct('(')
    {
        return false;
    }
    let close_end = skip_balanced(inner_tokens, 1, '(', ')');
    close_end > 2
        && inner_tokens[close_end - 1].is_punct(')')
        && inner_tokens[2..(close_end - 1)]
            .iter()
            .any(|tok| tok.is_ident(src, "unsafe_code"))
}

fn count_protected_attrs(src: &str) -> ProtectedAttrCounts {
    let tokens = tokenize(src);
    let mut counts = ProtectedAttrCounts::default();
    let mut i = 0usize;
    while i < tokens.len() {
        if tokens[i].is_punct('#') {
            if i + 2 < tokens.len() && tokens[i + 1].is_punct('!') && tokens[i + 2].is_punct('[') {
                let end = skip_balanced(&tokens, i + 2, '[', ']');
                if end > i + 3 && tokens[end - 1].is_punct(']') {
                    let inner = &tokens[(i + 3)..(end - 1)];
                    if is_no_std_inner_attr(src, inner) {
                        counts.no_std += 1;
                    }
                    if is_forbid_unsafe_code_attr(src, inner) {
                        counts.forbid_unsafe_code += 1;
                    }
                }
                i = end;
                continue;
            }
            if i + 1 < tokens.len() && tokens[i + 1].is_punct('[') {
                let end = skip_balanced(&tokens, i + 1, '[', ']');
                if end > i + 2 && tokens[end - 1].is_punct(']') {
                    let inner = &tokens[(i + 2)..(end - 1)];
                    if is_unsafe_no_mangle_attr(src, inner) {
                        counts.no_mangle += 1;
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    counts
}

/// يتحقق بالاعتماد على الرموز ما إذا كان الاستبدال يحذف أو يُضعف سمة أمان أو `no_std` أو `no_mangle`.
pub fn is_forbidden_attr_strip_target(from_str: &str, to_str: &str) -> Option<&'static str> {
    let from_counts = count_protected_attrs(from_str);
    if from_counts.no_std == 0 && from_counts.forbid_unsafe_code == 0 && from_counts.no_mangle == 0
    {
        return None;
    }
    let to_counts = count_protected_attrs(to_str);
    if to_counts.no_std < from_counts.no_std {
        return Some("stripping `#![no_std]` / `#![cfg_attr(..., no_std)]` is forbidden");
    }
    if to_counts.forbid_unsafe_code < from_counts.forbid_unsafe_code {
        return Some("stripping `#![forbid(unsafe_code)]` is forbidden");
    }
    if to_counts.no_mangle < from_counts.no_mangle {
        return Some("stripping `#[unsafe(no_mangle)]` is forbidden");
    }
    None
}

/// يتحقق ما إذا كان المقتطف يحمل علامة اعتماد على حزمة خارجية (`// [خارجي:`).
pub fn is_external_crate_snippet(source: &str) -> bool {
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (trimmed.starts_with("#![") && trimmed.ends_with(']')) {
            continue;
        }
        return trimmed.starts_with("// [خارجي:");
    }
    false
}
