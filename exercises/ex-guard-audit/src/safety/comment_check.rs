//! فحص تعليقات `// SAFETY:` السابقة وبادئة السطر المستخرج من `safety.rs`.

use super::{
    LexKind, LexSpan, SameLineCheck, check_same_line_safety_comment, innermost_scope_min_byte,
    line_col_to_byte, scan_preceding_line_for_safety,
};

pub(super) fn has_preceding_safety_comment(
    raw_src: &str,
    line_ranges: &[(usize, usize)],
    spans: &[LexSpan],
    scopes: &[(usize, usize)],
    unsafe_line_1based: usize,
    unsafe_col_0based: usize,
) -> bool {
    let Some(unsafe_byte) =
        line_col_to_byte(raw_src, line_ranges, unsafe_line_1based, unsafe_col_0based)
    else {
        return false;
    };

    let scope_min_byte = innermost_scope_min_byte(scopes, unsafe_byte);
    let Some(&(cur_line_start, _)) = unsafe_line_1based
        .checked_sub(1)
        .and_then(|i| line_ranges.get(i))
    else {
        return false;
    };
    let same_line_floor = cur_line_start.max(scope_min_byte);

    match check_same_line_safety_comment(
        raw_src,
        spans,
        unsafe_byte,
        same_line_floor,
        scope_min_byte,
    ) {
        SameLineCheck::FoundSafety => return true,
        SameLineCheck::Rejected => return false,
        SameLineCheck::ContinueUp => {}
    }

    if scope_min_byte > cur_line_start {
        return false;
    }

    let mut idx = unsafe_line_1based - 1;
    while idx > 0 {
        idx -= 1;
        let Some(&(line_start, line_end)) = line_ranges.get(idx) else {
            return false;
        };
        if line_end <= scope_min_byte || line_start == line_end {
            return false;
        }
        let (saw_any, saw_safety_comment, code_prefix) =
            scan_preceding_line_for_safety(raw_src, spans, line_start, line_end, scope_min_byte);
        if !saw_any {
            return false;
        }
        if !code_prefix.is_empty() {
            if !code_prefix_is_clean_opening(code_prefix.trim()) {
                return false;
            }
            if saw_safety_comment {
                return true;
            }
            if line_start < scope_min_byte {
                return false;
            }
            continue;
        }
        if saw_safety_comment {
            return true;
        }
        if line_start < scope_min_byte {
            return false;
        }
    }

    false
}

pub(super) fn same_line_prefix_is_clean_opening(
    raw_src: &str,
    spans: &[LexSpan],
    line_start: usize,
    prefix_end: usize,
) -> bool {
    let mut code_prefix = String::new();
    let mut prev_code_end: Option<usize> = None;
    let mut saw_literal = false;
    let first = spans.partition_point(|s| s.end <= line_start);
    for span in spans.iter().skip(first) {
        if span.start >= prefix_end {
            break;
        }
        match span.kind {
            LexKind::Literal => {
                saw_literal = true;
                if !code_prefix.is_empty() {
                    code_prefix.push(' ');
                }
                code_prefix.push('_');
                prev_code_end = None;
            }
            LexKind::Code => {
                let s = span.start.max(line_start);
                let e = span.end.min(prefix_end);
                if s < e {
                    if !code_prefix.is_empty() && prev_code_end.is_none_or(|pe| pe < s) {
                        code_prefix.push(' ');
                    }
                    code_prefix.push_str(&raw_src[s..e]);
                    prev_code_end = Some(e);
                }
            }
            LexKind::Comment | LexKind::Attr => {}
        }
    }
    let trimmed = code_prefix.trim();
    if saw_literal && !(trimmed.ends_with(',') || trimmed.ends_with('(') || trimmed.ends_with('['))
    {
        return false;
    }
    code_prefix_is_clean_opening(trimmed)
}

pub(super) fn code_prefix_is_clean_opening(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains([';', '}', '{'])
        || trimmed
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|tok| tok == "unsafe")
    {
        return false;
    }
    if matches!(
        trimmed.as_bytes().last(),
        Some(b'(' | b'[' | b'|' | b'&' | b'^' | b'+' | b'-' | b'*' | b'/' | b'%' | b'!' | b',')
    ) || trimmed.ends_with("=>")
        || (trimmed.ends_with('=')
            && !["==", "!=", "<=", ">="]
                .iter()
                .any(|op| trimmed.ends_with(op)))
    {
        return true;
    }
    let last_word = trimmed
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    matches!(last_word, "return" | "else" | "if" | "while" | "match")
}
