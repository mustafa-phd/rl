//! فحص توثيق كتل `unsafe { ... }` بتعليقات `// SAFETY:` عبر شجرة `syn` 2 ومواقع `proc-macro2`
//! مع محلّل معجمي خفيف لإصدار Rust 2024 يميّز التعليقات الحقيقية عن السلاسل النصية الحرفية.

mod lexer;
use lexer::*;
#[doc(hidden)]
pub use lexer::{
    is_ident_continue, is_ident_start, scan_block_comment, try_scan_string_or_char_literal,
};

use crate::ast::ParsedSource;
use crate::ast::macros::unsafe_block_start_ident;
use crate::ast::walker::{AstEvent, any_in_file};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum UnsafeSiteKind {
    Block,
    Attr,
    Extern,
    Impl,
}

impl UnsafeSiteKind {
    fn describe(self) -> &'static str {
        match self {
            Self::Block => "كتلة `unsafe` تفتقد تعليق `// SAFETY:` مباشرًا يسبقها.",
            Self::Attr => "سمة `#[unsafe(...)]` تفتقد تعليق `// SAFETY:` مباشرًا يسبقها.",
            Self::Extern => "كتلة `unsafe extern` تفتقد تعليق `// SAFETY:` مباشرًا يسبقها.",
            Self::Impl => "تنفيذ `unsafe impl` يفتقد تعليق `// SAFETY:` مباشرًا يسبقه.",
        }
    }
}

fn collect_unsafe_sites(file: &syn::File) -> Vec<(usize, usize, UnsafeSiteKind)> {
    let mut sites = Vec::new();
    let _ = any_in_file(file, |ev| {
        match ev {
            AstEvent::ExprUnsafe(span) => {
                let start = span.start();
                sites.push((start.line, start.column, UnsafeSiteKind::Block));
            }
            AstEvent::Attribute(attr) if attr.path().is_ident("unsafe") => {
                let start = attr.pound_token.span.start();
                sites.push((start.line, start.column, UnsafeSiteKind::Attr));
            }
            AstEvent::ItemForeignMod(fm) => {
                if let Some(unsafety) = fm.unsafety {
                    let start = unsafety.span.start();
                    sites.push((start.line, start.column, UnsafeSiteKind::Extern));
                }
            }
            AstEvent::ItemImpl(imp) => {
                if let Some(unsafety) = imp.unsafety {
                    let start = unsafety.span.start();
                    sites.push((start.line, start.column, UnsafeSiteKind::Impl));
                }
            }
            AstEvent::TokenTrees(trees) => {
                for idx in 0..trees.len() {
                    if let Some(id) = unsafe_block_start_ident(trees, idx) {
                        let start = id.span().start();
                        sites.push((start.line, start.column, UnsafeSiteKind::Block));
                    }
                }
            }
            _ => {}
        }
        false
    });
    sites
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LexKind {
    Comment,
    Attr,
    Literal,
    Code,
}

#[derive(Clone, Copy, Debug)]
struct LexSpan {
    start: usize,
    end: usize,
    kind: LexKind,
}

/// يتحقق من أن كل كتلة `unsafe { ... }` في شيفرة الإنتاج (بعد تجريد عناصر `#[cfg(test)]`
/// على مستوى الـ AST) يسبقها مباشرةً تعليق `// SAFETY:` أو `/* SAFETY: ... */` حقيقي ومتصل.
///
/// يعتمد على مواقع الأسطر والأعمدة من `proc-macro2` (`span-locations`) المقترنة بمحلّل معجمي
/// لإصدار Rust 2024، فلا ينخدع بـ `// SAFETY:` أو `#[cfg(test)]` داخل السلاسل النصية
/// (`"..."`, `b"..."`, `c"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) أو السلاسل متعددة الأسطر.
///
/// ```
/// use ex_guard_kit::check_safety_comments_for_unsafe_blocks;
///
/// let ok_src = r#"
/// pub unsafe fn read_ptr(p: *const u32) -> u32 {
///     // SAFETY: المؤشر صالح ومُحاذى وفق عقد الدالة.
///     unsafe { core::ptr::read_volatile(p) }
/// }
/// "#;
/// assert!(check_safety_comments_for_unsafe_blocks(ok_src).is_ok());
///
/// let bad_src = r#"
/// // #[cfg(test)]
/// pub unsafe fn read_ptr(p: *const u32) -> u32 {
///     unsafe { core::ptr::read_volatile(p) }
/// }
/// "#;
/// assert!(check_safety_comments_for_unsafe_blocks(bad_src).is_err());
/// ```
pub fn check_safety_comments_for_unsafe_blocks(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;
    check_safety_comments_for_parsed(raw_src, &parsed)
}

/// يدقّق تعليقات `// SAFETY:` لجميع كتل `unsafe { ... }` في الملف كاملًا دون تجريد `#[cfg(test)]`
/// أو `#[cfg(not(test))]` (تدقيق عابر لـ `cfg`) ويعيد جميع المخالفات بترتيب الأسطر والأعمدة.
pub fn audit_safety_comments_cfg_agnostic(
    raw_src: &str,
) -> Result<Vec<SafetyAuditFinding>, String> {
    let parsed = ParsedSource::parse_preserving_tests(raw_src)?;
    Ok(audit_safety_comments_for_parsed(raw_src, &parsed))
}

/// يتحقق من تعليقات `// SAFETY:` لجميع كتل `unsafe { ... }` في الملف كاملًا دون تجريد `#[cfg(test)]`
/// أو `#[cfg(not(test))]` (تدقيق عابر لـ `cfg`).
pub fn check_safety_comments_cfg_agnostic(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse_preserving_tests(raw_src)?;
    check_safety_comments_for_parsed(raw_src, &parsed)
}

/// نتيجة تدقيق واحدة لكتلة `unsafe { ... }` تفتقد تعليق `// SAFETY:` مباشرًا.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyAuditFinding {
    /// رقم السطر (1-based).
    pub line: usize,
    /// رقم العمود (0-based).
    pub column: usize,
    /// وصف تفصيلي للمخالفة.
    pub detail: String,
}

/// يتحقق من تعليقات `// SAFETY:` لجميع كتل `unsafe { ... }` اعتمادًا على شجرة [`ParsedSource`]
/// المحلَّلة مسبقًا ويعيد جميع المخالفات بترتيب الأسطر والأعمدة.
#[must_use]
pub fn audit_safety_comments_for_parsed(
    raw_src: &str,
    parsed: &ParsedSource,
) -> Vec<SafetyAuditFinding> {
    let mut sites = collect_unsafe_sites(parsed.file());

    if sites.is_empty() {
        return Vec::new();
    }

    sites.sort_unstable();
    sites.dedup();

    let line_ranges = compute_line_ranges(raw_src);
    let spans = lex_rust2024(raw_src);
    let mut findings = Vec::new();

    for (line_no, col_no, kind) in sites {
        if !has_preceding_safety_comment(raw_src, &line_ranges, &spans, line_no, col_no) {
            findings.push(SafetyAuditFinding {
                line: line_no,
                column: col_no,
                detail: format!("انتهاك توثيق الأمان (السطر {line_no}): {}", kind.describe()),
            });
        }
    }

    findings
}

/// يتحقق من تعليقات `// SAFETY:` لجميع كتل `unsafe { ... }` اعتمادًا على شجرة [`ParsedSource`]
/// المحلَّلة مسبقًا دون إعادة استدعاء `syn::parse_file`.
pub fn check_safety_comments_for_parsed(
    raw_src: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    let findings = audit_safety_comments_for_parsed(raw_src, parsed);
    if let Some(first) = findings.into_iter().next() {
        return Err(first.detail);
    }
    Ok(())
}

use crate::shared::{compute_line_ranges, line_col_to_byte};

fn is_doc_comment(comment: &str) -> bool {
    comment.starts_with("//!")
        || (comment.starts_with("///") && !comment.starts_with("////"))
        || comment.starts_with("/*!")
        || (comment.starts_with("/**") && !comment.starts_with("/***") && comment != "/**/")
}

fn comment_has_safety_rationale(comment: &str) -> bool {
    if is_doc_comment(comment) {
        return false;
    }
    let stripped = if let Some(rest) = comment.strip_prefix("//") {
        rest.trim_start_matches('/')
    } else if let Some(rest) = comment.strip_prefix("/*") {
        rest.strip_suffix("*/").unwrap_or(rest)
    } else {
        comment
    };
    let Some((_, after)) = stripped.split_once("SAFETY:") else {
        return false;
    };
    after.chars().any(char::is_alphanumeric)
}

fn has_preceding_safety_comment(
    raw_src: &str,
    line_ranges: &[(usize, usize)],
    spans: &[LexSpan],
    unsafe_line_1based: usize,
    unsafe_col_0based: usize,
) -> bool {
    let Some(unsafe_byte) =
        line_col_to_byte(raw_src, line_ranges, unsafe_line_1based, unsafe_col_0based)
    else {
        return false;
    };

    let (cur_line_start, _) = line_ranges[unsafe_line_1based - 1];

    // 1) تحقق من وجود تعليق SAFETY حقيقي يسبق `unsafe` مباشرةً على السطر نفسه
    //    (مثل `/* SAFETY: ... */ unsafe { ... }` أو `let x = /* SAFETY: ... */ unsafe { ... }`).
    let mut same_line_idx = spans.partition_point(|s| s.end <= unsafe_byte);
    while same_line_idx > 0 {
        same_line_idx -= 1;
        let span = spans[same_line_idx];
        if span.end <= cur_line_start {
            break;
        }
        match span.kind {
            LexKind::Comment => {
                if comment_has_safety_rationale(&raw_src[span.start..span.end]) {
                    return true;
                }
            }
            LexKind::Attr => continue,
            LexKind::Literal | LexKind::Code => {
                // عند وجود شيفرة أو قيمة حرفية قبل `unsafe` على السطر نفسه، نسمح فقط بالانتقال
                // إلى الأسطر السابقة إذا كانت البادئة عبارة عن فتحة تعبير نظيفة (مثل `let a =`,
                // `return`, `Ok(`, إلخ) دون قيم حرفية أو `;` أو `}` أو `unsafe` سابقة.
                if !same_line_prefix_is_clean_opening(raw_src, spans, cur_line_start, span.end) {
                    return false;
                }
                break;
            }
        }
    }

    // 2) تحقق من الأسطر المتصلة السابقة مباشرةً لسطر `unsafe`:
    //    يُسمح فقط بالتعليقات الحقيقية والسمات `#[...]`، أو سطر إسناد واحد ينتهي بـ `=`
    //    مباشرةً قبل سطر `unsafe` (مثل `// SAFETY: ...\nlet e =\n    unsafe { *p };`).
    let mut idx = unsafe_line_1based - 1;
    while idx > 0 {
        idx -= 1;
        let (line_start, line_end) = line_ranges[idx];
        if line_start == line_end {
            return false;
        }

        let mut saw_any = false;
        let mut saw_safety_comment = false;
        let mut saw_literal = false;
        let mut code_parts: Vec<&str> = Vec::new();

        // جميع القطع المعجمية التي تتقاطع مع هذا السطر
        let first = spans.partition_point(|s| s.end <= line_start);
        for span in &spans[first..] {
            if span.start >= line_end {
                break;
            }
            saw_any = true;
            match span.kind {
                LexKind::Comment => {
                    if comment_has_safety_rationale(&raw_src[span.start..span.end]) {
                        saw_safety_comment = true;
                    }
                }
                LexKind::Attr => {}
                LexKind::Literal => {
                    saw_literal = true;
                }
                LexKind::Code => {
                    let s = span.start.max(line_start);
                    let e = span.end.min(line_end);
                    if s < e {
                        code_parts.push(&raw_src[s..e]);
                    }
                }
            }
        }

        if !saw_any || saw_literal {
            return false;
        }
        if !code_parts.is_empty() {
            let joined = code_parts.join(" ");
            let trimmed = joined.trim();
            if code_prefix_is_clean_opening(trimmed) {
                if saw_safety_comment {
                    return true;
                }
                continue;
            }
            return false;
        }
        if saw_safety_comment {
            return true;
        }
    }

    false
}

fn same_line_prefix_is_clean_opening(
    raw_src: &str,
    spans: &[LexSpan],
    line_start: usize,
    prefix_end: usize,
) -> bool {
    let mut code_parts: Vec<&str> = Vec::new();
    let first = spans.partition_point(|s| s.end <= line_start);
    for span in &spans[first..] {
        if span.start >= prefix_end {
            break;
        }
        match span.kind {
            LexKind::Literal => return false,
            LexKind::Code => {
                let s = span.start.max(line_start);
                let e = span.end.min(prefix_end);
                if s < e {
                    code_parts.push(&raw_src[s..e]);
                }
            }
            LexKind::Comment | LexKind::Attr => {}
        }
    }
    let joined = code_parts.join(" ");
    code_prefix_is_clean_opening(joined.trim())
}

fn code_prefix_is_clean_opening(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains(';') || trimmed.contains('}') {
        return false;
    }
    if trimmed
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| tok == "unsafe")
    {
        return false;
    }
    if trimmed.ends_with('(')
        || trimmed.ends_with('[')
        || trimmed.ends_with('{')
        || trimmed.ends_with('|')
        || trimmed.ends_with('&')
        || trimmed.ends_with('^')
        || trimmed.ends_with('+')
        || trimmed.ends_with('-')
        || trimmed.ends_with('*')
        || trimmed.ends_with('/')
        || trimmed.ends_with('%')
        || trimmed.ends_with('!')
        || trimmed.ends_with(',')
        || trimmed.ends_with("=>")
    {
        return true;
    }
    if trimmed.ends_with('=')
        && !trimmed.ends_with("==")
        && !trimmed.ends_with("!=")
        && !trimmed.ends_with("<=")
        && !trimmed.ends_with(">=")
    {
        return true;
    }
    let last_word = trimmed
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    matches!(last_word, "return" | "else" | "if" | "while" | "match")
}
