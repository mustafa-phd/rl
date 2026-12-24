//! فحص توثيق كتل `unsafe { ... }` بتعليقات `// SAFETY:` عبر شجرة `syn` 2 ومواقع `proc-macro2`
//! مع محلّل معجمي خفيف لإصدار Rust 2024 يميّز التعليقات الحقيقية عن السلاسل النصية الحرفية.

use std::ops::ControlFlow;

use syn::visit::{self, Visit};

use crate::ast::ParsedSource;
use crate::ast::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroTokenItem, MacroWalkOptions, parse_macro_rules_arms,
    unsafe_block_start_ident, walk_macro_tokens_from_depth,
};

struct UnsafeBlockCollector {
    starts: Vec<(usize, usize)>,
    macro_depth: usize,
}

impl UnsafeBlockCollector {
    fn walk_tokens(&mut self, tokens: &proc_macro2::TokenStream) {
        if tokens.is_empty() || self.macro_depth >= MAX_MACRO_RECURSION_DEPTH {
            return;
        }
        let depth = self.macro_depth;
        self.macro_depth += 1;
        let _ = walk_macro_tokens_from_depth(tokens, MacroWalkOptions::FULL, depth, &mut |item| {
            match item {
                MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                MacroTokenItem::Block(block) => self.visit_block(block),
                MacroTokenItem::Stmt(stmt) => self.visit_stmt(stmt),
                MacroTokenItem::File(file) => self.visit_file(file),
                MacroTokenItem::TokenTrees(trees) => {
                    for idx in 0..trees.len() {
                        if let Some(id) = unsafe_block_start_ident(trees, idx) {
                            let start = id.span().start();
                            self.starts.push((start.line, start.column));
                        }
                    }
                }
            }
            ControlFlow::Continue(())
        });
        self.macro_depth -= 1;
    }
}

impl<'ast> Visit<'ast> for UnsafeBlockCollector {
    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        let start = node.unsafe_token.span.start();
        self.starts.push((start.line, start.column));
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.macro_depth < MAX_MACRO_RECURSION_DEPTH {
            if node.path.is_ident("macro_rules") {
                if let Some(arms) = parse_macro_rules_arms(&node.tokens) {
                    for arm in &arms {
                        self.walk_tokens(&arm.transcriber);
                    }
                } else {
                    self.walk_tokens(&node.tokens);
                }
            } else {
                self.walk_tokens(&node.tokens);
            }
        }
        visit::visit_macro(self, node);
    }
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
    let mut collector = UnsafeBlockCollector {
        starts: Vec::new(),
        macro_depth: 0,
    };
    collector.visit_file(parsed.file());

    if collector.starts.is_empty() {
        return Vec::new();
    }

    collector.starts.sort_unstable();
    collector.starts.dedup();

    let line_ranges = compute_line_ranges(raw_src);
    let spans = lex_rust2024(raw_src);
    let mut findings = Vec::new();

    for (line_no, col_no) in collector.starts {
        if !has_preceding_safety_comment(raw_src, &line_ranges, &spans, line_no, col_no) {
            findings.push(SafetyAuditFinding {
                line: line_no,
                column: col_no,
                detail: format!(
                    "انتهاك توثيق الأمان (السطر {line_no}): كتلة `unsafe` تفتقد تعليق `// SAFETY:` مباشرًا يسبقها."
                ),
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

/// يحسب حدود البايتات `(start, end)` لكل سطر (دون محرف نهاية السطر `\n`/`\r\n`).
fn compute_line_ranges(src: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            ranges.push((start, end));
            start = i + 1;
        }
        i += 1;
    }
    if start <= bytes.len() {
        let end = if bytes.len() > start && bytes[bytes.len() - 1] == b'\r' {
            bytes.len() - 1
        } else {
            bytes.len()
        };
        ranges.push((start, end));
    }
    ranges
}

/// يحوّل `(line_1based, col_0based_chars)` من `proc-macro2` إلى إزاحة بايت في `raw_src`.
fn line_col_to_byte(
    raw_src: &str,
    line_ranges: &[(usize, usize)],
    line_1based: usize,
    col_0based: usize,
) -> Option<usize> {
    if line_1based == 0 || line_1based > line_ranges.len() {
        return None;
    }
    let (line_start, line_end) = line_ranges[line_1based - 1];
    let line_str = &raw_src[line_start..line_end];
    let mut offset = line_start;
    for (idx, ch) in line_str.chars().enumerate() {
        if idx == col_0based {
            return Some(offset);
        }
        offset += ch.len_utf8();
    }
    Some(line_end)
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
                if raw_src[span.start..span.end].contains("SAFETY:") {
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
                    if raw_src[span.start..span.end].contains("SAFETY:") {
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
            let is_pure_assignment_line = idx + 1 == unsafe_line_1based - 1
                && trimmed.ends_with('=')
                && !trimmed.ends_with("==")
                && !trimmed.ends_with("!=")
                && !trimmed.ends_with("<=")
                && !trimmed.ends_with(">=");
            if is_pure_assignment_line {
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
    let trimmed = joined.trim();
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
    matches!(last_word, "return" | "else")
}

/// محلّل معجمي خفيف بمرور واحد لإصدار Rust 2024:
/// يصنّف التعليقات (`//`, `/* /* ... */ */`)، والسمات (`#[...]`)، والسلاسل/المحارف الحرفية
/// (`"..."`, `b"..."`, `c"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`, `'...'`, `b'...'`)
/// مقابل رموز الشيفرة الأخرى، مع التمييز الدقيق بين المحارف ومدد الصلاحية (`'a`, `'static`).
fn lex_rust2024(src: &str) -> Vec<LexSpan> {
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

fn scan_outer_attr(src: &str, mut i: usize) -> usize {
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

fn scan_quoted(b: &[u8], mut i: usize, quote: u8) -> usize {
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

fn try_scan_raw_string(b: &[u8], mut i: usize) -> Option<usize> {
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

fn try_scan_char_literal(src: &str, i: usize) -> Option<usize> {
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
