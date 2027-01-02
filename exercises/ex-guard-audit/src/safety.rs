//! فحص توثيق كتل `unsafe { ... }` بتعليقات `// SAFETY:` عبر شجرة `syn` 2 ومواقع `proc-macro2`
//! مع محلّل معجمي خفيف لإصدار Rust 2024 يميّز التعليقات الحقيقية عن السلاسل النصية الحرفية.

mod comment_check;
mod lexer;
mod trampoline;
use comment_check::{has_preceding_safety_comment, same_line_prefix_is_clean_opening};
use lexer::*;
pub use lexer::{
    is_ident_continue, is_ident_start, scan_block_comment, try_scan_string_or_char_literal,
};
pub use trampoline::{
    SAFE_UNSAFE_FN_TRAMPOLINE_TAG, audit_safe_unsafe_fn_trampolines_for_parsed,
    check_safe_unsafe_fn_trampolines,
};

/// وسم تشخيصي موحّد لمخالفات غياب قسم `# Safety` على العناصر العامة غير الآمنة.
pub const MISSING_SAFETY_DOC_TAG: &str = "[missing-safety-doc]";

/// محوّل قاعدة `safety` إلى واجهة [`crate::AuditRule`] الموحّدة.
#[cfg(feature = "cli")]
#[must_use]
pub fn audit_safety_rule(
    ctx: &crate::AuditContext<'_>,
) -> Vec<crate::security_audit::SecurityAuditFinding> {
    let mut combined: Vec<(usize, usize, &'static str, String)> =
        audit_safety_comments_for_parsed(ctx.raw_src.unwrap_or(""), ctx.parsed)
            .into_iter()
            .map(|f| (f.line, f.column, "missing_safety_comment", f.detail))
            .chain(
                audit_missing_safety_docs_for_parsed(ctx.parsed)
                    .into_iter()
                    .map(|f| (f.line, f.column, "missing_safety_doc", f.detail)),
            )
            .collect();
    combined.sort_by_key(|&(line, col, kind, _)| (line, col, kind));
    combined
        .into_iter()
        .map(
            |(line, _, kind, detail)| crate::security_audit::SecurityAuditFinding {
                audit: "safety",
                kind,
                line,
                item_name: String::new(),
                detail,
            },
        )
        .collect()
}

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::macros::{UnsafeTokenKind, classify_unsafe_token};
use ex_ast_core::ast::walker::{AstEvent, any_in_file};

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

type UnsafeSite = (usize, usize, UnsafeSiteKind);
type ScopeRange = (usize, usize);

fn record_brace_scope(
    brace: &syn::token::Brace,
    raw_src: &str,
    line_ranges: &[(usize, usize)],
    scopes: &mut Vec<ScopeRange>,
) {
    let open_end = brace.span.open().end();
    let close_start = brace.span.close().start();
    if let (Some(start_byte), Some(end_byte)) = (
        line_col_to_byte(raw_src, line_ranges, open_end.line, open_end.column),
        line_col_to_byte(raw_src, line_ranges, close_start.line, close_start.column),
    ) && start_byte <= end_byte
    {
        scopes.push((start_byte, end_byte));
    }
}

fn collect_unsafe_sites_and_scopes(
    file: &syn::File,
    raw_src: &str,
    line_ranges: &[(usize, usize)],
) -> (Vec<UnsafeSite>, Vec<ScopeRange>) {
    let mut sites = Vec::new();
    let mut scopes = Vec::new();
    let _ = any_in_file(file, |ev| {
        match ev {
            AstEvent::Block(block) => {
                record_brace_scope(&block.brace_token, raw_src, line_ranges, &mut scopes);
            }
            AstEvent::ExprMatch(em) => {
                record_brace_scope(&em.brace_token, raw_src, line_ranges, &mut scopes);
            }
            AstEvent::ItemMod(m) => {
                if let Some((brace, _)) = &m.content {
                    record_brace_scope(brace, raw_src, line_ranges, &mut scopes);
                }
            }
            AstEvent::ItemTrait(tr) => {
                record_brace_scope(&tr.brace_token, raw_src, line_ranges, &mut scopes);
            }
            AstEvent::ExprUnsafe(span) => {
                let start = span.start();
                sites.push((start.line, start.column, UnsafeSiteKind::Block));
            }
            AstEvent::Attribute(attr)
                if ex_ast_core::ast::cfg::any_effective_meta_with_polarity(
                    &attr.meta,
                    ex_ast_core::ast::cfg::CfgPolarity::MayHold,
                    &mut |meta| meta.path().is_ident("unsafe"),
                ) =>
            {
                let start = attr.pound_token.span.start();
                sites.push((start.line, start.column, UnsafeSiteKind::Attr));
            }
            AstEvent::ItemForeignMod(fm) => {
                record_brace_scope(&fm.brace_token, raw_src, line_ranges, &mut scopes);
                if let Some(unsafety) = fm.unsafety {
                    let start = unsafety.span.start();
                    sites.push((start.line, start.column, UnsafeSiteKind::Extern));
                }
            }
            AstEvent::ItemImpl(imp) => {
                record_brace_scope(&imp.brace_token, raw_src, line_ranges, &mut scopes);
                if let Some(unsafety) = imp.unsafety {
                    let start = unsafety.span.start();
                    sites.push((start.line, start.column, UnsafeSiteKind::Impl));
                }
            }
            AstEvent::TokenTrees(trees) => {
                for idx in 0..trees.len() {
                    if let Some((id, kind)) = classify_unsafe_token(trees, idx) {
                        let site_kind = match kind {
                            UnsafeTokenKind::Block => Some(UnsafeSiteKind::Block),
                            UnsafeTokenKind::Impl => Some(UnsafeSiteKind::Impl),
                            UnsafeTokenKind::Extern => Some(UnsafeSiteKind::Extern),
                            UnsafeTokenKind::Attr => Some(UnsafeSiteKind::Attr),
                            UnsafeTokenKind::Fn | UnsafeTokenKind::Trait => None,
                        };
                        if let Some(sk) = site_kind {
                            let start = id.span().start();
                            sites.push((start.line, start.column, sk));
                        }
                    }
                }
            }
            _ => {}
        }
        false
    });
    (sites, scopes)
}

fn innermost_scope_min_byte(scopes: &[(usize, usize)], byte: usize) -> usize {
    scopes
        .iter()
        .filter(|&&(open_end, close_start)| open_end <= byte && byte <= close_start)
        .map(|&(open_end, _)| open_end)
        .max()
        .unwrap_or(0)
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
/// يقتصر هذا الفحص على تعليقات `// SAFETY:` وبوابات `unsafe fn`؛ ولتدقيق قسم `# Safety` على
/// العناصر العامة غير الآمنة استخدم [`check_missing_safety_docs`] أو [`audit_missing_safety_docs_for_parsed`].
///
/// ```
/// use ex_guard_audit::check_safety_comments_for_unsafe_blocks;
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

/// نتيجة تدقيق واحدة لكتلة `unsafe { ... }` تفتقد تعليق `// SAFETY:` مباشرًا أو لبوابة `unsafe fn` آمنة.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyAuditFinding {
    /// رقم السطر (1-based).
    pub line: usize,
    /// رقم العمود (0-based).
    pub column: usize,
    /// وصف تفصيلي للمخالفة.
    pub detail: String,
}

/// يتحقق من تعليقات `// SAFETY:` لجميع كتل `unsafe { ... }` ومن خلو الدوال الآمنة من بوابات
/// `unsafe fn` اعتمادًا على شجرة [`ParsedSource`] المحلَّلة مسبقًا ويعيد جميع المخالفات مرتّبة
/// (دون فرض قسم `# Safety` على العناصر العامة غير الآمنة؛ لذلك استخدم [`audit_missing_safety_docs_for_parsed`]).
#[must_use]
pub fn audit_safety_comments_for_parsed(
    raw_src: &str,
    parsed: &ParsedSource,
) -> Vec<SafetyAuditFinding> {
    let mut findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(parsed, crate::CfgTestPolicy::IncludeTests);
    let line_ranges = compute_line_ranges(raw_src);
    let (mut sites, scopes) = collect_unsafe_sites_and_scopes(parsed.file(), raw_src, &line_ranges);

    if !sites.is_empty() {
        sites.sort_unstable();
        sites.dedup();
        let spans = lex_rust2024(raw_src);
        for (line_no, col_no, kind) in sites {
            if !has_preceding_safety_comment(
                raw_src,
                &line_ranges,
                &spans,
                &scopes,
                line_no,
                col_no,
            ) {
                findings.push(SafetyAuditFinding {
                    line: line_no,
                    column: col_no,
                    detail: format!("انتهاك توثيق الأمان (السطر {line_no}): {}", kind.describe()),
                });
            }
        }
    }

    findings.sort_by_key(|f| (f.line, f.column));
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

/// يدقّق وجود قسم `# Safety` لجميع العناصر العامة غير الآمنة اعتمادًا على شجرة [`ParsedSource`]
/// المحلَّلة مسبقًا ويعيد جميع المخالفات مرتّبة بترتيب الأسطر والأعمدة.
#[must_use]
pub fn audit_missing_safety_docs_for_parsed(parsed: &ParsedSource) -> Vec<SafetyAuditFinding> {
    let mut findings = Vec::new();
    collect_missing_safety_doc_findings(parsed.file(), &mut findings);
    findings.sort_by_key(|f| (f.line, f.column));
    findings
}

/// يتحقق من وجود قسم `# Safety` لجميع العناصر العامة غير الآمنة اعتمادًا على شجرة [`ParsedSource`]
/// المحلَّلة مسبقًا دون إعادة استدعاء `syn::parse_file`.
pub fn check_missing_safety_docs_for_parsed(parsed: &ParsedSource) -> Result<(), String> {
    if let Some(first) = audit_missing_safety_docs_for_parsed(parsed)
        .into_iter()
        .next()
    {
        return Err(first.detail);
    }
    Ok(())
}

/// يتحقق من وجود قسم `# Safety` لجميع العناصر العامة غير الآمنة في شيفرة الإنتاج
/// (بعد تجريد عناصر `#[cfg(test)]` على مستوى الـ AST).
pub fn check_missing_safety_docs(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;
    check_missing_safety_docs_for_parsed(&parsed)
}

use ex_ast_core::shared::{compute_line_ranges, line_col_to_byte};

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

enum SameLineCheck {
    FoundSafety,
    Rejected,
    ContinueUp,
}

fn check_same_line_safety_comment(
    raw_src: &str,
    spans: &[LexSpan],
    unsafe_byte: usize,
    same_line_floor: usize,
    scope_min_byte: usize,
) -> SameLineCheck {
    let mut idx = spans.partition_point(|s| s.end <= unsafe_byte);
    while idx > 0 {
        idx -= 1;
        let span = spans[idx];
        if span.end <= same_line_floor || span.start < scope_min_byte {
            break;
        }
        match span.kind {
            LexKind::Comment => {
                if comment_has_safety_rationale(&raw_src[span.start..span.end]) {
                    return SameLineCheck::FoundSafety;
                }
            }
            LexKind::Attr => continue,
            LexKind::Literal | LexKind::Code => {
                if !same_line_prefix_is_clean_opening(raw_src, spans, same_line_floor, span.end) {
                    return SameLineCheck::Rejected;
                }
                break;
            }
        }
    }
    SameLineCheck::ContinueUp
}

fn scan_preceding_line_for_safety(
    raw_src: &str,
    spans: &[LexSpan],
    line_start: usize,
    line_end: usize,
    scope_min_byte: usize,
) -> (bool, bool, String) {
    let effective_start = line_start.max(scope_min_byte);
    let mut saw_any = false;
    let mut saw_safety_comment = false;
    let mut code_prefix = String::new();
    let mut prev_code_end: Option<usize> = None;

    let first = spans.partition_point(|s| s.end <= effective_start);
    for span in &spans[first..] {
        if span.start >= line_end {
            break;
        }
        if span.start < scope_min_byte {
            continue;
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
                if !code_prefix.is_empty() {
                    code_prefix.push(' ');
                }
                code_prefix.push('_');
                prev_code_end = None;
            }
            LexKind::Code => {
                let s = span.start.max(effective_start);
                let e = span.end.min(line_end);
                if s < e {
                    if !code_prefix.is_empty() && prev_code_end.is_none_or(|pe| pe < s) {
                        code_prefix.push(' ');
                    }
                    code_prefix.push_str(&raw_src[s..e]);
                    prev_code_end = Some(e);
                }
            }
        }
    }
    (saw_any, saw_safety_comment, code_prefix)
}

fn line_is_safety_heading(line: &str) -> bool {
    let trimmed = line.trim();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return false;
    }
    let rest = &trimmed[hashes..];
    if !rest.starts_with(char::is_whitespace) {
        return false;
    }
    let heading = rest.trim();
    let Some(after) = heading.strip_prefix("Safety") else {
        return false;
    };
    after.is_empty()
        || after
            .starts_with(|c: char| c.is_whitespace() || matches!(c, ':' | '(' | '-' | '—' | '/'))
}

fn attrs_have_safety_doc(attrs: &[syn::Attribute]) -> bool {
    for attr in attrs {
        if !attr.path().is_ident("doc") {
            continue;
        }
        let syn::Meta::NameValue(nv) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(expr_lit) = &nv.value else {
            continue;
        };
        let syn::Lit::Str(lit) = &expr_lit.lit else {
            continue;
        };
        if lit.value().lines().any(line_is_safety_heading) {
            return true;
        }
    }
    false
}

fn push_missing_safety_doc(
    findings: &mut Vec<SafetyAuditFinding>,
    span: proc_macro2::Span,
    item_kind: &str,
    item_name: impl std::fmt::Display,
) {
    let start = span.start();
    let line = start.line.max(1);
    findings.push(SafetyAuditFinding {
        line,
        column: start.column,
        detail: format!(
            "{MISSING_SAFETY_DOC_TAG} انتهاك توثيق الأمان (السطر {line}): العنصر العام `{item_kind} {item_name}` يفتقد قسم `# Safety` في التوثيق."
        ),
    });
}

fn collect_missing_safety_doc_findings(file: &syn::File, findings: &mut Vec<SafetyAuditFinding>) {
    let _ = any_in_file(file, |ev| {
        match ev {
            AstEvent::ItemFn(item_fn)
                if matches!(item_fn.vis, syn::Visibility::Public(_))
                    && item_fn.sig.unsafety.is_some()
                    && !attrs_have_safety_doc(&item_fn.attrs) =>
            {
                push_missing_safety_doc(
                    findings,
                    item_fn.sig.ident.span(),
                    "pub unsafe fn",
                    &item_fn.sig.ident,
                );
            }
            AstEvent::ImplItemFn(method)
                if matches!(method.vis, syn::Visibility::Public(_))
                    && method.sig.unsafety.is_some()
                    && !attrs_have_safety_doc(&method.attrs) =>
            {
                push_missing_safety_doc(
                    findings,
                    method.sig.ident.span(),
                    "pub unsafe fn",
                    &method.sig.ident,
                );
            }
            AstEvent::ItemTrait(tr) if matches!(tr.vis, syn::Visibility::Public(_)) => {
                if tr.unsafety.is_some() && !attrs_have_safety_doc(&tr.attrs) {
                    push_missing_safety_doc(
                        findings,
                        tr.ident.span(),
                        "pub unsafe trait",
                        &tr.ident,
                    );
                }
                for item in &tr.items {
                    if let syn::TraitItem::Fn(method) = item
                        && method.sig.unsafety.is_some()
                        && !attrs_have_safety_doc(&method.attrs)
                    {
                        push_missing_safety_doc(
                            findings,
                            method.sig.ident.span(),
                            "unsafe fn",
                            format_args!("{}::{}", tr.ident, method.sig.ident),
                        );
                    }
                }
            }
            AstEvent::ItemForeignMod(fm) if fm.unsafety.is_some() => {
                for item in &fm.items {
                    if let syn::ForeignItem::Fn(ffn) = item
                        && matches!(ffn.vis, syn::Visibility::Public(_))
                        && !attrs_have_safety_doc(&ffn.attrs)
                    {
                        push_missing_safety_doc(
                            findings,
                            ffn.sig.ident.span(),
                            "pub unsafe extern fn",
                            &ffn.sig.ident,
                        );
                    }
                }
            }
            _ => {}
        }
        false
    });
}

#[cfg(all(test, feature = "cli"))]
mod tests {
    use super::*;

    #[test]
    fn audit_safety_rule_emits_both_comment_and_doc_findings_for_same_file() {
        let raw = "pub unsafe fn both_missing(p: *const u32) -> u32 { unsafe { *p } }\n";
        let parsed = ParsedSource::parse_preserving_tests(raw).expect("parse");
        let ctx = crate::AuditContext::new(&parsed).with_raw_src(raw);
        let findings = audit_safety_rule(&ctx);
        assert!(findings.iter().any(|f| f.kind == "missing_safety_comment"));
        assert!(findings.iter().any(|f| f.kind == "missing_safety_doc"));
    }
}
