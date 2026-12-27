//! فحص توثيق كتل `unsafe { ... }` بتعليقات `// SAFETY:` عبر شجرة `syn` 2 ومواقع `proc-macro2`
//! مع محلّل معجمي خفيف لإصدار Rust 2024 يميّز التعليقات الحقيقية عن السلاسل النصية الحرفية.

mod lexer;
use lexer::*;
#[doc(hidden)]
pub use lexer::{
    is_ident_continue, is_ident_start, scan_block_comment, try_scan_string_or_char_literal,
};

use crate::ast::ParsedSource;
use crate::ast::macros::{UnsafeTokenKind, classify_unsafe_token};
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
                if crate::ast::cfg::any_effective_meta_with_polarity(
                    &attr.meta,
                    crate::ast::cfg::CfgPolarity::MayHold,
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

/// علامة تعريفية ثابتة داخل وصف المخالفة لتمييز بوابات `unsafe fn` الآمنة.
pub const SAFE_UNSAFE_FN_TRAMPOLINE_TAG: &str = "[safe-unsafe-fn-trampoline]";

fn type_contains_unsafe_bare_fn(ty: &syn::Type) -> bool {
    let f = type_contains_unsafe_bare_fn;
    match ty {
        syn::Type::BareFn(bf) => {
            bf.unsafety.is_some()
                || bf.inputs.iter().any(|a| f(&a.ty))
                || matches!(&bf.output, syn::ReturnType::Type(_, r) if f(r))
        }
        syn::Type::Reference(r) => f(&r.elem),
        syn::Type::Ptr(p) => f(&p.elem),
        syn::Type::Slice(s) => f(&s.elem),
        syn::Type::Array(a) => f(&a.elem),
        syn::Type::Paren(p) => f(&p.elem),
        syn::Type::Group(g) => f(&g.elem),
        syn::Type::Tuple(t) => t.elems.iter().any(f),
        syn::Type::Path(tp) => tp.path.segments.iter().any(|s| match &s.arguments {
            syn::PathArguments::AngleBracketed(ab) => ab.args.iter().any(|a| match a {
                syn::GenericArgument::Type(i) => f(i),
                syn::GenericArgument::AssocType(at) => f(&at.ty),
                _ => false,
            }),
            syn::PathArguments::Parenthesized(p) => {
                p.inputs.iter().any(f) || matches!(&p.output, syn::ReturnType::Type(_, r) if f(r))
            }
            syn::PathArguments::None => false,
        }),
        _ => false,
    }
}

fn check_sig_for_unsafe_fn_trampoline(sig: &syn::Signature, out: &mut Vec<SafetyAuditFinding>) {
    let bad = sig.unsafety.is_none()
        && sig
            .inputs
            .iter()
            .any(|i| matches!(i, syn::FnArg::Typed(pt) if type_contains_unsafe_bare_fn(&pt.ty)));
    if bad {
        let s = sig.ident.span().start();
        let detail = format!(
            "{SAFE_UNSAFE_FN_TRAMPOLINE_TAG} انتهاك بوابة الأمان (السطر {}): الدالة الآمنة `{}` تقبل مؤشر `unsafe fn` عشوائيًا؛ استبدلها بواجهة تغليف مربوطة برمز قدرة ملموس.",
            s.line, sig.ident
        );
        out.push(SafetyAuditFinding {
            line: s.line,
            column: s.column,
            detail,
        });
    }
}

/// يدقّق الدوال الآمنة لاكتشاف أي دالة تقبل مؤشر `unsafe fn` عشوائيًا (بوابة تمرير غير سليمة).
#[must_use]
pub fn audit_safe_unsafe_fn_trampolines_for_parsed(
    parsed: &ParsedSource,
) -> Vec<SafetyAuditFinding> {
    let mut findings = Vec::new();
    let _ = any_in_file(parsed.file(), |ev| {
        match ev {
            AstEvent::ItemFn(f) => check_sig_for_unsafe_fn_trampoline(&f.sig, &mut findings),
            AstEvent::ImplItemFn(f) => check_sig_for_unsafe_fn_trampoline(&f.sig, &mut findings),
            AstEvent::TraitItemFn(f) => check_sig_for_unsafe_fn_trampoline(&f.sig, &mut findings),
            _ => {}
        }
        false
    });
    findings
}

/// يتحقق من خلو الشيفرة الإنتاجية من أي دالة آمنة تقبل مؤشر `unsafe fn`.
pub fn check_safe_unsafe_fn_trampolines(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;
    let first = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed)
        .into_iter()
        .next();
    first.map_or(Ok(()), |f| Err(f.detail))
}

/// يتحقق من تعليقات `// SAFETY:` لجميع كتل `unsafe { ... }` ومن خلو الدوال الآمنة من بوابات
/// `unsafe fn` اعتمادًا على شجرة [`ParsedSource`] المحلَّلة مسبقًا ويعيد جميع المخالفات مرتّبة.
#[must_use]
pub fn audit_safety_comments_for_parsed(
    raw_src: &str,
    parsed: &ParsedSource,
) -> Vec<SafetyAuditFinding> {
    let mut findings = audit_safe_unsafe_fn_trampolines_for_parsed(parsed);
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
    let (cur_line_start, _) = line_ranges[unsafe_line_1based - 1];
    let same_line_floor = cur_line_start.max(scope_min_byte);

    // 1) تحقق من وجود تعليق SAFETY حقيقي يسبق `unsafe` مباشرةً على السطر نفسه
    //    (مثل `/* SAFETY: ... */ unsafe { ... }` أو `let x = /* SAFETY: ... */ unsafe { ... }`).
    let mut same_line_idx = spans.partition_point(|s| s.end <= unsafe_byte);
    while same_line_idx > 0 {
        same_line_idx -= 1;
        let span = spans[same_line_idx];
        if span.end <= same_line_floor || span.start < scope_min_byte {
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
                // `return`, `Ok(`, `("value",`, إلخ) دون `;` أو `}` أو `{` أو `unsafe` سابقة.
                if !same_line_prefix_is_clean_opening(raw_src, spans, same_line_floor, span.end) {
                    return false;
                }
                break;
            }
        }
    }

    // إذا فُتح النطاق المحيط (`{`) على السطر نفسه الذي يحتوي `unsafe` فلا يجوز تسرّب تعليق من الأسطر السابقة.
    if scope_min_byte > cur_line_start {
        return false;
    }

    // 2) تحقق من الأسطر المتصلة السابقة مباشرةً لسطر `unsafe` ضمن حدود النطاق AST المحيط:
    //    يُسمح فقط بالتعليقات الحقيقية والسمات `#[...]`، أو سطر فتحة تعبير نظيفة
    //    مباشرةً قبل سطر `unsafe` (مثل `// SAFETY: ...\nlet e =\n    unsafe { *p };`).
    let mut idx = unsafe_line_1based - 1;
    while idx > 0 {
        idx -= 1;
        let (line_start, line_end) = line_ranges[idx];
        if line_end <= scope_min_byte {
            return false;
        }
        if line_start == line_end {
            return false;
        }

        let effective_start = line_start.max(scope_min_byte);
        let mut saw_any = false;
        let mut saw_safety_comment = false;
        let mut code_prefix = String::new();
        let mut prev_code_end: Option<usize> = None;

        // جميع القطع المعجمية التي تتقاطع مع هذا السطر ضمن حدود النطاق المحيط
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

        if !saw_any {
            return false;
        }
        if !code_prefix.is_empty() {
            let trimmed = code_prefix.trim();
            if code_prefix_is_clean_opening(trimmed) {
                if saw_safety_comment {
                    return true;
                }
                if line_start < scope_min_byte {
                    return false;
                }
                continue;
            }
            return false;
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

fn same_line_prefix_is_clean_opening(
    raw_src: &str,
    spans: &[LexSpan],
    line_start: usize,
    prefix_end: usize,
) -> bool {
    let mut code_prefix = String::new();
    let mut prev_code_end: Option<usize> = None;
    let mut saw_literal = false;
    let first = spans.partition_point(|s| s.end <= line_start);
    for span in &spans[first..] {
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

fn code_prefix_is_clean_opening(trimmed: &str) -> bool {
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

#[cfg(test)]
mod trampoline_tests {
    use super::*;

    #[test]
    fn trampoline_lint_rejects_and_accepts_expected_cases() {
        let free = "pub fn invoke<T, A, R>(t: T, f: unsafe fn(T, A) -> R, a: A) -> R { // SAFETY: x\n unsafe { f(t, a) } }";
        let err = check_safe_unsafe_fn_trampolines(free).unwrap_err();
        assert!(err.contains(SAFE_UNSAFE_FN_TRAMPOLINE_TAG) && err.contains("invoke"));
        let nested = "pub struct D; impl D { pub fn run(&self, _c: Option<unsafe extern \"C\" fn(u32)>) {} }\npub trait R { fn go(&self, _f: &[unsafe fn()]) {} }";
        let parsed = ParsedSource::parse(nested).unwrap();
        let found = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed);
        assert_eq!(found.len(), 2);
        assert!(found[0].detail.contains("run") && found[1].detail.contains("go"));
        let ok = "pub unsafe fn u(f: unsafe fn(u32) -> u32, x: u32) -> u32 { // SAFETY: c\n unsafe { f(x) } }\npub fn s(f: fn(u32) -> u32, x: u32) -> u32 { f(x) }";
        assert!(check_safe_unsafe_fn_trampolines(ok).is_ok());
        let cfg = "pub fn ok(x: u32) -> u32 { x }\n#[cfg(test)] mod t { fn bad(f: unsafe fn()) { // SAFETY: t\n unsafe { f() } } }";
        assert!(check_safe_unsafe_fn_trampolines(cfg).is_ok());
        let all = audit_safety_comments_cfg_agnostic(cfg).unwrap();
        assert!(all.len() == 1 && all[0].detail.contains(SAFE_UNSAFE_FN_TRAMPOLINE_TAG));
        assert!(all[0].detail.contains("bad"));
    }
}
