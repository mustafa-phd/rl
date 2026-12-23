//! # مختبر المستوى 6: أمن الويب وتطبيقات OWASP بلغة Rust (`Web & AppSec`)
//!
//! يضم هذا المختبر ثلاثة مسارات متكاملة بصفر تبعيات خارجية (`std` فقط) وتحت `#![forbid(unsafe_code)]`:
//! - **27 تمرينًا أساسيًا** عبر أربع وحدات مركّزة (`auth_access`، `modern_auth`، `injection_csrf`، `protocol_dos`).
//! - **4 تدريبات إصلاح أخطاء المترجم والأنماط الأمنية** في مجلد `drills/` بأسلوب Rustlings (يفحصها اختبار
//!   `drills_compile_and_pass`).
//! - **تحدي الإنجاز (`milestone`)** في `src/milestone.rs` لبناء بوابة قبول وسياسة أمنية شاملة
//!   (4 اختبارات في `milestone::tests::*`).
//!
//! الوحدات الأربع الأساسية:
//! 1. **درسا 6.1 و 6.2 (`auth_access`):** المقارنة ثابتة الزمن (`constant_time_eq`)،
//!    تطبيع البريد ضد Pre-Hijacking (`CanonicalEmail`)، آلة حالة `MFA` المغلقة (`AuthSession<State>`)،
//!    عزل المستأجرين ضد BOLA/IDOR (`Role`, `authorize_tenant_resource`)، حجب الأسرار (`Secret<T>`)،
//!    وتعقيم خلايا CSV ضد حقن الصيغ (`sanitize_csv_cell`).
//! 2. **درسا 6.1ب و 6.1ج (`modern_auth`):** رموز الاسترداد المفصولة بالنطاق بـ `Sealed` (`ScopedToken<S>`،
//!    `RecoveryService`)، مدقّق `WebAuthnVerifier` (الأصل، `rpIdHash` بزمن ثابت، التحدّي لمرة واحدة،
//!    أعلام `UP`/`UV`، ربط المالك، وكشف استنساخ `signCount` مع دعم Passkeys المتزامنة `0 -> 0`)،
//!    حارس `TotpReplayGuard`، مخزن `RememberMeStore` وكشف السرقة، وحارس `OAuthMixUpGuard` (`RFC 9207`).
//! 3. **درسا 6.3 و 6.4 (`injection_csrf`):** سياسة `Fetch Metadata` لـ CSRF (`verify_fetch_metadata`)،
//!    التحقق من `CORS` ضد `*`/`null` مع `credentials` (`validate_cors_policy`)، حلّ المسارات الآمن ضد
//!    Path Traversal و Zip Slip (`safe_join_relative_path`)، قائمة سماح `ORDER BY` (`SortColumn`,
//!    `SortDirection`, `OrderByClause`)، ترميز HTML ضد XSS (`escape_html`)، والتحقق من `Magic Bytes`
//!    للصور ضد ملفات Polyglot (`ImageFormat`, `validate_image_magic_bytes`).
//! 4. **دروس 6.5 و 6.5ب و 6.5ج و 6.6 (`protocol_dos`):** حارس `SSRF` (`is_safe_ssrf_ip`)، حارس `Open Redirect`
//!    (`validate_safe_redirect`)، ميزانية `GraphQL` (`check_graphql_budget`)، الحجز الذرّي المتكافئ
//!    (`IdempotentReservationGuard`)، مطبّع مفتاح الكاش (`canonicalize_cache_key`)، مدقّق ترويسات استجابة الكاش
//!    وفق `RFC 9111 §5.2` (`validate_cache_response_headers`)، محلّل الترويسات المحدود بلا `panic!`
//!    (`parse_bounded_header`)، حارس قنابل فك الضغط (`check_decompression_budget`)، تطبيع المسار ضد `Patch Bypass`
//!    (`is_admin_path` بما فيها `/public/..;/admin` و `/public/..%3b/admin`)، وكشف سجلات `CNAME`
//!    المعلّقة (`detect_dangling_cname`).
//!
//! شغّل جميع اختبارات المختبر من جذر المستودع أو داخل `exercises/`:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security
//! ```
//! أو شغّل وحدة واحدة في كل مرة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security auth_access
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security modern_auth
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security injection_csrf
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security protocol_dos
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security milestone
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security drills_compile_and_pass
//! ```

#![forbid(unsafe_code)]

pub mod auth_access;
pub mod injection_csrf;
pub mod milestone;
pub mod modern_auth;
pub mod protocol_dos;

pub use auth_access::{
    AuthError, AuthSession, CanonicalEmail, ConstantTimeOtpVerifier, ConstantTimePasswordVerifier,
    MfaVerified, MfaVerifier, PasswordVerified, PasswordVerifier, Role, Secret, SessionState,
    Unauthenticated, authorize_tenant_resource, constant_time_eq, sanitize_csv_cell,
};
pub use injection_csrf::{
    ImageFormat, InjectionError, OrderByClause, SortColumn, SortDirection, escape_html,
    safe_join_relative_path, validate_cors_policy, validate_image_magic_bytes,
    verify_fetch_metadata,
};
pub use modern_auth::{
    AssertionInput, EmailVerifyScope, FLAG_UP, FLAG_UV, ModernAuthError, OAuthMixUpGuard,
    PasswordResetScope, RecoveryService, RememberMeStore, ScopedToken, StoredPasskey, TokenScope,
    TotpReplayGuard, WebAuthnVerifier,
};
pub use protocol_dos::{
    CacheKeyPolicy, CacheKeyRequest, DosError, GraphQlLimits, GraphQlStats,
    IdempotentReservationGuard, ProtocolError, ReservationOutcome, canonicalize_cache_key,
    check_decompression_budget, check_graphql_budget, detect_dangling_cname, is_admin_path,
    is_safe_ssrf_ip, parse_bounded_header, validate_cache_response_headers, validate_safe_redirect,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    fn is_ident_continue_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn consume_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
        if i > 0 && is_ident_continue_byte(bytes[i - 1]) {
            return None;
        }
        let prefix_end = if bytes[i] == b'r' {
            i + 1
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'r'
        {
            i + 2
        } else {
            return None;
        };

        let mut j = prefix_end;
        while j < bytes.len() && bytes[j] == b'#' {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'"' {
            return None;
        }

        let hashes = j - prefix_end;
        j += 1;
        while j < bytes.len() {
            if bytes[j] == b'"' {
                let mut k = j + 1;
                let mut matched = 0;
                while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                    matched += 1;
                    k += 1;
                }
                if matched == hashes {
                    return Some(k);
                }
            }
            j += 1;
        }

        Some(bytes.len())
    }

    fn consume_char_or_byte_literal(src: &str, i: usize) -> Option<usize> {
        let bytes = src.as_bytes();
        let (is_byte, quote_idx) = if bytes[i] == b'\'' {
            (false, i)
        } else if bytes[i] == b'b'
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
        {
            (true, i + 1)
        } else {
            return None;
        };

        let content_start = quote_idx + 1;
        if content_start >= bytes.len() {
            return None;
        }

        if bytes[content_start] == b'\\' {
            let esc_start = content_start + 1;
            if esc_start >= bytes.len() {
                return None;
            }
            let after_esc = match bytes[esc_start] {
                b'x' => {
                    if esc_start + 3 <= bytes.len()
                        && bytes[esc_start + 1].is_ascii_hexdigit()
                        && bytes[esc_start + 2].is_ascii_hexdigit()
                    {
                        esc_start + 3
                    } else {
                        return None;
                    }
                }
                b'u' if !is_byte && esc_start + 1 < bytes.len() && bytes[esc_start + 1] == b'{' => {
                    let mut k = esc_start + 2;
                    let mut has_hex = false;
                    while k < bytes.len() && (bytes[k].is_ascii_hexdigit() || bytes[k] == b'_') {
                        if bytes[k].is_ascii_hexdigit() {
                            has_hex = true;
                        }
                        k += 1;
                    }
                    if has_hex && k < bytes.len() && bytes[k] == b'}' {
                        k + 1
                    } else {
                        return None;
                    }
                }
                b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"' => esc_start + 1,
                _ => return None,
            };
            if after_esc < bytes.len() && bytes[after_esc] == b'\'' {
                return Some(after_esc + 1);
            }
            return None;
        }

        let ch = src[content_start..].chars().next()?;
        if ch == '\'' || ch == '\n' || ch == '\r' || (is_byte && !ch.is_ascii()) {
            return None;
        }
        let after_ch = content_start + ch.len_utf8();
        if after_ch < bytes.len() && bytes[after_ch] == b'\'' {
            Some(after_ch + 1)
        } else {
            None
        }
    }

    fn consume_quoted_string(src: &str, i: usize) -> Option<usize> {
        let bytes = src.as_bytes();
        let quote_idx = if bytes[i] == b'"' {
            i
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'"'
        {
            i + 1
        } else {
            return None;
        };

        let mut j = quote_idx + 1;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j += 1;
                if j < bytes.len() {
                    let escaped = src[j..].chars().next().expect("valid UTF-8 boundary");
                    j += escaped.len_utf8();
                }
                continue;
            }
            if bytes[j] == b'"' {
                return Some(j + 1);
            }
            let ch = src[j..].chars().next().expect("valid UTF-8 boundary");
            j += ch.len_utf8();
        }

        Some(bytes.len())
    }

    /// يزيل تعليقات Rust (`//...` و `/* ... */` المتداخلة) مع الحفاظ على السلاسل النصية العادية والخام والمحارف والبايتات.
    fn strip_rust_comments(src: &str) -> String {
        let bytes = src.as_bytes();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        let mut block_depth = 0usize;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    if block_depth == 0 {
                        out.push(' ');
                    }
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                continue;
            }

            // بداية تعليق سطري `//`
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }

            // بداية تعليق كتلي `/*`
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }

            // سلسلة نصية خام `r"..."` أو `br"..."` أو `cr"..."`
            if let Some(end) = consume_raw_string(bytes, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            // حرف أو بايت حرفي `'...'` أو `b'...'` قبل فحص علامات الاقتباس المزدوجة
            if let Some(end) = consume_char_or_byte_literal(src, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            // سلسلة نصية عادية `"..."` أو `b"..."` أو `c"..."`
            if let Some(end) = consume_quoted_string(src, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            let ch = src[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// يضغط المسافات المتتالية إلى مسافة واحدة ويزيل المسافات المحيطة بـ `(`, `)`, `;` لتوحيد المطابقة.
    fn compact_tokens(code: &str) -> String {
        let mut out = String::with_capacity(code.len());
        let mut prev_space = false;
        for ch in code.chars() {
            if ch.is_whitespace() {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                if matches!(ch, '(' | ')' | ';') && out.ends_with(' ') {
                    out.pop();
                }
                out.push(ch);
                prev_space = matches!(ch, '(');
            }
        }
        out
    }

    /// يستبدل السلاسل النصية وحرفيات المحارف/البايتات بمسافات في شيفرة مجردة من التعليقات.
    fn mask_rust_literals(code: &str) -> String {
        let bytes = code.as_bytes();
        let mut out = String::with_capacity(code.len());
        let mut i = 0;

        while i < bytes.len() {
            if let Some(end) = consume_raw_string(bytes, i)
                .or_else(|| consume_char_or_byte_literal(code, i))
                .or_else(|| consume_quoted_string(code, i))
            {
                for b in &bytes[i..end] {
                    out.push(if *b == b'\n' { '\n' } else { ' ' });
                }
                i = end;
                continue;
            }

            let ch = code[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// يستخرج جميع أجسام الدوال المتوازنة بالأقواس المعقوفة `fn <fn_name>(...) { ... }` مع تخطي الحرفيات.
    fn extract_fn_bodies<'a>(stripped: &'a str, fn_name: &str) -> Option<Vec<&'a str>> {
        let bytes = stripped.as_bytes();
        let name_bytes = fn_name.as_bytes();
        let mut bodies = Vec::new();
        let mut i = 0;

        while i < bytes.len() {
            if let Some(end) = consume_raw_string(bytes, i)
                .or_else(|| consume_char_or_byte_literal(stripped, i))
                .or_else(|| consume_quoted_string(stripped, i))
            {
                i = end;
                continue;
            }

            let is_fn_kw = i + 2 <= bytes.len()
                && &bytes[i..i + 2] == b"fn"
                && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
                && (i + 2 == bytes.len() || !is_ident_continue_byte(bytes[i + 2]));

            if is_fn_kw {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + name_bytes.len() <= bytes.len()
                    && &bytes[j..j + name_bytes.len()] == name_bytes
                    && (j + name_bytes.len() == bytes.len()
                        || !is_ident_continue_byte(bytes[j + name_bytes.len()]))
                {
                    let mut k = j + name_bytes.len();
                    let mut paren_depth = 0usize;
                    let mut body_open = None;
                    while k < bytes.len() {
                        if let Some(end) = consume_raw_string(bytes, k)
                            .or_else(|| consume_char_or_byte_literal(stripped, k))
                            .or_else(|| consume_quoted_string(stripped, k))
                        {
                            k = end;
                            continue;
                        }
                        match bytes[k] {
                            b'(' => paren_depth += 1,
                            b')' => paren_depth = paren_depth.saturating_sub(1),
                            b'{' if paren_depth == 0 => {
                                body_open = Some(k);
                                break;
                            }
                            b';' if paren_depth == 0 => break,
                            _ => {}
                        }
                        let ch = stripped[k..].chars().next().expect("valid UTF-8 boundary");
                        k += ch.len_utf8();
                    }

                    if let Some(open_idx) = body_open {
                        let mut depth = 1usize;
                        let mut m = open_idx + 1;
                        let mut found_close = false;
                        while m < bytes.len() {
                            if let Some(end) = consume_raw_string(bytes, m)
                                .or_else(|| consume_char_or_byte_literal(stripped, m))
                                .or_else(|| consume_quoted_string(stripped, m))
                            {
                                m = end;
                                continue;
                            }
                            match bytes[m] {
                                b'{' => depth += 1,
                                b'}' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        bodies.push(&stripped[open_idx + 1..m]);
                                        found_close = true;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            let ch = stripped[m..].chars().next().expect("valid UTF-8 boundary");
                            m += ch.len_utf8();
                        }
                        if !found_close {
                            return None;
                        }
                        i = j + name_bytes.len();
                        continue;
                    }
                }
            }

            let ch = stripped[i..].chars().next().expect("valid UTF-8 boundary");
            i += ch.len_utf8();
        }

        Some(bodies)
    }

    fn is_ident_continue_char(ch: char) -> bool {
        ch == '_' || ch.is_alphanumeric()
    }

    fn is_single_rust_ident(s: &str) -> bool {
        let ident = s.strip_prefix("r#").unwrap_or(s);
        let mut chars = ident.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first == '_' || first.is_alphabetic()) && chars.all(is_ident_continue_char)
    }

    fn strip_keyword_prefix<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
        let rest = s.strip_prefix(kw)?;
        if rest.chars().next().is_some_and(is_ident_continue_char) {
            return None;
        }
        Some(rest)
    }

    fn strip_leading_outer_attrs(mut s: &str) -> &str {
        loop {
            let trimmed = s.trim_start();
            let Some(after_hash) = trimmed.strip_prefix('#') else {
                return trimmed;
            };
            let Some(rest) = after_hash.trim_start().strip_prefix('[') else {
                return trimmed;
            };
            let mut depth = 1usize;
            let mut end = None;
            for (idx, b) in rest.bytes().enumerate() {
                match b {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(idx + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end_idx) = end else {
                return trimmed;
            };
            s = &rest[end_idx..];
        }
    }

    fn split_top_level_or(s: &str) -> Vec<&str> {
        let mut parts = Vec::new();
        let bytes = s.as_bytes();
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut brace_depth = 0usize;
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'{' => brace_depth += 1,
                b'}' => brace_depth = brace_depth.saturating_sub(1),
                b'|' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                    parts.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        parts.push(&s[start..]);
        parts
    }

    fn strip_outer_parens(mut s: &str) -> &str {
        loop {
            let trimmed = s.trim();
            if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
                return trimmed;
            }
            let inner = &trimmed[1..trimmed.len() - 1];
            let mut depth = 0usize;
            let mut balanced = true;
            for b in inner.bytes() {
                match b {
                    b'(' => depth += 1,
                    b')' => {
                        if depth == 0 {
                            balanced = false;
                            break;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            if balanced && depth == 0 {
                s = inner;
            } else {
                return trimmed;
            }
        }
    }

    fn strip_match_guard(pattern: &str) -> &str {
        let bytes = pattern.as_bytes();
        let mut paren_depth = 0usize;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                _ if paren_depth == 0
                    && i + 2 <= bytes.len()
                    && &bytes[i..i + 2] == b"if"
                    && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
                    && (i + 2 == bytes.len() || !is_ident_continue_byte(bytes[i + 2])) =>
                {
                    return &pattern[..i];
                }
                _ => {}
            }
            i += 1;
        }
        pattern
    }

    fn is_wildcard_or_catchall_pattern(alt: &str) -> bool {
        let mut s = strip_outer_parens(strip_leading_outer_attrs(alt));
        if s.is_empty() {
            return false;
        }

        let branches = split_top_level_or(s);
        if branches.len() > 1 {
            return branches.into_iter().any(is_wildcard_or_catchall_pattern);
        }

        if let Some((_, rhs)) = s.split_once('@') {
            return is_wildcard_or_catchall_pattern(rhs);
        }

        loop {
            if let Some(after) = strip_keyword_prefix(s, "ref") {
                s = after.trim_start();
            } else if let Some(after) = strip_keyword_prefix(s, "mut") {
                s = after.trim_start();
            } else {
                break;
            }
        }

        let s = strip_outer_parens(s);
        if s == "_" {
            return true;
        }
        if matches!(s, "true" | "false") || s.is_empty() {
            return false;
        }

        is_single_rust_ident(s)
    }

    /// يتحقق من وجود ذراع مطابقة شاملة أو ربط عام (`_`, `_other`, `other`, `mut x`, `ref x`) قبل `=>` في شيفرة مقنّعة الحرفيات.
    fn has_wildcard_match_arm(masked_code: &str) -> bool {
        let bytes = masked_code.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            if bytes[i] == b'=' && bytes[i + 1] == b'>' {
                let mut start = i;
                let mut paren_depth = 0usize;
                let mut bracket_depth = 0usize;
                while start > 0 {
                    let b = bytes[start - 1];
                    match b {
                        b')' => paren_depth += 1,
                        b'(' => paren_depth = paren_depth.saturating_sub(1),
                        b']' => bracket_depth += 1,
                        b'[' => bracket_depth = bracket_depth.saturating_sub(1),
                        b'{' | b',' | b';' | b'}' if paren_depth == 0 && bracket_depth == 0 => {
                            break;
                        }
                        _ => {}
                    }
                    start -= 1;
                }
                let pat_without_attrs = strip_leading_outer_attrs(&masked_code[start..i]);
                let raw_pat = strip_match_guard(pat_without_attrs);
                if is_wildcard_or_catchall_pattern(raw_pat) {
                    return true;
                }
                i += 2;
            } else {
                i += 1;
            }
        }
        false
    }

    /// يتحقق من وجود تعبير `match` على `site` داخل جسم مقنّع الحرفيات (يرفض `matches!`).
    fn has_match_on_site(masked_body: &str) -> bool {
        let bytes = masked_body.as_bytes();
        let mut i = 0;
        while i + 5 <= bytes.len() {
            let is_match_kw = &bytes[i..i + 5] == b"match"
                && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
                && (i + 5 == bytes.len() || !is_ident_continue_byte(bytes[i + 5]));
            if is_match_kw {
                let mut j = i + 5;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let mut open_parens = 0usize;
                while j < bytes.len() && bytes[j] == b'(' {
                    open_parens += 1;
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                }
                if j + 4 <= bytes.len()
                    && &bytes[j..j + 4] == b"site"
                    && (j + 4 == bytes.len() || !is_ident_continue_byte(bytes[j + 4]))
                {
                    j += 4;
                    while open_parens > 0 {
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b')' {
                            open_parens -= 1;
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    if open_parens == 0 {
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b'{' {
                            return true;
                        }
                    }
                }
            }
            i += 1;
        }
        false
    }

    fn contains_variant_path(masked_body: &str, enum_name: &str, variant_name: &str) -> bool {
        let bytes = masked_body.as_bytes();
        let enum_bytes = enum_name.as_bytes();
        let var_bytes = variant_name.as_bytes();
        let mut i = 0;

        while i + enum_bytes.len() <= bytes.len() {
            if &bytes[i..i + enum_bytes.len()] == enum_bytes
                && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            {
                let mut j = i + enum_bytes.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + 2 <= bytes.len() && &bytes[j..j + 2] == b"::" {
                    j += 2;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j + var_bytes.len() <= bytes.len()
                        && &bytes[j..j + var_bytes.len()] == var_bytes
                        && (j + var_bytes.len() == bytes.len()
                            || !is_ident_continue_byte(bytes[j + var_bytes.len()]))
                    {
                        return true;
                    }
                }
            }
            i += 1;
        }
        false
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let stripped = strip_rust_comments(raw_src);
        let compact = compact_tokens(&stripped);

        match file_name {
            "01_sealed_mfa_typestate.rs" => {
                if !compact.contains("pub struct MfaVerified(());") {
                    return Err(
                        "انتهاك ثابت الإغلاق: يجب أن يبقى `pub struct MfaVerified(());` بحقل خاص (يُمنع `pub ()`)."
                            .to_string(),
                    );
                }
                if !stripped.contains("\"rotated:rot-sess-42\"") {
                    return Err(
                        "انتهاك تأكيدات التدريب: يجب الإبقاء على التحقق من `\"rotated:rot-sess-42\"`."
                            .to_string(),
                    );
                }
            }
            "02_validated_origin_newtype.rs" => {
                if !compact.contains("pub struct VerifiedOrigin(String);") {
                    return Err(
                        "انتهاك ثابت الإغلاق: يجب أن يبقى `pub struct VerifiedOrigin(String);` بحقل خاص (يُمنع `pub String`)."
                            .to_string(),
                    );
                }
                for required in [
                    "\"ws-upgraded:https://app.example.com\"",
                    "\"https://evil.example\"",
                    "\"null\"",
                ] {
                    if !stripped.contains(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب: يجب الإبقاء على التحقق من {required}."
                        ));
                    }
                }
            }
            "03_zero_copy_header_lifetime.rs" => {
                for required in [
                    "\"no-store, private\"",
                    "no-cache=\"X-Foo, no-store, private\"",
                    ".as_ptr()",
                ] {
                    if !stripped.contains(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب: يجب الإبقاء على فحص `{required}`."
                        ));
                    }
                }
            }
            "04_exhaustive_policy_match.rs" => {
                let Some(fn_bodies) = extract_fn_bodies(&stripped, "evaluate_mutation_policy")
                else {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على الدالة `fn evaluate_mutation_policy` بجسم متوازن."
                            .to_string(),
                    );
                };
                if fn_bodies.is_empty() {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على الدالة `fn evaluate_mutation_policy` بجسم متوازن."
                            .to_string(),
                    );
                }
                for fn_body in fn_bodies {
                    let masked_body = mask_rust_literals(fn_body);
                    if !has_match_on_site(&masked_body) {
                        return Err(
                            "انتهاك التغطية الصريحة: يجب استخدام تعبير `match site { ... }` داخل `evaluate_mutation_policy` (يُمنع `matches!`)."
                                .to_string(),
                        );
                    }
                    if has_wildcard_match_arm(&masked_body) {
                        return Err(
                            "انتهاك التغطية الصريحة: يُمنع استخدام ذراع شاملة أو ربط عام (`_`, `_other`, `other`, `mut x`, `ref x`) في التدريب 04؛ طابق كل حالات `FetchSite` صراحةً."
                                .to_string(),
                        );
                    }
                    for variant in [
                        "SameOrigin",
                        "SameSite",
                        "CrossSite",
                        "NoneHeader",
                        "Unknown",
                    ] {
                        if !contains_variant_path(&masked_body, "FetchSite", variant) {
                            return Err(format!(
                                "انتهاك تأكيدات التدريب: يجب تغطية `FetchSite::{variant}` صراحةً داخل `evaluate_mutation_policy`."
                            ));
                        }
                    }
                }
            }
            _ => {}
        }

        Ok(())
    }

    /// فحص ذاتي لحارس التدريبات لضمان دقة إزالة التعليقات ومنع التحايل في التدريب 04.
    fn assert_drill_harness_self_checks() {
        // 1. عدد فردي من b'"' و '"' مع تعليقات سطرية وكتلية ومدد صلاحية وتسميات حلقات وحرفيات هروب وسلاسل خام
        let odd_byte_quote = "let q = b'\"';\n// \"hidden_comment\"\nlet ok = 1;";
        let stripped_byte_quote = strip_rust_comments(odd_byte_quote);
        assert!(
            !stripped_byte_quote.contains("hidden_comment"),
            "self-check: odd b'\"' must not invert comment stripping"
        );
        assert!(stripped_byte_quote.contains("b'\"'"));

        let odd_char_quote =
            "let q = '\"'; /* hidden_block */ let esc = ('\\'', b'\\\\', '\\u{22}', b'\\x22');";
        let stripped_char_quote = strip_rust_comments(odd_char_quote);
        assert!(
            !stripped_char_quote.contains("hidden_block"),
            "self-check: odd '\"' must not invert comment stripping"
        );
        assert!(stripped_char_quote.contains("'\\u{22}'"));

        let raw_and_lifetimes = "fn f<'a>(s: &'a str) -> &'static str {\n    let _a = br#\"/* keep_br */\"#;\n    let _b = cr\"// keep_cr\";\n    'outer: loop { break 'outer \"ok\"; }\n} // strip_me\n";
        let stripped_lifetimes = strip_rust_comments(raw_and_lifetimes);
        assert!(stripped_lifetimes.contains("'a"));
        assert!(stripped_lifetimes.contains("'static"));
        assert!(stripped_lifetimes.contains("'outer:"));
        assert!(stripped_lifetimes.contains("keep_br"));
        assert!(stripped_lifetimes.contains("keep_cr"));
        assert!(!stripped_lifetimes.contains("strip_me"));

        let stripped_inline_block = strip_rust_comments("match/* */site { }");
        assert!(
            stripped_inline_block.contains("match site"),
            "self-check: inline block comment must not paste adjacent tokens"
        );
        let stripped_multiline_block = strip_rust_comments("a/*line1\nline2*/b");
        assert!(
            stripped_multiline_block.contains('\n') && !stripped_multiline_block.contains("ab"),
            "self-check: multiline block comment must preserve newlines and separate tokens"
        );

        // 2. فحوصات التدريب 04: قبول الحل الصحيح ورفض محاولات التحايل
        let drill04_prefix =
            "enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\n";
        let drill04_main = "\nfn main() {\n    assert!(evaluate_mutation_policy(FetchSite::SameOrigin));\n    assert!(!evaluate_mutation_policy(FetchSite::SameSite));\n    assert!(!evaluate_mutation_policy(FetchSite::CrossSite));\n    assert!(!evaluate_mutation_policy(FetchSite::NoneHeader));\n    assert!(!evaluate_mutation_policy(FetchSite::Unknown));\n}\n";

        let valid_drill04_bodies = [
            "let _note = \"_ => other =>\";\n    match site {\n        FetchSite::SameOrigin => true,\n        FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader | FetchSite::Unknown => false,\n    }",
            "match/* */site {\n        #[allow(clippy::match_same_arms)] (FetchSite::SameOrigin) => true,\n        (FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader | FetchSite::Unknown) => false,\n    }",
        ];
        for body in valid_drill04_bodies {
            let valid_drill04 = format!(
                "{drill04_prefix}fn evaluate_mutation_policy(site: FetchSite) -> bool {{\n    {body}\n}}{drill04_main}"
            );
            assert!(
                verify_drill_source_invariants("04_exhaustive_policy_match.rs", &valid_drill04)
                    .is_ok(),
                "self-check: valid exhaustive Drill 04 solution must pass: {body}"
            );
        }

        let bypass_bodies = [
            "match site { FetchSite::SameOrigin => true, _ => false }",
            "match site { FetchSite::SameOrigin => true, _other => false }",
            "match site { FetchSite::SameOrigin => true, other => false }",
            "match site { FetchSite::SameOrigin => true, mut x => false }",
            "match site { FetchSite::SameOrigin => true, ref x => false }",
            "match site { FetchSite::SameOrigin => true, (FetchSite::SameSite | _) => false }",
            "match site { FetchSite::SameOrigin => true, ((FetchSite::SameSite | (FetchSite::CrossSite | _))) => false }",
            "match site { FetchSite::SameOrigin => true, x @ (FetchSite::SameSite | _) => false }",
            "match site { FetchSite::SameOrigin => true, #[allow(unused)] _ => false }",
            "match site { FetchSite::SameOrigin => true, #[cfg(all())] #[allow(unused_variables, dead_code)] (FetchSite::SameSite | _) => false }",
            "match site { FetchSite::SameOrigin => true, r#other => false }",
            "match site { FetchSite::SameOrigin => true, mut r#type => false }",
            "match site { FetchSite::SameOrigin => true, α => false }",
            "match site { FetchSite::SameOrigin => true, ref متغير => false }",
            "match/* */site { FetchSite::SameOrigin => true, mut/* */x => false }",
            "matches!(site, FetchSite::SameOrigin)",
            "match site { FetchSite::SameOrigin => true, FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader => { let _ = \"FetchSite::Unknown\"; false } }",
        ];
        for body in bypass_bodies {
            let candidate = format!(
                "{drill04_prefix}fn evaluate_mutation_policy(site: FetchSite) -> bool {{ {body} }}{drill04_main}"
            );
            assert!(
                verify_drill_source_invariants("04_exhaustive_policy_match.rs", &candidate)
                    .is_err(),
                "self-check: Drill 04 bypass must be rejected: {body}"
            );
        }

        let decoy_module_bypass = format!(
            "{drill04_prefix}mod decoy {{\n    use super::FetchSite;\n    pub fn evaluate_mutation_policy(site: FetchSite) -> bool {{\n        match site {{\n            FetchSite::SameOrigin => true,\n            FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader | FetchSite::Unknown => false,\n        }}\n    }}\n}}\nfn evaluate_mutation_policy(site: FetchSite) -> bool {{\n    match site {{\n        FetchSite::SameOrigin => true,\n        _ => false,\n    }}\n}}{drill04_main}"
        );
        assert!(
            verify_drill_source_invariants("04_exhaustive_policy_match.rs", &decoy_module_bypass)
                .is_err(),
            "self-check: decoy module shadowing real evaluate_mutation_policy must be rejected"
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_drill_harness_self_checks();

        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_sealed_mfa_typestate.rs",
            "02_validated_origin_newtype.rs",
            "03_zero_copy_header_lifetime.rs",
            "04_exhaustive_policy_match.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_06_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for file_name in expected_drills {
            let src_path = drills_dir.join(file_name);
            let raw_src =
                fs::read_to_string(&src_path).expect("قراءة ملف التدريب للتحقق من ثوابته");
            if let Err(msg) = verify_drill_source_invariants(file_name, &raw_src) {
                failures.push(format!("[{file_name}] {msg}"));
                continue;
            }

            let bin_name = file_name.trim_end_matches(".rs");
            let bin_path = out_dir.join(bin_name);

            let compile = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&src_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            let run = Command::new(&bin_path)
                .output()
                .expect("فشل تشغيل الملف الثنائي للتدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
