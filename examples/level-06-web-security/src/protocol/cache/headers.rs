//! التحقق التدفقي دون تخصيص من ترويسات استجابة التخزين المؤقت (`Cache-Control` و `Vary`).

use super::CacheError;
use crate::protocol::smuggling::is_valid_http_token_byte;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CacheControlFlags {
    has_any_directive: bool,
    has_unqualified_no_store: bool,
    has_unqualified_private: bool,
    has_qualified_no_store_or_private: bool,
    has_public_or_max_age: bool,
}

#[inline]
fn is_http_ows(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

#[inline]
fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t'))
}

#[inline]
fn is_forbidden_cache_control_ctl(b: u8) -> bool {
    (b <= 0x1F && b != b'\t') || b == 0x7F
}

/// يتحقق بشكل متدفق دون تخصيص من قيمة ترويسة `Cache-Control` وفق قواعد RFC 9111 Section 5.2:
/// `cache-directive = token [ "=" ( token / quoted-string ) ]`
/// مع تتبّع حدود السلاسل المقتبسة (`quoted-string`) وأزواج الهروب (`quoted-pair`)
/// ورفض بايتات التحكم والرموز غير الصالحة.
fn parse_cache_control(raw: &str) -> Result<CacheControlFlags, CacheError> {
    let bytes = raw.as_bytes();
    if bytes.iter().any(|&b| is_forbidden_cache_control_ctl(b)) {
        return Err(CacheError::CachePolicyViolation);
    }

    let mut flags = CacheControlFlags::default();
    let mut i = 0;

    while bytes.get(i).is_some_and(|&b| is_http_ows(b)) {
        i += 1;
    }

    if i == bytes.len() {
        return Ok(flags);
    }

    loop {
        let name_start = i;
        while bytes.get(i).is_some_and(|&b| is_valid_http_token_byte(b)) {
            i += 1;
        }
        if i == name_start {
            return Err(CacheError::CachePolicyViolation);
        }
        let name = &raw[name_start..i];

        let has_value = if bytes.get(i) == Some(&b'=') {
            i += 1;
            let Some(&first_val) = bytes.get(i) else {
                return Err(CacheError::CachePolicyViolation);
            };

            if first_val == b'"' {
                i += 1;
                let mut closed = false;
                while let Some(&b) = bytes.get(i) {
                    match b {
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                return Err(CacheError::CachePolicyViolation);
                            }
                            i += 1;
                        }
                        b'"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return Err(CacheError::CachePolicyViolation);
                }
            } else {
                let val_start = i;
                while bytes.get(i).is_some_and(|&b| is_valid_http_token_byte(b)) {
                    i += 1;
                }
                if i == val_start {
                    return Err(CacheError::CachePolicyViolation);
                }
            }
            true
        } else {
            false
        };

        flags.has_any_directive = true;
        if name.eq_ignore_ascii_case("no-store") {
            if has_value {
                flags.has_qualified_no_store_or_private = true;
            } else {
                flags.has_unqualified_no_store = true;
            }
        } else if name.eq_ignore_ascii_case("private") {
            if has_value {
                flags.has_qualified_no_store_or_private = true;
            } else {
                flags.has_unqualified_private = true;
            }
        } else if name.eq_ignore_ascii_case("public")
            || name.eq_ignore_ascii_case("s-maxage")
            || name.eq_ignore_ascii_case("max-age")
        {
            flags.has_public_or_max_age = true;
        }

        while bytes.get(i).is_some_and(|&b| is_http_ows(b)) {
            i += 1;
        }

        if i == bytes.len() {
            break;
        }

        if bytes.get(i) == Some(&b',') {
            i += 1;
            while bytes.get(i).is_some_and(|&b| is_http_ows(b)) {
                i += 1;
            }
            if i == bytes.len() {
                return Err(CacheError::CachePolicyViolation);
            }
        } else {
            return Err(CacheError::CachePolicyViolation);
        }
    }

    Ok(flags)
}

/// يتحقق دون تخصيص من صياغة ترويسة `Vary` وفق قواعد RFC 9110 Section 12.5.5:
/// `Vary = #( "*" / field-name )`
/// مع رفض بايتات التحكم والعناصر الفارغة والمحارف غير الصالحة في أسماء الحقول (`token`) وفق RFC 9110 Section 5.6.2.
/// يعيد `Ok(true)` إذا تضمّنت الترويسة الرمز الشامل `*`.
fn validate_vary_syntax(raw: &str) -> Result<bool, CacheError> {
    if raw.bytes().any(is_forbidden_cache_control_ctl) {
        return Err(CacheError::CachePolicyViolation);
    }

    let mut has_wildcard = false;
    for segment in raw.split(',') {
        let trimmed = trim_http_ows(segment);
        if trimmed.is_empty() {
            return Err(CacheError::CachePolicyViolation);
        }

        if trimmed == "*" {
            has_wildcard = true;
        } else if !trimmed.bytes().all(is_valid_http_token_byte) {
            return Err(CacheError::CachePolicyViolation);
        }
    }

    Ok(has_wildcard)
}

/// مستوى خصوصية الاستجابة عند حدّ التحقق من ترويسات التخزين المؤقت (`Cache-Control` و`Vary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CacheVisibility {
    /// استجابة مصادَق عليها: تتطلب `no-store` و`private` غير مقيّدَين وتمنع `public`/`max-age`.
    Authenticated,
    /// استجابة عامة قابلة للتخزين: تتطلب تغطية كل الترويسات المؤثّرة في `Vary` (أو `Vary: *`).
    Public,
}

/// يتحقق من سياسة ترويسات استجابة التخزين المؤقت (`Cache-Control` و `Vary`) وفق [`CacheVisibility`]:
/// - للاستجابات المصادَق عليها ([`CacheVisibility::Authenticated`]): يُلزم وجود `no-store` و `private`
///   غير مقيّدين بقيمة معًا ويرفض `public` و `s-maxage` و `max-age`.
/// - للاستجابات العامة القابلة للتخزين المؤقت ([`CacheVisibility::Public`]): يُلزم إدراج كل ترويسة مؤثّرة
///   في الاستجابة داخل `Vary`، أو استخدام `Vary: *` الذي يستوفي جميع الترويسات المؤثّرة وفق RFC 9110 Section 12.5.5 و RFC 9111 Section 4.1.
pub fn validate_cache_response_headers(
    visibility: CacheVisibility,
    cache_control: Option<&str>,
    vary: Option<&str>,
    influencing_headers: &[&str],
) -> Result<(), CacheError> {
    let cc_flags = match cache_control {
        Some(raw) => parse_cache_control(raw)?,
        None => CacheControlFlags::default(),
    };
    let vary_has_wildcard = match vary {
        Some(raw) => validate_vary_syntax(raw)?,
        None => false,
    };

    if visibility == CacheVisibility::Authenticated {
        if !cc_flags.has_any_directive
            || cc_flags.has_qualified_no_store_or_private
            || cc_flags.has_public_or_max_age
            || !cc_flags.has_unqualified_no_store
            || !cc_flags.has_unqualified_private
        {
            return Err(CacheError::CachePolicyViolation);
        }
        return Ok(());
    }

    if !vary_has_wildcard {
        for &hdr in influencing_headers {
            let matched = vary.is_some_and(|raw| {
                raw.split(',')
                    .any(|seg| trim_http_ows(seg).eq_ignore_ascii_case(hdr))
            });
            if !matched {
                return Err(CacheError::CachePolicyViolation);
            }
        }
    }

    Ok(())
}
