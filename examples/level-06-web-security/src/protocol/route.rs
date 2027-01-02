//! تصنيف المسارات العامة والداخلية بعد فك ترميز `%XX` وتطبيع المقاطع (الدرس 6.6).
//!
//! يمنع هذا الحارس تجاوز قوائم الحجب على المسارات الداخلية مثل `/metrics` و`/debug`
//! عبر الترميز النسبي للأحرف (مثل `/%6detrics` أو `/%4detrics`) أو المقاطع النقطية
//! (مثل `/health/%2e%2e/metrics`) أو الفواصل المرمَّزة (`%2f`, `%5c`, `%25`, `%3f`, `%3b`, `%00`).

use thiserror::Error;
use token_primitives::hex_digit_value;

/// الحد الأقصى لطول مسار الطلب المقبول في تصنيف المسار (بالبايت).
pub const DEFAULT_MAX_ROUTE_PATH_BYTES: usize = 2048;

/// تصنيف المسار بعد فك الترميز والتطبيع.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RouteClass {
    /// مسار داخلي حساس (مثل `/metrics` أو `/debug`) يجب حجبه عن الوصول العام.
    InternalOnly,
    /// مسار عام مسموح بتوجيهه بعد اجتياز فحوص التطبيع والسلامة.
    Public,
}

/// أخطاء تصنيف مسار الطلب (الدرس 6.6).
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// المسار فارغ أو لا يبدأ بـ `/` أو يتجاوز الحد المسموح.
    #[error("request path is empty, missing leading slash, or exceeds maximum length")]
    InvalidPath,
    /// احتوى المسار على بايت تحكم/مسافة/غير ASCII أو ترميز `%XX` مشوّه أو مزدوج أو فاصل مرمَّز (`%2f`/`%5c`/`%23`/`%3f`/`%3b`).
    #[error(
        "request path contains forbidden byte, malformed percent-encoding, or encoded delimiter"
    )]
    EncodedDelimiterOrControl,
    /// احتوى المسار على مقطع تنقّل `..` (حرفي أو بعد فك الترميز).
    #[error("request path contains dot-segment traversal")]
    TraversalSegment,
}

fn classify_decoded_route(decoded: &str) -> Result<RouteClass, RouteError> {
    let mut first_segment: Option<&str> = None;
    for part in decoded.split('/') {
        let clean = part.split(';').next().unwrap_or("");
        match clean {
            "" | "." => {}
            ".." => return Err(RouteError::TraversalSegment),
            seg => {
                if first_segment.is_none() {
                    first_segment = Some(seg);
                }
            }
        }
    }

    if let Some(first) = first_segment
        && (first.eq_ignore_ascii_case("metrics") || first.eq_ignore_ascii_case("debug"))
    {
        return Ok(RouteClass::InternalOnly);
    }

    Ok(RouteClass::Public)
}

/// يصنّف مسار طلب HTTP إلى [`RouteClass::InternalOnly`] أو [`RouteClass::Public`]
/// بعد إزالة الاستعلام والجزء (`?` / `#`)، وفك ترميز `%XX` أحادي الجولة، وتطبيع المقاطع.
///
/// - يرفض المسارات الفارغة أو غير المبدوءة بـ `/` أو الأطول من [`DEFAULT_MAX_ROUTE_PATH_BYTES`].
/// - يرفض البايتات `<= 0x20` أو `>= 0x7F` (بما فيها غير ASCII) أو `\` (سواء خامًا أو بعد فك الترميز).
/// - يرفض الترميز المزدوج (`%25`) والفواصل المرمَّزة (`%2f`, `%5c`, `%3f`, `%23`, `%3b`, `%00`).
/// - يرفض مقاطع التنقّل `..` (مثل `/health/%2e%2e/metrics`).
/// - يفحص المسار في مسحة واحدة دون أي تخصيص على الكومة، مع تهيئة مخزن مكدس كسول بسعة 2 KiB فقط عند وجود `%`.
pub fn classify_route(raw_path: &str) -> Result<RouteClass, RouteError> {
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    if path_only.is_empty()
        || !path_only.starts_with('/')
        || path_only.len() > DEFAULT_MAX_ROUTE_PATH_BYTES
    {
        return Err(RouteError::InvalidPath);
    }

    let raw_bytes = path_only.as_bytes();
    let mut first_pct = None;
    for (idx, &byte) in raw_bytes.iter().enumerate() {
        if byte == b'%' {
            first_pct = Some(idx);
            break;
        }
        if byte <= 0x20 || byte >= 0x7F || byte == b'\\' {
            return Err(RouteError::EncodedDelimiterOrControl);
        }
    }

    let Some(first_pct) = first_pct else {
        return classify_decoded_route(path_only);
    };

    let mut scratch = [0u8; DEFAULT_MAX_ROUTE_PATH_BYTES];
    let (dst_prefix, src_prefix) = scratch
        .get_mut(..first_pct)
        .zip(raw_bytes.get(..first_pct))
        .ok_or(RouteError::EncodedDelimiterOrControl)?;
    dst_prefix.copy_from_slice(src_prefix);
    let mut written = first_pct;
    let mut idx = first_pct;

    while let Some(&byte) = raw_bytes.get(idx) {
        let decoded_byte = if byte == b'%' {
            let hi = raw_bytes
                .get(idx + 1)
                .copied()
                .and_then(hex_digit_value)
                .ok_or(RouteError::EncodedDelimiterOrControl)?;
            let lo = raw_bytes
                .get(idx + 2)
                .copied()
                .and_then(hex_digit_value)
                .ok_or(RouteError::EncodedDelimiterOrControl)?;
            idx += 3;
            let val = (hi << 4) | lo;
            if val <= 0x20 || val >= 0x7F || matches!(val, b'%' | b'/' | b'\\' | b'?' | b'#' | b';')
            {
                return Err(RouteError::EncodedDelimiterOrControl);
            }
            val
        } else {
            if byte <= 0x20 || byte >= 0x7F || byte == b'\\' {
                return Err(RouteError::EncodedDelimiterOrControl);
            }
            idx += 1;
            byte
        };
        let slot = scratch
            .get_mut(written)
            .ok_or(RouteError::EncodedDelimiterOrControl)?;
        *slot = decoded_byte;
        written += 1;
    }

    let decoded = scratch
        .get(..written)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(RouteError::EncodedDelimiterOrControl)?;
    classify_decoded_route(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_route_decodes_percent_encoding_before_public_check() {
        assert_eq!(classify_route("/%6detrics"), Ok(RouteClass::InternalOnly));
        assert_eq!(classify_route("/%4detrics"), Ok(RouteClass::InternalOnly));
        assert_eq!(
            classify_route("/%6detrics/prometheus?format=text"),
            Ok(RouteClass::InternalOnly)
        );
        assert_eq!(
            classify_route("/%64ebug/pprof"),
            Ok(RouteClass::InternalOnly)
        );
        assert_eq!(classify_route("/metrics?a=1"), Ok(RouteClass::InternalOnly));
        assert_eq!(
            classify_route("/metrics#frag"),
            Ok(RouteClass::InternalOnly)
        );
        assert_eq!(classify_route("/public/ok?a=1"), Ok(RouteClass::Public));
    }

    #[test]
    fn classify_route_rejects_traversal_and_encoded_delimiters() {
        assert_eq!(
            classify_route("/health/%2e%2e/metrics"),
            Err(RouteError::TraversalSegment)
        );
        assert_eq!(
            classify_route("/health/../metrics"),
            Err(RouteError::TraversalSegment)
        );
        for bad in [
            "/metrics%3Ffoo=1",
            "/metrics%2fsecret",
            "/metrics%5csecret",
            "/metrics%3braw=1",
            "/metrics%20",
            "/metrics ",
            "/%256detrics",
            "/metrics%00",
            "/ｍｅｔｒｉｃｓ",
            "/metrics\u{00a0}",
            "/metrics%c2%a0",
            "/%ef%bd%8detrics",
        ] {
            assert_eq!(
                classify_route(bad),
                Err(RouteError::EncodedDelimiterOrControl),
                "expected classify_route to reject {bad:?}"
            );
        }
    }
}
