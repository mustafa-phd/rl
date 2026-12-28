//! تصنيف المسارات العامة والداخلية بعد فك ترميز `%XX` وتطبيع المقاطع (الدرس 6.6).
//!
//! يمنع هذا الحارس تجاوز قوائم الحجب على المسارات الداخلية مثل `/metrics` و`/debug`
//! عبر الترميز النسبي للأحرف (مثل `/%6detrics` أو `/%4detrics`) أو المقاطع النقطية
//! (مثل `/health/%2e%2e/metrics`) أو الفواصل المرمَّزة (`%2f`, `%5c`, `%25`, `%3f`, `%3b`, `%00`).

use thiserror::Error;

use super::encoding::{PercentDecode, decode_percent_into_slice};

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
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// المسار فارغ أو لا يبدأ بـ `/` أو يتجاوز الحد المسموح.
    #[error("request path is empty, missing leading slash, or exceeds maximum length")]
    InvalidPath,
    /// احتوى المسار على بايت تحكم/مسافة أو ترميز `%XX` مشوّه أو مزدوج أو فاصل مرمَّز (`%2f`/`%5c`/`%23`/`%3f`/`%3b`).
    #[error(
        "request path contains forbidden byte, malformed percent-encoding, or encoded delimiter"
    )]
    EncodedDelimiterOrControl,
    /// احتوى المسار على مقطع تنقّل `..` (حرفي أو بعد فك الترميز).
    #[error("request path contains dot-segment traversal")]
    TraversalSegment,
}

/// يصنّف مسار طلب HTTP إلى [`RouteClass::InternalOnly`] أو [`RouteClass::Public`]
/// بعد إزالة الاستعلام والجزء (`?` / `#`)، وفك ترميز `%XX` أحادي الجولة، وتطبيع المقاطع.
///
/// - يرفض المسارات الفارغة أو غير المبدوءة بـ `/` أو الأطول من [`DEFAULT_MAX_ROUTE_PATH_BYTES`].
/// - يرفض البايتات `<= 0x20` أو `0x7F` أو `\` (سواء خامًا أو بعد فك الترميز).
/// - يرفض الترميز المزدوج (`%25`) والفواصل المرمَّزة (`%2f`, `%5c`, `%3f`, `%23`, `%3b`, `%00`).
/// - يرفض مقاطع التنقّل `..` (مثل `/health/%2e%2e/metrics`).
/// - يفحص المسار **بعد** فك الترميز وتطبيع حالة أحرف ASCII؛ لذا فإن `/%6detrics` يُصنَّف
///   [`RouteClass::InternalOnly`] ولا يُمرَّر أبدًا كـ [`RouteClass::Public`].
pub fn classify_route(raw_path: &str) -> Result<RouteClass, RouteError> {
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    if path_only.is_empty()
        || !path_only.starts_with('/')
        || path_only.len() > DEFAULT_MAX_ROUTE_PATH_BYTES
    {
        return Err(RouteError::InvalidPath);
    }

    // فحص الفواصل المحظورة داخل تسلسلات %XX قبل فك الترميز حتى لا يُمرَّر %2f/%5c/%25/%3f/%23/%3b
    let raw_bytes = path_only.as_bytes();
    let mut i = 0;
    while i < raw_bytes.len() {
        let b = raw_bytes[i];
        if b <= 0x20 || b == 0x7F || b == b'\\' {
            return Err(RouteError::EncodedDelimiterOrControl);
        }
        if b == b'%' {
            if i + 2 >= raw_bytes.len() {
                return Err(RouteError::EncodedDelimiterOrControl);
            }
            let Some(hi) = token_primitives::hex_digit_value(raw_bytes[i + 1]) else {
                return Err(RouteError::EncodedDelimiterOrControl);
            };
            let Some(lo) = token_primitives::hex_digit_value(raw_bytes[i + 2]) else {
                return Err(RouteError::EncodedDelimiterOrControl);
            };
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte <= 0x20
                || decoded_byte == 0x7F
                || matches!(decoded_byte, b'%' | b'/' | b'\\' | b'?' | b'#' | b';')
            {
                return Err(RouteError::EncodedDelimiterOrControl);
            }
            i += 3;
        } else {
            i += 1;
        }
    }

    let mut scratch = [0u8; DEFAULT_MAX_ROUTE_PATH_BYTES];
    let decoded = match decode_percent_into_slice(path_only, &mut scratch, |b| {
        b <= 0x20 || b == 0x7F || b == b'\\'
    })
    .ok_or(RouteError::EncodedDelimiterOrControl)?
    {
        PercentDecode::Unchanged(s) => s,
        PercentDecode::Decoded(s) => s,
    };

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
        ] {
            assert_eq!(
                classify_route(bad),
                Err(RouteError::EncodedDelimiterOrControl),
                "expected classify_route to reject {bad:?}"
            );
        }
    }
}
