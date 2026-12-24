//! # وحدة CSRF و CORS والحقن ورفع الملفات الآمن (الدرسان 6.3 و 6.4)
//!
//! تغطي هذه الوحدة 6 ثوابت أمنية أساسية بصفر تبعيات خارجية (`std` فقط):
//! 1. **سياسة `Fetch Metadata` (`verify_fetch_metadata`):** صدّ طلبات CSRF العابرة للمواقع.
//! 2. **التحقق من سياسة `CORS` (`validate_cors_policy`):** منع الجمع الكارثي بين `*`/`null` و `Allow-Credentials: true`.
//! 3. **حلّ المسارات الآمن (`safe_join_relative_path`):** منع Path Traversal و Zip Slip.
//! 4. **قائمة سماح `ORDER BY` (`SortColumn`, `SortDirection`, `OrderByClause`):** منع حقن SQL في المعرّفات.
//! 5. **ترميز HTML السياقي (`escape_html`):** صدّ حقن `XSS`.
//! 6. **التحقق من `Magic Bytes` للصور (`ImageFormat`, `validate_image_magic_bytes`):** صدّ ملفات SVG/HTML المتنكّرة (Polyglots).

use std::fmt;
use std::path::{Path, PathBuf};

// ============================================================================
// التمرين 1 (درس 6.3): سياسة Fetch Metadata لمقاومة CSRF
// ============================================================================

/// قيّم ما إذا كان الطلب مسموحًا به وفق ترويسات `Fetch Metadata` (`Sec-Fetch-Site` و `Sec-Fetch-Mode`).
///
/// القواعد المطلوبة:
/// - اسمح دائمًا إذا كان `sec_fetch_site` هو `Some("same-origin")`.
/// - إذا كان `sec_fetch_site` هو `Some("none")` (دخول مباشر من شريط العنوان/المفضلة):
///   اسمح **فقط** للطرق الآمنة (`"GET"` أو `"HEAD"` أو `"OPTIONS"`)، وارفض (`false`) الطرق المغيِّرة
///   للحالة (`"POST"`/`"PUT"`/`"PATCH"`/`"DELETE"`) حتى لا يُعامل `Sec-Fetch-Site: none` كتصريح
///   مجاني يتجاوز التحقق الصارم من `Origin`.
/// - إذا كان `sec_fetch_site` هو `Some("cross-site")` أو `Some("same-site")`:
///   اسمح **فقط** إذا كانت الطريقة آمنة (`"GET"` أو `"HEAD"` أو `"OPTIONS"`) وكان
///   `sec_fetch_mode == Some("navigate")`.
/// - إذا كان `sec_fetch_site` غائبًا (`None`): اسمح بالطرق الآمنة فقط (`GET`/`HEAD`/`OPTIONS`)
///   وارفض الطرق المغيِّرة للحالة (`POST`/`PUT`/`DELETE`/`PATCH`).
/// - أي قيمة أخرى غير معروفة لـ `sec_fetch_site` تُرفض (`false`).
pub fn verify_fetch_metadata(
    _method: &str,
    _sec_fetch_site: Option<&str>,
    _sec_fetch_mode: Option<&str>,
) -> bool {
    todo!("أكمل verify_fetch_metadata وفق المواصفة")
}

// ============================================================================
// التمرين 2 (درس 6.3): التحقق من سياسة CORS الصارمة
// ============================================================================

/// يتحقق من أمان تهيئة `CORS` (`Access-Control-Allow-Origin` مع `Access-Control-Allow-Credentials`).
///
/// القواعد المطلوبة:
/// - ارفض (`false`) إذا احتوت قيمة `allow_origin` على أي حرف تحكم (`\r`, `\n`, `\t`, `\0`, `\x7f`, إلخ)
///   حتى في بدايتها أو نهايتها (لحظر حقن CRLF مثل `"https://app.example.com\r\n"` قبل أي تشذيب).
/// - ارفض (`false`) الأصل الفارغ أو المحتوي على مسافات طرفية/داخلية (مثل `" * "` أو `"   "`).
/// - اقبل `"*"` **الحرفية فقط** عندما يكون `allow_credentials == false`،
///   وارفض (`false`) `"*"` عند `allow_credentials == true`.
/// - خلاف ذلك، اشترط أن يكون `allow_origin` **أصل HTTP(S) مجردًا وصالحًا** (`http://host[:port]` أو
///   `https://host[:port]`):
///   - ارفض `"null"` (دون حساسية لحالة الأحرف) حتى مع `allow_credentials == false`.
///   - ارفض المخططات غير HTTP/HTTPS (مثل `"javascript:alert(1)"`).
///   - ارفض تعدد الأصول أو المسافات الداخلية أو الفواصل (مثل `"https://app.example.com, https://evil.com"`).
///   - ارفض أي مسار أو شرطة مائلة ختامية أو استعلام أو مقطع لاحق أو معلومات مستخدم أو شرطة مائلة عكسية
///     (`/` أو `?` أو `#` أو `@` أو `\`) مثل `"https://app.example.com/"` و `"https://app.example.com/path"`
///     و `"https://evil.com@app.example.com"`.
///   - **قواعد المضيف (`host`) والمنفذ:**
///     - اقبل عناوين **IPv6 الحرفية بين قوسين مربعين** (`[ipv6]` أو `[ipv6]:port`) بعد التحقق من صحة
///       العنوان داخل القوسين (مع رفض الأقواس غير المغلقة أو العناوين غير الصالحة أو أي نص زائد بعد `]`).
///     - خلاف ذلك، تحقّق من صحة اسم المضيف وفق **قواعد مقاطع RFC 1035**: طول إجمالي في `1..=253`،
///       بلا نقطة بادئة أو ختامية أو نقطتين متتاليتين (`..`)، وكل مقطع بطول `1..=63` يتكوّن من حروف
///       وأرقام ASCII و `-` فقط دون أن يبدأ أو ينتهي بـ `-`.
///     - تحقّق من أن المنفذ الاختياري عدد عشري قياسي في `1..=65535`
///       (أرقام ASCII فقط بلا أصفار بادئة أو إشارات مثل `:0` أو `:0443` أو `:00080` أو `:+443`).
pub fn validate_cors_policy(_allow_origin: &str, _allow_credentials: bool) -> bool {
    todo!("أكمل validate_cors_policy وفق المواصفة")
}

// ============================================================================
// التمرين 3 (درس 6.4): حلّ المسارات الآمن ضد Path Traversal و Zip Slip
// ============================================================================

/// ادمج مسارًا نسبيًا غير موثوق داخل `base_root` مع منع Path Traversal و Zip Slip.
///
/// القواعد المطلوبة:
/// - ارفض (`None`) المسار الفارغ أو الذي يحتوي على أي حرف تحكم (`\0`, `\r`, `\n`, `\x1b`, `\x7f`, إلخ)
///   أو `\` أو يبدأ بـ `/`.
/// - افحص مكوّنات المسار: اقبل المقاطع الطبيعية فقط (بعد التأكد من عدم وجود `:` كبادئة قرص)
///   وتجاهل المجلد الحالي (`.`)، وارفض (`None`) أي صعود للمجلد الأب (`..`) أو مسار جذري أو بادئة قرص.
/// - إذا لم يبقَ أي مكوّن عادي، أعد `None`.
/// - أعد المسار المدموج تحت `base_root` بعد التأكد من بقائه محصورًا داخل `base_root`.
///
/// **تحذير أمني:** التطبيع المعجمي وحده لا يمنع الروابط الرمزية على القرص (`symlinks`) ولا سباقات
/// `TOCTOU` (الإنتاج يتطلب `openat2(RESOLVE_BENEATH)` أو `cap-std`) ولا أسماء أجهزة Windows المحجوزة
/// (`CON`, `NUL`, `COM1`, ...).
pub fn safe_join_relative_path(_base_root: &Path, _untrusted_rel: &str) -> Option<PathBuf> {
    todo!("أكمل safe_join_relative_path وفق المواصفة")
}

// ============================================================================
// التمرين 4 (درس 6.4): قائمة سماح SQL ORDER BY عبر التعدادات (enum Allowlist)
// ============================================================================

/// أخطاء الحقن ورفع الملفات في وحدة `injection_csrf`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectionError {
    /// عمود الفرز غير موجود في قائمة السماح المغلقة.
    DisallowedSortColumn,
    /// اتجاه الفرز ليس `asc` ولا `desc`.
    DisallowedSortDirection,
    /// الملف المرفوع فارغ أو يتجاوز الحد الأقصى المسموح به.
    InvalidUploadSize,
    /// الملف يحتوي على وسوم نشطة (`<svg`, `<html`, `<script`, `<?xml`, `<img`) أو معالجات أحداث HTML (`onerror=`, ...) أو حمولة متعددة الأشكال.
    PolyglotRejected,
    /// البايتات السحرية (`Magic Bytes`) لا تطابق `PNG` ولا `JPEG`.
    UnsupportedImageFormat,
}

impl fmt::Display for InjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedSortColumn => f.write_str("unknown or disallowed SQL sort column"),
            Self::DisallowedSortDirection => {
                f.write_str("unknown or disallowed SQL sort direction")
            }
            Self::InvalidUploadSize => {
                f.write_str("uploaded file is empty or exceeds maximum allowed size")
            }
            Self::PolyglotRejected => {
                f.write_str("uploaded file contains disallowed markup or polyglot signature")
            }
            Self::UnsupportedImageFormat => {
                f.write_str("uploaded file magic bytes do not match an allowed image format")
            }
        }
    }
}

impl std::error::Error for InjectionError {}

/// قائمة سماح مغلقة لأعمدة الفرز المسموح بها في عبارة `ORDER BY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    CreatedAt,
    UpdatedAt,
    Email,
    InvoiceTotal,
}

impl SortColumn {
    /// يحوّل النص الوارد من المستخدم إلى عمود مسموح حرفيًا (`created_at`, `updated_at`,
    /// `email`, `invoice_total`) أو يعيد `Err(InjectionError::DisallowedSortColumn)`.
    pub fn parse(_input: &str) -> Result<Self, InjectionError> {
        todo!("أكمل SortColumn::parse وفق المواصفة")
    }

    /// يعيد المعرّف الثابت الآمن للدمج في SQL (`"created_at"`, `"updated_at"`, `"email"`, `"invoice_total"`).
    pub fn as_sql_identifier(self) -> &'static str {
        todo!("أكمل SortColumn::as_sql_identifier وفق المواصفة")
    }
}

/// اتجاه الفرز المسموح به في SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

impl SortDirection {
    /// يقبل `"asc"` أو `"desc"` دون حساسية لحالة الأحرف، ويرفض أي قيمة أخرى
    /// بـ `Err(InjectionError::DisallowedSortDirection)`.
    pub fn parse(_input: &str) -> Result<Self, InjectionError> {
        todo!("أكمل SortDirection::parse وفق المواصفة")
    }

    /// يعيد `"ASC"` أو `"DESC"`.
    pub fn as_sql(self) -> &'static str {
        todo!("أكمل SortDirection::as_sql وفق المواصفة")
    }
}

/// عبارة `ORDER BY` مبنية حصريًا من قوائم سماح `enum` لمنع حقن SQL في المعرّفات.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderByClause {
    pub column: SortColumn,
    pub direction: SortDirection,
}

impl OrderByClause {
    /// يتحقق من العمود والاتجاه معًا عبر قائمة السماح المغلقة.
    pub fn parse(_column: &str, _direction: &str) -> Result<Self, InjectionError> {
        todo!("أكمل OrderByClause::parse وفق المواصفة")
    }

    /// يعيد جملة `"ORDER BY <col> <dir>"` آمنة تمامًا من حقن SQL.
    pub fn to_sql(self) -> String {
        todo!("أكمل OrderByClause::to_sql وفق المواصفة")
    }
}

// ============================================================================
// التمرين 5 (درس 6.4): ترميز HTML السياقي ضد XSS
// ============================================================================

/// يرمّز المحارف الخاصة في HTML لمنع حقن الوسوم والخصائص (`XSS`).
///
/// التحويلات المطلوبة بدقة:
/// - `&` -> `&amp;`
/// - `<` -> `&lt;`
/// - `>` -> `&gt;`
/// - `"` -> `&quot;`
/// - `'` -> `&#x27;`
/// - باقي المحارف تُنسخ كما هي دون تعديل.
pub fn escape_html(_input: &str) -> String {
    todo!("أكمل escape_html وفق المواصفة")
}

// ============================================================================
// التمرين 6 (درس 6.4): التحقق من Magic Bytes للصور ورفض Polyglots
// ============================================================================

/// صيغ الصور المسموح برفعها بعد التحقق من `Magic Bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
}

/// يتحقق من ملف صورة مرفوع عبر `Magic Bytes` وسقف الحجم ورفض حمولات SVG/HTML المتنكّرة (`Polyglots`).
///
/// القواعد المطلوبة:
/// 1. إذا كان `bytes.is_empty() || bytes.len() > max_bytes` أعد `Err(InjectionError::InvalidUploadSize)`.
/// 2. افحص كامل المخزن المؤقت (دون حساسية لحالة الأحرف ASCII)؛ إذا احتوى على أي من
///    الوسوم/البادئات الخطرة (`b"<svg"`, `b"<html"`, `b"<script"`, `b"<?xml"`, `b"<img"`, ...)
///    أو على معالج حدث HTML داخل وسم (بعد `<`) مسبوقًا بفاصل سمة (مسافة بيضاء ASCII أو أحد الفواصل
///    غير المسافية `/` أو `"` أو `'`) ومتبوعًا بنمط `on[a-z]+\s*=` (حرفان أبجديان على الأقل بعد `on`
///    مع مسافات ASCII اختيارية قبل `=`) مثل `<x/onload=alert(1)>` و `<x"onfocus=alert(1)>`
///    و `<x'onmouseover=alert(1)>` و `<x onclick =alert(1)>`، أعد `Err(InjectionError::PolyglotRejected)`.
/// 3. إذا بدأ بـ PNG Magic (`b"\x89PNG\r\n\x1a\n"`) أعد `Ok(ImageFormat::Png)`.
/// 4. إذا بدأ بـ JPEG Magic (`&[0xFF, 0xD8, 0xFF]`) أعد `Ok(ImageFormat::Jpeg)`.
/// 5. خلاف ذلك أعد `Err(InjectionError::UnsupportedImageFormat)`.
pub fn validate_image_magic_bytes(
    _bytes: &[u8],
    _max_bytes: usize,
) -> Result<ImageFormat, InjectionError> {
    todo!("أكمل validate_image_magic_bytes وفق المواصفة")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_fetch_metadata() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("injection_csrf.rs"))
            .expect("injection_csrf.rs must parse cleanly");
        ast.assert_non_exhaustive("src/injection_csrf.rs", &["InjectionError"])
            .expect("حارس #[non_exhaustive] على InjectionError");

        assert!(verify_fetch_metadata(
            "POST",
            Some("same-origin"),
            Some("cors")
        ));
        assert!(verify_fetch_metadata("GET", Some("none"), Some("navigate")));
        assert!(verify_fetch_metadata("HEAD", Some("none"), None));
        assert!(verify_fetch_metadata("OPTIONS", Some("none"), None));
        assert!(!verify_fetch_metadata("POST", Some("none"), None));
        assert!(!verify_fetch_metadata("PUT", Some("none"), None));
        assert!(!verify_fetch_metadata("PATCH", Some("none"), None));
        assert!(!verify_fetch_metadata("DELETE", Some("none"), None));
        assert!(verify_fetch_metadata(
            "GET",
            Some("same-site"),
            Some("navigate")
        ));
        assert!(verify_fetch_metadata(
            "HEAD",
            Some("same-site"),
            Some("navigate")
        ));
        assert!(verify_fetch_metadata(
            "OPTIONS",
            Some("same-site"),
            Some("navigate")
        ));
        assert!(verify_fetch_metadata(
            "GET",
            Some("cross-site"),
            Some("navigate")
        ));
        assert!(verify_fetch_metadata(
            "HEAD",
            Some("cross-site"),
            Some("navigate")
        ));
        assert!(verify_fetch_metadata(
            "OPTIONS",
            Some("cross-site"),
            Some("navigate")
        ));
        assert!(!verify_fetch_metadata(
            "POST",
            Some("cross-site"),
            Some("no-cors")
        ));
        assert!(!verify_fetch_metadata(
            "DELETE",
            Some("same-site"),
            Some("cors")
        ));
        assert!(!verify_fetch_metadata(
            "POST",
            Some("same-site"),
            Some("no-cors")
        ));
        assert!(!verify_fetch_metadata(
            "GET",
            Some("same-site"),
            Some("no-cors")
        ));
        assert!(!verify_fetch_metadata(
            "POST",
            Some("same-site"),
            Some("navigate")
        ));
        assert!(!verify_fetch_metadata(
            "GET",
            Some("same-site"),
            Some("cors")
        ));
        assert!(!verify_fetch_metadata(
            "GET",
            Some("cross-site"),
            Some("no-cors")
        ));
        assert!(!verify_fetch_metadata(
            "POST",
            Some("cross-site"),
            Some("navigate")
        ));
        assert!(!verify_fetch_metadata(
            "GET",
            Some("bogus"),
            Some("navigate")
        ));
        assert!(!verify_fetch_metadata("POST", None, None));
        assert!(verify_fetch_metadata("GET", None, None));
        assert!(verify_fetch_metadata("HEAD", None, None));
        assert!(verify_fetch_metadata("OPTIONS", None, None));
    }

    #[test]
    fn test_validate_cors_policy() {
        assert!(validate_cors_policy("https://app.example.com", true));
        assert!(validate_cors_policy("https://app.example.com", false));
        assert!(validate_cors_policy("https://app.example.com:8443", true));
        assert!(validate_cors_policy("http://localhost:3000", false));
        assert!(validate_cors_policy("http://[::1]:3000", false));
        assert!(validate_cors_policy("https://[2001:db8::1]:8443", true));
        assert!(validate_cors_policy("https://[::1]", false));
        assert!(validate_cors_policy("*", false));

        assert!(!validate_cors_policy("*", true));
        assert!(!validate_cors_policy(" * ", true));
        assert!(!validate_cors_policy(" * ", false));
        assert!(!validate_cors_policy("null", true));
        assert!(!validate_cors_policy(" NULL ", true));
        assert!(!validate_cors_policy("null", false));
        assert!(!validate_cors_policy(" NULL ", false));
        assert!(!validate_cors_policy("", false));
        assert!(!validate_cors_policy("   ", true));
        assert!(!validate_cors_policy(
            "https://app.example.com, https://evil.com",
            false
        ));
        assert!(!validate_cors_policy(
            "https://app.example.com, https://evil.com",
            true
        ));
        assert!(!validate_cors_policy("https://app.example.com/path", false));
        assert!(!validate_cors_policy("https://app.example.com/path", true));
        assert!(!validate_cors_policy("javascript:alert(1)", false));
        assert!(!validate_cors_policy("javascript:alert(1)", true));
        assert!(!validate_cors_policy(
            "https://app.example.com\r\nX-Injected: 1",
            false
        ));
        assert!(!validate_cors_policy("https://app.example.com\r\n", false));
        assert!(!validate_cors_policy("https://app.example.com\r\n", true));
        assert!(!validate_cors_policy("\nhttps://app.example.com", false));
        assert!(!validate_cors_policy("https://app.example.com\t", false));

        for bad_origin in [
            " https://app.example.com",
            "https://app.example.com ",
            "https://",
            "http://",
            "https://:443",
            "https://evil.com@app.example.com",
            "https://app.example.com?x=1",
            "https://app.example.com#section",
            "https://app.example.com\\evil.com",
            "https://app.example.com/",
            "https://app.example.com:0",
            "https://app.example.com:0443",
            "https://app.example.com:00080",
            "https://app.example.com:+443",
            "https://app.example.com:65536",
            "https://app.example.com:notaport",
            "https://app.example.com:",
            "https://-bad.example.com",
            "https://bad-.example.com",
            "https://bad..example.com",
            "https://.example.com",
            "https://example.com.",
            "https://bad_host.example.com",
            "https://bad!host.example.com",
            "https://[not-ipv6]:443",
            "https://[::1",
            "https://[::1]extra",
            "https://[::1]:0",
        ] {
            for allow_credentials in [false, true] {
                assert!(
                    !validate_cors_policy(bad_origin, allow_credentials),
                    "must reject invalid CORS origin {bad_origin:?} (allow_credentials={allow_credentials})"
                );
            }
        }

        // حدود RFC 1035: طول المقطع (63 مقابل 64 بايتًا) وطول اسم المضيف الإجمالي (253 مقابل 254 بايتًا)
        let max_label_origin = format!("https://{}.example.com", "a".repeat(63));
        let over_label_origin = format!("https://{}.example.com", "a".repeat(64));
        let max_host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_host.len(), 253);
        let over_host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(over_host.len(), 254);
        let max_host_origin = format!("https://{max_host}");
        let over_host_origin = format!("https://{over_host}");

        for allow_credentials in [false, true] {
            assert!(
                validate_cors_policy(&max_label_origin, allow_credentials),
                "63-byte RFC 1035 label must be accepted (allow_credentials={allow_credentials})"
            );
            assert!(
                !validate_cors_policy(&over_label_origin, allow_credentials),
                "64-byte RFC 1035 label must be rejected (allow_credentials={allow_credentials})"
            );
            assert!(
                validate_cors_policy(&max_host_origin, allow_credentials),
                "253-byte RFC 1035 host must be accepted (allow_credentials={allow_credentials})"
            );
            assert!(
                !validate_cors_policy(&over_host_origin, allow_credentials),
                "254-byte RFC 1035 host must be rejected (allow_credentials={allow_credentials})"
            );
        }
    }

    #[test]
    fn test_safe_join_relative_path() {
        let base = Path::new("/srv/uploads");
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/photo.png"),
            Some(PathBuf::from("/srv/uploads/avatars/u1/photo.png"))
        );
        assert_eq!(
            safe_join_relative_path(base, "./avatars/u1/photo.png"),
            Some(PathBuf::from("/srv/uploads/avatars/u1/photo.png"))
        );
        assert_eq!(safe_join_relative_path(base, "."), None);
        assert_eq!(safe_join_relative_path(base, "./."), None);
        assert_eq!(safe_join_relative_path(base, "C:evil.txt"), None);
        assert_eq!(safe_join_relative_path(base, "../../etc/passwd"), None);
        assert_eq!(
            safe_join_relative_path(base, "avatars/../../etc/passwd"),
            None
        );
        assert_eq!(safe_join_relative_path(base, "/etc/passwd"), None);
        assert_eq!(safe_join_relative_path(base, "a\\..\\b"), None);
        assert_eq!(safe_join_relative_path(base, "pic.png\0.txt"), None);
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/photo\r.png"),
            None
        );
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/photo\n.png"),
            None
        );
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/\x1bphoto.png"),
            None
        );
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/photo\x7f.png"),
            None
        );
        assert_eq!(safe_join_relative_path(base, ""), None);
    }

    #[test]
    fn test_order_by_allowlist() {
        let ok = OrderByClause::parse("created_at", "desc").expect("valid order by");
        assert_eq!(ok.to_sql(), "ORDER BY created_at DESC");

        let ok2 = OrderByClause::parse("invoice_total", "ASC").expect("valid order by");
        assert_eq!(ok2.to_sql(), "ORDER BY invoice_total ASC");

        let ok3 = OrderByClause::parse("updated_at", "asc").expect("valid order by");
        assert_eq!(ok3.to_sql(), "ORDER BY updated_at ASC");

        let ok4 = OrderByClause::parse("email", "DESC").expect("valid order by");
        assert_eq!(ok4.to_sql(), "ORDER BY email DESC");

        assert_eq!(
            OrderByClause::parse("created_at; DROP TABLE users--", "asc"),
            Err(InjectionError::DisallowedSortColumn)
        );
        assert_eq!(
            OrderByClause::parse("email", "ASC; --"),
            Err(InjectionError::DisallowedSortDirection)
        );
    }

    #[test]
    fn test_escape_html() {
        assert_eq!(
            escape_html(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
        );
        assert_eq!(escape_html("safe text 123"), "safe text 123");
        assert_eq!(escape_html("مرحبا & أهلًا"), "مرحبا &amp; أهلًا");
        assert_eq!(escape_html(""), "");
    }

    #[test]
    fn test_validate_image_magic_bytes() {
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        assert_eq!(validate_image_magic_bytes(png, 1024), Ok(ImageFormat::Png));

        let mut png_benign_lt = Vec::from(png.as_slice());
        png_benign_lt.extend_from_slice(b"note: a < b on Monday; version=1");
        assert_eq!(
            validate_image_magic_bytes(&png_benign_lt, 1024),
            Ok(ImageFormat::Png),
            "valid PNG containing benign '<' and non-handler 'on' text must be accepted"
        );

        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        assert_eq!(
            validate_image_magic_bytes(&jpeg, 1024),
            Ok(ImageFormat::Jpeg)
        );

        let mut jpeg_benign_lt = Vec::from(jpeg.as_slice());
        jpeg_benign_lt.extend_from_slice(b"version=1; note: a < b on Monday");
        assert_eq!(
            validate_image_magic_bytes(&jpeg_benign_lt, 1024),
            Ok(ImageFormat::Jpeg),
            "valid JPEG containing benign '<' and non-handler 'on' text must be accepted"
        );

        assert_eq!(
            validate_image_magic_bytes(&[], 1024),
            Err(InjectionError::InvalidUploadSize)
        );
        assert_eq!(
            validate_image_magic_bytes(png, 4),
            Err(InjectionError::InvalidUploadSize)
        );

        let svg_disguised = b"<svg onload=alert(1)></svg>";
        assert_eq!(
            validate_image_magic_bytes(svg_disguised, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        let mut deep_polyglot = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
        deep_polyglot.resize(600, b'A');
        deep_polyglot.extend_from_slice(b"<SCRIPT>alert(1)</SCRIPT>");
        assert_eq!(
            validate_image_magic_bytes(&deep_polyglot, 2048),
            Err(InjectionError::PolyglotRejected)
        );

        let mut html_polyglot = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
        html_polyglot.extend_from_slice(b"<html><body>polyglot</body></html>");
        assert_eq!(
            validate_image_magic_bytes(&html_polyglot, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        let mut xml_polyglot = Vec::from([0xFF, 0xD8, 0xFF, 0xE0].as_slice());
        xml_polyglot.extend_from_slice(b"<?xml version=\"1.0\"?>");
        assert_eq!(
            validate_image_magic_bytes(&xml_polyglot, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        let mut img_tag_polyglot = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
        img_tag_polyglot.extend_from_slice(b"<img src=x onerror=alert(1)>");
        assert_eq!(
            validate_image_magic_bytes(&img_tag_polyglot, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        let mut event_handler_polyglot = Vec::from([0xFF, 0xD8, 0xFF, 0xE0].as_slice());
        event_handler_polyglot.extend_from_slice(b"<details open onerror=alert(1)>");
        assert_eq!(
            validate_image_magic_bytes(&event_handler_polyglot, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        for event_payload in [
            b"<x/onload=alert(1)>".as_slice(),
            b"<x\"onfocus=alert(1)>".as_slice(),
            b"<x'onmouseover=alert(1)>".as_slice(),
            b"<x onclick =alert(1)>".as_slice(),
        ] {
            let mut png_event = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
            png_event.extend_from_slice(event_payload);
            assert_eq!(
                validate_image_magic_bytes(&png_event, 1024),
                Err(InjectionError::PolyglotRejected),
                "must reject PNG event-handler polyglot {:?}",
                String::from_utf8_lossy(event_payload)
            );
        }

        assert_eq!(
            validate_image_magic_bytes(b"GIF89a...", 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );
    }
}
