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

/// أخطاء الحماية من `CSRF` وترويسات `Fetch Metadata` و`CORS`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsrfError {
    WeakSecret,
    RngFailed,
    TokenMismatch,
    MalformedToken,
    InvalidSignature,
    FetchMetadataBlocked,
    UntrustedOrigin,
    InsecureCorsWildcardWithCredentials,
    InvalidContentType,
    InvalidSessionId,
}

impl fmt::Display for CsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WeakSecret => f.write_str("CSRF HMAC secret must be at least 32 bytes"),
            Self::RngFailed => f.write_str("random nonce generation failed"),
            Self::TokenMismatch => f.write_str("CSRF token mismatch between cookie and header"),
            Self::MalformedToken => f.write_str("malformed CSRF token"),
            Self::InvalidSignature => f.write_str("CSRF HMAC verification failed"),
            Self::FetchMetadataBlocked => f.write_str("request blocked by Fetch Metadata policy"),
            Self::UntrustedOrigin => f.write_str("missing or untrusted Origin/Referer header"),
            Self::InsecureCorsWildcardWithCredentials => {
                f.write_str("CORS wildcard '*' cannot be combined with allow_credentials=true")
            }
            Self::InvalidContentType => f.write_str("Content-Type must be application/json"),
            Self::InvalidSessionId => {
                f.write_str("CSRF session_id must be non-empty and contain no control characters")
            }
        }
    }
}

impl std::error::Error for CsrfError {}

/// قيّم ما إذا كان الطلب مسموحًا به وفق ترويسات `Fetch Metadata` (`Sec-Fetch-Site` و `Sec-Fetch-Mode`).
///
/// القواعد المطلوبة:
/// - اسمح دائمًا (`Ok(())`) إذا كان `sec_fetch_site` هو `Some("same-origin")`.
/// - إذا كان `sec_fetch_site` هو `Some("none")` (دخول مباشر من شريط العنوان/المفضلة):
///   اسمح **فقط** للطرق الآمنة (`"GET"` أو `"HEAD"` أو `"OPTIONS"`)، وارفض (`Err(CsrfError::FetchMetadataBlocked)`)
///   الطرق المغيِّرة للحالة (`"POST"`/`"PUT"`/`"PATCH"`/`"DELETE"`).
/// - إذا كان `sec_fetch_site` هو `Some("cross-site")` أو `Some("same-site")`:
///   اسمح **فقط** إذا كانت الطريقة آمنة (`"GET"` أو `"HEAD"` أو `"OPTIONS"`) وكان
///   `sec_fetch_mode == Some("navigate")`.
/// - إذا كان `sec_fetch_site` غائبًا (`None`): اسمح بالطرق الآمنة فقط (`GET`/`HEAD`/`OPTIONS`)
///   وارفض الطرق المغيِّرة للحالة (`POST`/`PUT`/`DELETE`/`PATCH`).
/// - أي قيمة أخرى غير معروفة لـ `sec_fetch_site` تُرفض بـ `Err(CsrfError::FetchMetadataBlocked)`.
pub fn verify_fetch_metadata(
    _method: &str,
    _sec_fetch_site: Option<&str>,
    _sec_fetch_mode: Option<&str>,
) -> Result<(), CsrfError> {
    todo!("أكمل verify_fetch_metadata وفق المواصفة")
}

// ============================================================================
// التمرين 2 (درس 6.3): التحقق من سياسة CORS الصارمة
// ============================================================================

/// وضع إرسال بيانات الاعتماد في سياسة `CORS` (`Access-Control-Allow-Credentials`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorsCredentialsMode {
    /// لا يُسمح بإرسال ملفات تعريف الارتباط أو ترويسات المصادقة مع الطلبات العابرة للأصول.
    DisallowCredentials,
    /// يُسمح بإرسال بيانات الاعتماد، ما يحظر تمامًا استخدام الأصل العام `"*"`.
    AllowCredentials,
}

/// يتحقق من أمان تهيئة `CORS` (`Access-Control-Allow-Origin` مع `Access-Control-Allow-Credentials`).
///
/// القواعد المطلوبة:
/// - ارفض (`false`) إذا احتوت قيمة `allow_origin` على أي حرف تحكم (`\r`, `\n`, `\t`, `\0`, `\x7f`, إلخ)
///   حتى في بدايتها أو نهايتها (لحظر حقن CRLF مثل `"https://app.example.com\r\n"` قبل أي تشذيب).
/// - ارفض (`false`) الأصل الفارغ أو المحتوي على مسافات طرفية/داخلية (مثل `" * "` أو `"   "`).
/// - اقبل `"*"` **الحرفية فقط** عندما يكون `credentials == CorsCredentialsMode::DisallowCredentials`،
///   وارفض (`false`) `"*"` عند `credentials == CorsCredentialsMode::AllowCredentials`.
/// - خلاف ذلك، اشترط أن يكون `allow_origin` **أصل HTTP(S) مجردًا وصالحًا** (`http://host[:port]` أو
///   `https://host[:port]`):
///   - ارفض `"null"` (دون حساسية لحالة الأحرف) حتى مع `CorsCredentialsMode::DisallowCredentials`.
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
pub fn validate_cors_policy(_allow_origin: &str, _credentials: CorsCredentialsMode) -> bool {
    todo!("أكمل validate_cors_policy وفق المواصفة")
}

// ============================================================================
// التمرين 3 (درس 6.4): حلّ المسارات الآمن ضد Path Traversal و Zip Slip
// ============================================================================

/// ادمج مسارًا نسبيًا غير موثوق داخل `base_root` مع منع Path Traversal و Zip Slip.
///
/// القواعد المطلوبة:
/// - ارفض (`Err(InjectionError::UnsafePath)`) المسار الفارغ أو الذي يحتوي على أي حرف تحكم (`\0`, `\r`, `\n`, `\x1b`, `\x7f`, إلخ)
///   أو `\` أو يبدأ بـ `/`.
/// - افحص مكوّنات المسار: اقبل المقاطع الطبيعية فقط (بعد التأكد من عدم وجود `:` كبادئة قرص)
///   وتجاهل المجلد الحالي (`.`)، وارفض (`Err(InjectionError::UnsafePath)`) أي صعود للمجلد الأب (`..`) أو مسار جذري أو بادئة قرص.
/// - إذا لم يبقَ أي مكوّن عادي، أعد `Err(InjectionError::UnsafePath)`.
/// - أعد المسار المدموج تحت `base_root` بعد التأكد من بقائه محصورًا داخل `base_root`.
///
/// **تحذير أمني:** التطبيع المعجمي وحده لا يمنع الروابط الرمزية على القرص (`symlinks`) ولا سباقات
/// `TOCTOU` (الإنتاج يتطلب `openat2(RESOLVE_BENEATH)` أو `cap-std`) ولا أسماء أجهزة Windows المحجوزة
/// (`CON`, `NUL`, `COM1`, ...).
pub fn safe_join_relative_path(
    _base_root: &Path,
    _untrusted_rel: &str,
) -> Result<PathBuf, InjectionError> {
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
    /// مسار غير آمن: عبور مجلدات أو مسار مطلق أو بايتات تحكم.
    UnsafePath,
    /// الملف المرفوع فارغ أو يتجاوز الحد الأقصى المسموح به.
    InvalidUploadSize,
    /// الملف يحتوي على وسوم نشطة (`<svg`, `<html`, `<script`, `<?xml`, `<img`) أو معالجات أحداث HTML (`onerror=`, ...) أو حمولة متعددة الأشكال.
    PolyglotRejected,
    /// البايتات السحرية (`Magic Bytes`) لا تطابق `PNG` ولا `JPEG`.
    UnsupportedImageFormat,
    /// أبعاد الصورة تتجاوز الحد الأقصى للبكسلات المسموح بها (`Pixel Flood`).
    ImageDimensionsExceeded,
    /// دفق `JPEG` مشوّه أو غير صالح.
    MalformedJpeg,
}

impl fmt::Display for InjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedSortColumn => f.write_str("unknown or disallowed SQL sort column"),
            Self::DisallowedSortDirection => {
                f.write_str("unknown or disallowed SQL sort direction")
            }
            Self::UnsafePath => {
                f.write_str("unsafe path: traversal, absolute path, or control bytes detected")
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
            Self::ImageDimensionsExceeded => f.write_str(
                "uploaded image dimensions exceed maximum allowed pixel budget (Pixel Flood)",
            ),
            Self::MalformedJpeg => f.write_str("malformed JPEG stream"),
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

    /// يعيد جملة `"ORDER BY <col> <dir>"` ثابتة (`&'static str`) بصفر تخصيص وآمنة تمامًا من حقن SQL.
    pub fn to_sql(self) -> &'static str {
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
#[path = "injection_csrf_tests.rs"]
mod tests;
