use std::fmt;

// ============================================================================
// التمرين 5 (درس 6.6): محلّل ترويسات محدود بلا panic! (No-Panic Parsing)
// ============================================================================

/// أخطاء حماية التوافر و DoS في الدرس 6.6.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DosError {
    /// الحزمة أقصر من 4 بايتات (ترويسة مبتورة).
    TruncatedHeader,
    /// الطول المصرَّح به في الترويسة يتجاوز `max_payload`.
    PayloadExceedsLimit,
    /// جسم الحزمة أقصر من الطول المصرَّح به في الترويسة.
    DeclaredLengthOutOfBounds,
    /// حجم المخرجات المفكوك ضغطها يتجاوز السقف المطلق `max_output`.
    OutputExceedsCap,
    /// نسبة التضخّم تتجاوز `max_ratio` (بحساب آمن من الفيض والقصّ العشري مع معاملة المدخل الصفري كمقام مساوٍ لـ `1`).
    RatioExceeded,
}

impl fmt::Display for DosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => f.write_str("truncated header"),
            Self::PayloadExceedsLimit => f.write_str("payload exceeds limit"),
            Self::DeclaredLengthOutOfBounds => f.write_str("declared length out of bounds"),
            Self::OutputExceedsCap => f.write_str("decompressed output exceeds hard cap"),
            Self::RatioExceeded => f.write_str("decompression ratio bomb detected"),
        }
    }
}

impl std::error::Error for DosError {}

/// يحلّل حزمة ثنائية (ترويسة 4 بايتات Big-Endian: `kind: u16` ثم `declared_len: u16`)
/// بصفر نسخ ودون أي `unwrap()` أو فهرسة مباشرة تسبّب `panic!` (`Unauthenticated API Crash`).
///
/// القواعد المطلوبة:
/// - إذا كانت الحزمة أقصر من 4 بايتات أعد `Err(DosError::TruncatedHeader)`.
/// - اقرأ `kind` و `declared_len` بصيغة Big-Endian.
/// - إذا كان `declared_len > max_payload` أعد `Err(DosError::PayloadExceedsLimit)`.
/// - إذا كان جسم الحزمة أقصر من `declared_len` أعد `Err(DosError::DeclaredLengthOutOfBounds)`.
/// - أعد `Ok((kind, payload))` كشريحة مستعارة مباشرةً من `raw`.
pub fn parse_bounded_header(_raw: &[u8], _max_payload: usize) -> Result<(u16, &[u8]), DosError> {
    todo!("أكمل parse_bounded_header وفق المواصفة")
}

// ============================================================================
// التمرين 6 (درس 6.6): حارس قنابل فك الضغط (Zip / Gzip Bomb Guard)
// ============================================================================

/// يفرض سقفًا مطلقًا لحجم المخرجات المفكوك ضغطها وسقفًا لنسبة التضخّم لمنع `Zip/Gzip Bombs`.
///
/// القواعد المطلوبة:
/// - إذا كان `output_bytes > max_output` أعد `Err(DosError::OutputExceedsCap)`.
/// - عامل `compressed_bytes == 0` كمقام مساوٍ لـ `1` (لتفادي القسمة على صفر أو اعتبار النسبة صفرية).
/// - تحقّق من نسبة التضخّم بحساب آمن من الفيض والقصّ العشري (بحيث يُرفض `10_001` عند نسبة `100`
///   لمدخل `100` ولا يحدث فيض على `usize::MAX`)؛ عند التجاوز أعد `Err(DosError::RatioExceeded)`.
/// - خلاف ذلك أعد `Ok(())`.
pub fn check_decompression_budget(
    _compressed_bytes: usize,
    _output_bytes: usize,
    _max_output: usize,
    _max_ratio: usize,
) -> Result<(), DosError> {
    todo!("أكمل check_decompression_budget وفق المواصفة")
}

// ============================================================================
// التمرين 7 (درس 6.6): تطبيع المسار ضد Patch Bypass (بما فيها ; قبل ..)
// ============================================================================

/// يكتشف ما إذا كان المسار المطبَّع يستهدف نطاق `/admin` مع إغلاق متجهات `Patch Bypass`
/// وفق سياسة **الفشل المغلق (`Fail-Closed`)**.
///
/// القواعد المطلوبة (الترتيب حاسم أمنيًا!):
/// 1. أزل الاستعلام والمقطع اللاحق (`?` و `#`) قبل التطبيع.
/// 2. **فشل مغلق (`true`) على أحرف التحكم والبايتات غير الـ ASCII الخام:** إذا احتوى المسار على أي
///    بايت تحكم ASCII أو بايت غير ASCII (`b < 0x20 || b == 0x7f || b >= 0x80`، أي `b < 0x20 || b >= 0x7f`
///    أو `!b.is_ascii()`، مثل `/ｍｅｔｒｉｃｓ` أو `/metrics\u{00a0}`) أعد `true` فورًا.
/// 3. **فشل مغلق (`true`) على الترميز النسبي `%XX` المشوّه:** فكّ `%XX` لجولة واحدة بشكل آمن دون `panic!`،
///    وأعد `true` فورًا عند أي `%` مبتور (مثل `/%`)، أو أرقام غير ست عشرية (مثل `/%ZZ/ok` و `/admin%ZZ`)،
///    أو تسلسل UTF-8 غير صالح (مثل `/%FF` و `/admin%FF`)؛ بينما تُفكّ التسلسلات الصالحة مثل `%61` -> `a`، `%2e` -> `.`، `%3b` -> `;`.
/// 4. **فشل مغلق (`true`) على الترميز متعدد الطبقات:** إذا أدّت الجولة الأولى إلى فك ترميز واحد على الأقل
///    وكانت جولة ثانية ستفك ترميزًا إضافيًا (مثل `/%2561dmin` أو `/%252e%252e/admin`)، أعد `true` فورًا.
/// 5. **فشل مغلق (`true`) على الفواصل وأحرف التحكم والبايتات غير الـ ASCII المفكّكة:** إذا ظهر `?` أو `#`
///    أو أي بايت تحكم ASCII أو بايت غير ASCII (`b < 0x20 || b == 0x7f || b >= 0x80`، أي `!b.is_ascii()`)
///    بعد فك الترميز (مثل `/%3f/../admin`، `/%23/../admin`، `/admin%3fx=1`، `/admin%00`، أو `/metrics%c2%a0`)،
///    أعد `true` فورًا لمنع بتر اجتياز `..` أو حقن البايت الصفري أو تهريب Unicode.
/// 6. قسّم المسار المفكّك على كلٍّ من `'/'` و `'\\'` لصدّ `/admin\users` و `/public\..\admin`، ولكل مقطع:
///    - **أولًا: جرّد معاملات المسار (`;...`) قبل تطبيع مقاطع النقاط `.` و `..`!**
///      *(لماذا؟ لأن `/public/..;/admin` و `/public/..%3b/admin` تتحولان بعد تجريد `;`
///      إلى `..` فتصعدان فوق `public` وتكشفان أن المقطع الجذري هو `admin`!)*
///    - ثانيًا: طبّع المقاطع بإهمال `""` و `"."`، والعودة خطوة عند `".."` دون `panic!`، والاحتفاظ بأي مقطع آخر.
/// 7. أعد `true` إذا كان أول مقطع مطبَّع مطابقًا لـ `"admin"` دون حساسية لحالة الأحرف.
pub fn is_admin_path(_raw_path: &str) -> bool {
    todo!("أكمل is_admin_path وفق المواصفة")
}

// ============================================================================
// التمرين 8 (درس 6.6): كشف سجلات CNAME المعلّقة (Subdomain Takeover)
// ============================================================================

/// يكشف ما إذا كان سجل `CNAME` معلّقًا (يشير إلى مورد سحابي غير نشط ومعرّض لـ `Subdomain Takeover`).
///
/// القواعد المطلوبة:
/// - طبّع أسماء DNS عبر إزالة المسافات الطرفية (`trim()`) وإزالة النقطة الختامية (`trim_end_matches('.')`)
///   والتحويل إلى أحرف ASCII صغيرة (`to_ascii_lowercase()`).
/// - إذا كان `cname_target` بعد التطبيع فارغًا أعد `true` (سجل مشوّه/معلّق).
/// - أعد `true` إذا لم يتطابق `cname_target` المطبَّع مع أي مورد في `active_cloud_resources` بعد تطبيعه،
///   وأعد `false` إذا تطابق مع مورد نشط.
pub fn detect_dangling_cname(_cname_target: &str, _active_cloud_resources: &[&str]) -> bool {
    todo!("أكمل detect_dangling_cname وفق المواصفة")
}

// ============================================================================
// التمرين 9 (درس 6.5ب): مطبّع مفتاح التخزين المؤقت ضد التسميم والخداع (canonicalize_cache_key)
// ============================================================================

/// وصف طلب HTTP لبناء مفتاح تخزين مؤقت معياري محصَّن.
#[derive(Clone, Copy)]
pub struct CacheKeyRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub canonical_host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body_len: usize,
    pub headers: &'a [(&'a str, &'a str)],
}

impl fmt::Debug for CacheKeyRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheKeyRequest")
            .field("method", &self.method)
            .field("scheme", &self.scheme)
            .field("canonical_host", &self.canonical_host)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("body_len", &self.body_len)
            .field("headers", &"[REDACTED]")
            .finish()
    }
}

/// حالة الثقة بالوكيل العكسي عند تطبيع مفتاح التخزين المؤقت.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyTrust {
    /// اتصال مباشر من حافة غير موثوقة: تُرفض ترويسات التسميم غير المفهرَسة (`X-Forwarded-*`, `Forwarded`, ...).
    UntrustedEdge,
    /// اتصال عبر وكيل عكسي موثوق: تُقبل ترويسات الوكيل دون إدخالها في مفتاح التخزين المؤقت المعياري.
    TrustedReverseProxy,
}

/// أخطاء سياسة التخزين المؤقت (`Web Cache Poisoning` / `Web Cache Deception`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheError {
    /// مخالفة سياسة الذاكرة المخبأة أو ترويسة `Cache-Control`/`Vary` غير صالحة.
    CachePolicyViolation,
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CachePolicyViolation => {
                f.write_str("web cache poisoning or cache deception vector rejected")
            }
        }
    }
}

impl std::error::Error for CacheError {}

/// حالة مصادقة/ظهور الاستجابة عند التحقق من ترويستَي `Cache-Control` و `Vary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheVisibility {
    /// استجابة مصادَق عليها تتطلب `no-store` و `private` غير مقيَّدَين معًا.
    Authenticated,
    /// استجابة عامة قابلة للتخزين مع فرض تغطية `Vary`.
    Public,
}

/// سياسة تطبيع مفتاح التخزين المؤقت ومنع التسميم (`Web Cache Poisoning`) والخداع (`Web Cache Deception`)
/// بحقول خاصة لمنع تجاوز الفشل المغلق (`ProxyTrust::UntrustedEdge`).
///
/// محاولة إنشاء السياسة بحقولها مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::protocol_dos::{CacheKeyPolicy, ProxyTrust};
///
/// let _forged = CacheKeyPolicy {
///     allowed_query_params: &["lang"],
///     sensitive_prefixes: &["/account"],
///     proxy_trust: ProxyTrust::TrustedReverseProxy,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheKeyPolicy<'a> {
    /// أسماء معاملات الاستعلام المسموح بدخولها في مفتاح التخزين المؤقت فقط.
    allowed_query_params: &'a [&'a str],
    /// بادئات المسارات الحساسة/المصادَق عليها التي يُمنع خلطها بامتدادات ثابتة (Cache Deception).
    sensitive_prefixes: &'a [&'a str],
    /// حالة الثقة بالوكيل العكسي: عند [`ProxyTrust::UntrustedEdge`] تُرفض ترويسات التسميم غير المفهرَسة.
    proxy_trust: ProxyTrust,
}

impl<'a> CacheKeyPolicy<'a> {
    /// ينشئ سياسة تخزين مؤقت بفشل مغلق لحافة غير موثوقة ([`ProxyTrust::UntrustedEdge`]).
    #[inline]
    pub const fn untrusted_edge(
        allowed_query_params: &'a [&'a str],
        sensitive_prefixes: &'a [&'a str],
    ) -> Self {
        Self {
            allowed_query_params,
            sensitive_prefixes,
            proxy_trust: ProxyTrust::UntrustedEdge,
        }
    }

    /// يضبط مستوى الثقة بالوكيل العكسي صراحةً عبر [`ProxyTrust`].
    #[inline]
    pub const fn with_proxy_trust(mut self, proxy_trust: ProxyTrust) -> Self {
        self.proxy_trust = proxy_trust;
        self
    }

    /// يعيد قائمة معاملات الاستعلام المسموح بها للقراءة فقط.
    #[inline]
    pub const fn allowed_query_params(&self) -> &'a [&'a str] {
        self.allowed_query_params
    }

    /// يعيد قائمة بادئات المسارات الحساسة للقراءة فقط.
    #[inline]
    pub const fn sensitive_prefixes(&self) -> &'a [&'a str] {
        self.sensitive_prefixes
    }

    /// يعيد حالة الثقة بالوكيل العكسي للقراءة فقط.
    #[inline]
    pub const fn proxy_trust(&self) -> ProxyTrust {
        self.proxy_trust
    }
}

/// يبني مفتاح تخزين مؤقت معياريًا مسبوقًا بطريقة HTTP (`GET`/`HEAD`) ويصدّ متجهات **Web Cache Poisoning**
/// و **Web Cache Deception** بـ [`CacheError::CachePolicyViolation`].
///
/// القواعد المطلوبة:
/// 1. **الطرق المسموحة و `Fat GET/HEAD`:** اقبل `GET` و `HEAD` فقط (بعد `to_ascii_uppercase()`)،
///    وارفض أي طريقة أخرى أو أي طلب يحمل `body_len > 0`.
/// 2. **الترويسات غير المفهرَسة (`Unkeyed Headers`):** إذا كان `policy.proxy_trust() == ProxyTrust::UntrustedEdge` ارفض أي ترويسة
///    من القائمة (دون حساسية لحالة الأحرف): `forwarded`، `x-forwarded-host`، `x-forwarded-proto`،
///    `x-forwarded-port`، `x-original-url`، `x-rewrite-url`، `x-forwarded-scheme`، `x-host`،
///    `x-http-method-override`، `x-method-override`.
/// 3. **تطبيع المسار وفك الترميز لطبقة واحدة:**
///    - ارفض المسار الذي لا يبدأ بـ `/` أو يحتوي على `\` أو `#` أو `?` أو `;` أو `//` أو بايتات
///      التحكم أو المسافة ASCII (`b <= 0x20 || b == 0x7f`) أو مقاطع `.`/`..` (بعد تجريد `;`).
///    - فكّ `%XX` لكل مقطع بين `/` لجولة واحدة فقط مع رفض `%` المشوّه أو UTF-8 غير الصالح
///      أو الترميز متعدد الطبقات (مثل `%252ecss` أو `%252F`).
///    - بعد فك الترميز لكل مقطع: ارفض `\` و `#` و `?` و `;` و `//` وبايتات التحكم والمسافة ASCII
///      (`b <= 0x20 || b == 0x7f`) ومقاطع `.`/`..`، وأعد ترميز أي `/` مفكّكة داخل المقطع إلى `%2F`
///      في `canonical_path` (حتى يختلف `%2f` عن `/` الحرفي).
/// 4. **منع `Web Cache Deception`:** لأي بادئة غير فارغة في `policy.sensitive_prefixes()` تطابق المسار
///    إما حرفيًا أو متبوعةً بأحد فواصل حدود البادئة (`/` أو `.` أو `;`) أو الجذر `/` عند تمرير `"/"`:
///    ارفض إذا احتوى المسار المفكّك على `;` أو انتهى (خامًا أو بعد إزالة `/` والمسافات الطرفية)
///    بامتداد ثابت مثل `.css`, `.js`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.svg`, `.ico`, `.woff`,
///    `.woff2`, `.map`.
/// 5. **تطبيع معاملات الاستعلام (`Parameter Cloaking` و `HPP`):**
///    - ارفض `;` أو `#` أو بايتات التحكم في الاستعلام الخام أو بعد فك طبقة واحدة (مع رفض الترميز
///      متعدد الطبقات).
///    - أبقِ فقط المفاتيح الموجودة في `policy.allowed_query_params()` داخل `BTreeMap` (للترتيب الحتمي)،
///      وارفض تكرار أي مفتاح مسموح (`HPP`).
///    - أعد ترميز كل مفتاح وقيمة (`percent-encode` لكل بايت غير `[A-Za-z0-9._~-]`) لمنع تصادم `&`/`=`.
/// 6. أعد `"{METHOD} {scheme}://{host}{canonical_path}"` (مع `?{query}` إذا وُجدت معاملات مسموحة)
///    بعد تحويل `scheme` و `canonical_host` إلى أحرف ASCII صغيرة.
pub fn canonicalize_cache_key(
    _req: &CacheKeyRequest<'_>,
    _policy: &CacheKeyPolicy<'_>,
) -> Result<String, CacheError> {
    todo!("أكمل canonicalize_cache_key وفق المواصفة")
}

// ============================================================================
// التمرين 10 (درس 6.5ب): مدقّق ترويسات استجابة التخزين المؤقت (RFC 9111 §5.2 و RFC 9110 §12.5.5)
// ============================================================================

/// يتحقق من سياسة ترويسات استجابة التخزين المؤقت (`Cache-Control` و `Vary`) ويعيد
/// [`CacheError::CachePolicyViolation`] عند أي مخالفة أو صيغة مشوّهة.
///
/// القواعد المطلوبة:
/// 1. **تحليل `Cache-Control` وفق `RFC 9111 §5.2`** (`cache-directive = token [ "=" ( token / quoted-string ) ]`):
///    - ارفض بايتات التحكم (`(b <= 0x1F && b != b'\t') || b == 0x7F`)؛ اسمح فقط بـ `OWS` (`' '` أو `'\t'`) حول الفواصل.
///    - تتبّع حدود السلاسل المقتبسة (`"..."`) وأزواج الهروب (`\` يليها بايت واحد) حتى لا يُخدَع المحلّل
///      بتوجيهات مهرَّبة داخل اقتباس مثل `no-cache="X-Foo, no-store, private, X-Bar"` أو `x-note="a\\", max-age=0`.
///    - ارفض الاقتباس غير المغلق، و`\` المعلّقة، والمسافات حول `=`، والقيمة الفارغة بعد `=`، والنص الزائد
///      بعد الإغلاق، والفواصل الفارغة/البادئة/الختامية، والرموز غير الصالحة وفق `RFC 9110 §5.6.2`.
/// 2. **تحليل `Vary` وفق `RFC 9110 §12.5.5`** (`Vary = #( "*" / field-name )`):
///    - عند وجود `vary = Some(raw)` (سواء كانت الاستجابة مصادَقًا عليها أم لا): ارفض بايتات التحكم،
///      والعناصر الفارغة أو المحتوية على `OWS` فقط، والفواصل البادئة/الختامية/المتتالية، وأي عنصر
///      ليس `*` ولا رمز HTTP صالحًا.
/// 3. **قواعد الاستجابة المصادَق عليها (`visibility == CacheVisibility::Authenticated`):**
///    - يجب وجود توجيهات غير فارغة تشمل `no-store` و `private` **غير مقيَّدَين بقيمة** (`has_value == false`) معًا.
///    - ارفض أي ظهور لـ `private="..."` (مثل `private="Set-Cookie"`) أو `no-store=...` (حتى مع تكرار غير مقيّد)،
///      وارفض أي ظهور لـ `public` أو `s-maxage` أو `max-age` (بقيمة أو بدون قيمة).
/// 4. **قواعد الاستجابة غير المصادَق عليها (`visibility == CacheVisibility::Public`):**
///    - يجب أن تضم مجموعة رموز `Vary` (دون حساسية لحالة الأحرف) كل ترويسة واردة في `influencing_headers`، أو أن تحتوي على الرمز العام `*` (`Vary: *` أو `Vary: *, Accept-Encoding`) الذي يستوفي جميع الترويسات المؤثّرة وفق `RFC 9110 §12.5.5` و `RFC 9111 §4.1` بعد اجتياز تحليل `Vary` الصارم.
pub fn validate_cache_response_headers(
    _visibility: CacheVisibility,
    _cache_control: Option<&str>,
    _vary: Option<&str>,
    _influencing_headers: &[&str],
) -> Result<(), CacheError> {
    todo!("أكمل validate_cache_response_headers وفق المواصفة")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_key_request_debug_redacts_headers() {
        let req = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/catalog",
            query: Some("lang=ar"),
            body_len: 0,
            headers: &[
                ("Authorization", "Bearer top-secret-jwt"),
                ("Cookie", "session=super-secret-cookie"),
            ],
        };
        let rendered = format!("{req:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("top-secret-jwt"));
        assert!(!rendered.contains("super-secret-cookie"));

        let policy = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account"]);
        assert_eq!(
            canonicalize_cache_key(&req, &policy),
            Ok(String::from("GET https://app.example.com/catalog?lang=ar"))
        );
    }
}
