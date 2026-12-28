//! تطبيع مفتاح الذاكرة المخبأة وسياسة `Cache-Control`/`Vary` ضد تسميم وخداع التخزين المؤقت.

mod headers;
mod key_format;
mod path;
mod query;

use thiserror::Error;

pub use headers::{CacheVisibility, validate_cache_response_headers};

use key_format::{format_canonical_cache_key, validate_cache_request_head};
use path::{canonicalize_cache_path, reject_cache_deception};
use query::collect_canonical_query_params;

/// السقف الافتراضي لطول مسار الطلب بالبايتات قبل فك الترميز النسبي (4 KiB) لمنع استنزاف الذاكرة.
pub const DEFAULT_MAX_CACHE_PATH_BYTES: usize = 4 * 1024;

/// السقف الافتراضي لطول سلسلة الاستعلام بالبايتات قبل فك الترميز النسبي (16 KiB) لمنع استنزاف الذاكرة.
pub const DEFAULT_MAX_CACHE_QUERY_BYTES: usize = 16 * 1024;

/// السقف الافتراضي لعدد أزواج معاملات الاستعلام المسموح بفحصها في الطلب الواحد.
pub const DEFAULT_MAX_CACHE_QUERY_PAIRS: usize = 1_024;

/// أخطاء سياسة الذاكرة المخبأة (`Web Cache Poisoning` / `Cache Deception`).
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CacheError {
    #[error("web cache poisoning or cache deception vector rejected")]
    CachePolicyViolation,
}

/// وصف طلب HTTP لبناء مفتاح تخزين مؤقت معياري محصَّن.
#[derive(Debug, Clone, Copy)]
pub struct CacheKeyRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub canonical_host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body_len: usize,
    pub headers: &'a [(&'a str, &'a str)],
}

/// مستوى الثقة بالوكيل العكسي عند تطبيع مفتاح التخزين المؤقت.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyTrust {
    /// اتصال مباشر من حافة غير موثوقة: تُرفض ترويسات التسميم غير المفهرَسة (`X-Forwarded-*`، `Forwarded`، ...).
    Untrusted,
    /// اتصال عبر وكيل عكسي موثوق: تُقبل ترويسات الوكيل دون إدخالها في مفتاح التخزين المؤقت المعياري.
    TrustedReverseProxy,
}

/// سياسة تطبيع مفتاح التخزين المؤقت ومنع التسميم والخداع (بحقول خاصة لمنع تجاوز الفشل المغلق).
///
/// محاولة إنشاء السياسة بحقولها مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use level_06_web_security::protocol::{CacheKeyPolicy, ProxyTrust};
///
/// let _raw = CacheKeyPolicy {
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
    /// مستوى الثقة بالوكيل العكسي: عند [`ProxyTrust::Untrusted`] تُرفض ترويسات التسميم غير المفهرَسة.
    proxy_trust: ProxyTrust,
}

impl<'a> CacheKeyPolicy<'a> {
    /// ينشئ سياسة تخزين مؤقت بفشل مغلق لحافة غير موثوقة ([`ProxyTrust::Untrusted`]).
    #[inline]
    pub const fn untrusted_edge(
        allowed_query_params: &'a [&'a str],
        sensitive_prefixes: &'a [&'a str],
    ) -> Self {
        Self {
            allowed_query_params,
            sensitive_prefixes,
            proxy_trust: ProxyTrust::Untrusted,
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

    /// يعيد مستوى الثقة بالوكيل العكسي للقراءة فقط.
    #[inline]
    pub const fn proxy_trust(&self) -> ProxyTrust {
        self.proxy_trust
    }
}

/// يبني مفتاح تخزين مؤقت معياريًا وآمنًا ضد **Cache Poisoning** و **Cache Deception**:
/// 1. يقيّد ذاكرة التخزين المؤقت بالطرق القابلة للتخزين المؤقت (`GET` و `HEAD` فقط) ويرفض الطرق الأخرى و **Fat GET/HEAD**.
/// 2. يرفض الترويسات غير المفهرَسة (`X-Forwarded-Host`, `X-Original-URL`, `X-Forwarded-Scheme`) من عملاء غير موثوقين.
/// 3. يرفض **Path Confusion / Cache Deception** (مثل `/account/settings/nonexistent.css` أو `.css%20` أو `;v=1.js` أو `%2f` على المسارات الحساسة).
/// 4. يرفض **Parameter Cloaking** (`;` داخل الاستعلام مثل `?utm=1;callback=evil`) ويفلتر ويرتّب معاملات السماح فقط.
pub fn canonicalize_cache_key(
    req: &CacheKeyRequest<'_>,
    policy: &CacheKeyPolicy<'_>,
) -> Result<String, CacheError> {
    let head = validate_cache_request_head(req, policy)?;
    let (decoded_path, canonical_path) = canonicalize_cache_path(req.path)?;
    let canonical_path_str: &str = if canonical_path.is_empty() {
        &decoded_path
    } else {
        &canonical_path
    };
    reject_cache_deception(&decoded_path, policy.sensitive_prefixes)?;
    let canonical_params = collect_canonical_query_params(req.query, policy)?;
    Ok(format_canonical_cache_key(
        &head,
        canonical_path_str,
        &canonical_params,
    ))
}
