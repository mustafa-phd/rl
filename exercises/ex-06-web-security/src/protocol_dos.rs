//! # وحدة البروتوكولات و GraphQL والتزامن وحماية DoS وتجاوز الترقيعات (الدروس 6.5 و 6.5ب و 6.5ج و 6.6)
//!
//! تغطي هذه الوحدة 10 ثوابت أمنية أساسية باستخدام `std` إلى جانب `ttl-store` و`zeroize` لحارس الحجز المتكافئ:
//! 1. **حارس SSRF (`is_safe_ssrf_ip`):** منع الشبكات الخاصة و `169.254.169.254` و IPv4-mapped IPv6 و SIIT.
//! 2. **حارس Open Redirect (`validate_safe_redirect`):** صدّ `//evil.com` و `/\evil.com` والترميز النسبي المزدوج.
//! 3. **ميزانية GraphQL (`GraphQlLimits`, `GraphQlStats`, `check_graphql_budget`):** سقف العمق والأسماء المستعارة.
//! 4. **حارس الحجز المتكافئ (`IdempotentReservationGuard`):** منع سباقات التزامن و Limit Overrun.
//! 5. **محلّل الترويسات المحدود بلا `panic!` (`parse_bounded_header`):** منع Unauthenticated API Crash.
//! 6. **حارس قنابل فك الضغط (`check_decompression_budget`):** سقف الحجم المطلق ونسبة التضخّم.
//! 7. **تطبيع المسار ضد Patch Bypass (`is_admin_path`):** تجريد معاملات `;` قبل تطبيع `.`/`..` لصدّ `/public/..;/admin` و `/public/..%3b/admin`.
//! 8. **كشف سجلات CNAME المعلّقة (`detect_dangling_cname`):** منع Subdomain Takeover.
//! 9. **مطبّع مفتاح التخزين المؤقت (`canonicalize_cache_key`):** صدّ `Unkeyed Headers` و `Fat GET/HEAD` و `Parameter Cloaking` و `Web Cache Deception`.
//! 10. **مدقّق ترويسات استجابة التخزين المؤقت (`validate_cache_response_headers`):** تحليل `Cache-Control` وفق `RFC 9111 §5.2` و `Vary` وفق `RFC 9110 §12.5.5`.

mod parsing_cache;
mod ssrf_graphql;

#[cfg(test)]
mod tests_cache;
#[cfg(test)]
mod tests_ssrf;

pub use parsing_cache::{
    CacheError, CacheKeyPolicy, CacheKeyRequest, CacheVisibility, DosError, ProxyTrust,
    canonicalize_cache_key, check_decompression_budget, detect_dangling_cname, is_admin_path,
    parse_bounded_header, validate_cache_response_headers,
};
pub use ssrf_graphql::{
    GraphQlLimits, GraphQlStats, IdempotentReservationGuard, PinnedWebhookTarget, ProtocolError,
    RedirectError, ReservationError, ReservationOutcome, SsrfError, check_graphql_budget,
    is_safe_ssrf_ip, looks_like_legacy_numeric_ipv4, validate_pinned_webhook_target,
    validate_safe_redirect,
};
