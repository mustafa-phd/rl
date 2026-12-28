//! دفاعات البروتوكولات: SSRF، تهريب HTTP، تسميم وخداع التخزين المؤقت، Open Redirect، أمن GraphQL، والتزامن (الدروس 6.5 و 6.5ب و 6.5ج و 6.6).
//!
//! يضمّ هذا النموذج:
//! - [`is_safe_ssrf_ip`] و [`validate_ssrf_socket_addr`]: منع SSRF عبر رفض الشبكات الخاصة،
//!   العنوان الحلقي، بيانات السحابة (`169.254.169.254`)، نطاقات IPv6 المحلية، وعناوين IPv4-mapped IPv6.
//! - [`parse_http1_framing`] و [`ChunkedBodyIter`] و [`ChunkedDecodeLimits`] و [`validate_chunked_body`] و [`validate_h2_downgrade_headers`]:
//!   إنفاذ ثوابت RFC 9112/9113 ضد تهريب طلبات HTTP (`CL.TE`، `TE.CL`، `TE.TE`، و`H2.CL`/`H2.TE`).
//! - [`canonicalize_cache_key`] و [`validate_cache_response_headers`]: مقاومة تسميم وخداع التخزين المؤقت
//!   (الترويسات غير المفهرَسة، Fat GET، إخفاء المعاملات، وخلط المسارات).
//! - [`validate_safe_redirect`]: منع Open Redirect بما فيها `//evil.com` و `/\evil.com` و `/%5cevil.com` و الترميز المزدوج.
//! - [`WebhookVerifier`]: التحقق الإنتاجي من توقيعات `Webhooks` بـ `HMAC-SHA256` المسبوق بالطول
//!   على `(timestamp, nonce, raw_body)` بزمن ثابت مع نافذة حداثة ومخزن `nonce` محدود السعة ضد إعادة التشغيل.
//! - [`check_graphql_budget`] و [`validate_graphql_document`] و [`FieldAuthzPolicy`]:
//!   سقف العمق والأسماء المستعارة والتكلفة، كشف المقاطع الدائرية، تعطيل Introspection، وتفويض الحقول لكل محلّل.
//! - [`IdempotentReservationGuard`] و [`AtomicQuotaGuard`]: حراسة ذرّية بمفتاح تكافؤ وCAS ضد سباقات التزامن.

//!
//! الوحدات الفرعية:
//! - [`ssrf`]: حارس SSRF (`SsrfError`).
//! - [`redirect`]: حارس Open Redirect (`RedirectError`).
//! - [`smuggling`]: إنفاذ تأطير HTTP/1.1 وHTTP/2 ضد التهريب (`SmugglingError`).
//! - [`cache`]: تطبيع مفتاح التخزين المؤقت وسياسة `Cache-Control`/`Vary` (`CacheError`).
//! - [`graphql`]: محلّل وميزانية وتفويض حقول GraphQL (`GraphQlGuardError`).
//! - [`concurrency`]: حراس الحجز الذرّي والحصص (`ReservationError`).
//! - [`webhook`]: التحقق من توقيعات Webhooks ومنع إعادة التشغيل (`WebhookError`).
//! - [`route`]: تصنيف المسارات العامة والداخلية بعد فك الترميز والتطبيع (`RouteClass`, `RouteError`).
//! - [`encoding`]: بدائيات فك ترميز `%XX` المشتركة داخليًا.

pub mod cache;
pub mod concurrency;
pub mod encoding;
pub mod graphql;
pub mod redirect;
pub mod route;
pub mod smuggling;
pub mod ssrf;
pub mod webhook;

use thiserror::Error;

pub use cache::{
    CacheError, CacheKeyPolicy, CacheKeyRequest, CacheVisibility, DEFAULT_MAX_CACHE_PATH_BYTES,
    DEFAULT_MAX_CACHE_QUERY_BYTES, DEFAULT_MAX_CACHE_QUERY_PAIRS, ProxyTrust,
    canonicalize_cache_key, validate_cache_response_headers,
};
pub use concurrency::{
    AtomicQuotaGuard, IdempotentReservationGuard, ReservationError, ReservationOutcome,
};
pub use graphql::{
    ActorContext, ActorRole, AuthIssuer, FieldAuthzPolicy, FieldAuthzRule, FieldSuggestionPolicy,
    GraphQlDocReport, GraphQlGuardError, GraphQlGuardPolicy, GraphQlStats, IntrospectionPolicy,
    SelectionNode, SessionVerifier, check_graphql_budget, detect_cyclic_fragments,
    require_field_scope, sanitize_graphql_error, validate_fragment_graph, validate_graphql_batch,
    validate_graphql_document, validate_graphql_document_with_variables, validate_selection_tree,
};
pub use redirect::{
    DEFAULT_MAX_REDIRECT_TARGET_BYTES, RedirectError, validate_safe_redirect,
    validate_safe_redirect_with_ports,
};
pub use route::{DEFAULT_MAX_ROUTE_PATH_BYTES, RouteClass, RouteError, classify_route};
pub use smuggling::{
    ChunkedBodyIter, ChunkedDecodeLimits, Http1Framing, SmugglingError, parse_http1_framing,
    validate_chunked_body, validate_chunked_body_with_limits, validate_h2_downgrade_headers,
};
pub use ssrf::{
    PinnedWebhookTarget, SsrfError, is_safe_ssrf_ip, looks_like_legacy_numeric_ipv4,
    validate_pinned_webhook_target, validate_ssrf_socket_addr,
};
pub use webhook::{WebhookError, WebhookVerifier};

/// أخطاء أمن البروتوكولات والذاكرة المخبأة و GraphQL والتزامن المجمَّعة عبر `#[from]`.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error(transparent)]
    Ssrf(#[from] SsrfError),
    #[error(transparent)]
    Redirect(#[from] RedirectError),
    #[error(transparent)]
    Smuggling(#[from] SmugglingError),
    #[error(transparent)]
    Cache(#[from] CacheError),
    #[error(transparent)]
    GraphQl(#[from] GraphQlGuardError),
    #[error(transparent)]
    Reservation(#[from] ReservationError),
    #[error(transparent)]
    Webhook(#[from] WebhookError),
    #[error(transparent)]
    Route(#[from] RouteError),
}
