//! # مختبر المستوى 6: أمن الويب وتطبيقات OWASP بلغة Rust (`Web & AppSec`)
//!
//! يضم هذا المختبر ثلاثة مسارات متكاملة تحت `#![forbid(unsafe_code)]` مع حزمة `secret-primitives` المحلية (لتغليف أسرار مدقّقات كلمة المرور و`OTP` بـ `SecretString` وتصفيرها التلقائي عند الإسقاط `ZeroizeOnDrop`):
//! - **30 تمرينًا أساسيًا** عبر خمس وحدات مركّزة (`auth_access`، `policy`، `modern_auth`، `injection_csrf`، `protocol_dos`) تضم **30 اختبار وحدة** (مع **4 اختبارات** في `milestone::tests::*` بإجمالي **34 اختبار وحدة**).
//! - **4 تدريبات إصلاح أخطاء المترجم والأنماط الأمنية** في مجلد `drills/` بأسلوب Rustlings (يفحصها اختبار
//!   التكامل `drills_compile_and_pass` في `tests/drills.rs`).
//! - **تحدي الإنجاز (`milestone`)** في `src/milestone.rs` لبناء بوابة قبول وسياسة أمنية شاملة
//!   (**4 اختبارات** في `milestone::tests::*`، لتُكمل مع الـ 30 اختبارًا الأساسية إجمالي **34 اختبار وحدة**).
//!
//! الوحدات الخمس الأساسية:
//! 1. **درسا 6.1 و 6.2 (`auth_access`):** المقارنة ثابتة الزمن (`constant_time_eq`)،
//!    تطبيع البريد ضد Pre-Hijacking (`CanonicalEmail`)، آلة حالة `MFA` المغلقة (`AuthSession<State>`)،
//!    عزل المستأجرين ضد BOLA/IDOR (`Role`, `authorize_tenant_resource`)، حجب الأسرار (`Secret<T>`)،
//!    وتعقيم خلايا CSV ضد حقن الصيغ (`sanitize_csv_cell`).
//! 2. **درس 6.2ب (`policy`):** سلطة تفويض غير قابلة للتزوير ([`PolicyAuthority`]) تصدر سمات
//!    موقّعة بـ `HMAC-SHA256` ([`SubjectAttributes`])، مصفوفة قدرات `RBAC` ([`RbacPolicy`])،
//!    تقييم `ABAC` مع قرار خاص الحقول ([`PolicyDecision`])، واجتياز علاقات `ReBAC` المحدود
//!    والمحصّن ضد الحلقات ([`RebacGraph`]).
//! 3. **درسا 6.1ب و 6.1ج (`modern_auth`):** رموز الاسترداد المفصولة بالنطاق بـ `Sealed` (`ScopedToken<S>`،
//!    `RecoveryService`)، مدقّق `WebAuthnVerifier` (الأصل، `rpIdHash` بزمن ثابت، التحدّي لمرة واحدة،
//!    أعلام `UP`/`UV` عبر [`UserVerificationRequirement`]، ربط المالك، وكشف استنساخ `signCount` مع دعم Passkeys المتزامنة `0 -> 0`)،
//!    حارس `TotpReplayGuard`، مخزن `RememberMeStore` وكشف السرقة، وحارس `OAuthMixUpGuard` (`RFC 9207`).
//! 4. **درسا 6.3 و 6.4 (`injection_csrf`):** سياسة `Fetch Metadata` لـ CSRF (`verify_fetch_metadata`)،
//!    التحقق من `CORS` ضد `*`/`null` مع `credentials` (`validate_cors_policy`)، حلّ المسارات الآمن ضد
//!    Path Traversal و Zip Slip (`safe_join_relative_path`)، قائمة سماح `ORDER BY` (`SortColumn`,
//!    `SortDirection`, `OrderByClause`)، ترميز HTML ضد XSS (`escape_html`)، والتحقق من `Magic Bytes`
//!    للصور ضد ملفات Polyglot (`ImageFormat`, `validate_image_magic_bytes`).
//! 5. **دروس 6.5 و 6.5ب و 6.5ج و 6.6 (`protocol_dos`):** حارس `SSRF` (`is_safe_ssrf_ip`، `validate_pinned_webhook_target`، [`PinnedWebhookTarget`])، حارس `Open Redirect`
//!    (`validate_safe_redirect`)، ميزانية `GraphQL` (`check_graphql_budget`)، الحجز الذرّي المتكافئ
//!    (`IdempotentReservationGuard`)، مطبّع مفتاح التخزين المؤقت (`canonicalize_cache_key`)، مدقّق ترويسات استجابة التخزين المؤقت
//!    وفق `RFC 9111 §5.2` (`validate_cache_response_headers` و[`CacheVisibility`])، محلّل الترويسات المحدود بلا `panic!`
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
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security policy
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
pub mod policy;
pub mod protocol_dos;

pub use auth_access::{
    AuthSession, CanonicalEmail, ConstantTimeOtpVerifier, ConstantTimePasswordVerifier, EmailError,
    MfaVerified, MfaVerifier, PasswordVerified, PasswordVerifier, Role, Secret, SessionError,
    SessionState, Unauthenticated, authorize_tenant_resource, constant_time_eq, sanitize_csv_cell,
};
pub use injection_csrf::{
    CorsCredentialsMode, CsrfError, ImageFormat, InjectionError, OrderByClause, SortColumn,
    SortDirection, escape_html, safe_join_relative_path, validate_cors_policy,
    validate_image_magic_bytes, verify_fetch_metadata,
};
pub use modern_auth::{
    AssertionInput, EmailVerifyScope, FLAG_UP, FLAG_UV, INLINE_LABEL_CAP, InlineLabel,
    MAX_TOTP_SKEW_STEPS, OAuthMixUpError, OAuthMixUpGuard, PasskeyStatus, PasskeySyncState,
    PasswordResetScope, RecoveryError, RecoveryService, RememberMeError, RememberMeStore,
    ScopedToken, StoredPasskey, TokenScope, TotpError, TotpMaxSkew, TotpReplayGuard,
    UserVerificationRequirement, WebAuthnError, WebAuthnVerifier,
};
pub use policy::{
    Action, Capability, Classification, EntityRef, EnvironmentAttributes, MfaStatus, NetworkTrust,
    PolicyAuthority, PolicyDecision, PolicyError, PolicyRole, RbacPolicy, RebacGraph, RebacScratch,
    Relation, RelationTuple, ResourceAttributes, ResourceLockState, ScheduleWindow,
    SubjectAttributes, evaluate_abac,
};
pub use protocol_dos::{
    CacheError, CacheKeyPolicy, CacheKeyRequest, CacheVisibility, DosError, GraphQlLimits,
    GraphQlStats, IdempotentReservationGuard, PinnedWebhookTarget, ProxyTrust, RedirectError,
    ReservationError, ReservationOutcome, SsrfError, canonicalize_cache_key,
    check_decompression_budget, check_graphql_budget, detect_dangling_cname, is_admin_path,
    is_safe_ssrf_ip, looks_like_legacy_numeric_ipv4, parse_bounded_header,
    validate_cache_response_headers, validate_pinned_webhook_target, validate_safe_redirect,
};
