//! # مختبر المستوى 5: واجهات الويب ووسيط `tower` و`gRPC-Web` و`GraphQL` وقواعد البيانات الآمنة (`Web & DB`)
//!
//! الهدف: بناء نواة نقية خالية من `unsafe` ومعتمِدة على حزمة `secret-primitives` المحلية (لأغلفة الأسرار `SecretString` و`CtDigest32` وتصفيرها التلقائي عند الإسقاط `ZeroizeOnDrop` ومنع اشتقاق `Clone`/`PartialEq`/`Eq` على تعدادات الأسرار مثل `GatewayAuth`) تُجسّد مبادئ المستوى 5:
//! 1. **التمرين 1 (درس 5.1):** استخراج المعرّف بالأنواع (`parse_user_id`)، الضغط العكسي (`admit_request`)،
//!    محدد التزامن على مستوى الخادم (`ServerConcurrencyLimiter`)، وفحوصات `/healthz` مقابل `/readyz` (`probe_status`).
//! 2. **التمرين 2 (درس 5.1 — الجاهزية السحابية):** حارس الأسرار `EnvSecret::from_non_empty` لرفض القيم الفارغة.
//! 3. **التمرين 3 (درس 5.1ب):** التراجع الأسي الآمن من الفيضان (`backoff_ms`) وسياسة الإعادة للمتكافئ فقط (`retry_idempotent`)،
//!    وطبقة الوسيط الحقيقية (`PrefixLayer` فوق `MiniService`).
//! 4. **التمرين 4 (درس 5.2):** استعلام معلَّم آمن ضد حقن SQL (`PreparedQuery`) وباني `WHERE` (`build_where_filter`)
//!    وربط `INNER JOIN` بـ Hash Join (`hash_inner_join_orders`).
//! 5. **التمرين 5 (درس 5.2):** مجمّع اتصالات محدود السعة بحارس `RAII` (`Pool::acquire` و`PoolGuard` مع التحرير التلقائي عبر `Drop` دون تسريب فتحات عند العودة المبكرة بـ `?` أو الذعر).
//! 6. **التمرين 6 (درس 5.3 — المصادقة والرموز):** قواعد `PKCE S256` (`validate_pkce_verifier` و `verify_pkce_challenge_ct`)،
//!    التحقق من `OIDC` (`validate_oidc_callback`)، حارس ترويسة `JWT` وتثبيت الخوارزمية (`guard_jwt_header`)،
//!    إلغاء/تدوير رموز التحديث مع كشف إعادة الاستخدام (`RefreshTokenStore`)،
//!    قائمة إلغاء `jti` محدودة بـ `TTL` (`JtiRevocationStore`)،
//!    تحديث `JWKS` الديناميكي مع حارس التبريد (`JwksCache`)،
//!    ونمطي `Typestate` المختومَين (`AuthToken<State>` و`SignedAuthToken<State>` ببصمة MAC فوق جميع المطالبات).
//! 7. **التمرين 7 (درس 5.1 — `rest_patterns`):** مخزن `Idempotency-Key` معزول بالمستأجر وتذكرة `RAII` أحادية النقل (`IdempotencyStore` و`IdempotencyLease`) مع التراجع التلقائي عبر `Drop` عند العودة المبكرة بـ `?` أو الذعر، وكشف تعارض الحمولة والطلب الجاري وتقليم `TTL`/السعة،
//!    وفحص `ETag` بوعي علامات الاقتباس وبايتات RFC 9110 `etagc` (`If-None-Match` 304 و`If-Match` 412)، وترقيم المؤشر المحدود (`KeysetCursor`/`paginate_keyset`).
//! 8. **التمرين 8 (درس 5.1ب — `grpc_web`):** ترميز وفك إطارات `gRPC-Web` (`0x00` و`0x80` الطرفي) بحدود `GrpcWebDecodeLimits` (`max_frame_bytes` و`max_frames` و`max_total_bytes`) والتحقق الصارم من مفاتيح `tchar` وقيم التذييلات،
//!    وفحص `Content-Type` وسياسة `CORS` الكاملة (`allow_methods` و`allow_headers` و`expose_headers` ومنع `*` مع بيانات الاعتماد).
//! 9. **التمرين 9 (درس 5.1ج — `graphql_guard`):** حارس `GraphQL` للعمق والأسماء المستعارة والتعقيد الموزون (ورقة: `cost * mult`؛ غير ورقة: `cost + children_cost * mult`) وحجب `Introspection` (مع السماح بـ `__typename`)،
//!    وكشف المقاطع الدائرية وحارس قنابل المقاطع الماسية وسلامة المكدس (`validate_fragment_graph`)، وتفويض الحقول، ومحمّل `DataLoader` (`RequestBatchLoader`).
//! 10. **التمرين 10 (درس 5.3ب — `api_keys`):** تحليل بادئة `sk_live_`/`sk_test_` وأحرف `key_id` وطول السرّ، وبصمة `PAE` المرتبطة بالبادئة،
//!     والتحقق **MAC-first** بزمن ثابت مع خطأ معتم (`InvalidKey`)، وفحص النطاقات والصلاحية وتدوير المفتاحين بلا توقف (`ApiKeyStore`).
//! 11. **التمرين 11 (درس 5.2 — `db_tx`):** ربط معاملات `libsql` الموضعية (`?1`/`?2`) دون دمج نصي (`LibsqlPositionalQuery`)،
//!     والتحقق من ترتيب `PRAGMA busy_timeout` قبل `WAL` ونمذجة `BEGIN IMMEDIATE` مقابل `BEGIN DEFERRED` عبر `LockCoordinator` وحارس `RAII` (`LockGuard`) الذي يحرّر القفل ويرقّي الكاتب التالي في طابور `FIFO` تلقائيًا عبر `Drop`،
//!     وسجل معاملات `ACID` في الذاكرة بالتراجع التلقائي عند الخطأ والإسقاط (`AcidKvLog`/`AcidWriteTx`).
//! 12. **التمرين 12 (درس 5.4 — `web_forms`):** تهريب قوالب HTML التلقائي (`escape_html_text`/`HtmlSafeText`/`render_profile_badge`)،
//!     والتحقق من رفع الملفات بالبايتات السحرية والسقف واسم الملف (`MagicMime`/`UploadGuardPolicy`/`validate_upload_payload`)،
//!     والجلسات الخادمية وتدوير معرّف الجلسة ضد `Session Fixation` (`SessionCookiePolicy`/`ServerSessionStore`).
//! 13. **تدريبات المترجم (`drills/`):** 4 ملفات Rust مستقلّة تفشل عمدًا تحت `rustc --edition 2024 -D warnings`
//!     على فخاخ المستوى 5 (`Sealed Typestate`، `Send + Sync` لحالة الخادم، `Move-Only IdempotencyLease` بالتراجع التلقائي عبر `Drop`، و`for<'r> FromRow<'r>`).
//! 14. **مشروع المرحلة (`milestone`):** بوابة الخدمة والمعاملات المحصَّنة غير المحلولة [`milestone::HardenedGateway`].
//!
//! شغّل الاختبارات من داخل مجلد `exercises/` (أو حدّد وحدة واحدة):
//! ```text
//! cargo test -p ex-05-web-db
//! cargo test -p ex-05-web-db db_tx
//! cargo test -p ex-05-web-db rest_patterns
//! cargo test -p ex-05-web-db grpc_web
//! cargo test -p ex-05-web-db graphql_guard
//! cargo test -p ex-05-web-db api_keys
//! cargo test -p ex-05-web-db web_forms
//! cargo test -p ex-05-web-db milestone
//! cargo test -p ex-05-web-db drills_compile_and_pass
//! ```

#![forbid(unsafe_code)]

pub mod api_keys;
pub mod auth_tokens;
pub mod db_tx;
pub mod graphql_guard;
pub mod grpc_web;
pub mod http_probes;
pub mod milestone;
pub mod pkce_oidc;
pub mod rest_patterns;
pub mod retry;
pub mod sql_pool;
pub mod web_forms;

pub use api_keys::{
    ApiKeyError, ApiKeyRecord, ApiKeyScope, ApiKeyStatus, ApiKeyStore, DEFAULT_MAX_API_KEYS,
    EnvPrefix, IssuedApiKey, MIN_SECRET_CHARS, ParsedApiKey, VerifiedApiKey, ct_digest_eq,
    educational_keyed_digest,
};
pub use auth_tokens::{
    AuthToken, DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, DEFAULT_MAX_JWKS_KEYS,
    DEFAULT_MAX_REFRESH_ENTRIES, DEFAULT_MAX_REVOCATION_ENTRIES, DEFAULT_REFRESH_TOKEN_TTL_SECS,
    JtiRevocationError, JtiRevocationStore, JwksCache, JwksResolveError, JwtHeaderError,
    RefreshTokenStore, RotationError, SUPPORTED_JWKS_ALGORITHMS, SignedAuthToken, SignedTokenError,
    TokenClaims, TokenState, Unverified, Verified, compute_claims_mac, guard_jwt_header,
    validate_safe_kid,
};
pub use db_tx::{
    AcidKvLog, AcidWriteTx, DEFAULT_MAX_ACTIVE_TXS, DEFAULT_MAX_KV_ENTRIES,
    DEFAULT_MAX_WAITING_WRITERS, DbTxError, LibsqlParam, LibsqlPositionalQuery, LockCoordinator,
    LockGuard, PragmaCmd, TxBehavior, TxLockState, WriterLockOutcome, build_libsql_insert_item,
    validate_startup_pragmas,
};
pub use graphql_guard::{
    ActorContext, ActorRole, AuthIssuer, BatchLoaderError, DEFAULT_MAX_CACHE_ENTRIES,
    GraphqlGuardError, QueryGuardConfig, RequestBatchLoader, SelectionNode, SessionVerifier,
    detect_cyclic_fragments, require_field_scope, validate_fragment_graph, validate_selection_tree,
};
pub use grpc_web::{
    GRPC_WEB_DATA_FLAG, GRPC_WEB_TRAILER_FLAG, GrpcWebContentType, GrpcWebCorsPolicy,
    GrpcWebDecodeLimits, GrpcWebError, GrpcWebFrame, decode_grpc_web_frames,
    encode_grpc_web_frames, validate_grpc_web_cors,
};
pub use http_probes::{
    ConcurrencyPermit, EnvSecret, ServerConcurrencyLimiter, admit_request, parse_user_id,
    probe_status,
};
pub use pkce_oidc::{
    OidcAudience, OidcClaims, OidcError, OidcValidationPolicy, PkceError, validate_oidc_callback,
    validate_pkce_verifier, verify_pkce_challenge_ct,
};
pub use rest_patterns::{
    CachedResponse, CursorPage, EntityTag, IdempotencyDecision, IdempotencyLease, IdempotencyStore,
    KeysetCursor, RestPatternError, TimelineEvent, enforce_if_match, is_not_modified,
    paginate_keyset,
};
pub use retry::{EchoService, MiniService, PrefixLayer, RpcError, backoff_ms, retry_idempotent};
pub use sql_pool::{
    CustomerRecord, JoinedOrderRecord, OrderRecord, Pool, PoolError, PoolGuard, PreparedQuery,
    SqlParam, build_where_filter, hash_inner_join_orders,
};
pub use web_forms::{
    CookieSameSite, DEFAULT_MAX_SESSIONS, HtmlSafeText, MAX_UPLOAD_FILENAME_LEN, MagicMime,
    ServerSessionStore, SessionCookiePolicy, SessionStoreError, UploadError, UploadGuardPolicy,
    ValidatedFile, escape_html_text, render_profile_badge, sanitize_upload_filename,
    validate_upload_payload,
};
