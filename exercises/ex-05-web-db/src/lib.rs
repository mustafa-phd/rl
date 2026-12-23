//! # مختبر المستوى 5: واجهات الويب ووسيط `tower` و`gRPC-Web` و`GraphQL` وقواعد البيانات الآمنة (`Web & DB`)
//!
//! الهدف: بناء نواة نقية خالية من `unsafe` وبصفر تبعيات خارجية تُجسّد مبادئ المستوى 5:
//! 1. **التمرين 1 (درس 5.1):** استخراج المعرّف بالأنواع (`parse_user_id`)، الضغط العكسي (`admit_request`)،
//!    وفحوصات `/healthz` مقابل `/readyz` (`probe_status`).
//! 2. **التمرين 2 (درس 5.1 — الجاهزية السحابية):** حارس الأسرار `EnvSecret::from_non_empty` لرفض القيم الفارغة.
//! 3. **التمرين 3 (درس 5.1ب):** التراجع الأسي الآمن من الفيضان (`backoff_ms`) وسياسة الإعادة للمتكافئ فقط (`retry_idempotent`).
//! 4. **التمرين 4 (درس 5.2):** استعلام معلَّم آمن ضد حقن SQL (`PreparedQuery`) وباني `WHERE` (`build_where_filter`).
//! 5. **التمرين 5 (درس 5.2):** مجمّع اتصالات محدود السعة (`Pool::acquire` و `Pool::release`).
//! 6. **التمرين 6 (درس 5.3 — المصادقة والرموز):** قواعد `PKCE S256` (`validate_pkce_verifier` و `verify_pkce_challenge_ct`)،
//!    التحقق من `OIDC` (`validate_oidc_callback`)، حارس ترويسة `JWT` وتثبيت الخوارزمية (`guard_jwt_header`)،
//!    إلغاء/تدوير رموز التحديث مع كشف إعادة الاستخدام (`RefreshTokenStore`)،
//!    قائمة إلغاء `jti` محدودة بـ `TTL` (`JtiRevocationStore`)،
//!    تحديث `JWKS` الديناميكي مع حارس التبريد (`JwksCache`)،
//!    ونمط `Typestate` المختوم (`AuthToken<State>`) بـ `PhantomData<fn() -> State>`.
//! 7. **التمرين 7 (درس 5.1 — `rest_patterns`):** مخزن `Idempotency-Key` معزول بالمستأجر مع كشف تعارض الحمولة والطلب الجاري وتقليم `TTL`/السعة (`IdempotencyStore`)،
//!    وفحص `ETag` بوعي علامات الاقتباس وبايتات RFC 9110 `etagc` (`If-None-Match` 304 و`If-Match` 412)، وترقيم المؤشر المحدود (`KeysetCursor`/`paginate_keyset`).
//! 8. **التمرين 8 (درس 5.1ب — `grpc_web`):** ترميز وفك إطارات `gRPC-Web` (`0x00` و`0x80` الطرفي) بحدود `GrpcWebDecodeLimits` (`max_frame_bytes` و`max_frames` و`max_total_bytes`) والتحقق الصارم من مفاتيح `tchar` وقيم التذييلات،
//!    وفحص `Content-Type` وسياسة `CORS` الكاملة (`allow_methods` و`allow_headers` و`expose_headers` ومنع `*` مع بيانات الاعتماد).
//! 9. **التمرين 9 (درس 5.1ج — `graphql_guard`):** حارس `GraphQL` للعمق والأسماء المستعارة والتعقيد الموزون (ورقة: `cost * mult`؛ غير ورقة: `cost + children_cost * mult`) وحجب `Introspection` (مع السماح بـ `__typename`)،
//!    وكشف المقاطع الدائرية وحارس قنابل المقاطع الماسية وسلامة المكدس (`validate_fragment_graph`)، وتفويض الحقول، ومحمّل `DataLoader` (`RequestBatchLoader`).
//! 10. **التمرين 10 (درس 5.3ب — `api_keys`):** تحليل بادئة `sk_live_`/`sk_test_` وأحرف `key_id` وطول السرّ، وبصمة `PAE` المرتبطة بالبادئة،
//!     والتحقق **MAC-first** بزمن ثابت مع خطأ معتم (`InvalidKey`)، وفحص النطاقات والصلاحية وتدوير المفتاحين بلا توقف (`ApiKeyStore`).
//! 11. **التمرين 11 (درس 5.2 — `db_tx`):** ربط معاملات `libsql` الموضعية (`?1`/`?2`) دون دمج نصي (`LibsqlPositionalQuery`)،
//!     والتحقق من ترتيب `PRAGMA busy_timeout` قبل `WAL` ونمذجة `BEGIN IMMEDIATE` مقابل `BEGIN DEFERRED` (`LockCoordinator`)،
//!     وسجل معاملات `ACID` في الذاكرة بالتراجع التلقائي عند الخطأ والإسقاط (`AcidKvLog`/`AcidWriteTx`).
//! 12. **تدريبات المترجم (`drills/`):** 4 ملفات Rust مستقلّة تفشل عمدًا تحت `rustc --edition 2024 -D warnings`
//!     على فخاخ المستوى 5 (`Sealed Typestate`، `Send + Sync` لحالة الخادم، `Move-Only IdempotencyLease`، و`for<'r> FromRow<'r>`).
//! 13. **مشروع المرحلة (`milestone`):** بوابة الخدمة والمعاملات المحصَّنة غير المحلولة [`milestone::HardenedGateway`].
//!
//! شغّل الاختبارات من داخل مجلد `exercises/` (أو حدّد وحدة واحدة):
//! ```text
//! cargo test -p ex-05-web-db
//! cargo test -p ex-05-web-db db_tx
//! cargo test -p ex-05-web-db rest_patterns
//! cargo test -p ex-05-web-db grpc_web
//! cargo test -p ex-05-web-db graphql_guard
//! cargo test -p ex-05-web-db api_keys
//! cargo test -p ex-05-web-db milestone
//! cargo test -p ex-05-web-db drills_compile_and_pass
//! ```

#![forbid(unsafe_code)]

pub mod api_keys;
pub mod db_tx;
pub mod graphql_guard;
pub mod grpc_web;
pub mod milestone;
pub mod rest_patterns;

pub use api_keys::{
    ApiKeyError, ApiKeyRecord, ApiKeyStore, MIN_SECRET_CHARS, ParsedApiKey, VerifiedApiKey,
    ct_digest_eq, educational_keyed_digest,
};
pub use db_tx::{
    AcidKvLog, AcidWriteTx, DbTxError, LibsqlParam, LibsqlPositionalQuery, LockCoordinator,
    PragmaCmd, TxBehavior, TxLockState, WriterLockOutcome, build_libsql_insert_item,
    validate_startup_pragmas,
};
pub use graphql_guard::{
    GraphqlGuardError, QueryGuardConfig, RequestBatchLoader, SelectionNode,
    detect_cyclic_fragments, require_field_scope, validate_fragment_graph, validate_selection_tree,
};
pub use grpc_web::{
    GRPC_WEB_DATA_FLAG, GRPC_WEB_TRAILER_FLAG, GrpcWebContentType, GrpcWebCorsPolicy,
    GrpcWebDecodeLimits, GrpcWebError, GrpcWebFrame, decode_grpc_web_frames,
    encode_grpc_web_frames, validate_grpc_web_cors,
};
pub use rest_patterns::{
    CachedResponse, CursorPage, EntityTag, IdempotencyDecision, IdempotencyLease, IdempotencyStore,
    KeysetCursor, RestPatternError, TimelineEvent, enforce_if_match, is_not_modified,
    paginate_keyset,
};

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;

// ============================================================================
// التمرين 1 (درس 5.1): استخراج المسار + الضغط العكسي + فحوصات الحياة والجاهزية
// ============================================================================

/// استخرج معرّف المستخدم الرقمي (`u64`) من مسار HTTP بالشكل `"/users/<id>"`.
///
/// - إذا لم يبدأ المسار بالبادئة `"/users/"`، أعد `Err(404)` (مسار غير موجود).
/// - إذا بدأ بها لكن الجزء التالي ليس عددًا صحيحًا غير سالب (`u64`)، أعد `Err(400)` (طلب فاسد).
/// - وإلا أعد `Ok(id)`.
pub fn parse_user_id(_path: &str) -> Result<u64, u16> {
    todo!("implement parse_user_id")
}

/// قرّر رمز حالة HTTP لطلب وارد مع عزل فحص الصحة (`GET /health`) قبل حد التزامن (`Backpressure`).
///
/// لماذا يسبق `GET /health` فحص السعة؟ لأن رفض مسبار الصحة بـ `503` تحت التشبع يدفع
/// Kubernetes لإعادة تشغيل حاوية حيّة لكنها مشغولة، فيُطلق عاصفة `CrashLoopBackOff`
/// (انظر عزل المسابير عبر `Router::merge` في `examples/level-05-web-db/src/web.rs`).
///
/// ترتيب الفحص:
/// 1. **فحص الصحة المعزول:** إذا كان الطلب `("GET", "/health")`، أعد `200` فورًا دون فحص السعة
///    (حتى لو كان `in_flight >= max_concurrent` أو `max_concurrent == 0`).
/// 2. **الضغط العكسي لبقية المسارات:** إذا كان `in_flight >= max_concurrent` (بما في ذلك `max_concurrent == 0`)،
///    ارفض فورًا بـ `503` — يشمل ذلك مسارات العمل والمسارات المجهولة وطلبات غير `GET` على `"/health"`.
/// 3. **توجيه المستخدمين:** إذا كان `method == "GET"` وبدأ `path` بـ `"/users/"`، فاعتمد على `parse_user_id(path)`:
///    أعد `200` عند `Ok(_)` أو رمز الخطأ (`400`) عند `Err(code)`.
/// 4. **غير ذلك:** أي طريقة أو مسار آخر (مثل `POST /health` دون تشبع) يعيد `404`.
pub fn admit_request(_in_flight: usize, _max_concurrent: usize, _method: &str, _path: &str) -> u16 {
    todo!("implement admit_request")
}

/// قيّم فحوصات السحابة القياسية (`/healthz` للحياة مقابل `/readyz` للجاهزية).
///
/// - `"/healthz"` (Liveness): يعيد `200` دائمًا طالما العملية حيّة، حتى لو كانت قاعدة البيانات غير جاهزة.
/// - `"/readyz"` (Readiness): يعيد `200` إذا كان `db_ready == true`، و `503` إذا كان `false`.
/// - أي مسار آخر يعيد `404`.
///
/// لماذا؟ فشل `/healthz` يُعيد تشغيل الحاوية، بينما فشل `/readyz` يُخرجها من موازن الأحمال مؤقتًا دون قتلها.
pub fn probe_status(_path: &str, _db_ready: bool) -> u16 {
    todo!("implement probe_status")
}

// ============================================================================
// التمرين 2 (درس 5.1 — الجاهزية السحابية): حارس الأسرار (`EnvSecret`)
// ============================================================================

/// غلاف محروس لسر محقون من البيئة أو Secret Manager يضمن أن قيمته ليست فارغة ولا مسافات فقط،
/// ويحجب قيمته الخام عند تنسيق `Debug` لمنع تسريب الأسرار في السجلات أو رسائل الذعر،
/// ويحذف `PartialEq`/`Eq` المشتقين قصيري الدائرة ويصفّر المخزن عند الإسقاط (`Drop`).
pub struct EnvSecret(Vec<u8>);

impl Drop for EnvSecret {
    /// تصفير تعليمي بصفر تبعيات لمخزن السرّ عند الإسقاط.
    ///
    /// > **ملاحظة إنتاجية:** `std::hint::black_box` مع حلقة تصفير عادية مسحٌ بأفضل جهد
    /// > مخصّص لهذا التمرين الخالي من التبعيات ولا يصفّر السعة الاحتياطية؛ في الإنتاج استخدم
    /// > `zeroize::ZeroizeOnDrop` / `secret_primitives::SecretString`.
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
        self.0.clear();
    }
}

impl fmt::Debug for EnvSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnvSecret([REDACTED])")
    }
}

impl EnvSecret {
    /// بوابة الإنشاء: ارفض السلسلة الفارغة أو المكوّنة من مسافات بيضاء فقط بإرجاع `None`،
    /// وإلا غلّف القيمة الأصلية داخل `EnvSecret`.
    pub fn from_non_empty(raw: &str) -> Option<Self> {
        // ثابت مكسور عمدًا: يقبل الأسرار الفارغة أو المليئة بالمسافات دون تحقق! أصلحه.
        Some(Self(raw.as_bytes().to_vec()))
    }

    /// طول السر بالبايت.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// يعيد `true` إذا كان المخزن الداخلي فارغًا.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

// ============================================================================
// التمرين 3 (درس 5.1ب): التراجع الأسي الآمن + إعادة المحاولة للمتكافئ فقط
// ============================================================================

/// احسب زمن الانتظار الأسي (`base_ms * 2^attempt`) مقصوصًا بسقف `cap_ms` دون أي فيضان.
///
/// - عند `attempt >= 64` يجب ألّا يحدث `panic!` ولا التفاف؛ يُقَصّ الناتج عند `cap_ms`.
/// - إذا كان `base_ms == 0` فالناتج `0` دائمًا.
pub fn backoff_ms(_attempt: u32, _base_ms: u64, _cap_ms: u64) -> u64 {
    todo!("implement backoff_ms")
}

/// أخطاء استدعاء RPC المبسّطة لتمييز الأعطال المؤقتة عن الدائمة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcError {
    /// عطل مؤقت قابل لإعادة المحاولة للعمليات المتكافئة فقط.
    Unavailable,
    /// مدخلات غير صالحة؛ لا يُعاد أبدًا.
    InvalidArgument,
    /// انتهاء المهلة الكلية؛ لا يُعاد هنا.
    DeadlineExceeded,
}

/// نفّذ العملية `op` مع إعادة المحاولة فقط للطلبات المتكافئة (`idempotent == true`)
/// وعند الخطأ المؤقت (`RpcError::Unavailable`) وبحد أقصى `max_retries` إعادة بعد المحاولة الأولى.
///
/// - إذا كان `idempotent == false` (مثل خصم بطاقة دون مفتاح تكافؤ): نفّذ `op` مرة واحدة فقط ولا تُعِد أبدًا.
/// - إذا أرجعت `op` خطأً غير `RpcError::Unavailable`: أرجعه فورًا دون إعادة.
/// - إذا استمرت `Unavailable`: جرّب حتى `1 + max_retries` استدعاءً إجمالًا ثم أعد `Err(RpcError::Unavailable)`.
pub fn retry_idempotent<T, F>(_idempotent: bool, _max_retries: usize, _op: F) -> Result<T, RpcError>
where
    F: FnMut() -> Result<T, RpcError>,
{
    todo!("implement retry_idempotent")
}

// ============================================================================
// التمرين 4 (درس 5.2): استعلام معلَّم آمن ضد SQL Injection وباني WHERE
// ============================================================================

/// قيمة معامل مربوط (Bound Parameter) مفصول عن نص SQL لمنع الحقن.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlParam {
    /// قيمة نصية مربوطة.
    Text(String),
    /// قيمة عددية مربوطة.
    Int(i64),
}

/// استعلام معلَّم يشترط قالب SQL ثابتًا (`&'static str`) وقت الترجمة لمنع التجميع عبر `format!`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedQuery {
    sql: &'static str,
    params: Vec<SqlParam>,
}

impl PreparedQuery {
    /// أنشئ استعلامًا جديدًا بقالب SQL ثابت (`&'static str`) دون معاملات بعد.
    pub fn new(sql: &'static str) -> Self {
        Self {
            sql,
            params: Vec::new(),
        }
    }

    /// أعد قالب SQL الثابت.
    pub fn sql(&self) -> &'static str {
        self.sql
    }

    /// أعد شريحة المعاملات المربوطة بترتيب إضافتها.
    pub fn params(&self) -> &[SqlParam] {
        &self.params
    }

    /// اربط قيمة نصية (`SqlParam::Text`) كمعامل دون دمجها في قالب SQL.
    pub fn bind_text(self, _value: &str) -> Self {
        todo!("implement PreparedQuery::bind_text")
    }

    /// اربط قيمة عددية (`SqlParam::Int`) كمعامل.
    pub fn bind_int(self, _value: i64) -> Self {
        todo!("implement PreparedQuery::bind_int")
    }
}

/// ابنِ عبارة تصفية `WHERE` معلَّمة بأرقام متسلسلة (`$1` ثم `$2`) دون حقن للقيم في النص.
///
/// - إذا وُجد `min_age`: أضف `SqlParam::Int(age)` والشرط `age >= $<idx>`.
/// - إذا وُجد `role`: أضف `SqlParam::Text(role)` والشرط `role = $<idx>`.
/// - ادمج الشروط بـ `" AND "` مع ترقيم متسلسل يبدأ دائمًا من `$1`؛ وعند غياب الشرطين أعد `(String::new(), Vec::new())`.
pub fn build_where_filter(_min_age: Option<i64>, _role: Option<&str>) -> (String, Vec<SqlParam>) {
    todo!("implement build_where_filter")
}

// ============================================================================
// التمرين 5 (درس 5.2): مجمّع اتصالات محدود السعة (`Pool`)
// ============================================================================

/// خطأ مجمّع الاتصالات عند بلوغ السقف الأقصى.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// جميع الاتصالات المسموح بها قيد الاستخدام حاليًا.
    Exhausted,
}

/// مجمّع اتصالات محدود السعة يحمي قاعدة البيانات من الإغراق تحت الضغط العالي.
#[derive(Debug)]
pub struct Pool {
    active: usize,
    max_connections: usize,
}

impl Pool {
    /// أنشئ مجمّع اتصالات بسقف أقصى `max_connections` وعدد نشط ابتدائي `0`.
    pub fn new(max_connections: usize) -> Self {
        Self {
            active: 0,
            max_connections,
        }
    }

    /// عدد الاتصالات النشطة حاليًا.
    pub const fn active(&self) -> usize {
        self.active
    }

    /// السقف الأقصى للاتصالات المتزامنة.
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// احجز اتصالًا جديدًا من المجمّع.
    ///
    /// - إذا كان `self.active >= self.max_connections` (بما في ذلك سعة `0`)، أعد `Err(PoolError::Exhausted)`.
    /// - وإلا زد `self.active` بمقدار `1` وأعد `Ok(self.active)`.
    pub fn acquire(&mut self) -> Result<usize, PoolError> {
        todo!("implement Pool::acquire")
    }

    /// حرّر اتصالًا عائدًا إلى المجمّع دون خطر فيضان سالب (`underflow`).
    pub fn release(&mut self) {
        todo!("implement Pool::release")
    }
}

// ============================================================================
// التمرين 6 (درس 5.3): المصادقة — PKCE S256 و OIDC وحارس JWT وتدوير/إلغاء الرموز
// ============================================================================

/// أخطاء التحقق من قواعد `code_verifier` في `PKCE S256` (RFC 7636).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkceError {
    /// الطول خارج النطاق القياسي `43..=128` بايت.
    InvalidLength(usize),
    /// حرف خارج مجموعة أحرف `unreserved` المسموحة (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
    DisallowedByte(u8),
}

/// تحقّق من التزام `code_verifier` بقواعد RFC 7636:
///
/// - يجب أن يقع الطول بالبايت ضمن النطاق `43..=128` شاملةً؛ وإلا أعد `InvalidLength(len)`.
/// - يجب أن ينتمي كل بايت إلى مجموعة أحرف `unreserved` (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`)؛
///   وإلا أعد `DisallowedByte(byte)` لأول بايت مخالف.
pub fn validate_pkce_verifier(_verifier: &str) -> Result<(), PkceError> {
    todo!("implement validate_pkce_verifier")
}

/// قارن تحدي `PKCE S256` المتوقّع مع المشتق بزمن ثابت (دون خروج مبكر عند تطابق الطول).
///
/// - إذا اختلف الطول أو كانت أي سلسلة فارغة، أعد `false`.
/// - قارن جميع البايتات دون خروج مبكر.
///
/// > **ملاحظة أمنية مهمة:** المقارنة اليدوية هنا مخصّصة لهذا التمرين الخالي من التبعيات فقط؛
/// > قد يُحسّن مترجم LLVM الحلقة اليدوية إلى خروج مبكر (`early exit`) يكسر ثبات الزمن،
/// > بينما يجب في الشيفرة الإنتاجية استخدام `subtle::ConstantTimeEq` (كما في `examples/level-05-web-db/src/auth.rs`).
pub fn verify_pkce_challenge_ct(_expected_b64: &str, _derived_b64: &str) -> bool {
    todo!("implement verify_pkce_challenge_ct")
}

/// مطالبة الجمهور (`aud`) في `OIDC ID Token` وفق RFC 7519 §4.1.3: نص مفرد أو قائمة نصوص.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcAudience {
    Single(String),
    Multiple(Vec<String>),
}

impl OidcAudience {
    /// يعيد `true` إذا كانت مطالبة الجمهور تحتوي على `expected` حرفيًا.
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(aud) => aud == expected,
            Self::Multiple(auds) => auds.iter().any(|aud| aud == expected),
        }
    }

    /// عدد الجماهير المُعلَنة في المطالبة.
    pub fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(auds) => auds.len(),
        }
    }

    /// يعيد `true` إذا كانت مطالبة الجمهور فارغة.
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Single(aud) => aud.is_empty(),
            Self::Multiple(auds) => auds.is_empty(),
        }
    }
}

impl From<&str> for OidcAudience {
    fn from(value: &str) -> Self {
        Self::Single(value.to_string())
    }
}

impl From<String> for OidcAudience {
    fn from(value: String) -> Self {
        Self::Single(value)
    }
}

impl From<Vec<String>> for OidcAudience {
    fn from(value: Vec<String>) -> Self {
        Self::Multiple(value)
    }
}

/// مطالبات رمز الهوية `OIDC ID Token` المبسّطة (مع دعم `aud` المتعدد ومطالبة `azp` وفق OIDC Core §3.1.3.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcClaims {
    pub iss: String,
    pub aud: OidcAudience,
    pub azp: Option<String>,
    pub nonce: String,
    pub iat: Option<u64>,
    pub exp: u64,
    pub nbf: Option<u64>,
}

/// سياسة التحقق الحتمية لمطالبات رد نداء `OIDC` (مطابقة لـ OIDC Core §3.1.3.7 و`token-primitives`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcValidationPolicy {
    pub expected_state: String,
    pub expected_nonce: String,
    pub expected_iss: String,
    pub expected_aud: String,
    /// الطرف المفوَّض المتوقّع (`azp`) عند تعدد الجماهير؛ إن كان `None` يُفترض أنه `expected_aud`.
    pub expected_azp: Option<String>,
    pub now_unix: u64,
    /// هامش انحراف الساعة المسموح به بالثواني (يجب ألّا يتجاوز `DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
    pub leeway_secs: u64,
    /// السقف الأقصى المسموح به لعمر الرمز بالثواني (افتراضيًا `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`).
    pub max_token_age_secs: u64,
}

impl OidcValidationPolicy {
    /// ينشئ سياسة تحقق `OIDC` بالقيم الافتراضية الآمنة (`expected_azp: None`، `leeway_secs: 0`،
    /// و`max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS`).
    pub fn new(
        expected_state: impl Into<String>,
        expected_nonce: impl Into<String>,
        expected_iss: impl Into<String>,
        expected_aud: impl Into<String>,
        now_unix: u64,
    ) -> Self {
        Self {
            expected_state: expected_state.into(),
            expected_nonce: expected_nonce.into(),
            expected_iss: expected_iss.into(),
            expected_aud: expected_aud.into(),
            expected_azp: None,
            now_unix,
            leeway_secs: 0,
            max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        }
    }
}

/// أخطاء التحقق من رد نداء `OIDC` ومطالبات الهوية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcError {
    /// غياب أو عدم تطابق `state` (مؤشر لهجوم Login CSRF).
    StateMismatch,
    /// غياب أو عدم تطابق `nonce` (مؤشر لهجوم إعادة استخدام رمز الهوية).
    NonceMismatch,
    /// المُصدِر `iss` غير مطابق للمتوقّع.
    IssuerMismatch,
    /// الجمهور `aud` غير مطابق للعميل المتوقّع.
    AudienceMismatch,
    /// رمز متعدد الجماهير (`aud.len() > 1`) يفتقر إلى مطالبة الطرف المفوَّض `azp` (OIDC Core §3.1.3.7).
    MissingAuthorizedParty,
    /// مطالبة الطرف المفوَّض `azp` لا تطابق العميل المتوقّع (`expected_azp.unwrap_or(expected_aud)`).
    InvalidAuthorizedParty,
    /// هامش انحراف الساعة `leeway_secs` يتجاوز السقف القياسي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
    ExcessiveLeeway,
    /// نافذة زمنية فارغة أو معكوسة (`nbf >= exp`).
    InvalidTimeWindow,
    /// طابع الإصدار `iat` غير صالح (`iat >= exp` أو `iat > now_unix.saturating_add(leeway_secs)`).
    InvalidIssuedAt,
    /// انتهت صلاحية الرمز (`now_unix >= exp.saturating_add(leeway_secs)`).
    Expired,
    /// الرمز غير صالح بعد (`now_unix.saturating_add(leeway_secs) < nbf`).
    NotYetValid,
    /// تجاوز عمر الرمز أو المدة المتبقية سقف `max_token_age_secs`.
    TokenLifetimeExceeded,
}

/// تحقّق من ثوابت رد نداء `OIDC` وفق OIDC Core 1.0 §3.1.3.7 و`token-primitives` بالترتيب التالي:
///
/// 1. ارفض `state` الفارغ أو غير المطابق (`policy.expected_state != received_state`) بـ `Err(OidcError::StateMismatch)`.
/// 2. ارفض `nonce` الفارغ أو غير المطابق (`policy.expected_nonce != claims.nonce`) بـ `Err(OidcError::NonceMismatch)`.
/// 3. ارفض `claims.iss != policy.expected_iss` بـ `Err(OidcError::IssuerMismatch)`.
/// 4. ارفض `!claims.aud.contains(&policy.expected_aud)` بـ `Err(OidcError::AudienceMismatch)`.
/// 5. **الطرف المفوَّض `azp` (OIDC Core §3.1.3.7):** حدّد `effective_azp = policy.expected_azp.as_deref().unwrap_or(&policy.expected_aud)`:
///    - إذا كان `claims.aud.len() > 1`: يجب وجود `claims.azp` (وإلا `MissingAuthorizedParty`) ومطابقته لـ `effective_azp` (وإلا `InvalidAuthorizedParty`).
///    - إذا كان `claims.aud.len() <= 1` ووُجد `claims.azp = Some(azp)`: يجب مطابقته لـ `effective_azp` (وإلا `InvalidAuthorizedParty`).
/// 6. **الحدود الزمنية وسقف العمر الثلاثي (بحسابات مشبعة دون فيضان):**
///    - ارفض `policy.leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS` بـ `Err(OidcError::ExcessiveLeeway)`.
///    - إذا وُجد `claims.nbf = Some(nbf)` وكان `nbf >= claims.exp`، أعد `Err(OidcError::InvalidTimeWindow)`.
///    - إذا وُجد `claims.iat = Some(iat)` وكان `iat >= claims.exp || iat > policy.now_unix.saturating_add(policy.leeway_secs)`، أعد `Err(OidcError::InvalidIssuedAt)`.
///    - ارفض `policy.now_unix >= claims.exp.saturating_add(policy.leeway_secs)` بـ `Err(OidcError::Expired)`.
///    - إذا وُجد `claims.nbf = Some(nbf)` وكان `policy.now_unix.saturating_add(policy.leeway_secs) < nbf`، أعد `Err(OidcError::NotYetValid)`.
///    - افرض سقف العمر `policy.max_token_age_secs` (افتراضيًا `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`):
///      - عند `claims.iat = Some(iat)`: ارفض `claims.exp.saturating_sub(iat) > policy.max_token_age_secs` أو
///        `policy.now_unix.saturating_sub(iat) > policy.max_token_age_secs` بـ `Err(OidcError::TokenLifetimeExceeded)`.
///      - عند `claims.iat = None`: ارفض `claims.exp.saturating_sub(policy.now_unix) > policy.max_token_age_secs` بـ `Err(OidcError::TokenLifetimeExceeded)`.
pub fn validate_oidc_callback(
    _received_state: &str,
    _claims: &OidcClaims,
    _policy: &OidcValidationPolicy,
) -> Result<(), OidcError> {
    todo!("implement validate_oidc_callback")
}

/// أخطاء حارس ترويسة `JWT` قبل التحقق من التوقيع.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtHeaderError {
    /// محاولة استخدام `alg: none` (بأي حالة أحرف أو مسافات محيطة مثل `"none"` أو `"None"` أو `" none "`).
    AlgNoneRejected,
    /// الخوارزمية المعلنة في الترويسة لا تطابق الخوارزمية المثبّتة (`pinned_alg`).
    AlgorithmMismatch,
    /// غياب معرّف المفتاح `kid` أو عدم أمانه (`validate_safe_kid`) أو عدم وجوده ضمن قائمة المفاتيح المسموحة (`allowed_kids`).
    InvalidKeyId,
}

/// حارس صارم لترويسة `JWT` يمنع هجمات خلط الخوارزميات (`Algorithm Confusion`) و `alg: none` وحقن `kid`:
///
/// 1. ارفض `"none"` بأي حالة أحرف وبعد قصّ المسافات المحيطة بخطأ `AlgNoneRejected`.
/// 2. ارفض أي خوارزمية لا تطابق `pinned_alg` حرفيًا بخطأ `AlgorithmMismatch`.
/// 3. ارفض غياب `kid` أو فشله في قواعد الأمان ([`validate_safe_kid`]) أو عدم وجوده ضمن `allowed_kids` بخطأ `InvalidKeyId`.
/// 4. وإلا أعد `Ok(())`.
pub fn guard_jwt_header(
    _alg: &str,
    _pinned_alg: &str,
    _kid: Option<&str>,
    _allowed_kids: &[&str],
) -> Result<(), JwtHeaderError> {
    todo!("implement guard_jwt_header")
}

/// أخطاء تدوير وإلغاء رموز التحديث (`Refresh Token Rotation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationError {
    /// معرّف الرمز غير معروف في المخزن.
    UnknownToken,
    /// الرمز ملغًى مسبقًا.
    Revoked,
    /// اكتُشفت إعادة استخدام رمز مُدوَّر سابقًا؛ يجب إلغاء العائلة كاملة فورًا.
    TokenReuseDetected,
}

/// مخزن في الذاكرة لتتبع عائلات رموز التحديث (`Refresh Token`) وإلغائها وكشف إعادة الاستخدام.
#[derive(Debug, Default)]
pub struct RefreshTokenStore {
    /// الخريطة: `family_id -> active_jti` للرمز النشط حاليًا في كل عائلة.
    active_by_family: HashMap<String, String>,
    /// الخريطة: `jti -> family_id` لجميع الرموز الصادرة (النشطة والقديمة).
    jti_to_family: HashMap<String, String>,
    /// مجموعة `jti` الملغاة صراحةً.
    revoked_jtis: HashSet<String>,
    /// مجموعة العائلات الملغاة بالكامل بعد كشف إعادة الاستخدام.
    revoked_families: HashSet<String>,
}

impl RefreshTokenStore {
    /// ينشئ مخزنًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يُصدر رمز تحديث ابتدائيًا (`initial_jti`) لعائلة جلسة جديدة (`family_id`).
    pub fn issue_family(&mut self, family_id: &str, initial_jti: &str) {
        self.active_by_family
            .insert(family_id.to_string(), initial_jti.to_string());
        self.jti_to_family
            .insert(initial_jti.to_string(), family_id.to_string());
    }

    /// يلغي معرّف رمز واحد (`jti`) صراحةً.
    pub fn revoke_jti(&mut self, _jti: &str) {
        todo!("implement RefreshTokenStore::revoke_jti")
    }

    /// يعيد `true` إذا كان `jti` ملغًى صراحةً أو كانت عائلته ملغاة.
    pub fn is_revoked(&self, _jti: &str) -> bool {
        todo!("implement RefreshTokenStore::is_revoked")
    }

    /// يدوّر رمز تحديث نشطًا (`presented_jti`) إلى `next_jti` مع كشف إعادة الاستخدام:
    ///
    /// 1. إذا لم يكن `presented_jti` مسجّلًا في `jti_to_family`، أعد `Err(RotationError::UnknownToken)`.
    /// 2. إذا كان `presented_jti` ملغًى صراحةً أو كانت عائلته ضمن `revoked_families`، أعد `Err(RotationError::Revoked)`.
    /// 3. إذا لم يطابق `presented_jti` الرمز النشط حاليًا لتلك العائلة (`active_by_family`), فهذه محاولة
    ///    إعادة استخدام (`Reuse`): أضف العائلة إلى `revoked_families` وأعد `Err(RotationError::TokenReuseDetected)`.
    /// 4. وإلا حدّث الرمز النشط للعائلة إلى `next_jti`، وسجّل `next_jti -> family_id`، وأعد `Ok(())`.
    pub fn rotate(&mut self, _presented_jti: &str, _next_jti: &str) -> Result<(), RotationError> {
        let _ = (
            &self.active_by_family,
            &self.jti_to_family,
            &self.revoked_jtis,
            &self.revoked_families,
        );
        todo!("implement RefreshTokenStore::rotate")
    }
}

/// أخطاء فحص قائمة إلغاء `jti` المحدودة بـ `TTL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JtiRevocationError {
    /// غياب معرّف `jti` أو كونه فارغًا/مسافات فقط (فشل مغلق عند تفعيل فحص الإلغاء).
    MissingJti,
    /// الرمز مُدرَج في قائمة الإلغاء ولم ينتهِ قيده بعد.
    Revoked,
    /// هامش الاحتفاظ في المخزن (`store_leeway_secs`) أصغر من هامش سياسة التحقق (`policy_leeway_secs`) — فشل مغلق قبل فحص الإلغاء.
    LeewayMismatch {
        store_leeway_secs: u64,
        policy_leeway_secs: u64,
    },
}

/// السقف الأقصى الافتراضي لهامش انحراف الساعة المضاف لقائمة إلغاء `jti` وتحقق `OIDC` (30 ثانية).
pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;

/// السقف الأقصى الافتراضي الموحّد لعمر رمز `JWT`/`OIDC` بالثواني (3600 ثانية = ساعة واحدة).
pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;

/// مخزن في الذاكرة لإلغاء رموز الوصول (`jti` Denylist) مع وقت انتهاء شامل لهامش الساعة (`TTL + leeway`) وتقليم دوري.
#[derive(Debug)]
pub struct JtiRevocationStore {
    /// الخريطة: `jti -> retain_until_unix` (`expires_at_unix.saturating_add(max_leeway_secs)`).
    entries: HashMap<String, u64>,
    /// هامش انحراف الساعة المضاف تلقائيًا لحماية نافذة الإلغاء من بعث الرموز الملغاة.
    max_leeway_secs: u64,
}

impl Default for JtiRevocationStore {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        }
    }
}

impl JtiRevocationStore {
    /// ينشئ مخزن إلغاء فارغًا بهامش الاحتفاظ الافتراضي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ مخزن إلغاء فارغًا بهامش مخصّص لا يتجاوز `DEFAULT_JWT_MAX_LEEWAY_SECS` (يعيد `None` إذا تجاوز السقف).
    pub fn with_max_leeway(max_leeway_secs: u64) -> Option<Self> {
        if max_leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS {
            return None;
        }
        Some(Self {
            entries: HashMap::new(),
            max_leeway_secs,
        })
    }

    /// يعيد هامش الاحتفاظ بالثواني المضاف لقيود `revoke_until`.
    pub fn max_leeway_secs(&self) -> u64 {
        self.max_leeway_secs
    }

    /// عدد القيود المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// يُلغي `jti` حتى `retain_until_unix = expires_at_unix.saturating_add(self.max_leeway_secs)`
    /// (إذا وُجد قيد سابق يُحتفَظ بوقت الاحتفاظ الأطول) حتى لا يُبعَث الرمز أثناء نافذة هامش الساعة.
    pub fn revoke_until(&mut self, _jti: &str, _expires_at_unix: u64) {
        let _ = (&self.entries, self.max_leeway_secs);
        todo!("implement JtiRevocationStore::revoke_until")
    }

    /// يتحقق مما إذا كان `jti` مسموحًا به عند `now_unix` مع سياسة هامش ساعة `policy_leeway_secs` بفشل مغلق (`Fail-Closed`):
    ///
    /// 1. إذا كان هامش الاحتفاظ في المخزن أصغر من `policy_leeway_secs`، أعد فورًا `LeewayMismatch`
    ///    **قبل** فحص `jti` أو الاستعلام في المخزن.
    /// 2. إذا كان `jti` فارغًا أو مسافات بيضاء فقط، أعد `MissingJti`.
    /// 3. أزِح الوقت الحالي للخلف بمقدار `policy_leeway_secs` بحساب مشبَع دون فيضان سالب؛
    ///    إذا وُجد قيد للـ `jti` ولم ينقضِ موعد احتفاظه بعد، أعد `Revoked`.
    /// 4. وإلا أعد `Ok(())`.
    pub fn check_allowed(
        &self,
        _jti: &str,
        _now_unix: u64,
        _policy_leeway_secs: u64,
    ) -> Result<(), JtiRevocationError> {
        let _ = (&self.entries, self.max_leeway_secs);
        todo!("implement JtiRevocationStore::check_allowed")
    }

    /// يقلّم القيود التي انقضت نافذة الاحتفاظ بها (`retain_until_unix <= now_unix`) ويعيد عدد القيود المُزالة.
    ///
    /// لا يجوز حذف القيد عند `expires_at_unix` وحده ما دام ضمن نافذة `max_leeway_secs`.
    pub fn prune_expired(&mut self, _now_unix: u64) -> usize {
        let _ = (&self.entries, self.max_leeway_secs);
        todo!("implement JtiRevocationStore::prune_expired")
    }
}

/// قائمة الخوارزميات المسموحة مسبقًا لمفاتيح `JWKS` غير المتماثلة قبل أي بحث في الكاش أو تحديث.
pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];

/// أخطاء حلّ مفاتيح `JWKS` مع التحديث الديناميكي وحارس التبريد.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksResolveError {
    /// الخوارزمية المعلنة في الترويسة (`header_alg`) أو داخل مدخل `JWKS` غير مدرجة في `SUPPORTED_JWKS_ALGORITHMS`.
    UnsupportedAlgorithm,
    /// معرّف المفتاح `kid` يحتوي محارف أو مسارات غير آمنة أو يتجاوز 128 بايت.
    UnsafeKeyId,
    /// معرّف المفتاح `kid` غير موجود حتى بعد محاولة التحديث أو أثناء فترة التبريد.
    UnknownKeyId,
    /// خوارزمية الترويسة (`alg`) لا تطابق الخوارزمية المثبّتة للمفتاح داخل `JWKS`.
    AlgorithmMismatch,
    /// فشل جلب مفاتيح `JWKS` من المصدر.
    RefreshFailed,
    /// عادت قائمة مفاتيح `JWKS` فارغة (`[]`)، فتُرفض دون مسح الكاش الصالح.
    EmptyJwks,
    /// تحتوي استجابة `JWKS` أو الطلب على معرّف `kid` فارغ، فيُرفض دون مسح الكاش الصالح.
    EmptyKeyId,
    /// تحتوي استجابة `JWKS` أو المفاتيح المبدئية على معرّف `kid` مكرر، فتُرفض دون مسح الكاش الصالح.
    DuplicateKeyId,
}

/// يتحقق نقيًا بـ `std` من أمان معرّف المفتاح `kid` قبل أي بحث أو تحديث `JWKS`:
///
/// - يرفض `kid` الفارغ بـ `Err(JwksResolveError::EmptyKeyId)`.
/// - يرفض `"."` أو `".."` أو أي طول يتجاوز `128` بايت أو أي محرف خارج `[A-Za-z0-9._-]`
///   (بما في ذلك `/` و`\` و`\0` والمسافات) بـ `Err(JwksResolveError::UnsafeKeyId)`.
pub fn validate_safe_kid(_kid: &str) -> Result<(), JwksResolveError> {
    todo!("implement validate_safe_kid")
}

/// كاش مفاتيح `JWKS` مبسّط يربط `kid -> pinned_alg` مع فترة تبريد دنيا (`cooldown_secs`)
/// لمنع تضخيم الحرمان من الخدمة (`DoS Amplification`) عند إغراق `kid` عشوائية.
#[derive(Debug)]
pub struct JwksCache {
    keys: HashMap<String, String>,
    cooldown_secs: u64,
    last_refresh_unix: Option<u64>,
}

impl JwksCache {
    /// ينشئ كاش `JWKS` بمفاتيح مبدئية وفترة تبريد دنيا بالثواني بفشل مغلق (`Fail-Closed`).
    ///
    /// - يسمح بقائمة مبدئية فارغة (`&[]`) لبدء التشغيل الكسول.
    /// - يرفض أي `kid` فارغ (`EmptyKeyId`) أو غير آمن (`UnsafeKeyId`) أو مكرر (`DuplicateKeyId`)،
    ///   وأي خوارزمية مبدئية غير مدرجة في `SUPPORTED_JWKS_ALGORITHMS` (`UnsupportedAlgorithm`).
    pub fn try_new(
        _initial_keys: &[(&str, &str)],
        _cooldown_secs: u64,
    ) -> Result<Self, JwksResolveError> {
        todo!("implement JwksCache::try_new")
    }

    /// مرادف مختصر لـ [`JwksCache::try_new`] ينشئ كاش `JWKS` بفشل مغلق.
    pub fn new(
        initial_keys: &[(&str, &str)],
        cooldown_secs: u64,
    ) -> Result<Self, JwksResolveError> {
        Self::try_new(initial_keys, cooldown_secs)
    }

    /// يحلّ `kid` ويتحقق من تثبيت `header_alg` ضد قائمة السماح والخوارزمية المسجّلة في `JWKS`:
    ///
    /// 1. **حارس ما قبل الكاش (`Pre-Lookup Gate`):** قبل أي بحث في الكاش أو استدعاء `refresh`
    ///    أو تحديث طابع آخر تحديث:
    ///    - ارفض أي `header_alg` خارج `SUPPORTED_JWKS_ALGORITHMS` بـ `UnsupportedAlgorithm`.
    ///    - تحقّق من أمان `kid` عبر [`validate_safe_kid`] (`EmptyKeyId` أو `UnsafeKeyId`).
    /// 2. **المسار السريع:** إن وُجد `kid` في الكاش، طابق `header_alg` مع الخوارزمية المثبّتة
    ///    (وإلا `AlgorithmMismatch`) دون استدعاء `refresh`.
    /// 3. **المسار البطيء (عند غياب `kid`):**
    ///    - إذا لم تنقضِ فترة التبريد `cooldown_secs` منذ آخر تحديث (بحساب مشبَع)، لا تستدعِ `refresh`
    ///      وأعد فورًا `UnknownKeyId`.
    ///    - وإلا استدعِ `refresh` مرة واحدة، وسجّل وقت التحديث الجديد **فور عودتها**
    ///      قبل فحص الفشل أو صحة الحمولة حتى يظل التبريد فعّالًا بعد الفشل أو الحمولة المشوَّهة:
    ///      - عند غياب النتيجة (`None`) أعد `RefreshFailed` مع الحفاظ على الكاش الحالي.
    ///      - عند عودة قائمة فارغة أعد `EmptyJwks` دون مسح الكاش الحالي.
    ///      - تحقّق من كل مدخل جديد (أمان `kid`، دعم الخوارزمية، عدم تكرار `kid`) قبل استبدال الكاش الحالي.
    ///      - بعد نجاح جميع الفحوصات فقط استبدل الكاش وأعد البحث عن `kid` ومطابقة الخوارزمية.
    pub fn resolve_and_pin_alg<F>(
        &mut self,
        _kid: &str,
        _header_alg: &str,
        _now_unix: u64,
        _refresh: F,
    ) -> Result<(), JwksResolveError>
    where
        F: FnOnce() -> Option<Vec<(String, String)>>,
    {
        let _ = (&self.keys, self.cooldown_secs, self.last_refresh_unix);
        todo!("implement JwksCache::resolve_and_pin_alg")
    }
}

mod sealed {
    /// سمة داخلية خاصة تمنع تنفيذ `TokenState` خارج هذه الوحدة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `AuthToken<State>` في `Unverified` و `Verified` فقط.
pub trait TokenState: sealed::Sealed {}

/// علامة حالة الرمز الخام غير المُتحقَّق منه (0 بايت، غير قابلة للإنشاء خارجيًا).
#[derive(Debug, PartialEq, Eq)]
pub struct Unverified(());

/// علامة حالة الرمز المُتحقَّق منه (0 بايت، غير قابلة للإنشاء خارجيًا).
#[derive(Debug, PartialEq, Eq)]
pub struct Verified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Verified {}
impl TokenState for Unverified {}
impl TokenState for Verified {}

/// غلاف `Typestate` محصّن يستخدم `PhantomData<fn() -> State>` غير المالِكة وحقولًا خاصة
/// بحيث يستحيل اصطناع `AuthToken<Verified>` دون المرور بـ `verify`.
///
/// تُنفَّذ سمات `Debug` و `PartialEq` و `Eq` يدويًا لتجنّب فرض قيود زائفة
/// (`State: Debug` / `State: PartialEq`) على نوع الحالة الشبحية `State`.
pub struct AuthToken<State: TokenState> {
    subject: String,
    jti: String,
    _state: PhantomData<fn() -> State>,
}

impl<State: TokenState> fmt::Debug for AuthToken<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthToken")
            .field("subject", &self.subject)
            .field("jti", &self.jti)
            .finish()
    }
}

impl<State: TokenState> PartialEq for AuthToken<State> {
    fn eq(&self, other: &Self) -> bool {
        self.subject == other.subject && self.jti == other.jti
    }
}

impl<State: TokenState> Eq for AuthToken<State> {}

impl AuthToken<Unverified> {
    /// بوابة الدخول الوحيدة لبناء رمز خام غير مُتحقَّق منه.
    pub fn from_raw(subject: &str, jti: &str) -> Self {
        Self {
            subject: subject.to_string(),
            jti: jti.to_string(),
            _state: PhantomData,
        }
    }

    /// ينقل الرمز أفينيًا إلى `AuthToken<Verified>` فقط إذا نجح فحص
    /// `revocations.check_allowed(&self.jti, now_unix, policy_leeway_secs)` بفشل مغلق
    /// (بما يشمل رفض `LeewayMismatch` قبل الاستعلام عن الإلغاء).
    pub fn verify(
        self,
        _revocations: &JtiRevocationStore,
        _now_unix: u64,
        _policy_leeway_secs: u64,
    ) -> Result<AuthToken<Verified>, JtiRevocationError> {
        let _ = (self.subject, self.jti, self._state);
        todo!("implement AuthToken::verify")
    }
}

impl AuthToken<Verified> {
    /// يعيد معرّف المستخدم للرمز المُتحقَّق منه فقط.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// يعيد معرّف `jti` للرمز المُتحقَّق منه فقط.
    pub fn jti(&self) -> &str {
        &self.jti
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_user_id_extracts_valid_u64_and_distinguishes_400_vs_404() {
        assert_eq!(parse_user_id("/users/0"), Ok(0));
        assert_eq!(parse_user_id("/users/42"), Ok(42));
        assert_eq!(parse_user_id("/users/18446744073709551615"), Ok(u64::MAX));

        assert_eq!(parse_user_id("/users/"), Err(400));
        assert_eq!(parse_user_id("/users/abc"), Err(400));
        assert_eq!(parse_user_id("/users/-1"), Err(400));
        assert_eq!(parse_user_id("/users/42/profile"), Err(400));

        assert_eq!(parse_user_id("/health"), Err(404));
        assert_eq!(parse_user_id("/user/42"), Err(404));
        assert_eq!(parse_user_id(""), Err(404));
    }

    #[test]
    fn admit_request_enforces_backpressure_and_routes_http_statuses() {
        assert_eq!(admit_request(0, 2, "GET", "/health"), 200);
        assert_eq!(admit_request(1, 2, "GET", "/users/42"), 200);
        assert_eq!(admit_request(0, 2, "GET", "/users/not-a-number"), 400);
        assert_eq!(admit_request(0, 2, "POST", "/users/42"), 404);
        assert_eq!(admit_request(0, 2, "POST", "/health"), 404);
        assert_eq!(admit_request(0, 2, "GET", "/unknown"), 404);

        // عزل مسبار الصحة: GET /health يعيد 200 حتى تحت التشبع أو عند max_concurrent == 0
        assert_eq!(admit_request(2, 2, "GET", "/health"), 200);
        assert_eq!(admit_request(0, 0, "GET", "/health"), 200);

        // الضغط العكسي يرفض مسارات العمل والمسارات المجهولة وطلبات غير GET على /health بـ 503 فورًا
        assert_eq!(admit_request(2, 2, "GET", "/users/42"), 503);
        assert_eq!(admit_request(0, 0, "GET", "/users/42"), 503);
        assert_eq!(admit_request(5, 2, "GET", "/unknown"), 503);
        assert_eq!(admit_request(2, 2, "POST", "/health"), 503);
    }

    #[test]
    fn probe_status_separates_liveness_from_readiness() {
        assert_eq!(probe_status("/healthz", true), 200);
        assert_eq!(probe_status("/healthz", false), 200);

        assert_eq!(probe_status("/readyz", true), 200);
        assert_eq!(probe_status("/readyz", false), 503);

        assert_eq!(probe_status("/metrics", true), 404);
    }

    #[test]
    fn env_secret_rejects_empty_and_whitespace_only_values() {
        assert!(EnvSecret::from_non_empty("").is_none());
        assert!(EnvSecret::from_non_empty("   ").is_none());
        assert!(EnvSecret::from_non_empty("\t\n ").is_none());

        let secret = EnvSecret::from_non_empty("injected-secret-token")
            .expect("القيمة غير الفارغة يجب أن تُقبل كسر صالح");
        assert!(!secret.is_empty());
        assert_eq!(secret.len(), "injected-secret-token".len());

        let debug_compact = format!("{secret:?}");
        let debug_pretty = format!("{secret:#?}");
        assert_eq!(debug_compact, "EnvSecret([REDACTED])");
        assert_eq!(debug_pretty, "EnvSecret([REDACTED])");
        assert!(!debug_compact.contains("injected-secret-token"));
        assert!(!debug_pretty.contains("injected-secret-token"));
    }

    #[test]
    fn backoff_ms_grows_exponentially_and_caps_without_overflow() {
        assert_eq!(backoff_ms(0, 50, 500), 50);
        assert_eq!(backoff_ms(1, 50, 500), 100);
        assert_eq!(backoff_ms(3, 50, 500), 400);
        assert_eq!(backoff_ms(4, 50, 500), 500);
        assert_eq!(backoff_ms(10, 50, 500), 500);

        // حدود الفيضان في الإزاحة والضرب
        assert_eq!(backoff_ms(64, 50, 5_000), 5_000);
        assert_eq!(backoff_ms(u32::MAX, u64::MAX, 1_000), 1_000);
        assert_eq!(backoff_ms(5, 0, 500), 0);
        assert_eq!(backoff_ms(0, 800, 500), 500);
    }

    #[test]
    fn retry_idempotent_retries_only_transient_errors_for_idempotent_ops() {
        // عملية متكافئة تتعافى في المحاولة الثالثة (إعادتان)
        let mut calls = 0;
        let ok = retry_idempotent(true, 2, || {
            calls += 1;
            if calls < 3 {
                Err(RpcError::Unavailable)
            } else {
                Ok("fetched")
            }
        });
        assert_eq!(ok, Ok("fetched"));
        assert_eq!(calls, 3);

        // استنفاد الإعادات المسموحة
        let mut exhausted_calls = 0;
        let exhausted: Result<(), RpcError> = retry_idempotent(true, 1, || {
            exhausted_calls += 1;
            Err(RpcError::Unavailable)
        });
        assert_eq!(exhausted, Err(RpcError::Unavailable));
        assert_eq!(exhausted_calls, 2);

        // عملية غير متكافئة (مثل الدفع) لا تُعاد أبدًا حتى مع Unavailable
        let mut non_idem_calls = 0;
        let non_idem: Result<(), RpcError> = retry_idempotent(false, 3, || {
            non_idem_calls += 1;
            Err(RpcError::Unavailable)
        });
        assert_eq!(non_idem, Err(RpcError::Unavailable));
        assert_eq!(non_idem_calls, 1);

        // خطأ غير مؤقت لا يُعاد حتى للعملية المتكافئة
        let mut invalid_calls = 0;
        let invalid: Result<(), RpcError> = retry_idempotent(true, 3, || {
            invalid_calls += 1;
            Err(RpcError::InvalidArgument)
        });
        assert_eq!(invalid, Err(RpcError::InvalidArgument));
        assert_eq!(invalid_calls, 1);
    }

    #[test]
    fn prepared_query_keeps_static_sql_and_binds_parameters_safely() {
        let sql = "SELECT id FROM users WHERE email = $1 AND active = $2";
        let q = PreparedQuery::new(sql).bind_text("' OR '1'='1").bind_int(1);

        assert_eq!(q.sql(), sql);
        assert_eq!(
            q.params(),
            &[
                SqlParam::Text(String::from("' OR '1'='1")),
                SqlParam::Int(1),
            ]
        );
    }

    #[test]
    fn build_where_filter_assigns_sequential_placeholders_without_injection() {
        assert_eq!(
            build_where_filter(Some(21), Some("admin")),
            (
                String::from("age >= $1 AND role = $2"),
                vec![SqlParam::Int(21), SqlParam::Text(String::from("admin"))],
            )
        );
        assert_eq!(
            build_where_filter(None, Some("user")),
            (
                String::from("role = $1"),
                vec![SqlParam::Text(String::from("user"))],
            )
        );
        assert_eq!(
            build_where_filter(Some(18), None),
            (String::from("age >= $1"), vec![SqlParam::Int(18)])
        );
        assert_eq!(build_where_filter(None, None), (String::new(), Vec::new()));

        // حمولة حقن SQL تبقى داخل المعاملات المربوطة ولا تدخل نص الاستعلام
        let (clause, params) = build_where_filter(None, Some("' OR '1'='1"));
        assert_eq!(clause, "role = $1");
        assert_eq!(params, vec![SqlParam::Text(String::from("' OR '1'='1"))]);
    }

    #[test]
    fn pool_enforces_max_connections_and_releases_without_underflow() {
        let mut pool = Pool::new(2);
        assert_eq!(pool.max_connections(), 2);
        assert_eq!(pool.active(), 0);

        assert_eq!(pool.acquire(), Ok(1));
        assert_eq!(pool.acquire(), Ok(2));
        assert_eq!(pool.acquire(), Err(PoolError::Exhausted));
        assert_eq!(pool.active(), 2);

        pool.release();
        assert_eq!(pool.active(), 1);
        assert_eq!(pool.acquire(), Ok(2));

        pool.release();
        pool.release();
        pool.release(); // لا فيضان سالب عند التحرير الزائد
        assert_eq!(pool.active(), 0);

        let mut zero_pool = Pool::new(0);
        assert_eq!(zero_pool.acquire(), Err(PoolError::Exhausted));
    }

    #[test]
    fn pkce_verifier_rules_and_constant_time_challenge_comparison() {
        let valid = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(validate_pkce_verifier(valid), Ok(()));
        assert_eq!(validate_pkce_verifier(&"a".repeat(128)), Ok(()));

        assert_eq!(
            validate_pkce_verifier("short"),
            Err(PkceError::InvalidLength(5))
        );
        assert_eq!(
            validate_pkce_verifier(&"a".repeat(129)),
            Err(PkceError::InvalidLength(129))
        );
        let invalid_char = format!("{}!", "a".repeat(42));
        assert_eq!(
            validate_pkce_verifier(&invalid_char),
            Err(PkceError::DisallowedByte(b'!'))
        );

        assert!(verify_pkce_challenge_ct("E9Melhoa2Owv", "E9Melhoa2Owv"));
        assert!(!verify_pkce_challenge_ct("E9Melhoa2Owv", "E9Melhoa2Owx"));
        assert!(!verify_pkce_challenge_ct("short", "longer"));
        assert!(!verify_pkce_challenge_ct("", ""));
    }

    #[test]
    fn oidc_callback_validates_state_nonce_and_time_claims() {
        let claims = OidcClaims {
            iss: "https://idp.example.test".to_string(),
            aud: OidcAudience::from("client-1"),
            azp: None,
            nonce: "nonce-123".to_string(),
            iat: Some(1_000),
            exp: 2_000,
            nbf: Some(1_000),
        };
        let policy = OidcValidationPolicy::new(
            "state-ok",
            "nonce-123",
            "https://idp.example.test",
            "client-1",
            1_500,
        );
        assert_eq!(policy.max_token_age_secs, DEFAULT_JWT_MAX_TOKEN_AGE_SECS);
        assert_eq!(claims.aud.len(), 1);
        assert!(!claims.aud.is_empty());

        assert_eq!(validate_oidc_callback("state-ok", &claims, &policy), Ok(()));

        // رفض state و nonce و iss و aud غير المطابقة
        assert_eq!(
            validate_oidc_callback("state-bad", &claims, &policy),
            Err(OidcError::StateMismatch)
        );
        assert_eq!(
            validate_oidc_callback("", &claims, &policy),
            Err(OidcError::StateMismatch)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &claims,
                &OidcValidationPolicy {
                    expected_nonce: "nonce-other".to_string(),
                    ..policy.clone()
                },
            ),
            Err(OidcError::NonceMismatch)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &claims,
                &OidcValidationPolicy {
                    expected_iss: "https://other.example.test".to_string(),
                    ..policy.clone()
                },
            ),
            Err(OidcError::IssuerMismatch)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &claims,
                &OidcValidationPolicy {
                    expected_aud: "client-2".to_string(),
                    ..policy.clone()
                },
            ),
            Err(OidcError::AudienceMismatch)
        );
        let empty_aud_claims = OidcClaims {
            aud: OidcAudience::Multiple(Vec::new()),
            ..claims.clone()
        };
        assert!(empty_aud_claims.aud.is_empty());
        assert_eq!(
            validate_oidc_callback("state-ok", &empty_aud_claims, &policy),
            Err(OidcError::AudienceMismatch)
        );

        // OIDC Core 1.0 §3.1.3.7: الرمز متعدد الجماهير يتطلب azp مطابقًا للعميل
        let multi_aud_without_azp = OidcClaims {
            aud: OidcAudience::from(vec!["client-other".to_string(), "client-1".to_string()]),
            azp: None,
            ..claims.clone()
        };
        assert_eq!(multi_aud_without_azp.aud.len(), 2);
        assert_eq!(
            validate_oidc_callback("state-ok", &multi_aud_without_azp, &policy),
            Err(OidcError::MissingAuthorizedParty)
        );

        let multi_aud_valid_azp = OidcClaims {
            azp: Some("client-1".to_string()),
            ..multi_aud_without_azp.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &multi_aud_valid_azp, &policy),
            Ok(())
        );

        let multi_aud_bad_azp = OidcClaims {
            azp: Some("client-other".to_string()),
            ..multi_aud_without_azp.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &multi_aud_bad_azp, &policy),
            Err(OidcError::InvalidAuthorizedParty)
        );

        // عند تحديد expected_azp صراحةً تُطابَق به مطالبة azp
        let custom_azp_policy = OidcValidationPolicy {
            expected_azp: Some("client-other".to_string()),
            ..policy.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &multi_aud_bad_azp, &custom_azp_policy),
            Ok(())
        );

        // حتى مع جمهور مفرد: وجود azp غير مطابق يُرفض
        let single_aud_bad_azp = OidcClaims {
            azp: Some("client-evil".to_string()),
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &single_aud_bad_azp, &policy),
            Err(OidcError::InvalidAuthorizedParty)
        );
        let single_aud_valid_azp = OidcClaims {
            azp: Some("client-1".to_string()),
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &single_aud_valid_azp, &policy),
            Ok(())
        );

        // سقف هامش انحراف الساعة <= DEFAULT_JWT_MAX_LEEWAY_SECS
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &claims,
                &OidcValidationPolicy {
                    leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
                    ..policy.clone()
                },
            ),
            Err(OidcError::ExcessiveLeeway)
        );

        // رفض النوافذ الزمنية الفارغة أو المعكوسة (nbf >= exp)
        let inverted_window = OidcClaims {
            nbf: Some(2_000),
            exp: 2_000,
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &inverted_window, &policy),
            Err(OidcError::InvalidTimeWindow)
        );
        let reversed_window = OidcClaims {
            nbf: Some(2_500),
            exp: 2_000,
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &reversed_window, &policy),
            Err(OidcError::InvalidTimeWindow)
        );

        // رفض iat >= exp أو iat في المستقبل بعد now + leeway
        let iat_after_exp = OidcClaims {
            iat: Some(2_000),
            exp: 2_000,
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &iat_after_exp, &policy),
            Err(OidcError::InvalidIssuedAt)
        );
        let future_iat = OidcClaims {
            iat: Some(1_531),
            exp: 2_000,
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &future_iat,
                &OidcValidationPolicy {
                    leeway_secs: 30,
                    ..policy.clone()
                },
            ),
            Err(OidcError::InvalidIssuedAt)
        );

        // حدود exp و nbf الدقيقة
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &claims,
                &OidcValidationPolicy {
                    now_unix: 1_999,
                    ..policy.clone()
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &claims,
                &OidcValidationPolicy {
                    now_unix: 2_000,
                    ..policy.clone()
                },
            ),
            Err(OidcError::Expired)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &claims,
                &OidcValidationPolicy {
                    now_unix: 2_001,
                    ..policy.clone()
                },
            ),
            Err(OidcError::Expired)
        );
        let not_yet_valid_claims = OidcClaims {
            iat: Some(900),
            nbf: Some(1_000),
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &not_yet_valid_claims,
                &OidcValidationPolicy {
                    now_unix: 999,
                    ..policy.clone()
                },
            ),
            Err(OidcError::NotYetValid)
        );

        // سقف العمر الثلاثي (مطابق لـ token-primitives):
        // 1) exp - iat > max_token_age_secs
        let long_lived_claims = OidcClaims {
            iat: Some(1_000),
            exp: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
            nbf: Some(1_000),
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &long_lived_claims, &policy),
            Err(OidcError::TokenLifetimeExceeded)
        );

        // 2) now - iat > max_token_age_secs داخل نافذة هامش ما بعد انتهاء exp
        let exact_max_ttl_claims = OidcClaims {
            iat: Some(1_000),
            exp: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            nbf: Some(1_000),
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &exact_max_ttl_claims,
                &OidcValidationPolicy {
                    now_unix: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 10,
                    leeway_secs: 30,
                    ..policy.clone()
                },
            ),
            Err(OidcError::TokenLifetimeExceeded)
        );

        // 3) غياب iat (iat: None): الفحص الاحتياطي exp - now <= max_token_age_secs
        let no_iat_valid = OidcClaims {
            iat: None,
            exp: 1_500 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            nbf: Some(1_000),
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &no_iat_valid, &policy),
            Ok(())
        );
        let no_iat_too_long = OidcClaims {
            iat: None,
            exp: 1_500 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
            nbf: Some(1_000),
            ..claims.clone()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &no_iat_too_long, &policy),
            Err(OidcError::TokenLifetimeExceeded)
        );

        // أمان الفيضان عند u64::MAX
        let max_exp_claims = OidcClaims {
            iat: None,
            exp: u64::MAX,
            nbf: Some(1_000),
            ..claims
        };
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                &max_exp_claims,
                &OidcValidationPolicy {
                    leeway_secs: 30,
                    ..policy
                },
            ),
            Err(OidcError::TokenLifetimeExceeded)
        );
    }

    #[test]
    fn jwt_header_guard_pins_algorithm_and_rejects_alg_none() {
        let allowed_kids = ["k1", "k2"];
        assert_eq!(
            guard_jwt_header("HS256", "HS256", Some("k1"), &allowed_kids),
            Ok(())
        );
        for none_alg in ["none", "NoNe", " none ", "\tNONE\n"] {
            assert_eq!(
                guard_jwt_header(none_alg, "HS256", Some("k1"), &allowed_kids),
                Err(JwtHeaderError::AlgNoneRejected)
            );
        }
        assert_eq!(
            guard_jwt_header("RS256", "HS256", Some("k1"), &allowed_kids),
            Err(JwtHeaderError::AlgorithmMismatch)
        );
        assert_eq!(
            guard_jwt_header(" HS256 ", "HS256", Some("k1"), &allowed_kids),
            Err(JwtHeaderError::AlgorithmMismatch)
        );
        assert_eq!(
            guard_jwt_header("HS256", "HS256", None, &allowed_kids),
            Err(JwtHeaderError::InvalidKeyId)
        );
        assert_eq!(
            guard_jwt_header("HS256", "HS256", Some("k99"), &allowed_kids),
            Err(JwtHeaderError::InvalidKeyId)
        );
        // حتى لو أُدرج kid غير آمن في القائمة المسموحة، يجب رفضه بفشل مغلق عبر validate_safe_kid
        let poisoned_allowlist = ["k1", "", ".", "../etc/passwd", "bad kid"];
        for unsafe_kid in ["", ".", "../etc/passwd", "bad kid"] {
            assert_eq!(
                guard_jwt_header("HS256", "HS256", Some(unsafe_kid), &poisoned_allowlist),
                Err(JwtHeaderError::InvalidKeyId)
            );
        }
    }

    #[test]
    fn refresh_token_store_rotates_revokes_and_detects_reuse() {
        let mut store = RefreshTokenStore::new();
        store.issue_family("fam-1", "rt-1");
        assert!(!store.is_revoked("rt-1"));

        // تدوير صالح من rt-1 إلى rt-2
        assert_eq!(store.rotate("rt-1", "rt-2"), Ok(()));

        // إعادة استخدام rt-1 القديم تُلغي العائلة fam-1 بالكامل
        assert_eq!(
            store.rotate("rt-1", "rt-evil"),
            Err(RotationError::TokenReuseDetected)
        );
        assert!(store.is_revoked("rt-2"));
        assert_eq!(store.rotate("rt-2", "rt-3"), Err(RotationError::Revoked));

        // الإلغاء الصريح لرمز منفرد
        store.issue_family("fam-2", "rt-10");
        store.revoke_jti("rt-10");
        assert!(store.is_revoked("rt-10"));
        assert_eq!(store.rotate("rt-10", "rt-11"), Err(RotationError::Revoked));
        assert_eq!(
            store.rotate("unknown-jti", "rt-12"),
            Err(RotationError::UnknownToken)
        );
    }

    #[test]
    fn jti_revocation_store_rejects_empty_and_revoked_and_prunes_expired() {
        let mut store = JtiRevocationStore::new();
        assert!(store.is_empty());
        assert_eq!(store.max_leeway_secs(), DEFAULT_JWT_MAX_LEEWAY_SECS);
        assert!(JtiRevocationStore::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS + 1).is_none());

        // رمز غير ملغى ينجح
        assert_eq!(
            store.check_allowed("jti-ok", 1_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Ok(())
        );

        // jti فارغ أو مسافات يُرفض بفشل مغلق
        assert_eq!(
            store.check_allowed("", 1_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Err(JtiRevocationError::MissingJti)
        );
        assert_eq!(
            store.check_allowed("   ", 1_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Err(JtiRevocationError::MissingJti)
        );

        // فشل مغلق عند كون هامش المخزن أصغر من هامش السياسة (حتى لو كان jti فارغًا)
        let short_store = JtiRevocationStore::with_max_leeway(10).unwrap();
        assert_eq!(
            short_store.check_allowed("jti-ok", 1_000, 15),
            Err(JtiRevocationError::LeewayMismatch {
                store_leeway_secs: 10,
                policy_leeway_secs: 15,
            })
        );
        assert_eq!(
            short_store.check_allowed("", 1_000, 15),
            Err(JtiRevocationError::LeewayMismatch {
                store_leeway_secs: 10,
                policy_leeway_secs: 15,
            })
        );

        // إلغاء بـ TTL يحتفظ بالقيد طوال [exp, exp + 30) ولا يقلّمه عند exp وحده
        store.revoke_until("jti-1", 1_100);
        store.revoke_until("jti-2", 1_500);
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.check_allowed("jti-1", 1_050, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Err(JtiRevocationError::Revoked)
        );
        assert_eq!(
            store.check_allowed("jti-1", 1_100, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Err(JtiRevocationError::Revoked)
        );
        assert_eq!(
            store.check_allowed(
                "jti-1",
                1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
                DEFAULT_JWT_MAX_LEEWAY_SECS,
            ),
            Err(JtiRevocationError::Revoked)
        );
        // الإزاحة الخلفية (now_unix.saturating_sub(policy_leeway_secs)) تُبقي القيد غير المقلَّم مرفوضًا عند exp + leeway
        assert_eq!(
            store.check_allowed(
                "jti-1",
                1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS,
                DEFAULT_JWT_MAX_LEEWAY_SECS,
            ),
            Err(JtiRevocationError::Revoked)
        );

        assert_eq!(store.prune_expired(1_100), 0);
        assert_eq!(
            store.prune_expired(1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
            0
        );
        assert_eq!(store.prune_expired(1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS), 1);
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.check_allowed(
                "jti-1",
                1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS,
                DEFAULT_JWT_MAX_LEEWAY_SECS,
            ),
            Ok(())
        );
        assert_eq!(
            store.check_allowed(
                "jti-2",
                1_500 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
                DEFAULT_JWT_MAX_LEEWAY_SECS,
            ),
            Err(JtiRevocationError::Revoked)
        );

        // حساب مشبع عند القرب من u64::MAX (لا فيضان)
        store.revoke_until("jti-max", u64::MAX - 5);
        assert_eq!(
            store.check_allowed("jti-max", u64::MAX - 1, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Err(JtiRevocationError::Revoked)
        );
        assert_eq!(store.prune_expired(u64::MAX - 1), 1);
        assert_eq!(store.prune_expired(u64::MAX), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn jwks_cache_rotates_on_unknown_kid_suppresses_floods_and_pins_alg() {
        let mut cache = JwksCache::try_new(&[("k1", "EdDSA")], 30).unwrap();
        let mut refresh_calls = 0usize;

        // 1. kid معروف ينجح دون تحديث
        assert_eq!(
            cache.resolve_and_pin_alg("k1", "EdDSA", 1_000, || {
                refresh_calls += 1;
                None
            }),
            Ok(())
        );
        assert_eq!(refresh_calls, 0);

        // 2. خوارزمية خارج قائمة السماح (مثل HS256) تُرفض قبل البحث أو التحديث
        assert_eq!(
            cache.resolve_and_pin_alg("k1", "HS256", 1_000, || {
                refresh_calls += 1;
                None
            }),
            Err(JwksResolveError::UnsupportedAlgorithm)
        );
        assert_eq!(refresh_calls, 0);

        // 3. kid جديد يُطلق تحديثًا واحدًا وينجح
        assert_eq!(
            cache.resolve_and_pin_alg("k2", "EdDSA", 1_000, || {
                refresh_calls += 1;
                Some(vec![
                    ("k1".to_string(), "EdDSA".to_string()),
                    ("k2".to_string(), "EdDSA".to_string()),
                ])
            }),
            Ok(())
        );
        assert_eq!(refresh_calls, 1);

        // 4. إغراق kid عشوائية أثناء التبريد (1000..1030) لا يستدعي refresh
        for t in 1_005..1_010 {
            assert_eq!(
                cache.resolve_and_pin_alg("random-kid", "EdDSA", t, || {
                    refresh_calls += 1;
                    Some(vec![])
                }),
                Err(JwksResolveError::UnknownKeyId)
            );
        }
        assert_eq!(refresh_calls, 1);

        // 5. بعد التبريد: kid غير موجود حتى بعد التحديث يفشل مغلقًا
        assert_eq!(
            cache.resolve_and_pin_alg("still-missing", "EdDSA", 1_030, || {
                refresh_calls += 1;
                Some(vec![("k2".to_string(), "EdDSA".to_string())])
            }),
            Err(JwksResolveError::UnknownKeyId)
        );
        assert_eq!(refresh_calls, 2);
    }

    #[test]
    fn jwks_cache_rejects_malformed_jwks_preserves_cache_and_enforces_cooldown_after_failure() {
        let mut cache = JwksCache::new(&[("k1", "EdDSA")], 30).unwrap();
        let mut refresh_calls = 0usize;

        // 1. فشل الجلب (None) يُعيد RefreshFailed ويختم التبريد دون مسح k1
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_000, || {
                refresh_calls += 1;
                None
            }),
            Err(JwksResolveError::RefreshFailed)
        );
        assert_eq!(refresh_calls, 1);
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_010, || {
                refresh_calls += 1;
                None
            }),
            Err(JwksResolveError::UnknownKeyId)
        );
        assert_eq!(refresh_calls, 1);
        assert_eq!(
            cache.resolve_and_pin_alg("k1", "EdDSA", 2_010, || unreachable!()),
            Ok(())
        );

        // 2. قائمة فارغة [] تُرفض بـ EmptyJwks وتختم التبريد دون مسح k1
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_030, || {
                refresh_calls += 1;
                Some(vec![])
            }),
            Err(JwksResolveError::EmptyJwks)
        );
        assert_eq!(refresh_calls, 2);
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_040, || {
                refresh_calls += 1;
                Some(vec![])
            }),
            Err(JwksResolveError::UnknownKeyId)
        );
        assert_eq!(refresh_calls, 2);
        assert_eq!(
            cache.resolve_and_pin_alg("k1", "EdDSA", 2_040, || unreachable!()),
            Ok(())
        );

        // 3. مدخل بـ kid فارغ يُرفض بـ EmptyKeyId ويختم التبريد دون مسح k1
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_060, || {
                refresh_calls += 1;
                Some(vec![("".to_string(), "EdDSA".to_string())])
            }),
            Err(JwksResolveError::EmptyKeyId)
        );
        assert_eq!(refresh_calls, 3);
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_070, || {
                refresh_calls += 1;
                Some(vec![("".to_string(), "EdDSA".to_string())])
            }),
            Err(JwksResolveError::UnknownKeyId)
        );
        assert_eq!(refresh_calls, 3);
        assert_eq!(
            cache.resolve_and_pin_alg("k1", "EdDSA", 2_070, || unreachable!()),
            Ok(())
        );

        // 4. kid مكرر يُرفض بـ DuplicateKeyId ويختم التبريد دون مسح k1
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_090, || {
                refresh_calls += 1;
                Some(vec![
                    ("k-dup".to_string(), "EdDSA".to_string()),
                    ("k-dup".to_string(), "EdDSA".to_string()),
                ])
            }),
            Err(JwksResolveError::DuplicateKeyId)
        );
        assert_eq!(refresh_calls, 4);
        assert_eq!(
            cache.resolve_and_pin_alg("missing", "EdDSA", 2_100, || {
                refresh_calls += 1;
                Some(vec![])
            }),
            Err(JwksResolveError::UnknownKeyId)
        );
        assert_eq!(refresh_calls, 4);
        assert_eq!(
            cache.resolve_and_pin_alg("k1", "EdDSA", 2_100, || unreachable!()),
            Ok(())
        );
    }

    #[test]
    fn jwks_cache_try_new_rejects_invalid_initial_entries_and_allows_empty() {
        assert!(JwksCache::try_new(&[], 30).is_ok());
        assert_eq!(
            JwksCache::try_new(&[("", "EdDSA")], 30).unwrap_err(),
            JwksResolveError::EmptyKeyId
        );
        for unsafe_kid in [".", "..", "../etc/passwd", "dir/key", "bad kid", "k\0id"] {
            assert_eq!(
                JwksCache::try_new(&[(unsafe_kid, "EdDSA")], 30).unwrap_err(),
                JwksResolveError::UnsafeKeyId
            );
        }
        let too_long = "a".repeat(129);
        assert_eq!(
            JwksCache::try_new(&[(too_long.as_str(), "EdDSA")], 30).unwrap_err(),
            JwksResolveError::UnsafeKeyId
        );
        assert_eq!(
            JwksCache::try_new(&[("k1", "HS256")], 30).unwrap_err(),
            JwksResolveError::UnsupportedAlgorithm
        );
        assert_eq!(
            JwksCache::try_new(&[("k1", "EdDSA"), ("k1", "EdDSA")], 30).unwrap_err(),
            JwksResolveError::DuplicateKeyId
        );
    }

    #[test]
    fn jwks_cache_pre_lookup_gate_protects_cooldown_and_rejects_bad_refreshed_entries() {
        let mut cache = JwksCache::try_new(&[("k1", "EdDSA")], 30).unwrap();
        let mut refresh_calls = 0usize;

        // 1. kid مجهول مع HS256 أو none يُرفض قبل التحديث ولا يحرق نافذة التبريد
        for bad_alg in ["HS256", "none", "NONE", "RS256"] {
            assert_eq!(
                cache.resolve_and_pin_alg("unknown-attacker", bad_alg, 3_000, || {
                    refresh_calls += 1;
                    Some(vec![("k1".to_string(), "EdDSA".to_string())])
                }),
                Err(JwksResolveError::UnsupportedAlgorithm)
            );
        }
        assert_eq!(refresh_calls, 0);

        // 2. kid غير آمن أو فارغ يُرفض قبل التحديث ولا يحرق نافذة التبريد
        assert_eq!(
            cache.resolve_and_pin_alg("", "EdDSA", 3_000, || {
                refresh_calls += 1;
                None
            }),
            Err(JwksResolveError::EmptyKeyId)
        );
        for unsafe_kid in [".", "../etc/passwd", "bad kid"] {
            assert_eq!(
                cache.resolve_and_pin_alg(unsafe_kid, "EdDSA", 3_000, || {
                    refresh_calls += 1;
                    None
                }),
                Err(JwksResolveError::UnsafeKeyId)
            );
        }
        assert_eq!(refresh_calls, 0);

        // 3. لأن التبريد لم يُحرق، ينجح التحديث الشرعي لـ k2 في نفس اللحظة (3_000)
        assert_eq!(
            cache.resolve_and_pin_alg("k2", "EdDSA", 3_000, || {
                refresh_calls += 1;
                Some(vec![
                    ("k1".to_string(), "EdDSA".to_string()),
                    ("k2".to_string(), "EdDSA".to_string()),
                ])
            }),
            Ok(())
        );
        assert_eq!(refresh_calls, 1);

        // 4. بعد انقضاء التبريد: استجابة refresh بخوارزمية غير مدعومة أو kid غير آمن تُرفض دون مسح k1/k2
        assert_eq!(
            cache.resolve_and_pin_alg("k3", "EdDSA", 3_030, || {
                refresh_calls += 1;
                Some(vec![("k3".to_string(), "HS256".to_string())])
            }),
            Err(JwksResolveError::UnsupportedAlgorithm)
        );
        assert_eq!(refresh_calls, 2);
        assert_eq!(
            cache.resolve_and_pin_alg("k1", "EdDSA", 3_035, || unreachable!()),
            Ok(())
        );
        assert_eq!(
            cache.resolve_and_pin_alg("k3", "EdDSA", 3_060, || {
                refresh_calls += 1;
                Some(vec![("../evil".to_string(), "EdDSA".to_string())])
            }),
            Err(JwksResolveError::UnsafeKeyId)
        );
        assert_eq!(refresh_calls, 3);
        assert_eq!(
            cache.resolve_and_pin_alg("k2", "EdDSA", 3_065, || unreachable!()),
            Ok(())
        );
    }

    #[test]
    fn sealed_auth_token_transitions_affinely_and_preserves_send_sync() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<AuthToken<Unverified>>();
        assert_send_sync::<AuthToken<Verified>>();
        assert_eq!(std::mem::size_of::<Unverified>(), 0);
        assert_eq!(std::mem::size_of::<Verified>(), 0);

        let mut store = JtiRevocationStore::new();
        let verified = AuthToken::from_raw("alice", "jti-good")
            .verify(&store, 1_000, DEFAULT_JWT_MAX_LEEWAY_SECS)
            .expect("valid unrevoked token must transition to Verified");
        assert_eq!(verified.subject(), "alice");
        assert_eq!(verified.jti(), "jti-good");

        store.revoke_until("jti-revoked", 2_000);
        assert_eq!(
            AuthToken::from_raw("alice", "jti-revoked").verify(
                &store,
                2_000 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
                DEFAULT_JWT_MAX_LEEWAY_SECS,
            ),
            Err(JtiRevocationError::Revoked)
        );

        let short_store = JtiRevocationStore::with_max_leeway(5).unwrap();
        assert_eq!(
            AuthToken::from_raw("alice", "jti-good").verify(&short_store, 1_000, 15),
            Err(JtiRevocationError::LeewayMismatch {
                store_leeway_secs: 5,
                policy_leeway_secs: 15,
            })
        );
    }

    fn is_ident_continue_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn consume_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
        if i > 0 && is_ident_continue_byte(bytes[i - 1]) {
            return None;
        }
        let prefix_end = if bytes[i] == b'r' {
            i + 1
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'r'
        {
            i + 2
        } else {
            return None;
        };

        let mut j = prefix_end;
        while j < bytes.len() && bytes[j] == b'#' {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'"' {
            return None;
        }

        let hashes = j - prefix_end;
        j += 1;
        while j < bytes.len() {
            if bytes[j] == b'"' {
                let mut k = j + 1;
                let mut matched = 0;
                while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                    matched += 1;
                    k += 1;
                }
                if matched == hashes {
                    return Some(k);
                }
            }
            j += 1;
        }

        Some(bytes.len())
    }

    fn consume_char_or_byte_literal(src: &str, i: usize) -> Option<usize> {
        let bytes = src.as_bytes();
        let (is_byte, quote_idx) = if bytes[i] == b'\'' {
            (false, i)
        } else if bytes[i] == b'b'
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
        {
            (true, i + 1)
        } else {
            return None;
        };

        let content_start = quote_idx + 1;
        if content_start >= bytes.len() {
            return None;
        }

        if bytes[content_start] == b'\\' {
            let esc_start = content_start + 1;
            if esc_start >= bytes.len() {
                return None;
            }
            let after_esc = match bytes[esc_start] {
                b'x' => {
                    if esc_start + 3 <= bytes.len()
                        && bytes[esc_start + 1].is_ascii_hexdigit()
                        && bytes[esc_start + 2].is_ascii_hexdigit()
                    {
                        esc_start + 3
                    } else {
                        return None;
                    }
                }
                b'u' if !is_byte && esc_start + 1 < bytes.len() && bytes[esc_start + 1] == b'{' => {
                    let mut k = esc_start + 2;
                    let mut has_hex = false;
                    while k < bytes.len() && (bytes[k].is_ascii_hexdigit() || bytes[k] == b'_') {
                        if bytes[k].is_ascii_hexdigit() {
                            has_hex = true;
                        }
                        k += 1;
                    }
                    if has_hex && k < bytes.len() && bytes[k] == b'}' {
                        k + 1
                    } else {
                        return None;
                    }
                }
                b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"' => esc_start + 1,
                _ => return None,
            };
            if after_esc < bytes.len() && bytes[after_esc] == b'\'' {
                return Some(after_esc + 1);
            }
            return None;
        }

        let ch = src[content_start..].chars().next()?;
        if ch == '\'' || ch == '\n' || ch == '\r' || (is_byte && !ch.is_ascii()) {
            return None;
        }
        let after_ch = content_start + ch.len_utf8();
        if after_ch < bytes.len() && bytes[after_ch] == b'\'' {
            Some(after_ch + 1)
        } else {
            None
        }
    }

    fn consume_quoted_string(src: &str, i: usize) -> Option<usize> {
        let bytes = src.as_bytes();
        let quote_idx = if bytes[i] == b'"' {
            i
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'"'
        {
            i + 1
        } else {
            return None;
        };

        let mut j = quote_idx + 1;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j += 1;
                if j < bytes.len() {
                    let escaped = src[j..].chars().next().expect("valid UTF-8 boundary");
                    j += escaped.len_utf8();
                }
                continue;
            }
            if bytes[j] == b'"' {
                return Some(j + 1);
            }
            let ch = src[j..].chars().next().expect("valid UTF-8 boundary");
            j += ch.len_utf8();
        }

        Some(bytes.len())
    }

    /// يزيل تعليقات Rust (`//...` و `/* ... */` المتداخلة) مع الحفاظ على السلاسل النصية العادية والخام والمحارف والبايتات.
    fn strip_rust_comments(src: &str) -> String {
        let bytes = src.as_bytes();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        let mut block_depth = 0usize;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }

            if let Some(end) = consume_raw_string(bytes, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            if let Some(end) = consume_char_or_byte_literal(src, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            if let Some(end) = consume_quoted_string(src, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            let ch = src[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// يستبدل السلاسل النصية وحرفيات المحارف/البايتات بمسافات في شيفرة مجردة من التعليقات.
    fn mask_rust_literals(code: &str) -> String {
        let bytes = code.as_bytes();
        let mut out = String::with_capacity(code.len());
        let mut i = 0;

        while i < bytes.len() {
            if let Some(end) = consume_raw_string(bytes, i)
                .or_else(|| consume_char_or_byte_literal(code, i))
                .or_else(|| consume_quoted_string(code, i))
            {
                for b in &bytes[i..end] {
                    out.push(if *b == b'\n' { '\n' } else { ' ' });
                }
                i = end;
                continue;
            }

            let ch = code[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// يضغط المسافات المتتالية إلى مسافة واحدة ويزيل المسافات المحيطة بـ `(`, `)`, `;`, `,` لتوحيد المطابقة.
    fn compact_tokens(code: &str) -> String {
        let mut out = String::with_capacity(code.len());
        let mut prev_space = false;
        for ch in code.chars() {
            if ch.is_whitespace() {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                if matches!(ch, '(' | ')' | ';' | ',') && out.ends_with(' ') {
                    out.pop();
                }
                out.push(ch);
                prev_space = matches!(ch, '(');
            }
        }
        out
    }

    /// يتحقق من وجود معرّف أو كلمة محجوزة بحدود كلمة كاملة داخل شيفرة مقنّعة الحرفيات.
    fn contains_ident(masked_code: &str, ident: &str) -> bool {
        let bytes = masked_code.as_bytes();
        let needle = ident.as_bytes();
        if needle.is_empty() || needle.len() > bytes.len() {
            return false;
        }
        let mut i = 0;
        while i + needle.len() <= bytes.len() {
            if &bytes[i..i + needle.len()] == needle
                && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
                && (i + needle.len() == bytes.len()
                    || !is_ident_continue_byte(bytes[i + needle.len()]))
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// يستخرج `(التوقيع، الجسم)` لدالة `fn <fn_name>(...) { ... }` متوازنة الأقواس مع تخطي الحرفيات.
    fn extract_fn_sig_and_body<'a>(stripped: &'a str, fn_name: &str) -> Option<(&'a str, &'a str)> {
        let bytes = stripped.as_bytes();
        let name_bytes = fn_name.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if let Some(end) = consume_raw_string(bytes, i)
                .or_else(|| consume_char_or_byte_literal(stripped, i))
                .or_else(|| consume_quoted_string(stripped, i))
            {
                i = end;
                continue;
            }

            let is_fn_kw = i + 2 <= bytes.len()
                && &bytes[i..i + 2] == b"fn"
                && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
                && (i + 2 == bytes.len() || !is_ident_continue_byte(bytes[i + 2]));

            if is_fn_kw {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + name_bytes.len() <= bytes.len()
                    && &bytes[j..j + name_bytes.len()] == name_bytes
                    && (j + name_bytes.len() == bytes.len()
                        || !is_ident_continue_byte(bytes[j + name_bytes.len()]))
                {
                    let mut k = j + name_bytes.len();
                    let mut paren_depth = 0usize;
                    let mut bracket_depth = 0usize;
                    let mut body_open = None;
                    while k < bytes.len() {
                        if let Some(end) = consume_raw_string(bytes, k)
                            .or_else(|| consume_char_or_byte_literal(stripped, k))
                            .or_else(|| consume_quoted_string(stripped, k))
                        {
                            k = end;
                            continue;
                        }
                        match bytes[k] {
                            b'(' => paren_depth += 1,
                            b')' => paren_depth = paren_depth.saturating_sub(1),
                            b'[' => bracket_depth += 1,
                            b']' => bracket_depth = bracket_depth.saturating_sub(1),
                            b'{' if paren_depth == 0 && bracket_depth == 0 => {
                                body_open = Some(k);
                                break;
                            }
                            b';' if paren_depth == 0 && bracket_depth == 0 => break,
                            _ => {}
                        }
                        let ch = stripped[k..].chars().next().expect("valid UTF-8 boundary");
                        k += ch.len_utf8();
                    }

                    if let Some(open_idx) = body_open {
                        let sig = &stripped[i..open_idx];
                        let mut depth = 1usize;
                        let mut m = open_idx + 1;
                        while m < bytes.len() {
                            if let Some(end) = consume_raw_string(bytes, m)
                                .or_else(|| consume_char_or_byte_literal(stripped, m))
                                .or_else(|| consume_quoted_string(stripped, m))
                            {
                                m = end;
                                continue;
                            }
                            match bytes[m] {
                                b'{' => depth += 1,
                                b'}' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        return Some((sig, &stripped[open_idx + 1..m]));
                                    }
                                }
                                _ => {}
                            }
                            let ch = stripped[m..].chars().next().expect("valid UTF-8 boundary");
                            m += ch.len_utf8();
                        }
                        return None;
                    }
                }
            }

            let ch = stripped[i..].chars().next().expect("valid UTF-8 boundary");
            i += ch.len_utf8();
        }

        None
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let stripped = strip_rust_comments(raw_src);
        let masked = mask_rust_literals(&stripped);
        let compact_masked = compact_tokens(&masked);

        match file_name {
            "01_sealed_auth_typestate.rs" => {
                if !compact_masked.contains("pub struct Unverified(());")
                    || !compact_masked.contains("pub struct Verified(());")
                    || !compact_masked.contains("pub trait TokenState: sealed::Sealed")
                {
                    return Err(
                        "انتهاك ثابت الإغلاق في التدريب 01: يجب أن تبقى `pub struct Unverified(());` و`pub struct Verified(());` و`pub trait TokenState: sealed::Sealed` سليمة."
                            .to_string(),
                    );
                }
                let Some((handler_sig, _)) =
                    extract_fn_sig_and_body(&stripped, "protected_billing_handler")
                else {
                    return Err(
                        "انتهاك بنية التدريب 01: يجب الإبقاء على `fn protected_billing_handler`."
                            .to_string(),
                    );
                };
                let masked_handler_sig = mask_rust_literals(handler_sig);
                if !contains_ident(&masked_handler_sig, "AuthToken")
                    || !contains_ident(&masked_handler_sig, "Verified")
                {
                    return Err(
                        "انتهاك توقيع التدريب 01: يجب أن يشترط `protected_billing_handler` رمز `AuthToken<...Verified>`."
                            .to_string(),
                    );
                }
                let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                    return Err("انتهاك بنية التدريب 01: يجب الإبقاء على `fn main`.".to_string());
                };
                let masked_main = mask_rust_literals(main_body);
                let compact_main = compact_tokens(&masked_main);
                if !compact_main.contains("protected_billing_handler(")
                    || !compact_main.contains(".verify(")
                    || !compact_main.contains("assert_eq!(")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 01: يجب تمرير الرمز عبر `.verify(...)` ثم `protected_billing_handler(...)` مع الإبقاء على `assert_eq!`."
                            .to_string(),
                    );
                }
                for required in ["\"billing:svc-payments\"", "\"token revoked\""] {
                    if !stripped.contains(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب 01: يجب الإبقاء على التحقق من {required}."
                        ));
                    }
                }
            }
            "02_send_sync_app_state.rs" => {
                if !contains_ident(&masked, "AppState") || !contains_ident(&masked, "in_flight") {
                    return Err(
                        "انتهاك بنية التدريب 02: يجب الإبقاء على هيكل `AppState` وحقله `in_flight`."
                            .to_string(),
                    );
                }
                let Some((mount_sig, _)) = extract_fn_sig_and_body(&stripped, "mount_shared_state")
                else {
                    return Err(
                        "انتهاك بنية التدريب 02: يجب الإبقاء على `fn mount_shared_state`."
                            .to_string(),
                    );
                };
                let compact_mount_sig = compact_tokens(&mask_rust_literals(mount_sig));
                if !compact_mount_sig.contains("Send + Sync + 'static") {
                    return Err(
                        "انتهاك توقيع التدريب 02: يجب الإبقاء على قيد `Send + Sync + 'static` في `mount_shared_state`."
                            .to_string(),
                    );
                }
                let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                    return Err("انتهاك بنية التدريب 02: يجب الإبقاء على `fn main`.".to_string());
                };
                let masked_main = mask_rust_literals(main_body);
                let compact_main = compact_tokens(&masked_main);
                if !compact_main.contains("mount_shared_state(")
                    || !compact_main.contains("assert_eq!(")
                    || !contains_ident(&masked_main, "2")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 02: يجب استدعاء `mount_shared_state(...)` والإبقاء على `assert_eq!(..., 2)` داخل `main`."
                            .to_string(),
                    );
                }
            }
            "03_oneshot_idempotency_lease.rs" => {
                if contains_ident(&masked, "Copy") || contains_ident(&masked, "Clone") {
                    return Err(
                        "انتهاك ثابت التدريب 03: يُمنع إضافة `Copy` أو `Clone` إلى `IdempotencyLease`."
                            .to_string(),
                    );
                }
                let Some((_, fn_body)) = extract_fn_sig_and_body(&stripped, "process_payment")
                else {
                    return Err(
                        "انتهاك بنية التدريب 03: يجب الإبقاء على الدالة `fn process_payment` بجسم متوازن."
                            .to_string(),
                    );
                };
                let compact_body = compact_tokens(&mask_rust_literals(fn_body));
                if !compact_body.contains(".begin(")
                    || !compact_body.contains(".complete(")
                    || !compact_body.contains(".abort(")
                {
                    return Err(
                        "انتهاك ثابت التدريب 03: يجب الإبقاء على `.begin(...)` و`.complete(...)` و`.abort(...)` داخل `process_payment`."
                            .to_string(),
                    );
                }
                let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                    return Err("انتهاك بنية التدريب 03: يجب الإبقاء على `fn main`.".to_string());
                };
                let compact_main = compact_tokens(&mask_rust_literals(main_body));
                if !compact_main.contains("process_payment(")
                    || !compact_main.contains("assert_eq!(")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 03: يجب الإبقاء على استدعاءات `process_payment` وتأكيدات `assert_eq!` داخل `main`."
                            .to_string(),
                    );
                }
                for required in ["\"idem-1\"", "\"idem-2\""] {
                    if !stripped.contains(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب 03: يجب الإبقاء على التحقق من {required}."
                        ));
                    }
                }
            }
            "04_hrtb_from_row_lifetime.rs" => {
                if !compact_masked.contains("trait FromRow<'r>: Sized")
                    || !contains_ident(&masked, "UserRow")
                {
                    return Err(
                        "انتهاك بنية التدريب 04: يجب الإبقاء على `trait FromRow<'r>: Sized` وهيكل `UserRow`."
                            .to_string(),
                    );
                }
                let Some((fetch_sig, fetch_body)) = extract_fn_sig_and_body(&stripped, "fetch_one")
                else {
                    return Err(
                        "انتهاك بنية التدريب 04: يجب الإبقاء على الدالة `fn fetch_one` بجسم متوازن."
                            .to_string(),
                    );
                };
                let compact_sig = compact_tokens(&mask_rust_literals(fetch_sig));
                if !compact_sig.contains("for<") || !compact_sig.contains("FromRow<") {
                    return Err(
                        "انتهاك ثابت HRTB في التدريب 04: يجب استخدام قيد عالي الرتبة `for<'r> FromRow<'r>` في توقيع `fetch_one`."
                            .to_string(),
                    );
                }
                let compact_body = compact_tokens(&mask_rust_literals(fetch_body));
                if !compact_body.contains("T::from_row(") {
                    return Err(
                        "انتهاك ثابت التدريب 04: يجب الإبقاء على استدعاء `T::from_row(...)` داخل `fetch_one`."
                            .to_string(),
                    );
                }
                let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                    return Err("انتهاك بنية التدريب 04: يجب الإبقاء على `fn main`.".to_string());
                };
                let compact_main = compact_tokens(&mask_rust_literals(main_body));
                if !compact_main.contains("fetch_one") || !compact_main.contains("assert_eq!(") {
                    return Err(
                        "انتهاك تأكيدات التدريب 04: يجب الإبقاء على استدعاء `fetch_one` و`assert_eq!` داخل `main`."
                            .to_string(),
                    );
                }
                for required in ["b\"user:salma\"", "\"salma\"", "b\"invalid\""] {
                    if !stripped.contains(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من {required}."
                        ));
                    }
                }
            }
            _ => {}
        }

        Ok(())
    }

    /// فحص ذاتي لحارس التدريبات لضمان دقة إزالة التعليقات وتقنيع الحرفيات ورفض التحايل وقبول الحلول المرجعية.
    fn assert_drill_harness_self_checks() {
        // 1. دقة strip_rust_comments و mask_rust_literals مع الحرفيات الصعبة
        let odd_byte_quote = "let q = b'\"';\n// \"hidden_comment\"\nlet ok = 1;";
        let stripped_byte_quote = strip_rust_comments(odd_byte_quote);
        assert!(
            !stripped_byte_quote.contains("hidden_comment"),
            "self-check: odd b'\"' must not invert comment stripping"
        );
        assert!(stripped_byte_quote.contains("b'\"'"));

        let odd_char_quote =
            "let q = '\"'; /* hidden_block */ let esc = ('\\'', b'\\\\', '\\u{22}', b'\\x22');";
        let stripped_char_quote = strip_rust_comments(odd_char_quote);
        assert!(
            !stripped_char_quote.contains("hidden_block"),
            "self-check: odd '\"' must not invert comment stripping"
        );
        assert!(stripped_char_quote.contains("'\\u{22}'"));

        let raw_and_lifetimes = "fn f<'a>(s: &'a str) -> &'static str {\n    let _a = br#\"/* keep_br */\"#;\n    let _b = cr\"// keep_cr\";\n    'outer: loop { break 'outer \"ok\"; }\n} // strip_me\n";
        let stripped_lifetimes = strip_rust_comments(raw_and_lifetimes);
        assert!(stripped_lifetimes.contains("'a"));
        assert!(stripped_lifetimes.contains("keep_br"));
        assert!(stripped_lifetimes.contains("keep_cr"));
        assert!(!stripped_lifetimes.contains("strip_me"));

        // 2. رفض `fn main() {}` لجميع التدريبات الأربعة
        let all_drills = [
            "01_sealed_auth_typestate.rs",
            "02_send_sync_app_state.rs",
            "03_oneshot_idempotency_lease.rs",
            "04_hrtb_from_row_lifetime.rs",
        ];
        for drill in all_drills {
            assert!(
                verify_drill_source_invariants(drill, "fn main() {}").is_err(),
                "self-check: empty fn main() {{}} must be rejected for {drill}"
            );
        }

        // 3. قبول الحلول المرجعية الصحيحة ورفض محاولات التحايل لكل تدريب
        let valid_01 = r#"
mod auth_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait TokenState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Verified(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl TokenState for Unverified {}
    impl TokenState for Verified {}
    pub struct AuthToken<S: TokenState> { subject: String, jti: String, _state: PhantomData<fn() -> S> }
    impl AuthToken<Unverified> {
        pub fn from_raw(subject: &str, jti: &str) -> Self { Self { subject: subject.to_string(), jti: jti.to_string(), _state: PhantomData } }
        pub fn verify(self, revoked: &[&str]) -> Result<AuthToken<Verified>, &'static str> {
            if self.jti.trim().is_empty() || revoked.contains(&self.jti.as_str()) { return Err("token revoked"); }
            Ok(AuthToken { subject: self.subject, jti: self.jti, _state: PhantomData })
        }
    }
    impl AuthToken<Verified> { pub fn subject(&self) -> &str { &self.subject } }
}
fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
    format!("billing:{}", token.subject())
}
fn main() {
    let revoked = ["jti-stolen-99"];
    let raw = auth_gate::AuthToken::from_raw("svc-payments", "jti-live-01");
    let verified = raw.verify(&revoked).unwrap();
    let out = protected_billing_handler(&verified);
    assert_eq!(out, "billing:svc-payments");
    let stolen = auth_gate::AuthToken::from_raw("attacker", "jti-stolen-99");
    assert_eq!(stolen.verify(&revoked).err(), Some("token revoked"));
}
"#;
        assert!(verify_drill_source_invariants("01_sealed_auth_typestate.rs", valid_01).is_ok());
        let bypass_01_pub_field = valid_01.replace(
            "pub struct Verified(());",
            concat!("pub struct Verified(", "pub ());"),
        );
        assert!(
            verify_drill_source_invariants("01_sealed_auth_typestate.rs", &bypass_01_pub_field)
                .is_err()
        );

        let valid_02 = r#"
use std::sync::{Arc, Mutex};
struct AppState { in_flight: Arc<Mutex<usize>> }
fn mount_shared_state<S: Send + Sync + 'static>(state: S) -> S { state }
fn main() {
    let state = mount_shared_state(AppState { in_flight: Arc::new(Mutex::new(0)) });
    *state.in_flight.lock().unwrap() += 1;
    *state.in_flight.lock().unwrap() += 1;
    assert_eq!(*state.in_flight.lock().unwrap(), 2);
}
"#;
        assert!(verify_drill_source_invariants("02_send_sync_app_state.rs", valid_02).is_ok());
        let bypass_02_drop_bound = valid_02.replace("S: Send + Sync + 'static", "S");
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &bypass_02_drop_bound)
                .is_err()
        );

        let valid_03 = r#"
#[derive(Debug, PartialEq, Eq)]
struct IdempotencyLease { key: String, generation: u64 }
#[derive(Default)]
struct MiniIdemStore { completed: Vec<(String, u64)>, aborted: Vec<(String, u64)> }
impl MiniIdemStore {
    fn begin(&self, key: &str, generation: u64) -> IdempotencyLease { IdempotencyLease { key: key.to_string(), generation } }
    fn complete(&mut self, lease: IdempotencyLease) { self.completed.push((lease.key, lease.generation)); }
    fn abort(&mut self, lease: IdempotencyLease) { self.aborted.push((lease.key, lease.generation)); }
}
fn process_payment(store: &mut MiniIdemStore, key: &str, generation: u64, succeeded: bool) {
    let lease = store.begin(key, generation);
    if succeeded { store.complete(lease); } else { store.abort(lease); }
}
fn main() {
    let mut store = MiniIdemStore::default();
    process_payment(&mut store, "idem-1", 1, true);
    process_payment(&mut store, "idem-2", 2, false);
    assert_eq!(store.completed, vec![("idem-1".to_string(), 1)]);
    assert_eq!(store.aborted, vec![("idem-2".to_string(), 2)]);
}
"#;
        assert!(
            verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", valid_03).is_ok()
        );
        let bypass_03_clone = valid_03.replace(
            "#[derive(Debug, PartialEq, Eq)]",
            "#[derive(Debug, Clone, PartialEq, Eq)]",
        );
        assert!(
            verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", &bypass_03_clone)
                .is_err()
        );

        let valid_04 = r#"
trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }
#[derive(Debug, PartialEq, Eq)]
struct UserRow { name: String }
impl<'r> FromRow<'r> for UserRow {
    fn from_row(raw: &'r str) -> Option<Self> { raw.strip_prefix("user:").map(|name| Self { name: name.to_string() }) }
}
fn fetch_one<T: for<'r> FromRow<'r>>(wire_bytes: &[u8]) -> Option<T> {
    let local_row = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::from_row(&local_row)
}
fn main() {
    let user: Option<UserRow> = fetch_one(b"user:salma");
    assert_eq!(user, Some(UserRow { name: "salma".to_string() }));
    assert_eq!(fetch_one::<UserRow>(b"invalid"), None);
}
"#;
        assert!(verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", valid_04).is_ok());
        let bypass_04_no_hrtb = valid_04.replace(
            "fn fetch_one<T: for<'r> FromRow<'r>>(wire_bytes: &[u8]) -> Option<T>",
            "fn fetch_one<'a, T: FromRow<'a>>(wire_bytes: &[u8]) -> Option<T>",
        );
        assert!(
            verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", &bypass_04_no_hrtb)
                .is_err()
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        use std::fs;
        use std::path::PathBuf;
        use std::process::Command;

        assert_drill_harness_self_checks();

        let drills_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_sealed_auth_typestate.rs",
            "02_send_sync_app_state.rs",
            "03_oneshot_idempotency_lease.rs",
            "04_hrtb_from_row_lifetime.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex05-web-db-drills-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for file_name in expected_drills {
            let src_path = drills_dir.join(file_name);
            let raw_src =
                fs::read_to_string(&src_path).expect("قراءة ملف التدريب للتحقق من ثوابته");
            if let Err(msg) = verify_drill_source_invariants(file_name, &raw_src) {
                failures.push(format!("[{file_name}] {msg}"));
                continue;
            }

            let bin_name = file_name.trim_end_matches(".rs");
            let bin_path = out_dir.join(bin_name);

            let compile = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&src_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            let run = Command::new(&bin_path)
                .output()
                .expect("فشل تشغيل الملف الثنائي للتدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
