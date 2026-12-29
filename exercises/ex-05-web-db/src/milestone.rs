//! # مشروع المرحلة غير المحلول (المستوى 5): بوابة خدمة API ومعاملات محصَّنة (`HardenedGateway`)
//!
//! ادمج مهارات المستوى 5 كاملةً في بوابة خدمة إنتاجية خالية من `unsafe` ومعتمِدة على حزمة `secret-primitives` المحلية لحجب الأسرار وتصفيرها عند الإسقاط:
//! - **تهيئة قاعدة البيانات بفشل مغلق:** التحقق من تسلسل `PRAGMA` (`busy_timeout > 0` قبل `WAL` + `foreign_keys = ON`).
//! - **عزل مسابير السحابة:** `/healthz` (200 دائمًا) و`/readyz` (200/503 حسب الجاهزية) دون المرور ببوابة المصادقة أو التكافؤ.
//! - **المصادقة التشفيرية الصارمة:** إما مفتاح API عبر تحقق **MAC-First** ثابت الزمن (`ApiKeyStore`)،
//!   أو رمز حامل موقَّع عبر `Typestate` مختوم (`SignedAuthToken<Unverified>` -> `SignedAuthToken<Verified>`)
//!   بمفتاح توقيع سري مملوك للبوابة، مع رفض التواقيع المزوَّرة أو المفاتيح الخاطئة أو العبث بالمطالبات
//!   أو انتهاء الصلاحية أو إلغاء `jti` (`JtiRevocationStore`).
//! - **حراسة الحمولة قبل الحجز أو القفل:** فحص استعلام `GraphQL` (`validate_selection_tree`)
//!   أو تأطير `gRPC-Web` (`GrpcWebContentType::parse` + `decode_grpc_web_frames`).
//! - **التكافؤ المعزول بالمستأجر والكتابة الذرّية:** حجز `IdempotencyStore` عبر تذكرة `RAII` (`IdempotencyLease`)،
//!   ثم حجز قفل `BEGIN IMMEDIATE` في `LockCoordinator` عبر حارس `LockGuard`، ثم كتابة ذرّية في `AcidKvLog::insert_batch_atomic`،
//!   مع تحرير القفل والتراجع التلقائي عن تذكرة التكافؤ عبر `Drop` عند أي فشل أو عودة مبكرة بـ `?` أو تزاحم على القفل.
//!
//! شغّل اختبارات مشروع المرحلة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db milestone
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::rc::Rc;

use secret_primitives::{CtDigest32, SecretKeyBytes, SecretString};

use crate::api_keys::{ApiKeyError, ApiKeyStore};
use crate::db_tx::{
    AcidKvLog, DbTxError, LockCoordinator, LockGuard, PragmaCmd, TxBehavior, WriterLockOutcome,
    validate_startup_pragmas,
};
use crate::graphql_guard::{
    GraphqlGuardError, QueryGuardConfig, SelectionNode, validate_selection_tree,
};
use crate::grpc_web::{
    GrpcWebContentType, GrpcWebDecodeLimits, GrpcWebError, decode_grpc_web_frames,
};
use crate::rest_patterns::{
    CachedResponse, IdempotencyDecision, IdempotencyStore, RestPatternError,
};
use crate::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, JtiRevocationStore, SignedAuthToken, SignedTokenError,
    TokenClaims, probe_status,
};

/// أخطاء بوابة الخدمة المحصَّنة.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayError {
    /// فشل تحقق `PRAGMA` أو قفل `LockCoordinator` أو كتابة `AcidKvLog`.
    Db(DbTxError),
    /// فشل مصادقة مفتاح API (`MAC-First` / نطاق / إلغاء / انتهاء).
    ApiKey(ApiKeyError),
    /// فشل التحقق التشفيري من الرمز الحامل (`InvalidMac` / `Expired` / `Revoked`).
    Bearer(SignedTokenError),
    /// رفض استعلام `GraphQL` من الحارس الساكن.
    Graphql(GraphqlGuardError),
    /// رفض ترويسة `Content-Type` أو إطارات `gRPC-Web`.
    GrpcWeb(GrpcWebError),
    /// خطأ في مخزن `Idempotency-Key` (مستأجر/مفتاح فارغ، تعارض حمولة، سعة، أو تذكرة منتهية).
    Idempotency(RestPatternError),
    /// قفل الكتابة `BEGIN IMMEDIATE` مشغول حاليًا (أو اصطُفّت المعاملة بدل التنفيذ الفوري).
    WriteLockContended,
    /// أحد حدود إعدادات البوابة يساوي صفرًا.
    ZeroConfigLimit(&'static str),
    /// أحد حدود إعدادات البوابة يتجاوز السقف الأمني الأعلى المسموح.
    ConfigLimitExceeded {
        field: &'static str,
        value: u64,
        max: u64,
    },
}

/// السقف الأعلى المسموح به لمدة احتفاظ سجل التكافؤ بالثواني (24 ساعة).
pub const MAX_IDEMPOTENCY_TTL_SECS: u64 = 86_400;

/// السقف الأعلى المسموح به لعدد مدخلات مخزن التكافؤ.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 100_000;

/// السقف الأعلى المسموح به لمهلة انتظار قفل قاعدة البيانات بالملي ثانية (60 ثانية).
pub const MAX_BUSY_TIMEOUT_MS: u64 = 60_000;

/// إعدادات تشغيل `HardenedGateway`.
///
/// الحقول خاصة ومحقَّقة عند البناء عبر [`GatewayConfig::try_new`] لمنع تمرير حدود صفرية
/// أو هوامش ساعة غير محدودة عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use ex_05_web_db::milestone::GatewayConfig;
/// use ex_05_web_db::{GrpcWebDecodeLimits, QueryGuardConfig};
///
/// // ❌ خطأ ترجمة E0451: حقول GatewayConfig خاصة ولا يمكن بناؤها مباشرة دون المرور عبر try_new
/// let _forged = GatewayConfig {
///     idempotency_ttl_secs: 0,
///     idempotency_max_entries: 0,
///     busy_timeout_ms: 0,
///     policy_leeway_secs: u64::MAX,
///     graphql: QueryGuardConfig::default(),
///     grpc_web: GrpcWebDecodeLimits::default(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    idempotency_ttl_secs: u64,
    idempotency_max_entries: usize,
    busy_timeout_ms: u64,
    policy_leeway_secs: u64,
    graphql: QueryGuardConfig,
    grpc_web: GrpcWebDecodeLimits,
}

impl GatewayConfig {
    /// ينشئ إعدادات تشغيل محقَّقة لـ `HardenedGateway` مع رفض القيم الصفرية
    /// أو التي تتجاوز السقوف العليا ([`MAX_IDEMPOTENCY_TTL_SECS`]، [`MAX_IDEMPOTENCY_ENTRIES`]،
    /// [`MAX_BUSY_TIMEOUT_MS`]، [`DEFAULT_JWT_MAX_LEEWAY_SECS`]).
    pub const fn try_new(
        idempotency_ttl_secs: u64,
        idempotency_max_entries: usize,
        busy_timeout_ms: u64,
        policy_leeway_secs: u64,
        graphql: QueryGuardConfig,
        grpc_web: GrpcWebDecodeLimits,
    ) -> Result<Self, GatewayError> {
        if idempotency_ttl_secs == 0 {
            return Err(GatewayError::ZeroConfigLimit("idempotency_ttl_secs"));
        }
        if idempotency_ttl_secs > MAX_IDEMPOTENCY_TTL_SECS {
            return Err(GatewayError::ConfigLimitExceeded {
                field: "idempotency_ttl_secs",
                value: idempotency_ttl_secs,
                max: MAX_IDEMPOTENCY_TTL_SECS,
            });
        }
        if idempotency_max_entries == 0 {
            return Err(GatewayError::ZeroConfigLimit("idempotency_max_entries"));
        }
        if idempotency_max_entries > MAX_IDEMPOTENCY_ENTRIES {
            return Err(GatewayError::ConfigLimitExceeded {
                field: "idempotency_max_entries",
                value: idempotency_max_entries as u64,
                max: MAX_IDEMPOTENCY_ENTRIES as u64,
            });
        }
        if busy_timeout_ms == 0 {
            return Err(GatewayError::ZeroConfigLimit("busy_timeout_ms"));
        }
        if busy_timeout_ms > MAX_BUSY_TIMEOUT_MS {
            return Err(GatewayError::ConfigLimitExceeded {
                field: "busy_timeout_ms",
                value: busy_timeout_ms,
                max: MAX_BUSY_TIMEOUT_MS,
            });
        }
        if policy_leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS {
            return Err(GatewayError::ConfigLimitExceeded {
                field: "policy_leeway_secs",
                value: policy_leeway_secs,
                max: DEFAULT_JWT_MAX_LEEWAY_SECS,
            });
        }
        Ok(Self {
            idempotency_ttl_secs,
            idempotency_max_entries,
            busy_timeout_ms,
            policy_leeway_secs,
            graphql,
            grpc_web,
        })
    }

    /// يعيد مدة احتفاظ مخزن التكافؤ بالثواني.
    pub const fn idempotency_ttl_secs(&self) -> u64 {
        self.idempotency_ttl_secs
    }

    /// يعيد السعة القصوى لمخزن التكافؤ.
    pub const fn idempotency_max_entries(&self) -> usize {
        self.idempotency_max_entries
    }

    /// يعيد مهلة انتظار قفل قاعدة البيانات بالملي ثانية.
    pub const fn busy_timeout_ms(&self) -> u64 {
        self.busy_timeout_ms
    }

    /// يعيد هامش انحراف الساعة المسموح به للرموز بالثواني.
    pub const fn policy_leeway_secs(&self) -> u64 {
        self.policy_leeway_secs
    }

    /// يعيد إعدادات حارس `GraphQL`.
    pub const fn graphql(&self) -> QueryGuardConfig {
        self.graphql
    }

    /// يعيد حدود فك ترميز إطارات `gRPC-Web`.
    pub const fn grpc_web(&self) -> GrpcWebDecodeLimits {
        self.grpc_web
    }
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            idempotency_ttl_secs: 600,
            idempotency_max_entries: 64,
            busy_timeout_ms: 5_000,
            policy_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
            graphql: QueryGuardConfig::default(),
            grpc_web: GrpcWebDecodeLimits::default(),
        }
    }
}

/// طريقة المصادقة المرفقة بالطلب.
///
/// يحجب `Debug` كلًا من `raw_key` و`mac` لمنع تسريب الأسرار أو التواقيع في السجلات،
/// وتُغلَّف المادتان السريتان بـ [`SecretString`] و[`CtDigest32`] من `secret-primitives`
/// لضمان التصفير التلقائي عند الإسقاط (`ZeroizeOnDrop`) ومنع اشتقاق `Clone`/`PartialEq`/`Eq`
/// قصيرة الدائرة.
pub enum GatewayAuth {
    /// مفتاح API ثلاثي (`sk_live_<key_id>_<secret>`) مع النطاق المطلوب.
    ApiKey {
        raw_key: SecretString,
        required_scope: String,
    },
    /// رمز حامل موقَّع تشفيريًا يُتحقَّق منه عبر [`SignedAuthToken`] ومفتاح البوابة السري.
    BearerToken {
        claims: TokenClaims,
        mac: CtDigest32,
    },
}

impl fmt::Debug for GatewayAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey {
                raw_key: _,
                required_scope,
            } => f
                .debug_struct("ApiKey")
                .field("raw_key", &"[REDACTED]")
                .field("required_scope", required_scope)
                .finish(),
            Self::BearerToken { claims, mac: _ } => f
                .debug_struct("BearerToken")
                .field("claims", claims)
                .field("mac", &"[REDACTED]")
                .finish(),
        }
    }
}

/// نوع حمولة الطلب الخاضع للحراسة قبل الحجز أو الكتابة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayPayload {
    /// شجرة اختيار `GraphQL` تُفحَص بـ `validate_selection_tree`.
    Graphql { roots: Vec<SelectionNode<'static>> },
    /// إطارات `gRPC-Web` سلكية تُفحَص عبر `GrpcWebContentType::parse` و`decode_grpc_web_frames`.
    GrpcWeb {
        content_type: String,
        wire_bytes: Vec<u8>,
    },
}

/// طلب معاملاتي وارد إلى `HardenedGateway`.
#[derive(Debug)]
pub struct GatewayRequest {
    pub tenant_id: String,
    pub idempotency_key: String,
    pub method: String,
    pub path: String,
    pub auth: GatewayAuth,
    pub payload: GatewayPayload,
    /// الأزواج `(key, value)` المراد إدراجها ذرّيًا في `AcidKvLog`.
    pub writes: Vec<(String, String)>,
    pub now_unix: u64,
}

/// نتيجة تنفيذ طلب عبر `HardenedGateway`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayOutcome {
    /// نُفّذت الكتابة الذرّية بنجاح وخُزّنت الاستجابة في مخزن التكافؤ.
    Executed(CachedResponse),
    /// أُعيدت الاستجابة المخزّنة مسبقًا لنفس `(tenant_id, idempotency_key, canonical_request)` دون لمس القاعدة.
    Replayed(CachedResponse),
}

/// بوابة خدمة API ومعاملات محصَّنة تجمع مكونات المستوى 5 في مسار واحد.
pub struct HardenedGateway {
    config: GatewayConfig,
    api_keys: ApiKeyStore,
    token_signing_key: SecretKeyBytes<32>,
    revocations: JtiRevocationStore,
    idempotency: IdempotencyStore,
    locks: Rc<LockCoordinator>,
    kv_log: AcidKvLog,
    next_tx_id: u64,
    db_ready: bool,
}

impl HardenedGateway {
    /// ينشئ بوابة محصَّنة بفشل مغلق بعد التحقق من سلامة تسلسل `startup_pragmas`.
    ///
    /// **العقد والثوابت:**
    /// - أي مخالفة في `startup_pragmas` تُرفَض فورًا بخطأ `GatewayError::Db`.
    /// - تبدأ البوابة بحالة قاعدة بيانات جاهزة (`db_ready = true`) وبمخازن فارغة مضبوطة وفق `config`
    ///   ومفتاحي `api_key_pepper` و`token_signing_key`.
    pub fn try_new(
        _config: GatewayConfig,
        _api_key_pepper: [u8; 32],
        _token_signing_key: [u8; 32],
        _startup_pragmas: &[PragmaCmd],
    ) -> Result<Self, GatewayError> {
        let _ = validate_startup_pragmas;
        todo!("تحقق من startup_pragmas بفشل مغلق ثم هيّئ مكونات HardenedGateway")
    }

    /// يعيّن جاهزية قاعدة البيانات لفحص `/readyz`.
    pub fn set_db_ready(&mut self, ready: bool) {
        self.db_ready = ready;
    }

    /// يقيّم مسابير السحابة (`/healthz` و`/readyz`) مباشرةً دون المرور ببوابة المصادقة أو التكافؤ.
    pub fn handle_probe(&self, _path: &str) -> u16 {
        let _ = (self.db_ready, probe_status);
        todo!("قيّم مسبار السحابة بناءً على المسار وجاهزية قاعدة البيانات")
    }

    /// وصول قابل للتعديل لمخزن مفاتيح API (لإصدار المفاتيح أو إلغائها في الاختبارات).
    pub fn api_keys_mut(&mut self) -> &mut ApiKeyStore {
        &mut self.api_keys
    }

    /// وصول قابل للتعديل لمخزن إلغاء `jti`.
    pub fn revocations_mut(&mut self) -> &mut JtiRevocationStore {
        &mut self.revocations
    }

    /// وصول مشترك للقراءة والتنسيق إلى منسّق الأقفال.
    pub fn locks(&self) -> &LockCoordinator {
        &self.locks
    }

    /// مقبض مشترك (`Rc<LockCoordinator>`) يتيح للاختبارات حمل [`LockGuard`] خارجي
    /// أثناء استدعاء [`Self::execute_transactional`] لمحاكاة التزاحم على القفل.
    pub fn locks_handle(&self) -> Rc<LockCoordinator> {
        Rc::clone(&self.locks)
    }

    /// وصول للقراءة فقط إلى سجل `AcidKvLog`.
    pub fn kv_log(&self) -> &AcidKvLog {
        &self.kv_log
    }

    /// ينفّذ طلبًا معاملاتيًا وفق ثوابت الأمن والتكافؤ والذرّية التالية:
    ///
    /// **العقد السلوكي والثوابت الأمنية:**
    /// - **المصادقة قبل أي أثر جانبي:** يجب اجتياز المصادقة قبل فحص الحمولة أو حجز التكافؤ أو لمس الأقفال/القاعدة:
    ///   - `GatewayAuth::ApiKey`: تحقق **MAC-First** ثابت الزمن عبر `ApiKeyStore` (`GatewayError::ApiKey`).
    ///   - `GatewayAuth::BearerToken`: تحقق تشفيري إلزامي عبر `SignedAuthToken` باستخدام مفتاح التوقيع
    ///     الداخلي للبوابة ومخزن إلغاء `jti` وهامش السياسة (`GatewayError::Bearer`)؛ تُرفَض الرموز المزوَّرة
    ///     أو غير الموقَّعة أو الموقَّعة بمفتاح مختلف أو المعدَّلة مطالباتها أو المنتهية أو الملغاة،
    ///     بينما تُقبَل الهويات الصالحة بما فيها عناوين البريد الإلكتروني التي تحوي `@` (مثل `alice@example.com`).
    /// - **حراسة الحمولة قبل التكافؤ والقفل:** رفض استعلامات `GraphQL` غير الآمنة (`GatewayError::Graphql`)
    ///   وإطارات/ترويسات `gRPC-Web` المخالفة (`GatewayError::GrpcWeb`) قبل حجز `Idempotency-Key`.
    /// - **التكافؤ المعزول بالمستأجر:** يجب أن تعكس البصمة المعيارية للطلب جميع أزواج `req.writes`
    ///   بحيث يكشف المخزن أي تغيير في المفاتيح أو القيم (`RestPatternError::PayloadMismatch`)،
    ///   ويعيد الطلبات المتطابقة عبر `GatewayOutcome::Replayed` دون لمس القفل أو قاعدة البيانات.
    /// - **الذرّية وتنظيف الموارد تلقائيًا عبر `Drop`:** تتطلب الكتابة قفل `TxBehavior::Immediate` فوريًا؛
    ///   إذا لم يُمنح القفل فورًا يُسقَط كل من `LockGuard` و`IdempotencyLease` تلقائيًا عبر `Drop` وتُعاد `GatewayError::WriteLockContended`.
    ///   عند فشل الكتابة الذرّية في `AcidKvLog` يُحرَّر القفل وتُبطَل تذكرة التكافؤ تلقائيًا عبر `Drop` وتُعاد `GatewayError::Db`.
    ///   عند النجاح تُعتمَد الاستجابة المخبّأة عبر `lease.complete(...)` بحالة `201` وجسم `"committed:<writes_count>"`
    ///   عبر `GatewayOutcome::Executed` ويسقط حارس القفل عند نهاية النطاق.
    pub fn execute_transactional(
        &mut self,
        _req: &GatewayRequest,
    ) -> Result<GatewayOutcome, GatewayError> {
        let _ = (
            &self.config,
            &self.api_keys,
            &self.token_signing_key,
            &self.revocations,
            &self.idempotency,
            &self.locks,
            &self.kv_log,
            self.next_tx_id,
            self.db_ready,
            TxBehavior::Immediate,
            WriterLockOutcome::Acquired,
            std::any::type_name::<LockGuard<'_>>,
            IdempotencyDecision::Replay(CachedResponse {
                status: 200,
                body: Vec::new(),
            }),
            SignedAuthToken::from_signed_parts,
            validate_selection_tree,
            GrpcWebContentType::parse,
            decode_grpc_web_frames,
        );
        todo!(
            "نفّذ خط الأنابيب المحصَّن: المصادقة التشفيرية -> حراسة الحمولة -> التكافؤ -> قفل IMMEDIATE -> الكتابة الذرّية"
        )
    }
}

#[cfg(test)]
#[path = "milestone_tests.rs"]
mod tests;
