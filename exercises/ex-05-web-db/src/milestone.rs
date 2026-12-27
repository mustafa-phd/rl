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
//! - **التكافؤ المعزول بالمستأجر والكتابة الذرّية:** حجز `IdempotencyStore` مع `IdempotencyLease`،
//!   ثم حجز قفل `BEGIN IMMEDIATE` في `LockCoordinator`، ثم كتابة ذرّية في `AcidKvLog::insert_batch_atomic`،
//!   مع تحرير القفل دائمًا وإبطال تذكرة التكافؤ (`abort`) عند أي فشل قاعدة بيانات أو تزاحم على القفل.
//!
//! شغّل اختبارات مشروع المرحلة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db milestone
//! ```

#![forbid(unsafe_code)]

use std::fmt;

use secret_primitives::{CtDigest32, SecretString};

use crate::api_keys::{ApiKeyError, ApiKeyStore};
use crate::db_tx::{
    AcidKvLog, DbTxError, LockCoordinator, PragmaCmd, TxBehavior, WriterLockOutcome,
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
}

/// إعدادات تشغيل `HardenedGateway`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    pub idempotency_ttl_secs: u64,
    pub idempotency_max_entries: usize,
    pub busy_timeout_ms: u64,
    pub policy_leeway_secs: u64,
    pub graphql: QueryGuardConfig,
    pub grpc_web: GrpcWebDecodeLimits,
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
    token_signing_key: [u8; 32],
    revocations: JtiRevocationStore,
    idempotency: IdempotencyStore,
    locks: LockCoordinator,
    kv_log: AcidKvLog,
    next_tx_id: u64,
    db_ready: bool,
}

impl Drop for HardenedGateway {
    fn drop(&mut self) {
        self.token_signing_key.fill(0);
        std::hint::black_box(&self.token_signing_key);
    }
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

    /// وصول قابل للتعديل لمنسّق الأقفال (لمحاكاة التزاحم في الاختبارات).
    pub fn locks_mut(&mut self) -> &mut LockCoordinator {
        &mut self.locks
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
    /// - **الذرّية وتنظيف الموارد عند الفشل:** تتطلب الكتابة قفل `TxBehavior::Immediate` فوريًا؛
    ///   إذا لم يُمنح القفل فورًا يجب تنظيف المعاملة وإبطال تذكرة التكافؤ وإرجاع `GatewayError::WriteLockContended`.
    ///   عند فشل الكتابة الذرّية في `AcidKvLog` يجب تحرير القفل وإبطال تذكرة التكافؤ وإرجاع `GatewayError::Db`.
    ///   عند النجاح تُحرَّر المعاملة وتُعتمَد استجابة مخبّأة بحالة `201` وجسم `"committed:<writes_count>"`
    ///   عبر `GatewayOutcome::Executed`.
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
