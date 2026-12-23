//! # مشروع المرحلة غير المحلول (المستوى 5): بوابة خدمة API ومعاملات محصَّنة (`HardenedGateway`)
//!
//! ادمج مهارات المستوى 5 كاملةً في بوابة خدمة إنتاجية خالية من `unsafe` وبصفر تبعيات خارجية:
//! 1. **تهيئة قاعدة البيانات بفشل مغلق:** التحقق من تسلسل `PRAGMA` (`busy_timeout > 0` قبل `WAL` + `foreign_keys = ON`).
//! 2. **عزل مسابير السحابة:** `/healthz` (200 دائمًا) و `/readyz` (200/503 حسب الجاهزية) دون المرور ببوابة المصادقة أو التكافؤ.
//! 3. **المصادقة الصارمة:** إما مفتاح API عبر تحقق **MAC-First** ثابت الزمن (`ApiKeyStore`)،
//!    أو رمز حامل عبر `Typestate` مختوم (`AuthToken<Unverified>` -> `AuthToken<Verified>`) مع فحص `JtiRevocationStore`.
//! 4. **حراسة الحمولة قبل الحجز أو القفل:** فحص استعلام `GraphQL` (`validate_selection_tree`)
//!    أو تأطير `gRPC-Web` (`GrpcWebContentType::parse` + `decode_grpc_web_frames`).
//! 5. **التكافؤ المعزول بالمستأجر والكتابة الذرّية:** حجز `IdempotencyStore` مع `IdempotencyLease`،
//!    ثم حجز قفل `BEGIN IMMEDIATE` في `LockCoordinator`، ثم كتابة ذرّية في `AcidKvLog::insert_batch_atomic`،
//!    مع تحرير القفل دائمًا وإبطال تذكرة التكافؤ (`abort`) عند أي فشل قاعدة بيانات أو انشغال القفل!
//!
//! شغّل اختبارات مشروع المرحلة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db milestone
//! ```

#![forbid(unsafe_code)]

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
    AuthToken, DEFAULT_JWT_MAX_LEEWAY_SECS, JtiRevocationError, JtiRevocationStore, probe_status,
};

/// أخطاء بوابة الخدمة المحصَّنة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayError {
    /// فشل تحقق `PRAGMA` أو قفل `LockCoordinator` أو كتابة `AcidKvLog`.
    Db(DbTxError),
    /// فشل مصادقة مفتاح API (`MAC-First` / نطاق / إلغاء / انتهاء).
    ApiKey(ApiKeyError),
    /// فشل تحقق `jti` أو هامش الإلغاء للرمز الحامل.
    Bearer(JtiRevocationError),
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayAuth {
    /// مفتاح API ثلاثي (`sk_live_<key_id>_<secret>`) مع النطاق المطلوب.
    ApiKey {
        raw_key: String,
        required_scope: String,
    },
    /// رمز حامل يُمرَّر عبر `AuthToken<Unverified>::from_raw(...).verify(...)`.
    BearerToken { subject: String, jti: String },
}

/// نوع حمولة الطلب الخاضع للحراسة قبل الحجز أو الكتابة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayPayload {
    /// شجرة اختيار `GraphQL` تُفحَص بـ `validate_selection_tree`.
    Graphql { roots: Vec<SelectionNode> },
    /// إطارات `gRPC-Web` سلكية تُفحَص عبر `GrpcWebContentType::parse` و `decode_grpc_web_frames`.
    GrpcWeb {
        content_type: String,
        wire_bytes: Vec<u8>,
    },
}

/// طلب معاملاتي وارد إلى `HardenedGateway`.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    revocations: JtiRevocationStore,
    idempotency: IdempotencyStore,
    locks: LockCoordinator,
    kv_log: AcidKvLog,
    next_tx_id: u64,
    db_ready: bool,
}

impl HardenedGateway {
    /// ينشئ بوابة محصَّنة بعد التحقق الإلزامي من تسلسل `startup_pragmas` بفشل مغلق.
    ///
    /// - يجب أن يجتاز `startup_pragmas` فحص [`validate_startup_pragmas`]، وإلا أعد `Err(GatewayError::Db(err))`.
    /// - يهيّئ `ApiKeyStore::new(api_key_pepper)` و `JtiRevocationStore::new()` و `IdempotencyStore`
    ///   و `LockCoordinator::new(config.busy_timeout_ms)` و `AcidKvLog::new()` و `db_ready = true`.
    pub fn try_new(
        _config: GatewayConfig,
        _api_key_pepper: [u8; 32],
        _startup_pragmas: &[PragmaCmd],
    ) -> Result<Self, GatewayError> {
        let _ = validate_startup_pragmas;
        todo!("تحقق من startup_pragmas بفشل مغلق ثم هيّئ مكونات HardenedGateway")
    }

    /// يعيّن جاهزية قاعدة البيانات لفحص `/readyz`.
    pub fn set_db_ready(&mut self, ready: bool) {
        self.db_ready = ready;
    }

    /// يقيّم مسابير السحابة (`/healthz` و `/readyz`) مباشرةً دون المرور ببوابة المصادقة أو التكافؤ.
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

    /// ينفّذ طلبًا معاملاتيًا عبر خط الأنابيب المحصَّن بالترتيب الإلزامي:
    ///
    /// 1. **المصادقة أولًا:**
    ///    - `GatewayAuth::ApiKey`: تحقّق عبر `self.api_keys.verify(...)` (أخطاء -> `GatewayError::ApiKey`).
    ///    - `GatewayAuth::BearerToken`: أنشئ `AuthToken::from_raw(&subject, &jti)` ثم استدعِ
    ///      `verify(&self.revocations, req.now_unix, self.config.policy_leeway_secs)` (أخطاء -> `GatewayError::Bearer`).
    /// 2. **حراسة الحمولة قبل حجز التكافؤ أو القفل:**
    ///    - `GatewayPayload::Graphql`: استدعِ `validate_selection_tree(&roots, &self.config.graphql)`
    ///      (أخطاء -> `GatewayError::Graphql`).
    ///    - `GatewayPayload::GrpcWeb`: استدعِ `GrpcWebContentType::parse(&content_type)` ثم
    ///      `decode_grpc_web_frames(&wire_bytes, self.config.grpc_web)` (أخطاء -> `GatewayError::GrpcWeb`).
    /// 3. **بصمة الحمولة المعيارية وحجز `IdempotencyStore::begin`:**
    ///    - ابنِ جسمًا حتميًا يمثّل `req.writes` (مثل `k=v\n` لكل زوج) وميّز بين الحمولات المختلفة.
    ///    - استدعِ `self.idempotency.begin(&req.tenant_id, &req.idempotency_key, &req.method, &req.path, &body, req.now_unix)`
    ///      (أخطاء -> `GatewayError::Idempotency`).
    ///    - عند `IdempotencyDecision::Replay(cached)` أعد `Ok(GatewayOutcome::Replayed(cached))` فورًا
    ///      دون لمس `LockCoordinator` أو `AcidKvLog`.
    /// 4. **حجز قفل `BEGIN IMMEDIATE` وتنفيذ الكتابة الذرّية:**
    ///    - خصّص `tx_id` فريدًا (`self.next_tx_id += 1`) وحاول `self.locks.begin(tx_id, TxBehavior::Immediate)`:
    ///      - إذا لم تكن النتيجة `Ok(WriterLockOutcome::Acquired)` (سواء `Queued` أو `Err(_)`):
    ///        حرّر `tx_id` من `self.locks.release(tx_id)`، وأبطل تذكرة التكافؤ عبر `let _ = self.idempotency.abort(lease);`،
    ///        وأعد `Err(GatewayError::WriteLockContended)`.
    ///    - نفّذ `self.kv_log.insert_batch_atomic(&pairs)`:
    ///      - حرّر القفل دائمًا عبر `self.locks.release(tx_id)`.
    ///      - عند فشل الكتابة (`Err(db_err)`): أبطل تذكرة التكافؤ عبر `let _ = self.idempotency.abort(lease);`
    ///        وأعد `Err(GatewayError::Db(db_err))`.
    ///      - عند النجاح: ابنِ `CachedResponse { status: 201, body: format!("committed:{}", req.writes.len()).into_bytes() }`،
    ///        أكمل التذكرة عبر `self.idempotency.complete(lease, response.clone()).map_err(GatewayError::Idempotency)?`،
    ///        وأعد `Ok(GatewayOutcome::Executed(response))`.
    pub fn execute_transactional(
        &mut self,
        _req: &GatewayRequest,
    ) -> Result<GatewayOutcome, GatewayError> {
        let _ = (
            &self.config,
            &self.api_keys,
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
            AuthToken::from_raw,
            validate_selection_tree,
            GrpcWebContentType::parse,
            decode_grpc_web_frames,
        );
        todo!(
            "نفّذ خط الأنابيب المحصَّن: المصادقة -> حراسة الحمولة -> التكافؤ -> قفل IMMEDIATE -> الكتابة الذرّية"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc_web::{GrpcWebFrame, encode_grpc_web_frames};

    const VALID_SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn valid_pragmas() -> [PragmaCmd; 4] {
        [
            PragmaCmd::BusyTimeout(5_000),
            PragmaCmd::ForeignKeys(true),
            PragmaCmd::SynchronousNormal,
            PragmaCmd::JournalModeWal,
        ]
    }

    fn build_gateway() -> (HardenedGateway, String) {
        let mut gw =
            HardenedGateway::try_new(GatewayConfig::default(), [0x42; 32], &valid_pragmas())
                .expect("valid startup pragmas must construct HardenedGateway");
        let api_key = gw
            .api_keys_mut()
            .issue(
                "sk_live",
                "k01",
                "tenant-a",
                VALID_SECRET,
                &["orders:write"],
                None,
            )
            .expect("issuing valid API key must succeed");
        (gw, api_key)
    }

    #[test]
    fn gateway_try_new_rejects_unsafe_startup_pragmas() {
        let wal_first = [
            PragmaCmd::JournalModeWal,
            PragmaCmd::BusyTimeout(5_000),
            PragmaCmd::ForeignKeys(true),
        ];
        assert_eq!(
            HardenedGateway::try_new(GatewayConfig::default(), [0x11; 32], &wal_first).err(),
            Some(GatewayError::Db(DbTxError::MissingBusyTimeoutBeforeWal))
        );

        let no_fk = [PragmaCmd::BusyTimeout(5_000), PragmaCmd::JournalModeWal];
        assert_eq!(
            HardenedGateway::try_new(GatewayConfig::default(), [0x11; 32], &no_fk).err(),
            Some(GatewayError::Db(DbTxError::MissingForeignKeys))
        );
    }

    #[test]
    fn gateway_probes_bypass_auth_and_reflect_readiness() {
        let (mut gw, _) = build_gateway();
        assert_eq!(gw.handle_probe("/healthz"), 200);
        assert_eq!(gw.handle_probe("/readyz"), 200);
        assert_eq!(gw.handle_probe("/unknown"), 404);

        gw.set_db_ready(false);
        assert_eq!(gw.handle_probe("/healthz"), 200);
        assert_eq!(gw.handle_probe("/readyz"), 503);
    }

    #[test]
    fn gateway_enforces_auth_and_payload_guards_before_idempotency_or_db() {
        let (mut gw, api_key) = build_gateway();
        gw.revocations_mut().revoke_until("jti-revoked", 2_000);

        // 1) رفض رمز حامل ملغًى قبل لمس التكافؤ أو قاعدة البيانات
        let revoked_req = GatewayRequest {
            tenant_id: "tenant-a".into(),
            idempotency_key: "idem-auth-1".into(),
            method: "POST".into(),
            path: "/graphql".into(),
            auth: GatewayAuth::BearerToken {
                subject: "alice".into(),
                jti: "jti-revoked".into(),
            },
            payload: GatewayPayload::Graphql {
                roots: vec![SelectionNode::field("createOrder", 5)],
            },
            writes: vec![("ord:1".into(), "pending".into())],
            now_unix: 1_500,
        };
        assert_eq!(
            gw.execute_transactional(&revoked_req),
            Err(GatewayError::Bearer(JtiRevocationError::Revoked))
        );
        assert!(gw.kv_log().is_empty());

        // 2) رفض مفتاح API بنطاق ناقص قبل الحراسة والكتابة
        let bad_scope_req = GatewayRequest {
            auth: GatewayAuth::ApiKey {
                raw_key: api_key.clone(),
                required_scope: "admin:delete".into(),
            },
            ..revoked_req.clone()
        };
        assert_eq!(
            gw.execute_transactional(&bad_scope_req),
            Err(GatewayError::ApiKey(ApiKeyError::MissingScope(
                "admin:delete".into()
            )))
        );
        assert!(gw.kv_log().is_empty());

        // 3) رفض Introspection في GraphQL قبل حجز التكافؤ أو الكتابة
        let introspection_req = GatewayRequest {
            auth: GatewayAuth::ApiKey {
                raw_key: api_key.clone(),
                required_scope: "orders:write".into(),
            },
            payload: GatewayPayload::Graphql {
                roots: vec![SelectionNode::field("__schema", 1)],
            },
            ..revoked_req.clone()
        };
        assert_eq!(
            gw.execute_transactional(&introspection_req),
            Err(GatewayError::Graphql(
                GraphqlGuardError::IntrospectionDisabled
            ))
        );
        assert!(gw.kv_log().is_empty());

        // 4) رفض gRPC-Web بـ Content-Type غير صالح قبل حجز التكافؤ أو الكتابة
        let bad_grpc_req = GatewayRequest {
            auth: GatewayAuth::ApiKey {
                raw_key: api_key,
                required_scope: "orders:write".into(),
            },
            payload: GatewayPayload::GrpcWeb {
                content_type: "application/json".into(),
                wire_bytes: Vec::new(),
            },
            ..revoked_req
        };
        assert!(matches!(
            gw.execute_transactional(&bad_grpc_req),
            Err(GatewayError::GrpcWeb(GrpcWebError::UnsupportedContentType(
                _
            )))
        ));
        assert!(gw.kv_log().is_empty());
    }

    #[test]
    fn gateway_executes_idempotent_tx_replays_and_detects_payload_mismatch() {
        let (mut gw, api_key) = build_gateway();

        let wire = encode_grpc_web_frames(&[
            GrpcWebFrame::Data(vec![0x08, 0x01]),
            GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]),
        ])
        .expect("encoding valid gRPC-Web frames must succeed");

        let req = GatewayRequest {
            tenant_id: "tenant-a".into(),
            idempotency_key: "idem-pay-1".into(),
            method: "POST".into(),
            path: "/orders.Service/Create".into(),
            auth: GatewayAuth::ApiKey {
                raw_key: api_key,
                required_scope: "orders:write".into(),
            },
            payload: GatewayPayload::GrpcWeb {
                content_type: "application/grpc-web+proto".into(),
                wire_bytes: wire,
            },
            writes: vec![
                ("order:100".into(), "paid".into()),
                ("audit:100".into(), "ok".into()),
            ],
            now_unix: 1_000,
        };

        let expected_resp = CachedResponse {
            status: 201,
            body: b"committed:2".to_vec(),
        };
        assert_eq!(
            gw.execute_transactional(&req),
            Ok(GatewayOutcome::Executed(expected_resp.clone()))
        );
        assert_eq!(gw.kv_log().len(), 2);
        assert_eq!(gw.kv_log().get("order:100"), Some("paid"));
        assert_eq!(gw.locks_mut().reserved_writer(), None);

        // إعادة نفس الطلب بنفس المفتاح والحمولة تُعيد الاستجابة المخزّنة دون خطأ DuplicateKey
        assert_eq!(
            gw.execute_transactional(&req),
            Ok(GatewayOutcome::Replayed(expected_resp))
        );
        assert_eq!(gw.kv_log().len(), 2);

        // إعادة نفس مفتاح التكافؤ بحمولة كتابة مختلفة تُرفض بـ PayloadMismatch
        let mut tampered = req;
        tampered.writes = vec![("order:100".into(), "tampered".into())];
        assert_eq!(
            gw.execute_transactional(&tampered),
            Err(GatewayError::Idempotency(RestPatternError::PayloadMismatch))
        );
    }

    #[test]
    fn gateway_rolls_back_db_and_aborts_idempotency_lease_on_duplicate_key_or_busy_lock() {
        let (mut gw, _) = build_gateway();

        let make_req = |idem_key: &str, writes: Vec<(String, String)>| GatewayRequest {
            tenant_id: "tenant-a".into(),
            idempotency_key: idem_key.into(),
            method: "POST".into(),
            path: "/graphql".into(),
            auth: GatewayAuth::BearerToken {
                subject: "svc-orders".into(),
                jti: "jti-live-1".into(),
            },
            payload: GatewayPayload::Graphql {
                roots: vec![SelectionNode::field("createBatch", 4)],
            },
            writes,
            now_unix: 2_000,
        };

        // 1) زرع مفتاح أولي بنجاح
        let seed_req = make_req("idem-seed", vec![("k1".into(), "v1".into())]);
        assert!(matches!(
            gw.execute_transactional(&seed_req),
            Ok(GatewayOutcome::Executed(_))
        ));

        // 2) دفعة تفشل في العنصر الثاني بـ DuplicateKey -> تراجع ذرّي + تحرير القفل + إبطال التذكرة
        let dup_req = make_req(
            "idem-dup",
            vec![
                ("k2".into(), "temp".into()),
                ("k1".into(), "conflict".into()),
            ],
        );
        assert_eq!(
            gw.execute_transactional(&dup_req),
            Err(GatewayError::Db(DbTxError::DuplicateKey("k1".into())))
        );
        assert_eq!(gw.kv_log().get("k2"), None);
        assert_eq!(gw.kv_log().rolled_back_count(), 1);
        assert_eq!(gw.locks_mut().reserved_writer(), None);

        // لأن التذكرة أُبطلت عند الفشل، يمكن إعادة استخدام نفس المفتاح "idem-dup" بحمولة سليمة!
        let retry_ok = make_req("idem-dup", vec![("k2".into(), "clean".into())]);
        assert!(matches!(
            gw.execute_transactional(&retry_ok),
            Ok(GatewayOutcome::Executed(_))
        ));
        assert_eq!(gw.kv_log().get("k2"), Some("clean"));

        // 3) عند انشغال قفل الكتابة BEGIN IMMEDIATE بكَاتب خارجي: رفض بـ WriteLockContended + إبطال التذكرة
        assert_eq!(
            gw.locks_mut().begin(9_999, TxBehavior::Immediate),
            Ok(WriterLockOutcome::Acquired)
        );
        let contended_req = make_req("idem-busy", vec![("k3".into(), "v3".into())]);
        assert_eq!(
            gw.execute_transactional(&contended_req),
            Err(GatewayError::WriteLockContended)
        );
        assert_eq!(gw.kv_log().get("k3"), None);

        // تحرير الكاتب الخارجي ثم إعادة المحاولة بنفس مفتاح التكافؤ تنجح فورًا
        gw.locks_mut().release(9_999);
        assert!(matches!(
            gw.execute_transactional(&contended_req),
            Ok(GatewayOutcome::Executed(_))
        ));
        assert_eq!(gw.kv_log().get("k3"), Some("v3"));
    }
}
