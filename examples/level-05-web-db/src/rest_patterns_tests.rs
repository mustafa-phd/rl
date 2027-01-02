use super::*;

#[path = "rest_patterns_extra_tests.rs"]
mod extra;

pub(super) fn expect_proceed<'a>(
    decision: Result<RestIdempotencyDecision<'a>, RestPatternError>,
) -> RestIdempotencyLease<'a> {
    match decision {
        Ok(IdempotencyDecision::Proceed(lease)) => lease,
        other => panic!("expected Ok(IdempotencyDecision::Proceed(_)), got {other:?}"),
    }
}

fn complete_201(
    store: &RestIdempotencyStore,
    lease: RestIdempotencyLease<'_>,
    body: &[u8],
    now_unix: u64,
) {
    assert_eq!(
        store.complete_at(lease, CachedResponse::new(201, body), now_unix),
        Ok(())
    );
}

fn assert_replay_201(decision: Result<RestIdempotencyDecision<'_>, RestPatternError>, body: &[u8]) {
    assert_eq!(
        decision,
        Ok(IdempotencyDecision::Replay(CachedResponse::new(201, body)))
    );
}

#[test]
fn idempotency_store_replays_identical_payload_and_rejects_mismatch_or_inflight() {
    let store = new_rest_idempotency_store([0x11; 32], 600, 16).unwrap();
    let body = br#"{"amount":500,"currency":"USD"}"#;

    // 1) الطلب الأول يحجز المفتاح ذرّيًا ضمن نطاق المستأجر ويعيد تذكرة ملكية معتمة
    let lease1 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "idem-1",
        "POST",
        "/payments",
        body,
        1000,
    ));

    // 2) طلب متزامن بنفس المستأجر والمفتاح والحمولة قبل الاكتمال -> InFlightConflict
    assert_eq!(
        begin_rest_idempotency(
            &store,
            "tenant-a",
            "idem-1",
            "POST",
            "/payments",
            body,
            1001
        ),
        Err(RestPatternError::InFlightConflict)
    );

    // 3) إعادة استخدام المفتاح بحمولة مختلفة -> PayloadMismatch
    assert_eq!(
        begin_rest_idempotency(
            &store,
            "tenant-a",
            "idem-1",
            "POST",
            "/payments",
            br#"{"amount":999,"currency":"USD"}"#,
            1001,
        ),
        Err(RestPatternError::PayloadMismatch)
    );

    // 4) بعد الاكتمال: تكرار نفس الطلب يعيد الاستجابة المخزّنة دون إعادة التنفيذ
    let resp_body = br#"{"payment_id":"pay_42"}"#;
    complete_201(&store, lease1, resp_body, 1000);
    assert_replay_201(
        begin_rest_idempotency(
            &store,
            "tenant-a",
            "idem-1",
            "POST",
            "/payments",
            body,
            1005,
        ),
        resp_body,
    );

    // 5) بعد انتهاء TTL (1000 + 600 = 1600): يُقلم المفتاح ويُسمح باستخدامه مجددًا
    let lease2 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "idem-1",
        "POST",
        "/payments",
        body,
        1601,
    ));
    assert_eq!(store.abort(lease2), Ok(()));
}

#[test]
fn idempotency_store_isolates_tenants_and_rejects_empty_tenant_id() {
    let store = new_rest_idempotency_store([0x22; 32], 600, 16).unwrap();
    let body_a = br#"{"amount":100,"currency":"USD"}"#;
    let body_b = br#"{"amount":999,"currency":"EUR"}"#;

    // رفض tenant_id الفارغ أو المكوّن من مسافات فقط
    for bad_tenant in ["", "   ", "\t\n"] {
        assert_eq!(
            begin_rest_idempotency(
                &store,
                bad_tenant,
                "idem-1",
                "POST",
                "/payments",
                body_a,
                1000
            ),
            Err(RestPatternError::EmptyTenantId)
        );
    }

    // المستأجر A يحجز المفتاح ويكمله
    let lease_a = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "idem-1",
        "POST",
        "/payments",
        body_a,
        1000,
    ));
    let resp_body_a = br#"{"payment_id":"pay_a"}"#;
    complete_201(&store, lease_a, resp_body_a, 1000);

    // المستأجر B يستخدم نفس المفتاح "idem-1" بحمولة مختلفة -> ينفّذ باستقلال تام بلا Replay ولا PayloadMismatch
    let lease_b = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-b",
        "idem-1",
        "POST",
        "/payments",
        body_b,
        1001,
    ));
    let resp_body_b = br#"{"payment_id":"pay_b"}"#;
    complete_201(&store, lease_b, resp_body_b, 1001);

    // كل مستأجر يستلم استجابته الخاصة فقط
    assert_replay_201(
        begin_rest_idempotency(
            &store,
            "tenant-a",
            "idem-1",
            "POST",
            "/payments",
            body_a,
            1002,
        ),
        resp_body_a,
    );
    assert_replay_201(
        begin_rest_idempotency(
            &store,
            "tenant-b",
            "idem-1",
            "POST",
            "/payments",
            body_b,
            1002,
        ),
        resp_body_b,
    );

    // إلغاء حجز جديد عند المستأجر A لا يؤثر على سجل المستأجر B
    let lease_a2 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "idem-1",
        "POST",
        "/payments",
        body_a,
        1600,
    ));
    assert_eq!(store.abort(lease_a2), Ok(()));
    assert_replay_201(
        begin_rest_idempotency(
            &store,
            "tenant-b",
            "idem-1",
            "POST",
            "/payments",
            body_b,
            1600,
        ),
        resp_body_b,
    );
}

#[test]
fn idempotency_store_enforces_max_entries_and_frees_capacity_after_expiry() {
    let store = new_rest_idempotency_store([0x33; 32], 100, 2).unwrap();
    let body = br#"{"amount":50}"#;

    // المكتمل k1 ينتقل إلى جدول `completed` ولا يجوّع جدول `inflight` (سعته 2)
    let lease_k1 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k1",
        "POST",
        "/payments",
        body,
        1000,
    ));
    complete_201(&store, lease_k1, b"ok-1", 1000);

    // ملء جدول `inflight` بالكامل (max_entries = 2): k2 و k2b
    let _lease_k2 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k2",
        "POST",
        "/payments",
        body,
        1005,
    ));
    let _lease_k2b = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k2b",
        "POST",
        "/payments",
        body,
        1010,
    ));

    // إدراج مفتاح جارٍ ثالث (max_entries + 1) يُرفض بخطأ السعة ولا يطرد k1 أو k2 أو k2b
    assert_eq!(
        begin_rest_idempotency(&store, "tenant-a", "k3", "POST", "/payments", body, 1020),
        Err(RestPatternError::StoreCapacityExceeded)
    );

    // السجلات النشطة لم تُطرد: k1 يعيد الاستجابة وk2 ما زال InFlight
    assert_replay_201(
        begin_rest_idempotency(&store, "tenant-a", "k1", "POST", "/payments", body, 1020),
        b"ok-1",
    );
    assert_eq!(
        begin_rest_idempotency(&store, "tenant-a", "k2", "POST", "/payments", body, 1020),
        Err(RestPatternError::InFlightConflict)
    );

    // بعد انتهاء k2 (1005 + 100 = 1105)، يُقلم من كومة الانتهاء وتُحرَّر خانة لـ k3
    let lease_k3_v1 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k3",
        "POST",
        "/payments",
        body,
        1105,
    ));

    // التحقق من أمان رقم الجيل: abort ثم إعادة الإدراج لا تجعل الإدخال القديم يحذف الجديد
    assert_eq!(store.abort(lease_k3_v1), Ok(()));
    let _lease_k3_v2 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k3",
        "POST",
        "/payments",
        body,
        1150,
    ));
    // عند t = 1205 ينتهي الإدخال الملغى القديم (1105 + 100) لكن الإدخال الجديد (1150 + 100 = 1250) يبقى حيًّا
    assert_eq!(
        begin_rest_idempotency(&store, "tenant-a", "k3", "POST", "/payments", body, 1205),
        Err(RestPatternError::InFlightConflict)
    );
}

#[test]
fn idempotency_store_rejects_stale_complete_after_ttl_takeover() {
    let store = new_rest_idempotency_store([0x44; 32], 600, 16).unwrap();
    let body = br#"{"amount":250}"#;

    // العامل A يبدأ الطلب ويتعثر بعد انتهاء TTL
    let lease_a = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "pay-1",
        "POST",
        "/payments",
        body,
        1000,
    ));

    // العامل B يستولي على المفتاح بعد انتهاء TTL ويكمل الدفعة
    let lease_b = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "pay-1",
        "POST",
        "/payments",
        body,
        1601,
    ));
    let resp_body_b = br#"{"payment_id":"pay_worker_b"}"#;
    complete_201(&store, lease_b, resp_body_b, 1601);

    // محاولة العامل A المتأخر الكتابة فوق استجابة العامل B تُرفض بـ StaleLease دون أي تعديل
    let stale_resp_a = CachedResponse::new(500, br#"{"error":"stale_worker_a"}"#.as_slice());
    assert_eq!(
        store.complete_at(lease_a, stale_resp_a, 1000),
        Err(idempotency_primitives::LeaseSettlementError::Idempotency(
            IdempotencyError::StaleLease
        ))
    );
    assert_replay_201(
        begin_rest_idempotency(&store, "tenant-a", "pay-1", "POST", "/payments", body, 1602),
        resp_body_b,
    );
}

#[test]
fn idempotency_store_rejects_stale_abort_after_ttl_takeover() {
    let store = new_rest_idempotency_store([0x55; 32], 600, 16).unwrap();
    let body = br#"{"amount":300}"#;

    // العامل A يبدأ الطلب ويتعثر بعد انتهاء TTL
    let lease_a = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "pay-2",
        "POST",
        "/payments",
        body,
        1000,
    ));

    // العامل B يستولي على المفتاح (ما زال InFlight)
    let lease_b = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "pay-2",
        "POST",
        "/payments",
        body,
        1601,
    ));

    // abort المتأخر من العامل A يُرفض بـ StaleLease ولا يحذف حجز العامل B
    assert_eq!(
        store.abort(lease_a),
        Err(idempotency_primitives::LeaseSettlementError::Idempotency(
            IdempotencyError::StaleLease
        ))
    );
    assert_eq!(
        begin_rest_idempotency(&store, "tenant-a", "pay-2", "POST", "/payments", body, 1602),
        Err(RestPatternError::InFlightConflict)
    );

    // العامل B ما زال قادرًا على الإكمال بنجاح
    let resp_body_b = br#"{"payment_id":"pay_b_intact"}"#;
    complete_201(&store, lease_b, resp_body_b, 1601);
    assert_replay_201(
        begin_rest_idempotency(&store, "tenant-a", "pay-2", "POST", "/payments", body, 1603),
        resp_body_b,
    );
}

#[test]
fn idempotency_store_drops_unsettled_lease_and_prevents_cross_store_completion() {
    let store = new_rest_idempotency_store([0x66; 32], 600, 16).unwrap();
    let other_store = new_rest_idempotency_store([0x67; 32], 600, 16).unwrap();
    let body = br#"{"amount":400}"#;

    // 1) إسقاط تذكرة غير مكتملة (RAII Drop) يحرّر الحجز تلقائيًا
    {
        let lease = expect_proceed(begin_rest_idempotency(
            &store,
            "tenant-a",
            "pay-3",
            "POST",
            "/payments",
            body,
            1000,
        ));
        assert_eq!(
            begin_rest_idempotency(&store, "tenant-a", "pay-3", "POST", "/payments", body, 1001),
            Err(RestPatternError::InFlightConflict)
        );
        drop(lease);
    }

    // بعد الإسقاط يمكن إعادة الحجز فورًا
    let lease = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "pay-3",
        "POST",
        "/payments",
        body,
        1002,
    ));
    // محاولة إكمال التذكرة ضد مخزن آخر تُرفض بـ StoreMismatch وتُعيد التذكرة غير مستهلَكة دون تحرير قفل المخزن الأصلي
    let recovered_lease = other_store
        .complete_at(lease, CachedResponse::new(201, b"wrong".as_slice()), 1002)
        .unwrap_err()
        .into_lease()
        .expect("expected StoreMismatch returning unconsumed lease");
    assert_eq!(store.inflight_len(), Ok(1));
    assert_eq!(
        begin_rest_idempotency(&store, "tenant-a", "pay-3", "POST", "/payments", body, 1003),
        Err(RestPatternError::InFlightConflict)
    );

    // بعد استعادة التذكرة يمكن إكمالها بنجاح على المخزن الأصلي وإعادة الاستجابة
    let first_body = br#"{"payment_id":"pay_first"}"#;
    complete_201(&store, recovered_lease, first_body, 1003);
    assert_replay_201(
        begin_rest_idempotency(&store, "tenant-a", "pay-3", "POST", "/payments", body, 1005),
        first_body,
    );
}

#[test]
fn begin_rest_idempotency_preserves_clock_overflow_without_leaking_inflight() {
    let store = new_rest_idempotency_store([0x77; 32], 600, 16).unwrap();
    let body = br#"{"amount":500}"#;

    let err = begin_rest_idempotency(
        &store,
        "tenant-a",
        "overflow-1",
        "POST",
        "/payments",
        body,
        u64::MAX,
    )
    .unwrap_err();
    assert_eq!(err, RestPatternError::Clock(ClockError::ClockOverflow));
    assert_eq!(store.inflight_len(), Ok(0));
}

#[test]
fn from_idempotency_error_preserves_clock_and_store_variants_with_error_source() {
    use std::error::Error as _;

    for clock_err in [
        ClockError::ClockOverflow,
        ClockError::BeforeUnixEpoch,
        ClockError::Unavailable,
    ] {
        let mapped = RestPatternError::from(IdempotencyError::Clock(clock_err));
        assert_eq!(mapped, RestPatternError::Clock(clock_err));
        let source = mapped
            .source()
            .expect("RestPatternError::Clock must expose ClockError as Error::source");
        assert_eq!(source.downcast_ref::<ClockError>(), Some(&clock_err));
    }

    let invalid_cfg = RestPatternError::from(IdempotencyError::InvalidConfig);
    assert_eq!(
        invalid_cfg,
        RestPatternError::IdempotencyStore(IdempotencyError::InvalidConfig)
    );
    let source = invalid_cfg
        .source()
        .expect("RestPatternError::IdempotencyStore must expose IdempotencyError as Error::source");
    assert_eq!(
        source.downcast_ref::<IdempotencyError>(),
        Some(&IdempotencyError::InvalidConfig)
    );
}

#[test]
fn new_rest_idempotency_store_fails_closed_on_zero_ttl_or_max_entries() {
    assert_eq!(
        new_rest_idempotency_store([0x88; 32], 0, 16).unwrap_err(),
        RestPatternError::IdempotencyStore(IdempotencyError::InvalidConfig)
    );
    assert_eq!(
        new_rest_idempotency_store([0x88; 32], 600, 0).unwrap_err(),
        RestPatternError::IdempotencyStore(IdempotencyError::InvalidConfig)
    );
    assert_eq!(
        new_rest_idempotency_store([0x88; 32], 0, 0).unwrap_err(),
        RestPatternError::IdempotencyStore(IdempotencyError::InvalidConfig)
    );
    assert!(new_rest_idempotency_store([0x88; 32], 1, 1).is_ok());
}
