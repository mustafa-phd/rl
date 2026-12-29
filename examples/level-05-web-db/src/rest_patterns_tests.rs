use super::*;
use subtle::ConstantTimeEq;

fn expect_proceed<'a>(
    decision: Result<IdempotencyDecision<'a>, RestPatternError>,
) -> IdempotencyLease<'a> {
    match decision {
        Ok(IdempotencyDecision::Proceed(lease)) => lease,
        other => panic!("expected Ok(IdempotencyDecision::Proceed(_)), got {other:?}"),
    }
}

fn complete_201(store: &IdempotencyStore, lease: IdempotencyLease<'_>, body: &[u8]) {
    assert_eq!(
        store.complete(lease, CachedResponse::new(201, body)),
        Ok(())
    );
}

fn assert_replay_201(decision: Result<IdempotencyDecision<'_>, RestPatternError>, body: &[u8]) {
    assert_eq!(
        decision,
        Ok(IdempotencyDecision::Replay(CachedResponse::new(201, body)))
    );
}

#[test]
fn idempotency_store_replays_identical_payload_and_rejects_mismatch_or_inflight() {
    let store = IdempotencyStore::new([0x11; 32], 600, 16);
    let body = br#"{"amount":500,"currency":"USD"}"#;

    // 1) الطلب الأول يحجز المفتاح ذرّيًا ضمن نطاق المستأجر ويعيد تذكرة ملكية معتمة
    let lease1 = expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1000));

    // 2) طلب متزامن بنفس المستأجر والمفتاح والحمولة قبل الاكتمال -> InFlightConflict
    assert_eq!(
        store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1001),
        Err(RestPatternError::InFlightConflict)
    );

    // 3) إعادة استخدام المفتاح بحمولة مختلفة -> PayloadMismatch
    assert_eq!(
        store.begin(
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
    complete_201(&store, lease1, resp_body);
    assert_replay_201(
        store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1005),
        resp_body,
    );

    // 5) بعد انتهاء TTL (1000 + 600 = 1600): يُقلم المفتاح ويُسمح باستخدامه مجددًا
    let lease2 = expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1601));
    assert_eq!(store.abort(lease2), Ok(()));
}

#[test]
fn idempotency_store_isolates_tenants_and_rejects_empty_tenant_id() {
    let store = IdempotencyStore::new([0x22; 32], 600, 16);
    let body_a = br#"{"amount":100,"currency":"USD"}"#;
    let body_b = br#"{"amount":999,"currency":"EUR"}"#;

    // رفض tenant_id الفارغ أو المكوّن من مسافات فقط
    for bad_tenant in ["", "   ", "\t\n"] {
        assert_eq!(
            store.begin(bad_tenant, "idem-1", "POST", "/payments", body_a, 1000),
            Err(RestPatternError::EmptyTenantId)
        );
    }

    // المستأجر A يحجز المفتاح ويكمله
    let lease_a =
        expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1000));
    let resp_body_a = br#"{"payment_id":"pay_a"}"#;
    complete_201(&store, lease_a, resp_body_a);

    // المستأجر B يستخدم نفس المفتاح "idem-1" بحمولة مختلفة -> ينفّذ باستقلال تام بلا Replay ولا PayloadMismatch
    let lease_b =
        expect_proceed(store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1001));
    let resp_body_b = br#"{"payment_id":"pay_b"}"#;
    complete_201(&store, lease_b, resp_body_b);

    // كل مستأجر يستلم استجابته الخاصة فقط
    assert_replay_201(
        store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1002),
        resp_body_a,
    );
    assert_replay_201(
        store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1002),
        resp_body_b,
    );

    // إلغاء حجز جديد عند المستأجر A لا يؤثر على سجل المستأجر B
    let lease_a2 =
        expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1600));
    assert_eq!(store.abort(lease_a2), Ok(()));
    assert_replay_201(
        store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1600),
        resp_body_b,
    );
}

#[test]
fn idempotency_store_enforces_max_entries_and_frees_capacity_after_expiry() {
    let store = IdempotencyStore::new([0x33; 32], 100, 2);
    let body = br#"{"amount":50}"#;

    // المكتمل k1 ينتقل إلى جدول `completed` ولا يجوّع جدول `inflight` (سعته 2)
    let lease_k1 = expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 1000));
    complete_201(&store, lease_k1, b"ok-1");

    // ملء جدول `inflight` بالكامل (max_entries = 2): k2 و k2b
    let _lease_k2 = expect_proceed(store.begin("tenant-a", "k2", "POST", "/payments", body, 1005));
    let _lease_k2b =
        expect_proceed(store.begin("tenant-a", "k2b", "POST", "/payments", body, 1010));

    // إدراج مفتاح جارٍ ثالث (max_entries + 1) يُرفض بخطأ السعة ولا يطرد k1 أو k2 أو k2b
    assert_eq!(
        store.begin("tenant-a", "k3", "POST", "/payments", body, 1020),
        Err(RestPatternError::StoreCapacityExceeded)
    );

    // السجلات النشطة لم تُطرد: k1 يعيد الاستجابة وk2 ما زال InFlight
    assert_replay_201(
        store.begin("tenant-a", "k1", "POST", "/payments", body, 1020),
        b"ok-1",
    );
    assert_eq!(
        store.begin("tenant-a", "k2", "POST", "/payments", body, 1020),
        Err(RestPatternError::InFlightConflict)
    );

    // بعد انتهاء k2 (1005 + 100 = 1105)، يُقلم من كومة الانتهاء وتُحرَّر خانة لـ k3
    let lease_k3_v1 =
        expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 1105));

    // التحقق من أمان رقم الجيل: abort ثم إعادة الإدراج لا تجعل الإدخال القديم يحذف الجديد
    assert_eq!(store.abort(lease_k3_v1), Ok(()));
    let _lease_k3_v2 =
        expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 1150));
    // عند t = 1205 ينتهي الإدخال الملغى القديم (1105 + 100) لكن الإدخال الجديد (1150 + 100 = 1250) يبقى حيًّا
    assert_eq!(
        store.begin("tenant-a", "k3", "POST", "/payments", body, 1205),
        Err(RestPatternError::InFlightConflict)
    );
}

#[test]
fn idempotency_store_rejects_stale_complete_after_ttl_takeover() {
    let store = IdempotencyStore::new([0x44; 32], 600, 16);
    let body = br#"{"amount":250}"#;

    // العامل A يبدأ الطلب ويتعثر بعد انتهاء TTL
    let lease_a = expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1000));

    // العامل B يستولي على المفتاح بعد انتهاء TTL ويكمل الدفعة
    let lease_b = expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1601));
    let resp_body_b = br#"{"payment_id":"pay_worker_b"}"#;
    complete_201(&store, lease_b, resp_body_b);

    // محاولة العامل A المتأخر الكتابة فوق استجابة العامل B تُرفض بـ StaleLease دون أي تعديل
    let stale_resp_a = CachedResponse::new(500, br#"{"error":"stale_worker_a"}"#.as_slice());
    assert_eq!(
        store.complete(lease_a, stale_resp_a),
        Err(RestPatternError::StaleLease)
    );
    assert_replay_201(
        store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1602),
        resp_body_b,
    );
}

#[test]
fn idempotency_store_rejects_stale_abort_after_ttl_takeover() {
    let store = IdempotencyStore::new([0x55; 32], 600, 16);
    let body = br#"{"amount":300}"#;

    // العامل A يبدأ الطلب ويتعثر بعد انتهاء TTL
    let lease_a = expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1000));

    // العامل B يستولي على المفتاح (ما زال InFlight)
    let lease_b = expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1601));

    // abort المتأخر من العامل A يُرفض بـ StaleLease ولا يحذف حجز العامل B
    assert_eq!(store.abort(lease_a), Err(RestPatternError::StaleLease));
    assert_eq!(
        store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1602),
        Err(RestPatternError::InFlightConflict)
    );

    // العامل B ما زال قادرًا على الإكمال بنجاح
    let resp_body_b = br#"{"payment_id":"pay_b_intact"}"#;
    complete_201(&store, lease_b, resp_body_b);
    assert_replay_201(
        store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1603),
        resp_body_b,
    );
}

#[test]
fn idempotency_store_drops_unsettled_lease_and_prevents_cross_store_completion() {
    let store = IdempotencyStore::new([0x66; 32], 600, 16);
    let other_store = IdempotencyStore::new([0x67; 32], 600, 16);
    let body = br#"{"amount":400}"#;

    // 1) إسقاط تذكرة غير مكتملة (RAII Drop) يحرّر الحجز تلقائيًا
    {
        let lease =
            expect_proceed(store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1000));
        assert_eq!(
            store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1001),
            Err(RestPatternError::InFlightConflict)
        );
        drop(lease);
    }

    // بعد الإسقاط يمكن إعادة الحجز فورًا
    let lease = expect_proceed(store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1002));
    // محاولة إكمال التذكرة ضد مخزن آخر تُرفض بـ StaleLease مع الحفاظ على حجز المخزن الأصلي حيًّا
    assert_eq!(
        other_store.complete(lease, CachedResponse::new(201, b"wrong".as_slice())),
        Err(RestPatternError::StaleLease)
    );
    assert_eq!(
        store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1003),
        Err(RestPatternError::InFlightConflict)
    );

    // بعد انتهاء TTL للحجز الأصلي (1002 + 600 = 1602) يمكن الحجز والإكمال بنجاح
    let lease2 = expect_proceed(store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1603));
    let first_body = br#"{"payment_id":"pay_first"}"#;
    complete_201(&store, lease2, first_body);
    assert_replay_201(
        store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1605),
        first_body,
    );
}

#[test]
fn idempotency_store_evicts_earliest_expiring_key_after_backward_clock_step() {
    let store = IdempotencyStore::new([0x77; 32], 600, 2);
    let body = br#"{"amount":75}"#;

    // k1 أُدرج في `inflight` عند t=2000 (ينتهي عند 2600)
    let _lease_k1 = expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 2000));

    // تراجع ساعة النظام (NTP) إلى t=1500: العلامة المائية الرتيبة تحافظ على effective_now=2000 فينتهي k2 عند 2600 أيضًا
    let _lease_k2 = expect_proceed(store.begin("tenant-a", "k2", "POST", "/payments", body, 1500));

    // عند t=2200 ما يزال k1 وk2 حيّين ضمن السعة (2600 > 2200) فلا يُقبل k3 قبل الانتهاء
    assert_eq!(
        store.begin("tenant-a", "k3", "POST", "/payments", body, 2200),
        Err(RestPatternError::StoreCapacityExceeded)
    );
    // عند t=2600 تنتهي الصلاحية الرتيبة وتُحرَّر السعة لـ k3
    let lease_k3 = expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 2600));
    assert_eq!(
        store.begin("tenant-a", "k3", "POST", "/payments", body, 2600),
        Err(RestPatternError::InFlightConflict)
    );
    assert_eq!(store.abort(lease_k3), Ok(()));
}

#[test]
fn idempotency_store_and_key_implement_zeroize_on_drop_and_redact_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<SecretKeyBytes<32>>();
    assert_zeroize_on_drop::<CtDigest32>();
    assert_zeroize_on_drop::<IdempotencyStore>();

    let key = SecretKeyBytes::new([0xDEu8; 32]);
    let key_debug = format!("{key:?}");
    assert_eq!(key_debug, "SecretKeyBytes<32>([REDACTED])");
    assert!(!key_debug.contains("222"));
    assert!(!key_debug.contains("DE"));

    let store = IdempotencyStore::new(key, 600, 16);
    let store_debug = format!("{store:?}");
    assert!(store_debug.contains("[REDACTED]"));
    assert!(!store_debug.contains("222"));
    assert!(!store_debug.contains("DE"));
}

#[test]
fn idempotency_store_streaming_fingerprint_matches_concatenated_and_blinds_composite_keys() {
    let key_bytes = [0x99u8; 32];
    let store = IdempotencyStore::new(key_bytes, 600, 16);
    let body = br#"{"amount":1234,"currency":"USD"}"#;

    // 1) البصمة المتدفقة مطابقة بايتًا ببايت للترميز السابق المسبوق بالطول
    let mut legacy_msg = Vec::new();
    for part in [
        "tenant-a".as_bytes(),
        "POST".as_bytes(),
        "/payments".as_bytes(),
        body.as_slice(),
    ] {
        legacy_msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
        legacy_msg.extend_from_slice(part);
    }
    let typed_key = SecretKeyBytes::new(key_bytes);
    let expected_tag = token_primitives::compute_hs256_mac(&typed_key, &legacy_msg);
    let actual_tag = store.fingerprint("tenant-a", "POST", "/payments", body);
    assert!(bool::from(actual_tag.ct_eq(&expected_tag)));

    // 2) عند Proceed يُعمّى المفتاح المركّب (tenant_id, key) في BlindedKey دون تسريب النص الخام
    let lease = expect_proceed(store.begin(
        "tenant-secret-a",
        "idem-secret-key",
        "POST",
        "/payments",
        body,
        1000,
    ));
    let lease_debug = format!("{lease:?}");
    assert!(lease_debug.contains("[REDACTED]"));
    assert!(!lease_debug.contains("tenant-secret-a"));
    assert!(!lease_debug.contains("idem-secret-key"));
    assert_eq!(store.abort(lease), Ok(()));
}

#[test]
fn idempotency_replay_shares_cached_response_body_via_arc() {
    let store = IdempotencyStore::new([0xAA; 32], 600, 16);
    let req_body = br#"{"amount":4200}"#;

    let lease = expect_proceed(store.begin(
        "tenant-a",
        "idem-arc-body",
        "POST",
        "/payments",
        req_body,
        1000,
    ));
    let body_arc: Arc<[u8]> = vec![b'x'; 4096].into();
    let expected_ptr = Arc::as_ptr(&body_arc);
    store
        .complete(lease, CachedResponse::new(201, body_arc))
        .unwrap();

    let IdempotencyDecision::Replay(replay_1) = store
        .begin(
            "tenant-a",
            "idem-arc-body",
            "POST",
            "/payments",
            req_body,
            1001,
        )
        .unwrap()
    else {
        panic!("expected Replay on first duplicate request");
    };
    let IdempotencyDecision::Replay(replay_2) = store
        .begin(
            "tenant-a",
            "idem-arc-body",
            "POST",
            "/payments",
            req_body,
            1002,
        )
        .unwrap()
    else {
        panic!("expected Replay on second duplicate request");
    };

    assert_eq!(replay_1.status, 201);
    assert_eq!(replay_1.body.len(), 4096);
    assert!(std::ptr::eq(expected_ptr, Arc::as_ptr(&replay_1.body)));
    assert!(Arc::ptr_eq(&replay_1.body, &replay_2.body));
}

#[test]
fn etag_if_none_match_and_if_match_follow_rfc_9110() {
    let strong = EntityTag::try_strong("v42").unwrap();
    let weak = EntityTag::try_weak("v42").unwrap();
    assert!(!strong.is_weak());
    assert_eq!(strong.tag(), "v42");
    assert!(weak.is_weak());
    assert_eq!(weak.tag(), "v42");

    // If-None-Match يستخدم المقارنة الضعيفة -> 304 حتى مع W/
    assert!(is_not_modified(&weak.to_header_value(), &strong));
    assert!(is_not_modified(r#""v1", "v42""#, &strong));
    assert!(!is_not_modified(r#""v41""#, &strong));

    // If-Match يستخدم المقارنة القوية -> يرفض W/"v42" بـ 412 Precondition Failed
    assert_eq!(enforce_if_match(&strong.to_header_value(), &strong), Ok(()));
    assert_eq!(
        enforce_if_match(&weak.to_header_value(), &strong),
        Err(RestPatternError::PreconditionFailed)
    );
    assert_eq!(
        enforce_if_match(r#""v41""#, &strong),
        Err(RestPatternError::PreconditionFailed)
    );
}

#[test]
fn etag_list_parser_preserves_commas_in_quotes_and_validates_etagc_bytes() {
    let comma_tag = EntityTag::try_strong("v1,a").unwrap();
    let weak_comma_tag = EntityTag::try_weak("v2,b").unwrap();
    let header_list = r#""v1,a", W/"v2,b""#;

    // الفواصل داخل علامات الاقتباس محفوظة في If-None-Match وIf-Match
    assert!(is_not_modified(header_list, &comma_tag));
    assert!(is_not_modified(header_list, &weak_comma_tag));
    assert!(!is_not_modified(
        header_list,
        &EntityTag::try_strong("v1").unwrap()
    ));

    assert_eq!(enforce_if_match(header_list, &comma_tag), Ok(()));
    assert_eq!(
        enforce_if_match(header_list, &EntityTag::try_strong("v2,b").unwrap()),
        Err(RestPatternError::PreconditionFailed)
    );

    // قبول بايتات etagc الصالحة (0x21، 0x23..=0x7E، 0x80..=0xFF)
    assert_eq!(
        EntityTag::parse(r#""!v1,a~""#),
        Some(EntityTag::try_strong("!v1,a~").unwrap())
    );
    assert_eq!(
        EntityTag::parse("\"v1,\u{00E9}\""),
        Some(EntityTag::try_strong("v1,\u{00E9}").unwrap())
    );

    // رفض علامات الاقتباس الداخلية ومحارف التحكم والمسافات عند البناء المباشر أيضًا
    for bad_tag in [
        "v1\"a",
        "v1\r\nX-Injected: 1",
        "v1\ra",
        "v1\na",
        "v1\x00a",
        "v1\x7fa",
        "v1 a",
    ] {
        assert_eq!(
            EntityTag::try_strong(bad_tag),
            Err(RestPatternError::InvalidEntityTag),
            "EntityTag::try_strong must reject invalid etagc {bad_tag:?}"
        );
        assert_eq!(
            EntityTag::try_weak(bad_tag),
            Err(RestPatternError::InvalidEntityTag),
            "EntityTag::try_weak must reject invalid etagc {bad_tag:?}"
        );
        assert_eq!(
            EntityTagRef::try_strong(bad_tag),
            Err(RestPatternError::InvalidEntityTag),
            "EntityTagRef::try_strong must reject invalid etagc {bad_tag:?}"
        );
        assert_eq!(
            EntityTagRef::try_weak(bad_tag),
            Err(RestPatternError::InvalidEntityTag),
            "EntityTagRef::try_weak must reject invalid etagc {bad_tag:?}"
        );
    }

    // رفض علامات الاقتباس الداخلية ومحارف التحكم والمسافات والبادئة غير القياسية
    for malformed in [
        r#""v1"a""#,
        "\"v1\x00a\"",
        "\"v1\ra\"",
        "\"v1\na\"",
        "\"v1\x7fa\"",
        "\"v1 a\"",
        r#"w/"v1""#,
        r#""unterminated"#,
    ] {
        assert_eq!(
            EntityTag::parse(malformed),
            None,
            "malformed ETag {malformed:?} must be rejected"
        );
    }
}

#[test]
fn keyset_cursor_pagination_remains_stable_when_new_rows_are_inserted() {
    let mut events = vec![
        TimelineEvent {
            id: 5,
            created_at_unix: 500,
            title: "e5".into(),
        },
        TimelineEvent {
            id: 4,
            created_at_unix: 400,
            title: "e4".into(),
        },
        TimelineEvent {
            id: 3,
            created_at_unix: 300,
            title: "e3".into(),
        },
        TimelineEvent {
            id: 2,
            created_at_unix: 200,
            title: "e2".into(),
        },
    ];

    // الصفحة الأولى (عنصران): e5, e4 — مراجع مستعارة مباشرة دون استنساخ
    let page1 = paginate_keyset(&events, None, 2).unwrap();
    assert_eq!(page1.items.iter().map(|e| e.id).collect::<Vec<_>>(), [5, 4]);
    assert!(std::ptr::eq(page1.items[0], &events[0]));
    assert!(std::ptr::eq(page1.items[1], &events[1]));
    let cursor = page1.next_cursor.unwrap();

    // إدراج عنصر جديد في المقدمة أثناء تصفح العميل (كان سيكرّر e4 في OFFSET!)
    events.insert(
        0,
        TimelineEvent {
            id: 6,
            created_at_unix: 600,
            title: "e6-new".into(),
        },
    );

    // الصفحة الثانية بالمؤشر المعتم تعيد e3, e2 بلا أي تكرار أو تخطّي وبصفر استنساخ
    let page2 = paginate_keyset(&events, Some(&cursor), 2).unwrap();
    assert_eq!(page2.items.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 2]);
    assert!(std::ptr::eq(page2.items[0], &events[3]));
    assert!(std::ptr::eq(page2.items[1], &events[4]));
    assert!(page2.next_cursor.is_none());

    // رفض المؤشر الفاسد
    assert_eq!(
        paginate_keyset(&events, Some("!!!bad-cursor!!!"), 2),
        Err(RestPatternError::InvalidCursor)
    );
}
