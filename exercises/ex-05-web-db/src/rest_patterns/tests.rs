use super::idempotency::StreamingSha256;
use super::*;
use secret_primitives::CtDigest32;

fn expect_proceed<'a>(
    decision: Result<IdempotencyDecision<'a>, RestPatternError>,
) -> IdempotencyLease<'a> {
    match decision {
        Ok(IdempotencyDecision::Proceed(lease)) => lease,
        other => panic!("expected Ok(IdempotencyDecision::Proceed(_)), got {other:?}"),
    }
}

fn cached_resp(status: u16, body: &[u8]) -> CachedResponse {
    CachedResponse {
        status,
        body: body.to_vec(),
    }
}

fn complete_201(lease: IdempotencyLease<'_>, body: &[u8]) {
    assert_eq!(lease.complete(cached_resp(201, body)), Ok(()));
}

fn assert_replay_201(decision: Result<IdempotencyDecision<'_>, RestPatternError>, body: &[u8]) {
    assert_eq!(
        decision,
        Ok(IdempotencyDecision::Replay(cached_resp(201, body)))
    );
}

#[test]
fn idempotency_store_scopes_by_tenant_replays_detects_conflicts_and_prunes_ttl_and_capacity() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("../rest_patterns.rs"))
        .expect("rest_patterns.rs must parse cleanly");
    ast.assert_non_exhaustive("src/rest_patterns.rs", &["RestPatternError"])
        .expect("حارس #[non_exhaustive] على RestPatternError");

    // 0) بصمة الطلب المتدفقة (SHA-256) حتمية، حساسة لتغيير الحمولة، ومحمية من التباس الحدود
    let mut sha = StreamingSha256::new();
    sha.update(b"abc");
    assert_eq!(
        sha.finalize(),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );

    rl_test_utils::assert_zeroize_on_drop::<CtDigest32>();
    let fp1: CtDigest32 =
        IdempotencyStore::request_fingerprint("POST", "/payments", br#"{"amount":500}"#);
    let fp2 = IdempotencyStore::request_fingerprint("POST", "/payments", br#"{"amount":500}"#);
    let fp_diff = IdempotencyStore::request_fingerprint("POST", "/payments", br#"{"amount":501}"#);
    assert_eq!(fp1, fp2);
    assert_ne!(fp1, fp_diff);
    assert!(format!("{fp1:?}").contains("[REDACTED]"));
    assert_ne!(
        IdempotencyStore::request_fingerprint("PO", "ST/a", b"b"),
        IdempotencyStore::request_fingerprint("POST", "/a", b"b")
    );

    let store = IdempotencyStore::try_new(600, 2).unwrap();
    assert_eq!(store.max_entries(), 2);
    let body = br#"{"amount":500,"currency":"USD"}"#;

    // 1) رفض المستأجر أو المفتاح الفارغ
    assert_eq!(
        store.begin("   ", "idem-1", "POST", "/payments", body, 1_000),
        Err(RestPatternError::EmptyTenantId)
    );
    assert_eq!(
        store.begin("tenant-a", " ", "POST", "/payments", body, 1_000),
        Err(RestPatternError::EmptyIdempotencyKey)
    );

    // 2) الحجز الأول ينجح ويعيد تذكرة ملكية، والمتزامن يعيد InFlightConflict، واختلاف الحمولة يعيد PayloadMismatch
    let lease_a =
        expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_000));
    assert_eq!(
        store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_001),
        Err(RestPatternError::InFlightConflict)
    );
    assert_eq!(
        store.begin(
            "tenant-a",
            "idem-1",
            "POST",
            "/payments",
            br#"{"amount":999,"currency":"USD"}"#,
            1_001,
        ),
        Err(RestPatternError::PayloadMismatch)
    );

    // 3) عزل المستأجرين: نفس المفتاح لمستأجر آخر يُعامل كحجز مستقل تمامًا
    let lease_b =
        expect_proceed(store.begin("tenant-b", "idem-1", "POST", "/payments", body, 1_002));
    assert_eq!(store.len(), 2);

    // 4) بلوغ السعة القصوى (max_entries = 2) يرفض مفتاحًا جديدًا قبل انتهاء TTL
    assert_eq!(
        store.begin("tenant-c", "idem-2", "POST", "/payments", body, 1_003),
        Err(RestPatternError::CapacityExceeded)
    );

    // 5) بعد الاكتمال: الإعادة تعيد الاستجابة المخزّنة لنفس المستأجر فقط
    let resp_body = br#"{"payment_id":"pay_42"}"#;
    complete_201(lease_a, resp_body);
    assert_replay_201(
        store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_005),
        resp_body,
    );

    // 6) تحرير حجز عبر lease.abort() يفتح مكانًا في السعة
    assert_eq!(lease_b.abort(), Ok(()));
    assert_eq!(store.len(), 1);

    // 7) بعد انتهاء TTL (1000 + 600 = 1600): يُقلَّم السجل القديم ويسمح بحجز جديد
    let _lease_a2 =
        expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_600));
}

#[test]
fn idempotency_store_rejects_stale_complete_and_stale_abort_after_takeover() {
    let store = IdempotencyStore::try_new(600, 4).expect("IdempotencyStore::try_new");
    let body = br#"{"amount":250}"#;

    // العامل A يحجز pay-1 ويتعثر إلى ما بعد انتهاء TTL
    let lease_a1 =
        expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_000));
    // العامل B يستولي على pay-1 ويكمله
    let lease_b1 =
        expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_601));
    let resp_body_b1 = br#"{"payment_id":"pay_b1"}"#;
    complete_201(lease_b1, resp_body_b1);

    // complete المتأخر من العامل A يُرفض بـ StaleLease ولا يبدّل استجابة B
    assert_eq!(
        lease_a1.complete(cached_resp(500, b"stale")),
        Err(RestPatternError::StaleLease)
    );
    assert_replay_201(
        store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_602),
        resp_body_b1,
    );

    // العامل A يحجز pay-2 ويتعثر، ثم يستولي العامل B عليه؛ abort من A يُرفض دون حذف حجز B
    let lease_a2 =
        expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_000));
    let lease_b2 =
        expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_601));
    assert_eq!(lease_a2.abort(), Err(RestPatternError::StaleLease));
    assert_eq!(
        store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_602),
        Err(RestPatternError::InFlightConflict)
    );
    let resp_body_b2 = br#"{"payment_id":"pay_b2"}"#;
    complete_201(lease_b2, resp_body_b2);
    assert_replay_201(
        store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_603),
        resp_body_b2,
    );
}

#[test]
fn idempotency_store_rejects_double_complete_and_evicts_after_backward_clock_step() {
    let store = IdempotencyStore::try_new(600, 2).expect("IdempotencyStore::try_new");
    let body = br#"{"amount":100}"#;

    // 1) الإكمال المكرر بنفس الجيل يُرفض بـ StaleLease ويُبقي الاستجابة الأولى
    let lease_k1 = expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 2_000));
    let duplicate_lease_k1 = IdempotencyLease {
        store: &store,
        blinded_key: store.blind_key("tenant-a", "k1"),
        generation: lease_k1.generation(),
        settled: false,
    };
    complete_201(lease_k1, b"resp-k1");
    assert_eq!(
        duplicate_lease_k1.complete(cached_resp(201, b"overwrite")),
        Err(RestPatternError::StaleLease)
    );
    assert_eq!(store.watermark(), Some(2_000));

    // 2) رفض فيضان الساعة عند u64::MAX و u64::MAX - 599 بـ ClockOverflow دون تلويث العلامة المائية
    assert_eq!(
        store.begin("tenant-a", "k-ovf1", "POST", "/payments", body, u64::MAX),
        Err(RestPatternError::ClockOverflow)
    );
    assert_eq!(
        store.begin(
            "tenant-a",
            "k-ovf2",
            "POST",
            "/payments",
            body,
            u64::MAX - 599
        ),
        Err(RestPatternError::ClockOverflow)
    );
    assert_eq!(store.watermark(), Some(2_000));

    // 3) تراجع ساعة النظام إلى t=1500 يُقيَّد بالعلامة المائية الرتيبة (effective_now = 2_000)
    // فيحصل k2 على انتهاء 2_600 مثل k1 ولا يُحيي السجلات المنتهية بعد t=2_600.
    let _lease_k2 = expect_proceed(store.begin("tenant-a", "k2", "POST", "/payments", body, 1_500));
    assert_eq!(
        store.begin("tenant-a", "k3", "POST", "/payments", body, 2_200),
        Err(RestPatternError::CapacityExceeded)
    );

    // عند t=2600 يُقلم k1 و k2 المنتهيان وتُفتح خانة لـ k3، وتراجع الساعة إلى t=2100 لا يُحيي k1
    let lease_k3 = expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 2_600));
    assert_eq!(store.watermark(), Some(2_600));
    assert_eq!(lease_k3.abort(), Ok(()));
    let lease_k1_fresh =
        expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 2_100));
    assert_eq!(lease_k1_fresh.abort(), Ok(()));
}

#[test]
fn idempotency_lease_drop_rolls_back_on_early_return_and_panic_without_touching_newer_gen() {
    let store = IdempotencyStore::try_new(600, 4).expect("IdempotencyStore::try_new");
    let body = br#"{"amount":75}"#;

    // 1) عودة مبكرة عبر `?` تسقط التذكرة تلقائيًا وتفتح المفتاح لإعادة المحاولة فورًا
    let early_return = || -> Result<(), &'static str> {
        let _lease = expect_proceed(store.begin("tenant-a", "k-err", "POST", "/pay", body, 1_000));
        assert_eq!(store.len(), 1);
        Err("downstream db error")?;
        Ok(())
    };
    assert_eq!(early_return(), Err("downstream db error"));
    assert!(store.is_empty());
    let retry = expect_proceed(store.begin("tenant-a", "k-err", "POST", "/pay", body, 1_001));
    complete_201(retry, b"ok-after-early-return");

    // 2) ذعر (`panic`) أثناء حمل التذكرة يسقطها عبر `Drop` دون تعليق المفتاح أو Double-Panic
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _lease = expect_proceed(store.begin("tenant-a", "k-pan", "POST", "/pay", body, 1_010));
        assert_eq!(store.len(), 2);
        panic!("simulated handler panic");
    }));
    assert!(panicked.is_err());
    assert_eq!(store.len(), 1);
    let after_panic = expect_proceed(store.begin("tenant-a", "k-pan", "POST", "/pay", body, 1_011));
    complete_201(after_panic, b"ok-after-panic");

    // 3) إسقاط تذكرة متقادمة بعد انتهاء TTL واستيلاء عامل أحدث لا يحذف سجل العامل الأحدث
    let stale_lease =
        expect_proceed(store.begin("tenant-a", "k-stale", "POST", "/pay", body, 2_000));
    let fresh_lease =
        expect_proceed(store.begin("tenant-a", "k-stale", "POST", "/pay", body, 2_601));
    drop(stale_lease);
    assert_eq!(
        store.begin("tenant-a", "k-stale", "POST", "/pay", body, 2_602),
        Err(RestPatternError::InFlightConflict)
    );
    complete_201(fresh_lease, b"fresh-wins");
    assert_replay_201(
        store.begin("tenant-a", "k-stale", "POST", "/pay", body, 2_603),
        b"fresh-wins",
    );
}

#[test]
fn etag_if_none_match_304_and_if_match_412_follow_rfc_9110() {
    let strong = EntityTag::try_strong("v42").unwrap();
    let weak = EntityTag::try_weak("v42").unwrap();
    assert!(!strong.is_weak());
    assert_eq!(strong.tag(), "v42");
    assert!(weak.is_weak());
    assert_eq!(weak.tag(), "v42");
    assert_eq!(
        EntityTag::try_strong("bad\"\r\ntag"),
        Err(RestPatternError::InvalidEntityTag)
    );

    assert_eq!(
        EntityTag::parse(r#""v42""#),
        Some(EntityTag::try_strong("v42").unwrap())
    );
    assert_eq!(
        EntityTag::parse(r#"W/"v42""#),
        Some(EntityTag::try_weak("v42").unwrap())
    );
    assert_eq!(EntityTag::parse("v42"), None);

    // اختبار مباشر لمصفوفة المقارنة القوية والضعيفة وفق RFC 9110 §8.8.3.2
    let strong_same = EntityTag::try_strong("v42").unwrap();
    let strong_other = EntityTag::try_strong("v41").unwrap();
    let weak_same = EntityTag::try_weak("v42").unwrap();
    let weak_other = EntityTag::try_weak("v41").unwrap();

    assert!(strong.strong_eq(&strong_same));
    assert!(!strong.strong_eq(&strong_other));
    assert!(!strong.strong_eq(&weak));
    assert!(!weak.strong_eq(&strong));
    assert!(!weak.strong_eq(&weak_same));

    assert!(strong.weak_eq(&strong_same));
    assert!(strong.weak_eq(&weak));
    assert!(weak.weak_eq(&strong));
    assert!(weak.weak_eq(&weak_same));
    assert!(!strong.weak_eq(&strong_other));
    assert!(!weak.weak_eq(&weak_other));

    // If-None-Match (304): مقارنة ضعيفة
    assert!(is_not_modified(&weak.to_header_value(), &strong));
    assert!(is_not_modified(r#""v1", "v42""#, &strong));
    assert!(is_not_modified("*", &strong));
    assert!(!is_not_modified(r#""v41""#, &strong));

    // If-Match (412): مقارنة قوية ترفض الوسوم الضعيفة W/
    assert_eq!(enforce_if_match(&strong.to_header_value(), &strong), Ok(()));
    assert_eq!(enforce_if_match("*", &strong), Ok(()));
    assert_eq!(
        enforce_if_match(&weak.to_header_value(), &strong),
        Err(RestPatternError::PreconditionFailed)
    );
    assert_eq!(
        enforce_if_match(r#""v41""#, &strong),
        Err(RestPatternError::PreconditionFailed)
    );

    // تقسيم واعٍ للاقتباس يحفظ الفواصل داخل الوسوم ("v1,a", W/"v2,b")
    let comma_tag = EntityTag::try_strong("v1,a").unwrap();
    let weak_comma_tag = EntityTag::try_weak("v2,b").unwrap();
    let header_list = r#""v1,a", W/"v2,b""#;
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

    // قبول بايتات RFC 9110 etagc الصالحة (0x21، 0x23..=0x7E، 0x80..=0xFF)
    assert_eq!(
        EntityTag::parse(r#""!v1,a~""#),
        Some(EntityTag::try_strong("!v1,a~").unwrap())
    );
    assert_eq!(
        EntityTag::parse("\"v1,\u{00E9}\""),
        Some(EntityTag::try_strong("v1,\u{00E9}").unwrap())
    );

    // رفض علامات الاقتباس الداخلية ومحارف التحكم والمسافات والبادئة غير القياسية w/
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
fn keyset_cursor_pagination_enforces_bounds_and_stays_stable_under_inserts() {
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

    // قصّ limit: الصفر يُرفع إلى 1، وما يتجاوز max_limit يُقَصّ إلى max_limit
    let clamped_min = paginate_keyset(&events, None, 0, 2).unwrap();
    assert_eq!(clamped_min.items.len(), 1);
    let page1 = paginate_keyset(&events, None, 50, 2).unwrap();
    assert_eq!(page1.items.iter().map(|e| e.id).collect::<Vec<_>>(), [5, 4]);
    let cursor = page1.next_cursor.as_deref().unwrap();

    // إدراج صف جديد في المقدمة لا يسبّب تكرارًا أو تخطّيًا
    events.insert(
        0,
        TimelineEvent {
            id: 6,
            created_at_unix: 600,
            title: "e6-new".into(),
        },
    );

    let page2 = paginate_keyset(&events, Some(cursor), 2, 10).unwrap();
    assert_eq!(page2.items.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 2]);
    assert!(page2.next_cursor.is_none());

    // اختبار مباشر لـ KeysetCursor::decode: فك ترميز دائري سليم ورفض المدخلات الفاسدة
    let roundtrip = KeysetCursor {
        created_at_unix: 1_700_000_000,
        id: 42,
    };
    assert_eq!(KeysetCursor::decode(&roundtrip.encode()), Ok(roundtrip));
    assert_eq!(
        KeysetCursor::decode(cursor),
        Ok(KeysetCursor {
            created_at_unix: 400,
            id: 4,
        })
    );
    for malformed in [
        "",
        "not-a-cursor",
        "100",
        "100:",
        ":42",
        "abc:42",
        "100:xyz",
        "-1:42",
        "100:2:extra",
        " 100:42",
        "100:42 ",
    ] {
        assert_eq!(
            KeysetCursor::decode(malformed),
            Err(RestPatternError::InvalidCursor),
            "malformed cursor {malformed:?} must be rejected"
        );
    }

    // رفض المؤشرات الفاسدة
    assert_eq!(
        paginate_keyset(&events, Some("not-a-cursor"), 2, 10),
        Err(RestPatternError::InvalidCursor)
    );
    assert_eq!(
        paginate_keyset(&events, Some("100:2:extra"), 2, 10),
        Err(RestPatternError::InvalidCursor)
    );
}
