use super::*;
use subtle::ConstantTimeEq;

#[test]
fn idempotency_store_evicts_earliest_expiring_key_after_backward_clock_step() {
    let store = new_rest_idempotency_store([0x77; 32], 600, 2).unwrap();
    let body = br#"{"amount":75}"#;

    // k1 أُدرج في `inflight` عند t=2000 (ينتهي عند 2600)
    let _lease_k1 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k1",
        "POST",
        "/payments",
        body,
        2000,
    ));

    // تراجع ساعة النظام (NTP) إلى t=1500: العلامة المائية الرتيبة تحافظ على effective_now=2000 فينتهي k2 عند 2600 أيضًا
    let _lease_k2 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k2",
        "POST",
        "/payments",
        body,
        1500,
    ));

    // عند t=2200 ما يزال k1 وk2 حيّين ضمن السعة (2600 > 2200) فلا يُقبل k3 قبل الانتهاء
    assert_eq!(
        begin_rest_idempotency(&store, "tenant-a", "k3", "POST", "/payments", body, 2200),
        Err(RestPatternError::StoreCapacityExceeded)
    );
    // عند t=2600 تنتهي الصلاحية الرتيبة وتُحرَّر السعة لـ k3
    let lease_k3 = expect_proceed(begin_rest_idempotency(
        &store,
        "tenant-a",
        "k3",
        "POST",
        "/payments",
        body,
        2600,
    ));
    assert_eq!(
        begin_rest_idempotency(&store, "tenant-a", "k3", "POST", "/payments", body, 2600),
        Err(RestPatternError::InFlightConflict)
    );
    assert_eq!(store.abort(lease_k3), Ok(()));
}

#[test]
fn idempotency_store_and_key_implement_zeroize_on_drop_and_redact_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<SecretKeyBytes<32>>();
    assert_zeroize_on_drop::<CtDigest32>();
    assert_zeroize_on_drop::<RestIdempotencyStore>();

    let key = SecretKeyBytes::new([0xDEu8; 32]);
    let key_debug = format!("{key:?}");
    assert_eq!(key_debug, "SecretKeyBytes<32>([REDACTED])");
    assert!(!key_debug.contains("222"));
    assert!(!key_debug.contains("DE"));

    let store = new_rest_idempotency_store(key, 600, 16).unwrap();
    let store_debug = format!("{store:?}");
    assert!(store_debug.contains("[REDACTED]"));
    assert!(!store_debug.contains("222"));
    assert!(!store_debug.contains("DE"));
}

#[test]
fn idempotency_store_streaming_fingerprint_matches_concatenated_and_blinds_composite_keys() {
    let key_bytes = [0x99u8; 32];
    let store = new_rest_idempotency_store(key_bytes, 600, 16).unwrap();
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
    let actual_tag = store.fingerprint_parts(&[
        "tenant-a".as_bytes(),
        "POST".as_bytes(),
        "/payments".as_bytes(),
        body,
    ]);
    assert!(bool::from(actual_tag.ct_eq(&expected_tag)));

    // 2) عند Proceed يُعمّى المفتاح المركّب (tenant_id, key) في BlindedKey دون تسريب النص الخام
    let lease = expect_proceed(begin_rest_idempotency(
        &store,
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
    let store = new_rest_idempotency_store([0xAA; 32], 600, 16).unwrap();
    let req_body = br#"{"amount":4200}"#;

    let lease = expect_proceed(begin_rest_idempotency(
        &store,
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
        .complete_at(lease, CachedResponse::new(201, body_arc), 1000)
        .unwrap();

    let IdempotencyDecision::Replay(replay_1) = begin_rest_idempotency(
        &store,
        "tenant-a",
        "idem-arc-body",
        "POST",
        "/payments",
        req_body,
        1001,
    )
    .unwrap() else {
        panic!("expected Replay on first duplicate request");
    };
    let IdempotencyDecision::Replay(replay_2) = begin_rest_idempotency(
        &store,
        "tenant-a",
        "idem-arc-body",
        "POST",
        "/payments",
        req_body,
        1002,
    )
    .unwrap() else {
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
