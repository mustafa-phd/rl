use level_05_web_db::api_keys::{
    ApiKeyError, ApiKeyId, ApiKeyPepper, ApiKeyScope, ApiKeyStore, EnvPrefix, OwnerId, ParsedApiKey,
};
use level_05_web_db::rest_patterns::{
    CachedResponse, EntityTag, EntityTagRef, IdempotencyDecision, KeysetCursor,
    MAX_KEYSET_CURSOR_TOKEN_BYTES, RestPatternError, TimelineEvent, begin_rest_idempotency,
    enforce_if_match, is_not_modified, new_rest_idempotency_store, paginate_keyset,
};
use rl_alloc_counter::{AllocDelta, assert_max_allocs, assert_zero_allocs};

use super::ALLOC;

pub(crate) fn assert_idempotency_store_zero_key_allocs() {
    let store = new_rest_idempotency_store([0x5Au8; 32], 600, 64).unwrap();
    let body = br#"{"amount":100,"currency":"USD"}"#;
    let cached = CachedResponse::new(201, br#"{"payment_id":"pay_1"}"#.as_slice());

    // Warm up internal HashMap and BinaryHeap tables, then expire all warmup entries.
    for i in 0..16u64 {
        let key = format!("warmup-idem-{i}");
        let Ok(IdempotencyDecision::Proceed(lease)) =
            begin_rest_idempotency(&store, "tenant-a", &key, "POST", "/payments", body, 1_000)
        else {
            panic!("expected Proceed during warmup");
        };
        store.complete_at(lease, cached.clone(), 1_000).unwrap();
    }

    // Inserting a new composite (tenant, key) after expiry prunes warmup entries with zero key allocations.
    let decision = assert_zero_allocs(&ALLOC, "IdempotencyStore::begin insert", || {
        begin_rest_idempotency(
            &store,
            "tenant-a",
            "steady-idem-zero-alloc",
            "POST",
            "/payments",
            body,
            2_000,
        )
    });
    let Ok(IdempotencyDecision::Proceed(lease)) = decision else {
        panic!("expected Proceed for fresh key");
    };

    let complete_res = assert_zero_allocs(&ALLOC, "IdempotencyStore::complete", || {
        store.complete_at(lease, cached.clone(), 2_000)
    });
    assert_eq!(complete_res, Ok(()));

    let replay_res = assert_zero_allocs(&ALLOC, "IdempotencyStore::begin replay lookup", || {
        begin_rest_idempotency(
            &store,
            "tenant-a",
            "steady-idem-zero-alloc",
            "POST",
            "/payments",
            body,
            2_005,
        )
    });
    assert_eq!(replay_res, Ok(IdempotencyDecision::Replay(cached)));

    let Ok(IdempotencyDecision::Proceed(abort_lease)) = begin_rest_idempotency(
        &store,
        "tenant-a",
        "steady-idem-abort-zero-alloc",
        "POST",
        "/payments",
        body,
        2_006,
    ) else {
        panic!("expected Proceed for abort test key");
    };
    let abort_res = assert_zero_allocs(&ALLOC, "IdempotencyStore::abort", || {
        store.abort(abort_lease)
    });
    assert_eq!(abort_res, Ok(()));
}

fn assert_etag_and_cursor_zero_allocs() {
    let current = EntityTag::try_strong("v2,beta").unwrap();
    let header = r#"W/"v1,alpha", "v2,beta", "v3""#;

    let tag_ref_ok = assert_zero_allocs(&ALLOC, "EntityTagRef::try_strong", || {
        EntityTagRef::try_strong("v2,beta")
    });
    assert_eq!(tag_ref_ok.unwrap().tag(), "v2,beta");

    let tag_ref_err = assert_zero_allocs(&ALLOC, "EntityTagRef::try_strong rejection", || {
        EntityTagRef::try_strong("bad\"\r\ntag")
    });
    assert_eq!(tag_ref_err, Err(RestPatternError::InvalidEntityTag));

    let not_mod = assert_zero_allocs(&ALLOC, "is_not_modified", || {
        is_not_modified(header, &current)
    });
    assert!(not_mod);

    let if_match_ok = assert_zero_allocs(&ALLOC, "enforce_if_match", || {
        enforce_if_match(header, &current)
    });
    assert_eq!(if_match_ok, Ok(()));

    let if_match_err = assert_zero_allocs(&ALLOC, "enforce_if_match mismatch", || {
        enforce_if_match(r#"W/"v2,beta""#, &current)
    });
    assert_eq!(if_match_err, Err(RestPatternError::PreconditionFailed));

    let cursor = KeysetCursor {
        created_at_unix: 1_750_000_123,
        id: 987_654_321,
    };
    let encoded_cursor = cursor.encode().unwrap();
    let decoded_cursor = assert_zero_allocs(&ALLOC, "KeysetCursor::decode", || {
        KeysetCursor::decode(&encoded_cursor)
    });
    assert_eq!(decoded_cursor, Ok(cursor));

    let oversized_cursor = "A".repeat(MAX_KEYSET_CURSOR_TOKEN_BYTES + 1);
    let oversized_res = assert_zero_allocs(&ALLOC, "KeysetCursor::decode oversized", || {
        KeysetCursor::decode(&oversized_cursor)
    });
    assert_eq!(oversized_res, Err(RestPatternError::InvalidCursor));

    // Zero-clone, zero-reallocation paginate_keyset: partition_point locates the boundary in
    // O(log N) and Vec::with_capacity allocates only the exact page Vec (1 alloc, 0 reallocs).
    let events: Vec<TimelineEvent> = (0..5u64)
        .rev()
        .map(|i| TimelineEvent {
            id: i + 1,
            created_at_unix: 1_750_000_000 + i,
            title: format!("event-title-payload-{i}"),
        })
        .collect();
    let page = assert_max_allocs(
        &ALLOC,
        "paginate_keyset (final page)",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || paginate_keyset(&events, None, 5),
    )
    .expect("valid keyset page");
    assert_eq!(page.items.len(), 5);
    assert!(page.next_cursor.is_none());
    assert!(std::ptr::eq(page.items[0], &events[0]));

    let mid_cursor = KeysetCursor {
        created_at_unix: events[1].created_at_unix,
        id: events[1].id,
    }
    .encode()
    .expect("valid cursor encoding");
    let after_page = assert_max_allocs(
        &ALLOC,
        "paginate_keyset (cursor final page)",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || paginate_keyset(&events, Some(&mid_cursor), 5),
    )
    .expect("valid cursor keyset page");
    assert_eq!(after_page.items.len(), 3);
    assert!(after_page.next_cursor.is_none());
    assert!(std::ptr::eq(after_page.items[0], &events[2]));
}

fn assert_api_key_parse_and_verify_zero_allocs() {
    let raw_key = "sk_live_k01_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let parsed_key = assert_zero_allocs(&ALLOC, "ParsedApiKey::parse", || {
        ParsedApiKey::parse(raw_key)
    })
    .expect("valid API key should parse");
    assert_eq!(parsed_key.key_id(), "k01");

    let weak_res = assert_zero_allocs(&ALLOC, "ParsedApiKey::parse weak secret", || {
        ParsedApiKey::parse("sk_live_k01_AAAA")
    });
    assert_eq!(weak_res.unwrap_err(), ApiKeyError::WeakSecret);

    let padded_res = assert_zero_allocs(&ALLOC, "ParsedApiKey::parse padded secret", || {
        ParsedApiKey::parse("sk_live_k01_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    });
    assert_eq!(padded_res.unwrap_err(), ApiKeyError::MalformedFormat);

    // Verify ApiKeyStore::verify performs zero heap allocations on success, invalid key,
    // and MissingScope denial (using KeyedTtlStore BlindedKey lookup + unit MissingScope).
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xA5; 32])).unwrap();
    let issued = store
        .issue(
            EnvPrefix::Live,
            &ApiKeyId::parse("k-alloc").unwrap(),
            &OwnerId::parse("svc-billing").unwrap(),
            &[0x12; 32],
            &[ApiKeyScope::parse("invoices:read").unwrap()],
            Some(2_000),
        )
        .unwrap();

    let ok_res = assert_zero_allocs(&ALLOC, "ApiKeyStore::verify success", || {
        store.verify(issued.expose_once(), "invoices:read", 1_000)
    });
    assert!(ok_res.is_ok());

    let scope_res = assert_zero_allocs(&ALLOC, "ApiKeyStore::verify MissingScope denial", || {
        store.verify(issued.expose_once(), "admin:delete", 1_000)
    });
    assert_eq!(scope_res.unwrap_err(), ApiKeyError::MissingScope);

    let unknown_res = assert_zero_allocs(&ALLOC, "ApiKeyStore::verify unknown key denial", || {
        store.verify(
            "sk_live_k-missing_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "invoices:read",
            1_000,
        )
    });
    assert_eq!(unknown_res.unwrap_err(), ApiKeyError::InvalidKey);
}

pub(crate) fn assert_etag_cursor_and_api_key_zero_allocs() {
    assert_etag_and_cursor_zero_allocs();
    assert_api_key_parse_and_verify_zero_allocs();
}
