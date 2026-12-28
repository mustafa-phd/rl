use std::collections::HashMap;

use level_05_web_db::api_keys::{
    ApiKeyError, ApiKeyId, ApiKeyPepper, ApiKeyScope, ApiKeyStore, EnvPrefix, OwnerId, ParsedApiKey,
};
use level_05_web_db::graphql_guard::{
    DataLoader, GraphQlGuardError, GraphQlGuardPolicy, HashMapCache, RequestBatchLoader,
    SelectionNode, validate_graphql_document_with_variables, validate_selection_tree,
};
use level_05_web_db::rest_patterns::{
    CachedResponse, EntityTag, EntityTagRef, IdempotencyDecision, IdempotencyStore, KeysetCursor,
    MAX_KEYSET_CURSOR_TOKEN_BYTES, RestPatternError, TimelineEvent, enforce_if_match,
    is_not_modified, paginate_keyset,
};
use rl_alloc_counter::{AllocDelta, assert_exact_allocs, assert_max_allocs, assert_zero_allocs};

use super::ALLOC;

pub(crate) fn assert_idempotency_store_zero_key_allocs() {
    let store = IdempotencyStore::new([0x5Au8; 32], 600, 64);
    let body = br#"{"amount":100,"currency":"USD"}"#;
    let cached = CachedResponse::new(201, br#"{"payment_id":"pay_1"}"#.as_slice());

    // Warm up internal HashMap and BinaryHeap tables, then expire all warmup entries.
    for i in 0..16u64 {
        let key = format!("warmup-idem-{i}");
        let Ok(IdempotencyDecision::Proceed(lease)) =
            store.begin("tenant-a", &key, "POST", "/payments", body, 1_000)
        else {
            panic!("expected Proceed during warmup");
        };
        store.complete(lease, cached.clone()).unwrap();
    }

    // Inserting a new composite (tenant, key) after expiry prunes warmup entries with zero key allocations.
    let decision = assert_zero_allocs(&ALLOC, "IdempotencyStore::begin insert", || {
        store.begin(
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
        store.complete(lease, cached.clone())
    });
    assert_eq!(complete_res, Ok(()));

    let replay_res = assert_zero_allocs(&ALLOC, "IdempotencyStore::begin replay lookup", || {
        store.begin(
            "tenant-a",
            "steady-idem-zero-alloc",
            "POST",
            "/payments",
            body,
            2_005,
        )
    });
    assert_eq!(replay_res, Ok(IdempotencyDecision::Replay(cached)));

    let Ok(IdempotencyDecision::Proceed(abort_lease)) = store.begin(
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

pub(crate) fn assert_graphql_selection_tree_zero_allocs() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(4)
        .unwrap()
        .try_with_max_cost(100)
        .unwrap();

    let cost = assert_zero_allocs(
        &ALLOC,
        "validate_selection_tree (borrowed SelectionNode<'a>)",
        || {
            let roots = [
                SelectionNode::field("__typename", 1),
                SelectionNode::field("orders", 2)
                    .with_alias("recentOrders")
                    .with_list_multiplier(4),
                SelectionNode::field("tags", 1)
                    .with_alias("popularTags")
                    .with_list_multiplier(3),
                SelectionNode::field("viewer", 1),
            ];
            validate_selection_tree(&roots, &policy)
        },
    );
    assert_eq!(cost, Ok(13));

    let rejected = assert_zero_allocs(
        &ALLOC,
        "validate_selection_tree (introspection rejection)",
        || {
            let roots = [SelectionNode::field("__schema", 1)];
            validate_selection_tree(&roots, &policy)
        },
    );
    assert_eq!(rejected, Err(GraphQlGuardError::IntrospectionDisabled));
}

pub(crate) fn assert_request_batch_loader_hit_first_zero_clone_budget() {
    #[derive(Debug, PartialEq, Eq)]
    struct NonCloneEntity {
        id: u64,
        label: String,
    }

    let mut loader = RequestBatchLoader::new(|ids: &[u64]| {
        ids.iter()
            .filter_map(|&id| {
                let label = match id {
                    1 => "Alice",
                    2 => "Bob",
                    3 => "Carol",
                    4 => "Dave",
                    _ => return None,
                };
                Some((
                    id,
                    NonCloneEntity {
                        id,
                        label: label.to_string(),
                    },
                ))
            })
            .collect()
    });

    // Warm up the request cache with both present and absent (negative-cached) keys.
    let initial = loader.load_many_refs(&[1, 2, 3, 4, 99]).unwrap();
    assert_eq!(initial.len(), 5);
    assert_eq!(loader.batch_calls(), 1);

    // 100%-hit lookup on non-Clone values: zero miss-tracking allocations, zero value clones,
    // only 1 allocation for the returned Vec<Option<&NonCloneEntity>>.
    let hit_keys = [1, 2, 1, 3, 99, 4, 2, 1];
    let hits = assert_exact_allocs(
        &ALLOC,
        "RequestBatchLoader::load_many_refs (100% hit)",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || loader.load_many_refs(&hit_keys).unwrap(),
    );
    assert_eq!(hits.len(), hit_keys.len());
    assert_eq!(hits[0].map(|e| e.label.as_str()), Some("Alice"));
    assert_eq!(hits[4], None);
    assert_eq!(hits[5].map(|e| e.id), Some(4));
    assert_eq!(loader.batch_calls(), 1);

    // Empty slice lookup performs zero allocations.
    let empty = assert_zero_allocs(&ALLOC, "RequestBatchLoader::load_many_refs (empty)", || {
        loader.load_many_refs(&[]).unwrap()
    });
    assert!(empty.is_empty());

    // Caller-buffer cached lookup (`load_many_refs_into`) performs zero allocations.
    let mut ref_buf: Vec<Option<&NonCloneEntity>> = Vec::with_capacity(hit_keys.len());
    assert_zero_allocs(
        &ALLOC,
        "RequestBatchLoader::load_many_refs_into (pre-sized buffer)",
        || loader.load_many_refs_into(&hit_keys, &mut ref_buf).unwrap(),
    );
    assert_eq!(ref_buf.len(), hit_keys.len());
    assert_eq!(ref_buf[0].map(|e| e.label.as_str()), Some("Alice"));
    assert_eq!(ref_buf[4], None);
    drop(ref_buf);

    // Uncached batch lookup via `load_many_refs_into` with pre-sized caller buffer and
    // zero-alloc batch_fn allocates only the single `missing: Vec<K>` (no `Vec<&K>` copy)
    // plus the cache HashMap growth (0 reallocs).
    let mut uncached_loader = RequestBatchLoader::new(|_ids: &[u64]| HashMap::<u64, u64>::new());
    let mut uncached_buf: Vec<Option<&u64>> = Vec::with_capacity(6);
    let uncached_keys = [10u64, 20, 10, 30, 20, 40];
    assert_max_allocs(
        &ALLOC,
        "RequestBatchLoader::load_many_refs_into (uncached small batch)",
        AllocDelta {
            allocs: 2,
            reallocs: 0,
        },
        || {
            uncached_loader
                .load_many_refs_into(&uncached_keys, &mut uncached_buf)
                .unwrap()
        },
    );
    assert_eq!(uncached_buf, vec![None; 6]);
    drop(uncached_buf);
    assert_eq!(uncached_loader.batch_calls(), 1);
    assert_eq!(uncached_loader.cached_len(), 4);

    // Single-pass `load_many_into` on Copy values with pre-sized caller buffer performs
    // zero allocations on 100%-hit lookups.
    let mut copy_loader = RequestBatchLoader::new(|ids: &[u64]| {
        ids.iter()
            .map(|&id| (id, id * 10))
            .collect::<HashMap<_, _>>()
    });
    let mut owned_buf: Vec<Option<u64>> = Vec::with_capacity(4);
    copy_loader
        .load_many_into(&[1, 2, 3], &mut owned_buf)
        .unwrap();
    assert_eq!(owned_buf, vec![Some(10), Some(20), Some(30)]);
    assert_zero_allocs(
        &ALLOC,
        "RequestBatchLoader::load_many_into (cached pre-sized buffer)",
        || {
            copy_loader
                .load_many_into(&[3, 1, 2, 1], &mut owned_buf)
                .unwrap()
        },
    );
    assert_eq!(owned_buf, vec![Some(30), Some(10), Some(20), Some(10)]);

    assert_dataloader_nocache_and_hashmap_cache_budgets();
}

fn assert_dataloader_nocache_and_hashmap_cache_budgets() {
    // NoCache: zero allocs on load_one and empty load_many_into; 1 alloc (unique Vec<K>) on small batch.
    let mut nc = DataLoader::new(|_ids: &[u64]| HashMap::<u64, u64>::new());
    assert_eq!(
        assert_zero_allocs(&ALLOC, "DataLoader(NoCache)::load_one", || nc
            .load_one(7)
            .unwrap()),
        None
    );
    let mut buf: Vec<Option<u64>> = Vec::with_capacity(8);
    assert_zero_allocs(
        &ALLOC,
        "DataLoader(NoCache)::load_many_into (empty)",
        || nc.load_many_into(&[], &mut buf).unwrap(),
    );
    assert_exact_allocs(
        &ALLOC,
        "DataLoader(NoCache)::load_many_into (small batch)",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || nc.load_many_into(&[7, 8, 7, 99], &mut buf).unwrap(),
    );
    assert_eq!((buf.len(), nc.batch_calls()), (4, 2));

    // HashMapCache: 0 allocs on 100%-hit load_one / load_many_into / empty; 1 alloc on load_many.
    let mut hm = DataLoader::with_cache(
        |ids: &[u64]| {
            ids.iter()
                .filter(|&&i| i != 99)
                .map(|&i| (i, i * 10))
                .collect::<HashMap<_, _>>()
        },
        HashMapCache::default(),
    );
    hm.load_many_into(&[1, 2, 3, 99], &mut buf).unwrap();
    assert_eq!(
        assert_zero_allocs(&ALLOC, "DataLoader(HashMapCache)::load_one (hit)", || hm
            .load_one(2)
            .unwrap()),
        Some(20)
    );
    let hit_keys = [3u64, 1, 99, 2, 1, 3];
    assert_zero_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_many_into (hit)",
        || hm.load_many_into(&hit_keys, &mut buf).unwrap(),
    );
    let hit_vec = assert_exact_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_many (hit)",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || hm.load_many(&hit_keys).unwrap(),
    );
    assert_eq!(
        hit_vec,
        vec![Some(30), Some(10), None, Some(20), Some(10), Some(30)]
    );
    assert!(
        assert_zero_allocs(
            &ALLOC,
            "DataLoader(HashMapCache)::load_many (empty)",
            || hm.load_many(&[]).unwrap()
        )
        .is_empty()
    );

    // HashMapCache small miss batch: at most missing Vec<K> + HashMapCache table growth (0 reallocs).
    let mut fresh = DataLoader::with_cache(
        |_ids: &[u64]| HashMap::<u64, u64>::new(),
        HashMapCache::default(),
    );
    assert_max_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_many_into (small miss batch)",
        AllocDelta {
            allocs: 2,
            reallocs: 0,
        },
        || {
            fresh
                .load_many_into(&[10, 20, 10, 30, 20, 40], &mut buf)
                .unwrap()
        },
    );
    assert_eq!(
        (buf.len(), fresh.batch_calls(), fresh.cached_len()),
        (6, 1, 4)
    );

    // Full HashMapCache: `load_one` on an uncached key must fail closed with
    // CacheCapacityExceeded BEFORE calling `batch_fn`, with zero heap allocations.
    let mut full_loader = DataLoader::with_cache(
        |ids: &[u64]| {
            ids.iter()
                .map(|&id| (id, id * 2))
                .collect::<HashMap<_, _>>()
        },
        HashMapCache::with_max_entries(1),
    );
    assert_eq!(full_loader.load_one(1), Ok(Some(2)));
    assert_eq!(full_loader.batch_calls(), 1);
    let overflow = assert_zero_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_one (full cache rejection)",
        || full_loader.load_one(2),
    );
    assert_eq!(
        overflow,
        Err(level_05_web_db::graphql_guard::BatchLoaderError::CacheCapacityExceeded)
    );
    assert_eq!(full_loader.batch_calls(), 1);
}

pub(crate) fn assert_graphql_nested_variable_document_budget() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(10)
        .unwrap()
        .try_with_max_aliases(32)
        .unwrap()
        .try_with_max_cost(10_000)
        .unwrap();
    let runtime_vars: HashMap<&str, usize> =
        HashMap::from([("a", 2), ("b", 2), ("c", 2), ("d", 2)]);

    let nested_small = "\
        query NestedSmall { \
            orgs(first: $a) { \
                teams(first: $b) { \
                    members(first: $c) { id name } \
                } \
            } \
        }";
    let nested_wide_one = "\
        query NestedWide { \
            orgs(first: $a) { \
                teams(first: $b) { \
                    members(first: $c) { \
                        id name \
                        tasks(first: $d) { id } \
                        ...MemberMeta \
                    } \
                } \
            } \
        } \
        fragment MemberMeta on Member { role(limit: $d) }";
    let nested_wide_many = "\
        query NestedWide { \
            orgs(first: $a) { \
                teams(first: $b) { \
                    members(first: $c) { \
                        id name \
                        tasks(first: $d) { id } \
                        notes(first: $d) { id } \
                        tags(first: $d) { id } \
                        labels(first: $d) { id } \
                        comments(first: $d) { id } \
                        ...MemberMeta \
                    } \
                } \
            } \
        } \
        fragment MemberMeta on Member { role(limit: $d) }";

    let small_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (nested_small)",
        || validate_graphql_document_with_variables(nested_small, &runtime_vars, &policy),
    )
    .expect("nested_small should validate");
    assert_eq!(small_rep.max_depth_seen, 4);
    // orgs(1) + 2*(teams(1) + 2*(members(1) + 2*2)) = 1 + 2*(1 + 10) = 23
    assert_eq!(small_rep.estimated_cost, 23);

    let wide_one_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (nested_wide_one)",
        || validate_graphql_document_with_variables(nested_wide_one, &runtime_vars, &policy),
    );
    assert!(wide_one_rep.is_ok());

    let wide_many_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (nested_wide_many)",
        || validate_graphql_document_with_variables(nested_wide_many, &runtime_vars, &policy),
    );
    assert!(wide_many_rep.is_ok());

    let single_op = "\
        query Op1 { ...F1 ...F2 } \
        fragment F1 on Query { a b } \
        fragment F2 on Query { c d }";
    let multi_op = "\
        query Op1 { ...F1 ...F2 } \
        query Op2 { ...F1 ...F2 } \
        query Op3 { ...F1 ...F2 } \
        query Op4 { ...F1 ...F2 } \
        fragment F1 on Query { a b } \
        fragment F2 on Query { c d }";

    let single_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (single_op)",
        || validate_graphql_document_with_variables(single_op, &runtime_vars, &policy),
    );
    assert!(single_rep.is_ok());

    let multi_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (multi_op)",
        || validate_graphql_document_with_variables(multi_op, &runtime_vars, &policy),
    );
    assert!(multi_rep.is_ok());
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
