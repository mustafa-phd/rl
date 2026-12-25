use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Full};
use level_05_web_db::api_keys::{
    ApiKeyError, ApiKeyId, ApiKeyPepper, ApiKeyStore, EnvPrefix, OwnerId, ParsedApiKey,
    compute_api_key_mac,
};
use level_05_web_db::auth::{
    Audience, AuthError, DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
    DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, Ed25519SigningKey, Hs256Key,
    JwkEntry, JwksError, JwksProvider, JwksVerifier, JwtClaims, JwtValidationPolicy, OidcError,
    OidcIdClaims, OidcValidationPolicy, RevocationError, RevocationList, SystemMonotonicClock,
    sign_jwt_eddsa, sign_jwt_eddsa_with_kid, sign_jwt_hs256, validate_oidc_claims,
    verify_jwt_hs256_with_revocation,
};
use level_05_web_db::bearer_auth::{AuthenticatedUser, BearerAuthenticator, DEFAULT_AUTH_NOW_UNIX};
use level_05_web_db::graphql_guard::{
    GraphQlGuardError, GraphQlGuardPolicy, RequestBatchLoader, SelectionNode,
    validate_graphql_document_with_variables, validate_selection_tree,
};
use level_05_web_db::grpc::{
    GET_ITEM_PATH, GetItemRequest, GetItemResponse, GrpcStatusErrorLayer, ItemsServer, ItemsService,
};
use level_05_web_db::grpc_web::{
    CorsCredentialsMode, GRPC_WEB_TRAILER_FLAG, GrpcWebContentType, GrpcWebCorsPolicy,
    GrpcWebDecodeLimits, GrpcWebError, GrpcWebFrame, GrpcWebFrameIter, GrpcWebFrameRef,
    decode_grpc_web_frames, decode_grpc_web_text_into, encode_grpc_web_frames,
    encode_grpc_web_text_demo, validate_grpc_web_cors,
};
use level_05_web_db::rest_patterns::{
    CachedResponse, EntityTag, EntityTagRef, IdempotencyDecision, IdempotencyStore, KeysetCursor,
    MAX_KEYSET_CURSOR_TOKEN_BYTES, RestPatternError, TimelineEvent, enforce_if_match,
    is_not_modified, paginate_keyset,
};
use level_05_web_db::web::{MAX_REWRITTEN_URI_LEN, PrefixError, PrefixLayer};
use rl_alloc_counter::{AllocDelta, CountingAllocator, assert_zero_allocs};
use token_primitives::{InlineLabel, JwtError};
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::codegen::{Bytes, http};
use tonic::server::{Grpc as ServerGrpc, UnaryService};
use tonic::{Code, Request, Response, Status};
use tower::{BoxError, Layer, Service};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

fn assert_content_type_parse_zero_allocs() {
    let cases = [
        ("application/grpc-web", GrpcWebContentType::Proto),
        (
            "  Application/gRPC-Web+Proto ; charset=utf-8",
            GrpcWebContentType::Proto,
        ),
        ("application/grpc-web-text", GrpcWebContentType::Text),
        (
            "APPLICATION/GRPC-WEB-TEXT+PROTO; charset=utf-8",
            GrpcWebContentType::Text,
        ),
    ];

    for (header, expected) in cases {
        let (res, delta) = measure_allocs(|| GrpcWebContentType::parse(header));
        assert_eq!(res, Ok(expected));
        assert_eq!(
            delta,
            AllocDelta {
                allocs: 0,
                reallocs: 0
            },
            "GrpcWebContentType::parse allocated for valid header {header:?}: {delta:?}"
        );
    }
}

fn assert_cors_validation_zero_allocs() {
    let policy = GrpcWebCorsPolicy::try_new(
        "https://app.example.com",
        CorsCredentialsMode::AllowCredentials,
        &[" options ", " post "],
        &[
            " X-GRPC-WEB ",
            "Content-Type",
            "X-User-Agent",
            "Grpc-Timeout",
        ],
        &["Grpc-Status", "GRPC-MESSAGE", "grpc-status-details-bin"],
    )
    .expect("valid CORS policy should construct");

    let (origin_res, origin_delta) = measure_allocs(|| policy.validate_allow_origin());
    assert!(origin_res.expect("valid origin").is_some());
    assert_eq!(
        origin_delta,
        AllocDelta::ZERO,
        "GrpcWebCorsPolicy::validate_allow_origin must perform zero heap allocations: {origin_delta:?}"
    );

    let (res, delta) = measure_allocs(|| validate_grpc_web_cors(&policy));
    assert_eq!(res, Ok(()));
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "validate_grpc_web_cors allocated on valid policy: {delta:?}"
    );
}

fn assert_encode_grpc_web_frames_single_buffer() {
    let small_frames = vec![
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Trailers(vec![
            ("Grpc-Status".into(), "0".into()),
            ("GRPC-MESSAGE".into(), "ok".into()),
        ]),
    ];

    let (small_wire, small_delta) = measure_allocs(|| encode_grpc_web_frames(&small_frames));
    let small_wire = small_wire.expect("small frames should encode");
    assert_eq!(
        small_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "encode_grpc_web_frames should perform exactly one pre-sized allocation: {small_delta:?}"
    );

    let many_trailers: Vec<(String, String)> = (0..12)
        .map(|i| (format!("X-Custom-Trailer-{i}"), format!("value-{i}")))
        .chain([
            ("Grpc-Status".into(), "0".into()),
            ("Grpc-Message".into(), "all-good".into()),
        ])
        .collect();
    let large_frames = vec![
        GrpcWebFrame::Data(vec![0xaa; 64]),
        GrpcWebFrame::Data(vec![0xbb; 32]),
        GrpcWebFrame::Trailers(many_trailers),
    ];

    let (large_wire, large_delta) = measure_allocs(|| encode_grpc_web_frames(&large_frames));
    let large_wire = large_wire.expect("large frames should encode");
    assert_eq!(
        large_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "encode_grpc_web_frames allocation count must stay constant (1) with 14 trailers: {large_delta:?}"
    );

    let decoded = decode_grpc_web_frames(&small_wire, GrpcWebDecodeLimits::default())
        .expect("encoded small frames should decode");
    assert_eq!(
        decoded,
        vec![
            GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
            GrpcWebFrame::Trailers(vec![
                ("grpc-status".into(), "0".into()),
                ("grpc-message".into(), "ok".into()),
            ]),
        ]
    );
    assert!(!large_wire.is_empty());

    // Invalid frame order or trailer syntax must reject with zero heap allocations.
    let trailing_data = [
        GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]),
        GrpcWebFrame::Data(vec![0xaa; 64]),
    ];
    let (res, delta) = measure_allocs(|| encode_grpc_web_frames(&trailing_data));
    assert_eq!(res, Err(GrpcWebError::FrameAfterTrailers));
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "encode_grpc_web_frames must allocate zero bytes when rejecting trailing data: {delta:?}"
    );

    let duplicate_trailers = [
        GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]),
        GrpcWebFrame::Trailers(vec![("grpc-message".into(), "dup".into())]),
    ];
    let (res, delta) = measure_allocs(|| encode_grpc_web_frames(&duplicate_trailers));
    assert_eq!(res, Err(GrpcWebError::DuplicateTrailers));
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "encode_grpc_web_frames must allocate zero bytes when rejecting duplicate trailers: {delta:?}"
    );

    let bad_trailer_value = [GrpcWebFrame::Trailers(vec![(
        "grpc-message".into(),
        "bad\r\nvalue".into(),
    )])];
    let (res, delta) = measure_allocs(|| encode_grpc_web_frames(&bad_trailer_value));
    assert_eq!(
        res,
        Err(GrpcWebError::InvalidTrailerValue("grpc-message".into()))
    );
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "encode_grpc_web_frames must allocate zero bytes when rejecting invalid trailer value: {delta:?}"
    );
}

fn assert_grpc_web_frame_iter_zero_allocs() {
    let mut wire = encode_grpc_web_frames(&[
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Data(vec![0xaa; 32]),
    ])
    .expect("data frames should encode");
    let trailer_payload = b"Grpc-Status: 0\r\nGrpc-Message: ok\r\nX-Trace-Id: abc-123\r\n";
    wire.push(GRPC_WEB_TRAILER_FLAG);
    wire.extend_from_slice(&(trailer_payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(trailer_payload);

    let limits = GrpcWebDecodeLimits::default();
    let ((data_frames, status, message), delta) = measure_allocs(|| {
        let mut data_frames = 0usize;
        let mut status = None;
        let mut message = None;
        let iter = GrpcWebFrameIter::new(&wire, limits).expect("valid stream");
        for frame in iter {
            match frame.expect("valid frame") {
                GrpcWebFrameRef::Data(payload) => {
                    assert!(!payload.is_empty());
                    data_frames += 1;
                }
                GrpcWebFrameRef::Trailers(trailers) => {
                    status = trailers.get("GRPC-STATUS");
                    message = trailers.get("grpc-message");
                }
            }
        }
        (data_frames, status, message)
    });

    assert_eq!(data_frames, 2);
    assert_eq!(status, Some("0"));
    assert_eq!(message, Some("ok"));
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "GrpcWebFrameIter and trailer lookups must perform zero heap allocations: {delta:?}"
    );
}

fn assert_compute_api_key_mac_zero_allocs() {
    let pepper = ApiKeyPepper::new([0xA5u8; 32]);
    let secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    let (digest, delta) = measure_allocs(|| compute_api_key_mac(&pepper, "sk_live", "k01", secret));
    assert_ne!(digest.as_bytes(), &[0u8; 32]);
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "compute_api_key_mac must perform zero heap allocations: {delta:?}"
    );
}

fn assert_sign_jwt_eddsa_constant_allocs() {
    let signing_key = Ed25519SigningKey::from_bytes(&[0x33u8; 32]);
    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: Audience::from("billing-api"),
        jti: Some("jti-eddsa-1".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };

    let (token, delta) = measure_allocs(|| sign_jwt_eddsa(&signing_key, &claims));
    let token = token.expect("sign_jwt_eddsa should succeed");
    assert_eq!(token.as_str().matches('.').count(), 2);
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "sign_jwt_eddsa should allocate only the final SecretString output (1 alloc, 0 reallocs): {delta:?}"
    );
}

fn assert_revocation_list_zero_key_allocs() {
    let list = RevocationList::try_with_max_entries(64).unwrap();
    // Warm up internal HashMap and BinaryHeap tables so steady-state inserts measure key allocations only.
    for i in 0..16u64 {
        list.revoke_until(format!("warmup-jti-{i}"), 1_000 + i);
    }
    assert_eq!(list.prune_expired(2_000), 16);

    let ((), insert_delta) = measure_allocs(|| {
        list.revoke_until("steady-jti-zero-alloc-1", 3_000);
    });
    assert_eq!(
        insert_delta,
        AllocDelta::ZERO,
        "RevocationList::revoke_until must perform zero heap key allocations: {insert_delta:?}"
    );

    let (revoked, lookup_delta) =
        measure_allocs(|| list.is_revoked_at("steady-jti-zero-alloc-1", 3_000));
    assert!(revoked);
    assert_eq!(
        lookup_delta,
        AllocDelta::ZERO,
        "RevocationList::is_revoked_at must perform zero heap key allocations: {lookup_delta:?}"
    );
}

fn assert_idempotency_store_zero_key_allocs() {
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
    let (decision, insert_delta) = measure_allocs(|| {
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
    assert_eq!(
        insert_delta,
        AllocDelta::ZERO,
        "IdempotencyStore::begin insert must perform zero heap key allocations: {insert_delta:?}"
    );

    let (complete_res, complete_delta) = measure_allocs(|| store.complete(lease, cached.clone()));
    assert_eq!(complete_res, Ok(()));
    assert_eq!(
        complete_delta,
        AllocDelta::ZERO,
        "IdempotencyStore::complete must perform zero heap allocations: {complete_delta:?}"
    );

    let (replay_res, lookup_delta) = measure_allocs(|| {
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
    assert_eq!(
        lookup_delta,
        AllocDelta::ZERO,
        "IdempotencyStore::begin replay lookup must perform zero heap key allocations: {lookup_delta:?}"
    );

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
    let (abort_res, abort_delta) = measure_allocs(|| store.abort(abort_lease));
    assert_eq!(abort_res, Ok(()));
    assert_eq!(
        abort_delta,
        AllocDelta::ZERO,
        "IdempotencyStore::abort must perform zero heap allocations: {abort_delta:?}"
    );
}

fn assert_graphql_selection_tree_zero_allocs() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(4)
        .unwrap()
        .try_with_max_cost(100)
        .unwrap();

    let (cost, delta) = measure_allocs(|| {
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
    });
    assert_eq!(cost, Ok(13));
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "constructing and validating borrowed SelectionNode<'a> tree without dynamic vectors must perform zero heap allocations: {delta:?}"
    );

    let (rejected, reject_delta) = measure_allocs(|| {
        let roots = [SelectionNode::field("__schema", 1)];
        validate_selection_tree(&roots, &policy)
    });
    assert_eq!(rejected, Err(GraphQlGuardError::IntrospectionDisabled));
    assert_eq!(
        reject_delta,
        AllocDelta::ZERO,
        "rejecting borrowed introspection SelectionNode<'a> must perform zero heap allocations: {reject_delta:?}"
    );
}

fn assert_request_batch_loader_hit_first_zero_clone_budget() {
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
    let (hits, hit_delta) = measure_allocs(|| loader.load_many_refs(&hit_keys).unwrap());
    assert_eq!(hits.len(), hit_keys.len());
    assert_eq!(hits[0].map(|e| e.label.as_str()), Some("Alice"));
    assert_eq!(hits[4], None);
    assert_eq!(hits[5].map(|e| e.id), Some(4));
    assert_eq!(loader.batch_calls(), 1);
    assert_eq!(
        hit_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        "100%-hit RequestBatchLoader::load_many_refs must perform zero miss-tracking allocations and zero value clones: {hit_delta:?}"
    );

    // Empty slice lookup performs zero allocations.
    let (empty, empty_delta) = measure_allocs(|| loader.load_many_refs(&[]).unwrap());
    assert!(empty.is_empty());
    assert_eq!(empty_delta, AllocDelta::ZERO);

    // Caller-buffer cached lookup (`load_many_refs_into`) performs zero allocations.
    let mut ref_buf: Vec<Option<&NonCloneEntity>> = Vec::with_capacity(hit_keys.len());
    let ((), refs_into_delta) =
        measure_allocs(|| loader.load_many_refs_into(&hit_keys, &mut ref_buf).unwrap());
    assert_eq!(ref_buf.len(), hit_keys.len());
    assert_eq!(ref_buf[0].map(|e| e.label.as_str()), Some("Alice"));
    assert_eq!(ref_buf[4], None);
    assert_eq!(
        refs_into_delta,
        AllocDelta::ZERO,
        "cached RequestBatchLoader::load_many_refs_into with pre-sized buffer must allocate zero bytes: {refs_into_delta:?}"
    );
    drop(ref_buf);

    // Uncached batch lookup via `load_many_refs_into` with pre-sized caller buffer and
    // zero-alloc batch_fn allocates only the single `missing: Vec<K>` (no `Vec<&K>` copy)
    // plus the cache HashMap growth (0 reallocs).
    let mut uncached_loader = RequestBatchLoader::new(|_ids: &[u64]| HashMap::<u64, u64>::new());
    let mut uncached_buf: Vec<Option<&u64>> = Vec::with_capacity(6);
    let uncached_keys = [10u64, 20, 10, 30, 20, 40];
    let ((), uncached_delta) = measure_allocs(|| {
        uncached_loader
            .load_many_refs_into(&uncached_keys, &mut uncached_buf)
            .unwrap()
    });
    assert_eq!(uncached_buf, vec![None; 6]);
    drop(uncached_buf);
    assert_eq!(uncached_loader.batch_calls(), 1);
    assert_eq!(uncached_loader.cached_len(), 4);
    assert!(
        uncached_delta.allocs <= 2 && uncached_delta.reallocs == 0,
        "uncached small batch load_many_refs_into must avoid intermediate Vec<&K> and reallocs: {uncached_delta:?}"
    );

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
    let ((), single_pass_hit_delta) = measure_allocs(|| {
        copy_loader
            .load_many_into(&[3, 1, 2, 1], &mut owned_buf)
            .unwrap()
    });
    assert_eq!(owned_buf, vec![Some(30), Some(10), Some(20), Some(10)]);
    assert_eq!(
        single_pass_hit_delta,
        AllocDelta::ZERO,
        "cached RequestBatchLoader::load_many_into with pre-sized buffer must allocate zero bytes: {single_pass_hit_delta:?}"
    );
}

fn assert_graphql_nested_variable_document_budget() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(10)
        .unwrap()
        .try_with_max_aliases(32)
        .unwrap()
        .try_with_max_cost(10_000)
        .unwrap();
    let runtime_vars: HashMap<&str, usize> =
        HashMap::from([("a", 2), ("b", 2), ("c", 2), ("d", 2)]);

    // Deeply nested variable pagination query with multiple sibling variable leaves and spreads:
    // flat DocumentArena eliminates per-node Vec allocations for var_cost_terms and spreads.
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

    let (small_rep, small_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(nested_small, &runtime_vars, &policy)
    });
    let small_rep = small_rep.expect("nested_small should validate");
    assert_eq!(small_rep.max_depth_seen, 4);
    // orgs(1) + 2*(teams(1) + 2*(members(1) + 2*2)) = 1 + 2*(1 + 10) = 23
    assert_eq!(small_rep.estimated_cost, 23);
    assert_eq!(
        small_delta,
        AllocDelta::ZERO,
        "nested variable document should use stack-inlined flat arenas with zero heap allocations: {small_delta:?}"
    );

    let (wide_one_rep, wide_one_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(nested_wide_one, &runtime_vars, &policy)
    });
    assert!(wide_one_rep.is_ok());
    assert_eq!(
        wide_one_delta,
        AllocDelta::ZERO,
        "nested variable document with fragment spread must perform zero heap allocations: {wide_one_delta:?}"
    );

    let (wide_many_rep, wide_many_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(nested_wide_many, &runtime_vars, &policy)
    });
    assert!(wide_many_rep.is_ok());
    assert_eq!(
        wide_many_delta,
        AllocDelta::ZERO,
        "adding sibling variable fields under nested variable parents must perform zero heap allocations: one={wide_one_delta:?}, many={wide_many_delta:?}"
    );

    // Multi-operation document with multiple fragment spreads performs zero heap allocations
    // thanks to flat CopyHybridVec spread arenas and O(V + E) static topology memoization.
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

    let (single_rep, single_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(single_op, &runtime_vars, &policy)
    });
    assert!(single_rep.is_ok());
    assert_eq!(
        single_delta,
        AllocDelta::ZERO,
        "single-op document with multiple spreads must perform zero heap allocations: {single_delta:?}"
    );

    let (multi_rep, multi_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(multi_op, &runtime_vars, &policy)
    });
    assert!(multi_rep.is_ok());
    assert_eq!(
        multi_delta,
        AllocDelta::ZERO,
        "multi-op document with multiple spreads must perform zero heap allocations: single={single_delta:?}, multi={multi_delta:?}"
    );
}

fn assert_etag_cursor_and_api_key_zero_allocs() {
    let current = EntityTag::try_strong("v2,beta").unwrap();
    let header = r#"W/"v1,alpha", "v2,beta", "v3""#;

    let (tag_ref_ok, tag_ref_delta) = measure_allocs(|| EntityTagRef::try_strong("v2,beta"));
    assert_eq!(tag_ref_ok.unwrap().tag(), "v2,beta");
    assert_eq!(
        tag_ref_delta,
        AllocDelta::ZERO,
        "EntityTagRef::try_strong must perform zero heap allocations: {tag_ref_delta:?}"
    );

    let (tag_ref_err, tag_ref_err_delta) =
        measure_allocs(|| EntityTagRef::try_strong("bad\"\r\ntag"));
    assert_eq!(tag_ref_err, Err(RestPatternError::InvalidEntityTag));
    assert_eq!(
        tag_ref_err_delta,
        AllocDelta::ZERO,
        "EntityTagRef::try_strong rejection must perform zero heap allocations: {tag_ref_err_delta:?}"
    );

    let (not_mod, inm_delta) = measure_allocs(|| is_not_modified(header, &current));
    assert!(not_mod);
    assert_eq!(
        inm_delta,
        AllocDelta::ZERO,
        "is_not_modified must perform zero heap allocations: {inm_delta:?}"
    );

    let (if_match_ok, im_delta) = measure_allocs(|| enforce_if_match(header, &current));
    assert_eq!(if_match_ok, Ok(()));
    assert_eq!(
        im_delta,
        AllocDelta::ZERO,
        "enforce_if_match must perform zero heap allocations: {im_delta:?}"
    );

    let (if_match_err, im_err_delta) =
        measure_allocs(|| enforce_if_match(r#"W/"v2,beta""#, &current));
    assert_eq!(if_match_err, Err(RestPatternError::PreconditionFailed));
    assert_eq!(im_err_delta, AllocDelta::ZERO);

    let cursor = KeysetCursor {
        created_at_unix: 1_750_000_123,
        id: 987_654_321,
    };
    let encoded_cursor = cursor.encode().unwrap();
    let (decoded_cursor, dec_delta) = measure_allocs(|| KeysetCursor::decode(&encoded_cursor));
    assert_eq!(decoded_cursor, Ok(cursor));
    assert_eq!(
        dec_delta,
        AllocDelta::ZERO,
        "KeysetCursor::decode must perform zero heap allocations: {dec_delta:?}"
    );

    let oversized_cursor = "A".repeat(MAX_KEYSET_CURSOR_TOKEN_BYTES + 1);
    let (oversized_res, oversized_delta) =
        measure_allocs(|| KeysetCursor::decode(&oversized_cursor));
    assert_eq!(oversized_res, Err(RestPatternError::InvalidCursor));
    assert_eq!(
        oversized_delta,
        AllocDelta::ZERO,
        "oversized KeysetCursor::decode must reject with zero heap allocations: {oversized_delta:?}"
    );

    // Zero-clone paginate_keyset: returning borrowed &TimelineEvent allocates only the page Vec
    // (1 allocation when no next_cursor is needed) with zero TimelineEvent.title String clones.
    let events: Vec<TimelineEvent> = (0..5u64)
        .rev()
        .map(|i| TimelineEvent {
            id: i + 1,
            created_at_unix: 1_750_000_000 + i,
            title: format!("event-title-payload-{i}"),
        })
        .collect();
    let (page, page_delta) = measure_allocs(|| paginate_keyset(&events, None, 5));
    let page = page.expect("valid keyset page");
    assert_eq!(page.items.len(), 5);
    assert!(page.next_cursor.is_none());
    assert!(std::ptr::eq(page.items[0], &events[0]));
    assert_eq!(
        page_delta.allocs, 1,
        "paginate_keyset on final page must allocate only the Vec<&TimelineEvent> without cloning titles: {page_delta:?}"
    );

    let raw_key = "sk_live_k01_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (parsed_key, parse_delta) = measure_allocs(|| ParsedApiKey::parse(raw_key));
    let parsed_key = parsed_key.expect("valid API key should parse");
    assert_eq!(parsed_key.key_id(), "k01");
    assert_eq!(
        parse_delta,
        AllocDelta::ZERO,
        "ParsedApiKey::parse must perform zero heap allocations: {parse_delta:?}"
    );

    let (weak_res, weak_delta) = measure_allocs(|| ParsedApiKey::parse("sk_live_k01_AAAA"));
    assert_eq!(weak_res.unwrap_err(), ApiKeyError::WeakSecret);
    assert_eq!(weak_delta, AllocDelta::ZERO);

    let (padded_res, padded_delta) = measure_allocs(|| {
        ParsedApiKey::parse("sk_live_k01_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    });
    assert_eq!(padded_res.unwrap_err(), ApiKeyError::MalformedFormat);
    assert_eq!(padded_delta, AllocDelta::ZERO);

    // Verify ApiKeyStore::verify performs zero heap allocations on success, invalid key,
    // and MissingScope denial (using KeyedTtlStore BlindedKey lookup + unit MissingScope).
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xA5; 32])).unwrap();
    let issued = store
        .issue(
            EnvPrefix::Live,
            &ApiKeyId::parse("k-alloc").unwrap(),
            &OwnerId::parse("svc-billing").unwrap(),
            &[0x12; 32],
            &["invoices:read"],
            Some(2_000),
        )
        .unwrap();

    let (ok_res, ok_delta) =
        measure_allocs(|| store.verify(issued.expose_once(), "invoices:read", 1_000));
    assert!(ok_res.is_ok());
    assert_eq!(
        ok_delta,
        AllocDelta::ZERO,
        "ApiKeyStore::verify success path must perform zero heap allocations: {ok_delta:?}"
    );

    let (scope_res, scope_delta) =
        measure_allocs(|| store.verify(issued.expose_once(), "admin:delete", 1_000));
    assert_eq!(scope_res.unwrap_err(), ApiKeyError::MissingScope);
    assert_eq!(
        scope_delta,
        AllocDelta::ZERO,
        "ApiKeyStore::verify MissingScope denial must perform zero heap allocations: {scope_delta:?}"
    );

    let (unknown_res, unknown_delta) = measure_allocs(|| {
        store.verify(
            "sk_live_k-missing_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "invoices:read",
            1_000,
        )
    });
    assert_eq!(unknown_res.unwrap_err(), ApiKeyError::InvalidKey);
    assert_eq!(
        unknown_delta,
        AllocDelta::ZERO,
        "ApiKeyStore::verify unknown key denial must perform zero heap allocations: {unknown_delta:?}"
    );
}

struct DummyJwksProvider;

impl JwksProvider for DummyJwksProvider {
    async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
        Ok(Vec::new())
    }
}

fn assert_eddsa_oversized_rejects_with_zero_allocs() {
    let signing_key = Ed25519SigningKey::from_bytes(&[0x33u8; 32]);
    let entry = JwkEntry::try_ed25519("ed-k1", signing_key.verifying_key()).unwrap();
    let verifier =
        JwksVerifier::with_clock(vec![entry], 60, DummyJwksProvider, SystemMonotonicClock).unwrap();

    // Moving JwkEntry::kid directly into HashMap<String, JwkKeyMaterial> must perform zero
    // per-entry kid String clones regardless of how many entries are loaded.
    let one_entry = vec![JwkEntry::try_ed25519("kid-one", signing_key.verifying_key()).unwrap()];
    let four_entries = vec![
        JwkEntry::try_ed25519("kid-1", signing_key.verifying_key()).unwrap(),
        JwkEntry::try_ed25519("kid-2", signing_key.verifying_key()).unwrap(),
        JwkEntry::try_ed25519("kid-3", signing_key.verifying_key()).unwrap(),
        JwkEntry::try_ed25519("kid-4", signing_key.verifying_key()).unwrap(),
    ];
    let (v1, d1) = measure_allocs(|| {
        JwksVerifier::with_clock(one_entry, 60, DummyJwksProvider, SystemMonotonicClock).unwrap()
    });
    let (v4, d4) = measure_allocs(|| {
        JwksVerifier::with_clock(four_entries, 60, DummyJwksProvider, SystemMonotonicClock).unwrap()
    });
    assert_eq!(v1.cached_key_count(), 1);
    assert_eq!(v4.cached_key_count(), 4);
    assert_eq!(
        d4.allocs, d1.allocs,
        "JwksVerifier map construction must not clone kid strings per entry: 1-key={d1:?}, 4-keys={d4:?}"
    );
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    );

    let oversized_sig_tok = format!(
        "AAAA.BBBB.{}",
        "C".repeat(DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1)
    );
    let oversized_hdr_tok = format!("{}.BBBB.CCCC", "A".repeat(DEFAULT_MAX_JWT_HEADER_BYTES + 1));
    let oversized_claims_tok =
        format!("AAAA.{}.CCCC", "B".repeat(DEFAULT_MAX_JWT_CLAIMS_BYTES + 1));
    let huge_tok = format!(
        "AAAA.BBBB.{}",
        "C".repeat(DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES)
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    let (sig_res, sig_delta) =
        measure_allocs(|| rt.block_on(verifier.verify_jwt(&oversized_sig_tok, &policy, None)));
    assert_eq!(
        sig_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1,
            max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
        }))
    );
    assert_eq!(sig_delta, AllocDelta::ZERO);

    let (hdr_res, hdr_delta) =
        measure_allocs(|| rt.block_on(verifier.verify_jwt(&oversized_hdr_tok, &policy, None)));
    assert_eq!(
        hdr_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        }))
    );
    assert_eq!(hdr_delta, AllocDelta::ZERO);

    let (claims_res, claims_delta) =
        measure_allocs(|| rt.block_on(verifier.verify_jwt(&oversized_claims_tok, &policy, None)));
    assert_eq!(
        claims_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        }))
    );
    assert_eq!(claims_delta, AllocDelta::ZERO);

    let (huge_res, huge_delta) =
        measure_allocs(|| rt.block_on(verifier.verify_jwt(&huge_tok, &policy, None)));
    assert_eq!(
        huge_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: huge_tok.len(),
            max: DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
        }))
    );
    assert_eq!(huge_delta, AllocDelta::ZERO);
}

fn assert_grpc_server_zero_alloc_rejections_and_single_box_dispatch() {
    struct StaticZeroAllocItemsService;

    impl ItemsService for StaticZeroAllocItemsService {
        async fn get_item(
            &self,
            _user: AuthenticatedUser,
            request: Request<GetItemRequest>,
        ) -> Result<Response<GetItemResponse>, Status> {
            Ok(Response::new(GetItemResponse {
                id: request.into_inner().id,
                name: String::new(),
                role: String::new(),
            }))
        }
    }

    // Reference double-boxed unary adapter mirroring the previous nested Box::pin dispatch.
    struct DoubleBoxedUnarySvc<T>(Arc<T>, Option<AuthenticatedUser>);

    impl<T: ItemsService> UnaryService<GetItemRequest> for DoubleBoxedUnarySvc<T> {
        type Response = GetItemResponse;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

        fn call(&mut self, request: Request<GetItemRequest>) -> Self::Future {
            let inner = Arc::clone(&self.0);
            let user = self.1.take().expect("called once");
            Box::pin(async move { inner.get_item(user, request).await })
        }
    }

    struct DoubleBoxedItemsServer<T> {
        inner: Arc<T>,
        auth: Arc<BearerAuthenticator>,
    }

    impl<T: ItemsService> Service<http::Request<BoxBody>> for DoubleBoxedItemsServer<T> {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
            let auth_header = req
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .expect("auth header");
            let user = self
                .auth
                .authenticate_header(auth_header)
                .expect("valid jwt");
            let inner = Arc::clone(&self.inner);
            Box::pin(async move {
                let method = DoubleBoxedUnarySvc(inner, Some(user));
                let codec = ProstCodec::<GetItemResponse, GetItemRequest>::default();
                let mut grpc = ServerGrpc::new(codec);
                Ok(grpc.unary(method, req).await)
            })
        }
    }

    let key = Hs256Key::new([0x5A; 32]);
    let auth = Arc::new(BearerAuthenticator::with_fixed_clock(
        Hs256Key::new([0x5A; 32]),
        "https://auth.example.test",
        "level-05-api",
        RevocationList::try_new().unwrap(),
        DEFAULT_AUTH_NOW_UNIX,
    ));
    let claims = JwtClaims {
        sub: "alice".to_string(),
        iss: auth.auth_issuer().to_string(),
        aud: Audience::Single(auth.auth_audience().to_string()),
        jti: Some("jti-grpc-alloc".to_string()),
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        exp: DEFAULT_AUTH_NOW_UNIX + 300,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
    };
    let token = sign_jwt_hs256(&key, &claims).unwrap();
    let bearer_header = format!("Bearer {}", token.as_str());

    let mut server = ItemsServer::new(StaticZeroAllocItemsService, Arc::clone(&auth));
    let mut double_boxed = DoubleBoxedItemsServer {
        inner: Arc::new(StaticZeroAllocItemsService),
        auth: Arc::clone(&auth),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // 1. Unknown gRPC path dispatch performs zero heap allocations (AllocDelta::ZERO)
    //    and polling allocates identically regardless of untrusted path length.
    let short_unknown_req = http::Request::builder()
        .uri("/unknown.Svc/Op")
        .body(tonic::body::empty_body())
        .unwrap();
    let long_unknown_uri = format!("/evil.Probe/{}", "a".repeat(2048));
    let long_unknown_req = http::Request::builder()
        .uri(long_unknown_uri)
        .body(tonic::body::empty_body())
        .unwrap();

    let (short_fut, short_call_delta) = measure_allocs(|| server.call(short_unknown_req));
    assert_eq!(
        short_call_delta,
        AllocDelta::ZERO,
        "ItemsServer::call on unknown path must perform zero heap allocations: {short_call_delta:?}"
    );
    let (long_fut, long_call_delta) = measure_allocs(|| server.call(long_unknown_req));
    assert_eq!(
        long_call_delta,
        AllocDelta::ZERO,
        "ItemsServer::call on long untrusted path must perform zero heap allocations: {long_call_delta:?}"
    );

    let (short_resp, short_poll_delta) = measure_allocs(|| rt.block_on(short_fut).unwrap());
    let (long_resp, long_poll_delta) = measure_allocs(|| rt.block_on(long_fut).unwrap());
    assert_eq!(
        short_poll_delta, long_poll_delta,
        "unknown-path response allocations must be independent of untrusted path length"
    );
    let short_status = Status::from_header_map(short_resp.headers()).unwrap();
    let long_status = Status::from_header_map(long_resp.headers()).unwrap();
    assert_eq!(short_status.code(), Code::Unimplemented);
    assert_eq!(long_status.code(), Code::Unimplemented);
    assert_eq!(long_status.message(), "unimplemented gRPC method");
    assert!(!long_status.message().contains("evil"));

    // 2. Missing authorization header dispatch performs zero heap allocations (AllocDelta::ZERO).
    let missing_auth_req = http::Request::builder()
        .uri(GET_ITEM_PATH)
        .body(tonic::body::empty_body())
        .unwrap();
    let (unauth_fut, unauth_call_delta) = measure_allocs(|| server.call(missing_auth_req));
    assert_eq!(
        unauth_call_delta,
        AllocDelta::ZERO,
        "ItemsServer::call on missing auth header must perform zero heap allocations: {unauth_call_delta:?}"
    );
    let unauth_resp = rt.block_on(unauth_fut).unwrap();
    let unauth_status = Status::from_header_map(unauth_resp.headers()).unwrap();
    assert_eq!(unauth_status.code(), Code::Unauthenticated);
    assert_eq!(unauth_status.message(), "unauthenticated");

    // 3. Valid unary call eliminates the inner Box::pin allocation compared to double-boxed dispatch.
    let make_valid_req = || {
        // gRPC frame: compressed=0, len=2, protobuf GetItemRequest { id: 7 } (tag 1 varint = 0x08, 0x07)
        let body = Full::new(Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x07]))
            .map_err(|never| match never {})
            .boxed_unsync();
        http::Request::builder()
            .method(http::Method::POST)
            .uri(GET_ITEM_PATH)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header(http::header::AUTHORIZATION, &bearer_header)
            .body(body)
            .unwrap()
    };

    let single_req = make_valid_req();
    let double_req = make_valid_req();

    let (single_resp, single_delta) =
        measure_allocs(|| rt.block_on(server.call(single_req)).unwrap());
    let (double_resp, double_delta) =
        measure_allocs(|| rt.block_on(double_boxed.call(double_req)).unwrap());

    assert_eq!(single_resp.status(), http::StatusCode::OK);
    assert_eq!(double_resp.status(), http::StatusCode::OK);
    assert!(
        single_delta.allocs < double_delta.allocs,
        "single-concrete unary dispatch must allocate strictly less than double-boxed dispatch: single={single_delta:?}, double={double_delta:?}"
    );
}

fn assert_grpc_status_error_zero_allocs() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ZeroAllocGrpcInner {
        fail_ready: bool,
        calls: Arc<AtomicUsize>,
    }

    impl Service<http::Request<BoxBody>> for ZeroAllocGrpcInner {
        type Response = http::Response<BoxBody>;
        type Error = BoxError;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            if self.fail_ready {
                Poll::Ready(Err(Box::new(tower::load_shed::error::Overloaded::new())))
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn call(&mut self, _req: http::Request<BoxBody>) -> Self::Future {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(http::Response::new(tonic::body::empty_body())))
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // 1. Readiness rejection path: GrpcStatusError::call must perform zero heap allocations
    //    and never invoke the inner service.
    let reject_calls = Arc::new(AtomicUsize::new(0));
    let mut rejecting_svc = GrpcStatusErrorLayer.layer(ZeroAllocGrpcInner {
        fail_ready: true,
        calls: Arc::clone(&reject_calls),
    });
    rt.block_on(std::future::poll_fn(|cx| rejecting_svc.poll_ready(cx)))
        .unwrap();

    let reject_req = http::Request::builder()
        .uri(GET_ITEM_PATH)
        .body(tonic::body::empty_body())
        .unwrap();
    let (reject_fut, reject_call_delta) = measure_allocs(|| rejecting_svc.call(reject_req));
    assert_eq!(
        reject_call_delta,
        AllocDelta::ZERO,
        "GrpcStatusError::call on readiness rejection must perform zero heap allocations: {reject_call_delta:?}"
    );
    let reject_resp = rt.block_on(reject_fut).unwrap();
    let reject_status = Status::from_header_map(reject_resp.headers()).unwrap();
    assert_eq!(reject_status.code(), Code::ResourceExhausted);
    assert_eq!(reject_calls.load(Ordering::SeqCst), 0);

    // 2. Normal request path: GrpcStatusError::call must perform zero heap allocations.
    let ok_calls = Arc::new(AtomicUsize::new(0));
    let mut ok_svc = GrpcStatusErrorLayer.layer(ZeroAllocGrpcInner {
        fail_ready: false,
        calls: Arc::clone(&ok_calls),
    });
    rt.block_on(std::future::poll_fn(|cx| ok_svc.poll_ready(cx)))
        .unwrap();

    let ok_req = http::Request::builder()
        .uri(GET_ITEM_PATH)
        .body(tonic::body::empty_body())
        .unwrap();
    let (ok_fut, ok_call_delta) = measure_allocs(|| ok_svc.call(ok_req));
    assert_eq!(
        ok_call_delta,
        AllocDelta::ZERO,
        "GrpcStatusError::call on normal request must perform zero heap allocations: {ok_call_delta:?}"
    );
    let ok_resp = rt.block_on(ok_fut).unwrap();
    assert_eq!(ok_resp.status(), http::StatusCode::OK);
    assert_eq!(ok_calls.load(Ordering::SeqCst), 1);
}

fn assert_prefix_service_bounded_single_buffer_allocs() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct DeferredOkResponseFuture;

    impl Future for DeferredOkResponseFuture {
        type Output = Result<axum::response::Response, Infallible>;

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Ready(Ok(axum::response::Response::new(axum::body::Body::empty())))
        }
    }

    struct CaptureUriSvc {
        calls: Arc<AtomicUsize>,
        expected_pq: &'static str,
        matched: Arc<AtomicBool>,
    }

    impl Service<axum::http::Request<axum::body::Body>> for CaptureUriSvc {
        type Response = axum::response::Response;
        type Error = Infallible;
        type Future = DeferredOkResponseFuture;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: axum::http::Request<axum::body::Body>) -> Self::Future {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let actual = req.uri().path_and_query().map_or("", |pq| pq.as_str());
            self.matched
                .store(actual == self.expected_pq, Ordering::SeqCst);
            DeferredOkResponseFuture
        }
    }

    // 1. Startup validation & single Arc<str> normalization.
    let (layer_slash, slash_delta) = measure_allocs(|| PrefixLayer::try_new("/api/v1/").unwrap());
    assert_eq!(layer_slash.prefix(), "/api/v1");
    assert!(
        slash_delta.allocs <= 1 && slash_delta.reallocs == 0,
        "PrefixLayer::try_new('/api/v1/') must normalize in <= 1 allocation: {slash_delta:?}"
    );

    let (layer_noslash, noslash_delta) =
        measure_allocs(|| PrefixLayer::try_new("api/v1/").unwrap());
    assert_eq!(layer_noslash.prefix(), "/api/v1");
    assert!(
        noslash_delta.allocs <= 1 && noslash_delta.reallocs == 0,
        "PrefixLayer::try_new('api/v1/') must normalize in <= 1 allocation: {noslash_delta:?}"
    );

    let (bad_traversal, traversal_delta) = measure_allocs(|| PrefixLayer::try_new("/api/../admin"));
    assert_eq!(bad_traversal.unwrap_err(), PrefixError::ParentDirSegment);
    assert_eq!(traversal_delta, AllocDelta::ZERO);

    let (bad_query, query_delta) = measure_allocs(|| PrefixLayer::try_new("/api?x=1"));
    assert_eq!(bad_query.unwrap_err(), PrefixError::InvalidByte);
    assert_eq!(query_delta, AllocDelta::ZERO);

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // 2. PrefixService::call performs <= 1 heap allocation (single BytesMut buffer, 0 reallocs)
    //    for both plain paths and paths with query strings.
    let calls = Arc::new(AtomicUsize::new(0));
    let matched = Arc::new(AtomicBool::new(false));
    let mut svc = layer_slash.layer(CaptureUriSvc {
        calls: Arc::clone(&calls),
        expected_pq: "/api/v1/hello",
        matched: Arc::clone(&matched),
    });

    let req_plain = axum::http::Request::builder()
        .uri("/hello")
        .body(axum::body::Body::empty())
        .unwrap();
    let (plain_fut, plain_delta) = measure_allocs(|| svc.call(req_plain));
    assert!(
        plain_delta.allocs <= 1 && plain_delta.reallocs == 0,
        "PrefixService::call on /hello must use <= 1 allocation: {plain_delta:?}"
    );
    let plain_resp = rt.block_on(plain_fut).unwrap();
    assert_eq!(plain_resp.status(), axum::http::StatusCode::OK);
    assert!(matched.load(Ordering::SeqCst));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let query_calls = Arc::new(AtomicUsize::new(0));
    let query_matched = Arc::new(AtomicBool::new(false));
    let mut query_svc = layer_slash.layer(CaptureUriSvc {
        calls: Arc::clone(&query_calls),
        expected_pq: "/api/v1/hello?lang=rust&page=2",
        matched: Arc::clone(&query_matched),
    });
    let req_query = axum::http::Request::builder()
        .uri("/hello?lang=rust&page=2")
        .body(axum::body::Body::empty())
        .unwrap();
    let (query_fut, query_delta) = measure_allocs(|| query_svc.call(req_query));
    assert!(
        query_delta.allocs <= 1 && query_delta.reallocs == 0,
        "PrefixService::call on /hello?lang=rust&page=2 must use <= 1 allocation: {query_delta:?}"
    );
    let query_resp = rt.block_on(query_fut).unwrap();
    assert_eq!(query_resp.status(), axum::http::StatusCode::OK);
    assert!(query_matched.load(Ordering::SeqCst));
    assert_eq!(query_calls.load(Ordering::SeqCst), 1);

    // 3. Empty prefix performs zero allocations.
    let empty_layer = PrefixLayer::try_new("/").unwrap();
    let empty_calls = Arc::new(AtomicUsize::new(0));
    let empty_matched = Arc::new(AtomicBool::new(false));
    let mut empty_svc = empty_layer.layer(CaptureUriSvc {
        calls: Arc::clone(&empty_calls),
        expected_pq: "/health",
        matched: Arc::clone(&empty_matched),
    });
    let req_empty = axum::http::Request::builder()
        .uri("/health")
        .body(axum::body::Body::empty())
        .unwrap();
    let (empty_fut, empty_delta) = measure_allocs(|| empty_svc.call(req_empty));
    assert_eq!(
        empty_delta,
        AllocDelta::ZERO,
        "PrefixService::call with empty prefix must perform zero allocations: {empty_delta:?}"
    );
    assert_eq!(
        rt.block_on(empty_fut).unwrap().status(),
        axum::http::StatusCode::OK
    );
    assert!(empty_matched.load(Ordering::SeqCst));

    // 4. Fail-closed 400 Bad Request on authority-form URI without calling inner service.
    let fail_req = axum::http::Request::builder()
        .method("CONNECT")
        .uri("example.com:443")
        .body(axum::body::Body::empty())
        .unwrap();
    let (fail_fut, fail_delta) = measure_allocs(|| svc.call(fail_req));
    assert!(
        fail_delta.allocs <= 1 && fail_delta.reallocs == 0,
        "PrefixService::call rejection must stay within single-buffer budget: {fail_delta:?}"
    );
    let fail_resp = rt.block_on(fail_fut).unwrap();
    assert_eq!(fail_resp.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 5. Oversized URI exceeding MAX_REWRITTEN_URI_LEN rejects with 400 Bad Request and zero heap allocations.
    let oversized_path = format!("/{}", "a".repeat(MAX_REWRITTEN_URI_LEN));
    let oversized_req = axum::http::Request::builder()
        .uri(oversized_path)
        .body(axum::body::Body::empty())
        .unwrap();
    let (oversized_fut, oversized_delta) = measure_allocs(|| svc.call(oversized_req));
    assert_eq!(
        oversized_delta,
        AllocDelta::ZERO,
        "PrefixService::call must allocate zero bytes when rejecting oversized URI: {oversized_delta:?}"
    );
    let oversized_resp = rt.block_on(oversized_fut).unwrap();
    assert_eq!(oversized_resp.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

fn assert_preauth_error_rejections_zero_allocs() {
    fn assert_copy_error<E: Copy + Send + Sync + std::error::Error + 'static>() {}
    assert_copy_error::<GrpcWebError>();
    assert_copy_error::<JwksError>();
    assert_copy_error::<RevocationError>();

    // 1. Invalid gRPC-Web content-type, trailer line/key/value, and CORS origin reject with 0 allocs.
    let ct_err = assert_zero_allocs(&ALLOC, "grpc-web unsupported content-type", || {
        GrpcWebContentType::parse("application/json; charset=utf-8")
    });
    assert_eq!(
        ct_err,
        Err(GrpcWebError::UnsupportedContentType(
            "application/json; charset=utf-8".into()
        ))
    );

    let limits = GrpcWebDecodeLimits::default();
    let mut bad_line_wire = vec![GRPC_WEB_TRAILER_FLAG];
    let bad_line = b"malformed-no-colon\r\n";
    bad_line_wire.extend_from_slice(&(bad_line.len() as u32).to_be_bytes());
    bad_line_wire.extend_from_slice(bad_line);
    let line_err = assert_zero_allocs(&ALLOC, "grpc-web malformed trailer line", || {
        GrpcWebFrameIter::new(&bad_line_wire, limits)
            .unwrap()
            .next()
            .unwrap()
    });
    assert_eq!(
        line_err.unwrap_err(),
        GrpcWebError::MalformedTrailerLine("malformed-no-colon".into())
    );

    let mut bad_key_wire = vec![GRPC_WEB_TRAILER_FLAG];
    let bad_key = b"Bad Key: 0\r\n";
    bad_key_wire.extend_from_slice(&(bad_key.len() as u32).to_be_bytes());
    bad_key_wire.extend_from_slice(bad_key);
    let key_err = assert_zero_allocs(&ALLOC, "grpc-web invalid trailer key", || {
        GrpcWebFrameIter::new(&bad_key_wire, limits)
            .unwrap()
            .next()
            .unwrap()
    });
    assert_eq!(
        key_err.unwrap_err(),
        GrpcWebError::InvalidTrailerKey("Bad Key".into())
    );

    let mut bad_val_wire = vec![GRPC_WEB_TRAILER_FLAG];
    let bad_val = b"grpc-message: ok\x07bell\r\n";
    bad_val_wire.extend_from_slice(&(bad_val.len() as u32).to_be_bytes());
    bad_val_wire.extend_from_slice(bad_val);
    let val_err = assert_zero_allocs(&ALLOC, "grpc-web invalid trailer value", || {
        GrpcWebFrameIter::new(&bad_val_wire, limits)
            .unwrap()
            .next()
            .unwrap()
    });
    assert_eq!(
        val_err.unwrap_err(),
        GrpcWebError::InvalidTrailerValue("grpc-message".into())
    );

    let cors_err = assert_zero_allocs(&ALLOC, "grpc-web invalid allow-origin", || {
        GrpcWebCorsPolicy::try_new(
            "http://evil.example/path",
            CorsCredentialsMode::AllowCredentials,
            &["POST"],
            &["content-type"],
            &["grpc-status"],
        )
    });
    assert_eq!(
        cors_err.unwrap_err(),
        GrpcWebError::InvalidAllowOrigin("http://evil.example/path".into())
    );

    // 2. Invalid JWKS rejections (unpinned kid, disallowed alg, and cooldown unknown kid) => 0 allocs.
    let signing_key = Ed25519SigningKey::from_bytes(&[0x33u8; 32]);
    let entry = JwkEntry::try_ed25519("ed-k1", signing_key.verifying_key()).unwrap();
    let verifier =
        JwksVerifier::with_clock(vec![entry], 60, DummyJwksProvider, SystemMonotonicClock).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: Audience::from("billing-api"),
        jti: Some("jti-jwks-preauth".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    );
    let pinned_policy = policy.with_pinned_kid("ed-k1");

    let other_kid_tok = sign_jwt_eddsa_with_kid(&signing_key, "ed-other", &claims).unwrap();
    let unpinned_err = assert_zero_allocs(&ALLOC, "jwks preauth UnpinnedKeyId", || {
        rt.block_on(verifier.verify_jwt(other_kid_tok.as_str(), &pinned_policy, None))
    });
    assert_eq!(
        unpinned_err,
        Err(AuthError::Jwt(JwtError::UnpinnedKeyId {
            expected: "ed-k1".into(),
            actual: "ed-other".into(),
        }))
    );

    // Prime the cooldown once (returns EmptyJwks from DummyJwksProvider), then verify cooldown
    // rejection for an unknown kid performs zero heap allocations.
    let unknown_tok = sign_jwt_eddsa_with_kid(&signing_key, "ed-unknown-flood", &claims).unwrap();
    assert_eq!(
        rt.block_on(verifier.verify_jwt(unknown_tok.as_str(), &policy, None)),
        Err(AuthError::Jwks(JwksError::EmptyJwks))
    );
    let cooldown_err = assert_zero_allocs(&ALLOC, "jwks preauth cooldown UnknownKeyId", || {
        rt.block_on(verifier.verify_jwt(unknown_tok.as_str(), &policy, None))
    });
    assert_eq!(
        cooldown_err,
        Err(AuthError::Jwks(JwksError::UnknownKeyId(
            "ed-unknown-flood".into()
        )))
    );

    // 3. Revocation check + RevocationError::TokenRevoked performs zero extra heap allocations.
    let revocations = RevocationList::try_with_max_entries(16).unwrap();
    revocations.revoke_until("jti-revoked-zero-alloc", 1_750_000_600);
    let rev_err: Result<(), RevocationError> =
        assert_zero_allocs(&ALLOC, "revocation lookup + TokenRevoked error", || {
            if revocations.is_revoked_at("jti-revoked-zero-alloc", 1_750_000_100) {
                Err(RevocationError::TokenRevoked(InlineLabel::from_str_trunc(
                    "jti-revoked-zero-alloc",
                )))
            } else {
                Ok(())
            }
        });
    assert_eq!(
        rev_err,
        Err(RevocationError::TokenRevoked(
            "jti-revoked-zero-alloc".into()
        ))
    );

    // End-to-end verify_jwt_hs256_with_revocation on a revoked token must not allocate beyond
    // the 4 owned String fields of JwtClaims (0 extra allocations for TokenRevoked).
    let hs_key = Hs256Key::new([0x5Au8; 32]);
    let revoked_claims = JwtClaims {
        jti: Some("jti-revoked-zero-alloc".to_string()),
        ..claims
    };
    let revoked_tok = sign_jwt_hs256(&hs_key, &revoked_claims).unwrap();
    let (e2e_res, e2e_delta) = measure_allocs(|| {
        verify_jwt_hs256_with_revocation(revoked_tok.as_str(), &hs_key, &policy, &revocations)
    });
    assert_eq!(
        e2e_res,
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            "jti-revoked-zero-alloc".into()
        )))
    );
    assert!(
        e2e_delta.allocs <= 4 && e2e_delta.reallocs == 0,
        "revoked JWT rejection must not allocate beyond JwtClaims fields: {e2e_delta:?}"
    );
}

fn assert_oidc_invalid_azp_zero_allocs() {
    let multi_aud_claims = OidcIdClaims {
        sub: "user-42".to_string(),
        iss: "https://idp.example.test".to_string(),
        aud: Audience::Multiple(vec!["client-web".to_string(), "partner-api".to_string()]),
        azp: Some("wrong-client".to_string()),
        nonce: "nonce-xyz".to_string(),
        iat: 1_700_000_000,
        exp: 1_700_000_600,
        nbf: Some(1_700_000_000),
    };
    let policy = OidcValidationPolicy::strict(
        "state-ok",
        "nonce-xyz",
        "https://idp.example.test",
        "client-web",
        1_700_000_100,
        0,
        3_600,
    );

    let (multi_res, multi_delta) =
        measure_allocs(|| validate_oidc_claims("state-ok", &multi_aud_claims, &policy));
    assert_eq!(
        multi_res,
        Err(OidcError::InvalidAuthorizedParty {
            expected: "client-web".into(),
            actual: "wrong-client".into(),
        })
    );
    assert_eq!(
        multi_delta,
        AllocDelta::ZERO,
        "multi-audience OidcError::InvalidAuthorizedParty must perform zero heap allocations: {multi_delta:?}"
    );

    let single_aud_claims = OidcIdClaims {
        aud: Audience::Single("client-web".to_string()),
        azp: Some("a".repeat(256)),
        ..multi_aud_claims
    };
    let (single_res, single_delta) =
        measure_allocs(|| validate_oidc_claims("state-ok", &single_aud_claims, &policy));
    assert!(matches!(
        single_res,
        Err(OidcError::InvalidAuthorizedParty { .. })
    ));
    assert_eq!(
        single_delta,
        AllocDelta::ZERO,
        "single-audience oversized azp OidcError::InvalidAuthorizedParty must perform zero heap allocations: {single_delta:?}"
    );
}

fn assert_decode_grpc_web_text_into_budgets() {
    let limits = GrpcWebDecodeLimits::default();

    // 1. Single-block grpc-web-text payload.
    let single_frames = vec![
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Trailers(vec![
            ("grpc-status".into(), "0".into()),
            ("grpc-message".into(), "ok".into()),
        ]),
    ];
    let single_encoded = encode_grpc_web_text_demo(&single_frames).unwrap();

    let mut fresh_single_buf = Vec::new();
    let ((single_data_count, single_status), fresh_single_delta) = measure_allocs(|| {
        let mut data_count = 0usize;
        let mut status = None;
        for frame in decode_grpc_web_text_into(&single_encoded, limits, &mut fresh_single_buf)
            .expect("valid single-block grpc-web-text")
        {
            match frame.expect("valid frame") {
                GrpcWebFrameRef::Data(payload) => {
                    assert_eq!(payload, &[0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']);
                    data_count += 1;
                }
                GrpcWebFrameRef::Trailers(trailers) => {
                    status = trailers.get("grpc-status").map(|s| s == "0");
                }
            }
        }
        (data_count, status)
    });
    assert_eq!(single_data_count, 1);
    assert_eq!(single_status, Some(true));
    assert_eq!(
        fresh_single_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        "single-block decode_grpc_web_text_into into fresh Vec must do 1 pre-sized alloc and 0 reallocs: {fresh_single_delta:?}"
    );

    let (reused_single_count, reused_single_delta) = measure_allocs(|| {
        decode_grpc_web_text_into(&single_encoded, limits, &mut fresh_single_buf)
            .expect("valid single-block reuse")
            .count()
    });
    assert_eq!(reused_single_count, 2);
    assert_eq!(
        reused_single_delta,
        AllocDelta::ZERO,
        "single-block decode_grpc_web_text_into into reused buffer must allocate zero bytes: {reused_single_delta:?}"
    );

    // 2. Multi-block concatenated padded Base64 grpc-web-text payload (3 blocks).
    let block1 = encode_grpc_web_text_demo(&[GrpcWebFrame::Data(vec![0x01, 0x02])]).unwrap();
    let block2 = encode_grpc_web_text_demo(&[GrpcWebFrame::Data(vec![0xaa; 17])]).unwrap();
    let block3 = encode_grpc_web_text_demo(&[GrpcWebFrame::Trailers(vec![(
        "grpc-status".into(),
        "0".into(),
    )])])
    .unwrap();
    assert!(block1.ends_with('='));
    assert!(block2.ends_with('='));
    let multi_encoded = format!("{block1}{block2}{block3}");

    let mut fresh_multi_buf = Vec::new();
    let ((multi_data_count, multi_status), fresh_multi_delta) = measure_allocs(|| {
        let mut data_count = 0usize;
        let mut status = None;
        for frame in decode_grpc_web_text_into(&multi_encoded, limits, &mut fresh_multi_buf)
            .expect("valid multi-block grpc-web-text")
        {
            match frame.expect("valid frame") {
                GrpcWebFrameRef::Data(_) => data_count += 1,
                GrpcWebFrameRef::Trailers(trailers) => {
                    status = trailers.get("grpc-status").map(|s| s == "0");
                }
            }
        }
        (data_count, status)
    });
    assert_eq!(multi_data_count, 2);
    assert_eq!(multi_status, Some(true));
    assert_eq!(
        fresh_multi_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        "multi-block decode_grpc_web_text_into into fresh Vec must do 1 pre-sized alloc and 0 reallocs: {fresh_multi_delta:?}"
    );

    let (reused_multi_count, reused_multi_delta) = measure_allocs(|| {
        decode_grpc_web_text_into(&multi_encoded, limits, &mut fresh_multi_buf)
            .expect("valid multi-block reuse")
            .count()
    });
    assert_eq!(reused_multi_count, 3);
    assert_eq!(
        reused_multi_delta,
        AllocDelta::ZERO,
        "multi-block decode_grpc_web_text_into into reused buffer must allocate zero bytes: {reused_multi_delta:?}"
    );
}

/// Runs all level-05-web-db allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn grpc_web_allocation_budgets() {
    assert_content_type_parse_zero_allocs();
    assert_cors_validation_zero_allocs();
    assert_encode_grpc_web_frames_single_buffer();
    assert_grpc_web_frame_iter_zero_allocs();
    assert_decode_grpc_web_text_into_budgets();
    assert_compute_api_key_mac_zero_allocs();
    assert_sign_jwt_eddsa_constant_allocs();
    assert_revocation_list_zero_key_allocs();
    assert_idempotency_store_zero_key_allocs();
    assert_graphql_selection_tree_zero_allocs();
    assert_request_batch_loader_hit_first_zero_clone_budget();
    assert_graphql_nested_variable_document_budget();
    assert_etag_cursor_and_api_key_zero_allocs();
    assert_eddsa_oversized_rejects_with_zero_allocs();
    assert_oidc_invalid_azp_zero_allocs();
    assert_preauth_error_rejections_zero_allocs();
    assert_grpc_server_zero_alloc_rejections_and_single_box_dispatch();
    assert_grpc_status_error_zero_allocs();
    assert_prefix_service_bounded_single_buffer_allocs();
}
