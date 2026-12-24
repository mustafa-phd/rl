use level_05_web_db::api_keys::{ApiKeyError, ApiKeyPepper, ParsedApiKey, compute_api_key_mac};
use level_05_web_db::auth::{
    Audience, AuthError, DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
    DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, Ed25519SigningKey,
    JwkAlgorithm, JwkEntry, JwksError, JwksProvider, JwksVerifier, JwtClaims, JwtValidationPolicy,
    RevocationList, SystemMonotonicClock, sign_jwt_eddsa,
};
use level_05_web_db::graphql_guard::{
    GraphQlGuardError, GraphQlGuardPolicy, SelectionNode, validate_selection_tree,
};
use level_05_web_db::grpc_web::{
    GRPC_WEB_TRAILER_FLAG, GrpcWebContentType, GrpcWebCorsPolicy, GrpcWebDecodeLimits,
    GrpcWebFrame, GrpcWebFrameIter, GrpcWebFrameRef, decode_grpc_web_frames,
    encode_grpc_web_frames, validate_grpc_web_cors,
};
use level_05_web_db::rest_patterns::{
    CachedResponse, EntityTag, IdempotencyDecision, IdempotencyStore, KeysetCursor,
    MAX_KEYSET_CURSOR_TOKEN_BYTES, RestPatternError, enforce_if_match, is_not_modified,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use token_primitives::JwtError;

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
    let policy = GrpcWebCorsPolicy {
        allow_origin: "https://app.example.com".into(),
        allow_credentials: true,
        allow_methods: vec![" options ".into(), " post ".into()],
        allow_headers: vec![
            " X-GRPC-WEB ".into(),
            "Content-Type".into(),
            "X-User-Agent".into(),
            "Grpc-Timeout".into(),
        ],
        expose_headers: vec![
            "Grpc-Status".into(),
            "GRPC-MESSAGE".into(),
            "grpc-status-details-bin".into(),
        ],
    };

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
            allocs: 2,
            reallocs: 0
        },
        "sign_jwt_eddsa should use <= 2 allocations: {delta:?}"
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
    let policy = GraphQlGuardPolicy {
        max_depth: 4,
        max_aliases: 4,
        max_cost: 100,
        allow_introspection: false,
        ..GraphQlGuardPolicy::default()
    };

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

fn assert_etag_cursor_and_api_key_zero_allocs() {
    let current = EntityTag::strong("v2,beta");
    let header = r#"W/"v1,alpha", "v2,beta", "v3""#;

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

    let raw_key = "sk_live_k01_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (parsed_key, parse_delta) = measure_allocs(|| ParsedApiKey::parse(raw_key));
    let parsed_key = parsed_key.expect("valid API key should parse");
    assert_eq!(parsed_key.key_id, "k01");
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
}

struct DummyJwksProvider;

impl JwksProvider for DummyJwksProvider {
    async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
        Ok(Vec::new())
    }
}

fn assert_eddsa_oversized_rejects_with_zero_allocs() {
    let signing_key = Ed25519SigningKey::from_bytes(&[0x33u8; 32]);
    let entry = JwkEntry {
        kid: "ed-k1".to_string(),
        alg: JwkAlgorithm::EdDsa,
        verifying_key: signing_key.verifying_key(),
    };
    let verifier =
        JwksVerifier::with_clock(vec![entry], 60, DummyJwksProvider, SystemMonotonicClock).unwrap();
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

/// Runs all level-05-web-db allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn grpc_web_allocation_budgets() {
    assert_content_type_parse_zero_allocs();
    assert_cors_validation_zero_allocs();
    assert_encode_grpc_web_frames_single_buffer();
    assert_grpc_web_frame_iter_zero_allocs();
    assert_compute_api_key_mac_zero_allocs();
    assert_sign_jwt_eddsa_constant_allocs();
    assert_revocation_list_zero_key_allocs();
    assert_idempotency_store_zero_key_allocs();
    assert_graphql_selection_tree_zero_allocs();
    assert_etag_cursor_and_api_key_zero_allocs();
    assert_eddsa_oversized_rejects_with_zero_allocs();
}
