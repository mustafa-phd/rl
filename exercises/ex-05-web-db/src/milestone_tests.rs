use super::*;
use crate::IssuedApiKey;
use crate::JtiRevocationError;
use crate::compute_claims_mac;
use crate::grpc_web::{GrpcWebFrame, encode_grpc_web_frames};

const VALID_SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const API_PEPPER: [u8; 32] = [0x42; 32];
const TOKEN_KEY: [u8; 32] = [0x7E; 32];
const WRONG_KEY: [u8; 32] = [0x99; 32];

fn valid_pragmas() -> [PragmaCmd; 4] {
    [
        PragmaCmd::BusyTimeout(5_000),
        PragmaCmd::ForeignKeys(true),
        PragmaCmd::SynchronousNormal,
        PragmaCmd::JournalModeWal,
    ]
}

fn build_gateway() -> (HardenedGateway, IssuedApiKey) {
    let mut gw = HardenedGateway::try_new(
        GatewayConfig::default(),
        API_PEPPER,
        TOKEN_KEY,
        &valid_pragmas(),
    )
    .expect("valid startup pragmas must construct HardenedGateway");
    let api_key = gw
        .api_keys_mut()
        .issue(
            "sk_live",
            "k01",
            "tenant-a",
            VALID_SECRET,
            &[crate::api_keys::ApiKeyScope::parse("orders:write").unwrap()],
            None,
        )
        .expect("issuing valid API key must succeed");
    (gw, api_key)
}

fn signed_bearer(key: &[u8; 32], sub: &str, jti: &str, roles: &[&str], exp: u64) -> GatewayAuth {
    let claims = TokenClaims {
        sub: sub.into(),
        jti: jti.into(),
        roles: roles.iter().map(|r| (*r).to_string()).collect(),
        exp,
    };
    let mac = CtDigest32::new(compute_claims_mac(key, &claims));
    GatewayAuth::BearerToken { claims, mac }
}

fn base_graphql_req(
    idem_key: &str,
    auth: GatewayAuth,
    writes: Vec<(String, String)>,
) -> GatewayRequest {
    GatewayRequest {
        tenant_id: "tenant-a".into(),
        idempotency_key: idem_key.into(),
        method: "POST".into(),
        path: "/graphql".into(),
        auth,
        payload: GatewayPayload::Graphql {
            roots: vec![SelectionNode::field("createOrder", 5)],
        },
        writes,
        now_unix: 1_500,
    }
}

#[test]
fn gateway_config_try_new_rejects_zero_and_excessive_limits() {
    let gql = QueryGuardConfig::default();
    let grpc = GrpcWebDecodeLimits::default();

    assert_eq!(
        GatewayConfig::try_new(0, 64, 5_000, 30, gql, grpc),
        Err(GatewayError::ZeroConfigLimit("idempotency_ttl_secs"))
    );
    assert_eq!(
        GatewayConfig::try_new(600, 0, 5_000, 30, gql, grpc),
        Err(GatewayError::ZeroConfigLimit("idempotency_max_entries"))
    );
    assert_eq!(
        GatewayConfig::try_new(600, 64, 0, 30, gql, grpc),
        Err(GatewayError::ZeroConfigLimit("busy_timeout_ms"))
    );
    assert_eq!(
        GatewayConfig::try_new(MAX_IDEMPOTENCY_TTL_SECS + 1, 64, 5_000, 30, gql, grpc),
        Err(GatewayError::ConfigLimitExceeded {
            field: "idempotency_ttl_secs",
            value: MAX_IDEMPOTENCY_TTL_SECS + 1,
            max: MAX_IDEMPOTENCY_TTL_SECS,
        })
    );
    assert_eq!(
        GatewayConfig::try_new(600, MAX_IDEMPOTENCY_ENTRIES + 1, 5_000, 30, gql, grpc),
        Err(GatewayError::ConfigLimitExceeded {
            field: "idempotency_max_entries",
            value: (MAX_IDEMPOTENCY_ENTRIES + 1) as u64,
            max: MAX_IDEMPOTENCY_ENTRIES as u64,
        })
    );
    assert_eq!(
        GatewayConfig::try_new(600, 64, MAX_BUSY_TIMEOUT_MS + 1, 30, gql, grpc),
        Err(GatewayError::ConfigLimitExceeded {
            field: "busy_timeout_ms",
            value: MAX_BUSY_TIMEOUT_MS + 1,
            max: MAX_BUSY_TIMEOUT_MS,
        })
    );
    assert_eq!(
        GatewayConfig::try_new(600, 64, 5_000, DEFAULT_JWT_MAX_LEEWAY_SECS + 1, gql, grpc),
        Err(GatewayError::ConfigLimitExceeded {
            field: "policy_leeway_secs",
            value: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            max: DEFAULT_JWT_MAX_LEEWAY_SECS,
        })
    );

    let cfg = GatewayConfig::try_new(600, 64, 5_000, 15, gql, grpc).expect("valid GatewayConfig");
    assert_eq!(cfg.idempotency_ttl_secs(), 600);
    assert_eq!(cfg.idempotency_max_entries(), 64);
    assert_eq!(cfg.busy_timeout_ms(), 5_000);
    assert_eq!(cfg.policy_leeway_secs(), 15);
    assert_eq!(cfg.graphql(), gql);
    assert_eq!(cfg.grpc_web(), grpc);
    let valid_pragmas = [
        PragmaCmd::BusyTimeout(5_000),
        PragmaCmd::JournalModeWal,
        PragmaCmd::ForeignKeys(true),
    ];
    assert!(HardenedGateway::try_new(cfg, [0x11; 32], TOKEN_KEY, &valid_pragmas).is_ok());
}

#[test]
fn gateway_try_new_rejects_unsafe_startup_pragmas() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    ast.assert_non_exhaustive("src/milestone.rs", &["GatewayError"])
        .expect("حارس #[non_exhaustive] على GatewayError");

    let wal_first = [
        PragmaCmd::JournalModeWal,
        PragmaCmd::BusyTimeout(5_000),
        PragmaCmd::ForeignKeys(true),
    ];
    assert_eq!(
        HardenedGateway::try_new(GatewayConfig::default(), [0x11; 32], TOKEN_KEY, &wal_first).err(),
        Some(GatewayError::Db(DbTxError::MissingBusyTimeoutBeforeWal))
    );

    let no_fk = [PragmaCmd::BusyTimeout(5_000), PragmaCmd::JournalModeWal];
    assert_eq!(
        HardenedGateway::try_new(GatewayConfig::default(), [0x11; 32], TOKEN_KEY, &no_fk).err(),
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
    gw.revocations_mut()
        .revoke_until("jti-revoked", 2_000)
        .unwrap();

    let api_auth = |scope: &str| GatewayAuth::ApiKey {
        raw_key: api_key.expose_once().into(),
        required_scope: scope.into(),
    };
    assert!(format!("{:?}", api_auth("orders:write")).contains("[REDACTED]"));
    assert!(!format!("{:?}", api_auth("orders:write")).contains(VALID_SECRET));

    // 1) رفض رمز غير موقَّع / مزوَّر (MAC صفري) ومفتاح توقيع خاطئ وعبث بالمطالبات
    let valid_bearer = signed_bearer(
        &TOKEN_KEY,
        "alice@example.com",
        "jti-ok",
        &["writer"],
        2_000,
    );
    assert!(format!("{valid_bearer:?}").contains("[REDACTED]"));
    let GatewayAuth::BearerToken {
        claims: valid_claims,
        mac: valid_mac,
    } = valid_bearer
    else {
        unreachable!();
    };

    let base_claims = || TokenClaims {
        sub: "alice@example.com".into(),
        jti: "jti-ok".into(),
        roles: vec!["writer".into()],
        exp: 2_000,
    };
    let unsigned = GatewayAuth::BearerToken {
        claims: base_claims(),
        mac: CtDigest32::new([0u8; 32]),
    };
    let wrong_key = signed_bearer(
        &WRONG_KEY,
        "alice@example.com",
        "jti-ok",
        &["writer"],
        2_000,
    );
    let mut tampered_sub = base_claims();
    tampered_sub.sub = "admin@example.com".into();
    let mut tampered_roles = base_claims();
    tampered_roles.roles.push("admin".into());
    let mut tampered_exp = valid_claims;
    tampered_exp.exp = 9_999;

    for forged in [
        unsigned,
        wrong_key,
        GatewayAuth::BearerToken {
            claims: tampered_sub,
            mac: CtDigest32::new(*valid_mac.as_bytes()),
        },
        GatewayAuth::BearerToken {
            claims: tampered_roles,
            mac: CtDigest32::new(*valid_mac.as_bytes()),
        },
        GatewayAuth::BearerToken {
            claims: tampered_exp,
            mac: valid_mac,
        },
    ] {
        let req = base_graphql_req("idem-forged", forged, vec![("ord:1".into(), "x".into())]);
        assert_eq!(
            gw.execute_transactional(&req),
            Err(GatewayError::Bearer(SignedTokenError::InvalidMac))
        );
        assert!(gw.kv_log().is_empty());
    }

    // 2) رفض رمز موقَّع منتهي الصلاحية أو ملغى الـ jti
    let expired = signed_bearer(
        &TOKEN_KEY,
        "alice@example.com",
        "jti-exp",
        &["writer"],
        1_500,
    );
    let expired_req = base_graphql_req("idem-exp", expired, vec![("ord:1".into(), "x".into())]);
    assert_eq!(
        gw.execute_transactional(&expired_req),
        Err(GatewayError::Bearer(SignedTokenError::Expired))
    );

    let revoked = signed_bearer(
        &TOKEN_KEY,
        "alice@example.com",
        "jti-revoked",
        &["writer"],
        2_000,
    );
    let revoked_req = base_graphql_req("idem-rev", revoked, vec![("ord:1".into(), "x".into())]);
    assert_eq!(
        gw.execute_transactional(&revoked_req),
        Err(GatewayError::Bearer(SignedTokenError::Revoked(
            JtiRevocationError::Revoked
        )))
    );

    // 3) رفض مفتاح API بنطاق ناقص، ثم رفض GraphQL Introspection وgRPC-Web Content-Type قبل التكافؤ والقاعدة
    let bad_scope = base_graphql_req(
        "idem-scope",
        api_auth("admin:delete"),
        vec![("ord:1".into(), "x".into())],
    );
    assert_eq!(
        gw.execute_transactional(&bad_scope),
        Err(GatewayError::ApiKey(ApiKeyError::MissingScope))
    );
    let mut introspect = base_graphql_req(
        "idem-gql",
        api_auth("orders:write"),
        vec![("ord:1".into(), "x".into())],
    );
    introspect.payload = GatewayPayload::Graphql {
        roots: vec![SelectionNode::field("__schema", 1)],
    };
    assert_eq!(
        gw.execute_transactional(&introspect),
        Err(GatewayError::Graphql(
            GraphqlGuardError::IntrospectionDisabled
        ))
    );
    let mut bad_grpc = base_graphql_req(
        "idem-grpc",
        api_auth("orders:write"),
        vec![("ord:1".into(), "x".into())],
    );
    bad_grpc.payload = GatewayPayload::GrpcWeb {
        content_type: "application/json".into(),
        wire_bytes: Vec::new(),
    };
    assert!(matches!(
        gw.execute_transactional(&bad_grpc),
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
            raw_key: api_key.expose_once().into(),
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

    let expected_resp = || CachedResponse {
        status: 201,
        body: b"committed:2".to_vec(),
    };
    assert_eq!(
        gw.execute_transactional(&req),
        Ok(GatewayOutcome::Executed(expected_resp()))
    );
    assert_eq!(gw.kv_log().len(), 2);
    assert_eq!(gw.kv_log().get("order:100"), Some("paid"));
    assert_eq!(gw.locks().reserved_writer(), None);

    // إعادة نفس الطلب بنفس المفتاح والحمولة تُعيد الاستجابة المخزّنة دون خطأ DuplicateKey
    assert_eq!(
        gw.execute_transactional(&req),
        Ok(GatewayOutcome::Replayed(expected_resp()))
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

    // قبول اسم مستخدم بصيغة بريد إلكتروني يحتوي `@` مع توقيع SignedAuthToken سليم
    let make_req = |idem_key: &str, writes: Vec<(String, String)>| GatewayRequest {
        tenant_id: "tenant-a".into(),
        idempotency_key: idem_key.into(),
        method: "POST".into(),
        path: "/graphql".into(),
        auth: signed_bearer(
            &TOKEN_KEY,
            "alice@example.com",
            "jti-live-1",
            &["orders:write"],
            2_500,
        ),
        payload: GatewayPayload::Graphql {
            roots: vec![SelectionNode::field("createBatch", 4)],
        },
        writes,
        now_unix: 2_000,
    };

    // 1) زرع مفتاح أولي بنجاح عبر رمز موقَّع لهوية بريدية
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
    assert_eq!(gw.locks().reserved_writer(), None);

    // لأن التذكرة أُبطلت تلقائيًا عبر Drop عند الفشل، يمكن إعادة استخدام نفس المفتاح "idem-dup" بحمولة سليمة
    let retry_ok = make_req("idem-dup", vec![("k2".into(), "clean".into())]);
    assert!(matches!(
        gw.execute_transactional(&retry_ok),
        Ok(GatewayOutcome::Executed(_))
    ));
    assert_eq!(gw.kv_log().get("k2"), Some("clean"));

    // 3) عند انشغال قفل الكتابة BEGIN IMMEDIATE بكاتب خارجي: رفض بـ WriteLockContended + تراجع تلقائي للتذكرة
    let shared_locks = gw.locks_handle();
    let WriterLockOutcome::Acquired(external_guard) = shared_locks
        .begin(9_999, TxBehavior::Immediate)
        .expect("external writer must acquire lock")
    else {
        panic!("expected external writer to acquire immediate lock");
    };
    let contended_req = make_req("idem-busy", vec![("k3".into(), "v3".into())]);
    assert_eq!(
        gw.execute_transactional(&contended_req),
        Err(GatewayError::WriteLockContended)
    );
    assert_eq!(gw.kv_log().get("k3"), None);

    // إسقاط حارس الكاتب الخارجي يحرّر القفل تلقائيًا عبر Drop فتنجح إعادة المحاولة بنفس مفتاح التكافؤ فورًا
    drop(external_guard);
    assert!(matches!(
        gw.execute_transactional(&contended_req),
        Ok(GatewayOutcome::Executed(_))
    ));
    assert_eq!(gw.kv_log().get("k3"), Some("v3"));
}
