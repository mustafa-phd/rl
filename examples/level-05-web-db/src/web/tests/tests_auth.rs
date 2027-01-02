use super::*;

#[tokio::test]
async fn axum_jwks_extractor_supports_dynamic_key_rotation_and_cooldown() {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use crate::auth::{
        Ed25519SigningKey, Ed25519VerifyingKey, JwkEntry, JwksError, JwksProvider,
        sign_jwt_eddsa_with_kid, sign_jwt_hs256_with_kid,
    };

    struct DynamicProvider {
        fetches: AtomicUsize,
        keys: Mutex<Vec<(Ed25519VerifyingKey, &'static str)>>,
    }

    impl JwksProvider for DynamicProvider {
        async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.keys
                .lock()
                .unwrap()
                .iter()
                .map(|&(vk, kid)| JwkEntry::try_ed25519(kid, vk))
                .collect()
        }
    }

    let sk1 = Ed25519SigningKey::from_bytes(&[0xA1; 32]);
    let sk2 = Ed25519SigningKey::from_bytes(&[0xB2; 32]);
    let state = test_jwks_state(
        &sk1,
        DynamicProvider {
            fetches: AtomicUsize::new(0),
            keys: Mutex::new(vec![
                (sk1.verifying_key(), "k1"),
                (sk2.verifying_key(), "k2"),
            ]),
        },
    );
    let app = build_jwks_router(Arc::clone(&state));
    let claims = jwks_claims("bob-7", "jti-rot-1");

    // 1. مفتاح k2 غير موجود في ذاكرة التخزين المؤقت الأولي -> تحديث واحد -> 200 OK
    let tok_k2 = sign_jwt_eddsa_with_kid(&sk2, "k2", &claims).unwrap();
    let resp = send(&app, get_bearer("/secure", tok_k2.as_str())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"bob-7");

    // 2-3. رفض خلط الخوارزميات EdDSA -> HS256 ورفض kid مجهول أثناء التبريد -> 401
    let confused_hs_tok = sign_jwt_hs256_with_kid(
        &Hs256Key::new(sk2.verifying_key().to_bytes()),
        "k2",
        &claims,
    )
    .unwrap();
    let tok_unknown = sign_jwt_eddsa_with_kid(&sk2, "k-evil", &claims).unwrap();
    for tok in [confused_hs_tok.as_str(), tok_unknown.as_str()] {
        assert_eq!(
            send_status(&app, get_bearer("/secure", tok)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    // 4. إلغاء jti -> 401 حتى لو كان المفتاح والتوقيع سليمين
    state
        .revocations
        .revoke_until(claims.jti.as_deref().unwrap(), claims.exp)
        .unwrap();
    assert_eq!(
        send_status(&app, get_bearer("/secure", tok_k2.as_str())).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn axum_jwks_extractor_deduplicates_refresh_and_serves_cached_keys_during_slow_fetch() {
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    use crate::auth::{
        Ed25519SigningKey, Ed25519VerifyingKey, JwkEntry, JwksError, JwksProvider,
        sign_jwt_eddsa_with_kid,
    };

    struct SlowProvider {
        fetches: Arc<AtomicUsize>,
        fetch_started: Arc<Notify>,
        release_fetch: Arc<Notify>,
        keys: Vec<(Ed25519VerifyingKey, &'static str)>,
    }

    impl JwksProvider for SlowProvider {
        async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.fetch_started.notify_one();
            self.release_fetch.notified().await;
            self.keys
                .iter()
                .map(|&(vk, kid)| JwkEntry::try_ed25519(kid, vk))
                .collect()
        }
    }

    let sk1 = Ed25519SigningKey::from_bytes(&[0xC1; 32]);
    let sk2 = Ed25519SigningKey::from_bytes(&[0xC2; 32]);
    let fetches = Arc::new(AtomicUsize::new(0));
    let fetch_started = Arc::new(Notify::new());
    let release_fetch = Arc::new(Notify::new());

    let state = test_jwks_state(
        &sk1,
        SlowProvider {
            fetches: Arc::clone(&fetches),
            fetch_started: Arc::clone(&fetch_started),
            release_fetch: Arc::clone(&release_fetch),
            keys: vec![(sk1.verifying_key(), "k1"), (sk2.verifying_key(), "k2")],
        },
    );
    let app = build_jwks_router(state);
    let claims = jwks_claims("carol-9", "jti-slow-1");

    let tok_k1 = sign_jwt_eddsa_with_kid(&sk1, "k1", &claims).unwrap();
    let tok_k2 = sign_jwt_eddsa_with_kid(&sk2, "k2", &claims).unwrap();

    // طلبان متزامنان للمفتاح المدوَّر k2 غير الموجود بعد في ذاكرة التخزين المؤقت.
    let req_a = spawn_get_status(&app, "/secure", Some(format!("Bearer {}", tok_k2.as_str())));
    fetch_started.notified().await;
    let req_b = spawn_get_status(&app, "/secure", Some(format!("Bearer {}", tok_k2.as_str())));
    tokio::task::yield_now().await;

    // طلب يحمل المفتاح المخزَّن k1 ينجح فورًا أثناء تعليق التحديث البطيء.
    let cached_resp = tokio::time::timeout(
        Duration::from_millis(200),
        app.oneshot(get_bearer("/secure", tok_k1.as_str())),
    )
    .await
    .expect("cached key Axum request must not stall during slow JWKS refresh")
    .unwrap();
    assert_eq!(cached_resp.status(), StatusCode::OK);

    // تحرير التحديث البطيء -> كلا الطلبَين المتزامنَين يعيدان 200 OK بعد جلب واحد فقط.
    release_fetch.notify_one();
    assert_eq!(req_a.await.unwrap(), StatusCode::OK);
    assert_eq!(req_b.await.unwrap(), StatusCode::OK);
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn healthz_remains_200_ok_when_business_concurrency_limit_is_saturated() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let probes = build_probes_router(state);
    let (business, entered, release) = gated_route("/gated");
    let app = assemble_router(probes, business, Duration::from_secs(5), 1);

    // 1. نشبع مسار العمل بطلب واحد يستنفد حد التزامن (max_concurrency = 1).
    let busy_req = spawn_get_status(&app, "/gated", None);
    entered.notified().await;

    // 2. طلب عمل ثانٍ يُرفض فورًا بـ 503 Service Unavailable عبر LoadShedLayer.
    assert_eq!(
        send_status(&app, get_req("/gated")).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 3. فحوصات الحياة والجاهزية المعزولة (/healthz و /readyz) تبقى 200 OK رغم تشبّع مسارات العمل!
    for probe in ["/healthz", "/readyz"] {
        assert_eq!(
            send_status(&app, get_req(probe)).await,
            StatusCode::OK,
            "{probe} must stay 200 OK under business saturation"
        );
    }

    // 4. تحرير طلب العمل الأول ينهيه بـ 200 OK.
    release.notify_one();
    assert_eq!(busy_req.await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn bearer_scheme_matching_is_case_insensitive_per_rfc9110() {
    use crate::auth::sign_jwt_hs256;

    let state = AppState::in_memory_for_tests().await.unwrap();
    let app = build_router(Arc::clone(&state));

    let claims = state_claims(&state, "alice-rfc9110", "jti-rfc9110");
    let token = sign_jwt_hs256(state.auth.auth_key_for_tests(), &claims).unwrap();

    for scheme in ["Bearer", "bearer", "BEARER", "BeArEr"] {
        assert_eq!(
            send_status(
                &app,
                get_with_auth("/me", format!("{scheme} {}", token.as_str())),
            )
            .await,
            StatusCode::OK,
            "scheme '{scheme}' must be accepted per RFC 9110"
        );
    }
}

#[tokio::test]
async fn post_item_rejects_unknown_json_fields_with_unprocessable_entity() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let token = signed_bearer_for(&state, "user-standard", "jti-unknown-field");
    let app = build_router(Arc::clone(&state));

    for payload in [
        r#"{"name":"sara","role":"admin"}"#,
        r#"{"name":"sara","is_admin":true}"#,
    ] {
        assert_eq!(
            send_status(&app, post_json_bearer("/items", &token, payload)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "payload {payload} with caller-supplied privilege/unknown field must be rejected"
        );
    }

    assert_eq!(state.db.count_items().await.unwrap(), 0);
}

#[test]
fn system_time_conversion_fails_closed_before_unix_epoch() {
    let post_epoch = UNIX_EPOCH + Duration::from_secs(DEFAULT_AUTH_NOW_UNIX);
    assert_eq!(
        system_time_to_unix_fail_closed(post_epoch),
        DEFAULT_AUTH_NOW_UNIX
    );

    if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(1)) {
        assert_eq!(system_time_to_unix_fail_closed(pre_epoch), u64::MAX);
    }
}

#[tokio::test]
async fn set_now_unix_mutates_only_fixed_clock_and_not_system_clock() {
    let fixed_state = AppState::with_fixed_clock(
        LibsqlStore::open_in_memory().await.unwrap(),
        Hs256Key::new([0x5A; 32]),
        "https://auth.example.test",
        "level-05-api",
        RevocationList::try_new().unwrap(),
        DEFAULT_AUTH_NOW_UNIX,
    );
    assert_eq!(fixed_state.now_unix(), DEFAULT_AUTH_NOW_UNIX);
    fixed_state.set_now_unix(DEFAULT_AUTH_NOW_UNIX + 42);
    assert_eq!(fixed_state.now_unix(), DEFAULT_AUTH_NOW_UNIX + 42);

    let system_state = AppState::new(
        LibsqlStore::open_in_memory().await.unwrap(),
        Hs256Key::new([0x5A; 32]),
        "https://auth.example.test",
        "level-05-api",
        RevocationList::try_new().unwrap(),
    );
    let before = system_state.now_unix();
    assert!(before > 0);
    system_state.set_now_unix(123);
    let after = system_state.now_unix();
    assert_ne!(after, 123);
    assert!(after >= before);
}

#[tokio::test]
async fn axum_extractor_with_leeway_rejects_revoked_token_across_leeway_window() {
    use crate::auth::{DEFAULT_JWT_MAX_LEEWAY_SECS, sign_jwt_hs256};

    struct LeewayState {
        auth_key: Hs256Key,
        revocations: RevocationList,
        now_unix: AtomicU64,
    }

    struct LeewayUser(JwtClaims);

    impl FromRequestParts<Arc<LeewayState>> for LeewayUser {
        type Rejection = StatusCode;

        async fn from_request_parts(
            parts: &mut Parts,
            state: &Arc<LeewayState>,
        ) -> Result<Self, Self::Rejection> {
            let raw = bearer_from_parts(parts)?;
            let policy = JwtValidationPolicy::try_strict(
                "https://auth.example.test",
                "level-05-api",
                Some("JWT"),
                state.now_unix.load(Ordering::Relaxed),
                DEFAULT_JWT_MAX_LEEWAY_SECS,
                DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            )
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
            verify_jwt_hs256_with_revocation(raw, &state.auth_key, &policy, &state.revocations)
                .map(Self)
                .map_err(|_| StatusCode::UNAUTHORIZED)
        }
    }

    let state = Arc::new(LeewayState {
        auth_key: Hs256Key::new([0x6C; 32]),
        revocations: RevocationList::try_new().unwrap(),
        now_unix: AtomicU64::new(DEFAULT_AUTH_NOW_UNIX),
    });
    let app = Router::new()
        .route(
            "/leeway-me",
            get(|LeewayUser(claims): LeewayUser| async move { claims.sub }),
        )
        .with_state(Arc::clone(&state));

    let claims = test_claims(
        "leeway-user",
        "https://auth.example.test",
        "level-05-api",
        "jti-leeway-web-1",
    );
    let token = sign_jwt_hs256(&state.auth_key, &claims).unwrap();

    // قبل الإلغاء: يُقبل الرمز داخل نافذة التسامح الزمني (`leeway`) عند exp + 29
    state.now_unix.store(
        claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
        Ordering::Relaxed,
    );
    assert_eq!(
        send_status(&app, get_bearer("/leeway-me", token.as_str())).await,
        StatusCode::OK
    );

    // بعد الإلغاء بـ claims.exp وتشغيل prune_expired(claims.exp): لا يُبعَث الرمز أبدًا خلال [exp, exp + 30)
    state
        .revocations
        .revoke_until(claims.jti.as_deref().unwrap(), claims.exp)
        .unwrap();
    assert_eq!(state.revocations.prune_expired(claims.exp), Ok(0));

    for ts in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
        state.now_unix.store(ts, Ordering::Relaxed);
        assert_eq!(
            send_status(&app, get_bearer("/leeway-me", token.as_str())).await,
            StatusCode::UNAUTHORIZED,
            "revoked token must stay rejected at timestamp {ts}"
        );
    }
}

#[tokio::test]
async fn app_state_implements_zeroize_on_drop_and_redacts_debug() {
    rl_test_utils::assert_zeroize_on_drop::<AppState>();

    let state = AppState::in_memory_for_tests().await.unwrap();
    let rendered = format!("{state:?}");
    assert!(rendered.contains("AppState"));
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("90, 90, 90"));
    assert!(!rendered.contains("0x5A"));
}

#[tokio::test]
async fn get_item_enforces_authentication_and_owner_scoped_anti_enumeration() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let alice_token = signed_bearer_for(&state, "alice", "jti-bola-alice");
    let bob_token = signed_bearer_for(&state, "bob", "jti-bola-bob");
    let blank_sub_token = signed_bearer_for(&state, "   ", "jti-bola-blank");
    let app = build_router(Arc::clone(&state));

    let create_resp = send(
        &app,
        post_json_bearer("/items", &alice_token, r#"{"name":"alice-secret"}"#),
    )
    .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Item = read_json(create_resp).await;
    let path = format!("/items/{}", created.id);

    // 1-3. Unauthenticated / blank subject -> 401; another user -> 404 (anti-enumeration)
    for (req, expected) in [
        (get_req(&path), StatusCode::UNAUTHORIZED),
        (
            get_bearer(&path, &blank_sub_token),
            StatusCode::UNAUTHORIZED,
        ),
        (get_bearer(&path, &bob_token), StatusCode::NOT_FOUND),
    ] {
        assert_eq!(send_status(&app, req).await, expected);
    }

    // 4. Owner -> 200 OK
    let owner_resp = send(&app, get_bearer(&path, &alice_token)).await;
    assert_eq!(owner_resp.status(), StatusCode::OK);
    let fetched: Item = read_json(owner_resp).await;
    assert_eq!(fetched, created);
}
