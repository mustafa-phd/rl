use super::*;
use axum::routing::get;
use rl_test_utils::axum_helpers::{oneshot_get, oneshot_request, response_text};
use std::collections::HashSet;

async fn oneshot_with_headers(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
) -> axum::response::Response {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    oneshot_request(app, builder.body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn section0_l61_rotate_signing_key_enforces_mfa_and_checked_add() {
    let version = Arc::new(Mutex::new(1u32));
    let app = Router::new()
        .route(
            "/admin/keys/rotate",
            post(l61_rotate_signing_key::rotate_signing_key),
        )
        .with_state(Arc::clone(&version));

    let missing_resp = oneshot_with_headers(&app, "POST", "/admin/keys/rotate", &[]).await;
    assert_eq!(missing_resp.status(), StatusCode::UNAUTHORIZED);

    let primary_resp = oneshot_with_headers(
        &app,
        "POST",
        "/admin/keys/rotate",
        &[("x-session", "primary-4c1b")],
    )
    .await;
    assert_eq!(primary_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(*version.lock().unwrap(), 1);

    let stepup_resp = oneshot_with_headers(
        &app,
        "POST",
        "/admin/keys/rotate",
        &[("x-session", "stepup-9f2a")],
    )
    .await;
    assert_eq!(stepup_resp.status(), StatusCode::OK);
    assert_eq!(
        response_text(stepup_resp).await,
        "rotated signing key to v2"
    );

    *version.lock().unwrap() = u32::MAX;
    let overflow_resp = oneshot_with_headers(
        &app,
        "POST",
        "/admin/keys/rotate",
        &[("x-session", "stepup-9f2a")],
    )
    .await;
    assert_eq!(overflow_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn section0_l61b_finish_login_burns_challenge_checks_origin_and_checked_add() {
    let state = Arc::new(Mutex::new(l61b_finish_login::AuthState {
        pending_challenges: HashSet::from(["ch-9a2f", "ch-cross", "ch-max"]),
        issued_sessions: 0,
    }));
    let app = Router::new()
        .route("/webauthn/finish", post(l61b_finish_login::finish_login))
        .with_state(Arc::clone(&state));

    let ok_resp = oneshot_with_headers(
        &app,
        "POST",
        "/webauthn/finish",
        &[
            ("origin", "https://auth.example"),
            ("x-challenge", "ch-9a2f"),
        ],
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(response_text(ok_resp).await, "session minted: sid-1");

    let replay_resp = oneshot_with_headers(
        &app,
        "POST",
        "/webauthn/finish",
        &[
            ("origin", "https://auth.example"),
            ("x-challenge", "ch-9a2f"),
        ],
    )
    .await;
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    let cross_origin_resp = oneshot_with_headers(
        &app,
        "POST",
        "/webauthn/finish",
        &[
            ("origin", "https://evil.example"),
            ("x-challenge", "ch-cross"),
        ],
    )
    .await;
    assert_eq!(cross_origin_resp.status(), StatusCode::UNAUTHORIZED);

    state.lock().unwrap().issued_sessions = u32::MAX;
    let overflow_resp = oneshot_with_headers(
        &app,
        "POST",
        "/webauthn/finish",
        &[
            ("origin", "https://auth.example"),
            ("x-challenge", "ch-max"),
        ],
    )
    .await;
    assert_eq!(overflow_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn section0_l61c_recovery_keeps_get_safe_and_consumes_post_once() {
    let active_tokens: l61c_redeem_recovery::RecoveryTokens =
        Arc::new(Mutex::new(HashSet::from(["rec-7f3a"])));
    let app = Router::new()
        .route(
            "/recover",
            get(l61c_redeem_recovery::confirm_recovery_page)
                .post(l61c_redeem_recovery::redeem_recovery_token),
        )
        .with_state(Arc::clone(&active_tokens));

    let get_resp =
        oneshot_with_headers(&app, "GET", "/recover", &[("x-recovery-token", "rec-7f3a")]).await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert!(active_tokens.lock().unwrap().contains("rec-7f3a"));

    let post_resp = oneshot_with_headers(
        &app,
        "POST",
        "/recover",
        &[("x-recovery-token", "rec-7f3a")],
    )
    .await;
    assert_eq!(post_resp.status(), StatusCode::OK);

    let replay_resp = oneshot_with_headers(
        &app,
        "POST",
        "/recover",
        &[("x-recovery-token", "rec-7f3a")],
    )
    .await;
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn section0_l62_get_invoice_enforces_tenant_isolation_with_404() {
    let app = Router::new().route("/invoices/{id}", get(l62_get_invoice::get_invoice));

    let unauth_resp = oneshot_get(&app, "/invoices/101").await;
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    let idor_resp = oneshot_with_headers(
        &app,
        "GET",
        "/invoices/101",
        &[("x-session", "sess-tenant-2")],
    )
    .await;
    assert_eq!(idor_resp.status(), StatusCode::NOT_FOUND);

    let ok_resp = oneshot_with_headers(
        &app,
        "GET",
        "/invoices/101",
        &[("x-session", "sess-tenant-1")],
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert!(response_text(ok_resp).await.contains("tenant=1"));
}

#[tokio::test]
async fn lesson_6_2_authenticated_user_extractor_enforces_bearer_tokens() {
    async fn whoami(user: l62_authenticated_user::AuthenticatedUser) -> String {
        format!(
            "tenant={} user={}",
            user.actor.tenant_id(),
            user.actor.user_id()
        )
    }

    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    issuer
        .register_session_at("tok-expired-7", (7, 42, Role::Member), 1_000, 60)
        .expect("register expired session");
    issuer
        .register_session("tok-valid-7", (7, 42, Role::Member))
        .expect("register valid session");

    let app = Router::new()
        .route("/whoami", get(whoami))
        .with_state(Arc::new(issuer));

    for bad_auth in [
        None,
        Some("Basic dXNlcjpwYXNz"),
        Some("Bearer forged-tok"),
        Some("Bearer tok-expired-7"),
    ] {
        let resp = match bad_auth {
            Some(value) => {
                oneshot_with_headers(&app, "GET", "/whoami", &[("authorization", value)]).await
            }
            None => oneshot_get(&app, "/whoami").await,
        };
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "failed for {bad_auth:?}"
        );
    }

    let ok_resp = oneshot_with_headers(
        &app,
        "GET",
        "/whoami",
        &[("authorization", "Bearer tok-valid-7")],
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(response_text(ok_resp).await, "tenant=7 user=42");
}

#[tokio::test]
async fn section0_l64_items_and_upload_reject_sqli_and_svg_payloads() {
    let app = Router::new()
        .route("/items/{dir}", get(l64_items_and_upload::list_items))
        .route("/upload", post(l64_items_and_upload::upload_avatar));

    let sqli_resp = oneshot_get(&app, "/items/asc;DROP").await;
    assert_eq!(sqli_resp.status(), StatusCode::BAD_REQUEST);

    let ok_sort_resp = oneshot_get(&app, "/items/desc").await;
    assert_eq!(ok_sort_resp.status(), StatusCode::OK);
    assert_eq!(
        response_text(ok_sort_resp).await,
        "ORDER BY created_at DESC"
    );

    let svg_resp = oneshot_request(
        &app,
        Request::builder()
            .method("POST")
            .uri("/upload")
            .body(Body::from("<svg onload=alert(1)>"))
            .unwrap(),
    )
    .await;
    assert_eq!(svg_resp.status(), StatusCode::BAD_REQUEST);

    let png_resp = oneshot_request(
        &app,
        Request::builder()
            .method("POST")
            .uri("/upload")
            .body(Body::from(&b"\x89PNG\r\n\x1a\nIHDR"[..]))
            .unwrap(),
    )
    .await;
    assert_eq!(png_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn section0_l65_safe_webhook_preview_blocks_imds_and_allows_public_ip() {
    let app = Router::new().route(
        "/webhook-check",
        get(l65_safe_webhook_preview::safe_webhook_preview),
    );

    for blocked in [
        "169.254.169.254",
        "127.0.0.1",
        "::ffff:169.254.169.254",
        "not-an-ip",
    ] {
        let resp =
            oneshot_with_headers(&app, "GET", "/webhook-check", &[("x-target-ip", blocked)]).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "must block {blocked}");
    }

    let ok_resp = oneshot_with_headers(
        &app,
        "GET",
        "/webhook-check",
        &[("x-target-ip", "2606:4700:4700::1111")],
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn section0_l65b_safe_account_page_blocks_unkeyed_headers_and_sets_no_store() {
    let app = Router::new().route("/account", get(l65b_safe_account_page::safe_account_page));

    for bad_header in ["x-forwarded-host", "x-original-url"] {
        let resp = oneshot_with_headers(&app, "GET", "/account", &[(bad_header, "evil.com")]).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "must reject {bad_header}"
        );
    }

    let ok_resp = oneshot_get(&app, "/account").await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
}

#[tokio::test]
async fn section0_l65c_safe_login_redirect_rejects_whitespace_controls_and_malformed_escapes() {
    let app = Router::new().route(
        "/login-next",
        get(l65c_safe_login_redirect::safe_login_redirect),
    );

    for bypass in [
        "/%5cevil.com",
        "/%255cevil.com",
        "//evil.com",
        "/ /evil.com",
        "/%20/evil.com",
        "/%01",
        "/%1f",
        "/%7f",
        "/%+a",
        "/%2",
        "https://evil.com",
    ] {
        let resp =
            oneshot_with_headers(&app, "GET", "/login-next", &[("x-next-path", bypass)]).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "safe_login_redirect must reject {bypass:?}"
        );
    }

    let ok_resp =
        oneshot_with_headers(&app, "GET", "/login-next", &[("x-next-path", "/dashboard")]).await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(response_text(ok_resp).await, "Location: /dashboard");
}

#[tokio::test]
async fn section0_l66_safe_route_gate_blocks_encoded_metrics_and_allows_health() {
    let app = Router::new().route("/gate", get(l66_safe_route_gate::safe_route_gate));

    let encoded_metrics =
        oneshot_with_headers(&app, "GET", "/gate", &[("x-route-path", "/%6detrics")]).await;
    assert_eq!(encoded_metrics.status(), StatusCode::FORBIDDEN);

    let traversal = oneshot_with_headers(
        &app,
        "GET",
        "/gate",
        &[("x-route-path", "/health/%2e%2e/metrics")],
    )
    .await;
    assert_eq!(traversal.status(), StatusCode::BAD_REQUEST);

    let ok_resp = oneshot_with_headers(&app, "GET", "/gate", &[("x-route-path", "/health")]).await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(response_text(ok_resp).await, "healthy");
}

fn sign_l67_tenant_token(signing_key: &[u8; 32], raw_tenant_id: &str) -> String {
    use hmac::{KeyInit, Mac};
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(signing_key).expect("32-byte key");
    mac.update(l67_safe_tenant_gate::TOKEN_DOMAIN);
    mac.update(raw_tenant_id.as_bytes());
    let hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("Bearer {raw_tenant_id}:{hex}")
}

#[tokio::test]
async fn section0_l67_safe_tenant_gate_authenticates_hmac_bearer_and_rejects_forged_or_zero() {
    let key = *b"demo-tenant-hmac-signing-key-32b";
    let app = Router::new()
        .route("/tenant-data", get(l67_safe_tenant_gate::safe_tenant_gate))
        .with_state(Arc::new(l67_safe_tenant_gate::AuthState::new(key)));

    let signed_zero = sign_l67_tenant_token(&key, "0");
    let wrong_key = sign_l67_tenant_token(b"wrong-tenant-hmac-signing-key-32", "7");
    let forged = format!("Bearer 7:{}", "00".repeat(32));
    for case in [
        None,
        Some(("x-tenant-id", "0")),
        Some(("x-tenant-id", "7")),
        Some(("authorization", "Basic dXNlcjpwYXNz")),
        Some(("authorization", "Bearer not-a-token")),
        Some(("authorization", forged.as_str())),
        Some(("authorization", wrong_key.as_str())),
        Some(("authorization", signed_zero.as_str())),
    ] {
        let resp = match case {
            Some((name, val)) => {
                oneshot_with_headers(&app, "GET", "/tenant-data", &[(name, val)]).await
            }
            None => oneshot_get(&app, "/tenant-data").await,
        };
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let ok_resp = oneshot_with_headers(
        &app,
        "GET",
        "/tenant-data",
        &[("authorization", &sign_l67_tenant_token(&key, "7"))],
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(response_text(ok_resp).await, "authorized tenant=7");
}
