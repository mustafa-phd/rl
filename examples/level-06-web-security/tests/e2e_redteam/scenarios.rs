use super::*;

// ============================================================================
// 11 Red-Team Attack Scenarios
// ============================================================================

#[tokio::test]
async fn redteam_01_alg_none_jwt_bypass_is_rejected() {
    let (app, state) = build_app();
    // Crafted alg:none unsigned JWT (empty signature -> MalformedToken before header parse + HTTP 401)
    let alg_none_header = token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let claims_json = format!(
        r#"{{"sub":"alice@example.com","iss":"https://auth.example.com","aud":"api.example.com","exp":{}}}"#,
        NOW_UNIX + 600
    );
    let claims_b64 = token_primitives::base64url_encode(claims_json.as_bytes());
    let empty_sig_token = format!("{alg_none_header}.{claims_b64}.");

    let policy = state.jwt_policy(NOW_UNIX);
    assert_eq!(
        validate_jwt_hs256(&empty_sig_token, &state.jwt_key, &policy),
        Err(JwtError::MalformedToken)
    );
    let req = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {empty_sig_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Crafted alg:none JWT with forged non-empty signature -> rejected at MAC check (InvalidSignature + HTTP 401)
    let dummy_sig = token_primitives::base64url_encode(b"forged-signature");
    let non_empty_sig_token = format!("{alg_none_header}.{claims_b64}.{dummy_sig}");

    assert_eq!(
        validate_jwt_hs256(&non_empty_sig_token, &state.jwt_key, &policy),
        Err(JwtError::InvalidSignature)
    );
    let req_non_empty = Request::builder()
        .uri("/invoices/9001")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {non_empty_sig_token}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp_non_empty = app.clone().oneshot(req_non_empty).await.unwrap();
    assert_eq!(resp_non_empty.status(), StatusCode::UNAUTHORIZED);

    // Validly HMAC-signed alg:none JWT -> passes MAC check, then fails closed at validate_jwt_header
    // with JwtError::AlgNoneForbidden alongside HTTP 401
    let signing_input = format!("{alg_none_header}.{claims_b64}");
    let valid_mac = token_primitives::base64url_encode(
        token_primitives::compute_hs256_mac(&state.jwt_key, signing_input.as_bytes()).as_slice(),
    );
    let signed_none_token = format!("{signing_input}.{valid_mac}");
    assert_eq!(
        validate_jwt_hs256(&signed_none_token, &state.jwt_key, &policy),
        Err(JwtError::AlgNoneForbidden("none".into()))
    );
    let req_signed_none = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {signed_none_token}"))
        .body(Body::empty())
        .unwrap();
    let resp_signed_none = app.oneshot(req_signed_none).await.unwrap();
    assert_eq!(resp_signed_none.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn redteam_02_idor_cross_tenant_access_returns_404_not_403() {
    let (app, state) = build_app();

    // Legitimate owner in tenant 10 succeeds (200 OK)
    let alice_jwt = make_user_jwt(&state, "alice@example.com");
    let ok_req = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .body(Body::empty())
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // Admin from tenant 20 attempting cross-tenant IDOR MUST receive 404 Not Found (never 403)
    let mallory_jwt = make_user_jwt(&state, "mallory@evil-tenant.com");
    let idor_req = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {mallory_jwt}"))
        .body(Body::empty())
        .unwrap();
    let idor_resp = app.oneshot(idor_req).await.unwrap();
    assert_eq!(idor_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn redteam_03_csrf_missing_token_and_cross_site_fetch_metadata_blocked() {
    let (app, state) = build_app();
    let valid_csrf = state.csrf.issue_token("sess-alice").unwrap();
    let cookie = format!("session_id=sess-alice; csrf_token={}", valid_csrf.as_str());

    // 3a) Cross-site Sec-Fetch-Site blocked even with valid CSRF token
    let cross_site_req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", valid_csrf.as_str())
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "cors")
        .body(Body::from(r#"{"idempotency_key":"tx-1","amount":10}"#))
        .unwrap();
    let resp = app.clone().oneshot(cross_site_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3b) Missing/invalid X-CSRF-Token header blocked
    let bad_csrf_req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", "forged.token")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(r#"{"idempotency_key":"tx-1","amount":10}"#))
        .unwrap();
    let resp2 = app.clone().oneshot(bad_csrf_req).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);

    // 3c) Valid same-origin request with matching session-bound CSRF token succeeds
    let ok_req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", valid_csrf.as_str())
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(r#"{"idempotency_key":"tx-ok","amount":10}"#))
        .unwrap();
    let resp3 = app.oneshot(ok_req).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
}

#[tokio::test]
async fn redteam_04_json_csrf_text_plain_content_type_rejected() {
    let (app, state) = build_app();
    let valid_csrf = state.csrf.issue_token("sess-alice").unwrap();
    let cookie = format!("session_id=sess-alice; csrf_token={}", valid_csrf.as_str());

    let req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "text/plain")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", valid_csrf.as_str())
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(r#"{"idempotency_key":"tx-plain","amount":10}"#))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn redteam_05_zip_slip_path_traversal_blocked() {
    let (app, _) = build_app();

    for evil_path in ["../../etc/passwd", "/etc/shadow", "a\\..\\..\\evil.sh"] {
        let req = Request::builder()
            .method("POST")
            .uri("/extract")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "entry_path": evil_path }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected Zip Slip rejection for {evil_path}"
        );
    }

    let safe_req = Request::builder()
        .method("POST")
        .uri("/extract")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"entry_path":"reports/2026/q1.pdf"}"#))
        .unwrap();
    assert_eq!(
        app.oneshot(safe_req).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn redteam_06_ssrf_private_and_cloud_metadata_ips_blocked() {
    let (app, _) = build_app();

    for evil_ip in [
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let req = Request::builder()
            .method("POST")
            .uri("/fetch-webhook")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "ip": evil_ip, "port": 443 }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected SSRF block for {evil_ip}"
        );
    }

    let ok_req = Request::builder()
        .method("POST")
        .uri("/fetch-webhook")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"ip":"93.184.216.34","port":443}"#))
        .unwrap();
    assert_eq!(app.oneshot(ok_req).await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn redteam_07_open_redirect_external_host_and_disallowed_port_blocked() {
    let (app, _) = build_app();

    for evil_next in [
        "https://evil.com/phish",
        "https://app.example.com:8443/steal",
        "https://app.example.com:8080/steal",
        "//evil.com",
        "/%5cevil.com",
        "/%25c2%2585/",
    ] {
        let req = Request::builder()
            .uri(format!("/redirect?next={evil_next}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected Open Redirect block for {evil_next}"
        );
    }

    let ok_req = Request::builder()
        .uri("/redirect?next=https://app.example.com:443/dashboard")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(ok_req).await.unwrap().status(),
        StatusCode::FOUND
    );
}

#[tokio::test]
async fn redteam_08_oversized_body_rejected_with_413() {
    let (app, _) = build_app();
    let oversized = vec![b'A'; MAX_BODY_BYTES + 512];

    let req = Request::builder()
        .method("POST")
        .uri("/upload-avatar")
        .body(Body::from(oversized))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn redteam_09_race_burst_concurrent_reservation_prevents_double_spend() {
    let (app, state) = build_app();
    let valid_csrf = state.csrf.issue_token("sess-race").unwrap();
    let cookie = format!("session_id=sess-race; csrf_token={}", valid_csrf.as_str());

    // Balance is 100; fire 10 concurrent requests each trying to reserve 40 with distinct keys
    // Only 2 can ever succeed (2 * 40 = 80 <= 100); remaining 8 must fail with 409 Conflict
    let mut handles = Vec::new();
    for i in 0..10usize {
        let router = app.clone();
        let c = cookie.clone();
        let tok = valid_csrf.as_str().to_owned();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("POST")
                .uri("/transfer")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, c)
                .header("x-csrf-token", tok)
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::json!({ "idempotency_key": format!("burst-{i}"), "amount": 40 })
                        .to_string(),
                ))
                .unwrap();
            router.oneshot(req).await.unwrap().status()
        }));
    }

    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::CONFLICT => conflict_count += 1,
            other => panic!("unexpected status in race burst: {other}"),
        }
    }
    assert_eq!(ok_count, 2);
    assert_eq!(conflict_count, 8);
    assert_eq!(state.reservations.remaining().unwrap(), 20);
}

#[tokio::test]
async fn redteam_10_pixel_flood_malicious_png_dimensions_rejected() {
    let (app, _) = build_app();

    // 65535 x 65535 PNG (~16 GiB RGBA OOM bomb) with valid IHDR CRC-32
    let pixel_flood_png = make_png(65_535, 65_535);
    let evil_req = Request::builder()
        .method("POST")
        .uri("/upload-avatar")
        .body(Body::from(pixel_flood_png))
        .unwrap();
    let evil_resp = app.clone().oneshot(evil_req).await.unwrap();
    assert_eq!(evil_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Legitimate 512 x 512 PNG succeeds
    let ok_png = make_png(512, 512);
    let ok_req = Request::builder()
        .method("POST")
        .uri("/upload-avatar")
        .body(Body::from(ok_png))
        .unwrap();
    let ok_resp = app.oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn redteam_11_global_login_dos_nonexistent_flood_does_not_lock_out_legitimate_user() {
    let (app, state) = build_app();

    // Attacker floods 200 non-existent usernames from 100 distinct botnet IPs
    for i in 0..200usize {
        let req = Request::builder()
            .method("POST")
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-client-ip", format!("198.51.100.{}", i % 100))
            .body(Body::from(
                serde_json::json!({
                    "email": format!("ghost-{i}@example.com"),
                    "password": "wrong-password"
                })
                .to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Account rate-limit table MUST remain completely empty (0 entries allocated for non-existent users)
    assert_eq!(state.login_limiter.lock().unwrap().tracked_keys_len(), 0);

    // Legitimate user Alice from a normal IP still logs in cleanly with 200 OK
    let alice_req = Request::builder()
        .method("POST")
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-client-ip", "203.0.113.42")
        .body(Body::from(
            serde_json::json!({
                "email": "alice@example.com",
                "password": "correct-horse-battery-staple"
            })
            .to_string(),
        ))
        .unwrap();
    let alice_resp = app.oneshot(alice_req).await.unwrap();
    assert_eq!(alice_resp.status(), StatusCode::OK);
}
