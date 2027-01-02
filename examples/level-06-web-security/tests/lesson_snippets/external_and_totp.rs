use super::*;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::routing::get;
use std::collections::HashSet;

#[test]
fn l61b_record_totp_step_enforces_abs_diff_and_u64_boundaries() {
    use l61b_record_totp_step::totp_guard::{
        MAX_TOTP_SKEW_STEPS, TotpError, TotpMaxSkew, TotpWindowGuard,
    };

    l61b_record_totp_step::run();
    assert_eq!(MAX_TOTP_SKEW_STEPS, 10);
    assert_eq!(
        TotpMaxSkew::try_new(MAX_TOTP_SKEW_STEPS + 1),
        Err(TotpError::SkewOutOfBounds)
    );
    assert_eq!(
        TotpMaxSkew::try_new(u64::MAX),
        Err(TotpError::SkewOutOfBounds)
    );
    let max_allowed = TotpMaxSkew::try_new(MAX_TOTP_SKEW_STEPS).unwrap();
    assert_eq!(max_allowed.steps(), 10);
    let skew_one = TotpMaxSkew::try_new(1).unwrap();

    assert_eq!(
        TotpWindowGuard::try_new(Err(())).err(),
        Some(TotpError::RngUnavailable)
    );

    let mut hw = TotpWindowGuard::try_new(Ok([5u8; 32])).unwrap();
    assert_eq!(hw.record_step("dev-1", 100, 100, skew_one), Ok(()));
    assert_eq!(
        hw.record_step("dev-1", 100, 100, skew_one),
        Err(TotpError::ReplayedStep)
    );
    assert_eq!(
        hw.record_step("dev-1", 102, 100, skew_one),
        Err(TotpError::OutsideClockSkew)
    );
    // Rejecting u64::MAX future-step poisoning even at max allowed skew (10).
    assert_eq!(
        hw.record_step("dev-1", u64::MAX, 100, max_allowed),
        Err(TotpError::OutsideClockSkew)
    );
    assert_eq!(hw.record_step("dev-1", 101, 100, skew_one), Ok(()));

    // u64::MIN boundary: exact distance |candidate - 0| <= skew without underflow.
    let mut min_hw = TotpWindowGuard::try_new(Ok([5u8; 32])).unwrap();
    assert_eq!(
        min_hw.record_step("min-dev", u64::MIN, u64::MIN, skew_one),
        Ok(())
    );
    assert_eq!(min_hw.record_step("min-dev", 1, u64::MIN, skew_one), Ok(()));
    assert_eq!(
        min_hw.record_step("min-dev", 2, u64::MIN, skew_one),
        Err(TotpError::OutsideClockSkew)
    );

    // u64::MAX boundary: exact distance |candidate - u64::MAX| <= skew without overflow.
    let mut max_hw = TotpWindowGuard::try_new(Ok([5u8; 32])).unwrap();
    assert_eq!(
        max_hw.record_step("max-dev", u64::MAX - 2, u64::MAX, skew_one),
        Err(TotpError::OutsideClockSkew)
    );
    assert_eq!(
        max_hw.record_step("max-dev", u64::MAX - 1, u64::MAX, skew_one),
        Ok(())
    );
    assert_eq!(
        max_hw.record_step("max-dev", u64::MAX, u64::MAX, skew_one),
        Ok(())
    );
    assert_eq!(
        max_hw.record_step("max-dev", u64::MAX, u64::MAX, skew_one),
        Err(TotpError::ReplayedStep)
    );
}

#[tokio::test]
async fn l61_and_l61b_and_l61c_external_blocks_behave_as_documented() {
    let version = Arc::new(Mutex::new(1u32));
    let mut headers = HeaderMap::new();
    headers.insert("x-session", HeaderValue::from_static("primary-abc"));
    let rotated = l61_ext_vuln_rotate_key::rotate_signing_key(State(Arc::clone(&version)), headers)
        .await
        .expect("vulnerable handler accepts primary session");
    assert_eq!(rotated, "rotated signing key to v2");
    assert_eq!(
        l61_ext_vuln_rotate_key::rotate_signing_key(State(version), HeaderMap::new()).await,
        Err(StatusCode::UNAUTHORIZED)
    );

    assert!(l61_ext_verify_otp_ct::verify_otp_constant_time(
        "482910", "482910"
    ));
    assert!(!l61_ext_verify_otp_ct::verify_otp_constant_time(
        "482910", "482911"
    ));

    let ok_reg: l61_ext_register_deny_unknown::RegisterRequest =
        serde_json::from_str(r#"{"email":"alice@example.com"}"#).expect("valid register JSON");
    assert_eq!(ok_reg.email, "alice@example.com");
    assert!(
        serde_json::from_str::<l61_ext_register_deny_unknown::RegisterRequest>(
            r#"{"email":"alice@example.com","role":"admin"}"#
        )
        .is_err()
    );

    let pw_sess =
        l61_ext_auth_machine::auth_machine::login("sid-1", "s3cr3t-pass").expect("valid password");
    let mfa_sess =
        l61_ext_auth_machine::auth_machine::step_up(pw_sess, "482910").expect("valid MFA step-up");
    assert_ne!(mfa_sess.session_id(), "sid-1");
    assert!(!mfa_sess.session_id().is_empty());

    let auth_state = Arc::new(Mutex::new(l61b_ext_vuln_finish_login::AuthState {
        pending_challenges: HashSet::from(["chal-1"]),
        issued_sessions: 0,
    }));
    let mut chal_headers = HeaderMap::new();
    chal_headers.insert("x-challenge", HeaderValue::from_static("chal-1"));
    let first_sid = l61b_ext_vuln_finish_login::finish_login(
        State(Arc::clone(&auth_state)),
        chal_headers.clone(),
    )
    .await
    .expect("first login");
    let replay_sid = l61b_ext_vuln_finish_login::finish_login(State(auth_state), chal_headers)
        .await
        .expect("vulnerable replay");
    assert_eq!(first_sid, "session minted: sid-1");
    assert_eq!(replay_sid, "session minted: sid-2");

    let mut verifier = level_06_web_security::modern_auth::WebAuthnVerifier::try_new(
        "https://app.example.com",
        [0x22; 32],
    )
    .expect("verifier");
    assert_eq!(
        l61b_ext_register_hardware_passkey::register_hardware_passkey(&mut verifier, [0x11; 32]),
        Ok(())
    );

    let tokens = Arc::new(Mutex::new(HashSet::from(["rec-7f3a".to_string()])));
    assert_eq!(
        l61c_ext_vuln_recover::vulnerable_recover(
            State(Arc::clone(&tokens)),
            Path("rec-7f3a".to_string())
        )
        .await,
        Ok("password reset unlocked")
    );
    assert_eq!(
        l61c_ext_vuln_recover::vulnerable_recover(State(tokens), Path("rec-7f3a".to_string()))
            .await,
        Err(StatusCode::UNAUTHORIZED)
    );

    let remember_ok = {
        l61c_ext_remember_me_test::remember_me_rotates_and_revokes_on_theft();
        true
    };
    assert!(remember_ok);
}

#[tokio::test]
async fn l62_l63_l64_external_blocks_behave_as_documented() {
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-session", HeaderValue::from_static("sess-tenant-1"));
    let leaked = l62_ext_vuln_get_invoice::get_invoice(Path(202), hdrs)
        .await
        .expect("vulnerable IDOR leaks tenant 2 invoice");
    assert!(leaked.contains("tenant=2"));

    let mut issuer = AuthIssuer::try_new().expect("auth issuer");
    issuer
        .register_session("tok-l62-ext", (1, 10, Role::Member))
        .expect("register session");
    let actor = issuer.verify("tok-l62-ext").expect("actor");
    let invoices = [level_06_web_security::access::TenantScoped::new(
        1,
        10,
        l62_ext_fetch_invoice::Invoice {
            id: 55,
            owner_id: 10,
            memo: "ok",
        },
    )];
    let found = l62_ext_fetch_invoice::fetch_invoice(&invoices, &actor, 55);
    assert_eq!(found.map(|inv| inv.memo), Some("ok"));
    assert!(l62_ext_fetch_invoice::fetch_invoice(&invoices, &actor, 99).is_none());

    let sample_jpeg = [
        0xFF, 0xD8, 0xFF, 0xE1, 0, 10, b'E', b'x', b'i', b'f', 0, 0, 1, 2, 0xFF, 0xC0, 0, 8, 8, 0,
        1, 0, 1, 0, 0xFF, 0xDA, 0, 4, 0, 0, 0x12, 0xFF, 0x00, 0xFF, 0xD0, 0xFF, 0xD9,
    ];
    let stripped =
        l62_ext_strip_jpeg_app1::strip_jpeg_app1_segments(&sample_jpeg).expect("strip EXIF");
    assert!(stripped.ends_with(&[0xFF, 0xD9]));

    let mut role_hdrs = HeaderMap::new();
    role_hdrs.insert("x-role", HeaderValue::from_static("viewer"));
    let deleted = l62b_ext_vuln_delete_deployment::delete_deployment(Path(42), role_hdrs)
        .await
        .expect("vulnerable BFLA allows viewer");
    assert_eq!(deleted, "deleted deployment 42 by role=viewer");

    let balance = Arc::new(Mutex::new(1_000u64));
    let mut cookie_hdrs = HeaderMap::new();
    cookie_hdrs.insert("cookie", HeaderValue::from_static("sid=abc"));
    let msg = l63_ext_vuln_transfer_funds::transfer_funds(State(balance), cookie_hdrs)
        .await
        .expect("vulnerable CSRF transfers funds");
    assert_eq!(msg, "transferred $500; remaining balance=$500");

    let cors_app = Router::new()
        .route("/api", get(|| async { "ok" }))
        .layer(l63_ext_strict_cors_layer::strict_cors_layer());
    let cors_resp = cors_app
        .oneshot(
            Request::builder()
                .uri("/api")
                .header(header::ORIGIN, "https://app.example.com")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        cors_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://app.example.com")
    );

    let sql =
        l64_ext_vuln_list_and_upload::list_items(Path("DESC; DROP TABLE items".to_string())).await;
    assert!(sql.contains("DROP TABLE items"));
    let upload = l64_ext_vuln_list_and_upload::upload_avatar(Bytes::from_static(b"<svg/>"))
        .await
        .expect("vulnerable upload");
    assert!(upload.contains("6 bytes"));

    assert!(l64_ext_linear_regex::match_linear_time("aaaa"));
    assert!(!l64_ext_linear_regex::match_linear_time(&format!(
        "{}!",
        "a".repeat(2_000)
    )));
}

#[tokio::test]
async fn l65_l66_l67_external_blocks_behave_as_documented() {
    let mut ssrf_hdrs = HeaderMap::new();
    ssrf_hdrs.insert("x-target-ip", HeaderValue::from_static("169.254.169.254"));
    let leaked_imds = l65_ext_vuln_webhook_preview::vulnerable_webhook_preview(ssrf_hdrs)
        .await
        .expect("vulnerable SSRF leaks IMDS");
    assert!(leaked_imds.contains("IMDS"));

    assert_eq!(
        {
            l65_ext_webhook_target_test::webhook_target_rejects_legacy_ip_and_localhost();
            "ok"
        },
        "ok"
    );
    assert_eq!(
        {
            l65_ext_protocol_smuggling_test::protocol_smuggling_guards_reject_h1_and_h2_desync();
            "ok"
        },
        "ok"
    );

    let mut host_hdrs = HeaderMap::new();
    host_hdrs.insert("x-forwarded-host", HeaderValue::from_static("evil.example"));
    let poisoned = l65b_ext_vuln_account_page::vulnerable_account_page(host_hdrs).await;
    assert!(poisoned.contains("https://evil.example/steal.js"));

    assert_eq!(
        {
            l65b_ext_cache_key_test::cache_key_rejects_deception_and_double_encoding();
            "ok"
        },
        "ok"
    );

    let mut next_hdrs = HeaderMap::new();
    next_hdrs.insert("x-next-path", HeaderValue::from_static("/\\evil.com"));
    assert_eq!(
        l65c_ext_vuln_login_redirect::vulnerable_login_redirect(next_hdrs).await,
        Err(StatusCode::BAD_REQUEST)
    );
    let mut next_ok = HeaderMap::new();
    next_ok.insert("x-next-path", HeaderValue::from_static("/dashboard"));
    let redir = l65c_ext_vuln_login_redirect::vulnerable_login_redirect(next_ok)
        .await
        .expect("redirect");
    assert!(redir.contains("/dashboard"));

    assert_eq!(
        {
            l65c_ext_webhook_verifier_test::webhook_verifier_enforces_internal_hmac_and_replay();
            "ok"
        },
        "ok"
    );
    assert_eq!(
        {
            l65c_ext_graphql_budget_test::graphql_budget_rejects_depth_31_aliases_and_introspection(
            );
            "ok"
        },
        "ok"
    );

    let mut gate_hdrs = HeaderMap::new();
    gate_hdrs.insert("x-route-path", HeaderValue::from_static("/%6detrics"));
    let leaked_metrics = l66_ext_vuln_route_gate::vulnerable_route_gate(gate_hdrs)
        .await
        .expect("vulnerable bypass");
    assert!(leaked_metrics.contains("LEAKED INTERNAL /metrics"));

    let exec = l66_ext_bounded_blocking_executor::BoundedBlockingExecutor::new(2);
    assert_eq!(exec.available_permits(), 2);
    let sum = exec
        .run_blocking("add", || 20 + 22)
        .await
        .expect("blocking task");
    assert_eq!(sum, 42);
    exec.close();
    assert!(exec.run_blocking("closed", || 1).await.is_err());

    let mut tenant_hdrs = HeaderMap::new();
    tenant_hdrs.insert("x-tenant-id", HeaderValue::from_static("7"));
    let leaked_tenant = l67_ext_vuln_tenant_gate::vulnerable_tenant_gate(tenant_hdrs).await;
    assert!(leaked_tenant.contains("tenant=7"));
}
