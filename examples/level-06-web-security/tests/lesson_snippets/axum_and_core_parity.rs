use super::*;

#[tokio::test]
async fn lesson_6_2_update_profile_dto_denies_unknown_fields_and_requires_auth() {
    use axum::http::HeaderMap;

    let app = Router::new().route("/api/profile", post(l62_update_profile::update_profile));

    let valid_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"display_name":"Nadia","bio":"Rust dev"}"#))
        .unwrap();
    let valid_resp = app.clone().oneshot(valid_req).await.unwrap();
    assert_eq!(valid_resp.status(), StatusCode::NO_CONTENT);

    let extra_field_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"display_name":"Nadia","role":"admin"}"#))
        .unwrap();
    let extra_field_resp = app.oneshot(extra_field_req).await.unwrap();
    assert_eq!(extra_field_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    issuer
        .register_session("tok-nadia-42", (7, 42, Role::Member))
        .expect("session registration must succeed");

    let mut authed_headers = HeaderMap::new();
    authed_headers.insert(
        header::AUTHORIZATION,
        "Bearer tok-nadia-42".parse().unwrap(),
    );
    let actor = l62_extract_actor::extract_actor(&authed_headers, &issuer)
        .expect("valid bearer token must authenticate");
    assert_eq!(actor.user_id(), 42);
    assert_eq!(actor.tenant_id(), 7);

    let empty_headers = HeaderMap::new();
    assert_eq!(
        l62_extract_actor::extract_actor(&empty_headers, &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );
}

#[test]
fn lesson_6_2_rejects_raw_identity_headers_and_forged_bearer_tokens() {
    use axum::http::HeaderMap;

    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    issuer
        .register_session("tok-nadia-42", (7, 42, Role::Member))
        .expect("session registration must succeed");

    let mut raw_headers = HeaderMap::new();
    raw_headers.insert("x-user-id", "42".parse().unwrap());
    raw_headers.insert("x-tenant-id", "7".parse().unwrap());
    assert_eq!(
        l62_extract_actor::extract_actor(&raw_headers, &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );

    let mut forged_headers = HeaderMap::new();
    forged_headers.insert(
        header::AUTHORIZATION,
        "Bearer forged-token-999".parse().unwrap(),
    );
    assert_eq!(
        l62_extract_actor::extract_actor(&forged_headers, &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );

    forged_headers.insert("x-user-id", "42".parse().unwrap());
    forged_headers.insert("x-tenant-id", "7".parse().unwrap());
    assert_eq!(
        l62_extract_actor::extract_actor(&forged_headers, &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );
}

#[test]
fn lesson_6_2_rejects_expired_session_tokens_with_401() {
    use axum::http::HeaderMap;

    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    issuer
        .register_session_at("tok-expired-42", (7, 42, Role::Member), 1_000, 60)
        .expect("expired session registration must succeed");

    let mut expired_headers = HeaderMap::new();
    expired_headers.insert(
        header::AUTHORIZATION,
        "Bearer tok-expired-42".parse().unwrap(),
    );
    assert_eq!(
        l62_extract_actor::extract_actor(&expired_headers, &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );
}

pub(crate) async fn assert_hardened_upload_router_sheds_load_503(app: &Router) {
    use axum::body::Bytes;
    use http_body_util::Channel;

    let mut senders = Vec::with_capacity(256);
    let mut handles = Vec::with_capacity(256);
    for _ in 0..256 {
        let (mut tx, body) = Channel::<Bytes, std::convert::Infallible>::new(1);
        let svc = app.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("POST")
                .uri("/api/upload")
                .body(Body::new(body))
                .unwrap();
            svc.oneshot(req).await.unwrap().status()
        }));
        // Buffer size is 1: the second send_data completes only after the handler has
        // entered past ConcurrencyLimitLayer and consumed the first chunk.
        tx.send_data(Bytes::from_static(b"1"))
            .await
            .expect("first chunk must enqueue");
        tx.send_data(Bytes::from_static(b"2"))
            .await
            .expect("second chunk proves handler holds concurrency permit");
        senders.push(tx);
    }

    let shed_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .body(Body::from("burst"))
        .unwrap();
    let shed_resp = app.clone().oneshot(shed_req).await.unwrap();
    assert_eq!(shed_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    drop(senders);
    for handle in handles {
        assert_eq!(handle.await.unwrap(), StatusCode::OK);
    }
}

#[tokio::test]
async fn lesson_6_6_hardened_router_enforces_body_limit_load_shed_and_timeout_status() {
    let app = l66_hardened_upload_router::hardened_upload_router();

    let ok_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .body(Body::from("hello"))
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let oversized_len = 1024 * 1024 + 1;
    let oversized_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .header(header::CONTENT_LENGTH, oversized_len.to_string())
        .body(Body::from(vec![b'x'; oversized_len]))
        .unwrap();
    let oversized_resp = app.clone().oneshot(oversized_req).await.unwrap();
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    assert_hardened_upload_router_sheds_load_503(&app).await;

    let slow_app = Router::new()
        .route(
            "/api/slow",
            post(|| async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                "too late"
            }),
        )
        .layer(
            ServiceBuilder::new()
                .layer(RequestBodyLimitLayer::new(1024 * 1024))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_millis(25),
                ))
                .layer(ConcurrencyLimitLayer::new(256)),
        );
    let slow_req = Request::builder()
        .method("POST")
        .uri("/api/slow")
        .body(Body::empty())
        .unwrap();
    let slow_resp = slow_app.oneshot(slow_req).await.unwrap();
    assert_eq!(slow_resp.status(), StatusCode::REQUEST_TIMEOUT);
}

#[test]
fn exercise_06_cors_canonical_port_parity() {
    use level_06_web_security::csrf::{
        CorsCredentialsMode, CsrfError, validate_cors_policy_with_mode,
    };
    use std::path::Path;

    let vectors = [":0443", ":00080", ":+443"];
    for port in vectors {
        let origin = format!("https://app.example.com{port}");
        for credentials_mode in [
            CorsCredentialsMode::DisallowCredentials,
            CorsCredentialsMode::AllowCredentials,
        ] {
            assert_eq!(
                validate_cors_policy_with_mode(&origin, credentials_mode),
                Err(CsrfError::UntrustedOrigin),
                "companion crate must reject non-canonical CORS port {origin:?} (credentials_mode={credentials_mode:?})"
            );
        }
    }

    let ex_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../exercises/ex-06-web-security/src/injection_csrf.rs");
    let ex_src = std::fs::read_to_string(&ex_path)
        .expect("exercises/ex-06-web-security/src/injection_csrf.rs must exist");
    for port in vectors {
        assert!(
            ex_src.contains(port),
            "starter exercise {} must test canonical port rejection vector {port:?}",
            ex_path.display()
        );
    }
}

#[test]
fn lesson_6_4_serde_json_duplicate_key_struct_rejects_and_value_overwrites() {
    #[derive(Debug, Deserialize)]
    struct RolePayload {
        role: String,
    }

    let valid: RolePayload =
        serde_json::from_str(r#"{"role":"user"}"#).expect("single-key JSON must deserialize");
    assert_eq!(valid.role, "user");

    let duplicate_payload = r#"{"role":"user","role":"admin"}"#;
    let err = serde_json::from_str::<RolePayload>(duplicate_payload)
        .expect_err("derived struct must reject duplicate JSON keys");
    assert!(
        err.to_string().contains("duplicate field"),
        "expected duplicate field error, got: {err}"
    );

    let value: serde_json::Value = serde_json::from_str(duplicate_payload)
        .expect("serde_json::Value overwrites duplicate keys");
    assert_eq!(value["role"], "admin");
}

#[test]
fn lesson_6_3_extracted_sign_csrf_token_hmac_0_13_and_u64_framing() {
    let l03 = read_l06_lesson("03-csrf-clickjacking-cors-and-cswsh.md");
    let b_hmac = extract_l06_rust_block(&l03, "fn sign_csrf_token(");
    compile_and_run_l06_cargo_snippet(
        "axum_core_l03_sign_csrf_token",
        &b_hmac,
        r#"
        let secret = [0x5Au8; 32];
        assert_eq!(sign_csrf_token(&[0x5Au8; 31], "ab", "c"), Err(CsrfSignError::WeakSecret));
        let a = sign_csrf_token(&secret, "ab", "c").expect("32-byte secret must sign");
        let b = sign_csrf_token(&secret, "a", "bc").expect("32-byte secret must sign");
        assert_ne!(a, b);
        let a2 = sign_csrf_token(&secret, "ab", "c").expect("32-byte secret must sign");
        assert!(verify_hmac_constant_time(&a, &a2));
        assert!(!verify_hmac_constant_time(&a, &b));
        "#,
        "hmac = \"0.13\"\nsha2 = \"0.11\"\nsubtle = \"2.6\"",
    );
}

#[test]
fn lesson_6_2_extracted_tsv_cell_classifier_and_crate_csv_sanitizer_parity() {
    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    let b_tsv = extract_l06_rust_block(&l02, "pub fn classify_tsv_cell(");
    compile_and_run_l06_lib_consumer(
        "axum_core_l02_classify_tsv_cell",
        &b_tsv,
        r#"
        use l06_snippet::{CellRisk, classify_tsv_cell};
        assert_eq!(classify_tsv_cell("=CMD|' /C calc'!A0"), CellRisk::FormulaPrefix('='));
        assert_eq!(classify_tsv_cell("\u{FEFF}=1+1"), CellRisk::FormulaPrefix('='));
        assert_eq!(classify_tsv_cell("\u{200B}+1"), CellRisk::FormulaPrefix('+'));
        assert_eq!(classify_tsv_cell("ok\t=1+1"), CellRisk::ControlBreakout('\t'));
        assert_eq!(classify_tsv_cell("ok\r=1+1"), CellRisk::ControlBreakout('\r'));
        assert_eq!(classify_tsv_cell("ok\n=1+1"), CellRisk::ControlBreakout('\n'));
        assert_eq!(classify_tsv_cell("\u{200F}مرحبا"), CellRisk::Safe);
        assert_eq!(classify_tsv_cell("normal value"), CellRisk::Safe);
        "#,
    );

    for raw in ["=CMD|' /C calc'!A0", "\u{FEFF}=1+1", "\x00=CMD", "\t1+1"] {
        assert_eq!(
            level_06_web_security::access::sanitize_csv_cell(raw),
            format!("'{raw}")
        );
    }
    for benign in ["", "normal value", "\u{200F}مرحبا"] {
        assert_eq!(
            level_06_web_security::access::sanitize_csv_cell(benign),
            benign
        );
    }
}

#[test]
fn lesson_6_4_extracted_ammonia_sanitize_user_html_behavior() {
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let b_ammonia = extract_l06_rust_block(&l04, "fn sanitize_user_html(");
    assert!(
        b_ammonia.contains(r#".add_tags(["b", "i", "code", "p"])"#),
        "Lesson 6.4 must pass owned array to ammonia::Builder::add_tags"
    );
    compile_and_run_l06_cargo_snippet(
        "axum_core_l04_ammonia_sanitize",
        &b_ammonia,
        r##"
        let clean = sanitize_user_html(
            r#"<p onclick="alert(1)"><b>Hello</b> <i>Rust</i> <code>2024</code></p><script>alert(1)</script><img src=x onerror=alert(1)>"#,
        );
        assert_eq!(clean, "<p><b>Hello</b> <i>Rust</i> <code>2024</code></p>");
        assert!(!clean.contains("<script"));
        assert!(!clean.contains("onclick"));
        "##,
        "ammonia = \"4\"",
    );
}
