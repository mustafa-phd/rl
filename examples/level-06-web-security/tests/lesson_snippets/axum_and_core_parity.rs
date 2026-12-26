use super::*;

#[tokio::test]
async fn lesson_6_2_update_profile_dto_denies_unknown_fields_and_requires_auth() {
    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    issuer
        .register_session("tok-nadia-42", 7, 42, Role::Member)
        .expect("session registration must succeed");
    let app = Router::new()
        .route("/api/profile", post(update_profile))
        .with_state(Arc::new(issuer));

    // 1. طلب صالح برمز جلسة مسجَّل وحقول مسموحة فقط -> 204 No Content
    let valid_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer tok-nadia-42")
        .body(Body::from(r#"{"display_name":"Nadia","bio":"Rust dev"}"#))
        .unwrap();
    let valid_resp = app.clone().oneshot(valid_req).await.unwrap();
    assert_eq!(valid_resp.status(), StatusCode::NO_CONTENT);

    // 2. محاولة Mass Assignment بحقل إضافي غير متوقع (role) -> 422 Unprocessable Entity
    let extra_field_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer tok-nadia-42")
        .body(Body::from(r#"{"display_name":"Nadia","role":"admin"}"#))
        .unwrap();
    let extra_field_resp = app.clone().oneshot(extra_field_req).await.unwrap();
    assert_eq!(extra_field_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. طلب بلا هوية موثَّقة -> 401 Unauthorized
    let unauth_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"display_name":"Nadia"}"#))
        .unwrap();
    let unauth_resp = app.oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn lesson_6_2_rejects_raw_identity_headers_and_forged_bearer_tokens() {
    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    issuer
        .register_session("tok-nadia-42", 7, 42, Role::Member)
        .expect("session registration must succeed");
    let app = Router::new()
        .route("/api/profile", post(update_profile))
        .with_state(Arc::new(issuer));

    // 1. ترويسات هوية خام (x-user-id / x-tenant-id) بلا رمز جلسة صالح -> 401 Unauthorized
    let raw_headers_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-user-id", "42")
        .header("x-tenant-id", "7")
        .body(Body::from(r#"{"display_name":"Nadia"}"#))
        .unwrap();
    let raw_headers_resp = app.clone().oneshot(raw_headers_req).await.unwrap();
    assert_eq!(raw_headers_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. رمز Bearer مزوَّر غير مسجَّل في AuthIssuer -> 401 Unauthorized
    let forged_token_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer forged-token-999")
        .body(Body::from(r#"{"display_name":"Nadia"}"#))
        .unwrap();
    let forged_token_resp = app.clone().oneshot(forged_token_req).await.unwrap();
    assert_eq!(forged_token_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. الجمع بين رمز مزوَّر وترويسات خام لا يتجاوز التحقق -> 401 Unauthorized
    let forged_with_headers_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-user-id", "42")
        .header("x-tenant-id", "7")
        .header(header::AUTHORIZATION, "Bearer forged-token-999")
        .body(Body::from(r#"{"display_name":"Nadia"}"#))
        .unwrap();
    let forged_with_headers_resp = app.oneshot(forged_with_headers_req).await.unwrap();
    assert_eq!(forged_with_headers_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn lesson_6_2_rejects_expired_session_tokens_with_401() {
    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    // Register a session in the past (1_000 + 60 = 1_060) that is already expired at wall-clock time
    issuer
        .register_session_at("tok-expired-42", 7, 42, Role::Member, 1_000, 60)
        .expect("expired session registration must succeed");
    let app = Router::new()
        .route("/api/profile", post(update_profile))
        .with_state(Arc::new(issuer));

    let expired_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer tok-expired-42")
        .body(Body::from(r#"{"display_name":"Nadia","bio":"Rust dev"}"#))
        .unwrap();
    let expired_resp = app.oneshot(expired_req).await.unwrap();
    assert_eq!(expired_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn lesson_6_6_hardened_router_enforces_body_limit_and_timeout_status() {
    let app = hardened_router();

    // 1. طلب طبيعي ضمن الحد -> 200 OK
    let ok_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .body(Body::from("hello"))
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 2. جسم طلب يتجاوز 1 MiB -> 413 Payload Too Large
    let oversized_len = 1024 * 1024 + 1;
    let oversized_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .header(header::CONTENT_LENGTH, oversized_len.to_string())
        .body(Body::from(vec![b'x'; oversized_len]))
        .unwrap();
    let oversized_resp = app.oneshot(oversized_req).await.unwrap();
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3. طلب بطيء يتجاوز المهلة -> 408 Request Timeout عبر TimeoutLayer::with_status_code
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
fn lesson_6_1b_and_6_3_hmac_0_13_key_init_and_csrf_u64_parity() {
    use hmac::{KeyInit, Mac};
    use level_06_web_security::csrf::CsrfTokenManager;
    use subtle::ConstantTimeEq;
    use token_primitives::{HmacSha256, hex_encode};

    // مقتطف الدرس 6.1ب: apply_pepper مع KeyInit تحت hmac 0.13
    fn apply_pepper(password: &[u8], pepper_key: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(pepper_key).expect("valid key");
        mac.update(password);
        mac.finalize().into_bytes().into()
    }

    // مقتطف الدرس 6.3: sign_csrf_token بطول u64 big-endian مطابق لـ CsrfTokenManager::compute_mac
    fn sign_csrf_token(secret: &[u8], session_id: &str, nonce: &str) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
        mac.update(&(session_id.len() as u64).to_be_bytes());
        mac.update(session_id.as_bytes());
        mac.update(&(nonce.len() as u64).to_be_bytes());
        mac.update(nonce.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    fn verify_hmac_ct(expected: &[u8], provided: &[u8]) -> bool {
        expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
    }

    let pepper_a = apply_pepper(b"correct-horse-battery-staple", b"kms-pepper-v1");
    let pepper_b = apply_pepper(b"correct-horse-battery-staple", b"kms-pepper-v2");
    assert_ne!(pepper_a, pepper_b);
    assert!(verify_hmac_ct(
        &pepper_a,
        &apply_pepper(b"correct-horse-battery-staple", b"kms-pepper-v1")
    ));

    let secret = [0x5Au8; 32];
    let nonce = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let session_id = "sess_tenant42_user7";

    let manager = CsrfTokenManager::try_new(secret.to_vec()).expect("valid 32-byte secret");
    let issued = manager
        .issue_token_with_nonce(
            session_id,
            level_06_web_security::csrf::CsrfOutboundNonce::from_bytes(nonce),
        )
        .expect("token issuance must succeed");
    let (nonce_hex, expected_mac_hex) = issued.as_str().split_once('.').expect("nonce.mac format");

    let lesson_mac = sign_csrf_token(&secret, session_id, nonce_hex);
    assert_eq!(hex_encode(&lesson_mac), expected_mac_hex);

    // منع تضارب حدود السلاسل بين session_id و nonce
    assert_ne!(
        sign_csrf_token(&secret, "ab", "c"),
        sign_csrf_token(&secret, "a", "bc")
    );
}

#[test]
fn lesson_6_2_csv_sanitizer_rfc4180_and_unicode_cf_parity() {
    fn is_csv_ignorable_leading_char(c: char) -> bool {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    }

    fn lesson_sanitize_csv_cell(raw: &str) -> String {
        let first_significant = raw
            .trim_start_matches(is_csv_ignorable_leading_char)
            .chars()
            .next();
        let dangerous = matches!(
            raw.chars().next(),
            Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n')
        ) || matches!(first_significant, Some('=' | '+' | '-' | '@'));
        if dangerous {
            format!("'{raw}")
        } else {
            raw.to_string()
        }
    }

    let dangerous_vectors = [
        "=CMD|' /C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(A1:A2)",
        "\t1+1",
        "\r=1+1",
        "\n=1+1",
        " =1+1",
        "\u{00AD}=1+1",
        "\u{061C}+1",
        "\u{200B}+1",
        "\u{200C}-2+3",
        "\u{200D}@SUM(A1:A2)",
        "\u{200E}=1+1",
        "\u{200F}+1",
        "\u{202A}-1",
        "\u{202E}=1+1",
        "\u{2060}=HYPERLINK(\"http://evil\")",
        "\u{2066}-1",
        "\u{2069}@SUM(A1:A2)",
        "\u{FEFF}=1+1",
        "\x00=CMD",
    ];
    for raw in dangerous_vectors {
        let lesson_out = lesson_sanitize_csv_cell(raw);
        let crate_out = level_06_web_security::access::sanitize_csv_cell(raw);
        assert_eq!(lesson_out, format!("'{raw}"), "vector {raw:?}");
        assert_eq!(lesson_out, crate_out, "parity mismatch for {raw:?}");
        assert!(
            !lesson_out.starts_with('"'),
            "RFC 4180 quoting must be left to csv::Writer for {raw:?}"
        );
    }

    let benign_vectors = [
        "",
        "normal value",
        "quoted \"cell\", with comma",
        "\u{FEFF}hello",
        "\u{200F}مرحبا",
        "\u{00AD}soft-hyphen-text",
    ];
    for raw in benign_vectors {
        let lesson_out = lesson_sanitize_csv_cell(raw);
        let crate_out = level_06_web_security::access::sanitize_csv_cell(raw);
        assert_eq!(lesson_out, raw, "benign vector {raw:?} must stay unchanged");
        assert_eq!(lesson_out, crate_out, "parity mismatch for {raw:?}");
    }
}

#[test]
fn lesson_6_4_ammonia_sanitize_user_html_and_markdown_parity() {
    use std::path::Path;

    fn sanitize_user_html(dirty: &str) -> String {
        ammonia::Builder::empty()
            .add_tags(["b", "i", "code", "p"])
            .clean(dirty)
            .to_string()
    }

    let clean = sanitize_user_html(
        r#"<p onclick="alert(1)"><b>Hello</b> <i>Rust</i> <code>2024</code></p><script>alert(1)</script><img src=x onerror=alert(1)>"#,
    );
    assert_eq!(clean, "<p><b>Hello</b> <i>Rust</i> <code>2024</code></p>");
    assert!(!clean.contains("<script"));
    assert!(!clean.contains("onclick"));
    assert!(!clean.contains("onerror"));
    assert!(!clean.contains("<img"));

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md",
    );
    let lesson_src =
        std::fs::read_to_string(&lesson_path).expect("Lesson 6.4 markdown file must exist");
    assert!(
        lesson_src.contains(r#".add_tags(["b", "i", "code", "p"])"#),
        "Lesson 6.4 must pass owned array to ammonia::Builder::add_tags"
    );
    assert!(
        !lesson_src.contains(r#".add_tags(&["b", "i", "code", "p"])"#),
        "Lesson 6.4 must not pass borrowed array reference to ammonia::Builder::add_tags"
    );
}
