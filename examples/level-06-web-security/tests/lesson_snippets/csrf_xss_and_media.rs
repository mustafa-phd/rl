use super::*;

const L64_AMMONIA_SRC: &str = include_str!(concat!(env!("OUT_DIR"), "/l64_sanitize_user_html.rs"));
const L64_PNG_SRC: &str = include_str!(concat!(env!("OUT_DIR"), "/l64_check_png_ihdr.rs"));
const L64_JPEG_SRC: &str = include_str!(concat!(env!("OUT_DIR"), "/l64_jpeg_sof_dims.rs"));
const L64_VALIDATE_UPLOAD_SRC: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l64_validate_upload.rs"));

#[test]
fn l63_csrf_signing_guard_verify_fetch_and_cors_parity() {
    use authority_primitives::CorsCredentialsMode;
    use l63_csrf_guard::{CsrfGuard, CsrfIssueError, StubHmac};
    use l63_sign_csrf_token::{CsrfSignError, sign_csrf_token, verify_hmac_constant_time};
    use l63_validate_request::{EndpointKind, RequestValidationError, validate_request};
    use level_06_web_security::csrf::{
        CsrfError, CsrfTokenManager, validate_cors_policy_with_mode,
    };

    let secret = [0x5Au8; 32];
    assert_eq!(
        sign_csrf_token(&[0x5Au8; 31], "ab", "c"),
        Err(CsrfSignError::WeakSecret)
    );
    let a = sign_csrf_token(&secret, "ab", "c").unwrap();
    let b = sign_csrf_token(&secret, "a", "bc").unwrap();
    assert_ne!(a, b);
    let a2 = sign_csrf_token(&secret, "ab", "c").unwrap();
    assert!(verify_hmac_constant_time(&a, &a2));
    assert!(!verify_hmac_constant_time(&a, &b));

    assert_eq!(
        validate_request(
            Some("https://app.example.com"),
            Some("same-origin"),
            Some("application/json; charset=utf-8"),
            EndpointKind::JsonApi,
        ),
        Ok(())
    );
    assert_eq!(
        validate_request(
            Some("https://app.example.com"),
            Some("cross-site"),
            Some("application/json"),
            EndpointKind::JsonApi,
        ),
        Err(RequestValidationError::ForbiddenFetchSite)
    );
    assert_eq!(
        validate_request(
            Some("https://evil.example"),
            Some("same-origin"),
            Some("application/json"),
            EndpointKind::JsonApi,
        ),
        Err(RequestValidationError::OriginMismatch)
    );
    assert_eq!(
        validate_request(
            Some("https://app.example.com"),
            Some("same-origin"),
            Some("text/plain"),
            EndpointKind::JsonApi,
        ),
        Err(RequestValidationError::ExpectedJsonContentType)
    );

    l63_csrf_guard::run();
    let origin = "https://app.example.com";
    let g = CsrfGuard::new(origin, StubHmac);
    assert_ne!(
        g.issue(origin, "a|b", "c").unwrap(),
        g.issue(origin, "a", "b|c").unwrap()
    );
    assert_eq!(
        g.issue("https://evil.example", "s1", "n1"),
        Err(CsrfIssueError::OriginMismatch)
    );
    assert_eq!(
        g.issue(origin, "", "n1"),
        Err(CsrfIssueError::EmptySessionId)
    );
    assert_eq!(
        g.issue(origin, "s1", "a.b"),
        Err(CsrfIssueError::InvalidNonce)
    );

    l63_verify_csrf::run();
    let sign = |sid: &str, n: &str| format!("{}:{sid}:{}:{n}", sid.len(), n.len());
    let eq = |x: &[u8], y: &[u8]| x == y;
    let empty_tok = format!("n1.{}", sign("", "n1"));
    assert!(!l63_verify_csrf::verify_csrf(
        "", &empty_tok, &empty_tok, sign, eq
    ));

    l63_allow_mutating_fetch::run();
    assert!(l63_allow_mutating_fetch::allow_mutating_fetch(
        Some("same-origin"),
        None,
        "https://app.example.com"
    ));
    assert!(!l63_allow_mutating_fetch::allow_mutating_fetch(
        Some("cross-site"),
        Some("https://evil.example"),
        "https://app.example.com"
    ));

    let manager = CsrfTokenManager::try_new(b"k_prod_32byte_csrf_hmac_secret!!".to_vec()).unwrap();
    let valid = manager.issue_token("sess-victim").unwrap();
    assert_eq!(
        manager.verify_double_submit("sess-victim", valid.as_str(), valid.as_str()),
        Ok(())
    );
    assert_eq!(
        manager.verify_double_submit("sess-other", valid.as_str(), valid.as_str()),
        Err(CsrfError::InvalidSignature)
    );
    assert_eq!(
        validate_cors_policy_with_mode("*", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::InsecureCorsWildcardWithCredentials)
    );
    assert!(validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok());

    for port in [":0443", ":00080", ":+443"] {
        let origin = format!("https://app.example.com{port}");
        for mode in [
            CorsCredentialsMode::DisallowCredentials,
            CorsCredentialsMode::AllowCredentials,
        ] {
            assert_eq!(
                validate_cors_policy_with_mode(&origin, mode),
                Err(CsrfError::UntrustedOrigin)
            );
        }
    }
}

#[tokio::test]
async fn l63_transfer_cookie_auth_and_strict_cors_layer_parity() {
    use axum::http::{HeaderValue, Method};
    use tower_http::cors::CorsLayer;

    let cors = CorsLayer::new()
        .allow_origin(
            l63_transfer_funds::ALLOWED_ORIGIN
                .parse::<HeaderValue>()
                .unwrap(),
        )
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::HeaderName::from_static("x-csrf-token"),
        ])
        .allow_credentials(true);

    let balance = Arc::new(Mutex::new(1_000u64));
    let app = Router::new()
        .route("/transfer", post(l63_transfer_funds::transfer_funds))
        .with_state(Arc::clone(&balance))
        .layer(cors);

    let no_cookie = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("sec-fetch-site", "same-origin")
        .header("origin", l63_transfer_funds::ALLOWED_ORIGIN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_cookie).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(*balance.lock().unwrap(), 1_000);

    let cross_site = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("cookie", "sid=victim-1")
        .header("sec-fetch-site", "cross-site")
        .header("origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(cross_site).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(*balance.lock().unwrap(), 1_000);

    let valid = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("cookie", "sid=victim-1")
        .header("sec-fetch-site", "same-origin")
        .header("origin", l63_transfer_funds::ALLOWED_ORIGIN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(valid).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(*balance.lock().unwrap(), 500);

    let second_valid = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("cookie", "sid=victim-1")
        .header("sec-fetch-site", "same-origin")
        .header("origin", l63_transfer_funds::ALLOWED_ORIGIN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(second_valid).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(*balance.lock().unwrap(), 0);

    let overdraft = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("cookie", "sid=victim-1")
        .header("sec-fetch-site", "same-origin")
        .header("origin", l63_transfer_funds::ALLOWED_ORIGIN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(overdraft).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(*balance.lock().unwrap(), 0);
}

#[test]
fn l64_xss_ammonia_context_encoding_and_serde_duplicate_key_parity() {
    let valid = l64_role_payload::parse_role_payload(r#"{"role":"user"}"#).unwrap();
    assert_eq!(valid.role, "user");
    let dup = r#"{"role":"user","role":"admin"}"#;
    let err = l64_role_payload::parse_role_payload(dup).unwrap_err();
    assert!(err.to_string().contains("duplicate field"));
    let val: serde_json::Value = serde_json::from_str(dup).unwrap();
    assert_eq!(val["role"], "admin");

    assert!(L64_AMMONIA_SRC.contains(r#".add_tags(["b", "i", "code", "p"])"#));
    let clean = l64_sanitize_user_html::sanitize_user_html(
        r#"<p onclick="alert(1)"><b>Hello</b> <i>Rust</i> <code>2024</code></p><script>alert(1)</script><img src=x onerror=alert(1)>"#,
    );
    assert_eq!(clean, "<p><b>Hello</b> <i>Rust</i> <code>2024</code></p>");
    assert!(!clean.contains("<script") && !clean.contains("onclick"));

    l64_encode_for_context::run();
    assert_eq!(
        l64_encode_for_context::encode_for_context(
            l64_encode_for_context::OutputContext::HtmlText,
            r#"<img src=x onerror="alert('1')">&"#,
        ),
        "&lt;img src=x onerror=&quot;alert(&#x27;1&#x27;)&quot;&gt;&amp;"
    );
    assert_eq!(
        l64_encode_for_context::encode_for_context(
            l64_encode_for_context::OutputContext::JsString,
            "a\r\nb\u{2028}c\u{2029}</script>"
        ),
        r"a\r\nb\u2028c\u2029\u003C/script\u003E"
    );
    assert_eq!(
        l64_encode_for_context::escape_js_string("a\r\nb\u{2028}c\u{2029}</script>"),
        r"a\r\nb\u2028c\u2029\u003C/script\u003E"
    );
}

#[tokio::test]
async fn l64_find_role_by_email_in_memory_libsql() {
    let db = libsql::Builder::new_local(":memory:")
        .build()
        .await
        .expect("in-memory libsql db must open");
    let conn = db.connect().expect("libsql connection must open");
    conn.execute("CREATE TABLE users (email TEXT, role TEXT)", ())
        .await
        .unwrap();
    conn.execute(
        "INSERT INTO users VALUES ('sara@example.com', 'auditor')",
        (),
    )
    .await
    .unwrap();

    let found = l64_find_role_by_email::find_role_by_email(&conn, "sara@example.com")
        .await
        .unwrap();
    assert_eq!(found.as_deref(), Some("auditor"));
    let injected = l64_find_role_by_email::find_role_by_email(&conn, "' OR '1'='1")
        .await
        .unwrap();
    assert_eq!(injected, None);
}

#[test]
fn l64_image_upload_png_ihdr_and_jpeg_sof_hardening() {
    use l64_check_png_ihdr::{
        MAX_IMAGE_PIXELS, PngValidationError, build_test_png, check_png_ihdr,
    };
    use l64_jpeg_sof_dims::{JpegSofError, jpeg_sof_dims};
    use l64_validate_upload::{UploadGuardError, validate_upload};
    use level_06_web_security::injection::{
        ImageFormat, InjectionError, validate_image_upload, validate_image_upload_with_limits,
    };

    assert!(L64_PNG_SRC.contains("checked_mul("));
    assert!(L64_JPEG_SRC.contains("checked_mul("));
    assert!(L64_VALIDATE_UPLOAD_SRC.contains("0xFF, 0xE0"));
    assert!(L64_VALIDATE_UPLOAD_SRC.contains("validate_image_upload_with_limits("));

    l64_check_png_ihdr::run();
    assert_eq!(
        check_png_ihdr(&build_test_png(65_536, 65_536), MAX_IMAGE_PIXELS),
        Err(PngValidationError::PixelLimitExceeded)
    );
    assert_eq!(
        check_png_ihdr(&build_test_png(u32::MAX, u32::MAX), MAX_IMAGE_PIXELS),
        Err(PngValidationError::PixelLimitExceeded)
    );
    assert_eq!(
        check_png_ihdr(&build_test_png(0, 100), MAX_IMAGE_PIXELS),
        Err(PngValidationError::ZeroDimensions)
    );
    assert_eq!(
        check_png_ihdr(&build_test_png(1_920, 1_080), MAX_IMAGE_PIXELS),
        Ok((1_920, 1_080))
    );

    assert!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    assert!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xFF, 0xE0]).is_err());
    let with_standalone = [
        0xFF, 0xD8, 0xFF, 0x01, 0xFF, 0xD0, 0xFF, 0xD7, 0xFF, 0xC2, 0x00, 0x08, 0x08, 0x00, 0x09,
        0x00, 0x0B, 0x01,
    ];
    assert_eq!(jpeg_sof_dims(&with_standalone), Ok((11, 9)));
    for sof in [0xC5u8, 0xC7, 0xC9, 0xCB, 0xCD, 0xCF] {
        let frame = [
            0xFF, 0xD8, 0xFF, sof, 0x00, 0x08, 0x08, 0x00, 0x03, 0x00, 0x05, 0x01,
        ];
        assert_eq!(jpeg_sof_dims(&frame), Ok((5, 3)));
    }
    let truncated_sof = [0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6];
    assert_eq!(
        jpeg_sof_dims(&truncated_sof),
        Err(JpegSofError::TruncatedSof)
    );
    let huge_jpeg = [0xFF, 0xD8, 0xFF, 0xC0, 0, 8, 8, 0xFF, 0xFF, 0xFF, 0xFF, 1];
    assert_eq!(
        jpeg_sof_dims(&huge_jpeg),
        Err(JpegSofError::PixelLimitExceeded)
    );
    let sof_after_sos = [0xFF, 0xD8, 0xFF, 0xDA, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
    assert_eq!(
        jpeg_sof_dims(&sof_after_sos),
        Err(JpegSofError::InvalidMarker)
    );
    let sof_after_eoi = [0xFF, 0xD8, 0xFF, 0xD9, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
    assert_eq!(
        jpeg_sof_dims(&sof_after_eoi),
        Err(JpegSofError::InvalidMarker)
    );
    let stuffed_zero = [0xFF, 0xD8, 0xFF, 0x00, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
    assert_eq!(
        jpeg_sof_dims(&stuffed_zero),
        Err(JpegSofError::InvalidMarker)
    );
    let nested_soi = [0xFF, 0xD8, 0xFF, 0xD8, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
    assert_eq!(jpeg_sof_dims(&nested_soi), Err(JpegSofError::InvalidMarker));
    let zero_len = [
        0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1,
    ];
    assert_eq!(
        jpeg_sof_dims(&zero_len),
        Err(JpegSofError::InvalidSegmentLength)
    );
    let fill_and_rst = [
        0xFF, 0xD8, 0xFF, 0xFF, 0x01, 0xFF, 0xD0, 0xFF, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1,
    ];
    assert_eq!(jpeg_sof_dims(&fill_and_rst), Ok((6, 4)));
    let app0_then_sof2 = [
        0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 0, 0, 0xFF, 0xC2, 0, 8, 8, 0, 5, 0, 8, 1,
    ];
    assert_eq!(jpeg_sof_dims(&app0_then_sof2), Ok((8, 5)));
    let forged_non_ff = [0xFF, 0xD8, 0x00, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
    assert!(jpeg_sof_dims(&forged_non_ff).is_err());

    let jpeg = [
        0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 0, 0, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1, 0xFF, 0xDA, 0, 8,
        1, 1, 0, 0, 0x3F, 0, 0x12, 0xFF, 0xD9,
    ];
    assert_eq!(
        validate_upload("avatar.jpg", &jpeg, 4_096, 25_000_000),
        Ok(("image/jpeg", "attachment", "nosniff"))
    );
    for bad_name in [
        "../evil.jpg",
        "bad\x00name.jpg",
        ".",
        "   ",
        "C:evil.jpg",
        "avatar.jpg:ads",
    ] {
        assert_eq!(
            validate_upload(bad_name, &jpeg, 4_096, 25_000_000),
            Err(UploadGuardError::InvalidFilename),
            "validate_upload must reject {bad_name:?}"
        );
    }
    assert!(matches!(
        validate_upload("avatar.png", b"<svg onload=alert(1)>", 4_096, 25_000_000),
        Err(UploadGuardError::RejectedImage(_))
    ));
    assert!(validate_image_upload(&[0xFF, 0xD8, 0xFF, 0xE0], 4096).is_err());
    assert!(validate_image_upload(b"\x89PNG\x00\x00\x00\x00", 1024).is_err());
    assert_eq!(validate_image_upload(&jpeg, 1024), Ok(ImageFormat::Jpeg));
    assert_eq!(
        validate_image_upload_with_limits(&jpeg, 1024, 24),
        Ok(ImageFormat::Jpeg)
    );
    assert_eq!(
        validate_image_upload_with_limits(&jpeg, 1024, 23),
        Err(InjectionError::ImageDimensionsExceeded)
    );
    let mut bad_crc_png = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0,
        0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF,
    ];
    bad_crc_png.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]);
    assert!(validate_image_upload(&bad_crc_png, 4096).is_err());
}
