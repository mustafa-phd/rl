#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات الدروس الخارجية في المستوى 6 (الدروس 6.1ب، 6.2، 6.3، 6.4، 6.5ب، 6.5ج، و6.6).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    body::Body,
    extract::FromRequestParts,
    http::{Request, StatusCode, header, request::Parts},
    routing::post,
};
use level_06_web_security::access::{Actor, AuthIssuer, Role};
use serde::Deserialize;
use tower::{ServiceBuilder, ServiceExt, limit::ConcurrencyLimitLayer};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

// --- مقتطف الدرس 6.2: DTO صارم مع #[serde(deny_unknown_fields)] ومستخرج هوية موثَّق ---

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateProfileRequest {
    display_name: String,
    bio: Option<String>,
}

struct AuthenticatedUser {
    actor: Actor,
}

impl AuthenticatedUser {
    const fn user_id(&self) -> u64 {
        self.actor.user_id()
    }

    const fn tenant_id(&self) -> u64 {
        self.actor.tenant_id()
    }
}

impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AuthIssuer>,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StatusCode::UNAUTHORIZED)?
            .as_secs();
        let actor = Actor::authenticate_at(token, state.as_ref(), now_unix)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(Self { actor })
    }
}

async fn update_profile(
    actor: AuthenticatedUser,
    Json(req): Json<UpdateProfileRequest>,
) -> StatusCode {
    let _ = (
        actor.user_id(),
        actor.tenant_id(),
        req.display_name,
        req.bio,
    );
    StatusCode::NO_CONTENT
}

// --- مقتطف الدرس 6.6: طبقات حماية التوافر في Axum / tower_http ---

fn hardened_router() -> Router {
    Router::new()
        .route("/api/upload", post(|| async { "ok" }))
        .layer(
            ServiceBuilder::new()
                .layer(RequestBodyLimitLayer::new(1024 * 1024))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(10),
                ))
                .layer(ConcurrencyLimitLayer::new(256)),
        )
}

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

#[test]
fn lesson_6_5b_atomic_withdraw_cas_and_markdown_parity() {
    use std::path::Path;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    };
    use std::thread;

    fn atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
        if amount == 0 {
            return Err("amount must be positive");
        }
        let mut cur = balance.load(Ordering::Acquire);
        loop {
            let next = cur.checked_sub(amount).ok_or("insufficient funds")?;
            match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(next),
                Err(obs) => cur = obs,
            }
        }
    }

    let balance = Arc::new(AtomicU64::new(100));
    assert_eq!(atomic_withdraw(&balance, 0), Err("amount must be positive"));
    assert_eq!(atomic_withdraw(&balance, 150), Err("insufficient funds"));
    assert_eq!(balance.load(Ordering::Acquire), 100);

    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (b, bar) = (Arc::clone(&balance), Arc::clone(&barrier));
            thread::spawn(move || {
                bar.wait();
                atomic_withdraw(&b, 30)
            })
        })
        .collect();

    let mut succeeded = 0usize;
    let mut rejected = 0usize;
    for h in handles {
        match h.join().expect("worker thread must not panic") {
            Ok(_) => succeeded += 1,
            Err("insufficient funds") => rejected += 1,
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    assert_eq!(succeeded, 3);
    assert_eq!(rejected, 5);
    assert_eq!(balance.load(Ordering::Acquire), 10);

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
    );
    let lesson_src =
        std::fs::read_to_string(&lesson_path).expect("Lesson 6.5b markdown file must exist");
    assert!(
        lesson_src.contains("fn atomic_withdraw(balance: &AtomicU64, amount: u64)"),
        "Lesson 6.5b must define atomic_withdraw taking &AtomicU64"
    );
    assert!(
        lesson_src
            .contains("compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)"),
        "Lesson 6.5b must use compare_exchange_weak with AcqRel/Acquire"
    );
}

#[test]
fn lesson_6_5c_webhook_verifier_hmac_length_prefix_and_markdown_parity() {
    use hmac::{KeyInit, Mac};
    use level_06_web_security::protocol::{WebhookError, WebhookVerifier};
    use std::path::Path;
    use token_primitives::{HmacSha256, hex_encode};

    fn reference_webhook_hmac_hex(
        secret: &[u8],
        timestamp: i64,
        nonce: &str,
        raw_body: &[u8],
    ) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).expect("valid HMAC key");
        mac.update(&timestamp.to_be_bytes());
        mac.update(&(nonce.len() as u64).to_be_bytes());
        mac.update(nonce.as_bytes());
        mac.update(&(raw_body.len() as u64).to_be_bytes());
        mac.update(raw_body);
        let bytes = mac.finalize().into_bytes();
        hex_encode(&bytes)
    }

    let secret = [0x3Cu8; 32];
    let verifier = WebhookVerifier::try_new(secret.to_vec()).expect("valid 32-byte secret");
    let ts = 1_760_000_000i64;
    let body = br#"{"event":"invoice.paid","amount":500}"#;

    let expected_hex = reference_webhook_hmac_hex(&secret, ts, "evt_1", body);
    let verifier_hex = verifier.sign(ts, "evt_1", body).expect("sign must succeed");
    assert_eq!(verifier_hex, expected_hex);

    assert_eq!(
        verifier.verify(ts + 20, ts, "evt_1", body, &expected_hex),
        Ok(())
    );
    assert_eq!(
        verifier.verify(ts + 25, ts, "evt_1", body, &expected_hex),
        Err(WebhookError::ReplayedNonce)
    );
    assert_eq!(
        verifier.verify(ts + 26, ts, "evt_forged", body, &expected_hex),
        Err(WebhookError::InvalidSignature)
    );
    assert_eq!(
        verifier.verify(ts + 400, ts, "evt_2", body, &expected_hex),
        Err(WebhookError::StaleTimestamp)
    );
    let extreme_ts = ts.wrapping_sub(i64::MIN);
    let extreme_hex = reference_webhook_hmac_hex(&secret, extreme_ts, "evt_3", body);
    assert_eq!(
        verifier.verify(ts, extreme_ts, "evt_3", body, &extreme_hex),
        Err(WebhookError::StaleTimestamp)
    );
    assert_eq!(verifier.sign(ts, "", body), Err(WebhookError::EmptyNonce));
    let empty_nonce_hex = reference_webhook_hmac_hex(&secret, ts, "", body);
    assert_eq!(
        verifier.verify(ts + 20, ts, "", body, &empty_nonce_hex),
        Err(WebhookError::EmptyNonce)
    );

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    );
    let lesson_src =
        std::fs::read_to_string(&lesson_path).expect("Lesson 6.5c markdown file must exist");
    assert!(
        lesson_src.contains("examples/level-06-web-security/src/protocol/webhook.rs"),
        "Lesson 6.5c must reference examples/level-06-web-security/src/protocol/webhook.rs"
    );
    assert!(
        lesson_src.contains("WebhookVerifier"),
        "Lesson 6.5c must point learners to WebhookVerifier"
    );
    assert!(
        lesson_src.contains("nonce.is_empty()"),
        "Lesson 6.5c verify_webhook must reject empty nonces"
    );
    assert!(
        lesson_src.contains("now_unix.abs_diff(timestamp) > self.window_secs"),
        "Lesson 6.5c must use abs_diff for timestamp freshness window"
    );
    assert!(
        lesson_src.contains("let nonce_len = (nonce.len() as u64).to_be_bytes();"),
        "Lesson 6.5c must length-prefix nonce in big-endian bytes"
    );
}

#[test]
fn lesson_6_6_caa_critical_flag_and_markdown_parity() {
    use std::path::Path;

    struct CaaRecord<'a> {
        flags: u8,
        tag: &'a str,
        value: &'a str,
    }

    fn is_ca_authorized(ca_domain: &str, records: &[CaaRecord<'_>]) -> bool {
        let ca = ca_domain.trim();
        if ca.is_empty() {
            return false;
        }

        let mut has_issue_policy = false;
        let mut matched_issue = false;
        for rec in records {
            let is_issue = rec.tag.eq_ignore_ascii_case("issue");
            let is_known_tag = is_issue
                || rec.tag.eq_ignore_ascii_case("issuewild")
                || rec.tag.eq_ignore_ascii_case("iodef");
            if !is_known_tag {
                if rec.flags & 0x80 != 0 {
                    return false;
                }
                continue;
            }
            if !is_issue {
                continue;
            }
            has_issue_policy = true;
            let issuer = rec.value.split(';').next().unwrap_or("").trim();
            if !issuer.is_empty() && issuer.eq_ignore_ascii_case(ca) {
                matched_issue = true;
            }
        }

        !has_issue_policy || matched_issue
    }

    // 1. Default allow when no issue records exist (including critical known tags)
    let known_critical = [
        CaaRecord {
            flags: 0x80,
            tag: "iodef",
            value: "mailto:sec@example.com",
        },
        CaaRecord {
            flags: 0x80,
            tag: "issuewild",
            value: ";",
        },
    ];
    assert!(is_ca_authorized("letsencrypt.org", &[]));
    assert!(is_ca_authorized("letsencrypt.org", &known_critical));

    // 2. Explicit deny-all via issue ";"
    let deny_all = [CaaRecord {
        flags: 0,
        tag: "issue",
        value: ";",
    }];
    assert!(!is_ca_authorized("letsencrypt.org", &deny_all));

    // 3. Recognized critical issue tag allows matching CA and blocks others
    let critical_issue = [CaaRecord {
        flags: 0x80,
        tag: "issue",
        value: "letsencrypt.org; validationmethods=dns-01",
    }];
    assert!(is_ca_authorized("LETSENCRYPT.ORG", &critical_issue));
    assert!(!is_ca_authorized("rogue-ca.example", &critical_issue));

    // 4. Unknown tag with Issuer Critical Flag (flags & 0x80 != 0) must fail closed
    // even when a matching issue record precedes or follows it.
    let critical_after_match = [
        CaaRecord {
            flags: 0,
            tag: "issue",
            value: "letsencrypt.org",
        },
        CaaRecord {
            flags: 0x80,
            tag: "futureext",
            value: "strict=1",
        },
    ];
    let critical_with_extra_bits = [
        CaaRecord {
            flags: 0x81,
            tag: "futureext",
            value: "strict=1",
        },
        CaaRecord {
            flags: 0,
            tag: "issue",
            value: "letsencrypt.org",
        },
    ];
    let non_critical_unknown = [
        CaaRecord {
            flags: 0,
            tag: "issue",
            value: "letsencrypt.org",
        },
        CaaRecord {
            flags: 0x00,
            tag: "futureext",
            value: "hint=1",
        },
    ];
    assert!(!is_ca_authorized("letsencrypt.org", &critical_after_match));
    assert!(!is_ca_authorized(
        "letsencrypt.org",
        &critical_with_extra_bits
    ));
    assert!(is_ca_authorized("letsencrypt.org", &non_critical_unknown));

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md",
    );
    let lesson_src =
        std::fs::read_to_string(&lesson_path).expect("Lesson 6.6 markdown file must exist");
    assert!(
        lesson_src.contains("flags: u8"),
        "Lesson 6.6 CaaRecord must define flags: u8"
    );
    assert!(
        lesson_src.contains("flags & 0x80 != 0"),
        "Lesson 6.6 must check RFC 8659 Issuer Critical Flag (flags & 0x80 != 0)"
    );
    assert!(
        lesson_src.contains("issuewild"),
        "Lesson 6.6 must clarify non-wildcard issue vs issuewild scope"
    );
    assert!(
        lesson_src.contains("rfc8659"),
        "Lesson 6.6 must link RFC 8659 in sources footer"
    );
}

#[test]
fn lesson_6_1_to_6_1c_markdown_and_api_parity() {
    use std::path::Path;

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        l61.contains("verify_otp_ct") && l61.contains("subtle::ConstantTimeEq"),
        "Lesson 6.1 must teach constant-time OTP verification"
    );
    assert!(
        l61.contains("Validation::new")
            && l61.contains("leeway = 60")
            && l61.contains("leeway <= 30")
            && l61.contains("src/auth/jwt.rs"),
        "Lesson 6.1 must distinguish Validation::new defaults from explicit JWT checks in src/auth/jwt.rs"
    );

    let l61b =
        std::fs::read_to_string(level_dir.join("01b-passkeys-argon2id-and-mfa-hardening.md"))
            .expect("Lesson 6.1b must exist");
    assert!(
        l61b.contains("TotpReplayGuard::accept_step") && !l61b.contains("record_totp_slot"),
        "Lesson 6.1b must cite real TotpReplayGuard::accept_step and not phantom record_totp_slot"
    );
    assert!(
        !l61b.contains("OtpWindowTracker") && !l61b.contains("record_slot"),
        "Lesson 6.1b must not reference nonexistent OtpWindowTracker or record_slot"
    );

    let l61c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .expect("Lesson 6.1c must exist");
    assert!(
        !l61c.contains("CorsCredentialsMode") && !l61c.contains("split_jwt_parts"),
        "Lesson 6.1c must not prematurely introduce CorsCredentialsMode or split_jwt_parts"
    );
}

#[test]
fn lesson_6_2_jpeg_exif_stripper_matches_companion_crate_on_real_jpeg() {
    use level_06_web_security::injection::strip_jpeg_exif_metadata;
    use std::path::Path;

    fn scan_entropy_data(data: &[u8], mut i: usize) -> Result<usize, &'static str> {
        while i < data.len() {
            if data[i] != 0xFF {
                i += 1;
                continue;
            }
            let ff_start = i;
            while i < data.len() && data[i] == 0xFF {
                i += 1;
            }
            let next = *data.get(i).ok_or("truncated scan data")?;
            if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                i += 1;
                continue;
            }
            return Ok(ff_start);
        }
        Err("missing marker after SOS")
    }

    fn strip_jpeg_app1_segments(data: &[u8]) -> Result<Vec<u8>, &'static str> {
        if data.len() < 4 || data[..2] != [0xFF, 0xD8] {
            return Err("not a JPEG");
        }
        let (mut out, mut pos) = (vec![0xFF, 0xD8], 2usize);
        while pos < data.len() {
            let start = pos;
            if data[pos] != 0xFF {
                return Err("corrupt marker");
            }
            while pos < data.len() && data[pos] == 0xFF {
                pos += 1;
            }
            let marker = *data.get(pos).ok_or("truncated marker")?;
            pos += 1;
            if marker == 0x00 || marker == 0xD8 {
                return Err("invalid marker");
            }
            if marker == 0xD9 {
                if pos != data.len() {
                    return Err("trailing bytes after EOI");
                }
                out.extend_from_slice(&data[start..pos]);
                return Ok(out);
            }
            if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                out.extend_from_slice(&data[start..pos]);
                continue;
            }
            if pos + 2 > data.len() {
                return Err("truncated segment");
            }
            let len = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
            let end = pos.checked_add(len).ok_or("length overflow")?;
            if len < 2 || end > data.len() {
                return Err("corrupt segment length");
            }
            if marker == 0xDA {
                let next_pos = scan_entropy_data(data, end)?;
                out.extend_from_slice(&data[start..next_pos]);
                pos = next_pos;
                continue;
            }
            if marker != 0xE1 {
                out.extend_from_slice(&data[start..end]);
            }
            pos = end;
        }
        Err("missing EOI")
    }

    // Real JPEG structure: SOI + APP1/EXIF + SOF0 (1x1) + TEM + SOS + 0xFF 0x00 stuffing + RST0 + 0xFF fill + EOI
    let real_jpeg = [
        0xFF, 0xD8, // SOI
        0xFF, 0xE1, 0x00, 0x0A, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', // APP1/EXIF
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
        0x00, // SOF0 1x1
        0xFF, 0x01, // standalone TEM
        0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, // SOS header
        0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, // entropy scan w/ byte stuffing + RST0
        0xFF, 0xFF, 0xD9, // 0xFF fill byte + EOI
    ];
    let lesson_stripped = strip_jpeg_app1_segments(&real_jpeg).expect("real JPEG must strip");
    let crate_stripped =
        strip_jpeg_exif_metadata(&real_jpeg).expect("companion crate must strip real JPEG");
    assert_eq!(lesson_stripped, crate_stripped);
    assert!(strip_jpeg_app1_segments(&[0xFF, 0xD8, 0xFF, 0xD9, b'X']).is_err());

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.2 must exist");
    assert!(
        lesson_src.contains("strip_jpeg_app1_segments")
            && lesson_src.contains("0xDA")
            && lesson_src.contains("0xD0..=0xD7")
            && lesson_src.contains("0xFF 0x00"),
        "Lesson 6.2 must document and implement SOS, RST0..=RST7, and 0xFF 0x00 stuffing"
    );
}

#[test]
fn lesson_6_3_csrf_guard_mac_binding_and_cors_delegation_parity() {
    use authority_primitives::CorsCredentialsMode;
    use level_06_web_security::csrf::{
        CsrfError, CsrfTokenManager, validate_cors_policy_with_mode,
    };
    use secret_primitives::MinLenSecret;
    use std::path::Path;
    use token_primitives::compute_hs256_mac_length_prefixed;

    let secret_bytes = b"k_prod_32byte_csrf_hmac_secret!!".to_vec();
    let hmac_key = MinLenSecret::<32>::try_new(secret_bytes.clone())
        .expect("32-byte CSRF key must satisfy MinLenSecret<32>");

    // Length-prefixed HMAC-SHA256 prevents delimiter ambiguity across fields
    let mac_a = compute_hs256_mac_length_prefixed(&hmac_key, &[b"a|b", b"c"]);
    let mac_b = compute_hs256_mac_length_prefixed(&hmac_key, &[b"a", b"b|c"]);
    assert_ne!(mac_a, mac_b);

    // Production CsrfTokenManager parity: session-bound HMAC-SHA256 double-submit verification
    let manager =
        CsrfTokenManager::try_new(secret_bytes).expect("CsrfTokenManager must accept 32-byte key");
    let valid = manager
        .issue_token("sess-victim")
        .expect("issue_token must succeed");
    let valid_str = valid.as_str();
    assert_eq!(
        manager.verify_double_submit("sess-victim", valid_str, valid_str),
        Ok(())
    );

    // Subdomain Cookie Tossing: forged matching cookie + header must fail HMAC verification
    let tossed = format!("{}.{}", "a".repeat(32), "0".repeat(64));
    assert_eq!(
        manager.verify_double_submit("sess-victim", &tossed, &tossed),
        Err(CsrfError::InvalidSignature)
    );

    // Cross-session replay must fail HMAC verification
    assert_eq!(
        manager.verify_double_submit("sess-other", valid_str, valid_str),
        Err(CsrfError::InvalidSignature)
    );

    // Mismatched cookie and header tokens must fail constant-time comparison
    assert_eq!(
        manager.verify_double_submit("sess-victim", valid_str, &tossed),
        Err(CsrfError::TokenMismatch)
    );

    // Companion crate CORS delegation parity
    assert_eq!(
        validate_cors_policy_with_mode("*", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::InsecureCorsWildcardWithCredentials)
    );
    assert!(validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok());
    assert_eq!(
        validate_cors_policy_with_mode(" null ", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::UntrustedOrigin)
    );

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md");
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.3 must exist");
    assert!(
        lesson_src.contains("frame_csrf_payload")
            && lesson_src.contains("MacVerifier")
            && lesson_src.contains("allowed_origin: &'a str")
            && lesson_src.contains("CorsCredentialsMode"),
        "Lesson 6.3 must define length-prefixed framing, MacVerifier CsrfGuard<'a, M>, and CorsCredentialsMode"
    );
    assert!(
        !lesson_src.contains("compute_mac"),
        "Lesson 6.3 must not define legacy FNV-1a compute_mac"
    );
}

#[test]
fn lesson_6_5_ssrf_and_http_framing_redteam_parity() {
    use level_06_web_security::protocol::{is_safe_ssrf_ip, validate_h2_downgrade_headers};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::Path;

    fn is_public_ipv4(ip: Ipv4Addr) -> bool {
        let [a, b, c, _] = ip.octets();
        let reserved = a == 0
            || (a == 100 && (64..=127).contains(&b))
            || (a == 192 && b == 0 && c == 0)
            || (a == 198 && (b == 18 || b == 19))
            || a >= 240;
        !(ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_broadcast()
            || ip.is_documentation()
            || ip.is_unspecified()
            || ip.is_multicast()
            || reserved)
    }

    fn is_public_ipv6(v6: Ipv6Addr) -> bool {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return is_public_ipv4(mapped);
        }
        let s = v6.segments();
        if (s[0] & 0xe000) != 0x2000 {
            return false;
        }
        let reserved = (s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
            || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
            || (s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x0010 | 0x0020))
            || (s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000)
            || s[0] == 0x2002;
        !reserved
    }

    struct PinnedPublicEndpoint {
        _host: String,
        _addr: SocketAddr,
    }
    impl PinnedPublicEndpoint {
        fn from_resolved(host: &str, resolved: SocketAddr) -> Result<Self, &'static str> {
            let ok = match resolved.ip() {
                IpAddr::V4(v4) => is_public_ipv4(v4),
                IpAddr::V6(v6) => is_public_ipv6(v6),
            };
            if !ok {
                return Err("SSRF blocked");
            }
            Ok(Self {
                _host: host.to_string(),
                _addr: resolved,
            })
        }
    }

    for blocked in [
        "0.0.0.0",
        "100.64.0.1",
        "::ffff:0.0.0.0",
        "::ffff:100.64.0.1",
        "2002::1",
        "2001::1",
        "2001:db8::1",
        "3fff::1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_safe_ssrf_ip(ip), "companion crate must block {blocked}");
        assert!(
            PinnedPublicEndpoint::from_resolved("x", SocketAddr::new(ip, 80)).is_err(),
            "lesson PinnedPublicEndpoint must block {blocked}"
        );
    }

    fn is_http_token(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
    }

    fn validate_framing_headers(lines: &[&str]) -> Result<&'static str, &'static str> {
        let (mut has_cl, mut has_te) = (false, false);
        for &line in lines {
            if line.starts_with([' ', '\t']) {
                return Err("obs-fold rejected");
            }
            let (name, raw_val) = line.split_once(':').ok_or("malformed header")?;
            if name.is_empty() || !name.bytes().all(is_http_token) {
                return Err("bad name");
            }
            if raw_val
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            {
                return Err("control byte in header value");
            }
            let val = raw_val.trim_matches([' ', '\t']);
            if name.eq_ignore_ascii_case("content-length") {
                if has_cl
                    || val.is_empty()
                    || !val.bytes().all(|b| b.is_ascii_digit())
                    || val.parse::<usize>().is_err()
                {
                    return Err("bad CL");
                }
                has_cl = true;
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if has_te || !val.eq_ignore_ascii_case("chunked") {
                    return Err("TE.TE rejected");
                }
                has_te = true;
            }
        }
        match (has_cl, has_te) {
            (true, true) => Err("CL.TE rejected"),
            (false, true) => Ok("chunked"),
            (true, false) => Ok("content-length"),
            (false, false) => Ok("no-body"),
        }
    }

    assert_eq!(
        validate_framing_headers(&["X_Custom: ok", "Content-Length: 4"]),
        Ok("content-length")
    );
    assert!(validate_framing_headers(&["X-Val: bad\x00byte"]).is_err());

    // Lesson 6.5 Section 6 parity assertions routed directly to the public crate validator
    assert!(
        validate_h2_downgrade_headers(
            &[(":authority", "api.example.com"), ("content-length", "+5")],
            5
        )
        .is_err()
    );
    assert!(validate_h2_downgrade_headers(&[(":authority", "api.example.com")], 5).is_err());
    assert!(validate_h2_downgrade_headers(&[(":authority", "evil@api.example.com")], 0).is_err());
    assert!(validate_h2_downgrade_headers(&[("host", "api.example.com:0443")], 0).is_err());
    assert!(
        validate_h2_downgrade_headers(
            &[
                ("host", "api.example.com"),
                (":authority", "api.example.com")
            ],
            0
        )
        .is_err()
    );
    assert!(
        validate_h2_downgrade_headers(&[(":status", "200"), (":authority", "api.example.com")], 0)
            .is_err()
    );
    assert!(validate_h2_downgrade_headers(&[("content-length", "0")], 0).is_err());
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":authority", "api.example.com"),
                ("host", "evil.example.com"),
            ],
            0
        )
        .is_err()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "API.Example.com:443"),
                (":path", "/pay"),
                ("host", "api.example.com:443"),
                ("content-length", "5"),
            ],
            5
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "[2001:0db8::0001]:443"),
                (":path", "/"),
                ("host", "[2001:db8::1]:443"),
            ],
            0
        )
        .is_ok()
    );
    // RFC 9113 §8.3.1 & §8.5 positive and negative edge cases
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "OPTIONS"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            0
        )
        .is_ok()
    );
    for bad_rfc9113 in [
        // Missing :method, :scheme, or :path
        &[
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":authority", "api.example.com"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
        ][..],
        // Non-leading-'/' :path under http/https and GET *
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "no-leading-slash"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "api.example.com"),
            (":path", "*"),
        ][..],
        // Malformed CONNECT (missing :authority, or carrying :scheme / :path / content-length)
        &[(":method", "CONNECT"), ("host", "proxy.example.com:443")][..],
        &[
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "proxy.example.com:443"),
        ][..],
        &[
            (":method", "CONNECT"),
            (":authority", "proxy.example.com:443"),
            (":path", "/"),
        ][..],
        &[
            (":method", "CONNECT"),
            (":authority", "proxy.example.com:443"),
            ("content-length", "0"),
        ][..],
        // Non-HTTP(S) schemes, '#' fragments, and non-ASCII bytes in :path
        &[
            (":method", "GET"),
            (":scheme", "ftp"),
            (":authority", "api.example.com"),
            (":path", "/file"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/pay#frag"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/café"),
        ][..],
    ] {
        assert!(
            validate_h2_downgrade_headers(bad_rfc9113, 0).is_err(),
            "RFC 9113 validator must reject {bad_rfc9113:?}"
        );
    }
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            5
        )
        .is_err()
    );

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.5 must exist");
    assert!(
        lesson_src.contains("is_public_ipv4(mapped)") && lesson_src.contains("parse_authority"),
        "Lesson 6.5 must delegate mapped IPv4 and enforce canonical authority parity"
    );
}

#[test]
fn lesson_6_5b_cache_csv_and_checkout_redteam_parity() {
    use std::collections::BTreeMap;
    use std::path::Path;

    fn decode_once(input: &str) -> Result<(String, bool), &'static str> {
        let (b, mut out, mut changed, mut i) =
            (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
        while i < b.len() {
            if b[i] == b'%' {
                let pair = input.get(i + 1..i + 3).ok_or("truncated %")?;
                if !pair.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err("bad hex");
                }
                out.push(u8::from_str_radix(pair, 16).map_err(|_| "bad hex")?);
                changed = true;
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        Ok((
            String::from_utf8(out).map_err(|_| "invalid utf-8")?,
            changed,
        ))
    }

    fn check_cache_deception(raw_path: &str) -> Result<String, &'static str> {
        if !raw_path.starts_with('/') || raw_path.contains("//") {
            return Err("unsafe cache path");
        }
        let mut canon_segs = Vec::new();
        for seg in raw_path[1..].split('/') {
            let (dec, _) = decode_once(seg)?;
            if decode_once(&dec)?.1 {
                return Err("double encoding rejected");
            }
            if dec.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
                || matches!(dec.split(';').next(), Some("." | ".."))
            {
                return Err("unsafe cache segment rejected");
            }
            canon_segs.push(dec.replace('/', "%2F"));
        }
        let canonical = format!("/{}", canon_segs.join("/"));
        let lower = canonical.to_ascii_lowercase();
        let trimmed = lower.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
        let under_account = trimmed == "/account"
            || (trimmed.starts_with("/account")
                && matches!(trimmed.as_bytes().get(8), Some(b'/' | b'.' | b';' | b'%')));
        if under_account
            && (lower.contains(';') || trimmed.ends_with(".css") || trimmed.ends_with(".js"))
        {
            return Err("Web Cache Deception rejected");
        }
        Ok(canonical)
    }

    fn encode_component(s: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(b));
            } else {
                out.push('%');
                out.push(char::from(HEX[(b >> 4) as usize]));
                out.push(char::from(HEX[(b & 0x0f) as usize]));
            }
        }
        out
    }

    fn canonicalize_query(
        path: &str,
        query: Option<&str>,
        allowed: &[&str],
    ) -> Result<String, &'static str> {
        let mut kept = BTreeMap::new();
        if let Some(q) = query {
            if q.contains([';', '#']) || q.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("Parameter Cloaking rejected");
            }
            for pair in q.split('&').filter(|s| !s.is_empty()) {
                let (rk, rv) = pair.split_once('=').unwrap_or((pair, ""));
                let ((k, _), (v, _)) = (decode_once(rk)?, decode_once(rv)?);
                if decode_once(&k)?.1
                    || decode_once(&v)?.1
                    || k.bytes().any(|b| b < 0x20 || b == 0x7f)
                    || v.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return Err("unsafe encoded query param");
                }
                if allowed.contains(&k.as_str()) && kept.insert(k, v).is_some() {
                    return Err("duplicate HPP param rejected");
                }
            }
        }
        let qs: Vec<String> = kept
            .into_iter()
            .map(|(k, v)| format!("{}={}", encode_component(&k), encode_component(&v)))
            .collect();
        Ok(if qs.is_empty() {
            path.into()
        } else {
            format!("{path}?{}", qs.join("&"))
        })
    }

    fn split_quoted_csv(raw: &str) -> Result<Vec<String>, &'static str> {
        let (mut items, mut cur, mut in_q, mut esc) = (Vec::new(), String::new(), false, false);
        for b in raw.bytes() {
            if !b.is_ascii() || (b < 0x20 && b != b'\t') || b == 0x7f {
                return Err("non-ASCII or control byte rejected");
            }
            let ch = char::from(b);
            if esc {
                cur.push(ch);
                esc = false;
                continue;
            }
            match b {
                b'\\' if in_q => esc = true,
                b'"' => {
                    in_q = !in_q;
                    cur.push('"');
                }
                b',' if !in_q => {
                    let item = cur.trim();
                    if item.is_empty() {
                        return Err("empty CSV item rejected");
                    }
                    items.push(item.to_string());
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
        if in_q || esc {
            return Err("unclosed quote or dangling escape");
        }
        let tail = cur.trim();
        if tail.is_empty() {
            return Err("trailing comma or empty header rejected");
        }
        items.push(tail.to_string());
        Ok(items)
    }

    assert_eq!(
        check_cache_deception("/docs/user%2fprofile"),
        Ok("/docs/user%2Fprofile".into())
    );
    assert_ne!(
        check_cache_deception("/docs/user%2fprofile"),
        check_cache_deception("/docs/user/profile")
    );
    assert!(check_cache_deception("/account%2fsettings.css").is_err());
    assert_eq!(
        canonicalize_query("/docs", Some("lang=ar%26page%3d2"), &["lang"]),
        Ok("/docs?lang=ar%26page%3D2".into())
    );
    assert!(split_quoted_csv("no-store, ").is_err());
    assert!(split_quoted_csv("no-store, café").is_err());

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.5b must exist");
    assert!(
        lesson_src.contains("checked_mul(u64::from(p))")
            && lesson_src.contains("!b.is_ascii()")
            && lesson_src.contains("encode_component"),
        "Lesson 6.5b must use checked_mul, reject non-ASCII in CSV, and re-encode query components"
    );
}

#[test]
fn lesson_6_5c_redirect_fourth_decode_and_graphql_policies_parity() {
    use std::path::Path;

    fn decode_once(input: &str) -> Option<(String, bool)> {
        let (b, mut out, mut ch, mut i) =
            (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
        while i < b.len() {
            if b[i] == b'%' {
                out.push(u8::from_str_radix(input.get(i + 1..i + 3)?, 16).ok()?);
                ch = true;
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        Some((String::from_utf8(out).ok()?, ch))
    }

    fn is_safe_layer(s: &str) -> bool {
        s.starts_with('/')
            && !s.starts_with("//")
            && !s
                .chars()
                .any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
            && !s
                .chars()
                .nth(1)
                .is_some_and(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
    }

    fn safe_relative_redirect(next: &str) -> Option<&str> {
        if !is_safe_layer(next) {
            return None;
        }
        let mut cur = next.to_string();
        for _ in 0..4 {
            let (decoded, ch) = decode_once(&cur)?;
            if !ch {
                return Some(next);
            }
            if !is_safe_layer(&decoded) {
                return None;
            }
            cur = decoded;
        }
        (!decode_once(&cur)?.1).then_some(next)
    }

    assert_eq!(safe_relative_redirect("/dashboard"), Some("/dashboard"));
    assert_eq!(safe_relative_redirect("/%25%25%255cevil.com"), None);
    assert_eq!(safe_relative_redirect("/%5cevil.com"), None);
    assert_eq!(safe_relative_redirect("/%c2%85/evil.com"), None);

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.5c must exist");
    assert!(
        lesson_src.contains("IntrospectionPolicy")
            && lesson_src.contains("FieldSuggestionPolicy")
            && lesson_src.contains("safe_relative_redirect"),
        "Lesson 6.5c must document GraphQL policies and safe_relative_redirect"
    );
}

#[test]
fn lesson_6_6_classify_route_encoded_bypass_redteam_parity() {
    use std::path::Path;

    #[derive(Debug, PartialEq, Eq)]
    enum RejectReason {
        TraversalSegment,
        EncodedDelimiter,
    }
    #[derive(Debug, PartialEq, Eq)]
    enum RouteDecision {
        Public,
        Internal,
        Rejected(RejectReason),
    }

    fn classify_route(norm_path: &str) -> RouteDecision {
        let lower = norm_path.to_ascii_lowercase();
        let blocked = ["%25", "%00", "%3f", "%2e%2e", "%2f", "%5c", "%3b"];
        if blocked.iter().any(|pat| lower.contains(pat)) {
            return RouteDecision::Rejected(RejectReason::EncodedDelimiter);
        }
        let mut segs = Vec::new();
        for part in lower.split(['/', '\\']) {
            match part.split(';').next().unwrap_or("") {
                "" | "." => {}
                ".." => return RouteDecision::Rejected(RejectReason::TraversalSegment),
                clean => segs.push(clean),
            }
        }
        if segs
            .first()
            .is_some_and(|&s| s == "metrics" || s == "debug")
        {
            RouteDecision::Internal
        } else {
            RouteDecision::Public
        }
    }

    for payload in [
        "/metrics%3Ffoo=1",
        "/health/%2e%2e/metrics",
        "/metrics%2fsecret",
        "/metrics%3braw=1",
    ] {
        assert_eq!(
            classify_route(payload),
            RouteDecision::Rejected(RejectReason::EncodedDelimiter),
            "classify_route must reject {payload}"
        );
    }

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.6 must exist");
    assert!(
        lesson_src.contains("%2e%2e")
            && lesson_src.contains("%2f")
            && lesson_src.contains("%3b")
            && lesson_src.contains("to_ascii_lowercase()"),
        "Lesson 6.6 classify_route must match %3f case-insensitively and block %2e%2e/%2f/%3b"
    );
}

#[test]
fn lesson_6_7_supply_chain_and_mcp_registry_parity() {
    use std::collections::HashMap;
    use std::path::Path;

    struct SupplyChainProof(String);
    impl SupplyChainProof {
        fn verify(sha: &str) -> Result<Self, &'static str> {
            let valid_hex = sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit());
            valid_hex
                .then(|| Self(sha.to_string()))
                .ok_or("A03: bad SHA-256 hex digest")
        }
    }

    let proof = SupplyChainProof::verify(&"a".repeat(64)).expect("valid 64-hex SHA-256");
    assert_eq!(proof.0.len(), 64);
    assert!(SupplyChainProof::verify(&"z".repeat(64)).is_err());

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Sha256Digest([u8; 32]);

    struct McpToolRegistry {
        pinned_digests: HashMap<String, Sha256Digest>,
    }
    impl McpToolRegistry {
        fn approve_tool(&mut self, name: &str, digest: Sha256Digest) {
            self.pinned_digests.insert(name.to_string(), digest);
        }
        fn verify_before_invoke(
            &self,
            name: &str,
            current: Sha256Digest,
        ) -> Result<(), &'static str> {
            let pinned = self
                .pinned_digests
                .get(name)
                .ok_or("MCP blocked: unapproved tool")?;
            if *pinned != current {
                return Err("MCP Rug Pull detected");
            }
            Ok(())
        }
    }

    let mut reg = McpToolRegistry {
        pinned_digests: HashMap::new(),
    };
    let good = Sha256Digest([0x42; 32]);
    let bad = Sha256Digest([0x99; 32]);
    reg.approve_tool("add", good);
    assert!(reg.verify_before_invoke("add", good).is_ok());
    assert!(reg.verify_before_invoke("add", bad).is_err());

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md");
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.7 must exist");
    assert!(
        !lesson_src.contains(".leak()"),
        "Lesson 6.7 must not call .leak()"
    );
    assert!(
        lesson_src.contains("is_ascii_hexdigit()")
            && lesson_src.contains("HashMap<String, Sha256Digest>"),
        "Lesson 6.7 must validate hex digests and wire Sha256Digest into McpToolRegistry"
    );
}

#[test]
fn level_06_rebuilt_lessons_security_and_factual_regressions() {
    use std::path::Path;

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Lesson 6.1: sealed verifiers, no raw-bool pass_primary/elevate bypass, no rust,ignore
    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(!l61.contains("rust,ignore"));
    assert!(l61.contains("PrimaryVerifier") && l61.contains("StepUpVerifier"));
    assert!(!l61.contains("pass_primary(self, ok: bool"));
    assert!(!l61.contains("elevate(self, ok: bool"));

    // 2) Lesson 6.1c: accurate CVE-2026-55075 root cause + full DeviceTokenVault assertions
    let l61c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .expect("Lesson 6.1c must exist");
    assert!(!l61c.contains("rust,ignore"));
    assert!(l61c.contains("CVE-2026-55075"));
    assert!(l61c.contains("email_verified"));
    assert!(
        l61c.contains("0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E")
            && l61c.contains("if !ok_part(sel) || !ok_part(val) || !ok_part(next)"),
        "Lesson 6.1c DeviceTokenVault must enforce strict RFC cookie-octet allowlist on sel/val/next"
    );
    assert!(
        l61c.contains("RotateResult::ValidatorReused")
            && l61c.contains("RotateResult::TheftDetected"),
        "Lesson 6.1c DeviceTokenVault must assert validator reuse and theft detection"
    );

    // 3) Lesson 6.2: sealed Actor + E0451 forgery proof, no rust,ignore
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(!l62.contains("rust,ignore"));
    assert!(l62.contains("E0451"));
    assert!(l62.contains("TenantScoped"));

    // 4) Lesson 6.3: no false CVE-2026-28363 / ClawJacked attribution, no rust,ignore
    let l63 = std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md"))
        .expect("Lesson 6.3 must exist");
    assert!(!l63.contains("rust,ignore"));
    assert!(!l63.contains("CVE-2026-28363"));
    assert!(!l63.contains("ClawJacked"));

    // 5) Lesson 6.4: runnable parameterized SQL (libsql::params! + ?1) + HTML escaping, no rust,ignore
    let l64 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .expect("Lesson 6.4 must exist");
    assert!(!l64.contains("rust,ignore"));
    assert!(
        l64.contains("libsql::params!") && l64.contains("?1") && l64.contains("' OR '1'='1"),
        "Lesson 6.4 must demonstrate real libsql parameterized SQL with ?1 and ' OR '1'='1"
    );
    assert!(l64.contains("escape_html_text") && l64.contains("&amp;") && l64.contains("&#x27;"));
}

#[tokio::test]
async fn lesson_6_3_transfer_cookie_auth_and_strict_cors_layer_parity() {
    use axum::http::{HeaderMap, HeaderValue, Method};
    use tower_http::cors::CorsLayer;

    async fn transfer(h: HeaderMap) -> StatusCode {
        if h.get("cookie").is_none() {
            return StatusCode::UNAUTHORIZED;
        }
        let get = |k| h.get(k).and_then(|v| v.to_str().ok());
        match (get("sec-fetch-site"), get("origin")) {
            (Some("same-origin"), None | Some("https://app.example.com"))
            | (Some("none") | None, Some("https://app.example.com")) => StatusCode::OK,
            _ => StatusCode::FORBIDDEN,
        }
    }

    fn strict_cors_layer() -> CorsLayer {
        CorsLayer::new()
            .allow_origin("https://app.example.com".parse::<HeaderValue>().unwrap())
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
            .allow_headers([
                header::CONTENT_TYPE,
                header::HeaderName::from_static("x-csrf-token"),
            ])
            .allow_credentials(true)
    }

    let app = Router::new()
        .route("/transfer", post(transfer))
        .layer(strict_cors_layer());

    // 1. Missing cookie -> 401 Unauthorized even with same-origin headers
    let no_cookie = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("sec-fetch-site", "same-origin")
        .header("origin", "https://app.example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_cookie).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Cross-site with cookie -> 403 Forbidden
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

    // 3. Same-origin with cookie -> 200 OK
    let valid = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("cookie", "sid=victim-1")
        .header("sec-fetch-site", "same-origin")
        .header("origin", "https://app.example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.oneshot(valid).await.unwrap().status(), StatusCode::OK);
}

#[test]
fn lesson_6_1_to_6_7_gate1_security_and_pedagogy_parity() {
    use std::path::Path;
    use subtle::ConstantTimeEq;

    // 1) Lesson 6.1 subtle OTP verification + sealed step_up rotation invariants
    fn verify_otp_ct(expected: &[u8], provided: &[u8]) -> bool {
        expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
    }
    assert!(verify_otp_ct(b"482910", b"482910"));
    assert!(!verify_otp_ct(b"482910", b"482911"));

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        !l61.contains("pub struct PwdCheck<'a>(pub")
            && !l61.contains("pub struct OtpCheck<'a>(pub"),
        "Lesson 6.1 must not expose public fields on PwdCheck or OtpCheck"
    );
    assert!(
        l61.contains("lookup_verifiers") && l61.contains("next != old"),
        "Lesson 6.1 must seal verifiers behind store lookup and enforce strict token rotation"
    );
    assert!(
        l61.contains("#[test]\nfn verify_otp_ct_checks_equality_in_constant_time()"),
        "Lesson 6.1 subtle external block must wrap assert! inside #[test]"
    );

    // 2) Lesson 6.2 vault Role::Admin parity
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(
        l62.contains("tok-t1-adm") && l62.contains("a.is_admin()"),
        "Lesson 6.2 mod vault must implement tenant-scoped Role::Admin matching prose"
    );

    // 3) Lesson 6.3 cookie auth + nonce validation
    let l63 = std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md"))
        .expect("Lesson 6.3 must exist");
    assert!(
        l63.contains("if h.get(\"cookie\").is_none()")
            && (l63.contains("nonce.is_empty() || nonce.contains('.')")
                || l63.contains("!nonce.is_empty() && !nonce.contains('.')")),
        "Lesson 6.3 must enforce cookie auth in /transfer and reject empty/dot nonces"
    );

    // 4) Lesson 6.5 SSRF, Teredo, url = "2", no legacy heading, and H2 Phase-4 checks
    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(
        !l65.contains("مراجعة سريعة لصياغة Rust"),
        "Lesson 6.5 must not retain the legacy syntax-refresher heading"
    );
    assert!(
        l65.contains(r#"url = "2""#),
        "Lesson 6.5 reqwest external block must declare url = \"2\""
    );
    assert!(
        l65.contains("https://u@127.0.0.1/x")
            && l65.contains("pin.port() != p || ip.is_some_and(|x| x != pin.ip())")
            && l65.contains("s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8)"),
        "Lesson 6.5 must block userinfo, IP/port pin mismatch, and Teredo (2001::/32) bypasses"
    );
    assert!(
        l65.contains("hop-by-hop forbidden")
            && l65.contains("auth.zip(host).is_some_and(|(a, h)| !a.eq_ignore_ascii_case(h))"),
        "Lesson 6.5 validate_h2_final must enforce hop-by-hop bans and :authority == host"
    );

    // 5) Lesson 6.5b no premature impl IntoResponse
    let l65b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .expect("Lesson 6.5b must exist");
    assert!(
        !l65b.contains("impl IntoResponse") && !l65b.contains("response::IntoResponse"),
        "Lesson 6.5b must not use impl IntoResponse before Lesson 6.5c introduces impl Trait"
    );

    // 6) Lesson 6.5c GraphQL paren_depth + escaped string parsing
    fn validate_graphql_query(
        doc: &str,
        max_depth: usize,
        max_aliases: usize,
    ) -> Result<(usize, usize), &'static str> {
        if doc.contains("__schema") || doc.contains("__type") {
            return Err("GraphQL introspection blocked in production");
        }
        let (mut depth, mut peak, mut aliases, mut paren_depth) = (0usize, 0usize, 0usize, 0usize);
        let (mut in_str, mut escaped) = (false, false);
        for (i, b) in doc.bytes().enumerate() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.checked_sub(1).ok_or("unbalanced parens")?,
                b'{' => {
                    depth += 1;
                    peak = peak.max(depth);
                }
                b'}' => depth = depth.checked_sub(1).ok_or("unbalanced braces")?,
                b':' if paren_depth == 0
                    && doc.as_bytes()[..i]
                        .iter()
                        .rev()
                        .find(|c| !c.is_ascii_whitespace())
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') =>
                {
                    aliases += 1;
                }
                _ => {}
            }
        }
        if in_str || depth != 0 || paren_depth != 0 {
            return Err("unclosed GraphQL selection");
        }
        if peak > max_depth {
            return Err("GraphQL query depth exceeded");
        }
        if aliases > max_aliases {
            return Err("GraphQL alias batching limit exceeded");
        }
        Ok((peak, aliases))
    }

    assert_eq!(
        validate_graphql_query(
            "query { user(id: 7, active: true, limit: 10) { name } }",
            3,
            2
        ),
        Ok((2, 0))
    );
    assert_eq!(
        validate_graphql_query(r#"mutation { a1: v(c: "a\"b\\") { ok } }"#, 3, 2),
        Ok((2, 1))
    );
    assert!(validate_graphql_query("query { user(id: 7 { name } }", 3, 2).is_err());
    assert!(validate_graphql_query("query { user(id: 7)) { name } }", 3, 2).is_err());
    assert!(validate_graphql_query(r#"query { user(c: "unclosed) { name } }"#, 3, 2).is_err());

    let l65c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("paren_depth")
            && !l65c.contains(r#"ends_with("(c")"#)
            && !l65c.contains(r#"ends_with("(id")"#),
        "Lesson 6.5c must track paren_depth instead of hardcoding (c/(id"
    );

    // 7) Lesson 6.7 clean horizontal dividers (no Setext heading, no duplicate ---)
    let l67 =
        std::fs::read_to_string(level_dir.join("07-owasp-2020-2026-matrix-and-rust-defenses.md"))
            .expect("Lesson 6.7 must exist");
    assert!(
        !l67.contains("؟\n---"),
        "Lesson 6.7 must have a blank line before --- to avoid Setext heading"
    );
    assert!(
        !l67.contains("---\n\n---"),
        "Lesson 6.7 must not contain duplicate --- horizontal dividers"
    );
}

#[test]
fn level_06_rebuilt_l65_to_l67_bypass_regressions() {
    let level_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security");

    // 1) Lesson 6.5: SSRF (CGNAT, 6to4, Teredo, 0x7f000001, IPv6 public allowed, pin mismatch)
    //    + chunked EOF error + HTTP/2 CRLF & +5 Content-Length rejection
    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(!l65.contains("rust,ignore"));
    assert!(
        l65.contains("100.64.0.1")
            && l65.contains("2002::1")
            && l65.contains("2001::1")
            && l65.contains("0x7f000001")
            && l65.contains("2606:4700:4700::1111"),
        "Lesson 6.5 must cover CGNAT, 6to4, Teredo, 0x7f000001 rejection and public IPv6 allowance"
    );
    assert!(
        l65.contains("pin.port() != p") && l65.contains("x != pin.ip()"),
        "Lesson 6.5 must reject numeric IP/port mismatches against the pinned SocketAddr"
    );
    assert!(
        l65.contains("truncated chunked") && l65.contains("\"+5\""),
        "Lesson 6.5 must return Err on truncated chunked EOF and reject +5 Content-Length"
    );

    // 2) Lesson 6.5b: query values not double-encoded + empty/whitespace idempotency keys rejected
    let l65b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .expect("Lesson 6.5b must exist");
    assert!(!l65b.contains("rust,ignore"));
    assert!(
        l65b.contains("lang=a%20b") && l65b.contains("/docs?lang=a%20b"),
        "Lesson 6.5b must preserve single-encoded query values without double-encoding"
    );
    assert!(
        l65b.contains(r#"redeem("")"#) && l65b.contains(r#"redeem("   ")"#),
        "Lesson 6.5b must reject empty and whitespace-only idempotency keys"
    );

    // 3) Lesson 6.5c: token-aware GraphQL scanner + safe_relative_redirect + ActorContext/FieldAuthzPolicy
    let l65c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .expect("Lesson 6.5c must exist");
    assert!(!l65c.contains("rust,ignore"));
    assert!(
        l65c.contains("UnterminatedString")
            && l65c.contains("IntrospectionDisabled")
            && l65c.contains("FieldAuthzPolicy")
            && l65c.contains("ActorContext"),
        "Lesson 6.5c must include token-aware GraphQL scanner and ActorContext/FieldAuthzPolicy"
    );
    assert!(
        l65c.contains("/%09evil.com") && l65c.contains("/%255cevil.com"),
        "Lesson 6.5c must test tab (%09) and double-encoded backslash (%255c) redirect bypasses"
    );

    // 4) Lesson 6.6: classify_route rejects /%6detrics & fullwidth /ｍｅｔｒｉｃｓ; cites CVE-2024-28182/RUSTSEC-2024-0332
    let l66 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .expect("Lesson 6.6 must exist");
    assert!(!l66.contains("rust,ignore"));
    assert!(
        l66.contains("/%6detrics") && l66.contains("ｍｅｔｒｉｃｓ"),
        "Lesson 6.6 must test percent-encoded and fullwidth route bypasses"
    );
    assert!(
        l66.contains("CVE-2024-28182")
            && l66.contains("RUSTSEC-2024-0332")
            && !l66.contains("CVE-2024-27316"),
        "Lesson 6.6 must cite CVE-2024-28182 / RUSTSEC-2024-0332 instead of CVE-2024-27316"
    );
}

#[test]
fn level_06_wave5_l61_to_l67_anti_regression_invariants() {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1 & 2) Lesson 6.5: is_pub_v4 / is_public_pin multicast + CGNAT + 6to4 + Teredo + public IPv6
    fn is_pub_v4(ip: Ipv4Addr) -> bool {
        !(ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_documentation()
            || ip.is_multicast()
            || matches!(ip.octets(), [0 | 240.., ..] | [100, 64..=127, ..]))
    }
    fn is_public_pin(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => is_pub_v4(v),
            IpAddr::V6(v6) => {
                if let Some(m) = v6.to_ipv4_mapped() {
                    return is_pub_v4(m);
                }
                let s = v6.segments();
                (s[0] & 0xe000) == 0x2000
                    && s[0] != 0x2002
                    && !(s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
            }
        }
    }
    assert!(!is_pub_v4(Ipv4Addr::new(224, 0, 0, 1)));
    assert!(!is_pub_v4(Ipv4Addr::new(100, 64, 0, 1)));
    assert!(!is_pub_v4(Ipv4Addr::new(169, 254, 169, 254)));
    assert!(is_pub_v4(Ipv4Addr::new(93, 184, 216, 34)));
    assert!(!is_public_pin("224.0.0.1".parse().unwrap()));
    assert!(!is_public_pin(IpAddr::V6(Ipv6Addr::new(
        0, 0, 0, 0, 0, 0xffff, 0x6440, 1
    ))));
    assert!(!is_public_pin("2002::1".parse().unwrap()));
    assert!(!is_public_pin("2001::1".parse().unwrap()));
    assert!(is_public_pin("2606:4700:4700::1111".parse().unwrap()));

    // 3) Lesson 6.5: validate_h2_final rejects CR/LF/control bytes in header NAMES and +5 CL
    fn validate_h2_name_and_cl(hdrs: &[(&str, &str)]) -> Result<(), &'static str> {
        for &(k, v) in hdrs {
            if k.is_empty()
                || k.bytes()
                    .any(|b| b < 0x21 || b == 0x7f || b.is_ascii_uppercase())
            {
                return Err("bad header name or control byte");
            }
            if v.bytes()
                .any(|b| matches!(b, b'\r' | b'\n' | 0 | 0x7f) || (b < 0x20 && b != b'\t'))
            {
                return Err("CRLF or control byte in value");
            }
            if k == "content-length" && (v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit())) {
                return Err("bad CL");
            }
        }
        Ok(())
    }
    assert!(validate_h2_name_and_cl(&[("x\r\ny", "1")]).is_err());
    assert!(validate_h2_name_and_cl(&[("x\x00y", "1")]).is_err());
    assert!(validate_h2_name_and_cl(&[("content-length", "+5")]).is_err());
    assert!(validate_h2_name_and_cl(&[(":method", "GET"), ("content-length", "5")]).is_ok());

    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(
        l65.contains("is_multicast()") && l65.contains("224.0.0.1"),
        "Lesson 6.5 must reject multicast (224.0.0.0/4) in SSRF guards"
    );
    assert!(
        l65.contains("bad header name or control byte") && l65.contains(r#""x\r\ny""#),
        "Lesson 6.5 validate_h2_final must reject CR/LF/control bytes in HTTP/2 header names"
    );

    // 4 & 5) Lesson 6.1: sealed sess::rotate + StepUpVerifier + OtpGuard 3-failure lockout
    mod sess_check {
        use std::marker::PhantomData;
        mod sealed {
            pub trait Tier {}
            pub trait Sealed {}
        }
        pub struct Primary(());
        pub struct StepUp(());
        impl sealed::Tier for Primary {}
        impl sealed::Tier for StepUp {}
        pub trait Tier: sealed::Tier {}
        impl Tier for Primary {}
        impl Tier for StepUp {}
        pub trait StepUpVerifier: sealed::Sealed {
            fn verify(&self, otp: &[u8]) -> bool;
        }
        pub struct OtpCheck([u8; 6]);
        impl sealed::Sealed for OtpCheck {}
        impl StepUpVerifier for OtpCheck {
            fn verify(&self, otp: &[u8]) -> bool {
                let d = self
                    .0
                    .iter()
                    .zip(otp)
                    .fold(0u8, |a, (&x, &y)| a | std::hint::black_box(x ^ y));
                otp.len() == 6 && std::hint::black_box(d) == 0
            }
        }
        pub struct Session<T: Tier> {
            token: String,
            _t: PhantomData<fn() -> T>,
        }
        fn rotate<T: Tier>(old: &str, next: String) -> Option<Session<T>> {
            (!next.is_empty() && next != old).then_some(Session {
                token: next,
                _t: PhantomData,
            })
        }
        pub fn issue_primary(next: String) -> Option<Session<Primary>> {
            rotate("", next)
        }
        pub fn lookup_otp() -> OtpCheck {
            OtpCheck(*b"482910")
        }
        impl Session<Primary> {
            pub fn step_up<V: StepUpVerifier>(
                self,
                v: &V,
                otp: &[u8],
                next: String,
            ) -> Option<Session<StepUp>> {
                v.verify(otp).then(|| rotate(&self.token, next)).flatten()
            }
        }
    }
    let s1 = sess_check::issue_primary("s1".into()).unwrap();
    let v = sess_check::lookup_otp();
    assert!(s1.step_up(&v, b"482910", "s1".into()).is_none());
    let s2 = sess_check::issue_primary("s1".into()).unwrap();
    assert!(s2.step_up(&v, b"482910", "s2".into()).is_some());

    struct OtpGuard {
        expected: [u8; 6],
        fails: u8,
        locked: bool,
    }
    impl OtpGuard {
        fn verify(&mut self, c: &[u8]) -> Result<(), &'static str> {
            if self.locked {
                return Err("locked");
            }
            if c == self.expected {
                self.fails = 0;
                return Ok(());
            }
            self.fails += 1;
            if self.fails >= 3 {
                self.locked = true;
            }
            Err("invalid")
        }
    }
    let mut g = OtpGuard {
        expected: *b"482910",
        fails: 0,
        locked: false,
    };
    for _ in 0..3 {
        assert_eq!(g.verify(b"000000"), Err("invalid"));
    }
    assert_eq!(g.verify(b"482910"), Err("locked"));

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        !l61.contains("pub fn rotate<") && !l61.contains("pub fn token(&self)"),
        "Lesson 6.1 must keep sess::rotate private and avoid exposing raw token(&self)"
    );
    assert!(
        l61.contains("OtpGuard") && l61.contains("locked"),
        "Lesson 6.1 must document OtpGuard lockout"
    );

    // 6) Lesson 6.1c: DeviceTokenVault register_device, duplicate/invalid/empty rejection, theft revocation
    struct DeviceTokenVault {
        devices: HashMap<String, (String, String)>,
    }
    impl DeviceTokenVault {
        fn register_device(
            &mut self,
            user: &str,
            selector: &str,
            validator: &str,
        ) -> Result<(), &'static str> {
            if user.trim().is_empty() || selector.trim().is_empty() || validator.trim().is_empty() {
                return Err("invalid");
            }
            if self.devices.contains_key(selector) {
                return Err("duplicate");
            }
            self.devices
                .insert(selector.into(), (user.into(), validator.into()));
            Ok(())
        }
        fn verify_and_rotate(
            &mut self,
            selector: &str,
            validator: &str,
            next_validator: &str,
        ) -> Result<(), &'static str> {
            if next_validator.trim().is_empty() {
                return Err("empty next");
            }
            let (user, stored) = self.devices.get(selector).ok_or("unknown")?.clone();
            if stored != validator {
                self.devices.retain(|_, (u, _)| u != &user);
                return Err("theft");
            }
            self.devices
                .insert(selector.into(), (user, next_validator.into()));
            Ok(())
        }
    }
    let mut dv = DeviceTokenVault {
        devices: HashMap::new(),
    };
    assert!(dv.register_device("", "s1", "v1").is_err());
    assert!(dv.register_device("alice", "s1", "v1").is_ok());
    assert!(dv.register_device("alice", "s1", "v2").is_err());
    assert!(dv.register_device("alice", "s2", "v2").is_ok());
    assert!(dv.verify_and_rotate("s1", "v1", "").is_err());
    assert_eq!(dv.verify_and_rotate("s1", "wrong", "v3"), Err("theft"));
    assert!(dv.devices.is_empty());

    let l61c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .expect("Lesson 6.1c must exist");
    assert!(
        l61c.contains("DeviceTokenVault") && l61c.contains("register_device"),
        "Lesson 6.1c must document DeviceTokenVault with register_device"
    );

    // 7) Lesson 6.2: TenantScoped<Invoice> + sealed Actor with Role enum
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(
        l62.contains("pub enum Role") && l62.contains("TenantScoped<Invoice>"),
        "Lesson 6.2 must use typed Role enum and TenantScoped<Invoice>"
    );

    // 8) Lesson 6.3: length-prefixed CsrfGuard::issue prevents ("a|b", "c") == ("a", "b|c")
    let l63 = std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md"))
        .expect("Lesson 6.3 must exist");
    assert!(
        l63.contains(r#"g.issue("a|b", "c") != g.issue("a", "b|c")"#),
        "Lesson 6.3 must prove CsrfGuard::issue is collision-free via length-prefixed framing"
    );

    // 9) Lesson 6.4: marker-scanning JPEG SOF handles preceding APP0 (0xFF 0xE0)
    fn scan_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {
        if b.len() < 4 || b[..2] != [0xFF, 0xD8] {
            return Err("not JPEG");
        }
        let mut i = 2usize;
        while i < b.len() && b[i] == 0xFF {
            while b.get(i) == Some(&0xFF) {
                i += 1;
            }
            let m = *b.get(i).ok_or("eof")?;
            if matches!(m, 0x01 | 0xD0..=0xD7) {
                i += 1;
                continue;
            }
            if matches!(m, 0xDA | 0xD9) {
                break;
            }
            let hi = *b.get(i + 1).ok_or("eof")?;
            let lo = *b.get(i + 2).ok_or("eof")?;
            let l = usize::from(u16::from_be_bytes([hi, lo]));
            let end = (i + 1)
                .checked_add(l)
                .filter(|&e| l >= 2 && e <= b.len())
                .ok_or("len")?;
            if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) && l >= 7 {
                let h = u32::from(u16::from_be_bytes([b[i + 4], b[i + 5]]));
                let w = u32::from(u16::from_be_bytes([b[i + 6], b[i + 7]]));
                return Ok((w, h));
            }
            i = end;
        }
        Err("no SOF")
    }
    let jpeg_with_app0 = [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
    ];
    assert_eq!(scan_jpeg_sof(&jpeg_with_app0), Ok((6, 4)));

    let l64 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .expect("Lesson 6.4 must exist");
    assert!(
        l64.contains("0xE0") && l64.contains("0xC0"),
        "Lesson 6.4 must scan JPEG markers past APP0 (0xE0) to SOF (0xC0)"
    );

    // 10) Lesson 6.6: IIS Tilde (~1 / 8.3 shortname) coverage preserved
    let l66 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .expect("Lesson 6.6 must exist");
    assert!(
        l66.contains("IIS Tilde") && l66.contains("~1") && l66.contains("8.3"),
        "Lesson 6.6 must retain Microsoft IIS Tilde (~1 / 8.3) shortname enumeration coverage"
    );

    // 11) Lesson 6.7: NonRootContainer uses typed RootFsPolicy enum instead of raw bool
    mod k8s_policy {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum RootFsPolicy {
            ReadOnly,
            Writable,
        }
        pub struct NonRootContainer {
            uid: u32,
        }
        impl NonRootContainer {
            pub fn verify(uid: u32, fs: RootFsPolicy) -> Result<Self, &'static str> {
                (uid != 0 && fs == RootFsPolicy::ReadOnly)
                    .then_some(Self { uid })
                    .ok_or("K01")
            }
            pub const fn uid(&self) -> u32 {
                self.uid
            }
        }
    }
    assert!(k8s_policy::NonRootContainer::verify(0, k8s_policy::RootFsPolicy::ReadOnly).is_err());
    assert!(
        k8s_policy::NonRootContainer::verify(1000, k8s_policy::RootFsPolicy::Writable).is_err()
    );
    assert_eq!(
        k8s_policy::NonRootContainer::verify(1000, k8s_policy::RootFsPolicy::ReadOnly)
            .unwrap()
            .uid(),
        1000
    );

    let l67 =
        std::fs::read_to_string(level_dir.join("07-owasp-2020-2026-matrix-and-rust-defenses.md"))
            .expect("Lesson 6.7 must exist");
    assert!(
        l67.contains("RootFsPolicy")
            && l67.contains("ReadOnly")
            && l67.contains("Writable")
            && l67.contains("fs: RootFsPolicy")
            && !l67.contains("fn verify(uid: u32, ro_fs: bool)"),
        "Lesson 6.7 must use typed RootFsPolicy enum instead of raw ro_fs: bool"
    );
}

#[test]
fn level_06_hardening_regression_guards() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Lesson 6.4: JPEG SOF scanner negative regressions (0xFF fill EOF, standalone markers, SOS/EOI, all SOF)
    fn scan_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {
        if b.len() < 4 || b[..2] != [0xFF, 0xD8] {
            return Err("not JPEG");
        }
        let mut i = 2usize;
        while i < b.len() && b[i] == 0xFF {
            while b.get(i) == Some(&0xFF) {
                i += 1;
            }
            let m = *b.get(i).ok_or("eof")?;
            if matches!(m, 0x01 | 0xD0..=0xD7) {
                i += 1;
                continue;
            }
            if matches!(m, 0xDA | 0xD9) {
                break;
            }
            let l = usize::from(u16::from_be_bytes([
                *b.get(i + 1).ok_or("eof")?,
                *b.get(i + 2).ok_or("eof")?,
            ]));
            let end = (i + 1)
                .checked_add(l)
                .filter(|&e| l >= 2 && e <= b.len())
                .ok_or("len")?;
            if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) && l >= 7 {
                let h = u32::from(u16::from_be_bytes([b[i + 4], b[i + 5]]));
                let w = u32::from(u16::from_be_bytes([b[i + 6], b[i + 7]]));
                return Ok((w, h));
            }
            i = end;
        }
        Err("no SOF")
    }
    assert_eq!(
        scan_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xFF]),
        Err("eof")
    );
    assert_eq!(scan_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0xFF, 0xE0]), Err("eof"));
    let with_standalone = [
        0xFF, 0xD8, 0xFF, 0x01, 0xFF, 0xD0, 0xFF, 0xC2, 0x00, 0x07, 0x08, 0x00, 0x09, 0x00, 0x0B,
    ];
    assert_eq!(scan_jpeg_sof(&with_standalone), Ok((11, 9)));
    for sof in [0xC5u8, 0xC9, 0xCD] {
        let frame = [
            0xFF, 0xD8, 0xFF, sof, 0x00, 0x07, 0x08, 0x00, 0x03, 0x00, 0x05,
        ];
        assert_eq!(scan_jpeg_sof(&frame), Ok((5, 3)));
    }
    let sof_after_sos = [
        0xFF, 0xD8, 0xFF, 0xDA, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
    ];
    assert_eq!(scan_jpeg_sof(&sof_after_sos), Err("no SOF"));
    let sof_after_eoi = [
        0xFF, 0xD8, 0xFF, 0xD9, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
    ];
    assert_eq!(scan_jpeg_sof(&sof_after_eoi), Err("no SOF"));

    let l64 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .expect("Lesson 6.4 must exist");
    assert!(
        l64.contains("0xC5..=0xC7") && l64.contains("0xDA | 0xD9") && l64.contains("0xD0..=0xD7"),
        "Lesson 6.4 must harden JPEG SOF scanner against fill-byte OOB, standalone markers, SOS/EOI, and non-baseline SOF"
    );

    // 2) Lesson 6.5: SSRF special-use IP ranges + pinned host validation
    fn is_public_ipv4(v: Ipv4Addr) -> bool {
        let [a, b, c, _] = v.octets();
        !(v.is_private()
            || v.is_loopback()
            || v.is_link_local()
            || v.is_unspecified()
            || v.is_multicast()
            || v.is_broadcast()
            || a == 0
            || (a == 100 && (64..=127).contains(&b))
            || (a == 192 && b == 88 && c == 99)
            || (a == 198 && (18..=19).contains(&b))
            || (a == 192 && b == 0 && (c == 0 || c == 2))
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113)
            || a >= 240)
    }
    fn is_public_pin(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => is_public_ipv4(v),
            IpAddr::V6(v) => {
                if let Some(m) = v.to_ipv4_mapped() {
                    return is_public_ipv4(m);
                }
                let s = v.segments();
                !(v.is_loopback()
                    || v.is_unspecified()
                    || v.is_multicast()
                    || (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || s[0] == 0x2002
                    || (s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
                    || (s[0] == 0x0064 && s[1] == 0xff9b))
            }
        }
    }
    for blocked in [
        "192.88.99.1",
        "2002::1",
        "2001::1",
        "2001:db8::1",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:192.88.99.1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_public_pin(ip), "SSRF guard must block {blocked}");
    }
    assert!(is_public_pin("93.184.216.34".parse().unwrap()));
    assert!(is_public_pin("2606:2800:220:1::1".parse().unwrap()));

    fn validate_pinned_target(host: &str, pinned: IpAddr, url: &str) -> Result<(), &'static str> {
        let rest = url.strip_prefix("https://").ok_or("url")?;
        let url_host = rest.split('/').next().unwrap_or("");
        if url_host != host {
            return Err("url");
        }
        let ip_lit = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty()
            || ip_lit.parse::<IpAddr>().is_ok()
            || host.starts_with("0x")
            || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || !is_public_pin(pinned)
        {
            return Err("ssrf");
        }
        Ok(())
    }
    let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(
        validate_pinned_target("[::1]", pub_ip, "https://[::1]/hook"),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("0x7f000001", pub_ip, "https://0x7f000001/hook"),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("2130706433", pub_ip, "https://2130706433/hook"),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("api.example.com", pub_ip, "https://evil.example/hook"),
        Err("url")
    );
    assert_eq!(
        validate_pinned_target(
            "api.example.com",
            "2001:db8::1".parse().unwrap(),
            "https://api.example.com/hook"
        ),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("api.example.com", pub_ip, "https://api.example.com/hook"),
        Ok(())
    );

    // 3) Lesson 6.5: HTTP/2 downgrade tchar + OWS validation
    fn is_tchar(b: u8) -> bool {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
    }
    fn validate_h2_final(hdrs: &[(&str, &str)]) -> Result<(), &'static str> {
        let mut reg = false;
        for &(n, v) in hdrs {
            if n.is_empty()
                || v.starts_with([' ', '\t'])
                || v.ends_with([' ', '\t'])
                || v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
            {
                return Err("ctl");
            }
            if n.starts_with(':') {
                if reg {
                    return Err("order");
                }
            } else {
                reg = true;
                if !n.bytes().all(is_tchar)
                    || matches!(n, "connection" | "transfer-encoding" | "upgrade")
                    || (n == "te" && v != "trailers")
                {
                    return Err("h2");
                }
            }
        }
        Ok(())
    }
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("host:evil.com", "x")]),
        Err("h2")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-bad-\u{00e9}", "1")]),
        Err("h2")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-ok", " lead")]),
        Err("ctl")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-ok", "trail\t")]),
        Err("ctl")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-ok", "value")]),
        Ok(())
    );

    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(
        l65.contains("192, 88, 99")
            && l65.contains("0x2002")
            && l65.contains("0x0db8")
            && l65.contains("is_tchar")
            && l65.contains("host_str()"),
        "Lesson 6.5 must include special-use IPv4/IPv6 SSRF blocks, pinned URL validation, and H2 tchar/OWS guards"
    );

    // 4) Lesson 6.5c: GraphQL block-string scanning + typed ActorContext role
    fn scan_graphql_budget(q: &str, max_depth: usize) -> Result<(), &'static str> {
        let (b, mut i, mut d) = (q.as_bytes(), 0, 0usize);
        while i < b.len() {
            if b[i..].starts_with(b"\"\"\"") {
                i += 3;
                while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    i += if b[i..].starts_with(b"\\\"\"\"") {
                        4
                    } else {
                        1
                    };
                }
                i = (i + 3).min(b.len());
                continue;
            }
            if b[i] == b'#' {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b[i] == b'"' {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                continue;
            }
            if b[i] == b'{' {
                d += 1;
                if d > max_depth {
                    return Err("depth");
                }
            } else if b[i] == b'}' {
                d = d.saturating_sub(1);
            } else if b[i..].starts_with(b"__schema") || b[i..].starts_with(b"__type") {
                return Err("intro");
            }
            i += 1;
        }
        Ok(())
    }
    assert_eq!(
        scan_graphql_budget(
            "query { note(s: \"\"\"__schema \\\"\"\" still string\"\"\") __schema { types { name } } }",
            4
        ),
        Err("intro")
    );
    assert_eq!(
        scan_graphql_budget(
            "query { note(s: \"\"\"__schema \\\"\"\" safe\"\"\") { id } }",
            4
        ),
        Ok(())
    );
    let l65c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("Role::Admin")
            && !l65c.contains("pub admin: bool")
            && l65c.contains("\\\"\"\""),
        "Lesson 6.5c must use typed Role enum in ActorContext and parse GraphQL triple-quoted block strings"
    );

    // 5) Lesson 6.6: Route classification strips ?/#, rejects whitespace/control (<=0x20), and pairs LoadShedLayer
    fn decode_ascii_path(raw: &str) -> Result<String, &'static str> {
        let (b, mut out, mut i) = (raw.as_bytes(), String::with_capacity(raw.len()), 0);
        while i < b.len() {
            if b[i] == b'%' {
                let s =
                    std::str::from_utf8(b.get(i + 1..i + 3).ok_or("pct")?).map_err(|_| "utf8")?;
                let c = u8::from_str_radix(s, 16).map_err(|_| "hex")?;
                if c <= 0x20 || matches!(c, b'%' | b'\\' | b'/' | b'#') {
                    return Err("bad");
                }
                out.push(c as char);
                i += 3;
            } else {
                if b[i] <= 0x20 || b[i] == b'\\' {
                    return Err("bad");
                }
                out.push(b[i] as char);
                i += 1;
            }
        }
        Ok(out)
    }
    #[derive(Debug, PartialEq, Eq)]
    enum RouteClass {
        InternalOnly,
        Public,
    }
    fn classify_route(raw: &str) -> Result<RouteClass, &'static str> {
        let path_only = raw.split(['?', '#']).next().unwrap_or("");
        let d = decode_ascii_path(path_only)?;
        let low = d.to_ascii_lowercase();
        if low.contains("/../") || low.ends_with("/..") {
            return Err("trav");
        }
        if low == "/metrics" || low.starts_with("/metrics/") {
            return Ok(RouteClass::InternalOnly);
        }
        Ok(RouteClass::Public)
    }
    assert_eq!(classify_route("/metrics?a=1"), Ok(RouteClass::InternalOnly));
    assert_eq!(classify_route("/metrics#x"), Ok(RouteClass::InternalOnly));
    assert_eq!(classify_route("/metrics%20"), Err("bad"));
    assert_eq!(classify_route("/metrics "), Err("bad"));
    assert_eq!(classify_route("/public/ok?a=1"), Ok(RouteClass::Public));

    let l66 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .expect("Lesson 6.6 must exist");
    assert!(
        l66.contains("HandleErrorLayer")
            && l66.contains("LoadShedLayer")
            && l66.contains("ConcurrencyLimitLayer")
            && l66.contains("split(['?', '#'])")
            && l66.contains("<= 0x20"),
        "Lesson 6.6 must pair LoadShedLayer with HandleErrorLayer + ConcurrencyLimitLayer and harden classify_route"
    );
}

#[test]
fn lesson_6_5c_webhook_guard_rejects_boundary_and_future_skew_replay() {
    use std::collections::HashMap;
    use std::path::Path;

    #[derive(Debug, PartialEq, Eq)]
    enum WebhookReject {
        EmptyNonce,
        StaleTimestamp,
        InvalidMac,
        ReplayDetected,
        CapacityExceeded,
    }
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.iter()
            .zip(b)
            .fold(0u8, |acc, (&x, &y)| acc | std::hint::black_box(x ^ y))
            == 0
    }
    trait MacVerifier {
        fn verify_hmac(&self, ts: i64, nonce: &str, body: &[u8], sig: &str) -> bool;
    }
    struct WebhookGuard<M> {
        verifier: M,
        window_secs: u64,
        max_nonces: usize,
        seen_nonces: HashMap<String, i64>,
    }
    impl<M: MacVerifier> WebhookGuard<M> {
        fn verify_webhook(
            &mut self,
            now_unix: i64,
            ts: i64,
            nonce: &str,
            body: &[u8],
            sig: &str,
        ) -> Result<(), WebhookReject> {
            if nonce.is_empty() {
                return Err(WebhookReject::EmptyNonce);
            }
            if now_unix.abs_diff(ts) > self.window_secs {
                return Err(WebhookReject::StaleTimestamp);
            }
            if !self.verifier.verify_hmac(ts, nonce, body, sig) {
                return Err(WebhookReject::InvalidMac);
            }
            self.seen_nonces.retain(|_, exp| *exp >= now_unix);
            if self.seen_nonces.contains_key(nonce) {
                return Err(WebhookReject::ReplayDetected);
            }
            if self.seen_nonces.len() >= self.max_nonces {
                return Err(WebhookReject::CapacityExceeded);
            }
            let exp = ts.saturating_add(self.window_secs as i64);
            self.seen_nonces.insert(nonce.to_string(), exp);
            Ok(())
        }
    }
    struct StubHmac;
    impl MacVerifier for StubHmac {
        fn verify_hmac(&self, timestamp: i64, n: &str, body: &[u8], sig: &str) -> bool {
            let expected = format!("hmac:{timestamp}:{}:{n}:{}:{body:?}", n.len(), body.len());
            ct_eq(sig.as_bytes(), expected.as_bytes())
        }
    }

    let mut g = WebhookGuard {
        verifier: StubHmac,
        window_secs: 300,
        max_nonces: 4,
        seen_nonces: HashMap::new(),
    };
    let s1 = format!("hmac:1000:5:evt_1:2:{:?}", b"{}");
    // 1) Unskewed 2x replay at exact boundary now == ts + window_secs (1300) must fail
    assert_eq!(g.verify_webhook(1000, 1000, "evt_1", b"{}", &s1), Ok(()));
    assert_eq!(
        g.verify_webhook(1300, 1000, "evt_1", b"{}", &s1),
        Err(WebhookReject::ReplayDetected)
    );
    // 2) Future-skewed 2x and 3x replay (now = 700, 1000, 1300 for ts = 1000) must fail
    let s2 = format!("hmac:1000:5:evt_2:2:{:?}", b"{}");
    assert_eq!(g.verify_webhook(700, 1000, "evt_2", b"{}", &s2), Ok(()));
    assert_eq!(
        g.verify_webhook(1000, 1000, "evt_2", b"{}", &s2),
        Err(WebhookReject::ReplayDetected)
    );
    assert_eq!(
        g.verify_webhook(1300, 1000, "evt_2", b"{}", &s2),
        Err(WebhookReject::ReplayDetected)
    );

    let l65c = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    ))
    .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("retain(|_, exp| *exp >= now_unix)")
            && l65c.contains("ts.saturating_add(self.window_secs as i64)"),
        "Lesson 6.5c WebhookGuard must anchor expiry to ts and retain *exp >= now_unix"
    );
}

#[test]
fn lesson_6_5c_preflight_depth_and_redirect_reject_bypass_vectors() {
    use std::path::Path;

    fn preflight_depth(q: &str, max_bytes: usize, max_depth: usize) -> Result<usize, &'static str> {
        if q.len() > max_bytes {
            return Err("too large");
        }
        let (b, mut i, mut d, mut peak) = (q.as_bytes(), 0, 0usize, 0usize);
        while i < b.len() {
            match b[i] {
                b'#' => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    if i >= b.len() {
                        return Err("malformed");
                    }
                    i += 1;
                }
                b'{' => {
                    d += 1;
                    peak = peak.max(d);
                    if peak > max_depth {
                        return Err("depth");
                    }
                    i += 1;
                }
                b'}' => {
                    d = d.checked_sub(1).ok_or("unbalanced")?;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        if d != 0 { Err("malformed") } else { Ok(peak) }
    }

    fn safe_redirect_path(next: &str) -> Option<&str> {
        let low = next.to_ascii_lowercase();
        let ok = next.starts_with('/')
            && !next.starts_with("//")
            && !next.chars().any(|c| c == '\\' || c.is_control())
            && !["%5c", "%2f", "%25", "%09", "%0a", "%0d"]
                .iter()
                .any(|p| low.contains(p));
        ok.then_some(next)
    }

    // GraphQL preflight_depth bypasses: escaped quote, escaped backslash, and # comment quote
    assert_eq!(
        preflight_depth(r#"query { u(n: "{a}") { id } }"#, 256, 3),
        Ok(2)
    );
    assert!(preflight_depth(r#"query { u(n: "\"") { a { b { c { d } } } } }"#, 256, 3).is_err());
    assert!(preflight_depth(r#"query { u(n: "\\") { a { b { c { d } } } } }"#, 256, 3).is_err());
    assert!(preflight_depth("# \"\n{ a { b { c { d { e } } } } }", 256, 3).is_err());

    // Open Redirect / CRLF percent-encoding vectors
    assert_eq!(safe_redirect_path("/dashboard"), Some("/dashboard"));
    assert!(safe_redirect_path("/%0a/evil.com").is_none());
    assert!(safe_redirect_path("/%0d%0aSet-Cookie:a=b").is_none());
    assert!(safe_redirect_path("/%5cevil.com").is_none());
    assert!(safe_redirect_path("/%09evil.com").is_none());

    let l65c = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    ))
    .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("\"%0a\", \"%0d\"") && l65c.contains("b'#' =>"),
        "Lesson 6.5c must block %0a/%0d in safe_redirect_path and skip # comments in preflight_depth"
    );
}

#[test]
fn lesson_6_5_is_safe_h2_pair_rejects_crlf_and_hop_by_hop() {
    fn is_safe_h2_pair(name: &str, val: &str) -> bool {
        let is_tchar =
            |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b);
        let body = name.strip_prefix(':').unwrap_or(name);
        let ok_name = !body.is_empty() && body.bytes().all(is_tchar);
        let bad_val = val
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | 0 | 0x7f) || (b < 0x20 && b != b'\t'));
        let hop = matches!(
            name,
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade"
        );
        let bad_path = name == ":path"
            && (val.is_empty() || val.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#'));
        ok_name && !bad_val && !hop && !bad_path
    }

    assert!(is_safe_h2_pair(":path", "/orders"));
    assert!(!is_safe_h2_pair("x\r\ny", "1"));
    assert!(!is_safe_h2_pair("X-Upper", "1"));
    assert!(!is_safe_h2_pair(":", "1"));
    assert!(!is_safe_h2_pair("keep-alive", "timeout=5"));
    assert!(!is_safe_h2_pair("proxy-connection", "keep-alive"));
}

#[test]
fn lesson_6_5_parse_auth_and_validate_h2_final_parity() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    fn parse_auth(v: &str) -> Option<(&str, Option<u16>)> {
        if v.is_empty()
            || !v.is_ascii()
            || v.bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b))
        {
            return None;
        }
        let port = |p: &str| {
            (!p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse::<u16>().ok().filter(|&n| n > 0))
                .flatten()
        };
        if let Some((ip, r)) = v.strip_prefix('[').and_then(|s| s.split_once(']')) {
            ip.parse::<Ipv6Addr>().ok()?;
            let prt = if r.is_empty() {
                None
            } else {
                Some(port(r.strip_prefix(':')?)?)
            };
            return Some((v, prt));
        }
        let (h, p) = match v.split_once(':') {
            Some((h, p)) => (h, Some(port(p)?)),
            None => (v, None),
        };
        if h.parse::<Ipv4Addr>().is_ok() {
            return Some((v, p));
        }
        let last = h.rsplit('.').next().unwrap_or("");
        let num = last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .or_else(|| last.strip_prefix("0X"))
                .is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit()));
        (!h.is_empty()
            && h.len() <= 253
            && !h.starts_with('.')
            && !h.ends_with('.')
            && !h.contains("..")
            && !num
            && h.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
        .then_some((v, p))
    }

    fn validate_h2_final(hdrs: &[(&str, &str)], body_len: usize) -> Result<(), &'static str> {
        let is_tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        let (mut reg, mut m, mut sc, mut pa, mut auth, mut host, mut cl) =
            (false, None, None, None, None, None, None::<usize>);
        for &(k, v) in hdrs {
            let ok_k = k.starts_with(':')
                || (!k.is_empty() && k.bytes().all(|b| !b.is_ascii_uppercase() && is_tchar(b)));
            let bad_v = v.starts_with([' ', '\t'])
                || v.ends_with([' ', '\t'])
                || v.bytes()
                    .any(|b| matches!(b, 0 | b'\r' | b'\n' | 0x7f) || (b < 0x20 && b != b'\t'));
            if !ok_k || bad_v {
                return Err("bad header");
            }
            if !k.starts_with(':') {
                reg = true;
            }
            match k {
                _ if k.starts_with(':') && reg => return Err("pseudo after regular"),
                ":method" if m.is_none() && !v.is_empty() && v.bytes().all(is_tchar) => m = Some(v),
                ":scheme" if sc.is_none() => sc = Some(v),
                ":path" if pa.is_none() => pa = Some(v),
                ":authority" if auth.is_none() => auth = Some(parse_auth(v).ok_or("bad auth")?),
                _ if k.starts_with(':') => return Err("bad/dup pseudo"),
                "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection"
                | "upgrade" => return Err("hop"),
                "te" if !v.eq_ignore_ascii_case("trailers") => return Err("bad te"),
                "host" if host.is_none() => host = Some(parse_auth(v).ok_or("bad host")?),
                "content-length"
                    if cl.is_none() && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    cl = Some(v.parse().map_err(|_| "cl")?)
                }
                "host" | "content-length" => return Err("bad/dup host or CL"),
                _ => {}
            }
        }
        let m = m.ok_or("no :method")?;
        if m != "CONNECT" {
            let (s, p) = (sc.ok_or("no :scheme")?, pa.ok_or("no :path")?);
            if !matches!(s, "http" | "https")
                || p.is_empty()
                || p.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
                || !(p.starts_with('/') || (m == "OPTIONS" && p == "*"))
            {
                return Err("bad h2");
            }
        } else if auth.is_none_or(|(_, p)| p.is_none())
            || sc.is_some()
            || pa.is_some()
            || cl.is_some()
            || body_len > 0
        {
            return Err("bad");
        }
        if (auth.is_none() && host.is_none())
            || cl.map_or(body_len > 0, |n| n != body_len)
            || auth
                .zip(host)
                .is_some_and(|((a, _), (h, _))| !a.eq_ignore_ascii_case(h))
        {
            Err("mismatch")
        } else {
            Ok(())
        }
    }

    assert_eq!(
        parse_auth("[2606:4700:4700::1111]:443"),
        Some(("[2606:4700:4700::1111]:443", Some(443)))
    );
    for bad_auth in [".", "-evil.com", "0x7f000001"] {
        assert!(parse_auth(bad_auth).is_none(), "must reject {bad_auth}");
    }
    assert!(
        validate_h2_final(
            &[
                (":method", "CONNECT"),
                (":authority", "[2606:4700:4700::1111]:443")
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_final(&[(":method", "CONNECT"), (":authority", "example.com")], 0).is_err()
    );
    assert!(
        validate_h2_final(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "example.com"),
                ("proxy-connection", "keep-alive"),
            ],
            0
        )
        .is_err()
    );

    let l65 = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md",
    ))
    .expect("Lesson 6.5 must exist");
    assert!(
        l65.contains("proxy-connection")
            && l65.contains("auth.is_none() || !ap")
            && l65.contains("Ipv6Addr"),
        "Lesson 6.5 must block proxy-connection, require :port on CONNECT, and accept bracketed IPv6"
    );
}

#[test]
fn lesson_6_5_ip_guards_align_with_appendix_is_public_pin() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;

    fn is_pub_v4(v: Ipv4Addr) -> bool {
        !(v.is_private()
            || v.is_loopback()
            || v.is_link_local()
            || v.is_unspecified()
            || v.is_broadcast()
            || v.is_documentation()
            || v.is_multicast()
            || matches!(
                v.octets(),
                [0 | 240.., ..]
                    | [100, 64..=127, ..]
                    | [192, 0, 0, _]
                    | [192, 88, 99, _]
                    | [198, 18 | 19, ..]
            ))
    }
    fn is_pub_ip(a: IpAddr) -> bool {
        match a {
            IpAddr::V4(v) => is_pub_v4(v),
            IpAddr::V6(v) => v.to_ipv4_mapped().map_or_else(
                || {
                    let s = v.segments();
                    let r = s[0] == 0x2001
                        && (matches!(s[1], 0 | 0x0db8)
                            || (s[1] == 2 && s[2] == 0)
                            || matches!(s[1] & 0xfff0, 0x10 | 0x20));
                    s[0] >> 13 == 1
                        && s[0] != 0x2002
                        && !r
                        && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
                },
                is_pub_v4,
            ),
        }
    }

    let blocked = [
        "192.0.2.1",
        "198.18.0.1",
        "192.0.0.1",
        "3fff::1",
        "2001:2::1",
        "2001:10::1",
    ];
    for ip_str in blocked {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(!is_pub_ip(ip), "must reject reserved IP {ip_str}");
        assert!(
            !level_06_web_security::protocol::is_safe_ssrf_ip(ip),
            "crate parity must also reject {ip_str}"
        );
    }
    for ok_str in ["93.184.216.34", "2606:4700:4700::1111"] {
        let ip: IpAddr = ok_str.parse().unwrap();
        assert!(is_pub_ip(ip), "must allow public IP {ok_str}");
    }

    let l65 = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md",
    ))
    .expect("Lesson 6.5 must exist");
    assert!(
        l65.matches("[198,18|19,..]").count() >= 2 && l65.matches("0x3fff").count() >= 3,
        "Lesson 6.5 is_pub_ip and is_public_ip must align with Appendix is_public_pin"
    );
}

#[test]
fn lesson_6_2_verify_helpers_fail_closed_and_lesson_6_1_appendix_prose() {
    use std::path::Path;

    mod auth {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Role {
            Member,
            Admin,
        }
        pub struct Actor {
            tid: u64,
            uid: u64,
            role: Role,
        }
        impl Actor {
            pub const fn ids(&self) -> (u64, u64, Role) {
                (self.tid, self.uid, self.role)
            }
            pub fn verify(t: &str) -> Result<Self, &'static str> {
                match t {
                    "a" => Ok(Self {
                        tid: 1,
                        uid: 1,
                        role: Role::Admin,
                    }),
                    "m" => Ok(Self {
                        tid: 1,
                        uid: 10,
                        role: Role::Member,
                    }),
                    _ => Err("invalid token"),
                }
            }
        }
    }
    mod vault {
        pub enum Role {
            Member,
            Admin,
        }
        pub struct Actor {
            tid: u64,
            role: Role,
        }
        pub struct AuthIssuer; // typestate-lint: allow
        impl AuthIssuer {
            pub fn verify(&self, t: &str) -> Option<Actor> {
                let role = match t {
                    "a" => Role::Admin,
                    "m" => Role::Member,
                    _ => return None,
                };
                Some(Actor { tid: 1, role })
            }
        }
        pub struct TenantScoped<T>(u64, T);
        impl<T> TenantScoped<T> {
            pub fn new(t: u64, v: T) -> Self {
                Self(t, v)
            }
            pub fn get(&self, a: &Actor) -> Option<&T> {
                (self.0 == a.tid && matches!(a.role, Role::Admin)).then_some(&self.1)
            }
        }
    }

    assert_eq!(auth::Actor::verify("a").unwrap().ids().2, auth::Role::Admin);
    assert_eq!(
        auth::Actor::verify("m").unwrap().ids().2,
        auth::Role::Member
    );
    assert!(auth::Actor::verify("forged-token").is_err());

    let adm = vault::AuthIssuer.verify("a").unwrap();
    assert_eq!(vault::TenantScoped::new(1, 9).get(&adm), Some(&9));
    assert!(vault::AuthIssuer.verify("forged-token").is_none());

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(
        l62.contains("_ => Err(\"invalid token\")")
            && l62.contains("fn verify(&self, t: &str) -> Option<Actor>"),
        "Lesson 6.2 Actor::verify and vault::AuthIssuer::verify must fail closed on unknown tokens"
    );

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        !l61.contains("ومصفوفة `JWT` أعلاه"),
        "Lesson 6.1 appendix intro must not falsely claim JWT matrix was covered above"
    );
}

#[test]
fn lesson_6_red_team_regression_guards_all_seven_bypass_classes() {
    use std::collections::{BTreeMap, HashMap};
    use std::hash::BuildHasher;
    use std::path::Path;

    // 1) GraphQL standalone CR (\r) comment termination (Lesson 6.5c)
    fn preflight_depth(q: &str, max_bytes: usize, max_depth: usize) -> Result<usize, &'static str> {
        if q.len() > max_bytes {
            return Err("too large");
        }
        let (mut d, mut peak, mut s, mut esc, mut cmt) = (0usize, 0usize, false, false, false);
        for b in q.bytes() {
            if cmt {
                cmt = !matches!(b, b'\n' | b'\r');
            } else if s {
                (s, esc) = (esc || b != b'"', !esc && b == b'\\');
            } else if b == b'#' {
                cmt = true;
            } else if b == b'"' {
                s = true;
            } else if b == b'{' {
                if d == max_depth {
                    return Err("depth");
                }
                d += 1;
            } else if b == b'}' {
                d = d.checked_sub(1).ok_or("unbalanced")?;
            }
            peak = peak.max(d);
        }
        if s || d != 0 {
            Err("malformed")
        } else {
            Ok(peak)
        }
    }

    fn scan_graphql_budget(d: &str, md: usize, ma: usize) -> Result<(usize, usize), &'static str> {
        let (b, mut i, mut dep, mut peak, mut ali, mut par) =
            (d.as_bytes(), 0, 0usize, 0, 0, 0usize);
        while i < b.len() {
            match b[i] {
                b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
                b'#' => {
                    while i < b.len() && !matches!(b[i], b'\n' | b'\r') {
                        i += 1;
                    }
                }
                b'"' if b[i..].starts_with(b"\"\"\"") => {
                    i += 3;
                    while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                        i += if b[i..].starts_with(b"\\\"\"\"") {
                            4
                        } else {
                            1
                        };
                    }
                    if !b[i..].starts_with(b"\"\"\"") {
                        return Err("UnterminatedString");
                    }
                    i += 3;
                }
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    if i >= b.len() {
                        return Err("UnterminatedString");
                    }
                    i += 1;
                }
                c if c.is_ascii_alphabetic() || c == b'_' => {
                    let s = i;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    if matches!(&d[s..i], "__schema" | "__type") {
                        return Err("Introspection");
                    }
                }
                c => {
                    i += 1;
                    match c {
                        b'(' => par += 1,
                        b')' => par = par.checked_sub(1).ok_or("Malformed")?,
                        b'{' => dep += 1,
                        b'}' => dep = dep.checked_sub(1).ok_or("Malformed")?,
                        b':' if par == 0 => ali += 1,
                        _ => {}
                    }
                    peak = peak.max(dep);
                }
            }
        }
        if dep != 0 || par != 0 {
            return Err("Malformed");
        }
        if peak > md || ali > ma {
            return Err("BudgetExceeded");
        }
        Ok((peak, ali))
    }

    assert!(preflight_depth("query { #x\r a1: __schema { types { name } }\n }", 256, 2).is_err());
    assert!(scan_graphql_budget("query { #x\r a1: __schema { types { name } }\n }", 4, 2).is_err());
    assert_eq!(
        preflight_depth("query { #x\r user { id }\n }", 256, 3),
        Ok(2)
    );

    // 2) Encapsulated order_flow::ShippedOrder (Lesson 6.5b)
    mod order_flow {
        pub struct PendingOrder {
            id: u64,
            cents: u64,
        }
        pub struct PaidOrder {
            id: u64,
            receipt: String,
        }
        pub struct ShippedOrder(u64, String);
        impl PendingOrder {
            pub fn new(id: u64, cents: u64) -> Self {
                Self { id, cents }
            }
            pub fn pay(self, r: &str) -> Option<PaidOrder> {
                (self.cents > 0 && !r.trim().is_empty()).then(|| PaidOrder {
                    id: self.id,
                    receipt: r.into(),
                })
            }
        }
        impl PaidOrder {
            pub fn ship(self) -> ShippedOrder {
                ShippedOrder(self.id, self.receipt)
            }
        }
        impl ShippedOrder {
            pub fn id(&self) -> u64 {
                self.0
            }
            pub fn receipt(&self) -> &str {
                &self.1
            }
        }
    }
    let shipped = order_flow::PendingOrder::new(42, 2500)
        .pay("r1")
        .unwrap()
        .ship();
    assert_eq!((shipped.id(), shipped.receipt()), (42, "r1"));

    // 3) HTTP/1.1 RFC 9110 tchar header name validation (Lesson 6.5)
    fn check_h1_framing(headers: &[(&str, &str)]) -> Result<(), &'static str> {
        let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        let (mut cl, mut te) = (false, false);
        for &(name, val) in headers {
            if name.is_empty() || !name.bytes().all(tchar) {
                return Err("bad name");
            }
            if name.eq_ignore_ascii_case("content-length") {
                if cl || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("bad CL");
                }
                cl = true;
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if te || !val.trim().eq_ignore_ascii_case("chunked") {
                    return Err("bad TE");
                }
                te = true;
            }
        }
        if cl && te {
            Err("CL.TE rejected")
        } else {
            Ok(())
        }
    }
    assert!(
        check_h1_framing(&[("Content-Length", "6"), ("Transfer-Encoding ", "chunked")]).is_err()
    );
    assert!(check_h1_framing(&[("", "6")]).is_err());
    assert!(check_h1_framing(&[("Content-Length", "+5")]).is_err());
    assert!(check_h1_framing(&[("Content-Length", "6")]).is_ok());

    // 4) TSV mid-cell breakout (Lesson 6.2)
    #[derive(Debug, PartialEq, Eq)]
    enum CellRisk {
        Safe,
        Control(char),
        Formula(char),
    }
    fn is_invis(c: char) -> bool {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{FEFF}'
            )
    }
    fn classify_tsv_cell(raw: &str) -> CellRisk {
        if let Some(c) = raw.chars().find(|&c| matches!(c, '\t' | '\r' | '\n')) {
            return CellRisk::Control(c);
        }
        match raw.trim_start_matches(is_invis).chars().next() {
            Some(t @ ('=' | '+' | '-' | '@')) => CellRisk::Formula(t),
            _ => CellRisk::Safe,
        }
    }
    assert_eq!(classify_tsv_cell("ok\t=CMD|x"), CellRisk::Control('\t'));
    assert_eq!(classify_tsv_cell("ok\n=1+1"), CellRisk::Control('\n'));
    assert_eq!(classify_tsv_cell("ok\r=1+1"), CellRisk::Control('\r'));
    assert_eq!(classify_tsv_cell("\u{FEFF}=1+1"), CellRisk::Formula('='));
    assert_eq!(classify_tsv_cell("\u{200F}مرحبا"), CellRisk::Safe);

    // 5) CSRF empty session_id rejection (Lesson 6.3)
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        let d = a
            .iter()
            .zip(b)
            .fold(0u8, |acc, (&x, &y)| acc | std::hint::black_box(x ^ y));
        a.len() == b.len() && std::hint::black_box(d) == 0
    }
    fn verify_csrf(sid: &str, ck: &str, hdr: &str, sign: fn(&str, &str) -> String) -> bool {
        if sid.is_empty() || !ct_eq(ck.as_bytes(), hdr.as_bytes()) {
            return false;
        }
        let Some((nonce, tag)) = hdr.split_once('.') else {
            return false;
        };
        !nonce.is_empty() && ct_eq(sign(sid, nonce).as_bytes(), tag.as_bytes())
    }
    let sign = |sid: &str, n: &str| format!("{}:{sid}:{}:{n}", sid.len(), n.len());
    let empty_tok = format!("n1.{}", sign("", "n1"));
    assert!(!verify_csrf("", &empty_tok, &empty_tok, sign));

    // 6) RFC 6265 cookie-octet (excluding ':') in rot (Lesson 6.1c)
    fn ok_cookie(x: &str) -> bool {
        !x.is_empty()
            && x.bytes()
                .all(|b| matches!(b, 0x21..=0x7E if !b"\",:;\\".contains(&b)))
    }
    fn rot(
        m: &mut HashMap<&str, (u64, u64)>,
        s: &str,
        v: &str,
        n: &str,
    ) -> Result<u64, &'static str> {
        if !ok_cookie(s) || !ok_cookie(v) || !ok_cookie(n) {
            return Err("bad");
        }
        let Some(&(u, st)) = m.get(s) else {
            return Err("bad");
        };
        if std::hint::black_box(st ^ m.hasher().hash_one(v)) != 0 {
            m.retain(|_, (id, _)| *id != u);
            return Err("theft");
        }
        let nh = m.hasher().hash_one(n);
        if std::hint::black_box(st ^ nh) == 0 {
            return Err("dup");
        }
        if let Some(e) = m.get_mut(s) {
            e.1 = nh;
        }
        Ok(u)
    }
    let mut m = HashMap::new();
    m.insert("s", (42, m.hasher().hash_one("v1")));
    assert_eq!(rot(&mut m, "s", "v1", "a:b"), Err("bad"));
    assert_eq!(rot(&mut m, "s", "v1", "a;b"), Err("bad"));
    assert_eq!(rot(&mut m, "s:1", "v1", "v2"), Err("bad"));
    assert_eq!(rot(&mut m, "s", "v1;x", "v2"), Err("bad"));
    assert_eq!(rot(&mut m, "s", "v1", "v2"), Ok(42));

    // 7) JPEG SOF marker & zero-length segment hardening (Lesson 6.4)
    fn jpeg_sof_dims(b: &[u8]) -> Result<(u32, u32), &'static str> {
        if !b.starts_with(&[0xFF, 0xD8]) {
            return Err("not JPEG");
        }
        let (mut i, be) = (2, |s: &[u8]| u16::from_be_bytes([s[0], s[1]]) as u32);
        while b.get(i) == Some(&0xFF) {
            while b.get(i) == Some(&0xFF) {
                i += 1;
            }
            let (m, p) = (*b.get(i).ok_or("eof")?, i + 1);
            if matches!(m, 0x00 | 0xD8) {
                return Err("bad marker");
            }
            if matches!(m, 0x01 | 0xD0..=0xD7) {
                i = p;
                continue;
            }
            if matches!(m, 0xDA | 0xD9) {
                break;
            }
            let l = be(b.get(p..p + 2).ok_or("eof")?) as usize;
            i = p
                .checked_add(l)
                .filter(|&e| l >= 2 && e <= b.len())
                .ok_or("len")?;
            let sof = matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
            if sof && l >= 7 {
                return Ok((be(&b[i - l + 5..]), be(&b[i - l + 3..])));
            }
        }
        Err("missing SOF")
    }
    assert!(
        jpeg_sof_dims(&[
            0xFF, 0xD8, 0xFF, 0x00, 0, 2, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6
        ])
        .is_err()
    );
    assert!(
        jpeg_sof_dims(&[
            0xFF, 0xD8, 0xFF, 0xD8, 0, 2, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6
        ])
        .is_err()
    );
    assert!(
        jpeg_sof_dims(&[
            0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6
        ])
        .is_err()
    );
    assert_eq!(
        jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xD0, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6]),
        Ok((6, 4))
    );

    // 8) Double-encoding rejection in canonicalize_query_full (Lesson 6.5b)
    fn decode_once(s: &str) -> Result<String, &'static str> {
        let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
        while i < b.len() {
            if b[i] == b'%' {
                let p = s.get(i + 1..i + 3).ok_or("truncated %")?;
                if !p.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err("bad hex");
                }
                out.push(u8::from_str_radix(p, 16).map_err(|_| "bad hex")?);
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8(out).map_err(|_| "bad utf-8")
    }
    fn decode_strict(s: &str) -> Result<String, &'static str> {
        let d = decode_once(s)?;
        if d.contains('%') && decode_once(&d).is_ok_and(|y| y != d) {
            return Err("double encoding");
        }
        Ok(d)
    }
    fn canonicalize_query_full(
        path: &str,
        q: Option<&str>,
        allow: &[&str],
    ) -> Result<String, &'static str> {
        let mut kept = BTreeMap::new();
        for pair in q.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
            if pair.contains([';', '#']) || pair.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("Parameter Cloaking rejected");
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (dk, dv) = (decode_strict(k)?, decode_strict(v)?);
            if allow.contains(&dk.as_str()) && kept.insert(dk, dv).is_some() {
                return Err("duplicate HPP param rejected");
            }
        }
        let qs: Vec<_> = kept.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        Ok(if qs.is_empty() {
            path.into()
        } else {
            format!("{path}?{}", qs.join("&"))
        })
    }
    assert!(canonicalize_query_full("/d", Some("lang=a%2520b"), &["lang"]).is_err());
    assert_eq!(
        canonicalize_query_full("/d", Some("lang=a%20b&utm=1"), &["lang"]),
        Ok("/d?lang=a b".into())
    );

    // Live Markdown parity checks across all fixed Level 6 lessons
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");
    let l01c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    assert!(l01c.contains("(ok(s) && ok(v) && ok(n))"));

    let l02 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .unwrap();
    assert!(l02.contains("a.ids() == (1, 1, auth::Role::Admin)"));
    assert!(l02.contains("raw.chars().find(|&c| matches!(c, '\\t' | '\\r' | '\\n'))"));

    let l03 =
        std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md")).unwrap();
    assert!(l03.contains("if s.is_empty() || nonce.is_empty() || nonce.contains('.')"));
    assert!(l03.contains("if sid.is_empty() || !ct_eq(ck.as_bytes(), hdr.as_bytes())"));

    let l04 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .unwrap();
    assert!(l04.contains("libsql = \"0.10\"") && !l04.contains("libsql = \"0.9\""));
    assert!(l04.matches("if matches!(m, 0x00 | 0xD8)").count() >= 3);

    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .unwrap();
    assert!(
        l05.matches("if name.is_empty() || !name.bytes().all(tchar)")
            .count()
            >= 2
    );
    assert!(l05.contains("validate_h2_final(&ok, 0).is_ok()"));

    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    assert!(l05b.contains("pub struct ShippedOrder(u64, String);"));
    assert!(!l05b.contains("pub struct ShippedOrder(pub u64, pub String);"));
    assert!(l05b.contains("fn decode_strict("));

    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    assert!(l05c.contains("cmt = !matches!(b, b'\\n' | b'\\r');"));
    assert!(l05c.contains("!matches!(b[i], b'\\n' | b'\\r')"));
}

fn extract_l06_rust_block(md: &str, needle: &str) -> String {
    let mut in_rust = false;
    let mut cur = String::new();
    for line in md.lines() {
        if !in_rust {
            if line.trim() == "```rust" {
                in_rust = true;
                cur.clear();
            }
        } else if line.trim() == "```" {
            in_rust = false;
            if cur.contains(needle) {
                return cur;
            }
        } else {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    panic!("missing ```rust block containing `{needle}`");
}

fn compile_and_run_l06_std_snippet(tag: &str, snippet: &str, extra_asserts: &str) {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("rl_l06_repro_{}_{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("main.rs");
    let bin = dir.join("runner");
    let wrapped = format!("fn main() {{\n{snippet}\n{extra_asserts}\n}}\n");
    std::fs::write(&src, wrapped).unwrap();
    let compile = Command::new("rustc")
        .args(["--edition=2024", "-D", "warnings"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must run");
    assert!(
        compile.status.success(),
        "snippet `{tag}` failed to compile:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&bin).output().expect("compiled snippet must run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "snippet `{tag}` failed behavioral assertions:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn lesson_6_pr1082_all_eight_bypass_classes_fail_closed() {
    use authority_primitives::{HostHeader, ValidatedAuthority};
    use std::path::Path;
    let extract_rust_block_containing = extract_l06_rust_block;
    let compile_and_run_std_snippet = compile_and_run_l06_std_snippet;

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Lesson 6.1: sealed PrimaryVerifier/StepUpVerifier (rejects wrong pw/otp)
    let l01 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    let b01 = extract_rust_block_containing(&l01, "mod auth_machine");
    compile_and_run_std_snippet(
        "l01_auth_machine",
        &b01,
        r#"
        let (pw, otp) = auth_machine::lookup_verifiers("alice").unwrap();
        assert!(auth_machine::login(&pw, b"wrong", "sess-3".into()).is_none());
        let s = auth_machine::login(&pw, b"s3cr3t", "sess-3".into()).unwrap();
        assert!(s.step_up(&otp, b"000000", "sess-4".into()).is_none());
        "#,
    );

    // 2) Lesson 6.1b: CounterGuard uses typed PasskeyStatus::Frozen
    let l01b = std::fs::read_to_string(level_dir.join("01b-passkeys-argon2id-and-mfa-hardening.md")).unwrap();
    let b01b = extract_rust_block_containing(&l01b, "struct CounterGuard");
    assert!(!b01b.contains("frozen: bool"));
    compile_and_run_std_snippet(
        "l01b_counter_guard",
        &b01b,
        r#"
        let mut synced = CounterGuard::try_new(0, PasskeySyncState::Synced).unwrap();
        assert_eq!(synced.check_counter(0), Ok(()));
        "#,
    );

    // 3) Lesson 6.4 (Bypass 1): fake 4-byte JPEG rejected by validate_upload
    let l04 = std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md")).unwrap();
    let b04 = extract_rust_block_containing(&l04, "fn validate_upload(");
    compile_and_run_std_snippet(
        "l04_fake_jpeg",
        &b04,
        r#"
        assert!(validate_upload("fake.jpg", &[0xFF, 0xD8, 0xFF, 0xE0], 4096, 25_000_000).is_err());
        "#,
    );

    // 4) Lesson 6.5 (Bypass 2, 3, 4): 127.0.0.1:443 SSRF pin, +4 chunk size, portless CONNECT & 0x7f000001 + IPv6
    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md")).unwrap();
    let b05_ssrf = extract_rust_block_containing(&l05, "fn validate_webhook_target(");
    compile_and_run_std_snippet(
        "l05_ssrf_pin",
        &b05_ssrf,
        r#"
        assert!(validate_webhook_target("https://hook.example/cb", "127.0.0.1:443".parse().unwrap()).is_err());
        assert!(validate_webhook_target(
            "https://[2606:4700:4700::1111]:443/cb",
            "[2606:4700:4700::1111]:443".parse().unwrap(),
        ).is_ok());
        "#,
    );
    let b05_chunk = extract_rust_block_containing(&l05, "struct ChunkedBodyIter");
    compile_and_run_std_snippet(
        "l05_chunk_plus4",
        &b05_chunk,
        r#"
        let mut it = ChunkedBodyIter { rem: b"+4\r\ntest\r\n0\r\n\r\n", max_tot: 16, max_n: 4, max_c: 8, ..Default::default() };
        assert!(it.next().unwrap().is_err());
        "#,
    );
    let b05_auth = extract_rust_block_containing(&l05, "fn parse_auth(v: &str) -> Option<(&str, Option<u16>)>");
    compile_and_run_std_snippet(
        "l05_parse_auth",
        &b05_auth,
        r#"
        assert!(parse_auth("0x7f000001").is_none());
        assert_eq!(parse_auth("[2001:db8::1]:443"), Some(("[2001:db8::1]:443", Some(443))));
        "#,
    );
    assert!(ValidatedAuthority::<HostHeader>::parse("0x7f000001").is_err());
    assert!(ValidatedAuthority::<HostHeader>::parse("u@example.com").is_err());
    assert_eq!(ValidatedAuthority::<HostHeader>::parse("[2001:db8::1]:443").unwrap().explicit_port(), Some(443));
    assert_eq!(ValidatedAuthority::<HostHeader>::parse("example.com").unwrap().explicit_port(), None);
    let b05_h2 = extract_rust_block_containing(&l05, "fn validate_h2_final(");
    assert!(b05_h2.contains("ValidatedAuthority::<HostHeader>::parse"));
    assert!(b05_h2.contains("auth.is_none() || !ap"));

    // 5) Lesson 6.5b (Bypass 5 & 6): %2e%2e/%5c/%00 cache deception & %2520 query canonicalization
    let l05b = std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md")).unwrap();
    let b05b_cache = extract_rust_block_containing(&l05b, "fn check_cache_deception(");
    compile_and_run_std_snippet(
        "l05b_cache_deception",
        &b05b_cache,
        r#"
        assert!(check_cache_deception("/docs/%2e%2e/secret").is_err());
        assert!(check_cache_deception("/docs/%5csecret").is_err());
        assert!(check_cache_deception("/docs/%00secret").is_err());
        "#,
    );
    let b05b_query = extract_rust_block_containing(&l05b, "fn canonicalize_query_full(");
    compile_and_run_std_snippet(
        "l05b_query_double_enc",
        &b05b_query,
        r#"
        assert!(canonicalize_query_full("/docs", Some("lang=a%2520b"), &["lang"]).is_err());
        "#,
    );

    // 6) Lesson 6.5c (Bypass 7 + MacVerifier body binding): GraphQL string braces & WebhookGuard
    let l05c = std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md")).unwrap();
    let b05c_gql = extract_rust_block_containing(&l05c, "fn scan_graphql_budget(");
    compile_and_run_std_snippet(
        "l05c_graphql_strings",
        &b05c_gql,
        r#"
        assert_eq!(scan_graphql_budget("query { x(a: \"{{{{\") { id } }", 3, 1), Ok((2, 0)));
        "#,
    );
    let b05c_wh = extract_rust_block_containing(&l05c, "fn verify_webhook(");
    compile_and_run_std_snippet(
        "l05c_webhook_body",
        &b05c_wh,
        r#"
        let mut g2 = WebhookGuard { verifier: StubHmac, window_secs: 300, max_nonces: 4, seen_nonces: HashMap::new() };
        let sig = format!("hmac:1000:5:evt_9:2:{:?}", b"{}");
        assert_eq!(g2.verify_webhook(1000, 1000, "evt_9", b"{\"tampered\":1}", &sig), Err(WebhookReject::InvalidMac));
        "#,
    );

    // 7) Lesson 6.6 (Bypass 8): /%6detrics route classification
    let l06 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md")).unwrap();
    let b06 = extract_rust_block_containing(&l06, "fn classify_route(");
    compile_and_run_std_snippet(
        "l06_classify_route",
        &b06,
        r#"
        assert_eq!(classify_route("/%6detrics"), RouteDecision::Internal);
        assert_eq!(classify_route("/metrics%20"), RouteDecision::Rejected(RejectReason::NonAsciiOrControl));
        "#,
    );
}

fn assert_l06_std_snippet_compile_fails(tag: &str, snippet: &str, extra_forged: &str) {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("rl_l06_cf_{}_{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("main.rs");
    let bin = dir.join("runner");
    let wrapped = format!("fn main() {{\n{snippet}\n{extra_forged}\n}}\n");
    std::fs::write(&src, wrapped).unwrap();
    let compile = Command::new("rustc")
        .args(["--edition=2024"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !compile.status.success(),
        "snippet `{tag}` unexpectedly compiled forged bypass!"
    );
}

#[test]
fn lesson_5_and_6_1c_encapsulation_invariants_fail_closed() {
    use std::path::Path;

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let l5_dir = root.join("level-05-web-and-databases");
    let l6_dir = root.join("level-06-web-and-application-security");

    // 1) Lesson 5.1b: AuthenticatedUser must remain sealed inside `mod auth` for `dispatch`
    let l5_01b =
        std::fs::read_to_string(l5_dir.join("01b-grpc-tonic-and-tower-middleware.md")).unwrap();
    assert!(
        !l5_01b.contains("struct AuthenticatedUser(&'static str)"),
        "Lesson 5.1b must not define an unsealed AuthenticatedUser outside mod auth"
    );
    let b5_01b = extract_l06_rust_block(&l5_01b, "fn dispatch<T: ItemsSvc>");
    assert!(
        b5_01b.contains("mod auth") && b5_01b.contains("pub struct AuthenticatedUser("),
        "Lesson 5.1b dispatch snippet must seal AuthenticatedUser inside mod auth"
    );
    compile_and_run_l06_std_snippet(
        "l5_01b_sealed_auth",
        &b5_01b,
        r#"
        assert_eq!(dispatch(&StaticItems, "/level05.Items/GetItem", Some("Bearer bad"), 9), Err("unauthenticated"));
        assert_eq!(
            dispatch(&StaticItems, "/level05.Items/GetItem", Some("Bearer valid-jwt"), 9),
            Ok("owner=alice item=9".to_string())
        );
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "l5_01b_forge_user",
        &b5_01b,
        r#"
        let _forged = AuthenticatedUser("mallory".into());
        "#,
    );

    // 2) Lesson 5.3b: MiniVault::records must stay private behind issue/revoke/prune_expired
    let l5_03b =
        std::fs::read_to_string(l5_dir.join("03b-api-keys-and-modern-access-methods.md")).unwrap();
    assert!(
        !l5_03b.contains("store.records.insert"),
        "Lesson 5.3b must not bypass MiniVault::issue via direct store.records.insert"
    );
    let b5_03b = extract_l06_rust_block(&l5_03b, "struct MiniVault");
    assert!(
        b5_03b.contains("mod vault")
            && b5_03b.contains("pub fn issue(")
            && b5_03b.contains("pub fn revoke(")
            && b5_03b.contains("pub fn prune_expired("),
        "Lesson 5.3b MiniVault must keep records private inside mod vault behind issue/revoke/prune_expired"
    );
    compile_and_run_l06_std_snippet(
        "l5_03b_sealed_vault",
        &b5_03b,
        r#"
        let mut v = MiniVault::with_capacity(1);
        assert_eq!(v.issue("a", Some(10)), Ok(()));
        assert_eq!(v.issue("b", None), Err(KeyErr::CapacityExceeded));
        assert_eq!(v.prune_expired(10), 1);
        assert_eq!(v.issue("b", None), Ok(()));
        v.revoke("b");
        assert!(v.is_revoked("b"));
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "l5_03b_bypass_records",
        &b5_03b,
        r#"
        store.records.clear();
        "#,
    );

    // 3) Lesson 6.1c: DeviceTokenVault::rotate_or_revoke enforces RFC 6265 ok_part on &str inputs
    let l6_01c =
        std::fs::read_to_string(l6_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    let b6_01c = extract_l06_rust_block(&l6_01c, "fn rotate_or_revoke(");
    assert!(
        b6_01c.contains("fn rotate_or_revoke(&mut self, sel: &str, val: &str, next: &str)")
            && b6_01c.contains("if !ok_part(sel) || !ok_part(val) || !ok_part(next)")
            && b6_01c.contains("self.digest(val)"),
        "Lesson 6.1c rotate_or_revoke must accept &str, call ok_part, and hash internally"
    );
    compile_and_run_l06_std_snippet(
        "l6_01c_device_vault",
        &b6_01c,
        r#"
        let mut vault = DeviceTokenVault::new();
        assert!(vault.register_device(7, "sel-1", "val-1").is_ok());
        assert_eq!(vault.rotate_or_revoke("sel-1", "val-1", "bad val"), RotateResult::Invalid);
        assert_eq!(vault.rotate_or_revoke("sel-1", "val-1", "val-1"), RotateResult::ValidatorReused);
        assert_eq!(vault.rotate_or_revoke("sel-1", "val-1", "val-2"), RotateResult::Authenticated(7));
        assert_eq!(vault.rotate_or_revoke("sel-1", "val-1", "val-3"), RotateResult::TheftDetected(7));
        "#,
    );
}
