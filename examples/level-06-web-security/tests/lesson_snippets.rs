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
    use level_06_web_security::csrf::{CsrfError, validate_cors_policy};
    use std::path::Path;

    let vectors = [":0443", ":00080", ":+443"];
    for port in vectors {
        let origin = format!("https://app.example.com{port}");
        for allow_credentials in [false, true] {
            assert_eq!(
                validate_cors_policy(&origin, allow_credentials),
                Err(CsrfError::UntrustedOrigin),
                "companion crate must reject non-canonical CORS port {origin:?} (allow_credentials={allow_credentials})"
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
