#![forbid(unsafe_code)]

//! مثال تنفيذي شامل للمستوى 6: بوابة أمن تطبيقات ويب متعددة الطبقات بلغة Rust.
//!
//! يوضح الدمج العملي للوحدات السبع (`auth`, `modern_auth`, `access`, `policy`, `csrf`, `injection`, `protocol`)
//! دون أي `unsafe` أو `panic!` على المدخلات غير الموثوقة.

use ed25519_dalek::{Signer, SigningKey};
use level_06_web_security::access::{
    Actor, AuthIssuer, PageRequest, Role, TenantScoped, sanitize_csv_cell,
};
use level_06_web_security::auth::{
    AuthSession, CanonicalEmail, ConstantTimeOtpVerifier, ConstantTimePasswordVerifier,
    DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, Hs256Key, JwtClaims,
    JwtValidationPolicy, LoginRateLimiter, SafeJwtHeader, sign_jwt_hs256, validate_jwt_hs256,
};
use level_06_web_security::csrf::{
    AllowedOriginSet, CsrfTokenManager, SecurityHeaders, require_json_content_type,
    validate_origin_or_referer, verify_fetch_metadata,
};
use level_06_web_security::injection::{
    OrderByClause, escape_html, safe_join_relative_path, strip_jpeg_exif_metadata,
    validate_image_upload,
};
use level_06_web_security::modern_auth::{
    AssertionInput, FLAG_UP, FLAG_UV, OAuthMixUpGuard, PasskeySyncState, RecoveryService,
    RememberMeStore, StoredPasskey, TotpMaxSkew, TotpReplayGuard, UserVerificationRequirement,
    WebAuthnVerifier, build_authenticator_data, compute_rp_id_hash,
};
use level_06_web_security::policy::{
    Action as PolicyAction, Capability, Classification, DEFAULT_MAX_TRAVERSAL_DEPTH, EntityRef,
    EnvironmentAttributes, MfaStatus, NetworkTrust, PolicyAuthority, PolicyRole, RbacPolicy,
    RebacGraph, Relation, ResourceAttributes, ResourceLockState, ScheduleWindow, evaluate_abac,
};
use level_06_web_security::protocol::{
    ActorContext, ActorRole, AtomicQuotaGuard, AuthIssuer as GraphQlAuthIssuer, CacheKeyPolicy,
    CacheKeyRequest, CacheVisibility, FieldAuthzPolicy, FieldAuthzRule, GraphQlGuardPolicy,
    IdempotentReservationGuard, canonicalize_cache_key, check_graphql_budget, is_safe_ssrf_ip,
    parse_http1_framing, validate_cache_response_headers, validate_graphql_document,
    validate_safe_redirect,
};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

type DemoResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn demo_auth_and_identity() -> DemoResult<String> {
    // 1) Auth & Identity (6.1)
    let email = CanonicalEmail::parse("  SecOps@Company.COM ")?;
    let jwt_key = Hs256Key::new(*b"demo-jwt-hmac-secret-32-bytes-ok");
    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.com",
        "api.example.com",
        Some("JWT"),
        1_500,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )?
    .try_with_separate_leeways(0, DEFAULT_JWT_MAX_LEEWAY_SECS)?;
    let header = SafeJwtHeader::hs256()
        .with_typ("JWT")?
        .with_kid("k-2026-01")?;
    let claims = JwtClaims {
        sub: email.as_str().into(),
        iss: "https://auth.example.com".into(),
        aud: "api.example.com".into(),
        jti: None,
        exp: 2_000,
        nbf: Some(1_000),
        iat: Some(1_000),
    };
    let token = sign_jwt_hs256(&jwt_key, &header, &claims)?;
    let verified = validate_jwt_hs256(token.as_str(), &jwt_key, &policy)?;
    let pwd_verifier = ConstantTimePasswordVerifier::new("demo-strong-password")?;
    let mfa_verifier = ConstantTimeOtpVerifier::new("482910")?;
    let pwd_session =
        AuthSession::new("sess-06")?.verify_password("demo-strong-password", &pwd_verifier)?;
    let pwd_session_id = pwd_session.session_id().to_string();
    assert_ne!(pwd_session_id, "sess-06");
    let session = pwd_session.verify_mfa("482910", &mfa_verifier)?;
    assert_ne!(session.session_id(), pwd_session_id);
    let limiter = LoginRateLimiter::try_new(3, 60, 300)?;
    limiter.check_allowed(email.as_str(), 1_500)?;
    let mfa_receipt = session.perform_privileged_action("rotate_api_key");
    assert!(!mfa_receipt.contains(session.session_id()));
    println!(
        "1) Auth: email={}, jwt.sub={}, mfa_action={mfa_receipt}, secret={jwt_key:?}",
        email.as_str(),
        verified.sub,
    );
    Ok(session.session_id().to_string())
}

fn demo_modern_auth(session_id: &str) -> DemoResult {
    // 1b) Modern Auth, Recovery & Enterprise Identity (6.1b & 6.1c)
    let mut recovery = RecoveryService::try_new()?;
    let email_tok = recovery.issue_email_verify(42, "ev-demo-1")?;
    assert_eq!(recovery.complete_email_verify(email_tok)?, 42);
    let reset_tok = recovery.issue_password_reset(42, "pr-demo-1")?;
    let session_ver = recovery.complete_password_reset(reset_tok)?;

    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut webauthn = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash)?;
    let passkey_signer = SigningKey::from_bytes(&[0x33u8; 32]);
    webauthn.register_credential(
        "cred-demo-hw",
        StoredPasskey::try_new(
            42,
            passkey_signer.verifying_key().to_bytes(),
            10,
            PasskeySyncState::DeviceBound,
        )?,
    )?;
    webauthn.issue_challenge("ch-demo-1", 42, UserVerificationRequirement::Required)?;
    let auth_data = build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, 11);
    let client_data_json =
        br#"{"type":"webauthn.get","challenge":"ch-demo-1","origin":"https://auth.example.com"}"#;
    let client_data_hash: [u8; 32] = Sha256::digest(client_data_json).into();
    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(&client_data_hash);
    let sig = passkey_signer.sign(&signed_msg).to_bytes();
    webauthn.verify_assertion(&AssertionInput {
        claimed_user_id: 42,
        credential_id: "cred-demo-hw",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: "ch-demo-1",
        flags: FLAG_UP | FLAG_UV,
        sign_count: 11,
        authenticator_data: &auth_data,
        client_data_json,
        signature: &sig,
    })?;

    let mut totp_guard = TotpReplayGuard::try_new()?;
    let totp_skew = TotpMaxSkew::try_new(1)?;
    totp_guard.accept_step(42, 58_000_200, 58_000_200, totp_skew)?;
    assert!(
        totp_guard
            .accept_step(42, 58_000_200, 58_000_200, totp_skew)
            .is_err()
    );

    let mut remember_me = RememberMeStore::try_new()?;
    let initial_cookie = remember_me.issue(42, "sel-demo", "val-demo-1")?;
    let (rm_uid, rotated_cookie) =
        remember_me.verify_and_rotate(initial_cookie.as_str(), "val-demo-2")?;
    assert_eq!(rm_uid, 42);
    assert_ne!(rotated_cookie.as_str(), initial_cookie.as_str());

    let mut mixup_guard = OAuthMixUpGuard::try_new()?;
    mixup_guard.start_flow("state-demo-1", session_id, "https://idp-a.example.com")?;
    let verified_iss = mixup_guard.verify_callback(
        "state-demo-1",
        session_id,
        Some("https://idp-a.example.com"),
    )?;
    println!(
        "1b) Modern Auth: recovery_session_ver={session_ver}, webauthn=OK, totp_replay=BLOCKED, remember_me_rotated=OK, rfc9207_iss={verified_iss}"
    );
    Ok(())
}

fn demo_access_control() -> DemoResult {
    // 2) Access Control & Data Exposure (6.2)
    let record = TenantScoped::new(10, 42, "invoice-9901");
    let mut actor_issuer = AuthIssuer::try_new()?;
    actor_issuer.register_session("demo-owner-session", (10, 42, Role::Member))?;
    actor_issuer.register_session("demo-cross-tenant-session", (99, 42, Role::Admin))?;
    let owner = Actor::authenticate("demo-owner-session", &actor_issuer)?;
    let cross_tenant = Actor::authenticate("demo-cross-tenant-session", &actor_issuer)?;
    let invoice = record.access(&owner)?;
    assert!(record.access(&cross_tenant).is_err());
    let safe_csv = sanitize_csv_cell("=HYPERLINK(\"http://evil\")");
    let page = PageRequest::clamped(1, 500);
    println!(
        "2) Access: tenant_record={invoice}, cross_tenant=DENIED, csv={safe_csv}, clamped_per_page={}",
        page.per_page()
    );
    Ok(())
}

fn demo_policy_and_rebac() -> DemoResult {
    // 2b) RBAC, ABAC & Two-Phase ReBAC Policy Engine (6.2b)
    let rbac_decision = RbacPolicy::authorize(PolicyRole::Reviewer, Capability::ApproveDocument)?;
    assert!(rbac_decision.is_allowed());
    assert!(RbacPolicy::authorize(PolicyRole::Viewer, Capability::DeleteDocument).is_err());

    let authority = PolicyAuthority::try_new("auth.example.com")?;
    let subject = authority.issue_subject(
        7,
        10,
        PolicyRole::Contributor,
        Classification::Confidential,
        MfaStatus::Verified,
    )?;
    let resource = ResourceAttributes::try_new(
        100,
        10,
        7,
        Classification::Confidential,
        ResourceLockState::Unlocked,
    )?;
    let env = EnvironmentAttributes::new(ScheduleWindow::BusinessHours, NetworkTrust::Corporate);
    let abac_decision = evaluate_abac(&authority, &subject, &resource, PolicyAction::Write, &env)?;
    assert!(abac_decision.is_allowed());

    let untrusted_authority = PolicyAuthority::try_new("auth.example.com")?;
    let forged_admin = untrusted_authority.issue_subject(
        7,
        10,
        PolicyRole::Admin,
        Classification::Restricted,
        MfaStatus::Verified,
    )?;
    assert!(
        evaluate_abac(
            &authority,
            &forged_admin,
            &resource,
            PolicyAction::Delete,
            &env
        )
        .is_err()
    );

    let nadia = EntityRef::try_new("user", 1)?;
    let team_core = EntityRef::try_new("group", 10)?;
    let folder_sec = EntityRef::try_new("folder", 100)?;
    let doc_plan = EntityRef::try_new("doc", 500)?;
    let mut graph = RebacGraph::new();
    graph.try_add_tuple(nadia, Relation::MemberOf, team_core)?;
    graph.try_add_tuple(team_core, Relation::Viewer, folder_sec)?;
    graph.try_add_tuple(folder_sec, Relation::ParentOf, doc_plan)?;
    let rebac_decision = graph.check_access(
        nadia,
        Relation::Viewer,
        doc_plan,
        DEFAULT_MAX_TRAVERSAL_DEPTH,
    )?;
    assert!(rebac_decision.is_allowed());
    assert!(
        graph
            .check_access(
                nadia,
                Relation::Editor,
                doc_plan,
                DEFAULT_MAX_TRAVERSAL_DEPTH
            )
            .is_err()
    );

    println!("2b) Policy: rbac=OK, abac_write=OK, rebac_viewer=OK (Editor=DENIED)");
    Ok(())
}

fn demo_csrf_and_headers(session_id: &str) -> DemoResult {
    // 3) Deep CSRF, Fetch Metadata, Origin & Clickjacking Headers (6.3)
    let csrf = CsrfTokenManager::try_new(b"demo-csrf-hmac-secret-32-bytes!!".to_vec())?;
    let csrf_token = csrf.issue_token(session_id)?;
    csrf.verify_double_submit(session_id, csrf_token.as_str(), csrf_token.as_str())?;
    verify_fetch_metadata("POST", Some("same-origin"), Some("cors"))?;
    let allowed_origins = AllowedOriginSet::try_new(&["https://app.example.com"])?;
    validate_origin_or_referer(Some("https://app.example.com"), None, &allowed_origins)?;
    require_json_content_type(Some("application/json; charset=utf-8"))?;
    let sec_headers = SecurityHeaders::strict_default();
    println!(
        "3) CSRF: double-submit=OK, fetch-metadata=OK, security_headers={}",
        sec_headers.as_slice().len()
    );
    Ok(())
}

fn demo_injection_and_uploads() -> DemoResult {
    // 4) Injection, Zip Slip, XSS, Magic Bytes & EXIF Strip (6.4)
    let order = OrderByClause::parse("created_at", "desc")?;
    let safe_path = safe_join_relative_path(Path::new("/srv/uploads"), "avatars/u42.png")?;
    assert!(safe_join_relative_path(Path::new("/srv/uploads"), "../../etc/passwd").is_err());
    let escaped = escape_html("<img src=x onerror=alert(1)>");
    let minimal_png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
        0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR length=13
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
        0x08, 0x02, 0x00, 0x00, 0x00, // 8-bit RGB
        0x90, 0x77, 0x53, 0xDE, // IHDR CRC
        0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', // IEND length=0
        0xAE, 0x42, 0x60, 0x82, // IEND CRC
    ];
    let png_fmt = validate_image_upload(&minimal_png, 1024)?;
    let synthetic_jpeg = [
        0xFF, 0xD8, // SOI
        0xFF, 0xE1, 0x00, 0x0C, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', b'S',
        b'!', // APP1 EXIF
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
        0x00, // SOF0 1x1
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, // SOS + scan byte
        0xFF, 0xD9, // EOI
    ];
    let jpg_fmt = validate_image_upload(&synthetic_jpeg, 1024)?;
    let stripped_jpeg = strip_jpeg_exif_metadata(&synthetic_jpeg)?;
    println!(
        "4) Injection: sql='{}', path={}, html='{}', upload={png_fmt:?}/{jpg_fmt:?}, jpeg_exif_stripped={}B",
        order.to_sql(),
        safe_path.display(),
        escaped,
        stripped_jpeg.len()
    );
    Ok(())
}

fn demo_protocol_and_concurrency() -> DemoResult {
    // 5) Protocol, SSRF, HTTP Smuggling, Cache, Open Redirect, GraphQL & Concurrency (6.5, 6.5b, 6.5c & 6.6)
    let imds_v6 = IpAddr::from_str("::ffff:169.254.169.254")?;
    let public_ip = IpAddr::from_str("93.184.216.34")?;
    assert!(!is_safe_ssrf_ip(imds_v6));
    assert!(is_safe_ssrf_ip(public_ip));

    // HTTP Request Smuggling (RFC 9112)
    let ok_framing = parse_http1_framing(
        "POST /api/pay HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 8\r\n\r\n",
    )?;
    assert!(parse_http1_framing(
        "POST / HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .is_err());

    // Web Cache Poisoning & Deception
    let cache_policy = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account"]);
    let cache_key = canonicalize_cache_key(
        &CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/docs",
            query: Some("utm=1&lang=ar"),
            body_len: 0,
            headers: &[],
        },
        &cache_policy,
    )?;
    validate_cache_response_headers(
        CacheVisibility::Authenticated,
        Some("no-store, private"),
        None,
        &[],
    )?;

    // Open Redirect (including percent-encoded backslash & double-encoding bypasses)
    let redirect = validate_safe_redirect("/settings", &["app.example.com"])?;
    assert!(validate_safe_redirect("/\\evil.com", &["app.example.com"]).is_err());
    assert!(validate_safe_redirect("/%5cevil.com", &["app.example.com"]).is_err());
    assert!(validate_safe_redirect("/%255cevil.com", &["app.example.com"]).is_err());

    // GraphQL budget + document policy + per-resolver field authorization
    let gql_policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)?
        .try_with_max_aliases(3)?
        .try_with_max_cost(10)?
        .try_with_max_batch_size(5)?;
    let gql = check_graphql_budget("query { viewer { id email } }", &gql_policy)?;
    let gql_doc = validate_graphql_document("query { viewer { id email } }", &gql_policy)?;
    let mut field_authz = FieldAuthzPolicy::new();
    field_authz.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
    let mut gql_issuer = GraphQlAuthIssuer::try_new()?;
    gql_issuer.register_session("demo-gql-viewer", ("user-viewer", ActorRole::Member))?;
    let viewer = ActorContext::authenticate("demo-gql-viewer", &gql_issuer)?;
    assert!(
        field_authz
            .authorize_field("User", "salary", &viewer, Some("user-owner"))
            .is_err()
    );

    // Race Conditions: IdempotentReservationGuard + AtomicQuotaGuard (CAS)
    let guard = IdempotentReservationGuard::try_new(100)?;
    let r1 = guard.reserve("idem-001", 40)?;
    let r2 = guard.reserve("idem-001", 40)?;
    let cas_quota = AtomicQuotaGuard::new(50);
    let cas_rem = cas_quota.try_consume(20)?;
    println!(
        "5) Protocol: imds_v6_blocked=true, framing={ok_framing:?}, cache_key={cache_key}, redirect={redirect}, gql_depth={}/{}, reserve={r1:?} -> replay={r2:?}, cas_rem={cas_rem}",
        gql.max_depth_seen, gql_doc.estimated_cost
    );
    Ok(())
}

fn main() -> DemoResult {
    let session_id = demo_auth_and_identity()?;
    demo_modern_auth(&session_id)?;
    demo_access_control()?;
    demo_policy_and_rebac()?;
    demo_csrf_and_headers(&session_id)?;
    demo_injection_and_uploads()?;
    demo_protocol_and_concurrency()?;
    Ok(())
}
