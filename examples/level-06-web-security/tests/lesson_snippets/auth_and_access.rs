use super::*;
use argon2::{Argon2, Params, PasswordHash, PasswordVerifier, password_hash::SaltString};
use axum::routing::delete;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const L61_SEALED_VERIFIER_RAW: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l61_sealed_verifier_raw.rs"));
const L61_AUTH_FLOW_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l61_auth_flow_raw.rs"));
const L61B_COUNTER_GUARD_RAW: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l61b_counter_guard_raw.rs"));
const L61B_HASH_SRC: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l61b_hash_password_argon2id.rs"));
const L61B_CHECK_COUNTER_SRC: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l61b_check_counter.rs"));
const L61C_VAULT_SRC: &str = include_str!(concat!(env!("OUT_DIR"), "/l61c_device_token_vault.rs"));
const L62_TENANT_VAULT_RAW: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l62_tenant_vault_raw.rs"));
const L62_ACCESS_CONTROL_RAW: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l62_access_control_raw.rs"));

#[test]
fn l61_authentication_otp_subject_and_auth_flow_invariants() {
    use l61_sealed_verifier::sealed_verifier::{StepUpVerifier, lookup_verifier};

    assert!(L61_SEALED_VERIFIER_RAW.contains("black_box("));
    let chk = lookup_verifier("alice").unwrap();
    assert!(chk.verify(b"482910"));
    assert!(!chk.verify(b"482911"));
    assert!(!chk.verify(b"48291"));
    assert!(!chk.verify(b"000000"));
    assert!(lookup_verifier("mallory").is_none());
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l61_forge_otp_check",
        L61_SEALED_VERIFIER_RAW,
        r#"let _forged = sealed_verifier::OtpCheck(*b"482910");"#,
        None,
    );

    l61_otp_guard::run();
    let mut lock = l61_otp_guard::OtpGuard::new(*b"123456");
    for _ in 0..3 {
        assert_eq!(lock.verify(b"999999"), Ok(false));
    }
    assert_eq!(
        lock.verify(b"123456"),
        Err(l61_otp_guard::OtpGuardError::LockedOrConsumed)
    );

    l61_canonical_subject_id::run();
    let lower =
        l61_canonical_subject_id::CanonicalSubjectId::parse("https://idp.corp.example#usr_42")
            .unwrap();
    let mixed =
        l61_canonical_subject_id::CanonicalSubjectId::parse("https://IdP.Corp.Example#usr_42")
            .unwrap();
    assert_ne!(lower, mixed);
    assert_eq!(lower.as_str(), "https://idp.corp.example#usr_42");
    assert_eq!(mixed.as_str(), "https://IdP.Corp.Example#usr_42");

    l61_auth_flow::run();
    let store = l61_auth_flow::auth_flow::ServerAuthStore::for_server();
    assert!(
        store
            .issue_primary("sess-1", b"wrong!", "sess-2".into())
            .is_none()
    );
    assert!(
        store
            .issue_primary("sess-1", b"s3cr3t", "sess-1".into())
            .is_none()
    );
    let p = store
        .issue_primary("sess-1", b"s3cr3t", "sess-2".into())
        .unwrap();
    assert!(
        store
            .upgrade_to_step_up(p, b"000000", "sess-3".into())
            .is_none()
    );
    let p2 = store
        .issue_primary("sess-1", b"s3cr3t", "sess-2".into())
        .unwrap();
    let up = store
        .upgrade_to_step_up(p2, b"482910", "sess-3".into())
        .unwrap();
    assert_eq!(
        l61_auth_flow::auth_flow::perform_key_rotation(&up),
        "signing key rotated"
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l61_forge_server_auth_store",
        L61_AUTH_FLOW_RAW,
        r#"let _s = auth_flow::ServerAuthStore { expected_password: *b"000000", expected_otp: *b"000000" };"#,
        None,
    );
}

#[test]
fn l61b_passkeys_counter_guard_and_argon2id_invariants() {
    use l61b_check_counter::{CounterError, PasskeyStatus as CheckStatus, check_counter};
    use l61b_counter_guard::counter_guard::{
        CounterGuard, CounterGuardError, PasskeyStatus, SyncState,
    };

    assert!(!L61B_CHECK_COUNTER_SRC.contains("frozen: bool"));
    l61b_check_counter::run();
    let (mut c0, mut s0) = (0u32, CheckStatus::Active);
    assert_eq!(check_counter(&mut c0, &mut s0, 0), Ok(()));
    assert_eq!(s0, CheckStatus::Active);
    let (mut c1, mut s1) = (5u32, CheckStatus::Active);
    assert_eq!(
        check_counter(&mut c1, &mut s1, 5),
        Err(CounterError::ClonedKeySuspected)
    );
    assert_eq!(s1, CheckStatus::Frozen);
    assert_eq!(
        check_counter(&mut c1, &mut s1, 6),
        Err(CounterError::AlreadyFrozen)
    );

    assert!(matches!(
        CounterGuard::try_new(5, SyncState::Synced),
        Err(CounterGuardError::SyncedMustStartAtZero)
    ));
    let mut synced = CounterGuard::try_new(0, SyncState::Synced).unwrap();
    assert_eq!(synced.check_counter(0), Ok(()));
    assert_eq!(
        synced.state(),
        (SyncState::Synced, PasskeyStatus::Active(0))
    );

    let mut dev_zero = CounterGuard::try_new(0, SyncState::DeviceBound).unwrap();
    assert_eq!(dev_zero.check_counter(0), Ok(()));
    assert_eq!(
        dev_zero.state(),
        (SyncState::DeviceBound, PasskeyStatus::Active(0))
    );

    let mut dev = CounterGuard::try_new(1, SyncState::DeviceBound).unwrap();
    assert_eq!(dev.check_counter(2), Ok(()));
    assert_eq!(
        dev.check_counter(2),
        Err(CounterGuardError::ClonedKeyDetected)
    );
    assert_eq!(dev.state(), (SyncState::DeviceBound, PasskeyStatus::Frozen));
    assert_eq!(dev.check_counter(3), Err(CounterGuardError::KeyFrozen));

    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l61b_forge_counter_guard",
        L61B_COUNTER_GUARD_RAW,
        r#"let _forged = counter_guard::CounterGuard { sync_state: counter_guard::SyncState::Synced, status: counter_guard::PasskeyStatus::Active(0) };"#,
        None,
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l61b_mutate_counter_guard_status",
        L61B_COUNTER_GUARD_RAW,
        r#"let mut g = counter_guard::CounterGuard::try_new(1, counter_guard::SyncState::DeviceBound).unwrap(); g.status = counter_guard::PasskeyStatus::Active(0);"#,
        None,
    );

    assert!(L61B_HASH_SRC.contains("pepper_key.len() < 32") && !L61B_HASH_SRC.contains(".expect("));
    let salt = SaltString::from_b64("c29tZXNhbHRmb3J0ZXN0cw").unwrap();
    let pepper = [0x5Au8; 32];
    assert_eq!(
        l61b_hash_password_argon2id::hash_password_argon2id(
            "correct-horse",
            b"short-pepper",
            &salt
        ),
        Err(l61b_hash_password_argon2id::HashPasswordError::WeakPepperKey)
    );
    // Real argon2::Params rejects invalid cost parameters (e.g. m_cost = 0 or t_cost = 0).
    assert!(Params::new(0, 2, 1, Some(32)).is_err());
    assert!(Params::new(19_456, 0, 1, Some(32)).is_err());
    assert!(Params::new(19_456, 2, 0, Some(32)).is_err());

    let phc = l61b_hash_password_argon2id::hash_password_argon2id("correct-horse", &pepper, &salt)
        .expect("32-byte pepper key must succeed");
    assert!(
        phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRmb3J0ZXN0cw$"),
        "unexpected real Argon2id PHC string: {phc}"
    );
    let parsed_hash = PasswordHash::new(&phc).expect("real PHC string must parse");
    let mut mac = Hmac::<Sha256>::new_from_slice(&pepper).unwrap();
    mac.update(b"correct-horse");
    let expected_digest: [u8; 32] = mac.finalize().into_bytes().into();
    assert!(
        Argon2::default()
            .verify_password(&expected_digest, &parsed_hash)
            .is_ok()
    );
    let phc_other =
        l61b_hash_password_argon2id::hash_password_argon2id("wrong-horse", &pepper, &salt)
            .expect("different password must produce distinct hash");
    assert_ne!(phc, phc_other);

    // Exercise real Argon2id verification via verify_login_equalized.
    use l61b_verify_login_equalized::{LoginVerifyError, verify_login_equalized};
    assert_eq!(
        verify_login_equalized(Some(&phc), &phc_other, "correct-horse", &pepper),
        Ok(())
    );
    assert_eq!(
        verify_login_equalized(Some(&phc), &phc_other, "wrong-horse", &pepper),
        Err(LoginVerifyError::AuthenticationDenied)
    );
    assert_eq!(
        verify_login_equalized(None, &phc_other, "correct-horse", &pepper),
        Err(LoginVerifyError::AuthenticationDenied)
    );
    assert_eq!(
        verify_login_equalized(Some(&phc), "not-a-phc", "correct-horse", &pepper),
        Err(LoginVerifyError::InvalidDummyHash)
    );
    assert_eq!(
        verify_login_equalized(Some(&phc), &phc_other, "correct-horse", b"short"),
        Err(LoginVerifyError::WeakPepperKey)
    );
}

#[test]
fn l61c_device_token_vault_enforces_cookie_parts_and_theft_revocation() {
    use l61c_device_token_vault::{DeviceTokenVault, VaultError};

    assert!(
        L61C_VAULT_SRC.contains("is_valid_cookie_part(")
            && L61C_VAULT_SRC.contains("fn rotate_or_revoke(")
            && L61C_VAULT_SRC.contains("hash_one(")
            && L61C_VAULT_SRC.contains("std::hint::black_box")
    );
    l61c_device_token_vault::run();

    let mut v = DeviceTokenVault::new();
    assert!(v.register_device(42, "", "v1").is_err());
    assert_eq!(v.register_device(42, "s1", "v1"), Ok(()));
    assert!(v.register_device(42, "s1", "v2").is_err());
    assert_eq!(v.register_device(42, "s2", "other"), Ok(()));
    for bad in ["", "a:b", "a;b"] {
        assert_eq!(
            v.rotate_or_revoke("s1", "v1", bad),
            Err(VaultError::InvalidInput)
        );
    }
    assert_eq!(
        v.rotate_or_revoke("s:1", "v1", "v2"),
        Err(VaultError::InvalidInput)
    );
    assert_eq!(
        v.rotate_or_revoke("s1", "v1;x", "v2"),
        Err(VaultError::InvalidInput)
    );
    assert_eq!(
        v.rotate_or_revoke("s1", "v1", "v1"),
        Err(VaultError::ValidatorReused)
    );
    assert_eq!(v.rotate_or_revoke("s1", "v1", "v2"), Ok(42));
    assert_eq!(
        v.rotate_or_revoke("s1", "v1", "v3"),
        Err(VaultError::TheftDetected(42))
    );
    assert_eq!(
        v.rotate_or_revoke("s2", "other", "v4"),
        Err(VaultError::InvalidInput),
        "theft must revoke all sessions for compromised user"
    );
}

#[test]
fn l62_authorization_tenant_vault_tsv_and_jpeg_entropy_invariants() {
    use l62_access_control::access_control::{
        ISSUER as AC_ISSUER, InvoiceRecord, SessionVerifier, fetch_invoice,
    };
    use l62_auth_mod::auth::{Actor, AuthError, Role as ModRole};
    use l62_classify_tsv_cell::{CellRisk, classify_tsv_cell};
    use l62_tenant_vault::tenant_vault::{ISSUER as TV_ISSUER, TenantScoped};

    assert_eq!(
        Actor::verify("tok-admin-1").unwrap().ids(),
        (1, 1, ModRole::Admin)
    );
    assert_eq!(
        Actor::verify("tok-member-2").unwrap().ids(),
        (1, 2, ModRole::Member)
    );
    assert!(matches!(
        Actor::verify("forged"),
        Err(AuthError::InvalidToken)
    ));

    assert!(!L62_TENANT_VAULT_RAW.contains("pub fn actor("));
    let adm = TV_ISSUER.verify("tok-admin-1").unwrap();
    let mem = TV_ISSUER.verify("tok-member-1").unwrap();
    assert_eq!(TenantScoped::new(1, 10, 9).access(&adm), Ok(&9));
    assert!(TenantScoped::new(2, 10, 9).access(&adm).is_err());
    assert_eq!(TenantScoped::new(1, 10, 99).access(&mem), Ok(&99));
    assert!(TenantScoped::new(1, 999, 99).access(&mem).is_err());
    assert!(TenantScoped::new(2, 10, 99).access(&mem).is_err());
    assert!(TV_ISSUER.verify("forged").is_none());

    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l62_forge_tenant_actor",
        L62_TENANT_VAULT_RAW,
        "let _forged = tenant_vault::Actor { tenant_id: 1, role: tenant_vault::Role::Admin };",
        None,
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l62_forge_auth_issuer_tuple",
        L62_TENANT_VAULT_RAW,
        "let _forged = tenant_vault::AuthIssuer(());",
        None,
    );

    let ac_adm = AC_ISSUER.verify("tok-admin").unwrap();
    let ac_mem = AC_ISSUER.verify("tok-member").unwrap();
    assert!(AC_ISSUER.verify("forged").is_none());
    let data = [
        InvoiceRecord {
            tenant_id: 1,
            invoice_id: 50,
            owner_id: 10,
        },
        InvoiceRecord {
            tenant_id: 2,
            invoice_id: 50,
            owner_id: 10,
        },
    ];
    assert_eq!(fetch_invoice(&data, &ac_mem, 50), Some(data[0]));
    assert_eq!(fetch_invoice(&data, &ac_adm, 50), Some(data[0]));
    assert!(fetch_invoice(&[data[1]], &ac_adm, 50).is_none());
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l62_forge_static_issuer_tuple",
        L62_ACCESS_CONTROL_RAW,
        "let _forged = access_control::StaticIssuer(());",
        None,
    );

    l62_auth_issuer::run();
    let mut iss = l62_auth_issuer::AuthIssuer::try_new().unwrap();
    iss.register("tok-Case-1", 1, 7, 5_000);
    assert_eq!(iss.verify_at("tok-Case-1", 1_000), Ok((1, 7)));
    assert_eq!(
        iss.verify_at("tok-case-1", 1_000),
        Err(l62_auth_issuer::SessionLookupError::UnknownToken)
    );

    assert_eq!(
        classify_tsv_cell("=CMD|' /C calc'!A0"),
        CellRisk::FormulaPrefix('=')
    );
    assert_eq!(
        classify_tsv_cell("\u{FEFF}=1+1"),
        CellRisk::FormulaPrefix('=')
    );
    assert_eq!(
        classify_tsv_cell("\u{200B}+1"),
        CellRisk::FormulaPrefix('+')
    );
    assert_eq!(
        classify_tsv_cell("ok\t=1+1"),
        CellRisk::ControlBreakout('\t')
    );
    assert_eq!(
        classify_tsv_cell("ok\r=1+1"),
        CellRisk::ControlBreakout('\r')
    );
    assert_eq!(
        classify_tsv_cell("ok\n=1+1"),
        CellRisk::ControlBreakout('\n')
    );
    assert_eq!(classify_tsv_cell("\u{200F}مرحبا"), CellRisk::Safe);
    assert_eq!(classify_tsv_cell("normal value"), CellRisk::Safe);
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

    l62_scan_jpeg_entropy::run();
    let entropy = [0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF, 0xD9];
    assert_eq!(l62_scan_jpeg_entropy::scan_jpeg_entropy(&entropy, 0), Ok(7));
    assert!(l62_scan_jpeg_entropy::scan_jpeg_entropy(&[0x12, 0x34, 0xFF], 0).is_err());
    let real_jpeg = [
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0A, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', 0xFF, 0xC0,
        0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0x01, 0xFF, 0xDA,
        0x00, 0x04, 0x01, 0x00, 0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF, 0xD9,
    ];
    let stripped = level_06_web_security::injection::strip_jpeg_exif_metadata(&real_jpeg)
        .expect("companion crate must strip real JPEG");
    assert!(!stripped.windows(4).any(|w| w == b"Exif"));
    assert!(stripped.windows(2).any(|w| w == [0xFF, 0xC0]));
    assert!(
        level_06_web_security::injection::strip_jpeg_exif_metadata(&[0xFF, 0xD8, 0xFF, 0xD9, b'X'])
            .is_err()
    );
}

#[tokio::test]
async fn l62_update_profile_and_extract_actor_enforce_auth_and_dto_strictness() {
    use axum::http::HeaderMap;

    let app = Router::new().route("/api/profile", post(l62_update_profile::update_profile));
    let valid_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"display_name":"Nadia","bio":"Rust dev"}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(valid_req).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let extra_req = Request::builder()
        .method("POST")
        .uri("/api/profile")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"display_name":"Nadia","role":"admin"}"#))
        .unwrap();
    assert_eq!(
        app.oneshot(extra_req).await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let mut issuer = AuthIssuer::try_new().expect("valid auth issuer");
    issuer
        .register_session("tok-nadia-42", (7, 42, Role::Member))
        .unwrap();

    let mut authed = HeaderMap::new();
    authed.insert(
        header::AUTHORIZATION,
        "Bearer tok-nadia-42".parse().unwrap(),
    );
    let actor = l62_extract_actor::extract_actor(&authed, &issuer).unwrap();
    assert_eq!((actor.user_id(), actor.tenant_id()), (42, 7));

    assert_eq!(
        l62_extract_actor::extract_actor(&HeaderMap::new(), &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );
    let mut raw_headers = HeaderMap::new();
    raw_headers.insert("x-user-id", "42".parse().unwrap());
    raw_headers.insert("x-tenant-id", "7".parse().unwrap());
    assert_eq!(
        l62_extract_actor::extract_actor(&raw_headers, &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );
    let mut forged = raw_headers;
    forged.insert(
        header::AUTHORIZATION,
        "Bearer forged-token-999".parse().unwrap(),
    );
    assert_eq!(
        l62_extract_actor::extract_actor(&forged, &issuer),
        Err(StatusCode::UNAUTHORIZED)
    );
    let mut expired_issuer = AuthIssuer::try_new().expect("valid auth issuer");
    expired_issuer
        .register_session_at("tok-expired-42", (7, 42, Role::Member), 1_000, 60)
        .unwrap();
    let mut expired = HeaderMap::new();
    expired.insert(
        header::AUTHORIZATION,
        "Bearer tok-expired-42".parse().unwrap(),
    );
    assert_eq!(
        l62_extract_actor::extract_actor(&expired, &expired_issuer),
        Err(StatusCode::UNAUTHORIZED)
    );
}

fn sign_ops_token(key: &[u8; 32], user_id: u64, role: &str) -> String {
    let payload = format!("{user_id}:{role}");
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("valid HMAC key");
    mac.update(l62b_delete_deployment_safe::TOKEN_DOMAIN);
    mac.update(payload.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(64);
    for byte in tag {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("{payload}:{hex}")
}

#[tokio::test]
async fn l62b_delete_deployment_rebac_and_export_policy_invariants() {
    let signing_key = *b"test-ops-hmac-signing-key-32byte";
    let state = Arc::new(l62b_delete_deployment_safe::AuthState { signing_key });
    let app = Router::new()
        .route(
            "/api/admin/deployments/{id}",
            delete(l62b_delete_deployment_safe::delete_deployment_safe),
        )
        .with_state(state);

    let req = |auth: Option<String>, raw_role: bool| {
        let mut b = Request::builder()
            .method("DELETE")
            .uri("/api/admin/deployments/42");
        if raw_role {
            b = b.header("x-role", "release-admin");
        }
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        b.body(Body::empty()).unwrap()
    };

    assert_eq!(
        app.clone().oneshot(req(None, true)).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Some(format!("Bearer 7:release-admin:{}", "00".repeat(32))),
                false
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let zero_uid = sign_ops_token(&signing_key, 0, "release-admin");
    assert_eq!(
        app.clone()
            .oneshot(req(Some(format!("Bearer {zero_uid}")), false))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let analyst = sign_ops_token(&signing_key, 11, "analyst");
    assert_eq!(
        app.clone()
            .oneshot(req(Some(format!("Bearer {analyst}")), false))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let admin = sign_ops_token(&signing_key, 99, "release-admin");
    assert_eq!(
        app.oneshot(req(Some(format!("Bearer {admin}")), false))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    use l62b_can_view_object::{RebacError, Relation, RelationTuple, can_view_object};
    l62b_can_view_object::run();
    let rel = |subject, relation, object| RelationTuple {
        subject,
        relation,
        object,
    };
    let chain = [
        rel("user:a", Relation::Member, "team:eng"),
        rel("team:eng", Relation::Viewer, "folder:q4"),
        rel("folder:q4", Relation::Parent, "doc:budget"),
    ];
    assert_eq!(
        can_view_object(&chain, "team:eng", "folder:q4", 0, 0),
        Ok(true)
    );
    assert_eq!(
        can_view_object(&chain, "user:a", "doc:budget", 2, 8),
        Ok(true)
    );
    assert_eq!(
        can_view_object(&chain, "user:a", "doc:budget", 1, 8),
        Err(RebacError::DepthLimitExceeded)
    );
    let group_cycle = [
        rel("user:a", Relation::Member, "g:1"),
        rel("g:1", Relation::Member, "g:2"),
        rel("g:2", Relation::Member, "g:1"),
    ];
    assert_eq!(
        can_view_object(&group_cycle, "user:a", "doc:x", 2, 16),
        Ok(false)
    );
    assert_eq!(
        can_view_object(&group_cycle, "user:a", "doc:x", 2, 1),
        Err(RebacError::NodeBudgetExceeded)
    );
    assert_eq!(l62b_authorize_export::run(), (true, true, true));
}
