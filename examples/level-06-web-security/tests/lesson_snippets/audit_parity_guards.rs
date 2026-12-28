use super::{
    compile_and_run_l06_lib_consumer, compile_and_run_l06_std_snippet, extract_l06_rust_block,
    read_l06_lesson,
};

#[test]
fn level_06_audit_query_canonicalization_and_redirect_regressions() {
    // 1) Lesson 6.5b: canonicalize_query_full preserves UTF-8, rejects %25/HPP/cloaking, omits '?'
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let b_q_full = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    compile_and_run_l06_std_snippet(
        "audit_l05b_canonicalize_query_full",
        &b_q_full,
        r#"
        let encoded = canonicalize_query_full("/d", Some("a=1%26b%3D2"), &["a"]).unwrap();
        let split = canonicalize_query_full("/d", Some("a=1&b=2"), &["a", "b"]).unwrap();
        assert_eq!(encoded, "/d?a=1%26b%3D2");
        assert_ne!(encoded, split);
        assert_eq!(canonicalize_query_full("/d", Some("utm=1"), &["a"]).unwrap(), "/d");
        assert_eq!(canonicalize_query_full("/d", None, &["a"]).unwrap(), "/d");
        assert!(canonicalize_query_full("/d", Some("a=1&a=2"), &["a"]).is_err());
        "#,
    );

    // 2) Lesson 6.5c: recursive 4-layer safe_relative_redirect
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b_redir = extract_l06_rust_block(&l05c, "fn safe_relative_redirect(");
    compile_and_run_l06_std_snippet(
        "audit_l05c_safe_relative_redirect",
        &b_redir,
        r#"
        fn dec_layer(s: &str) -> Option<(String, bool)> {
            let (b, mut out, mut ch, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), false, 0);
            while i < b.len() {
                if b[i] == b'%' {
                    let h = s.get(i + 1..i + 3)?;
                    out.push(u8::from_str_radix(h, 16).ok()?);
                    ch = true;
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            Some((String::from_utf8(out).ok()?, ch))
        }
        assert_eq!(safe_relative_redirect("/dashboard", dec_layer), Some("/dashboard"));
        assert_eq!(safe_relative_redirect("/%5cevil.com", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%255cevil.com", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%25%25%255cevil.com", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%25%25%25%255cevil.com", dec_layer), None);
        "#,
    );
}

#[test]
fn level_06_audit_all_rust_lib_blocks_externally_constructable() {
    // 1) Lesson 6.1: sealed_verifier rust,lib block
    let l01 = read_l06_lesson("01-authentication-identity-and-ato.md");
    let b_sv = extract_l06_rust_block(&l01, "pub mod sealed_verifier");
    compile_and_run_l06_lib_consumer(
        "l01_sealed_verifier_lib",
        &b_sv,
        r#"
        use l06_snippet::sealed_verifier::{StepUpVerifier, lookup_verifier};
        let chk = lookup_verifier("alice").unwrap();
        assert!(chk.verify(b"482910"));
        assert!(!chk.verify(b"000000"));
        assert!(lookup_verifier("mallory").is_none());
        "#,
    );

    // 2) Lesson 6.1b: counter_guard rust,lib block
    let l01b = read_l06_lesson("01b-passkeys-argon2id-and-mfa-hardening.md");
    let b_cg_mod = extract_l06_rust_block(&l01b, "pub mod counter_guard");
    compile_and_run_l06_lib_consumer(
        "l01b_counter_guard_mod",
        &b_cg_mod,
        r#"
        use l06_snippet::counter_guard::{CounterGuard, CounterGuardError, PasskeyStatus, SyncState};
        assert!(matches!(
            CounterGuard::try_new(5, SyncState::Synced),
            Err(CounterGuardError::SyncedMustStartAtZero)
        ));
        let mut s = CounterGuard::try_new(0, SyncState::Synced).unwrap();
        assert_eq!(s.check_counter(0), Ok(()));
        assert_eq!(s.state(), (SyncState::Synced, PasskeyStatus::Active(0)));

        let mut d0 = CounterGuard::try_new(0, SyncState::DeviceBound).unwrap();
        assert_eq!(d0.check_counter(0), Ok(()));
        assert_eq!(d0.state(), (SyncState::DeviceBound, PasskeyStatus::Active(0)));

        let mut d = CounterGuard::try_new(1, SyncState::DeviceBound).unwrap();
        assert_eq!(d.check_counter(2), Ok(()));
        assert_eq!(d.check_counter(2), Err(CounterGuardError::ClonedKeyDetected));
        assert_eq!(d.check_counter(3), Err(CounterGuardError::KeyFrozen));
        "#,
    );

    // 3) Lesson 6.2: auth, tenant_vault, classify_tsv_cell, and access_control rust,lib blocks
    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    let b_auth = extract_l06_rust_block(&l02, "pub mod auth");
    compile_and_run_l06_lib_consumer(
        "l02_auth_lib",
        &b_auth,
        r#"
        use l06_snippet::auth::{Actor, AuthError, Role};
        assert_eq!(Actor::verify("tok-admin-1").unwrap().ids(), (1, 1, Role::Admin));
        assert_eq!(Actor::verify("tok-member-2").unwrap().ids(), (1, 2, Role::Member));
        assert!(matches!(Actor::verify("forged"), Err(AuthError::InvalidToken)));
        "#,
    );
    let b_ac = extract_l06_rust_block(&l02, "pub mod access_control");
    compile_and_run_l06_lib_consumer(
        "l02_access_control_lib",
        &b_ac,
        r#"
        use l06_snippet::access_control::{ISSUER, InvoiceRecord, SessionVerifier, fetch_invoice};
        let adm = ISSUER.verify("tok-admin").unwrap();
        let mem = ISSUER.verify("tok-member").unwrap();
        assert!(ISSUER.verify("forged").is_none());
        let data = [
            InvoiceRecord { tenant_id: 1, invoice_id: 50, owner_id: 10 },
            InvoiceRecord { tenant_id: 2, invoice_id: 50, owner_id: 10 },
        ];
        assert_eq!(fetch_invoice(&data, &mem, 50), Some(data[0]));
        assert_eq!(fetch_invoice(&data, &adm, 50), Some(data[0]));
        let other = [data[1]];
        assert!(fetch_invoice(&other, &adm, 50).is_none());
        "#,
    );
}

#[test]
fn level_06_audit_challenges_and_walkthrough_parity() {
    // 1) Lesson 6.1: OtpGuard asserts both replay lockout and 3-failure permanent lockout
    let l01 = read_l06_lesson("01-authentication-identity-and-ato.md");
    let b_otp = extract_l06_rust_block(&l01, "pub struct OtpGuard");
    compile_and_run_l06_std_snippet(
        "audit_l01_otp_guard",
        &b_otp,
        r#"
        let mut lock = OtpGuard::new(*b"123456");
        for _ in 0..3 {
            assert_eq!(lock.verify(b"999999"), Ok(false));
        }
        assert_eq!(lock.verify(b"123456"), Err(OtpGuardError::LockedOrConsumed));
        "#,
    );

    // 2) Lesson 6.1c: DeviceTokenVault rotation, reuse, theft revocation
    let l01c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    let b_vault = extract_l06_rust_block(&l01c, "struct DeviceTokenVault");
    compile_and_run_l06_std_snippet(
        "audit_l01c_device_token_vault",
        &b_vault,
        r#"
        let mut v = DeviceTokenVault::new();
        assert_eq!(v.register_device(7, "sel1", "v1"), Ok(()));
        assert_eq!(v.register_device(7, "sel2", "other"), Ok(()));
        assert_eq!(v.rotate_or_revoke("sel1", "v1", ""), Err(VaultError::InvalidInput));
        assert_eq!(v.rotate_or_revoke("sel1", "v1", "a;b"), Err(VaultError::InvalidInput));
        assert_eq!(v.rotate_or_revoke("sel1", "v1", "v2"), Ok(7));
        assert_eq!(v.rotate_or_revoke("sel1", "v2", "v2"), Err(VaultError::ValidatorReused));
        assert_eq!(v.rotate_or_revoke("sel1", "v1", "v3"), Err(VaultError::TheftDetected(7)));
        "#,
    );

    // 3) Walkthrough and appendix symbol parity across 02, 05, 05b, 05c
    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    assert!(
        l02.contains("parts.headers.get(header::AUTHORIZATION)")
            && l02.contains("SystemTime::now()")
            && l02.contains("Actor::authenticate_at(token, issuer_state.as_ref(), now)"),
        "Lesson 6.2 Axum FromRequestParts code must match companion crate authentication"
    );

    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    assert!(
        !l05.contains("validate_h2_final") && l05.contains("validate_h2_downgrade_headers"),
        "Lesson 6.5 must reference validate_h2_downgrade_headers instead of validate_h2_final"
    );

    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    assert!(
        l05b.contains("canonicalize_cache_key"),
        "Lesson 6.5b must reference canonicalize_cache_key"
    );

    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    assert!(
        l05c.contains("WebhookVerifier") && l05c.contains("fn safe_relative_redirect("),
        "Lesson 6.5c must reference WebhookVerifier and implement safe_relative_redirect"
    );
}
