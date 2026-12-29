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
                    if !h.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                        return None;
                    }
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
        assert_eq!(safe_relative_redirect("/%+a", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%+9", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%25%25%255cevil.com", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%25%25%25%255cevil.com", dec_layer), None);
        assert_eq!(decode_percent_once("/%+a"), None);
        assert_eq!(decode_percent_once("/%+9"), None);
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

    // 4) Lesson 6.1b: hash_password_argon2id must validate pepper_key.len() >= 32 without panicking
    verify_l01b_hash_password_argon2id();

    // 5) Lesson 6.4: validate_upload challenge solution JPEG test must include APP0 (0xFF, 0xE0)
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let b_upload = extract_l06_rust_block(&l04, "pub fn validate_upload(");
    assert!(
        b_upload.contains("0xFF, 0xE0"),
        "Lesson 6.4 validate_upload test JPEG must include an APP0 segment before SOF0"
    );
}

fn verify_l01b_hash_password_argon2id() {
    let l01b = read_l06_lesson("01b-passkeys-argon2id-and-mfa-hardening.md");
    let b_hash = extract_l06_rust_block(&l01b, "fn hash_password_argon2id(");
    assert!(
        b_hash.contains("pepper_key.len() < 32") && !b_hash.contains(".expect("),
        "Lesson 6.1b hash_password_argon2id must reject short pepper_key and avoid .expect()"
    );
    let b_hash_body: String = b_hash
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with("use argon2::")
                && !trimmed.starts_with("use hmac::")
                && !trimmed.starts_with("use sha2::")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let stubbed_hash_src = format!(
        r#"
#[allow(dead_code)]
mod argon2 {{
    pub enum Algorithm {{ Argon2id }}
    pub enum Version {{ V0x13 }}
    pub struct Params;
    impl Params {{
        pub fn new(_m: u32, _t: u32, _p: u32, _out: Option<usize>) -> Result<Self, ()> {{ Ok(Self) }}
    }}
    pub struct Argon2<'a>(core::marker::PhantomData<&'a ()>);
    impl<'a> Argon2<'a> {{
        pub fn new(_a: Algorithm, _v: Version, _p: Params) -> Self {{ Self(core::marker::PhantomData) }}
    }}
    pub mod password_hash {{
        pub struct SaltString(pub String);
        impl SaltString {{
            pub fn from_b64(s: &str) -> Result<Self, ()> {{ Ok(Self(s.to_string())) }}
        }}
        pub struct PasswordHashString(pub String);
        impl std::fmt::Display for PasswordHashString {{
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{ f.write_str(&self.0) }}
        }}
        pub trait PasswordHasher {{
            fn hash_password(&self, password: &[u8], salt: &SaltString) -> Result<PasswordHashString, ()>;
        }}
        impl<'a> PasswordHasher for super::Argon2<'a> {{
            fn hash_password(&self, _password: &[u8], salt: &SaltString) -> Result<PasswordHashString, ()> {{
                Ok(PasswordHashString(format!("$argon2id$v=19$m=65536,t=3,p=1${{}}$hash", salt.0)))
            }}
        }}
    }}
}}
#[allow(dead_code)]
mod sha2 {{ pub struct Sha256; }}
#[allow(dead_code)]
mod hmac {{
    pub struct Hmac<D>([u8; 32], core::marker::PhantomData<D>);
    pub struct Finalized([u8; 32]);
    impl Finalized {{ pub fn into_bytes(self) -> [u8; 32] {{ self.0 }} }}
    pub trait KeyInit: Sized {{
        fn new_from_slice(key: &[u8]) -> Result<Self, ()>;
    }}
    pub trait Mac: Sized {{
        fn update(&mut self, data: &[u8]);
        fn finalize(self) -> Finalized;
    }}
    impl<D> KeyInit for Hmac<D> {{
        fn new_from_slice(key: &[u8]) -> Result<Self, ()> {{
            let mut buf = [0u8; 32];
            for (i, b) in key.iter().take(32).enumerate() {{ buf[i] = *b; }}
            Ok(Self(buf, core::marker::PhantomData))
        }}
    }}
    impl<D> Mac for Hmac<D> {{
        fn update(&mut self, data: &[u8]) {{
            for (i, b) in data.iter().enumerate() {{ self.0[i % 32] ^= *b; }}
        }}
        fn finalize(self) -> Finalized {{ Finalized(self.0) }}
    }}
}}
use argon2::{{Algorithm, Argon2, Params, Version, password_hash::{{PasswordHasher, SaltString}}}};
use hmac::{{Hmac, KeyInit, Mac}};
use sha2::Sha256;
{b_hash_body}
"#
    );
    compile_and_run_l06_std_snippet(
        "audit_l01b_hash_password_argon2id",
        &stubbed_hash_src,
        r#"
        let salt = SaltString::from_b64("c29tZXNhbHRmb3J0ZXN0cw").expect("valid salt");
        assert_eq!(
            hash_password_argon2id("correct-horse", b"short-pepper", &salt),
            Err(HashPasswordError::WeakPepperKey)
        );
        let phc = hash_password_argon2id("correct-horse", &[0x5Au8; 32], &salt)
            .expect("32-byte pepper key must succeed");
        assert!(phc.starts_with("$argon2id$"));
        "#,
    );
}
