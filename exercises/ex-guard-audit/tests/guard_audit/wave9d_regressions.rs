use ex_guard_audit::{
    audit_app_state_and_order_by, audit_canonical_ed25519_key, audit_primitive_policy_enums,
    audit_stack_buf_zeroize, audit_ttl_store_hygiene,
};
use ex_guard_kit::ast::ParsedSource;

fn test_canonical_ed25519_key_ast_audit() {
    for (label, src, expected_kind) in [
        (
            "lifetime-qualified &'a VerifyingKey",
            "pub fn verify_eddsa_token<'a>(vk: &'a VerifyingKey, msg: &[u8]) -> bool { true }",
            "raw_ed25519_verifying_key_param",
        ),
        (
            "mutable &mut VerifyingKey",
            "pub fn verify_ed25519_sig(vk: &mut VerifyingKey, msg: &[u8]) -> bool { true }",
            "raw_ed25519_verifying_key_param",
        ),
        (
            "Option<&VerifyingKey>",
            "pub fn eddsa_verify_opt(vk: Option<&ed25519_dalek::VerifyingKey>) -> bool { true }",
            "raw_ed25519_verifying_key_param",
        ),
        (
            "raw &[u8; 32]",
            "pub fn fuzz_eddsa_verify_bytes(pk: &[u8; 32], sig: &[u8]) {}",
            "raw_ed25519_bytes32_param",
        ),
        (
            "missing CanonicalEd25519Key",
            "pub fn verify_eddsa_payload(msg: &[u8], sig: &[u8]) -> bool { true }",
            "missing_canonical_ed25519_key_param",
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse canonical_ed25519 test");
        let findings = audit_canonical_ed25519_key(&parsed);
        assert!(
            findings.iter().any(|f| f.kind == expected_kind),
            "expected `{expected_kind}` for {label}, got: {findings:?}"
        );
    }

    // Safe usages must NOT be flagged.
    for safe_src in [
        "pub fn verify_eddsa_token(vk: &CanonicalEd25519Key, msg: &[u8]) -> bool { true }",
        "pub fn verify_ed25519_opt<'a>(vk: Option<&'a CanonicalEd25519Key>) -> bool { true }",
        "#[cfg(test)] mod tests { fn verify_eddsa_test(vk: &VerifyingKey) {} }",
    ] {
        let parsed = ParsedSource::parse(safe_src).expect("parse safe canonical_ed25519 test");
        let findings = audit_canonical_ed25519_key(&parsed);
        assert!(
            findings.is_empty(),
            "safe canonical_ed25519 case must not be flagged: {findings:?}"
        );
    }
}

fn test_zeroize_rule_hardening() {
    // 1. Secret scalar field on struct (not in SCALAR_METADATA_FIELD_NAMES) must be flagged.
    let scalar_secret_src = r#"
        struct KeyHandle {
            secret_key: u64,
            len: usize,
        }
        impl Drop for KeyHandle {
            fn drop(&mut self) {
                self.secret_key = 0;
                self.len = 0;
            }
        }
    "#;
    let parsed = ParsedSource::parse(scalar_secret_src).expect("parse scalar secret test");
    let findings = audit_stack_buf_zeroize(&parsed);
    assert!(
        !findings.is_empty(),
        "non-volatile zeroing of non-allowlisted scalar field `self.secret_key` must be flagged"
    );

    // 2. Buffer declared inside nested block / if / closure must be flagged.
    for (label, src) in [
        (
            "nested block buffer",
            r#"
                fn scrub_nested() {
                    {
                        let mut key_buf = [1u8; 32];
                        key_buf.fill(0);
                    }
                }
            "#,
        ),
        (
            "if-branch buffer",
            r#"
                fn scrub_branch(cond: bool) {
                    if cond {
                        let mut secret_buf: [u8; 16] = [7u8; 16];
                        secret_buf[0] = 0;
                    }
                }
            "#,
        ),
        (
            "for-loop buffer",
            r#"
                fn scrub_loop() {
                    for _ in 0..2 {
                        let mut key_buf = [5u8; 32];
                        key_buf.fill(0);
                    }
                }
            "#,
        ),
        (
            "closure buffer",
            r#"
                fn scrub_closure() {
                    let f = || {
                        let mut raw_buf = [9u8; 32];
                        raw_buf.fill(0);
                    };
                    f();
                }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse nested zeroize test");
        let findings = audit_stack_buf_zeroize(&parsed);
        assert!(
            !findings.is_empty(),
            "audit_stack_buf_zeroize must flag {label}, got empty findings"
        );
    }
}

fn test_policy_ttl_hardening() {
    // 1. .unwrap() and .unwrap_unchecked() inside impl HttpsIssuer must be flagged.
    for (label, src) in [
        (
            "HttpsIssuer .unwrap()",
            r#"
                impl HttpsIssuer {
                    pub fn parse(raw: &str) -> Self {
                        Self::try_parse(raw).unwrap()
                    }
                }
            "#,
        ),
        (
            "HttpsIssuer .unwrap_unchecked()",
            r#"
                impl HttpsIssuer {
                    pub fn parse(raw: &str) -> Self {
                        unsafe { Self::try_parse(raw).unwrap_unchecked() }
                    }
                }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse HttpsIssuer test");
        let findings = audit_primitive_policy_enums(&parsed);
        assert!(
            findings.iter().any(|f| f.kind == "https_issuer_expect"),
            "expected `https_issuer_expect` for {label}, got: {findings:?}"
        );
    }

    // 2. Local bindings from KeyedTtlStore::try_new / KeyBlinder::try_new before .unwrap() / .expect() / .unwrap_unchecked().
    for (label, src) in [
        (
            "local-bound KeyedTtlStore::try_new + .unwrap()",
            r#"
                fn make_store() {
                    let s = KeyedTtlStore::try_new(16, 60);
                    let _ = s.unwrap();
                }
            "#,
        ),
        (
            "local-bound KeyBlinder::try_new + .expect()",
            r#"
                fn make_blinder() {
                    let b = KeyBlinder::try_new([0u8; 32]);
                    let _ = b.expect("blinder");
                }
            "#,
        ),
        (
            "local-bound KeyedTtlStore::try_new + .unwrap_unchecked()",
            r#"
                fn make_store_unchecked() {
                    let s = KeyedTtlStore::try_new(16, 60);
                    let _ = unsafe { s.unwrap_unchecked() };
                }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse ttl local binding test");
        let findings = audit_ttl_store_hygiene(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "ttl_try_new_unwrap_expect"),
            "expected `ttl_try_new_unwrap_expect` for {label}, got: {findings:?}"
        );
    }
}

fn test_raw_secret_generic_wrapper() {
    let bad_src = r#"
        struct Holder<T>(T);
        pub struct AppState {
            pub jwt_secret: Holder<String>,
        }
    "#;
    let parsed = ParsedSource::parse(bad_src).expect("parse generic wrapper test");
    let findings = audit_app_state_and_order_by(&parsed);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "app_state_raw_secret_field"),
        "expected `app_state_raw_secret_field` for Holder<String>, got: {findings:?}"
    );

    let safe_src = r#"
        struct Holder<T>(T);
        pub struct AppState {
            jwt_secret: Zeroizing<String>,
            secret_version: Holder<u64>,
        }
    "#;
    let parsed = ParsedSource::parse(safe_src).expect("parse safe generic wrapper test");
    let findings = audit_app_state_and_order_by(&parsed);
    assert!(
        findings.is_empty(),
        "Zeroizing<String> and Holder<u64> must not be flagged, got: {findings:?}"
    );
}

pub fn run() {
    test_canonical_ed25519_key_ast_audit();
    test_zeroize_rule_hardening();
    test_policy_ttl_hardening();
    test_raw_secret_generic_wrapper();
}
