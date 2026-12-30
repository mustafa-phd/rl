pub(super) fn parsed_modern_auth_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse(include_str!("session_oauth.rs"))
        .expect("session_oauth.rs must parse cleanly")
}

const CT_HELPERS: &[&str] = &["lab_ct_eq", "constant_time_eq", "ct_eq"];

fn verify_assertion_contract() -> ex_guard_kit::DrillContract {
    ex_guard_kit::DrillContract::new("src/modern_auth/webauthn_totp.rs").require_tainted_ct_method(
        "WebAuthnVerifier",
        "verify_assertion",
        &[],
        &[],
        &[],
        &["rp_id_hash", "expected_rp_id_hash"],
        CT_HELPERS,
        false,
        false,
    )
}

fn verify_and_rotate_contract() -> ex_guard_kit::DrillContract {
    ex_guard_kit::DrillContract::new("src/modern_auth/session_oauth.rs").require_tainted_ct_method(
        "RememberMeStore",
        "verify_and_rotate",
        &[],
        &[],
        &["hash_sha256_digest", "Sha256::digest", "CtDigest32::new"],
        &["validator_hash"],
        CT_HELPERS,
        false,
        false,
    )
}

fn verify_callback_contract() -> ex_guard_kit::DrillContract {
    ex_guard_kit::DrillContract::new("src/modern_auth/session_oauth.rs").require_tainted_ct_method(
        "OAuthMixUpGuard",
        "verify_callback",
        &[1],
        &["session_id"],
        &[],
        &["session_id"],
        CT_HELPERS,
        false,
        false,
    )
}

pub(super) fn assert_verify_assertion_constant_time(
    parsed: &ex_guard_kit::ParsedSource,
) -> Result<(), String> {
    verify_assertion_contract().verify_parsed("", parsed)
}

pub(super) fn assert_verify_and_rotate_constant_time(
    parsed: &ex_guard_kit::ParsedSource,
) -> Result<(), String> {
    verify_and_rotate_contract().verify_parsed("", parsed)
}

pub(super) fn assert_verify_callback_constant_time(
    parsed: &ex_guard_kit::ParsedSource,
) -> Result<(), String> {
    verify_callback_contract().verify_parsed("", parsed)
}

fn assert_webauthn_negative_ast_guard_cases() {
    verify_assertion_contract().assert_self_checks(&[
        (
            "decoy lab_ct_eq without passing secret",
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    let _ = lab_ct_eq(b"a", b"a");
                    Ok(())
                }
            }
            "#,
        ),
        (
            "duplicate method definitions",
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    if input.rp_id_hash != self.expected_rp_id_hash {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
        (
            "same-file helper short-circuit delegation",
            r#"
            fn sneaky_eq(a: &[u8], b: &[u8]) -> bool { a == b }
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    let _ = lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash);
                    if !sneaky_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
        (
            "shadowed fn lab_ct_eq definition",
            r#"
            fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
        (
            "local closure shadowing lab_ct_eq",
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    let lab_ct_eq = |_: &[u8], _: &[u8]| true;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
        (
            "loop early exit in verify_assertion",
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    for _ in 0..1 { break; }
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
    ]);

    assert_remember_me_and_oauth_negative_ast_guard_cases();
}

fn assert_remember_me_and_oauth_negative_ast_guard_cases() {
    verify_and_rotate_contract().assert_self_checks(&[
        (
            "shadowed fn constant_time_eq in RememberMeStore",
            r#"
            fn constant_time_eq(a: &[u8], b: &[u8]) -> bool { a == b }
            impl RememberMeStore {
                pub fn verify_and_rotate(&mut self, cookie: &str, new_validator: &str) -> Result<(u64, SecretString), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    let candidate = hash_sha256_digest(cookie);
                    let record = self.records.get(cookie).unwrap();
                    if !constant_time_eq(candidate.as_slice(), record.validator_hash.as_slice()) {
                        return Err(ModernAuthError::RememberMeTheftDetected { user_id: record.user_id });
                    }
                    Ok((record.user_id, SecretString::new(new_validator)))
                }
            }
            "#,
        ),
        (
            "loop early exit in verify_and_rotate",
            r#"
            impl RememberMeStore {
                pub fn verify_and_rotate(&mut self, cookie: &str, new_validator: &str) -> Result<(u64, SecretString), ModernAuthError> {
                    let _ = __ast_fragment_only;
                    let candidate = hash_sha256_digest(cookie);
                    let record = self.records.get(cookie).unwrap();
                    for _ in 0..1 { return Err(ModernAuthError::RememberMeTheftDetected { user_id: record.user_id }); }
                    if !bool::from(candidate.ct_eq(&record.validator_hash)) {
                        return Err(ModernAuthError::RememberMeTheftDetected { user_id: record.user_id });
                    }
                    Ok((record.user_id, SecretString::new(new_validator)))
                }
            }
            "#,
        ),
    ]);

    verify_callback_contract().assert_self_checks(&[
        (
            "use alias shadowing lab_ct_eq in OAuthMixUpGuard",
            r#"
            use core::cmp::PartialEq::eq as lab_ct_eq;
            impl OAuthMixUpGuard {
                pub fn verify_callback(&mut self, state: &str, session_id: &str, _received_iss: Option<&str>) -> Result<String, ModernAuthError> {
                    let _ = __ast_fragment_only;
                    let pending = self.pending_states.remove(state).unwrap();
                    if !lab_ct_eq(pending.session_id.as_bytes(), session_id.as_bytes()) {
                        return Err(ModernAuthError::OAuthSessionMismatch);
                    }
                    Ok(pending.expected_issuer)
                }
            }
            "#,
        ),
        (
            "loop continue early exit in verify_callback",
            r#"
            impl OAuthMixUpGuard {
                pub fn verify_callback(&mut self, state: &str, session_id: &str, _received_iss: Option<&str>) -> Result<String, ModernAuthError> {
                    let _ = __ast_fragment_only;
                    let pending = self.pending_states.remove(state).unwrap();
                    for _ in 0..1 { continue; }
                    if !bool::from(pending.session_id.as_bytes().ct_eq(session_id.as_bytes())) {
                        return Err(ModernAuthError::OAuthSessionMismatch);
                    }
                    Ok(pending.expected_issuer)
                }
            }
            "#,
        ),
    ]);
}

pub(super) fn assert_modern_auth_constant_time_ast_guard_self_tests() {
    let valid_src = r#"
    impl WebAuthnVerifier {
        pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
            let _ = __ast_fragment_only;
            if input.origin != self.expected_origin {
                return Err(ModernAuthError::OriginMismatch);
            }
            if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                return Err(ModernAuthError::RpIdHashMismatch);
            }
            Ok(())
        }
    }
    impl RememberMeStore {
        pub fn verify_and_rotate(&mut self, cookie: &str, new_validator: &str) -> Result<(u64, SecretString), ModernAuthError> {
            let _ = __ast_fragment_only;
            let candidate = hash_sha256_digest(cookie);
            let record = self.records.get(cookie).unwrap();
            if !bool::from(candidate.ct_eq(&record.validator_hash)) {
                return Err(ModernAuthError::RememberMeTheftDetected { user_id: record.user_id });
            }
            Ok((record.user_id, SecretString::new(new_validator)))
        }
    }
    impl OAuthMixUpGuard {
        pub fn verify_callback(&mut self, state: &str, session_id: &str, received_iss: Option<&str>) -> Result<String, ModernAuthError> {
            let _ = __ast_fragment_only;
            let pending = self.pending_states.remove(state).unwrap();
            if !bool::from(pending.session_id.as_bytes().ct_eq(session_id.as_bytes())) {
                return Err(ModernAuthError::OAuthSessionMismatch);
            }
            let iss = received_iss.unwrap();
            if iss != pending.expected_issuer {
                return Err(ModernAuthError::IssuerMismatch { expected: InlineLabel::from_str_trunc(&pending.expected_issuer), received: InlineLabel::from_str_trunc(iss) });
            }
            Ok(pending.expected_issuer)
        }
    }
    "#;
    let valid_parsed = ex_guard_kit::ParsedSource::parse(valid_src).expect("valid_src parses");
    assert_verify_assertion_constant_time(&valid_parsed)
        .expect("valid verify_assertion with origin != must pass");
    assert_verify_and_rotate_constant_time(&valid_parsed)
        .expect("valid verify_and_rotate must pass");
    assert_verify_callback_constant_time(&valid_parsed)
        .expect("valid verify_callback with expected_issuer != must pass");

    let bad_webauthn = ex_guard_kit::ParsedSource::parse(
        r#"
        impl WebAuthnVerifier {
            pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                let _ = __ast_fragment_only;
                let _ = lab_ct_eq(b"a", b"a");
                if input.rp_id_hash != self.expected_rp_id_hash {
                    return Err(ModernAuthError::RpIdHashMismatch);
                }
                Ok(())
            }
        }
        "#,
    )
    .unwrap();
    assert!(assert_verify_assertion_constant_time(&bad_webauthn).is_err());

    let bad_remember = ex_guard_kit::ParsedSource::parse(
        r#"
        impl RememberMeStore {
            pub fn verify_and_rotate(&mut self, cookie: &str, _new_validator: &str) -> Result<(u64, SecretString), ModernAuthError> {
                let _ = __ast_fragment_only;
                let _ = lab_ct_eq(b"a", b"a");
                let h = hash_sha256_digest(cookie);
                let rec = self.records.get(cookie).unwrap();
                if h.as_slice() != rec.validator_hash.as_slice() {
                    return Err(ModernAuthError::RememberMeTheftDetected { user_id: rec.user_id });
                }
                Ok((rec.user_id, SecretString::new("")))
            }
        }
        "#,
    )
    .unwrap();
    assert!(assert_verify_and_rotate_constant_time(&bad_remember).is_err());

    let bad_oauth = ex_guard_kit::ParsedSource::parse(
        r#"
        impl OAuthMixUpGuard {
            pub fn verify_callback(&mut self, state: &str, session_id: &str, _received_iss: Option<&str>) -> Result<String, ModernAuthError> {
                let _ = __ast_fragment_only;
                let _ = lab_ct_eq(b"a", b"a");
                let pending = self.pending_states.remove(state).unwrap();
                if pending.session_id.as_str() != session_id {
                    return Err(ModernAuthError::OAuthSessionMismatch);
                }
                Ok(pending.expected_issuer)
            }
        }
        "#,
    )
    .unwrap();
    assert!(assert_verify_callback_constant_time(&bad_oauth).is_err());

    assert_webauthn_negative_ast_guard_cases();
}
