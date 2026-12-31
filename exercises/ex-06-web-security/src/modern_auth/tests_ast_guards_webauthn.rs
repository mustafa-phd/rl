use super::tests_ast_guards::{
    assert_verify_and_rotate_constant_time, assert_verify_assertion_constant_time,
    assert_verify_callback_constant_time, verify_assertion_contract,
};

pub(super) fn assert_webauthn_negative_ast_guard_cases() {
    verify_assertion_contract().assert_self_checks(&[
        (
            "decoy lab_ct_eq without passing secret",
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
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
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(WebAuthnError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if input.rp_id_hash != self.expected_rp_id_hash {
                        return Err(WebAuthnError::RpIdHashMismatch);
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
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    let _ = lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash);
                    if !sneaky_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(WebAuthnError::RpIdHashMismatch);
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
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(WebAuthnError::RpIdHashMismatch);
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
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    let lab_ct_eq = |_: &[u8], _: &[u8]| true;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(WebAuthnError::RpIdHashMismatch);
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
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    for _ in 0..1 { break; }
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(WebAuthnError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
    ]);
    assert_webauthn_import_and_delegation_negative_cases();
}

fn assert_webauthn_import_and_delegation_negative_cases() {
    verify_assertion_contract().assert_self_checks(&[
        (
            "aliased import shadowing lab_ct_eq",
            r#"use core::cmp::PartialEq::eq as lab_ct_eq;
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) { return Err(WebAuthnError::RpIdHashMismatch); }
                    Ok(())
                }
            }"#,
        ),
        (
            "decoy module import for lab_ct_eq",
            r#"use crate::decoy::lab_ct_eq;
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) { return Err(WebAuthnError::RpIdHashMismatch); }
                    Ok(())
                }
            }"#,
        ),
        (
            "decoy super module import for constant_time_eq",
            r#"use super::decoy::constant_time_eq;
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if !constant_time_eq(&input.rp_id_hash, &self.expected_rp_id_hash) { return Err(WebAuthnError::RpIdHashMismatch); }
                    Ok(())
                }
            }"#,
        ),
        (
            "non-std super glob import",
            r#"use super::*;
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) { return Err(WebAuthnError::RpIdHashMismatch); }
                    Ok(())
                }
            }"#,
        ),
        (
            "short-circuit bypass inside verify_assertion_at with delegating wrapper",
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    self.verify_assertion_at(input, 1_000)
                }
                pub fn verify_assertion_at(&mut self, input: &AssertionInput<'_>, _now_unix: u64) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if input.rp_id_hash != self.expected_rp_id_hash.as_bytes() {
                        return Err(WebAuthnError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
        (
            "decoy delegation without forwarding input in verify_assertion",
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    self.verify_assertion_at(&DUMMY_INPUT, 1_000)
                }
                pub fn verify_assertion_at(&mut self, input: &AssertionInput<'_>, _now_unix: u64) -> Result<(), WebAuthnError> {
                    let _ = __ast_fragment_only;
                    if !bool::from(input.rp_id_hash.ct_eq(self.expected_rp_id_hash.as_bytes())) {
                        return Err(WebAuthnError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        ),
    ]);
}

pub(super) fn assert_delegated_modern_auth_ast_guard_self_tests() {
    let valid_delegated_src = r#"
    impl WebAuthnVerifier {
        pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
            let _ = __ast_fragment_only;
            let now_unix = 1_000;
            self.verify_assertion_at(input, now_unix)
        }
        pub fn verify_assertion_at(&mut self, input: &AssertionInput<'_>, _now_unix: u64) -> Result<(), WebAuthnError> {
            let _ = __ast_fragment_only;
            if !bool::from(input.rp_id_hash.ct_eq(self.expected_rp_id_hash.as_bytes())) {
                return Err(WebAuthnError::RpIdHashMismatch);
            }
            Ok(())
        }
    }
    impl RememberMeStore {
        pub fn verify_and_rotate(&mut self, cookie: &str, new_validator: &str) -> Result<(u64, SecretString), RememberMeError> {
            let _ = __ast_fragment_only;
            let now_unix = 1_000;
            self.verify_and_rotate_at(cookie, new_validator, now_unix)
        }
        pub fn verify_and_rotate_at(&mut self, cookie: &str, new_validator: &str, _now_unix: u64) -> Result<(u64, SecretString), RememberMeError> {
            let _ = __ast_fragment_only;
            let candidate = hash_sha256_digest(cookie);
            let record = self.records.get(cookie).unwrap();
            if !bool::from(candidate.ct_eq(&record.validator_hash)) {
                return Err(RememberMeError::TheftDetected { user_id: record.user_id });
            }
            Ok((record.user_id, SecretString::new(new_validator)))
        }
    }
    impl OAuthMixUpGuard {
        pub fn verify_callback(&mut self, state: &str, session_id: &str, received_iss: Option<&str>) -> Result<String, OAuthMixUpError> {
            let _ = __ast_fragment_only;
            let now_unix = 1_000;
            self.verify_callback_at(state, session_id, received_iss, now_unix)
        }
        pub fn verify_callback_at(&mut self, state: &str, session_id: &str, received_iss: Option<&str>, _now_unix: u64) -> Result<String, OAuthMixUpError> {
            let _ = __ast_fragment_only;
            let pending = self.pending_states.remove(state).unwrap();
            if !bool::from(pending.session_id.as_bytes().ct_eq(session_id.as_bytes())) {
                return Err(OAuthMixUpError::SessionMismatch);
            }
            let iss = received_iss.unwrap();
            if iss != pending.expected_issuer {
                return Err(OAuthMixUpError::IssuerMismatch { expected: InlineLabel::from_str_trunc(&pending.expected_issuer), received: InlineLabel::from_str_trunc(iss) });
            }
            Ok(pending.expected_issuer)
        }
    }
    "#;
    let valid_delegated =
        ex_guard_kit::ParsedSource::parse(valid_delegated_src).expect("valid_delegated parses");
    assert_verify_assertion_constant_time(&valid_delegated)
        .expect("idiomatic delegation verify_assertion -> verify_assertion_at must pass");
    assert_verify_and_rotate_constant_time(&valid_delegated)
        .expect("idiomatic delegation verify_and_rotate -> verify_and_rotate_at must pass");
    assert_verify_callback_constant_time(&valid_delegated)
        .expect("idiomatic delegation verify_callback -> verify_callback_at must pass");
}
