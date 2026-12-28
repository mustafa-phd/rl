use super::session_oauth::{PendingOAuthState, RememberMeRecord};
use super::*;

#[test]
fn remember_me_store_rotates_validates_delimiters_and_revokes_all_on_theft() {
    let mut store = RememberMeStore::new();
    let laptop = store.issue(42, "sel-laptop", "val-1").unwrap();
    let store_debug = format!("{store:?}");
    assert!(store_debug.contains("[REDACTED]"));
    assert!(!store_debug.contains("sel-laptop"));
    assert!(!store_debug.contains("val-1"));
    let rec_debug = format!(
        "{:?}",
        RememberMeRecord {
            user_id: 42,
            validator_hash: [0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4],
        }
    );
    assert!(rec_debug.contains("[REDACTED]"));
    assert!(!rec_debug.contains("222"));
    let _phone = store.issue(42, "sel-phone", "val-phone").unwrap();
    let _other = store.issue(99, "sel-other", "val-other").unwrap();
    assert_eq!(store.active_sessions_for_user(42), 2);

    // رفض تكرار selector والمحارف غير المسموحة والتدوير الذاتي
    assert_eq!(
        store.issue(42, "sel-laptop", "val-dup"),
        Err(ModernAuthError::DuplicateRememberMeSelector)
    );
    assert_eq!(
        store.issue(42, "sel;bad", "val-ok"),
        Err(ModernAuthError::MalformedRememberMeCookie)
    );
    assert_eq!(
        store.issue(42, "sel-crlf", "val\r\nbad"),
        Err(ModernAuthError::MalformedRememberMeCookie)
    );
    // قائمة سماح RFC 6265 §4.1.1 cookie-octet باستثناء `:`: رفض القيم الفارغة والمسافة (0x20) والنقطتين والاقتباس والفاصلة والشرطة العكسية و0x7F وغير ASCII
    for bad_part in [
        "",
        "bad space",
        "bad:colon",
        "bad\"quote",
        "bad,comma",
        "bad\\slash",
        "bad\x7fdel",
        "bad-عربي",
    ] {
        assert_eq!(
            store.issue(42, bad_part, "val-ok"),
            Err(ModernAuthError::MalformedRememberMeCookie),
            "selector {bad_part:?} must be rejected"
        );
        assert_eq!(
            store.issue(42, "sel-rfc-check", bad_part),
            Err(ModernAuthError::MalformedRememberMeCookie),
            "validator {bad_part:?} must be rejected"
        );
        assert_eq!(
            store.verify_and_rotate(&laptop, bad_part),
            Err(ModernAuthError::MalformedRememberMeCookie),
            "new_validator {bad_part:?} must be rejected"
        );
    }
    // رفض صيغ ملف تعريف الارتباط المشوّهة في verify_and_rotate (غياب `:`, selector/validator فارغ, نقطتان إضافيتان, بايتات خارج cookie-octet)
    for bad_cookie in [
        "no-colon",
        ":val-1",
        "sel-laptop:",
        "sel-laptop:val-1:extra",
        "sel;bad:val-1",
        "sel-laptop:val\"bad",
        "sel-laptop:val\x7fdel",
        "sel-laptop:val-عربي",
    ] {
        assert_eq!(
            store.verify_and_rotate(bad_cookie, "val-new"),
            Err(ModernAuthError::MalformedRememberMeCookie),
            "malformed cookie {bad_cookie:?} must be rejected"
        );
    }
    assert_eq!(
        store.verify_and_rotate(&laptop, "val-1"),
        Err(ModernAuthError::RememberMeValidatorReused)
    );
    assert_eq!(
        store.verify_and_rotate("sel-unknown:val-1", "val-new"),
        Err(ModernAuthError::UnknownRememberMeSelector)
    );

    let (uid, rotated) = store.verify_and_rotate(&laptop, "val-2").unwrap();
    assert_eq!(uid, 42);
    assert_eq!(rotated, "sel-laptop:val-2");

    // إعادة التحقق من ملف تعريف الارتباط المدوَّر نفسه تنجح
    let (uid2, rotated2) = store.verify_and_rotate(&rotated, "val-3").unwrap();
    assert_eq!(uid2, 42);
    assert_eq!(rotated2, "sel-laptop:val-3");

    // إعادة استخدام ملف تعريف الارتباط القديم = كشف سرقة وإبطال كل جلسات المستخدم 42
    assert_eq!(
        store.verify_and_rotate(&laptop, "val-attacker"),
        Err(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
    );
    assert_eq!(store.active_sessions_for_user(42), 0);
    assert_eq!(store.active_sessions_for_user(99), 1);

    // أسبقية كشف السرقة على رفض إعادة استخدام المدقّق: عند تمرير مدقّق قديم/خاطئ مع new_validator
    // مطابق له يجب إرجاع RememberMeTheftDetected وإبطال جميع جلسات المستخدم لا RememberMeValidatorReused
    let stale_tablet = store.issue(42, "sel-tablet", "val-old").unwrap();
    let _desktop = store.issue(42, "sel-desktop", "val-desk").unwrap();
    assert_eq!(store.active_sessions_for_user(42), 2);
    let (_uid, _rotated_tablet) = store.verify_and_rotate(&stale_tablet, "val-fresh").unwrap();
    assert_eq!(
        store.verify_and_rotate(&stale_tablet, "val-old"),
        Err(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
    );
    assert_eq!(store.active_sessions_for_user(42), 0);
    assert_eq!(store.active_sessions_for_user(99), 1);

    let parsed = parsed_modern_auth_source();
    assert_verify_and_rotate_constant_time(&parsed).expect(
        "RememberMeStore::verify_and_rotate must use constant-time validator_hash comparison",
    );
}

#[test]
fn oauth_mixup_guard_verifies_rfc9207_session_binding_and_failure_consumption() {
    let mut guard = OAuthMixUpGuard::new();

    // رفض المعاملات الفارغة أو المكوّنة من مسافات فقط عند start_flow
    for (state, session_id, expected_issuer) in [
        ("", "sess-victim", "https://idp-a.example.com"),
        ("   ", "sess-victim", "https://idp-a.example.com"),
        ("st-empty-sess", "", "https://idp-a.example.com"),
        ("st-ws-sess", "   ", "https://idp-a.example.com"),
        ("st-empty-iss", "sess-victim", ""),
        ("st-ws-iss", "sess-victim", "   "),
    ] {
        assert_eq!(
            guard.start_flow(state, session_id, expected_issuer),
            Err(ModernAuthError::EmptyTokenOrParameter),
            "start_flow({state:?}, {session_id:?}, {expected_issuer:?}) must reject empty/whitespace parameter"
        );
    }

    guard
        .start_flow("st-1", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    let guard_debug = format!("{guard:?}");
    assert!(guard_debug.contains("[REDACTED]"));
    assert!(!guard_debug.contains("st-1"));
    assert!(!guard_debug.contains("sess-victim"));
    let pending_debug = format!(
        "{:?}",
        PendingOAuthState {
            session_id: "sess-victim".to_string(),
            expected_issuer: "https://idp-a.example.com".to_string(),
        }
    );
    assert!(pending_debug.contains("[REDACTED]"));
    assert!(!pending_debug.contains("sess-victim"));
    assert_eq!(
        guard.start_flow("st-1", "sess-victim", "https://idp-a.example.com"),
        Err(ModernAuthError::DuplicateOAuthState)
    );
    assert_eq!(
        guard.verify_callback("st-1", "sess-victim", Some("https://idp-a.example.com")),
        Ok("https://idp-a.example.com".to_string())
    );
    assert_eq!(
        guard.verify_callback("st-1", "sess-victim", Some("https://idp-a.example.com")),
        Err(ModernAuthError::UnknownOAuthState)
    );

    // Login CSRF: عدم تطابق الجلسة يرفض ويستهلك state
    guard
        .start_flow("st-csrf", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("st-csrf", "sess-evil", Some("https://idp-a.example.com")),
        Err(ModernAuthError::OAuthSessionMismatch)
    );
    assert_eq!(
        guard.verify_callback("st-csrf", "sess-victim", Some("https://idp-a.example.com")),
        Err(ModernAuthError::UnknownOAuthState)
    );

    // Mix-Up + استهلاك state عند الفشل
    guard
        .start_flow("st-2", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("st-2", "sess-victim", Some("https://idp-evil.example.com")),
        Err(ModernAuthError::IssuerMismatch {
            expected: InlineLabel::from("https://idp-a.example.com"),
            received: InlineLabel::from("https://idp-evil.example.com"),
        })
    );
    assert_eq!(
        guard.verify_callback("st-2", "sess-victim", Some("https://idp-a.example.com")),
        Err(ModernAuthError::UnknownOAuthState)
    );

    // مطابقة المُصدِر حرفية وحساسة لحالة الأحرف (لا تُصغَّر الأحرف تلقائيًا)
    guard
        .start_flow(
            "st-case",
            "sess-victim",
            "https://idp-a.example.com/Realms/Prod",
        )
        .unwrap();
    assert_eq!(
        guard.verify_callback(
            "st-case",
            "sess-victim",
            Some("https://IDP-A.example.com/realms/prod"),
        ),
        Err(ModernAuthError::IssuerMismatch {
            expected: InlineLabel::from("https://idp-a.example.com/Realms/Prod"),
            received: InlineLabel::from("https://IDP-A.example.com/realms/prod"),
        })
    );

    // دقة RFC 9207: الشرطة المائلة اللاحقة تُرفض
    guard
        .start_flow("st-slash", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback(
            "st-slash",
            "sess-victim",
            Some("https://idp-a.example.com/")
        ),
        Err(ModernAuthError::IssuerMismatch {
            expected: InlineLabel::from("https://idp-a.example.com"),
            received: InlineLabel::from("https://idp-a.example.com/"),
        })
    );

    // iss مفقود أو مسافات فقط يُرفض كـ MissingIssuer
    guard
        .start_flow("st-3", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("st-3", "sess-victim", None),
        Err(ModernAuthError::MissingIssuer)
    );
    guard
        .start_flow("st-ws", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("st-ws", "sess-victim", Some("   ")),
        Err(ModernAuthError::MissingIssuer)
    );

    let parsed = parsed_modern_auth_source();
    assert_verify_callback_constant_time(&parsed)
        .expect("OAuthMixUpGuard::verify_callback must use constant-time session_id comparison");
}

fn parsed_modern_auth_source() -> ex_guard_kit::ParsedSource {
    let combined = format!(
        "{}\n{}",
        include_str!("../modern_auth.rs"),
        include_str!("session_oauth.rs")
    );
    ex_guard_kit::ParsedSource::parse(&combined)
        .expect("modern_auth.rs + session_oauth.rs must parse cleanly")
}

const CT_HELPERS: &[&str] = &["lab_ct_eq", "constant_time_eq"];

pub(super) fn assert_verify_assertion_constant_time(
    parsed: &ex_guard_kit::ParsedSource,
) -> Result<(), String> {
    let body = parsed.unique_method_body(
        "src/modern_auth/webauthn_totp.rs",
        "WebAuthnVerifier",
        "verify_assertion",
    )?;
    if !body.has_call_with_secret_arg(CT_HELPERS, &[], &["rp_id_hash", "expected_rp_id_hash"]) {
        return Err(
            "verify_assertion must pass `rp_id_hash` / `expected_rp_id_hash` to `lab_ct_eq` or `constant_time_eq` (decoy calls are rejected)"
                .to_string(),
        );
    }
    if parsed.fn_has_short_circuit_with_helpers(
        &body,
        &[],
        &[],
        &["rp_id_hash", "expected_rp_id_hash"],
        CT_HELPERS,
    ) {
        return Err(
            "verify_assertion must not use short-circuit equality (`==`/`!=`/`.eq()`) on `rp_id_hash`"
                .to_string(),
        );
    }
    Ok(())
}

fn assert_verify_and_rotate_constant_time(
    parsed: &ex_guard_kit::ParsedSource,
) -> Result<(), String> {
    let body = parsed.unique_method_body(
        "src/modern_auth/session_oauth.rs",
        "RememberMeStore",
        "verify_and_rotate",
    )?;
    if !body.has_call_with_secret_arg(CT_HELPERS, &["lab_hash_validator"], &["validator_hash"]) {
        return Err(
            "verify_and_rotate must pass `validator_hash` / `lab_hash_validator(...)` to `lab_ct_eq` or `constant_time_eq` (decoy calls are rejected)"
                .to_string(),
        );
    }
    if parsed.fn_has_short_circuit_with_helpers(
        &body,
        &[],
        &["lab_hash_validator"],
        &["validator_hash"],
        CT_HELPERS,
    ) {
        return Err(
            "verify_and_rotate must not use short-circuit equality (`==`/`!=`/`.eq()`) on `validator_hash`"
                .to_string(),
        );
    }
    Ok(())
}

fn assert_verify_callback_constant_time(parsed: &ex_guard_kit::ParsedSource) -> Result<(), String> {
    let body = parsed.unique_method_body(
        "src/modern_auth/session_oauth.rs",
        "OAuthMixUpGuard",
        "verify_callback",
    )?;
    let params = body.param_names();
    let mut seeds: Vec<&str> = vec!["session_id"];
    if let Some(second_param) = params.get(1)
        && second_param != "session_id"
    {
        seeds.push(second_param.as_str());
    }
    if !body.has_call_with_tainted_arg(CT_HELPERS, &seeds, &[], &["session_id"]) {
        return Err(
            "verify_callback must pass `session_id` to `lab_ct_eq` or `constant_time_eq` (decoy calls are rejected)"
                .to_string(),
        );
    }
    if parsed.fn_has_short_circuit_with_helpers(&body, &seeds, &[], &["session_id"], CT_HELPERS) {
        return Err(
            "verify_callback must not use short-circuit equality (`==`/`!=`/`.eq()`) on `session_id`"
                .to_string(),
        );
    }
    Ok(())
}

fn assert_webauthn_negative_ast_guard_cases() {
    // Decoy lab_ct_eq without passing the secret must be rejected even without ==
    let decoy_webauthn = ex_guard_kit::ParsedSource::parse(
        r#"
        impl WebAuthnVerifier {
            pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                let _ = lab_ct_eq(b"a", b"a");
                Ok(())
            }
        }
        "#,
    )
    .unwrap();
    assert!(assert_verify_assertion_constant_time(&decoy_webauthn).is_err());

    // Duplicate method definitions must be rejected by unique_method_body
    let dup_webauthn = ex_guard_kit::ParsedSource::parse(
        r#"
        impl WebAuthnVerifier {
            pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                    return Err(ModernAuthError::RpIdHashMismatch);
                }
                Ok(())
            }
        }
        impl WebAuthnVerifier {
            pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                if input.rp_id_hash != self.expected_rp_id_hash {
                    return Err(ModernAuthError::RpIdHashMismatch);
                }
                Ok(())
            }
        }
        "#,
    )
    .unwrap();
    assert!(assert_verify_assertion_constant_time(&dup_webauthn).is_err());

    // Same-file helper short-circuit delegation must be rejected
    let helper_webauthn = ex_guard_kit::ParsedSource::parse(
        r#"
        fn sneaky_eq(a: &[u8], b: &[u8]) -> bool { a == b }
        impl WebAuthnVerifier {
            pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                let _ = lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash);
                if !sneaky_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                    return Err(ModernAuthError::RpIdHashMismatch);
                }
                Ok(())
            }
        }
        "#,
    )
    .unwrap();
    assert!(assert_verify_assertion_constant_time(&helper_webauthn).is_err());
}

pub(super) fn assert_modern_auth_constant_time_ast_guard_self_tests() {
    // Valid implementations: use lab_ct_eq on secrets while allowing ==/!= on origin and expected_issuer
    let valid_src = r#"
    impl WebAuthnVerifier {
        pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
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
        pub fn verify_and_rotate(&mut self, cookie: &str, new_validator: &str) -> Result<(u64, String), ModernAuthError> {
            let candidate = lab_hash_validator(cookie);
            let record = self.records.get(cookie).unwrap();
            if !lab_ct_eq(&candidate, &record.validator_hash) {
                return Err(ModernAuthError::RememberMeTheftDetected { user_id: record.user_id });
            }
            Ok((record.user_id, new_validator.to_string()))
        }
    }
    impl OAuthMixUpGuard {
        pub fn verify_callback(&mut self, state: &str, session_id: &str, received_iss: Option<&str>) -> Result<String, ModernAuthError> {
            let pending = self.pending_states.remove(state).unwrap();
            if !lab_ct_eq(pending.session_id.as_bytes(), session_id.as_bytes()) {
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
            pub fn verify_and_rotate(&mut self, cookie: &str, _new_validator: &str) -> Result<(u64, String), ModernAuthError> {
                let _ = lab_ct_eq(b"a", b"a");
                let h = lab_hash_validator(cookie);
                let rec = self.records.get(cookie).unwrap();
                if h != rec.validator_hash {
                    return Err(ModernAuthError::RememberMeTheftDetected { user_id: rec.user_id });
                }
                Ok((rec.user_id, String::new()))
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
                let _ = lab_ct_eq(b"a", b"a");
                let pending = self.pending_states.remove(state).unwrap();
                if pending.session_id != session_id {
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
