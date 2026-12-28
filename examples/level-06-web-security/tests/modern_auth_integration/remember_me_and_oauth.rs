use super::*;

#[test]
fn remember_me_rotates_on_success_and_revokes_all_user_sessions_on_theft() {
    let mut store = RememberMeStore::try_new().unwrap();
    let cookie_laptop = store
        .issue(42, "sel-laptop", "val-initial-laptop-256bit")
        .unwrap();
    let _cookie_phone = store
        .issue(42, "sel-phone", "val-initial-phone-256bit")
        .unwrap();
    let cookie_other_user = store
        .issue(99, "sel-other", "val-other-user-256bit")
        .unwrap();
    assert_eq!(store.active_sessions_for_user(42), 2);
    assert_eq!(store.active_sessions_for_user(99), 1);

    // استخدام شرعي: تدوير validator
    let (uid, rotated_laptop) = store
        .verify_and_rotate(cookie_laptop.as_str(), "val-rotated-laptop-256bit")
        .unwrap();
    assert_eq!(uid, 42);
    assert_eq!(
        rotated_laptop.as_str(),
        "sel-laptop:val-rotated-laptop-256bit"
    );

    // التحقق من ملف تعريف الارتباط المدوَّر نفسه ينجح ويدوّر مجددًا
    let (uid2, rotated_twice) = store
        .verify_and_rotate(rotated_laptop.as_str(), "val-rotated-twice-256bit")
        .unwrap();
    assert_eq!(uid2, 42);
    assert_eq!(
        rotated_twice.as_str(),
        "sel-laptop:val-rotated-twice-256bit"
    );

    // إعادة استخدام ملف تعريف الارتباط القديم بعد التدوير = كشف سرقة وإبطال كافة جلسات المستخدم 42
    assert_eq!(
        store
            .verify_and_rotate(cookie_laptop.as_str(), "val-attacker-next")
            .err(),
        Some(RememberMeError::TheftDetected { user_id: 42 })
    );
    assert_eq!(store.active_sessions_for_user(42), 0);
    // جلسات المستخدمين الآخرين لا تتأثر
    assert_eq!(store.active_sessions_for_user(99), 1);
    assert!(
        store
            .verify_and_rotate(cookie_other_user.as_str(), "val-other-rotated")
            .is_ok()
    );
}

#[test]
fn remember_me_rejects_duplicates_delimiters_crlf_self_rotation_and_unknown_cookies() {
    let mut store = RememberMeStore::try_new().unwrap();
    let cookie = store.issue(42, "sel-1", "val-1").unwrap();

    // رفض تكرار selector
    assert_eq!(
        store.issue(42, "sel-1", "val-other").err(),
        Some(RememberMeError::DuplicateSelector)
    );
    // رفض المسافات والفواصل المنقوطة و CRLF
    assert_eq!(
        store.issue(42, "sel;evil", "val-ok").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.issue(42, "sel-ok", "val\r\nSet-Cookie: x=1").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.issue(42, "sel ok", "val-ok").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate(cookie.as_str(), "val;bad").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate(cookie.as_str(), "val\nnext").err(),
        Some(RememberMeError::MalformedCookie)
    );

    // رفض التدوير الذاتي (new_validator == current) دون إبطال الجلسة
    assert_eq!(
        store.verify_and_rotate(cookie.as_str(), "val-1").err(),
        Some(RememberMeError::ValidatorReused)
    );
    assert_eq!(store.active_sessions_for_user(42), 1);
    assert!(store.verify_and_rotate(cookie.as_str(), "val-2").is_ok());

    // ملفات تعريف ارتباط مشوّهة أو غير معروفة
    assert_eq!(
        store.verify_and_rotate("no-colon", "next").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate(":missing-selector", "next").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate("unknown:validator", "next").err(),
        Some(RememberMeError::UnknownSelector)
    );
}

#[test]
fn remember_me_enforces_rfc6265_cookie_octet_allowlist() {
    let mut store = RememberMeStore::try_new().unwrap();
    let valid_cookie = store
        .issue(42, &"sel!#+-9<[ ]~".replace(' ', ""), "val_AZ09.~")
        .unwrap();

    for bad in [
        "bad\0null",
        "bad\x01ctrl",
        "bad\x1fctrl",
        "bad\x7fdel",
        "bad space",
        "bad\ttab",
        "bad\rcr",
        "bad\nlf",
        "bad\"quote",
        "bad,comma",
        "bad;semi",
        "bad\\slash",
        "bad:colon",
        "badéutf8",
        "قيمة",
    ] {
        assert_eq!(
            store.issue(42, bad, "val-ok").err(),
            Some(RememberMeError::MalformedCookie),
            "expected selector {bad:?} to be rejected"
        );
        assert_eq!(
            store.issue(42, "sel-ok", bad).err(),
            Some(RememberMeError::MalformedCookie),
            "expected validator {bad:?} to be rejected"
        );
        assert_eq!(
            store.verify_and_rotate(valid_cookie.as_str(), bad).err(),
            Some(RememberMeError::MalformedCookie),
            "expected rotated validator {bad:?} to be rejected"
        );
    }

    // الجلسة الأصلية لم تتأثر بالمحاولات المشوّهة ويمكن تدويرها بقيمة RFC 6265 صالحة
    assert!(
        store
            .verify_and_rotate(valid_cookie.as_str(), "val!#+-9<[]~")
            .is_ok()
    );
}

// ---- 5. OAuthMixUpGuard (RFC 9207) ----

#[test]
fn oauth_mixup_guard_enforces_rfc9207_session_binding_and_single_use_state() {
    let mut guard = OAuthMixUpGuard::try_new().unwrap();
    guard
        .start_flow("state-1", "sess-victim", "https://idp-a.example.com")
        .unwrap();

    // رفض تكرار state النشط
    assert_eq!(
        guard.start_flow("state-1", "sess-victim", "https://idp-a.example.com"),
        Err(OAuthMixUpError::DuplicateState)
    );

    assert_eq!(
        guard.verify_callback("state-1", "sess-victim", Some("https://idp-a.example.com")),
        Ok("https://idp-a.example.com".to_string())
    );
    // إعادة استخدام نفس state تُرفض
    assert_eq!(
        guard.verify_callback("state-1", "sess-victim", Some("https://idp-a.example.com")),
        Err(OAuthMixUpError::UnknownState)
    );

    // هجوم Login CSRF: جلسة مختلفة تُرفض وتُستهلك state
    guard
        .start_flow("state-csrf", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback(
            "state-csrf",
            "sess-attacker",
            Some("https://idp-a.example.com")
        ),
        Err(OAuthMixUpError::SessionMismatch)
    );
    assert_eq!(
        guard.verify_callback(
            "state-csrf",
            "sess-victim",
            Some("https://idp-a.example.com")
        ),
        Err(OAuthMixUpError::UnknownState)
    );

    // هجوم Mix-Up: استجابة من مزوّد مختلف تُرفض وتستهلك state
    guard
        .start_flow("state-2", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback(
            "state-2",
            "sess-victim",
            Some("https://idp-evil.example.com")
        ),
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp-a.example.com".into(),
            received: "https://idp-evil.example.com".into(),
        })
    );
    assert_eq!(
        guard.verify_callback("state-2", "sess-victim", Some("https://idp-a.example.com")),
        Err(OAuthMixUpError::UnknownState)
    );

    // غياب iss أو كونه مسافات فقط يُرفض كـ MissingIssuer
    guard
        .start_flow("state-3", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("state-3", "sess-victim", None),
        Err(OAuthMixUpError::MissingIssuer)
    );
    guard
        .start_flow("state-ws", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("state-ws", "sess-victim", Some("   \t ")),
        Err(OAuthMixUpError::MissingIssuer)
    );

    // المطابقة حرفية: حتى الشرطة المائلة اللاحقة تُرفض
    assert_eq!(
        OAuthMixUpGuard::verify_issuer(
            "https://idp-a.example.com",
            Some("https://idp-a.example.com/")
        ),
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp-a.example.com".into(),
            received: "https://idp-a.example.com/".into(),
        })
    );

    // المطابقة حساسة لحالة الأحرف (لا تُحوَّل إلى أحرف صغيرة تلقائيًا)
    assert_eq!(
        OAuthMixUpGuard::verify_issuer(
            "https://idp-a.example.com",
            Some("https://IDP-A.example.com")
        ),
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp-a.example.com".into(),
            received: "https://IDP-A.example.com".into(),
        })
    );
    guard
        .start_flow(
            "state-case",
            "sess-victim",
            "https://idp-a.example.com/Realms/Prod",
        )
        .unwrap();
    assert_eq!(
        guard.verify_callback(
            "state-case",
            "sess-victim",
            Some("https://idp-a.example.com/realms/prod"),
        ),
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp-a.example.com/Realms/Prod".into(),
            received: "https://idp-a.example.com/realms/prod".into(),
        })
    );
    assert_eq!(
        OAuthMixUpGuard::verify_issuer("https://idp-a.example.com", Some("   ")),
        Err(OAuthMixUpError::MissingIssuer)
    );
}

#[test]
fn remember_me_store_enforces_capacity_and_ttl() {
    let mut store = RememberMeStore::try_with_capacity(2).unwrap();
    let c1 = store.issue_at(42, "sel-1", "val-1", 1_000, 100).unwrap();
    let c2 = store.issue_at(42, "sel-2", "val-2", 1_000, 200).unwrap();
    assert_eq!(
        store.issue_at(99, "sel-3", "val-3", 1_050, 100).err(),
        Some(RememberMeError::CapacityExceeded)
    );
    assert_eq!(store.active_sessions_for_user_at(42, 1_050), 2);
    assert_eq!(store.active_sessions_for_user_at(42, 1_100), 1);

    // Expired cookie c1 is rejected at now = 1_100
    assert_eq!(
        store
            .verify_and_rotate_at(c1.as_str(), "val-new", 1_100)
            .err(),
        Some(RememberMeError::UnknownSelector)
    );
    // Pruning expired c1 makes room for sel-3
    let c3 = store.issue_at(99, "sel-3", "val-3", 1_100, 200).unwrap();
    assert_eq!(store.len(), 2);
    assert!(!store.is_empty());

    // Live cookies c2 and c3 rotate cleanly before expiry
    let (uid2, _) = store
        .verify_and_rotate_at(c2.as_str(), "val-2b", 1_150)
        .unwrap();
    assert_eq!(uid2, 42);
    let (uid3, _) = store
        .verify_and_rotate_at(c3.as_str(), "val-3b", 1_150)
        .unwrap();
    assert_eq!(uid3, 99);
    assert_eq!(store.prune_expired(1_500), 2);
    assert!(store.is_empty());
}

#[test]
fn oauth_mixup_guard_enforces_capacity_and_ttl() {
    let mut guard = OAuthMixUpGuard::try_with_capacity(2).unwrap();
    guard
        .start_flow_at("st-1", "sess-1", "https://idp-a.example.com", 1_000, 60)
        .unwrap();
    guard
        .start_flow_at("st-2", "sess-2", "https://idp-a.example.com", 1_000, 120)
        .unwrap();
    assert_eq!(
        guard.start_flow_at("st-3", "sess-3", "https://idp-a.example.com", 1_030, 60),
        Err(OAuthMixUpError::CapacityExceeded)
    );
    assert_eq!(guard.pending_states_len(), 2);

    // Expired state st-1 is rejected at now = 1_060
    assert_eq!(
        guard.verify_callback_at("st-1", "sess-1", Some("https://idp-a.example.com"), 1_060),
        Err(OAuthMixUpError::UnknownState)
    );
    // After expiry, st-3 can be inserted
    guard
        .start_flow_at("st-3", "sess-3", "https://idp-a.example.com", 1_060, 60)
        .unwrap();
    assert_eq!(
        guard.verify_callback_at("st-3", "sess-3", Some("https://idp-a.example.com"), 1_100),
        Ok("https://idp-a.example.com".to_string())
    );
    assert_eq!(guard.prune_expired(1_120), 1);
    assert_eq!(guard.pending_states_len(), 0);
}

#[test]
fn oauth_mixup_guard_rejects_non_https_userinfo_query_fragment_and_control_issuers() {
    let mut guard = OAuthMixUpGuard::try_new().unwrap();

    for bad_issuer in [
        "http://idp.example.com",
        "ftp://idp.example.com",
        "idp.example.com",
        "https://user@idp.example.com",
        "https://idp.example.com?foo=bar",
        "https://idp.example.com#frag",
        "https://idp.example.com\\evil",
        "https://idp.example.com\r\nX-Evil: 1",
        "https://idp.example.com/path with space",
    ] {
        assert_eq!(
            guard.start_flow_at("st-bad", "sess-1", bad_issuer, 1_000, 60),
            Err(OAuthMixUpError::InvalidIssuer),
            "expected start_flow_at to reject invalid issuer: {bad_issuer:?}"
        );
        assert_eq!(
            OAuthMixUpGuard::verify_issuer(bad_issuer, Some(bad_issuer)),
            Err(OAuthMixUpError::InvalidIssuer),
            "expected verify_issuer to reject invalid expected_issuer: {bad_issuer:?}"
        );
        assert_eq!(
            OAuthMixUpGuard::verify_issuer("https://idp.example.com", Some(bad_issuer)),
            Err(OAuthMixUpError::InvalidIssuer),
            "expected verify_issuer to reject invalid received_iss: {bad_issuer:?}"
        );
    }

    // مسار مستأجر صالح ومنفذ صريح مقبولان وفق RFC 8414 / RFC 9207
    let tenant_iss = "https://idp.example.com:8443/realms/prod";
    guard
        .start_flow_at("st-tenant", "sess-1", tenant_iss, 1_000, 60)
        .unwrap();
    assert_eq!(
        guard.verify_callback_at("st-tenant", "sess-1", Some(tenant_iss), 1_010),
        Ok(tenant_iss.to_string())
    );
}

#[test]
fn modern_auth_non_at_methods_use_live_wall_clock_and_reject_u64_max_overflow() {
    use level_06_web_security::modern_auth::{
        DEFAULT_CHALLENGE_TTL_SECS, DEFAULT_OAUTH_STATE_TTL_SECS, DEFAULT_RECOVERY_TOKEN_TTL_SECS,
        DEFAULT_REMEMBER_ME_TTL_SECS,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. OAuthMixUpGuard: non-_at start_flow uses live clock (still live now, expired after TTL)
    let mut oauth = OAuthMixUpGuard::try_new().unwrap();
    oauth
        .start_flow("st-live", "sess-1", "https://idp.example.com")
        .unwrap();
    assert_eq!(oauth.prune_expired(now), 0);
    assert_eq!(
        oauth.verify_callback_at(
            "st-live",
            "sess-1",
            Some("https://idp.example.com"),
            now.saturating_add(DEFAULT_OAUTH_STATE_TTL_SECS)
                .saturating_add(5),
        ),
        Err(OAuthMixUpError::UnknownState)
    );
    assert_eq!(
        oauth.start_flow_at("st-ovf", "sess-1", "https://idp.example.com", u64::MAX, 10),
        Err(OAuthMixUpError::InvalidTtl)
    );

    // 2. RecoveryService: non-_at uses live clock, u64::MAX overflows cleanly
    let mut recovery = RecoveryService::try_new().unwrap();
    let email_tok = recovery.issue_email_verify(10, "ev-live").unwrap();
    assert_eq!(
        recovery.complete_email_verify_at(
            email_tok,
            now.saturating_add(DEFAULT_RECOVERY_TOKEN_TTL_SECS)
                .saturating_add(5),
        ),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(
        recovery
            .issue_email_verify_at(10, "ev-ovf", u64::MAX, 10)
            .err(),
        Some(RecoveryError::InvalidTtl)
    );
    assert_eq!(
        recovery
            .issue_password_reset_at(10, "pr-ovf", u64::MAX, 10)
            .err(),
        Some(RecoveryError::InvalidTtl)
    );
    let ev_edge = recovery
        .issue_email_verify_at(11, "ev-edge", u64::MAX - 5, 5)
        .unwrap();
    assert_eq!(
        recovery.complete_email_verify_at(ev_edge, u64::MAX - 1),
        Err(RecoveryError::InvalidTtl)
    );
    let pr_edge = recovery
        .issue_password_reset_at(12, "pr-edge", u64::MAX - 5, 5)
        .unwrap();
    assert_eq!(
        recovery.complete_password_reset_at(pr_edge, u64::MAX - 1),
        Err(RecoveryError::InvalidTtl)
    );

    // 3. RememberMeStore: non-_at uses live clock, u64::MAX overflows cleanly
    let mut rm = RememberMeStore::try_new().unwrap();
    let cookie = rm.issue(7, "sel-live", "val-live").unwrap();
    assert_eq!(
        rm.verify_and_rotate_at(
            cookie.as_str(),
            "val-next",
            now.saturating_add(DEFAULT_REMEMBER_ME_TTL_SECS)
                .saturating_add(5),
        )
        .err(),
        Some(RememberMeError::UnknownSelector)
    );
    assert_eq!(
        rm.issue_at(7, "sel-ovf", "val-ovf", u64::MAX, 10).err(),
        Some(RememberMeError::InvalidTtl)
    );

    // 4. WebAuthnVerifier: non-_at uses live clock, u64::MAX overflows cleanly
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut wa = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    wa.issue_challenge("ch-live", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(wa.prune_expired_challenges(now), 0);
    assert_eq!(
        wa.prune_expired_challenges(
            now.saturating_add(DEFAULT_CHALLENGE_TTL_SECS)
                .saturating_add(5)
        ),
        1
    );
    assert_eq!(
        wa.issue_challenge_at(
            "ch-ovf",
            7,
            UserVerificationRequirement::Required,
            u64::MAX,
            10
        ),
        Err(WebAuthnError::InvalidTtl)
    );
}
