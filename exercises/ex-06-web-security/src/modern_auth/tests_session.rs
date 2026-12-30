use super::session_oauth::{PendingOAuthState, RememberMeRecord};
use super::tests_ast_guards::{
    assert_verify_and_rotate_constant_time, assert_verify_callback_constant_time,
    parsed_modern_auth_source,
};
use super::*;
use secret_primitives::{CtDigest32, SecretString};
use subtle::ConstantTimeEq;

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

fn assert_remember_me_capacity_and_monotonic_ttl() {
    let mut store = RememberMeStore::try_with_capacity(2).unwrap();
    assert_eq!(
        store.issue_at(1, "sel-zero-ttl", "val-0", 1_000, 0).err(),
        Some(ModernAuthError::InvalidTtl)
    );
    let c1 = store.issue_at(1, "sel-cap-1", "val-c1", 1_000, 60).unwrap();
    let _c2 = store
        .issue_at(2, "sel-cap-2", "val-c2", 1_000, 120)
        .unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.issue_at(3, "sel-cap-3", "val-c3", 1_030, 60).err(),
        Some(ModernAuthError::CapacityExceeded)
    );

    // Monotonic TTL expiry at t=1_060 and NTP clock-rollback non-revival at t=1_020.
    assert_eq!(
        store
            .verify_and_rotate_at(c1.as_str(), "val-c1-next", 1_060)
            .err(),
        Some(ModernAuthError::UnknownRememberMeSelector)
    );
    assert_eq!(
        store
            .verify_and_rotate_at(c1.as_str(), "val-c1-next", 1_020)
            .err(),
        Some(ModernAuthError::UnknownRememberMeSelector)
    );
    assert!(store.prune_expired(1_060) <= 1);
    let c3 = store.issue_at(3, "sel-cap-3", "val-c3", 1_060, 60).unwrap();
    assert_eq!(format!("{c3:?}"), "SecretString([REDACTED])");
    assert!(!format!("{c3:?}").contains("val-c3"));
}

fn assert_oauth_capacity_and_monotonic_ttl() {
    let mut guard = OAuthMixUpGuard::try_with_capacity(2).unwrap();
    assert_eq!(
        guard.start_flow_at("st-zero", "sess-1", "https://idp-a.example.com", 1_000, 0),
        Err(ModernAuthError::InvalidTtl)
    );
    guard
        .start_flow_at("st-cap-1", "sess-1", "https://idp-a.example.com", 1_000, 60)
        .unwrap();
    guard
        .start_flow_at(
            "st-cap-2",
            "sess-2",
            "https://idp-a.example.com",
            1_000,
            120,
        )
        .unwrap();
    assert_eq!(guard.pending_states_len(), 2);
    assert_eq!(
        guard.start_flow_at("st-cap-3", "sess-3", "https://idp-a.example.com", 1_030, 60),
        Err(ModernAuthError::CapacityExceeded)
    );

    // Monotonic TTL expiry at t=1_060 and NTP clock-rollback non-revival at t=1_020.
    assert_eq!(
        guard.verify_callback_at(
            "st-cap-1",
            "sess-1",
            Some("https://idp-a.example.com"),
            1_060
        ),
        Err(ModernAuthError::UnknownOAuthState)
    );
    assert_eq!(
        guard.verify_callback_at(
            "st-cap-1",
            "sess-1",
            Some("https://idp-a.example.com"),
            1_020
        ),
        Err(ModernAuthError::UnknownOAuthState)
    );
    assert!(guard.prune_expired(1_060) <= 1);
    guard
        .start_flow_at("st-cap-3", "sess-3", "https://idp-a.example.com", 1_060, 60)
        .unwrap();
}

#[test]
fn remember_me_store_rotates_validates_delimiters_and_revokes_all_on_theft() {
    assert_zeroize_on_drop::<RememberMeRecord>();
    assert_zeroize_on_drop::<RememberMeStore>();
    assert_zeroize_on_drop::<SecretString>();
    assert_zeroize_on_drop::<CtDigest32>();

    let d1 = hash_sha256_digest("val-1");
    let d2 = hash_sha256_digest("val-1");
    let d3 = hash_sha256_digest("val-2");
    assert_eq!(d1.as_slice().len(), 32);
    assert!(bool::from(d1.ct_eq(&d2)));
    assert!(!bool::from(d1.ct_eq(&d3)));

    let mut store = RememberMeStore::try_new().unwrap();
    let laptop = store.issue(42, "sel-laptop", "val-1").unwrap();
    assert_eq!(format!("{laptop:?}"), "SecretString([REDACTED])");
    assert!(!format!("{laptop:?}").contains("val-1"));

    let store_debug = format!("{store:?}");
    assert!(store_debug.contains("[REDACTED]"));
    assert!(!store_debug.contains("sel-laptop"));
    assert!(!store_debug.contains("val-1"));

    let rec_debug = format!(
        "{:?}",
        RememberMeRecord {
            user_id: 42,
            validator_hash: CtDigest32::new([0xDE; 32]),
        }
    );
    assert!(rec_debug.contains("[REDACTED]"));
    assert!(!rec_debug.contains("222"));

    let _phone = store.issue(42, "sel-phone", "val-phone").unwrap();
    let _other = store.issue(99, "sel-other", "val-other").unwrap();
    assert_eq!(store.active_sessions_for_user(42), 2);

    assert_eq!(
        store.issue(42, "sel-laptop", "val-dup").err(),
        Some(ModernAuthError::DuplicateRememberMeSelector)
    );
    assert_eq!(
        store.issue(42, "sel;bad", "val-ok").err(),
        Some(ModernAuthError::MalformedRememberMeCookie)
    );
    assert_eq!(
        store.issue(42, "sel-crlf", "val\r\nbad").err(),
        Some(ModernAuthError::MalformedRememberMeCookie)
    );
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
            store.issue(42, bad_part, "val-ok").err(),
            Some(ModernAuthError::MalformedRememberMeCookie),
            "selector {bad_part:?} must be rejected"
        );
        assert_eq!(
            store.issue(42, "sel-rfc-check", bad_part).err(),
            Some(ModernAuthError::MalformedRememberMeCookie),
            "validator {bad_part:?} must be rejected"
        );
        assert_eq!(
            store.verify_and_rotate(laptop.as_str(), bad_part).err(),
            Some(ModernAuthError::MalformedRememberMeCookie),
            "new_validator {bad_part:?} must be rejected"
        );
    }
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
            store.verify_and_rotate(bad_cookie, "val-new").err(),
            Some(ModernAuthError::MalformedRememberMeCookie),
            "malformed cookie {bad_cookie:?} must be rejected"
        );
    }
    assert_eq!(
        store.verify_and_rotate(laptop.as_str(), "val-1").err(),
        Some(ModernAuthError::RememberMeValidatorReused)
    );
    assert_eq!(
        store
            .verify_and_rotate("sel-unknown:val-1", "val-new")
            .err(),
        Some(ModernAuthError::UnknownRememberMeSelector)
    );

    let (uid, rotated) = store.verify_and_rotate(laptop.as_str(), "val-2").unwrap();
    assert_eq!(uid, 42);
    assert_eq!(rotated.as_str(), "sel-laptop:val-2");
    assert_eq!(format!("{rotated:?}"), "SecretString([REDACTED])");

    let (uid2, rotated2) = store.verify_and_rotate(rotated.as_str(), "val-3").unwrap();
    assert_eq!(uid2, 42);
    assert_eq!(rotated2.as_str(), "sel-laptop:val-3");

    assert_eq!(
        store
            .verify_and_rotate(laptop.as_str(), "val-attacker")
            .err(),
        Some(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
    );
    assert_eq!(store.active_sessions_for_user(42), 0);
    assert_eq!(store.active_sessions_for_user(99), 1);

    let stale_tablet = store.issue(42, "sel-tablet", "val-old").unwrap();
    let _desktop = store.issue(42, "sel-desktop", "val-desk").unwrap();
    assert_eq!(store.active_sessions_for_user(42), 2);
    let (_uid, _rotated_tablet) = store
        .verify_and_rotate(stale_tablet.as_str(), "val-fresh")
        .unwrap();
    assert_eq!(
        store
            .verify_and_rotate(stale_tablet.as_str(), "val-old")
            .err(),
        Some(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
    );
    assert_eq!(store.active_sessions_for_user(42), 0);
    assert_eq!(store.active_sessions_for_user(99), 1);

    assert_remember_me_capacity_and_monotonic_ttl();

    let parsed = parsed_modern_auth_source();
    assert_verify_and_rotate_constant_time(&parsed).expect(
        "RememberMeStore::verify_and_rotate must use constant-time validator_hash comparison",
    );
}

#[test]
fn oauth_mixup_guard_verifies_rfc9207_session_binding_and_failure_consumption() {
    assert_zeroize_on_drop::<PendingOAuthState>();
    assert_zeroize_on_drop::<OAuthMixUpGuard>();

    let mut guard = OAuthMixUpGuard::try_new().unwrap();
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
            session_id: SecretString::new("sess-victim"),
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

    assert_oauth_capacity_and_monotonic_ttl();

    let parsed = parsed_modern_auth_source();
    assert_verify_callback_constant_time(&parsed)
        .expect("OAuthMixUpGuard::verify_callback must use constant-time session_id comparison");
}
