use super::*;

#[test]
fn session_cookie_sets_httponly_secure_samesite_and_verifies_roundtrip() {
    let config = SessionCookieConfig::hardened_default(1_800);
    let mut store = SessionStore::try_new(Hs256Key::new([0x51; 32]), config).unwrap();
    let now = 1_750_000_000;

    let issued = store
        .create_session("alice@example.com", &[0x11; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();

    // Set-Cookie header enforces HttpOnly, Secure, SameSite=Lax, Path=/, Max-Age
    let header = issued.set_cookie_header();
    assert!(header.starts_with("__Host-session="));
    assert!(header.contains("; HttpOnly"));
    assert!(header.contains("; Secure"));
    assert!(header.contains("; SameSite=Lax"));
    assert!(header.contains("; Path=/"));
    assert!(header.contains("; Max-Age=1800"));

    // Valid cookie verifies before expiry
    let verified = store
        .verify_cookie(issued.cookie_value(), now + 100)
        .unwrap();
    assert_eq!(verified.subject(), "alice@example.com");
    assert_eq!(verified.expires_at_unix(), now + 1_800);

    // Expired at exact boundary now == expires_at_unix
    assert_eq!(
        store.verify_cookie(issued.cookie_value(), now + 1_800),
        Err(SessionError::Expired)
    );
    assert_eq!(store.prune_expired(now + 1_800), 1);
    assert!(store.is_empty());
}

#[test]
fn session_cookie_rejects_tampering_wrong_key_and_supports_rotation_and_logout() {
    let make_config =
        || SessionCookieConfig::try_new("__Host-sid", SameSite::Strict, true, 600).unwrap();
    let mut store = SessionStore::try_new(Hs256Key::new([0x62; 32]), make_config()).unwrap();
    let other_store = SessionStore::try_new(Hs256Key::new([0x73; 32]), make_config()).unwrap();
    let now = 1_750_000_000;

    let issued = store
        .create_session("alice@example.com", &[0x22; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();
    assert!(issued.set_cookie_header().contains("; SameSite=Strict"));

    // Wrong signing key fails with InvalidCookie
    assert_eq!(
        other_store.verify_cookie(issued.cookie_value(), now),
        Err(SessionError::InvalidCookie)
    );

    // Tampered session ID with original MAC fails with InvalidCookie
    let (_sid, mac) = issued.cookie_value().split_once('.').unwrap();
    let forged = format!("{}.{mac}", base64url_encode(&[0x99; 32]));
    assert_eq!(
        store.verify_cookie(&forged, now),
        Err(SessionError::InvalidCookie)
    );

    // Rotation invalidates the old session ID and activates the new one
    let rotated = store
        .rotate_session(
            issued.cookie_value(),
            &[0x33; SESSION_ID_ENTROPY_BYTES],
            now + 10,
        )
        .unwrap();
    assert_eq!(
        store.verify_cookie(issued.cookie_value(), now + 10),
        Err(SessionError::UnknownSession)
    );
    assert_eq!(
        store
            .verify_cookie(rotated.cookie_value(), now + 10)
            .unwrap()
            .subject(),
        "alice@example.com"
    );

    // Explicit logout revokes the session immediately
    store.revoke_cookie(rotated.cookie_value()).unwrap();
    assert_eq!(
        store.verify_cookie(rotated.cookie_value(), now + 10),
        Err(SessionError::UnknownSession)
    );
    assert!(store.config().format_clear_cookie().contains("Max-Age=0"));
}

#[test]
fn session_config_and_zeroize_redaction_invariants() {
    rl_test_utils::assert_zeroize_on_drop::<SessionStore>();
    rl_test_utils::assert_zeroize_on_drop::<IssuedSessionCookie>();

    // RFC 6265bis __Host- and __Secure- prefixes require Secure=true (ASCII case-insensitive)
    for prefix_name in [
        "__Host-sid",
        "__host-sid",
        "__HOST-sid",
        "__Secure-sid",
        "__secure-sid",
    ] {
        assert_eq!(
            SessionCookieConfig::try_new(prefix_name, SameSite::Lax, false, 600),
            Err(SessionError::InvalidCookieConfig),
            "SessionCookieConfig::try_new must reject {prefix_name:?} when secure=false"
        );
        let accepted = SessionCookieConfig::try_new(prefix_name, SameSite::Lax, true, 600).unwrap();
        assert_eq!(accepted.name(), prefix_name);
        let header = accepted.format_set_cookie("sid_ok.mac_ok").unwrap();
        assert!(header.as_str().contains("; Secure"));
    }
    // Invalid characters in cookie name rejected
    assert_eq!(
        SessionCookieConfig::try_new("bad;name", SameSite::Lax, true, 600),
        Err(SessionError::InvalidCookieConfig)
    );

    let store = SessionStore::try_new(
        Hs256Key::new([0x84; 32]),
        SessionCookieConfig::hardened_default(60),
    )
    .unwrap();
    let dbg = format!("{store:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("132"));
}

#[test]
fn rotate_session_rejects_colliding_new_sid_without_destroying_old_session() {
    let config = SessionCookieConfig::hardened_default(600);
    let mut store = SessionStore::try_with_capacity(Hs256Key::new([0x91; 32]), config, 4).unwrap();
    let now = 1_750_000_000;

    let alice = store
        .create_session("alice@example.com", &[0x11; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();
    let bob = store
        .create_session("bob@example.com", &[0x22; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();

    // Rotating alice onto bob's existing entropy must fail without removing alice's session
    assert_eq!(
        store
            .rotate_session(
                alice.cookie_value(),
                &[0x22; SESSION_ID_ENTROPY_BYTES],
                now + 5
            )
            .unwrap_err(),
        SessionError::InvalidCookie
    );
    assert_eq!(store.len(), 2);
    assert_eq!(
        store
            .verify_cookie(alice.cookie_value(), now + 5)
            .unwrap()
            .subject(),
        "alice@example.com"
    );
    assert_eq!(
        store
            .verify_cookie(bob.cookie_value(), now + 5)
            .unwrap()
            .subject(),
        "bob@example.com"
    );
}

#[test]
fn rotate_session_rejects_same_sid_without_destroying_old_session() {
    let config = SessionCookieConfig::hardened_default(600);
    let mut store = SessionStore::try_with_capacity(Hs256Key::new([0x92; 32]), config, 4).unwrap();
    let now = 1_750_000_000;
    let entropy = [0x44; SESSION_ID_ENTROPY_BYTES];

    let alice = store
        .create_session("alice@example.com", &entropy, now)
        .unwrap();

    // Rotating onto the exact same entropy must fail without removing the existing session
    assert_eq!(
        store
            .rotate_session(alice.cookie_value(), &entropy, now + 5)
            .unwrap_err(),
        SessionError::InvalidCookie
    );
    assert_eq!(store.len(), 1);
    assert_eq!(
        store
            .verify_cookie(alice.cookie_value(), now + 5)
            .unwrap()
            .subject(),
        "alice@example.com"
    );
}

#[test]
fn rotate_session_succeeds_one_for_one_at_exact_max_entries_capacity() {
    let config = SessionCookieConfig::hardened_default(600);
    let mut store = SessionStore::try_with_capacity(Hs256Key::new([0x93; 32]), config, 2).unwrap();
    let now = 1_750_000_000;

    let alice = store
        .create_session("alice@example.com", &[0x11; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();
    let bob = store
        .create_session("bob@example.com", &[0x22; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();
    assert_eq!(store.len(), 2);

    // Store is full: new session creation fails, but 1-for-1 rotation succeeds
    assert_eq!(
        store
            .create_session("carol@example.com", &[0x33; SESSION_ID_ENTROPY_BYTES], now)
            .unwrap_err(),
        SessionError::CapacityExceeded
    );
    let alice_rotated = store
        .rotate_session(
            alice.cookie_value(),
            &[0x33; SESSION_ID_ENTROPY_BYTES],
            now + 10,
        )
        .unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.verify_cookie(alice.cookie_value(), now + 10),
        Err(SessionError::UnknownSession)
    );
    assert_eq!(
        store
            .verify_cookie(alice_rotated.cookie_value(), now + 10)
            .unwrap()
            .subject(),
        "alice@example.com"
    );
    assert_eq!(
        store
            .verify_cookie(bob.cookie_value(), now + 10)
            .unwrap()
            .subject(),
        "bob@example.com"
    );
}

#[test]
fn verify_cookie_read_only_preserves_watermark_while_prune_prevents_rollback_and_overflow_fails_closed()
 {
    let config = SessionCookieConfig::hardened_default(60);
    let mut store = SessionStore::try_with_capacity(Hs256Key::new([0x94; 32]), config, 4).unwrap();
    let now = 1_750_000_000;

    let alice = store
        .create_session("alice@example.com", &[0x55; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();

    // Read-only `&self` verify_cookie at expiry boundary returns Expired WITHOUT mutating watermark.
    assert_eq!(
        store.verify_cookie(alice.cookie_value(), now + 60),
        Err(SessionError::Expired)
    );
    assert_eq!(
        store
            .verify_cookie(alice.cookie_value(), now + 10)
            .unwrap()
            .subject(),
        "alice@example.com"
    );

    // Explicit maintenance prune at expiry boundary advances watermark and blocks rollback revival.
    assert_eq!(store.prune_expired(now + 60), 1);
    assert_eq!(
        store.verify_cookie(alice.cookie_value(), now + 10),
        Err(SessionError::UnknownSession)
    );

    // Overflow at u64::MAX fails closed without poisoning the store.
    assert_eq!(
        store
            .create_session(
                "bob@example.com",
                &[0x66; SESSION_ID_ENTROPY_BYTES],
                u64::MAX
            )
            .unwrap_err(),
        SessionError::InvalidCookie
    );
    let bob = store
        .create_session(
            "bob@example.com",
            &[0x66; SESSION_ID_ENTROPY_BYTES],
            now + 70,
        )
        .unwrap();
    assert_eq!(
        store
            .verify_cookie(bob.cookie_value(), now + 70)
            .unwrap()
            .subject(),
        "bob@example.com"
    );
}

#[test]
fn format_set_cookie_rejects_injection_vectors_and_returns_redacted_secret_string() {
    let config = SessionCookieConfig::hardened_default(1_800);
    let ok = config.format_set_cookie("sid_abc123.mac_XYZ-09").unwrap();
    assert!(
        ok.as_str()
            .starts_with("__Host-session=sid_abc123.mac_XYZ-09;")
    );
    let dbg = format!("{ok:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("sid_abc123"));

    for bad in [
        "",
        "tok\r\nSet-Cookie: evil=1",
        "tok\nX-Injected: 1",
        "tok\0null",
        "tok; Domain=evil.com",
        "tok with space",
        "tok\"quote",
        "tok\\backslash",
        "tok,comma",
    ] {
        assert_eq!(
            config.format_set_cookie(bad).unwrap_err(),
            SessionError::InvalidCookie,
            "format_set_cookie must reject {bad:?}"
        );
    }
}
