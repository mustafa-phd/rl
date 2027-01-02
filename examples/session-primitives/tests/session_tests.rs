#![cfg(test)]
#![forbid(unsafe_code)]

use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
use secret_primitives::SecretKeyBytes;
use session_primitives::{
    AuthIssuer, BlindedSessionRegistry, CapabilityVerifier, DEFAULT_MAX_SESSIONS,
    DEFAULT_SESSION_TTL_SECS, SessionAdapter, SessionAuthIssuer, SessionRegistryError,
    SessionStatus, current_unix_timestamp,
};
use ttl_store::{ClockError, OverflowPolicy};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

ttl_store::define_key_domains! {
    TestSessionDomain => b"session_primitives.test.registry",
    TestAuthDomain => b"session_primitives.test.auth_issuer",
    TestAdapterDomain => b"session_primitives.test.adapter",
}

#[test]
fn blinded_session_registry_enforces_bounds_ttl_duplicates_revocation_and_redaction() {
    assert_send_sync::<BlindedSessionRegistry<TestSessionDomain, Zeroizing<u64>>>();
    assert_zeroize_on_drop::<BlindedSessionRegistry<TestSessionDomain, Zeroizing<u64>>>();

    assert_eq!(
        BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_new(
            4,
            OverflowPolicy::RejectOnFull,
            0
        )
        .unwrap_err(),
        SessionRegistryError::InvalidTtl
    );
    assert_eq!(
        BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::from_key(
            SecretKeyBytes::new([0x11; 32]),
            4,
            OverflowPolicy::RejectOnFull,
            0
        )
        .unwrap_err(),
        SessionRegistryError::InvalidTtl
    );

    let mut reg = BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_new(
        2,
        OverflowPolicy::RejectOnFull,
        60,
    )
    .expect("OS CSPRNG available");

    assert_eq!(
        reg.register("   ", Zeroizing::new(1), 1_000),
        Err(SessionRegistryError::EmptyToken)
    );
    assert_eq!(
        reg.register_with_ttl("tok-zero", Zeroizing::new(1), 1_000, 0),
        Err(SessionRegistryError::InvalidTtl)
    );

    reg.register("tok-a", Zeroizing::new(101), 1_000).unwrap();
    assert_eq!(
        reg.register("tok-a", Zeroizing::new(999), 1_010),
        Err(SessionRegistryError::DuplicateToken)
    );
    reg.register_with_ttl("tok-b", Zeroizing::new(202), 1_000, 120)
        .unwrap();
    assert_eq!(
        reg.register("tok-c", Zeroizing::new(303), 1_010),
        Err(SessionRegistryError::CapacityExceeded)
    );

    assert_eq!(reg.verify("tok-a", 1_059).map(|v| **v), Some(101));
    assert_eq!(reg.verify("tok-a", 1_060), None);
    assert_eq!(reg.verify_status("tok-a", 1_060), SessionStatus::Expired);
    assert_eq!(reg.verify_status("missing", 1_060), SessionStatus::Unknown);
    assert_eq!(reg.verify("   ", 1_050), None);

    let rendered = format!("{reg:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("tok-a"));
    assert!(!rendered.contains("tok-b"));

    // After tok-a expires at 1_060, registering tok-c prunes tok-a and succeeds.
    reg.register("tok-c", Zeroizing::new(303), 1_060).unwrap();
    assert_eq!(reg.verify("tok-c", 1_060).map(|v| **v), Some(303));
    assert!(reg.revoke("tok-b"));
    assert!(!reg.revoke("tok-b"));
    assert_eq!(reg.verify("tok-b", 1_060), None);
    assert_eq!(reg.prune_expired(1_200), 1);
    assert!(reg.is_empty());
}

#[test]
fn blinded_session_registry_rejects_u64_max_deadline_overflow_without_evicting_live_sessions() {
    let mut registry = BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_new(
        1,
        OverflowPolicy::EvictSoonest,
        60,
    )
    .expect("OS CSPRNG available");
    registry
        .register_with_ttl("live-session", Zeroizing::new(42), 1_000, 500)
        .expect("live session registration must succeed");

    // Overflow at u64::MAX must fail closed with InvalidTtl before touching or evicting the live slot.
    assert_eq!(
        registry.register_with_ttl("overflow-session", Zeroizing::new(99), u64::MAX, 1),
        Err(SessionRegistryError::InvalidTtl)
    );
    assert_eq!(
        registry.register_with_ttl("overflow-ttl", Zeroizing::new(99), u64::MAX - 5, 10),
        Err(SessionRegistryError::InvalidTtl)
    );
    assert_eq!(registry.len(), 1);
    assert_eq!(
        registry.verify("live-session", 1_100).map(|v| **v),
        Some(42)
    );
    assert!(registry.verify("overflow-session", 1_100).is_none());
}

#[test]
fn blinded_session_registry_defaults_and_wall_clock_helpers_work_and_fail_closed() {
    assert_eq!(DEFAULT_MAX_SESSIONS, 10_000);
    assert_eq!(DEFAULT_SESSION_TTL_SECS, 3_600);
    assert!(
        current_unix_timestamp().expect("system wall clock must be available") > 0,
        "unix timestamp must be positive"
    );
    assert!(
        SessionRegistryError::ClockUnavailable
            .to_string()
            .contains("wall clock"),
        "ClockUnavailable display message must mention wall clock"
    );

    let mut default_reg =
        BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_with_defaults()
            .expect("OS CSPRNG available");
    assert_eq!(default_reg.max_entries(), DEFAULT_MAX_SESSIONS);
    assert_eq!(default_reg.default_ttl_secs(), DEFAULT_SESSION_TTL_SECS);

    default_reg
        .register_now("tok-live-now", Zeroizing::new(77))
        .expect("register_now must succeed");
    assert_eq!(
        default_reg
            .verify_now("tok-live-now")
            .expect("verify_now must succeed")
            .map(|v| **v),
        Some(77)
    );
    assert_eq!(
        default_reg.register_now("tok-live-now", Zeroizing::new(88)),
        Err(SessionRegistryError::DuplicateToken)
    );
    assert!(default_reg.revoke("tok-live-now"));
    assert_eq!(
        default_reg
            .verify_now("tok-live-now")
            .expect("verify_now after revoke must succeed"),
        None
    );

    // Session registered in the distant past on a fresh registry must be rejected by read-only
    // verify_now without mutating the watermark; explicit maintenance prune advances the watermark
    // and blocks rollback revival.
    let mut past_reg =
        BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_with_defaults()
            .expect("OS CSPRNG available");
    past_reg
        .register_with_ttl("tok-past", Zeroizing::new(99), 1_000, 60)
        .expect("historical registration must succeed");
    assert_eq!(
        past_reg
            .verify_now("tok-past")
            .expect("verify_now on expired session must succeed"),
        None
    );
    assert_eq!(past_reg.watermark(), Some(1_000));
    assert_eq!(past_reg.prune_expired(1_060), 1);
    assert_eq!(past_reg.verify("tok-past", 1_010), None);

    assert_eq!(
        BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_with_capacity(2, 0)
            .unwrap_err(),
        SessionRegistryError::InvalidTtl
    );
    let mut cap_reg =
        BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_with_capacity(1, 60)
            .expect("OS CSPRNG available");
    cap_reg
        .register_now("tok-cap-1", Zeroizing::new(1))
        .unwrap();
    assert_eq!(
        cap_reg.register_now("tok-cap-2", Zeroizing::new(2)),
        Err(SessionRegistryError::CapacityExceeded)
    );
}

#[test]
fn blinded_session_registry_supports_one_for_one_rotation_without_destroying_on_collision() {
    let mut reg =
        BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_with_capacity(2, 60)
            .unwrap();
    reg.register("tok-1", Zeroizing::new(10), 1_000).unwrap();
    reg.register("tok-2", Zeroizing::new(20), 1_000).unwrap();

    // Same token or colliding live token fails without removing tok-1.
    assert_eq!(
        reg.rotate("tok-1", "tok-1", 1_010, |c| c),
        Err(SessionRegistryError::DuplicateToken)
    );
    assert_eq!(
        reg.rotate("tok-1", "tok-2", 1_010, |c| c),
        Err(SessionRegistryError::DuplicateToken)
    );
    assert_eq!(reg.verify("tok-1", 1_010).map(|v| **v), Some(10));

    // 1-for-1 rotation succeeds even at exact max capacity.
    reg.rotate("tok-1", "tok-3", 1_010, |c| Zeroizing::new(*c + 1))
        .unwrap();
    assert_eq!(reg.len(), 2);
    assert_eq!(reg.verify("tok-1", 1_010), None);
    assert_eq!(reg.verify("tok-3", 1_010).map(|v| **v), Some(11));

    // Expired or unknown token rotation fails closed.
    assert_eq!(
        reg.rotate("tok-2", "tok-4", 1_060, |c| c),
        Err(SessionRegistryError::ExpiredToken)
    );
    assert_eq!(
        reg.rotate("missing", "tok-4", 1_010, |c| c),
        Err(SessionRegistryError::UnknownToken)
    );
}

#[test]
fn auth_issuer_registers_verifies_revokes_and_prunes_sessions() {
    let mut issuer = AuthIssuer::<TestAuthDomain, u64>::try_with_capacity(4, 60).unwrap();
    assert!(issuer.is_empty());
    issuer.register_session_at("tok-1", 42, 1_000, 60).unwrap();
    assert_eq!(issuer.len(), 1);
    assert_eq!(issuer.verify_claims_at("tok-1", 1_059), Some(&42));
    assert_eq!(issuer.verify_claims_at("tok-1", 1_060), None);
    assert_eq!(issuer.prune_expired_sessions(1_060), 1);
    assert!(issuer.is_empty());

    issuer.register_session_at("tok-2", 99, 1_000, 60).unwrap();
    assert!(issuer.revoke_session("tok-2"));
    assert!(!issuer.revoke_session("tok-2"));
    assert_eq!(issuer.verify_claims_at("tok-2", 1_010), None);
    assert!(format!("{issuer:?}").contains("[REDACTED]"));
}

#[test]
fn clock_errors_map_fail_closed_to_session_registry_error() {
    assert_eq!(
        SessionRegistryError::from(ClockError::BeforeUnixEpoch),
        SessionRegistryError::ClockUnavailable
    );
    assert_eq!(
        SessionRegistryError::from(ClockError::Unavailable),
        SessionRegistryError::ClockUnavailable
    );
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DemoClaims {
    subject: String,
}

#[derive(Debug, PartialEq, Eq)]
enum DemoError {
    Unauthorized,
    InvalidTtl,
    CapacityExceeded,
    RngUnavailable,
}

impl From<SessionRegistryError> for DemoError {
    fn from(err: SessionRegistryError) -> Self {
        match err {
            SessionRegistryError::InvalidTtl => Self::InvalidTtl,
            SessionRegistryError::CapacityExceeded => Self::CapacityExceeded,
            SessionRegistryError::RngUnavailable => Self::RngUnavailable,
            _ => Self::Unauthorized,
        }
    }
}

enum DemoAdapter {}

impl SessionAdapter for DemoAdapter {
    type Domain = TestAdapterDomain;
    type Claims = DemoClaims;
    type Error = DemoError;
    type Capability<'a> = &'a str;

    fn unauthorized() -> Self::Error {
        DemoError::Unauthorized
    }

    fn mint<'a>(claims: &'a Self::Claims) -> Result<Self::Capability<'a>, Self::Error> {
        if claims.subject.trim().is_empty() {
            return Err(DemoError::Unauthorized);
        }
        Ok(claims.subject.as_str())
    }
}

#[test]
fn auth_issuer_adapter_preserves_traits_error_mapping_and_redaction() {
    assert_send_sync::<SessionAuthIssuer<DemoAdapter>>();
    assert_zeroize_on_drop::<SessionAuthIssuer<DemoAdapter>>();

    assert_eq!(
        DemoError::from(SessionRegistryError::InvalidTtl),
        DemoError::InvalidTtl
    );
    assert_eq!(
        DemoError::from(SessionRegistryError::CapacityExceeded),
        DemoError::CapacityExceeded
    );
    assert_eq!(
        DemoError::from(SessionRegistryError::RngUnavailable),
        DemoError::RngUnavailable
    );
    assert_eq!(
        DemoError::from(SessionRegistryError::EmptyToken),
        DemoError::Unauthorized
    );
    assert_eq!(
        DemoError::from(SessionRegistryError::DuplicateToken),
        DemoError::Unauthorized
    );
    assert_eq!(
        DemoError::from(SessionRegistryError::ClockUnavailable),
        DemoError::Unauthorized
    );

    let mut issuer = SessionAuthIssuer::<DemoAdapter>::try_with_capacity(2, 60).unwrap();
    issuer
        .register_claims_at(
            "tok-1",
            DemoClaims {
                subject: "alice".to_string(),
            },
            1_000,
            60,
        )
        .unwrap();
    let debug_str = format!("{issuer:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("tok-1"));
    assert_eq!(issuer.len(), 1);
    assert_eq!(issuer.verify_capability_at("tok-1", 1_059), Ok("alice"));
    assert_eq!(
        issuer.verify_capability_at("tok-1", 1_060),
        Err(DemoError::Unauthorized)
    );
    assert!(issuer.revoke_session("tok-1"));
    assert!(issuer.is_empty());
    assert_eq!(issuer.prune_expired_sessions(1_200), 0);
}

#[test]
fn blinded_session_registry_blocks_read_only_rollback_revival_and_u64_max_overflow() {
    assert_eq!(
        SessionRegistryError::from(ClockError::ClockOverflow),
        SessionRegistryError::InvalidTtl
    );

    let mut registry =
        BlindedSessionRegistry::<TestSessionDomain, u64>::try_with_capacity(4, 60).unwrap();
    registry.register_with_ttl("tok-1", 7, 1_000, 60).unwrap();

    // Read-only verify at expiry boundary returns None WITHOUT mutating the watermark.
    assert_eq!(registry.verify("tok-1", 1_060), None);
    assert_eq!(registry.watermark(), Some(1_000));
    assert_eq!(
        registry.verify_status("tok-1", 1_059),
        SessionStatus::Live(&7)
    );

    // Explicit maintenance prune at expiry boundary advances watermark to 1_060 and blocks rollback.
    assert_eq!(registry.prune_expired(1_060), 1);
    assert_eq!(registry.verify("tok-1", 1_001), None);
    assert_eq!(registry.watermark(), Some(1_060));

    // Registering with a rolled-back timestamp derives its deadline from effective_now (1_060 + 60 = 1_120).
    registry.register_with_ttl("tok-2", 9, 1_000, 60).unwrap();
    assert_eq!(registry.verify("tok-2", 1_119), Some(&9));
    assert_eq!(
        registry.verify_status("tok-2", 1_120),
        SessionStatus::Expired
    );

    // Overflow at u64::MAX fails closed on register_with_ttl and rotate_with_ttl without poisoning watermark.
    registry
        .register_with_ttl("tok-live", 11, 1_200, 60)
        .unwrap();
    assert_eq!(
        registry.register_with_ttl("tok-overflow", 12, u64::MAX, 60),
        Err(SessionRegistryError::InvalidTtl)
    );
    assert_eq!(
        registry.rotate_with_ttl("tok-live", "tok-rotated", u64::MAX, 60, |c| c + 1),
        Err(SessionRegistryError::InvalidTtl)
    );
    assert_eq!(registry.watermark(), Some(1_200));
    assert_eq!(registry.verify("tok-live", 1_210), Some(&11));

    // clear() drops all sessions while strictly preserving the monotonic watermark.
    registry.clear();
    assert!(registry.is_empty());
    assert_eq!(registry.watermark(), Some(1_200));
    assert_eq!(registry.effective_now(500), 1_200);
}

#[test]
fn cookie_value_and_format_set_cookie_header_enforce_rfc6265_and_redaction() {
    use session_primitives::{
        CookieFormatError, CookieSameSite, CookieValue, format_set_cookie_header,
    };

    let parsed = CookieValue::parse("sid_abc123.mac_XYZ-09").unwrap();
    assert_eq!(parsed.as_str(), "sid_abc123.mac_XYZ-09");
    let parsed_dbg = format!("{parsed:?}");
    assert!(parsed_dbg.contains("[REDACTED]"));
    assert!(!parsed_dbg.contains("sid_abc123"));

    assert_eq!(
        CookieValue::parse("").unwrap_err(),
        CookieFormatError::EmptyCookieValue
    );
    for bad in [
        "tok\r\nSet-Cookie: evil=1",
        "tok\nX-Split: 1",
        "tok\rX-Split: 1",
        "tok\0null",
        "tok; Domain=evil.com",
        "tok with space",
        "tok\"quote",
        "tok\\backslash",
        "tok,comma",
        "tok\ttab",
        "tok\u{007F}del",
        "tok_عربي",
    ] {
        assert_eq!(
            CookieValue::parse(bad).unwrap_err(),
            CookieFormatError::InvalidCookieOctet,
            "CookieValue::parse must reject {bad:?}"
        );
        assert_eq!(
            format_set_cookie_header("__Host-session", bad, CookieSameSite::Lax, true, 3600)
                .unwrap_err(),
            CookieFormatError::InvalidCookieOctet,
            "format_set_cookie_header must reject {bad:?}"
        );
    }

    assert_eq!(
        format_set_cookie_header("", "ok_val", CookieSameSite::Lax, true, 3600).unwrap_err(),
        CookieFormatError::InvalidCookieName
    );
    assert_eq!(
        format_set_cookie_header("bad;name", "ok_val", CookieSameSite::Lax, true, 3600)
            .unwrap_err(),
        CookieFormatError::InvalidCookieName
    );
    assert_eq!(
        format_set_cookie_header("__Host-session", "ok_val", CookieSameSite::Lax, false, 3600)
            .unwrap_err(),
        CookieFormatError::InvalidHostPrefix
    );
    assert_eq!(
        format_set_cookie_header("__Host-session", "ok_val", CookieSameSite::Lax, true, 0)
            .unwrap_err(),
        CookieFormatError::InvalidMaxAge
    );

    let header = format_set_cookie_header(
        "__Host-session",
        "signed.tok",
        CookieSameSite::Strict,
        true,
        900,
    )
    .unwrap();
    assert_eq!(
        header.as_str(),
        "__Host-session=signed.tok; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=900"
    );
    let hdr_dbg = format!("{header:?}");
    assert!(hdr_dbg.contains("[REDACTED]"));
    assert!(!hdr_dbg.contains("signed.tok"));
    assert_zeroize_on_drop::<secret_primitives::SecretString>();
}
