#![cfg(feature = "keyed")]

use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
use secret_primitives::hmac_framing::compute_hs256_mac_length_prefixed;
use secret_primitives::{CtDigest32, SecretKeyBytes};
use ttl_store::keyed::{
    BlindedKey, BlindedSessionRegistry, DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS, KeyBlinder,
    KeyDomain, KeyedTtlStore, SessionRegistryError, ZeroizeOnDrop, current_unix_timestamp,
    define_key_domains,
};
use ttl_store::{CapacityExceeded, OverflowPolicy, TtlEntry};
use zeroize::Zeroizing;

define_key_domains! {
    TestPrimaryDomain => b"test.ttl_store.primary",
    TestSecondaryDomain => b"test.ttl_store.secondary",
    TestCompositeDomain => b"test.ttl_store.composite",
    TestReplayDomain => b"test.ttl_store.replay",
    TestSessionDomain => b"test.ttl_store.session",
}

#[test]
fn key_blinder_is_send_sync_zeroize_on_drop_and_redacts_debug() {
    assert_send_sync::<KeyBlinder<TestPrimaryDomain>>();
    assert_zeroize_on_drop::<KeyBlinder<TestPrimaryDomain>>();
    assert_zeroize_on_drop::<BlindedKey<TestPrimaryDomain>>();

    let blinder = KeyBlinder::<TestPrimaryDomain>::from_key(SecretKeyBytes::new([0xAA; 32]));
    let rendered = format!("{blinder:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("170"));

    let k_str = blinder.blind("secret-key");
    let k_bytes = blinder.blind_bytes(b"secret-key");
    let k_parts = blinder.blind_parts(&[b"secret-key"]);
    assert_eq!(k_str, k_bytes);
    assert_eq!(k_str, k_parts);
}

#[test]
fn keyed_ttl_store_enforces_capacity_ttl_zeroize_and_redacts_debug() {
    assert_zeroize_on_drop::<BlindedKey<TestPrimaryDomain>>();
    assert_zeroize_on_drop::<KeyedTtlStore<TestPrimaryDomain, CtDigest32>>();
    assert_zeroize_on_drop::<KeyedTtlStore<TestCompositeDomain, zeroize::Zeroizing<u64>>>();

    let mut store =
        KeyedTtlStore::<TestPrimaryDomain, u64>::try_new(2, OverflowPolicy::RejectOnFull)
            .expect("OS CSPRNG available");
    store.insert("raw-secret-key-1", 10, 1_100, 1_000).unwrap();
    store.insert("raw-secret-key-2", 20, 1_200, 1_000).unwrap();
    assert_eq!(
        store.insert("raw-secret-key-3", 30, 1_300, 1_050),
        Err(CapacityExceeded)
    );

    let rendered = format!("{store:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("raw-secret-key-1"));
    assert!(!rendered.contains("raw-secret-key-2"));

    // After expiry at 1_100, key-1 is pruned and key-3 fits.
    store.insert("raw-secret-key-3", 30, 1_300, 1_100).unwrap();
    assert_eq!(store.get_live("raw-secret-key-1", 1_100), None);
    assert_eq!(store.get_live("raw-secret-key-2", 1_100), Some(&20));
    assert_eq!(store.get_live("raw-secret-key-3", 1_100), Some(&30));
}

#[test]
fn key_input_unifies_str_bytes_parts_and_blinded_keys_with_entry_api() {
    let mut store = KeyedTtlStore::<TestCompositeDomain, u64>::from_key(
        SecretKeyBytes::new([0x33; 32]),
        4,
        OverflowPolicy::RejectOnFull,
    );

    let blinded = store.blinder().blind("alpha");
    match store.entry_live("alpha", 1_000) {
        TtlEntry::Vacant(vac) => {
            vac.insert(1, 1_100).unwrap();
        }
        TtlEntry::Occupied(_) => panic!("expected vacant"),
    }
    assert_eq!(store.get("alpha"), Some(&1));
    assert_eq!(store.get(b"alpha".as_slice()), Some(&1));
    assert_eq!(store.get([b"alpha".as_slice()].as_slice()), Some(&1));
    assert_eq!(store.get(&blinded), Some(&1));

    // Update via entry with &BlindedKey<D>
    match store.entry(&blinded) {
        TtlEntry::Occupied(mut occ) => {
            *occ.get_mut() = 42;
            occ.update_expiry(Some(1_500));
        }
        TtlEntry::Vacant(_) => panic!("expected occupied"),
    }
    assert_eq!(store.get_live(&blinded, 1_400), Some(&42));
    assert_eq!(store.get_live(&blinded, 1_500), None);

    // Composite parts key via &[&[u8]]
    let composite: &[&[u8]] = &[b"tenant-a", b"idem-1"];
    store.insert_permanent(composite, 77).unwrap();
    assert_eq!(store.get(composite), Some(&77));
}

#[test]
fn keyed_ttl_store_separates_domains_and_instances() {
    let store_a = KeyedTtlStore::<TestPrimaryDomain, u32>::try_new(4, OverflowPolicy::RejectOnFull)
        .expect("OS CSPRNG available");
    let store_b =
        KeyedTtlStore::<TestSecondaryDomain, u32>::try_new(4, OverflowPolicy::RejectOnFull)
            .expect("OS CSPRNG available");
    assert_ne!(
        store_a.blinder().blind_parts(&[b"same-input"]).as_digest(),
        store_b.blinder().blind_parts(&[b"same-input"]).as_digest()
    );

    // Even with identical HMAC key, distinct domains produce distinct digests.
    let fixed_a = KeyedTtlStore::<TestPrimaryDomain, u32>::from_key(
        SecretKeyBytes::new([0x42u8; 32]),
        4,
        OverflowPolicy::RejectOnFull,
    );
    let fixed_b = KeyedTtlStore::<TestSecondaryDomain, u32>::from_key(
        SecretKeyBytes::new([0x42u8; 32]),
        4,
        OverflowPolicy::RejectOnFull,
    );
    assert_ne!(
        fixed_a.blinder().blind_parts(&[b"same-input"]).as_digest(),
        fixed_b.blinder().blind_parts(&[b"same-input"]).as_digest()
    );
}

#[test]
fn composite_parts_prevent_concatenation_ambiguity_and_match_long_fallback() {
    let blinder = KeyBlinder::<TestCompositeDomain>::from_key(SecretKeyBytes::new([0x7Au8; 32]));
    assert_ne!(
        blinder.blind_parts(&[b"ab", b"c"]).as_digest(),
        blinder.blind_parts(&[b"a", b"bc"]).as_digest()
    );

    // Verify >= 8 parts stack-framed fallback matches `compute_hs256_mac_length_prefixed` byte-for-byte.
    let ten_parts: [&[u8]; 10] = [
        b"p0", b"p1", b"p2", b"p3", b"p4", b"p5", b"p6", b"p7", b"p8", b"p9",
    ];
    let actual = blinder.blind_parts(&ten_parts);
    let mut expected_parts = Vec::with_capacity(11);
    expected_parts.push(TestCompositeDomain::DOMAIN.as_bytes());
    expected_parts.extend_from_slice(&ten_parts);
    let expected = compute_hs256_mac_length_prefixed(&[0x7Au8; 32], &expected_parts);
    assert_eq!(actual.as_digest(), &expected);
}

#[test]
fn derived_zeroize_on_drop_works_on_wrapper_over_zeroizing_store() {
    #[derive(ZeroizeOnDrop)]
    struct ValidWrapper {
        store: KeyedTtlStore<TestPrimaryDomain, CtDigest32>,
    }

    assert_zeroize_on_drop::<ValidWrapper>();
    let wrapper = ValidWrapper {
        store: KeyedTtlStore::try_new(2, OverflowPolicy::RejectOnFull).unwrap(),
    };
    assert!(wrapper.store.is_empty());
}

#[test]
fn keyed_store_inherits_expired_insert_guard_and_supports_replay_domain() {
    let mut store = KeyedTtlStore::<TestReplayDomain, u64>::from_key(
        SecretKeyBytes::new([0x55u8; 32]),
        1,
        OverflowPolicy::EvictSoonest,
    );
    let user_live = 7u64.to_be_bytes();
    let user_expired = 8u64.to_be_bytes();
    store.insert(&user_live[..], 100, 102, 100).unwrap();
    assert_eq!(store.insert(&user_expired[..], 99, 100, 100), Ok(0));
    assert_eq!(store.len(), 1);
    assert_eq!(store.get(&user_live[..]), Some(&100));
    assert_eq!(store.get(&user_expired[..]), None);

    // Overwriting an existing live key with an expired insert removes it cleanly.
    assert_eq!(store.insert(&user_live[..], 100, 100, 100), Ok(0));
    assert!(store.is_empty());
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

    // Session registered in the distant past must be rejected by verify_now.
    default_reg
        .register_with_ttl("tok-past", Zeroizing::new(99), 1_000, 60)
        .expect("historical registration must succeed");
    assert_eq!(
        default_reg
            .verify_now("tok-past")
            .expect("verify_now on expired session must succeed"),
        None
    );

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
fn monotonic_keyed_ttl_store_clamps_rollback_preserves_watermark_and_zeroizes() {
    use ttl_store::keyed::MonotonicKeyedTtlStore;

    assert_zeroize_on_drop::<MonotonicKeyedTtlStore<TestReplayDomain, Zeroizing<u64>>>();

    let mut store = MonotonicKeyedTtlStore::<TestReplayDomain, Zeroizing<u64>>::try_new(
        2,
        OverflowPolicy::RejectOnFull,
    )
    .expect("OS CSPRNG available");
    assert_eq!(store.watermark(), None);

    // Record user-1 step=100 expiring at 102 with raw_now=100.
    store
        .insert("secret-user-1", Zeroizing::new(100), 102, 100)
        .unwrap();
    assert_eq!(store.watermark(), Some(100));

    let debug_str = format!("{store:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("secret-user-1"));

    // Advance time to 105: entry expires and is pruned.
    assert_eq!(store.prune_expired(105), 1);
    assert!(store.is_empty());
    assert_eq!(store.watermark(), Some(105));

    // Step clock backward to 99: effective_now stays 105, so an already-expired insert is rejected
    // as a no-op (returns Ok(0) without storing) and watermark does not regress.
    assert_eq!(store.effective_now(99), 105);
    assert_eq!(
        store.insert("secret-user-1", Zeroizing::new(100), 102, 99),
        Ok(0)
    );
    assert!(store.is_empty());
    assert_eq!(store.watermark(), Some(105));

    // clear() removes live entries while strictly preserving the monotonic watermark.
    store
        .insert("secret-user-2", Zeroizing::new(106), 120, 106)
        .unwrap();
    assert_eq!(store.len(), 1);
    assert_eq!(store.watermark(), Some(106));
    store.clear();
    assert!(store.is_empty());
    assert_eq!(store.watermark(), Some(106));
    assert_eq!(store.observe_time(50), 106);
}
