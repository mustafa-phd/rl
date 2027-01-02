#![cfg(test)]
#![cfg(feature = "keyed")]

use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
use secret_primitives::hmac_framing::compute_hs256_mac_length_prefixed;
use secret_primitives::{CtDigest32, SecretKeyBytes};
use ttl_store::keyed::{
    BlindedKey, KeyBlinder, KeyDomain, KeyedTtlStore, ZeroizeOnDrop, define_key_domains,
};
use ttl_store::{CapacityExceeded, OverflowPolicy, TtlEntry};
use zeroize::Zeroizing;

define_key_domains! {
    TestPrimaryDomain => b"test.ttl_store.primary",
    TestSecondaryDomain => b"test.ttl_store.secondary",
    TestCompositeDomain => b"test.ttl_store.composite",
    TestReplayDomain => b"test.ttl_store.replay",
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

#[test]
fn monotonic_keyed_ttl_store_read_only_lookups_preserve_watermark_and_reject_overflow() {
    use ttl_store::ClockError;
    use ttl_store::keyed::MonotonicKeyedTtlStore;

    assert_send_sync::<MonotonicKeyedTtlStore<TestReplayDomain, Zeroizing<u64>>>();

    let mut store = MonotonicKeyedTtlStore::<TestReplayDomain, Zeroizing<u64>>::try_new(
        4,
        OverflowPolicy::RejectOnFull,
    )
    .expect("OS CSPRNG available");
    store
        .insert("session-1", Zeroizing::new(1), 1_060, 1_000)
        .unwrap();
    assert_eq!(store.watermark(), Some(1_000));

    // Shared `&self` lookups at future timestamps are strictly read-only and do NOT advance watermark.
    assert_eq!(store.get_live("session-1", 1_060), None);
    assert!(!store.contains_live("session-1", 9_999));
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.get_live("session-1", 1_010).map(|v| **v), Some(1));

    // Explicit watermark observation at expiry boundary blocks rollback resurrection.
    assert_eq!(store.observe_time(1_060), 1_060);
    assert_eq!(store.watermark(), Some(1_060));
    assert_eq!(store.get_live("session-1", 1_010), None);
    assert!(!store.contains_live("session-1", 1_010));
    assert_eq!(store.watermark(), Some(1_060));

    // Checked deadline helpers fail closed on u64::MAX overflow without poisoning the watermark.
    assert_eq!(
        store.try_deadline_for(u64::MAX, 60),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(store.watermark(), Some(1_060));
    assert_eq!(
        store.try_observe_with_ttl(u64::MAX, 1),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(store.watermark(), Some(1_060));
}

#[test]
fn monotonic_keyed_ttl_store_occupied_entry_live_mutates_live_and_rejects_expired_on_rollback() {
    use ttl_store::keyed::MonotonicKeyedTtlStore;

    let mut store = MonotonicKeyedTtlStore::<TestReplayDomain, Zeroizing<u64>>::try_new(
        4,
        OverflowPolicy::RejectOnFull,
    )
    .expect("OS CSPRNG available");
    store
        .insert("sess-live", Zeroizing::new(1), 1_060, 1_000)
        .unwrap();

    // Live entry can be inspected and mutated in place through occupied_entry_live.
    {
        let mut occ = store
            .occupied_entry_live("sess-live", 1_030)
            .expect("entry must be live at t=1_030");
        assert_eq!(**occ.get(), 1);
        *occ.get_mut() = Zeroizing::new(2);
    }
    assert_eq!(store.get_live("sess-live", 1_059).map(|v| **v), Some(2));
    assert_eq!(store.watermark(), Some(1_030));

    // Advance watermark explicitly to expiry boundary, then roll back clock to 1_010.
    assert_eq!(store.observe_time(1_060), 1_060);
    assert!(store.occupied_entry_live("sess-live", 1_010).is_none());
    assert!(store.is_empty());
}

#[test]
fn monotonic_keyed_ttl_store_horizon_prune_rejects_overflow_without_mutating_watermark() {
    use ttl_store::keyed::MonotonicKeyedTtlStore;

    let mut store = MonotonicKeyedTtlStore::<TestReplayDomain, Zeroizing<u64>>::try_new(
        4,
        OverflowPolicy::RejectOnFull,
    )
    .expect("OS CSPRNG available");
    store.insert("k1", Zeroizing::new(1), 1_060, 1_000).unwrap();

    // Default prune_expired / prune_expired_with guard with a 1-second horizon.
    let mut callback_hits = 0usize;
    assert_eq!(store.prune_expired(u64::MAX), 0);
    assert_eq!(
        store.prune_expired_with(u64::MAX, |_, _| callback_hits += 1),
        0
    );
    assert_eq!(store.prune_expired_with_horizon(u64::MAX - 59, 60), 0);
    assert_eq!(
        store.prune_expired_with_horizon_and_callback(u64::MAX - 59, 60, |_, _| callback_hits += 1),
        0
    );
    assert_eq!(callback_hits, 0);
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.len(), 1);

    // Normal pruning and subsequent writes continue working.
    assert_eq!(
        store.prune_expired_with_horizon_and_callback(1_060, 60, |_, _| callback_hits += 1),
        1
    );
    assert_eq!(callback_hits, 1);
    assert_eq!(store.watermark(), Some(1_060));
    store.insert("k2", Zeroizing::new(2), 1_120, 1_060).unwrap();
    assert_eq!(store.len(), 1);
}
