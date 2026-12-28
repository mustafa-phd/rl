#![forbid(unsafe_code)]

use rl_alloc_counter::CountingAllocator;
use ttl_store::{BoundedTtlStore, CapacityExceeded, Clock, FixedClock, OverflowPolicy};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ttl_store_steady_state_and_rejection_zero_allocs() {
    let clock = FixedClock::new(1_000);
    let now = ALLOC
        .assert_zero_allocs("FixedClock::now_unix_secs", || clock.now_unix_secs())
        .expect("fixed clock succeeds");
    assert_eq!(now, 1_000);

    let mut store = BoundedTtlStore::<u64, u64>::new(2, OverflowPolicy::RejectOnFull);
    store.insert(1, 10, 1_100, now).unwrap();
    store.insert(2, 20, 1_200, now).unwrap();

    let hit = ALLOC.assert_zero_allocs("BoundedTtlStore::get_live(hit)", || {
        store.get_live(&1, 1_050).copied()
    });
    assert_eq!(hit, Some(10));

    let miss = ALLOC.assert_zero_allocs("BoundedTtlStore::get_live(miss)", || {
        store.get_live(&999, 1_050).copied()
    });
    assert_eq!(miss, None);

    let full_err = ALLOC.assert_zero_allocs("BoundedTtlStore::insert(CapacityExceeded)", || {
        store.insert(3, 30, 1_300, 1_050)
    });
    assert_eq!(full_err, Err(CapacityExceeded));

    let pruned = ALLOC.assert_zero_allocs("BoundedTtlStore::prune_expired", || {
        store.prune_expired(1_150)
    });
    assert_eq!(pruned, 1);

    let reinserted = ALLOC.assert_zero_allocs("BoundedTtlStore::insert(reused slot)", || {
        store.insert(3, 30, 1_300, 1_150)
    });
    assert!(reinserted.is_ok());
    assert_eq!(store.len(), 2);

    #[cfg(feature = "keyed")]
    assert_idempotency_store_steady_state_zero_allocs();
}

#[cfg(feature = "keyed")]
fn assert_idempotency_store_steady_state_zero_allocs() {
    use secret_primitives::{CtDigest32, SecretKeyBytes};
    use ttl_store::keyed::{IdempotencyConfig, IdempotencyDecision, IdempotencyStore, KeyBlinder};

    ttl_store::define_key_domains! {
        AllocIdemDomain => b"ttl_store.alloc_test.idempotency.v1",
    }

    let store = IdempotencyStore::<AllocIdemDomain, u64>::from_blinder(
        KeyBlinder::from_key(SecretKeyBytes::new([0x3Cu8; 32])),
        IdempotencyConfig::try_new(16, 60).expect("non-zero idempotency config"),
    );
    let fp = CtDigest32::new([0xABu8; 32]);

    for idx in 0..8u64 {
        let key = format!("warm-{idx}");
        let Ok(IdempotencyDecision::Proceed(lease)) =
            store.reserve_at(key.as_str(), fp.clone(), 1_000)
        else {
            panic!("expected Proceed during warmup");
        };
        lease.complete_at(idx, 1_000).unwrap();
    }

    let lease =
        ALLOC.assert_zero_allocs(
            "IdempotencyStore::reserve_at (steady state)",
            || match store.reserve_at("steady-key", fp.clone(), 2_000) {
                Ok(IdempotencyDecision::Proceed(lease)) => lease,
                other => panic!("expected Proceed, got {other:?}"),
            },
        );

    ALLOC.assert_zero_allocs("IdempotencyLease::complete_at (steady state)", || {
        lease.complete_at(99, 2_000).unwrap();
    });

    let replay = ALLOC.assert_zero_allocs("IdempotencyStore::reserve_at (replay)", || {
        store.reserve_at("steady-key", fp.clone(), 2_005)
    });
    assert_eq!(replay, Ok(IdempotencyDecision::Replay(99)));

    ALLOC.assert_zero_allocs("IdempotencyLease::drop (RAII rollback)", || {
        let Ok(IdempotencyDecision::Proceed(drop_lease)) =
            store.reserve_at("drop-key", fp.clone(), 2_006)
        else {
            panic!("expected Proceed for drop-key");
        };
        drop(drop_lease);
    });
    assert_eq!(store.inflight_len(), 0);
}
