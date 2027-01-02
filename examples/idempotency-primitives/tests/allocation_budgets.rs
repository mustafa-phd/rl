#![cfg(test)]
#![forbid(unsafe_code)]

use idempotency_primitives::{IdempotencyConfig, IdempotencyDecision, IdempotencyStore};
use secret_primitives::{CtDigest32, SecretKeyBytes};
use ttl_store::keyed::KeyBlinder;

ttl_store::define_key_domains! {
    AllocIdemDomain => b"idempotency_primitives.alloc_test.idempotency.v1",
}

rl_alloc_counter::allocation_budget_suite! {
    test idempotency_store_steady_state_and_replay_zero_allocs {
    let store = IdempotencyStore::<AllocIdemDomain, u64>::from_blinder(
        KeyBlinder::from_key(SecretKeyBytes::new([0x3Cu8; 32])),
        IdempotencyConfig::try_new(16, 60).expect("non-zero idempotency config"),
    );
    let fp_bytes = [0xABu8; 32];

    for idx in 0..8u64 {
        let key = format!("warm-{idx}");
        let Ok(IdempotencyDecision::Proceed(lease)) =
            store.reserve_at(key.as_str(), CtDigest32::new(fp_bytes), 1_000)
        else {
            panic!("expected Proceed during warmup");
        };
        lease.complete_at(idx, 1_000).unwrap();
    }

    let lease =
        ALLOC.assert_zero_allocs(
            "IdempotencyStore::reserve_at (steady state)",
            || match store.reserve_at("steady-key", CtDigest32::new(fp_bytes), 2_000) {
                Ok(IdempotencyDecision::Proceed(lease)) => lease,
                other => panic!("expected Proceed, got {other:?}"),
            },
        );

    ALLOC.assert_zero_allocs("IdempotencyLease::complete_at (steady state)", || {
        lease.complete_at(99, 2_000).unwrap();
    });

    let replay = ALLOC.assert_zero_allocs("IdempotencyStore::reserve_at (replay)", || {
        store.reserve_at("steady-key", CtDigest32::new(fp_bytes), 2_005)
    });
    assert_eq!(replay, Ok(IdempotencyDecision::Replay(99)));

    ALLOC.assert_zero_allocs("IdempotencyLease::drop (RAII rollback)", || {
        let Ok(IdempotencyDecision::Proceed(drop_lease)) =
            store.reserve_at("drop-key", CtDigest32::new(fp_bytes), 2_006)
        else {
            panic!("expected Proceed for drop-key");
        };
        drop(drop_lease);
    });
    assert_eq!(store.inflight_len(), Ok(0));
}
}
