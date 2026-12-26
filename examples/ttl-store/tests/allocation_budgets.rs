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
}
