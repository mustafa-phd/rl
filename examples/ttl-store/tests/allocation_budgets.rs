#![cfg(test)]
#![forbid(unsafe_code)]

use std::cell::Cell;

use ttl_store::{
    BoundedTtlStore, CapacityError, CapacityExceeded, Clock, FixedClock, FutureDeadline,
    OverflowPolicy, TtlEntry, TtlEntryRef,
};

#[derive(Debug, PartialEq, Eq)]
struct CloneCountingValue<'a> {
    id: u64,
    clones: &'a Cell<usize>,
}

impl Clone for CloneCountingValue<'_> {
    fn clone(&self) -> Self {
        self.clones.set(self.clones.get() + 1);
        Self {
            id: self.id,
            clones: self.clones,
        }
    }
}

rl_alloc_counter::allocation_budget_suite! {
    test ttl_store_steady_state_and_rejection_zero_allocs {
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

    // Ownership-returning VacantTtlEntry::insert_or_return: zero clones and zero allocations on
    // happy-path insert, capacity rejection, value recovery, prune, and retry.
    let clones = Cell::new(0usize);
    let mut owned_store = BoundedTtlStore::new(2, OverflowPolicy::RejectOnFull);
    owned_store
        .insert(
            1u64,
            CloneCountingValue {
                id: 100,
                clones: &clones,
            },
            1_100,
            1_000,
        )
        .unwrap();
    owned_store
        .insert(
            2u64,
            CloneCountingValue {
                id: 200,
                clones: &clones,
            },
            1_200,
            1_000,
        )
        .unwrap();
    owned_store.remove(&2u64);

    let happy = ALLOC.assert_zero_allocs("VacantTtlEntry::insert_or_return (happy path)", || {
        match owned_store.entry(2u64) {
            TtlEntry::Vacant(vac) => vac.insert_or_return(
                CloneCountingValue {
                    id: 201,
                    clones: &clones,
                },
                1_200,
            ),
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        }
    });
    assert!(happy.is_ok());
    assert_eq!(clones.get(), 0, "happy-path vacant insert must perform zero clones");

    // Full store returns rejected value via CapacityError<V> with 0 allocs and 0 clones, then
    // recovers it after pruning expired entries and inserts it with 0 allocs and 0 clones.
    let recovered = ALLOC.assert_zero_allocs("VacantTtlEntry::insert_or_return (capacity recovery)", || {
        let err = match owned_store.entry(3u64) {
            TtlEntry::Vacant(vac) => vac
                .insert_or_return(
                    CloneCountingValue {
                        id: 300,
                        clones: &clones,
                    },
                    1_300,
                )
                .unwrap_err(),
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        };
        assert_eq!(
            err,
            CapacityError::new(CloneCountingValue {
                id: 300,
                clones: &clones,
            })
        );
        let value = err.into_value();
        owned_store.prune_expired(1_150);
        match owned_store.entry(3u64) {
            TtlEntry::Vacant(vac) => vac.insert_or_return(value, 1_300),
            TtlEntry::Occupied(_) => panic!("expected vacant after prune"),
        }
    });
    assert!(recovered.is_ok());
    assert_eq!(owned_store.get(&3u64).map(|v| v.id), Some(300));
    assert_eq!(clones.get(), 0, "capacity recovery must perform zero clones");

    // VacantTtlEntryRef::insert_deadline_or_return on full store returns value with 0 allocs & 0 clones.
    let mut ref_store: BoundedTtlStore<String, CloneCountingValue<'_>> =
        BoundedTtlStore::new(1, OverflowPolicy::RejectOnFull);
    ref_store
        .insert(
            "k1".to_string(),
            CloneCountingValue {
                id: 1,
                clones: &clones,
            },
            1_100,
            1_000,
        )
        .unwrap();
    let deadline = FutureDeadline::after(1_050, 100).unwrap();
    let ref_err = ALLOC.assert_zero_allocs(
        "VacantTtlEntryRef::insert_deadline_or_return (full store)",
        || match ref_store.entry_ref("k2") {
            TtlEntryRef::Vacant(vac) => vac.insert_deadline_or_return(
                CloneCountingValue {
                    id: 2,
                    clones: &clones,
                },
                deadline,
            ),
            TtlEntryRef::Occupied(_) => panic!("expected vacant"),
        },
    );
    assert_eq!(ref_err.unwrap_err().into_value().id, 2);
    assert_eq!(clones.get(), 0);
}
}
