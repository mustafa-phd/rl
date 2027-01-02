#![cfg(test)]
use ttl_store::{
    BoundedTtlStore, CapacityExceeded, FutureDeadline, OverflowPolicy, TtlEntry, TtlEntryRef,
};

#[test]
fn prunes_expired_entries_and_respects_clock_rollback() {
    let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
    store.insert("k1".to_string(), 10, 1_100, 1_000).unwrap();
    store.insert("k2".to_string(), 20, 1_200, 1_000).unwrap();

    // Clock rollback before expiry must not prune anything
    assert_eq!(store.prune_expired(900), 0);
    assert_eq!(store.len(), 2);
    assert_eq!(store.get_live("k1", 900), Some(&10));

    // At 1_100, k1 expires while k2 remains live
    assert_eq!(store.prune_expired(1_100), 1);
    assert_eq!(store.len(), 1);
    assert_eq!(store.get("k1"), None);
    assert_eq!(store.get_live("k2", 1_100), Some(&20));

    // Even if clock rolls back after pruning k1, k2 stays intact
    assert_eq!(store.prune_expired(1_050), 0);
    assert_eq!(store.get("k2"), Some(&20));
}

#[test]
fn reject_on_full_enforces_capacity_until_expiry() {
    let mut store = BoundedTtlStore::new(2, OverflowPolicy::RejectOnFull);
    store.insert("a".to_string(), 1, 1_050, 1_000).unwrap();
    store.insert("b".to_string(), 2, 1_100, 1_000).unwrap();

    assert_eq!(
        store.insert("c".to_string(), 3, 1_200, 1_010),
        Err(CapacityExceeded)
    );
    assert_eq!(store.len(), 2);

    // Once "a" expires at 1_050, inserting "c" prunes "a" and succeeds
    store.insert("c".to_string(), 3, 1_200, 1_050).unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(store.get("a"), None);
    assert_eq!(store.get("b"), Some(&2));
    assert_eq!(store.get("c"), Some(&3));
}

#[test]
fn evict_soonest_evicts_earliest_expiring_live_entry() {
    let mut store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
    store.insert("later".to_string(), 1, 2_000, 1_000).unwrap();
    store.insert("sooner".to_string(), 2, 1_500, 1_000).unwrap();

    // Store is full with live entries; inserting a 3rd evicts "sooner" (expires at 1_500)
    store.insert("newest".to_string(), 3, 1_800, 1_010).unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(store.get("sooner"), None);
    assert_eq!(store.get("later"), Some(&1));
    assert_eq!(store.get("newest"), Some(&3));
}

#[test]
fn permanent_entries_survive_pruning_and_earliest_live_expiry_ignores_them() {
    let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
    store.insert_permanent("perm".to_string(), ()).unwrap();
    store.insert("temp".to_string(), (), 1_500, 1_000).unwrap();

    assert_eq!(store.earliest_live_expiry(), Some(1_500));
    assert_eq!(store.prune_expired(u64::MAX), 1);
    assert_eq!(store.get("temp"), None);
    assert_eq!(store.get_live("perm", u64::MAX), Some(&()));
    assert_eq!(store.earliest_live_expiry(), None);
}

#[test]
fn zero_capacity_store_rejects_inserts() {
    let mut reject_store = BoundedTtlStore::<String, u32>::new(0, OverflowPolicy::RejectOnFull);
    assert_eq!(
        reject_store.insert("a".to_string(), 1, 100, 50),
        Err(CapacityExceeded)
    );

    let mut evict_store = BoundedTtlStore::<String, u32>::new(0, OverflowPolicy::EvictSoonest);
    assert_eq!(
        evict_store.insert("a".to_string(), 1, 100, 50),
        Err(CapacityExceeded)
    );
}

#[test]
fn earliest_live_expiry_stays_live_in_o1_after_stale_top_mutations() {
    let mut store = BoundedTtlStore::new(6, OverflowPolicy::RejectOnFull);
    store.insert("k1".to_string(), 1, 1_100, 1_000).unwrap();
    store.insert("k2".to_string(), 2, 1_200, 1_000).unwrap();
    store.insert("k3".to_string(), 3, 1_300, 1_000).unwrap();
    store.insert_permanent("perm".to_string(), 99).unwrap();

    assert_eq!(store.earliest_live_expiry(), Some(1_100));

    // Removing the heap top eagerly pops stale top so k2 becomes the live top
    assert_eq!(store.remove("k1"), Some(1));
    assert_eq!(store.earliest_live_expiry(), Some(1_200));

    // Extending k2's expiry past k3 eagerly pops k2's stale top entry so k3 is now top
    store.update_expiry("k2", Some(1_500)).unwrap();
    assert_eq!(store.earliest_live_expiry(), Some(1_300));

    // Converting k3 to permanent eagerly pops k3's stale entry so k2 (1_500) is top
    store.update_expiry("k3", None).unwrap();
    assert_eq!(store.earliest_live_expiry(), Some(1_500));

    // Overwriting k2 via insert with a later expiry updates the live top cleanly
    store.insert("k2".to_string(), 20, 1_900, 1_000).unwrap();
    assert_eq!(store.earliest_live_expiry(), Some(1_900));

    // Overwriting k2 as permanent leaves only permanent entries -> None
    store.insert_permanent("k2".to_string(), 200).unwrap();
    assert_eq!(store.earliest_live_expiry(), None);
}

#[test]
fn works_with_non_ord_keys_using_generation_tie_breaker() {
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct NonOrdDigest([u8; 32]);

    let k1 = NonOrdDigest([0x11; 32]);
    let k2 = NonOrdDigest([0x22; 32]);
    let k3 = NonOrdDigest([0x33; 32]);

    let mut store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
    // Same expiry timestamp: generation breaks ties in FIFO order (k1 before k2).
    store.insert(k1.clone(), "first", 1_500, 1_000).unwrap();
    store.insert(k2.clone(), "second", 1_500, 1_000).unwrap();
    assert_eq!(store.earliest_live_expiry(), Some(1_500));

    // EvictSoonest evicts k1 (smaller generation) when k3 is inserted.
    store.insert(k3.clone(), "third", 1_600, 1_000).unwrap();
    assert_eq!(store.get(&k1), None);
    assert_eq!(store.get(&k2), Some(&"second"));
    assert_eq!(store.get(&k3), Some(&"third"));
    assert_eq!(store.earliest_live_expiry(), Some(1_500));
    assert_eq!(store.remove_live(&k2, 1_500), None);
    assert_eq!(store.remove_live(&k3, 1_500), Some("third"));
    assert!(store.is_empty());
}

#[test]
fn retain_and_values_preserve_live_heap_top_invariant() {
    let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
    store
        .insert("u1-a".to_string(), 1u64, 1_100, 1_000)
        .unwrap();
    store
        .insert("u2-a".to_string(), 2u64, 1_200, 1_000)
        .unwrap();
    store
        .insert("u1-b".to_string(), 1u64, 1_300, 1_000)
        .unwrap();

    assert_eq!(store.values().filter(|&&uid| uid == 1).count(), 2);
    assert_eq!(store.earliest_live_expiry(), Some(1_100));

    // Retaining only user 2 removes u1-a (heap top) and u1-b, updating earliest_live_expiry to 1_200.
    store.retain(|_, uid| *uid != 1);
    assert_eq!(store.len(), 1);
    assert_eq!(store.earliest_live_expiry(), Some(1_200));
    assert_eq!(store.values().copied().collect::<Vec<_>>(), vec![2]);
}

#[test]
fn ttl_entry_and_entry_live_preserve_live_heap_top_and_generation_invariants() {
    let mut store = BoundedTtlStore::new(3, OverflowPolicy::RejectOnFull);

    // Insert via VacantTtlEntry::insert
    let gen1 = match store.entry("k1".to_string()) {
        TtlEntry::Vacant(vac) => {
            assert_eq!(vac.key(), "k1");
            vac.insert(10u32, 1_100).unwrap()
        }
        TtlEntry::Occupied(_) => panic!("expected vacant"),
    };
    let gen2 = match store.entry("k2".to_string()) {
        TtlEntry::Vacant(vac) => vac.insert(20u32, 1_150).unwrap(),
        TtlEntry::Occupied(_) => panic!("expected vacant"),
    };
    assert!(gen2 > gen1);

    // Leave a stale heap entry for k2 at 1_150 by extending k2 to 1_300 via OccupiedTtlEntry.
    let gen2_updated = match store.entry("k2".to_string()) {
        TtlEntry::Occupied(mut occ) => {
            assert_eq!(occ.key(), "k2");
            assert_eq!(*occ.get(), 20);
            assert_eq!(occ.expires_at_unix(), Some(1_150));
            assert_eq!(occ.generation(), gen2);
            *occ.get_mut() = 25;
            occ.update_expiry(Some(1_300))
        }
        TtlEntry::Vacant(_) => panic!("expected occupied"),
    };
    assert!(gen2_updated > gen2);
    assert_eq!(store.earliest_live_expiry(), Some(1_100));

    // Now move k1 (heap top) past k2 (1_300); stale k2@1_150 underneath must be popped
    // so earliest_live_expiry becomes 1_300 (k2), NOT stale 1_150.
    match store.entry("k1".to_string()) {
        TtlEntry::Occupied(mut occ) => {
            occ.update_expiry(Some(1_500));
        }
        TtlEntry::Vacant(_) => panic!("expected occupied"),
    }
    assert_eq!(store.earliest_live_expiry(), Some(1_300));

    // entry_live at 1_300 prunes k2 and yields Vacant, allowing insert_permanent
    match store.entry_live("k2".to_string(), 1_300) {
        TtlEntry::Vacant(vac) => {
            vac.insert_permanent(99).unwrap();
        }
        TtlEntry::Occupied(_) => panic!("expired k2 must be evicted by entry_live"),
    }
    assert_eq!(store.get("k2"), Some(&99));
    assert_eq!(store.earliest_live_expiry(), Some(1_500));

    // Removing k1 via OccupiedTtlEntry::remove updates earliest_live_expiry to None
    let removed = match store.entry("k1".to_string()) {
        TtlEntry::Occupied(occ) => occ.remove(),
        TtlEntry::Vacant(_) => panic!("expected occupied"),
    };
    assert_eq!(removed, 10);
    assert_eq!(store.earliest_live_expiry(), None);
    assert_eq!(store.len(), 1);
}

#[test]
fn ttl_entry_evict_soonest_defers_eviction_until_insert() {
    let mut store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
    store.insert("a".to_string(), 1, 1_100, 1_000).unwrap();
    store.insert("b".to_string(), 2, 1_200, 1_000).unwrap();

    // Inspecting Vacant without calling insert must NOT evict anything.
    match store.entry("c".to_string()) {
        TtlEntry::Vacant(vac) => {
            assert_eq!(vac.key(), "c");
        }
        TtlEntry::Occupied(_) => panic!("expected vacant"),
    }
    assert_eq!(store.len(), 2);
    assert_eq!(store.get("a"), Some(&1));

    // Calling insert on Vacant evicts soonest ("a") and inserts "c".
    match store.entry("c".to_string()) {
        TtlEntry::Vacant(vac) => {
            vac.insert(3, 1_300).unwrap();
        }
        TtlEntry::Occupied(_) => panic!("expected vacant"),
    }
    assert_eq!(store.len(), 2);
    assert_eq!(store.get("a"), None);
    assert_eq!(store.get("b"), Some(&2));
    assert_eq!(store.get("c"), Some(&3));
    assert_eq!(store.earliest_live_expiry(), Some(1_200));
}

#[test]
fn expired_insert_does_not_evict_live_entries_or_consume_slots() {
    // 1) EvictSoonest: already-expired insert on a full store must not evict live records.
    let mut evict_store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
    evict_store
        .insert("a".to_string(), 1, 1_100, 1_000)
        .unwrap();
    evict_store
        .insert("b".to_string(), 2, 1_200, 1_000)
        .unwrap();

    assert_eq!(
        evict_store.insert("expired".to_string(), 99, 1_000, 1_000),
        Ok(0)
    );
    assert_eq!(
        evict_store.insert("past".to_string(), 99, 900, 1_000),
        Ok(0)
    );
    assert_eq!(evict_store.len(), 2);
    assert_eq!(evict_store.get("a"), Some(&1));
    assert_eq!(evict_store.get("b"), Some(&2));
    assert_eq!(evict_store.get("expired"), None);

    // Overwriting an existing live key with an already-expired insert removes the stale key.
    assert_eq!(evict_store.insert("a".to_string(), 10, 1_000, 1_000), Ok(0));
    assert_eq!(evict_store.len(), 1);
    assert_eq!(evict_store.get("a"), None);
    assert_eq!(evict_store.get("b"), Some(&2));
    assert_eq!(evict_store.earliest_live_expiry(), Some(1_200));

    // 2) RejectOnFull: already-expired insert does not consume slots or fail with CapacityExceeded.
    let mut reject_store = BoundedTtlStore::new(1, OverflowPolicy::RejectOnFull);
    reject_store
        .insert("live".to_string(), 1, 2_000, 1_000)
        .unwrap();
    assert_eq!(
        reject_store.insert("zero-ttl".to_string(), 2, 1_000, 1_000),
        Ok(0)
    );
    assert_eq!(reject_store.len(), 1);
    assert_eq!(reject_store.get("live"), Some(&1));
    assert_eq!(reject_store.get("zero-ttl"), None);
}

#[test]
fn occupied_entry_probes_borrowed_key_without_cloning_and_preserves_invariants() {
    let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
    let gen1 = store
        .insert("alpha".to_string(), 10u32, 1_100, 1_000)
        .unwrap();
    let gen2 = store
        .insert("beta".to_string(), 20u32, 1_200, 1_000)
        .unwrap();
    assert!(gen2 > gen1);

    // Absent borrowed key returns None
    assert!(store.occupied_entry("missing").is_none());

    // Inspect, mutate value, and update expiry via borrowed `&str`
    {
        let mut occ = store.occupied_entry("alpha").expect("alpha must exist");
        assert_eq!(occ.key(), "alpha");
        assert_eq!(*occ.get(), 10);
        assert_eq!(occ.generation(), gen1);
        assert_eq!(occ.expires_at_unix(), Some(1_100));
        *occ.get_mut() = 15;
        let new_gen = occ.update_expiry(Some(1_500));
        assert!(new_gen > gen2);
    }
    assert_eq!(store.get("alpha"), Some(&15));
    assert_eq!(store.earliest_live_expiry(), Some(1_200));

    // Remove heap top ("beta") via occupied_entry and verify live-heap-top invariant
    let removed = store
        .occupied_entry("beta")
        .expect("beta must exist")
        .remove();
    assert_eq!(removed, 20);
    assert_eq!(store.len(), 1);
    assert_eq!(store.get("beta"), None);
    assert_eq!(store.earliest_live_expiry(), Some(1_500));
}

#[test]
fn prune_expired_with_reports_each_removed_key_and_value() {
    let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
    store.insert("k1".to_string(), 1u64, 1_100, 1_000).unwrap();
    store.insert("k2".to_string(), 2u64, 1_200, 1_000).unwrap();
    store.insert("k3".to_string(), 3u64, 1_500, 1_000).unwrap();

    let mut pruned = Vec::new();
    let count = store.prune_expired_with(1_200, |k, v| pruned.push((k.clone(), v)));
    assert_eq!(count, 2);
    assert_eq!(pruned, vec![("k1".to_string(), 1), ("k2".to_string(), 2)]);
    assert_eq!(store.len(), 1);
    assert_eq!(store.earliest_live_expiry(), Some(1_500));
}

#[test]
fn supports_move_only_non_clone_keys_across_full_api() {
    #[derive(Debug, PartialEq, Eq, Hash)]
    struct MoveOnlyKey(u64);

    let mut store = BoundedTtlStore::new(4, OverflowPolicy::EvictSoonest);
    store.insert(MoveOnlyKey(1), 10u32, 1_100, 1_000).unwrap();
    store.insert(MoveOnlyKey(2), 20u32, 1_200, 1_000).unwrap();
    assert_eq!(store.get(&MoveOnlyKey(1)), Some(&10));
    assert_eq!(store.get(&MoveOnlyKey(2)), Some(&20));

    // entry() Vacant + Occupied
    match store.entry(MoveOnlyKey(3)) {
        TtlEntry::Vacant(vac) => {
            assert_eq!(vac.key(), &MoveOnlyKey(3));
            vac.insert(30, 1_300).unwrap();
        }
        TtlEntry::Occupied(_) => panic!("expected vacant"),
    }
    match store.entry(MoveOnlyKey(3)) {
        TtlEntry::Occupied(mut occ) => {
            assert_eq!(occ.key(), &MoveOnlyKey(3));
            *occ.get_mut() = 35;
            occ.update_expiry(Some(1_350));
        }
        TtlEntry::Vacant(_) => panic!("expected occupied"),
    }
    assert_eq!(store.get(&MoveOnlyKey(3)), Some(&35));

    // entry_live() prunes expired key(1) at 1_100 and yields Vacant
    match store.entry_live(MoveOnlyKey(1), 1_100) {
        TtlEntry::Vacant(vac) => {
            vac.insert(15, 1_400).unwrap();
        }
        TtlEntry::Occupied(_) => panic!("expected vacant after expiry"),
    }
    assert_eq!(store.get(&MoveOnlyKey(1)), Some(&15));

    // occupied_entry() + update_expiry() + remove()
    {
        let mut occ = store
            .occupied_entry(&MoveOnlyKey(2))
            .expect("key 2 must exist");
        assert_eq!(occ.key(), &MoveOnlyKey(2));
        occ.update_expiry(Some(1_250));
    }
    assert!(store.update_expiry(&MoveOnlyKey(1), Some(1_450)).is_some());
    assert_eq!(store.remove(&MoveOnlyKey(3)), Some(35));
    assert_eq!(store.len(), 2);

    // Add two more to exercise retain() and evict_one_soonest()
    store.insert(MoveOnlyKey(4), 40, 1_500, 1_100).unwrap();
    store.insert(MoveOnlyKey(5), 50, 1_600, 1_100).unwrap();
    store.retain(|k, _| k.0 != 4);
    assert_eq!(store.get(&MoveOnlyKey(4)), None);
    assert_eq!(store.len(), 3);

    // Soonest remaining is key(2) @ 1_250
    assert!(store.evict_one_soonest());
    assert_eq!(store.get(&MoveOnlyKey(2)), None);
    assert_eq!(store.len(), 2);
    assert_eq!(store.earliest_live_expiry(), Some(1_450));

    // Remove via occupied_entry().remove()
    let removed = store
        .occupied_entry(&MoveOnlyKey(1))
        .expect("key 1 must exist")
        .remove();
    assert_eq!(removed, 15);
    assert_eq!(store.len(), 1);
    assert_eq!(store.earliest_live_expiry(), Some(1_600));
}

#[test]
fn prune_expired_with_repairs_live_heap_top_on_callback_panic() {
    let mut store = BoundedTtlStore::new(6, OverflowPolicy::RejectOnFull);
    store.insert("k1".to_string(), 1u32, 1_010, 1_000).unwrap();
    store.insert("k2".to_string(), 2u32, 1_020, 1_000).unwrap();
    store.insert("k3".to_string(), 3u32, 1_050, 1_000).unwrap();
    // Make k2's earlier heap entry (1_020) stale by extending it to 1_090;
    // k1 (1_010) stays at the top, followed by stale k2 (1_020), then live k3 (1_050).
    store.update_expiry("k2", Some(1_090)).unwrap();
    assert_eq!(store.earliest_live_expiry(), Some(1_010));

    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.prune_expired_with(1_030, |k, _| {
            if k == "k1" {
                panic!("simulated callback panic during prune_expired_with");
            }
        });
    }));
    assert!(panic_res.is_err());

    // RepairExpiryGuard must have popped stale k2 (1_020) so the live heap top is k3 (1_050).
    assert_eq!(store.len(), 2);
    assert_eq!(store.get("k1"), None);
    assert_eq!(store.get("k2"), Some(&2));
    assert_eq!(store.get("k3"), Some(&3));
    assert_eq!(store.earliest_live_expiry(), Some(1_050));
}

#[test]
fn retain_repairs_live_heap_top_and_compacts_on_predicate_panic() {
    let mut store = BoundedTtlStore::new(6, OverflowPolicy::RejectOnFull);
    store
        .insert("soonest".to_string(), 1u32, 1_010, 1_000)
        .unwrap();
    store
        .insert("middle".to_string(), 2u32, 1_020, 1_000)
        .unwrap();
    store
        .insert("latest".to_string(), 3u32, 1_030, 1_000)
        .unwrap();

    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.retain(|k, _| {
            if k == "soonest" {
                false
            } else {
                panic!("simulated predicate panic during retain");
            }
        });
    }));
    assert!(panic_res.is_err());

    // "soonest" was removed before unwind; RepairExpiryGuard must expose "middle" (1_020) as live top.
    assert_eq!(store.len(), 2);
    assert_eq!(store.get("soonest"), None);
    assert_eq!(store.get("middle"), Some(&2));
    assert_eq!(store.get("latest"), Some(&3));
    assert_eq!(store.earliest_live_expiry(), Some(1_020));
}

#[test]
fn future_deadline_rejects_zero_ttl_and_u64_max_overflow() {
    assert_eq!(FutureDeadline::after(1_000, 0), None);
    assert_eq!(FutureDeadline::after(u64::MAX, 1), None);
    assert_eq!(FutureDeadline::after(u64::MAX - 5, 6), None);
    assert_eq!(
        FutureDeadline::after(u64::MAX - 5, 5).map(FutureDeadline::as_unix),
        Some(u64::MAX)
    );
}

#[test]
fn entry_live_vacant_insert_rejects_expired_deadline_before_eviction() {
    let mut store = BoundedTtlStore::new(1, OverflowPolicy::EvictSoonest);
    store
        .insert("live".to_string(), 1u32, 2_000, 1_000)
        .unwrap();

    match store.entry_live("expired".to_string(), 1_500) {
        TtlEntry::Vacant(vac) => {
            assert_eq!(vac.insert(2, 1_500), Ok(0));
        }
        TtlEntry::Occupied(_) => panic!("expected vacant"),
    }
    assert_eq!(store.len(), 1);
    assert_eq!(store.get("live"), Some(&1));
    assert_eq!(store.get("expired"), None);
}

#[test]
fn entry_live_ref_avoids_key_cloning_on_occupied_and_capacity_error() {
    use std::cell::Cell;
    use std::hash::{Hash, Hasher};

    #[derive(Debug, Eq)]
    struct CloneCountingKey<'a> {
        id: u64,
        clones: &'a Cell<usize>,
    }

    impl PartialEq for CloneCountingKey<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.id == other.id
        }
    }

    impl Hash for CloneCountingKey<'_> {
        fn hash<H: Hasher>(&self, state: &mut H) {
            self.id.hash(state);
        }
    }

    impl Clone for CloneCountingKey<'_> {
        fn clone(&self) -> Self {
            self.clones.set(self.clones.get() + 1);
            Self {
                id: self.id,
                clones: self.clones,
            }
        }
    }

    let clones = Cell::new(0usize);
    let mut store = BoundedTtlStore::new(1, OverflowPolicy::RejectOnFull);
    let k1 = CloneCountingKey {
        id: 1,
        clones: &clones,
    };
    let k2 = CloneCountingKey {
        id: 2,
        clones: &clones,
    };

    // Vacant insert materializes key once
    match store.entry_live_ref(&k1, 1_000) {
        TtlEntryRef::Vacant(vac) => {
            vac.insert_deadline(10u32, FutureDeadline::after(1_000, 100).unwrap())
                .unwrap();
        }
        TtlEntryRef::Occupied(_) => panic!("expected vacant"),
    }
    assert_eq!(clones.get(), 1);

    // Occupied hit performs zero clones
    match store.entry_live_ref(&k1, 1_050) {
        TtlEntryRef::Occupied(occ) => assert_eq!(*occ.get(), 10),
        TtlEntryRef::Vacant(_) => panic!("expected occupied"),
    }
    assert_eq!(clones.get(), 1);

    // Full store capacity error performs zero clones
    match store.entry_live_ref(&k2, 1_050) {
        TtlEntryRef::Vacant(vac) => {
            assert_eq!(
                vac.insert_deadline(20u32, FutureDeadline::after(1_050, 100).unwrap()),
                Err(CapacityExceeded)
            );
        }
        TtlEntryRef::Occupied(_) => panic!("expected vacant"),
    }
    assert_eq!(
        clones.get(),
        1,
        "capacity error must not clone borrowed key"
    );
}
