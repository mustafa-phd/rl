#![forbid(unsafe_code)]

use ttl_store::keyed::MonotonicKeyedTtlStore;
use ttl_store::{
    AtomicMonotonicWatermark, CapacityExceeded, ClockError, MonotonicWatermark, OverflowPolicy,
};
use zeroize::Zeroizing;

ttl_store::define_key_domains! {
    StagedTestDomain => b"ttl_store.test.staged_watermark.v1",
}

#[test]
fn pending_watermark_guards_preserve_watermark_on_drop_and_advance_on_commit() {
    let mut wm = MonotonicWatermark::with_initial(1_000);
    {
        let guard = wm.stage(9_999);
        assert_eq!(guard.effective_now(), 9_999);
        assert_eq!(guard.try_deadline(60).unwrap().as_unix(), 10_059);
        assert_eq!(guard.try_deadline(0), Err(ClockError::ClockOverflow));
        // Dropping without commit leaves watermark unchanged.
    }
    assert_eq!(wm.current(), Some(1_000));

    let committed = wm.stage(1_050).commit();
    assert_eq!(committed, 1_050);
    assert_eq!(wm.current(), Some(1_050));

    let atomic = AtomicMonotonicWatermark::with_initial(2_000);
    {
        let guard = atomic.stage(8_888);
        assert_eq!(guard.effective_now(), 8_888);
        assert_eq!(guard.try_deadline(u64::MAX), Err(ClockError::ClockOverflow));
    }
    assert_eq!(atomic.current(), Some(2_000));
    assert_eq!(atomic.stage(2_100).commit(), 2_100);
    assert_eq!(atomic.current(), Some(2_100));
}

#[test]
fn staged_ttl_op_drop_and_rejected_commits_preserve_watermark_and_live_entries() {
    let mut store = MonotonicKeyedTtlStore::<StagedTestDomain, Zeroizing<u64>>::try_new(
        2,
        OverflowPolicy::RejectOnFull,
    )
    .unwrap();
    store.insert("k1", Zeroizing::new(1), 1_100, 1_000).unwrap();
    store.insert("k2", Zeroizing::new(2), 1_200, 1_000).unwrap();
    assert_eq!(store.watermark(), Some(1_000));

    // 1. Dropping staged op on early error return leaves watermark and entries intact.
    {
        let staged = store.stage(9_999);
        assert_eq!(staged.effective_now(), 9_999);
        assert!(!staged.contains_live("k1"));
        assert!(staged.get_live("k2").is_none());
    }
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.get_live("k1", 1_050).map(|v| **v), Some(1));
    assert_eq!(store.get_live("k2", 1_050).map(|v| **v), Some(2));

    // 2. commit_insert returning CapacityExceeded leaves watermark and live entries intact.
    let err = store
        .stage(1_050)
        .commit_insert("k3", Zeroizing::new(3), 1_500)
        .unwrap_err();
    assert_eq!(err, CapacityExceeded);
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.len(), 2);

    // 3. commit_remove / commit_update on unknown or future-expired key leaves watermark intact.
    assert!(store.stage(9_999).commit_remove("missing").is_none());
    assert!(store.stage(9_999).commit_remove("k1").is_none());
    assert!(
        store
            .stage(9_999)
            .commit_update("k1", |v| **v = 99)
            .is_none()
    );
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.get_live("k1", 1_050).map(|v| **v), Some(1));

    // 4. Accepted commit_update advances watermark and updates value.
    assert_eq!(
        store.stage(1_050).commit_update("k1", |v| {
            **v = 11;
            **v
        }),
        Some(11)
    );
    assert_eq!(store.watermark(), Some(1_050));
    assert_eq!(store.get_live("k1", 1_050).map(|v| **v), Some(11));

    // 5. Accepted commit_insert at t=1_100 prunes expired k1 and inserts k3, advancing watermark.
    store
        .stage(1_100)
        .commit_insert("k3", Zeroizing::new(3), 1_500)
        .unwrap();
    assert_eq!(store.watermark(), Some(1_100));
    assert_eq!(store.len(), 2);
    assert!(store.get_live("k1", 1_050).is_none());
    assert_eq!(store.get_live("k3", 1_100).map(|v| **v), Some(3));

    // 6. Accepted commit_remove removes live k3 and advances watermark.
    assert_eq!(store.stage(1_150).commit_remove("k3").map(|v| *v), Some(3));
    assert_eq!(store.watermark(), Some(1_150));

    // 7. Explicit commit_prune advances watermark and prunes expired k2.
    assert_eq!(store.stage(1_200).commit_prune(), 1);
    assert_eq!(store.watermark(), Some(1_200));
    assert!(store.is_empty());
}
