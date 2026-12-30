use super::*;
use crate::protocol::{Frame, FrameKind};

fn mk_wire(seq: u32) -> Vec<u8> {
    Frame::new(FrameKind::Command, seq, vec![seq as u8; 64])
        .unwrap()
        .encode()
}

#[tokio::test]
async fn retained_frame_leases_under_wait_with_timeout_bound_wall_time_and_recover() {
    let retained: Arc<Mutex<Vec<FrameLease>>> = Arc::new(Mutex::new(Vec::with_capacity(4)));
    let retained_worker = Arc::clone(&retained);
    let lease_received = Arc::new(Notify::new());
    let lease_received_worker = Arc::clone(&lease_received);

    // N = 2 -> N + 1 = 3 slab slots total.
    let service = CapstoneService::<2>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(20)),
        },
        move |lease| {
            let retained = Arc::clone(&retained_worker);
            let received = Arc::clone(&lease_received_worker);
            async move {
                retained
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(lease);
                received.notify_one();
            }
        },
    );
    let handle = service.handle();

    // Retain all 3 slab slots inside the handler while RingQueue drains to empty.
    for seq in 1..=3u32 {
        handle.submit_raw(&mk_wire(seq)).await.unwrap();
        lease_received.notified().await;
    }
    assert_eq!(handle.queued_len(), 0);
    assert_eq!(service.shared.pool.free_slots_len(), 0);

    // Submitting a 4th frame must time out promptly within 20ms (never self-wakeup spin past 500ms).
    let timeout_res =
        tokio::time::timeout(Duration::from_millis(500), handle.submit_raw(&mk_wire(4)))
            .await
            .expect("WaitWithTimeout under retained leases must not livelock");
    assert_eq!(timeout_res, Err(ServiceError::BackpressureTimeout));

    // Releasing one retained FrameLease immediately restores slab capacity without starvation.
    {
        let mut guard = retained
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let released = guard.pop().expect("retained lease");
        assert_eq!(released.seq(), 3);
        drop(released);
    }
    handle.submit_raw(&mk_wire(5)).await.unwrap();
    lease_received.notified().await;

    // Release all retained leases and verify clean shutdown and full pool recovery.
    retained
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 4);
    assert_eq!(report.frames_processed, 4);
    assert_eq!(report.frames_rejected_backpressure, 1);
    assert_eq!(handle.shared.pool.free_slots_len(), 3);
}

#[tokio::test]
async fn spurious_space_notification_still_honors_wait_with_timeout_deadline() {
    let retained: Arc<Mutex<Vec<FrameLease>>> = Arc::new(Mutex::new(Vec::with_capacity(2)));
    let retained_worker = Arc::clone(&retained);
    let lease_received = Arc::new(Notify::new());
    let lease_received_worker = Arc::clone(&lease_received);

    // N = 1 -> N + 1 = 2 slab slots total.
    let service = CapstoneService::<1>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(25)),
        },
        move |lease| {
            let retained = Arc::clone(&retained_worker);
            let received = Arc::clone(&lease_received_worker);
            async move {
                retained
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(lease);
                received.notify_one();
            }
        },
    );
    let handle = service.handle();

    for seq in 1..=2u32 {
        handle.submit_raw(&mk_wire(seq)).await.unwrap();
        lease_received.notified().await;
    }
    assert_eq!(service.shared.pool.free_slots_len(), 0);

    // Repeatedly emit spurious space notifications while no slot is actually freed.
    let shared_for_spam = Arc::clone(&service.shared);
    let spam_task = tokio::spawn(async move {
        for _ in 0..40 {
            shared_for_spam.pool.notify_space_available();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });

    let timeout_res =
        tokio::time::timeout(Duration::from_millis(500), handle.submit_raw(&mk_wire(3)))
            .await
            .expect("spurious notifications must not extend WaitWithTimeout past its deadline");
    assert_eq!(timeout_res, Err(ServiceError::BackpressureTimeout));

    spam_task.abort();
    retained
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 2);
    assert_eq!(report.frames_processed, 2);
    assert_eq!(report.frames_rejected_backpressure, 1);
    assert_eq!(handle.shared.pool.free_slots_len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_producer_retained_lease_release_has_zero_lost_wakeups() {
    let retained: Arc<Mutex<Vec<FrameLease>>> = Arc::new(Mutex::new(Vec::with_capacity(8)));
    let retained_worker = Arc::clone(&retained);
    let lease_received = Arc::new(Notify::new());
    let lease_received_worker = Arc::clone(&lease_received);

    // N = 1 -> N + 1 = 2 slab slots total.
    let service = CapstoneService::<1>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(500)),
        },
        move |lease| {
            let retained = Arc::clone(&retained_worker);
            let received = Arc::clone(&lease_received_worker);
            async move {
                retained
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(lease);
                received.notify_one();
            }
        },
    );
    let handle = service.handle();

    // Saturate all 2 slab slots while RingQueue drains to empty (reserved_len == 0, free_slots == 0).
    for seq in 1..=2u32 {
        handle.submit_raw(&mk_wire(seq)).await.unwrap();
        lease_received.notified().await;
    }
    assert_eq!(handle.queued_len(), 0);
    assert_eq!(service.shared.pool.free_slots_len(), 0);
    assert_eq!(service.shared.pool.reserved_len(), 0);

    // Spawn 4 concurrent producers that all wait under WaitWithTimeout while all slab slots are retained.
    let start_barrier = Arc::new(tokio::sync::Barrier::new(5));
    let mut producers = Vec::with_capacity(4);
    for seq in 3..=6u32 {
        let producer_handle = service.handle();
        let barrier = Arc::clone(&start_barrier);
        let wire = mk_wire(seq);
        producers.push(tokio::spawn(async move {
            barrier.wait().await;
            producer_handle.submit_raw(&wire).await
        }));
    }
    start_barrier.wait().await;
    tokio::time::sleep(Duration::from_millis(15)).await;

    // Release retained leases one at a time: each release must wake exactly one producer
    // with zero lost wakeups and zero spurious BackpressureTimeout.
    for step in 0..4 {
        let dropped = {
            let mut guard = retained
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.pop().expect("retained lease available to drop")
        };
        drop(dropped);

        tokio::time::timeout(Duration::from_millis(300), lease_received.notified())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "lost wakeup at release step {step}: free_slots={}, reserved_len={}",
                    service.shared.pool.free_slots_len(),
                    service.shared.pool.reserved_len()
                )
            });
    }

    for (idx, producer) in producers.into_iter().enumerate() {
        let res = tokio::time::timeout(Duration::from_millis(500), producer)
            .await
            .unwrap_or_else(|_| panic!("producer {idx} hung after all leases were released"))
            .expect("producer task should not panic");
        assert_eq!(
            res,
            Ok(()),
            "producer {idx} must not suffer spurious BackpressureTimeout"
        );
    }

    retained
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 6);
    assert_eq!(report.frames_processed, 6);
    assert_eq!(report.frames_rejected_backpressure, 0);
    assert_eq!(handle.shared.pool.free_slots_len(), 2);
    assert_eq!(handle.shared.pool.reserved_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_producer_racing_lease_drop_never_loses_wakeup_to_sleeping_waiter() {
    // Directly exercises the old split-reservation lost-wakeup interleaving across 24 rounds:
    // Producer A sleeps on space_available while Producer B races into try_enqueue_with at the
    // exact instant a retained FrameLease drops. With unified Mutex<PoolState>, whichever producer
    // acquires the freed slot succeeds and the remaining waiter wakes on the next release.
    let retained: Arc<Mutex<Vec<FrameLease>>> = Arc::new(Mutex::new(Vec::with_capacity(4)));
    let retained_worker = Arc::clone(&retained);
    let lease_received = Arc::new(Notify::new());
    let lease_received_worker = Arc::clone(&lease_received);

    let service = CapstoneService::<1>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(400)),
        },
        move |lease| {
            let retained = Arc::clone(&retained_worker);
            let received = Arc::clone(&lease_received_worker);
            async move {
                retained
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(lease);
                received.notify_one();
            }
        },
    );
    let handle = service.handle();

    // Retain both slab slots initially.
    for seq in 1..=2u32 {
        handle.submit_raw(&mk_wire(seq)).await.unwrap();
        lease_received.notified().await;
    }

    let mut next_seq = 3u32;
    for round in 0..24u32 {
        let h1 = service.handle();
        let h2 = service.handle();
        let w1 = mk_wire(next_seq);
        let w2 = mk_wire(next_seq + 1);
        next_seq += 2;

        // Park Producer 1 on space_available first.
        let p1 = tokio::spawn(async move { h1.submit_raw(&w1).await });
        tokio::task::yield_now().await;

        // Synchronize Producer 2 and the first lease drop via a barrier to hammer the exact
        // transient window that used to swallow SlotPool::release's single notify_one permit.
        let race_barrier = Arc::new(tokio::sync::Barrier::new(2));
        let p2_barrier = Arc::clone(&race_barrier);
        let p2 = tokio::spawn(async move {
            p2_barrier.wait().await;
            h2.submit_raw(&w2).await
        });

        let lease_a = {
            let mut guard = retained
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.pop().expect("first retained lease")
        };
        race_barrier.wait().await;
        drop(lease_a);

        // One of the two producers must immediately claim the freed slot.
        tokio::time::timeout(Duration::from_millis(300), lease_received.notified())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "round {round}: lost wakeup on first lease drop (free_slots={}, reserved_len={})",
                    service.shared.pool.free_slots_len(),
                    service.shared.pool.reserved_len()
                )
            });

        // Drop a second lease so the remaining producer must also succeed immediately.
        let lease_b = {
            let mut guard = retained
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.pop().expect("second retained lease")
        };
        drop(lease_b);

        tokio::time::timeout(Duration::from_millis(300), lease_received.notified())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "round {round}: lost wakeup on second lease drop (free_slots={}, reserved_len={})",
                    service.shared.pool.free_slots_len(),
                    service.shared.pool.reserved_len()
                )
            });

        let r1 = p1.await.expect("p1 panicked");
        let r2 = p2.await.expect("p2 panicked");
        assert_eq!(r1, Ok(()), "round {round}: producer 1 timed out spuriously");
        assert_eq!(r2, Ok(()), "round {round}: producer 2 timed out spuriously");
    }

    retained
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 50);
    assert_eq!(report.frames_processed, 50);
    assert_eq!(report.frames_rejected_backpressure, 0);
    assert_eq!(handle.shared.pool.free_slots_len(), 2);
    assert_eq!(handle.shared.pool.reserved_len(), 0);
}
