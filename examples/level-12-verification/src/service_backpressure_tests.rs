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
