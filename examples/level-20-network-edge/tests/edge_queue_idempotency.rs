#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{CloudPrimitivesError, EdgeQueue};
use std::time::{Duration, Instant};

#[test]
fn duplicate_idempotency_keys_rejected_across_active_queue_and_dlq() {
    let mut q = EdgeQueue::with_limits(4, 2, 10, 4, 4);

    // Enqueue fresh message: tracked in active index.
    let id1 = q.enqueue("order-1", b"a".to_vec(), 0).unwrap().unwrap();
    assert_eq!(q.idempotency_index_len(), 1);
    // Duplicate while unleased in active queue.
    assert_eq!(q.enqueue("order-1", b"dup".to_vec(), 1), Ok(None));

    // Lease attempt 1: duplicate still rejected while leased.
    let lease1 = q.lease_next(1).unwrap();
    assert_eq!(lease1.msg_id(), id1);
    assert_eq!(q.enqueue("order-1", b"dup".to_vec(), 2), Ok(None));

    // Nack attempt 1 -> visible again, still active and deduplicated.
    assert_eq!(q.nack(lease1, 2), Ok(false));
    assert_eq!(q.enqueue("order-1", b"dup".to_vec(), 3), Ok(None));
    assert_eq!(q.idempotency_index_len(), 1);

    // Lease attempt 2, then let visibility timeout expire without ack/nack.
    let lease2 = q.lease_next(3).unwrap();
    assert_eq!(lease2.msg_id(), id1);
    assert_eq!(q.leased_message(&lease2).unwrap().attempts, 2);
    let _ = lease2;
    // At t=13, lease expired and attempts == max_attempts -> lease_next moves id1 to DLQ.
    assert!(q.lease_next(13).is_none());
    assert_eq!(q.dlq().len(), 1);
    assert_eq!(q.dlq()[0].idempotency_key.as_ref(), "order-1");
    assert_eq!(q.idempotency_index_len(), 1);

    // Key in DLQ via lease-expiry transition must remain deduplicated.
    assert_eq!(q.enqueue("order-1", b"dup-dlq".to_vec(), 14), Ok(None));

    // Enqueue a second message and move it to DLQ via nack exhaustion.
    let id2 = q.enqueue("order-2", b"b".to_vec(), 14).unwrap().unwrap();
    assert_eq!(q.idempotency_index_len(), 2);
    let l2_a = q.lease_next(14).unwrap();
    assert_eq!(l2_a.msg_id(), id2);
    assert_eq!(q.nack(l2_a, 15), Ok(false));
    let l2_b = q.lease_next(15).unwrap();
    assert_eq!(l2_b.msg_id(), id2);
    assert_eq!(q.nack(l2_b, 16), Ok(true));
    assert_eq!(q.dlq().len(), 2);
    assert_eq!(q.idempotency_index_len(), 2);
    assert_eq!(q.enqueue("order-2", b"dup-dlq".to_vec(), 17), Ok(None));
}

#[test]
fn queue_full_does_not_pollute_idempotency_index_and_dedup_precedes_backpressure() {
    let mut q = EdgeQueue::with_limits(2, 1, 10, 2, 2);
    let id1 = q.enqueue("k1", b"1".to_vec(), 0).unwrap().unwrap();
    let _id2 = q.enqueue("k2", b"2".to_vec(), 0).unwrap().unwrap();
    assert_eq!(q.idempotency_index_len(), 2);

    // Duplicate check precedes QueueFull backpressure.
    assert_eq!(q.enqueue("k1", b"dup".to_vec(), 1), Ok(None));

    // Fresh key hits QueueFull and must NOT be inserted into idempotency_index.
    assert_eq!(
        q.enqueue("k3", b"3".to_vec(), 1),
        Err(CloudPrimitivesError::QueueFull { capacity: 2 })
    );
    assert_eq!(q.idempotency_index_len(), 2);

    // Free one slot by acking k1; k3 can now be enqueued cleanly.
    let lease1 = q.lease_next(1).unwrap();
    assert_eq!(lease1.msg_id(), id1);
    assert_eq!(q.ack(lease1, 2), Ok(()));
    assert_eq!(q.idempotency_index_len(), 1);
    assert!(q.enqueue("k3", b"3".to_vec(), 2).unwrap().is_some());
    assert_eq!(q.idempotency_index_len(), 2);
}

#[test]
fn ack_removes_key_from_index_and_allows_reenqueue_after_acked_keys_eviction() {
    let mut q = EdgeQueue::with_limits(4, 1, 10, 4, 2);

    let id1 = q.enqueue("ack-1", b"1".to_vec(), 0).unwrap().unwrap();
    assert_eq!(q.idempotency_index_len(), 1);
    let lease1 = q.lease_next(0).unwrap();
    assert_eq!(lease1.msg_id(), id1);
    assert_eq!(q.ack(lease1, 1), Ok(()));

    // Removed from active/DLQ index; still deduplicated by acked_keys.
    assert_eq!(q.idempotency_index_len(), 0);
    assert_eq!(q.acked_keys_len(), 1);
    assert_eq!(q.enqueue("ack-1", b"dup".to_vec(), 2), Ok(None));

    // Ack two more keys so acked_keys (capacity 2) evicts "ack-1".
    for key in ["ack-2", "ack-3"] {
        let id = q.enqueue(key, b"x".to_vec(), 2).unwrap().unwrap();
        let lease = q.lease_next(2).unwrap();
        assert_eq!(lease.msg_id(), id);
        assert_eq!(q.ack(lease, 3), Ok(()));
    }
    assert_eq!(q.idempotency_index_len(), 0);
    assert_eq!(q.acked_keys_len(), 2);
    assert_eq!(q.enqueue("ack-2", b"dup".to_vec(), 4), Ok(None));
    assert_eq!(q.enqueue("ack-3", b"dup".to_vec(), 4), Ok(None));

    // "ack-1" was evicted from acked_keys and is not in idempotency_index -> re-enqueue works.
    let re_id = q.enqueue("ack-1", b"re".to_vec(), 4).unwrap();
    assert!(re_id.is_some());
    assert_eq!(q.idempotency_index_len(), 1);
}

#[test]
fn dlq_eviction_cleans_index_bounds_size_and_allows_reenqueue() {
    let mut q = EdgeQueue::with_limits(4, 1, 10, 2, 4);

    // Move 4 distinct messages into a DLQ of capacity 2 (triggering 2 evictions).
    for i in 0..4 {
        let key = format!("dlq-{i}");
        let id = q.enqueue(&key, b"poison".to_vec(), 0).unwrap().unwrap();
        let lease = q.lease_next(0).unwrap();
        assert_eq!(lease.msg_id(), id);
        assert_eq!(q.nack(lease, 1), Ok(true));
        assert!(q.idempotency_index_len() <= 2);
    }

    assert_eq!(q.dlq().len(), 2);
    assert_eq!(q.idempotency_index_len(), 2);

    // Still-retained DLQ keys are deduplicated.
    assert_eq!(q.enqueue("dlq-2", b"dup".to_vec(), 2), Ok(None));
    assert_eq!(q.enqueue("dlq-3", b"dup".to_vec(), 2), Ok(None));

    // Evicted DLQ keys were removed from the index and can be re-enqueued cleanly.
    let id0 = q.enqueue("dlq-0", b"retry".to_vec(), 2).unwrap();
    let id1 = q.enqueue("dlq-1", b"retry".to_vec(), 2).unwrap();
    assert!(id0.is_some());
    assert!(id1.is_some());
    assert_eq!(q.idempotency_index_len(), 4);

    // Also verify eviction via lease expiry path cleans the index.
    let _lease0 = q.lease_next(2).unwrap();
    // Do not ack or nack; let lease expire at t=12.
    let _lease1 = q.lease_next(2).unwrap();
    // At t=12, lease_next moves both dlq-0 and dlq-1 into DLQ, evicting dlq-2 and dlq-3.
    assert!(q.lease_next(12).is_none());
    assert_eq!(q.dlq().len(), 2);
    assert_eq!(q.idempotency_index_len(), 2);
    assert_eq!(q.enqueue("dlq-0", b"dup".to_vec(), 13), Ok(None));
    assert_eq!(q.enqueue("dlq-1", b"dup".to_vec(), 13), Ok(None));
    assert!(q.enqueue("dlq-2", b"fresh".to_vec(), 13).unwrap().is_some());
    assert!(q.enqueue("dlq-3", b"fresh".to_vec(), 13).unwrap().is_some());
    assert_eq!(q.idempotency_index_len(), 4);
}

#[test]
fn enqueue_is_o1_at_scale_with_thousands_of_active_and_dlq_messages() {
    let active_n = 10_000usize;
    let dlq_n = 5_000usize;
    let mut q = EdgeQueue::with_limits(active_n, 1, 10_000, dlq_n, 1_024);

    // Populate DLQ with 5,000 messages.
    let dlq_keys: Vec<String> = (0..dlq_n).map(|i| format!("dlq-scale-{i}")).collect();
    let active_keys: Vec<String> = (0..active_n).map(|i| format!("act-scale-{i}")).collect();

    let t0 = Instant::now();
    for k in &dlq_keys {
        let id = q.enqueue(k, vec![1], 0).unwrap().unwrap();
        let lease = q.lease_next(0).unwrap();
        assert_eq!(lease.msg_id(), id);
        assert_eq!(q.nack(lease, 1), Ok(true));
    }
    assert_eq!(q.dlq().len(), dlq_n);
    assert_eq!(q.idempotency_index_len(), dlq_n);

    // Enqueue 10,000 active messages while 5,000 messages sit in DLQ.
    for k in &active_keys {
        assert!(q.enqueue(k, vec![2], 2).unwrap().is_some());
    }
    assert_eq!(q.idempotency_index_len(), active_n + dlq_n);

    // Probe duplicates across both active queue and DLQ in O(1).
    for k in dlq_keys.iter().take(1_000) {
        assert_eq!(q.enqueue(k, vec![0], 3), Ok(None));
    }
    for k in active_keys.iter().take(1_000) {
        assert_eq!(q.enqueue(k, vec![0], 3), Ok(None));
    }
    let elapsed = t0.elapsed();

    // With O(N) scans, 15,000 enqueues + 2,000 probes over 15,000 items would perform
    // > 10^8 comparisons (multiple seconds even in --release). With O(1) HashSet,
    // this completes in a few milliseconds.
    assert!(
        elapsed < Duration::from_secs(2),
        "O(1) scale regression: 15k enqueue + 2k dedup probes took {elapsed:?}"
    );
}
