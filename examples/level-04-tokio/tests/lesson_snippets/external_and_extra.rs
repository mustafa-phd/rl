use super::*;
use std::sync::atomic::AtomicBool;
use tokio_util::sync::CancellationToken;

#[test]
fn l4_sync_atomic_and_future_extra_snippets_verify_behavior() {
    assert_eq!(l41_scoped_threads::run(), 100);
    assert!(l41_sync_channel_mpsc::run());
    assert_eq!(l41_mutex_poison_recovery::run(), (true, 3));
    assert_eq!(l42_atomic_counter_threads::run(), 4_000);
    assert!(!l43_flag_guard_drop::run());

    let flag = AtomicBool::new(false);
    let locked = {
        l43_lock_ttas::lock_ttas(&flag);
        flag.load(Ordering::Acquire)
    };
    assert!(locked);

    assert_eq!(l43_seq_point_seqlock::run(), (2, 7, 9));
    assert_eq!(l43_atomic_try_update::run(), (true, 5));

    let mut hs = l44_handshake_fsm::Handshake::WaitingAck {
        tag: 0x0001,
        arrived: false,
    };
    assert_eq!(l44_handshake_fsm::step(&mut hs), None);
    assert_eq!(l44_handshake_fsm::step(&mut hs), Some(0x0011));

    assert!(l44_thread_unparker_wake::run());

    let ready = AtomicBool::new(false);
    assert_eq!(
        l44_block_on_mini::block_on_mini(std::future::ready(99u32), &ready, Waker::noop()),
        99
    );

    assert_eq!(l45_mpsc_drain_channel::run(), vec!["job-1", "job-2"]);

    let mut stream = Vec::new();
    for seq in [1u64, 5, 8] {
        stream.extend_from_slice(&8u32.to_le_bytes());
        stream.extend_from_slice(&seq.to_le_bytes());
    }
    let (replayed, offset) = l45b_replay_stream::replay_stream(stream.as_slice(), 3, 64);
    assert_eq!(replayed, vec![5, 8]);
    assert_eq!(offset, 36);

    assert_eq!(l46_honest_overlap::honest_overlap(6, 5, 5, 1), Some(3));
    assert_eq!(l46_honest_overlap::honest_overlap(6, 3, 3, 1), None);
}

#[tokio::test]
async fn l4_external_tokio_and_backoff_future_snippets_work_in_process() {
    let delays = l44_backoff_ticks_future::BackoffTicksFuture {
        remaining_ticks: 3,
        delays_ms: Vec::new(),
    }
    .await;
    assert_eq!(delays, vec![10, 20, 40]);

    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send("job-a".to_string()).await.expect("send");
    let cancel = CancellationToken::new();
    cancel.cancel();
    let drained_done = {
        l45_ext_graceful_worker::graceful_worker(rx, cancel).await;
        true
    };
    assert!(drained_done);

    let sem = Arc::new(Semaphore::new(2));
    let val = l45_ext_run_bounded_blocking::run_bounded_blocking(Arc::clone(&sem), || 21 * 2)
        .await
        .expect("bounded blocking");
    assert_eq!(val, 42);
    assert_eq!(sem.available_permits(), 2);

    let pool_sem = Arc::new(Semaphore::new(2));
    let pool_cancel = CancellationToken::new();
    pool_cancel.cancel();
    let pool_permits = {
        l45b_ext_worker_pool::worker_pool(Arc::clone(&pool_sem), pool_cancel).await;
        pool_sem.available_permits()
    };
    assert_eq!(pool_permits, 2);
}
