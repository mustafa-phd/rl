use super::*;
use std::sync::atomic::AtomicBool;
use tokio_util::sync::CancellationToken;

static PANIC_HOOK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_panic_hook() -> std::sync::MutexGuard<'static, ()> {
    PANIC_HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn l4_sync_atomic_and_future_extra_snippets_verify_behavior() {
    assert_eq!(l41_scoped_threads::run(), 100);
    assert!(l41_sync_channel_mpsc::run());
    {
        let _guard = lock_panic_hook();
        assert_eq!(l41_mutex_poison_recovery::run(), (true, true));
    }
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

    let dispatch_sem = Arc::new(Semaphore::new(1));
    let (dispatch_res, dispatch_lines) = rl_snippet_harness::capture_stdout_spawned_async(async {
        let out = l45_ext_dispatch_bounded::dispatch_bounded(Arc::clone(&dispatch_sem), 42).await;
        let _done = dispatch_sem
            .acquire()
            .await
            .expect("spawned task releases permit");
        out
    })
    .await;
    assert!(dispatch_res.is_ok());
    assert_eq!(dispatch_lines, vec!["processing request 42"]);

    let (task_a, task_b) = tokio::join!(
        tokio::spawn(rl_snippet_harness::capture_stdout_async(async {
            rl_snippet_harness::record_stdout_line("tokio-a-1".to_owned());
            tokio::task::yield_now().await;
            rl_snippet_harness::record_stdout_line("tokio-a-2".to_owned());
        })),
        tokio::spawn(rl_snippet_harness::capture_stdout_async(async {
            rl_snippet_harness::record_stdout_line("tokio-b-1".to_owned());
            tokio::task::yield_now().await;
            rl_snippet_harness::record_stdout_line("tokio-b-2".to_owned());
        })),
    );
    assert_eq!(task_a.unwrap().1, vec!["tokio-a-1", "tokio-a-2"]);
    assert_eq!(task_b.unwrap().1, vec!["tokio-b-1", "tokio-b-2"]);
}

#[test]
fn l4_full_coverage_sync_atomics_futures_and_consensus() {
    {
        let _guard = lock_panic_hook();
        let saved_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let recorded = l41_panic_hook_telemetry::run();
        std::panic::set_hook(saved_hook);
        assert_eq!(recorded, vec![String::from("فشل فحص التوقيع")]);
    }

    assert_eq!(l43_seqlock_read_fence::run(), (0, 0));
    assert_eq!(l43_vyukov_slot_transition::run(), (42, 2));

    l44_handshake_future_state_machine::run();
    let mut hs = std::pin::pin!(l44_handshake_future_state_machine::HandshakeFuture::new(
        0x0001
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(hs.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(hs.as_mut().poll(&mut cx), Poll::Ready(0x0011));
    {
        let _guard = lock_panic_hook();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = hs.as_mut().poll(&mut cx);
            }))
            .is_err()
        );
    }

    assert!(l44_timer_future_drop_cancel::run());

    l44_poll_timer_waker_update::run();
    let pending_timer = std::sync::Mutex::new(l44_poll_timer_waker_update::TimerState {
        completed: false,
        waker: None,
    });
    assert_eq!(
        l44_poll_timer_waker_update::poll_timer(&pending_timer, &mut cx),
        Poll::Pending
    );
    assert!(pending_timer.lock().unwrap().waker.is_some());

    assert_eq!(
        l44_lazy_async_work::run_captured(),
        vec![String::from("انتهى التشغيل")]
    );

    assert_eq!(
        rl_snippet_harness::capture_stdout(l45_scoped_mutex_guard_send_future::run),
        (0, vec![String::from("Send future verified")])
    );

    l45b_lease_types_demo::run();
    let leased =
        l45b_lease_types_demo::lease_types::LeasedJob::issue_demo(9, String::from("ship-order"), 2);
    let delivery = leased.delivery();
    assert_eq!(delivery.job_id, 9);
    assert_eq!(delivery.attempt, 2);
    assert_eq!(leased.token_value(), 2);

    l45b_lease_fencing_slot::run();
    let mut slot = l45b_lease_fencing_slot::lease_fencing::QueueLeaseSlot::new(77);
    let stale = slot.claim().unwrap();
    let fresh = slot.claim().unwrap();
    assert!(!slot.ack_completed(stale));
    assert!(slot.ack_completed(fresh));
    assert!(slot.claim().is_none());

    l45b_checkpoint_compact_step::run();
    let (mut mem, mut disk) = (10u64, 10u64);
    assert!(matches!(
        l45b_checkpoint_compact_step::compact_step(&mut mem, &mut disk, 20, false, true),
        Err(l45b_checkpoint_compact_step::CheckpointErr::PreRenameIo)
    ));
    assert_eq!((mem, disk), (10, 10));
    assert!(matches!(
        l45b_checkpoint_compact_step::compact_step(&mut mem, &mut disk, 20, true, false),
        Err(l45b_checkpoint_compact_step::CheckpointErr::PostRenameDirSync)
    ));
    assert_eq!((mem, disk), (20, 20));
    assert!(
        l45b_checkpoint_compact_step::compact_step(&mut mem, &mut disk, 25, true, true).is_ok()
    );
    assert_eq!((mem, disk), (25, 25));

    let mut term = 3u64;
    let mut role = l46_on_append_req_raft::Role::Candidate;
    let mut deadline = 0u64;
    assert!(!l46_on_append_req_raft::on_append_req(
        &mut term,
        &mut role,
        &mut deadline,
        2,
        &[1, 2, 3],
        2,
        3,
        100,
    ));
    assert!(l46_on_append_req_raft::on_append_req(
        &mut term,
        &mut role,
        &mut deadline,
        4,
        &[1, 2, 3],
        2,
        3,
        100,
    ));
    assert_eq!((term, deadline), (4, 115));
    assert!(matches!(role, l46_on_append_req_raft::Role::Follower));
}
