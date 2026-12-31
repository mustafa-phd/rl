#![forbid(unsafe_code)]

//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 4 المستخرجة حيًّا عبر `rl-snippet-harness`.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use bytes::BytesMut;
use level_04_tokio::{JobRequest, spawn_request_worker};
use tokio::sync::Semaphore;

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/external_and_extra.rs"]
mod external_and_extra;

const L41_ASSERT_SEND_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l41_assert_send_raw.rs"));

#[test]
fn l41_extracted_assert_send_accepts_refcell_and_rejects_rc() {
    l41_assert_send::run();
    assert_eq!(l41_assert_send::assert_send::<String>(), ());
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l41_assert_send_rc_fails",
        L41_ASSERT_SEND_RAW,
        r#"
        assert_send::<std::rc::Rc<i32>>();
        "#,
        Some("E0277"),
    );
}

#[test]
fn l42_extracted_try_reserve_enforces_atomic_budget_without_underflow() {
    l42_try_reserve::run();
    let budget = AtomicU64::new(25);
    assert_eq!(l42_try_reserve::try_reserve(&budget, 25), Some(0));
    assert_eq!(l42_try_reserve::try_reserve(&budget, 1), None);
    assert_eq!(budget.load(Ordering::Acquire), 0);
}

#[test]
fn l43_extracted_try_debit_prevents_overdraft_under_concurrent_threads() {
    l43_try_debit::run();
    let balance = AtomicU64::new(10);
    assert!(!l43_try_debit::try_debit(&balance, 11));
    assert!(l43_try_debit::try_debit(&balance, 10));
    assert_eq!(balance.load(Ordering::Acquire), 0);
}

#[test]
fn l44_extracted_yield_once_returns_pending_then_ready() {
    l44_yield_once::run();
    let mut cx = Context::from_waker(Waker::noop());
    let mut second_future = std::pin::pin!(l44_yield_once::YieldOnce { yielded: false });
    assert_eq!(second_future.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(second_future.as_mut().poll(&mut cx), Poll::Ready(()));
}

#[test]
fn l45_extracted_ring_subscriber_reports_lag_and_advances_cursor() {
    use l45_ring_subscriber::{RingSubscriber, poll_event};

    let mut sub = RingSubscriber {
        capacity: 4,
        next_seq: 0,
    };
    assert_eq!(poll_event(&mut sub, 0), None);
    assert_eq!(poll_event(&mut sub, 2), Some(Ok(0)));
    assert_eq!(poll_event(&mut sub, 2), Some(Ok(1)));
    assert_eq!(poll_event(&mut sub, 2), None);
    // Writer advances to 10 (oldest retained = 6), subscriber lags by 4 events.
    assert_eq!(poll_event(&mut sub, 10), Some(Err(4)));
    assert_eq!(poll_event(&mut sub, 10), Some(Ok(6)));
}

#[tokio::test]
async fn l45_ext_read_frame_and_dispatch_bounded_work_in_process() {
    let mut reader: &[u8] = b"hello-world";
    let mut buf = BytesMut::new();
    let frame = l45_ext_read_frame::read_frame(&mut reader, &mut buf, 5)
        .await
        .expect("read frame succeeds");
    assert_eq!(frame.as_deref(), Some(&b"hello"[..]));

    let sem = Arc::new(Semaphore::new(1));
    assert!(
        l45_ext_dispatch_bounded::dispatch_bounded(Arc::clone(&sem), 42)
            .await
            .is_ok()
    );

    assert_eq!(l41_logs_len::run(), 6);
    assert_eq!(l41_logs_split_at::run(), 3);
    assert_eq!(l41_arc_mutex_counter::run(), 4);
    assert_eq!(l42_atomic_hits::run(), 3);
    assert_eq!(l42_atomic_bool_u64::run(), 0xCAFE_BABE);
    let (cfg, closed) = l42_oncelock_mpsc::run();
    assert_eq!(cfg.as_deref(), Some("إعدادات جاهزة"));
    assert!(closed);
    assert_eq!(l42_atomic_c5::run(), (5, 6));
    assert_eq!(l43_atomic_max::run(), 92);
    let (v2, final_head) = l43_cas_versioned_aba::run();
    assert_ne!(v2, final_head);
    assert_eq!(final_head >> 32, 3);
    assert_eq!(l43_ttas_spinlock::run(), 225);
    assert_eq!(l44_ready_future_poll::run(), 42);
    assert_eq!(l44_pinned_frame_bytes::run(), b"rust".to_vec());
    assert_eq!(l44_sync_channel_bounded::run(), (true, Ok("req-4")));
    l45b_backoff_upper_bound::run();
    assert_eq!(
        l45b_backoff_upper_bound::backoff_upper_bound_ms(100, 5_000, 4),
        800
    );
    assert_eq!(
        l45b_backoff_upper_bound::backoff_upper_bound_ms(100, 5_000, 99),
        5_000
    );
    assert_eq!(l46_quorum_majority::run(), (1, 3));
    l46_log_up_to_date::run();
    assert!(l46_log_up_to_date::is_log_up_to_date((3, 2), (2, 10)));
    assert!(!l46_log_up_to_date::is_log_up_to_date((3, 4), (3, 5)));

    // Parity with `level_04_tokio` bounded request worker API.
    let (tx, handle) = spawn_request_worker(4);
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    tx.send(JobRequest {
        payload: 21,
        reply: reply_tx,
    })
    .await
    .expect("bounded channel accepts job");
    assert_eq!(reply_rx.await.expect("worker replies"), 42);
    drop(tx);
    assert_eq!(handle.await.expect("worker finishes cleanly"), 1);
}

#[test]
fn l45b_extracted_compaction_policy_validates_zero_and_upper_bounds() {
    use l45b_compaction_policy::policy::{CompactionPolicy, CompactionPolicyError};

    l45b_compaction_policy::run();
    assert_eq!(
        CompactionPolicy::new(10, 0, 500).err(),
        Some(CompactionPolicyError::ZeroMaxWalBytes)
    );
    assert_eq!(
        CompactionPolicy::new(1_000_001, 1024, 500).err(),
        Some(CompactionPolicyError::MaxWalEntriesTooLarge)
    );
    assert_eq!(
        CompactionPolicy::new(10, (128 << 20) + 1, 500).err(),
        Some(CompactionPolicyError::MaxWalBytesTooLarge)
    );
    assert_eq!(
        CompactionPolicy::new(10, 1024, 1_000_001).err(),
        Some(CompactionPolicyError::MaxRetainedTerminalJobsTooLarge)
    );
    assert_eq!(CompactionPolicy::new(1, 1, 0).unwrap().limits(), (1, 1, 0));
}

#[test]
fn l45b_ext_checksum_primitives_matches_ieee_vector() {
    assert_eq!(l45b_ext_checksum_primitives::checksum_primitives_demo(), ());
}

#[test]
fn l46_extracted_run_schedule_is_deterministic_for_identical_seed() {
    l46_run_schedule::run();
    let s1 = l46_run_schedule::run_schedule(7);
    let s2 = l46_run_schedule::run_schedule(7);
    assert_eq!(s1, s2);
    assert!(s1.windows(2).all(|w| (w[0].0, w[0].1) <= (w[1].0, w[1].1)));
}
