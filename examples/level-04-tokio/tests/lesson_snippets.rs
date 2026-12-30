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

const L41_ASSERT_SEND_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l41_assert_send_raw.rs"));

#[test]
fn l41_extracted_assert_send_accepts_refcell_and_rejects_rc() {
    l41_assert_send::run();
    l41_assert_send::assert_send::<String>();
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
    l45_ext_dispatch_bounded::dispatch_bounded(Arc::clone(&sem), 42)
        .await
        .expect("dispatch acquires permit");

    l41_logs_len::run();
    l41_logs_split_at::run();
    l42_atomic_hits::run();
    l42_atomic_bool_u64::run();
    l42_oncelock_mpsc::run();
    l42_atomic_c5::run();
    l43_atomic_max::run();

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
    l45b_compaction_policy::run();
    assert!(l45b_compaction_policy::policy::CompactionPolicy::new(10, 0).is_err());
    assert!(l45b_compaction_policy::policy::CompactionPolicy::new(1_000_001, 1024).is_err());
    assert!(l45b_compaction_policy::policy::CompactionPolicy::new(10, (128 << 20) + 1).is_err());
    assert_eq!(
        l45b_compaction_policy::policy::CompactionPolicy::new(1, 1)
            .unwrap()
            .limits(),
        (1, 1)
    );
}

#[test]
fn l45b_ext_checksum_primitives_matches_ieee_vector() {
    l45b_ext_checksum_primitives::checksum_primitives_demo();
}

#[test]
fn l46_extracted_run_schedule_is_deterministic_for_identical_seed() {
    l46_run_schedule::run();
    let s1 = l46_run_schedule::run_schedule(7);
    let s2 = l46_run_schedule::run_schedule(7);
    assert_eq!(s1, s2);
    assert!(s1.windows(2).all(|w| (w[0].0, w[0].1) <= (w[1].0, w[1].1)));
}
