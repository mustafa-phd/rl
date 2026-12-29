#![forbid(unsafe_code)]

//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 4 المستخرجة حيًّا عبر `rl-snippet-harness`.

#[allow(dead_code, unused_imports)]
mod l45_ring_subscriber {
    include!(concat!(env!("OUT_DIR"), "/l45_ring_subscriber.rs"));
}

const L41_ASSERT_SEND: &str = include_str!(concat!(env!("OUT_DIR"), "/l41_assert_send.rs"));
const L42_TRY_RESERVE: &str = include_str!(concat!(env!("OUT_DIR"), "/l42_try_reserve.rs"));
const L43_TRY_DEBIT: &str = include_str!(concat!(env!("OUT_DIR"), "/l43_try_debit.rs"));
const L44_YIELD_ONCE: &str = include_str!(concat!(env!("OUT_DIR"), "/l44_yield_once.rs"));
const L45B_COMPACTION_POLICY: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l45b_compaction_policy.rs"));
const L46_RUN_SCHEDULE: &str = include_str!(concat!(env!("OUT_DIR"), "/l46_run_schedule.rs"));

#[test]
fn l41_extracted_assert_send_accepts_refcell_and_rejects_rc() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l41_assert_send",
        L41_ASSERT_SEND,
        r#"
        assert_send::<String>();
        "#,
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l41_assert_send_rc_fails",
        L41_ASSERT_SEND,
        r#"
        assert_send::<std::rc::Rc<i32>>();
        "#,
        Some("E0277"),
    );
}

#[test]
fn l42_extracted_try_reserve_enforces_atomic_budget_without_underflow() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l42_try_reserve",
        L42_TRY_RESERVE,
        r#"
        assert_eq!(try_reserve(&budget, 25), Some(0));
        assert_eq!(try_reserve(&budget, 1), None);
        assert_eq!(budget.load(Ordering::Acquire), 0);
        "#,
    );
}

#[test]
fn l43_extracted_try_debit_prevents_overdraft_under_concurrent_threads() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l43_try_debit",
        L43_TRY_DEBIT,
        r#"
        assert!(!try_debit(&balance, 11));
        assert!(try_debit(&balance, 10));
        assert_eq!(balance.load(Ordering::Acquire), 0);
        "#,
    );
}

#[test]
fn l44_extracted_yield_once_returns_pending_then_ready() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l44_yield_once",
        L44_YIELD_ONCE,
        r#"
        let mut second_future = std::pin::pin!(YieldOnce { yielded: false });
        assert_eq!(second_future.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(second_future.as_mut().poll(&mut cx), Poll::Ready(()));
        "#,
    );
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

#[test]
fn l45b_extracted_compaction_policy_validates_zero_and_upper_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l45b_compaction_policy",
        L45B_COMPACTION_POLICY,
        r#"
        assert!(policy::CompactionPolicy::new(10, 0).is_err());
        assert!(policy::CompactionPolicy::new(1_000_001, 1024).is_err());
        assert!(policy::CompactionPolicy::new(10, (128 << 20) + 1).is_err());
        assert_eq!(policy::CompactionPolicy::new(1, 1).unwrap().limits(), (1, 1));
        "#,
    );
}

#[test]
fn l46_extracted_run_schedule_is_deterministic_for_identical_seed() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l46_run_schedule",
        L46_RUN_SCHEDULE,
        r#"
        let s1 = run_schedule(7);
        let s2 = run_schedule(7);
        assert_eq!(s1, s2);
        assert!(s1.windows(2).all(|w| (w[0].0, w[0].1) <= (w[1].0, w[1].1)));
        "#,
    );
}
