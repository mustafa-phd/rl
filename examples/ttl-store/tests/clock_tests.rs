#![cfg(test)]
use std::error::Error;
use std::time::{Duration, UNIX_EPOCH};

use rl_test_utils::assert_send_sync;
use ttl_store::{
    AtomicMonotonicWatermark, CheckedMonotonicCounter, Clock, ClockError, FailingClock, FixedClock,
    FutureDeadline, MonotonicWatermark, SystemClock, TickClock, current_unix_secs,
    system_time_to_unix_secs,
};

fn read_from_clock(clock: &dyn Clock) -> Result<u64, ClockError> {
    clock.now_unix_secs()
}

fn read_from_generic_clock<C: Clock>(clock: C) -> Result<u64, ClockError> {
    clock.now_unix_secs()
}

#[test]
fn current_unix_secs_and_system_clock_work_without_optional_features() {
    let now = current_unix_secs().expect("system wall clock must be available");
    assert!(now > 0);

    let via_dyn = read_from_clock(&SystemClock).expect("dyn Clock SystemClock must succeed");
    assert!(via_dyn >= now);

    let via_generic =
        read_from_generic_clock(SystemClock).expect("SystemClock must implement Clock");
    assert!(via_generic >= now);
}

#[test]
fn system_time_to_unix_secs_fails_closed_before_unix_epoch() {
    assert_eq!(system_time_to_unix_secs(UNIX_EPOCH), Ok(0));

    let post_epoch = UNIX_EPOCH + Duration::from_secs(1_700_000_500);
    assert_eq!(system_time_to_unix_secs(post_epoch), Ok(1_700_000_500));

    if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(1)) {
        assert_eq!(
            system_time_to_unix_secs(pre_epoch),
            Err(ClockError::BeforeUnixEpoch)
        );
    }
}

#[test]
fn fixed_clock_supports_deterministic_time_progression_and_saturation() {
    let clock = FixedClock::new(1_700_000_000);
    assert_eq!(read_from_clock(&clock), Ok(1_700_000_000));
    assert_eq!(read_from_generic_clock(&clock), Ok(1_700_000_000));

    assert_eq!(clock.advance(120), 1_700_000_120);
    assert_eq!(clock.now_unix_secs(), Ok(1_700_000_120));

    clock.set(u64::MAX - 1);
    assert_eq!(clock.advance(5), u64::MAX);
    assert_eq!(clock.now_unix_secs(), Ok(u64::MAX));
}

#[test]
fn failing_clock_propagates_fail_closed_clock_errors() {
    let before_epoch = FailingClock::before_unix_epoch();
    assert_eq!(
        read_from_clock(&before_epoch),
        Err(ClockError::BeforeUnixEpoch)
    );

    let unavailable = FailingClock::unavailable();
    assert_eq!(read_from_clock(&unavailable), Err(ClockError::Unavailable));

    let err: &dyn Error = &ClockError::BeforeUnixEpoch;
    assert!(err.to_string().contains("Unix epoch"));
}

#[test]
fn monotonic_watermark_enforces_non_decreasing_time_and_checked_deadlines() {
    let mut wm = MonotonicWatermark::new();
    assert_eq!(wm.current(), None);
    assert_eq!(
        wm.try_expires_at_unix(0),
        Ok(FutureDeadline::after(0, 1).unwrap())
    );

    assert_eq!(wm.observe(1_000), 1_000);
    assert_eq!(wm.current(), Some(1_000));
    assert_eq!(wm.observe(900), 1_000);
    assert_eq!(wm.observe(1_050), 1_050);

    // Rolled-back timestamp derives both watermark and FutureDeadline from 1_050.
    assert_eq!(
        wm.try_observe_with_ttl(800, 30),
        Ok((1_050, FutureDeadline::after(1_050, 30).unwrap()))
    );
    assert_eq!(
        wm.try_observe_with_ttl(800, 0),
        Ok((1_050, FutureDeadline::after(1_050, 1).unwrap()))
    );
    assert_eq!(
        wm.try_expires_at_unix(15),
        Ok(FutureDeadline::after(1_050, 15).unwrap())
    );

    let mut near_max = MonotonicWatermark::with_initial(u64::MAX - 2);
    assert_eq!(
        near_max.try_observe_with_ttl(10, 10),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(near_max.current(), Some(u64::MAX - 2));
    assert_eq!(
        near_max.try_observe_with_ttl(u64::MAX, 5),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(near_max.current(), Some(u64::MAX - 2));
}

#[test]
fn monotonic_watermark_checked_deadlines_fail_closed_on_overflow() {
    let mut wm = MonotonicWatermark::with_initial(1_000);
    assert_eq!(
        wm.try_expires_at_unix(60),
        FutureDeadline::after(1_000, 60).ok_or(ClockError::ClockOverflow)
    );
    assert_eq!(
        wm.try_observe_with_ttl(900, 30),
        Ok((1_000, FutureDeadline::after(1_000, 30).unwrap()))
    );

    let mut near_max = MonotonicWatermark::with_initial(u64::MAX - 5);
    assert_eq!(
        near_max.try_expires_at_unix(10),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(
        near_max.try_observe_with_ttl(u64::MAX, 1),
        Err(ClockError::ClockOverflow)
    );
    assert!(ClockError::ClockOverflow.to_string().contains("u64::MAX"));
}

#[test]
fn atomic_monotonic_watermark_advances_through_shared_ref_and_fails_closed_on_overflow() {
    assert_send_sync::<AtomicMonotonicWatermark>();

    let wm = AtomicMonotonicWatermark::new();
    assert_eq!(wm.current(), None);
    assert_eq!(wm.effective_now(500), 500);
    assert_eq!(wm.observe(1_000), 1_000);
    assert_eq!(wm.current(), Some(1_000));
    assert_eq!(wm.observe(900), 1_000);
    assert_eq!(wm.effective_now(800), 1_000);
    assert_eq!(
        wm.try_observe_with_ttl(850, 60),
        Ok((1_000, FutureDeadline::after(1_000, 60).unwrap()))
    );

    let near_max = AtomicMonotonicWatermark::with_initial(u64::MAX - 2);
    assert_eq!(
        near_max.try_expires_at_unix(5),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(
        near_max.try_observe_with_ttl(u64::MAX, 1),
        Err(ClockError::ClockOverflow)
    );
}

#[test]
fn try_observe_with_horizon_guards_monotonic_and_atomic_watermarks() {
    let mut wm = MonotonicWatermark::with_initial(1_000);
    assert_eq!(
        wm.try_observe_with_horizon(u64::MAX, 0),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(
        wm.try_observe_with_horizon(u64::MAX - 59, 60),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(wm.current(), Some(1_000));
    assert_eq!(
        wm.try_observe_with_horizon(u64::MAX - 60, 60),
        Ok(u64::MAX - 60)
    );
    assert_eq!(wm.current(), Some(u64::MAX - 60));

    let atomic = AtomicMonotonicWatermark::with_initial(2_000);
    assert_eq!(
        atomic.try_observe_with_horizon(u64::MAX, 0),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(
        atomic.try_observe_with_horizon(u64::MAX - 29, 30),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(atomic.current(), Some(2_000));
    assert_eq!(
        atomic.try_observe_with_horizon(u64::MAX - 30, 30),
        Ok(u64::MAX - 30)
    );
    assert_eq!(atomic.current(), Some(u64::MAX - 30));
}

#[test]
fn tick_clock_supports_infallible_monotonic_reads_and_references() {
    struct SimpleTickClock(u64);

    impl TickClock for SimpleTickClock {
        fn now(&self) -> u64 {
            self.0
        }
    }

    fn read_ticks(clock: &impl TickClock) -> u64 {
        clock.now()
    }

    let clock = SimpleTickClock(42);
    assert_eq!(clock.now(), 42);
    assert_eq!(read_ticks(&clock), 42);
    let clock_ref = &clock;
    assert_eq!(read_ticks(&clock_ref), 42);
}

#[test]
fn horizon_validated_staging_and_commit_prevent_watermark_poisoning() {
    let mut wm = MonotonicWatermark::with_initial(1_000);
    assert_eq!(
        wm.try_stage_with_horizon(u64::MAX, 1).unwrap_err(),
        ClockError::ClockOverflow
    );
    assert_eq!(
        wm.try_stage_with_horizon(u64::MAX - 59, 60).unwrap_err(),
        ClockError::ClockOverflow
    );
    assert_eq!(wm.current(), Some(1_000));

    let guard = wm.try_stage_with_horizon(1_200, 1).unwrap();
    assert_eq!(guard.effective_now(), 1_200);
    drop(guard);
    assert_eq!(wm.current(), Some(1_000));

    assert_eq!(
        wm.stage(u64::MAX).try_commit_with_horizon(1),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(wm.current(), Some(1_000));
    assert_eq!(wm.stage(1_250).try_commit_with_horizon(1), Ok(1_250));
    assert_eq!(wm.current(), Some(1_250));

    let atomic = AtomicMonotonicWatermark::with_initial(2_000);
    assert_eq!(
        atomic.try_stage_with_horizon(u64::MAX, 0).unwrap_err(),
        ClockError::ClockOverflow
    );
    assert_eq!(
        atomic
            .try_stage_with_horizon(u64::MAX - 29, 30)
            .unwrap_err(),
        ClockError::ClockOverflow
    );
    assert_eq!(atomic.current(), Some(2_000));

    assert_eq!(
        atomic.stage(u64::MAX).try_commit_with_horizon(1),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(atomic.current(), Some(2_000));
    assert_eq!(
        atomic.try_stage_with_horizon(2_500, 60).unwrap().commit(),
        2_500
    );
    assert_eq!(atomic.current(), Some(2_500));
}

#[test]
fn checked_monotonic_counter_advances_and_fails_closed_at_u64_max() {
    let mut counter = CheckedMonotonicCounter::new(1);
    assert_eq!(counter.current(), 1);
    assert_eq!(counter.try_next(), Ok(1));
    assert_eq!(counter.try_next(), Ok(2));
    assert_eq!(counter.current(), 3);

    let mut near_max = CheckedMonotonicCounter::new(u64::MAX - 1);
    assert_eq!(near_max.try_next(), Ok(u64::MAX - 1));
    assert_eq!(near_max.current(), u64::MAX);
    assert_eq!(near_max.try_next(), Err(ClockError::ClockOverflow));
    assert_eq!(near_max.current(), u64::MAX);
    assert_eq!(near_max.try_next(), Err(ClockError::ClockOverflow));
}

#[test]
fn checked_monotonic_counter_peek_watermark_and_batch_boundaries() {
    let mut counter = CheckedMonotonicCounter::new(0);
    assert_eq!(counter.try_peek_next(), Ok(1));
    assert_eq!(counter.current(), 0);
    assert_eq!(counter.try_increment(), Ok(1));
    assert_eq!(counter.current(), 1);

    assert_eq!(counter.advance_past(5), 5);
    assert_eq!(counter.advance_past(3), 5);
    assert_eq!(counter.current(), 5);

    assert!(counter.try_peek_batch(0).expect("zero batch").is_empty());
    assert_eq!(counter.try_peek_batch(3), Ok(6..=8));
    assert_eq!(counter.current(), 5);
    assert_eq!(counter.try_reserve_batch(3), Ok(6..=8));
    assert_eq!(counter.current(), 8);

    let mut near_max = CheckedMonotonicCounter::new(u64::MAX - 2);
    assert_eq!(near_max.try_peek_batch(3), Err(ClockError::ClockOverflow));
    assert_eq!(
        near_max.try_reserve_batch(3),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(near_max.current(), u64::MAX - 2);

    assert_eq!(near_max.try_peek_batch(2), Ok((u64::MAX - 1)..=u64::MAX));
    assert_eq!(near_max.try_reserve_batch(2), Ok((u64::MAX - 1)..=u64::MAX));
    assert_eq!(near_max.current(), u64::MAX);
    assert_eq!(near_max.try_peek_next(), Err(ClockError::ClockOverflow));
    assert_eq!(near_max.try_increment(), Err(ClockError::ClockOverflow));
    assert_eq!(near_max.try_peek_batch(1), Err(ClockError::ClockOverflow));
    assert_eq!(
        near_max.try_reserve_batch(1),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(near_max.current(), u64::MAX);
}

#[test]
fn tick_clock_try_deadline_after_fails_closed_at_u64_max() {
    struct ManualTick(u64);
    impl ttl_store::TickClock for ManualTick {
        fn now(&self) -> u64 {
            self.0
        }
    }

    let ok_clock = ManualTick(u64::MAX - 1);
    assert_eq!(
        ok_clock.try_deadline_after(1).map(FutureDeadline::as_ticks),
        Ok(u64::MAX)
    );
    assert_eq!(
        ok_clock.try_deadline_after(2),
        Err(ClockError::ClockOverflow)
    );
    assert_eq!(
        ok_clock.try_deadline_after(0),
        Err(ClockError::ClockOverflow)
    );

    let max_clock = ManualTick(u64::MAX);
    assert_eq!(
        max_clock.try_deadline_after(1),
        Err(ClockError::ClockOverflow)
    );
}
