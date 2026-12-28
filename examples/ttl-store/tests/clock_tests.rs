use std::error::Error;
use std::time::{Duration, UNIX_EPOCH};

use ttl_store::{
    Clock, ClockError, FailingClock, FixedClock, MonotonicWatermark, SystemClock,
    current_unix_secs, system_time_to_unix_secs,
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
fn monotonic_watermark_enforces_non_decreasing_time_and_saturating_deadlines() {
    let mut wm = MonotonicWatermark::new();
    assert_eq!(wm.current(), None);
    assert_eq!(wm.expires_at_unix(0), 1);

    assert_eq!(wm.observe(1_000), 1_000);
    assert_eq!(wm.current(), Some(1_000));
    assert_eq!(wm.observe(900), 1_000);
    assert_eq!(wm.observe(1_050), 1_050);

    // Rolled-back timestamp derives both watermark and expires_at_unix from 1_050.
    assert_eq!(wm.observe_with_ttl(800, 30), (1_050, 1_080));
    assert_eq!(wm.observe_with_ttl(800, 0), (1_050, 1_051));
    assert_eq!(wm.expires_at_unix(15), 1_065);

    let mut saturated = MonotonicWatermark::with_initial(u64::MAX - 2);
    assert_eq!(saturated.observe_with_ttl(10, 10), (u64::MAX - 2, u64::MAX));
    assert_eq!(
        saturated.observe_with_ttl(u64::MAX, 5),
        (u64::MAX, u64::MAX)
    );
}
