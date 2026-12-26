#![forbid(unsafe_code)]

use std::io::{self, ErrorKind};

use level_03_core_lib::{
    Clock, ConfigError, filter_lines_bounded, is_expired, parse_port, percent,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

#[test]
fn level_03_core_lib_zero_allocation_budgets() {
    let port_ok = ALLOC.assert_zero_allocs("parse_port(valid)", || parse_port("8080"));
    assert!(matches!(port_ok, Ok(8080)));

    let port_err = ALLOC.assert_zero_allocs("parse_port(out-of-range)", || parse_port("0"));
    assert!(matches!(port_err, Err(ConfigError::OutOfRange(0))));

    let pct = ALLOC.assert_zero_allocs("percent", || percent(25, 100));
    assert_eq!(pct, Some(25));

    let clock = FixedClock(1_750_000_100);
    let expired = ALLOC.assert_zero_allocs("is_expired", || is_expired(1_750_000_000, &clock));
    assert!(expired);

    let oversized = ALLOC
        .assert_zero_allocs("filter_lines_bounded(oversized line)", || {
            filter_lines_bounded(b"123456\n".as_slice(), io::sink(), "123", 5)
        })
        .unwrap_err();
    assert_eq!(oversized.kind(), ErrorKind::InvalidData);
}
