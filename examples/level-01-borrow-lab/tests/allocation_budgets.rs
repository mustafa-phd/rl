#![forbid(unsafe_code)]

use std::borrow::Cow;

use level_01_borrow_lab::normalize::{is_sensitive_key, redact_token};
use level_01_borrow_lab::parser::{Level, ParserCursor, parse_event_line};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn level_01_borrow_lab_zero_allocation_budgets() {
    let sensitive = ALLOC.assert_zero_allocs("is_sensitive_key", || is_sensitive_key("api_key"));
    assert!(sensitive);

    let clean = ALLOC.assert_zero_allocs("redact_token(clean)", || redact_token("user=alice"));
    assert!(matches!(clean, Cow::Borrowed("user=alice")));

    let first = ALLOC.assert_zero_allocs("ParserCursor::take_until", || {
        let mut cursor = ParserCursor::new("INFO|auth|user=alice");
        cursor.take_until('|')
    });
    assert_eq!(first, Some("INFO"));

    let parsed = ALLOC
        .assert_zero_allocs("parse_event_line(valid borrowed EventView)", || {
            parse_event_line(1, "2026-01-01T00:00:00Z | INFO | auth | user=alice")
        })
        .expect("valid event line must parse with zero allocations");
    assert_eq!(parsed.level, Level::Info);
    assert_eq!(parsed.service, "auth");
}
