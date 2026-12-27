#![forbid(unsafe_code)]

use std::borrow::Cow;

use level_01_borrow_lab::error::{MAX_UNKNOWN_LEVEL_BYTES, ParseErrorKind, SanitizedLevelToken};
use level_01_borrow_lab::normalize::{is_sensitive_key, redact_token};
use level_01_borrow_lab::parser::{Level, ParserCursor, parse_event_line};
use rl_alloc_counter::CountingAllocator;
use rl_test_utils::assert_copy;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn level_01_borrow_lab_zero_allocation_budgets() {
    assert_copy::<SanitizedLevelToken>();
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

    // 1. Benign UnknownLevel rejection
    let benign_err = ALLOC
        .assert_zero_allocs("parse_event_line(UnknownLevel benign)", || {
            parse_event_line(2, "2026-01-01T00:00:00Z|TRACE|auth|msg")
        })
        .expect_err("unknown level must fail");
    let ParseErrorKind::UnknownLevel(benign_token) = benign_err.kind else {
        panic!("expected UnknownLevel, got {:?}", benign_err.kind);
    };
    let copied_token: SanitizedLevelToken = benign_token;
    assert_eq!(copied_token.as_str(), "TRACE");
    assert_eq!(benign_token.as_str(), "TRACE");

    // 2. Oversized UnknownLevel rejection (4096-byte token pre-built outside budget)
    let huge_line = format!("2026-01-01T00:00:00Z|{}|auth|msg", "X".repeat(4096));
    let huge_err = ALLOC
        .assert_zero_allocs("parse_event_line(UnknownLevel oversized)", || {
            parse_event_line(3, &huge_line)
        })
        .expect_err("oversized level must fail");
    let ParseErrorKind::UnknownLevel(huge_token) = huge_err.kind else {
        panic!("expected UnknownLevel, got {:?}", huge_err.kind);
    };
    assert_eq!(huge_token.as_str().len(), MAX_UNKNOWN_LEVEL_BYTES);

    // 3. Multi-byte UTF-8 UnknownLevel rejection
    let utf8_line = "2026-01-01T00:00:00Z|مستوى_طويل_جدًا_🦀🦀🦀🦀🦀🦀🦀🦀|auth|msg";
    let utf8_err = ALLOC
        .assert_zero_allocs("parse_event_line(UnknownLevel multi-byte UTF-8)", || {
            parse_event_line(4, utf8_line)
        })
        .expect_err("utf8 unknown level must fail");
    let ParseErrorKind::UnknownLevel(utf8_token) = utf8_err.kind else {
        panic!("expected UnknownLevel, got {:?}", utf8_err.kind);
    };
    assert!(utf8_token.as_str().len() <= MAX_UNKNOWN_LEVEL_BYTES);
    assert!(!utf8_token.as_str().is_empty());

    // 4. Control-character stripping UnknownLevel rejection
    let ctrl_line = "2026-01-01T00:00:00Z|BAD\x1b[31m\r\n\0\x07LVL|auth|msg";
    let ctrl_err = ALLOC
        .assert_zero_allocs("parse_event_line(UnknownLevel control chars)", || {
            parse_event_line(5, ctrl_line)
        })
        .expect_err("control char level must fail");
    let ParseErrorKind::UnknownLevel(ctrl_token) = ctrl_err.kind else {
        panic!("expected UnknownLevel, got {:?}", ctrl_err.kind);
    };
    assert_eq!(ctrl_token.as_str(), "BAD[31mLVL");

    // 5. Direct secret-bearing UnknownLevel rejection
    let secret_line = "2026-01-01T00:00:00Z|token=super_secret_999|auth|msg";
    let secret_err = ALLOC
        .assert_zero_allocs("parse_event_line(UnknownLevel secret)", || {
            parse_event_line(6, secret_line)
        })
        .expect_err("secret level must fail");
    let ParseErrorKind::UnknownLevel(secret_token) = secret_err.kind else {
        panic!("expected UnknownLevel, got {:?}", secret_err.kind);
    };
    assert_eq!(secret_token.as_str(), "token=[REDACTED]");

    // 6. Control-character secret-smuggling UnknownLevel rejection (two-pass stack redaction)
    let smuggled_line = "2026-01-01T00:00:00Z|tok\0en=smuggled_secret_42|auth|msg";
    let smuggled_err = ALLOC
        .assert_zero_allocs("parse_event_line(UnknownLevel secret smuggling)", || {
            parse_event_line(7, smuggled_line)
        })
        .expect_err("smuggled secret level must fail");
    let ParseErrorKind::UnknownLevel(smuggled_token) = smuggled_err.kind else {
        panic!("expected UnknownLevel, got {:?}", smuggled_err.kind);
    };
    assert_eq!(smuggled_token.as_str(), "token=[REDACTED]");
}
