use super::*;
use crate::error::MAX_UNKNOWN_LEVEL_BYTES;

#[test]
fn unknown_level_bounds_oversized_and_multibyte_tokens() {
    let huge = "X".repeat(4096);
    let line = format!("2026-12-21T10:00Z|{huge}|auth|msg");
    let err = parse_event_line(7, &line).expect_err("oversized level must fail");
    let ParseErrorKind::UnknownLevel(token) = &err.kind else {
        panic!("expected UnknownLevel, got {:?}", err.kind);
    };
    assert_eq!(token.as_str().len(), MAX_UNKNOWN_LEVEL_BYTES);
    assert!(err.to_string().contains(token.as_str()));

    let arabic_emoji = "مستوى_طويل_جدًا_🦀🦀🦀🦀🦀🦀🦀🦀";
    let utf8_line = format!("2026-12-21T10:00Z|{arabic_emoji}|auth|msg");
    let utf8_err = parse_event_line(8, &utf8_line).expect_err("unknown utf8 level must fail");
    let ParseErrorKind::UnknownLevel(utf8_token) = &utf8_err.kind else {
        panic!("expected UnknownLevel, got {:?}", utf8_err.kind);
    };
    assert!(utf8_token.as_str().len() <= MAX_UNKNOWN_LEVEL_BYTES);
    assert!(!utf8_token.as_str().is_empty());
}

#[test]
fn unknown_level_redacts_secrets_and_strips_control_characters() {
    let secret_line = "2026-12-21T10:00Z|token=super_secret_999|auth|msg";
    let secret_err = parse_event_line(9, secret_line).expect_err("secret level must fail");
    let rendered = secret_err.to_string();
    assert!(!rendered.contains("super_secret_999"));
    assert!(rendered.contains("token=[REDACTED]"));

    let ctrl_line = "2026-12-21T10:00Z|BAD\x1b[31m\r\n\0\x07LVL|auth|msg";
    let ctrl_err = parse_event_line(10, ctrl_line).expect_err("control level must fail");
    let ParseErrorKind::UnknownLevel(ctrl_token) = &ctrl_err.kind else {
        panic!("expected UnknownLevel, got {:?}", ctrl_err.kind);
    };
    assert!(!ctrl_token.as_str().chars().any(char::is_control));
    assert_eq!(ctrl_token.as_str(), "BAD[31mLVL");
    assert!(!ctrl_err.to_string().chars().any(char::is_control));

    // منع تهريب الأسرار عبر حشر حرف تحكم داخل اسم المفتاح
    let smuggled_line = "2026-12-21T10:00Z|tok\0en=smuggled_secret_42|auth|msg";
    let smuggled_err =
        parse_event_line(11, smuggled_line).expect_err("smuggled secret level must fail");
    let smuggled_rendered = smuggled_err.to_string();
    assert!(!smuggled_rendered.contains("smuggled_secret_42"));
    assert!(smuggled_rendered.contains("token=[REDACTED]"));
    assert!(!smuggled_rendered.chars().any(char::is_control));
}
