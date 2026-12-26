use std::borrow::Cow;
use std::path::{Path, PathBuf};

use level_01_basics::{
    longest_slice, safe_join_segment, safe_utf8_prefix, simple_redact_kv, split_key_value,
    take_field,
};

#[test]
fn longest_slice_and_safe_utf8_prefix_work_on_multibyte_text() {
    assert_eq!(longest_slice("rust", "systems"), "systems");
    assert_eq!(longest_slice("same", "size"), "same");
    assert_eq!(safe_utf8_prefix("مرحبا🦀", 0), "");
    assert_eq!(safe_utf8_prefix("مرحبا🦀", 1), "");
    assert_eq!(safe_utf8_prefix("مرحبا🦀", 5), "مر");
    assert_eq!(safe_utf8_prefix("مرحبا🦀", 12), "مرحبا");
    assert_eq!(safe_utf8_prefix("مرحبا🦀", 14), "مرحبا🦀");
}

#[test]
fn split_key_value_and_take_field_are_zero_copy() {
    assert_eq!(
        split_key_value("  role = engineer=lead "),
        Some(("role", "engineer=lead"))
    );
    assert_eq!(split_key_value("=missing"), None);
    assert_eq!(split_key_value("no_equals"), None);

    let mut cursor = "INFO|auth|ok";
    assert_eq!(take_field(&mut cursor, '|'), "INFO");
    assert_eq!(take_field(&mut cursor, '|'), "auth");
    assert_eq!(take_field(&mut cursor, '|'), "ok");
    assert_eq!(cursor, "");
}

#[test]
fn safe_join_segment_blocks_traversal_and_simple_redact_uses_cow() {
    assert_eq!(
        safe_join_segment(Path::new("/var/log"), "app.log"),
        Some(PathBuf::from("/var/log/app.log"))
    );
    assert_eq!(safe_join_segment(Path::new("/var/log"), ""), None);
    assert_eq!(safe_join_segment(Path::new("/var/log"), ".."), None);
    assert_eq!(safe_join_segment(Path::new("/var/log"), "a/b.log"), None);
    assert_eq!(safe_join_segment(Path::new("/var/log"), r"a\b.log"), None);

    assert!(matches!(
        simple_redact_kv("user=alice"),
        Cow::Borrowed("user=alice")
    ));
    let masked = simple_redact_kv("SECRET=xyz");
    assert!(matches!(masked, Cow::Owned(_)));
    assert_eq!(masked, "SECRET=[REDACTED]");
}
