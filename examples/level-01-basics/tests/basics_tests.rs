#![cfg(test)]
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
        (true, "role", "engineer=lead")
    );
    assert_eq!(split_key_value("=missing"), (false, "", ""));
    assert_eq!(split_key_value("no_equals"), (false, "", ""));

    let mut cursor = "INFO|auth|ok";
    assert_eq!(take_field(&mut cursor, '|'), "INFO");
    assert_eq!(take_field(&mut cursor, '|'), "auth");
    assert_eq!(take_field(&mut cursor, '|'), "ok");
    assert_eq!(cursor, "");
}

#[test]
fn safe_join_segment_blocks_traversal_and_simple_redact_writes_into_buffer() {
    assert_eq!(
        safe_join_segment(Path::new("/var/log"), "app.log"),
        (true, PathBuf::from("/var/log/app.log"))
    );
    assert!(!safe_join_segment(Path::new("/var/log"), "").0);
    assert!(!safe_join_segment(Path::new("/var/log"), "..").0);
    assert!(!safe_join_segment(Path::new("/var/log"), "a/b.log").0);
    assert!(!safe_join_segment(Path::new("/var/log"), r"a\b.log").0);

    let mut clean_buf = String::new();
    assert!(!simple_redact_kv("user=alice", &mut clean_buf));
    assert_eq!(clean_buf, "user=alice");

    let mut masked_buf = String::new();
    assert!(simple_redact_kv("SECRET=xyz", &mut masked_buf));
    assert_eq!(masked_buf, "SECRET=[REDACTED]");
}
