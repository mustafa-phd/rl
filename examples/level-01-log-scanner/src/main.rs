use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// يُعيد إحصاءات السطر النصي: (عدد البايتات، عدد قيم Unicode `char`).
fn text_stats(line: &str) -> (usize, usize) {
    (line.len(), line.chars().count())
}

/// يقتطع أطول بادئة لا يتجاوز طولها بالبايتات `max_bytes` عند حدّ حرف UTF-8 آمن.
fn safe_prefix(s: &str, max_bytes: usize) -> &str {
    if max_bytes >= s.len() {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// يطبع موضع كل حرف بالبايت داخل السلسلة عبر `char_indices()`.
fn print_char_boundaries(s: &str) {
    println!("char_indices for \"{s}\":");
    for (byte_idx, ch) in s.char_indices() {
        println!("  byte[{byte_idx}] => '{ch}'");
    }
}

/// يتحقق من أن المقطع يمثّل اسمًا مفردًا آمنًا عبر `Path::components()` ويرفض المقاطع الفارغة والمطلقة و `..`.
fn validate_segment(segment: &str) -> Option<&OsStr> {
    if segment.is_empty() || segment.contains(['/', '\\']) {
        return None;
    }
    let mut components = Path::new(segment).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(part)), None) => Some(part),
        _ => None,
    }
}

/// يبني مسار ملف سجل آمن بعد التحقق من مقطعي `service` و `file_name` عبر `Path::components()`.
fn build_log_path(base: &Path, service: &str, file_name: &str) -> Option<PathBuf> {
    let service = validate_segment(service)?;
    let file_name = validate_segment(file_name)?;
    let mut path = base.to_path_buf();
    path.push(service);
    path.push(file_name);
    Some(path)
}

/// يفحص شريحة سطور سجل ويطبع إحصاءات UTF-8 وبادئة آمنة لكل سطر، ثم يعيد (مجموع البايتات، مجموع الأحرف).
fn scan_lines(lines: &[&str], max_preview_bytes: usize) -> (usize, usize) {
    let mut total_bytes = 0;
    let mut total_chars = 0;

    for (idx, line) in lines.iter().enumerate() {
        let (bytes, chars) = text_stats(line);
        let preview = safe_prefix(line, max_preview_bytes);
        total_bytes += bytes;
        total_chars += chars;
        println!("line[{idx}] bytes={bytes} chars={chars} preview=\"{preview}\"");
    }

    (total_bytes, total_chars)
}

fn main() {
    // 1. سطور سجل مملوكة ومستعارة تجمع العربية والإيموجي و ASCII
    let owned_alert = String::from("تنبيه: خطأ في الشبكة 🦀");
    let _ = dbg!(&owned_alert);

    let log_lines = [owned_alert.as_str(), "INFO ok", "سلام 🦀 Rust", "مَرحبا"];

    print_char_boundaries("ع🦀");

    let (total_bytes, total_chars) = scan_lines(&log_lines, 7);
    println!("totals: bytes={total_bytes} chars={total_chars}");

    // 2. التحقق من إحصاءات UTF-8 (العربي = 2 بايت، التشكيل = 2 بايت، الإيموجي = 4 بايتات)
    assert_eq!(text_stats("INFO ok"), (7, 7));
    assert_eq!(text_stats("سلام"), (8, 4));
    assert_eq!(text_stats("مَ"), (4, 2));
    assert_eq!(text_stats("ع🦀"), (6, 2));
    assert_eq!(total_bytes, 78);
    assert_eq!(total_chars, 46);

    // 3. التحقق من الاقتطاع الآمن عند حدود الحروف عبر is_char_boundary()
    assert_eq!(safe_prefix("", 4), "");
    assert_eq!(safe_prefix("سلام", 0), "");
    assert_eq!(safe_prefix("سلام", 1), "");
    assert_eq!(safe_prefix("سلام", 3), "س");
    assert_eq!(safe_prefix("سلام", 4), "سل");
    assert_eq!(safe_prefix("سلام", 10), "سلام");

    let mixed = "ع🦀!";
    assert!(mixed.is_char_boundary(0));
    assert!(!mixed.is_char_boundary(1));
    assert!(mixed.is_char_boundary(2));
    assert!(!mixed.is_char_boundary(5));
    assert!(mixed.is_char_boundary(6));
    assert_eq!(safe_prefix(mixed, 1), "");
    assert_eq!(safe_prefix(mixed, 2), "ع");
    assert_eq!(safe_prefix(mixed, 5), "ع");
    assert_eq!(safe_prefix(mixed, 6), "ع🦀");
    assert_eq!(safe_prefix(mixed, 7), "ع🦀!");

    // 4. بناء مسار آمن عبر التحقق من المقاطع بـ Path::components() وعرضه بـ Path::display()
    let base_dir = PathBuf::from("/var/log");
    let expected_path = base_dir.join("auth-svc").join("سجل-2026.log");
    let built_path =
        build_log_path(&base_dir, "auth-svc", "سجل-2026.log").expect("مقاطع مسار صالحة");
    assert_eq!(built_path, expected_path);
    assert!(build_log_path(&base_dir, "../etc", "passwd").is_none());
    println!("log_path={}", built_path.display());

    // 5. التحقق من بقاء السلسلة المملوكة صالحة بعد الاستعارة في dbg! و scan_lines
    assert_eq!(owned_alert.chars().count(), 22);
    println!("level-01-log-scanner: all checks passed.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_stats_counts_bytes_and_chars_for_empty_and_ascii() {
        assert_eq!(text_stats(""), (0, 0));
        assert_eq!(text_stats("INFO ok"), (7, 7));
        assert_eq!(text_stats("a"), (1, 1));
    }

    #[test]
    fn text_stats_counts_arabic_combining_diacritics_and_emoji() {
        // Arabic letters: 2 bytes per UTF-8 scalar value
        assert_eq!(text_stats("سلام"), (8, 4));
        // Combining diacritic (fatha U+064E): 2 bytes, counted as its own `char`
        assert_eq!(text_stats("مَ"), (4, 2));
        assert_eq!(text_stats("مَرحبا"), (12, 6));
        // 4-byte emoji and mixed Arabic + emoji
        assert_eq!(text_stats("🦀"), (4, 1));
        assert_eq!(text_stats("ع🦀"), (6, 2));
    }

    #[test]
    fn safe_prefix_handles_ascii_zero_and_usize_max() {
        assert_eq!(safe_prefix("", 0), "");
        assert_eq!(safe_prefix("", 4), "");
        assert_eq!(safe_prefix("", usize::MAX), "");

        assert_eq!(safe_prefix("INFO ok", 0), "");
        assert_eq!(safe_prefix("INFO ok", 4), "INFO");
        assert_eq!(safe_prefix("INFO ok", 7), "INFO ok");
        assert_eq!(safe_prefix("INFO ok", usize::MAX), "INFO ok");
    }

    #[test]
    fn safe_prefix_respects_arabic_utf8_boundaries() {
        let arabic = "سلام";
        assert_eq!(safe_prefix(arabic, 0), "");
        assert_eq!(safe_prefix(arabic, 1), "");
        assert_eq!(safe_prefix(arabic, 2), "س");
        assert_eq!(safe_prefix(arabic, 3), "س");
        assert_eq!(safe_prefix(arabic, 4), "سل");
        assert_eq!(safe_prefix(arabic, 7), "سلا");
        assert_eq!(safe_prefix(arabic, 8), "سلام");
        assert_eq!(safe_prefix(arabic, usize::MAX), "سلام");
    }

    #[test]
    fn safe_prefix_respects_emoji_utf8_boundaries() {
        let emoji_only = "🦀!";
        assert_eq!(safe_prefix(emoji_only, 0), "");
        assert_eq!(safe_prefix(emoji_only, 1), "");
        assert_eq!(safe_prefix(emoji_only, 2), "");
        assert_eq!(safe_prefix(emoji_only, 3), "");
        assert_eq!(safe_prefix(emoji_only, 4), "🦀");
        assert_eq!(safe_prefix(emoji_only, 5), "🦀!");

        let mixed = "ع🦀!";
        assert_eq!(safe_prefix(mixed, 0), "");
        assert_eq!(safe_prefix(mixed, 1), "");
        assert_eq!(safe_prefix(mixed, 2), "ع");
        assert_eq!(safe_prefix(mixed, 3), "ع");
        assert_eq!(safe_prefix(mixed, 5), "ع");
        assert_eq!(safe_prefix(mixed, 6), "ع🦀");
        assert_eq!(safe_prefix(mixed, 7), "ع🦀!");
        assert_eq!(safe_prefix(mixed, usize::MAX), "ع🦀!");
    }

    #[test]
    fn build_log_path_joins_absolute_relative_and_unicode_segments() {
        let abs_base = Path::new("/var/log");
        assert_eq!(
            build_log_path(abs_base, "auth-svc", "app.log"),
            Some(PathBuf::from("/var/log").join("auth-svc").join("app.log"))
        );

        let rel_base = Path::new("logs/dev");
        assert_eq!(
            build_log_path(rel_base, "scanner", "events.log"),
            Some(PathBuf::from("logs/dev").join("scanner").join("events.log"))
        );

        assert_eq!(
            build_log_path(abs_base, "خدمة-الأمن", "سجل-2026-🦀.log"),
            Some(
                PathBuf::from("/var/log")
                    .join("خدمة-الأمن")
                    .join("سجل-2026-🦀.log")
            )
        );
    }

    #[test]
    fn build_log_path_rejects_traversal_absolute_and_invalid_segments() {
        let base = Path::new("/var/log");

        // Empty segments
        assert_eq!(build_log_path(base, "", "app.log"), None);
        assert_eq!(build_log_path(base, "auth-svc", ""), None);

        // ParentDir traversal (single and multi-segment)
        assert_eq!(build_log_path(base, "..", "app.log"), None);
        assert_eq!(build_log_path(base, "auth-svc", ".."), None);
        assert_eq!(build_log_path(base, "../etc", "passwd"), None);
        assert_eq!(build_log_path(base, "auth-svc", "../../etc/passwd"), None);
        assert_eq!(build_log_path(base, "a/../b", "app.log"), None);

        // RootDir / absolute paths
        assert_eq!(build_log_path(base, "/etc", "passwd"), None);
        assert_eq!(build_log_path(base, "auth-svc", "/etc/passwd"), None);
        assert_eq!(build_log_path(base, "/", "app.log"), None);

        // CurDir and nested/trailing separators
        assert_eq!(build_log_path(base, ".", "app.log"), None);
        assert_eq!(build_log_path(base, "auth-svc", "."), None);
        assert_eq!(build_log_path(base, "nested/svc", "app.log"), None);
        assert_eq!(build_log_path(base, "auth-svc", "sub/app.log"), None);
        assert_eq!(build_log_path(base, "auth-svc/", "app.log"), None);
        assert_eq!(build_log_path(base, r"C:\Windows", "app.log"), None);
    }

    #[test]
    fn scan_lines_handles_empty_slice() {
        assert_eq!(scan_lines(&[], 0), (0, 0));
        assert_eq!(scan_lines(&[], 8), (0, 0));
        assert_eq!(scan_lines(&[], usize::MAX), (0, 0));
    }

    #[test]
    fn scan_lines_aggregates_mixed_lines_across_preview_limits() {
        let lines = ["INFO ok", "سلام 🦀 Rust", "مَرحبا", ""];
        let expected = (37, 24);

        for max_preview_bytes in [0, 1, 3, 7, 16, usize::MAX] {
            assert_eq!(scan_lines(&lines, max_preview_bytes), expected);
        }
    }
}
