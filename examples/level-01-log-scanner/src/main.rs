use std::path::{Path, PathBuf};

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

/// يبني مسار ملف سجل آمن عبر `PathBuf::join` دون تحويل خساري أو افتراض UTF-8.
fn build_log_path(base: &Path, service: &str, file_name: &str) -> PathBuf {
    base.join(service).join(file_name)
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

    // 4. بناء مسار آمن عبر PathBuf::join وعرضه بـ Path::display()
    let base_dir = PathBuf::from("/var/log");
    let expected_path = base_dir.join("auth-svc").join("سجل-2026.log");
    let built_path = build_log_path(&base_dir, "auth-svc", "سجل-2026.log");
    assert_eq!(built_path, expected_path);
    println!("log_path={}", built_path.display());

    // 5. التحقق من بقاء السلسلة المملوكة صالحة بعد الاستعارة في dbg! و scan_lines
    assert_eq!(owned_alert.chars().count(), 22);
    println!("level-01-log-scanner: all checks passed.");
}
