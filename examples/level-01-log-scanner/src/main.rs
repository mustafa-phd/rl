#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const DEFAULT_PREVIEW_BYTES: usize = 32;

/// ملخص فحص ملف سجل حقيقي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScanSummary {
    line_count: usize,
    total_bytes: usize,
    total_chars: usize,
}

/// أوامر سطر الأوامر المدعومة.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Demo,
    Help,
    ScanFile {
        path: PathBuf,
        max_preview_bytes: usize,
    },
}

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

/// يقرأ ملف سجل حقيقيًا من القرص ويفحص سطوره بحدود `UTF-8` آمنة.
fn scan_file(path: &Path, max_preview_bytes: usize) -> Result<ScanSummary, io::Error> {
    let content = fs::read_to_string(path)?;
    let lines: Vec<&str> = content.lines().collect();
    let (total_bytes, total_chars) = scan_lines(&lines, max_preview_bytes);
    Ok(ScanSummary {
        line_count: lines.len(),
        total_bytes,
        total_chars,
    })
}

/// يحلّل وسائط سطر الأوامر (بدون اسم البرنامج) إلى أمر تشغيل واضح دون `unwrap()`.
fn parse_cli_args<I>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(CliCommand::Demo);
    };

    if first == "-h" || first == "--help" {
        return Ok(CliCommand::Help);
    }

    let mut base: Option<PathBuf> = None;
    let mut service: Option<String> = None;
    let mut file_name: Option<String> = None;
    let mut positional: Option<PathBuf> = None;
    let mut max_preview_bytes: Option<usize> = None;

    let mut current = Some(first);
    while let Some(arg) = current {
        if let Some(flag) = arg.to_str() {
            match flag {
                "--base" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "الخيار --base يتطلب مسار مجلد أساسي".to_string())?;
                    base = Some(PathBuf::from(val));
                }
                "--service" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "الخيار --service يتطلب اسم خدمة".to_string())?;
                    let val_str = val
                        .into_string()
                        .map_err(|_| "قيمة --service يجب أن تكون نص UTF-8 صالحًا".to_string())?;
                    service = Some(val_str);
                }
                "--file" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "الخيار --file يتطلب اسم ملف".to_string())?;
                    let val_str = val
                        .into_string()
                        .map_err(|_| "قيمة --file يجب أن تكون نص UTF-8 صالحًا".to_string())?;
                    file_name = Some(val_str);
                }
                "--max-preview" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "الخيار --max-preview يتطلب عدد بايتات".to_string())?;
                    let val_str = val
                        .into_string()
                        .map_err(|_| "قيمة --max-preview يجب أن تكون عددًا صحيحًا".to_string())?;
                    let parsed = val_str
                        .parse::<usize>()
                        .map_err(|_| format!("قيمة --max-preview غير صالحة: {val_str}"))?;
                    max_preview_bytes = Some(parsed);
                }
                "-h" | "--help" => return Ok(CliCommand::Help),
                other if other.starts_with('-') => {
                    return Err(format!("خيار غير معروف: {other}"));
                }
                _ => {
                    if positional.is_some() {
                        return Err(format!("وسيط مسار إضافي غير متوقع: {flag}"));
                    }
                    positional = Some(PathBuf::from(arg));
                }
            }
        } else {
            if positional.is_some() {
                return Err("وسيط مسار إضافي غير متوقع".to_string());
            }
            positional = Some(PathBuf::from(arg));
        }
        current = iter.next();
    }

    let has_safe_flags = base.is_some() || service.is_some() || file_name.is_some();
    if has_safe_flags && positional.is_some() {
        return Err("لا يمكن الجمع بين مسار موضعي وخيارات --base/--service/--file".to_string());
    }

    if has_safe_flags {
        let base_dir = base.ok_or_else(|| "الخيار --base مطلوب مع --service/--file".to_string())?;
        let svc = service.ok_or_else(|| "الخيار --service مطلوب مع --base/--file".to_string())?;
        let fname =
            file_name.ok_or_else(|| "الخيار --file مطلوب مع --base/--service".to_string())?;
        let safe_path = build_log_path(&base_dir, &svc, &fname).ok_or_else(|| {
            format!(
                "تم رفض المسار غير الآمن: service=\"{svc}\" file=\"{fname}\" (تحقق Path::components())"
            )
        })?;
        return Ok(CliCommand::ScanFile {
            path: safe_path,
            max_preview_bytes: max_preview_bytes.unwrap_or(DEFAULT_PREVIEW_BYTES),
        });
    }

    match positional {
        Some(path) => Ok(CliCommand::ScanFile {
            path,
            max_preview_bytes: max_preview_bytes.unwrap_or(DEFAULT_PREVIEW_BYTES),
        }),
        None if max_preview_bytes.is_some() => Err(
            "الخيار --max-preview يتطلب تحديد مسار ملف أو خيارات --base/--service/--file"
                .to_string(),
        ),
        None => Ok(CliCommand::Demo),
    }
}

fn print_usage() {
    println!(
        "الاستخدام:\n  level-01-log-scanner                      (تشغيل العرض التوضيحي المدمج)\n  level-01-log-scanner <path> [--max-preview <bytes>]\n  level-01-log-scanner --base <dir> --service <svc> --file <name> [--max-preview <bytes>]"
    );
}

fn run_demo() {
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

fn main() -> ExitCode {
    match parse_cli_args(std::env::args_os().skip(1)) {
        Ok(CliCommand::Demo) => {
            run_demo();
            ExitCode::SUCCESS
        }
        Ok(CliCommand::Help) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(CliCommand::ScanFile {
            path,
            max_preview_bytes,
        }) => match scan_file(&path, max_preview_bytes) {
            Ok(summary) => {
                println!(
                    "scanned={} lines={} bytes={} chars={}",
                    path.display(),
                    summary.line_count,
                    summary.total_bytes,
                    summary.total_chars
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("خطأ في قراءة ملف السجل '{}': {err}", path.display());
                ExitCode::FAILURE
            }
        },
        Err(msg) => {
            eprintln!("خطأ في وسائط التشغيل: {msg}");
            eprintln!("استخدم --help لعرض الصيغة الصحيحة.");
            ExitCode::FAILURE
        }
    }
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

    #[test]
    fn scan_file_reads_real_temp_file_and_cleans_up() {
        let unique = format!(
            "level_01_log_scanner_test_{}_{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let path = std::env::temp_dir().join(unique);
        let payload = "INFO ok\nسلام 🦀 Rust\nمَرحبا\n";
        fs::write(&path, payload).expect("كتابة ملف الاختبار المؤقت");

        let result = scan_file(&path, 7);
        let _ = fs::remove_file(&path);

        let summary = result.expect("يجب أن ينجح فحص الملف المؤقت");
        assert_eq!(
            summary,
            ScanSummary {
                line_count: 3,
                total_bytes: 37,
                total_chars: 24,
            }
        );
    }

    #[test]
    fn scan_file_returns_not_found_for_missing_file() {
        let missing = std::env::temp_dir().join(format!(
            "level_01_log_scanner_missing_{}.log",
            std::process::id()
        ));
        let _ = fs::remove_file(&missing);

        let err = scan_file(&missing, 16).expect_err("الملف غير موجود ويجب إرجاع خطأ I/O");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn parse_cli_args_supports_demo_positional_safe_flags_and_rejects_traversal() {
        assert_eq!(parse_cli_args(Vec::<OsString>::new()), Ok(CliCommand::Demo));

        assert_eq!(
            parse_cli_args([OsString::from("/tmp/app.log")]),
            Ok(CliCommand::ScanFile {
                path: PathBuf::from("/tmp/app.log"),
                max_preview_bytes: DEFAULT_PREVIEW_BYTES,
            })
        );

        let safe_args = [
            "--base",
            "/var/log",
            "--service",
            "auth-svc",
            "--file",
            "audit.log",
            "--max-preview",
            "12",
        ]
        .into_iter()
        .map(OsString::from);
        assert_eq!(
            parse_cli_args(safe_args),
            Ok(CliCommand::ScanFile {
                path: PathBuf::from("/var/log").join("auth-svc").join("audit.log"),
                max_preview_bytes: 12,
            })
        );

        let traversal_args = [
            "--base",
            "/var/log",
            "--service",
            "../etc",
            "--file",
            "passwd",
        ]
        .into_iter()
        .map(OsString::from);
        assert!(parse_cli_args(traversal_args).is_err());

        let unknown_flag = [OsString::from("--bogus")];
        assert!(parse_cli_args(unknown_flag).is_err());
    }

    #[test]
    fn parse_cli_args_rejects_standalone_max_preview_and_allows_path_or_help() {
        let standalone = ["--max-preview", "3"].into_iter().map(OsString::from);
        let err = parse_cli_args(standalone)
            .expect_err("يجب رفض --max-preview بدون مسار ملف أو خيارات --base/--service/--file");
        assert!(err.contains("--max-preview"));

        let with_path_after = ["--max-preview", "3", "/tmp/app.log"]
            .into_iter()
            .map(OsString::from);
        assert_eq!(
            parse_cli_args(with_path_after),
            Ok(CliCommand::ScanFile {
                path: PathBuf::from("/tmp/app.log"),
                max_preview_bytes: 3,
            })
        );

        let with_path_before = ["/tmp/app.log", "--max-preview", "3"]
            .into_iter()
            .map(OsString::from);
        assert_eq!(
            parse_cli_args(with_path_before),
            Ok(CliCommand::ScanFile {
                path: PathBuf::from("/tmp/app.log"),
                max_preview_bytes: 3,
            })
        );

        let with_help = ["--max-preview", "3", "--help"]
            .into_iter()
            .map(OsString::from);
        assert_eq!(parse_cli_args(with_help), Ok(CliCommand::Help));
    }
}
