#![forbid(unsafe_code)]

mod redact;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use crate::redact::redact_secrets;

const DEFAULT_PREVIEW_BYTES: usize = 32;

/// مستوى السجل المدعوم في صيغة `LEVEL|SERVICE|MESSAGE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LogLevel {
    Info,
    Warn,
    Error,
    Audit,
}

impl LogLevel {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "INFO" => Some(Self::Info),
            "WARN" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            "AUDIT" => Some(Self::Audit),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Audit => "AUDIT",
        }
    }
}

/// سجل محلَّل صفري النسخ بصيغة `LEVEL|SERVICE|MESSAGE` مع حجب الأسرار عبر `Cow<'a, str>`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LogRecord<'a> {
    level: LogLevel,
    service: &'a str,
    message: Cow<'a, str>,
}

impl<'a> LogRecord<'a> {
    /// يحلّل سطرًا واحدًا بصيغة `LEVEL|SERVICE|MESSAGE` ويحجب الأسرار في رسالته.
    fn parse_and_redact(line: &'a str) -> Option<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (raw_level, rest) = trimmed.split_once('|')?;
        let (raw_service, raw_message) = rest.split_once('|')?;

        let level = LogLevel::parse(raw_level)?;
        let service = raw_service.trim();
        let message_raw = raw_message.trim();
        if service.is_empty() || message_raw.is_empty() {
            return None;
        }

        Some(Self {
            level,
            service,
            message: redact_secrets(message_raw),
        })
    }

    fn is_redacted(&self) -> bool {
        matches!(self.message, Cow::Owned(_))
    }
}

/// ملخص فحص ملف سجل حقيقي شامل للإحصاءات والحجب والتعافي من السطور التالفة.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScanSummary {
    line_count: usize,
    valid_lines: usize,
    malformed_lines: usize,
    redacted_lines: usize,
    total_bytes: usize,
    total_chars: usize,
    counts_by_level: HashMap<LogLevel, usize>,
    counts_by_service: HashMap<String, usize>,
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

/// يفحص شريحة سطور سجل بصيغة `LEVEL|SERVICE|MESSAGE` ويحجب الأسرار ويحسب الإحصاءات الكاملة.
fn scan_lines(lines: &[&str], max_preview_bytes: usize) -> ScanSummary {
    let mut valid_lines = 0usize;
    let mut malformed_lines = 0usize;
    let mut redacted_lines = 0usize;
    let mut total_bytes = 0usize;
    let mut total_chars = 0usize;
    let mut counts_by_level: HashMap<LogLevel, usize> = HashMap::new();
    let mut counts_by_service: HashMap<String, usize> = HashMap::new();

    for (idx, line) in lines.iter().enumerate() {
        let (bytes, chars) = text_stats(line);
        total_bytes += bytes;
        total_chars += chars;

        match LogRecord::parse_and_redact(line) {
            Some(record) => {
                valid_lines += 1;
                if record.is_redacted() {
                    redacted_lines += 1;
                }
                *counts_by_level.entry(record.level).or_insert(0) += 1;
                *counts_by_service
                    .entry(record.service.to_owned())
                    .or_insert(0) += 1;

                let preview = safe_prefix(record.message.as_ref(), max_preview_bytes);
                println!(
                    "line[{idx}] level={} service={} redacted={} bytes={bytes} chars={chars} preview=\"{preview}\"",
                    record.level.as_str(),
                    record.service,
                    record.is_redacted()
                );
            }
            None => {
                malformed_lines += 1;
                let preview = safe_prefix(line, max_preview_bytes);
                println!("line[{idx}] malformed bytes={bytes} chars={chars} preview=\"{preview}\"");
            }
        }
    }

    ScanSummary {
        line_count: lines.len(),
        valid_lines,
        malformed_lines,
        redacted_lines,
        total_bytes,
        total_chars,
        counts_by_level,
        counts_by_service,
    }
}

/// يقرأ ملف سجل حقيقيًا من القرص ويفحص سطوره بحدود `UTF-8` آمنة مع حجب الأسرار والإحصاءات.
fn scan_file(path: &Path, max_preview_bytes: usize) -> Result<ScanSummary, io::Error> {
    let content = fs::read_to_string(path)?;
    let lines: Vec<&str> = content.lines().collect();
    Ok(scan_lines(&lines, max_preview_bytes))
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
    // 1. سطور سجل بصيغة LEVEL|SERVICE|MESSAGE تجمع العربية والإيموجي والأسرار وسطرًا تالفًا
    let owned_alert = String::from("WARN|net-svc|تنبيه: خطأ في الشبكة 🦀");
    let _ = dbg!(&owned_alert);

    let log_lines = [
        owned_alert.as_str(),
        "INFO|auth-svc|سلام 🦀 Rust",
        "AUDIT|auth-svc|AWS_SECRET_ACCESS_KEY=abc123 secret=ab,cd",
        "ERROR|api-gw|{\"secret\":\"top_json_secret\",\"ok\":true}",
        "malformed_line_without_pipes",
    ];

    print_char_boundaries("ع🦀");

    let summary = scan_lines(&log_lines, 24);
    println!(
        "totals: lines={} valid={} malformed={} redacted={} bytes={} chars={}",
        summary.line_count,
        summary.valid_lines,
        summary.malformed_lines,
        summary.redacted_lines,
        summary.total_bytes,
        summary.total_chars
    );

    // 2. التحقق من الإحصاءات وملخص السجلات وحجب الأسرار
    assert_eq!(text_stats("INFO ok"), (7, 7));
    assert_eq!(text_stats("سلام"), (8, 4));
    assert_eq!(text_stats("مَ"), (4, 2));
    assert_eq!(text_stats("ع🦀"), (6, 2));
    assert_eq!(summary.line_count, 5);
    assert_eq!(summary.valid_lines, 4);
    assert_eq!(summary.malformed_lines, 1);
    assert_eq!(summary.redacted_lines, 2);
    assert_eq!(summary.counts_by_service.get("auth-svc"), Some(&2));
    assert_eq!(summary.counts_by_level.get(&LogLevel::Audit), Some(&1));

    // 3. التحقق من صلاحية JSON وحفظ المسار الصفري للسطور النظيفة
    assert!(matches!(redact_secrets("INFO ok"), Cow::Borrowed(_)));
    assert_eq!(
        redact_secrets(r#"{"secret":"abc"}"#),
        r#"{"secret":"[REDACTED]"}"#
    );

    // 4. التحقق من الاقتطاع الآمن عند حدود الحروف عبر is_char_boundary()
    let mixed = "ع🦀!";
    assert_eq!(safe_prefix(mixed, 1), "");
    assert_eq!(safe_prefix(mixed, 2), "ع");
    assert_eq!(safe_prefix(mixed, 5), "ع");
    assert_eq!(safe_prefix(mixed, 6), "ع🦀");
    assert_eq!(safe_prefix(mixed, 7), "ع🦀!");

    // 5. بناء مسار آمن عبر التحقق من المقاطع بـ Path::components() وعرضه بـ Path::display()
    let base_dir = PathBuf::from("/var/log");
    let expected_path = base_dir.join("auth-svc").join("سجل-2026.log");
    let built_path =
        build_log_path(&base_dir, "auth-svc", "سجل-2026.log").expect("مقاطع مسار صالحة");
    assert_eq!(built_path, expected_path);
    assert!(build_log_path(&base_dir, "../etc", "passwd").is_none());
    println!("log_path={}", built_path.display());

    assert_eq!(owned_alert.chars().count(), 35);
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
                    "scanned={} lines={} valid={} malformed={} redacted={} bytes={} chars={}",
                    path.display(),
                    summary.line_count,
                    summary.valid_lines,
                    summary.malformed_lines,
                    summary.redacted_lines,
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
        assert_eq!(text_stats("سلام"), (8, 4));
        assert_eq!(text_stats("مَ"), (4, 2));
        assert_eq!(text_stats("مَرحبا"), (12, 6));
        assert_eq!(text_stats("🦀"), (4, 1));
        assert_eq!(text_stats("ع🦀"), (6, 2));
    }

    #[test]
    fn safe_prefix_handles_ascii_arabic_and_emoji_boundaries() {
        assert_eq!(safe_prefix("", 0), "");
        assert_eq!(safe_prefix("INFO ok", 4), "INFO");
        assert_eq!(safe_prefix("INFO ok", usize::MAX), "INFO ok");

        assert_eq!(safe_prefix("سلام", 1), "");
        assert_eq!(safe_prefix("سلام", 2), "س");
        assert_eq!(safe_prefix("سلام", 3), "س");
        assert_eq!(safe_prefix("سلام", 4), "سل");

        let mixed = "ع🦀!";
        assert_eq!(safe_prefix(mixed, 1), "");
        assert_eq!(safe_prefix(mixed, 2), "ع");
        assert_eq!(safe_prefix(mixed, 5), "ع");
        assert_eq!(safe_prefix(mixed, 6), "ع🦀");
        assert_eq!(safe_prefix(mixed, 7), "ع🦀!");
    }

    #[test]
    fn redact_secrets_blocks_audit_bypasses_and_preserves_valid_json() {
        // 1) جميع حالات التسريب المكشوفة في التدقيق الخارجي
        let aws = redact_secrets("AWS_SECRET_ACCESS_KEY=abc123 region=us-east-1");
        assert!(matches!(aws, Cow::Owned(_)));
        assert!(!aws.contains("abc123"));
        assert_eq!(aws, "AWS_SECRET_ACCESS_KEY=[REDACTED] region=us-east-1");

        let secret_key = redact_secrets("SECRET_KEY=hunter2 env=prod");
        assert!(!secret_key.contains("hunter2"));
        assert_eq!(secret_key, "SECRET_KEY=[REDACTED] env=prod");

        let plural = redact_secrets("secrets=abc123 ok=1");
        assert!(!plural.contains("abc123"));
        assert_eq!(plural, "secrets=[REDACTED] ok=1");

        // الفاصلة داخل القيمة غير المقتبسة لا يجوز أن تسرّب الجزء `cd`
        let comma_val = redact_secrets("secret=ab,cd next=ok");
        assert!(!comma_val.contains("ab"));
        assert!(!comma_val.contains("cd"));
        assert_eq!(comma_val, "secret=[REDACTED] next=ok");

        // 2) الحفاظ التام على صلاحية JSON مع علامات الاقتباس والهروب والتداخل
        let json_compact = redact_secrets(r#"{"secret":"abc"}"#);
        assert_eq!(json_compact, r#"{"secret":"[REDACTED]"}"#);

        let json_nested = redact_secrets(
            r#"{"outer":{"AWS_SECRET_ACCESS_KEY":"a\"b\\c","api_key":"k_99","user":"alice"}}"#,
        );
        assert!(!json_nested.contains(r#"a\"b\\c"#));
        assert!(!json_nested.contains("k_99"));
        assert_eq!(
            json_nested,
            r#"{"outer":{"AWS_SECRET_ACCESS_KEY":"[REDACTED]","api_key":"[REDACTED]","user":"alice"}}"#
        );

        let json_num = redact_secrets(r#"{"secret": 12345, "ok": true}"#);
        assert_eq!(json_num, r#"{"secret": "[REDACTED]", "ok": true}"#);

        // 3) القيم المقتبسة وترويسات Authorization / Bearer
        let dq = redact_secrets("secret=\"a b\" next=ok");
        assert_eq!(dq, "secret=\"[REDACTED]\" next=ok");

        let sq = redact_secrets("secret='a,b' next=ok");
        assert_eq!(sq, "secret='[REDACTED]' next=ok");

        let auth_hdr = redact_secrets("Authorization: Bearer eyJhbGci.sig.123 status=200");
        assert!(!auth_hdr.contains("eyJhbGci"));
        assert_eq!(auth_hdr, "Authorization: Bearer [REDACTED] status=200");

        let standalone_bearer = redact_secrets("req failed Bearer tok_9988 retry=1");
        assert!(!standalone_bearer.contains("tok_9988"));
        assert_eq!(standalone_bearer, "req failed Bearer [REDACTED] retry=1");

        // 4) المسار السريع صفري التخصيص للسطور النظيفة
        let clean = "user=alice notasecret=public key=plain_id action=login";
        let res = redact_secrets(clean);
        assert!(matches!(res, Cow::Borrowed(_)));
        assert!(std::ptr::eq(res.as_ptr(), clean.as_ptr()));
    }

    #[test]
    fn build_log_path_joins_valid_and_rejects_traversal_segments() {
        let base = Path::new("/var/log");
        assert_eq!(
            build_log_path(base, "auth-svc", "app.log"),
            Some(PathBuf::from("/var/log").join("auth-svc").join("app.log"))
        );
        assert_eq!(
            build_log_path(base, "خدمة-الأمن", "سجل-2026-🦀.log"),
            Some(
                PathBuf::from("/var/log")
                    .join("خدمة-الأمن")
                    .join("سجل-2026-🦀.log")
            )
        );
        for (svc, file) in [
            ("", "app.log"),
            ("auth-svc", ""),
            ("..", "app.log"),
            ("../etc", "passwd"),
            ("/etc", "passwd"),
            (".", "app.log"),
            ("nested/svc", "app.log"),
            (r"C:\Windows", "app.log"),
        ] {
            assert_eq!(build_log_path(base, svc, file), None);
        }
    }

    #[test]
    fn scan_lines_parses_records_redacts_secrets_and_tracks_summary_stats() {
        let lines = [
            "INFO|auth-svc|سلام 🦀 Rust",
            "AUDIT|auth-svc|SECRET_KEY=hunter2",
            "WARN|gateway|{\"api_key\":\"k123\",\"ok\":1}",
            "corrupted_no_pipes",
            "BOGUS|auth-svc|unknown level",
            "ERROR| |empty service",
        ];

        let summary = scan_lines(&lines, 16);
        assert_eq!(summary.line_count, 6);
        assert_eq!(summary.valid_lines, 3);
        assert_eq!(summary.malformed_lines, 3);
        assert_eq!(summary.redacted_lines, 2);
        assert_eq!(summary.counts_by_level.get(&LogLevel::Info), Some(&1));
        assert_eq!(summary.counts_by_level.get(&LogLevel::Audit), Some(&1));
        assert_eq!(summary.counts_by_level.get(&LogLevel::Warn), Some(&1));
        assert_eq!(summary.counts_by_service.get("auth-svc"), Some(&2));
        assert_eq!(summary.counts_by_service.get("gateway"), Some(&1));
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
        let payload = "INFO|auth|سلام 🦀\nAUDIT|auth|secret=ab,cd\nbad_line\n";
        fs::write(&path, payload).expect("كتابة ملف الاختبار المؤقت");

        let result = scan_file(&path, 16);
        let _ = fs::remove_file(&path);

        let summary = result.expect("يجب أن ينجح فحص الملف المؤقت");
        assert_eq!(summary.line_count, 3);
        assert_eq!(summary.valid_lines, 2);
        assert_eq!(summary.malformed_lines, 1);
        assert_eq!(summary.redacted_lines, 1);
        assert_eq!(summary.counts_by_service.get("auth"), Some(&2));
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

        assert!(parse_cli_args([OsString::from("--bogus")]).is_err());
        assert!(parse_cli_args(["--max-preview", "3"].into_iter().map(OsString::from)).is_err());
    }
}
