//! أداة CLI مرجعية عابرة للمستويات (المستويات 2–3+)؛ لأمثلة المستوى 1 الخالصة راجع `examples/level-01-basics/`.
#![forbid(unsafe_code)]
use std::borrow::Cow;
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::num::ParseIntError;
use std::path::PathBuf;
use std::process::ExitCode;

use level_01_log_scanner::{
    LogLevel, build_log_path, redact_secrets, safe_prefix, scan_file, scan_lines, text_stats,
};

const DEFAULT_PREVIEW_BYTES: usize = 32;

/// أخطاء تحليل وسائط سطر الأوامر وبناء المسارات الآمنة.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CliError {
    /// خيار يتطلب قيمة لاحقة لكنها مفقودة.
    MissingOptionValue(&'static str),
    /// قيمة خيار تحتوي على بايتات غير صالحة في UTF-8.
    InvalidUtf8(&'static str),
    /// قيمة `--max-preview` ليست عددًا صحيحًا موجبًا (`usize`).
    InvalidPreviewBytes {
        value: String,
        source: ParseIntError,
    },
    /// خيار يبدأ بـ `-` وغير معروف.
    UnknownFlag(String),
    /// وسيط مسار موضعي إضافي غير متوقع.
    UnexpectedPositional(PathBuf),
    /// تعارض بين مسار موضعي وخيارات المسار الآمن (`--base`/`--service`/`--file`).
    ConflictingModes,
    /// أحد خيارات المسار الآمن مفقود عند استخدام خيار آخر من المجموعة.
    MissingRequiredOption(&'static str),
    /// تمرير `--max-preview` دون تحديد ملف هدف.
    MaxPreviewRequiresTarget,
    /// رفض `build_log_path` لمقاطع مسار غير آمنة (مثل `..` أو جذور مطلقة).
    UnsafePath { service: String, file: String },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOptionValue(opt) => write!(f, "الخيار {opt} يتطلب قيمة"),
            Self::InvalidUtf8(opt) => write!(f, "قيمة {opt} يجب أن تكون نص UTF-8 صالحًا"),
            Self::InvalidPreviewBytes { value, source } => {
                write!(f, "قيمة --max-preview غير صالحة ({value}): {source}")
            }
            Self::UnknownFlag(flag) => write!(f, "خيار غير معروف: {flag}"),
            Self::UnexpectedPositional(path) => {
                write!(f, "وسيط مسار إضافي غير متوقع: {}", path.display())
            }
            Self::ConflictingModes => {
                f.write_str("لا يمكن الجمع بين مسار موضعي وخيارات --base/--service/--file")
            }
            Self::MissingRequiredOption(opt) => {
                write!(
                    f,
                    "الخيار {opt} مطلوب عند استخدام خيارات --base/--service/--file"
                )
            }
            Self::MaxPreviewRequiresTarget => f.write_str(
                "الخيار --max-preview يتطلب تحديد مسار ملف أو خيارات --base/--service/--file",
            ),
            Self::UnsafePath { service, file } => write!(
                f,
                "تم رفض المسار غير الآمن: service=\"{service}\" file=\"{file}\" (تحقق Path::components())"
            ),
        }
    }
}

impl Error for CliError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPreviewBytes { source, .. } => Some(source),
            _ => None,
        }
    }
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

/// يطبع موضع كل حرف بالبايت داخل السلسلة عبر `char_indices()`.
fn print_char_boundaries(s: &str) {
    println!("char_indices for \"{s}\":");
    for (byte_idx, ch) in s.char_indices() {
        println!("  byte[{byte_idx}] => '{ch}'");
    }
}

/// يحلّل وسائط سطر الأوامر (بدون اسم البرنامج) إلى أمر تشغيل واضح دون `unwrap()`.
fn parse_cli_args<I>(args: I) -> Result<CliCommand, CliError>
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
                    let val = iter.next().ok_or(CliError::MissingOptionValue("--base"))?;
                    base = Some(PathBuf::from(val));
                }
                "--service" => {
                    let val = iter
                        .next()
                        .ok_or(CliError::MissingOptionValue("--service"))?;
                    let val_str = val
                        .into_string()
                        .map_err(|_| CliError::InvalidUtf8("--service"))?;
                    service = Some(val_str);
                }
                "--file" => {
                    let val = iter.next().ok_or(CliError::MissingOptionValue("--file"))?;
                    let val_str = val
                        .into_string()
                        .map_err(|_| CliError::InvalidUtf8("--file"))?;
                    file_name = Some(val_str);
                }
                "--max-preview" => {
                    let val = iter
                        .next()
                        .ok_or(CliError::MissingOptionValue("--max-preview"))?;
                    let val_str = val
                        .into_string()
                        .map_err(|_| CliError::InvalidUtf8("--max-preview"))?;
                    let parsed = val_str.parse::<usize>().map_err(|source| {
                        CliError::InvalidPreviewBytes {
                            value: val_str,
                            source,
                        }
                    })?;
                    max_preview_bytes = Some(parsed);
                }
                "-h" | "--help" => return Ok(CliCommand::Help),
                other if other.starts_with('-') => {
                    return Err(CliError::UnknownFlag(other.to_owned()));
                }
                _ => {
                    if positional.is_some() {
                        return Err(CliError::UnexpectedPositional(PathBuf::from(arg)));
                    }
                    positional = Some(PathBuf::from(arg));
                }
            }
        } else {
            if positional.is_some() {
                return Err(CliError::UnexpectedPositional(PathBuf::from(arg)));
            }
            positional = Some(PathBuf::from(arg));
        }
        current = iter.next();
    }

    let has_safe_flags = base.is_some() || service.is_some() || file_name.is_some();
    if has_safe_flags && positional.is_some() {
        return Err(CliError::ConflictingModes);
    }

    if has_safe_flags {
        let base_dir = base.ok_or(CliError::MissingRequiredOption("--base"))?;
        let svc = service.ok_or(CliError::MissingRequiredOption("--service"))?;
        let fname = file_name.ok_or(CliError::MissingRequiredOption("--file"))?;
        let safe_path = build_log_path(&base_dir, &svc, &fname).ok_or(CliError::UnsafePath {
            service: svc,
            file: fname,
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
        None if max_preview_bytes.is_some() => Err(CliError::MaxPreviewRequiresTarget),
        None => Ok(CliCommand::Demo),
    }
}

fn print_usage() {
    println!(
        "الاستخدام:\n  level-01-log-scanner                      (تشغيل العرض التوضيحي المدمج)\n  level-01-log-scanner <path> [--max-preview <bytes>]\n  level-01-log-scanner --base <dir> --service <svc> --file <name> [--max-preview <bytes>]"
    );
}

fn run_demo() -> Result<(), CliError> {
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
    let built_path = build_log_path(&base_dir, "auth-svc", "سجل-2026.log").ok_or_else(|| {
        CliError::UnsafePath {
            service: String::from("auth-svc"),
            file: String::from("سجل-2026.log"),
        }
    })?;
    assert_eq!(built_path, expected_path);
    assert!(build_log_path(&base_dir, "../etc", "passwd").is_none());
    println!("log_path={}", built_path.display());

    assert_eq!(owned_alert.chars().count(), 35);
    println!("level-01-log-scanner: all checks passed.");
    Ok(())
}

fn main() -> ExitCode {
    match parse_cli_args(std::env::args_os().skip(1)) {
        Ok(CliCommand::Demo) => match run_demo() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("خطأ في العرض التوضيحي: {err}");
                ExitCode::FAILURE
            }
        },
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
#[path = "main_tests.rs"]
mod tests;
