//! مكتبة ماسح السجلات الصفري النسخ — **مختبر مرجعي عابر للمستويات (المستويات 2–3+)** يعتمد على `redact-primitives`.
//!
//! > **ملاحظة للمبتدئين في المستوى 1:** تستخدم هذه الحزمة أنماطًا من المستويين 2 و3 (`struct`، `enum`،
//! > `impl`، `#[derive]`، `BufRead`، و`HashMap::entry`) لأغراض المقارنة الهندسية بعد إتمام المستوى 1.
//! > لأمثلة المستوى 1 الخالصة والمقتضبة (50–100 سطر)، ابدأ بـ `examples/level-01-basics/`.
//!
//! - يفوّض تحليل المستويات (`LogLevel`) والاقتطاع الآمن (`safe_utf8_prefix`) وحجب الأسرار
//!   (`redact_secrets`) إلى الحزمة المشتركة `redact-primitives`.
//! - يحدّث عدّاد الخدمات عبر `HashMap::get_mut` قبل أي تخصيص `to_owned()` لتفادي تخصيص
//!   سلاسل مكرّرة لمفاتيح الخدمات المعروفة.
//! - يقرأ الملفات تدفقيًا سطرًا بسطر عبر `BufRead::read_until` + `Read::take` بسقف حجم صارم
//!   ومخزن `Vec<u8>` واحد قابل لإعادة الاستخدام مع تحويل `UTF-8` آمن عبر `String::from_utf8_lossy`.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Component, Path, PathBuf};

pub use bounded_io_primitives::DEFAULT_MAX_LINE_BYTES;
pub use redact_primitives::{LogLevel, redact_secrets, safe_utf8_prefix as safe_prefix};

/// معاينة سطر سجل مضمونة الحجب ومقتطعة على حدّ حرف `UTF-8` صالح.
///
/// يمنع هذا النوع الجديد (Newtype) تمرير `&str` خام غير محجوب إلى دوال تنسيق المعاينة وقت الترجمة؛
/// فالبناء الخارجي يمرّ حتمًا عبر [`RedactedPreview::from_raw`] أو [`RedactedPreview::from_record`]
/// (أو [`LogRecord::preview`])، بينما يبقى البناء الداخلي غير المفحوص محصورًا داخل الحزمة:
///
/// ```compile_fail,E0624
/// use std::borrow::Cow;
/// use level_01_log_scanner::RedactedPreview;
///
/// let _forged = RedactedPreview::from_redacted(Cow::Borrowed("token=raw_secret"), 32);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedPreview<'a>(Cow<'a, str>);

impl<'a> RedactedPreview<'a> {
    /// يحجب الأسرار في `line` أولًا ثم يقتطع بادئة `UTF-8` آمنة بطول أقصاه `max_bytes`.
    ///
    /// يحافظ على المسار الصفري النسخ (`Cow::Borrowed`) عندما لا يحتوي السطر على أي سر.
    pub fn from_raw(line: &'a str, max_bytes: usize) -> Self {
        Self::from_redacted(redact_secrets(line), max_bytes)
    }

    /// يبني معاينة محجوبة ومقتطعة مباشرةً من [`LogRecord`] محلَّل مسبقًا دون إعادة مسح أو تخصيص إضافي.
    pub fn from_record(record: &'a LogRecord<'_>, max_bytes: usize) -> Self {
        Self::from_redacted(Cow::Borrowed(record.message()), max_bytes)
    }

    /// يغلّف رسالة محجوبة مسبقًا (مثل `LogRecord::message`) ويقتطعها بحدّ `UTF-8` آمن.
    pub(crate) fn from_redacted(redacted: Cow<'a, str>, max_bytes: usize) -> Self {
        match redacted {
            Cow::Borrowed(text) => Self(Cow::Borrowed(safe_prefix(text, max_bytes))),
            Cow::Owned(mut owned) => {
                let prefix_len = safe_prefix(&owned, max_bytes).len();
                owned.truncate(prefix_len);
                Self(Cow::Owned(owned))
            }
        }
    }

    /// يعيد شريحة النص المحجوبة والمقتطعة.
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

impl fmt::Display for RedactedPreview<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn format_valid_line(
    idx: usize,
    record: &LogRecord<'_>,
    bytes: usize,
    chars: usize,
    preview: &RedactedPreview<'_>,
) -> String {
    format!(
        "line[{idx}] level={} service={} redacted={} bytes={bytes} chars={chars} preview=\"{preview}\"",
        record.level().as_str(),
        record.service(),
        record.is_redacted(),
    )
}

fn format_malformed_line(
    idx: usize,
    bytes: usize,
    chars: usize,
    preview: &RedactedPreview<'_>,
) -> String {
    format!("line[{idx}] malformed bytes={bytes} chars={chars} preview=\"{preview}\"")
}

/// سجل محلَّل صفري النسخ بصيغة `LEVEL|SERVICE|MESSAGE` مع حجب الأسرار في الخدمة والرسالة عبر `Cow<'a, str>`.
///
/// الحقول خاصة لحماية ثابت الحجب وقت الترجمة؛ لا يمكن إنشاء `LogRecord` من خارج الحزمة إلا عبر
/// [`LogRecord::parse_and_redact`]:
///
/// ```compile_fail,E0451
/// use std::borrow::Cow;
/// use level_01_log_scanner::{LogLevel, LogRecord};
///
/// let _forged = LogRecord {
///     level: LogLevel::Info,
///     service: Cow::Borrowed("auth"),
///     message: Cow::Borrowed("token=raw_secret"),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord<'a> {
    level: LogLevel,
    service: Cow<'a, str>,
    message: Cow<'a, str>,
}

impl<'a> LogRecord<'a> {
    /// يحلّل سطرًا واحدًا بصيغة `LEVEL|SERVICE|MESSAGE` ويحجب الأسرار في اسم الخدمة ورسالتها.
    pub fn parse_and_redact(line: &'a str) -> Option<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (raw_level, rest) = trimmed.split_once('|')?;
        let (raw_service, raw_message) = rest.split_once('|')?;

        let level = LogLevel::parse(raw_level)?;
        let service_raw = raw_service.trim();
        let message_raw = raw_message.trim();
        if service_raw.is_empty() || message_raw.is_empty() {
            return None;
        }

        Some(Self {
            level,
            service: redact_secrets(service_raw),
            message: redact_secrets(message_raw),
        })
    }

    /// يعيد مستوى السجل المحلَّل.
    pub const fn level(&self) -> LogLevel {
        self.level
    }

    /// يعيد اسم الخدمة بعد الحجب.
    pub fn service(&self) -> &str {
        self.service.as_ref()
    }

    /// يعيد رسالة السجل بعد الحجب.
    pub fn message(&self) -> &str {
        self.message.as_ref()
    }

    /// يعيد `true` إذا تم حجب سرّ واحد على الأقل داخل اسم الخدمة أو الرسالة (`Cow::Owned`).
    pub fn is_redacted(&self) -> bool {
        matches!(self.service, Cow::Owned(_)) || matches!(self.message, Cow::Owned(_))
    }

    /// يبني معاينة محجوبة ومقتطعة من رسالة هذا السجل دون إعادة مسح أو تخصيص إضافي.
    pub fn preview(&self, max_bytes: usize) -> RedactedPreview<'_> {
        RedactedPreview::from_record(self, max_bytes)
    }
}

/// ملخص فحص ملف سجل حقيقي شامل للإحصاءات والحجب والتعافي من السطور التالفة.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub line_count: usize,
    pub valid_lines: usize,
    pub malformed_lines: usize,
    pub redacted_lines: usize,
    pub total_bytes: usize,
    pub total_chars: usize,
    pub counts_by_level: HashMap<LogLevel, usize>,
    pub counts_by_service: HashMap<String, usize>,
}

impl ScanSummary {
    fn record_line_with_stats<'a>(
        &mut self,
        line: &'a str,
        bytes: usize,
        chars: usize,
    ) -> Option<LogRecord<'a>> {
        self.line_count += 1;
        self.total_bytes += bytes;
        self.total_chars += chars;

        match LogRecord::parse_and_redact(line) {
            Some(record) => {
                self.valid_lines += 1;
                if record.is_redacted() {
                    self.redacted_lines += 1;
                }
                *self.counts_by_level.entry(record.level()).or_insert(0) += 1;
                record_service_hit(&mut self.counts_by_service, record.service());
                Some(record)
            }
            None => {
                self.malformed_lines += 1;
                None
            }
        }
    }

    /// يحدّث الإحصاءات لسطر واحد دون طباعة (مفيد لاختبارات ميزانية التخصيص والمسارات الصامتة).
    pub fn record_line_silent<'a>(&mut self, line: &'a str) -> Option<LogRecord<'a>> {
        let (bytes, chars) = text_stats(line);
        self.record_line_with_stats(line, bytes, chars)
    }

    /// يحدّث الإحصاءات لسطر واحد ويكوّن سطر التقرير المنسّق بمعاينة محجوبة (`RedactedPreview`).
    pub fn format_line_report(
        &mut self,
        idx: usize,
        line: &str,
        max_preview_bytes: usize,
    ) -> String {
        let (bytes, chars) = text_stats(line);
        match self.record_line_with_stats(line, bytes, chars) {
            Some(record) => {
                let preview = record.preview(max_preview_bytes);
                format_valid_line(idx, &record, bytes, chars, &preview)
            }
            None => {
                let preview = RedactedPreview::from_raw(line, max_preview_bytes);
                format_malformed_line(idx, bytes, chars, &preview)
            }
        }
    }

    /// يحدّث الإحصاءات لسطر واحد ويطبع معاينته الآمنة.
    pub fn record_line(&mut self, idx: usize, line: &str, max_preview_bytes: usize) {
        let report = self.format_line_report(idx, line, max_preview_bytes);
        println!("{report}");
    }
}

/// يزيد عدّاد الخدمة عبر `HashMap::get_mut` أولًا لتفادي أي تخصيص `to_owned()` للخدمات الموجودة.
pub fn record_service_hit(counts_by_service: &mut HashMap<String, usize>, service: &str) {
    if let Some(count) = counts_by_service.get_mut(service) {
        *count += 1;
    } else {
        counts_by_service.insert(service.to_owned(), 1);
    }
}

/// يُعيد إحصاءات السطر النصي: (عدد البايتات، عدد قيم Unicode `char`).
pub fn text_stats(line: &str) -> (usize, usize) {
    (line.len(), line.chars().count())
}

/// يتحقق من أن المقطع يمثّل اسمًا مفردًا آمنًا عبر `Path::components()` ويرفض المقاطع الفارغة والمطلقة و `..`.
pub fn validate_segment(segment: &str) -> Option<&OsStr> {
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
pub fn build_log_path(base: &Path, service: &str, file_name: &str) -> Option<PathBuf> {
    let service = validate_segment(service)?;
    let file_name = validate_segment(file_name)?;
    let mut path = base.to_path_buf();
    path.push(service);
    path.push(file_name);
    Some(path)
}

/// يفحص شريحة سطور سجل بصيغة `LEVEL|SERVICE|MESSAGE` ويحجب الأسرار ويحسب الإحصاءات الكاملة.
pub fn scan_lines(lines: &[&str], max_preview_bytes: usize) -> ScanSummary {
    let mut summary = ScanSummary::default();
    for (idx, line) in lines.iter().enumerate() {
        summary.record_line(idx, line, max_preview_bytes);
    }
    summary
}

/// يقرأ تدفق سجل سطرًا بسطر عبر `bounded_io_primitives::for_each_bounded_line` بسقف حجم صارم
/// وتحويل `UTF-8` آمن (`from_utf8_lossy`).
pub fn scan_reader_bounded<R: BufRead>(
    reader: R,
    max_preview_bytes: usize,
    max_line_bytes: usize,
) -> io::Result<ScanSummary> {
    let mut summary = ScanSummary::default();
    let mut idx = 0usize;

    bounded_io_primitives::for_each_bounded_line(reader, max_line_bytes, |line_bytes| {
        let line = String::from_utf8_lossy(line_bytes);
        summary.record_line(idx, line.as_ref(), max_preview_bytes);
        idx += 1;
        Ok(())
    })?;

    Ok(summary)
}

/// يقرأ تدفق سجل سطرًا بسطر بالحد الافتراضي [`DEFAULT_MAX_LINE_BYTES`] وتحويل `UTF-8` آمن.
pub fn scan_reader<R: BufRead>(reader: R, max_preview_bytes: usize) -> io::Result<ScanSummary> {
    scan_reader_bounded(reader, max_preview_bytes, DEFAULT_MAX_LINE_BYTES)
}

/// يقرأ ملف سجل حقيقيًا تدفقيًا عبر `BufReader` ويفحص سطوره بحدود `UTF-8` آمنة دون تحميل الملف كاملًا في الذاكرة.
pub fn scan_file(path: &Path, max_preview_bytes: usize) -> Result<ScanSummary, io::Error> {
    let file = fs::File::open(path)?;
    scan_reader(io::BufReader::new(file), max_preview_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_preview_from_raw_redacts_secrets_in_malformed_lines() {
        let cases = [
            (
                "Authorization: Bearer eyJhbGci.super_secret_jwt.999",
                "eyJhbGci.super_secret_jwt.999",
            ),
            (
                "malformed api_key=sk_live_9876543210 ok=1",
                "sk_live_9876543210",
            ),
            (
                "corrupted password=hunter2_secret_pass",
                "hunter2_secret_pass",
            ),
            (
                r#"{"secret":"json_malformed_secret_42","x":1"#,
                "json_malformed_secret_42",
            ),
        ];

        for (raw, secret) in cases {
            let preview = RedactedPreview::from_raw(raw, 128);
            assert!(
                !preview.as_str().contains(secret),
                "raw secret `{secret}` leaked in preview: {}",
                preview.as_str()
            );
            assert!(
                preview.as_str().contains("[REDACTED]"),
                "expected [REDACTED] marker in preview: {}",
                preview.as_str()
            );
            assert_eq!(preview.to_string(), preview.as_str());
        }
    }

    #[test]
    fn redacted_preview_respects_multibyte_utf8_boundaries_without_panicking() {
        let malformed_utf8 = "ع🦀 secret=top_secret_value سلام";
        for max_bytes in 0..=malformed_utf8.len() + 4 {
            let preview = RedactedPreview::from_raw(malformed_utf8, max_bytes);
            assert!(preview.as_str().len() <= max_bytes);
            assert!(!preview.as_str().contains("top_secret_value"));
        }

        let clean_utf8 = "ع🦀!";
        assert_eq!(RedactedPreview::from_raw(clean_utf8, 0).as_str(), "");
        assert_eq!(RedactedPreview::from_raw(clean_utf8, 1).as_str(), "");
        assert_eq!(RedactedPreview::from_raw(clean_utf8, 2).as_str(), "ع");
        assert_eq!(RedactedPreview::from_raw(clean_utf8, 5).as_str(), "ع");
        assert_eq!(RedactedPreview::from_raw(clean_utf8, 6).as_str(), "ع🦀");
        assert_eq!(RedactedPreview::from_raw(clean_utf8, 7).as_str(), "ع🦀!");
    }

    #[test]
    fn redacted_preview_from_redacted_truncates_borrowed_and_owned() {
        let borrowed = RedactedPreview::from_redacted(Cow::Borrowed("سلام 🦀"), 5);
        assert_eq!(borrowed.as_str(), "سل");

        let owned =
            RedactedPreview::from_redacted(Cow::Owned(String::from("token=[REDACTED] سلام")), 16);
        assert_eq!(owned.as_str(), "token=[REDACTED]");
    }

    #[test]
    fn format_line_report_never_leaks_secrets_in_malformed_or_valid_branches() {
        let mut summary = ScanSummary::default();

        let malformed_bearer = "NOT_A_PIPE_LINE Authorization: Bearer tok_secret_abc123";
        let malformed_report = summary.format_line_report(0, malformed_bearer, 96);
        assert!(malformed_report.contains("line[0] malformed"));
        assert!(!malformed_report.contains("tok_secret_abc123"));
        assert!(malformed_report.contains("[REDACTED]"));

        let malformed_bad_level = "BOGUS|auth-svc|api_key=k_secret_999 password=pw_secret_888";
        let bad_level_report = summary.format_line_report(1, malformed_bad_level, 96);
        assert!(bad_level_report.contains("line[1] malformed"));
        assert!(!bad_level_report.contains("k_secret_999"));
        assert!(!bad_level_report.contains("pw_secret_888"));
        assert!(bad_level_report.contains("[REDACTED]"));

        let valid_secret = "AUDIT|auth-svc|password=valid_secret_777";
        let valid_report = summary.format_line_report(2, valid_secret, 96);
        assert!(valid_report.contains("line[2] level=AUDIT service=auth-svc redacted=true"));
        assert!(!valid_report.contains("valid_secret_777"));
        assert!(valid_report.contains("[REDACTED]"));

        assert_eq!(summary.line_count, 3);
        assert_eq!(summary.valid_lines, 1);
        assert_eq!(summary.malformed_lines, 2);
        assert_eq!(summary.redacted_lines, 1);
    }

    #[test]
    fn scan_reader_bounded_handles_non_utf8_and_enforces_line_limit() {
        let raw = b"INFO|auth-svc|ok \xff\xfe\r\nWARN|api|slow\n";
        let summary = scan_reader_bounded(io::BufReader::new(&raw[..]), 64, 64).unwrap();
        assert_eq!(summary.line_count, 2);
        assert_eq!(summary.valid_lines, 2);
        assert_eq!(summary.malformed_lines, 0);

        let oversized = b"INFO|auth-svc|0123456789abcdef\n";
        let err = scan_reader_bounded(io::BufReader::new(&oversized[..]), 64, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let unbounded = b"INFO|auth-svc|0123456789abcdef";
        let err = scan_reader_bounded(io::BufReader::new(&unbounded[..]), 64, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let err_zero = scan_reader_bounded(io::BufReader::new(&raw[..]), 64, 0).unwrap_err();
        assert_eq!(err_zero.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn scan_reader_bounded_handles_exact_limit_lf_crlf_eof_bare_cr_and_over_limit() {
        // Payload length = 12 bytes ("INFO|api|123")
        for input in [
            b"INFO|api|123\n".as_slice(),
            b"INFO|api|123\r\n".as_slice(),
            b"INFO|api|123".as_slice(),
            b"INFO|api|12\r".as_slice(),
        ] {
            let summary = scan_reader_bounded(io::BufReader::new(input), 64, 12).unwrap();
            assert_eq!(summary.line_count, 1);
            assert_eq!(summary.valid_lines, 1);
        }

        // max_line_bytes + 1 rejected for LF, CRLF, EOF, and bare CR at EOF
        for oversized in [
            b"INFO|api|1234\n".as_slice(),
            b"INFO|api|1234\r\n".as_slice(),
            b"INFO|api|1234".as_slice(),
            b"INFO|api|123\r".as_slice(),
        ] {
            let err = scan_reader_bounded(io::BufReader::new(oversized), 64, 12).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn service_field_secrets_are_redacted_in_record_report_and_summary() {
        let line = "INFO|token=super_secret_123|ok";
        let record = LogRecord::parse_and_redact(line).expect("valid record");
        assert_eq!(record.level(), LogLevel::Info);
        assert_eq!(record.service(), "token=[REDACTED]");
        assert_eq!(record.message(), "ok");
        assert!(record.is_redacted());
        assert_eq!(record.preview(16).as_str(), "ok");
        assert_eq!(RedactedPreview::from_record(&record, 16).as_str(), "ok");

        let mut summary = ScanSummary::default();
        let report = summary.format_line_report(0, line, 64);
        assert!(!report.contains("super_secret_123"));
        assert!(report.contains("service=token=[REDACTED]"));
        assert!(report.contains("redacted=true"));
        assert_eq!(summary.redacted_lines, 1);
        assert_eq!(summary.counts_by_service.get("token=[REDACTED]"), Some(&1));
        assert!(
            summary
                .counts_by_service
                .keys()
                .all(|k| !k.contains("super_secret_123"))
        );
    }
}
