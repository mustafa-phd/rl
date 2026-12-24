//! مكتبة ماسح السجلات الصفري النسخ للمستوى 1 المعتمدة على `redact-primitives`.
//!
//! - يفوّض تحليل المستويات (`LogLevel`) والاقتطاع الآمن (`safe_utf8_prefix`) وحجب الأسرار
//!   (`redact_secrets`) إلى الحزمة المشتركة `redact-primitives`.
//! - يحدّث عدّاد الخدمات عبر `HashMap::get_mut` قبل أي تخصيص `to_owned()` لتفادي تخصيص
//!   سلاسل مكرّرة لمفاتيح الخدمات المعروفة.
//! - يقرأ الملفات تدفقيًا سطرًا بسطر عبر `BufReader::read_line` ومخزن `String` واحد قابل لإعادة الاستخدام.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Component, Path, PathBuf};

pub use redact_primitives::{LogLevel, redact_secrets, safe_utf8_prefix as safe_prefix};

/// سجل محلَّل صفري النسخ بصيغة `LEVEL|SERVICE|MESSAGE` مع حجب الأسرار عبر `Cow<'a, str>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord<'a> {
    pub level: LogLevel,
    pub service: &'a str,
    pub message: Cow<'a, str>,
}

impl<'a> LogRecord<'a> {
    /// يحلّل سطرًا واحدًا بصيغة `LEVEL|SERVICE|MESSAGE` ويحجب الأسرار في رسالته.
    pub fn parse_and_redact(line: &'a str) -> Option<Self> {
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

    /// يعيد `true` إذا تم حجب سرّ واحد على الأقل داخل الرسالة (`Cow::Owned`).
    pub fn is_redacted(&self) -> bool {
        matches!(self.message, Cow::Owned(_))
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
    /// يحدّث الإحصاءات لسطر واحد دون طباعة (مفيد لاختبارات ميزانية التخصيص والمسارات الصامتة).
    pub fn record_line_silent<'a>(&mut self, line: &'a str) -> Option<LogRecord<'a>> {
        self.line_count += 1;
        let (bytes, chars) = text_stats(line);
        self.total_bytes += bytes;
        self.total_chars += chars;

        match LogRecord::parse_and_redact(line) {
            Some(record) => {
                self.valid_lines += 1;
                if record.is_redacted() {
                    self.redacted_lines += 1;
                }
                *self.counts_by_level.entry(record.level).or_insert(0) += 1;
                record_service_hit(&mut self.counts_by_service, record.service);
                Some(record)
            }
            None => {
                self.malformed_lines += 1;
                None
            }
        }
    }

    /// يحدّث الإحصاءات لسطر واحد ويطبع معاينته الآمنة.
    pub fn record_line(&mut self, idx: usize, line: &str, max_preview_bytes: usize) {
        let (bytes, chars) = text_stats(line);
        match self.record_line_silent(line) {
            Some(record) => {
                let preview = safe_prefix(record.message.as_ref(), max_preview_bytes);
                println!(
                    "line[{idx}] level={} service={} redacted={} bytes={bytes} chars={chars} preview=\"{preview}\"",
                    record.level.as_str(),
                    record.service,
                    record.is_redacted()
                );
            }
            None => {
                let preview = safe_prefix(line, max_preview_bytes);
                println!("line[{idx}] malformed bytes={bytes} chars={chars} preview=\"{preview}\"");
            }
        }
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

/// يقرأ تدفق سجل سطرًا بسطر عبر `BufRead::read_line` ومخزن `String` واحد قابل لإعادة الاستخدام.
pub fn scan_reader<R: BufRead>(mut reader: R, max_preview_bytes: usize) -> io::Result<ScanSummary> {
    let mut summary = ScanSummary::default();
    let mut line_buf = String::new();
    let mut idx = 0usize;

    loop {
        line_buf.clear();
        let bytes_read = reader.read_line(&mut line_buf)?;
        if bytes_read == 0 {
            break;
        }
        let line = line_buf.strip_suffix('\n').unwrap_or(&line_buf);
        let line = line.strip_suffix('\r').unwrap_or(line);
        summary.record_line(idx, line, max_preview_bytes);
        idx += 1;
    }

    Ok(summary)
}

/// يقرأ ملف سجل حقيقيًا تدفقيًا عبر `BufReader` ويفحص سطوره بحدود `UTF-8` آمنة دون تحميل الملف كاملًا في الذاكرة.
pub fn scan_file(path: &Path, max_preview_bytes: usize) -> Result<ScanSummary, io::Error> {
    let file = fs::File::open(path)?;
    scan_reader(io::BufReader::new(file), max_preview_bytes)
}
