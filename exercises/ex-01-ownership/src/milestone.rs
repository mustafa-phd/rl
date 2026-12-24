//! # تحدي الإنجاز للمستوى 1 (`Milestone`): ماسح ملفات السجلات الآمن
//!
//! يجمع هذا التحدي مهارات المستوى الأول كاملةً في مسار واقعي واحد:
//! - التحقق الصارم من مقاطع المسار عبر `Path::components()` لمنع `Path Traversal`.
//! - قراءة ملف سجل حقيقي من القرص مع معالجة أخطاء مهيكَلة دون `unwrap()`.
//! - التعافي من السطور التالفة مع تتبّع أرقامها (بدءًا من `1`).
//! - حجب الأسرار عبر ماسح معجمي صفري النسخ (`Cow<'a, str>`) يحفظ صلاحية JSON ولا يسرّب القيم المحدّدة بفواصل.
//! - تجميع إحصاءات المستويات والخدمات عبر `HashMap` وتوليد معاينات `UTF-8` آمنة لا تنهار على العربية أو الإيموجي.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// أخطاء تشغيل ماسح ملفات السجلات في تحدي الإنجاز.
#[non_exhaustive]
#[derive(Debug)]
pub enum ScanError {
    /// أحد مقطعي المسار (`service` أو `file_name`) غير آمن أو فارغ أو يحتوي فواصل مسار.
    InvalidPath,
    /// فشل قراءة ملف السجل من نظام الملفات.
    Io(io::Error),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => write!(f, "مسار سجل غير آمن أو مرفوض أمنيًا"),
            Self::Io(err) => write!(f, "فشل قراءة ملف السجل: {err}"),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPath => None,
            Self::Io(err) => Some(err),
        }
    }
}

impl From<io::Error> for ScanError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// التقرير النهائي لفحص ملف سجل حقيقي.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// المسار الآمن الذي تم بناؤه وفحصه.
    pub path: PathBuf,
    /// عدد السطور الصالحة التي تم تحليلها بنجاح.
    pub valid_lines: usize,
    /// أرقام السطور التالفة (تبدأ من `1`) التي تم تجاوزها دون `panic!`.
    pub rejected_lines: Vec<usize>,
    /// عدد السطور الصالحة التي تطلّبت حجب أسرار (`Cow::Owned`).
    pub redacted_lines: usize,
    /// توزيع عدد السطور الصالحة حسب مستوى السجل (`INFO`, `WARN`, `ERROR`, `AUDIT`, ...).
    pub counts_by_level: HashMap<String, usize>,
    /// توزيع عدد السطور الصالحة حسب اسم الخدمة.
    pub counts_by_service: HashMap<String, usize>,
    /// معاينات `UTF-8` آمنة لرسائل السطور الصالحة بعد الحجب، مقصوصة عند `max_preview_bytes`.
    pub previews: Vec<String>,
}

/// يفحص تدفق سجل عبر قارئ متدفق (`io::BufRead`) سطرًا بسطر بذاكرة `O(1)` للقراءة
/// (دون تحميل الملف كاملًا عبر `read_to_string`/`read_to_end`)، ويُعيد [`ScanReport`].
///
/// يمكن لـ [`scan_log_file`] التحقق من المسار ثم فتح الملف داخل `io::BufReader` وتمريره إلى هذه الدالة.
#[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
pub fn scan_log_reader<R: io::BufRead>(
    reader: R,
    path: PathBuf,
    max_preview_bytes: usize,
) -> Result<ScanReport, ScanError> {
    todo!("نفّذ قراءة التدفق سطرًا بسطر عبر io::BufRead دون read_to_string/read_to_end")
}

/// يفحص ملف سجل حقيقيًا تحت `base_dir/service/file_name` وفق المتطلبات التالية:
///
/// 1. **التحقق من المسار:** يجب أن يكون كلٌّ من `service` و `file_name` مقطعًا مفردًا طبيعيًا
///    (`Component::Normal`) غير فارغ وخاليًا من `'/'` و `'\\'` و `'..'` و `'.'`؛ وإلا أعد `Err(ScanError::InvalidPath)`.
/// 2. **قراءة الملف:** اقرأ الملف نصيًا من القرص؛ عند أي خطأ I/O أعد `Err(ScanError::Io(_))`.
/// 3. **تحليل السطور والتعافي:** لكل سطر (بترقيم يبدأ من `1`):
///    - تجاهل السطور الفارغة (أو المكونة من مسافات فقط) باعتبارها سطورًا تالفة تُسجَّل في `rejected_lines`.
///    - السطر الصالح يتبع الصيغة `LEVEL|SERVICE|MESSAGE`: يُفصل حقلا `LEVEL` و `SERVICE` عند أول فاصلَي `'|'`،
///      ويحمل `MESSAGE` بقية السطر، ويفشل السطر إذا كان أي حقل فارغًا بعد `trim()`.
///    - أي سطر لا يطابق الصيغة يُضاف رقمه إلى `rejected_lines` دون `panic!`.
/// 4. **حجب الأسرار الصفري النسخ والإحصاءات:** احجب الأسرار في `MESSAGE` عبر الماسح المعجمي (`redact_secret_cow`)
///    مع الحفاظ على صلاحية JSON ومنع تسريب `AWS_SECRET_ACCESS_KEY`/`SECRET_KEY`/`secrets`/`secret=ab,cd`/`Bearer`،
///    وزِد `redacted_lines` فقط عند حدوث حجب فعلي (`Cow::Owned`)، وحدّث `counts_by_level` و`counts_by_service`.
/// 5. **معاينة `UTF-8` آمنة:** اقتطع كل رسالة محجوبة إلى حدّ `max_preview_bytes` بايت عند حدّ حرف صالح
///    وخزّنها في `previews` بالترتيب نفسه.
#[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
pub fn scan_log_file(
    base_dir: &Path,
    service: &str,
    file_name: &str,
    max_preview_bytes: usize,
) -> Result<ScanReport, ScanError> {
    todo!("نفّذ ماسح ملفات السجلات الآمن وفق المواصفة في تعليق التوثيق")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ex_01_milestone_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ))
    }

    #[test]
    fn milestone_rejects_path_traversal_and_missing_files() {
        let milestone_ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        milestone_ast
            .assert_non_exhaustive("src/milestone.rs", &["ScanError"])
            .expect("حارس #[non_exhaustive] على ScanError");

        let base = Path::new("/var/log");
        for (svc, file) in [
            ("", "app.log"),
            ("auth", ""),
            ("..", "app.log"),
            ("auth", ".."),
            ("../etc", "passwd"),
            ("auth", "sub/app.log"),
            ("auth", r"sub\app.log"),
            ("/etc", "passwd"),
            (".", "app.log"),
        ] {
            let err = scan_log_file(base, svc, file, 32)
                .expect_err("يجب رفض مقاطع المسار غير الآمنة قبل أي وصول للقرص");
            assert!(matches!(err, ScanError::InvalidPath));
            assert!(!err.to_string().is_empty());
            assert!(std::error::Error::source(&err).is_none());
        }

        let missing_base = unique_temp_dir("missing");
        let err = scan_log_file(&missing_base, "auth-svc", "does-not-exist.log", 32)
            .expect_err("يجب إرجاع خطأ I/O عند غياب الملف");
        assert!(!err.to_string().is_empty());
        assert!(std::error::Error::source(&err).is_some());
        assert!(matches!(err, ScanError::Io(e) if e.kind() == io::ErrorKind::NotFound));
    }

    #[test]
    fn milestone_scans_real_file_with_utf8_redaction_and_recovery() {
        let base = unique_temp_dir("scan");
        let svc_dir = base.join("auth-svc");
        fs::create_dir_all(&svc_dir).expect("إنشاء مجلد الاختبار المؤقت");
        let log_path = svc_dir.join("audit.log");
        let empty_path = svc_dir.join("empty.log");
        fs::write(&empty_path, "").expect("كتابة ملف سجل فارغ");

        let content = "\
INFO|auth-svc|مرحبا🦀 تسجيل سليم
corrupted_line_without_pipes
AUDIT|auth-svc|AWS_SECRET_ACCESS_KEY=abc123 secret=ab,cd
WARN|gw-svc|Authorization: Bearer eyJ_tok_99 user=alice
   
ERROR| |خدمة فارغة
INFO|auth-svc|ok|pipe|msg
WARN|gw-svc|{\"secret\":\"json_tok_77\"}
ERROR|auth-svc|   ";
        fs::write(&log_path, content).expect("كتابة ملف السجل المؤقت");

        let empty_result = scan_log_file(&base, "auth-svc", "empty.log", 12);
        let result = scan_log_file(&base, "auth-svc", "audit.log", 33);
        let _ = fs::remove_dir_all(&base);

        let empty_report = empty_result.expect("فحص ملف سجل فارغ يجب أن ينجح");
        assert_eq!(empty_report.path, empty_path);
        assert_eq!(empty_report.valid_lines, 0);
        assert!(empty_report.rejected_lines.is_empty());
        assert_eq!(empty_report.redacted_lines, 0);
        assert!(empty_report.counts_by_level.is_empty());
        assert!(empty_report.counts_by_service.is_empty());
        assert!(empty_report.previews.is_empty());

        let report = result.expect("يجب أن ينجح فحص الملف المؤقت");
        assert_eq!(report.path, log_path);
        assert_eq!(report.valid_lines, 5);
        assert_eq!(report.rejected_lines, vec![2, 5, 6, 9]);
        assert_eq!(report.redacted_lines, 3);
        assert_eq!(report.counts_by_level.get("INFO"), Some(&2));
        assert_eq!(report.counts_by_level.get("AUDIT"), Some(&1));
        assert_eq!(report.counts_by_level.get("WARN"), Some(&2));
        assert_eq!(report.counts_by_service.get("auth-svc"), Some(&3));
        assert_eq!(report.counts_by_service.get("gw-svc"), Some(&2));

        assert_eq!(report.previews.len(), 5);
        assert_eq!(report.previews[0], "مرحبا🦀 تسجيل سلي");

        // لا يجوز تسريب أي جزء من الأسرار أو `cd` في المعاينات
        assert!(!report.previews[1].contains("abc123"));
        assert!(!report.previews[1].contains("cd"));
        assert!(report.previews[1].starts_with("AWS_SECRET_ACCESS_KEY=[REDACTED]"));

        assert!(!report.previews[2].contains("eyJ_tok_99"));
        assert!(report.previews[2].starts_with("Authorization: Bearer [REDACTED]"));

        // السطر 7: رسالة صالحة تحتوي `|` تثبت التحليل الصفري عبر `split_once('|')`
        assert_eq!(report.previews[3], "ok|pipe|msg");

        // السطر 8: حجب سر داخل JSON مع الحفاظ التام على صلاحية JSON (`"[REDACTED]"`)
        assert!(!report.previews[4].contains("json_tok_77"));
        assert_eq!(report.previews[4], r#"{"secret":"[REDACTED]"}"#);

        // حارس بث O(1): يفشل إذا استخدم المتعلّم read_to_string/read_to_end بدل BufRead التدريجي
        let mut spy_reader =
            ex_guard_kit::StreamingBudgetReader::from_record_generator(256, 256, |idx| {
                if idx % 2 == 0 {
                    format!("AUDIT|auth-svc|SECRET_KEY=tok_{idx:04}\n")
                } else {
                    format!("INFO|gw-svc|event-{idx:04} ok\n")
                }
            });
        let stream_report = scan_log_reader(&mut spy_reader, PathBuf::from("stream.log"), 48)
            .expect("المعالجة التدفقية في scan_log_reader يجب أن تنجح");
        assert_eq!(stream_report.valid_lines, 256);
        assert_eq!(stream_report.redacted_lines, 128);
        assert!(stream_report.rejected_lines.is_empty());
        spy_reader
            .check_streaming_compliant()
            .expect("يجب معالجة السجلات عبر BufRead دون read_to_string/read_to_end");
    }
}
