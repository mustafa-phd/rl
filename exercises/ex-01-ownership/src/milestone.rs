//! # تحدي الإنجاز للمستوى 1 (`Milestone`): ماسح ملفات السجلات الآمن
//!
//! يجمع هذا التحدي مهارات المستوى الأول كاملةً في مسار واقعي واحد:
//! - التحقق الصارم من مقاطع المسار عبر `Path::components()` لمنع `Path Traversal`.
//! - قراءة ملف سجل حقيقي من القرص مع معالجة أخطاء مهيكَلة دون `unwrap()`.
//! - التعافي من السطور التالفة مع تتبّع أرقامها (بدءًا من `1`).
//! - حجب الأسرار غير الحسّاس لحالة الأحرف عبر `Cow<'a, str>` دون تخصيص للسطور النظيفة.
//! - توليد معاينات `UTF-8` آمنة لا تنهار على العربية أو الإيموجي.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// أخطاء تشغيل ماسح ملفات السجلات في تحدي الإنجاز.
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
    /// معاينات `UTF-8` آمنة لرسائل السطور الصالحة بعد الحجب، مقصوصة عند `max_preview_bytes`.
    pub previews: Vec<String>,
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
/// 4. **حجب الأسرار الصفري النسخ:** احجب أي نمط مفتاح `secret` (غير حسّاس لحالة الأحرف،
///    بما في ذلك المفاتيح المقتبسة في JSON مثل `{"secret": "..."}` مع مسافات اختيارية حول `=` أو `:`
///    وقيم مقتبسة أو محدّدة بفواصل) داخل `MESSAGE` باستخدام `Cow<'a, str>`،
///    وزِد `redacted_lines` فقط عندما يحدث حجب فعلي (`Cow::Owned`).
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
AUDIT|auth-svc|SECRET= top_9912 ok=1
WARN|auth-svc|api_secret=\"my top secret\" user=alice
   
ERROR| |خدمة فارغة
INFO|auth-svc|ok|pipe|msg
WARN|auth-svc|{\"secret\": \"json_tok_77\"}
ERROR|auth-svc|   ";
        fs::write(&log_path, content).expect("كتابة ملف السجل المؤقت");

        let empty_result = scan_log_file(&base, "auth-svc", "empty.log", 12);
        let result = scan_log_file(&base, "auth-svc", "audit.log", 12);
        let _ = fs::remove_dir_all(&base);

        let empty_report = empty_result.expect("فحص ملف سجل فارغ يجب أن ينجح");
        assert_eq!(empty_report.path, empty_path);
        assert_eq!(empty_report.valid_lines, 0);
        assert!(empty_report.rejected_lines.is_empty());
        assert_eq!(empty_report.redacted_lines, 0);
        assert!(empty_report.previews.is_empty());

        let report = result.expect("يجب أن ينجح فحص الملف المؤقت");
        assert_eq!(report.path, log_path);
        assert_eq!(report.valid_lines, 5);
        assert_eq!(report.rejected_lines, vec![2, 5, 6, 9]);
        assert_eq!(report.redacted_lines, 3);

        // السطر 1: "مرحبا🦀 تسجيل سليم" مقصوص عند 12 بايت => "مرحبا" (10 بايتات لأن 🦀 يحتاج 4 بايتات).
        assert_eq!(report.previews.len(), 5);
        assert_eq!(report.previews[0], "مرحبا");

        // السطر 3 و 4: لا يجوز تسريب أي جزء من الأسرار في المعاينات.
        assert!(!report.previews[1].contains("top_9912"));
        assert!(report.previews[1].starts_with("SECRET=[REDA"));
        assert!(!report.previews[2].contains("my top secret"));
        assert!(report.previews[2].starts_with("api_secret=["));

        // السطر 7: رسالة صالحة تحتوي `|` تثبت التحليل الصفري عبر `split_once('|')`.
        assert_eq!(report.previews[3], "ok|pipe|msg");

        // السطر 8: حجب سر داخل مفتاح JSON مقتبس دون تسريب.
        assert!(!report.previews[4].contains("json_tok_77"));
        assert!(report.previews[4].starts_with(r#"{"secret":[R"#));
    }
}
