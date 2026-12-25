//! # تحدي الإنجاز للمستوى 1 (`Milestone`): ماسح ملفات السجلات الآمن
//!
//! يجمع هذا التحدي مهارات المستوى الأول كاملةً في مسار واقعي واحد بصياغة المستوى الأول فقط:
//! - التحقق الصارم من مقاطع المسار عبر `Path::components()` لمنع `Path Traversal`.
//! - قراءة ملف سجل حقيقي من القرص عبر `std::fs::read_to_string` وإعادة `Result<..., io::Error>` دون `unwrap()`.
//! - التعافي من السطور التالفة مع تتبّع أرقامها (بدءًا من `1`).
//! - حجب الأسرار عبر ماسح معجمي صفري النسخ (`Cow<'a, str>`) يحفظ صلاحية JSON ولا يسرّب القيم المحدّدة بفواصل.
//! - تجميع إحصاءات المستويات والخدمات عبر `HashMap` وتوليد معاينات `UTF-8` آمنة لا تنهار على العربية أو الإيموجي.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

/// الصفّ التقريري المُعاد من [`scan_log_file`]:
/// `(path, valid_lines, rejected_lines, redacted_lines, counts_by_level, counts_by_service, previews)`.
pub type ScanReportTuple = (
    PathBuf,
    usize,
    Vec<usize>,
    usize,
    HashMap<String, usize>,
    HashMap<String, usize>,
    Vec<String>,
);

/// يفحص ملف سجل حقيقيًا تحت `base_dir/service/file_name` وفق المتطلبات التالية:
///
/// 1. **التحقق من المسار:** يجب أن يكون كلٌّ من `service` و `file_name` مقطعًا مفردًا طبيعيًا
///    (`Component::Normal`) غير فارغ وخاليًا من `'/'` و `'\\'` و `'..'` و `'.'`؛
///    وإلا أعد `Err(io::Error::new(io::ErrorKind::InvalidInput, ...))`.
/// 2. **قراءة الملف:** اقرأ الملف نصيًا عبر `std::fs::read_to_string` وأعد أي خطأ `io::Error` عبر `?`.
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
) -> Result<ScanReportTuple, io::Error> {
    todo!("نفّذ ماسح ملفات السجلات الآمن وفق المواصفة في تعليق التوثيق")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_nanos(),
            Err(_) => 0,
        };
        std::env::temp_dir().join(format!(
            "ex_01_milestone_{tag}_{}_{}",
            std::process::id(),
            nanos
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
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(!err.to_string().is_empty());
        }

        let missing_base = unique_temp_dir("missing");
        let err = scan_log_file(&missing_base, "auth-svc", "does-not-exist.log", 32)
            .expect_err("يجب إرجاع خطأ I/O عند غياب الملف");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!err.to_string().is_empty());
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

        let (
            empty_out_path,
            empty_valid,
            empty_rejected,
            empty_redacted,
            empty_levels,
            empty_services,
            empty_previews,
        ) = empty_result.expect("فحص ملف سجل فارغ يجب أن ينجح");
        assert_eq!(empty_out_path, empty_path);
        assert_eq!(empty_valid, 0);
        assert!(empty_rejected.is_empty());
        assert_eq!(empty_redacted, 0);
        assert!(empty_levels.is_empty());
        assert!(empty_services.is_empty());
        assert!(empty_previews.is_empty());

        let (
            path,
            valid_lines,
            rejected_lines,
            redacted_lines,
            counts_by_level,
            counts_by_service,
            previews,
        ) = result.expect("يجب أن ينجح فحص الملف المؤقت");
        assert_eq!(path, log_path);
        assert_eq!(valid_lines, 5);
        assert_eq!(rejected_lines, vec![2, 5, 6, 9]);
        assert_eq!(redacted_lines, 3);
        assert_eq!(counts_by_level.get("INFO"), Some(&2));
        assert_eq!(counts_by_level.get("AUDIT"), Some(&1));
        assert_eq!(counts_by_level.get("WARN"), Some(&2));
        assert_eq!(counts_by_service.get("auth-svc"), Some(&3));
        assert_eq!(counts_by_service.get("gw-svc"), Some(&2));

        assert_eq!(previews.len(), 5);
        assert_eq!(previews[0], "مرحبا🦀 تسجيل سلي");

        // لا يجوز تسريب أي جزء من الأسرار أو `cd` في المعاينات
        assert!(!previews[1].contains("abc123"));
        assert!(!previews[1].contains("cd"));
        assert!(previews[1].starts_with("AWS_SECRET_ACCESS_KEY=[REDACTED]"));

        assert!(!previews[2].contains("eyJ_tok_99"));
        assert!(previews[2].starts_with("Authorization: Bearer [REDACTED]"));

        // السطر 7: رسالة صالحة تحتوي `|` تثبت التحليل الصفري عبر `split_once('|')`
        assert_eq!(previews[3], "ok|pipe|msg");

        // السطر 8: حجب سر داخل JSON مع الحفاظ التام على صلاحية JSON (`"[REDACTED]"`)
        assert!(!previews[4].contains("json_tok_77"));
        assert_eq!(previews[4], r#"{"secret":"[REDACTED]"}"#);
    }
}
