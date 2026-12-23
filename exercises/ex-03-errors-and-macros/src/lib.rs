//! # مختبر المستوى 3: Cargo، هندسة الأخطاء، المحاكاة، الماكروز، التدفقات، و SemVer
//!
//! الهدف: إتقان المهارات الست الأساسية في هندسة Rust الإنتاجية بصفر تبعيات خارجية:
//! 1. **التمرين 1 (درس 3.2):** هرمية أخطاء مكتبة (`ConfigError`) و `parse_port`.
//! 2. **التمرين 2 (درس 3.3):** عزل تبعية الوقت خلف سمة `Clock` واختبارها حتميًا.
//! 3. **التمرين 3 (درس 3.5):** معالجة التدفقات المخزَّنة مؤقتًا (`filter_lines`) وفصل `stdout`/`stderr` مع `ExitCode` (`emit_report`).
//! 4. **التمرين 4 (درس 3.4):** الماكروز التصريحية النظيفة (`sum_squared!` و `kv_pairs!`).
//! 5. **التمرين 5 (درس 3.1):** تغليف حدود الرؤية (`workspace_auth`) وتوحيد الميزات الإضافية (`resolve_additive_features` و `audit-tags`).
//! 6. **التمرين 6 (درس 3.6):** قواعد توافق `SemVer` في Cargo ومعالجة تعداد `#[non_exhaustive]` عبر حدود الحزم.
//! 7. **التدريبات (`drills/`):** 5 ملفات تشخيص أخطاء مترجم ونظافة ماكروز وتماسك سمات تُختبر عبر `drills_compile_and_pass`.
//! 8. **تحدي الإنجاز (`src/milestone.rs`):** خط أنابيب التحقق والتشخيص الحتمي للسياسات.
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros
//! cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --all-features
//! ```

#![forbid(unsafe_code)]

pub mod milestone;

use std::fmt;
use std::io::{self, BufRead, Write};
use std::num::ParseIntError;
use std::process::ExitCode;

// ============================================================================
// التمرين 1 (درس 3.2): هندسة الأخطاء — Display و Error::source() و From و `?`
// ============================================================================

/// هرمية أخطاء مكتبة مُنمَّطة لقراءة رقم منفذ شبكة صالح (`1024..=65535`).
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// المدخل فارغ أو يحتوي مسافات فقط.
    EmptyInput,
    /// تعذّر تحليل النص كرقم `u16` مع حفظ السبب الأصلي.
    InvalidPort(ParseIntError),
    /// الرقم خارج النطاق غير المميّز (`1024..=65535`).
    OutOfRange(u16),
}

impl fmt::Display for ConfigError {
    /// المتطلبات:
    /// - رسالة عرض غير فارغة لكل حالة.
    /// - في `InvalidPort(_)`: لا تكرّر نص `ParseIntError` الداخلي لأن `Error::source()` يعرّضه بالفعل.
    /// - في `OutOfRange(p)`: يجب أن تتضمن الرسالة رقم المنفذ `p`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("نفّذ Display لـ ConfigError وفق المتطلبات")
    }
}

impl std::error::Error for ConfigError {
    /// يحافظ على سلسلة الأسباب (`Error Chain`) بإرجاع السبب الأصلي للحالات التي تغلّف خطأً داخليًا فقط.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        todo!("نفّذ Error::source() لـ ConfigError")
    }
}

impl From<ParseIntError> for ConfigError {
    /// تحويل تلقائي يتيح انتشار `ParseIntError` عبر عامل `?`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    fn from(err: ParseIntError) -> Self {
        todo!("نفّذ From<ParseIntError> لـ ConfigError")
    }
}

/// يحلّل نص منفذ خام ويعيد رقمًا صالحًا في النطاق غير المحجوز `1024..=65535`.
///
/// المتطلبات والحالات الحدّية:
/// - المسافات الطرفية مسموحة؛ النص الفارغ أو المكون من مسافات فقط يعيد `Err(ConfigError::EmptyInput)`.
/// - النص غير الرقمي أو السالب أو المتجاوز لحدود `u16` يعيد `Err(ConfigError::InvalidPort(_))`.
/// - المنافذ الأصغر من `1024` (بما فيها `0`) تعيد `Err(ConfigError::OutOfRange(port))`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    todo!("نفّذ parse_port وفق المواصفة")
}

// ============================================================================
// التمرين 2 (درس 3.3): الاختبار والمحاكاة — عزل الوقت خلف Trait (`Clock`)
// ============================================================================

/// سمة صغيرة تعزل مصدر الوقت عن منطق الأعمال لإتاحة اختبارات حتمية سريعة.
pub trait Clock {
    /// يعيد الوقت الحالي بالثواني منذ نقطة مرجعية.
    fn now_secs(&self) -> u64;
}

/// يتحقق إن كانت صلاحية عنصر تنتهي عند `expires_at` قد انقضت وفق الساعة `clock`.
///
/// القاعدة الحدّية: يُعدّ العنصر منتهيًا عند لحظة الانتهاء تمامًا وما بعدها.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool {
    todo!("نفّذ is_expired وفق القاعدة الحدّية")
}

// ============================================================================
// التمرين 3 (درس 3.5): التدفقات المخزَّنة مؤقتًا ونظافة عمليات نظام التشغيل
// ============================================================================

/// يرشّح الأسطر التي تحتوي `needle` من `reader` ويكتبها إلى `writer`، ثم يعيد عدد الأسطر المطابقة.
///
/// المتطلبات:
/// - المعالجة سطرًا بسطر دون تحميل التدفق كاملًا في الذاكرة، مع التعامل السليم مع نهايات `LF` و `CRLF`.
/// - تفريغ `writer` صراحةً قبل الإرجاع (حتى عند عدم وجود مطابقات) وتمرير أي خطأ I/O دون ابتلاعه.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn filter_lines<R: BufRead, W: Write>(reader: R, writer: W, needle: &str) -> io::Result<usize> {
    todo!("نفّذ filter_lines وفق المتطلبات")
}

/// يفصل البيانات الصافية على `stdout` عن التشخيص على `stderr` ويعيد رمز خروج صريحًا (`ExitCode`).
///
/// المتطلبات:
/// - إذا كان `skipped > 0`: اكتب سطر تحذير على `stderr` يحتوي `"WARN"` والعدد `skipped`، وإلا اترك `stderr` فارغًا.
/// - اكتب سطر JSON صافٍ على `stdout` بالصيغة `{"matched":<matched>}` دون أي تحذيرات على `stdout`.
/// - أي فشل في الكتابة أو التفريغ على أي من التدفقين يجب أن يعيد `ExitCode::FAILURE`، وإلا `ExitCode::SUCCESS`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn emit_report<W1: Write, W2: Write>(
    stdout: W1,
    stderr: W2,
    matched: usize,
    skipped: usize,
) -> ExitCode {
    todo!("نفّذ emit_report وفق المتطلبات")
}

// ============================================================================
// التمرين 4 (درس 3.4): ماكرو تصريحي (`macro_rules!`) بنظافة نطاقية وبلا تقييم مزدوج
// ============================================================================

/// دالة مساعدة داخلية لقالب البداية فقط.
#[doc(hidden)]
pub fn __macro_todo() -> u64 {
    todo!("نفّذ الماكرو sum_squared! وفق المواصفة")
}

/// ماكرو تصريحي يجمع مربّعات عدد متغيّر من تعبيرات `u64`.
///
/// المتطلبات والثوابت:
/// - الاستدعاء الفارغ يعيد `0u64`؛ وتُقبل الفاصلة الختامية الاختيارية.
/// - كل تعبير يُقيَّم مرةً واحدةً فقط (منع التقييم المزدوج) مع الحفاظ على أولوية العمليات في التعبيرات المركّبة.
/// - نظافة نطاقية كاملة ضد تصادم أسماء المتغيرات المحلية لدى المستدعي.
#[macro_export]
macro_rules! sum_squared {
    () => {
        $crate::__macro_todo()
    };
    ( $( $x:expr ),+ $(,)? ) => {{
        $( let _ = $x; )+
        $crate::__macro_todo()
    }};
}

/// دالة مساعدة داخلية لقالب البداية لملتهم الرموز `kv_pairs!`.
#[doc(hidden)]
pub fn __kv_pairs_todo() -> Vec<(&'static str, String)> {
    todo!("نفّذ الماكرو kv_pairs! وفق المواصفة")
}

/// ماكرو تصريحي يحلّل بنودًا غير متجانسة بأي ترتيب إلى `Vec<(&'static str, String)>`.
///
/// الصيغ المدعومة (بعدد صفر أو أكثر):
/// - `flag <name>;` -> اسم المعرّف مع القيمة `"true"`.
/// - `set <name> = <expr>;` -> اسم المعرّف مع التمثيل النصي لقيمة التعبير (تُقيَّم مرةً واحدةً فقط).
///
/// يجب أن يعمل الماكرو من أي وحدة فرعية مع نظافة نطاقية كاملة.
#[macro_export]
macro_rules! kv_pairs {
    ( $($tokens:tt)* ) => {{ $crate::__kv_pairs_todo() }};
}

// ============================================================================
// التمرين 5 (درس 3.1): حدود الرؤية (pub / pub(crate) / pub(super)) والميزات الإضافية
// ============================================================================

/// وحدة تمثّل حزمة مكتبة منظَّمة بحدود رؤية دقيقة دون تسريب أنواع خاصة (`private-in-public`).
pub mod workspace_auth {
    mod internal {
        /// يطبّع اسم المستخدم بإزالة المسافات الطرفية وتحويله لأحرف ASCII صغيرة.
        /// مرئية للوحدة الأب فقط عبر `pub(super)`.
        #[expect(
            dead_code,
            unused_variables,
            reason = "تمرين بداية غير محلول وتُستدعى داخل issue_token بعد الحل"
        )]
        pub(super) fn normalize_user(raw: &str) -> String {
            todo!("نفّذ تطبيع اسم المستخدم")
        }
    }

    /// يكوّن وسمًا منظَّمًا بالصيغة `"{scope}:{user}"` داخل الحزمة الحالية فقط (`pub(crate)`).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "تمرين بداية غير محلول وتُستدعى داخل issue_token بعد الحل"
        )
    )]
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub(crate) fn scoped_label(scope: &str, user: &str) -> String {
        todo!("نفّذ تكوين الوسم المنظّم")
    }

    /// رمز مصادقة عام بحقل خاص يحافظ على التغليف ويمنع تسريب التفاصيل الداخلية.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScopedToken(String);

    impl ScopedToken {
        /// يعيد تمثيل الرمز النصي للقراءة فقط دون كشف الحقل الداخلي.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    /// يُصدر `ScopedToken` بنطاق `"tok"` بعد تطبيع اسم المستخدم، أو يعيد `None` إذا كان الاسم فارغًا بعد التطبيع.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn issue_token(raw_user: &str) -> Option<ScopedToken> {
        todo!("نفّذ إصدار ScopedToken وفق المتطلبات")
    }
}

/// يوحّد ويتحقق من مجموعة ميزات Cargo إضافية (`Additive Features`) مطلوبة عبر أعضاء مساحة عمل.
///
/// المتطلبات:
/// - إذا وردت أي ميزة في `requested` غير موجودة في `allowed`، أعد `Err(feature)` لأول ميزة غير معروفة بالترتيب.
/// - خلاف ذلك أعد `Ok(Vec<&'a str>)` مرتَّبًا تصاعديًا وبلا تكرار.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn resolve_additive_features<'a>(
    requested: &[&'a str],
    allowed: &[&'a str],
) -> Result<Vec<&'a str>, &'a str> {
    todo!("نفّذ توحيد والتحقق من الميزات الإضافية")
}

/// دالة اختيارية إضافية لا تُترجم إلا عند تفعيل الميزة `audit-tags`.
///
/// المطلوب: إرجاع النص بالصيغة `"audit[<token>]"` دون كسر البناء الافتراضي عند تعطيل الميزة.
#[cfg(feature = "audit-tags")]
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn format_audit_tag(token: &workspace_auth::ScopedToken) -> String {
    todo!("نفّذ تنسيق وسم التدقيق للميزة الاختيارية")
}

// ============================================================================
// التمرين 6 (درس 3.6): توافق Cargo SemVer وقابلية التطور بـ `#[non_exhaustive]`
// ============================================================================

/// رقم إصدار دلالي (`MAJOR.MINOR.PATCH`) لفحص قواعد التوافق في Cargo (`^`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SemVer {
    /// ينشئ قيمة `SemVer` جديدة.
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// يتحقق إن كانت الترقية من `self` إلى `next` متوافقة وفق قاعدة `^` في Cargo
    /// للفئات الثلاث (`>= 1.0.0`، و `0.x.y`، و `0.0.x`)، مع رفض أي تراجع في الإصدار.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn is_cargo_compatible(self, next: Self) -> bool {
        todo!("نفّذ فحص توافق Cargo SemVer للحالات الثلاث")
    }
}

/// حالة استجابة عامة قابلة للتطور المستقبلي دون كسر `SemVer`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiStatus {
    /// الطلب نجح.
    Ok,
    /// تجاوز حد المعدّل ويمكن إعادة المحاولة.
    RateLimited,
    /// الخدمة في وضع صيانة مؤقت.
    Maintenance,
}

/// يصنّف حالة الاستجابة إلى تسمية مستقرة: `"ok"` لـ `Ok`، `"retry"` لـ `RateLimited`،
/// و `"other"` لأي حالة أخرى (بما فيها الحالات المستقبلية).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn classify_api_status(status: ApiStatus) -> &'static str {
    todo!("نفّذ تصنيف ApiStatus مع تغطية الحالات المستقبلية")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;
    use std::fs;
    use std::io::BufReader;
    use std::path::Path;
    use std::process::Command;

    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // ------------------------------------------------------------------------
    // اختبارات التمرين 1: هندسة الأخطاء
    // ------------------------------------------------------------------------

    #[test]
    fn parse_port_accepts_valid_and_trimmed_ports() {
        assert_eq!(parse_port("8080"), Ok(8080));
        assert_eq!(parse_port("  1024  "), Ok(1024));
        assert_eq!(parse_port("65535"), Ok(65535));
    }

    #[test]
    fn parse_port_rejects_empty_invalid_and_privileged_ports() {
        assert_eq!(parse_port(""), Err(ConfigError::EmptyInput));
        assert_eq!(parse_port("   \t "), Err(ConfigError::EmptyInput));
        assert_eq!(parse_port("0"), Err(ConfigError::OutOfRange(0)));
        assert_eq!(parse_port("80"), Err(ConfigError::OutOfRange(80)));
        assert_eq!(parse_port("1023"), Err(ConfigError::OutOfRange(1023)));
        assert!(matches!(
            parse_port("not_a_port"),
            Err(ConfigError::InvalidPort(_))
        ));
        assert!(matches!(
            parse_port("65536"),
            Err(ConfigError::InvalidPort(_))
        ));
        assert!(matches!(parse_port("-1"), Err(ConfigError::InvalidPort(_))));
    }

    #[test]
    fn config_error_display_from_and_source_chain() {
        assert_send_sync_static::<ConfigError>();

        let empty = ConfigError::EmptyInput;
        assert!(!empty.to_string().is_empty());
        assert!(empty.source().is_none());

        let out_of_range = ConfigError::OutOfRange(80);
        assert!(out_of_range.to_string().contains("80"));
        assert!(out_of_range.source().is_none());

        let raw_err = "abc".parse::<u16>().unwrap_err();
        let converted = ConfigError::from(raw_err.clone());
        assert_eq!(converted, ConfigError::InvalidPort(raw_err.clone()));
        let display = converted.to_string();
        assert!(!display.is_empty());
        assert!(
            !display.contains(&raw_err.to_string()),
            "لا تكرّر نص ParseIntError في Display لأن Error::source() يعرّضه بالفعل"
        );
        assert!(
            converted
                .source()
                .and_then(|s| s.downcast_ref::<ParseIntError>())
                .is_some(),
            "يجب أن يعيد Error::source() السبب الأصلي ParseIntError القابل لـ downcast_ref"
        );
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 2: المحاكاة الحتمية عبر Clock / FakeClock
    // ------------------------------------------------------------------------

    struct FakeClock(u64);

    impl Clock for FakeClock {
        fn now_secs(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn clock_expiration_respects_exact_boundary() {
        assert!(!is_expired(100, &FakeClock(99)));
        assert!(is_expired(100, &FakeClock(100)));
        assert!(is_expired(100, &FakeClock(101)));
    }

    #[test]
    fn clock_expiration_is_monotonic() {
        for t in [0, 1, 50, 99] {
            assert!(!is_expired(100, &FakeClock(t)));
        }
        for t in [100, 101, 500, u64::MAX] {
            assert!(is_expired(100, &FakeClock(t)));
        }
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 3: التدفقات و flush() ونظافة العمليات (stdout/stderr/ExitCode)
    // ------------------------------------------------------------------------

    struct FlushTrackingWriter {
        buf: Vec<u8>,
        flushed: bool,
    }

    impl FlushTrackingWriter {
        fn new() -> Self {
            Self {
                buf: Vec::new(),
                flushed: false,
            }
        }
    }

    impl Write for FlushTrackingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.flushed = false;
            self.buf.write(data)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FlushFailingWriter;

    impl Write for FlushFailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::WriteZero, "flush failed"))
        }
    }

    #[test]
    fn filter_lines_filters_matching_lines_and_flushes() {
        let input = b"INFO started\r\nERROR disk full\r\nWARN retry\nERROR timeout\n";
        let mut writer = FlushTrackingWriter::new();

        let matched = filter_lines(BufReader::new(&input[..]), &mut writer, "ERROR")
            .expect("يجب أن تنجح عملية الترشيح");

        assert_eq!(matched, 2);
        assert!(
            writer.flushed,
            "يجب استدعاء writer.flush()? صراحةً قبل إرجاع النتيجة"
        );
        let output = String::from_utf8(writer.buf).expect("UTF-8 صالح");
        assert_eq!(output, "ERROR disk full\nERROR timeout\n");
    }

    #[test]
    fn filter_lines_propagates_flush_errors_and_handles_empty_input() {
        let mut empty_writer = FlushTrackingWriter::new();
        let matched = filter_lines(BufReader::new(&b""[..]), &mut empty_writer, "ERROR")
            .expect("التدفق الفارغ صالح");
        assert_eq!(matched, 0);
        assert!(
            empty_writer.flushed,
            "يجب استدعاء flush() حتى للتدفق الفارغ"
        );

        let err = filter_lines(
            BufReader::new(&b"ERROR line\n"[..]),
            FlushFailingWriter,
            "ERROR",
        )
        .expect_err("يجب تمرير خطأ flush() دون تجاهله");
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn emit_report_separates_stdout_data_from_stderr_diagnostics() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = emit_report(&mut out, &mut err, 2, 1);

        assert_eq!(code, ExitCode::SUCCESS);
        let stdout_str = String::from_utf8(out).unwrap();
        let stderr_str = String::from_utf8(err).unwrap();

        assert_eq!(stdout_str.trim(), r#"{"matched":2}"#);
        assert!(!stdout_str.contains("WARN"), "لا تلوّث stdout بالتحذيرات!");
        assert!(stderr_str.contains("WARN") && stderr_str.contains('1'));

        let (mut out_clean, mut err_clean) = (Vec::new(), Vec::new());
        let code_clean = emit_report(&mut out_clean, &mut err_clean, 5, 0);
        assert_eq!(code_clean, ExitCode::SUCCESS);
        assert_eq!(
            String::from_utf8(out_clean).unwrap().trim(),
            r#"{"matched":5}"#
        );
        assert!(err_clean.is_empty());
    }

    #[test]
    fn emit_report_returns_failure_on_write_error() {
        let mut err = Vec::new();
        assert_eq!(
            emit_report(FailingWriter, &mut err, 3, 0),
            ExitCode::FAILURE
        );

        let mut out = Vec::new();
        assert_eq!(
            emit_report(&mut out, FailingWriter, 3, 2),
            ExitCode::FAILURE
        );
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 4: الماكرو التصريحي (التكرار، النظافة، ومنع التقييم المزدوج)
    // ------------------------------------------------------------------------

    #[test]
    fn sum_squared_handles_empty_variadic_and_trailing_comma() {
        assert_eq!(sum_squared!(), 0u64);
        assert_eq!(sum_squared!(3), 9u64);
        assert_eq!(sum_squared!(1, 2, 3), 14u64);
        assert_eq!(sum_squared!(2, 4, 5,), 45u64);
        // التحقق من أولوية العمليات في التعبيرات المركّبة: (1+2)^2 + (2+2)^2 = 9 + 16 = 25
        assert_eq!(
            sum_squared!(1 + 2, {
                let x = 2;
                x + 2
            }),
            25u64
        );
    }

    #[test]
    fn sum_squared_is_hygienic_and_avoids_double_evaluation() {
        let total = 999u64;
        let val = 777u64;

        let mut calls = 0u64;
        let mut next = || {
            calls += 1;
            calls
        };

        let result = sum_squared!(next(), next(), next());
        assert_eq!(result, 14);
        assert_eq!(calls, 3, "لا يجوز تقييم التعبير أكثر من مرة");
        assert_eq!(total, 999);
        assert_eq!(val, 777);
    }

    mod nested_macro_caller {
        #[allow(unused_mut, unused_variables)]
        pub fn run_kv() -> (Vec<(&'static str, String)>, u16) {
            let entries = "caller_entries";
            let out = "caller_out";
            let mut evals = 0u16;
            let mut next_val = |base: u16| {
                evals += 1;
                base + evals
            };
            let pairs = crate::kv_pairs! {
                flag strict_tls;
                set port = next_val(8442);
                flag audit;
                set mode = "enforcing";
                set timeout = 10 + 20;
            };
            assert_eq!(entries, "caller_entries");
            assert_eq!(out, "caller_out");
            (pairs, evals)
        }
    }

    #[test]
    fn kv_pairs_tt_muncher_parses_mixed_flags_and_assignments() {
        let (pairs, evals) = nested_macro_caller::run_kv();
        assert_eq!(evals, 1, "يجب تقييم تعبير set مرةً واحدةً فقط");
        assert_eq!(
            pairs,
            vec![
                ("strict_tls", "true".to_string()),
                ("port", "8443".to_string()),
                ("audit", "true".to_string()),
                ("mode", "enforcing".to_string()),
                ("timeout", "30".to_string()),
            ]
        );

        let empty = kv_pairs! {};
        assert!(empty.is_empty());
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 5 (درس 3.1): حدود الرؤية والميزات الإضافية
    // ------------------------------------------------------------------------

    #[test]
    fn workspace_auth_encapsulates_visibility_and_issues_tokens() {
        assert_send_sync_static::<workspace_auth::ScopedToken>();
        assert_eq!(workspace_auth::scoped_label("tok", "alice"), "tok:alice");

        let token =
            workspace_auth::issue_token("  Admin  ").expect("يجب إصدار رمز صالح بعد التطبيع");
        assert_eq!(token.as_str(), "tok:admin");
        assert_eq!(workspace_auth::issue_token("   \t  "), None);
    }

    #[test]
    fn resolve_additive_features_deduplicates_sorts_and_rejects_unknown() {
        let allowed = ["audit-tags", "json", "metrics"];

        let resolved = resolve_additive_features(&["json", "audit-tags", "json"], &allowed)
            .expect("الميزات الصالحة يجب أن تُوحَّد دون تكرار");
        assert_eq!(resolved, vec!["audit-tags", "json"]);

        let empty = resolve_additive_features(&[], &allowed)
            .expect("القائمة الفارغة صالحة تحت default = []");
        assert!(empty.is_empty());

        assert_eq!(
            resolve_additive_features(&["json", "sync-only"], &allowed),
            Err("sync-only")
        );
        assert_eq!(resolve_additive_features(&[""], &allowed), Err(""));
        assert_eq!(
            resolve_additive_features(&["json", "json", "unknown-feat", "also-unknown"], &allowed),
            Err("unknown-feat")
        );
    }

    #[cfg(feature = "audit-tags")]
    #[test]
    fn additive_audit_tags_feature_formats_token_without_breaking_default() {
        let token = workspace_auth::issue_token("SecOps").expect("رمز صالح");
        assert_eq!(format_audit_tag(&token), "audit[tok:secops]");
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 6 (درس 3.6): قواعد توافق SemVer و #[non_exhaustive]
    // ------------------------------------------------------------------------

    #[test]
    fn semver_cargo_compatibility_rules_for_1x_0x_and_00x() {
        let v1 = SemVer::new(1, 2, 0);
        assert!(v1.is_cargo_compatible(SemVer::new(1, 2, 0)));
        assert!(v1.is_cargo_compatible(SemVer::new(1, 2, 5)));
        assert!(v1.is_cargo_compatible(SemVer::new(1, 3, 0)));
        assert!(!v1.is_cargo_compatible(SemVer::new(1, 1, 9)));
        assert!(!v1.is_cargo_compatible(SemVer::new(2, 0, 0)));

        let v02 = SemVer::new(0, 2, 1);
        assert!(v02.is_cargo_compatible(SemVer::new(0, 2, 1)));
        assert!(v02.is_cargo_compatible(SemVer::new(0, 2, 5)));
        assert!(!v02.is_cargo_compatible(SemVer::new(0, 2, 0)));
        assert!(!v02.is_cargo_compatible(SemVer::new(0, 3, 0)));
        assert!(!v02.is_cargo_compatible(SemVer::new(1, 0, 0)));

        let v002 = SemVer::new(0, 0, 2);
        assert!(v002.is_cargo_compatible(SemVer::new(0, 0, 2)));
        assert!(!v002.is_cargo_compatible(SemVer::new(0, 0, 3)));
        assert!(!v002.is_cargo_compatible(SemVer::new(0, 0, 1)));
        assert!(!v002.is_cargo_compatible(SemVer::new(0, 1, 0)));

        let v000 = SemVer::new(0, 0, 0);
        assert!(v000.is_cargo_compatible(SemVer::new(0, 0, 0)));
        assert!(!v000.is_cargo_compatible(SemVer::new(0, 0, 1)));
    }

    #[test]
    fn classify_api_status_handles_known_and_fallback_variants() {
        assert_eq!(classify_api_status(ApiStatus::Ok), "ok");
        assert_eq!(classify_api_status(ApiStatus::RateLimited), "retry");
        assert_eq!(classify_api_status(ApiStatus::Maintenance), "other");
    }

    // ------------------------------------------------------------------------
    // تدريبات تشخيص أخطاء المترجم ونظافة الماكروز (drills/)
    // ------------------------------------------------------------------------

    #[test]
    fn drills_compile_and_pass() {
        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_macro_path_hygiene.rs",
            "02_tt_muncher_order.rs",
            "03_error_source_and_from.rs",
            "04_orphan_rule_newtype.rs",
            "05_visibility_and_cfg_hygiene.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_03_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for file_name in expected_drills {
            let src_path = drills_dir.join(file_name);
            let bin_name = file_name.trim_end_matches(".rs");
            let bin_path = out_dir.join(bin_name);

            let compile = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&src_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            let run = Command::new(&bin_path)
                .output()
                .expect("فشل تشغيل الملف الثنائي للتدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
