//! # مختبر المستوى 3: هندسة الأخطاء، المحاكاة، التدفقات، والماكروز التصريحية
//!
//! الهدف: إتقان أربع مهارات أساسية في هندسة Rust الإنتاجية بصفر تبعيات خارجية:
//! 1. **التمرين 1 (درس 3.2):** بناء هرمية أخطاء مكتبة (`ConfigError`) تطبّق `Display` و `Error::source()` و `From<ParseIntError>` مع `parse_port` باستخدام `?`.
//! 2. **التمرين 2 (درس 3.3):** عزل تبعية الوقت خلف سمة `Clock` وتنفيذ `is_expired` مع اختبارات حتمية عبر `FakeClock`.
//! 3. **التمرين 3 (درس 3.5):** معالجة التدفقات المخزَّنة مؤقتًا (`filter_lines`) مع تفريغ صريح `flush()`، وفصل `stdout` عن `stderr` مع رمز خروج `ExitCode` (`emit_report`).
//! 4. **التمرين 4 (درس 3.4):** كتابة ماكرو تصريحي نظيف النطاق (`sum_squared!`) يجمع مربعات عدد متغير من التعبيرات دون تقييم مزدوج.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-03-errors-and-macros
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, BufRead, Write};
use std::num::ParseIntError;
use std::process::ExitCode;

// ============================================================================
// التمرين 1 (درس 3.2): هندسة الأخطاء — Display و Error::source() و From و `?`
// ============================================================================

/// هرمية أخطاء مكتبة مُنمَّطة لقراءة رقم منفذ شبكة صالح (`1024..=65535`).
///
/// القاعدة: أخطاء المكتبة تُعرَّف كـ `enum` قابل للمطابقة (`match`) ويحافظ على سبب الخطأ الأصلي.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// المدخل فارغ أو يحتوي مسافات فقط.
    EmptyInput,
    /// تعذّر تحليل النص كرقم `u16` (يحفظ `ParseIntError` في سلسلة الأسباب).
    InvalidPort(ParseIntError),
    /// الرقم خارج النطاق غير المميّز (`1024..=65535`).
    OutOfRange(u16),
}

impl fmt::Display for ConfigError {
    /// اكتب رسالة عرض واضحة لكل حالة:
    /// - `EmptyInput`: نص غير فارغ يوضح أن الإعداد فارغ.
    /// - `InvalidPort(e)`: رسالة تتضمن `{e}`.
    /// - `OutOfRange(p)`: رسالة تتضمن رقم المنفذ `{p}`.
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("نسّق رسالة واضحة لكل حالة من حالات ConfigError باستخدام write!")
    }
}

impl std::error::Error for ConfigError {
    /// حافظ على سلسلة الأسباب (`Error Chain`):
    /// - أعد `Some(e)` لحالة `Self::InvalidPort(e)`.
    /// - أعد `None` لبقية الحالات.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        todo!("أعد Some(e) عند InvalidPort(e) و None لبقية الحالات")
    }
}

impl From<ParseIntError> for ConfigError {
    /// تحويل تلقائي يتيح تمرير `ParseIntError` مباشرةً عبر عامل `?`.
    fn from(_err: ParseIntError) -> Self {
        todo!("لفّ ParseIntError داخل Self::InvalidPort(err)")
    }
}

/// حلّل نص منفذ خام وأعد رقمًا صالحًا في النطاق `1024..=65535`.
///
/// الخطوات المطلوبة:
/// 1. أزل المسافات الطرفية بـ `raw.trim()`؛ إن أصبح النص فارغًا أعد `Err(ConfigError::EmptyInput)`.
/// 2. حلّل النص إلى `u16` باستخدام عامل `?` (ليستدعي `From<ParseIntError>` تلقائيًا).
/// 3. إن كان `port < 1024` أعد `Err(ConfigError::OutOfRange(port))`، وإلا أعد `Ok(port)`.
pub fn parse_port(_raw: &str) -> Result<u16, ConfigError> {
    todo!("طبّق trim ثم التحقق من الفراغ ثم parse::<u16>()? ثم فحص النطاق 1024..=65535")
}

// ============================================================================
// التمرين 2 (درس 3.3): الاختبار والمحاكاة — عزل الوقت خلف Trait (`Clock`)
// ============================================================================

/// سمة صغيرة تعزل مصدر الوقت عن منطق الأعمال لإتاحة اختبارات حتمية سريعة (`FakeClock`).
pub trait Clock {
    /// يعيد الوقت الحالي بالثواني منذ نقطة مرجعية.
    fn now_secs(&self) -> u64;
}

/// تحقّق إن كانت صلاحية عنصر تنتهي عند `expires_at` قد انقضت وفق الساعة `clock`.
///
/// - القاعدة الحدّية (Boundary): يُعدّ منتهيًا عندما يكون `clock.now_secs() >= expires_at`.
/// - تلميح: تمرير `&dyn Clock` يفصل منطق الانتهاء عن ساعة النظام الحقيقية (`SystemTime`).
pub fn is_expired(_expires_at: u64, _clock: &dyn Clock) -> bool {
    todo!("أعد true عندما يكون clock.now_secs() >= expires_at")
}

// ============================================================================
// التمرين 3 (درس 3.5): التدفقات المخزَّنة مؤقتًا ونظافة عمليات نظام التشغيل
// ============================================================================

/// رشّح الأسطر التي تحتوي `needle` من `reader` واكتبها إلى `writer`، ثم أعد عدد الأسطر المطابقة.
///
/// - اقرأ سطرًا بسطر عبر `reader.lines()` دون تحميل التدفق كاملًا في الذاكرة.
/// - لكل سطر يحتوي `needle`: اكتبه بـ `writeln!(writer, "{line}")?` وزِد العدّاد.
/// - استدعِ `writer.flush()?` صراحةً قبل الإرجاع حتى لا تضيع أخطاء الكتابة بصمت عند `Drop`.
pub fn filter_lines<R: BufRead, W: Write>(
    _reader: R,
    _writer: W,
    _needle: &str,
) -> io::Result<usize> {
    todo!("اقرأ الأسطر بـ lines()، اكتب المطابقة بـ writeln!، ثم استدعِ writer.flush()?")
}

/// افصل البيانات الصافية على `stdout` عن التشخيص على `stderr` وأعد رمز خروج صريحًا (`ExitCode`).
///
/// - إذا كان `skipped > 0`: اكتب سطر تحذير على `stderr` يحتوي `"WARN"` والعدد `skipped`.
/// - اكتب سطر JSON صافٍ على `stdout` بالصيغة: `{"matched":<matched>}` (دون أي تحذيرات على `stdout`).
/// - إذا فشلت أي عملية كتابة، أعد `ExitCode::FAILURE`؛ وإلا أعد `ExitCode::SUCCESS`.
pub fn emit_report<W1: Write, W2: Write>(
    _stdout: W1,
    _stderr: W2,
    _matched: usize,
    _skipped: usize,
) -> ExitCode {
    todo!("اكتب التحذير على stderr عند skipped > 0، و JSON الصافي على stdout، وأعد ExitCode")
}

// ============================================================================
// التمرين 4 (درس 3.4): ماكرو تصريحي (`macro_rules!`) بنظافة نطاقية وبلا تقييم مزدوج
// ============================================================================

/// دالة مساعدة داخلية لقالب البداية فقط؛ تمنع تحذير `unreachable_code` قبل إكمال الماكرو.
#[doc(hidden)]
pub fn __macro_todo() -> u64 {
    todo!("نفّذ الماكرو sum_squared! بربط كل تعبير في متغير محلي مرة واحدة لتجنب التقييم المزدوج")
}

/// ماكرو تصريحي يجمع مربّعات عدد متغيّر من تعبيرات `u64` دون تقييم أي تعبير أكثر من مرة.
///
/// المتطلبات:
/// - `sum_squared!()` يُعيد `0u64`.
/// - `sum_squared!(a, b, ...)` (مع دعم الفاصلة الختامية الاختيارية `$(,)?`) يحسب `a*a + b*b + ...`.
/// - **تجنّب التقييم المزدوج (Double Evaluation):** اربط كل `$x:expr` في متغير محلي واحد
///   (`let val: u64 = $x; total += val * val;`) بدل كتابة `$x * $x`.
/// - **النظافة النطاقية (Hygiene):** المتغيرات الداخلية (`total`, `val`) لا تتصادم مع متغيرات المستدعي.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;
    use std::io::BufReader;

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
        assert_eq!(parse_port("80"), Err(ConfigError::OutOfRange(80)));
        assert_eq!(parse_port("1023"), Err(ConfigError::OutOfRange(1023)));
        assert!(matches!(
            parse_port("not_a_port"),
            Err(ConfigError::InvalidPort(_))
        ));
    }

    #[test]
    fn config_error_display_from_and_source_chain() {
        let empty = ConfigError::EmptyInput;
        assert!(!empty.to_string().is_empty());
        assert!(empty.source().is_none());

        let out_of_range = ConfigError::OutOfRange(80);
        assert!(out_of_range.to_string().contains("80"));
        assert!(out_of_range.source().is_none());

        let raw_err = "abc".parse::<u16>().unwrap_err();
        let converted = ConfigError::from(raw_err.clone());
        assert_eq!(converted, ConfigError::InvalidPort(raw_err));
        assert!(!converted.to_string().is_empty());
        assert!(
            converted.source().is_some(),
            "يجب أن يعيد Error::source() السبب الأصلي ParseIntError"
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

    #[test]
    fn filter_lines_filters_matching_lines_and_flushes() {
        let input = b"INFO started\nERROR disk full\nWARN retry\nERROR timeout\n";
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
    fn emit_report_separates_stdout_data_from_stderr_diagnostics() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = emit_report(&mut out, &mut err, 2, 1);

        assert_eq!(code, ExitCode::SUCCESS);
        let stdout_str = String::from_utf8(out).unwrap();
        let stderr_str = String::from_utf8(err).unwrap();

        assert_eq!(stdout_str.trim(), r#"{"matched":2}"#);
        assert!(!stdout_str.contains("WARN"), "لا تلوّث stdout بالتحذيرات!");
        assert!(stderr_str.contains("WARN") && stderr_str.contains('1'));

        // عند عدم وجود أسطر متجاوزة يجب أن يبقى stderr فارغًا.
        let (mut out_clean, mut err_clean) = (Vec::new(), Vec::new());
        let code_clean = emit_report(&mut out_clean, &mut err_clean, 5, 0);
        assert_eq!(code_clean, ExitCode::SUCCESS);
        assert_eq!(String::from_utf8(out_clean).unwrap().trim(), r#"{"matched":5}"#);
        assert!(err_clean.is_empty());
    }

    #[test]
    fn emit_report_returns_failure_on_write_error() {
        let mut err = Vec::new();
        let code = emit_report(FailingWriter, &mut err, 3, 0);
        assert_eq!(code, ExitCode::FAILURE);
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
    }

    #[test]
    fn sum_squared_is_hygienic_and_avoids_double_evaluation() {
        // النظافة النطاقية: هذه الأسماء لا يجب أن تتصادم مع المتغيرات داخل الماكرو.
        let total = 999u64;
        let val = 777u64;

        let mut calls = 0u64;
        let mut next = || {
            calls += 1;
            calls
        };

        // 1^2 + 2^2 + 3^2 = 1 + 4 + 9 = 14، مع 3 استدعاءات فقط (وليس 6!).
        let result = sum_squared!(next(), next(), next());
        assert_eq!(result, 14);
        assert_eq!(
            calls, 3,
            "تم تقييم التعبير أكثر من مرة! اربط $x في متغير محلي قبل تربيعه"
        );
        assert_eq!(total, 999);
        assert_eq!(val, 777);
    }
}
