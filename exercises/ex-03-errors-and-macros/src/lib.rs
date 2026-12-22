//! # مختبر المستوى 3: Cargo، هندسة الأخطاء، المحاكاة، الماكروز، التدفقات، و SemVer
//!
//! الهدف: إتقان المهارات الست الأساسية في هندسة Rust الإنتاجية بصفر تبعيات خارجية:
//! 1. **التمرين 1 (درس 3.2):** بناء هرمية أخطاء مكتبة (`ConfigError`) تطبّق `Display` و `Error::source()` و `From<ParseIntError>` مع `parse_port` باستخدام `?`.
//! 2. **التمرين 2 (درس 3.3):** عزل تبعية الوقت خلف سمة `Clock` وتنفيذ `is_expired` مع اختبارات حتمية عبر `FakeClock`.
//! 3. **التمرين 3 (درس 3.5):** معالجة التدفقات المخزَّنة مؤقتًا (`filter_lines`) مع تفريغ صريح `flush()`، وفصل `stdout` عن `stderr` مع رمز خروج `ExitCode` (`emit_report`).
//! 4. **التمرين 4 (درس 3.4):** كتابة ماكرو تصريحي نظيف النطاق (`sum_squared!`) يجمع مربعات عدد متغير من التعبيرات دون تقييم مزدوج، وملتهم رموز (`kv_pairs!`) بنمط `TT-Muncher` يحلّل بنود `flag` و `set`.
//! 5. **التمرين 5 (درس 3.1):** تغليف حدود الرؤية (`pub` / `pub(crate)` / `pub(super)`) دون تسريب أنواع خاصة (`workspace_auth`)، وحلّ الميزات الإضافية (`resolve_additive_features`) مع ميزة اختيارية إضافية `audit-tags` (`format_audit_tag`).
//! 6. **التمرين 6 (درس 3.6):** فحص قواعد توافق Cargo `SemVer` لـ `>=1.0.0` و `0.x.y` و `0.0.x` (`SemVer::is_cargo_compatible`) ومعالجة تعداد `#[non_exhaustive]` (`ApiStatus` و `classify_api_status`) عبر حدود الحزم.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-03-errors-and-macros
//! cargo test -p ex-03-errors-and-macros --all-features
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
    /// - `InvalidPort(_)`: رسالة قصيرة غير فارغة دون تضمين `{e}` لأن `Error::source()` يعرّض `ParseIntError` الداخلي بالفعل.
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

/// دالة مساعدة داخلية لقالب البداية لملتهم الرموز `kv_pairs!`.
#[doc(hidden)]
pub fn __kv_pairs_todo() -> Vec<(&'static str, String)> {
    todo!(
        "نفّذ ملتهم الرموز kv_pairs! بقواعد @munch لالتقاط `flag <ident>;` و `set <ident> = <expr>;`"
    )
}

/// ماكرو تصريحي بنمط **TT-Muncher** يحلّل بنودًا غير متجانسة إلى `Vec<(&'static str, String)>`.
///
/// الصيغ المدعومة:
/// - `flag <name>;` -> `(stringify!(<name>), "true".to_string())`
/// - `set <name> = <expr>;` -> `(stringify!(<name>), (<expr>).to_string())`
///
/// تلميح: استخدم قاعدة داخلية `@munch $out:ident; $($rest:tt)*` تلتهم بندًا واحدًا في كل استدعاء عودي.
#[macro_export]
macro_rules! kv_pairs {
    ( $($tokens:tt)* ) => {{ $crate::__kv_pairs_todo() }};
}

// ============================================================================
// التمرين 5 (درس 3.1): حدود الرؤية (pub / pub(crate) / pub(super)) والميزات الإضافية
// ============================================================================

/// وحدة تمثّل حزمة مكتبة منظَّمة بحدود رؤية دقيقة دون تسريب أنواع خاصة (`private-in-public`).
///
/// القاعدة:
/// - التفاصيل الداخلية تبقى خلف `mod internal` مع `pub(super)` للوحدة الأب فقط.
/// - الدوال المساعدة المشتركة داخل الحزمة فقط تستخدم `pub(crate)`.
/// - الواجهة العامة (`pub`) تُرجع نوعًا عامًا بحقول خاصة (`ScopedToken`) لا يكشف التمثيل الداخلي.
pub mod workspace_auth {
    mod internal {
        /// طبّع اسم المستخدم بإزالة المسافات الطرفية (`trim`) وتحويله لأحرف ASCII صغيرة (`to_ascii_lowercase`).
        ///
        /// - مرئية للوحدة الأب (`workspace_auth`) فقط عبر `pub(super)`.
        pub(super) fn normalize_user(_raw: &str) -> String {
            todo!("أعد raw.trim().to_ascii_lowercase()")
        }
    }

    /// كوّن وسمًا منظَّمًا بالصيغة `"{scope}:{user}"` داخل الحزمة الحالية فقط (`pub(crate)`).
    ///
    /// - مرئية لوحدات واختبارات الحزمة نفسها، لكنها مخفية عن أي حزمة خارجية.
    pub(crate) fn scoped_label(_scope: &str, _user: &str) -> String {
        todo!("أعد النص بصيغة scope:user باستخدام format!")
    }

    /// رمز مصادقة عام بحقل خاص يحافظ على التغليف ويمنع تسريب التفاصيل الداخلية.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScopedToken(String);

    impl ScopedToken {
        /// أعد تمثيل الرمز النصي للقراءة فقط دون كشف الحقل الداخلي للتعديل المباشر.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    /// أنشئ `ScopedToken` بعد تطبيع اسم المستخدم عبر `internal::normalize_user` وتغليفه عبر `scoped_label("tok", ...)`.
    ///
    /// الخطوات المطلوبة:
    /// 1. استدعِ `internal::normalize_user(raw_user)`.
    /// 2. إذا كان النص المُطبَّع فارغًا، أعد `None`.
    /// 3. خلاف ذلك أعد `Some(ScopedToken(scoped_label("tok", &normalized)))`.
    pub fn issue_token(raw_user: &str) -> Option<ScopedToken> {
        let normalized = internal::normalize_user(raw_user);
        let _label = scoped_label("tok", &normalized);
        todo!("أعد None إذا كان normalized فارغًا، وإلا Some(ScopedToken(label))")
    }
}

/// وحّد وتحقق من مجموعة ميزات Cargo إضافية (`Additive Features`) مطلوبة عبر أعضاء مساحة عمل.
///
/// القاعدة: تحت **Feature Unification** في Cargo قد يطلب أكثر من عضو نفس الميزة، ولا يجوز
/// لميزة أن تُعطّل أخرى؛ لذا نحلّ القائمة بالتحقق من وجود كل ميزة ضمن `allowed` ثم إزالة التكرار والترتيب.
///
/// المتطلبات:
/// - إذا وردت ميزة في `requested` غير موجودة في `allowed`، أعد `Err(feature)` لأول ميزة غير معروفة.
/// - خلاف ذلك أعد `Ok(Vec<&'a str>)` مرتَّبًا تصاعديًا وبلا تكرار.
pub fn resolve_additive_features<'a>(
    _requested: &[&'a str],
    _allowed: &[&'a str],
) -> Result<Vec<&'a str>, &'a str> {
    todo!("تحقّق أن كل ميزة في requested موجودة في allowed، ثم أزل التكرار ورتّب النتيجة")
}

/// دالة اختيارية إضافية لا تُترجم إلا عند تفعيل الميزة `audit-tags` (`--features audit-tags` أو `--all-features`).
///
/// - القاعدة: تفعيل ميزة إضافية يضيف قدرات جديدة فقط دون كسر البناء الافتراضي (`default = []`).
/// - المطلوب: أعد النص بالصيغة `format!("audit[{}]", token.as_str())`.
#[cfg(feature = "audit-tags")]
pub fn format_audit_tag(_token: &workspace_auth::ScopedToken) -> String {
    todo!("أعد النص بصيغة audit[token] باستخدام token.as_str()")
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
    /// أنشئ قيمة `SemVer` جديدة.
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// تحقّق إن كانت الترقية من `self` إلى `next` متوافقة وفق قاعدة `^` في Cargo:
    /// - لإصدارات **`>= 1.0.0`** (`self.major > 0`): يجب `next.major == self.major` وأن `(next.minor, next.patch) >= (self.minor, self.patch)`.
    /// - لإصدارات **`0.x.y`** (`self.major == 0 && self.minor > 0`): تغيير `minor` يكسر التوافق؛ يجب `next.major == 0 && next.minor == self.minor && next.patch >= self.patch`.
    /// - لإصدارات **`0.0.x`** (`self.major == 0 && self.minor == 0`): أي تغيير يكسر التوافق؛ يجب `next == self`.
    pub fn is_cargo_compatible(self, _next: Self) -> bool {
        todo!("طبّق قواعد توافق Cargo SemVer للحالات الثلاث: >=1.0.0 و 0.x.y و 0.0.x")
    }
}

/// حالة استجابة عامة قابلة للتطور المستقبلي دون كسر `SemVer`.
///
/// القاعدة: سمة `#[non_exhaustive]` تُلزم أي حزمة خارجية بإضافة ذراع `_ => ...` عند المطابقة (`match`)
/// بحيث تبقى إضافة حالات مستقبلية في إصدار `MINOR` متوافقة خلفيًا.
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

/// صنّف حالة الاستجابة إلى تسمية مختصرة مستقرة مع تغطية أي حالات مستقبلية بذراع `_`.
///
/// المطلوب:
/// - `ApiStatus::Ok` => `"ok"`
/// - `ApiStatus::RateLimited` => `"retry"`
/// - أي حالة أخرى (بما فيها `ApiStatus::Maintenance` أو حالات مستقبلية) => `"other"`
pub fn classify_api_status(_status: ApiStatus) -> &'static str {
    todo!("طابق ApiStatus وأعد \"ok\" لـ Ok و \"retry\" لـ RateLimited و \"other\" لبقية الحالات")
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
        assert_eq!(
            String::from_utf8(out_clean).unwrap().trim(),
            r#"{"matched":5}"#
        );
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

    #[test]
    fn kv_pairs_tt_muncher_parses_mixed_flags_and_assignments() {
        let pairs = kv_pairs! {
            flag strict_tls;
            set port = 8443u16;
            flag audit;
            set mode = "enforcing";
        };
        assert_eq!(
            pairs,
            vec![
                ("strict_tls", "true".to_string()),
                ("port", "8443".to_string()),
                ("audit", "true".to_string()),
                ("mode", "enforcing".to_string()),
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
        // pub(crate) متاح لاختبارات الحزمة نفسها، بينما internal::normalize_user محصور بـ pub(super).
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

        // ميزة مكرّرة صالحة قبل ميزة غير معروفة يجب أن ترفض الميزة غير المعروفة بحتمية.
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
        // >= 1.0.0: تغيير minor/patch متوافق، تغيير major أو التراجع غير متوافق
        let v1 = SemVer::new(1, 2, 0);
        assert!(v1.is_cargo_compatible(SemVer::new(1, 2, 0)));
        assert!(v1.is_cargo_compatible(SemVer::new(1, 2, 5)));
        assert!(v1.is_cargo_compatible(SemVer::new(1, 3, 0)));
        assert!(!v1.is_cargo_compatible(SemVer::new(1, 1, 9)));
        assert!(!v1.is_cargo_compatible(SemVer::new(2, 0, 0)));

        // 0.x.y: ترقية patch فقط متوافقة؛ تغيير minor يكسر التوافق
        let v02 = SemVer::new(0, 2, 1);
        assert!(v02.is_cargo_compatible(SemVer::new(0, 2, 1)));
        assert!(v02.is_cargo_compatible(SemVer::new(0, 2, 5)));
        assert!(!v02.is_cargo_compatible(SemVer::new(0, 2, 0)));
        assert!(!v02.is_cargo_compatible(SemVer::new(0, 3, 0)));
        assert!(!v02.is_cargo_compatible(SemVer::new(1, 0, 0)));

        // 0.0.x: أي تغيير يكسر التوافق
        let v002 = SemVer::new(0, 0, 2);
        assert!(v002.is_cargo_compatible(SemVer::new(0, 0, 2)));
        assert!(!v002.is_cargo_compatible(SemVer::new(0, 0, 3)));
        assert!(!v002.is_cargo_compatible(SemVer::new(0, 0, 1)));
        assert!(!v002.is_cargo_compatible(SemVer::new(0, 1, 0)));
    }

    #[test]
    fn classify_api_status_handles_known_and_fallback_variants() {
        assert_eq!(classify_api_status(ApiStatus::Ok), "ok");
        assert_eq!(classify_api_status(ApiStatus::RateLimited), "retry");
        assert_eq!(classify_api_status(ApiStatus::Maintenance), "other");
    }
}
