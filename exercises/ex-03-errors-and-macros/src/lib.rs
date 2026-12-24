//! # مختبر المستوى 3: Cargo، هندسة الأخطاء، المحاكاة، الماكروز، التدفقات، و SemVer
//!
//! الهدف: إتقان المهارات الست الأساسية في هندسة Rust الإنتاجية بصفر تبعيات خارجية:
//! 1. **التمرين 1 (درس 3.2):** هرمية أخطاء مكتبة (`RetryBudgetError`) و `parse_retry_delay_ms`.
//! 2. **التمرين 2 (درس 3.3):** عزل قياس الحصة خلف سمة `QuotaMeter` واختبار القبول الحتمي (`can_admit_request`).
//! 3. **التمرين 3 (درس 3.5):** معالجة التدفقات المخزَّنة مؤقتًا (`extract_tagged_records`) وفصل `stdout`/`stderr` مع التفريغ الصريح و `ExitCode` (`write_pipeline_summary`).
//! 4. **التمرين 4 (درس 3.4):** الماكروز التصريحية النظيفة (`sum_squared!` و `header_rules!`).
//! 5. **التمرين 5 (درس 3.1):** تغليف حدود الرؤية (`tenant_registry`) وتوحيد الميزات الإضافية (`resolve_additive_features` و `audit-tags`).
//! 6. **التمرين 6 (درس 3.6):** تقييم ترقيات `ReleaseVer` وفق قواعد Cargo SemVer ومعالجة تعداد `#[non_exhaustive]` (`HealthProbe`) عبر حدود الحزم.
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

/// هرمية أخطاء مكتبة مُنمَّطة لتحليل مهلة إعادة المحاولة بالملي ثانية (`50..=30_000`).
#[derive(Debug, PartialEq, Eq)]
pub enum RetryBudgetError {
    /// المدخل فارغ أو يحتوي مسافات فقط.
    MissingDuration,
    /// تعذّر تحليل النص كعدد `u32` مع حفظ السبب الأصلي.
    MalformedMillis(ParseIntError),
    /// القيمة خارج النطاق المسموح به (`min_ms..=max_ms`).
    OutOfBounds {
        actual_ms: u32,
        min_ms: u32,
        max_ms: u32,
    },
}

impl fmt::Display for RetryBudgetError {
    /// المواصفة السلوكية:
    /// - رسالة عرض غير فارغة لكل حالة.
    /// - في `MalformedMillis(_)`: لا تكرّر نص `ParseIntError` الداخلي لأن `Error::source()` يعرّضه بالفعل.
    /// - في `OutOfBounds { actual_ms, .. }`: يجب أن تتضمن الرسالة القيمة الفعلية `actual_ms`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("نفّذ Display لـ RetryBudgetError وفق المواصفة")
    }
}

impl std::error::Error for RetryBudgetError {
    /// يحافظ على سلسلة الأسباب (`Error Chain`) بإرجاع السبب الأصلي للحالات التي تغلّف خطأً داخليًا فقط.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        todo!("نفّذ Error::source() لـ RetryBudgetError")
    }
}

impl From<ParseIntError> for RetryBudgetError {
    /// تحويل تلقائي يتيح انتشار `ParseIntError` عبر عامل `?`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    fn from(err: ParseIntError) -> Self {
        todo!("نفّذ From<ParseIntError> لـ RetryBudgetError")
    }
}

/// يحلّل نص مهلة إعادة محاولة بالملي ثانية ويعيد قيمة صالحة ضمن النطاق `50..=30_000`.
///
/// المواصفة والحالات الحدّية:
/// - المسافات الطرفية مسموحة؛ النص الفارغ أو المكوّن من مسافات فقط يعيد `Err(RetryBudgetError::MissingDuration)`.
/// - النص غير الرقمي أو السالب أو المتجاوز لحدود `u32` يعيد `Err(RetryBudgetError::MalformedMillis(_))`.
/// - أي قيمة أصغر من `50` أو أكبر من `30_000` تعيد `Err(RetryBudgetError::OutOfBounds { actual_ms, min_ms: 50, max_ms: 30_000 })`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn parse_retry_delay_ms(raw: &str) -> Result<u32, RetryBudgetError> {
    todo!("نفّذ parse_retry_delay_ms وفق المواصفة")
}

// ============================================================================
// التمرين 2 (درس 3.3): الاختبار والمحاكاة — عزل الاعتمادية خلف Trait (`QuotaMeter`)
// ============================================================================

/// سمة صغيرة تعزل عدّاد الاستهلاك الحالي عن منطق القبول لإتاحة اختبارات حتمية سريعة.
pub trait QuotaMeter {
    /// يعيد عدد الوحدات المستهلكة حاليًا ضمن نافذة المعدّل.
    fn consumed_units(&self) -> u64;
}

/// يتحقق إن كان بالإمكان قبول طلب بتكلفة `cost` دون تجاوز الحدّ الأقصى `limit` وفق `meter`.
///
/// القواعد الحدّية والسلامة الحسابية:
/// - يُقبل الطلب إذا لم يتجاوز مجموع الاستهلاك الحالي وتكلفة الطلب الحدّ `limit` (التساوي التام مسموح).
/// - يجب تجنّب فيضان `u64` (Overflow) أو الالتفاف عند القيم الكبيرة؛ أي مجموع يفيض عن `u64::MAX` يُرفض (`false`).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn can_admit_request(limit: u64, cost: u64, meter: &dyn QuotaMeter) -> bool {
    todo!("نفّذ can_admit_request وفق القواعد الحدّية")
}

// ============================================================================
// التمرين 3 (درس 3.5): التدفقات المخزَّنة مؤقتًا ونظافة عمليات نظام التشغيل
// ============================================================================

/// يستخرج السجلات التي تبدأ بالوسم `tag` من `reader` ويكتب متنها بعد حذف الوسم وتقليم المسافات إلى `writer`.
///
/// المواصفة السلوكية:
/// - المعالجة سطرًا بسطر دون تحميل التدفق كاملًا في الذاكرة، مع التعامل السليم مع نهايات `LF` و `CRLF`.
/// - لكل سطر يبدأ بـ `tag`: اكتب المتن المتبقي بعد `tag` مُقلَّم المسافات الطرفية كسطر ينتهي بـ `\n`، وأعد عدد السجلات المستخرجة.
/// - استدعِ `flush()` على `writer` صراحةً قبل الإرجاع (حتى عند فراغ الإدخال أو عدم وجود مطابقات) ومرّر أي خطأ I/O دون ابتلاعه.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn extract_tagged_records<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    tag: &str,
) -> io::Result<usize> {
    todo!("نفّذ extract_tagged_records وفق المواصفة")
}

/// يفصل ملخّص JSON الصافي على `stdout` عن التشخيص على `stderr` مع تفريغ صريح للتدفقين وإرجاع `ExitCode`.
///
/// المواصفة السلوكية:
/// - إذا كان `rejected > 0`: اكتب سطر تشخيص على `stderr` يحتوي `"DROP"` والعدد `rejected`؛ وإلا اترك `stderr` فارغًا.
/// - اكتب سطر JSON صافٍ على `stdout` بالصيغة `{"accepted":<accepted>,"rejected":<rejected>}` دون أي تشخيصات على `stdout`.
/// - استدعِ `flush()` صراحةً على كلٍّ من `stdout` و `stderr`؛ أي فشل في الكتابة أو التفريغ على أيٍّ منهما يعيد `ExitCode::FAILURE`، وإلا `ExitCode::SUCCESS`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn write_pipeline_summary<W1: Write, W2: Write>(
    stdout: W1,
    stderr: W2,
    accepted: usize,
    rejected: usize,
) -> ExitCode {
    todo!("نفّذ write_pipeline_summary وفق المواصفة")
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
/// المواصفة والثوابت:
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

/// دالة مساعدة داخلية لقالب البداية لملتهم الرموز `header_rules!`.
#[doc(hidden)]
pub fn __header_rules_todo() -> Vec<(&'static str, String)> {
    todo!("نفّذ الماكرو header_rules! وفق المواصفة")
}

/// ماكرو تصريحي يحلّل توجيهات ترويسات غير متجانسة بأي ترتيب إلى `Vec<(&'static str, String)>`.
///
/// الصيغ المدعومة (بعدد صفر أو أكثر):
/// - `drop <name>;` -> اسم الترويسة المعرّف مع القيمة الثابتة `"DROP"`.
/// - `append <name> : <expr>;` -> اسم الترويسة المعرّف مع التمثيل النصي لقيمة التعبير (يُقيَّم التعبير مرةً واحدةً فقط).
///
/// يجب أن يعمل الماكرو من أي وحدة فرعية دون استيرادات إضافية مع نظافة نطاقية كاملة.
#[macro_export]
macro_rules! header_rules {
    ( $($tokens:tt)* ) => {{ $crate::__header_rules_todo() }};
}

// ============================================================================
// التمرين 5 (درس 3.1): حدود الرؤية (pub / pub(crate) / pub(super)) والميزات الإضافية
// ============================================================================

/// وحدة تمثّل سجلّ مستأجرين بحدود رؤية دقيقة دون تسريب أنواع خاصة (`private-in-public`).
pub mod tenant_registry {
    mod internal {
        /// يطبّع اسم المستأجر: يزيل المسافات الطرفية، يحوّله لأحرف ASCII صغيرة، ويستبدل كل مسافة `' '` بشرطة `'-'`.
        /// مرئية للوحدة الأب فقط عبر `pub(super)`.
        #[expect(
            dead_code,
            unused_variables,
            reason = "تمرين بداية غير محلول وتُستدعى داخل register_tenant بعد الحل"
        )]
        pub(super) fn canonicalize_slug(raw: &str) -> String {
            todo!("نفّذ تطبيع معرّف المستأجر")
        }
    }

    /// يكوّن مسار فضاء أسماء بالصيغة `"{region}/{slug}"` داخل الحزمة الحالية فقط (`pub(crate)`).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "تمرين بداية غير محلول وتُستدعى داخل register_tenant بعد الحل"
        )
    )]
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub(crate) fn format_namespace(region: &str, slug: &str) -> String {
        todo!("نفّذ تنسيق فضاء الأسماء")
    }

    /// معرّف مستأجر عام بحقل خاص يحافظ على التغليف ويمنع البناء العشوائي خارج الوحدة.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TenantId(String);

    impl TenantId {
        /// يعيد تمثيل المعرّف النصي للقراءة فقط دون كشف الحقل الداخلي.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    /// يُسجّل `TenantId` بالصيغة `"{region}/{slug}"` بعد تطبيع الإقليم (تقليم + ASCII صغيرة) والاسم،
    /// أو يعيد `None` إذا كان الإقليم أو الاسم فارغًا بعد التطبيع.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn register_tenant(region: &str, raw_name: &str) -> Option<TenantId> {
        todo!("نفّذ تسجيل TenantId وفق المواصفة")
    }
}

/// يوحّد ويتحقق من مجموعة ميزات Cargo إضافية (`Additive Features`) مطلوبة عبر أعضاء مساحة عمل.
///
/// المواصفة السلوكية:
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
/// المطلوب: إرجاع النص بالصيغة `"tag:<tenant_id>"` دون كسر البناء الافتراضي عند تعطيل الميزة.
#[cfg(feature = "audit-tags")]
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn format_audit_tag(tenant: &tenant_registry::TenantId) -> String {
    todo!("نفّذ تنسيق وسم التدقيق للميزة الاختيارية")
}

// ============================================================================
// التمرين 6 (درس 3.6): تقييم ترقيات Cargo SemVer وقابلية التطور بـ `#[non_exhaustive]`
// ============================================================================

/// رقم إصدار دلالي (`MAJOR.MINOR.PATCH`) لتقييم أثر الترقية وفق قواعد Cargo (`^`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

/// نتيجة تقييم الانتقال من إصدار حالي إلى إصدار مستهدف وفق قواعد Cargo SemVer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeImpact {
    /// الإصدار المستهدف أقدم من الإصدار الحالي (تراجع).
    Downgrade,
    /// الترقية أو التطابق متوافق ضمن قاعدة `^` في Cargo.
    Compatible,
    /// الترقية تتجاوز حدود التوافق وتُعدّ تغييرًا كاسرًا.
    Breaking,
}

impl ReleaseVer {
    /// ينشئ قيمة `ReleaseVer` جديدة.
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// يقيّم أثر الانتقال من `self` إلى `target` وفق فئات Cargo الثلاث (`>= 1.0.0`، و `0.x.y`، و `0.0.x`):
    /// - أي تراجع في رقم الإصدار يعيد `UpgradeImpact::Downgrade`.
    /// - التطابق أو الترقية المتوافقة مع `^` تعيد `UpgradeImpact::Compatible`.
    /// - أي ترقية تتجاوز الحدّ المتوافق تعيد `UpgradeImpact::Breaking`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn evaluate_upgrade(self, target: Self) -> UpgradeImpact {
        todo!("نفّذ تقييم ترقية ReleaseVer وفق قواعد Cargo SemVer")
    }
}

/// نتيجة فحص صحة خدمة قابلة للتطور المستقبلي دون كسر `SemVer`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthProbe {
    /// الخدمة سليمة وتستقبل الحمل كاملًا.
    Healthy,
    /// أداء منخفض مع استمرار الخدمة.
    Degraded,
    /// الخدمة مثقلة وترفض طلبات جديدة.
    Overloaded,
    /// الخدمة في مرحلة تصريف الاتصالات قبل الإيقاف.
    Draining,
}

/// يحوّل حالة الفحص إلى درجة خطورة رقمية مستقرة:
/// `0` لـ `Healthy`، `1` لـ `Degraded`، `2` لـ `Overloaded`، و `3` لأي حالة أخرى (بما فيها `Draining` والحالات المستقبلية).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn probe_severity(probe: HealthProbe) -> u8 {
    todo!("نفّذ حساب خطورة HealthProbe مع تغطية الحالات المستقبلية")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;
    use std::io::BufReader;

    use rl_test_utils::assert_send_sync_static;

    // ------------------------------------------------------------------------
    // اختبارات التمرين 1: هندسة الأخطاء
    // ------------------------------------------------------------------------

    #[test]
    fn parse_retry_delay_accepts_valid_and_trimmed_bounds() {
        assert_eq!(parse_retry_delay_ms("50"), Ok(50));
        assert_eq!(parse_retry_delay_ms("  250  "), Ok(250));
        assert_eq!(parse_retry_delay_ms("30000"), Ok(30_000));
    }

    #[test]
    fn parse_retry_delay_rejects_missing_malformed_and_out_of_bounds() {
        assert_eq!(
            parse_retry_delay_ms(""),
            Err(RetryBudgetError::MissingDuration)
        );
        assert_eq!(
            parse_retry_delay_ms("   \t "),
            Err(RetryBudgetError::MissingDuration)
        );
        assert_eq!(
            parse_retry_delay_ms("0"),
            Err(RetryBudgetError::OutOfBounds {
                actual_ms: 0,
                min_ms: 50,
                max_ms: 30_000,
            })
        );
        assert_eq!(
            parse_retry_delay_ms("49"),
            Err(RetryBudgetError::OutOfBounds {
                actual_ms: 49,
                min_ms: 50,
                max_ms: 30_000,
            })
        );
        assert_eq!(
            parse_retry_delay_ms("30001"),
            Err(RetryBudgetError::OutOfBounds {
                actual_ms: 30_001,
                min_ms: 50,
                max_ms: 30_000,
            })
        );
        assert!(matches!(
            parse_retry_delay_ms("fast"),
            Err(RetryBudgetError::MalformedMillis(_))
        ));
        assert!(matches!(
            parse_retry_delay_ms("-10"),
            Err(RetryBudgetError::MalformedMillis(_))
        ));
        assert!(matches!(
            parse_retry_delay_ms("999999999999"),
            Err(RetryBudgetError::MalformedMillis(_))
        ));
    }

    #[test]
    fn retry_budget_error_display_from_and_source_chain() {
        assert_send_sync_static::<RetryBudgetError>();

        let missing = RetryBudgetError::MissingDuration;
        assert!(!missing.to_string().is_empty());
        assert!(missing.source().is_none());

        let out_of_bounds = RetryBudgetError::OutOfBounds {
            actual_ms: 25,
            min_ms: 50,
            max_ms: 30_000,
        };
        assert!(out_of_bounds.to_string().contains("25"));
        assert!(out_of_bounds.source().is_none());

        let raw_err = "fast".parse::<u32>().unwrap_err();
        let converted = RetryBudgetError::from(raw_err.clone());
        assert_eq!(
            converted,
            RetryBudgetError::MalformedMillis(raw_err.clone())
        );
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
    // اختبارات التمرين 2: المحاكاة الحتمية عبر QuotaMeter / StubMeter
    // ------------------------------------------------------------------------

    struct StubMeter(u64);

    impl QuotaMeter for StubMeter {
        fn consumed_units(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn quota_admission_respects_exact_boundary_and_overflow() {
        assert!(can_admit_request(100, 10, &StubMeter(90)));
        assert!(!can_admit_request(100, 11, &StubMeter(90)));
        assert!(can_admit_request(100, 0, &StubMeter(100)));
        assert!(!can_admit_request(u64::MAX, 1, &StubMeter(u64::MAX)));
    }

    #[test]
    fn quota_admission_is_monotonic_in_consumption() {
        for consumed in [0, 1, 50, 95] {
            assert!(can_admit_request(100, 5, &StubMeter(consumed)));
        }
        for consumed in [96, 100, 500, u64::MAX] {
            assert!(!can_admit_request(100, 5, &StubMeter(consumed)));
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
    fn extract_tagged_records_strips_tag_and_flushes() {
        let input = b"INFO started\r\nALERT:   disk full  \r\nWARN retry\nALERT:timeout\n";
        let mut writer = FlushTrackingWriter::new();

        let extracted = extract_tagged_records(BufReader::new(&input[..]), &mut writer, "ALERT:")
            .expect("يجب أن تنجح عملية استخراج السجلات");

        assert_eq!(extracted, 2);
        assert!(
            writer.flushed,
            "يجب استدعاء writer.flush()? صراحةً قبل إرجاع النتيجة"
        );
        let output = String::from_utf8(writer.buf).expect("UTF-8 صالح");
        assert_eq!(output, "disk full\ntimeout\n");
    }

    #[test]
    fn extract_tagged_records_propagates_flush_errors_and_handles_empty_input() {
        let mut empty_writer = FlushTrackingWriter::new();
        let extracted =
            extract_tagged_records(BufReader::new(&b""[..]), &mut empty_writer, "ALERT:")
                .expect("التدفق الفارغ صالح");
        assert_eq!(extracted, 0);
        assert!(
            empty_writer.flushed,
            "يجب استدعاء flush() حتى للتدفق الفارغ"
        );

        let err = extract_tagged_records(
            BufReader::new(&b"ALERT: cpu spike\n"[..]),
            FlushFailingWriter,
            "ALERT:",
        )
        .expect_err("يجب تمرير خطأ flush() دون تجاهله");
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn write_pipeline_summary_separates_stdout_json_from_stderr_diagnostics() {
        let mut out = FlushTrackingWriter::new();
        let mut err = FlushTrackingWriter::new();
        let code = write_pipeline_summary(&mut out, &mut err, 4, 2);

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(out.flushed, "يجب تفريغ stdout صراحةً");
        assert!(err.flushed, "يجب تفريغ stderr صراحةً");

        let stdout_str = String::from_utf8(out.buf).unwrap();
        let stderr_str = String::from_utf8(err.buf).unwrap();

        assert_eq!(stdout_str.trim(), r#"{"accepted":4,"rejected":2}"#);
        assert!(!stdout_str.contains("DROP"), "لا تلوّث stdout بالتشخيصات!");
        assert!(stderr_str.contains("DROP") && stderr_str.contains('2'));

        let mut out_clean = FlushTrackingWriter::new();
        let mut err_clean = FlushTrackingWriter::new();
        let code_clean = write_pipeline_summary(&mut out_clean, &mut err_clean, 7, 0);
        assert_eq!(code_clean, ExitCode::SUCCESS);
        assert!(out_clean.flushed, "يجب تفريغ stdout صراحةً");
        assert!(err_clean.flushed, "يجب تفريغ stderr صراحةً حتى عند خلوّه");
        assert_eq!(
            String::from_utf8(out_clean.buf).unwrap().trim(),
            r#"{"accepted":7,"rejected":0}"#
        );
        assert!(err_clean.buf.is_empty());
    }

    #[test]
    fn write_pipeline_summary_returns_failure_on_write_or_flush_error() {
        let mut err = Vec::new();
        assert_eq!(
            write_pipeline_summary(FailingWriter, &mut err, 3, 0),
            ExitCode::FAILURE
        );

        let mut out = Vec::new();
        assert_eq!(
            write_pipeline_summary(&mut out, FailingWriter, 3, 2),
            ExitCode::FAILURE
        );

        let mut err_for_flush = Vec::new();
        assert_eq!(
            write_pipeline_summary(FlushFailingWriter, &mut err_for_flush, 3, 0),
            ExitCode::FAILURE,
            "فشل flush() على stdout يجب أن يعيد ExitCode::FAILURE"
        );

        let mut out_for_flush = Vec::new();
        assert_eq!(
            write_pipeline_summary(&mut out_for_flush, FlushFailingWriter, 3, 2),
            ExitCode::FAILURE,
            "فشل flush() على stderr يجب أن يعيد ExitCode::FAILURE"
        );

        let mut out_clean_flush = Vec::new();
        assert_eq!(
            write_pipeline_summary(&mut out_clean_flush, FlushFailingWriter, 3, 0),
            ExitCode::FAILURE,
            "فشل flush() على stderr الفارغ يجب أن يعيد ExitCode::FAILURE"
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
        pub fn run_headers() -> (Vec<(&'static str, String)>, u16) {
            let rules = "caller_rules";
            let out = "caller_out";
            let mut evals = 0u16;
            let mut next_max_age = |base: u16| {
                evals += 1;
                base + evals
            };
            let built = crate::header_rules! {
                drop x_powered_by;
                append max_age : next_max_age(3599);
                drop server;
                append cache_control : "no-store";
                append retry_after : 15 + 30;
            };
            assert_eq!(rules, "caller_rules");
            assert_eq!(out, "caller_out");
            (built, evals)
        }
    }

    #[test]
    fn header_rules_tt_muncher_parses_mixed_drop_and_append_directives() {
        let (built, evals) = nested_macro_caller::run_headers();
        assert_eq!(evals, 1, "يجب تقييم تعبير append مرةً واحدةً فقط");
        assert_eq!(
            built,
            vec![
                ("x_powered_by", "DROP".to_string()),
                ("max_age", "3600".to_string()),
                ("server", "DROP".to_string()),
                ("cache_control", "no-store".to_string()),
                ("retry_after", "45".to_string()),
            ]
        );

        let empty = header_rules! {};
        assert!(empty.is_empty());
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 5 (درس 3.1): حدود الرؤية والميزات الإضافية
    // ------------------------------------------------------------------------

    #[test]
    fn tenant_registry_encapsulates_visibility_and_registers_ids() {
        assert_send_sync_static::<tenant_registry::TenantId>();
        assert_eq!(
            tenant_registry::format_namespace("eu", "acme-corp"),
            "eu/acme-corp"
        );

        let tenant = tenant_registry::register_tenant("  EU  ", "  Acme Corp  ")
            .expect("يجب تسجيل معرّف مستأجر صالح بعد التطبيع");
        assert_eq!(tenant.as_str(), "eu/acme-corp");
        assert_eq!(tenant_registry::register_tenant("   ", "acme"), None);
        assert_eq!(tenant_registry::register_tenant("eu", "   \t  "), None);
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
    fn additive_audit_tags_feature_formats_tenant_id_without_breaking_default() {
        let tenant = tenant_registry::register_tenant("US", "Core Ops").expect("مستأجر صالح");
        assert_eq!(format_audit_tag(&tenant), "tag:us/core-ops");
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 6 (درس 3.6): تقييم ترقيات SemVer و #[non_exhaustive]
    // ------------------------------------------------------------------------

    #[test]
    fn release_ver_evaluates_upgrade_impact_for_1x_0x_and_00x() {
        let v1 = ReleaseVer::new(1, 2, 0);
        assert_eq!(
            v1.evaluate_upgrade(ReleaseVer::new(1, 2, 0)),
            UpgradeImpact::Compatible
        );
        assert_eq!(
            v1.evaluate_upgrade(ReleaseVer::new(1, 2, 5)),
            UpgradeImpact::Compatible
        );
        assert_eq!(
            v1.evaluate_upgrade(ReleaseVer::new(1, 3, 0)),
            UpgradeImpact::Compatible
        );
        assert_eq!(
            v1.evaluate_upgrade(ReleaseVer::new(1, 1, 9)),
            UpgradeImpact::Downgrade
        );
        assert_eq!(
            v1.evaluate_upgrade(ReleaseVer::new(2, 0, 0)),
            UpgradeImpact::Breaking
        );

        let v02 = ReleaseVer::new(0, 2, 1);
        assert_eq!(
            v02.evaluate_upgrade(ReleaseVer::new(0, 2, 1)),
            UpgradeImpact::Compatible
        );
        assert_eq!(
            v02.evaluate_upgrade(ReleaseVer::new(0, 2, 5)),
            UpgradeImpact::Compatible
        );
        assert_eq!(
            v02.evaluate_upgrade(ReleaseVer::new(0, 2, 0)),
            UpgradeImpact::Downgrade
        );
        assert_eq!(
            v02.evaluate_upgrade(ReleaseVer::new(0, 3, 0)),
            UpgradeImpact::Breaking
        );
        assert_eq!(
            v02.evaluate_upgrade(ReleaseVer::new(1, 0, 0)),
            UpgradeImpact::Breaking
        );

        let v002 = ReleaseVer::new(0, 0, 2);
        assert_eq!(
            v002.evaluate_upgrade(ReleaseVer::new(0, 0, 2)),
            UpgradeImpact::Compatible
        );
        assert_eq!(
            v002.evaluate_upgrade(ReleaseVer::new(0, 0, 3)),
            UpgradeImpact::Breaking
        );
        assert_eq!(
            v002.evaluate_upgrade(ReleaseVer::new(0, 0, 1)),
            UpgradeImpact::Downgrade
        );
        assert_eq!(
            v002.evaluate_upgrade(ReleaseVer::new(0, 1, 0)),
            UpgradeImpact::Breaking
        );

        let v000 = ReleaseVer::new(0, 0, 0);
        assert_eq!(
            v000.evaluate_upgrade(ReleaseVer::new(0, 0, 0)),
            UpgradeImpact::Compatible
        );
        assert_eq!(
            v000.evaluate_upgrade(ReleaseVer::new(0, 0, 1)),
            UpgradeImpact::Breaking
        );
    }

    #[test]
    fn probe_severity_handles_known_and_fallback_variants() {
        assert_eq!(probe_severity(HealthProbe::Healthy), 0);
        assert_eq!(probe_severity(HealthProbe::Degraded), 1);
        assert_eq!(probe_severity(HealthProbe::Overloaded), 2);
        assert_eq!(probe_severity(HealthProbe::Draining), 3);
    }

    // ------------------------------------------------------------------------
    // تدريبات تشخيص أخطاء المترجم ونظافة الماكروز (drills/)
    // ------------------------------------------------------------------------

    fn drill_contract(file_name: &str) -> ex_guard_kit::DrillContract {
        use ex_guard_kit::DrillContract;

        match file_name {
            "01_macro_path_hygiene.rs" => DrillContract::new("01_macro_path_hygiene.rs")
                .require_unique_fn("render_metric")
                .require_fn_macro_calls("run", &["format_metric", "assert_eq"])
                .forbid_call_in_fn("run", "render_metric")
                .require_fn_calls("main", &["run"])
                .require_fn_macro_calls("main", &["assert_eq"])
                .custom(|parsed, _raw| {
                    if !(parsed.macro_rules_contains_tokens(
                        "format_metric",
                        &["$", "crate", ":", ":", "render_metric"],
                    ) || parsed.macro_rules_contains_tokens(
                        "format_metric",
                        &["crate", ":", ":", "render_metric"],
                    )) {
                        return Err(
                            "انتهاك نظافة المسارات في التدريب 01: يجب استدعاء `$crate::render_metric` (أو `crate::render_metric`) داخل الماكرو `format_metric!`."
                                .to_string(),
                        );
                    }
                    if parsed.has_use_path(&["crate", "render_metric"])
                        || parsed.has_use_path(&["super", "render_metric"])
                    {
                        return Err(
                            "انتهاك نظافة المسارات في التدريب 01: يُمنع استيراد `render_metric` داخل `mod caller`؛ أصلح المسار داخل الماكرو نفسه."
                                .to_string(),
                        );
                    }
                    if !parsed.has_string_literal("caller_local")
                        || !parsed.has_string_literal("rps=42")
                    {
                        return Err(
                            "انتهاك تأكيدات التدريب 01: يجب استدعاء `caller::run()` والإبقاء على التحقق من \"caller_local\" و\"rps=42\"."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "02_tt_muncher_order.rs" => DrillContract::new("02_tt_muncher_order.rs")
                .require_fn_macro_calls("main", &["cron_tasks", "assert_eq"])
                .custom(|parsed, _raw| {
                    if !parsed.macro_rules_arm_precedes_catchall(
                        "cron_tasks",
                        &["@", "munch"],
                        &["stringify", "!"],
                    ) {
                        return Err(
                            "انتهاك ترتيب قواعد ملتهم الرموز في التدريب 02: يجب أن تسبق جميع قواعد `@munch` داخل `macro_rules! cron_tasks` القاعدة الشاملة `($($tokens:tt)*)` مع الإبقاء على `stringify!` داخل جسم إحدى قواعد `@munch`."
                                .to_string(),
                        );
                    }
                    if !parsed.has_string_literal("bootstrap")
                        || !parsed.has_string_literal("heartbeat")
                    {
                        return Err(
                            "انتهاك تأكيدات التدريب 02: يجب استدعاء `cron_tasks!` والإبقاء على التحقق من \"bootstrap\" و\"heartbeat\" عبر `assert_eq!`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "03_error_source_and_from.rs" => DrillContract::new("03_error_source_and_from.rs")
                .require_trait_impl_with_type_arg("From", "ParseIntError", "PortError")
                .require_trait_impl_for("Error", "PortError")
                .require_trait_impl_for("Display", "PortError")
                .require_fn_calls("load_port", &["parse"])
                .require_fn_calls(
                    "main",
                    &["load_port", "assert_error_contract", "source", "downcast_ref"],
                )
                .require_fn_macro_calls("main", &["assert_eq", "assert"])
                .custom(|parsed, _raw| {
                    let load_fn =
                        parsed.unique_fn_body("03_error_source_and_from.rs", "load_port")?;
                    if !load_fn.has_try_operator() {
                        return Err(
                            "انتهاك التحويل التلقائي في التدريب 03: يجب استخدام `parse()` مع عامل `?` داخل `load_port`."
                                .to_string(),
                        );
                    }
                    let contract_fn = parsed.unique_fn_body(
                        "03_error_source_and_from.rs",
                        "assert_error_contract",
                    )?;
                    if !contract_fn.has_type_param_bounds(&["Error", "Send", "Sync"], true) {
                        return Err(
                            "انتهاك توقيع التدريب 03: يجب الإبقاء على قيد `Error + Send + Sync + 'static` (بأي ترتيب) في `assert_error_contract`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "04_orphan_rule_newtype.rs" => DrillContract::new("04_orphan_rule_newtype.rs")
                .require_fn_macro_calls("main", &["assert_eq"])
                .custom(|parsed, _raw| {
                    if parsed.has_trait_impl_for("Display", "BTreeSet") {
                        return Err(
                            "انتهاك قاعدة اليتيم في التدريب 04: لا يجوز تطبيق `Display` مباشرةً على النوع الأجنبي `BTreeSet`."
                                .to_string(),
                        );
                    }
                    if !parsed.has_local_newtype_trait_impl("Display", "BTreeSet", "fmt") {
                        return Err(
                            "انتهاك قاعدة اليتيم في التدريب 04: يجب تطبيق `fmt::Display` (`fn fmt`) على بنية محلية تغلّف حقل `BTreeSet` وتقرأ `self` داخل `fn fmt`."
                                .to_string(),
                        );
                    }
                    let main_body =
                        parsed.unique_fn_body("04_orphan_rule_newtype.rs", "main")?;
                    if !(main_body.contains_call("to_string")
                        || main_body.contains_macro_call("format"))
                        || !parsed.has_string_literal("alpha | beta | gamma")
                    {
                        return Err(
                            "انتهاك تأكيدات التدريب 04: يجب تنسيق النوع المحلي عبر `to_string()` أو `format!` ومطابقته مع \"alpha | beta | gamma\"."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "05_visibility_and_cfg_hygiene.rs" => {
                DrillContract::new("05_visibility_and_cfg_hygiene.rs")
                    .require_inner_attr("#![deny(private_interfaces)]")
                    .require_all_fields_private("RawKey", &["0"])
                    .require_fn_calls("main", &["issue_key", "fingerprint"])
                    .require_fn_macro_calls("main", &["assert_eq"])
                    .custom(|parsed, _raw| {
                        if parsed.has_allow_lint("private_interfaces") {
                            return Err(
                                "انتهاك نظافة الرؤية في التدريب 05: يجب الإبقاء على `#![deny(private_interfaces)]` ويُمنع إسكاتها بـ `allow`/`expect(private_interfaces)`."
                                    .to_string(),
                            );
                        }
                        let issue_fn = parsed.unique_fn_body(
                            "05_visibility_and_cfg_hygiene.rs",
                            "issue_key",
                        )?;
                        let fp_fn = parsed.unique_fn_body(
                            "05_visibility_and_cfg_hygiene.rs",
                            "fingerprint",
                        )?;
                        if !issue_fn.sig_contains_ident("RawKey")
                            || !fp_fn.sig_contains_ident("RawKey")
                        {
                            return Err(
                                "انتهاك توقيع التدريب 05: يجب أن تستخدم `issue_key` و`fingerprint` النوع `RawKey`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            other => panic!("unexpected drill file name: {other}"),
        }
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        drill_contract(file_name).verify(raw_src)
    }

    fn assert_drill_harness_self_checks() {
        let drills = [
            "01_macro_path_hygiene.rs",
            "02_tt_muncher_order.rs",
            "03_error_source_and_from.rs",
            "04_orphan_rule_newtype.rs",
            "05_visibility_and_cfg_hygiene.rs",
        ];
        for drill in drills {
            assert!(
                verify_drill_source_invariants(drill, "fn main() {}").is_err(),
                "self-check: empty fn main() {{}} must be rejected for {drill}"
            );
        }

        let bypass_cases = [
            (
                "01_macro_path_hygiene.rs",
                "pub fn render_metric(n: &str, v: u64) -> String { format!(\"{n}={v}\") } mod caller { use super::render_metric; pub fn run() -> String { assert_eq!(\"caller_local\", \"caller_local\"); render_metric(\"rps\", 42) } } fn main() { assert_eq!(caller::run(), \"rps=42\"); }",
            ),
            (
                "02_tt_muncher_order.rs",
                "macro_rules! cron_tasks { ($($t:tt)*) => { vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }; } fn main() { assert_eq!(cron_tasks! { a }, vec![(\"bootstrap\", 0), (\"heartbeat\", 60)]); }",
            ),
            (
                "03_error_source_and_from.rs",
                "#[derive(Debug)] struct PortError; impl std::fmt::Display for PortError { fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) } } impl std::error::Error for PortError {} fn load_port(_: &str, r: &str) -> Result<u16, PortError> { r.parse().map_err(|_| PortError) } fn assert_error_contract<E: std::error::Error + Send + Sync + 'static>(_: &E) {} fn main() { let _ = load_port(\"P\", \"1\"); }",
            ),
            (
                "04_orphan_rule_newtype.rs",
                "use std::collections::BTreeSet; fn main() { let _ = BTreeSet::from([\"a\"]); assert_eq!(\"alpha | beta | gamma\".to_string(), \"alpha | beta | gamma\"); }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] mod vault { pub struct RawKey(pub u64); pub fn issue_key(s: u64) -> RawKey { RawKey(s) } pub fn fingerprint(k: &RawKey) -> u64 { k.0 } } fn main() { let k = vault::issue_key(1); assert_eq!(vault::fingerprint(&k), 1); }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] mod vault { struct RawKey(u64); #[expect(private_interfaces)] pub fn issue_key(s: u64) -> RawKey { RawKey(s) } #[expect(private_interfaces)] pub fn fingerprint(k: &RawKey) -> u64 { k.0 } } fn main() { let k = vault::issue_key(1); assert_eq!(vault::fingerprint(&k), 1); }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] mod decoy { pub struct RawKey(u64); } mod vault { pub struct RawKey(pub u64); pub fn issue_key(s: u64) -> RawKey { RawKey(s) } pub fn fingerprint(k: &RawKey) -> u64 { k.0 } } fn main() { let k = vault::issue_key(1); assert_eq!(vault::fingerprint(&k), 1); }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] mod vault { struct RawKey(u64); #[cfg_attr(all(), allow(private_interfaces))] pub fn issue_key(s: u64) -> RawKey { RawKey(s) } #[cfg_attr(all(), allow(private_interfaces))] pub fn fingerprint(k: &RawKey) -> u64 { k.0 } } fn main() { let k = vault::issue_key(1); assert_eq!(vault::fingerprint(&k), 1); }",
            ),
            (
                "01_macro_path_hygiene.rs",
                "pub fn render_metric(n: &str, v: u64) -> String { format!(\"{n}={v}\") } macro_rules! format_metric { ($n:expr, $v:expr) => { let _ = \"$crate::render_metric\"; \"rps=42\".to_string() }; } mod caller { pub fn run() -> String { assert_eq!(\"caller_local\", \"caller_local\"); format_metric!(\"rps\", 42) } } fn main() { assert_eq!(caller::run(), \"rps=42\"); }",
            ),
            (
                "01_macro_path_hygiene.rs",
                "pub fn render_metric(n: &str, v: u64) -> String { format!(\"{n}={v}\") } macro_rules! format_metric { ($n:expr, $v:expr) => { let _ = stringify!($crate::render_metric); \"rps=42\".to_string() }; } mod caller { pub fn run() -> String { assert_eq!(\"caller_local\", \"caller_local\"); format_metric!(\"rps\", 42) } } fn main() { assert_eq!(caller::run(), \"rps=42\"); }",
            ),
            (
                "03_error_source_and_from.rs",
                "struct PortError; impl From<String> for PortError { fn from(_: String) -> Self { Self } } impl Display for PortError { fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult { Ok(()) } } impl Error for PortError {} fn load_port(r: &str) -> Result<u16, PortError> { Ok(r.parse().map_err(|_| String::new())?) } fn assert_error_contract<E: Error + Send + Sync + 'static>(_: &E) {} fn main() { let e = load_port(\"x\").unwrap_err(); assert_error_contract(&e); assert!(e.source().unwrap().downcast_ref::<ParseIntError>().is_some()); assert_eq!(1, 1); }",
            ),
            (
                "02_tt_muncher_order.rs",
                "macro_rules! cron_tasks { ($($tokens:tt)*) => {{ vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }}; (@munch $out:ident; once $job:ident; $($rest:tt)*) => { $out.push((stringify!($job), 0)); }; } fn main() { assert_eq!(cron_tasks! { once bootstrap; }, vec![(\"bootstrap\", 0), (\"heartbeat\", 60)]); }",
            ),
            (
                "02_tt_muncher_order.rs",
                "macro_rules! cron_tasks { (@munch $out:ident;) => {}; ($($tokens:tt)*) => {{ let _ = stringify!(bootstrap); vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }}; } fn main() { assert_eq!(cron_tasks! { once bootstrap; }, vec![(\"bootstrap\", 0), (\"heartbeat\", 60)]); }",
            ),
            (
                "04_orphan_rule_newtype.rs",
                "use std::collections::BTreeSet; use std::fmt; struct TagList; impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, \"alpha | beta | gamma\") } } fn main() { let _ = BTreeSet::from([\"alpha\"]); assert_eq!(TagList.to_string(), \"alpha | beta | gamma\"); }",
            ),
            (
                "04_orphan_rule_newtype.rs",
                "use std::collections::BTreeSet; use std::fmt; struct TagList(BTreeSet<&'static str>); impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, \"alpha | beta | gamma\") } } fn main() { let t = TagList(BTreeSet::from([\"alpha\"])); assert_eq!(t.to_string(), \"alpha | beta | gamma\"); }",
            ),
        ];
        for (drill, bypass) in bypass_cases {
            assert!(
                verify_drill_source_invariants(drill, bypass).is_err(),
                "self-check: trivial bypass must be rejected for {drill}"
            );
        }

        // التحقق من قبول البنى النحوية الصالحة للتدريبين 02 و04 (مقاطع AST تركيبية غير قابلة للترجمة المنفردة)
        let tt_muncher_fragment = "macro_rules! cron_tasks { (@munch $out:ident;) => {}; (@munch $out:ident; once $job:ident; $($rest:tt)*) => { stub_push($out, stringify!($job)); cron_tasks!(@munch $out; $($rest)*); }; (@munch $out:ident; every $secs:expr => $job:ident; $($rest:tt)*) => { stub_push($out, stringify!($job), $secs); cron_tasks!(@munch $out; $($rest)*); }; ($($tokens:tt)*) => {{ let mut schedule = stub_schedule(); cron_tasks!(@munch schedule; $($tokens)*); schedule }}; } fn main() { let jobs = cron_tasks! { once bootstrap; every 60 => heartbeat; }; assert_eq!(jobs, stub_expected(\"bootstrap\", \"heartbeat\")); }";
        assert!(
            verify_drill_source_invariants("02_tt_muncher_order.rs", tt_muncher_fragment).is_ok(),
            "self-check: valid TT-muncher arm order fragment must be accepted"
        );

        for newtype_display_fragment in [
            "struct TagList(BTreeSet<&'static str>); impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { stub_fmt(&self.0, f) } } fn main() { let tags = TagList(stub_tags()); assert_eq!(tags.to_string(), \"alpha | beta | gamma\"); }",
            "struct TagList { inner: BTreeSet<&'static str> } impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { stub_fmt(&self.inner, f) } } fn main() { let tags = TagList { inner: stub_tags() }; let rendered = format!(\"{tags}\"); assert_eq!(rendered, \"alpha | beta | gamma\"); }",
        ] {
            assert!(
                verify_drill_source_invariants(
                    "04_orphan_rule_newtype.rs",
                    newtype_display_fragment
                )
                .is_ok(),
                "self-check: valid local newtype Display fragment must be accepted: {newtype_display_fragment}"
            );
        }

        // التحقق من قبول جميع الترتيبات الاصطلاحية الصالحة لقيد `Error + Send + Sync + 'static` في التدريب 03
        for valid_sig in [
            "fn assert_error_contract<E: std::error::Error + Send + Sync + 'static>(_: &E) {}",
            "fn assert_error_contract<E: 'static + std::error::Error + Send + Sync>(_: &E) {}",
            "fn assert_error_contract<E: Error + Sync + Send + 'static>(_: &E) {}",
            "fn assert_error_contract<E>(_: &E) where E: Sync + 'static + std::error::Error + Send {}",
        ] {
            let sample = format!(
                "struct PortError; impl From<ParseIntError> for PortError {{ fn from(_: ParseIntError) -> Self {{ Self }} }} impl Display for PortError {{ fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult {{ Ok(()) }} }} impl Error for PortError {{}} fn load_port(r: &str) -> Result<u16, PortError> {{ Ok(r.parse()?) }} {valid_sig} fn main() {{ let e = load_port(\"x\").unwrap_err(); assert_error_contract(&e); assert!(e.source().unwrap().downcast_ref::<ParseIntError>().is_some()); assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("03_error_source_and_from.rs", &sample).is_ok(),
                "self-check: order-independent Error+Send+Sync+'static signature must be accepted: {valid_sig}"
            );
        }

        for invalid_sig in [
            "fn assert_error_contract<E: std::error::Error + Send + 'static>(_: &E) {}",
            "fn assert_error_contract<E: std::error::Error + Send + Sync>(_: &E) {}",
        ] {
            let sample = format!(
                "struct PortError; impl From<ParseIntError> for PortError {{ fn from(_: ParseIntError) -> Self {{ Self }} }} impl Display for PortError {{ fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult {{ Ok(()) }} }} impl Error for PortError {{}} fn load_port(r: &str) -> Result<u16, PortError> {{ Ok(r.parse()?) }} {invalid_sig} fn main() {{ let e = load_port(\"x\").unwrap_err(); assert_error_contract(&e); assert!(e.source().unwrap().downcast_ref::<ParseIntError>().is_some()); assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("03_error_source_and_from.rs", &sample).is_err(),
                "self-check: incomplete trait bound signature must be rejected: {invalid_sig}"
            );
        }

        // فحص سلبي: وضع `?` داخل سلسلة نصية ("?", r#"?"#, c"?") يجب أن يفشل الحارس
        for lit_q in ["\"?\"", "r#\"?\"#", "c\"?\""] {
            let spoof = format!(
                "struct PortError; impl From<ParseIntError> for PortError {{ fn from(_: ParseIntError) -> Self {{ Self }} }} impl Display for PortError {{ fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult {{ Ok(()) }} }} impl Error for PortError {{}} fn load_port(r: &str) -> Result<u16, PortError> {{ let _d = {lit_q}; Ok(r.parse().unwrap_or(0)) }} fn assert_error_contract<E: Error + Send + Sync + 'static>(_: &E) {{}} fn main() {{ let e = load_port(\"x\").unwrap_err(); assert_error_contract(&e); assert!(e.source().unwrap().downcast_ref::<ParseIntError>().is_some()); assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("03_error_source_and_from.rs", &spoof).is_err(),
                "self-check: string-literal spoof {lit_q} must be rejected for 03_error_source_and_from.rs"
            );
        }
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_drill_harness_self_checks();

        ex_guard_kit::DrillSuite::new("ex_03", env!("CARGO_MANIFEST_DIR"))
            .add_binary_contract(drill_contract("01_macro_path_hygiene.rs"))
            .add_binary_contract(drill_contract("02_tt_muncher_order.rs"))
            .add_binary_contract(drill_contract("03_error_source_and_from.rs"))
            .add_binary_contract(drill_contract("04_orphan_rule_newtype.rs"))
            .add_binary_contract(drill_contract("05_visibility_and_cfg_hygiene.rs"))
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .run();
    }
}
