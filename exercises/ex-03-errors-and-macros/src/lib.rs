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

pub mod cli_framing;
pub mod milestone;
pub mod mutation_lab;

/// ماكرو اشتقاق إجرائي (`proc-macro = true` بصفر تبعيات خارجية) يولّد `field_names()` و `field_count()`
/// للبنى المسمّاة ويرفض `union` و `enum` والبنى الصفّية/الوحدوية بـ `compile_error!`.
///
/// # رفض `union` وقت الترجمة عبر `compile_error!`
/// verify: uncoded-compile-fail
/// ```compile_fail
/// use ex_03_errors_and_macros::AuditFields;
///
/// #[derive(AuditFields)]
/// union RawPayload {
///     as_u32: u32,
///     as_bytes: [u8; 4],
/// }
/// ```
pub use ex_03_proc_macro::AuditFields;

/// ماكرو سمة إجرائي (`#[trace_tag("...")]`) يتحقق من أن الوسم نص غير فارغ ويولّد `<fn>_tag()`.
///
/// # رفض وسم فارغ أو مسافات فقط وقت الترجمة عبر `compile_error!`
/// verify: uncoded-compile-fail
/// ```compile_fail
/// use ex_03_errors_and_macros::trace_tag;
///
/// #[trace_tag("   ")]
/// fn bad_op() -> u32 {
///     1
/// }
/// fn main() {
///     let _ = bad_op();
/// }
/// ```
pub use ex_03_proc_macro::trace_tag;

use std::fmt;
use std::io::{self, BufRead, Write};
use std::num::ParseIntError;
use std::process::ExitCode;

// ============================================================================
// التمرين 1 (درس 3.2): هندسة الأخطاء — Display و Error::source() و From و `?`
// ============================================================================

/// هرمية أخطاء مكتبة مُنمَّطة لتحليل مهلة إعادة المحاولة بالملي ثانية (`50..=30_000`).
///
/// تحمل السمة `#[non_exhaustive]` لحماية التوافق المستقبلي وفق `SemVer`:
/// ```compile_fail,E0004
/// use ex_03_errors_and_macros::RetryBudgetError;
///
/// fn classify(err: RetryBudgetError) -> u8 {
///     match err {
///         RetryBudgetError::MissingDuration => 1,
///         RetryBudgetError::MalformedMillis(_) => 2,
///         RetryBudgetError::OutOfBounds { .. } => 3,
///     }
/// }
/// ```
#[non_exhaustive]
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
    ///
    /// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
    /// ```compile_fail,E0451
    /// use ex_03_errors_and_macros::tenant_registry::TenantId;
    ///
    /// fn bypass() -> TenantId {
    ///     TenantId { 0: String::from("forged/tenant") }
    /// }
    /// ```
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

/// يعيد بيانات التعريف المُحقَنة وقت الترجمة من `build.rs` عبر `cargo::rustc-env`:
/// `(schema_version, build_profile, build_target)` من متغيرات البيئة
/// `EX03_SCHEMA_VERSION` و `EX03_BUILD_PROFILE` و `EX03_BUILD_TARGET`.
pub fn build_metadata_summary() -> (&'static str, &'static str, &'static str) {
    todo!(
        "أعد (env!(\"EX03_SCHEMA_VERSION\"), env!(\"EX03_BUILD_PROFILE\"), env!(\"EX03_BUILD_TARGET\"))"
    )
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
///
/// حذف ذراع `_ => ...` عند المطابقة من خارج الحزمة يفشل وقت الترجمة (`E0004`):
/// ```compile_fail,E0004
/// use ex_03_errors_and_macros::HealthProbe;
///
/// fn score(probe: HealthProbe) -> u8 {
///     match probe {
///         HealthProbe::Healthy => 0,
///         HealthProbe::Degraded => 1,
///         HealthProbe::Overloaded => 2,
///         HealthProbe::Draining => 3,
///     }
/// }
/// ```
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
        assert_send_sync_static::<cli_framing::ConfigLoadError>();

        // حارس بنيوي: التحقق من بقاء #[non_exhaustive] على تعدادات الأخطاء والتكوين
        let lib_ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
            .expect("lib.rs must parse cleanly");
        lib_ast
            .assert_non_exhaustive("src/lib.rs", &["RetryBudgetError", "HealthProbe"])
            .expect("حارس #[non_exhaustive] في src/lib.rs");
        let cli_ast = ex_guard_kit::ParsedSource::parse(include_str!("cli_framing.rs"))
            .expect("cli_framing.rs must parse cleanly");
        cli_ast
            .assert_non_exhaustive(
                "src/cli_framing.rs",
                &["ConfigLoadError", "CliParseError", "FrameError"],
            )
            .expect("حارس #[non_exhaustive] في src/cli_framing.rs");
        let mut_ast = ex_guard_kit::ParsedSource::parse(include_str!("mutation_lab.rs"))
            .expect("mutation_lab.rs must parse cleanly");
        mut_ast
            .assert_non_exhaustive("src/mutation_lab.rs", &["RecordParseError"])
            .expect("حارس #[non_exhaustive] في src/mutation_lab.rs");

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

        // سلسلة أخطاء من 3 مستويات: ConfigLoadError -> RetryBudgetError -> ParseIntError
        let pairs = [("RETRY_MS", "not_a_number"), ("TIMEOUT_MS", "250")];
        assert_eq!(
            cli_framing::load_retry_delay_from_pairs(&pairs, "TIMEOUT_MS"),
            Ok(250)
        );
        assert_eq!(
            cli_framing::load_retry_delay_from_pairs(&pairs, "MISSING_KEY"),
            Err(cli_framing::ConfigLoadError::MissingKey {
                key: String::from("MISSING_KEY"),
            })
        );
        let chained = cli_framing::load_retry_delay_from_pairs(&pairs, "RETRY_MS")
            .expect_err("القيمة غير الرقمية يجب أن تعيد ConfigLoadError::InvalidRetryBudget");
        assert!(chained.to_string().contains("RETRY_MS"));
        let level1 = chained
            .source()
            .and_then(|s| s.downcast_ref::<RetryBudgetError>())
            .expect("يجب أن تشير source() الأولى إلى RetryBudgetError");
        assert!(
            level1
                .source()
                .and_then(|s| s.downcast_ref::<ParseIntError>())
                .is_some(),
            "يجب أن تشير source() الثانية إلى ParseIntError"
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

        // تمرين اختبار الطفرات (درس 3.3): يجب أن تنجح verify_record_parser على المرجع وتقتل جميع الطفرات
        mutation_lab::assert_fault_catching_suite_kills_all_mutants();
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

        // حارس بث O(1): يفشل إذا استخدم المتعلّم read_to_string / read_to_end أو lines().collect()
        let progress = ex_guard_kit::StreamingProgress::new();
        let mut spy_reader =
            ex_guard_kit::StreamingBudgetReader::from_record_generator(512, 256, |idx| {
                if idx % 2 == 0 {
                    format!("ALERT:   event-{idx:04}-payload-0123456789abcdef  \n")
                } else {
                    format!("INFO noise-{idx:04}-0123456789abcdef\n")
                }
            })
            .with_max_lead_bytes(2048, progress.clone());
        let mut spy_writer = ex_guard_kit::ProgressTrackingWriter::new(Vec::<u8>::new(), progress);

        let streamed = extract_tagged_records(&mut spy_reader, &mut spy_writer, "ALERT:")
            .expect("المعالجة التدفقية O(1) يجب أن تنجح ضمن الميزانية");
        assert_eq!(streamed, 256);
        assert!(spy_writer.is_flushed(), "يجب تفريغ الكاتب صراحةً بعد البث");
        spy_reader
            .check_streaming_compliant()
            .expect("يجب معالجة التدفق بذاكرة O(1) دون read_to_string/read_to_end");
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

        // تمرين التأطير الثنائي المحدود بطول بادئ (درس 3.5)
        let encoded = cli_framing::encode_length_prefixed(b"hello", 16).expect("ترميز إطار صالح");
        assert_eq!(encoded, b"\x00\x00\x00\x05hello");
        assert_eq!(
            cli_framing::decode_length_prefixed(&encoded, 16),
            Ok(&b"hello"[..])
        );
        assert_eq!(
            cli_framing::encode_length_prefixed(b"0123456789", 4),
            Err(cli_framing::FrameError::PayloadTooLarge {
                len: 10,
                max_payload: 4,
            })
        );
        assert_eq!(
            cli_framing::decode_length_prefixed(b"\x00\x00", 16),
            Err(cli_framing::FrameError::Truncated)
        );
        assert_eq!(
            cli_framing::decode_length_prefixed(b"\x00\x00\x00\x05hi", 16),
            Err(cli_framing::FrameError::Truncated)
        );
        assert_eq!(
            cli_framing::decode_length_prefixed(b"\x00\x00\x00\x02ok!", 16),
            Err(cli_framing::FrameError::TrailingBytes { extra: 1 })
        );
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

        // تمرين تحليل رايات CLI المحدود (درس 3.5)
        let parsed =
            cli_framing::parse_cli_args(&["--pattern", "ERROR", "--max-records", "250", "--json"])
                .expect("رايات CLI صالحة");
        assert_eq!(
            parsed,
            cli_framing::CliOptions {
                pattern: String::from("ERROR"),
                max_records: 250,
                json: true,
            }
        );
        let defaults =
            cli_framing::parse_cli_args(&["--pattern", "WARN"]).expect("القيم الافتراضية لـ CLI");
        assert_eq!(defaults.max_records, 1000);
        assert!(!defaults.json);
        assert_eq!(
            cli_framing::parse_cli_args(&["--json"]),
            Err(cli_framing::CliParseError::MissingPattern)
        );
        assert_eq!(
            cli_framing::parse_cli_args(&["--pattern", "ERR", "--bogus"]),
            Err(cli_framing::CliParseError::UnknownFlag(String::from(
                "--bogus"
            )))
        );
        assert_eq!(
            cli_framing::parse_cli_args(&["--pattern"]),
            Err(cli_framing::CliParseError::MissingValue("--pattern"))
        );
        assert_eq!(
            cli_framing::parse_cli_args(&["--pattern", "ERR", "--max-records", "0"]),
            Err(cli_framing::CliParseError::InvalidMaxRecords(String::from(
                "0"
            )))
        );
        let too_many = ["--json"; 17];
        assert_eq!(
            cli_framing::parse_cli_args(&too_many),
            Err(cli_framing::CliParseError::TooManyArgs {
                count: 17,
                limit: 16,
            })
        );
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

    #[derive(AuditFields)]
    #[allow(dead_code)]
    struct ProcMacroAuditEvent {
        tenant: String,
        r#type: u8,
        bytes: usize,
    }

    #[trace_tag("level3.audit.emit")]
    fn sample_traced_handler(x: u32) -> u32 {
        x + 1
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

        // تمرين الماكرو الإجرائي (درس 3.4): #[derive(AuditFields)] و #[trace_tag("...")]
        assert_eq!(
            ProcMacroAuditEvent::field_names(),
            &["tenant", "type", "bytes"]
        );
        assert_eq!(ProcMacroAuditEvent::field_count(), 3);
        assert_eq!(sample_traced_handler(41), 42);
        assert_eq!(sample_traced_handler_tag(), "level3.audit.emit");
    }

    // ------------------------------------------------------------------------
    // اختبارات التمرين 5 (درس 3.1): حدود الرؤية والميزات الإضافية
    // ------------------------------------------------------------------------

    #[test]
    fn tenant_registry_encapsulates_visibility_and_registers_ids() {
        assert_send_sync_static::<tenant_registry::TenantId>();

        // حارس بنيوي: تغيير struct TenantId(String) إلى struct TenantId(pub String) يجب أن يفشل الاختبار
        let lib_ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
            .expect("lib.rs must parse cleanly");
        lib_ast
            .assert_newtype_private("src/lib.rs", "TenantId")
            .expect("حارس خصوصية الحقل الداخلي في TenantId");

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

        // تمرين build.rs (درس 3.1): التحقق من متغيرات cargo::rustc-env المحقونة وقت الترجمة
        let (schema_ver, build_profile, build_target) = build_metadata_summary();
        assert_eq!(schema_ver, "3.1.0");
        assert!(!build_profile.is_empty() && build_profile != "unknown");
        assert!(!build_target.is_empty() && build_target != "unknown");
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
        let lib_ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
            .expect("lib.rs must parse cleanly");
        lib_ast
            .assert_non_exhaustive("src/lib.rs", &["HealthProbe", "RetryBudgetError"])
            .expect("حارس #[non_exhaustive] على HealthProbe و RetryBudgetError");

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
                .require_fn_macro_calls("run", &["format_metric"])
                .forbid_call_in_fn("run", "render_metric")
                .custom(|parsed, _raw| {
                    if !parsed.macro_rules_contains_tokens(
                        "format_metric",
                        &["$", "crate", ":", ":", "render_metric"],
                    ) {
                        return Err(
                            "انتهاك نظافة المسارات في التدريب 01: يجب استدعاء `$crate::render_metric` داخل الماكرو المصدَّر `format_metric!`."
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
                    Ok(())
                }),
            "02_tt_muncher_order.rs" => DrillContract::new("02_tt_muncher_order.rs")
                .require_fn_macro_calls("sample_schedule", &["cron_tasks"])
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
                    Ok(())
                }),
            "03_error_source_and_from.rs" => DrillContract::new("03_error_source_and_from.rs")
                .require_trait_impl_with_type_arg("From", "ParseIntError", "PortError")
                .require_trait_impl_for("Error", "PortError")
                .require_trait_impl_for("Display", "PortError")
                .require_fn_calls("load_port", &["parse"])
                .custom(|parsed, _raw| {
                    let load_fn =
                        parsed.unique_fn_body("03_error_source_and_from.rs", "load_port")?;
                    if !load_fn.has_try_operator() {
                        return Err(
                            "انتهاك التحويل التلقائي في التدريب 03: يجب استخدام `parse()` مع عامل `?` داخل `load_port`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "04_orphan_rule_newtype.rs" => {
                DrillContract::new("04_orphan_rule_newtype.rs").custom(|parsed, _raw| {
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
                    let fmt_fn =
                        parsed.unique_fn_body("04_orphan_rule_newtype.rs", "format_tags")?;
                    if !(fmt_fn.contains_call("to_string") || fmt_fn.contains_macro_call("format")) {
                        return Err(
                            "انتهاك التنسيق في التدريب 04: يجب تنسيق النوع المحلي داخل `format_tags` عبر `to_string()` أو `format!`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
            }
            "05_visibility_and_cfg_hygiene.rs" => {
                DrillContract::new("05_visibility_and_cfg_hygiene.rs")
                    .require_inner_attr("#![deny(private_interfaces)]")
                    .require_all_fields_private("RawKey", &["0"])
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

    const DRILL01_DRIVER: &str = r#"
extern crate ex03_drill_01;

fn main() {
    assert_eq!(ex03_drill_01::caller::run(), "rps=42");

    let out = "driver_local";
    let rendered = ex03_drill_01::format_metric!("latency_ms", 128);
    assert_eq!(out, "driver_local");
    assert_eq!(rendered, "latency_ms=128");
}
"#;

    const DRILL02_DRIVER: &str = r#"
extern crate ex03_drill_02;

fn main() {
    assert_eq!(
        ex03_drill_02::sample_schedule(),
        vec![("bootstrap", 0), ("heartbeat", 60)]
    );

    let custom = ex03_drill_02::cron_tasks! {
        once migrate;
        every 15 => healthcheck;
        every 300 => compact;
    };
    assert_eq!(
        custom,
        vec![("migrate", 0), ("healthcheck", 15), ("compact", 300)]
    );

    let empty = ex03_drill_02::cron_tasks! {};
    assert!(empty.is_empty());
}
"#;

    const DRILL03_DRIVER: &str = r#"
extern crate ex03_drill_03;

use std::error::Error;
use std::num::ParseIntError;

fn assert_error_contract<E: Error + Send + Sync + 'static>(_: &E) {}

fn main() {
    assert_eq!(ex03_drill_03::load_port("PORT", "8080").unwrap(), 8080);
    assert_eq!(ex03_drill_03::load_port("TLS_PORT", " 443 ").unwrap(), 443);

    let (empty_err, parse_err) = {
        let field = String::from("APP_PORT");
        let empty = ex03_drill_03::load_port(&field, "   ").unwrap_err();
        let parse = ex03_drill_03::load_port(&field, "bad").unwrap_err();
        (empty, parse)
    };

    assert_error_contract(&empty_err);
    assert_error_contract(&parse_err);

    assert!(empty_err.source().is_none());
    assert!(empty_err.to_string().contains("APP_PORT"));

    let cause = parse_err.source().expect("يجب إرجاع السبب الأصلي");
    assert!(cause.downcast_ref::<ParseIntError>().is_some());
}
"#;

    const DRILL04_DRIVER: &str = r#"
extern crate ex03_drill_04;

use std::collections::BTreeSet;

fn main() {
    let tags = BTreeSet::from(["gamma", "alpha", "beta"]);
    assert_eq!(ex03_drill_04::format_tags(tags), "alpha | beta | gamma");

    let custom = BTreeSet::from(["zebra", "delta"]);
    assert_eq!(ex03_drill_04::format_tags(custom), "delta | zebra");

    assert_eq!(ex03_drill_04::format_tags(BTreeSet::new()), "");
}
"#;

    const DRILL05_DRIVER: &str = r#"
extern crate ex03_drill_05;

fn main() {
    let key = ex03_drill_05::vault::issue_key(0x00FF);
    assert_eq!(ex03_drill_05::vault::fingerprint(&key), 0xA55A);

    let key2 = ex03_drill_05::vault::issue_key(0x1234);
    assert_eq!(ex03_drill_05::vault::fingerprint(&key2), 0x1234 ^ 0xA5A5);
}
"#;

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
                "pub fn render_metric(n: &str, v: u64) -> String { format!(\"{n}={v}\") } pub mod caller { use super::render_metric; pub fn run() -> String { render_metric(\"rps\", 42) } }",
            ),
            (
                "02_tt_muncher_order.rs",
                "#[macro_export] macro_rules! cron_tasks { ($($t:tt)*) => { vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { cron_tasks! { a } }",
            ),
            (
                "03_error_source_and_from.rs",
                "#[derive(Debug)] pub struct PortError; impl std::fmt::Display for PortError { fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) } } impl std::error::Error for PortError {} pub fn load_port(_: &str, r: &str) -> Result<u16, PortError> { r.parse().map_err(|_| PortError) }",
            ),
            (
                "04_orphan_rule_newtype.rs",
                "use std::collections::BTreeSet; pub fn format_tags(_: BTreeSet<&'static str>) -> String { \"alpha | beta | gamma\".to_string() }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] pub mod vault { pub struct RawKey(pub u64); pub fn issue_key(s: u64) -> RawKey { RawKey(s) } pub fn fingerprint(k: &RawKey) -> u64 { k.0 } }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] pub mod vault { struct RawKey(u64); #[expect(private_interfaces)] pub fn issue_key(s: u64) -> RawKey { RawKey(s) } #[expect(private_interfaces)] pub fn fingerprint(k: &RawKey) -> u64 { k.0 } }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] mod decoy { pub struct RawKey(u64); } pub mod vault { pub struct RawKey(pub u64); pub fn issue_key(s: u64) -> RawKey { RawKey(s) } pub fn fingerprint(k: &RawKey) -> u64 { k.0 } }",
            ),
            (
                "05_visibility_and_cfg_hygiene.rs",
                "#![deny(private_interfaces)] pub mod vault { struct RawKey(u64); #[cfg_attr(all(), allow(private_interfaces))] pub fn issue_key(s: u64) -> RawKey { RawKey(s) } #[cfg_attr(all(), allow(private_interfaces))] pub fn fingerprint(k: &RawKey) -> u64 { k.0 } }",
            ),
            (
                "01_macro_path_hygiene.rs",
                "pub fn render_metric(n: &str, v: u64) -> String { format!(\"{n}={v}\") } #[macro_export] macro_rules! format_metric { ($n:expr, $v:expr) => { let _ = \"$crate::render_metric\"; \"rps=42\".to_string() }; } pub mod caller { pub fn run() -> String { format_metric!(\"rps\", 42) } }",
            ),
            (
                "01_macro_path_hygiene.rs",
                "pub fn render_metric(n: &str, v: u64) -> String { format!(\"{n}={v}\") } #[macro_export] macro_rules! format_metric { ($n:expr, $v:expr) => { let _ = stringify!($crate::render_metric); \"rps=42\".to_string() }; } pub mod caller { pub fn run() -> String { format_metric!(\"rps\", 42) } }",
            ),
            (
                "03_error_source_and_from.rs",
                "pub struct PortError; impl From<String> for PortError { fn from(_: String) -> Self { Self } } impl Display for PortError { fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult { Ok(()) } } impl Error for PortError {} pub fn load_port(r: &str) -> Result<u16, PortError> { Ok(r.parse().map_err(|_| String::new())?) }",
            ),
            (
                "02_tt_muncher_order.rs",
                "#[macro_export] macro_rules! cron_tasks { ($($tokens:tt)*) => {{ vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }}; (@munch $out:ident; once $job:ident; $($rest:tt)*) => { $out.push((stringify!($job), 0)); }; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { cron_tasks! { once bootstrap; } }",
            ),
            (
                "02_tt_muncher_order.rs",
                "#[macro_export] macro_rules! cron_tasks { (@munch $out:ident;) => {}; ($($tokens:tt)*) => {{ let _ = stringify!(bootstrap); vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }}; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { cron_tasks! { once bootstrap; } }",
            ),
            (
                "04_orphan_rule_newtype.rs",
                "use std::collections::BTreeSet; use std::fmt; struct TagList; impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, \"alpha | beta | gamma\") } } pub fn format_tags(_: BTreeSet<&'static str>) -> String { TagList.to_string() }",
            ),
            (
                "04_orphan_rule_newtype.rs",
                "use std::collections::BTreeSet; use std::fmt; struct TagList(BTreeSet<&'static str>); impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, \"alpha | beta | gamma\") } } pub fn format_tags(t: BTreeSet<&'static str>) -> String { TagList(t).to_string() }",
            ),
        ];
        for (drill, bypass) in bypass_cases {
            assert!(
                verify_drill_source_invariants(drill, bypass).is_err(),
                "self-check: trivial bypass must be rejected for {drill}"
            );
        }

        // التحقق من قبول البنى النحوية الصالحة للتدريبين 02 و04
        let tt_muncher_fragment = "#[macro_export] macro_rules! cron_tasks { (@munch $out:ident;) => {}; (@munch $out:ident; once $job:ident; $($rest:tt)*) => { stub_push($out, stringify!($job)); $crate::cron_tasks!(@munch $out; $($rest)*); }; (@munch $out:ident; every $secs:expr => $job:ident; $($rest:tt)*) => { stub_push($out, stringify!($job), $secs); $crate::cron_tasks!(@munch $out; $($rest)*); }; ($($tokens:tt)*) => {{ let mut schedule = stub_schedule(); $crate::cron_tasks!(@munch schedule; $($tokens)*); schedule }}; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { cron_tasks! { once bootstrap; every 60 => heartbeat; } }";
        assert!(
            verify_drill_source_invariants("02_tt_muncher_order.rs", tt_muncher_fragment).is_ok(),
            "self-check: valid TT-muncher arm order fragment must be accepted"
        );

        for newtype_display_fragment in [
            "struct TagList(BTreeSet<&'static str>); impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { stub_fmt(&self.0, f) } } pub fn format_tags(t: BTreeSet<&'static str>) -> String { TagList(t).to_string() }",
            "struct TagList { inner: BTreeSet<&'static str> } impl fmt::Display for TagList { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { stub_fmt(&self.inner, f) } } pub fn format_tags(t: BTreeSet<&'static str>) -> String { let tags = TagList { inner: t }; format!(\"{tags}\") }",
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

        // فحص سلبي: وضع `?` داخل سلسلة نصية يجب أن يفشل الحارس
        for lit_q in ["\"?\"", "r#\"?\"#", "c\"?\""] {
            let spoof = format!(
                "pub struct PortError; impl From<ParseIntError> for PortError {{ fn from(_: ParseIntError) -> Self {{ Self }} }} impl Display for PortError {{ fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult {{ Ok(()) }} }} impl Error for PortError {{}} pub fn load_port(r: &str) -> Result<u16, PortError> {{ let _d = {lit_q}; Ok(r.parse().unwrap_or(0)) }}"
            );
            assert!(
                verify_drill_source_invariants("03_error_source_and_from.rs", &spoof).is_err(),
                "self-check: string-literal spoof {lit_q} must be rejected for 03_error_source_and_from.rs"
            );
        }

        // فحص ذاتي سلوكي: تمرير حارس AST بدالة مزيّفة تعيد بصمة ثابتة يجب أن يفشل في السائق الخارجي
        let bypass_stub_drill05 = concat!(
            "#![crate_type = \"lib\"]\n",
            "#![deny(private_interfaces)]\n",
            "pub mod vault {\n",
            "    pub struct RawKey(u64);\n",
            "    pub fn issue_key(_seed: u64) -> RawKey { RawKey(0xA55A) }\n",
            "    pub fn fingerprint(key: &RawKey) -> u64 { key.0 }\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("05_visibility_and_cfg_hygiene.rs", bypass_stub_drill05)
                .is_ok(),
            "self-check: hardcoded-stub drill05 passes AST guard"
        );
        let temp = ex_guard_kit::drills::TempDirGuard::new("ex03_stub_bypass");
        std::fs::write(
            temp.path().join("05_visibility_and_cfg_hygiene.rs"),
            bypass_stub_drill05,
        )
        .expect("write stub drill05");
        let errors = ex_guard_kit::DrillSuite::new("ex_03_stub", env!("CARGO_MANIFEST_DIR"))
            .with_drills_dir(temp.path())
            .add_lib_with_driver_contract(
                drill_contract("05_visibility_and_cfg_hygiene.rs"),
                "ex03_drill_05",
                true,
                DRILL05_DRIVER,
            )
            .run_collecting_errors();
        assert!(
            !errors.is_empty(),
            "self-check: external driver must reject hardcoded fingerprint stub"
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_drill_harness_self_checks();

        ex_guard_kit::DrillSuite::new("ex_03", env!("CARGO_MANIFEST_DIR"))
            .add_lib_with_driver_contract(
                drill_contract("01_macro_path_hygiene.rs"),
                "ex03_drill_01",
                true,
                DRILL01_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("02_tt_muncher_order.rs"),
                "ex03_drill_02",
                true,
                DRILL02_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("03_error_source_and_from.rs"),
                "ex03_drill_03",
                true,
                DRILL03_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("04_orphan_rule_newtype.rs"),
                "ex03_drill_04",
                true,
                DRILL04_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("05_visibility_and_cfg_hygiene.rs"),
                "ex03_drill_05",
                true,
                DRILL05_DRIVER,
            )
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .run();
    }
}
