//! التمرين 4 (درس 10.3): عزل `seccomp-bpf` (فحص `AUDIT_ARCH` أولًا) واحتواء مسارات Landlock
//! عبر نوع المسار المُثبَت [`LandlockRelPath`].

use core::error::Error;
use core::fmt;

/// معمارية استدعاء النظام المسجّلة في `seccomp_data.arch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditArch {
    X86_64,
    I386Compat,
    Aarch64,
}

/// قرار مرشّح `seccomp-bpf` عند فحص استدعاء نظام.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompVerdict {
    Allow,
    Errno(i32),
    KillProcess,
}

/// بيانات استدعاء النظام التي يفحصها مرشّح `seccomp-bpf` (`arch` و `nr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    pub arch: AuditArch,
    pub nr: u32,
}

/// البتّ المميِّز لاستدعاءات واجهة `x32` على معمارية `x86_64` (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
/// رمز الخطأ `ENOSYS` للسماح بمسار بديل آمن لاستدعاءات اختيارية مثل `statx`.
pub const ENOSYS: i32 = 38;
/// رقم استدعاء النظام `statx` على `x86_64`.
pub const SYS_STATX: u32 = 332;
/// القائمة البيضاء لاستدعاءات العامل المعزول على `x86_64`: `read(0)`, `write(1)`, `munmap(11)`, `exit_group(231)`.
pub const WORKER_ALLOWED_SYSCALLS: [u32; 4] = [0, 1, 11, 231];

/// قيّم استدعاء نظام عبر مرشّح `seccomp-bpf` بقائمة بيضاء صارمة (`Default-Deny`).
///
/// الثوابت الأمنية بالترتيب:
/// 1. التحقق **أولًا** من تطابق معمارية `AuditArch::X86_64`؛ أي معمارية أخرى (مثل `I386Compat`
///    عبر `int 0x80` حيث الرقم `11` هو `execve`!) تُقابل بـ `SeccompVerdict::KillProcess` فورًا.
/// 2. رفض أي استدعاء يحمل بتّ `X32_SYSCALL_BIT` بـ `SeccompVerdict::KillProcess`.
/// 3. السماح فقط بأرقام `WORKER_ALLOWED_SYSCALLS`، وإعادة `SeccompVerdict::Errno(ENOSYS)`
///    لاستدعاء `SYS_STATX` الاختياري.
/// 4. قتل العملية افتراضيًا (`SeccompVerdict::KillProcess`) لأي استدعاء خارج القائمة البيضاء.
#[must_use = "يجب فحص قرار مرشّح seccomp-bpf وعدم تجاهله"]
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn eval_seccomp_filter(data: SeccompData) -> SeccompVerdict {
    todo!("نفّذ سياسة seccomp-bpf وفق الثوابت الأمنية بالترتيب")
}

/// أخطاء التحقق من احتواء المسار النسبي بأسلوب Landlock / `RESOLVE_BENEATH`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// المسار فارغ تمامًا.
    Empty,
    /// المسار يحتوي على بايت صفري `NUL` (`\0`).
    NulByte,
    /// المسار يحتوي على محرف تحكّم Unicode (`char::is_control()`) أو فاصل سطر/فقرة (`U+2028`/`U+2029`)
    /// أو محرف توجيه ثنائي الاتجاه Bidi (`U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E` و`U+2066..=U+2069`) يمكّن حقن السجلات أو التمويه البصري.
    ControlChar,
    /// المسار مطلق (يبدأ بـ `/` أو `\`).
    AbsolutePath,
    /// المسار يحتوي على مكوّن صعود `..` لمحاولة الخروج من المجلد الأساسي.
    ParentTraversal,
    /// المسار يحتوي على شرطة مائلة عكسية داخلية `\` قد تسبّب التباسًا في فواصل المسار بين المنصات.
    Backslash,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("المسار النسبي فارغ"),
            Self::NulByte => f.write_str("المسار يحتوي على بايت صفري NUL"),
            Self::ControlChar => f.write_str("المسار يحتوي على محرف تحكّم أو توجيه Bidi"),
            Self::AbsolutePath => f.write_str("المسار مطلق ومرفوض داخل نطاق الاحتواء"),
            Self::ParentTraversal => f.write_str("المسار يحتوي على مكوّن صعود محظور (..)"),
            Self::Backslash => f.write_str("المسار يحتوي على شرطة مائلة عكسية محظورة"),
        }
    }
}

impl Error for PathError {}

/// مسار نسبي مُتحقَّق منه للاحتواء داخل مجلد جذري بأسلوب `Landlock` / `RESOLVE_BENEATH`.
///
/// الحقل الداخلي خاص، لذا لا يمكن بناء قيمة من هذا النوع إلا عبر [`validate_landlock_rel_path`]،
/// ما يمنع الواجهات اللاحقة من قبول سلاسل `&str` غير مفحوصة بالخطأ:
///
/// ```compile_fail,E0423
/// use ex_10_nostd_mmio::LandlockRelPath;
///
/// // ❌ خطأ ترجمة E0423: حقل داخلي خاص يمنع تزوير مسار Landlock دون المرور عبر `validate_landlock_rel_path`
/// let _forged = LandlockRelPath("../etc/shadow");
/// ```
///
/// كما تفشل محاولة بناء الحقل الداخلي مباشرةً بصيغة الهيكل (`E0451`):
/// ```compile_fail,E0451
/// use ex_10_nostd_mmio::LandlockRelPath;
///
/// fn forge() -> LandlockRelPath<'static> {
///     LandlockRelPath { 0: "../etc/shadow" }
/// }
/// ```
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandlockRelPath<'a>(&'a str);

impl<'a> LandlockRelPath<'a> {
    /// يعيد المسار النسبي المُتحقَّق منه كـ `&'a str`.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl AsRef<str> for LandlockRelPath<'_> {
    fn as_ref(&self) -> &str {
        self.0
    }
}

impl core::fmt::Display for LandlockRelPath<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// تحقّق من أن المسار نسبي وآمن للاحتواء داخل مجلد جذري بأسلوب Landlock (`#![no_std]` نقي)،
/// وأعِد دليل التحقق على مستوى النوع [`LandlockRelPath`].
///
/// أولوية الرفض المطلوبة:
/// 1. المسار الفارغ → `Err(PathError::Empty)`.
/// 2. احتواء أي بايت صفري `NUL` (`\0`) → `Err(PathError::NulByte)`.
/// 3. احتواء أي محرف تحكّم Unicode (`char::is_control()` مثل `\n` أو `\r` أو `\t` أو `\x7f` أو `U+0085`)
///    أو فاصل سطر/فقرة (`U+2028`/`U+2029`) أو محرف توجيه Bidi (`U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E` و`U+2066..=U+2069`)
///    → `Err(PathError::ControlChar)`.
/// 4. المسارات المطلقة البادئة بـ `/` أو `\` → `Err(PathError::AbsolutePath)`.
/// 5. أي مكوّن مسار كامل يساوي `".."` عبر فواصل `/` أو `\` → `Err(PathError::ParentTraversal)`،
///    مع قبول أسماء الملفات الصالحة التي تضم نقطتين ضمن اسمها (مثل `"report..v1.txt"` و`"..hidden"` و`"notes.."`)
///    وقبول مكوّن المجلد الحالي `"."`.
/// 6. احتواء أي شرطة مائلة عكسية داخلية `\` (مثل `"pub\\secret.txt"`) → `Err(PathError::Backslash)`.
///
/// **ملاحظة نطاق:** تفترض هذه الدالة بيئة **Linux فقط** (لا تفحص بادئات أقراص Windows مثل `C:`
/// كما في `ex-01`/`ex-06`)، وهي **خط دفاع أول قبل `openat2(RESOLVE_BENEATH)` وليست بديلًا عنه**.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_landlock_rel_path(path: &str) -> Result<LandlockRelPath<'_>, PathError> {
    todo!("نفّذ فحص احتواء المسار النسبي وفق أولوية الرفض المحددة وأعد Ok(LandlockRelPath(path))")
}

#[cfg(test)]
mod tests {
    rl_test_utils::define_level10_sandbox_conformance_helpers!(
        sandbox = super,
        fixed_str = crate::fixed_buf::FixedStr,
    );

    #[test]
    fn seccomp_filter_checks_audit_arch_before_nr_and_defaults_to_kill() {
        run_seccomp_conformance();
    }

    #[test]
    fn landlock_rel_path_rejects_absolute_traversal_and_nul_bytes() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("sandbox.rs"))
            .expect("sandbox.rs must parse cleanly");
        ast.assert_non_exhaustive("src/sandbox.rs", &["PathError"])
            .expect("حارس #[non_exhaustive] على PathError");
        ast.assert_newtype_private("src/sandbox.rs", "LandlockRelPath")
            .expect("حارس خصوصية الحقل الداخلي في LandlockRelPath");
        assert_eq!(
            validate_landlock_rel_path("pub/rlo\u{202E}txt.exe"),
            Err(PathError::ControlChar)
        );
        run_landlock_conformance();
    }
}
