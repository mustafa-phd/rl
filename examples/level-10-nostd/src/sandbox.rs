//! الدرس 10.3: عزل استدعاءات النظام (`seccomp-bpf`) واحتواء المسارات النسبية بأسلوب `Landlock`
//! في `#![no_std]` نقي (بصفر `unsafe` وصفر تخصيص `Heap`).
//!
//! **القاعدة الجوهرية:**
//! 1. في `seccomp-bpf`، افحص المعمارية (`AUDIT_ARCH`) وغياب بتّ `X32_SYSCALL_BIT` **قبل** مقارنة
//!    رقم الاستدعاء `nr`، وإلا أمكن للمهاجم تمرير رقم مسموح (مثل `11 = munmap` على `x86_64`) عبر
//!    واجهة التوافق `int 0x80` حيث الرقم `11` نفسه يعني `execve` على `i386`.
//! 2. في احتواء المسارات بأسلوب `Landlock`/`RESOLVE_BENEATH`، ارفض المسارات الفارغة وبايتات `NUL`
//!    والمسارات المطلقة ومكوّنات الصعود `..` قبل تمرير أي مسار نسبي إلى طبقة الملفات.

use core::error::Error;
use core::fmt;

/// معمارية استدعاء النظام المسجّلة في `seccomp_data.arch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditArch {
    /// معمارية `x86_64` الأصلية (`AUDIT_ARCH_X86_64`).
    X86_64,
    /// وضع التوافق 32-بت (`int 0x80` / `AUDIT_ARCH_I386`) الذي تختلف فيه أرقام الاستدعاءات.
    I386Compat,
    /// معمارية `AArch64` (`AUDIT_ARCH_AARCH64`).
    Aarch64,
}

/// قرار مرشّح `seccomp-bpf` عند تقييم استدعاء نظام.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompVerdict {
    /// السماح بتنفيذ الاستدعاء (`SECCOMP_RET_ALLOW`).
    Allow,
    /// رفض الاستدعاء برمز خطأ محدد للسماح بمسار بديل آمن (`SECCOMP_RET_ERRNO`).
    Errno(i32),
    /// إنهاء العملية فورًا عند أي مخالفة (`SECCOMP_RET_KILL_PROCESS`).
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

/// يقيّم استدعاء نظام عبر مرشّح `seccomp-bpf` بقائمة بيضاء صارمة (`Default-Deny`).
///
/// ترتيب الفحص الحتمي:
/// 1. التحقق من `data.arch == AuditArch::X86_64`؛ أي معمارية أخرى تُقتل فورًا بـ [`SeccompVerdict::KillProcess`].
/// 2. رفض أي استدعاء يحمل بتّ [`X32_SYSCALL_BIT`] بـ [`SeccompVerdict::KillProcess`].
/// 3. السماح فقط بأرقام [`WORKER_ALLOWED_SYSCALLS`].
/// 4. إعادة [`SeccompVerdict::Errno(ENOSYS)`] لاستدعاء [`SYS_STATX`] الاختياري.
/// 5. قتل العملية افتراضيًا لأي استدعاء آخر (`execve=59`، `socket=41`، إلخ).
#[must_use = "يجب فحص قرار مرشّح seccomp-bpf وعدم تجاهله"]
pub fn eval_seccomp_filter(data: SeccompData) -> SeccompVerdict {
    if data.arch != AuditArch::X86_64 {
        return SeccompVerdict::KillProcess;
    }
    if (data.nr & X32_SYSCALL_BIT) != 0 {
        return SeccompVerdict::KillProcess;
    }
    for &allowed in &WORKER_ALLOWED_SYSCALLS {
        if data.nr == allowed {
            return SeccompVerdict::Allow;
        }
    }
    if data.nr == SYS_STATX {
        return SeccompVerdict::Errno(ENOSYS);
    }
    SeccompVerdict::KillProcess
}

/// أخطاء التحقق من احتواء المسار النسبي بأسلوب `Landlock` / `RESOLVE_BENEATH`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// المسار فارغ تمامًا.
    Empty,
    /// المسار يحتوي على بايت صفري `NUL` (`\0`) قد يقتطع المسار عند حدود C/النواة.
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
/// use level_10_nostd::LandlockRelPath;
///
/// // ❌ خطأ ترجمة E0423: حقل داخلي خاص يمنع تزوير مسار Landlock دون المرور عبر `validate_landlock_rel_path`
/// let _forged = LandlockRelPath("../etc/shadow");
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

#[inline]
const fn is_forbidden_control_or_bidi(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// يتحقّق من أن المسار نسبي وآمن للاحتواء داخل مجلد جذري بأسلوب `Landlock` (`#![no_std]` نقي)،
/// ويعيد دليل التحقق على مستوى النوع [`LandlockRelPath`].
///
/// - يرفض المسار الفارغ (`Empty`)، وبايتات `NUL` (`NulByte`)، ومحارف التحكّم Unicode (`char::is_control()`)
///   وفواصل السطر/الفقرة (`U+2028`/`U+2029`) ومحارف توجيه Bidi (`U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E`
///   و`U+2066..=U+2069`) (`ControlChar`) لمنع حقن السجلات والتمويه البصري، والمسارات المطلقة (`AbsolutePath`)،
///   ومكوّنات الصعود `..` عبر فواصل `/` و `\` (`ParentTraversal`)، وأي شرطة مائلة عكسية داخلية `\` (`Backslash`).
/// - يسمح بأسماء ملفات عادية تحتوي على نقطتين متتاليتين داخل الاسم مثل `"report..v1.txt"`،
///   ويقبل مسارات تحتوي على مكوّن المجلد الحالي `.` مثل `"pub/./a.txt"` (سلوك طبيعي على Linux).
/// - **نطاق وحدود الدالة:** تفترض بيئة **Linux فقط** (لذلك لا تفحص بادئات أقراص Windows مثل `C:`
///   كما في `ex-01`/`ex-06`)، وتُعدّ **خط دفاع أول قبل `openat2(RESOLVE_BENEATH)` وليست بديلًا عنه**
///   لأن الروابط الرمزية وسباقات TOCTOU لا تُحسم إلا داخل طبقة VFS في النواة.
pub fn validate_landlock_rel_path(path: &str) -> Result<LandlockRelPath<'_>, PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.as_bytes().contains(&0) {
        return Err(PathError::NulByte);
    }
    if path.chars().any(is_forbidden_control_or_bidi) {
        return Err(PathError::ControlChar);
    }
    if path.starts_with(['/', '\\']) {
        return Err(PathError::AbsolutePath);
    }
    if path.split(['/', '\\']).any(|component| component == "..") {
        return Err(PathError::ParentTraversal);
    }
    if path.contains('\\') {
        return Err(PathError::Backslash);
    }
    Ok(LandlockRelPath(path))
}
