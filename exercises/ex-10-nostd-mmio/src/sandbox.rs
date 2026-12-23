//! التمرين 4 (درس 10.3): عزل `seccomp-bpf` (فحص `AUDIT_ARCH` أولًا) واحتواء مسارات Landlock.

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// المسار فارغ تمامًا.
    Empty,
    /// المسار يحتوي على بايت صفري `NUL` (`\0`).
    NulByte,
    /// المسار مطلق (يبدأ بـ `/` أو `\`).
    AbsolutePath,
    /// المسار يحتوي على مكوّن صعود `..` لمحاولة الخروج من المجلد الأساسي.
    ParentTraversal,
}

/// تحقّق من أن المسار نسبي وآمن للاحتواء داخل مجلد جذري بأسلوب Landlock (`#![no_std]` نقي).
///
/// أولوية الرفض المطلوبة:
/// 1. المسار الفارغ → `Err(PathError::Empty)`.
/// 2. احتواء أي بايت صفري `NUL` (`\0`) → `Err(PathError::NulByte)`.
/// 3. المسارات المطلقة البادئة بـ `/` أو `\` → `Err(PathError::AbsolutePath)`.
/// 4. أي مكوّن مسار كامل يساوي `".."` عبر فواصل `/` أو `\` → `Err(PathError::ParentTraversal)`،
///    مع قبول أسماء الملفات الصالحة التي تضم نقطتين ضمن اسمها (مثل `"report..v1.txt"` و`"..hidden"` و`"notes.."`)
///    وقبول مكوّن المجلد الحالي `"."`.
///
/// **ملاحظة نطاق:** تفترض هذه الدالة بيئة **Linux فقط** (لا تفحص بادئات أقراص Windows مثل `C:`
/// كما في `ex-01`/`ex-06`)، وهي **خط دفاع أول قبل `openat2(RESOLVE_BENEATH)` وليست بديلًا عنه**.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_landlock_rel_path(path: &str) -> Result<&str, PathError> {
    todo!("نفّذ فحص احتواء المسار النسبي وفق أولوية الرفض المحددة")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_filter_checks_audit_arch_before_nr_and_defaults_to_kill() {
        // الاستدعاءات المسموحة على x86_64: read(0), write(1), munmap(11), exit_group(231)
        for nr in WORKER_ALLOWED_SYSCALLS {
            assert_eq!(
                eval_seccomp_filter(SeccompData {
                    arch: AuditArch::X86_64,
                    nr,
                }),
                SeccompVerdict::Allow
            );
        }

        // statx(332) يعيد ENOSYS للسماح بمسار بديل آمن
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: SYS_STATX,
            }),
            SeccompVerdict::Errno(ENOSYS)
        );

        // إغلاق ثغرة Compat-ABI (int 0x80): الرقم 11 على i386 هو execve ويجب قتله فورًا
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::I386Compat,
                nr: 11,
            }),
            SeccompVerdict::KillProcess
        );
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::Aarch64,
                nr: 0,
            }),
            SeccompVerdict::KillProcess
        );
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::I386Compat,
                nr: SYS_STATX,
            }),
            SeccompVerdict::KillProcess
        );

        // حظر واجهة x32 التي تحمل بتّ __X32_SYSCALL_BIT حتى مع AuditArch::X86_64
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: 11 | X32_SYSCALL_BIT,
            }),
            SeccompVerdict::KillProcess
        );

        // الافتراضي KillProcess لأي استدعاء خارج القائمة البيضاء (execve=59, socket=41)
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: 59,
            }),
            SeccompVerdict::KillProcess
        );
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: 41,
            }),
            SeccompVerdict::KillProcess
        );
    }

    #[test]
    fn landlock_rel_path_rejects_absolute_traversal_and_nul_bytes() {
        assert_eq!(validate_landlock_rel_path("a.txt"), Ok("a.txt"));
        assert_eq!(
            validate_landlock_rel_path("pub/docs/readme.md"),
            Ok("pub/docs/readme.md")
        );
        assert_eq!(
            validate_landlock_rel_path("report..v1.txt"),
            Ok("report..v1.txt")
        );
        assert_eq!(validate_landlock_rel_path("..hidden"), Ok("..hidden"));
        assert_eq!(validate_landlock_rel_path("notes.."), Ok("notes.."));
        assert_eq!(
            validate_landlock_rel_path("pub/..hidden"),
            Ok("pub/..hidden")
        );
        assert_eq!(validate_landlock_rel_path("pub/./a.txt"), Ok("pub/./a.txt"));

        assert_eq!(validate_landlock_rel_path(""), Err(PathError::Empty));
        assert_eq!(
            validate_landlock_rel_path("/etc/passwd"),
            Err(PathError::AbsolutePath)
        );
        assert_eq!(
            validate_landlock_rel_path("\\Windows\\System32"),
            Err(PathError::AbsolutePath)
        );
        assert_eq!(
            validate_landlock_rel_path("../etc/passwd"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub/../../etc/shadow"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub\\..\\secret"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub/..\\secret"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub\\../secret"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("..\\etc\\passwd"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path(".."),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub/.."),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub\\.."),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("/../etc/passwd"),
            Err(PathError::AbsolutePath)
        );
        assert_eq!(
            validate_landlock_rel_path("pub/ok.txt\0.jpg"),
            Err(PathError::NulByte)
        );
        assert_eq!(
            validate_landlock_rel_path("/etc/passwd\0"),
            Err(PathError::NulByte)
        );
        assert_eq!(validate_landlock_rel_path("../\0"), Err(PathError::NulByte));
    }
}
