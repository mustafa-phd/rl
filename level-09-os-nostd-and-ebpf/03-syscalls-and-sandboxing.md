# 9.3 استدعاءات النظام (Syscalls) وعزل العمليات (Sandboxing)

البرنامج في فضاء المستخدم (User-space) لا يملك صلاحية مباشرة على القرص أو الشبكة؛ كل مورد يمر عبر **استدعاء نظام (Syscall)** إلى النواة، ولتحقيق **مبدأ أقل صلاحية (Least Privilege)** في الأنظمة الأمنية نعزل العمليات بتقييد قائمة الـ Syscalls المسموحة (**`seccomp-bpf`** على Linux) وتمرير **قدرات ضيقة (Capabilities)** بدل صلاحيات شاملة.

## مثال عملي

```rust
// نمذجة سياسة عزل أمني (Capability + Syscall Allowlist) بـ std فقط
// تحاكي مبدأ seccomp-bpf: الافتراضي هو الرفض (Default-Deny) ولا يُسمح إلا بقائمة بيضاء دقيقة
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Syscall { Read, Write, Exit, OpenAt, Execve, Socket }

struct SandboxPolicy {
    allowed: &'static [Syscall],
}

impl SandboxPolicy {
    // بعد تحميل الإعدادات، نُسقط صلاحيات فتح الملفات والتشغيل والشبكة!
    const WORKER_STRICT: Self = Self {
        allowed: &[Syscall::Read, Syscall::Write, Syscall::Exit],
    };

    fn check(&self, call: Syscall) -> Result<(), &'static str> {
        if self.allowed.contains(&call) {
            Ok(())
        } else {
            Err("EPERM / SIGSYS: استدعاء محظور بسياسة العزل")
        }
    }
}

fn main() {
    let policy = SandboxPolicy::WORKER_STRICT;
    assert!(policy.check(Syscall::Read).is_ok());
    assert!(policy.check(Syscall::OpenAt).is_err());
    assert!(policy.check(Syscall::Execve).is_err()); // يمنع تشغيل شِل (RCE -> Blocked!)
    assert!(policy.check(Syscall::Socket).is_err());
    println!("Read={:?} | Execve={:?}", policy.check(Syscall::Read), policy.check(Syscall::Execve));
}
```

### استدعاء نظام Linux مباشر (أو عبر `libc` / `rustix`)

```rust
// [خارجي: يتطلب هدف Linux + حزمة `rustix` أو `seccompiler`]
use std::collections::BTreeMap;
use rustix::io::write;
use rustix::stdio::stdout;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

fn lock_down_worker() -> Result<(), Box<dyn std::error::Error>> {
    // قائمة بيضاء لاستدعاءات النظام على x86_64: read(0), write(1), exit_group(231) فقط
    let rules = BTreeMap::from([(0, vec![]), (1, vec![]), (231, vec![])]);
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess, // الافتراضي: قتل العملية فورًا عند أي Syscall غير مسموح
        SeccompAction::Allow,
        TargetArch::x86_64,
    )?
    .try_into()?;

    seccompiler::apply_filter(&filter)?;
    // بعد هذا السطر: أي محاولة لاستدعاء `execve` أو `socket` تقتل العملية فورًا من النواة!
    // وتوفّر `rustix` استدعاءات نظام آمنة النوع (عبر BorrowedFd) بلا غلاف C ABI غير ضروري:
    write(stdout(), b"sandboxed worker active\n")?;
    Ok(())
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تمرير قيمة قد تخرج من نطاق النواة كـ RawFd مزدوج الإغلاق:
// في Rust الحديثة، `OwnedFd` يملك واصف الملف ويمنع Double-Close لأنه لا يطبّق Copy!
use std::os::fd::OwnedFd;

fn close_twice(fd: OwnedFd) {
    drop(fd);
    drop(fd); // خطأ ترجمة E0382: use of moved value `fd` (يمنع ثغرة إغلاق واصف ملف مرتين!)
}

fn main() {}
```

**لماذا يفشل (ميزة I/O Safety في Rust!)?** تمرير أرقام `RawFd` الخام (`i32`) كالعادة في C يسمح بإغلاق نفس الواصف مرتين (مما يغلق ملفًا جديدًا عشوائيًا!). نوعا **`OwnedFd`** و **`BorrowedFd`** في Rust يفرضان أمان الملكية على واصفات نظام التشغيل وقت الترجمة.

## طبقات العزل الأمني في الأنظمة الإنتاجية (Defense in Depth)

| الطبقة | الآلية على Linux / BSD | ما الذي توقفه؟ |
| --- | --- | --- |
| **1. عزل الذاكرة (Language)** | Rust (`#![forbid(unsafe_code)]`) | تجاوز المخزن، Use-After-Free، سباقات البيانات |
| **2. تقييد الـ Syscalls** | **`seccomp-bpf`** (Linux) / `pledge` (OpenBSD) | يمنع المهاجم من استدعاء `execve` أو `socket` حتى لو وجد ثغرة منطقية |
| **3. تقييد نظام الملفات** | **Landlock LSM** / Namespaces / `cap-std` | يمنع قراءة أي ملف خارج مجلد واحد محدد (`Path Traversal` مستحيل!) |
| **4. فصل الامتيازات** | **Privilege Separation** (عملية أم + عمال معزولون) | المحلّل (Parser) يعمل بلا صلاحيات ويتواصل عبر قناة/مقبس محدود فقط |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا Allowlist (القائمة البيضاء) وليست Blocklist؟** نواة Linux تحتوي أكثر من 400 Syscall (مثل `io_uring`, `openat2`, `execveat`)؛ حظر `execve` وحدها يترك بدائل كثيرة. اسمح فقط بما تحتاجه العملية فعلًا (`read`, `write`, `futex`, `exit_group`) واقتل العملية عند أي شيء آخر!
- **توقيت تطبيق العزل:** افتح ملفات الإعدادات والمقابس أولًا عند الإقلاع، ثم طبّق `seccomp` + `Landlock` **قبل قراءة أول بايت غير موثوق من الشبكة**.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن كتابة الخادم بلغة Rust يُغني عن العزل بـ `seccomp` و Landlock وحماية `cap-std`.
> **التصحيح:** Rust تحمي من ثغرات الذاكرة، لكنها لا تمنع ثغرات المنطق (مثل Path Traversal أو SSRF) ولا ثغرات مكتبات C المربوطة عبر FFI؛ العزل متعدد الطبقات (**Defense in Depth**) إلزامي لمهندس الأمن الرئيسي.

## توقّع النتيجة

لماذا يجب أن يأخذ العامل المعزول `BorrowedFd` لمجلد محدد (مثل `cap-std::fs::Dir`) بدل قبول مسار نصي `&str` من المستخدم؟

```rust
fn safe_relative_join(base: &str, user_path: &str) -> Option<String> {
    if user_path.starts_with('/') || user_path.contains("..") || user_path.contains('\0') {
        return None;
    }
    Some(format!("{base}/{user_path}"))
}

fn main() {
    println!("{:?} | {:?}", safe_relative_join("/srv/pub", "a.txt"), safe_relative_join("/srv/pub", "../etc/passwd"));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`Some("/srv/pub/a.txt") | None`**.
الأفضل من الفحص النصي وحده هو ربط الفتح بواصف مجلد (`openat` مع `RESOLVE_BENEATH` كما في `cap-std` / Landlock)، لأن الفحص النصي وحده قد يُخدع بالروابط الرمزية (Symlinks) بينما النواة تمنع الهروب جذريًا.

</details>

## تحدي

وسّع `SandboxPolicy` في المثال العملي لتدعم عمليتين: `SandboxPolicy::BOOTSTRAP` (تسمح بـ `OpenAt` و `Socket` و `Read` و `Write` و `Exit`) ودالة `drop_privileges(self) -> SandboxPolicy` (تستهلك `self` وتُرجع `SandboxPolicy::WORKER`) بحيث يستحيل الرجوع للصلاحيات الأعلى، واختبر التحول في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Syscall { Read, Write, Exit, OpenAt, Socket }

struct SandboxPolicy { allowed: &'static [Syscall] }

impl SandboxPolicy {
    const BOOTSTRAP: Self = Self {
        allowed: &[Syscall::OpenAt, Syscall::Socket, Syscall::Read, Syscall::Write, Syscall::Exit],
    };
    const WORKER: Self = Self {
        allowed: &[Syscall::Read, Syscall::Write, Syscall::Exit],
    };
    fn drop_privileges(self) -> Self { Self::WORKER }
    fn is_allowed(&self, s: Syscall) -> bool { self.allowed.contains(&s) }
}

fn main() {
    let p = SandboxPolicy::BOOTSTRAP;
    assert!(p.is_allowed(Syscall::OpenAt));
    let p = p.drop_privileges(); // انتقال أحادي الاتجاه (One-way drop)
    assert!(!p.is_allowed(Syscall::OpenAt));
    assert!(p.is_allowed(Syscall::Read));
    println!("privileges dropped");
}
```

</details>

---

- أمان الذاكرة لا يغني عن العزل النظمي: اجمع Rust مع **Privilege Separation** و **`seccomp-bpf` (Allowlist)** و **Landlock / `cap-std`**.
- استخدم `OwnedFd` / `BorrowedFd` (I/O Safety) لمنع أخطاء Double-Close على واصفات نظام التشغيل.
- طبّق العزل وأسقِط الصلاحيات فور انتهاء التهيئة وقبل معالجة أي مدخل غير موثوق.

**المصادر:** Rust I/O Safety RFC (3128)، `seccompiler` / `cap-std` / `rustix`، Linux Kernel Seccomp & Landlock Docs | **التالي:** [9.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](04-ebpf-kernel-observability-aya.md)
