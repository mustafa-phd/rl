# 10.3 استدعاءات النظام (`Syscalls`) وعزل العمليات (`Sandboxing`)

البرنامج في **فضاء المستخدم (`User-space` / `Ring 3`)** لا يملك أي وصول مباشر إلى القرص أو الشبكة أو العمليات الأخرى؛ كل تفاعل مع العالم الخارجي يعبر بوابة عتادية صارمة تُسمّى **استدعاء النظام (`Syscall`)** نحو **فضاء النواة (`Kernel-space` / `Ring 0`)**. ولتحقيق **مبدأ أقل صلاحية (`Least Privilege`)**، لا نكتفي بأمان الذاكرة في Rust، بل نحاصر العملية بقائمة بيضاء لاستدعاءات النظام وعزل صارم لنظام الملفات.

**خريطة الدرس:** برنامج عملي لقائمة بيضاء لاستدعاءات النظام ← ما هو استدعاء النظام ولماذا العزل الأمني ← `OwnedFd` و`BorrowedFd` ← سياسة العزل (`SandboxPolicy`) ← `seccomp-bpf` و`seccompiler` ← `rustix` ومعالجة `EINTR` والكتابة الجزئية ← `Landlock LSM` ← `openat2` و`cap-std` ضد `TOCTOU` ← فصل الامتيازات ← ملحق التحصين (`MSR_LSTAR`/`swapgs`/`KPTI`/`vDSO`، `AUDIT_ARCH`، `TOCTOU`، وتطوّر `Landlock ABI`).

## مثال عملي: قائمة بيضاء (`Default-Deny`) لاستدعاءات النظام

قبل أي تفاصيل عن سجلات المعالج أو النواة، لنشغّل جوهر فكرة عزل العمليات في 8 أسطر: **قائمة بيضاء ثابتة في `.rodata`** تسمح فقط بالقراءة والكتابة وترفض تشغيل أي برنامج جديد (`Execve`) افتراضيًا (**`Default-Deny`**):

```rust
#[derive(PartialEq, Eq)]
enum Syscall { Read, Write, Execve }

const ALLOWED: &[Syscall] = &[Syscall::Read, Syscall::Write];
let can_read = ALLOWED.contains(&Syscall::Read);
let can_exec = ALLOWED.contains(&Syscall::Execve);
assert!(can_read && !can_exec);
println!("Read={can_read} | Execve={can_exec}");
// Read=true | Execve=false
```

هذه الفكرة البسيطة — السماح بقائمة ضيقة جدًا ورفض كل ما سواها — هي بالضبط ما تفرضه نواة Linux عند تفعيل `seccomp-bpf` و`Landlock`. الآن ننتقل إلى كل طبقة وحدها بتدرّج واضح.

---

## 1. ما هو استدعاء النظام (`Syscall`) ولماذا نحتاج العزل الأمني؟

يقسم المعالج الصلاحيات إلى حلقتين: **حلقة المستخدم غير الموثوقة (`Ring 3` على `x86_64` أو `EL0` على `ARM64`)** حيث يعمل برنامجك، و**حلقة النواة (`Ring 0` / `EL1`)** التي تملك العتاد والقرص والشبكة. عندما يطلب برنامجك قراءة ملف، ينفّذ تعليمة عبور عتادية تطلب الخدمة من النواة وتعود إما بالنتيجة أو برمز خطأ سالب (`-errno`).

لماذا لا يكفي أمان الذاكرة في Rust وحده؟ لأن ثغرة منطقية (مثل **اجتياز المسار `Path Traversal`**) أو ثغرة في مكتبة C مربوطة عبر FFI قد تدفع الخادم لفتح `/etc/shadow` أو تشغيل صدفة عبر `execve`. لذا نطبّق **العزل الأمني (`Sandboxing`)** داخل النواة نفسها.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`10.3` — المرجع الأساسي):** يمتلك **`seccomp-bpf`** و **`Landlock`** (مع `OwnedFd`/`BorrowedFd` و`rustix` و`openat2`/`cap-std` وفصل الامتيازات).
- **عزل الحاويات و`io_uring`:** يمتلك [11.4 داخليات Linux المتقدمة](../level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md) **`io_uring`** و **`Namespaces`** الثمانية و`pivot_root` و **`Cgroups v2`** و`Capabilities`.

---

## 2. أمان واصفات الملفات (`I/O Safety`: `OwnedFd` و `BorrowedFd` و `AsFd`)

في أنظمة Unix، يمثّل النظام كل ملف أو مقبس مفتوح برقم صحيح يُسمّى **واصف الملف (`RawFd` من نوع `i32`)**. تمرير هذا الرقم خامًا كما في C يسمح بأخطاء قاتلة مثل إغلاق الواصف مرتين (**`Double-Close`**) أو استخدامه بعد إغلاقه (**`Use-After-Close`**) فتُغلق بالخطأ ملفًا جديدًا أعادت النواة تخصيص الرقم نفسه له في خيط آخر!

لتفادي ذلك فرضت Rust معيار **أمان الإدخال/الإخراج (`I/O Safety` — RFC 3128)** بثلاث بدائيات:

- **`OwnedFd`:** يمتلك واصف الملف حصريًا (بلا `Copy`) ويغلقه تلقائيًا مرةً واحدة في `Drop`.
- **`BorrowedFd<'a>`:** استعارة مؤقتة للواصف مقيدة بعمر المالك `'a` لمنع Use-After-Close.
- **`impl AsFd`:** سمة تقبلها دوال `rustix` و`landlock` لتعمل مع `OwnedFd` و`BorrowedFd` بأمان دون النزول إلى `RawFd` (الذي يتطلب `unsafe` في `FromRawFd::from_raw_fd`).

### خطأ قريب (Near-Miss)

لأن `OwnedFd` يفرض ملكية حصرية غير قابلة للنسخ (`!Copy`)، يوقف المترجم أي محاولة لإغلاق الواصف مرتين قبل التشغيل:

```rust
// ❌ `OwnedFd` يملك واصف الملف ويمنع Double-Close لأنه لا يطبّق Copy!
use std::os::fd::OwnedFd;

fn close_twice(fd: OwnedFd) {
    drop(fd);
    drop(fd); // خطأ ترجمة E0382: use of moved value `fd` (يمنع إغلاق الواصف مرتين!)
}
```

**لماذا يفشل (ميزة I/O Safety في Rust)؟** السطر الأول `drop(fd)` يستهلك ملكية الواصف ويغلقه؛ فيرفض المترجم السطر الثاني بـ `E0382` ويستحيل حدوث `Double-Close`.

---

## 3. مثال عملي: نمذجة سياسة العزل الصارمة (`SandboxPolicy`)

بعد انتهاء مرحلة تهيئة الخادم (قراءة الإعدادات وفتح المقابس)، نُسقط صلاحيات فتح الملفات والتشغيل والشبكة ونحصر العامل في قائمة بيضاء ساكنة (`&'static [Syscall]` في `.rodata` بصفر تخصيص):

```rust
// نمذجة سياسة عزل بقائمة بيضاء (Default-Deny Allowlist) تحاكي سلوك seccomp-bpf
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

let policy = SandboxPolicy::WORKER_STRICT;
assert!(policy.check(Syscall::Read).is_ok());
assert!(policy.check(Syscall::OpenAt).is_err());
assert!(policy.check(Syscall::Execve).is_err()); // يمنع تشغيل صدفة (RCE -> Blocked!)
assert!(policy.check(Syscall::Socket).is_err());
let (r, e) = (policy.check(Syscall::Read), policy.check(Syscall::Execve));
println!("Read={r:?} | Execve={e:?}");
// Read=Ok(()) | Execve=Err("EPERM / SIGSYS: استدعاء محظور بسياسة العزل")
```

---

## 4. أساسيات `seccomp-bpf`: تقييد استدعاءات النظام في النواة

تتيح آلية **`seccomp-bpf`** (الحوسبة الآمنة بمرشّح حزم بيركلي الكلاسيكي **`cBPF`**) للعملية تحميل مرشّح مصغّر يُنفَّذ داخل النواة **قبل كل استدعاء نظام**. بمجرد تفعيله لا يمكن إزالته أو تخفيفه أبدًا ويُورَّث تلقائيًا لجميع العمليات الأبناء (`fork`/`clone`/`execve`).

يتطلب تفعيل `seccomp-bpf` لعملية غير مميزة (`non-root`) خطوتين متتابعتين:

1. **فرض `PR_SET_NO_NEW_PRIVS` عبر `prctl`:** يمنع `execve` من منح أي امتيازات جديدة عبر ملفات **`SUID`/`SGID`** (مثل `sudo`)، فيغلق ثغرة خداع البرامج المميزة عبر تفشيل استدعاءاتها.
2. **تحميل المرشّح عبر `seccomp(SECCOMP_SET_MODE_FILTER, ...)`:** يفحص البنية **`struct seccomp_data`** (`nr` رقم الاستدعاء، `arch` المعمارية، `instruction_pointer`، `args[6]`) ويعيد أحد الإجراءات التالية:

| الإجراء (`Return Action`) | سلوك النواة الفوري | الاستخدام الهندسي الموصى به |
| --- | --- | --- |
| **`SECCOMP_RET_KILL_PROCESS`** | يقتل **مجموعة الخيوط كاملةً** فورًا دون تشغيل أي معالج إشارة | **الخيار الافتراضي في الإنتاج**؛ يضمن عدم بقاء خيوط شقيقة حيّة بعد الاختراق |
| **`SECCOMP_RET_ERRNO \| err`** | يرفض الاستدعاء ويعيد رمز خطأ (مثل `EPERM` أو `ENOSYS`) للتطبيق | استدعاءات اختيارية في مكتبات `std`/glibc (مثل `statx` أو `rseq`) لها مسار بديل آمن |
| **`SECCOMP_RET_TRAP`** | يرسل إشارة **`SIGSYS`** للخيط المخالف مع معلومات السياق (`siginfo_t`) | التصحيح/الاختبار فقط؛ **لا تستخدمه كعزل وحيد** لأن المهاجم قد يعبث بمعالج الإشارة |
| **`SECCOMP_RET_LOG`** | يسمح بالتنفيذ ويسجّل الحدث في سجل التدقيق (`auditd`/`dmesg`) | مرحلة الاكتشاف (`Dry-Run`) قبل فرض `KILL_PROCESS` في الإنتاج |

تُنشئ الشيفرة التالية مرشّح `seccomp-bpf` عبر حزمة **`seccompiler`** التي تتحقق تلقائيًا من معمارية المعالج (`TargetArch::x86_64`) وتطبّق قائمة بيضاء صارمة مع قتل العملية افتراضيًا عند أي مخالفة:

```rust,ignore
// [خارجي: يتطلب هدف Linux + حزمة `seccompiler`]
use std::collections::BTreeMap;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

fn lock_down_worker() -> Result<(), Box<dyn std::error::Error>> {
    // قائمة بيضاء توضيحية على x86_64: read(0), write(1), exit_group(231) فقط
    let rules = BTreeMap::from([(0, vec![]), (1, vec![]), (231, vec![])]);
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess, // الافتراضي: قتل العملية فورًا
        SeccompAction::Allow,
        TargetArch::x86_64,
    )?
    .try_into()?;

    // في البيئات متعددة الخيوط (مثل Tokio) استخدم:
    // seccompiler::apply_filter_all_threads(&filter)?; // يفعّل SECCOMP_FILTER_FLAG_TSYNC
    seccompiler::apply_filter(&filter)?;
    Ok(())
}
```

- **مزامنة الخيوط (`TSYNC`):** `apply_filter` تقيّد الخيط الحالي فقط؛ في بيئات مثل Tokio استخدم **`apply_filter_all_threads`** لتمرير **`SECCOMP_FILTER_FLAG_TSYNC`** ومزامنة المرشّح عبر جميع الخيوط ذرّيًا.
- **في ثنائيات الإنتاج (`glibc`/`std`):** القائمة `[0, 1, 231]` توضيحية؛ تحتاج البرامج الحقيقية استدعاءات إضافية (`brk`/`mmap`/`munmap`، `futex`، `rt_sigreturn`). استخرج القائمة بـ **`strace -f`** واختبرها بوضع **`SECCOMP_RET_LOG`** قبل تفعيل **`SECCOMP_RET_KILL_PROCESS`**.

---

## 5. استدعاءات النظام الآمنة عبر `rustix` ومعالجة `EINTR` والكتابة الجزئية

بعد تفعيل `seccomp-bpf`، نحتاج إلى استدعاء `write` و`read` مباشرةً بواصفات آمنة (`impl AsFd`) دون المرور بغلاف `libc` غير الآمن. توفّر حزمة **`rustix`** واجهة Rust نقية تتعامل مع حالتين حتميتين في أنظمة Unix:

- **مقاطعة الإشارة (`EINTR`):** قد تقاطع إشارة نظام استدعاء `write` قبل إتمامه فتعيد النواة الخطأ `EINTR`؛ تتكفّل الدالة المساعدة **`retry_on_intr`** بإعادة المحاولة بأمان.
- **الكتابة الجزئية (`Short Write`):** لا تضمن نواة Linux كتابة كامل المخزن في نداء واحد (خصوصًا مع الأنابيب والمقابس)، لذا نُكرّر الكتابة في حلقة حتى يفرغ المخزن مع رفض العودة بـ `0` لمنع حلقة لا نهائية:

```rust,ignore
// [خارجي: يتطلب هدف Linux + حزمة `rustix`]
use std::os::fd::AsFd;
use rustix::io::{retry_on_intr, write, Errno};
use rustix::stdio::stdout;

fn write_all(fd: impl AsFd, mut buf: &[u8]) -> Result<(), Errno> {
    while !buf.is_empty() {
        match retry_on_intr(|| write(fd.as_fd(), buf))? {
            0 => return Err(Errno::IO), // منع حلقة لا نهائية عند إغلاق الأنبوب
            n => buf = &buf[n..],       // معالجة الكتابة الجزئية (Short Write)
        }
    }
    Ok(())
}

fn announce_sandbox() -> Result<(), Errno> {
    write_all(stdout(), b"sandboxed worker active\n")
}
```

---

## 6. عزل نظام الملفات: وحدة الأمان `Landlock LSM`

لا يستطيع `seccomp-bpf` فحص مسارات الملفات النصية بأمان (كما نثبت في ملحق التحصين). لذلك نضيف طبقة عزل ثانية داخل النواة تتكامل مع خمسة مصطلحات أساسية:

- **`AUDIT_ARCH`:** معرّف المعمارية العتادية المسجّل داخل `seccomp_data.arch` للتأكد من أن أرقام الاستدعاءات تطابق المعمارية الفعلية.
- **`LSM` (Linux Security Module):** إطار خطّافات أمنية داخل النواة يفرض سياسات التحكم بالوصول قبل تنفيذ العملية.
- **`VFS` (Virtual File System):** طبقة نظام الملفات الافتراضي في النواة التي تحلّ المسارات والروابط الرمزية.
- **`dirfd`:** واصف ملف مفتوح لمجلد جذري يُستخدم كنقطة ارتكاز لفتح الملفات النسبية داخله فقط.
- **`EXDEV`:** رمز خطأ من النواة يعني أن المسار حاول عبور حدود المجلد أو الجهاز المسموح به فتمّ صده.

يوضّح المخطط التالي كيف تعمل الطبقتان معًا عند عبور كل استدعاء نظام من فضاء المستخدم إلى النواة:

```text
  [Ring 3 / User-space Worker]
       │  syscall (rax=nr, rdi..r9)
       ▼
  [Ring 0 Entry] ──> 1) seccomp-bpf: فحص AUDIT_ARCH + القائمة البيضاء
       │                ├─ غير مطابق / محظور ──> KILL_PROCESS
       │                └─ Allow (مثل openat2)
       ▼
  [VFS + LSM]   ──> 2) Landlock LSM + openat2(RESOLVE_BENEATH)
                        ├─ خارج dirfd / Symlink Escape ──> EACCES / EXDEV
                        └─ داخل المجلد المصرّح به ───────> OwnedFd آمن
```

تتيح وحدة **`Landlock LSM`** (منذ Linux 5.13) لأي عملية عادية تقييد نفسها بمجلد محدد عبر 3 استدعاءات نظام: **`landlock_create_ruleset`** (تحديد الحقوق الخاضعة للرقابة `handled_access_fs`)، و **`landlock_add_rule`** (ربط واصف المجلد بالصلاحيات المسموحة)، و **`landlock_restrict_self`** (فرض القواعد بلا تراجع):

```rust,ignore
// [خارجي: يتطلب هدف Linux >= 5.13 + حزمة `landlock`]
use landlock::{
    Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, ABI,
};

fn confine_fs_with_landlock(pub_dir: &str) -> Result<(), Box<dyn std::error::Error>> {
    let abi = ABI::V5;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .create()?
        .add_rule(PathBeneath::new(PathFd::new(pub_dir)?, AccessFs::from_read(abi)))?
        .restrict_self()?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok(()),
        RulesetStatus::PartiallyEnforced => {
            // تراجع تدريجي (Best-Effort): نواة أقدم تدعم ABI أدنى
            eprintln!("warning: landlock partially enforced (older kernel ABI)");
            Ok(())
        }
        RulesetStatus::NotEnforced => Err("landlock disabled or unsupported by kernel".into()),
    }
}
```

---

## 7. هزيمة الروابط الرمزية وسباقات `TOCTOU` عبر `openat2` و `cap-std`

فحص المسار النصي في فضاء المستخدم (مثل `!path.contains("..")`) لا يمنع **رابطًا رمزيًا (`Symlink`)** داخل المجلد يشير إلى `/etc/passwd`، ولا يمنع تبديل المجلد في اللحظة الفاصلة بين الفحص والفتح (**`TOCTOU`** — Time-of-Check to Time-of-Use).

لإغلاق هذه الثغرة جذريًا داخل طبقة **`VFS`** في النواة، نستخدم استدعاء **`openat2`** مع العلم **`RESOLVE_BENEATH`** الذي يفرض بقاء كل مكوّن مسار تحت واصف المجلد **`dirfd`** ويرفض أي هروب بـ **`EXDEV`**، وهو ما تغلّفه حزمة **`cap-std::fs::Dir`** بواجهة Rust آمنة:

```rust,ignore
// [خارجي: يتطلب حزمة cap-std]
use std::io;
use std::path::Path;

fn open_confined(root: &Path, rel_path: &Path) -> io::Result<cap_std::fs::File> {
    // فتح المجلد الجذري بصلاحية محيطة صريحة مرة واحدة فقط عند التهيئة
    let dir = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
    // النواة تفرض داخل VFS عبر openat2(RESOLVE_BENEATH) بقاء المسار داخل `dir`
    dir.open(rel_path)
}
```

> **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية الكاملة في `#![no_std]` (`AuditArch` و`SeccompVerdict` و`eval_seccomp_filter` و`validate_landlock_rel_path` المعيدة لـ `LandlockRelPath<'a>`) في [`examples/level-10-nostd/src/sandbox.rs`](../examples/level-10-nostd/src/sandbox.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `eval_seccomp_filter` (فحص `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق `validate_landlock_rel_path` في [`ex-10-nostd-mmio` (`sandbox.rs`)](../exercises/ex-10-nostd-mmio/src/sandbox.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

---

## 8. معمارية فصل الامتيازات (`Privilege Separation` — نموذج OpenSSH)

> **تشبيه وحدوده:** فصل الامتيازات كصندوق بريد مقفل داخل غرفة معزولة: يعمل العامل (`Worker`) بلا صلاحيات، بينما يفتح الحارس (`Monitor`) الملف المطلوب ويمرّره عبر فتحة ضيّقة. **أين ينكسر التشبيه؟** في Unix لا ينسخ الحارس محتوى الملف، بل يمرّر **واصف الملف المفتوح (`OwnedFd`)** عبر النواة بلا نسخ إضافي وتبقى `openat` محظورة كليًا على العامل.

في تصميم الإنتاج (مثل `sshd` ومتصفح Chromium):

1. تنشئ عملية **المراقب (`Monitor`)** الصغيرة قناة اتصال محلية عبر **`socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)`**.
2. تتفرّع عملية **العامل (`Worker`)** لتحليل المدخلات غير الموثوقة، فتسقط صلاحياتها وتطبّق **`Landlock` + `seccomp-bpf`** فلا يبقى لها سوى `read`/`write`/`recvmsg`/`exit_group`.
3. عندما يحتاج العامل لملف أو مقبس، يطلبه من المراقب الذي يتحقق من السياسة ويفتحه عبر `cap-std`/`openat2` ثم يمرّر الواصف عبر بيانات التحكم المساعدة **`SCM_RIGHTS`** (`sendmsg`/`recvmsg`).

يختصر الجدول التالي تكامل طبقات **الدفاع بالعمق (`Defense in Depth`)**:

| الطبقة | الآلية على Linux / BSD | ما الذي توقفه؟ |
| --- | --- | --- |
| **1. عزل الذاكرة (Language)** | Rust (`#![forbid(unsafe_code)]`) | تجاوز المخزن، Use-After-Free، سباقات البيانات |
| **2. تقييد الـ Syscalls** | **`seccomp-bpf`** (Linux) / `pledge` (OpenBSD) | يمنع المهاجم من استدعاء `execve` أو `socket` حتى لو وجد ثغرة منطقية |
| **3. تقييد نظام الملفات** | **Landlock LSM** / Namespaces / `cap-std` (`openat2`) | يمنع قراءة أي ملف خارج مجلد واحد محدد (`Path Traversal` و Symlink Escape) |
| **4. فصل الامتيازات** | **Privilege Separation** (`Monitor` + `Worker` عبر `socketpair` + `SCM_RIGHTS`) | المحلّل يعمل بلا صلاحيات ويتلقى واصفات محدودة فقط من المراقب |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا القائمة البيضاء (`Allowlist`) وليست قائمة المنع (`Blocklist`)؟** نواة Linux تحتوي أكثر من 400 Syscall (مثل `io_uring`, `openat2`, `execveat`, `memfd_create`)؛ حظر `execve` وحدها يترك بدائل كثيرة. اسمح فقط بما تحتاجه العملية فعلًا واقتل العملية (`KILL_PROCESS`) عند أي شيء آخر!
- **توقيت تطبيق العزل:** افتح ملفات الإعدادات والمقابس أولًا عند الإقلاع، ثم طبّق `Landlock` + `seccomp` **قبل قراءة أول بايت غير موثوق من الشبكة**، وزامن المرشّح عبر جميع الخيوط بـ `SECCOMP_FILTER_FLAG_TSYNC`.
- **متى يتوقف العزل عن الحماية؟** لا يحمي `seccomp` من ثغرات النواة نفسها في الـ Syscalls المسموحة (لذا قلّص القائمة للحد الأدنى)، كما لا يمنع تسريب البيانات الموجودة *بالفعل* في ذاكرة العملية عبر قناة الإخراج الشرعية (`write`) إن لم تعزل الأسرار في عملية `Monitor` منفصلة!

## خطأ شائع

> **الخطأ:** الاعتقاد بأن كتابة الخادم بلغة Rust يُغني عن العزل بـ `seccomp` و`Landlock` و`cap-std`، أو كتابة مرشّح `seccomp` دون فحص `AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`.
> **التصحيح:** Rust تحمي من ثغرات الذاكرة، لكنها لا تمنع ثغرات المنطق (مثل `Path Traversal` أو `SSRF`) ولا ثغرات مكتبات C المربوطة عبر FFI؛ العزل متعدد الطبقات مع التحقق الصارم من المعمارية إلزامي لمهندس الأمن الرئيسي.

## توقّع النتيجة

لماذا يجب أن يأخذ العامل المعزول `BorrowedFd` لمجلد محدد (مثل `cap-std::fs::Dir`) بدل قبول مسار نصي `&str` من المستخدم؟

```rust
fn safe_relative_join(base: &str, user_path: &str) -> Option<String> {
    if user_path.starts_with('/') || user_path.contains("..") || user_path.contains('\0') {
        return None;
    }
    Some(format!("{base}/{user_path}"))
}

let ok = safe_relative_join("/srv/pub", "a.txt");
let bad = safe_relative_join("/srv/pub", "../etc/passwd");
println!("{ok:?} | {bad:?}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`Some("/srv/pub/a.txt") | None`**.
الأفضل من الفحص النصي وحده هو ربط الفتح بواصف مجلد (`openat2` مع `RESOLVE_BENEATH` كما في `cap-std` / Landlock)، لأن الفحص النصي وحده قد يُخدع بالروابط الرمزية (Symlinks) أو سباقات TOCTOU بينما النواة تمنع الهروب جذريًا داخل VFS.

</details>

## تحدي

لضمان استحالة استخدام صلاحيات الإقلاع بعد التحوّل إلى عامل معزول، طبّق نمط **`Typestate`** بانتقال أحادي الاتجاه يستهلك الملكية بالقيمة (`self`) بنوعَين منفصلَين: `BootstrapPolicy` (يسمح بـ `OpenAt` و`Socket` و`Read` و`Write` و`Exit`) و`WorkerPolicy` (يسمح بـ `Read` و`Write` و`Exit` فقط).

أضف دالة `drop_privileges(self) -> WorkerPolicy` ودالة `fn run_worker(policy: &WorkerPolicy)` بحيث يرفض المترجم تمرير `BootstrapPolicy` إليها، ثم اختبر الانتقال مباشرةً.

<details>
<summary>الحل المقترح</summary>

```rust
mod sandbox {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Syscall { Read, Write, Exit, OpenAt, Socket }

    pub struct BootstrapPolicy { allowed: &'static [Syscall] }
    pub struct WorkerPolicy { allowed: &'static [Syscall] }

    impl BootstrapPolicy {
        pub fn new() -> Self {
            Self {
                allowed: &[
                    Syscall::OpenAt, Syscall::Socket, Syscall::Read, Syscall::Write, Syscall::Exit,
                ],
            }
        }
        pub fn is_allowed(&self, s: Syscall) -> bool { self.allowed.contains(&s) }
        pub fn drop_privileges(self) -> WorkerPolicy {
            WorkerPolicy { allowed: &[Syscall::Read, Syscall::Write, Syscall::Exit] }
        }
    }

    impl WorkerPolicy {
        pub fn is_allowed(&self, s: Syscall) -> bool { self.allowed.contains(&s) }
    }
}

use sandbox::{BootstrapPolicy, Syscall, WorkerPolicy};

fn run_worker(policy: &WorkerPolicy) {
    assert!(!policy.is_allowed(Syscall::OpenAt) && !policy.is_allowed(Syscall::Socket));
    assert!(policy.is_allowed(Syscall::Read) && policy.is_allowed(Syscall::Write));
    assert!(policy.is_allowed(Syscall::Exit));
}

let bootstrap = BootstrapPolicy::new();
assert!(bootstrap.is_allowed(Syscall::OpenAt) && bootstrap.is_allowed(Syscall::Socket));
let worker = bootstrap.drop_privileges(); // انتقال Typestate أحادي الاتجاه
// تمرير `bootstrap` إلى `run_worker` مستحيل: استُهلك (E0382) ونوعه مختلف (E0308)
run_worker(&worker);
println!("privileges dropped");
// privileges dropped
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

### 1. داخليات العبور العتادي للاستدعاء (`MSR_LSTAR`، `swapgs`، `KPTI`، `vDSO`، و`rustix`)

عند تنفيذ تعليمة العبور العتادي (`syscall` على `x86_64` أو `svc #0` على `ARM64`)، يحفظ المعالج عنوان العودة وحالة الأعلام (`RIP`/`RFLAGS` في `rcx`/`r11` على `x86_64`)، ويرفع الامتياز إلى `Ring 0`، ويقفز إلى نقطة دخول النواة المسجّلة في **سجل النواة الخاص `MSR_LSTAR`** (Model-Specific Register — Long System Target Address Register)، حيث تبدّل النواة مكدّس المستخدم بمكدّس النواة الخاص بالخيط عبر تعليمة **`swapgs`**.

ومع تفعيل **عزل جدول صفحات النواة (`KPTI` — Kernel Page-Table Isolation)** ضد ثغرة **Meltdown**، يضيف العبور كلفة تبديل سجل جدول الصفحات **`CR3`** وتفريغ جزئي لذاكرة الترجمة السريعة (**`TLB`**) بما يعادل مئات الدورات.

| العنصر | معمارية `x86_64` (Linux) | معمارية `ARM64` / `AArch64` (Linux) |
| --- | --- | --- |
| **تعليمة العبور** | `syscall` (والعودة عبر `sysretq`) | `svc #0` (والعودة عبر `eret`) |
| **سجل رقم الـ Syscall** | `rax` (`read=0`, `write=1`, `exit_group=231`) | `x8` (`read=63`, `write=64`, `exit_group=94`) |
| **سجلات الوسائط (1..6)** | `rdi`, `rsi`, `rdx`, **`r10`**, `r8`, `r9` | `x0`, `x1`, `x2`, `x3`, `x4`, `x5` |
| **سجل القيمة المُعادة** | `rax` (القيمة أو `-errno`) | `x0` (القيمة أو `-errno`) |
| **لماذا `r10` بدل `rcx`؟** | تعليمة `syscall` تستولي على `rcx` لحفظ `RIP` و`r11` لحفظ `RFLAGS`! | لا تعارض؛ عنوان العودة يُحفظ في `ELR_EL1` |

- **المسار السريع `vDSO` (Virtual Dynamic Shared Object):** تُسقط النواة صفحة ذاكرة للقراءة فقط (`[vdso]`) داخل فضاء عناوين كل عملية لقراءة الوقت (`clock_gettime`، `gettimeofday`، `getcpu`) في `Ring 3` (~20ns) دون عبور إلى `Ring 0`!
- **لماذا تتفوّق `rustix` على `libc`؟** في `libc::write` تمر المكالمة عبر غلاف C يقرأ/يكتب **`errno`** في التخزين المحلي للخيط (**`TLS`**) بـ `RawFd` و`unsafe`. أما **`rustix`** (مع الخلفية `linux_raw`) فتُصدر `syscall`/`svc #0` مباشرةً وتفكّ `-errno` من سجل العودة بواجهة `OwnedFd`/`BorrowedFd` آمنة.

### 2. إغلاق ثغرات `Compat-ABI` عبر فحص `AUDIT_ARCH` أولًا

تدعم نواة `x86_64` افتراضيًا واجهة 32-بت عبر **`int 0x80`** (`AUDIT_ARCH_I386`) وواجهة **`x32`** التي تشارك `AUDIT_ARCH_X86_64` لكنها تضبط البت **`0x4000_0000`** (`__X32_SYSCALL_BIT`) على رقم الاستدعاء؛ كما تتيح **`ARM64`** مع `CONFIG_COMPAT=y` واجهة `AUDIT_ARCH_ARM`. في `x86_64` الرقم `11` هو `munmap`، لكنه في `i386` هو **`execve`**!

لذلك يجب على كل مرشّح `seccomp-bpf` فحص **`seccomp_data.arch == AUDIT_ARCH_X86_64`** (أو **`AUDIT_ARCH_AARCH64`**) أولًا قبل مقارنة `seccomp_data.nr`، ورفض البت `0x4000_0000` صراحةً في قوائم المنع أو النطاقات:

```rust
// محاكاة ترتيب الفحص الإلزامي داخل مرشّح seccomp-bpf على AArch64:
// 1) فحص المعمارية (AUDIT_ARCH_AARCH64) قبل النظر إلى رقم الـ Syscall إطلاقًا
// 2) مقارنة الرقم بالقائمة البيضاء مع Default-Deny (KillProcess)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuArch { AArch64, Arm32Compat }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterAction { Allow, Errno(i32), KillProcess }

struct SyscallEvent {
    arch: CpuArch,
    nr: u32,
}

fn check_aarch64_policy(evt: SyscallEvent) -> FilterAction {
    if evt.arch != CpuArch::AArch64 {
        return FilterAction::KillProcess;
    }
    match evt.nr {
        63 | 64 | 94 | 278 => FilterAction::Allow, // read, write, exit_group, getrandom
        435 => FilterAction::Errno(38),            // clone3 -> ENOSYS للتراجع الآمن
        _ => FilterAction::KillProcess,
    }
}

let ok = check_aarch64_policy(SyscallEvent { arch: CpuArch::AArch64, nr: 64 });
let compat = check_aarch64_policy(SyscallEvent { arch: CpuArch::Arm32Compat, nr: 64 });
let exec = check_aarch64_policy(SyscallEvent { arch: CpuArch::AArch64, nr: 221 });
assert_eq!(
    (ok, compat, exec),
    (FilterAction::Allow, FilterAction::KillProcess, FilterAction::KillProcess)
);
println!("aarch64 seccomp arch+allowlist guard verified");
// aarch64 seccomp arch+allowlist guard verified
```

### 3. حدود `seccomp-bpf` ضد `TOCTOU` (`USER_NOTIF`) وتحصين المسارات النسبية

- **لماذا يفشل فحص المسارات عبر `SECCOMP_RET_USER_NOTIF`؟** بنية `seccomp_data` تحوي قيم السجلات الخام فقط؛ وحتى لو قرأ مراقب خارجي المسار من ذاكرة العملية عبر `USER_NOTIF` ثم سمح بالاستدعاء، يستطيع خيط ثانٍ داخل العملية المخترَقة تبديل النص من `"/srv/pub/ok.txt"` إلى `"/etc/shadow"` قبل أن تنسخه النواة عبر `copy_from_user` (**ثغرة `TOCTOU`**). القاعدة الذهبية: `seccomp` لنوع الاستدعاء والوسائط العددية، و`Landlock`/`openat2` للمسارات داخل النواة.
- **عقد `validate_landlock_rel_path` المحصَّن:** يرفض المدقّق في `examples/level-10-nostd/src/sandbox.rs` المسار الفارغ وبايتات `NUL` (`\0`) والمسارات المطلقة و`..` و`\` ومحارف التحكّم (`char::is_control()` و`U+0085`) وفواصل الأسطر (`U+2028`/`U+2029`) ومحارف عكس الاتجاه البصري (**Bidi**: `U+202A..=U+202E` و`U+2066..=U+2069`) كخط دفاع أول على Linux قبل `openat2(RESOLVE_BENEATH)` لا بديلًا عنه.

### 4. تطوّر `Landlock ABI` (`V1`–`V10`) ونظافة الواصفات عبر `execve()`

يتطوّر `Landlock` بتوافق رجعي عبر الاستعلام عن `LANDLOCK_CREATE_RULESET_VERSION` والتراجع التدريجي (`Best-Effort Fallback`):

| إصدار Landlock ABI | نواة Linux | الإضافة الأمنية الجوهرية |
| --- | --- | --- |
| **`V1` – `V4`** | 5.13 – 6.7 | قيود نظام الملفات (`V1`)، نقل الملفات `REFER` (`V2`)، `TRUNCATE` (`V3`)، وقواعد شبكة TCP (`bind`/`connect` في `V4`) |
| **`V5`** *(مثال الدرس)* | 6.10 | تقييد عمليات `ioctl` على ملفات الأجهزة (**`IOCTL_DEV`**) |
| **`V6`** | 6.12 | عزل الاتصال بين العمليات (**IPC**: `ABSTRACT_UNIX_SOCKET` و`SIGNAL`) |
| **`V7`** | 6.15 | التحكّم الدقيق في تسجيل أحداث التدقيق (**Audit Event Logging**) |
| **`V8`** | 7.0 | العلم **`LANDLOCK_RESTRICT_SELF_TSYNC`** لمزامنة القواعد تلقائيًا عبر جميع خيوط العملية |
| **`V9`** | 7.1 | تقييد حلّ مقابس Unix (**`RESOLVE_UNIX`**) |
| **`V10`** | 7.2 | قواعد شبكة **UDP** (`bind` / `connect` / `send`) |

- **نظافة الواصفات عبر `execve()` (`O_CLOEXEC` / `SOCK_CLOEXEC` / `FD_CLOEXEC`):** أي واصف مفتوح دون علامة الإغلاق عند التنفيذ يتسرّب تلقائيًا إلى أي عملية ابن تُطلَق عبر `execve()`. تضبط `std` العلم `O_CLOEXEC` افتراضيًا، لكن استدعاءات النظام الخام ونداءات FFI لا تفعّله؛ لذا مرّر **`O_CLOEXEC`** لـ `openat`/`openat2` و **`SOCK_CLOEXEC`** لـ `socket`/`socketpair` واضبط **`FD_CLOEXEC`** ذرّيًا عند الاستلام عبر **`MSG_CMSG_CLOEXEC`** في `recvmsg`.

---

- أمان الذاكرة لا يغني عن العزل النظمي: اجمع Rust مع **Privilege Separation** (`socketpair` + `SCM_RIGHTS`) و **`seccomp-bpf`** (قائمة بيضاء + فحص `AUDIT_ARCH` + `KILL_PROCESS`) و **`Landlock` / `openat2` (`RESOLVE_BENEATH`)**.
- استخدم **`OwnedFd` / `BorrowedFd<'a>`** (I/O Safety) و **`rustix`** لمنع `Double-Close` و `Use-After-Close` وتفادي كلفة غلاف `libc`.
- لا تفحص المسارات النصية عبر `seccomp-bpf` بسبب ثغرة **`TOCTOU`**؛ اسقِط الصلاحيات بانتقال أحادي الاتجاه فور انتهاء التهيئة وقبل قراءة أول بايت غير موثوق.

**المصادر:** [Rust I/O Safety RFC (3128)](https://rust-lang.github.io/rfcs/3128-io-safety.html)، [`seccompiler`](https://docs.rs/seccompiler/) / [`cap-std`](https://docs.rs/cap-std/) / [`rustix`](https://docs.rs/rustix/)، [Linux Kernel Seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) و [Landlock Docs](https://docs.kernel.org/userspace-api/landlock.html) | **السابق:** [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md) | **التالي:** [10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](04-ebpf-kernel-observability-aya.md) | **الدليل:** [دليل المستوى](./README.md)
