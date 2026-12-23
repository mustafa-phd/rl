# 10.3 استدعاءات النظام (Syscalls) وعزل العمليات (Sandboxing)

البرنامج في فضاء المستخدم (User-space / Ring 3) لا يملك أي وصول مباشر إلى القرص أو الشبكة أو العمليات الأخرى؛ كل تفاعل مع العالم الخارجي يعبر بوابة عتادية صارمة تُسمّى **استدعاء النظام (Syscall)** نحو النواة (Ring 0). ولتحقيق **مبدأ أقل صلاحية (Least Privilege)** في الأنظمة الإنتاجية عالية الأمان، لا نكتفي بأمان الذاكرة في Rust، بل نحاصر العملية بعدة طبقات متعامدة: تقييد قائمة استدعاءات النظام بقائمة بيضاء (**`seccomp-bpf`**)، وتقييد الوصول لنظام الملفات (**Landlock LSM** و **`openat2` + `RESOLVE_BENEATH`**)، و**فصل الامتيازات (Privilege Separation)** مع فرض أمان واصفات الملفات وقت الترجمة (**I/O Safety**).

> **حدود الملكية والترابط المنهجي:** هذا الدرس (**10.3**) هو المرجع الأساسي لواجهة استدعاءات النظام (`x86_64`/`ARM64` و `vDSO` و `rustix`)، وأمان واصفات الملفات (`OwnedFd`/`BorrowedFd`)، وتقييد العملية بـ **`seccomp-bpf`** (بما فيها `AUDIT_ARCH` و `PR_SET_NO_NEW_PRIVS`) و **Landlock LSM** و `openat2`/`cap-std` وفصل الامتيازات. أما عزل الحاويات متعدد الطبقات (**الـ 8 `Namespaces`**، `pivot_root`، سقوف **`Cgroups v2`**، وإسقاط `Capabilities`) وإدخال/إخراج **`io_uring`** (`tokio-uring`) فمرجعها الأساسي في [11.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)](../level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md).

**خريطة الدرس:** نبدأ بمثال العزل وتفكيك تراكيبه، ثم نشرح آلية استدعاءات النظام (`Ring 3` إلى `Ring 0`)، ونتعمّق في `seccomp-bpf` و`Landlock LSM` و`openat2` (`RESOLVE_BENEATH`)، ونختم بطبقات العزل الإنتاجية.

## مثال عملي

يوضح المثال التالي نموذجًا صافيًا لسياسة عزل بقائمة بيضاء (**Default-Deny Allowlist**) تحاكي سلوك `seccomp-bpf` بعد انتهاء مرحلة التهيئة:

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

### استدعاء نظام Linux مباشر (عبر `rustix` و `seccompiler`)

```rust
// [خارجي: يتطلب هدف Linux + حزمتَي `rustix` و `seccompiler`]
use std::collections::BTreeMap;
use std::os::fd::AsFd;
use rustix::io::{retry_on_intr, write, Errno};
use rustix::stdio::stdout;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

fn write_all(fd: impl AsFd, mut buf: &[u8]) -> Result<(), Errno> {
    while !buf.is_empty() {
        // retry_on_intr يعيد المحاولة تلقائيًا عند مقاطعة الإشارة (EINTR)
        match retry_on_intr(|| write(fd.as_fd(), buf))? {
            0 => return Err(Errno::IO), // منع حلقة لا نهائية عند كتابة 0 بايت أو إغلاق الأنبوب
            n => buf = &buf[n..],       // التقدّم في الشريحة لمعالجة الكتابة الجزئية (Short Write)
        }
    }
    Ok(())
}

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

    // يقيّد الخيط الحالي فقط؛ في البيئات متعددة الخيوط (مثل Tokio) استخدم:
    // seccompiler::apply_filter_all_threads(&filter)?; // يفعّل SECCOMP_FILTER_FLAG_TSYNC
    seccompiler::apply_filter(&filter)?;
    // بعد هذا السطر: أي محاولة لاستدعاء `execve` أو `socket` تقتل العملية فورًا من النواة!
    // وتوفّر `rustix` استدعاءات نظام آمنة النوع (عبر AsFd / BorrowedFd) بلا غلاف C ABI غير ضروري:
    write_all(stdout(), b"sandboxed worker active\n")?;
    Ok(())
}
```

> **مزامنة الخيوط في `seccompiler` (`apply_filter` مقابل `apply_filter_all_threads`):** الدالة **`seccompiler::apply_filter(&filter)`** تطبّق المرشّح على **الخيط المستدعي فقط** (وخيوطه الأبناء اللاحقة)؛ لذا في بيئات التشغيل متعددة الخيوط مثل **Tokio** تبقى خيوط العاملين الأخرى غير محصّنة ما لم تستخدم **`seccompiler::apply_filter_all_threads(&filter)`** التي تمرّر العلم **`SECCOMP_FILTER_FLAG_TSYNC`** للنواة لمزامنة المرشّح ذريًا عبر جميع خيوط العملية. كما أن استدعاء `write` الخام قد يعيد كتابة جزئية أو يفشل بـ `EINTR`، لذا تضمن حلقة `write_all` مع `rustix::io::retry_on_intr` إتمام الكتابة أو إنهاءها بخطأ `Errno::IO` عند `Ok(0)`.

> **ملاحظة عملية لثنائيات الإنتاج (`glibc`/`std`):** القائمة المصغّرة `[0, 1, 231]` (`read`, `write`, `exit_group`) توضيحية فقط؛ في ثنائية Linux حقيقية مربوطة بـ `glibc` أو `std` ستحتاج العملية عادةً استدعاءات إضافية (مثل استدعاءات التخصيص `brk`/`mmap`/`munmap`، و`futex`، و`rt_sigreturn`). استخرج القائمة الفعلية بدقة باستخدام **`strace -f`** ثم اختبر المرشّح أولًا بوضع التسجيل **`SECCOMP_RET_LOG`** قبل تفعيل **`SECCOMP_RET_KILL_PROCESS`** أو **`SECCOMP_RET_ERRNO`** في الإنتاج.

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

**لماذا يفشل (ميزة I/O Safety في Rust!)؟** تمرير أرقام `RawFd` الخام (`i32`) كالعادة في C يسمح بإغلاق نفس الواصف مرتين (مما يغلق ملفًا أو مقبسًا جديدًا أعادت النواة تخصيص نفس الرقم له في خيط آخر!). نوعا **`OwnedFd`** و **`BorrowedFd`** في Rust يفرضان أمان الملكية على واصفات نظام التشغيل وقت الترجمة.

## تشريح تراكيب Rust في كود العزل (من المبادئ الأولى)

فهم الدلالات الدقيقة لتراكيب Rust الظاهرة في الأمثلة أعلاه يحوّلها من رموز غامضة إلى ضمانات أمنية ملموسة وقت الترجمة:

- **`&'static [Syscall]` (شريحة بعمر ثابت):** الشريحة `&[T]` هي «مؤشّر سمين» (`(ptr, len)`) لا يملك البيانات، وإضافة العمر **`'static`** تعني أن مصفوفة القواعد الثابتة `&[Syscall::Read, ...]` مُدمَجة في مقطع القراءة فقط (`.rodata`) داخل الملف التنفيذي وتعيش طوال عمر البرنامج — بصفر تخصيص على الكومة (`Heap`) ودون إمكانية تعديلها وقت التشغيل.
- **`OwnedFd` مقابل `BorrowedFd<'a>` (أمان الإدخال/الإخراج — RFC 3128):**
  - **`OwnedFd`**: يمتلك واصف الملف حصريًا، لا يطبّق `Copy`، ويستدعي `close(fd)` مرة واحدة حتمًا داخل `Drop`. يستحيل إغلاقه مرتين أو تسريبه عن طريق النسخ العشوائي.
  - **`BorrowedFd<'a>`**: استعارة مؤقتة للواصف مقيدة بالعمر **`'a`** للمالك الأصلي (مثل `stdout()` التي تعيد `BorrowedFd<'static>`). يضمن المترجم ألّا يُستعمل الواصف بعد إغلاقه (**Use-After-Close** مستحيل في الكود الآمن!).
  - **`std::os::fd::AsFd` (`impl AsFd`)**: السمة المعيارية التي تجسّر بين الملكية والاستعارة؛ تقبل دوال النظام الحديثة مثل **`rustix::io::write`** و **`landlock::PathBeneath::new`** وسيطًا من النوع `impl AsFd`، فتعمل بتعددية الأشكال (Polymorphically) مع كل من `OwnedFd` (و`File` و`PathFd`) و `BorrowedFd<'a>` دون النزول إلى `RawFd` (`i32`) أبدًا.
  - **لماذا تُعدّ `FromRawFd::from_raw_fd(raw: RawFd)` دالة `unsafe`؟** لأن `RawFd` مجرد عدد صحيح `i32` لا يحمل أي إثبات للملكية أو الصلاحية؛ تمرير رقم مغلق أو مملوك لكائن آخر يؤدي إلى **إغلاق مزدوج (Double-Close)** أو تدمير مقبس لخيط آخر (خلل أمان I/O خطير يعادل Use-After-Free على موارد النواة).
- **`Box<dyn std::error::Error>` (كائن سمة موحّد للأخطاء):** في `lock_down_worker` قد يُعيد معامل `?` خطأ من نوع `seccompiler::Error` أو `seccompiler::BackendError` أو `rustix::io::Errno`. وضع السمة خلف **`Box<dyn std::error::Error>`** يُخفي النوع الملموس خلف مؤشّر على الكومة مع جدول دوال افتراضي (`vtable`) لتوحيد أنواع الأخطاء المتعددة في توقيع دالة واحد.
- **الانتقال أحادي الاتجاه بنمط Typestate (`BootstrapPolicy::drop_privileges(self) -> WorkerPolicy`):** أخذ **`self` بالقيمة (By-Value Move)** بدل `&self` أو `&mut self` يستهلك كائن الصلاحيات العليا ويمنع إعادة استخدامه عبر خطأ الترجمة (`E0382`)، بينما يُرمّز إرجاع نوع مختلف (**`WorkerPolicy`**) حالة الصلاحيات في نظام الأنواع فلا تقبل دوال العامل مثل `run_worker(&WorkerPolicy)` أي كائن `BootstrapPolicy` قبل إسقاط الامتيازات.

## آلية استدعاءات النظام تحت الغطاء (Ring 3 إلى Ring 0)

عندما يطلب برنامجك قراءة ملف أو إرسال حزمة شبكة، ينفّذ المعالج انتقالًا عتاديًا من حلقة المستخدم غير الموثوقة (**Ring 3** على `x86_64` أو **EL0** على `ARM64`) إلى حلقة النواة (**Ring 0** / **EL1**):

1. **تعبئة السجلات (ABI Marshaling):** يضع البرنامج رقم الـ Syscall والوسائط (حتى 6 وسائط) في سجلات محددة حسب المعمارية.
2. **تعليمة الفخ العتادي (`syscall` / `svc #0`):** يحفظ المعالج عنوان العودة وحالة الأعلام (`RIP`/`RFLAGS` في `rcx`/`r11` على `x86_64`)، ويرفع مستوى الامتياز إلى Ring 0، ويقفز إلى نقطة دخول النواة المسجّلة في السجل الخاص **`MSR_LSTAR`** (على `x86_64`)، حيث تبدّل النواة المكدس إلى مكدس النواة الخاص بالخيط (`swapgs`).
3. **التحقق والتنفيذ ثم العودة (`sysret` / `eret`):** تمرّر النواة الطلب على خطّافات الأمان (`seccomp` ثم `LSM`)، وتنفّذ الخدمة المطلوبة، ثم تعيد القيمة في سجل العودة (أو قيمة سالبة `-errno` بين `-1` و `-4095`) وتعود إلى Ring 3. مع تفعيل عزل جدول الصفحات ضد ثغرات Meltdown (**KPTI**)، يضيف هذا العبور كلفة تبديل CR3 وتفريغ جزئي لـ TLB (مئات الدورات).

### مقارنة واجهة استدعاء النظام: `x86_64` مقابل `ARM64` (Linux ABI)

| العنصر | معمارية `x86_64` (Linux) | معمارية `ARM64` / `AArch64` (Linux) |
| --- | --- | --- |
| **تعليمة العبور** | `syscall` (والعودة عبر `sysretq`) | `svc #0` (والعودة عبر `eret`) |
| **سجل رقم الـ Syscall** | `rax` (مثل `read=0`, `write=1`, `exit_group=231`) | `x8` (أرقام موحّدة حديثة: `read=63`, `write=64`, `exit_group=94`) |
| **سجلات الوسائط (1..6)** | `rdi`, `rsi`, `rdx`, **`r10`**, `r8`, `r9` | `x0`, `x1`, `x2`, `x3`, `x4`, `x5` |
| **سجل القيمة المُعادة** | `rax` (القيمة أو `-errno`) | `x0` (القيمة أو `-errno`) |
| **لماذا `r10` بدل `rcx`؟** | تعليمة `syscall` العتادية تستولي على `rcx` لحفظ `RIP` و `r11` لحفظ `RFLAGS`! | لا تعارض؛ عنوان العودة يُحفظ في سجل النظام `ELR_EL1` |

### المسار السريع **`vDSO`** ولماذا تتفوق **`rustix`** على **`libc`**

- **المسار السريع `vDSO` (Virtual Dynamic Shared Object):** بعض الاستدعاءات المتكررة مثل **`clock_gettime`** و **`gettimeofday`** و **`getcpu`** لا تحتاج امتيازات نواة لقراءة الوقت. تقوم نواة Linux بإسقاط صفحة ذاكرة للقراءة فقط (`[vdso]`) داخل فضاء عناوين كل عملية تحتوي شفرة وبيانات ساعة محدثة دوريًا؛ فتقرأ العملية الوقت في **Ring 3 مباشرةً** (~20 نانوثانية) دون أي عبور مكلف إلى Ring 0!
- **لماذا `rustix` بدل `libc`؟** في استدعاء `libc::write`، تمر المكالمة عبر غلاف C ABI ديناميكي يقرأ/يكتب المتغير الخيطي **`errno`** في TLS ويجبرك على تمرير أرقام `RawFd` (`i32`) ومؤشرات `*const c_void` داخل `unsafe`. أما **`rustix`** (مع الخلفية الافتراضية `linux_raw` على Linux) فتستدعي تعليمات `syscall`/`svc #0` المضمّنة مباشرةً، وتفكّ شيفرة `-errno` فورًا من سجل العودة دون لمس TLS، وتفرض **`BorrowedFd<'a>`** و **`OwnedFd`** بواجهة Rust آمنة تمامًا.

## التعمّق في `seccomp-bpf` وتفادي ثغرات تجاوز العزل

يسمح **`seccomp-bpf`** للعملية بتحميل برنامج **cBPF** مصغّر يُنفَّذ داخل النواة **قبل كل استدعاء نظام**. بمجرد تفعيله لا يمكن إزالته أو تخفيفه أبدًا، ويُورَّث تلقائيًا لجميع العمليات الأبناء (`fork`/`clone`/`execve`).

### خطوات التفعيل الإلزامية

1. **فرض `PR_SET_NO_NEW_PRIVS` عبر `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`:** خطوة إلزامية لأي عملية غير مميزة (`non-root`) قبل تحميل مرشّح `seccomp`. **لماذا؟** لأن المهاجم دون هذا القيد قد يطبّق مرشّحًا يفشّل استدعاءً معينًا ثم يشغّل برنامج `setuid-root` (مثل `sudo` أو `su`) ليخدعه في مسار معالجة خطأ لم يتوقعه (ثغرة **Sendmail Capabilities** الكلاسيكية). تفعيل `NO_NEW_PRIVS` يضمن أن `execve` لن يمنح أي امتيازات `SUID`/`SGID`/File-Capabilities جديدة أبدًا.
2. **تحميل المرشّح عبر `seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog)`:** تستلم النواة مصفوفة تعليمات cBPF التي تفحص البنية **`struct seccomp_data`** (`nr`, `arch`, `instruction_pointer`, `args[6]`).

### قاعدة أمنية حرجة: فحص `AUDIT_ARCH_X86_64` و `AUDIT_ARCH_AARCH64` لمنع تجاوز Compat-ABI!

> **تحذير أمني من الدرجة الأولى:** أرقام استدعاءات النظام **ليست ثابتة بين معماريات التشغيل (`ABI`)**! على معالج `x86_64` تدعم النواة افتراضيًا استدعاءات 32-بت عبر تعليمة **`int 0x80`** (حيث `arch == AUDIT_ARCH_I386`)، كما تشترك واجهة **`x32`** في نفس قيمة **`AUDIT_ARCH_X86_64`** مع `x86_64` الأصلية لكن مع ضبط البت **`0x4000_0000`** (`__X32_SYSCALL_BIT`) على رقم الـ Syscall. وبالمثل على معمارية **`ARM64` (`AArch64`)**، تسمح أنوية Linux المبنية بالخيار **`CONFIG_COMPAT=y`** بتنفيذ استدعاءات 32-بت بواجهة **`AUDIT_ARCH_ARM`** (بجدول أرقام مختلف تمامًا عن جدول `AArch64`!).
> - في `x86_64`: الرقم `11` هو `munmap` (غير خطير)، بينما في `i386` عبر `int 0x80` الرقم `11` هو **`execve`**! وفي `ARM64` مع `CONFIG_COMPAT=y`: يختلف ترقيم `AUDIT_ARCH_ARM` عن `AUDIT_ARCH_AARCH64`، فيمكن لمهاجم تمرير استدعاء 32-بت محظور إذا أهمل المرشّح التحقق من `AUDIT_ARCH_AARCH64`.
> - أي مرشّح `seccomp-bpf` يفحص `seccomp_data.nr` **دون التحقق أولًا من `seccomp_data.arch == AUDIT_ARCH_X86_64`** (على `x86_64`) أو **`seccomp_data.arch == AUDIT_ARCH_AARCH64`** (على `ARM64`) قابل للاختراق بالكامل عبر طبقة التوافق 32-بت! ومع أن هذا الفحص يصدّ `i386` و `AUDIT_ARCH_ARM`، فإنه على `x86_64` **لا يكفي وحده** لحجب `x32` لأنها تحمل نفس `AUDIT_ARCH_X86_64`؛ لذا يجب على قوائم المنع (Blocklists) أو مرشّحات النطاقات رفض أي Syscall يحمل البت `0x4000_0000` (`__X32_SYSCALL_BIT`) صراحةً (أما القوائم البيضاء الدقيقة فتصدّه تلقائيًا، ومكتبة `seccompiler` تضيف فحص المعمارية تلقائيًا عند تمرير `TargetArch::x86_64` أو `TargetArch::aarch64`).

### مقارنة إجراءات `seccomp-bpf` عند مخالفة السياسة

| الإجراء (`Return Action`) | سلوك النواة الفوري | الاستخدام الهندسي الموصى به |
| --- | --- | --- |
| **`SECCOMP_RET_KILL_PROCESS`** | يقتل **مجموعة الخيوط كاملةً** (العملية كلها) فورًا دون تشغيل أي معالج إشارة | **الخيار الافتراضي في الإنتاج**؛ يضمن عدم بقاء خيوط شقيقة حيّة بعد اختراق أحد العمال (بعكس `KILL_THREAD` القديم) |
| **`SECCOMP_RET_ERRNO \| err`** | يرفض الاستدعاء ويعيد رمز خطأ (مثل `EPERM` أو `ENOSYS`) للتطبيق | استدعاءات اختيارية في مكتبات `std`/glibc (مثل `statx` أو `rseq`) حيث يمتلك البرنامج مسار بديل آمن |
| **`SECCOMP_RET_TRAP`** | يرسل إشارة **`SIGSYS`** للخيط المخالف مع معلومات السياق (`siginfo_t`) | التصحيح/الاختبار، أو محاكاة استدعاء في فضاء المستخدم؛ **لا تستخدمه كعزل وحيد** لأن المهاجم داخل نفس العملية قد يعبث بمعالج الإشارة |
| **`SECCOMP_RET_LOG`** | يسمح بالتنفيذ ويسجّل الحدث في سجل التدقيق (`auditd`/`dmesg`) | مرحلة الاكتشاف (Audit/Dry-Run) قبل فرض `KILL_PROCESS` في الإنتاج |

### لماذا لا يستطيع `seccomp-bpf` فحص المسارات النصية أو مؤشّرات فضاء المستخدم بأمان؟

بنية `seccomp_data` تحتوي **قيم السجلات الخام فقط** (`args[0..6]`)، ولا تسمح لبرنامج cBPF بقراءة ذاكرة فضاء المستخدم التي يشير إليها مؤشّر مثل `const char *pathname` في `openat`. وحتى لو حاولت استخدام `SECCOMP_RET_USER_NOTIF` لقراءة المسار من عملية مراقِبة خارجية ثم السماح للنداء بالمتابعة، تقع في ثغرة **TOCTOU (Time-of-Check to Time-of-Use)**: يمكن لخيط ثانٍ داخل العملية المخترَقة تبديل النص في الذاكرة من `"/srv/pub/ok.txt"` إلى `"/etc/shadow"` في النافذة الزمنية بين فحص المراقب ونسخ النواة للمسار عبر `copy_from_user`! **القاعدة الذهبية:** استخدم `seccomp-bpf` لتقييد *نوع الـ Syscall* والوسائط العددية، واستخدم **Landlock LSM** أو **`openat2`** لتقييد *مسارات الملفات* داخل النواة بعد نسخها.

### مثال عملي: محاكاة مرشّح `seccomp-bpf` يتحقق من `AUDIT_ARCH` أولًا

```rust
// محاكاة دقيقة لترتيب الفحص الإلزامي داخل مرشّح seccomp-bpf:
// 1) فحص المعمارية (AUDIT_ARCH) قبل النظر إلى رقم الـ Syscall إطلاقًا
// 2) مقارنة الرقم بالقائمة البيضاء وإلا KILL_PROCESS
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditArch { X86_64, I386Compat }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeccompVerdict { Allow, Errno(i32), KillProcess }

struct SeccompData {
    arch: AuditArch,
    nr: u32,
}

fn eval_seccomp_filter(data: SeccompData) -> SeccompVerdict {
    // 1) إغلاق ثغرة Compat-ABI (int 0x80): أي معمارية غير x86_64 تُقتل فورًا!
    if data.arch != AuditArch::X86_64 {
        return SeccompVerdict::KillProcess;
    }
    // 2) القائمة البيضاء على x86_64: read(0), write(1), munmap(11), exit_group(231)
    match data.nr {
        0 | 1 | 11 | 231 => SeccompVerdict::Allow,
        332 => SeccompVerdict::Errno(38), // statx -> ENOSYS للسماح بمسار بديل آمن
        _ => SeccompVerdict::KillProcess,
    }
}

fn main() {
    // على x86_64 الرقم 11 هو munmap (مسموح)
    assert_eq!(eval_seccomp_filter(SeccompData { arch: AuditArch::X86_64, nr: 11 }), SeccompVerdict::Allow);
    // على i386 عبر int 0x80 نفس الرقم 11 هو execve! يجب قتله فورًا بفضل فحص AUDIT_ARCH:
    assert_eq!(eval_seccomp_filter(SeccompData { arch: AuditArch::I386Compat, nr: 11 }), SeccompVerdict::KillProcess);
    // محاولة استدعاء execve(59) على x86_64 تُقتل فورًا:
    assert_eq!(eval_seccomp_filter(SeccompData { arch: AuditArch::X86_64, nr: 59 }), SeccompVerdict::KillProcess);
    println!("seccomp arch+allowlist guard verified");
}
```

## عزل نظام الملفات: Landlock LSM و `openat2` + `RESOLVE_BENEATH` وفصل الامتيازات

### 1. وحدة الأمان غير المميزة **Landlock LSM** (Linux `>= 5.13`)

بعكس `chroot` (التي تتطلب `CAP_SYS_CHROOT`) أو Namespaces مثل `mount` و`PID` والشبكة (التي تتطلب `CAP_SYS_ADMIN` أو User Namespaces)، يتيح **Landlock** لأي عملية عادية تقييد نفسها بنظام ملفات ضيّق عبر **3 استدعاءات نظام** فقط (بعد `PR_SET_NO_NEW_PRIVS`):

1. **`landlock_create_ruleset`**: ينشئ مجموعة قواعد تحدّد أنواع الوصول التي ستخضع للرقابة (`handled_access_fs` مثل القراءة والكتابة والتنفيذ وإنشاء الملفات).
2. **`landlock_add_rule`**: يربط واصف مجلد مفتوح (`O_PATH`) بمجموعة الصلاحيات المسموحة تحته فقط (مثل السماح بـ `READ_FILE` داخل `/srv/pub` فقط).
3. **`landlock_restrict_self`**: يفرض القواعد على الخيط الحالي وأبنائه بشكل غير قابل للتراجع.

- **التراجع التدريجي حسب إصدار ABI (`Best-Effort Fallback`) وتطوّر Landlock حتى Linux 7.2 (ديسمبر 2026):** يتطور Landlock عبر إصدارات متوافقة رجعيًا من `ABI::V1` (Linux 5.13) حتى `ABI::V10` (Linux 7.2). في الأنظمة المحمولة، نستعلم عن أعلى ABI مدعوم بتمرير العلم `LANDLOCK_CREATE_RULESET_VERSION`، ثم نُخفّض قناع الحقوق تلقائيًا إلى ما تدعمه نواة الخادم (مع تسجيل تحذير أو إيقاف التشغيل إن كانت السياسة الأمنية تفرض عزلًا صارمًا لا يقبل التنازل). نبقي `ABI::V5` في المثال التالي كخط أساس واسع الانتشار، ويوضح الجدول التطوّر الكامل حتى `ABI::V10`:

| إصدار Landlock ABI | نواة Linux | الإضافة الأمنية الجوهرية |
| --- | --- | --- |
| **`V1` – `V4`** | 5.13 – 6.7 | قيود نظام الملفات (`V1`)، نقل الملفات `REFER` (`V2`)، `TRUNCATE` (`V3`)، وقواعد شبكة TCP (`bind`/`connect` في `V4`) |
| **`V5`** *(مثال أدناه)* | 6.10 | تقييد عمليات `ioctl` على ملفات الأجهزة (**`IOCTL_DEV`**) |
| **`V6`** | 6.12 | عزل الاتصال بين العمليات (**IPC**: `ABSTRACT_UNIX_SOCKET` و`SIGNAL`) |
| **`V7`** | 6.15 | التحكّم الدقيق في تسجيل أحداث التدقيق (**Audit Event Logging**) |
| **`V8`** | 7.0 | العلم **`LANDLOCK_RESTRICT_SELF_TSYNC`** لمزامنة القواعد تلقائيًا عبر جميع خيوط العملية |
| **`V9`** | 7.1 | تقييد حلّ مقابس Unix (**`RESOLVE_UNIX`**) |
| **`V10`** | 7.2 | قواعد شبكة **UDP** (`bind` / `connect` / `send`) |

```rust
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
            // تراجع تدريجي (Best-Effort): نواة أقدم تدعم ABI أدنى؛ سجّل تحذيرًا أو ارفض إذا كانت السياسة صارمة
            eprintln!("warning: landlock partially enforced (older kernel ABI)");
            Ok(())
        }
        RulesetStatus::NotEnforced => Err("landlock disabled or unsupported by kernel".into()),
    }
}
```

### 2. هزيمة هجمات Symlink و TOCTOU عبر `openat2` + `RESOLVE_BENEATH` (`cap-std`)

فحص السلاسل النصية (`!path.contains("..")`) في فضاء المستخدم **غير كافٍ أمنيًا**؛ فإذا وُجد رابط رمزي (Symlink) داخل `/srv/pub/link -> /etc/passwd` أو قام مهاجم بتبديل مجلد برابط رمزي لحظة الفتح (TOCTOU)، يخترق المسار العزل. استدعاء **`openat2`** (Linux `>= 5.6`) مع العلم **`RESOLVE_BENEATH`** (ومكملاته `RESOLVE_NO_SYMLINKS` و `RESOLVE_NO_MAGICLINKS`) يفرض داخل طبقة VFS في النواة أن يظل **كل مكون من المسار** محصورًا أسفل واصف المجلد الأساسي (`dirfd`) — وهو بالضبط ما تغلّفه مكتبة **`cap-std::fs::Dir`** بواجهة Rust آمنة.

```rust,ignore
use std::io;
use std::path::Path;

fn open_confined(root: &Path, rel_path: &Path) -> io::Result<cap_std::fs::File> {
    // فتح المجلد الجذري بصلاحية محيطة صريحة مرة واحدة فقط عند التهيئة
    let dir = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
    // النواة تفرض داخل طبقة VFS عبر openat2(RESOLVE_BENEATH) بقاء المسار داخل `dir`
    // مع منع هروب الروابط الرمزية (Symlinks) وسباقات TOCTOU جذريًا
    dir.open(rel_path)
}
```

> **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية الكاملة في `#![no_std]` (`AuditArch` و`SeccompVerdict` و`eval_seccomp_filter` و`validate_landlock_rel_path`) في [`examples/level-10-nostd/src/sandbox.rs`](../examples/level-10-nostd/src/sandbox.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.
> **حدود `validate_landlock_rel_path`:** تقبل الدالة المسار النسبي `"pub/./a.txt"` (طبيعي تمامًا على Linux)، وتفترض بيئة **Linux فقط** (لذلك لا تفحص بادئات أقراص Windows مثل `C:` كما في تمارين `ex-01`/`ex-06`)، وهي **خط دفاع أول قبل `openat2(RESOLVE_BENEATH)` وليست بديلًا عنه** لأن الروابط الرمزية وسباقات TOCTOU لا تُحسم إلا داخل طبقة VFS في النواة.

> **مختبر بداية عملي (`Starter Lab`):** طبّق مرشّح `seccomp-bpf` (`eval_seccomp_filter` مع فحص `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق احتواء المسارات النسبية بأسلوب Landlock (`validate_landlock_rel_path`) في [`ex-10-nostd-mmio` (`sandbox.rs`)](../exercises/ex-10-nostd-mmio/src/sandbox.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### 3. معمارية فصل الامتيازات (**Privilege Separation** — نموذج OpenSSH)

> **تشبيه وحدوده:** فكّر في معمارية فصل الامتيازات كـ **صندوق بريد مقفل داخل غرفة معزولة**: المحلّل غير الموثوق (`Worker`) يعمل بلا صلاحيات ولا يستطيع فتح أي باب أو نافذة، بينما الحارس المميز (`Monitor`) يفتح له الملف المطلوب فقط ويمرّره عبر فتحة ضيّقة. **أين ينكسر التشبيه؟** في Unix، الحارس لا ينسخ محتوى الملف للغرفة بالضرورة، بل يمرّر **واصف الملف المفتوح نفسه (`OwnedFd`)** عبر النواة فلا يدفع كلفة نسخ إضافية ويبقي صلاحية `openat` محظورة كليًا على العامل!

في تصميم الإنتاج (مثل `sshd` و متصفح Chromium وخوادم الشبكة الصلبة):
1. تبدأ عملية **المراقب (`Monitor`)** صغيرة وبسيطة الكود (بلا محلّلات معقّدة)، وتنشئ قناة محلية عبر **`socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)`**.
2. تتفرّع عملية **العامل (`Worker`)** المسؤولة عن تحليل المدخلات غير الموثوقة (JSON، TLS، بروتوكولات ثنائية)، فتُسقِط صلاحياتها وتطبّق **`Landlock` + `seccomp-bpf`** بحيث لا يبقى لها سوى `read` و `write` و `recvmsg` و `exit_group`.
3. عندما يحتاج العامل إلى ملف محدد أو مقبس جديد، يرسل طلبًا منظمًا للمراقب؛ يتحقق المراقب من السياسة الأمنية ويفتح المورد عبر `cap-std`/`openat2` ثم يمرّر واصف الملف المفتوح عبر بيانات التحكم المساعدة **`SCM_RIGHTS`** (`sendmsg`/`recvmsg`). حتى لو اخترق المهاجم العامل بالكامل، لن يملك أي قدرة على استدعاء `openat` أو `socket` أو `execve`.

- **نظافة الواصفات عبر `execve()` (`O_CLOEXEC` / `SOCK_CLOEXEC` / `FD_CLOEXEC`):** أي واصف مفتوح دون علامة الإغلاق عند التنفيذ يتسرّب تلقائيًا إلى أي عملية ابن تُطلَق عبر **`execve()`**، مما قد يمنح عملية غير موثوقة وصولًا مباشرًا لمقبس المراقب أو ملف أسرار مفتوح! تضبط مكتبة Rust القياسية (`std`) العلم **`O_CLOEXEC`** افتراضيًا عند فتح الملفات والمقابس، لكن استدعاءات النظام الخام ونداءات **FFI** لا تفعّله تلقائيًا؛ لذا مرّر **`O_CLOEXEC`** لـ `openat`/`openat2` و **`SOCK_CLOEXEC`** لـ `socket`/`socketpair` (أو اضبط **`FD_CLOEXEC`** ذريًا عند الاستلام عبر `MSG_CMSG_CLOEXEC` في `recvmsg`).

## طبقات العزل الأمني في الأنظمة الإنتاجية (Defense in Depth)

| الطبقة | الآلية على Linux / BSD | ما الذي توقفه؟ |
| --- | --- | --- |
| **1. عزل الذاكرة (Language)** | Rust (`#![forbid(unsafe_code)]`) | تجاوز المخزن، Use-After-Free، سباقات البيانات |
| **2. تقييد الـ Syscalls** | **`seccomp-bpf`** (Linux) / `pledge` (OpenBSD) | يمنع المهاجم من استدعاء `execve` أو `socket` حتى لو وجد ثغرة منطقية |
| **3. تقييد نظام الملفات** | **Landlock LSM** / Namespaces / `cap-std` (`openat2`) | يمنع قراءة أي ملف خارج مجلد واحد محدد (`Path Traversal` و Symlink Escape مستحيلان!) |
| **4. فصل الامتيازات** | **Privilege Separation** (`Monitor` + `Worker` عبر `socketpair` + `SCM_RIGHTS`) | المحلّل (Parser) يعمل بلا صلاحيات ويتلقى واصفات محدودة فقط من المراقب |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا Allowlist (القائمة البيضاء) وليست Blocklist؟** نواة Linux تحتوي أكثر من 400 Syscall (مثل `io_uring`, `openat2`, `execveat`, `memfd_create`)؛ حظر `execve` وحدها يترك بدائل كثيرة. اسمح فقط بما تحتاجه العملية فعلًا (`read`, `write`, `futex`, `exit_group`) واقتل العملية (`KILL_PROCESS`) عند أي شيء آخر!
- **توقيت تطبيق العزل:** افتح ملفات الإعدادات والمقابس أولًا عند الإقلاع، ثم طبّق `Landlock` + `seccomp` **قبل قراءة أول بايت غير موثوق من الشبكة**، وتأكّد من تطبيقها على جميع خيوط Worker (أو عبر العلم `SECCOMP_FILTER_FLAG_TSYNC` لمزامنة جميع الخيوط).
- **متى يتوقف العزل عن الحماية؟** لا يحمي `seccomp` من ثغرات النواة نفسها في الـ Syscalls المسموحة (لذا قلّص القائمة للحد الأدنى)، كما لا يمنع تسريب البيانات الموجودة *بالفعل* في ذاكرة العملية عبر قناة الإخراج الشرعية (`write`) إن لم تعزل الأسرار في عملية `Monitor` منفصلة!

## خطأ شائع

> **الخطأ:** الاعتقاد بأن كتابة الخادم بلغة Rust يُغني عن العزل بـ `seccomp` و Landlock وحماية `cap-std`، أو كتابة مرشّح `seccomp` دون فحص `AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`.
> **التصحيح:** Rust تحمي من ثغرات الذاكرة، لكنها لا تمنع ثغرات المنطق (مثل Path Traversal أو SSRF) ولا ثغرات مكتبات C المربوطة عبر FFI؛ العزل متعدد الطبقات (**Defense in Depth**) مع التحقق الصارم من المعمارية إلزامي لمهندس الأمن الرئيسي.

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
الأفضل من الفحص النصي وحده هو ربط الفتح بواصف مجلد (`openat2` مع `RESOLVE_BENEATH` كما في `cap-std` / Landlock)، لأن الفحص النصي وحده قد يُخدع بالروابط الرمزية (Symlinks) أو سباقات TOCTOU بينما النواة تمنع الهروب جذريًا داخل VFS.

</details>

## تحدي

طبّق نمط **Typestate** حقيقيًا بنوعَين منفصلَين لإسقاط الصلاحيات بلا رجعة: `BootstrapPolicy` (يسمح بـ `OpenAt` و`Socket` و`Read` و`Write` و`Exit`) يملك دالة `drop_privileges(self) -> WorkerPolicy` تستهلك `self` وتعيد `WorkerPolicy` (يسمح بـ `Read` و`Write` و`Exit` فقط)، ثم أضف دالة `fn run_worker(policy: &WorkerPolicy)` بحيث يرفض المترجم تمرير `BootstrapPolicy` إلى كود العامل، واختبر الانتقال في `main`.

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
                allowed: &[Syscall::OpenAt, Syscall::Socket, Syscall::Read, Syscall::Write, Syscall::Exit],
            }
        }

        pub fn is_allowed(&self, s: Syscall) -> bool { self.allowed.contains(&s) }

        pub fn drop_privileges(self) -> WorkerPolicy {
            WorkerPolicy {
                allowed: &[Syscall::Read, Syscall::Write, Syscall::Exit],
            }
        }
    }

    impl WorkerPolicy {
        pub fn is_allowed(&self, s: Syscall) -> bool { self.allowed.contains(&s) }
    }
}

use sandbox::{BootstrapPolicy, Syscall, WorkerPolicy};

fn run_worker(policy: &WorkerPolicy) {
    assert!(!policy.is_allowed(Syscall::OpenAt));
    assert!(!policy.is_allowed(Syscall::Socket));
    assert!(policy.is_allowed(Syscall::Read));
    assert!(policy.is_allowed(Syscall::Write));
    assert!(policy.is_allowed(Syscall::Exit));
}

fn main() {
    let bootstrap = BootstrapPolicy::new();
    assert!(bootstrap.is_allowed(Syscall::OpenAt));
    assert!(bootstrap.is_allowed(Syscall::Socket));
    let worker = bootstrap.drop_privileges(); // انتقال Typestate أحادي الاتجاه
    // تمرير `bootstrap` إلى `run_worker` مستحيل: استُهلك (E0382) ونوعه مختلف (E0308)
    run_worker(&worker);
    println!("privileges dropped");
}
```

</details>

---

- أمان الذاكرة لا يغني عن العزل النظمي: اجمع Rust مع **Privilege Separation** (`socketpair` + `SCM_RIGHTS`) و **`seccomp-bpf`** (قائمة بيضاء + فحص `AUDIT_ARCH` + `KILL_PROCESS`) و **Landlock / `openat2` (`RESOLVE_BENEATH`)**.
- استخدم **`OwnedFd` / `BorrowedFd<'a>`** (I/O Safety) و **`rustix`** لمنع Double-Close و Use-After-Close وتفادي كلفة غلاف `libc`.
- لا تفحص المسارات النصية عبر `seccomp-bpf` بسبب ثغرة **TOCTOU**؛ اسقِط الصلاحيات بانتقال أحادي الاتجاه فور انتهاء التهيئة وقبل قراءة أول بايت غير موثوق.

**المصادر:** [Rust I/O Safety RFC (3128)](https://rust-lang.github.io/rfcs/3128-io-safety.html)، [`seccompiler`](https://docs.rs/seccompiler/) / [`cap-std`](https://docs.rs/cap-std/) / [`rustix`](https://docs.rs/rustix/)، [Linux Kernel Seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) و [Landlock Docs](https://docs.kernel.org/userspace-api/landlock.html) | **السابق:** [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md) | **التالي:** [10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](04-ebpf-kernel-observability-aya.md)
