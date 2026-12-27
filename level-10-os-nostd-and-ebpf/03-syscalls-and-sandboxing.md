# 10.3 استدعاءات النظام (`Syscalls`) وعزل العمليات (`Sandboxing`)

البرنامج في **فضاء المستخدم (`User-space` / `Ring 3`)** لا يملك أي وصول مباشر إلى القرص أو الشبكة أو العمليات الأخرى؛ كل تفاعل مع العالم الخارجي يعبر بوابة عتادية صارمة تُسمّى **استدعاء النظام (`Syscall`)** نحو **فضاء النواة (`Kernel-space` / `Ring 0`)**.

لتحقيق **مبدأ أقل صلاحية (`Least Privilege`)**، نحاصر العملية بآليتَين داخل نواة Linux: `seccomp-bpf` (مرشّح يقيّد استدعاءات النظام بقائمة بيضاء) و`Landlock` (وحدة أمان تحصر الوصول داخل مجلد محدد).

**خريطة الدرس:** قائمة بيضاء لاستدعاءات النظام ← ما هو استدعاء النظام ولماذا العزل الأمني ← أمان واصفات الملفات ← نمذجة سياسة العزل ← تقييد الاستدعاءات في النواة ← الاستدعاءات الآمنة وعزل نظام الملفات ← مقاومة الروابط الرمزية وفصل الامتيازات ← ملحق التحصين الإنتاجي.

## مثال عملي: قائمة بيضاء (`Default-Deny`) لاستدعاءات النظام

**المشكلة في جملة واحدة:** كيف تمنع عمليةً مخترَقة من تشغيل برنامج جديد أو فتح ملفات عشوائية؟

**تشبيه ملموس وحدوده:** تخيّل حارس بوابة يحمل ورقة مختومة فيها اسمان فقط مسموح لهما بالدخول؛ أي اسم غير مكتوب في الورقة يُرفض تلقائيًا (**`Default-Deny`**). **أين ينكسر التشبيه؟** هنا نحفظ القائمة ثابتةً داخل قسم **`.rodata`** (قسم الثوابت للقراءة فقط في الثنائي)، بينما تفرضها نواة Linux فعليًا عند تفعيل `seccomp-bpf` و`Landlock` قبل تنفيذ أي استدعاء.

لنشغّل جوهر فكرة القائمة البيضاء في 9 أسطر تسمح بالقراءة والكتابة وترفض تشغيل البرامج (`Execve`):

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

**شرح خطوة بخطوة:**
1. يحفظ الثابت `ALLOWED` في `.rodata` الاستدعاءين المسموحين فقط (`Read` و`Write`).
2. تتحقّق `ALLOWED.contains(...)` من كل طلب؛ فيمرّ `Read` (`true`) ويُرفض `Execve` (`false`) افتراضيًا.

---

## 1. ما هو استدعاء النظام (`Syscall`) ولماذا نحتاج العزل الأمني؟

**المشكلة في جملة واحدة:** لماذا لا يكفي أمان الذاكرة في Rust وحدها لحماية خادم شبكي من الاستغلال؟

**تشبيه ملموس وحدوده:** أمان الذاكرة في Rust كجدران فولاذية تمنع كسر الحائط، لكنه لا يمنع موظفًا مخدوعًا من تسليم `/etc/shadow` بسبب ثغرة منطقية مثل **اجتياز المسار (`Path Traversal`)** عبر `../`، أو ثغرة في مكتبة C مربوطة عبر واجهة الدوال الأجنبية (**`FFI`**) قد تشغّل قشرة أوامر عبر `execve`.

**أين ينكسر التشبيه؟** يقسم المعالج الصلاحيات عتاديًا بين حلقة المستخدم غير الموثوقة (`Ring 3` على `x86_64` أو `EL0` على `ARM64`) وحلقة النواة (`Ring 0` / `EL1`)، فيفرض **العزل الأمني (`Sandboxing`)** داخل النواة نفسها.

عندما يطلب برنامجك قراءة ملف، ينفّذ تعليمة عبور عتادية إلى النواة وتعود إما بالنتيجة أو برمز خطأ سالب (`-errno`).

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`10.3` — المرجع الأساسي):** يمتلك `seccomp-bpf` و`Landlock` (مع `OwnedFd`/`BorrowedFd` و`rustix` و`openat2`/`cap-std` وفصل الامتيازات).
- **عزل الحاويات و`io_uring`:** يمتلك [11.4 داخليات Linux المتقدمة](../level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md) `io_uring` و`Namespaces` الثمانية و`pivot_root` و`Cgroups v2` و`Capabilities`.

---

## 2. أمان واصفات الملفات (`I/O Safety`: `OwnedFd` و `BorrowedFd` و `AsFd`)

**المشكلة في جملة واحدة:** يمثّل Unix كل ملف مفتوح برقم صحيح **`RawFd` (`i32`)**؛ فتمريره خامًا يسمح بإغلاقه مرتين (**`Double-Close`**) أو استخدامه بعد إغلاقه (**`Use-After-Close`**) فيُغلق بالخطأ ملفًا جديدًا أعادت النواة تخصيص الرقم نفسه له في خيط آخر!

**تشبيه ملموس وحدوده:** الرقم الخام `RawFd` كرقم تذكرة غرفة فندق مكتوب على ورقة يمكن نسخها؛ إذا سلّم شخص التذكرة وسكنها نزيل جديد ثم جاء شخص آخر بالنسخة نفسها، فتح غرفة النزيل الجديد! أما **`OwnedFd`** فمفتاح وحيد غير قابل للنسخ (`!Copy`) يُسلَّم مرة واحدة تلقائيًا عند `Drop`. **أين ينكسر التشبيه؟** تتيح **`BorrowedFd<'a>`** إعارة المفتاح مؤقتًا بعمر مقيّد `'a`، وتوحّد سمة **`AsFd`** الدوال الآمنة في `rustix` و`landlock`.

في المثال التالي نحصل على واصف مملوك **`OwnedFd`** من ملف مفتوح، ثم نُعيره عبر **`AsFd::as_fd()`** كـ **`BorrowedFd<'_>`** إلى دالة فحص دون نقل الملكية أو إغلاقه مبكرًا:

```rust
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

fn is_valid_fd(fd: BorrowedFd<'_>) -> bool {
    fd.as_raw_fd() >= 0
}

let owned: OwnedFd = File::open("/dev/null").expect("/dev/null").into();
println!("fd valid = {}", is_valid_fd(owned.as_fd()));
// fd valid = true
```

**شرح خطوة بخطوة:**
1. يحوّل `.into()` الملف المفتوح إلى `OwnedFd` يملك الواصف حصريًا ويغلقه تلقائيًا عند خروجه من النطاق.
2. تُنتج `owned.as_fd()` (من سمة `AsFd`) إعارة مؤقتة `BorrowedFd<'_>` لا تتجاوز عمر `owned`، فتفحصها `is_valid_fd` بأمان تام بلا `unsafe`.

### خطأ قريب (Near-Miss)

لأن `OwnedFd` يفرض ملكية حصرية غير قابلة للنسخ (`!Copy`) بموجب معيار **أمان الإدخال/الإخراج (`I/O Safety` — RFC 3128)**، يوقف المترجم محاولة إغلاق الواصف مرتين قبل التشغيل:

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

## 3. نمذجة سياسة العزل الصارمة (`SandboxPolicy`)

**المشكلة في جملة واحدة:** بعد انتهاء تهيئة الخادم (قراءة الإعدادات وفتح المقابس)، كيف نُحكم إغلاق العامل بحيث يُرفض أي طلب لفتح ملف أو شبكة أو تشغيل **قشرة أوامر (`Shell`)** (لمنع **تنفيذ الشيفرة عن بُعد — `RCE`** عبر إشارة الحظر **`SIGSYS`**)؟

**تشبيه ملموس وحدوده:** تخيّل مطبخًا يُقفَل باب مخزنه بعد إخراج المكونات اللازمة للطبخة؛ فلا يستطيع الطاهي طلب مكونات جديدة أو فتح الباب الخارجي أثناء العمل. **أين ينكسر التشبيه؟** نحاكي السياسة هنا بهيكل `SandboxPolicy` ساكن في `.rodata` بصفر تخصيص، ثم نربطه بـ `seccomp-bpf` الحقيقي في القسم التالي.

### أ) تعريف `SandboxPolicy` وقائمة `WORKER_STRICT`

نحصر العامل في ثلاثة استدعاءات فقط (`Read` و`Write` و`Exit`) ونرفض كل ما سواها صراحةً:

```rust
#![no_std]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syscall { Read, Write, Exit, OpenAt, Execve, Socket }
pub struct SandboxPolicy { allowed: &'static [Syscall] }
impl SandboxPolicy {
    pub const WORKER_STRICT: Self = Self {
        allowed: &[Syscall::Read, Syscall::Write, Syscall::Exit],
    };
    pub fn check(&self, call: Syscall) -> Result<(), &'static str> {
        if self.allowed.contains(&call) { Ok(()) }
        else { Err("EPERM / SIGSYS: استدعاء محظور بسياسة العزل") }
    }
}
```

**شرح خطوة بخطوة:**
1. يحجز الثابت `WORKER_STRICT` القائمة البيضاء داخل `.rodata` بصفر تخصيص كومة.
2. تُعيد `check` النتيجة `Ok(())` للاستدعاءات المسموحة فقط، وترفض أي استدعاء آخر برسالة حظر واضحة.

### ب) اختبار حظر `OpenAt` و`Execve` و`Socket` عبر `SandboxPolicy::WORKER_STRICT`

نختبر سياسة `SandboxPolicy::WORKER_STRICT` من القسم 3.أ مباشرةً للتحقّق من تمرير `Read` ورفض تشغيل قشرة أوامر (`Execve`) وفتح الملفات (`OpenAt`) والمقابس (`Socket`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Syscall { Read, Write, Exit, OpenAt, Execve, Socket }
struct SandboxPolicy { allowed: &'static [Syscall] }
impl SandboxPolicy {
    const WORKER_STRICT: Self = Self { allowed: &[Syscall::Read, Syscall::Write, Syscall::Exit] };
    fn check(&self, call: Syscall) -> Result<(), &'static str> {
        if self.allowed.contains(&call) { Ok(()) } else { Err("EPERM / SIGSYS") }
    }
}
let p = SandboxPolicy::WORKER_STRICT;
assert!(p.check(Syscall::Read).is_ok());
assert!(p.check(Syscall::OpenAt).is_err() && p.check(Syscall::Socket).is_err());
assert!(p.check(Syscall::Execve).is_err()); // يمنع تشغيل قشرة أوامر (Shell) — RCE محظور
println!("Read={:?} | Execve={:?}", p.check(Syscall::Read), p.check(Syscall::Execve));
// Read=Ok(()) | Execve=Err("EPERM / SIGSYS")
```

**شرح خطوة بخطوة:**
1. يستدعي الاختبار `SandboxPolicy::WORKER_STRICT.check(...)` مباشرةً فيؤكّد السماح بـ `Read` وحظر `OpenAt` و`Socket` و`Execve`.
2. يطبع البرنامج النتيجة النهائية مبينًا قبول القراءة ورفض التشغيل بـ `EPERM / SIGSYS`.

---

## 4. أساسيات `seccomp-bpf`: تقييد استدعاءات النظام في النواة

**المشكلة في جملة واحدة:** كيف تفرض القائمة البيضاء داخل نواة Linux نفسها بحيث لا يمكن للعملية أو أبنائها تخفيفها أبدًا؟

**تشبيه ملموس وحدوده:** تفعيل `seccomp-bpf` كإغلاق قفل أحادي الاتجاه داخل النواة: بمجرد غلقه لا توجد أداة لفتحه مجددًا، ويُورَّث القفل تلقائيًا لكل عملية ابن (`fork`/`clone`/`execve`).

**أين ينكسر التشبيه؟** لحماية البرامج المميزة ذات بتّات رفع الامتياز (**`SUID`/`SGID`** مثل `sudo`)، تشترط النواة للعمليات غير المميزة تفعيل **`PR_SET_NO_NEW_PRIVS`** أولًا قبل تحميل المرشّح (**`cBPF`** — مرشّح حزم بيركلي الكلاسيكي Classic Berkeley Packet Filter، وهو برنامج بايت-كود مصغّر تنفّذه النواة) الذي يفحص البنية **`struct seccomp_data`** (`nr`، `arch`، `instruction_pointer`، `args[6]`).

تتيح النواة أربعة إجراءات عند مطابقة قاعدة في `seccomp-bpf` (بما فيها التعامل مع استدعاءات مكتبة C القياسية **`glibc`**):

| الإجراء (`Return Action`) | سلوك النواة الفوري | الاستخدام الهندسي الموصى به |
| --- | --- | --- |
| **`SECCOMP_RET_KILL_PROCESS`** | يقتل **مجموعة الخيوط كاملةً** فورًا دون تشغيل أي معالج إشارة | **الخيار الافتراضي في الإنتاج**؛ يضمن عدم بقاء خيوط شقيقة حيّة بعد الاختراق |
| **`SECCOMP_RET_ERRNO \| err`** | يرفض الاستدعاء ويعيد رمز خطأ (مثل `EPERM` أو `ENOSYS`) للتطبيق | استدعاءات اختيارية في `std`/`glibc` (مثل `statx` أو `rseq`) لها مسار بديل آمن |
| **`SECCOMP_RET_TRAP`** | يرسل إشارة **`SIGSYS`** للخيط المخالف مع معلومات السياق (`siginfo_t`) | التصحيح/الاختبار فقط؛ **لا تستخدمه كعزل وحيد** لأن المهاجم قد يعبث بمعالج الإشارة |
| **`SECCOMP_RET_LOG`** | يسمح بالتنفيذ ويسجّل الحدث في سجل التدقيق (`auditd`/`dmesg`) | مرحلة الاكتشاف (`Dry-Run`) قبل فرض `KILL_PROCESS` في الإنتاج |

تُنشئ الدالة التالية مرشّح `seccomp-bpf` عبر حزمة **`seccompiler`** مع التحقّق التلقائي من المعمارية (`TargetArch::x86_64`) وقتل العملية افتراضيًا:

```rust
// [خارجي: يتطلب هدف Linux + حزمة `seccompiler`]
use std::collections::BTreeMap;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

fn lock_down_worker() -> Result<(), Box<dyn std::error::Error>> {
    // قائمة بيضاء توضيحية على x86_64: read(0), write(1), exit_group(231) فقط
    let rules = BTreeMap::from([(0, vec![]), (1, vec![]), (231, vec![])]);
    let filter: BpfProgram = SeccompFilter::new(
        rules, SeccompAction::KillProcess, SeccompAction::Allow, TargetArch::x86_64,
    )?.try_into()?;
    // في البيئات متعددة الخيوط (مثل Tokio) استخدم `apply_filter_all_threads(&filter)?`
    seccompiler::apply_filter(&filter)?;
    Ok(())
}
```

**شرح خطوة بخطوة:**
1. يبني `SeccompFilter::new` برنامج `cBPF` يقتل العملية افتراضيًا (`KillProcess`) ويسمح فقط بـ `0` و`1` و`231` على `x86_64`.
2. في البرامج متعددة الخيوط (مثل Tokio)، استخدم `apply_filter_all_threads` لتمرير علم **`SECCOMP_FILTER_FLAG_TSYNC`** ومزامنة المرشّح عبر جميع الخيوط ذرّيًا.
3. في ثنائيات الإنتاج تحتاج `glibc`/`std` استدعاءات إضافية (`brk`/`mmap`/`futex`/`rt_sigreturn`)؛ استخرجها بـ `strace -f` واختبرها بـ `SECCOMP_RET_LOG` قبل `KILL_PROCESS`.

---

## 5. استدعاءات النظام الآمنة عبر `rustix` ومعالجة `EINTR` والكتابة الجزئية

**المشكلة في جملة واحدة:** بعد تفعيل العزل، كيف تستدعي `write` بواصفات آمنة (`impl AsFd`) دون غلاف `libc` غير الآمن مع معالجة انقطاع الإشارات (**`EINTR`**) والكتابة الجزئية (**`Short Write`**)؟

**تشبيه ملموس وحدوده:** تخيّل ضخّ ماء عبر أنبوب ضيق: قد يتوقّف الصنبور مؤقتًا لمرور إنذار (`EINTR`) فتعيد المحاولة عبر **`retry_on_intr`**، وقد يقبل الأنبوب جزءًا فقط من الدفعة (`Short Write`) فتواصل ضخّ الباقي حتى يفرغ المخزن. **أين ينكسر التشبيه؟** إذا أعاد `write` القيمة `0` (إغلاق الأنبوب)، نخرج فورًا بخطأ `Errno::IO` بدل الدوران إلى الأبد.

توفّر حزمة **`rustix`** واجهة Rust نقية وآمنة فوق `impl AsFd`:

```rust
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
fn announce_sandbox() -> Result<(), Errno> { write_all(stdout(), b"sandboxed\n") }
```

**شرح خطوة بخطوة:**
1. تعيد `retry_on_intr` المحاولة تلقائيًا عند وصول خطأ `EINTR` من النواة.
2. تُقدّم `buf = &buf[n..]` الشريحة بمقدار البايتات المكتوبة فعلًا، وتقطع الحلقة بخطأ `Errno::IO` عند العودة بـ `0`.

---

## 6. عزل نظام الملفات: وحدة الأمان `Landlock LSM`

**المشكلة في جملة واحدة:** لا يستطيع `seccomp-bpf` فحص مسارات الملفات النصية بأمان؛ فكيف تحصر العملية داخل مجلد واحد فقط داخل النواة؟

**تشبيه ملموس وحدوده:** تخيّل مفتاحًا إلكترونيًا يفتح أبواب جناح واحد فقط في المبنى دون غيره؛ حتى لو عرف العامل اسم مكتب المدير (`/etc/shadow`)، تمنعه البوابة الأمنية داخل طبقة نظام الملفات الافتراضي (**`VFS`**) عبر وحدة أمان Linux (**`LSM`**).

**أين ينكسر التشبيه؟** لا تتطلب `Landlock` صلاحيات `root`، وتُطبَّق عبر 3 استدعاءات نظام (`landlock_create_ruleset`، `landlock_add_rule`، `landlock_restrict_self`).

قبل المخطط، تذكّر ثلاثة مصطلحات سريعة: `AUDIT_ARCH` (معرّف المعمارية داخل `seccomp_data.arch`)، و`dirfd` (واصف ملف مفتوح لمجلد جذري)، و`EXDEV` (خطأ من النواة عند محاولة المسار عبور حدود المجلد المسموح):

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

تقيّد الدالة التالية العملية بالقراءة داخل مجلد `pub_dir` فقط عبر حزمة **`landlock`** (منذ Linux 5.13)، مع تحديد إصدار الواجهة الثنائية للنواة (`ABI::V5`):

```rust
// [خارجي: يتطلب هدف Linux >= 5.13 + حزمة `landlock`]
use landlock::{Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, ABI};

fn confine_fs_with_landlock(pub_dir: &str) -> Result<(), Box<dyn std::error::Error>> {
    let abi = ABI::V5;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?.create()?
        .add_rule(PathBeneath::new(PathFd::new(pub_dir)?, AccessFs::from_read(abi)))?
        .restrict_self()?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err("landlock disabled or unsupported by kernel".into());
    }
    Ok(())
}
```

**شرح خطوة بخطوة:**
1. يحدّد `handle_access(AccessFs::from_all(abi))` الحقوق الخاضعة للرقابة (`handled_access_fs`) ثم يضيف `add_rule` صلاحية القراءة فقط لمجلد `pub_dir`.
2. يفرض `restrict_self()` القواعد بلا تراجع؛ وإذا أعاد `NotEnforced` نُوقف التشغيل صراحةً بدل المتابعة بلا عزل (بينما يقبل `PartiallyEnforced` التراجع التدريجي على أنوية أقدم).

---

## 7. هزيمة الروابط الرمزية وسباقات `TOCTOU` عبر `openat2` و `cap-std`

**المشكلة في جملة واحدة:** فحص المسار النصي في فضاء المستخدم (`!path.contains("..")`) لا يمنع رابطًا رمزيًا (`Symlink`) يشير إلى `/etc/passwd` ولا تبديل المجلد بين الفحص والفتح (**`TOCTOU`** — Time-of-Check to Time-of-Use)؛ كيف نغلق الثغرة داخل النواة؟

**تشبيه ملموس وحدوده:** بدل فحص خريطة ورقية ثم المشي مغمض العينين، تُسند المرافقة إلى حارس داخل المبنى (`VFS`) يرفض كل خطوة تخرج عن حدود الجناح. **أين ينكسر التشبيه؟** استدعاء **`openat2`** مع **`RESOLVE_BENEATH`** يفحص كل مكوّن مسار ورابط رمزي ذرّيًا تحت `dirfd` ويرفض أي هروب بـ `EXDEV`.

تغلّف حزمة **`cap-std::fs::Dir`** استدعاء `openat2(RESOLVE_BENEATH)` بواجهة Rust آمنة:

```rust
// [خارجي: يتطلب حزمة cap-std]
use std::io;
use std::path::Path;

fn open_confined(root: &Path, rel_path: &Path) -> io::Result<cap_std::fs::File> {
    // فتح المجلد الجذري بصلاحية الوصول المفتوحة للعملية مرة واحدة فقط عند التهيئة
    let dir = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
    // النواة تفرض داخل VFS عبر openat2(RESOLVE_BENEATH) بقاء المسار داخل `dir`
    dir.open(rel_path)
}
```

**شرح خطوة بخطوة:**
1. يفتح `open_ambient_dir` مقبض المجلد الجذري مرة واحدة فقط عند الإقلاع.
2. يتحقّق `dir.open(rel_path)` داخل `VFS` في النواة أن المسار وجميع روابطه الرمزية تبقى داخل `dir`.

> **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية الكاملة في `#![no_std]` (`AuditArch` و`SeccompVerdict` و`eval_seccomp_filter` و`validate_landlock_rel_path`) في [`examples/level-10-nostd/src/sandbox.rs`](../examples/level-10-nostd/src/sandbox.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `eval_seccomp_filter` (فحص `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق `validate_landlock_rel_path` في [`ex-10-nostd-mmio` (`sandbox.rs`)](../exercises/ex-10-nostd-mmio/src/sandbox.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

---

## 8. معمارية فصل الامتيازات (`Privilege Separation` — نموذج OpenSSH)

**المشكلة في جملة واحدة:** كيف يحلّل العامل مدخلات الشبكة الخطرة مع حاجته أحيانًا لملف مفتوح، دون منحه صلاحية `openat` أو وصولًا إلى أسرار الخادم؟

**تشبيه ملموس وحدوده:** فصل الامتيازات كصندوق بريد مقفل داخل غرفة معزولة: يعمل العامل (`Worker`) بلا صلاحيات، بينما يفتح الحارس (`Monitor`) الملف المطلوب ويمرّره عبر فتحة ضيّقة. **أين ينكسر التشبيه؟** في Unix لا ينسخ الحارس محتوى الملف، بل يمرّر **واصف الملف المفتوح (`OwnedFd`)** عبر النواة بلا نسخ إضافي وتبقى `openat` محظورة كليًا على العامل.

في تصميم الإنتاج (مثل `sshd` وChromium):
1. تنشئ عملية **المراقب (`Monitor`)** قناة محلية عبر `socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)` (حيث يغلق العلم **`SOCK_CLOEXEC`** المقبس تلقائيًا عند استدعاء `execve` لمنع تسريبه لأي عملية لاحقة).
2. تتفرّع عملية **العامل (`Worker`)** وتسقط صلاحياتها عبر `Landlock` + `seccomp-bpf` فلا يبقى لها سوى `read`/`write`/`recvmsg`/`exit_group`.
3. عند الحاجة لملف، يطلبه العامل من المراقب الذي يتحقق من السياسة ويفتحه عبر `cap-std`/`openat2` ثم يمرّر الواصف عبر **`SCM_RIGHTS`** (`sendmsg`/`recvmsg`).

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
> **التصحيح:** Rust تحمي من ثغرات الذاكرة، لكنها لا تمنع ثغرات المنطق (مثل `Path Traversal` أو **تزوير الطلبات من جهة الخادم `SSRF`**) ولا ثغرات مكتبات C المربوطة عبر `FFI`؛ العزل متعدد الطبقات مع التحقق الصارم من المعمارية إلزامي لمهندس الأمن الرئيسي.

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

لضمان استحالة استخدام صلاحيات الإقلاع بعد التحوّل إلى عامل معزول، طبّق نمط **`Typestate`** بانتقال أحادي الاتجاه يستهلك الملكية بالقيمة (`self`) داخل وحدة مغلّفة **`mod sandbox`** تحوي نوعَين بحقول خاصة: `BootstrapPolicy` (يسمح بـ `OpenAt` و`Socket` و`Read` و`Write` و`Exit`) و`WorkerPolicy` (يسمح بـ `Read` و`Write` و`Exit` فقط) بحيث يستحيل على المستدعي تزوير `WorkerPolicy` مباشرةً من الخارج.

أضف دالة `drop_privileges(self) -> WorkerPolicy` ودالة `fn run_worker(policy: &WorkerPolicy)` بحيث يرفض المترجم تمرير `BootstrapPolicy` إليها، ثم اختبر الانتقال مباشرةً.

<details>
<summary>الحل المقترح</summary>

```rust
mod sandbox {
    #[derive(Clone, Copy, PartialEq)] pub enum Syscall { Read, Write, Exit, OpenAt, Socket }
    use Syscall::*;
    const BOOTSTRAP_ALLOWLIST: &[Syscall] = &[OpenAt, Socket, Read, Write, Exit];
    const WORKER_ALLOWLIST: &[Syscall] = &[Read, Write, Exit];
    pub struct BootstrapPolicy { _allowed: &'static [Syscall] }
    pub struct WorkerPolicy(&'static [Syscall]);
    impl BootstrapPolicy {
        pub fn new() -> Self { Self { _allowed: BOOTSTRAP_ALLOWLIST } }
        pub fn drop_privileges(self) -> WorkerPolicy { WorkerPolicy(WORKER_ALLOWLIST) }
    }
    impl WorkerPolicy { pub fn is_allowed(&self, s: Syscall) -> bool { self.0.contains(&s) } }
}
fn run_worker(p: &sandbox::WorkerPolicy) { assert!(p.is_allowed(sandbox::Syscall::Read)); }
run_worker(&sandbox::BootstrapPolicy::new().drop_privileges());
```

**شرح خطوةً بخطوة:**
1. تستهلك `drop_privileges(self)` كائن `BootstrapPolicy` بالقيمة وتُعيد `WorkerPolicy` ذي الحقل الخاص داخل `mod sandbox`.
2. يمنع المترجم تمرير صلاحيات الإقلاع إلى `run_worker` فتتحقّق `assert!` من بقاء `Read` ورفض `OpenAt`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

### 1. داخليات العبور العتادي للاستدعاء (`MSR_LSTAR`، `swapgs`، `KPTI`، `vDSO`، و`rustix`)

عند تنفيذ تعليمة العبور العتادي (`syscall` على `x86_64` أو `svc #0` على `ARM64`)، يحفظ المعالج عنوان العودة وحالة الأعلام (`RIP`/`RFLAGS` في `rcx`/`r11` على `x86_64`)، ويرفع الامتياز إلى `Ring 0`، ويقفز إلى نقطة دخول النواة المسجّلة في سجل **`MSR_LSTAR`**، حيث تبدّل النواة مكدّس المستخدم بمكدّس النواة الخاص بالخيط عبر تعليمة **`swapgs`**.

ومع تفعيل عزل جدول صفحات النواة (**`KPTI`**) ضد ثغرة **Meltdown**، يضيف العبور كلفة تبديل سجل جدول الصفحات **`CR3`** وتفريغ جزئي لذاكرة الترجمة السريعة (**`TLB`**) بما يعادل مئات الدورات.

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

أولًا، نعرّف أنواع المعمارية وإجراء المرشّح ودالة فحص السياسة `check_aarch64_policy` التي تتحقّق من `CpuArch::AArch64` قبل النظر إلى رقم الاستدعاء:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)] enum CpuArch { AArch64, Arm32Compat }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] enum FilterAction { Allow, Errno(i32), KillProcess }
fn check_aarch64_policy(arch: CpuArch, nr: u32) -> FilterAction {
    if arch != CpuArch::AArch64 { return FilterAction::KillProcess; }
    match nr {
        63 | 64 | 94 | 278 => FilterAction::Allow, // read, write, exit_group, getrandom
        435 => FilterAction::Errno(38),            // clone3 -> ENOSYS للتراجع الآمن
        _ => FilterAction::KillProcess,
    }
}
assert_eq!(check_aarch64_policy(CpuArch::AArch64, 64), FilterAction::Allow);
assert_eq!(check_aarch64_policy(CpuArch::Arm32Compat, 64), FilterAction::KillProcess);
```

**شرح خطوةً بخطوة:**
1. يرفض الشرط الأول أي استدعاء لا يحمل المعمارية `CpuArch::AArch64` بإنهاء العملية فورًا (`KillProcess`) قبل فحص الرقم `nr`.
2. تسمح القائمة البيضاء بالاستدعاءات المصرح بها فقط، وتُرجع `ENOSYS` (`38`) لـ `clone3` كي تتراجع المكتبة بأمان دون كسر العملية.
3. نتحقّق في الخطوة التالية من سقوط محاولات التجاوز التوافقي (`Arm32Compat`) واستدعاء `execve`.

ثانيًا، نختبر حالات الرفض الإلزامي (استدعاء `write` عبر واجهة 32-بت التوافقية، واستدعاء `execve` ذي الرقم `221`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuArch { AArch64, Arm32Compat }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterAction { Allow, KillProcess }

fn check_arch_and_nr(arch: CpuArch, nr: u32) -> FilterAction {
    if arch == CpuArch::AArch64 && matches!(nr, 63 | 64 | 94 | 278) {
        FilterAction::Allow
    } else {
        FilterAction::KillProcess
    }
}
assert_eq!(check_arch_and_nr(CpuArch::Arm32Compat, 64), FilterAction::KillProcess);
assert_eq!(check_arch_and_nr(CpuArch::AArch64, 221), FilterAction::KillProcess);
println!("aarch64 seccomp arch+allowlist guard verified");
// aarch64 seccomp arch+allowlist guard verified
```

**شرح خطوةً بخطوة:**
1. يرفض الاختبار الأول استدعاء الرقم `64` عندما يأتي عبر `Arm32Compat` لأن فحص المعمارية يسبق فحص الرقم.
2. يرفض الاختبار الثاني استدعاء `execve` (`221`) بسياسة المنع الافتراضي (`Default-Deny`) رغم صحة المعمارية.
3. يطبع البرنامج رسالة التحقّق فور نجاح القاعدتين معًا.

### 3. حدود `seccomp-bpf` ضد `TOCTOU` (`USER_NOTIF`) وتحصين المسارات النسبية

- **لماذا يفشل فحص المسارات عبر `SECCOMP_RET_USER_NOTIF`؟** بنية `seccomp_data` تحوي قيم السجلات الخام فقط؛ وحتى لو قرأ مراقب خارجي المسار من ذاكرة العملية عبر `USER_NOTIF` ثم سمح بالاستدعاء، يستطيع خيط ثانٍ داخل العملية المخترَقة تبديل النص من `"/srv/pub/ok.txt"` إلى `"/etc/shadow"` قبل أن تنسخه النواة عبر `copy_from_user` (**ثغرة `TOCTOU`**). القاعدة الذهبية: `seccomp` لنوع الاستدعاء والوسائط العددية، و`Landlock`/`openat2` للمسارات داخل النواة.
- **عقد `validate_landlock_rel_path` المحصَّن:** يرفض المدقّق في `examples/level-10-nostd/src/sandbox.rs` المسار الفارغ وبايتات `NUL` (`\0`) والمسارات المطلقة و`..` و`\` ومحارف التحكّم (`char::is_control()` و`U+0085`) وفواصل الأسطر (`U+2028`/`U+2029`) ومحارف عكس الاتجاه البصري (**Bidi**: `U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E` و`U+2066..=U+2069`) كخط دفاع أول على Linux قبل `openat2(RESOLVE_BENEATH)` لا بديلًا عنه.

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

- **نظافة الواصفات عبر `execve()` (`O_CLOEXEC` / `SOCK_CLOEXEC` / `FD_CLOEXEC`):** أي واصف مفتوح دون علامة الإغلاق عند التنفيذ يتسرّب تلقائيًا إلى أي عملية ابن تُطلَق عبر `execve()`. تضبط `std` العلم `O_CLOEXEC` افتراضيًا، لكن استدعاءات النظام الخام ونداءات `FFI` لا تفعّله؛ لذا مرّر `O_CLOEXEC` لـ `openat`/`openat2` و`SOCK_CLOEXEC` لـ `socket`/`socketpair` واضبط `FD_CLOEXEC` ذرّيًا عند الاستلام عبر `MSG_CMSG_CLOEXEC` في `recvmsg`.
- **مخازن المكدّس تحت `#![no_std]`:** تعتمد حزمة `level-10-nostd` على [`examples/stack-buf-primitives/src/lib.rs`](../examples/stack-buf-primitives/src/lib.rs) لتوفير مخازن المكدّس المحدودة دون كومة.
- **عدّاد التخصيص والاختبارات الحتمية:** تستخدم الحزمة في `[dev-dependencies]` كلًا من [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`AllocDelta`) و[`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`SplitMix64`) لإثبات انعدام التخصيص.

---

- أمان الذاكرة لا يغني عن العزل النظمي: اجمع Rust مع **Privilege Separation** (`socketpair` + `SCM_RIGHTS`) و`seccomp-bpf` (قائمة بيضاء + فحص `AUDIT_ARCH` + `KILL_PROCESS`) و`Landlock` / `openat2` (`RESOLVE_BENEATH`).
- استخدم `OwnedFd` / `BorrowedFd<'a>` (I/O Safety) و`rustix` لمنع `Double-Close` و`Use-After-Close` وتفادي كلفة غلاف `libc`.
- لا تفحص المسارات النصية عبر `seccomp-bpf` بسبب ثغرة **`TOCTOU`**؛ اسقِط الصلاحيات بانتقال أحادي الاتجاه فور انتهاء التهيئة وقبل قراءة أول بايت غير موثوق.

**المصادر:** [Rust I/O Safety RFC (3128)](https://rust-lang.github.io/rfcs/3128-io-safety.html)، [`seccompiler`](https://docs.rs/seccompiler/) / [`cap-std`](https://docs.rs/cap-std/) / [`rustix`](https://docs.rs/rustix/)، [Linux Kernel Seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) و [Landlock Docs](https://docs.kernel.org/userspace-api/landlock.html) | **السابق:** [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md) | **التالي:** [10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](04-ebpf-kernel-observability-aya.md) | **الدليل:** [دليل المستوى](./README.md)
