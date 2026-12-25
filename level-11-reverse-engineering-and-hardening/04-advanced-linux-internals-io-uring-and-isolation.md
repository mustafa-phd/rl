# 11.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)

للوصول إلى أعلى إنتاجية إدخال/إخراج في Linux مع أقصى عزل للعمليات، يجمع مهندس النظم بين **`io_uring`** — واجهة إدخال/إخراج غير متزامنة حديثة تعمل عبر حلقتَي ذاكرة مشتركة مع النواة — وبين **عزل الحاويات متعدد الطبقات** عبر **`Namespaces`** (عزل الرؤية) و **`Cgroups v2`** (سقوف الموارد) وإسقاط الصلاحيات فوق **`seccomp`/`Landlock`**.

**خريطة الدرس:** برنامج عملي لنقل ملكية مخزن `io_uring` ← حلقتا `SQ`/`CQ` ونموذج `Proactor` مقابل `Reactor` ← لماذا `Future::drop` يسبّب `UAF` وكيف تحلّها `tokio-uring`؟ ← مساحات الأسماء الثمانية و`pivot_root` ← سقوف `Cgroups v2` والتراجع الذرّي ← مثال عملي وخطأ `E0505` ← ملحق التحصين المتقدّم للإنتاج (`Fixed Buffers`، `SQPOLL`، أوامر `unshare`/`Cgroups v2`، وزائر `serde` التدفّقي `BoundedSyscallSet`).

## برنامجك الأول: نقل ملكية المخزن في `io_uring`

في `io_uring`، تكتب النواة البيانات في مخزنك بالخلفية بعد عودة الخيط؛ لذلك لا نمرّر مرجعًا مستعارًا `&mut [u8]`، بل ننقل ملكية `Vec<u8>` كاملًا إلى العملية ثم نستعيده مع عدد البايتات عند الإتمام. لنشغّل هذه الفكرة الأساسية في 10 أسطر:

```rust
fn simulate_read_at(mut buf: Vec<u8>, payload: &[u8]) -> (usize, Vec<u8>) {
    let n = payload.len().min(buf.len());
    buf[..n].copy_from_slice(&payload[..n]);
    (n, buf) // استعادة ملكية المخزن نفسه بعد إتمام النواة للعملية
}

let buf = vec![0u8; 8];
let (n, buf) = simulate_read_at(buf, b"uring");
println!("read={n} bytes | data={:?}", std::str::from_utf8(&buf[..n]).unwrap());
// read=5 bytes | data="uring"
```

لاحظ أننا لم ننسخ مخزن الكومة؛ نقلنا رأس `Vec<u8>` فقط (`24` بايت) ثم أعدناه لاستعماله مجددًا.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`11.4`):** يمتلك **`io_uring`** و **`Namespaces`** الثمانية (`pivot_root`) و **`Cgroups v2`** وإسقاط `Capabilities`.
- **جسر مستقل إلى `seccomp-bpf` و`Landlock`:** يفرض `seccomp-bpf` قائمة بيضاء لاستدعاءات النظام داخل النواة بينما يقيّد `Landlock` وصول العملية لنظام الملفات دون صلاحيات جذر؛ ويمتلك [الدرس 10.3](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md) مرجعهما الكامل (وتجد مراقبة `eBPF` في [الدرس 10.4](../level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md)).

---

## 1. حلقتا `SQ`/`CQ` ونموذج `Proactor` مقابل `Reactor`

تخيّل مطعمًا يعمل بنظامَين مختلفَين: في نظام **`Reactor` (`epoll`)** يناديك النادل عندما يفرغ المطبخ لتدخل بنفسك وتأخذ الطبق (استدعاء نظام لكل عملية). أما في نظام **`Proactor` (`io_uring`)** فتضع قائمة طلباتك في شباك الإرسال، وينفّذها المطبخ بالخلفية ويضع الأطباق الجاهزة في شباك الاستلام.

في `io_uring` تتشارك مساحة المستخدم والنواة حلقتَي ذاكرة بلا أقفال عبر `mmap()`:
- **حلقة الإرسال (`SQ` — Submission Queue):** يكتب التطبيق فيها أوصاف العمليات (**`SQE`**) ويحدّث المؤشر بعملية ذرّية (`Release`)، فتقرؤها النواة بدفعة واحدة عبر استدعاء نظام واحد فقط (`io_uring_enter`).
- **حلقة الإتمام (`CQ` — Completion Queue):** تكتب النواة فيها النتائج المكتملة (**`CQE`**: المعرّف `user_data` وعدد البايتات أو رمز الخطأ `res`) فيقرؤها التطبيق **بصفر استدعاءات نظام**.

```text
  User Space (Rust / tokio-uring)                Linux Kernel (io_uring)
+--------------------------------+             +--------------------------------+
| 1) نقل Vec<u8> + كتابة SQE     |             | 2) استهلاك دفعة SQE (Acquire)  |
|    تحديث SQ.tail (Release)     |             |    وتنفيذ DMA/I/O على المخزن   |
+---------------+----------------+             +----------------+---------------+
                │              mmap Shared Memory               │
                ▼       ┌──────────────────────────┐            │
        [ SQ Ring ] ───▶│ SQE[0] │ SQE[1] │ SQE[2] │────────────┘
         (1 syscall)    └──────────────────────────┘
                        ┌──────────────────────────┐
        [ CQ Ring ] ◀───│ CQE[0] │ CQE[1] │ CQE[2] │◀───────────┐
         (0 syscalls)   └──────────────────────────┘            │
+---------------+----------------+             +----------------+---------------+
| 4) استعادة (Result, Vec<u8>)   |             | 3) كتابة CQE + CQ.tail(Release)|
+--------------------------------+             +--------------------------------+
```

يقارن الجدول التالي بين النموذجين في Linux:

| المعيار | `Reactor` (`epoll` — مبني على الجاهزية) | `Proactor` (`io_uring` — مبني على الإتمام) |
| --- | --- | --- |
| **آلية التنفيذ** | النواة تُعلم بالجاهزية ثم يستدعي التطبيق `read`/`write` | التطبيق يُسلّم الطلب والمخزن في `SQ` والنواة تعيد النتيجة في `CQ` |
| **ملفات القرص (`Disk I/O`)** | `epoll_ctl` يرفض الملفات العادية بـ `EPERM` (تعتمد على Thread Pool) | غير متزامن حقيقي للملفات والمقابس معًا عبر `SQ`/`CQ` |
| **ملكية المخزن (`Buffer`)** | مرجع مستعار `&mut [u8]` يكفي | **نقل الملكية (`Ownership-Passing`) إلزامي** |
| **إلغاء `Future::drop`** | آمن فوريًا لعدم وجود كتابة خلفية | مع مرجع مستعار يسبّب **`Use-After-Free`** فوريًا! |

---

## 2. لماذا يسبّب `Future::drop` ثغرة `UAF` وكيف تحلّها `tokio-uring`؟

في `tokio` فوق `epoll`، إلغاء `Future` (بسبب `timeout` أو `select!`) يسقط متغيراته المحلية فورًا بأمان. لكن في `io_uring` تكون النواة قد استلمت **مؤشر المخزن الخام** وبدأت نقل البيانات (**`DMA`** — الوصول المباشر للذاكرة) بالخلفية: لو كان المخزن `&mut [u8]` على المكدس وحُرّر عند الإلغاء، فستواصل النواة الكتابة في إطار مكدس مُعاد استخدامه — وهو **`Use-After-Free`** صامت!

الحل في **`tokio-uring`** هو **نقل الملكية (`Ownership-Passing`)**: نمرّر `Vec<u8>` بالقيمة إلى `read_at(buf, 0)`، فإذا أُلغي الـ `Future` تحتفظ بيئة التشغيل بالمخزن حيًا في جدول العمليات المعلَّقة ولا تحرّره إلا بعد وصول `CQE` من النواة:

```rust
// [خارجي: يتطلب هدف Linux + حزمة tokio-uring]
use tokio_uring::fs::File;

fn read_with_uring() -> std::io::Result<()> {
    tokio_uring::start(async {
        let file = File::open("/etc/hostname").await?;
        let buf = vec![0u8; 4096];
        // نقل ملكية المخزن للنواة واستعادته مع عدد البايتات بعد إتمام حدث CQ
        let (res, buf) = file.read_at(buf, 0).await;
        let n = res?;
        println!("read {n} bytes: {:?}", &buf[..n]);
        Ok(())
    })
}
```

---

## 3. مساحات الأسماء الثمانية (`Namespaces`) و`pivot_root` مقابل `chroot`

الحاوية في Linux ليست آلة افتراضية؛ بل عملية عادية مقصوصة الرؤية عبر **8 مساحات أسماء (`Namespaces`)**:

| مساحة الاسم | ماذا تعزل بدقة؟ | ملاحظة أمنية حاسمة |
| --- | --- | --- |
| **`USER`** | خريطة `UID`/`GID` | تشغيل العملية كـ `UID 0` داخليًا بلا صلاحيات على المضيف (`Rootless`) |
| **`PID`** | شجرة العمليات (`PID 1`) | تمنع رؤية أو إرسال إشارات (`kill`) لعمليات المضيف |
| **`NET`** | بطاقات الشبكة والمنافذ | تعزل الشبكة تمامًا حتى يُربط جسر/`veth` |
| **`MNT`** | شجرة نقاط التركيب | أساس فصل جذر الحاوية عن المضيف عبر `pivot_root` |
| **`IPC`** | الذاكرة المشتركة والطوابير | تمنع التنصّت على ذاكرة `System V` / `POSIX IPC` |
| **`UTS`** | اسم المضيف والنطاق | تعزل الهوية الشبكية للحاوية |
| **`CGROUP`** | رؤية `/proc/self/cgroup` | تخفي بنية `Cgroups` للمضيف |
| **`TIME`** | إزاحات `CLOCK_MONOTONIC` و`BOOTTIME` | تمنع كشف مدة تشغيل المضيف (منذ Linux 5.6؛ لا تغيّر `CLOCK_REALTIME`) |

لماذا نستخدم **`pivot_root`** بدل **`chroot`**؟ استدعاء `chroot` يغيّر مسار البحث عن `/` فقط دون فصل شجرة التركيب الأصلية؛ فمهاجم يملك مقبض مجلد خارج الجذر أو `CAP_SYS_CHROOT` يهرب عبر `../../../` (`chroot escape`). أما `pivot_root` داخل `MNT Namespace` فيستبدل نقطة تركيب الجذر نفسها ثم يفصل الجذر القديم نهائيًا بـ `umount2(old_root, MNT_DETACH)`.

---

## 4. سقوف `Cgroups v2`، صلاحيات `Capabilities`، والتراجع الذرّي

مساحات الأسماء تخفي الموارد لكنها لا تمنع عملية واحدة من التهام 100% من الذاكرة أو شنّ قنبلة تفرّع (`Fork Bomb`). هنا يأتي **`Cgroups v2`** (`/sys/fs/cgroup/`) بشجرة هرمية موحّدة:

- **`cgroup.subtree_control`:** يفوّض المتحكمات (`+memory +pids`) من الأعلى للأسفل؛ ووفق قاعدة منع العمليات الداخلية (`No Internal Processes`) يفشل بـ `EBUSY` إن حوت مجموعة أب غير جذرية عمليات في `cgroup.procs`.
- **`memory.max` و`memory.high` و`memory.oom.group`:** يحدّد `memory.max` السقف الصارم بـ **البايت** (`67108864` لـ `64 MiB`) وتجاوزه يفعّل `OOM Killer` داخل المجموعة فقط (و`memory.oom.group = 1` ينهي كل عمليات المجموعة ذرّيًا)، بينما `memory.high` سقف ضغط ناعم للاسترداد المبكر.
- **`pids.max` و`cpu.max` و`io.max`:** يوقف `pids.max` قنابل التفرّع بـ `EAGAIN`، ويضبط `cpu.max` حصة المعالج بالميكروثانية (`50000 100000` = 50%)، ويقيّد `io.max` سرعة القرص (`rbps`/`wbps`/`riops`/`wiops`).
- **إسقاط `Capabilities` + `PR_SET_NO_NEW_PRIVS` + جذر القراءة فقط:** جزّأت Linux صلاحيات `root` (مثل `CAP_NET_BIND_SERVICE` للمنافذ `< 1024` مقابل `CAP_SYS_ADMIN` المكافئة لـ `root` كامل!). أسقط جميع الصلاحيات (`drop_all_caps = true`) مع `PR_SET_NO_NEW_PRIVS` ونظام ملفات جذري للقراءة فقط (`tmpfs` بـ `noexec,nosuid,nodev` للمؤقتات).

ولمنع الفيضان العددي وتعديل الحالة جزئيًا عند فحص الحصص في Rust، نركّب السلسلة الذرّية `checked_add` ← `filter` ← `ok_or`:

```rust
fn check_quota(used: u64, delta: u64, limit: u64) -> Result<u64, &'static str> {
    used.checked_add(delta)
        .filter(|&total| total <= limit)
        .ok_or("ENOMEM (memory.max)")
}

let ok = check_quota(8192, 1024, 65_536);
let overflow = check_quota(8192, u64::MAX, 65_536);
println!("ok={ok:?} | overflow={overflow:?}");
// ok=Ok(9216) | overflow=Err("ENOMEM (memory.max)")
```

---

## مثال عملي: محاكاة حلقتَي `io_uring` (`SQ`/`CQ`) مع سقوف `Cgroups v2`

نجمع الآن محاكاة حلقتَي الإرسال والإتمام (`SQ`/`CQ`) في دفعة واحدة مع حجز الحصص الذرّي (`ContainerQuota`) الذي يتحقق من سقفَي الذاكرة والعمليات قبل تعديل أي حقل:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CqEntry { op_id: u32, result: i32 }
struct IoUringSim { sq: Vec<(u32, u32)>, cq: Vec<CqEntry> }

impl IoUringSim {
    fn submit_batch(&mut self) -> usize { // استدعاء نظام واحد للدفعة كاملة
        let n = self.sq.len();
        self.cq.extend(
            self.sq.drain(..).map(|(op_id, len)| CqEntry { op_id, result: len as i32 }),
        );
        n
    }
}

struct ContainerQuota {
    mem_limit_kb: u64,
    task_limit: u32,
    mem_used_kb: u64,
    tasks_used: u32,
}

impl ContainerQuota {
    fn reserve_budget(&mut self, kb: u64, tasks: u32) -> Result<(), &'static str> {
        let next_mem = self.mem_used_kb.checked_add(kb)
            .filter(|&t| t <= self.mem_limit_kb).ok_or("ENOMEM (memory.max)")?;
        let next_tasks = self.tasks_used.checked_add(tasks)
            .filter(|&t| t <= self.task_limit).ok_or("EAGAIN (pids.max)")?;
        self.mem_used_kb = next_mem;
        self.tasks_used = next_tasks;
        Ok(())
    }
}

let mut ring = IoUringSim { sq: vec![(1, 4096), (2, 512)], cq: Vec::new() };
assert_eq!((ring.submit_batch(), ring.cq[0]), (2, CqEntry { op_id: 1, result: 4096 }));
let mut q = ContainerQuota { mem_limit_kb: 65_536, task_limit: 16, mem_used_kb: 0, tasks_used: 0 };
assert!(q.reserve_budget(8192, 1).is_ok() && q.reserve_budget(70_000, 1).is_err());
assert!(q.reserve_budget(u64::MAX, 0).is_err() && q.reserve_budget(1024, u32::MAX).is_err());
assert_eq!(q.mem_used_kb, 8192);
println!("io_uring batch + container quota limits verified");
// io_uring batch + container quota limits verified
```

> **حزمة عملية ومختبر بداية:** جرّب `CgroupV2::try_admit` و`IsolationPolicy` في [`examples/level-11-security`](../examples/level-11-security)، وطبّقهما أولًا من اختبارات فاشلة في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

### خطأ قريب (Near-Miss)

في عمليات `io_uring` غير المتزامنة، يشكل تحرير المخزن بينما لا تزال النواة تكتب فيه خطر `Use-After-Free`؛ المقتطف التالي يوضّح كيف يرفض مدقّق الاستعارة إسقاط مخزن ما زال مستعارًا:

```rust
// ❌ تحرير مخزن ما زالت نواة Linux تكتب فيه عبر io_uring
fn submit_read(buf: &mut [u8]) -> &[u8] { buf }
let mut buf = vec![0u8; 64];
let in_flight = submit_read(&mut buf);
drop(buf); // خطأ ترجمة E0505: cannot move out of `buf` because it is borrowed
println!("{}", in_flight.len());
```

**لماذا يفشل؟** يمنع مترجم Rust تحرير `buf` طالما المرجع `in_flight` حيّ (`E0505`). في `io_uring` الحقيقي لا يرى المترجم مؤشر النواة بالخلفية عند إلغاء `Future`، ولذلك تفرض `tokio-uring` نقل ملكية `Vec<u8>` واستعادته مع النتيجة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ندمج الطبقات كلها معًا؟** `Namespaces` تخفي الموارد لكنها لا تمنع استنزاف الذاكرة أو المعالج؛ `Cgroups v2` تفرض السقوف لكنها لا تخفي شبكة المضيف؛ إسقاط `Capabilities` مع `PR_SET_NO_NEW_PRIVS` يمنع تصعيد الصلاحيات؛ و`seccomp`/`Landlock` يغلقان الاستدعاءات الخطرة.
- **متى تتوقف الحاويات عن كفايتها؟** الحاويات تشترك في **نواة Linux واحدة**؛ أي ثغرة تصعيد صلاحيات في النواة (مثل ثغرة في `io_uring` أو `netfilter`) تكسر العزل. للأحمال متعددة المستأجرين غير الموثوقة تمامًا، أضف طبقة عزل عتادية عبر **MicroVM** (مثل Firecracker) أو **gVisor**.

## خطأ شائع

> **الخطأ:** إلغاء (`Drop`) عملية `io_uring` معلَّقة تعتمد على مرجع مكدس `&mut [u8]` مثل `epoll`، أو منح الحاوية `CAP_SYS_ADMIN` أو `chroot` ظنًا أنها «معزولة».
> **التصحيح:** استخدم نموذج **Ownership-Passing** (`tokio-uring`) ولا تحرّر المخزن قبل استلام `CQE` الأصلي (حتى مع `IORING_OP_ASYNC_CANCEL`). وللعزل استخدم `pivot_root` داخل `MNT NS` مع إسقاط جميع `Capabilities` وتفعيل `PR_SET_NO_NEW_PRIVS` و`seccomp`.

## توقّع النتيجة

لو أرسلت 4 عمليات بدفعة واحدة (`submit_batch`) ثم سحبت أول نتيجتين من `cq`، كم استدعاء نظام احتجنا وكم عنصرًا يبقى؟

```rust
let mut cq = vec![10, 20, 30, 40];
let taken: Vec<_> = cq.drain(..2).collect();
println!("consumed={} | remaining={}", taken.len(), cq.len());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`consumed=2 | remaining=2`** — والعمليات الأربع أُرسلت باستدعاء نظام **واحد** (`io_uring_enter`)، بينما سُحبت النتيجتان من حلقة `CQ` المشتركة بصفر استدعاءات نظام.

</details>

## تحدي

أضف إلى `CgroupV2` دالة `release(&mut self, kb: u64)` باستخدام `saturating_sub` لتحرير الذاكرة دون فيضان سفلي (`Underflow`)، وتحقّق أن التحرير يسمح بقبول طلب كان مرفوضًا.

<details><summary>الحل المقترح</summary>

```rust
struct CgroupV2 {
    mem_max_kb: u64,
    mem_used_kb: u64,
}

impl CgroupV2 {
    fn try_alloc(&mut self, kb: u64) -> Result<(), &'static str> {
        if self.mem_used_kb.checked_add(kb).is_none_or(|t| t > self.mem_max_kb) {
            return Err("ENOMEM");
        }
        self.mem_used_kb += kb;
        Ok(())
    }

    fn release(&mut self, kb: u64) {
        self.mem_used_kb = self.mem_used_kb.saturating_sub(kb);
    }
}

let mut cg = CgroupV2 { mem_max_kb: 100, mem_used_kb: 80 };
assert!(cg.try_alloc(30).is_err());
cg.release(50);
assert!(cg.try_alloc(30).is_ok());
println!("cgroup v2 release verified: used={}KB", cg.mem_used_kb);
// cgroup v2 release verified: used=60KB
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق تحسينات `io_uring` المتقدمة ومخاطر سطح النواة، وأوامر عزل Linux الميدانية، وتحصين حدود تحميل سياسات العزل بزائر `serde` تدفّقي.

### 1. تحسينات `io_uring` المتقدمة وسطح هجوم النواة

- **المخازن المسجَّلة (`IORING_REGISTER_BUFFERS`):** تسجيل مصفوفة مخازن مسبقًا يُزيل كلفة تثبيت الصفحات (`get_user_pages`) المتكرر، ضمن سقف `RLIMIT_MEMLOCK`/`memory.max`.
- **الاستطلاع من النواة (`IORING_SETUP_SQPOLL`):** يُنشئ خيط نواة يستطلع `SQ` لتنفيذ I/O بصفر استدعاءات نظام، لكنه يستهلك نواة معالج كاملة عند الضغط.
- **الإلغاء غير المتزامن (`IORING_OP_ASYNC_CANCEL`):** سباق غير مضمون الفورية؛ يظل محظورًا تحرير المخزن قبل استلام `CQE` الأصلي!
- **تحسينات Linux 6.x وخطر `user_data`:** رايتا `IORING_SETUP_SINGLE_ISSUER` و`IORING_SETUP_COOP_TASKRUN` تقلّلان التزامن الداخلي، و`IORING_REGISTER_FILES` (Fixed FDs) تزيل عدّاد المراجع الذرّي، و`Multishot Accept/Recv` تخدم عدة أحداث بـ `SQE` واحد. واحرص أن يكون `user_data` فهرس `Slab` لا مؤشّرًا خامًا `*mut T` قد يتحرّر قبل وصول `CQE`.
- **حظر `io_uring` في الحاويات غير الموثوقة:** تمنع سياسة `seccomp` الافتراضية في Docker وKubernetes استدعاءات `io_uring_setup`/`enter`/`register` لتقليص سطح هجوم النواة؛ فعّله فقط للخدمات الموثوقة على نواة محدَّثة.

### 2. أوامر عزل Linux الميدانية (`Cgroups v2` و`unshare`) ومصفوفة الطبقات

لعزل العملية عمليًا على مستوى نواة Linux بسقوف موارد صارمة ومساحات أسماء مستقلة، طبّق أوامر `Cgroups v2` و`unshare` التالية:

```bash
# 1) فرض سقوف الموارد عبر Cgroups v2 (سقف 64 MiB للذاكرة و 16 عملية ضد Fork Bombs):
echo "+memory +pids" | sudo tee /sys/fs/cgroup/cgroup.subtree_control
sudo mkdir -p /sys/fs/cgroup/sandbox_app
echo 67108864 | sudo tee /sys/fs/cgroup/sandbox_app/memory.max
echo 16       | sudo tee /sys/fs/cgroup/sandbox_app/pids.max
echo $$       | sudo tee /sys/fs/cgroup/sandbox_app/cgroup.procs

# 2) إطلاق الخدمة داخل Namespaces معزولة بلا صلاحيات مضيف
# (--mount-proc يعيد تحميل /proc لفضاء PID الجديد ويخفي عمليات المضيف):
unshare --user --map-root-user --pid --fork --net --mount --mount-proc ./my_app
```

> **ملاحظة توزيعات Linux الحديثة (`AppArmor`):** في **Ubuntu 24.04+** يُقيّد `unshare --user` افتراضيًا عبر `kernel.apparmor_restrict_unprivileged_userns=1`، فيتطلب ملف تعريف AppArmor مناسبًا.

| الطبقة | الآلية في نواة Linux | ماذا تعزل أو تقيّد؟ |
| --- | --- | --- |
| **`io_uring`** (`tokio-uring`) | حلقتا `SQ`/`CQ` + `Fixed Buffers` + `SQPOLL` | تقلّل تبديلات السياق بنموذج Proactor |
| **`Namespaces` (8)** + `pivot_root` | `USER`, `PID`, `NET`, `MNT`, `IPC`, `UTS`, `CGROUP`, `TIME` | تعزل الرؤية تمامًا وتمنع هروب `chroot` |
| **`Cgroups v2`** | `memory.max`, `memory.high`, `pids.max`, `cpu.max`, `io.max` | توقف استنزاف الذاكرة وFork Bombs وتفرض حصص CPU/IO |
| **`Capabilities` + `NO_NEW_PRIVS`** | إسقاط كل الصلاحيات + `prctl` + `RO rootfs` | تمنع تصعيد الصلاحيات عبر `setuid` وتعديل الثنائيات |
| **`seccomp` + `Landlock`** | قائمة بيضاء للـ Syscalls وتقييد المسارات ([الدرس 10.3](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md)) | تقلّل سطح هجوم النواة (وتحظر `io_uring_setup` لغير الموثوق) |

### 3. تحصين حدود تحميل سياسة العزل (`BoundedSyscallSet`، `deny_unknown_fields`، و`[a-z_][a-z0-9_]*`)

عند تحميل سياسة عزل من JSON خارجي، لا يكفي الفحص *بعد* فك التسلسل لأن المهاجم يستنزف الذاكرة (`OOM DoS`) قبل سطر التحقق! يغلق التحصين ثلاث ثغرات عند حدود الإدخال:

1. **الزائر التدفّقي (`BoundedSyscallSet` عبر `serde::de::Visitor`):** يعترض كل عنصر *أثناء* القراءة؛ يرفض أي نص يتجاوز `MAX_SYSCALL_NAME_LEN` (`64` بايت) في `visit_str` قبل نسخه للكومة، ويرفض المصفوفة فور تجاوز عدّاد العناصر المقروءة `MAX_ALLOWED_SYSCALLS` (`64` عنصرًا — شاملةً المكررات لمنع استنزاف المعالج).
2. **الفشل المغلق بـ `#[serde(deny_unknown_fields)]`:** افتراضيًا يتجاهل `serde` المفاتيح غير المعروفة بصمت؛ لو كتب مشغّل `drop_all_cap` بدل `drop_all_caps` لظن أن الضابط مُفعَّل! فرض `#[serde(deny_unknown_fields)]` يرفض أي مفتاح غير معرَّف فورًا.
3. **قاعدة معرّفات Linux الصارمة `[a-z_][a-z0-9_]*`:** تمنع تمرير نصوص فاسدة مثل `""` أو `"read\0"` أو `"READ"` أو `"../read"` إلى مولّد قواعد `seccomp` أو سجلات التدقيق.
4. **التحقق أحادي المرور بلا `panic!` (`validate_baseline`):** عند ترقية `IsolationPolicy<Unvalidated>` إلى `IsolationPolicy<Validated>` في [`examples/level-11-security/src/policy/isolation.rs`](../examples/level-11-security/src/policy/isolation.rs)، يفحص `extract_if` قائمة `allowed_syscalls` **مرةً واحدةً فقط** وينتزع أول معرّف مخالف ويعيده في `PolicyViolation::InvalidSyscallName` بصفر تخصيص كومة وبلا مسح مزدوج أو `.expect()`:

| المقارنة | الفحص بعد فك التسلسل (`Post-Parse`) | الزائر التدفّقي (`BoundedSyscallSet`) |
| --- | --- | --- |
| **متى يُكتشف التجاوز؟** | بعد تخصيص كامل المصفوفة والنصوص | فور وصول العنصر `65` أو نص بطول `65` |
| **أثر نص طوله `100 MiB`** | يخصّص `100 MiB` ثم يرفض (`OOM DoS`) | يرفض من الشريحة المستعارة قبل النسخ |
| **أثر تكرار `"read"` مليون مرة** | يستهلك المعالج بإدراجها في `BTreeSet` | يوقف القراءة عند العنصر `65` عبر عدّاد `seen` |

يوضّح المقتطف التالي دالة التحقق النقية بصفر تخصيص قبل الترقية للحالة الموثّقة:

```rust
const MAX_SYSCALL_NAME_LEN: usize = 64;

fn is_valid_syscall_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SYSCALL_NAME_LEN {
        return false;
    }
    let first_ok = matches!(bytes[0], b'a'..=b'z' | b'_');
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    first_ok && rest_ok
}

assert!(is_valid_syscall_name("read") && is_valid_syscall_name("openat2"));
assert!(!is_valid_syscall_name("") && !is_valid_syscall_name("read\0"));
assert!(!is_valid_syscall_name("READ") && !is_valid_syscall_name("../read"));
println!("strict Linux syscall validator verified");
// strict Linux syscall validator verified
```

---

- اعتمد **`io_uring`** (`tokio-uring`) بنموذج **نقل ملكية المخازن (`Vec<u8>`)** لمنع `Use-After-Free` عند إلغاء الـ `Future`، واحظر `io_uring_setup` بـ `seccomp` للحاويات غير الموثوقة.
- اجمع **الـ 8 `Namespaces`** + **`pivot_root`** + **`Cgroups v2`** + إسقاط **`Capabilities`** + **`PR_SET_NO_NEW_PRIVS`** + **`read_only_rootfs`** + **`seccomp`/`Landlock`**.
- احسب حدود الموارد بـ `checked_add(...).filter(...).ok_or(...)?` وحصّن سياسات العزل بـ `BoundedSyscallSet` و`#[serde(deny_unknown_fields)]` وفحص `validate_baseline` أحادي المرور بلا `.expect()`.

**المصادر:** [Efficient IO with `io_uring`](https://kernel.dk/io_uring.pdf)، [`tokio-uring`](https://docs.rs/tokio-uring/)، Linux [`namespaces(7)`](https://man7.org/linux/man-pages/man7/namespaces.7.html)، [`pivot_root(2)`](https://man7.org/linux/man-pages/man2/pivot_root.2.html)، [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html)، [`prctl(2)`](https://man7.org/linux/man-pages/man2/prctl.2.html) و [`cgroups(7)`](https://man7.org/linux/man-pages/man7/cgroups.7.html) ([cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)) | **السابق:** [11.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md) | **التالي:** [11.5 أمن سلسلة التوريد والمراقبة الموزّعة](05-supply-chain-sbom-slsa-and-observability.md) | **الدليل:** [دليل المستوى](./README.md)
