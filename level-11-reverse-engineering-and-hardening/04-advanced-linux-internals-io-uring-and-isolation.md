# 11.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)

للوصول إلى أعلى إنتاجية إدخال/إخراج في Linux مع أقصى عزل للعمليات، يجمع مهندس النظم بين **`io_uring`** — واجهة إدخال/إخراج غير متزامنة حديثة تعمل عبر حلقتَي ذاكرة مشتركة مع النواة — وبين **عزل الحاويات متعدد الطبقات** عبر **`Namespaces`** (عزل الرؤية) و **`Cgroups v2`** (سقوف الموارد) وإسقاط الصلاحيات فوق مرشّح استدعاءات النظام (**`seccomp`**) وآلية تقييد نظام الملفات (**`Landlock`**).

**خريطة الدرس:** برنامج عملي لنقل ملكية مخزن الإدخال/الإخراج ← حلقتا الإرسال والإتمام ونموذج الإتمام مقابل الانتظار ← لماذا يهدّد إسقاط المستقبل الذاكرة وكيف تحلّها الملكية؟ ← مساحات الأسماء الثمانية وعزل الجذر ← سقوف الموارد والتراجع الذرّي ← مثال عملي وخطأ الاستعارة ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: نقل ملكية المخزن في `io_uring`

في `io_uring` تكتب النواة البيانات في مخزنك بالخلفية بعد عودة الخيط؛ فإذا مرّرت مرجعًا مستعارًا `&mut [u8]` ثم أُلغيت المهمة، كتبت النواة فوق ذاكرة محرَّرة (`Use-After-Free`).

لذلك يعمل نقل ملكية `Vec<u8>` إلى عملية الإدخال/الإخراج مثل **تسليم صندوق شحن فارغ لشركة التوصيل حتى تملأه وتعيده إليك مختومًا** بدل تركه على طاولتك حيث قد تزيله قبل انتهاء العامل؛ وبخلاف الصندوق المادي، ينقل `Vec<u8>` في Rust الرأس الصغير فقط (`24` بايت) دون نسخ المخزن نفسه على الكومة:

```rust
use std::sync::mpsc;
use std::thread;

struct SubmissionEntry {
    request_id: u64,
    owned_buf: Vec<u8>,
}

struct CompletionEntry {
    request_id: u64,
    bytes_read: usize,
    owned_buf: Vec<u8>,
}

fn simulate_read_at(mut buf: Vec<u8>, payload: &[u8]) -> (usize, Vec<u8>) {
    let count = payload.len().min(buf.len());
    buf[..count].copy_from_slice(&payload[..count]);
    (count, buf) // استعادة ملكية المخزن نفسه بعد إتمام النواة للعملية
}

fn main() {
    let (sq_tx, sq_rx) = mpsc::channel::<SubmissionEntry>();
    let (cq_tx, cq_rx) = mpsc::channel::<CompletionEntry>();

    let kernel_worker = thread::spawn(move || {
        if let Ok(entry) = sq_rx.recv() {
            let (bytes_read, owned_buf) = simulate_read_at(entry.owned_buf, b"uring");
            let _ = cq_tx.send(CompletionEntry {
                request_id: entry.request_id,
                bytes_read,
                owned_buf,
            });
        }
    });

    let owned_buf = vec![0u8; 8];
    let _ = sq_tx.send(SubmissionEntry { request_id: 7, owned_buf });
    if let Ok(completion) = cq_rx.recv() {
        assert_eq!(completion.request_id, 7);
        let slice = &completion.owned_buf[..completion.bytes_read];
        let text = std::str::from_utf8(slice).unwrap_or("");
        println!("read={} bytes | data={text:?}", completion.bytes_read);
        // read=5 bytes | data="uring"
    }
    let _ = kernel_worker.join();
}
```

**لماذا نمرّر ملكية `owned_buf` عبر قناة الإرسال (`SQ`) ثم نستعيدها من الإتمام (`CQ`)؟** نقل `Vec<u8>` بالقيمة داخل `SubmissionEntry` يمنع أي شيفرة أخرى من لمسه أثناء كتابة الخيط العامل (محاكاة النواة)، ثم يعيد `CompletionEntry` الملكية الكاملة للمخزن نفسه بلا نسخ إضافي وبلا خطر `Use-After-Free`.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`11.4`):** يمتلك **`io_uring`** و **`Namespaces`** الثمانية (`pivot_root`) و **`Cgroups v2`** وإسقاط `Capabilities`.
- **جسر مستقل إلى `seccomp-bpf` و`Landlock`:** يفرض `seccomp-bpf` قائمة بيضاء لاستدعاءات النظام داخل النواة بينما يقيّد `Landlock` وصول العملية لنظام الملفات دون صلاحيات جذر؛ ويمتلك [الدرس 10.3](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md) مرجعهما الكامل (وتجد مراقبة النواة ببرامج `eBPF` في [الدرس 10.4](../level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md)).

---

## 1. حلقتا `SQ`/`CQ` ونموذج `Proactor` مقابل `Reactor`

في `epoll` يتطلب كل طلب إدخال/إخراج استدعاء نظام منفصلًا مع تبديل سياق إلى النواة، كما يرفض `epoll_ctl` ملفات القرص العادية بـ `EPERM`.

في نظام **`Reactor` (`epoll`)** يناديك النادل عندما يفرغ المطبخ فتدخل بنفسك لأخذ كل طبق (استدعاء نظام لكل عملية)؛ أما في **`Proactor` (`io_uring`)** فتضع قائمة طلباتك في شباك الإرسال (`SQ`) وينفّذها المطبخ بالخلفية ويضع الأطباق الجاهزة في شباك الاستلام (`CQ`) — مع فارق جوهري في أن النواة تكتب مباشرةً في مخزن ذاكرتك عبر الوصول المباشر للذاكرة (**`DMA`** — *Direct Memory Access*)، ما يفرض نقل ملكية المخزن.

تتشارك مساحة المستخدم والنواة هاتين الحلقتين عبر `mmap()` بلا أقفال:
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
| **إسقاط `Future` ملغى (`Drop::drop`)** | آمن فوريًا لعدم وجود كتابة خلفية | مع مرجع مستعار يسبّب **`Use-After-Free`** فوريًا! |

**لماذا يصبح نقل الملكية شرطًا للسلامة في `io_uring`؟** يكتب التطبيق أوصاف `SQE` في `SQ` ويُعلم النواة بدفعة واحدة عبر `io_uring_enter`، فتكتب النواة في الخلفية وتُعيد النتائج (`CQE`) في `CQ` بصفر استدعاءات نظام؛ لذا يمنع `Ownership-Passing` تحرير المخزن قبل الإتمام.

---

## 2. لماذا يسبّب إسقاط `Future` ملغى (`Drop::drop`) ثغرة الاستخدام بعد التحرير (`UAF`) وكيف تحلّها `tokio-uring`؟

إذا أُلغي `Future` في `io_uring` (بسبب `timeout` أو `select!`) وحُرّر مخزن مكدس `&mut [u8]`، تواصل النواة الكتابة عبر `DMA` في ذاكرة محرّرة (`Use-After-Free`).

يشبه ذلك **إلغاء طلب طرد بعد خروج ساعي البريد ثم تأجير الشقة لشخص آخر**: سيضع الساعي الطرد داخل شقة المستأجر الجديد؛ ولهذا لا تُعيد `tokio-uring` الشقة (المخزن) إلا بعد توقيع إيصال الإتمام (`CQE`).

الحل في **`tokio-uring`** هو **نقل الملكية (`Ownership-Passing`)** بتمرير `Vec<u8>` بالقيمة إلى `read_at(buf, 0)` واستعادته بعد وصول `CQE`:

```rust
// [خارجي: يتطلب هدف Linux + حزمة tokio-uring]
use tokio_uring::fs::File;

fn read_with_uring() -> std::io::Result<()> {
    tokio_uring::start(async {
        let file = File::open("/etc/hostname").await?;
        let buf = vec![0u8; 4096];
        // نقل ملكية المخزن للنواة واستعادته مع عدد البايتات بعد إتمام حدث CQ
        let (res, buf) = file.read_at(buf, 0).await;
        let count = res?;
        println!("read {count} bytes: {:?}", &buf[..count]);
        // read 10 bytes: [108, 105, 110, 117, 120, 45, 110, 111, 100, 101]
        Ok(())
    })
}
```

**ماذا يحدث لو أُلغيت العملية المؤجّلة (`Future`) قبل انتهاء القراءة؟** ينتقل `buf` بالملكية الكاملة إلى `file.read_at(buf, 0)`، وحتى عند الإلغاء تُبقيه بيئة التشغيل حيًا في جدول العمليات المعلّقة حتى تعيد النواة `CQE`، وعند الإتمام يعود `(res, buf)` لقراءة `&buf[..count]` بأمان.

---

## 3. مساحات الأسماء الثمانية (`Namespaces`) و`pivot_root` مقابل `chroot`

لعزل عملية في Linux بحيث لا ترى عمليات المضيف ولا شبكته ولا ملفاته دون تشغيل آلة افتراضية كاملة، تعمل مساحات الأسماء الثمانية مثل **مكتبٍ داخل مبنى كبير بنوافذ معتمة وهاتف داخلي مستقل**: يظن الموظف أنه وحده في المبنى (بمعرّف عملية مستقل `PID 1`)، لكنه ما زال يتشارك الأساس نفسه (نواة Linux واحدة)؛ غير أن إخفاء الرؤية وحده لا يمنع الموظف من استهلاك كامل كهرباء المبنى ما لم تفرض سقوف `Cgroups v2`.

تُقصّ رؤية الحاوية عبر **8 مساحات أسماء (`Namespaces`)**:

| مساحة الاسم | ماذا تعزل بدقة؟ | ملاحظة أمنية حاسمة |
| --- | --- | --- |
| **`USER`** | خريطة `UID`/`GID` | تشغيل العملية كـ `UID 0` داخليًا بلا صلاحيات على المضيف (`Rootless`) |
| **`PID`** | شجرة العمليات (`PID 1`) | تمنع رؤية أو إرسال إشارات (`kill`) لعمليات المضيف |
| **`NET`** | بطاقات الشبكة والمنافذ | تعزل الشبكة تمامًا حتى يُربط جسر/`veth` |
| **`MNT`** | شجرة نقاط التركيب | أساس فصل جذر الحاوية عن المضيف عبر `pivot_root` |
| **`IPC`** | الذاكرة المشتركة وطوابير التواصل بين العمليات | تمنع التنصّت على ذاكرة `System V` ومعيار أنظمة يونكس للتواصل (`POSIX IPC`) |
| **`UTS`** | اسم المضيف والنطاق | تعزل الهوية الشبكية للحاوية |
| **`CGROUP`** | رؤية `/proc/self/cgroup` | تخفي بنية `Cgroups` للمضيف |
| **`TIME`** | إزاحات `CLOCK_MONOTONIC` و`BOOTTIME` | تمنع كشف مدة تشغيل المضيف (منذ Linux 5.6؛ لا تغيّر `CLOCK_REALTIME`) |

**لماذا يتفوّق `pivot_root` على `chroot` أمنيًا؟** يغيّر `chroot` مسار `/` فقط دون فصل شجرة التركيب فيسمح بالهروب عبر `../../../` (`chroot escape`)، أما `pivot_root` داخل `MNT Namespace` فيستبدل نقطة تركيب الجذر نفسها ثم يفصل الجذر القديم نهائيًا بـ `umount2(old_root, MNT_DETACH)`.

---

## 4. سقوف `Cgroups v2`، صلاحيات `Capabilities`، والتراجع الذرّي

مساحات الأسماء تخفي الموارد لكنها لا تمنع عملية واحدة من التهام 100% من الذاكرة أو إطلاق قنبلة تفرّع (`Fork Bomb`).

هنا يعمل `Cgroups v2` مثل **قاطعٍ كهربائي وعداد مياه مستقل لكل شقة**: يمنع استهلاك شقة واحدة من إطفاء المبنى، بينما يسحب إسقاط `Capabilities` المفاتيح العمومية من الساكن — على أن حساب الحصص في Rust يحتاج أيضًا حماية ضد الفيضان العددي (`u64::MAX`) قبل تعديل أي عدّاد.

تفرض **`Cgroups v2`** (`/sys/fs/cgroup/`) السقوف التالية بشجرة هرمية موحّدة:

- **`cgroup.subtree_control`:** يفوّض المتحكمات (`+memory +pids`) من الأعلى للأسفل؛ ووفق قاعدة منع العمليات الداخلية (`No Internal Processes`) يفشل بـ `EBUSY` إن حوت مجموعة أب غير جذرية عمليات في `cgroup.procs`.
- **`memory.max` و`memory.high` و`memory.oom.group`:** يحدّد `memory.max` السقف الصارم بـ **البايت** (`67108864` لـ `64 MiB`) وتجاوزه يفعّل **آلية إنهاء العمليات عند نفاد الذاكرة (`OOM Killer`)** داخل المجموعة فقط (و`memory.oom.group = 1` ينهي عمليات المجموعة ذرّيًا)، بينما `memory.high` سقف ضغط ناعم للاسترداد المبكر.
- **`pids.max` و`cpu.max` و`io.max`:** يوقف `pids.max` قنابل التفرّع بـ `EAGAIN`، ويضبط `cpu.max` حصة المعالج بالميكروثانية (`50000 100000` = 50%)، ويقيّد `io.max` سرعة القرص (`rbps`/`wbps`/`riops`/`wiops`).
- **إسقاط `Capabilities` + `PR_SET_NO_NEW_PRIVS` + جذر القراءة فقط:** جزّأت Linux صلاحيات `root` (مثل `CAP_NET_BIND_SERVICE` للمنافذ `< 1024` مقابل `CAP_SYS_ADMIN` المكافئة لـ `root` كامل!). أسقط جميع الصلاحيات (`drop_all_caps = true`) مع `PR_SET_NO_NEW_PRIVS` ونظام ملفات جذري للقراءة فقط (`tmpfs` بـ `noexec,nosuid,nodev` للمؤقتات).

ولمنع الفيضان العددي وتعديل الحالة جزئيًا عند فحص الحصص في Rust، نركّب السلسلة الذرّية `checked_add` ← `filter` ← `ok_or`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryQuotaError {
    MemoryLimitExceeded,
}

fn check_quota(used: u64, delta: u64, limit: u64) -> Result<u64, MemoryQuotaError> {
    used.checked_add(delta)
        .filter(|&total| total <= limit)
        .ok_or(MemoryQuotaError::MemoryLimitExceeded)
}

let ok = check_quota(8192, 1024, 65_536);
let overflow = check_quota(8192, u64::MAX, 65_536);
println!("ok={ok:?} | overflow={overflow:?}");
// ok=Ok(9216) | overflow=Err(MemoryLimitExceeded)
```

**كيف تمنع `checked_add` و`filter` التجاوز والفيضان؟** يوقف `checked_add(delta)` التفاف `u64::MAX`، ويتحقّق `filter(|&total| total <= limit)` من السقف قبل تحويل الفشل بـ `ok_or(MemoryQuotaError::MemoryLimitExceeded)` (المقابل لـ `ENOMEM`) إلى خطأ نطاق واضح دون تعديل الحالة.

---

## مثال عملي: محاكاة حلقتَي `io_uring` (`SQ`/`CQ`) مع سقوف `Cgroups v2`

لجمع إرسال دفعة `io_uring` باستدعاء نظام واحد مع حجز حصتَي الذاكرة والعمليات ذرّيًا دون تعديل جزئي عند رفض إحداهما، نقسّم المثال إلى شريحتين: الأولى تشبه **تجميع عدة طرود في رحلة شاحنة واحدة (`submit_batch`)**، والثانية تشبه **فحص رصيدَي الذاكرة والعمليات معًا قبل خصم أي منهما** (`reserve_budget`).

أولًا، محاكاة إرسال دفعة `SQ` كاملة واستلام نتائجها في `CQ`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SqEntry {
    user_data: u32,
    len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CqEntry {
    user_data: u32,
    result: i32,
}

struct IoUringSim {
    submission_queue: Vec<SqEntry>,
    completion_queue: Vec<CqEntry>,
}

impl IoUringSim {
    fn new() -> Self {
        Self {
            submission_queue: Vec::new(),
            completion_queue: Vec::new(),
        }
    }

    fn push_sqe(&mut self, user_data: u32, len: u32) {
        self.submission_queue.push(SqEntry { user_data, len });
    }

    fn submit_batch(&mut self) -> usize {
        let submitted = self.submission_queue.len();
        let entries = self.submission_queue.drain(..).map(|sqe| CqEntry {
            user_data: sqe.user_data,
            result: sqe.len as i32,
        });
        self.completion_queue.extend(entries);
        submitted
    }

    fn pop_cqe(&mut self) -> Option<CqEntry> {
        if self.completion_queue.is_empty() {
            return None;
        }
        Some(self.completion_queue.remove(0))
    }
}

let mut ring = IoUringSim::new();
ring.push_sqe(1, 4096);
ring.push_sqe(2, 512);
let submitted = ring.submit_batch();
assert_eq!(submitted, 2);
let first = ring.pop_cqe().expect("completion entry");
assert_eq!(first, CqEntry { user_data: 1, result: 4096 });
println!("submitted={submitted} | first={first:?}");
// submitted=2 | first=CqEntry { user_data: 1, result: 4096 }
```

**كيف يحاكي `drain(..)` إرسال دفعة `io_uring`؟** يفرّغ عناصر حلقة الإرسال (`submission_queue`) دفعةً واحدةً إلى نتائج `CqEntry` في حلقة الإكمال (`completion_queue`) ويعيد عدد العمليات (`2`)، بينما يسحبها القارئ عبر `pop_cqe` بصفر استدعاءات نظام.

ثانيًا، حجز حصتَي `memory.max` و`pids.max` ذرّيًا مع التراجع الكامل عند رفض أي سقف:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuotaError {
    MemoryLimitExceeded,
    PidLimitExceeded,
}

struct ContainerQuota {
    mem_max: u64,
    pids_max: u32,
    mem_used: u64,
    pids_used: u32,
}

impl ContainerQuota {
    fn reserve(&mut self, kb: u64, tasks: u32) -> Result<(), QuotaError> {
        let next_mem = self
            .mem_used
            .checked_add(kb)
            .filter(|&total| total <= self.mem_max)
            .ok_or(QuotaError::MemoryLimitExceeded)?;
        let next_pids = self
            .pids_used
            .checked_add(tasks)
            .filter(|&total| total <= self.pids_max)
            .ok_or(QuotaError::PidLimitExceeded)?;
        self.mem_used = next_mem;
        self.pids_used = next_pids;
        Ok(())
    }
}

let mut quota = ContainerQuota {
    mem_max: 10240,
    pids_max: 4,
    mem_used: 8192,
    pids_used: 1,
};
assert_eq!(quota.reserve(1024, u32::MAX), Err(QuotaError::PidLimitExceeded));
assert_eq!(quota.mem_used, 8192);
```

**كيف يتحقّق التراجع الذرّي عند رفض أحد السقفين؟** تُحسب قيمتا `next_mem` و`next_pids` وتُفحصان عبر `?` قبل كتابة أي حقل في `quota`؛ فعند فشل `u32::MAX` في سقف العمليات (`QuotaError::PidLimitExceeded`) تبقى `quota.mem_used == 8192` دون أي تعديل جزئي.

> **حزمة عملية ومختبر بداية:** جرّب `CgroupV2::try_admit` و`IsolationPolicy` في [`examples/level-11-security`](../examples/level-11-security)، وطبّقهما أولًا من اختبارات فاشلة في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

### خطأ قريب (Near-Miss)

في عمليات `io_uring` غير المتزامنة، يشكل تحرير المخزن بينما لا تزال النواة تكتب فيه خطر `Use-After-Free`؛ المقتطف التالي يوضّح كيف يرفض مدقّق الاستعارة إسقاط مخزن ما زال مستعارًا:

```rust
// ❌ تحرير مخزن ما زالت نواة Linux تكتب فيه عبر io_uring
fn submit_read(buf: &mut [u8]) -> &[u8] {
    buf
}
let mut buf = vec![0u8; 64];
let in_flight = submit_read(&mut buf);
drop(buf); // خطأ ترجمة E0505: cannot move out of `buf` because it is borrowed
println!("{}", in_flight.len());
```

**لماذا يفشل؟** يمنع مترجم Rust تحرير `buf` طالما المرجع `in_flight` حيّ (`E0505`). في `io_uring` الحقيقي لا يرى المترجم مؤشر النواة بالخلفية عند إلغاء `Future`، ولذلك تفرض `tokio-uring` نقل ملكية `Vec<u8>` واستعادته مع النتيجة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ندمج الطبقات كلها معًا؟** `Namespaces` تخفي الموارد لكنها لا تمنع استنزاف الذاكرة أو المعالج؛ `Cgroups v2` تفرض السقوف لكنها لا تخفي شبكة المضيف؛ إسقاط `Capabilities` مع `PR_SET_NO_NEW_PRIVS` يمنع تصعيد الصلاحيات؛ و`seccomp`/`Landlock` يغلقان الاستدعاءات الخطرة.
- **متى تتوقف الحاويات عن كفايتها؟** الحاويات تشترك في **نواة Linux واحدة**؛ أي ثغرة تصعيد صلاحيات في النواة (مثل ثغرة في `io_uring` أو `netfilter`) تكسر العزل. للأحمال متعددة المستأجرين غير الموثوقة تمامًا، أضف طبقة عزل عتادية عبر **MicroVM** (مثل Firecracker) أو نواة العزل في فضاء المستخدم (**gVisor**).

## خطأ شائع

> **الخطأ:** إلغاء (`Drop`) عملية `io_uring` معلَّقة تعتمد على مرجع مكدس `&mut [u8]` مثل `epoll`، أو منح الحاوية `CAP_SYS_ADMIN` أو `chroot` ظنًا أنها «معزولة».
> **التصحيح:** استخدم نموذج **نقل الملكية المؤقت (Ownership-Passing)** (`tokio-uring`) ولا تحرّر المخزن قبل استلام `CQE` الأصلي (حتى مع `IORING_OP_ASYNC_CANCEL`). وللعزل استخدم `pivot_root` داخل `MNT NS` مع إسقاط جميع `Capabilities` وتفعيل `PR_SET_NO_NEW_PRIVS` و`seccomp`.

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
    fn try_alloc(&mut self, kb: u64) -> bool {
        match self.mem_used_kb.checked_add(kb) {
            Some(next_used) if next_used <= self.mem_max_kb => {
                self.mem_used_kb = next_used;
                true
            }
            _ => false,
        }
    }
    fn release(&mut self, kb: u64) {
        self.mem_used_kb = self.mem_used_kb.saturating_sub(kb);
    }
}
let mut cg = CgroupV2 { mem_max_kb: 100, mem_used_kb: 80 };
assert!(!cg.try_alloc(30));
cg.release(50);
assert_eq!(cg.mem_used_kb, 30);
assert!(cg.try_alloc(30));
assert_eq!(cg.mem_used_kb, 60);
```

**لماذا يحفظ هذا التنفيذ المحاسبة الدقيقة؟**
عندما يكون الاستهلاك `80KB` ضمن سقف `100KB` يرفض `try_alloc(30)` الطلب دون تعديل الحالة. بعد تحرير `50KB` عبر `release` (باستخدام `saturating_sub` لمنع الفيضان السفلي) ينخفض الاستهلاك إلى `30KB`، فيقبل `try_alloc(30)` الطلب ويُحدّث `cg.mem_used_kb` فعليًا إلى `60KB` عبر `checked_add`.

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

> **ملاحظة توزيعات Linux الحديثة (`AppArmor`):** في **Ubuntu 24.04+** يُقيّد `unshare --user` افتراضيًا عبر `kernel.apparmor_restrict_unprivileged_userns=1`، فيتطلب ملف تعريف أمني لوحدة التحكم بالوصول الإلزامي (AppArmor) مناسبًا.

| الطبقة | الآلية في نواة Linux | ماذا تعزل أو تقيّد؟ |
| --- | --- | --- |
| **`io_uring`** (`tokio-uring`) | حلقتا `SQ`/`CQ` + `Fixed Buffers` + استطلاع النواة (`SQPOLL`) | تقلّل تبديلات السياق بنموذج التنفيذ الاستباقي (`Proactor`) |
| **`Namespaces` (8)** + `pivot_root` | `USER`, `PID`, `NET`, `MNT`, `IPC`, `UTS`, `CGROUP`, `TIME` | تعزل الرؤية تمامًا وتمنع هروب `chroot` |
| **`Cgroups v2`** | `memory.max`, `memory.high`, `pids.max`, `cpu.max`, `io.max` | توقف استنزاف الذاكرة وFork Bombs وتفرض حصص CPU/IO |
| **`Capabilities` + `NO_NEW_PRIVS`** | إسقاط كل الصلاحيات + `prctl` + جذر للقراءة فقط | تمنع تصعيد الصلاحيات عبر `setuid` وتعديل الثنائيات |
| **`seccomp` + `Landlock`** | قائمة بيضاء لاستدعاءات النظام (`Syscalls`) وتقييد المسارات ([الدرس 10.3](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md)) | تقلّل سطح هجوم النواة (وتحظر `io_uring_setup` لغير الموثوق) |

### 3. تحصين حدود تحميل سياسة العزل (`BoundedSyscallSet`، `deny_unknown_fields`، و`[a-z_][a-z0-9_]*`)

عند تحميل سياسة عزل من ملف `JSON` غير موثوق، إذا نسخ المحلّل اسم نداء النظام إلى الكومة قبل التحقق من سقف القائمة البيضاء، يستطيع المهاجم استنزاف الذاكرة (`OOM DoS`) أو فرض إعادة تخصيص غير محدودة قبل لحظة الرفض.

يعمل **التحقق المسبق قبل التخصيص (`Pre-Allocation Bound`)** مثل **حارس القاعة الذي يعدّ التذاكر عند الباب قبل طباعة بطاقة دخول لكل ضيف** فيرفض الضيف رقم `65` فورًا دون طباعة بطاقة؛ ومع ذلك يحتاج المحلّل التدفّقي أيضًا إلى تجاوز العنصر الزائد عبر `serde::de::IgnoredAny` دون تخصيص `String` مملوك مع فرض سقف إعادة تخصيص محدود صراحةً في الاختبارات.

يغلق التحصين أربع ثغرات عند حدود الإدخال في [`examples/level-11-security/src/policy/isolation.rs`](../examples/level-11-security/src/policy/isolation.rs):

1. **الزائر التدفّقي المقيَّد مسبقًا (`BoundedSyscallSet` عبر `serde::de::Visitor`):** يقرأ العناصر ما دام `seen < MAX_ALLOWED_SYSCALLS` (`64`) فقط، ويرفض أي نص يتجاوز `MAX_SYSCALL_NAME_LEN` (`64` بايت) في `visit_str` قبل نسخه للكومة؛ وعند بلوغ السقف يفحص وجود عنصر إضافي عبر `de::IgnoredAny` ليرفضه فورًا دون تخصيص أي `String` جديد.
2. **الفشل المغلق بـ `#[serde(deny_unknown_fields)]`:** يمنع قبول مفاتيح خاطئة إملائيًا مثل `drop_all_cap` بدل `drop_all_caps` التي كانت ستُتجاهل بصمت افتراضيًا.
3. **قاعدة معرّفات Linux الصارمة `[a-z_][a-z0-9_]*`:** ترفض النصوص الفارغة والمحارف الكبيرة والبايت الصفري (`"read\0"`) ومحاولات اختراق المسار (`"../read"`).
4. **التحقق أحادي المرور وسقف إعادة التخصيص المحدود:** تفحص `validate_baseline` المجموعة مرّةً واحدةً عبر `extract_if` بصفر تخصيص، وتتحقق اختبارات [`examples/level-11-security/tests/allocation_budgets.rs`](../examples/level-11-security/tests/allocation_budgets.rs) من سقف إعادة تخصيص محدود صراحةً بدل `usize::MAX`.

| المقارنة | الفحص بعد التخصيص (`Post-Alloc`) | الزائر المقيَّد مسبقًا (`Pre-Alloc + IgnoredAny`) |
| --- | --- | --- |
| **متى يُكتشف العنصر `65`؟** | بعد نسخ الاسم رقم `65` إلى الكومة | قبل أي تخصيص `String` عبر `IgnoredAny` |
| **أثر نص طوله `100 MiB`** | يخصّص `100 MiB` ثم يرفض (`OOM DoS`) | يرفض من الشريحة المستعارة قبل النسخ |
| **سقف إعادة التخصيص في الاختبار** | مفتوح (`usize::MAX`) يخفي التراجعات | سقف عددي صريح وصارم في `AllocDelta` |

يوضّح المقتطف التالي الجمع بين التحقق المسبق قبل التخصيص وفحص معرّفات Linux الصارمة:

```rust
const MAX_SYSCALL_NAME_LEN: usize = 64;
fn is_valid_syscall_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SYSCALL_NAME_LEN
        && matches!(bytes[0], b'a'..=b'z' | b'_')
        && bytes[1..].iter().all(|ch| matches!(ch, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}
assert!(is_valid_syscall_name("read"));
assert!(!is_valid_syscall_name("READ") && !is_valid_syscall_name(""));
```

**لماذا نفحص الاسم على `&[u8]` قبل أي تخصيص؟** تتحقّق `is_valid_syscall_name` من الطول ونمط `[a-z_][a-z0-9_]*` بصفر تخصيص، فتقبل `"read"` وترفض الحروف الكبيرة مثل `"READ"` والنصوص الفارغة فورًا.

ثانيًا، تفحص `collect_bounded_syscalls` سقف القائمة البيضاء `MAX_ALLOWED_SYSCALLS` قبل استدعاء `to_owned()` (كما يفعل الزائر التدفّقي المقيَّد مع `de::IgnoredAny` في [`isolation.rs`](../examples/level-11-security/src/policy/isolation.rs)):

```rust
const MAX_ALLOWED_SYSCALLS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyscallListError {
    TooManyEntries,
    InvalidSyscallName,
}

fn collect_bounded_syscalls(raw: &[&str]) -> Result<Vec<String>, SyscallListError> {
    let mut out = Vec::with_capacity(raw.len().min(MAX_ALLOWED_SYSCALLS));
    for &name in raw {
        if out.len() >= MAX_ALLOWED_SYSCALLS {
            return Err(SyscallListError::TooManyEntries);
        }
        if !name.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'_')) {
            return Err(SyscallListError::InvalidSyscallName);
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

assert_eq!(collect_bounded_syscalls(&["READ"]), Err(SyscallListError::InvalidSyscallName));
```

**كيف تغلق `collect_bounded_syscalls` استنزاف الذاكرة؟** تفحص `out.len() >= MAX_ALLOWED_SYSCALLS` وصحة الاسم قبل استدعاء `name.to_owned()` فتتوقف عند العنصر الزائد بلا تخصيص إضافي، وهو المبدأ نفسه الذي يطبّقه `BoundedSyscallSet` تدفّقيًا عبر `de::IgnoredAny`.

- **حصص الذاكرة والعمليات في `cgroup.rs`:** يضبط [`examples/level-11-security/src/cgroup.rs`](../examples/level-11-security/src/cgroup.rs) (`CgroupV2` و`CgroupError` و`try_admit`) قبول العمليات بتراجع ذرّي عند تجاوز السقف.
- **آلة حالة سياسة العزل في `isolation.rs`:** يفرض [`examples/level-11-security/src/policy/isolation.rs`](../examples/level-11-security/src/policy/isolation.rs) انتقال `IsolationPolicy<S: PolicyState>` من `Unvalidated` إلى `Validated` مع `CapabilityPolicy` و`RootfsMode` و`PolicyViolation`.
- **التحقق من التخصيص ومخازن المكدس:** تؤكّد [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator`) و[`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`assert_send_sync`) مع [`examples/stack-buf-primitives/src/lib.rs`](../examples/stack-buf-primitives/src/lib.rs) بقاء التخصيصات ضمن سقف صريح.

---

- اعتمد **`io_uring`** (`tokio-uring`) بنموذج **نقل ملكية المخازن (`Vec<u8>`)** لمنع `Use-After-Free` عند إلغاء العملية المؤجّلة (`Future`)، واحظر `io_uring_setup` بـ `seccomp` للحاويات غير الموثوقة.
- اجمع **مساحات الأسماء الثماني (`8 Namespaces`)** + **`pivot_root`** + **`Cgroups v2`** + إسقاط **`Capabilities`** + **`PR_SET_NO_NEW_PRIVS`** + **`read_only_rootfs`** + **`seccomp`/`Landlock`**.
- احسب حدود الموارد بـ `checked_add(...).filter(...).ok_or(...)?` وحصّن سياسات العزل بـ `BoundedSyscallSet` و`#[serde(deny_unknown_fields)]` وفحص `validate_baseline` أحادي المرور بلا `.expect()`.

**المصادر:** [Efficient IO with `io_uring`](https://kernel.dk/io_uring.pdf)، [`tokio-uring`](https://docs.rs/tokio-uring/)، Linux [`namespaces(7)`](https://man7.org/linux/man-pages/man7/namespaces.7.html)، [`pivot_root(2)`](https://man7.org/linux/man-pages/man2/pivot_root.2.html)، [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html)، [`prctl(2)`](https://man7.org/linux/man-pages/man2/prctl.2.html) و [`cgroups(7)`](https://man7.org/linux/man-pages/man7/cgroups.7.html) ([cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)) | **السابق:** [11.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md) | **التالي:** [11.5 أمن سلسلة التوريد والمراقبة الموزّعة](05-supply-chain-sbom-slsa-and-observability.md) | **الدليل:** [دليل المستوى](./README.md)
