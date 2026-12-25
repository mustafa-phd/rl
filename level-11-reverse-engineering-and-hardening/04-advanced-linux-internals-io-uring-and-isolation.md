# 11.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)

للوصول إلى أعلى إنتاجية إدخال/إخراج في Linux مع أقصى عزل للعمليات، يجمع مهندس النظم بين **`io_uring`** (حلقتا ذاكرة مشتركة `SQ`/`CQ` بنموذج **Proactor** تُرسل دفعات I/O باستدعاء نظام واحد) وبين **عزل الحاويات متعدد الطبقات**: **`Namespaces`** الثمانية (عزل الرؤية) مع **`pivot_root`**، و **`Cgroups v2`** (سقوف الموارد الموحّدة)، وإسقاط **`Capabilities`** مع **`PR_SET_NO_NEW_PRIVS`** ونظام ملفات جذري للقراءة فقط فوق **`seccomp`/Landlock**.

**خريطة الدرس:** نبدأ بمعمارية `io_uring` (حلقات `SQ`/`CQ` ونموذج Proactor) وعزل `Namespaces`/`Cgroups v2`/`Capabilities`، ثم نفكّك تراكيب Rust الحاكمة (نقل ملكية `Vec<u8>` والتراجع الذرّي بـ `checked_add`/`filter`/`ok_or`)، ثم نطبّق محاكاة `io_uring` مع سقوف `Cgroups v2`، ثم نحصّن حدود تحميل سياسة العزل (`BoundedSyscallSet` و`deny_unknown_fields` وقواعد معرّفات `[a-z_][a-z0-9_]*`)، ونختم بطبقات عزل Linux المتكاملة.

## 1. معمارية `io_uring` العميقة: الحلقات المشتركة ونموذج Proactor

### حلقتا الذاكرة المشتركة (`SQ` / `CQ`) دون أقفال (`Lock-Free Ring Buffers`)

يوضّح المخطط التالي مسار الطلبات في `io_uring` عبر حلقتَي الذاكرة المشتركة (`mmap`) مع نقل ملكية المخزن (`Vec<u8>`) حتى وصول حدث الإتمام:

```text
  User Space (Rust / tokio-uring)                    Linux Kernel (io_uring)
+----------------------------------+               +----------------------------------+
| 1) نقل ملكية Vec<u8> + كتابة SQE  |               | 2) استهلاك دفعة SQE (Acquire)    |
|    تحديث SQ.tail (Release)        |               |    وتنفيذ DMA/I/O على المخزن      |
+----------------+-----------------+               +-----------------+----------------+
                 │               mmap Shared Memory                  │
                 ▼         ┌───────────────────────────┐             │
         [ SQ Ring ] ─────▶│ SQE[0] │ SQE[1] │ SQE[2]  │─────────────┘
          (1 syscall:      └───────────────────────────┘
         io_uring_enter)   ┌───────────────────────────┐
         [ CQ Ring ] ◀─────│ CQE[0] │ CQE[1] │ CQE[2]  │◀────────────┐
          (0 syscalls      └───────────────────────────┘             │
           للقراءة!)                                                 │
+----------------------------------+               +-----------------+----------------+
| 4) استعادة (Result, Vec<u8>)     |               | 3) كتابة CQE (user_data, res)    |
|    بأمان بعد CQE فقط              |               |    وتحديث CQ.tail (Release)      |
+----------------------------------+               +----------------------------------+
```

في `io_uring` تُشارك مساحة المستخدم والنواة منطقتَي ذاكرة عبر `mmap()` دون نسخ متكرر ولا أقفال متبادلة:
- **حلقة الإرسال (`SQ` — Submission Queue):** يكتب التطبيق فيها أوصاف العمليات (**SQE** — Submission Queue Entry، مثل قراءة ملف أو إرسال مقبس) ويحدّث مؤشر الذيل (`tail`) بعملية ذرّية مع حاجز ذاكرة (`Release`)؛ فتقرؤها النواة بدفعة واحدة عبر استدعاء نظام واحد فقط (`io_uring_enter`).
- **حلقة الإتمام (`CQ` — Completion Queue):** تكتب النواة فيها نتائج العمليات المكتملة (**CQE** — Completion Queue Entry: المعرّف `user_data` وعدد البايتات أو رمز الخطأ `res`) وتحدّث ذيلها؛ فيسحبها التطبيق مباشرة من الذاكرة المشتركة **بصفر استدعاءات نظام** عند التوفّر.

### مقارنة: نموذج Proactor (`io_uring`) مقابل Reactor (`epoll`)

| المعيار | Reactor (`epoll` — مبني على الجاهزية) | Proactor (`io_uring` — مبني على الإتمام) |
| --- | --- | --- |
| **آلية التنفيذ** | النواة تُعلم أن المقبس *جاهز*، ثم يستدعي التطبيق `read`/`write` بنفسه (استدعاء نظام لكل عملية) | التطبيق يُسلّم الطلب والمخزن في `SQ`، والنواة تنفّذ I/O بالخلفية وتُرجع النتيجة المكتملة في `CQ` |
| **عمليات الملفات (Disk I/O)** | `epoll_ctl` يرفض الملفات العادية بالخطأ `EPERM`، بينما `select`/`poll` تُعيد جاهزية فورية وتُحجب في `read` (لذا تعتمد بيئات التشغيل على Blocking Thread Pool) | غير متزامن حقيقي للملفات والمقابس معًا عبر `SQ`/`CQ` وعمال النواة الداخليين |
| **ملكية المخزن (`Buffer`)** | مرجع مستعار `&mut [u8]` يكفي لأن النواة لا تحتفظ بالمؤشر بعد عودة `read()` | **يجب نقل الملكية (`Ownership-Passing`)** لأن النواة تكتب في العنوان بعد عودة الخيط |
| **تكلفة إلغاء `Future`** | `Future::drop` آمن فوريًا (لا عملية DMA/كتابة جارية في الذاكرة) | `Future::drop` مع مرجع مستعار يسبّب **Use-After-Free** فوريًا! |

### لماذا يسبّب `Future::drop` ثغرة Use-After-Free مع `&mut [u8]` — وكيف يحلّها `tokio-uring`؟
في Rust المعتاد (`tokio` فوق `epoll`)، إلغاء `Future` يتم ببساطة بإسقاطه (`Drop`)؛ فتُحرَّر متغيراته المحلية على المكدس أو الكومة فورًا. لكن مع **`io_uring`** تكون النواة قد استلمت **مؤشر المخزن الخام** وبدأت نقل البيانات بالخلفية (DMA / Page Cache copy):
- لو كان المخزن مرجعًا مستعارًا `&mut [u8]` على مكدس دالة `async` وأُسقط الـ `Future` (بسبب `timeout` أو `select!`)، يُحرَّر إطار المكدس وتُعاد تهيئته لبيانات أخرى بينما النواة ما زالت تكتب في العنوان القديم — **تلف ذاكرة صامت و Use-After-Free خطير!**
- **الحل (Ownership-Passing في `tokio-uring`):** تنقل الدالة ملكية المخزن المخصَّص على الكومة (`Vec<u8>`) بالكامل إلى العملية غير المتزامنة، وتعيده مع النتيجة كزوج `(io::Result<usize>, Vec<u8>)` عند وصول الـ `CQE`. إذا أُسقط الـ `Future` قبل الإتمام، **تُبقي بيئة التشغيل (`tokio-uring`) المخزن حيًا** في جدول العمليات المعلَّقة ولا تحرّره إلا بعد وصول الـ `CQE` من النواة.

### تحسينات الأداء المتقدمة ومقايضاتها (`Fixed Buffers`, `SQPOLL`, `ASYNC_CANCEL`)
- **المخازن المسجَّلة/الثابتة (`Registered / Fixed Buffers` — `IORING_REGISTER_BUFFERS`):** في كل عملية I/O عادية تُثبّت النواة صفحات ذاكرة المستخدم (`get_user_pages`) ثم تفكّها؛ تسجيل مصفوفة مخازن مسبقًا يُزيل هذه الكلفة تمامًا، لكنه يحجز تلك الذاكرة مثبتةً ضمن سقف `RLIMIT_MEMLOCK` / `memory.max`.
- **الاستطلاع من النواة (`SQPOLL` — `IORING_SETUP_SQPOLL`):** يُنشئ خيطًا داخل النواة يستطلع حلقة `SQ` باستمرار؛ فيُرسل التطبيق عمليات I/O **بصفر استدعاءات نظام** طالما الخيط نشط. **المقايضة:** يستهلك نواة معالج كاملة عند الضغط، وقد يتطلب صلاحيات أعلى (`CAP_SYS_NICE` أو ضبطًا خاصًا في النوى الأقدم) — لذا لا يلائم إلا أحمال I/O فائقة الكثافة.
- **الإلغاء غير المتزامن (`IORING_OP_ASYNC_CANCEL`):** يرسل طلبًا للنواة لإلغاء عملية معلَّقة، لكنه **سباق غير مضمون الفورية** (قد تكون العملية قد اكتملت للتو قبل وصول الإلغاء)؛ لذا يظل من المحظور تحرير المخزن قبل استلام `CQE` العملية الأصلية نفسها!
- **تحسينات Linux 6.x الحديثة (`io_uring`):** رايتا **`IORING_SETUP_SINGLE_ISSUER`** مع **`IORING_SETUP_COOP_TASKRUN`** تُقلّلان التزامن الداخلي والمقاطعات بين الأنوية عند تخصيص الحلقة لخيط واحد، وتسجيل الواصفات **`IORING_REGISTER_FILES` (Fixed FDs)** يُزيل كلفة عدّاد المراجع الذرّي للملفات في كل عملية، بينما تتيح **`Multishot Accept/Recv`** إصدار `SQE` واحد يستقبل عدة اتصالات أو حزم متتالية عبر عدة `CQE` دون إعادة إرسال الطلب.
- **تحذير حول `user_data`:** الحقل `user_data` (`u64`) يُعاد كما هو في `CQE` لربط النتيجة بالطلب؛ احرص على **فرادته** وسلامة عمره (مثل فهرس في جدول `Slab` أو معرّف رمزي) ولا تستعمله أبدًا كمؤشر خام (`*mut T`) بعد `drop` الكائن وإلا وقعت في **Use-After-Free** فوري عند وصول الـ `CQE`.
- **سطح هجوم النواة (`Kernel Attack Surface`):** لأن `io_uring` يعرض مسارات معقّدة داخل النواة شهدت ثغرات تصعيد صلاحيات تاريخيًا، تمنع سياسة **`seccomp` الافتراضية في Docker و Kubernetes** استدعاءات `io_uring_setup` و `io_uring_enter` و `io_uring_register`. فعّله فقط للخدمات الموثوقة عالية الأداء فوق نواة محدَّثة، واحظره للحاويات غير الموثوقة.

---

## 2. عزل العمليات والحاويات العميق (`Namespaces` + `Cgroups v2` + `Capabilities`)

**حدود الملكية والترابط المنهجي:**

- **الأسس في المستوى 10:** يمتلك [10.3 استدعاءات النظام وعزل العمليات](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md) مرجع `seccomp-bpf` (`AUDIT_ARCH` و`PR_SET_NO_NEW_PRIVS`) و`Landlock LSM` و`openat2`/`cap-std` وفصل الامتيازات، بينما يغطّي [10.4 تقنية eBPF ومراقبة النواة والشبكة (`aya`)](../level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md) `XDP` و`Tracepoints` و`BPF_LSM`.
- **نطاق هذا الدرس (`11.4`):** يبني فوق تلك الطبقات ليتخصص في **`io_uring`** (`tokio-uring`) وعزل الحاويات متعدد الطبقات (**الـ 8 `Namespaces`**، `pivot_root`، سقوف **`Cgroups v2`**، وإسقاط **`Capabilities`**).

### مساحات الأسماء الثمانية في Linux (`8 Namespaces`) و `pivot_root` مقابل `chroot`
الحاوية في Linux ليست آلة افتراضية؛ بل عملية عادية مقصوصة الرؤية عبر **8 مساحات أسماء (`Namespaces`)**:

| مساحة الاسم (`Namespace`) | ماذا تعزل بدقة؟ | ملاحظة أمنية حاسمة |
| --- | --- | --- |
| **`USER`** | خريطة معرّفات المستخدمين والمجموعات (`UID`/`GID`) | تتيح تشغيل العملية كـ `UID 0` داخل الحاوية بينما تقابل مستخدمًا بلا صلاحيات على المضيف (**Rootless**) |
| **`PID`** | شجرة العمليات (ترى العملية نفسها `PID 1`) | تمنع رؤية أو إرسال إشارات (`kill`) لعمليات المضيف والحاويات الأخرى |
| **`NET`** | بطاقات الشبكة، جداول التوجيه، والمنافذ | تعزل حركة الشبكة تمامًا؛ بدون ربط جسر/`veth` لا تملك العملية أي منفذ خارجي |
| **`MNT`** | شجرة نقاط التركيب (`Mount Table`) ونظام الملفات | أساس فصل جذر الحاوية عن جذر المضيف عبر `pivot_root` |
| **`IPC`** | طوابير الرسائل، الذاكرة المشتركة (`shm`)، والـ Semaphores | تمنع التنصّت أو التلاعب بذاكرة `System V` / `POSIX IPC` المشتركة |
| **`UTS`** | اسم المضيف (`hostname`) واسم النطاق (`domainname`) | تعزل الهوية الشبكية والبيئية للحاوية |
| **`CGROUP`** | رؤية مسار `/proc/self/cgroup` وشجرة Cgroups | تخفي بنية المضيف وتُظهر الحاوية وكأنها في جذر شجرة Cgroups الخاصة بها |
| **`TIME`** | إزاحات ساعتَي `CLOCK_MONOTONIC` و `CLOCK_BOOTTIME` (أُضيفت في Linux 5.6؛ ولا تغيّر ساعة الجدار `CLOCK_REALTIME`) | تمنع كشف مدة تشغيل المضيف (uptime fingerprinting) وتحافظ على استمرارية الساعات الرتيبة عند حفظ/استعادة وترحيل الحاويات (checkpoint/restore) |

- **لماذا `pivot_root` بدل `chroot`؟** استدعاء `chroot` يغيّر مسار البحث عن الجذر `/` للعملية فقط دون فصل شجرة التركيب الأصلية؛ فإذا امتلكت العملية (أو مهاجم بـ `CAP_SYS_CHROOT`) مقبض مجلد مفتوح خارج الجذر أو نفّذ `chroot` متداخلًا مع `fchdir` وصعد عبر `../../../` **يهرب خارج السجن (`chroot escape`)**! أما **`pivot_root`** داخل **`MNT Namespace`** مخصّص فيستبدل نقطة تركيب الجذر نفسها، ثم يفصل الجذر القديم نهائيًا بـ `umount2(old_root, MNT_DETACH)` فلا يعود للمضيف أي مسار قابل للوصول.

### سقوف الموارد الموحّدة في `Cgroups v2` (`/sys/fs/cgroup/`)
على عكس `Cgroups v1` المجزّأة إلى أشجار منفصلة لكل متحكم، يفرض **`Cgroups v2`** شجرة هرمية موحّدة تمنع تضارب السياسات وتوفّر ضوابط دقيقة:
- **`cgroup.subtree_control` (التفويض من الأعلى للأسفل — Top-Down Delegation):** لا تظهر ملفات المتحكمات مثل `memory.max` و `pids.max` داخل مجموعة فرعية إلا بعد تفعيلها في `cgroup.subtree_control` للمجموعة الأب (مثل `+memory +pids`). ووفق **قاعدة منع العمليات الداخلية (`No Internal Processes`)**، يفشل التفعيل بالخطأ `EBUSY` إذا كانت مجموعة أب غير جذرية لا تزال تضم عمليات في `cgroup.procs`؛ لذا يُطبَّق التفويض بسلاسة من الجذر `/sys/fs/cgroup` أو من مجموعة أب فارغة.
- **`memory.max` و `memory.oom.group`:** السقف الصارم للذاكرة في النواة يُحدَّد بوحدة **البايت (`bytes`)** (مثل `67108864` لـ 64 MiB، وليس بالكيلوبايت كما في محاكي المثال التعليمي المبسط `mem_max_kb`)؛ تجاوزه يُفعّل **OOM Killer** داخل المجموعة فقط دون إسقاط المضيف. ضبط **`memory.oom.group = 1`** يضمن إنهاء جميع عمليات المجموعة ذرّيًا عند OOM بدل ترك خدمات مترابطة في حالة غير متسقة.
- **`memory.high`:** سقف ضغط ناعم (Throttling & Reclaim) يبطّئ العملية ويسترد صفحاتها مبكرًا قبل الاصطدام بـ `memory.max`.
- **`pids.max`:** السقف الصارم لعدد العمليات والخيوط؛ يوقف **Fork Bombs** فورًا بإرجاع `EAGAIN`.
- **`cpu.max`:** حصة المعالج بصيغة `<quota> <period>` بالميكروثانية (مثل `50000 100000` = 50% من نواة واحدة كحد أقصى).
- **`io.max`:** سقف قراءة/كتابة القرص لكل جهاز كتلي (`rbps`, `wbps`, `riops`, `wiops`) لمنع خنق I/O الجيران.

### صلاحيات Linux (`Capabilities`)، راية `PR_SET_NO_NEW_PRIVS`، وجذر القراءة فقط
- **تقسيم صلاحية الجذر (`Capabilities`):** بدل منح `root` كامل، يجزّئ Linux الصلاحيات: مثلًا **`CAP_NET_BIND_SERVICE`** تسمح فقط بالربط على المنافذ `< 1024` (محدودة الأثر)، بينما **`CAP_SYS_ADMIN`** تشمل التركيب والـ BPF وإدارة النواة وتُعدّ فعليًا **مكافئة لصلاحية `root` الكاملة**! القاعدة الذهبية: **أسقط جميع الـ Capabilities (`drop_all_caps = true`)** ولا تُبقِ إلا ما لا غنى عنه.
- **`PR_SET_NO_NEW_PRIVS` (`prctl`):** راية أحادية الاتجاه تبطل `setuid`/`setgid` و File Capabilities وتمهّد لتحميل `seccomp` بلا جذر (آليتها وتفاصيلها الكاملة في [درس 10.3](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md)).
- **نظام ملفات جذري للقراءة فقط (`Read-Only Rootfs`):** يمنع المهاجم (حتى لو اخترق التطبيق) من تعديل الثنائيات أو زرع ملفات دائمة؛ وتُخصَّص فقط مجلدات مؤقتة محدودة الحجم (`tmpfs` مع `noexec,nosuid,nodev`) عند الحاجة.

---

## 3. التأسيس التدريجي: نقل ملكية المخزن والتراجع الذرّي في Rust

قبل قراءة كود المحاكاة و `tokio-uring`، لنبنِ التركيبين الحاكمين لسلامة الذاكرة ومنع الفيضان العددي واحدًا تلو الآخر:

### اللبنة 1: نقل ملكية المخزن (`Vec<u8>` -> `(Result, Vec<u8>)`) لسلامة `io_uring`

عند تمرير `buf: Vec<u8>` بالقيمة إلى `io_uring`، لا تُنسَخ الـ 4096 بايت من الكومة، بل يُنقل رأس المتجه فقط (`24` بايت: مؤشر + طول + سعة). وبمجرد إتمام النواة للعملية تعيد الدالة ملكية `buf` نفسه مع النتيجة لإعادة استخدامه بلا إعادة تخصيص.

في المقابل، يمنع مدقق الاستعارة تحرير مخزن مستعار (`E0505`) أو إرجاع مرجع لمخزن محلي (`E0515`)، وهو ما يجعل نقل الملكية ضرورةً كي لا تكتب النواة في ذاكرة محرَّرة عند إلغاء `Future`:

```rust
fn simulate_read_at(mut buf: Vec<u8>, payload: &[u8]) -> (usize, Vec<u8>) {
    let n = payload.len().min(buf.len());
    buf[..n].copy_from_slice(&payload[..n]);
    (n, buf) // إعادة ملكية المخزن نفسه للمستدعي بعد إتمام العملية
}

let buf = vec![0u8; 8];
let (n, buf) = simulate_read_at(buf, b"uring");
assert_eq!(&buf[..n], b"uring");
```

### اللبنة 2: سلسلة التركيب الآمن والتراجع الذرّي (`checked_add` -> `filter` -> `ok_or`)

تُحقّق دالة حجز الحصص (في المثال أدناه و `CgroupV2::try_admit` داخل [`examples/level-11-security/src/cgroup.rs`](../examples/level-11-security/src/cgroup.rs)) منع الفيضان العددي والتراجع الذرّي عبر ثلاث خطوات متسلسلة:

1. **`checked_add(delta)`:** تجمع القيمتين وترجع `None` عند الفيضان بدل الالتفاف الصامت (`Wrapping`).
2. **`.filter(|&t| t <= limit)`:** تتحقق من السقف؛ فإن تجاوزه تحوّل `Some(t)` إلى `None`.
3. **`.ok_or("ENOMEM")?`:** تحوّل `None` إلى خطأ وتُخرج الدالة مبكرًا **قبل تعديل أي حقل في الحالة**:

```rust
fn check_quota(used: u64, delta: u64, limit: u64) -> Result<u64, &'static str> {
    used.checked_add(delta)
        .filter(|&total| total <= limit)
        .ok_or("ENOMEM (memory.max)")
}

assert_eq!(check_quota(8192, 1024, 65_536), Ok(9216));
assert_eq!(check_quota(8192, u64::MAX, 65_536), Err("ENOMEM (memory.max)"));
```

---

## مثال عملي: محاكاة حلقتَي `io_uring` (`SQ`/`CQ`) مع سقوف `Cgroups v2`

نجمع الآن محاكاة حلقتَي الإرسال والإتمام (`SQ`/`CQ`) في دفعة واحدة مع حجز الحصص الذرّي (`ContainerQuota`) الذي يتحقق من سقفَي الذاكرة والعمليات بعمليات حسابية آمنة ضد الفيض (`checked_add`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CqEntry { op_id: u32, result: i32 }
struct IoUringSim { sq: Vec<(u32, u32)>, cq: Vec<CqEntry> }
impl IoUringSim {
    fn submit_batch(&mut self) -> usize { // استدعاء نظام واحد (io_uring_enter) للدفعة كاملة!
        let n = self.sq.len();
        self.cq.extend(
            self.sq
                .drain(..)
                .map(|(op_id, len)| CqEntry { op_id, result: len as i32 }),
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
            .filter(|&t| t <= self.mem_limit_kb)
            .ok_or("ENOMEM (memory.max)")?;
        let next_tasks = self.tasks_used.checked_add(tasks)
            .filter(|&t| t <= self.task_limit)
            .ok_or("EAGAIN (pids.max)")?;
        self.mem_used_kb = next_mem;
        self.tasks_used = next_tasks;
        Ok(())
    }
}

let mut ring = IoUringSim { sq: vec![(1, 4096), (2, 512)], cq: Vec::new() };
assert_eq!((ring.submit_batch(), ring.cq[0]), (2, CqEntry { op_id: 1, result: 4096 }));
let mut quota = ContainerQuota { mem_limit_kb: 65_536, task_limit: 16, mem_used_kb: 0, tasks_used: 0 };
assert!(quota.reserve_budget(8192, 1).is_ok() && quota.reserve_budget(70_000, 1).is_err());
assert!(quota.reserve_budget(u64::MAX, 0).is_err() && quota.reserve_budget(u64::MAX - 8191, 0).is_err());
assert!(quota.reserve_budget(1024, u32::MAX).is_err() && quota.mem_used_kb == 8192);
println!("io_uring batch + container quota limits verified");
// io_uring batch + container quota limits verified
```

### قراءة بنقل الملكية بـ `tokio-uring` وعزل العملية بـ `unshare` و `Cgroups v2`

لأن النواة قد تظل تكتب في المخزن المؤقت حتى لو أُلغي الـ `Future`، يعتمد **`tokio-uring`** على نقل ملكية المخزن (`Vec<u8>`) كاملًا إلى `read_at(buf, 0)` ثم إعادته ضمن الزوج `(res, buf)` بعد وصول حدث الإتمام في `CQ` — فيستحيل حدوث `Use-After-Free` بسبب الإلغاء:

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

ولعزل العملية نفسها على مستوى النواة بحدود موارد صارمة وفضاءات أسماء مستقلة، طبّق أوامر `Cgroups v2` و `unshare` التالية:

```bash
# 1) فرض سقوف الموارد عبر Cgroups v2 (سقف 64 MiB للذاكرة و 16 عملية ضد Fork Bombs):
echo "+memory +pids" | sudo tee /sys/fs/cgroup/cgroup.subtree_control
sudo mkdir -p /sys/fs/cgroup/sandbox_app
echo 67108864 | sudo tee /sys/fs/cgroup/sandbox_app/memory.max
echo 16       | sudo tee /sys/fs/cgroup/sandbox_app/pids.max
echo $$       | sudo tee /sys/fs/cgroup/sandbox_app/cgroup.procs

# 2) إطلاق الخدمة داخل Namespaces معزولة (User/PID/Net/Mount) بلا صلاحيات مضيف (مع --mount-proc لإعادة تحميل /proc لفضاء PID الجديد وإخفاء عمليات المضيف):
unshare --user --map-root-user --pid --fork --net --mount --mount-proc ./my_app
```

> **ملاحظة توزيعات Linux الحديثة (`AppArmor`):** في توزيعات مثل **Ubuntu 24.04+** يُقيّد `unshare --user` افتراضيًا عبر **AppArmor** (`kernel.apparmor_restrict_unprivileged_userns=1`) لتقليص سطح هجوم النواة، فلا يعمل للمستخدم غير المميّز إلا بملف تعريف AppArmor مناسب أو صلاحية مخصّصة.

---

## 4. تحصين حدود تحميل سياسة العزل (`Streaming Serde` ومعرّفات `seccomp`)

عند تحميل سياسة عزل من ملف JSON أو طلب تحكّم خارجي، لا يكفي التحقق من السياسة *بعد* اكتمال فك التسلسل؛ لأن الثغرة تقع عند **حدود الإدخال نفسها** قبل أن تصل القيمة إلى دالة التحقق من خط الأساس. يغلق التحصين الجذري ثلاث ثغرات متكاملة عند هذا الحد:

### 1) لماذا يتفوّق زائر `serde` التدفّقي (`BoundedSyscallSet`) على الفحص بعد التحليل؟

لو فككت قائمة الاستدعاءات مباشرةً إلى `BTreeSet<Cow<'static, str>>` ثم فحصت طول المجموعة لاحقًا، فإن المهاجم يُغرق الخادم بمصفوفة فيها مليون عنصر أو نص بحجم مئات الميجابايت فيستنزف الذاكرة (**OOM DoS**) قبل أن يصل التنفيذ أصلًا إلى سطر التحقق!

في المقابل، يعترض **الزائر التدفّقي (`serde::de::Visitor`)** كل عنصر *أثناء* القراءة من التدفق: يرفض أي نص يتجاوز `MAX_SYSCALL_NAME_LEN` (`64` بايت) في `visit_str` **قبل** نسخه إلى الكومة، ويرفض المصفوفة فور تجاوز عدّاد العناصر المقروءة `MAX_ALLOWED_SYSCALLS` (`64` عنصرًا — بما يشمل العناصر المكررة لمنع استنزاف المعالج بفيضان التكرار).

| المقارنة | الفحص بعد فك التسلسل (`Post-Parse`) | الزائر التدفّقي (`BoundedSyscallSet`) |
| --- | --- | --- |
| **متى يُكتشف التجاوز؟** | بعد تخصيص كامل المصفوفة والنصوص على الكومة | فور وصول العنصر رقم `65` أو النص ذي الطول `65` |
| **أثر نص طوله 100 MiB** | يخصّص 100 MiB ثم يرفض (ثغرة OOM DoS) | يرفض من الشريحة المستعارة قبل أي نسخ للنص |
| **أثر تكرار `"read"` مليون مرة** | يستهلك المعالج كاملًا في إدراجها بـ `BTreeSet` | يوقف القراءة عند العنصر `65` عبر عدّاد `seen` |

### 2) لماذا تمنع السمة `#[serde(deny_unknown_fields)]` أخطاء مفاتيح الأمن الصامتة؟

في الإعداد الافتراضي لـ `serde` تُهمَل أي مفاتيح غير معروفة بصمت. لو أخطأ مشغّل في كتابة مفتاح أمني (مثل `drop_all_cap` بدل `drop_all_caps` أو أضاف حقلًا مهجورًا)، قد يظن أن الضابط مُفعَّل بينما تجاهله المحلّل! فرض `#[serde(deny_unknown_fields)]` على بنية السلك يجعل المحلّل **يفشل مغلقًا (`Fail-Closed`)** فور رؤية أي مفتاح غير معرَّف.

### 3) لماذا تفرض بوابة التحقق قاعدة معرّفات Linux الصارمة `[a-z_][a-z0-9_]*`؟

الاكتفاء بفحص عدم فراغ القائمة يسمح بمرور نصوص فاسدة مثل `""` أو `"read\0"` أو `"read\n"` أو `"READ"` أو `"../read"` إلى حالة السياسة الموثّقة.

إذا مُرِّرت هذه القيم لاحقًا إلى مولّد قواعد `seccomp` أو سجل تدقيق، فإن بايتات التحكم (`\0`/`\n`) أو رموز المسار (`../`) تفتح باب التهريب؛ بينما أسماء استدعاءات نواة Linux الحقيقية تتبع دومًا النمط ASCII الصارم `[a-z_][a-z0-9_]*` بطول `1..=64` بايت.

يوضّح المقتطف التالي دالة التحقق النقية التي تفحص كل بايت بصفر تخصيص قبل السماح بترقية السياسة إلى الحالة الموثّقة:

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

assert!(is_valid_syscall_name("read"));
assert!(is_valid_syscall_name("openat2"));
assert!(!is_valid_syscall_name(""));
assert!(!is_valid_syscall_name("read\0"));
assert!(!is_valid_syscall_name("READ"));
assert!(!is_valid_syscall_name("../read"));
println!("strict Linux syscall validator verified");
// strict Linux syscall validator verified
```

> **حزمة عملية:** جرّب `CgroupV2::try_admit` في `cgroup.rs` و `IsolationPolicy` مع `MAX_ALLOWED_SYSCALLS` و `MAX_SYSCALL_NAME_LEN` و `is_valid_syscall_name` في `policy/isolation.rs` داخل [`examples/level-11-security`](../examples/level-11-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `CgroupV2::try_admit` و`IsolationPolicy::validate_baseline` (بسقف `MAX_ALLOWED_SYSCALLS` وقواعد `[a-z_][a-z0-9_]*`) من اختبارات فاشلة بصفر تبعيات في [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.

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

**لماذا يفشل؟** يمنع مترجم Rust تحريك أو تحرير `buf` طالما المرجع `in_flight` حيّ (`E0505`). في `io_uring` الحقيقي لا يرى المترجم مؤشر النواة بالخلفية عند إلغاء `Future`؛ فلو حُرّر المخزن قبل وصول حدث `CQ` لحدث **Use-After-Free**، ولذلك تفرض **`tokio-uring`** تمرير ملكية `Vec<u8>` واستعادته مع النتيجة.

---

## طبقات عزل Linux المتكاملة (`Namespaces` + `Cgroups v2` + `Capabilities` + `seccomp`/`Landlock`)

| الطبقة | الآلية في نواة Linux | ماذا تعزل أو تقيّد؟ |
| --- | --- | --- |
| **`io_uring`** (`tokio-uring`) | حلقتا `SQ`/`CQ` مشتركتان + `Fixed Buffers` + `SQPOLL` | تقلّل تبديلات السياق لعمليات الملفات والشبكة الكثيفة بنموذج Proactor |
| **`Namespaces` (8)** + **`pivot_root`** | `USER`, `PID`, `NET`, `MNT`, `IPC`, `UTS`, `CGROUP`, `TIME` | تعزل الرؤية تمامًا؛ `USER NS` يتيح جذرًا بلا صلاحيات مضيف، و `pivot_root` يمنع هروب `chroot` |
| **`Cgroups v2`** (`/sys/fs/cgroup/`) | `memory.max`, `memory.high`, `pids.max`, `cpu.max`, `io.max` | توقف استنزاف الذاكرة و Fork Bombs وتفرض حصص المعالج والقرص |
| **`Capabilities` + `NO_NEW_PRIVS` + `RO rootfs`** | إسقاط `CAP_SYS_ADMIN` وكل الصلاحيات + `prctl` + جذر للقراءة فقط | تمنع تصعيد الصلاحيات عبر `setuid` وتمنع تعديل الثنائيات على القرص |
| **`seccomp` + `Landlock`** ([درس 10.3](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md)) | قائمة بيضاء للـ Syscalls وتقييد المسارات | تقلّل سطح هجوم النواة (وتحظر `io_uring_setup` و `ptrace` للحاويات غير الموثوقة!) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ندمج الطبقات كلها معًا؟** `Namespaces` تخفي الموارد لكنها لا تمنع التهام 100% من RAM أو CPU؛ `Cgroups v2` تفرض السقوف لكنها لا تخفي شبكة المضيف؛ إسقاط `Capabilities` مع `PR_SET_NO_NEW_PRIVS` يمنع تصعيد الصلاحيات؛ و `seccomp`/Landlock يغلقان الـ Syscalls الخطرة.
- **متى تتوقف الحاويات عن كفايتها؟** الحاويات تشترك في **نواة Linux واحدة**؛ أي ثغرة تصعيد صلاحيات في النواة (مثل ثغرة في `io_uring` أو `netfilter`) تكسر العزل. للعمل متعدد المستأجرين غير الموثوق تمامًا، أضف طبقة عزل عتادية عبر **MicroVM** (مثل Firecracker) أو **gVisor**.

## خطأ شائع

> **الخطأ:** إلغاء (`Drop`) عملية `io_uring` معلَّقة تعتمد على مرجع مكدس `&mut [u8]` مثل `epoll`، أو منح الحاوية `CAP_SYS_ADMIN` / `chroot` ظنًا أنها "معزولة".
> **التصحيح:** `epoll` يُعلم بالجاهزية فقط بينما `io_uring` يحتفظ بمؤشر المخزن في النواة حتى إتمام `CQ`؛ استخدم نموذج **Ownership-Passing** (`tokio-uring`) ولا تحرّر المخزن قبل استلام `CQE` الأصلي (حتى مع `IORING_OP_ASYNC_CANCEL`). وللعزل استخدم `pivot_root` داخل `MNT NS` مع إسقاط جميع الـ `Capabilities` وتفعيل `PR_SET_NO_NEW_PRIVS` و `seccomp`.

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

أضف إلى `CgroupV2` دالة `release(&mut self, kb: u64)` باستخدام `saturating_sub` لتحرير الذاكرة دون Underflow، وتحقّق أن التحرير يسمح بقبول طلب كان مرفوضًا.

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

- اعتمد **`io_uring`** (`tokio-uring`) بنموذج **نقل ملكية المخازن (`Vec<u8>`)** لمنع Use-After-Free عند إلغاء الـ `Future`، ووازن كلفة `Fixed Buffers` و `SQPOLL` مقابل سطح هجوم النواة (احظر `io_uring_setup` بـ `seccomp` للحاويات غير الموثوقة).
- اجمع **الـ 8 `Namespaces`** + **`pivot_root`** + **`Cgroups v2`** (`memory.max`, `memory.high`, `pids.max`, `cpu.max`, `io.max`) + إسقاط **`Capabilities`** + **`PR_SET_NO_NEW_PRIVS`** + **`read_only_rootfs`** + **`seccomp`/Landlock**.
- احسب حدود الموارد بـ `checked_add(...).filter(...).ok_or(...)?` قبل أي تعديل على الحالة لمنع الفيضان والتراجع الذرّي، وحصّن حدود تحميل سياسة العزل بزائر `serde` تدفّقي (`BoundedSyscallSet`) و`#[serde(deny_unknown_fields)]` وتحقق `[a-z_][a-z0-9_]*` قبل الترقية للحالة الموثّقة.

**المصادر:** [Efficient IO with `io_uring`](https://kernel.dk/io_uring.pdf)، [`tokio-uring`](https://docs.rs/tokio-uring/)، Linux [`namespaces(7)`](https://man7.org/linux/man-pages/man7/namespaces.7.html)، [`pivot_root(2)`](https://man7.org/linux/man-pages/man2/pivot_root.2.html)، [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html)، [`prctl(2)`](https://man7.org/linux/man-pages/man2/prctl.2.html) و [`cgroups(7)`](https://man7.org/linux/man-pages/man7/cgroups.7.html) ([cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)) | **السابق:** [11.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md) | **التالي:** [11.5 أمن سلسلة التوريد والمراقبة الموزّعة](05-supply-chain-sbom-slsa-and-observability.md) | **الدليل:** [دليل المستوى](./README.md)
