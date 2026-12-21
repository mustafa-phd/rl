# 10.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)

للوصول إلى أعلى إنتاجية إدخال/إخراج في Linux مع أقصى عزل للعمليات، يجمع مهندس النظم بين **`io_uring`** (حلقات ذاكرة مشتركة `SQ`/`CQ` تُرسل دفعات I/O باستدعاء نظام واحد) وبين **عزل الحاويات الكامل** عبر **`Namespaces`** (عزل الرؤية) و **`Cgroups v2`** (سقوف الموارد) فوق **`seccomp`/Landlock**.

## مثال عملي: محاكاة حلقتَي `io_uring` (`SQ`/`CQ`) مع سقوف `Cgroups v2`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CqEntry { op_id: u32, result: i32 }
struct IoUringSim { sq: Vec<(u32, u32)>, cq: Vec<CqEntry> }
impl IoUringSim {
    fn submit_batch(&mut self) -> usize { // استدعاء نظام واحد (io_uring_enter) للدفعة كاملة!
        let n = self.sq.len();
        self.cq.extend(self.sq.drain(..).map(|(op_id, len)| CqEntry { op_id, result: len as i32 }));
        n
    }
}
struct CgroupV2 { mem_max_kb: u64, pids_max: u32, mem_used_kb: u64, pids_used: u32 }
impl CgroupV2 {
    fn try_admit(&mut self, kb: u64, pids: u32) -> Result<(), &'static str> {
        let next_mem = self.mem_used_kb.checked_add(kb).filter(|&t| t <= self.mem_max_kb).ok_or("ENOMEM (memory.max)")?;
        let next_pids = self.pids_used.checked_add(pids).filter(|&t| t <= self.pids_max).ok_or("EAGAIN (pids.max)")?;
        self.mem_used_kb = next_mem;
        self.pids_used = next_pids;
        Ok(())
    }
}
fn main() {
    let mut ring = IoUringSim { sq: vec![(1, 4096), (2, 512)], cq: Vec::new() };
    assert_eq!((ring.submit_batch(), ring.cq[0]), (2, CqEntry { op_id: 1, result: 4096 }));
    let mut cg = CgroupV2 { mem_max_kb: 65_536, pids_max: 16, mem_used_kb: 0, pids_used: 0 };
    assert!(cg.try_admit(8192, 1).is_ok() && cg.try_admit(70_000, 1).is_err());
    assert!(cg.try_admit(u64::MAX, 0).is_err() && cg.try_admit(u64::MAX - 8191, 0).is_err());
    assert!(cg.try_admit(1024, u32::MAX).is_err() && cg.mem_used_kb == 8192);
    println!("io_uring batch + cgroup v2 limits verified");
}
```

### قراءة بنقل الملكية بـ `tokio-uring` وعزل العملية بـ `unshare` و `Cgroups v2`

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

```bash
# 1) فرض سقوف الموارد عبر Cgroups v2 (سقف 64 MiB للذاكرة و 16 عملية ضد Fork Bombs):
sudo mkdir -p /sys/fs/cgroup/sandbox_app
echo 67108864 | sudo tee /sys/fs/cgroup/sandbox_app/memory.max
echo 16       | sudo tee /sys/fs/cgroup/sandbox_app/pids.max
echo $$       | sudo tee /sys/fs/cgroup/sandbox_app/cgroup.procs

# 2) إطلاق الخدمة داخل Namespaces معزولة (User/PID/Net/Mount) بلا صلاحيات مضيف:
unshare --user --map-root-user --pid --fork --net --mount ./my_app
```

> **حزمة عملية:** جرّب فحوصات سياسة عزل Linux (قائمة `seccomp` وسقوف `Cgroups v2`) في `policy.rs` داخل [`examples/level-10-security`](../examples/level-10-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `CgroupV2::try_admit` (بمنع الفيضان والتراجع الذرّي) و `IsolationPolicy` من اختبارات فاشلة بصفر تبعيات في [`ex-10-hardening`](../exercises/ex-10-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-hardening`.

### خطأ قريب (Near-Miss)

```rust
// ❌ تحرير مخزن ما زالت نواة Linux تكتب فيه عبر io_uring
fn submit_read(buf: &mut [u8]) -> &[u8] { buf }
fn main() {
    let mut buf = vec![0u8; 64];
    let in_flight = submit_read(&mut buf);
    drop(buf); // خطأ ترجمة E0505: cannot move out of `buf` because it is borrowed
    println!("{}", in_flight.len());
}
```

**لماذا يفشل؟** في `io_uring` تكتب النواة في العنوان بالخلفية؛ لو حُرّر المخزن قبل وصول حدث `CQ` فسيحدث **Use-After-Free**! لذا تفرض حزم **`tokio-uring`** تمرير ملكية المخزن (`Vec<u8>`) واستعادته مع النتيجة.

## طبقات عزل Linux المتكاملة (`Namespaces` + `Cgroups v2` + `seccomp`/`Landlock`)

| الطبقة | الآلية في نواة Linux | ماذا تعزل أو تقيّد؟ |
| --- | --- | --- |
| **`io_uring`** (`tokio-uring`) | حلقتا `SQ`/`CQ` مشتركتان + `Fixed Buffers` | تقلّل تبديلات السياق لعمليات الملفات والشبكة الكثيفة |
| **`Namespaces`** (`unshare`/`clone3`) | `PID`, `NET`, `MNT`, `USER`, `IPC`, `UTS` | تعزل العمليات والشبكة والملفات؛ `USER NS` يتيح جذرًا بلا صلاحيات مضيف |
| **`Cgroups v2`** (`/sys/fs/cgroup/`) | `memory.max`, `cpu.max`, `pids.max`, `io.max` | توقف استنزاف الذاكرة و Fork Bombs وتضمن عزل الموارد |
| **`seccomp` + `Landlock`** (درس 9.3) | تصفية الـ Syscalls وتقييد المسارات | تقلّل سطح الهجوم (وعطّل `io_uring` للحاويات غير الموثوقة!) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ندمج الثلاث معًا؟** `Namespaces` تخفي الموارد لكنها لا تمنع التهام 100% من RAM؛ `Cgroups v2` تفرض السقوف لكنها لا تخفي شبكة المضيف؛ و `seccomp`/Landlock يغلقان الـ Syscalls الخطرة.
- **ملاحظة أمنية حول `io_uring`:** لأنه يوسّع سطح هجوم النواة، تمنعه سياسة `seccomp` الافتراضية في Docker/Kubernetes؛ فعّله فقط للخدمات الموثوقة عالية الأداء مع نواة محدَّثة.

## خطأ شائع

> **الخطأ:** إلغاء (Drop) عملية `io_uring` معلَّقة تعتمد على مرجع مكدس `&mut [u8]` مثل `epoll`.
> **التصحيح:** `epoll` يُعلم بالجاهزية فقط، بينما `io_uring` يحتفظ بمؤشر المخزن في النواة حتى إتمام `CQ`؛ استخدم نموذج **Ownership-Passing** (`tokio-uring`) ولا تحرّر المخزن قبل الإتمام أو `IORING_OP_ASYNC_CANCEL`.

## توقّع النتيجة

لو أرسلت 4 عمليات بدفعة واحدة (`submit_batch`) ثم سحبت أول نتيجتين من `cq`، كم استدعاء نظام احتجنا وكم عنصرًا يبقى؟

```rust
fn main() {
    let mut cq = vec![10, 20, 30, 40];
    let taken: Vec<_> = cq.drain(..2).collect();
    println!("consumed={} | remaining={}", taken.len(), cq.len());
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`consumed=2 | remaining=2`** — والعمليات الأربع أُرسلت باستدعاء نظام **واحد** (`io_uring_enter`).
</details>

## تحدي

أضف إلى `CgroupV2` دالة `release(&mut self, kb: u64)` باستخدام `saturating_sub` لتحرير الذاكرة دون Underflow، وتحقق في `main` أن التحرير يسمح بقبول طلب كان مرفوضًا.

<details><summary>الحل المقترح</summary>

```rust
struct CgroupV2 { mem_max_kb: u64, mem_used_kb: u64 }
impl CgroupV2 {
    fn try_alloc(&mut self, kb: u64) -> Result<(), &'static str> {
        if self.mem_used_kb.checked_add(kb).map_or(true, |t| t > self.mem_max_kb) { return Err("ENOMEM"); }
        self.mem_used_kb += kb; Ok(())
    }
    fn release(&mut self, kb: u64) { self.mem_used_kb = self.mem_used_kb.saturating_sub(kb); }
}
fn main() {
    let mut cg = CgroupV2 { mem_max_kb: 100, mem_used_kb: 80 };
    assert!(cg.try_alloc(30).is_err()); cg.release(50); assert!(cg.try_alloc(30).is_ok());
    println!("cgroup v2 release verified: used={}KB", cg.mem_used_kb);
}
```
</details>

---

- استخدم **`io_uring`** (`tokio-uring`) بنموذج **نقل ملكية المخازن** لمنع Use-After-Free عند إلغاء العمليات.
- اجمع **`Namespaces`** + **`Cgroups v2`** + **`seccomp`/Landlock** لعزل الرؤية وسقوف الموارد واستدعاءات النظام.
- عطّل `io_uring` في سياسة `seccomp` للحاويات غير الموثوقة لتقليص سطح هجوم النواة.

**المصادر:** Linux Kernel `io_uring` Docs، `tokio-uring`، Linux `namespaces(7)` & `cgroups(7)` (v2) | **السابق:** [10.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md) | **التالي:** [10.5 أمن سلسلة التوريد والمراقبة الموزّعة](05-supply-chain-sbom-slsa-and-observability.md)
