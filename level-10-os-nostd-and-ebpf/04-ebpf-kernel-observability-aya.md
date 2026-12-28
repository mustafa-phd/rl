# 10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)

تتيح تقنية **`eBPF`** (مرشّح حزم بيركلي الموسّع) تشغيل برامج صغيرة داخل نواة Linux (`Ring 0`) بسرعة خط الشبكة دون وحدات النواة القابلة للتحميل الخطرة؛ حيث يفحصها **مدقّق النواة (`eBPF Verifier`)** رياضيًا ثم يترجمها فوريًا إلى تعليمات المعالج (`JIT`). وتُمكّنك حزمة **`aya`** من كتابة برنامج النواة ومحمّل فضاء المستخدم معًا بلغة Rust.

**خريطة الدرس:** قراءة حقل حزمة بلا توقف فجائي ← قواعد مدقّق النواة ← بنية الآلة الافتراضية وتتبع حدود الحزم ← مسار البيانات السريع `XDP` ← خرائط النواة وقابلية النقل ← برنامج `XDP` موحّد وآمن مع بناء `bpf-linker` واختبار `veth` المعزول ← خطّافات الرصد الأمني ← ملحق التحصين الإنتاجي.

## مثال عملي: قراءة حقل من حزمة شبكة بلا `panic!`

**المشكلة في جملة واحدة:** كيف تقرأ حقلًا ثنائيًا من حزمة شبكة واردة دون أي فهرسة غير مفحوصة أو مسار `panic!` يرفضه مدقّق النواة؟

**تشبيه ملموس وحدوده:** تخيّل فاحص طرود يقيس طول الصندوق بالمسطرة قبل فتحه؛ إن كان أقصر من المتوقع أعاده فورًا (`None`) بدل تمزيقه. **أين ينكسر التشبيه؟** في النواة لا يوجد نظام استعادة للـ `panic!`، لذا تفرض كل دالة قراءة التحقق عبر `checked_add` و`.get(..)`.

نختبر على الحاسوب المضيف داخل `fn main()` الدالة نفسها التي تعمل بلا `std` داخل `eBPF` لقراءة حقل **`EtherType`** (بايتان بترتيب الشبكة `Big-Endian` عند الإزاحة `12` في ترويسة `Ethernet`) وإعادة `None` للإطار المبتور:

```rust
fn read_be_u16(pkt: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let bytes = pkt.get(off..end)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn main() {
    let eth = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
    let et = read_be_u16(&eth, 12).unwrap();
    let short = read_be_u16(&eth, 13);
    assert_eq!((et, short), (0x0800, None));
    println!("ethertype={et:#06x} | truncated={short:?}");
    // ethertype=0x0800 | truncated=None
}
```

**شرح خطوة بخطوة:**
1. يحسب `off.checked_add(2)?` النهاية دون فيضان، ويفحص `pkt.get(off..end)?` الحدود ويعيد `None` عند البتر.
2. تقرأ القيمة `0x0800` (بروتوكول `IPv4`) بأمان، بينما يعيد الإطار المبتور عند الإزاحة `13` القيمة `None` بلا `panic!`.

---
## 1. ما هي تقنية `eBPF` وقواعد مدقّق النواة (`Verifier`) الأربع؟
**المشكلة في جملة واحدة:** كيف تسمح نواة Linux بتشغيل شيفرة مخصّصة داخل `Ring 0` دون خطر تعليق النواة أو قراءة ذاكرة عشوائية؟

**تشبيه ملموس وحدوده:** مدقّق `eBPF` كمراجع طيران يفحص خطة الرحلة رياضيًا قبل الإقلاع: إن لم يثبت عدم نفاد الوقود والبقاء ضمن المسار في كل سيناريو، منع الإقلاع. **أين ينكسر التشبيه؟** يعمل المدقّق بالتفسير المجرّد (`Abstract Interpretation`) على تعليمات الآلة، لذا قد يرفض كودًا سليمًا منطقيًا إذا أعاد محسّن المترجم (`LLVM`) ترتيبه فأضاع إثبات الحدود!

تُستخدم `eBPF` في ثلاثة ميادين: تصفية الحزم وصدّ هجمات حجب الخدمة الموزّعة (**`DDoS`**) عبر مسار البيانات السريع (**`XDP`**) وطبقة التحكّم في حركة المرور (**`TC`**)، وتتبع أحداث النظام، وفرض سياسات منع نشطة عبر خطّافات أمن النواة (**`BPF_LSM`**).

**حدود الملكية والترابط المنهجي:**
- **نطاق هذا الدرس (`10.4`):** برمجة **`eBPF`** داخل نواة Linux بلغة Rust (`aya`، `XDP`/`TC`، `Tracepoints`/`Kprobes`، `BPF_LSM`، وقيود المدقّق).
- **عزل الحاويات و`io_uring`:** مرجع الـ 8 `Namespaces` و`pivot_root` و`Cgroups v2` و`Capabilities` و`io_uring` في [11.4 داخليات Linux المتقدمة](../level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md).

يفرض **مدقّق `eBPF`** أربع قواعد صارمة ساكنًا قبل تحميل البرنامج:
1. **إثبات التوقّف الحتمي (`Bounded Loops`):** كل حلقة يجب أن تمتلك سقفًا ثابتًا يثبته المدقّق ساكنًا.
2. **إثبات حدود الحزمة (`Packet Bounds Proof`):** كل قراءة من ذاكرة الحزمة تُسبَق بفحص صريح (`ptr + len <= data_end`).
3. **انعدام مسارات الـ `panic!`:** لا فهرسة غير مفحوصة (`pkt[i]`) ولا `unwrap()` داخل كود النواة.
4. **إسقاط المشوّه وتمرير غير المفحوص:** تُسقَط أي ترويسة مبتورة أو مشوّهة (`Fail-Closed`)، بينما تُمرَّر بروتوكولات الشبكة غير المفحوصة مثل **`ARP`** و **`IPv6`** و **`ICMP`** بـ `XDP_PASS` (`Fail-Open`) كي لا تنقطع الشبكة.
---
## 2. بنية الآلة الافتراضية لـ `eBPF` وتتبّع `PTR_TO_PACKET`
**المشكلة في جملة واحدة:** ما الموارد المتاحة لبرنامج `eBPF` داخل النواة، وكيف يتتبع المدقّق أن كل مؤشّر يقرأ داخل حدود الحزمة فقط؟
**تشبيه ملموس وحدوده:** تخيّل طاولة عمل صغيرة جدًا (مكدّس **`512` بايت فقط**) و11 درجًا مرقّمًا (`r0`–`r10`) يراقب المفتّش محتوى كل درج فيها خطوة بخطوة. **أين ينكسر التشبيه؟** الدرج `r10` (مؤشّر إطار المكدّس) للقراءة فقط، وإذا فرّغ `LLVM` مؤشّرًا إلى المكدّس (`Register Spilling`) فقد يفقد المفتّش إثبات الحدود!

- **11 سجلًا بعرض 64-بت (`r0`–`r10`):** يحمل `r0` قيمة العودة، و`r1`–`r5` وسائط الدوال (ويحمل `r1` مؤشّر السياق مثل `xdp_md`)، و`r6`–`r9` قيمًا محفوظة عبر استدعاءات النواة المساعدة (`BPF Helpers`)، و`r10` مؤشّر المكدّس للقراءة فقط.
- **سقف المكدّس (`512` بايت):** لا تضع مصفوفات كبيرة على المكدّس؛ استخدم خريطة `PerCpuArray` كمساحة عمل مؤقتة.
- **إثبات حدود `PTR_TO_PACKET`:** عند قراءة `start = ctx.data()` و`end = ctx.data_end()`، يُوسَم `start` كـ `PTR_TO_PACKET` (بمدى آمن `r = 0`)؛ وبمجرد مقارنة `start + 14 > end` والخروج في فرع الإخفاق، يحدّث المدقّق المدى الآمن إلى `r = 14` فيسمح بقراءة `[0..14)`. *(وتجد تفاصيل `tnum` و`bpf_loop` والقفز المتسلسل `Tail Calls` في ملحق التحصين.)*
---
## 3. مسار البيانات السريع `XDP`: الإجراءات وأنماط التشغيل
**المشكلة في جملة واحدة:** لماذا تنهار الجدران النارية التقليدية تحت عشرات ملايين الحزم في الثانية (`Mpps`) من هجمات `DDoS`؟

**تشبيه ملموس وحدوده:** تخيّل بوابة مصنع تفحص هوية الشاحنة عند المدخل الخارجي وتردّ المرفوضة قبل إنزال البضاعة وفتح سجل مستودع لها؛ هكذا يسقط `XDP` الحزمة عند بطاقة الشبكة قبل تخصيص بنية النواة الثقيلة **`sk_buff`**. **أين ينكسر التشبيه؟** يمكن لـ `XDP` أيضًا عكس الحزمة من البطاقة نفسها (`XDP_TX`) لتوليد رموز التحقق دون حالة (`SYN-Cookies`) أو توجيهها لمقبس صفري النسخ (`AF_XDP`).

يعيد برنامج `XDP` أحد الإجراءات الأربعة التالية (إضافةً إلى `XDP_ABORTED` الذي يُطلق أثر `xdp_exception` عند الأخطاء الفادحة):

| الإجراء | ماذا تفعل النواة بالحزمة؟ | حالة الاستخدام النموذجية |
| --- | --- | --- |
| **`XDP_DROP`** | يُسقط الإطار فورًا داخل حلقة استقبال بطاقة الشبكة (**قبل `sk_buff`**) | صدّ هجمات `DDoS` وحظر المنافذ/العناوين بعشرات `Mpps` |
| **`XDP_PASS`** | يمرّر الحزمة للمكدس الشبكي المعتاد في Linux (يُخصّص `sk_buff` لاحقًا) | حركة المرور الشرعية التي تحتاج معالجة طبقة النقل (`TCP`) أو حزم البيانات الخفيفة (`UDP`) أو التطبيق |
| **`XDP_TX`** | يعيد إرسال الحزمة فورًا من **نفس بطاقة الشبكة** بعد تعديل الترويسات | موازنات الحمل على طبقة النقل وتوليد `SYN-Cookies` بسرعة خط الشبكة (`Wire Speed`) |
| **`XDP_REDIRECT`** | يوجّه الحزمة لبطاقة أخرى (`DEVMAP`) أو نواة أخرى (`CPUMAP`) أو مقبس صفري النسخ (**`AF_XDP`**) | موجّهات البرمجيات، جدران الحماية عالية الأداء، والتقاط الحزم |

ويعمل `XDP` في ثلاثة أنماط تشغيل حسب دعم مشغّل بطاقة الشبكة:

| النمط | أين يعمل برنامج eBPF؟ | الأداء | المتطلبات والاستخدام |
| --- | --- | --- | --- |
| **Native / Driver XDP** | داخل مشغّل بطاقة الشبكة (NIC Driver) **قبل `sk_buff`** | **عالي جدًا** (عشرات `Mpps`) | الخيار الإنتاجي القياسي (`ixgbe`, `mlx5`, `virtio_net`, `veth`) |
| **Generic / SKB XDP** (مخزن المقبس `sk_buff`) | في طبقة الشبكة العامة **بعد** تخصيص `sk_buff` | متوسط (مشابه لـ `TC`) | التطوير والاختبار على بطاقات لا تدعم Native XDP |
| **Hardware Offload XDP** | مباشرةً على معالج بطاقة الشبكة الذكية (**SmartNIC**) | **الأقصى** (صفر CPU) | عتاد متخصص يدعم eBPF Offload بمجموعة مقيدة من الخرائط |

---
## 4. خرائط `eBPF` (`Maps`) ومعمارية `BTF` / `CO-RE`
**المشكلة في جملة واحدة:** كيف يتبادل برنامج `eBPF` داخل النواة القواعد والعدّادات والأحداث مع تطبيقك في فضاء المستخدم، وكيف يعمل الثنائي نفسه عبر إصدارات Linux المختلفة؟

**تشبيه ملموس وحدوده:** تخيّل نافذة تسليم مشتركة بين غرفة العمليات (`Ring 0`) وغرفة المراقبة (`Ring 3`): لكل غرض درج مخصّص (`RingBuf` لسجل الأحداث، `HashMap` لقائمة الحظر، و`LpmTrie` لقوائم التوجيه بالبادئة **`CIDR`** مثل `192.0.2.0/24`).

**أين ينكسر التشبيه؟** تدمج النواة الحديثة مخطط أنواعها (**`BTF`**) في `/sys/kernel/btf/vmlinux`، فتُعيد `aya` ترقيع إزاحات هياكل النواة (`task_struct` و`sk_buff`) تلقائيًا عند التحميل (**`CO-RE`** — ترجم مرةً وشغّل في كل مكان) بلا `clang` على الخادم!

| نوع الخريطة (`BPF_MAP_TYPE_*`) | البنية والتزامن | الاستخدام الأمثل |
| --- | --- | --- |
| **`RingBuf`** (Linux `>= 5.8`) | مخزن حلقي مشترك عبر كل الأنوية بترتيب صارم بلا نسخ مزدوج؛ **يشترط `with_byte_size` قوة للعدد 2 ومضاعفًا لحجم الصفحة** (`4096` على x86؛ و`16KiB`/`64KiB` على ARM64) | **الخيار الأول** لتدفق أحداث أنظمة الكشف والاستجابة لنقاط النهاية وكشف التسلل (**`EDR/IDS`**) وسجلات الشبكة إلى فضاء المستخدم |
| **`PerfEventArray`** | مخزن منفصل لكل نواة (قد تصل الأحداث غير مرتّبة بين الأنوية) | الأنوية القديمة (`< 5.8`) فقط |
| **`PerCpuArray`** | نسخة مستقلة لكل نواة — **بلا أقفال وبلا تنازع على الذاكرة المخبأة (No False Sharing)** | عدّادات الحزم (`DDoS` Metrics) ومخازن العمل لتجاوز حدّ 512B للمكدس |
| **`HashMap`** | جدول تجزئة ديناميكي (مفتاح ← قيمة) | تتبع الاتصالات، قيود المعدل، وسياسات الحظر لكل منفذ أو معرّف عملية (`PID`) |
| **`LpmTrie`** | شجرة مطابقة أطول بادئة (**Longest Prefix Match**) | قوائم حظر/سماح شبكات **`CIDR`** (مثل `192.0.2.0/24`) |

---
## 5. بناء برنامج `XDP` موحّد وآمن بـ `aya-ebpf` واختباره المعزول (`veth`)
**المشكلة في جملة واحدة:** كيف نكتب مرشّح `XDP` متكاملًا في `#![no_std]` لهدف **`bpfel-unknown-none`** يحظر منافذ `TCP`/`UDP` خطرة دون أن يُسقط حركة الشبكة الأساسية (`ARP` و`IPv6` و`ICMP`) ويعزل الخادم؟

**تشبيه ملموس وحدوده:** تخيّل حارس بوابة يفتّش شاحنات البضائع (`IPv4` + `TCP`/`UDP`) فقط: إذا وصلت سيارة إسعاف (`ARP` لاكتشاف الجيران أو `IPv6` أو `ICMP`) مرّرها فورًا (`XDP_PASS`)، ولا يُسقط إلا الشاحنة المشوّهة أو التي تحمل منفذًا محظورًا. **أين ينكسر التشبيه؟** في `XDP` يؤدي خطأ واحد يُسقط `ARP` إلى قطع الاتصال بالخادم البعيد فورًا؛ لذلك نضع `#[inline(always)]` على دوال فحص الحدود ونختبر البرنامج دائمًا على واجهة افتراضية معزولة أولًا.
### أ) برنامج `XDP` الموحّد القابل للتشغيل (تمرير `ARP` و `IPv6` و `ICMP`)

بدل تشتيت المنطق عبر مقتطفات منفصلة، يجمع الملف الكامل التالي خريطتَي `BLOCKED_PORTS` و`DROP_EVENTS`، ودالة فحص الحدود `ptr_at` على سجل `PTR_TO_PACKET` نفسه، وتحليل `Ethernet`/`IPv4`/`TCP`/`UDP`، وقرار `XDP_DROP`/`XDP_PASS` في معالج واحد متماسك يحترم قاعدة السلامة التشغيلية (**تمرير غير المفحوص، وإسقاط المشوّه أو المحظور فقط**):

<details>
<summary>الجزء الأول: الخرائط وفحص الحدود ptr_at في xdp-fw-ebpf/src/main.rs</summary>

```rust
// [خارجي: xdp-fw-ebpf/src/main.rs — #![no_std] + هدف bpfel-unknown-none + aya-ebpf]
use aya_ebpf::{macros::map, maps::{HashMap, RingBuf}};
#[repr(C)]
pub struct DropEvent {
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
}
#[map]
static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);
#[map]
static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
```

**شرح خطوةً بخطوة:**
1. تعرّف الشيفرة بنية الحدث `DropEvent` بتمثيل `#[repr(C)]` ثابت الحقول لنقلها بأمان بين النواة وفضاء المستخدم.
2. تحجز السمة `#[map]` خريطتَي `BLOCKED_PORTS` لقائمة المنافذ المحظورة و`DROP_EVENTS` لإرسال أحداث الإسقاط في مساحة `#![no_std]`.

ثم نكتب دالة فحص الحدود الموحّدة `ptr_at<T>` التي تثبت إزاحة القراءة ضد `ctx.data_end()` قبل أي وصول للذاكرة:

```rust
// [خارجي: تابع xdp-fw-ebpf/src/main.rs — هدف bpfel-unknown-none + aya-ebpf]
use aya_ebpf::programs::XdpContext;
#[inline(always)]
pub fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let len = core::mem::size_of::<T>();
    if offset > 14 + 0xFFFF || len > 0xFFFF || ctx.data() + offset + len > ctx.data_end() {
        return Err(());
    }
    Ok((ctx.data() + offset) as *const T)
}
#[inline(always)]
pub fn read_at<const N: usize>(ctx: &XdpContext, offset: usize) -> Result<[u8; N], ()> {
    // SAFETY: `ptr_at` تثبت `offset + N <= data_end` ومصفوفة `[u8; N]` بمحاذاة `1`.
    Ok(unsafe { *ptr_at::<[u8; N]>(ctx, offset)? })
}
```
**شرح خطوةً بخطوة:**
1. تقرأ `ptr_at` حدود الحزمة وترفض أي إزاحة أو طول يتجاوز `ctx.data_end()` على سجل `PTR_TO_PACKET` نفسه بـ `#[inline(always)]`.
2. تغلّف `read_at<const N: usize>` استدعاء `ptr_at::<[u8; N]>` لقراءة ترويسات البايتات بأمان دون تكرار كتل `unsafe`.
</details>

<details>
<summary>الجزء الثاني: معالج try_xdp_firewall (تمرير ARP/IPv6/ICMP والتحقق المغلق لترويسة IPv4)</summary>

```rust
// [خارجي: تابع xdp-fw-ebpf/src/main.rs — هدف bpfel-unknown-none + aya-ebpf]
use aya_ebpf::{bindings::xdp_action::XDP_PASS, programs::XdpContext};
pub fn try_xdp_firewall(ctx: &XdpContext, rd: fn(&XdpContext, usize) -> Result<u16, ()>,
    ip: fn(&XdpContext, usize) -> Result<[u8; 20], ()>, f: fn(u16, u8) -> u32) -> Result<u32, ()> {
    let ip = if rd(ctx, 12)? != 0x0800
        { return Ok(XDP_PASS); } else { ip(ctx, 14)? };
    let (hl, tot) = (usize::from(ip[0] & 0x0F) * 4, u16::from_be_bytes([ip[2], ip[3]]) as usize);
    if ip[0] >> 4 != 4 || hl < 20 || tot < hl || (ip[6] & 0x1F) | ip[7] != 0
        || ctx.data() + 14 + tot > ctx.data_end() { return Err(()); }
    match ip[9] {
        p @ (6 | 17) if tot >= hl + if p == 6 { 20 } else { 8 } => Ok(f(rd(ctx, 14 + hl + 2)?, p)),
        6 | 17 => Err(()),
        _ => Ok(XDP_PASS),
    }
}
```
**شرح خطوةً بخطوة:**
1. تقرأ `try_xdp_firewall` نوع الإطار وترويسة `IPv4` عبر الدالتين `rd` و`ip`؛ فتمرّر أي إطار غير `IPv4` (`ARP`/`IPv6`) وأي بروتوكول غير `TCP`/`UDP` (مثل `ICMP`) بـ `Ok(XDP_PASS)` قبل قراءة منافذ الطبقة الرابعة.
2. ترفض بـ `Err(())` أي ترويسة `IPv4` مشوّهة أو شظية غير أولية أو حزمة مبتورة، ثم تمرّر المنفذ الوجهة والبروتوكول إلى دالة القرار `f`.
</details>

<details>
<summary>الجزء الثالث: تسجيل الحظر في BLOCKED_PORTS و DROP_EVENTS وربط نقطة الدخول #[xdp]</summary>
لماذا لا نكتب صفًّا مجهول التخطيط مثل `(u16, u8, u8)` داخل `RingBuf`؟ لأن المترجم حرٌّ في إعادة ترتيب حقول الصفوف (`#[repr(Rust)]`)، فإذا قرأ فضاء المستخدم البايتات بتخطيط مختلف تلف الحدث بصمت. يشبه `#[repr(C)] DropEvent` مع حقل الحشو الصريح `_pad: u8` استمارة تسليم مطبوعة بخانات ثابتة بين النواة وفضاء المستخدم؛ وينكسر التشبيه في أن ترك أي بايت حشو غير مهيّأ قد يسرّب بايتات من ذاكرة النواة، لذلك نصفر `_pad: 0` صراحةً.

نكتب أولًا `log_if_blocked` مستوردين `DropEvent` ذي التخطيط `#[repr(C)]` من `xdp_fw_common` (المعرَّف في الجزء الأول)، فتستعلم عن `BLOCKED_PORTS` عبر `get_ptr` الآمنة (بلا `unsafe`) ثم تحجز وتكتب `DropEvent` داخل `DROP_EVENTS`:
```rust
// [خارجي: تابع xdp-fw-ebpf/src/main.rs — هدف bpfel-unknown-none + aya-ebpf]
use aya_ebpf::{bindings::xdp_action::{XDP_DROP, XDP_PASS}, macros::map, maps};
use xdp_fw_common::DropEvent;
#[map] static BLOCKED_PORTS: maps::HashMap<u16, u8> = maps::HashMap::with_max_entries(64, 0);
#[map] static DROP_EVENTS: maps::RingBuf = maps::RingBuf::with_byte_size(256 * 1024, 0);
pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {
    if BLOCKED_PORTS.get_ptr(&dst_port).is_none() {
        return XDP_PASS;
    }
    if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {
        entry.write(DropEvent { dst_port, proto, _pad: 0 });
        entry.submit(0);
    }
    XDP_DROP
}
```
**شرح خطوةً بخطوة:**
1. تستعلم `BLOCKED_PORTS.get_ptr(&dst_port)` عن وجود المنفذ في قائمة الحظر **بلا `unsafe`** وتُعيد `XDP_PASS` فورًا إذا لم يكن محظورًا.
2. عند الحظر تحجز `DROP_EVENTS.reserve::<DropEvent>(0)` مساحة لبنية `#[repr(C)] DropEvent` وتكتب `DropEvent { dst_port, proto, _pad: 0 }` عبر `entry.write` ثم تُسلّمها عبر `entry.submit(0)` وتُعيد `XDP_DROP`.
أخيرًا تربط نقطة الدخول `#[xdp] pub fn xdp_firewall` سياق الحزمة الحقيقي `ctx` مباشرةً بالمعالج `try_xdp_firewall` ودالة القرار `log_if_blocked`، فتُحوّل أي خطأ بتر أو تشويه `Err(())` إلى `XDP_DROP`:
```rust
// [خارجي: تابع xdp-fw-ebpf/src/main.rs — هدف bpfel-unknown-none + aya-ebpf]
use aya_ebpf::{bindings::xdp_action::XDP_DROP, macros::xdp, programs::XdpContext};
use xdp_fw_ebpf::{log_if_blocked, read_at, read_be_u16, try_xdp_firewall};
#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    try_xdp_firewall(&ctx, read_be_u16, read_at, log_if_blocked)
        .unwrap_or(XDP_DROP)
}
```
**شرح خطوةً بخطوة:**
1. تستدعي نقطة الدخول `#[xdp] pub fn xdp_firewall` الدالة `try_xdp_firewall(&ctx, read_be_u16, read_at, log_if_blocked)` مباشرةً على سياق الحزمة `ctx` دون أي إخفاء أو تغليف وهمي.
2. يحوّل `.unwrap_or(XDP_DROP)` أي نتيجة `Err(())` من فحوصات حدود الحزمة أو الترويسة المشوّهة إلى إسقاط فوري `XDP_DROP`.
</details>

### ب) محمّل فضاء المستخدم بـ `aya` وفرض `DRV_MODE`
**التشبيه:** محمّل فضاء المستخدم كمدير محطة يثبّت الحارس عند البوابة الرئيسية (`DRV_MODE`) ويسلّمه قائمة الممنوعات (`BLOCKED_PORTS`) ثم يسحبه تلقائيًا عند المغادرة؛ وينكسر التشبيه في أن فشل `DRV_MODE` يوقف التحميل صراحةً بدل التراجع البطيء.

يحمّل فضاء المستخدم كائن الملف التنفيذي (`ELF`) عبر `Ebpf::load_file`، ويفرض **`XdpFlags::DRV_MODE`** ليفشل التشغيل صراحةً بدل التراجع الصامت إلى `SKB` البطيء، ويعيد ملكية **`Ebpf`** ليُفكّ الربط تلقائيًا عبر تخصيص الموارد المرتبط بعمر الكائن (`RAII`) (وتجد حلقة `tokio::select!` لقراءة `RingBuf` في الملحق):
```rust
// [خارجي: يتطلب Linux + حزمة aya في فضاء المستخدم]
use aya::{maps::HashMap, programs::{Xdp, XdpFlags}, Ebpf};
pub fn attach_and_configure(iface: &str) -> Result<Ebpf, Box<dyn std::error::Error>> {
    let mut ebpf = Ebpf::load_file("/usr/lib/ebpf/xdp-fw.o")?;
    let prog: &mut Xdp = ebpf.program_mut("xdp_firewall").ok_or("missing")?.try_into()?;
    prog.load()?;
    prog.attach(iface, XdpFlags::DRV_MODE)?; // فرض Native/Driver XDP صراحةً
    let mut blocked: HashMap<_, u16, u8> =
        HashMap::try_from(ebpf.map_mut("BLOCKED_PORTS").ok_or("missing map")?)?;
    blocked.insert(23u16, 1u8, 0)?;
    blocked.insert(2323u16, 1u8, 0)?;
    Ok(ebpf)
}
```
**شرح خطوة بخطوة:**
1. يُحمّل `prog.load()?` البرنامج عبر مدقّق النواة ثم يربطه `prog.attach(..., DRV_MODE)` ببطاقة الشبكة.
2. تكتب `blocked.insert` المنافذ المحظورة (`23` و`2323`) في الخريطة المشتركة، وتعيد `Ok(ebpf)` ليبقى البرنامج مربوطًا ما دام الكائن حيًّا.
### ج) بناء المشروع بـ `bpf-linker` واختباره بأمان على `veth` + `ip netns`
> **تحذير تشغيلي حاسم:** لا تربط برنامج `XDP` تجريبيًا ببطاقة الشبكة الرئيسية لخادم بعيد (`eth0`/`ens3`) أبدًا! اختبره دائمًا على زوج واجهات افتراضية (**`veth`**) معزول داخل مساحة اسم شبكة (**`ip netns`**).
ثبّت أدوات النواة و`bpf-linker`، وأنشئ قالب `aya` (`xdp-fw` للمحمّل و`xdp-fw-ebpf` للنواة و`xdp-fw-common` للهياكل المشتركة)، ثم ابنِ الكائن والمحمّل:
```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker cargo-generate
cargo generate https://github.com/aya-rs/aya-template --name xdp-fw -d program_type=xdp
cargo +nightly build --manifest-path xdp-fw-ebpf/Cargo.toml \
  --target bpfel-unknown-none -Z build-std=core --release
cargo build --release --manifest-path xdp-fw/Cargo.toml
```
الآن أنشئ مختبر شبكة معزولًا عبر `ip netns` وزوج `veth` (`veth-host` على المضيف مقابل `veth-ns` داخل `xdp-lab`)، واربط البرنامج بـ `veth-host` فقط، ثم تحقّق أن `ping` (`ARP` + `ICMP`) ينجح بينما يُسقَط المنفذ المحظور `23`، ونظّف المختبر بعد الانتهاء:
```bash
sudo ip netns add xdp-lab
sudo ip link add veth-host type veth peer name veth-ns
sudo ip link set veth-ns netns xdp-lab
sudo ip addr add 10.200.0.1/24 dev veth-host && sudo ip link set veth-host up
sudo ip netns exec xdp-lab ip addr add 10.200.0.2/24 dev veth-ns
sudo ip netns exec xdp-lab ip link set veth-ns up
sudo ./target/release/xdp-fw --iface veth-host &
sudo ip netns exec xdp-lab ping -c 2 10.200.0.1        # ينجح: ARP و ICMP تمرّ بـ XDP_PASS
sudo ip netns exec xdp-lab nc -z -w 1 10.200.0.1 23    # يفشل بمهلة: XDP_DROP + حدث RingBuf
sudo ip netns del xdp-lab && sudo ip link del veth-host
```
### خطأ قريب (Near-Miss)
استبدال مقارنة `ptr + len > end` على سجل `PTR_TO_PACKET` نفسه بطرح مؤشّرَين (`end - start`) يحوّل طول الحزمة إلى عدد قياسي منفصل (`SCALAR_VALUE`) فيرفض مدقّق `eBPF` القراءة اللاحقة رغم نجاح ترجمة `LLVM`:
```rust
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة]
// ❌ [runtime] يترجم على LLVM لكن مدقّق eBPF يرفضه: `invalid access to packet, R1 off=12 size=2`
use aya_ebpf::programs::XdpContext;
#[inline(always)]
fn broken_ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let (start, end, len) = (ctx.data(), ctx.data_end(), core::mem::size_of::<T>());
    let pkt_len = end.saturating_sub(start); // يتحوّل إلى SCALAR_VALUE منفصل عن `start`!
    if offset + len > pkt_len {
        return Err(());
    }
    Ok((start + offset) as *const T) // لم يُقارَن `start + offset + len` بـ `PTR_TO_PACKET_END`
}
```
**لماذا يفشل في النواة رغم نجاح الترجمة؟** لأن طرح `end - start` يُنتج `SCALAR_VALUE` لا يربطه المدقّق بنطاق `PTR_TO_PACKET`؛ فيظل المدى الآمن لـ `start` يساوي `0`. الإصلاح هو فحص `let ptr = start + offset; if ptr + len > end` على **نفس السجل** كما في `ptr_at` أعلاه!
---
## 6. خطّافات `eBPF` الأمنية وبناء وكيل `EDR/IDS` (`Tracepoints` و `BPF_LSM`)
**المشكلة في جملة واحدة:** كيف تراقب إطلاق كل عملية جديدة في النظام أو تمنع تشغيل ملفات مشبوهة من `/tmp` دون تعديل النواة أو إبطاء الخادم؟

**تشبيه ملموس وحدوده:** تخيّل حساسات كاميرا ثابتة داخل ممرّات النواة (`Tracepoints`) تسجّل كل دخول جديد، وبوابات إغلاق نشطة (`BPF_LSM`) تمنع العبور بإرجاع `-EPERM`. **أين ينكسر التشبيه؟** تفضَّل نقطة التتبع **`sched/sched_process_exec`** على `syscalls/sys_enter_execve` لأنها تقرأ المسار بعد تثبيته داخل النواة فتتفادى سباق وقت الفحص ووقت الاستخدام (**`TOCTOU`**).

إلى جانب الشبكة، تدعم `eBPF` خطّافات أمنية متنوعة (إضافةً إلى إطار **`sched_ext`** منذ Linux 6.12 لكتابة مجدولات معالج بـ Rust مثل `scx_rusty` و`scx_lavd`):
| الخطّاف (Hook) | الموقع في النواة | الاستخدام الأمني / الشبكي |
| --- | --- | --- |
| **`XDP`** (`eXpress Data Path`) | أقرب نقطة لبطاقة الشبكة (قبل `sk_buff`) | صدّ هجمات `DDoS` وجدران حماية فائقة السرعة (`XDP_DROP`) |
| **`TC`** (`Traffic Control`) | طبقة الشبكة (`Ingress/Egress`) | تعديل الحزم، تقييد السرعة، ومراقبة الاتصالات الصادرة |
| **`Tracepoint` / `Kprobe`** | أحداث النواة (`sched/sched_process_exec`, `sys_enter_openat`) | كشف الاختراق (**EDR/IDS**): تسجيل كل عملية مشبوهة عبر `RingBuf` |
| **`Uprobe` / `Uretprobe`** | دوال فضاء المستخدم (مثل `SSL_write`/`SSL_read`) | فحص حمولة طبقة أمان النقل (`TLS`) قبل التشفير وتتبع التطبيقات بلا إعادة ترجمة |
| **`LSM`** (`BPF_LSM`) | خطّافات أمن Linux (`lsm/bprm_check_security`) | فرض سياسات منع نشطة داخل النواة (إرجاع `-EPERM` لحظر `execve` من `/tmp`) |
### أ) برنامج النواة لرصد `sched/sched_process_exec`
**التشبيه:** خريطة `EXEC_EVENTS` كحزام نقل أحادي الاتجاه يرمي فيه حساس النواة بطاقة ثابتة المقاس (`ExecEvent`) لكل عملية جديدة دون إيقاف التنفيذ؛ وينكسر التشبيه في أن امتلاء الحزام يسقط الحدث بدل حجب النواة. يرسل الخطّاف معرّف العملية والخيط (`tgid()` = PID و`pid()` = TID عبر `bpf_get_current_pid_tgid`) إلى `EXEC_EVENTS`:
```rust
// [خارجي: #![no_std] + هدف bpfel-unknown-none + aya-ebpf لرصد sched/sched_process_exec]
use aya_ebpf::{macros::map, maps::RingBuf};
#[repr(C)]
pub struct ExecEvent {
    pub pid: u32,
    pub tid: u32,
}
#[map]
static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
```
**شرح خطوةً بخطوة:**
1. تعرّف `ExecEvent` حقلي `pid` و`tid` بتمثيل `#[repr(C)]` ثابت الحجم لنقل بيانات التنفيذ من النواة.
2. تحجز `EXEC_EVENTS` مخزنًا حلقيًا مشتركًا بحجم `256 KiB` بلا تخصيص كومة.

ثم يلتقط معالج نقطة التتبع `trace_process_exec` الحدث ويكتبه داخل `EXEC_EVENTS`:

```rust
// [خارجي: تابع #![no_std] + aya-ebpf لرصد sched/sched_process_exec]
use aya_ebpf::{macros::{map, tracepoint}, maps::RingBuf, programs::TracePointContext, EbpfContext};
#[repr(C)]
pub struct ExecEvent {
    pub pid: u32,
    pub tid: u32,
}
#[map] static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
#[tracepoint] pub fn trace_process_exec(ctx: TracePointContext) -> u32 {
    if let Some(mut entry) = EXEC_EVENTS.reserve::<ExecEvent>(0) {
        entry.write(ExecEvent { pid: ctx.tgid(), tid: ctx.pid() });
        entry.submit(0);
    }
    0
}
```

**شرح خطوة بخطوة:**
1. يستخرج `ctx.tgid()` رقم العملية و`ctx.pid()` رقم الخيط بواجهة آمنة فوق `EbpfContext`.
2. يرسل `ExecEvent` عبر `RingBuf` (`EXEC_EVENTS`) بلا تخصيص كومة وبلا `panic!`.

### ب) استهلاك أحداث `ExecEvent` في محمّل `aya`
**التشبيه:** استهلاك `EXEC_EVENTS` عبر `ring.next()` كقراءة الشريط المسجَّل من كاميرا المراقبة بطاقةً تلو الأخرى والتحقق من سلامة طولها (`>= 8`) قبل فكّها؛ وينكسر التشبيه في أن التحويل بـ `from_ne_bytes` يعتمد على تطابق ترتيب بايتات المضيف مع النواة. يربط محمّل فضاء المستخدم نقطة التتبع ثم يقرأ الأحداث المتسلسلة من `EXEC_EVENTS` عبر المكرّر المُقرض `ring.next()`:

```rust
// [خارجي: يتطلب Linux + حزمة aya؛ يُستدعى داخل محمّل فضاء المستخدم]
use aya::{maps::RingBuf, programs::TracePoint, Ebpf};
pub fn attach_and_drain_exec_events(ebpf: &mut Ebpf) -> Result<(), Box<dyn std::error::Error>> {
    let tp: &mut TracePoint = ebpf.program_mut("trace_process_exec").ok_or("missing")?.try_into()?;
    tp.load()?;
    tp.attach("sched", "sched_process_exec")?;
    let mut ring = RingBuf::try_from(ebpf.take_map("EXEC_EVENTS").ok_or("missing")?)?;
    while let Some(item) = ring.next() {
        let Ok(hdr) = <[u8; 8]>::try_from(item.get(0..8).unwrap_or(&[])) else { continue };
        let pid = u32::from_ne_bytes(hdr[0..4].try_into()?);
        let tid = u32::from_ne_bytes(hdr[4..8].try_into()?);
        eprintln!("EXEC pid={pid} tid={tid}");
    }
    Ok(())
}
```

**شرح خطوة بخطوة:**
1. يربط `tp.attach("sched", "sched_process_exec")` البرنامج بنقطة التتبع المستقرة في النواة.
2. يفكّ `from_ne_bytes` حقلي `pid` و`tid` بترتيب المضيف الأصلي بعد التحقّق من طول الحدث (`>= 8`).

---
## لماذا يعمل هكذا ومتى يتوقف؟
- **لماذا ينجح `eBPF` + `aya` بسرعة خط الشبكة (`Wire Speed`) وبأمان داخل `Ring 0`؟** لأن **مدقّق `eBPF`** يثبت ساكنًا قبل التحميل أن البرنامج ينتهي حتميًا ولا يقرأ خارج حدود الحزمة أو الخريطة، ثم يترجمه محرك `JIT` إلى تعليمات أصلية داخل النواة دون تبديل سياق إلى فضاء المستخدم، بينما يضمن `BTF`/`CO-RE` عمل نفس الثنائية عبر إصدارات Linux المختلفة.
- **متى تتوقف عن التنفيذ داخل `eBPF` وتنقل العمل إلى فضاء المستخدم؟** عندما يتطلب التحليل مكدسًا أكبر من **512 بايت**، أو تخصيص `Heap`، أو فكّ تشفير/تحليل بروتوكولات طبقة التطبيق (`L7`) معقدة بحلقات غير محدودة؛ عندئذٍ اجعل برنامج النواة يكتفي بالتصفية السريعة وإرسال الأحداث أو الحزم عبر **`RingBuf`** أو **`AF_XDP`** إلى خدمة Rust معزولة في فضاء المستخدم.
## خطأ شائع
> **الخطأ:** استخدام `println!` أو `panic!` أو فهرسة غير مفحوصة `slice[i]` داخل كود النواة `aya-ebpf`، أو حجز مصفوفة كبيرة `[0u8; 1024]` على المكدس.
> **التصحيح:** كود `eBPF` يعمل في `#![no_std]` بلا مخصّص `Heap` وبسقف مكدس **512 بايت فقط**، وأي مسار `panic!` يولّد استدعاءات غير موجودة في النواة فيرفضها المدقّق! أرسل الأحداث عبر **`RingBuf`** (أو `aya-log-ebpf`)، واستخدم **`PerCpuArray`** للمخازن الكبيرة وفحوصات حدود صريحة قبل كل قراءة.
## توقّع النتيجة

لماذا يُفضَّل **`RingBuf`** على `PerfEventArray` لنقل أحداث كشف الاختراق (مثل تنبيهات `execve`) من النواة إلى فضاء المستخدم في Linux الحديثة (`>= 5.8`)؟

```rust
let mut buf = Vec::new();
let mut dropped = 0u32;
for pid in 100..104 {
    if buf.len() < 2 {
        buf.push(pid);
    } else {
        dropped += 1;
    }
}
println!("buffered={buf:?} | dropped={dropped}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`buffered=[100, 101] | dropped=2`**.
في النواة الحقيقية، **`BPF_MAP_TYPE_RINGBUF`** يحافظ على **ترتيب الأحداث عبر جميع الأنوية** ويستهلك ذاكرة أقل (مخزن مشترك واحد بدل مخزن لكل نواة) ويتفادى نسخًا مزدوجًا عبر `reserve`/`submit`، مع إسقاط آمن عند الضغط العالي حتى لا يتباطأ النظام.

</details>

## تحدي

اكتب دالة حراسة تمهيدية مستقلة تعمل قبل تحليل `L3`/`L4` باسم `xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction` بسياسة **Fail-Closed** ودون أي `panic!`:
- تُسقط أي إطار فارغ أو مبتور (`pkt.len() < 14`) أو يتجاوز طوله `max_len`.
- تُسقط إطارات البث الكامل على Ethernet (`ff:ff:ff:ff:ff:ff` عبر `pkt.get(..6) == Some(&[0xFF; 6][..])`)، ولا تُسقط إطارًا يبدأ بـ `0xFF` وحده.
- تُعيد `XdpAction::Pass` لما عدا ذلك. اختبر جميع الحالات باختبار مصغّر.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpAction {
    Pass,
    Drop,
}
fn xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction {
    let drop = pkt.len() < 14 || pkt.len() > max_len || pkt.get(..6) == Some(&[0xFF; 6][..]);
    if drop { XdpAction::Drop } else { XdpAction::Pass }
}
assert_eq!(xdp_allow_or_drop(&[], 1500), XdpAction::Drop);
assert_eq!(xdp_allow_or_drop(&[0; 13], 1500), XdpAction::Drop);
assert_eq!(xdp_allow_or_drop(&[0xFF; 64], 1500), XdpAction::Drop);
let mut ok = [0u8; 64];
ok[0] = 0xFF;
assert_eq!(xdp_allow_or_drop(&ok, 1500), XdpAction::Pass);
```

**شرح خطوةً بخطوة:**
1. ترفض `xdp_allow_or_drop` الإطارات المبتورة (`< 14`) أو المتجاوزة لـ `max_len` أو بث Ethernet الكامل `[0xFF; 6]`.
2. تمرّر الدالة بقية الإطارات الصالحة بـ `XdpAction::Pass` بأمان دون أي `panic!`.

</details>

---
## ملحق: التحصين المتقدّم للإنتاج
### 1. داخليات المدقّق المتقدّمة (`tnum`، `bpf_loop`، `Tail Calls`) وحلقة `AsyncFd`

- **تتبّع النطاقات الحسابية (`tnum`):** يتتبّع المدقّق لكل سجل قيمة قياسية حدوده (`umin`/`umax`/`smin`/`smax`) مع **الأرقام الثلاثية (`tnum` — Tristate Numbers)** التي تعرف قيمة كل بتّ (صفر مؤكد، أو واحد مؤكد، أو غير معروف) لإثبات المحاذاة وحدود المؤشّرات.
- **تجاوز سقف التعقيد (مليون تعليمة مُفحصة):** توفّر النواة **`bpf_loop`** (منذ Linux 5.17، حتى 8 ملايين تكرار مع فحص الجسم مرة واحدة) و**القفز المتسلسل بين البرامج (`Tail Calls` عبر `ProgramArray`)** للقفز حتى **33 برنامجًا متسلسلًا** بنفس إطار المكدس.
- **تحليل `L2`/`L3` في `aya-ebpf` (`parse_l2_l3`):** يركّز المثال المختصر التالي على `IPv4` (`0x0800`) لبروتوكولَي `TCP` (`6`) و `UDP` (`17`)، ويتحقّق من `total_len >= ipv4_hlen` ورفض الشظايا غير الأولية (`frag & 0x1FFF != 0`)، مع اشتراط محاذاة طول الحمولة المتبقية في الشظية الأولية ذات علم المزيد من الشظايا (`MF = 1` — More Fragments) ليكون مضاعفًا موجبًا لـ `8` بايت وفق `RFC 791` (`rem == 0 || rem % 8 != 0`).
  - كما يفحص `TCP data_offset` (`>= 5` وفق `RFC 9293 §3.1`) وطول `UDP` وفق `RFC 768` (`ulen > rem` عند `MF = 1` وإلا `8 <= ulen <= rem`)؛ أما الدعم الكامل لبروتوكول تحليل العناوين (`ARP`) و `VLAN`/`QinQ` و `IPv6` وبروتوكول رسائل التحكم بالإنترنت (`ICMP`) فيُفصَّل في `inspect_l2_l4` أدناه:

أولًا، نكتب محلّل الطبقتين `L2`/`L3` (`parse_l2_l3`) الذي يعيد `Ok(None)` للإطارات غير `IPv4` (مثل `ARP` و`IPv6`) ليمرّرها المستدعي بـ `XDP_PASS`، ولا يعيد `Err(())` إلا للحزم المبتورة أو الشظايا المخالفة لـ `RFC 791`:

```rust
// [خارجي: تنفيذ parse_l2_l3 في xdp-fw-ebpf/src/main.rs مع aya-ebpf]
use aya_ebpf::programs::XdpContext;
pub type L3 = (u8, usize, usize, bool);
pub fn parse_l2_l3(ctx: &XdpContext, rd: fn(&XdpContext, usize) -> Result<u16, ()>,
    rd_ip: fn(&XdpContext, usize) -> Result<[u8; 20], ()>) -> Result<Option<L3>, ()> {
    if rd(ctx, 12)? != 0x0800 {
        return Ok(None);
    }
    let ip = rd_ip(ctx, 14)?;
    let (hl, tot) = (usize::from(ip[0] & 0x0F) * 4, u16::from_be_bytes([ip[2], ip[3]]) as usize);
    let (mf, rem) = ((ip[6] & 0x20) != 0, tot.checked_sub(hl).ok_or(())?);
    let bad = ctx.data() + 14 + tot > ctx.data_end() || ip[0] >> 4 != 4 || hl < 20
        || (ip[6] & 0x1F) | ip[7] != 0 || (mf && (rem < 1 || rem % 8 != 0));
    if bad { Err(()) } else { Ok(Some((ip[9], 14 + hl, rem, mf))) }
}
```

**شرح خطوةً بخطوة:**
1. تقرأ `parse_l2_l3` نوع الإطار وترويسة `IPv4` عبر `rd` و`rd_ip` وتثبت حدّ `14 + tot` ضد `ctx.data_end()`، وتعيد `Ok(None)` فورًا لأي `EtherType` غير `0x0800` ليمرّر المستدعي `ARP` و`IPv6` بـ `XDP_PASS`.
2. تفحص ترويسة `IPv4` بحارس `if` صريح وترفض الشظايا غير الأولية ومخالفة محاذاة `8` بايت عند `MF = 1`، ثم تُعيد `Ok(Some((proto, l4_off, rem, mf)))`.

ثانيًا، نكتب مساعد تحليل `UDP` (`parse_udp_port`) الذي يثبت 8 بايتات ضد `ctx.data_end()` ويفحص طول `UDP` وفق `RFC 768`:

```rust
// [خارجي: تنفيذ parse_udp_port في xdp-fw-ebpf/src/main.rs مع aya-ebpf]
use aya_ebpf::programs::XdpContext;
pub fn parse_udp_port(
    ctx: &XdpContext, offset: usize, rem: usize, is_more_fragments: bool,
) -> Result<u16, ()> {
    if rem < 8 || ctx.data() + offset + 8 > ctx.data_end() {
        return Err(());
    }
    // SAFETY: تحققنا من `offset + 8 <= data_end` ومحاذاة `[u8; 8]` هي `1`.
    let udp = unsafe { &*((ctx.data() + offset) as *const [u8; 8]) };
    let ulen = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    let valid = if is_more_fragments { ulen > rem } else { (8..=rem).contains(&ulen) };
    if valid { Ok(u16::from_be_bytes([udp[2], udp[3]])) } else { Err(()) }
}
```

**شرح خطوةً بخطوة:**
1. يثبت الفحص `ctx.data() + offset + 8 > ctx.data_end()` اكتمال ترويسة `UDP` كاملةً قبل قراءة الطول والمنفذ بأمان.
2. يفرض `ulen > rem` عند `MF = 1` و`8 <= ulen <= rem` للحزمة الكاملة وفق `RFC 768`.

ثالثًا، نكتب دالة تحليل طبقة النقل `parse_l4_port` التي تثبت كامل ترويسة `TCP` (`20` بايتًا عبر `ptr_at::<[u8; 20]>`) قبل قراءة إزاحة البيانات وتمرّر البروتوكولات الأخرى مثل `ICMP` بـ `Ok(None)`:

```rust
// [خارجي: تنفيذ parse_l4_port في xdp-fw-ebpf/src/main.rs مع aya-ebpf]
use aya_ebpf::programs::XdpContext as Ctx;
fn ptr_at<T>(c: &Ctx, o: usize) -> Result<*const T, ()> {
    if c.data() + o + size_of::<T>() > c.data_end() { Err(()) } else { Ok((c.data() + o) as _) }
}
pub fn parse_l4_port(c: &Ctx, p: u8, o: usize, rem: usize) -> Result<Option<u16>, ()> {
    let tcp = match p {
        // SAFETY: `ptr_at::<[u8; 20]>` يثبت ترويسة TCP (20 بايتًا) ضد `data_end`.
        6 if rem >= 20 => unsafe { &*ptr_at::<[u8; 20]>(c, o)? },
        6 => return Err(()),
        _ => return Ok(None),
    };
    let ok = (20..=rem).contains(&(usize::from(tcp[12] >> 4) * 4));
    if ok { Ok(Some(u16::from_be_bytes([tcp[2], tcp[3]]))) } else { Err(()) }
}
```

**شرح خطوةً بخطوة:**
1. يثبت `ptr_at::<[u8; 20]>` كامل البايتات `0..20` لترويسة `TCP` ضد `c.data_end()` قبل قراءة إزاحة البيانات والمنفذ الوجهة (بينما تتولى `parse_udp_port` أعلاه حزم `UDP`).
2. لأي بروتوكول آخر (مثل `ICMP`) تُعيد الدالة `Ok(None)` ليمرّره المعالج بـ `XDP_PASS` بدل إسقاطه.

ولمراقبة `DROP_EVENTS` دون حجب `Tokio` مع فكّ ربط `XDP` تلقائيًا (`RAII`) عند `Ctrl+C`، ننقل `mut ebpf: Ebpf` إلى `watch_drop_events` ونسجّل `RingBuf` في `AsyncFd::register` ثم نستنزف الأحداث بالمكرّر المُقرض `.next()`:

```rust
// [خارجي: يتطلب Linux + حزم aya و tokio في فضاء المستخدم]
use {aya::{maps::RingBuf, Ebpf}, tokio::io::unix::AsyncFd};
pub async fn watch_drop_events(mut ebpf: Ebpf) -> Result<(), Box<dyn std::error::Error>> {
    let ring = RingBuf::try_from(ebpf.take_map("DROP_EVENTS").ok_or("no ringbuf")?)?;
    // SAFETY: يملك `ring` واصف خريطة BPF صالحًا ولا يُغلَق طوال ملكية `AsyncFd` له.
    let mut fd = unsafe { AsyncFd::register(ring) }.map_err(std::io::Error::from)?;
    loop {
        let mut guard = tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            res = fd.readable_mut() => res?,
        };
        while let Some(ev) = guard.get_inner_mut().next() { eprintln!("DROP len={}", ev.len()); }
        guard.clear_ready();
    }
}
```

**شرح خطوةً بخطوة:**
1. تُسجّل `AsyncFd::register(ring)` (بديل `AsyncFd::new` المُهمَل لأمان الإدخال والإخراج `I/O Safety`) واصف `RingBuf` داخل مشغّل `Tokio` مع توثيق شرط السلامة (`SAFETY`) لقراءة الأحداث دون حجب الخيط.
2. تنتظر `tokio::select!` بالتوازي `ctrl_c()` (فتُسقِط `ebpf` بـ `RAII`) أو جاهزية `RingBuf`، ثم تستنزف الأحداث بـ `while let Some(ev) = guard.get_inner_mut().next()` وتصفّر الجاهزية عبر `clear_ready()`.

### 2. تحصين محلّل حزم `XDP` وفق معايير RFC (`VLAN`/`QinQ` و`IPv4`/`IPv6` و`validate_l4`)
في الإنتاج الحقيقي، قد تحمل إطارات `Ethernet` وسوم شبكات افتراضية (**`802.1Q VLAN`** أو **`802.1ad QinQ`** المحدَّدة عبر **معرّف بروتوكول الوسم `TPID`**: `0x8100` و`0x88A8` و`0x9100`)، وحشوًا صفريًا لإكمال الحد الأدنى (`60` بايت)، وسلاسل ترويسات امتداد `IPv6`:
```text
ctx.data() ──► [ Ethernet 14B ] [ 0..2 VLAN (4B) ] [ IPv4 20..60B / IPv6 40B ]
               [ 0..4 IPv6 Ext ] [ UDP 8B / TCP 20B / ICMP 8B ] ──► ctx.data_end()
```
لإغلاق ثغرات التهريب وتجاوز الجدران النارية وفق **RFC 791** و**RFC 8200** و**RFC 5095** و**RFC 826**:

- **تقشير `VLAN`/`QinQ` بسقف ثابت (`MAX_VLAN_TAGS = 2`):** نرفض التكديس الزائد (`> 2`) بسياسة `Fail-Closed`، ولا نقبل خارج `IPv4`/`IPv6` إلا `ARP` (`0x0806`) بشرط اكتمال `ARP_MIN_HLEN = 28` بايت.
- **تقييد الشريحة بطول `L3` المعلن:** في `IPv4` نتحقّق أن `total_length >= IHL * 4` (حيث `IHL` هو طول ترويسة `IPv4` بالكلمات) وأن `offset + total_length <= pkt.len()`، وفي `IPv6` أن `offset + 40 + payload_length <= pkt.len()` لإسقاط حشو `Ethernet` الصفري.
- **قواعد الشظايا وامتدادات `IPv6` (`MAX_IPV6_EXT_HEADERS = 4`):**
  - **قواعد التجزئة (`RFC 791` و `RFC 8200 §4.5`):** نرفض الشظايا غير الأولية (`& 0x1FFF != 0` في IPv4 و `& 0xFFF8 != 0` في IPv6)، ونرفض تكديس أكثر من ترويسة `Fragment` واحدة عبر تتبّع علم التجزئة، ونشترط في الشظية الأولية ذات `MF = 1`/`M = 1` أن يكون طول الحمولة المتبقية مضاعفًا موجبًا لـ `8` بايت.
  - **قواعد امتدادات `IPv6`:** نفرض `RFC 8200 §4.1` (`Hop-by-Hop = 0` عند `ext_idx == 0` فقط) و `RFC 8200 §4.4` (رفض أي ترويسة توجيه `Routing = 43` تحمل `segments_left > 0` بما فيها `RH0` في `RFC 5095`)، ونسقط ترويستَي أمان `IPsec`: حمولة الأمان المغلَّفة (`ESP` — *Encapsulating Security Payload*، رقم `50`) وترويسة المصادقة (`AH` — *Authentication Header*، رقم `51`) والأنفاق (`4`/`41`/`47`) وامتدادات `RFC 7045` (`135`/`139`/`140`).
- **اكتمال ترويسات `L4` وحقول الطول الداخلية (`RFC 9293 §3.1` و`RFC 768`):**
  - **UDP وTCP:** نُلزم UDP بـ `UDP_MIN_HLEN = 8` بايت وTCP بـ `TCP_MIN_HLEN = 20` بايت، ونفرض حظر منافذ السياسة الموحدة `BLOCKED_PORTS = [23, 2323]` على كلٍّ من TCP وUDP مطابقةً لـ [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs)، مع فحص طول UDP بوعي الشظايا وفق RFC 768 (`ulen > remaining` عند `is_more_fragments = true` وإلا `8 <= ulen <= remaining`) وصحة Data Offset في TCP (`>= 5` و`* 4 <= remaining`).
  - **`ICMPv4` / `ICMPv6`:** نُلزم `ICMPv4` (`1` فوق `IPv4`) و`ICMPv6` (`58` فوق `IPv6`) بالحد الأدنى الكامل لترويسة `ICMP` (`ICMP_MIN_HLEN = 8` بايت وفق RFC 792 وRFC 4443: النوع والرمز ومجموع التدقيق و4 بايتات بقية الترويسة)، فتُسقَط حزم `ICMP` ذات 4 بايتات فورًا.

نبدأ بمحلّل ترويسة `IPv4` في `#![no_std]`؛ حيث يفحص الإصدار وطول الترويسة `hdr_len` والطول الكلي `total_len`، ويرفض الشظايا غير الأولية، ويشترط عند `MF = 1` أن يكون المتبقي مضاعفًا موجبًا لـ `8` بايت عبر `is_multiple_of(8)`:

```rust
#![no_std]
pub fn parse_ipv4(pkt: &[u8], off: usize) -> Option<(&[u8], u8, bool)> {
    let hdr = pkt.get(off..off.checked_add(20)?)?;
    let hdr_len = usize::from(hdr[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if hdr[0] >> 4 != 4 || hdr_len < 20 || total_len < hdr_len {
        return None;
    }
    let ip_slice = pkt.get(off..off.checked_add(total_len)?)?;
    let frag = u16::from_be_bytes([hdr[6], hdr[7]]);
    let mf = (frag & 0x2000) != 0;
    let remaining = ip_slice.len().checked_sub(hdr_len)?;
    let bad = (frag & 0x1FFF) != 0 || (mf && (remaining == 0 || !remaining.is_multiple_of(8)));
    if bad { None } else { Some((ip_slice.get(hdr_len..)?, hdr[9], mf)) }
}
```

**شرح خطوة بخطوة:**
1. تقصّ `pkt.get(off..off.checked_add(total_len)?)` شريحة `IPv4` عند `total_len` بالضبط فتُسقِط أي حشو `Ethernet` صفري لاحق.
2. يتحقّق الشرطان الأخيران من رفض الشظايا غير الأولية ومن محاذاة الشظية الأولية لمضاعف `8` بايت بـ `remaining.is_multiple_of(8)`.

ننتقل الآن إلى محلّل `IPv6` وفق `RFC 8200` مطابقةً للتنفيذ المرجعي في `examples/level-10-nostd/src/xdp.rs`؛ أولًا نكتب مساعدَي تخطي ترويسات الامتداد (`parse_ipv6_ext` لـ `Hop-by-Hop` و`Routing` و`DestOpts`) وترويسة التجزئة (`parse_ipv6_frag` لمنع التكرار وفرض `is_multiple_of(8)`):

```rust
#![no_std]
pub fn parse_ipv6_ext(body: &[u8], cur: usize, nh: u8, idx: usize) -> Option<(u8, usize)> {
    let next = cur.checked_add((usize::from(*body.get(cur.checked_add(1)?)?) + 1) * 8)?;
    let ext = body.get(cur..next)?;
    if (nh == 0 && idx != 0) || (nh == 43 && ext[3] > 0) { None } else { Some((ext[0], next)) }
}
pub fn parse_ipv6_frag(body: &[u8], cur: usize, seen: &mut bool) -> Option<(u8, usize, bool)> {
    if core::mem::replace(seen, true) {
        return None;
    }
    let fh = body.get(cur..cur.checked_add(8)?)?;
    let (f, rem, m) = (u16::from_be_bytes([fh[2], fh[3]]), body.len() - cur - 8, (fh[3] & 1) != 0);
    let ok = (f & 0xFFF8) == 0 && (!m || (rem > 0 && rem.is_multiple_of(8)));
    if ok { Some((fh[0], cur + 8, m)) } else { None }
}
```

**شرح خطوةً بخطوة:**
1. ترفض `parse_ipv6_ext` ظهور `Hop-by-Hop` (`0`) خارج الموضع الأول (`idx != 0`) وترفض أي ترويسة `Routing` (`43`) تحمل `segments_left > 0`.
2. تمنع `parse_ipv6_frag` تكديس أكثر من ترويسة `Fragment` (`44`) عبر `&mut seen` وترفض الشظايا غير الأولية ومخالفة `rem.is_multiple_of(8)`.

ثانيًا، تجمع `parse_ipv6` الترويسة الثابتة (`40` بايتًا) مع حلقة محدودة السقف لأربع ترويسات امتداد (`0..4`)، ثم ترفض بعد الحلقة أي ترويسة امتداد خامسة أو معتمة (`ESP`/`AH`) مطابقةً للحارس في `examples/level-10-nostd/src/xdp.rs`:

```rust,lib
pub fn ipv6_payload(pkt: &[u8]) -> Option<(&[u8], u8)> {
    let hdr = pkt.get(..40)?;
    if (hdr[0] >> 4) != 6 {
        return None;
    }
    let plen = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    let body = pkt.get(40..40usize.checked_add(plen)?)?;
    Some((body, hdr[6]))
}
```

**شرح خطوةً بخطوة:**
1. تتحقّق `ipv6_payload` من اكتمال الترويسة الثابتة (`40` بايتًا) وإصدار `IPv6` (`6`) قبل قراءة طول الحمولة `plen`.
2. تقصّ شريحة الحمولة بدقة عند `40 + plen` عبر `checked_add` فتُسقط أي حشو `Ethernet` صفري وتُعيد `hdr[6]` كترويسة تالية.

ثم تسير `parse_ipv6` عبر حلقة محدودة لأربع ترويسات امتداد وتفحص التجزئة عبر `parse_ipv6_frag(..., &mut seen_fragment)`:

```rust,lib
type E = fn(&[u8], usize, u8, usize) -> Option<(u8, usize)>;
type F = fn(&[u8], usize, &mut bool) -> Option<(u8, usize, bool)>;
pub fn parse_ipv6(buf: &[u8], mut nh: u8, ext: E, parse_ipv6_frag: F) -> Option<(&[u8], u8, bool)> {
    let mut cur = 0;
    let mut mf = false;
    let mut seen_fragment = false;
    for ext_idx in 0..4 {
        match nh {
            0 | 43 | 60 => (nh, cur) = ext(buf, cur, nh, ext_idx)?,
            44 => (nh, cur, mf) = parse_ipv6_frag(buf, cur, &mut seen_fragment)?,
            _ => break,
        }
    }
    if matches!(nh, 0 | 43 | 44 | 60 | 50 | 51) { None } else { Some((buf.get(cur..)?, nh, mf)) }
}
```

**شرح خطوةً بخطوة:**
1. تسير `parse_ipv6` عبر الحلقة المحدودة `for ext_idx in 0..4` لمعالجة امتدادات `Hop-by-Hop` (`0`) و`Routing` (`43`) و`DestOpts` (`60`) عبر `ext`، وترويسة التجزئة (`44`) عبر `parse_ipv6_frag` مع تتبّع `seen_fragment`.
2. بعد انتهاء الحلقة، يرفض الحارس أي امتداد خامس (`0 | 43 | 44 | 60`) أو ترويسة معتمة (`50 | 51`) بإرجاع `None`، وإلا يعيد شريحة الحمولة المتبقية `buf.get(cur..)?` مع `nh` و`mf` مطابقةً لـ [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs).

أخيرًا نفصل تدقيق `L4` (`validate_l4`) مع حظر `BLOCKED_PORTS = [23, 2323]` على `TCP` و`UDP` عن تقشير `VLAN`/`QinQ` وبوابة القرار `inspect_l2_l4`:

```rust,lib
pub const ICMP_MIN_HLEN: usize = 8;
pub const BLOCKED_PORTS: [u16; 2] = [23, 2323];
pub fn validate_l4(l4: &[u8], proto: u8, ethertype: u16, more_frags: bool) -> bool {
    let port = |hdr: &[u8]| u16::from_be_bytes([hdr[2], hdr[3]]);
    match proto {
        6 if l4.len() >= 20 => !BLOCKED_PORTS.contains(&port(l4))
            && (20..=l4.len()).contains(&(usize::from(l4[12] >> 4) * 4)),
        17 if l4.len() >= 8 && !BLOCKED_PORTS.contains(&port(l4)) => {
            let ulen = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if more_frags { ulen > l4.len() } else { (8..=l4.len()).contains(&ulen) }
        }
        1 | 58 => (proto == 1) == (ethertype == 0x0800) && l4.len() >= ICMP_MIN_HLEN,
        _ => false,
    }
}
```

**شرح خطوةً بخطوة:**
1. تتحقّق `validate_l4` من طول `TCP` وحقل إزاحة البيانات (`6`)، ومن طول `UDP` بوعي `more_frags` (`17`)، وتفرض حظر `BLOCKED_PORTS = [23, 2323]` على البروتوكولَين معًا.
2. تفرض لـ `ICMPv4` (`1`) و`ICMPv6` (`58`) مطابقة `EtherType` واكتمال `ICMP_MIN_HLEN = 8` بايتات وفق `RFC 792`/`4443`.

ثانيًا، نكتب دالة تقشير `VLAN`/`QinQ` وفحص `ARP` (`inspect_l2_l4`) لإسقاط أي حزمة غير مطابقة بسياسة `Fail-Closed`:
```rust,lib
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::xdp::XdpAction::{self, Drop, Pass};
pub fn inspect_l2_l4(pkt: &[u8], next: fn(&[u8], usize, u16) -> XdpAction) -> XdpAction {
    let be16 = |o| pkt.get(o..o + 2).and_then(|s| s.try_into().ok()).map(u16::from_be_bytes);
    let mut st = (be16(12).unwrap_or(0x8100), 14usize);
    for _ in 0..2 {
        if matches!(st.0, 0x8100 | 0x88A8 | 0x9100) {
            st.0 = be16(st.1 + 2).unwrap_or(0x8100);
            st.1 += 4;
        }
    }
    if matches!(st.0, 0x8100 | 0x88A8 | 0x9100) { Drop }
    else if st.0 == 0x0806 { if pkt.len().saturating_sub(st.1) >= 28 { Pass } else { Drop } }
    else { next(pkt, st.1, st.0) }
}
```
**شرح خطوةً بخطوة:**
1. تقشّر `inspect_l2_l4` حتى وسمَي `VLAN`/`QinQ`، وإذا بقي وسم ثالث بعد الحلقة ترفضه صراحةً بـ `XdpAction::Drop` مطابقةً للتنفيذ المرجعي، وتقبل `ARP` عند اكتمال `28` بايت فقط.
2. تفوّض الدالة تحليل `L3` و`L4` وتُعيد `XdpAction::Drop` عند أي خرق أو بتر بسياسة `Fail-Closed`.
> **النسخة المرجعية الكاملة في `#![no_std]`:** افحص `parse_xdp_packet` و`xdp_filter_packet` مع `ARP_MIN_HLEN` و`MAX_IPV6_EXT_HEADERS` في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.
> **مختبر البداية (`Starter Lab`):** طبّق `xdp_filter_packet` وفق العقد نفسه دون `panic!` في [`ex-10-nostd-mmio` (`xdp.rs`)](../exercises/ex-10-nostd-mmio/src/xdp.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### 3. اعتبارات نموذج التهديد (`Threat-Model Caveats`) و`TOCTOU` في وكلاء `EDR`
- **لماذا `sched/sched_process_exec` بدل `syscalls/sys_enter_execve`؟** قراءة `filename` من مؤشّر فضاء المستخدم داخل خطّاف `syscalls/sys_enter_execve` عرضة لثغرة **`TOCTOU`** (إذ يبدّل خيط ثانٍ المسار قبل نسخه للنواة)، بينما يعمل `sched/sched_process_exec` **بعد** تثبيت المسار داخل بنية `linux_binprm` المملوكة للنواة؛ وعند الحاجة إلى المنع النشط (إرجاع `-EPERM`) استخدم **`lsm/bprm_check_security`** (`BPF_LSM`).
- **فصل امتيازات المحمّل (`CAP_BPF` / `CAP_NET_ADMIN` / `CAP_PERFMON`):** لا تشغّل محمّل `aya` كـ `root` كامل؛ امنح الخدمة `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN` فقط، أو افصل عملية التحميل التي تثبّت الخرائط في `/sys/fs/bpf` وتنهي عملها عن عملية المستهلِك غير المميزة التي تقرأ `RingBuf` فقط.
- **إغلاق `eBPF` غير المميز (`kernel.unprivileged_bpf_disabled = 1`):** تاريخيًا استُغلت ثغرات منطقية في المدقّق وثغرات القنوات الجانبية لرفع الامتيازات محليًا عبر `eBPF` غير المميز؛ لذا تفرض الخوادم الحديثة `sysctl kernel.unprivileged_bpf_disabled=1` أو `2`.
---
- استخدم `eBPF` + `aya` في `#![no_std]` لتنفيذ جدران الحماية بسرعة خط الشبكة (`Wire Speed`) (`XDP` قبل `sk_buff` و`TC`) وتتبع النظام وكشف/منع الاختراق (`Tracepoints` / `BPF_LSM`) مع `BTF` / `CO-RE` للعمل عبر إصدارات Linux بلا ترويسات نواة.
- احترم قيود **مدقّق `eBPF`**: 11 سجلًا (`r10` للقراءة فقط)، مكدس ≤ 512 بايت، إثبات حدود صريح (`ptr + len <= data_end`) على سجل `PTR_TO_PACKET` نفسه، وحلقات محدودة (أو `bpf_loop` والقفز المتسلسل `Tail Calls`) بلا `panic!`.
- اختر الخريطة المناسبة (**`RingBuf`** للأحداث المرتّبة، **`PerCpuArray`** للعدّادات بلا أقفال، **`LpmTrie`** لقوائم `CIDR`)، وفعّل **`unprivileged_bpf_disabled=1`** مع عزل عملية التحميل صاحبة `CAP_BPF`.

**المصادر:** [Aya Book (`aya-rs.dev`)](https://aya-rs.dev/book/)، [`docs.rs/aya`](https://docs.rs/aya/)، [`docs.rs/aya-ebpf`](https://docs.rs/aya-ebpf/)، [Linux Kernel eBPF, Verifier, BTF/CO-RE & XDP Documentation](https://docs.kernel.org/bpf/index.html)، [BPF Performance Tools (Brendan Gregg)](https://www.brendangregg.com/bpf-performance-tools-book.html) | **السابق:** [10.3 استدعاءات النظام (Syscalls) وعزل العمليات (Sandboxing)](03-syscalls-and-sandboxing.md) | **التالي:** [11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](../level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md) | **الدليل:** [دليل المستوى](./README.md)
