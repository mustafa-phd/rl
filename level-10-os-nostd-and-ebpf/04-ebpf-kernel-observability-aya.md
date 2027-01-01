# 10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)

تتيح تقنية **`eBPF`** (مرشّح حزم بيركلي الموسّع) تشغيل برامج صغيرة داخل نواة Linux (`Ring 0`) بسرعة خط الشبكة دون وحدات النواة القابلة للتحميل الخطرة؛ حيث يفحصها **مدقّق النواة (`eBPF Verifier`)** رياضيًا ثم يترجمها فوريًا إلى تعليمات المعالج (`JIT`). وتُمكّنك حزمة **`aya`** من كتابة برنامج النواة ومحمّل فضاء المستخدم معًا بلغة Rust.

**خريطة الدرس:** قراءة حقل حزمة بلا توقف فجائي ← قواعد مدقّق النواة ← بنية الآلة الافتراضية وتتبع حدود الحزم ← مسار البيانات السريع `XDP` ← خرائط النواة وقابلية النقل ← برنامج `XDP` موحّد وآمن مع بناء `bpf-linker` واختبار `veth` المعزول ← خطّافات الرصد الأمني ← ملحق التحصين الإنتاجي.

## مثال عملي: قراءة حقل من حزمة شبكة بلا `panic!`

**المشكلة في جملة واحدة:** كيف تقرأ حقلًا ثنائيًا من حزمة شبكة واردة دون أي فهرسة غير مفحوصة أو مسار `panic!` يرفضه مدقّق النواة؟

**تشبيه ملموس وحدوده:** تخيّل فاحص طرود يقيس طول الصندوق بالمسطرة قبل فتحه؛ إن كان أقصر من المتوقع أعاده فورًا (`None`) بدل تمزيقه. **أين ينكسر التشبيه؟** في النواة لا يوجد نظام استعادة من التوقّف الطارئ (`panic!`)، لذا تفرض كل دالة قراءة التحقق عبر `checked_add` و`.get(..)`.

نختبر على الحاسوب المضيف داخل `fn main()` الدالة نفسها التي تعمل بلا `std` داخل `eBPF` لقراءة حقل **`EtherType`** (بايتان بترتيب الشبكة `Big-Endian` عند الإزاحة `12` في ترويسة `Ethernet`) وإعادة `None` للإطار المبتور:

```rust
fn read_be_u16(packet: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = packet.get(offset..end)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn main() {
    let eth_frame = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
    let ethertype = read_be_u16(&eth_frame, 12).expect("valid Ethernet frame");
    let truncated = read_be_u16(&eth_frame, 13);
    assert_eq!(ethertype, 0x0800);
    assert_eq!(truncated, None);
    println!("ethertype={ethertype:#06x} | truncated={truncated:?}");
    // ethertype=0x0800 | truncated=None
}
```

**كيف تحمي `checked_add` و`.get(..)` قراءة الحزمة بلا `panic!`؟** تحسب `offset.checked_add(2)?` النهاية دون فيضان، وتعيد `packet.get(offset..end)?` القيمة `None` عند البتر (كما عند الإزاحة `13`) بدل إيقاف البرنامج، بينما تُقرأ `0x0800` (`IPv4`) بأمان.

## 1. ما هي تقنية `eBPF` وقواعد مدقّق النواة (`Verifier`) الأربع؟

**المشكلة في جملة واحدة:** كيف تسمح نواة Linux بتشغيل شيفرة مخصّصة داخل `Ring 0` دون خطر تعليق النواة أو قراءة ذاكرة عشوائية؟

**تشبيه ملموس وحدوده:** مدقّق `eBPF` كمراجع طيران يفحص خطة الرحلة رياضيًا قبل الإقلاع: إن لم يثبت عدم نفاد الوقود والبقاء ضمن المسار في كل سيناريو، منع الإقلاع. **أين ينكسر التشبيه؟** يعمل المدقّق بالتفسير المجرّد (`Abstract Interpretation`) على تعليمات الآلة، لذا قد يرفض كودًا سليمًا منطقيًا إذا أعاد محسّن المترجم (`LLVM`) ترتيبه فأضاع إثبات الحدود!

تُستخدم `eBPF` في ثلاثة ميادين: تصفية الحزم وصدّ هجمات حجب الخدمة الموزّعة (**`DDoS`**) عبر مسار البيانات السريع (**`XDP`**) وطبقة التحكّم في حركة المرور (**`TC`**)، وتتبع أحداث النظام، وفرض سياسات منع نشطة عبر خطّافات أمن النواة (**`BPF_LSM`**).

**حدود الملكية والترابط المنهجي:**
- **نطاق هذا الدرس (`10.4`):** برمجة **`eBPF`** داخل نواة Linux بلغة Rust (`aya`، `XDP`/`TC`، `Tracepoints`/`Kprobes`، `BPF_LSM`، وقيود المدقّق).
- **عزل الحاويات و`io_uring`:** مرجع مساحات الأسماء الثماني (`8 Namespaces`) و`pivot_root` و`Cgroups v2` و`Capabilities` و`io_uring` في [11.4 داخليات Linux المتقدمة](../level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md).

يفرض **مدقّق `eBPF`** أربع قواعد صارمة ساكنًا قبل تحميل البرنامج:
1. **إثبات التوقّف الحتمي (`Bounded Loops`):** كل حلقة يجب أن تمتلك سقفًا ثابتًا يثبته المدقّق ساكنًا.
2. **إثبات حدود الحزمة (`Packet Bounds Proof`):** كل قراءة من ذاكرة الحزمة تُسبَق بفحص صريح (`ptr + len <= data_end`).
3. **انعدام مسارات الذعر (`panic!`):** لا فهرسة غير مفحوصة (`pkt[i]`) ولا `unwrap()` داخل كود النواة.
4. **إسقاط المشوّه وتمرير غير المفحوص:** تُسقَط أي ترويسة مبتورة أو مشوّهة وفق سياسة الفشل المغلق (`Fail-Closed`)، بينما تُمرَّر بروتوكولات الشبكة غير المفحوصة مثل **`ARP`** و **`IPv6`** و **`ICMP`** بـ `XDP_PASS` (`Fail-Open`) كي لا تنقطع الشبكة.

## 2. بنية الآلة الافتراضية لـ `eBPF` وتتبّع `PTR_TO_PACKET`

**المشكلة في جملة واحدة:** ما الموارد المتاحة لبرنامج `eBPF` داخل النواة، وكيف يتتبع المدقّق أن كل مؤشّر يقرأ داخل حدود الحزمة فقط؟
**تشبيه ملموس وحدوده:** تخيّل طاولة عمل صغيرة جدًا (مكدّس **`512` بايت فقط**) و11 درجًا مرقّمًا (`r0`–`r10`) يراقب المفتّش محتوى كل درج فيها خطوة بخطوة. **أين ينكسر التشبيه؟** الدرج `r10` (مؤشّر إطار المكدّس) للقراءة فقط، وإذا فرّغ `LLVM` مؤشّرًا إلى المكدّس (`Register Spilling`) فقد يفقد المفتّش إثبات الحدود!

- **11 سجلًا بعرض 64-بت (`r0`–`r10`):** يحمل `r0` قيمة العودة، و`r1`–`r5` وسائط الدوال (ويحمل `r1` مؤشّر السياق مثل `xdp_md`)، و`r6`–`r9` قيمًا محفوظة عبر استدعاءات النواة المساعدة (`BPF Helpers`)، و`r10` مؤشّر المكدّس للقراءة فقط.
- **سقف المكدّس (`512` بايت):** لا تضع مصفوفات كبيرة على المكدّس؛ استخدم خريطة `PerCpuArray` كمساحة عمل مؤقتة.
- **إثبات حدود `PTR_TO_PACKET`:** عند قراءة `start = ctx.data()` و`end = ctx.data_end()`، يُوسَم `start` كـ `PTR_TO_PACKET` (بمدى آمن `r = 0`)؛ وبمجرد مقارنة `start + 14 > end` والخروج في فرع الإخفاق، يحدّث المدقّق المدى الآمن إلى `r = 14` فيسمح بقراءة `[0..14)`. *(وتجد تفاصيل `tnum` و`bpf_loop` والقفز المتسلسل `Tail Calls` في ملحق التحصين.)*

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

## 5. بناء برنامج `XDP` موحّد وآمن بـ `aya-ebpf` واختباره المعزول (`veth`)

**المشكلة في جملة واحدة:** كيف نكتب مرشّح `XDP` متكاملًا في `#![no_std]` لهدف **`bpfel-unknown-none`** يحظر منافذ `TCP`/`UDP` خطرة دون أن يُسقط حركة الشبكة الأساسية (`ARP` و`IPv6` و`ICMP`) ويعزل الخادم؟

**تشبيه ملموس وحدوده:** تخيّل حارس بوابة يفتّش شاحنات البضائع (`IPv4` + `TCP`/`UDP`) فقط: إذا وصلت سيارة إسعاف (`ARP` لاكتشاف الجيران أو `IPv6` أو `ICMP`) مرّرها فورًا (`XDP_PASS`)، ولا يُسقط إلا الشاحنة المشوّهة أو التي تحمل منفذًا محظورًا. **أين ينكسر التشبيه؟** في `XDP` يؤدي خطأ واحد يُسقط `ARP` إلى قطع الاتصال بالخادم البعيد فورًا؛ لذلك نضع `#[inline(always)]` على دوال فحص الحدود ونختبر البرنامج دائمًا على واجهة افتراضية معزولة أولًا.

### أ) برنامج `XDP` الموحّد القابل للتشغيل (تمرير `ARP` و `IPv6` و `ICMP`)

نفصل برنامج النواة في `xdp-fw-ebpf` إلى طبقتين متكاملتين بلا أي تكرار: أولًا وحدة قراءة الحزم التي تعرّف `XdpParseError` وبنية الحدث `DropEvent` بتخطيط `#[repr(C)]` وحقل حشو صريح `_pad: u8` (لمنع تسريب بايتات غير مهيّأة من النواة)، وخريطتَي `BLOCKED_PORTS` و`DROP_EVENTS`، ودوال القراءة المضمّنة بـ `#[inline(always)]` (`ptr_at` و`read_at` و`read_be_u16`):

```rust
// [خارجي: xdp-fw-ebpf/src/packet_core.rs — #![no_std] + هدف bpfel-unknown-none + aya-ebpf]
use aya_ebpf::macros::map;
use aya_ebpf::maps::{HashMap, RingBuf};
use aya_ebpf::programs::XdpContext;
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum XdpParseError {
    OutOfBounds, InvalidIpv4, Truncated, NonInitialFragment,
}
#[repr(C)]
pub struct DropEvent {
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
}
#[map]
pub static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);
#[map]
pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
#[inline(always)]
pub fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, XdpParseError> {
    let start = ctx.data().checked_add(offset).ok_or(XdpParseError::OutOfBounds)?;
    let end = start.checked_add(core::mem::size_of::<T>()).ok_or(XdpParseError::OutOfBounds)?;
    if end > ctx.data_end() {
        return Err(XdpParseError::OutOfBounds);
    }
    Ok(start as *const T)
}
#[inline(always)]
pub fn read_at<const N: usize>(ctx: &XdpContext, offset: usize) -> Result<[u8; N], XdpParseError> {
    // SAFETY: تثبت `ptr_at` عبر `checked_add` أن `[offset..offset + N]` داخل `data_end` بمحاذاة 1.
    Ok(unsafe { *ptr_at::<[u8; N]>(ctx, offset)? })
}
#[inline(always)]
pub fn read_be_u16(ctx: &XdpContext, offset: usize) -> Result<u16, XdpParseError> {
    Ok(u16::from_be_bytes(read_at::<2>(ctx, offset)?))
}
```

تُثبت `ptr_at` سلامة القراءة على سجل `PTR_TO_PACKET` نفسه عبر `checked_add` ومقارنة `end > ctx.data_end()` قبل أي إشارة مرجعية، ويضمن تخطيط `#[repr(C)]` مع `_pad: u8` تطابق البايتات بين النواة وفضاء المستخدم دون تسريب حشو غير مهيّأ.

ولأن كل دالة فحص تحمل `#[inline(always)]` دون مؤشّرات دوال، يرى مدقّق `eBPF` برهان الحدود كاملًا عند كل قراءة من ترويسات `Ethernet` و`IPv4` و`TCP`/`UDP`.

ثانيًا، تجمع نقطة الدخول `xdp-fw-ebpf/src/main.rs` الخرائط ودوال القراءة المضمّنة مع `try_xdp_firewall` و`log_if_blocked` و`#[xdp]` في وحدة مستقلة (**تمرير غير المفحوص `XDP_PASS`، وإسقاط المشوّه أو المحظور فقط**):

```rust
// [خارجي: xdp-fw-ebpf/src/main.rs — #![no_std] + هدف bpfel-unknown-none + aya-ebpf]
use aya_ebpf::bindings::xdp_action::{XDP_DROP, XDP_PASS};
use aya_ebpf::{macros::{map, xdp}, maps::{HashMap, RingBuf}, programs::XdpContext};
#[map]
pub static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);
#[map]
pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
#[inline(always)]
fn read_bytes<const N: usize>(ctx: &XdpContext, off: usize) -> Result<[u8; N], ()> {
    let start = ctx.data().checked_add(off).ok_or(())?;
    if start.checked_add(N).ok_or(())? > ctx.data_end() {
        return Err(());
    }
    // SAFETY: يثبت الفحص أعلاه أن `[start..start + N]` داخل `data_end` بمحاذاة `1`.
    Ok(unsafe { *(start as *const [u8; N]) })
}
#[inline(always)]
pub fn try_xdp_firewall(ctx: &XdpContext) -> Result<u32, ()> {
    if u16::from_be_bytes(read_bytes::<2>(ctx, 12)?) != 0x0800 {
        return Ok(XDP_PASS);
    }
    let ip_hdr = read_bytes::<20>(ctx, 14)?;
    let ihl = ip_hdr[0] & 0x0F;
    let hdr_len = usize::from(ihl) * 4;
    if (ip_hdr[0] >> 4) != 4 || ihl < 5 || hdr_len < 20 {
        return Err(());
    }
    let total_len = usize::from(u16::from_be_bytes([ip_hdr[2], ip_hdr[3]]));
    if total_len < hdr_len || ctx.data().checked_add(14 + total_len).ok_or(())? > ctx.data_end() {
        return Err(());
    }
    if (u16::from_be_bytes([ip_hdr[6], ip_hdr[7]]) & 0x1FFF) != 0 {
        return Err(());
    }
    match ip_hdr[9] {
        proto @ (6 | 17) => {
            if total_len < hdr_len + if proto == 6 { 20 } else { 8 } {
                return Err(());
            }
            let dst = u16::from_be_bytes(read_bytes::<2>(ctx, 14 + hdr_len + 2)?);
            Ok(log_if_blocked(dst, proto))
        }
        _ => Ok(XDP_PASS),
    }
}
#[inline(always)]
pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {
    if BLOCKED_PORTS.get_ptr(&dst_port).is_none() {
        return XDP_PASS;
    }
    if let Some(mut entry) = DROP_EVENTS.reserve::<u32>(0) {
        entry.write(u32::from(dst_port) | (u32::from(proto) << 16));
        entry.submit(0);
    }
    XDP_DROP
}
#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    try_xdp_firewall(&ctx).unwrap_or(XDP_DROP)
}
```

**كيف تحمي هذه البنية النواة والشبكة معًا؟** تحمل كل دالة مساعدة `#[inline(always)]` دون مؤشّرات دوال ليبقى إثبات `PTR_TO_PACKET` مرئيًا للمدقّق؛ وتقرأ `try_xdp_firewall` إزاحة الشظية عبر `& 0x1FFF` وتمرّر غير `IPv4` وغير `TCP`/`UDP` بـ `Ok(XDP_PASS)` وتسقط المشوّه أو المحظور عبر `.unwrap_or(XDP_DROP)`.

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

**لماذا نربط بـ `DRV_MODE` ونعيد ملكية `Ebpf`؟** يحمّل `prog.load()?` البرنامج عبر مدقّق النواة ويربطه `DRV_MODE` ببطاقة الشبكة صراحةً دون تراجع صامت لـ `SKB`، وتُدرج المنافذ المحظورة (`23` و`2323`) في الخريطة المشتركة، وتبقى الرابطة حيةً ما دام كائن `Ebpf` مملوكًا.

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

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum BoundsError {
    OutOfBounds,
}

#[inline(always)]
fn broken_ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, BoundsError> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();
    let pkt_len = end.saturating_sub(start); // يتحوّل إلى SCALAR_VALUE منفصل عن `start`!
    if offset + len > pkt_len {
        return Err(BoundsError::OutOfBounds);
    }
    Ok((start + offset) as *const T) // لم يُقارَن `start + offset + len` بـ `PTR_TO_PACKET_END`
}
```

**لماذا يفشل في النواة رغم نجاح الترجمة؟** لأن طرح `end - start` يُنتج `SCALAR_VALUE` لا يربطه المدقّق بنطاق `PTR_TO_PACKET`؛ فيظل المدى الآمن لـ `start` يساوي `0`. الإصلاح هو حساب البداية والنهاية بـ `checked_add` على **نفس سجل `PTR_TO_PACKET`** (`let ptr = start.checked_add(offset)?; let ptr_end = ptr.checked_add(len)?; if ptr_end > end`) ثم مقارنتها مباشرةً بـ `ctx.data_end()` كما في `ptr_at` أعلاه!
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
use aya_ebpf::{
    macros::{map, tracepoint}, maps::RingBuf, programs::TracePointContext, EbpfContext,
};

#[repr(C)]
pub struct ExecEvent {
    pub pid: u32,
    pub tid: u32,
}

#[map]
static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn trace_process_exec(ctx: TracePointContext) -> u32 {
    if let Some(mut entry) = EXEC_EVENTS.reserve::<ExecEvent>(0) {
        entry.write(ExecEvent { pid: ctx.tgid(), tid: ctx.pid() });
        entry.submit(0);
    }
    0
}
```

**لماذا نستخدم `#[repr(C)]` و`RingBuf` بحجم ثابت؟** يضمن `#[repr(C)]` تطابق تخطيط `pid` و`tid` بين النواة وفضاء المستخدم بلا حشو غير متوقّع، ويحجز `EXEC_EVENTS` مخزنًا حلقيًا بحجم `256 KiB` يرسل إليه المعالج معرّفَي `ctx.tgid()` و`ctx.pid()` بلا تخصيص كومة أو `panic!`.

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

**لماذا نفحص الطول `0..8` ونفكّ بـ `from_ne_bytes`؟** يربط `tp.attach` البرنامج بنقطة تتبع مستقرة في النواة، ثم تتحقّق `item.get(0..8)` من اكتمال الحدث قبل فكّ `pid` و`tid` بترتيب بايتات المضيف الأصلي دون أي `panic!`.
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
- تُسقط إطارات البث الكامل على Ethernet (عنوان الوجهة `ff:ff:ff:ff:ff:ff`، أي أن البايتات الستة الأولى كلها `0xFF`)، ولا تُسقط إطارًا يبدأ بـ `0xFF` وحده.
- تُعيد `XdpAction::Pass` لما عدا ذلك. اختبر جميع الحالات باختبار مصغّر.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpAction {
    Pass,
    Drop,
}
fn xdp_allow_or_drop(packet: &[u8], max_len: usize) -> XdpAction {
    let is_broadcast = packet.get(..6) == Some(&[0xFF; 6][..]);
    if packet.len() < 14 || packet.len() > max_len || is_broadcast {
        XdpAction::Drop
    } else {
        XdpAction::Pass
    }
}
assert_eq!(xdp_allow_or_drop(&[], 1500), XdpAction::Drop);
assert_eq!(xdp_allow_or_drop(&[0; 13], 1500), XdpAction::Drop);
assert_eq!(xdp_allow_or_drop(&[0xFF; 64], 1500), XdpAction::Drop);
let mut valid_frame = [0u8; 64];
valid_frame[0] = 0xFF;
assert_eq!(xdp_allow_or_drop(&valid_frame, 1500), XdpAction::Pass);
```

**لماذا نتحقّق من شريحة `..6` كاملة لا البايت الأول وحده؟** ترفض `xdp_allow_or_drop` الإطارات المبتورة (`< 14`) أو المتجاوزة لـ `max_len` أو بث Ethernet الكامل `[0xFF; 6]`، وتمرّر بقية الإطارات الصالحة بـ `XdpAction::Pass` دون `panic!`.

</details>
---

## ملحق: التحصين المتقدّم للإنتاج

### 1. داخليات المدقّق المتقدّمة (`tnum`، `bpf_loop`، `Tail Calls`) وحلقة `AsyncFd`

- **تتبّع النطاقات الحسابية (`tnum`):** يتتبّع المدقّق لكل سجل قيمة قياسية حدوده (`umin`/`umax`/`smin`/`smax`) مع **الأرقام الثلاثية (`tnum` — Tristate Numbers)** التي تعرف قيمة كل بتّ (صفر مؤكد، أو واحد مؤكد، أو غير معروف) لإثبات المحاذاة وحدود المؤشّرات.
- **تجاوز سقف التعقيد (مليون تعليمة مُفحصة):** توفّر النواة **`bpf_loop`** (منذ Linux 5.17، حتى 8 ملايين تكرار مع فحص الجسم مرة واحدة) و**القفز المتسلسل بين البرامج (`Tail Calls` عبر `ProgramArray`)** للقفز حتى **33 برنامجًا متسلسلًا** بنفس إطار المكدس.
- **تحليل `L2`/`L3` في `aya-ebpf` (`parse_l2_l3`):** يركّز المثال المختصر التالي على `IPv4` (`0x0800`) لبروتوكولَي `TCP` (`6`) و `UDP` (`17`)، ويتحقّق من `total_len >= ipv4_hlen` ورفض الشظايا غير الأولية (`frag & 0x1FFF != 0`)، مع اشتراط محاذاة طول الحمولة المتبقية في الشظية الأولية ذات علم المزيد من الشظايا (`MF = 1` — More Fragments) ليكون مضاعفًا موجبًا لـ `8` بايت وفق `RFC 791` (`rem == 0 || rem % 8 != 0`).
  - كما يفحص `TCP data_offset` (`>= 5` وفق `RFC 9293 §3.1`) وطول `UDP` وفق `RFC 768` (`ulen > rem` عند `MF = 1` وإلا `8 <= ulen <= rem`)؛ أما الدعم الكامل لبروتوكول تحليل العناوين (`ARP`) و `VLAN`/`QinQ` و `IPv6` وبروتوكول رسائل التحكم بالإنترنت (`ICMP`) فيُفصَّل في `inspect_l2_l4` أدناه:
نفصل تحليل الطبقات في الملحق إلى وحدتين واضحتين فوق `ptr_at` المضمّنة (`#[inline(always)]`): **أولًا `parse_l2_l3`** لتحليل ترويستَي `Ethernet` و`IPv4` وفحص الشظايا:

```rust
// [خارجي: تنفيذ parse_l2_l3 في xdp-fw-ebpf/src/l2_l3.rs]
use aya_ebpf::programs::XdpContext;
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PacketParseError {
    OutOfBounds, InvalidIpv4, Truncated, InvalidFragment, InvalidUdpLength, InvalidTcpDataOffset,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Ipv4Meta {
    pub protocol: u8,
    pub l4_offset: usize,
    pub payload_len: usize,
    pub is_more_fragments: bool,
}
#[inline(always)]
pub fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, PacketParseError> {
    let start = ctx.data().checked_add(offset).ok_or(PacketParseError::OutOfBounds)?;
    let end = start.checked_add(core::mem::size_of::<T>()).ok_or(PacketParseError::OutOfBounds)?;
    if end > ctx.data_end() {
        return Err(PacketParseError::OutOfBounds);
    }
    Ok(start as *const T)
}
#[inline(always)]
pub fn parse_l2_l3(ctx: &XdpContext) -> Result<Option<Ipv4Meta>, PacketParseError> {
    // SAFETY: يثبت `ptr_at::<[u8; 2]>` بايتَين ضد `data_end` بـ `checked_add` ومحاذاة `1`.
    let ethertype = u16::from_be_bytes(unsafe { *ptr_at::<[u8; 2]>(ctx, 12)? });
    if ethertype != 0x0800 {
        return Ok(None);
    }
    // SAFETY: يثبت `ptr_at::<[u8; 20]>` عشرين بايتًا ضد `data_end` بـ `checked_add` ومحاذاة `1`.
    let ip_hdr = unsafe { &*ptr_at::<[u8; 20]>(ctx, 14)? };
    let hdr_len = usize::from(ip_hdr[0] & 0x0F) * 4;
    if ip_hdr[0] >> 4 != 4 || hdr_len < 20 {
        return Err(PacketParseError::InvalidIpv4);
    }
    let total_len = usize::from(u16::from_be_bytes([ip_hdr[2], ip_hdr[3]]));
    let rem = total_len.checked_sub(hdr_len).ok_or(PacketParseError::Truncated)?;
    let packet_end = ctx.data().checked_add(14 + total_len).ok_or(PacketParseError::OutOfBounds)?;
    if packet_end > ctx.data_end() {
        return Err(PacketParseError::Truncated);
    }
    let frag_offset = u16::from_be_bytes([ip_hdr[6], ip_hdr[7]]) & 0x1FFF;
    let is_more_fragments = (ip_hdr[6] & 0x20) != 0;
    if frag_offset != 0 {
        return Err(PacketParseError::InvalidFragment);
    }
    if is_more_fragments && (rem == 0 || rem % 8 != 0) {
        return Err(PacketParseError::InvalidFragment);
    }
    Ok(Some(Ipv4Meta {
        protocol: ip_hdr[9], l4_offset: 14 + hdr_len, payload_len: rem, is_more_fragments,
    }))
}
```

استخراج `u16::from_be_bytes([ip_hdr[6], ip_hdr[7]]) & 0x1FFF` يعزل البتّات الثلاث عشرة الدنيا (`13` بتًا) لإزاحة الشظية عن أعلام `IPv4`.
وتعيد الدالة `Ok(None)` لغير `IPv4` بدل إسقاط `ARP`/`IPv6`، مما يحمي حركة الشبكة الحيوية من الانقطاع.

**ثانيًا `parse_udp_port` و`parse_l4_port`:** بعد استخراج `Ipv4Meta`، تفحص وحدة طبقة النقل حدود ترويسة `TCP` (`data_offset` في `20..=rem`) أو `UDP` وفق `RFC 768` عبر `l4_ptr_at` المضمّنة وتعيد `Ok(None)` للبروتوكولات غير المفحوصة مثل `ICMP`:

```rust
// [خارجي: تنفيذ parse_udp_port و parse_l4_port في xdp-fw-ebpf/src/l4.rs]
use aya_ebpf::programs::XdpContext;
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum L4ParseError {
    OutOfBounds, Truncated, InvalidUdpLength, InvalidTcpDataOffset,
}
#[inline(always)]
fn l4_ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, L4ParseError> {
    let start = ctx.data().checked_add(offset).ok_or(L4ParseError::OutOfBounds)?;
    let end = start.checked_add(core::mem::size_of::<T>()).ok_or(L4ParseError::OutOfBounds)?;
    if end > ctx.data_end() {
        return Err(L4ParseError::OutOfBounds);
    }
    Ok(start as *const T)
}
#[inline(always)]
pub fn parse_udp_port(
    ctx: &XdpContext, offset: usize, rem: usize, is_more_fragments: bool,
) -> Result<u16, L4ParseError> {
    if rem < 8 {
        return Err(L4ParseError::Truncated);
    }
    // SAFETY: يثبت `l4_ptr_at::<[u8; 8]>` ثمانية بايتات ضد `data_end` بـ `checked_add` ومحاذاة `1`.
    let udp_hdr = unsafe { &*l4_ptr_at::<[u8; 8]>(ctx, offset)? };
    let udp_len = usize::from(u16::from_be_bytes([udp_hdr[4], udp_hdr[5]]));
    let valid_len = if is_more_fragments {
        udp_len > rem
    } else {
        (8..=rem).contains(&udp_len)
    };
    if !valid_len {
        return Err(L4ParseError::InvalidUdpLength);
    }
    Ok(u16::from_be_bytes([udp_hdr[2], udp_hdr[3]]))
}
#[inline(always)]
pub fn parse_l4_port(
    ctx: &XdpContext, proto: u8, offset: usize, rem: usize, is_more_fragments: bool,
) -> Result<Option<u16>, L4ParseError> {
    match proto {
        6 => {
            if rem < 20 {
                return Err(L4ParseError::Truncated);
            }
            // SAFETY: يثبت `l4_ptr_at::<[u8; 20]>` عشرين بايتًا ضد `data_end` بـ `checked_add`.
            let tcp_hdr = unsafe { &*l4_ptr_at::<[u8; 20]>(ctx, offset)? };
            let data_offset = usize::from(tcp_hdr[12] >> 4) * 4;
            if !(20..=rem).contains(&data_offset) {
                return Err(L4ParseError::InvalidTcpDataOffset);
            }
            Ok(Some(u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]])))
        }
        17 => parse_udp_port(ctx, offset, rem, is_more_fragments).map(Some),
        _ => Ok(None),
    }
}
```

بهذا الفصل تبقى كل طبقة قصيرة ومقروءة مع إبقاء `#[inline(always)]` و`checked_add` دون أي مؤشّر دالة لقبول مدقّق `eBPF`.
وعلى جانب فضاء المستخدم، نحتاج إلى استهلاك أحداث `DROP_EVENTS` بشكل غير متزامن دون حجب خيط `Tokio`.
لذلك ننقل ملكية `mut ebpf: Ebpf` إلى `watch_drop_events` ونسجّل `RingBuf` في `AsyncFd::register` مع فكّ ربط `XDP` تلقائيًا (`RAII`) عند `Ctrl+C`:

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
        while let Some(ev) = guard.get_inner_mut().next() {
            eprintln!("DROP len={}", ev.len());
        }
        guard.clear_ready();
    }
}
```

**لماذا نستخدم `AsyncFd::register` و`tokio::select!`؟** تسجّل `AsyncFd::register(ring)` واصف `RingBuf` بأمان (`I/O Safety`) لقراءة الأحداث دون حجب `Tokio`، وتراقب `tokio::select!` إشارة `ctrl_c()` لإسقاط `ebpf` بـ `RAII` أو جاهزية الخريطة لتفريغها عبر `.next()` و`clear_ready()`.

### 2. تحصين محلّل حزم `XDP` وفق معايير RFC (`VLAN`/`QinQ` و`IPv4`/`IPv6` و`validate_l4`)

في الإنتاج الحقيقي، قد تحمل إطارات `Ethernet` وسوم شبكات افتراضية (**`802.1Q VLAN`** أو **`802.1ad QinQ`** المحدَّدة عبر **معرّف بروتوكول الوسم `TPID`**: `0x8100` و`0x88A8` و`0x9100`)، وحشوًا صفريًا لإكمال الحد الأدنى (`60` بايت)، وسلاسل ترويسات امتداد `IPv6`:

```text
ctx.data() ──► [ Ethernet 14B ] [ 0..2 VLAN (4B) ] [ IPv4 20..60B / IPv6 40B ]
               [ 0..4 IPv6 Ext ] [ UDP 8B / TCP 20B / ICMP 8B ] ──► ctx.data_end()
```

لإغلاق ثغرات التهريب وتجاوز الجدران النارية وفق **RFC 791** و**RFC 8200** و**RFC 5095** و**RFC 826**:
- **تجريد وسوم `VLAN`/`QinQ` بسقف ثابت (`MAX_VLAN_TAGS = 2`):** نرفض التكديس الزائد (`> 2`) بسياسة `Fail-Closed`، ولا نقبل خارج `IPv4`/`IPv6` إلا `ARP` (`0x0806`) بشرط اكتمال `ARP_MIN_HLEN = 28` بايت.
- **تقييد الشريحة بطول `L3` المعلن:** في `IPv4` نتحقّق أن `total_length >= IHL * 4` (حيث `IHL` هو طول ترويسة `IPv4` بالكلمات) وأن `offset + total_length <= pkt.len()`، وفي `IPv6` أن `offset + 40 + payload_length <= pkt.len()` لإسقاط حشو `Ethernet` الصفري.
- **قواعد الشظايا وامتدادات `IPv6` (`MAX_IPV6_EXT_HEADERS = 4`):**
  - **قواعد التجزئة (`RFC 791` و `RFC 8200 §4.5`):** نرفض الشظايا غير الأولية (`& 0x1FFF != 0` في IPv4 و `& 0xFFF8 != 0` في IPv6)، ونرفض تكديس أكثر من ترويسة `Fragment` واحدة عبر تتبّع علم التجزئة، ونشترط في الشظية الأولية ذات `MF = 1`/`M = 1` أن يكون طول الحمولة المتبقية مضاعفًا موجبًا لـ `8` بايت.
  - **قواعد امتدادات `IPv6`:** نفرض `RFC 8200 §4.1` (`Hop-by-Hop = 0` عند `ext_idx == 0` فقط) و `RFC 8200 §4.4` (رفض أي ترويسة توجيه `Routing = 43` تحمل `segments_left > 0` بما فيها `RH0` في `RFC 5095`)، ونسقط ترويستَي أمان `IPsec`: حمولة الأمان المغلَّفة (`ESP` — *Encapsulating Security Payload*، رقم `50`) وترويسة المصادقة (`AH` — *Authentication Header*، رقم `51`) والأنفاق (`4`/`41`/`47`) وامتدادات `RFC 7045` (`135`/`139`/`140`).
- **اكتمال ترويسات `L4` وحقول الطول الداخلية (`RFC 9293 §3.1` و`RFC 768`):**
  - **UDP وTCP:** نُلزم UDP بـ `UDP_MIN_HLEN = 8` بايت وTCP بـ `TCP_MIN_HLEN = 20` بايت، ونفرض حظر منافذ السياسة الموحدة `BLOCKED_PORTS = [23, 2323]` على كلٍّ من TCP وUDP مطابقةً لـ [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs)، مع فحص طول UDP بوعي الشظايا وفق RFC 768 (`ulen > remaining` عند `is_more_fragments = true` وإلا `8 <= ulen <= remaining`) وصحة Data Offset في TCP (`>= 5` و`* 4 <= remaining`).
  - **`ICMPv4` / `ICMPv6`:** نُلزم `ICMPv4` (`1` فوق `IPv4`) و`ICMPv6` (`58` فوق `IPv6`) بالحد الأدنى الكامل لترويسة `ICMP` (`ICMP_MIN_HLEN = 8` بايت وفق RFC 792 وRFC 4443: النوع والرمز ومجموع التدقيق و4 بايتات بقية الترويسة)، فتُسقَط حزم `ICMP` ذات 4 بايتات فورًا.

بعد أن غطّينا قواعد `IPv4` أعلاه، تسير `parse_ipv6` عبر حلقة محدودة لأربع ترويسات امتداد (`0..4`) باستدعاء مباشر لدالتَين مضمّنتَين (`#[inline(always)]`) دون أي مؤشّر دالة؛ فتتحقّق `parse_ipv6_frag` من قواعد `RFC 8200 §4.5` كاملةً (بما فيها مضاعفات `8` بايت للشظية الأولية `M = 1`)، وتفرض `parse_ipv6` قائمةً بيضاء صارمةً لـ `L4` (`6` و`17` و`58`):

```rust,lib
#[inline(always)]
fn parse_ipv6_ext(buf: &[u8], cursor: usize, next_hdr: u8, ext_idx: usize) -> Option<(u8, usize)> {
    if next_hdr == 0 && ext_idx != 0 {
        return None;
    }
    let prefix = buf.get(cursor..cursor.checked_add(2)?)?;
    let ext_len = (usize::from(prefix[1]) + 1).checked_mul(8)?;
    let next_cursor = cursor.checked_add(ext_len)?;
    let ext = buf.get(cursor..next_cursor)?;
    if next_hdr == 43 && ext[3] > 0 {
        return None;
    }
    Some((prefix[0], next_cursor))
}
#[inline(always)]
fn parse_ipv6_frag(buf: &[u8], cursor: usize, seen_frag: &mut bool) -> Option<(u8, usize, bool)> {
    if *seen_frag {
        return None;
    }
    *seen_frag = true;
    let next_cursor = cursor.checked_add(8)?;
    let frag = buf.get(cursor..next_cursor)?;
    let frag_field = u16::from_be_bytes([frag[2], frag[3]]);
    if (frag_field & 0xFFF8) != 0 {
        return None;
    }
    let more_fragments = (frag_field & 0x0001) != 0;
    let rem = buf.len().saturating_sub(next_cursor);
    if more_fragments && (rem == 0 || !rem.is_multiple_of(8)) {
        return None;
    }
    Some((frag[0], next_cursor, more_fragments))
}
#[inline(always)]
pub fn parse_ipv6(buf: &[u8], mut next_header: u8) -> Option<(&[u8], u8, bool)> {
    let mut cursor = 0usize;
    let mut more_fragments = false;
    let mut seen_fragment = false;
    for ext_index in 0..4 {
        match next_header {
            0 | 43 | 60 => (next_header, cursor) =
                parse_ipv6_ext(buf, cursor, next_header, ext_index)?,
            44 => (next_header, cursor, more_fragments) =
                parse_ipv6_frag(buf, cursor, &mut seen_fragment)?,
            _ => break,
        }
    }
    if matches!(next_header, 0 | 43 | 44 | 60 | 50 | 51) || !matches!(next_header, 6 | 17 | 58) {
        return None;
    }
    Some((buf.get(cursor..)?, next_header, more_fragments))
}
```

**لماذا نجمع بين فحص مضاعفات `8` بايت والقائمة البيضاء؟** يُلزم `RFC 8200 §4.5` كل شظية أولية (`M = 1`) بحمولة متبقية موجبة ومضاعفة لـ `8` بايت لمنع تهريب التجميع، ويُسقِط شرط ما بعد الحلقة أي امتداد خامس (`0`/`43`/`44`/`60`) أو `IPsec` معتم (`50`/`51`) أو أنفاق (`4`/`41`/`47`) أو امتدادات `RFC 7045` (`135`/`139`/`140`) فلا يمرّ إلا `TCP`/`UDP`/`ICMPv6`.

*(التنفيذ المرجعي الكامل متاح في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs)).*
أخيرًا نفصل تدقيق `L4` (`validate_l4`) مع حظر `BLOCKED_PORTS = [23, 2323]` على `TCP` و`UDP` عن تجريد وسوم `VLAN`/`QinQ` وبوابة القرار `inspect_l2_l4`:

```rust,lib
pub const ICMP_MIN_HLEN: usize = 8;
pub const BLOCKED_PORTS: [u16; 2] = [23, 2323];
#[inline(always)]
pub fn validate_l4(l4: &[u8], proto: u8, ethertype: u16, more_frags: bool) -> bool {
    let port = |hdr: &[u8]| u16::from_be_bytes([hdr[2], hdr[3]]);
    match proto {
        6 if l4.len() >= 20 => !BLOCKED_PORTS.contains(&port(l4))
            && (20..=l4.len()).contains(&(usize::from(l4[12] >> 4) * 4)),
        17 if l4.len() >= 8 && !BLOCKED_PORTS.contains(&port(l4)) => {
            let ulen = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if more_frags {
                ulen > l4.len()
            } else {
                (8..=l4.len()).contains(&ulen)
            }
        }
        1 | 58 => (proto == 1) == (ethertype == 0x0800) && l4.len() >= ICMP_MIN_HLEN,
        _ => false,
    }
}
```

**كيف توحّد `validate_l4` سياسة الفحص عبر `TCP` و`UDP` و`ICMP`؟** تتحقّق من إزاحة بيانات `TCP` (`6`) وطول `UDP` بوعي `more_frags` (`17`) مع حظر `BLOCKED_PORTS = [23, 2323]` على البروتوكولين، وتفرض لـ `ICMPv4`/`ICMPv6` تطابق `EtherType` واكتمال `ICMP_MIN_HLEN = 8` بايتات.
ثانيًا، نكتب دالة تجريد وسوم `VLAN`/`QinQ` وفحص `ARP` (`inspect_l2_l4`) بتفويض مباشر إلى `xdp_filter_packet` دون مؤشّرات دوال لإسقاط أي حزمة غير مطابقة بسياسة `Fail-Closed`:

```rust,lib
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::xdp::{xdp_filter_packet, XdpAction::{self, Drop, Pass}};
#[inline(always)]
pub fn inspect_l2_l4(pkt: &[u8]) -> XdpAction {
    let read_be16 = |off: usize| -> Option<u16> {
        let end = off.checked_add(2)?;
        pkt.get(off..end)?.try_into().ok().map(u16::from_be_bytes)
    };
    let Some(mut ethertype) = read_be16(12) else {
        return Drop;
    };
    let mut offset = 14usize;
    for _ in 0..2 {
        if matches!(ethertype, 0x8100 | 0x88A8 | 0x9100) {
            let Some(next_type) = read_be16(offset + 2) else {
                return Drop;
            };
            ethertype = next_type;
            offset += 4;
        }
    }
    if matches!(ethertype, 0x8100 | 0x88A8 | 0x9100) {
        Drop
    } else if ethertype == 0x0806 {
        if pkt.len().saturating_sub(offset) >= 28 {
            Pass
        } else {
            Drop
        }
    } else {
        xdp_filter_packet(pkt)
    }
}
```

**لماذا نسقط وسم `VLAN` الثالث وأي `ARP` مبتور؟** تقشّر `inspect_l2_l4` حتى وسمَي `VLAN`/`QinQ`، فإذا بقي وسم ثالث بعد الحلقة يُرفض صراحةً بـ `XdpAction::Drop` بسياسة `Fail-Closed`، ولا يُقبل `ARP` إلا عند اكتمال `28` بايتًا قبل تفويض `L3`/`L4`.
> **النسخة المرجعية الكاملة في `#![no_std]`:** افحص `parse_xdp_packet` (التي تُعيد `ParsedPacket` و`L3Info`) و`xdp_filter_packet` في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs)، وطبّق مختبر البداية في [`ex-10-nostd-mmio` (`xdp.rs`)](../exercises/ex-10-nostd-mmio/src/xdp.rs).

- **أطوال الترويسات في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs):** `ETH_HLEN`، `VLAN_TAG_LEN`، `ARP_MIN_HLEN`، `IPV4_MIN_HLEN`، `IPV6_HLEN`، `IPV6_FRAG_HLEN`، `L4_PORTS_LEN`، و`MAX_IPV6_EXT_HEADERS`.
- **بروتوكولات الطبقة الثانية في [`xdp.rs`](../examples/level-10-nostd/src/xdp.rs):** `ETH_P_IPV4`، `ETH_P_ARP`، `ETH_P_8021Q`، `ETH_P_8021AD`، `ETH_P_QINQ1`، و`ETH_P_IPV6`.
- **بروتوكولات الطبقة الثالثة والرابعة (`IPPROTO_*`) في [`xdp.rs`](../examples/level-10-nostd/src/xdp.rs):** `IPPROTO_HOPOPTS`، `IPPROTO_ICMP`، `IPPROTO_TCP`، `IPPROTO_UDP`، `IPPROTO_ROUTING`، `IPPROTO_FRAGMENT`، `IPPROTO_ESP`، `IPPROTO_AH`، `IPPROTO_ICMPV6`، و`IPPROTO_DSTOPTS`.

### 3. اعتبارات نموذج التهديد (`Threat-Model Caveats`) و`TOCTOU` في وكلاء `EDR`

- **لماذا `sched/sched_process_exec` بدل `syscalls/sys_enter_execve`؟** قراءة `filename` من مؤشّر فضاء المستخدم داخل `syscalls/sys_enter_execve` عرضة لـ **`TOCTOU`**، بينما يعمل `sched/sched_process_exec` **بعد** تثبيت المسار داخل بنية `linux_binprm` المملوكة للنواة؛ وللمنع النشط (`-EPERM`) استخدم **`lsm/bprm_check_security`** (`BPF_LSM`).
- **فصل امتيازات المحمّل (`CAP_BPF` / `CAP_NET_ADMIN` / `CAP_PERFMON`):** امنح الخدمة `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN` فقط أو افصل عملية التحميل التي تثبّت الخرائط في `/sys/fs/bpf` عن المستهلِك غير المميز الذي يقرأ `RingBuf`، مع تفعيل **`kernel.unprivileged_bpf_disabled = 1`**.
---
- استخدم `eBPF` + `aya` في `#![no_std]` لتنفيذ جدران الحماية بسرعة خط الشبكة (`Wire Speed`) (`XDP` قبل `sk_buff` و`TC`) وتتبع النظام وكشف/منع الاختراق (`Tracepoints` / `BPF_LSM`) مع `BTF` / `CO-RE`، واحترم قيود المدقّق (11 سجلًا، مكدس ≤ 512 بايت، `ptr + len <= data_end`، بلا `panic!`).
- اختر الخريطة المناسبة (**`RingBuf`** للأحداث المرتّبة، **`PerCpuArray`** للعدّادات بلا أقفال، **`LpmTrie`** لقوائم `CIDR`)، وفعّل **`unprivileged_bpf_disabled=1`** مع عزل عملية التحميل صاحبة `CAP_BPF`.
**المصادر:** [Aya Book (`aya-rs.dev`)](https://aya-rs.dev/book/)، [`docs.rs/aya`](https://docs.rs/aya/)، [`docs.rs/aya-ebpf`](https://docs.rs/aya-ebpf/)، [Linux Kernel eBPF, Verifier, BTF/CO-RE & XDP Documentation](https://docs.kernel.org/bpf/index.html)، [BPF Performance Tools (Brendan Gregg)](https://www.brendangregg.com/bpf-performance-tools-book.html) | **السابق:** [10.3 استدعاءات النظام (Syscalls) وعزل العمليات (Sandboxing)](03-syscalls-and-sandboxing.md) | **التالي:** [11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](../level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md) | **الدليل:** [دليل المستوى](./README.md)
