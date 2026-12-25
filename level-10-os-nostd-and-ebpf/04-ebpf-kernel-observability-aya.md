# 10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)

تتيح تقنية **`eBPF` (مرشّح حزم بيركلي الموسّع — Extended Berkeley Packet Filter)** تشغيل برامج مصغّرة يفحصها **مدقّق النواة (`eBPF Verifier`)** رياضيًا، ثم تُترجَم عبر **الترجمة الفورية وقت التشغيل (`JIT` — Just-In-Time Compilation)** إلى تعليمات المعالج الأصلية داخل نواة Linux (`Ring 0`) بسرعة سلكية دون تحميل وحدات نواة خطرة (**`LKM`**). وتُمكّنك مكتبة **`aya`** من كتابة برنامج النواة ومحمّل فضاء المستخدم معًا بلغة Rust النقية.

**خريطة الدرس:** برنامج عملي يقرأ `EtherType` بلا `panic!` ← قواعد مدقّق `eBPF` ← بنية الآلة الافتراضية (`r0`–`r10`، `PTR_TO_PACKET`) ← مسار `XDP` ← خرائط `eBPF` و`BTF/CO-RE` ← برنامج `aya-ebpf` ومحمّل `aya` ← خطّافات `EDR/IDS` (`Tracepoints` و`BPF_LSM`) ← ملحق التحصين (`xdp_guard_udp_amp` وفق RFC 8200 ونموذج التهديد).

## مثال عملي: قراءة حقل من حزمة شبكة بلا `panic!`

قبل دخول النواة، تذكّر القاعدة الأولى لمدقّق `eBPF`: **لا فهرسة عشوائية ولا مسار `panic!`** عند قراءة بايتات الحزمة. لنشغّل دالة آمنة تقرأ حقل **`EtherType`** (بايتان بترتيب الشبكة `Big-Endian` عند الإزاحة `12` في ترويسة `Ethernet`) عبر `checked_add` و`.get(..)` وتُعيد `None` بأمان للإطار المبتور:

```rust
fn read_be_u16(pkt: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let b = pkt.get(off..end)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

let eth = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
let et = read_be_u16(&eth, 12).unwrap();
let short = read_be_u16(&eth, 13);
assert_eq!((et, short), (0x0800, None));
println!("ethertype={et:#06x} | truncated={short:?}");
// ethertype=0x0800 | truncated=None
```

النتيجة `0x0800` تعني أن الحزمة تحمل بروتوكول `IPv4`، بينما أعاد الإطار المبتور `None` دون `panic!`. هذه القراءة المقيدة بالحدود هي الأساس الذي يبني عليه مدقّق `eBPF` كل ضماناته. الآن نشرح بنية `eBPF` نفسها خطوةً بخطوة.

---

## 1. ما هي تقنية `eBPF` وقواعد مدقّق النواة (`Verifier`) الأربع؟

تُستخدم برامج `eBPF` في ثلاثة ميادين رئيسية: تصفية حزم الشبكة وإسقاط هجمات DDoS قبل تخصيص بنى النواة عبر **مسار البيانات السريع (`XDP` — eXpress Data Path)** و**التحكّم في حركة المرور (`TC` — Traffic Control)**، وتتبع أحداث النظام والعمليات، وفرض سياسات منع أمنية نشطة عبر خطّافات أمن Linux (**`BPF_LSM`**).

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`10.4`):** برمجة **`eBPF`** داخل نواة Linux بلغة Rust (`aya`، `XDP`/`TC`، `Tracepoints`/`Kprobes`، `BPF_LSM`، وقيود المدقّق).
- **عزل الحاويات و`io_uring`:** مرجع الـ 8 `Namespaces` و`pivot_root` و`Cgroups v2` و`Capabilities` و`io_uring` في [11.4 داخليات Linux المتقدمة](../level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md).

قبل السماح بتحميل أي برنامج `eBPF` إلى النواة، يفرض **مدقّق `eBPF`** أربع قواعد صارمة ساكنًا:

1. **إثبات التوقّف الحتمي (`Bounded Loops`):** كل حلقة يجب أن تمتلك سقفًا ثابتًا يثبته المدقّق ساكنًا، وإلا يُرفض البرنامج فورًا.
2. **إثبات حدود الحزمة (`Packet Bounds Proof`):** كل قراءة من ذاكرة الحزمة يجب أن تُسبَق بفحص حدود صريح (`ptr + len <= data_end` في النواة، أو `checked_add` + `.get(..)` في المحاكاة).
3. **انعدام مسارات الـ `panic!`:** لا فهرسة غير مفحوصة (`pkt[i]`) ولا `unwrap()`؛ لأن أي مسار `panic` يُبقي استدعاءات غير موجودة في النواة.
4. **سياسة الإغلاق الآمن (`Fail-Closed`):** أي ترويسة مبتورة أو مشوّهة تُسقَط فورًا بدل تمريرها.

---

## 2. بنية الآلة الافتراضية لـ `eBPF` وأسرار المدقّق (`VM & Verifier Internals`)

> **تشبيه وحدوده:** مدقّق `eBPF` كمراجع طيران يفحص خطة الرحلة رياضيًا قبل الإقلاع: إن لم يثبت عدم نفاد الوقود والبقاء ضمن المسار في *أي* سيناريو، منع الإقلاع. **أين ينكسر التشبيه؟** يعمل المدقّق بالتفسير المجرّد (`Abstract Interpretation`) على تعليمات الآلة، لذا قد يرفض كودًا *سليمًا منطقيًا* إذا أعاد LLVM ترتيبه فأضاع إثبات الحدود!

### 1. السجلات والمكدس والترجمة الفورية (`VM Architecture`)

- **11 سجلًا بعرض 64-بت (`r0`–`r10`):**
  - **`r0`**: قيمة العودة من برنامج eBPF ومن استدعاءات النواة المساعدة (`BPF Helpers`).
  - **`r1`–`r5`**: وسائط الدوال والـ Helpers (محفوظة من جهة المستدعي)؛ عند دخول البرنامج يحمل **`r1`** مؤشّر السياق (مثل `xdp_md`).
  - **`r6`–`r9`**: سجلات عامة محفوظة من جهة المستدعى للاحتفاظ بالقيم عبر استدعاءات Helpers.
  - **`r10`**: **مؤشّر إطار المكدس للقراءة فقط**؛ أي محاولة للكتابة في `r10` ترفضها النواة فورًا.
- **سقف المكدس الصارم (`512` بايت فقط):** لا تضع مصفوفات كبيرة على المكدس؛ استخدم خريطة **`PerCpuArray`** كمساحة عمل مؤقتة خالية من الأقفال.
- **إثبات التوقّف و`JIT`:** يبني المدقّق مخطط تدفق (`CFG`) ويتحقق من جميع المسارات (بسقف يصل إلى مليون تعليمة مُفحصة)، ثم يترجم محرك `JIT` الشفرة إلى تعليمات `x86_64` أو `ARM64` أصلية.

### 2. تتبّع أصل المؤشرات (`PTR_TO_PACKET`) وتجاوز قيود التعقيد

يتتبع المدقّق لكل سجل نوعه وأصله (`PTR_TO_PACKET`، `PTR_TO_PACKET_END`، `PTR_TO_MAP_VALUE`، `SCALAR_VALUE`) وحدوده الحسابية (`umin`/`umax`/`smin`/`smax` و`tnum`):

1. عند قراءة `start = ctx.data()` و`end = ctx.data_end()`، يُوسَم `start` كـ `PTR_TO_PACKET` (بمدى آمن `r = 0`) و`end` كـ `PTR_TO_PACKET_END`.
2. بمجرد مقارنة `start + 14 > end` والخروج في فرع الإخفاق، يحدّث المدقّق المدى الآمن إلى `r = 14` فيسمح بقراءة `[0..14)`.
3. **لماذا تكسر تحسينات LLVM الإثبات أحيانًا؟** قد يفرّغ LLVM مؤشّرًا إلى المكدس (`Register Spilling`) أو يعيد ترتيب حساب الإزاحة فيفقد المدقّق الرابط ويرفض البرنامج بخطأ `R1 offset is outside of the packet`. الحل: فحص الحدود مباشرةً قبل القراءة في دالة `#[inline(always)]`.
4. **تجاوز قيود التعقيد:** توفّر النواة **`bpf_loop`** (منذ Linux 5.17، حتى 8 ملايين تكرار مع فحص الجسم مرة واحدة) و**الاستدعاءات الذيلّية (`Tail Calls` عبر `ProgramArray`)** للقفز حتى **33 برنامجًا متسلسلًا** بنفس إطار المكدس.

---

## 3. مسار البيانات السريع `XDP`: الإجراءات وأنماط التشغيل

يعمل **`XDP`** عند أقرب نقطة من بطاقة الشبكة **قبل** أن تخصّص نواة Linux البنية الثقيلة **`sk_buff`** (Socket Buffer) لكل حزمة، فيعيد أحد الإجراءات الأربعة التالية (إضافةً إلى `XDP_ABORTED` الذي يُطلق أثر `xdp_exception` عند الأخطاء الفادحة):

| الإجراء | ماذا تفعل النواة بالحزمة؟ | حالة الاستخدام النموذجية |
| --- | --- | --- |
| **`XDP_DROP`** | يُسقط الإطار فورًا داخل حلقة استقبال بطاقة الشبكة (**قبل `sk_buff`**) | صدّ هجمات DDoS وحظر المنافذ/العناوين بعشرات ملايين الحزم/ثانية |
| **`XDP_PASS`** | يمرّر الحزمة للمكدس الشبكي المعتاد في Linux (يُخصّص `sk_buff` لاحقًا) | حركة المرور الشرعية التي تحتاج معالجة TCP/UDP أو التطبيق |
| **`XDP_TX`** | يعيد إرسال الحزمة فورًا من **نفس بطاقة الشبكة** بعد تعديل الترويسات | موازنات الحمل L4 وتوليد SYN-Cookies بسرعة سلكية |
| **`XDP_REDIRECT`** | يوجّه الحزمة لبطاقة أخرى (`DEVMAP`) أو نواة أخرى (`CPUMAP`) أو مقبس صفري النسخ (**`AF_XDP`**) | موجّهات البرمجيات، جدران الحماية عالية الأداء، والتقاط الحزم |

ويعمل `XDP` في ثلاثة أنماط تشغيل حسب دعم مشغّل بطاقة الشبكة:

| النمط | أين يعمل برنامج eBPF؟ | الأداء | المتطلبات والاستخدام |
| --- | --- | --- | --- |
| **Native / Driver XDP** | داخل مشغّل بطاقة الشبكة (NIC Driver) **قبل `sk_buff`** | **عالي جدًا** (عشرات Mpps) | الخيار الإنتاجي القياسي (`ixgbe`, `mlx5`, `virtio_net`, `veth`) |
| **Generic / SKB XDP** | في طبقة الشبكة العامة **بعد** تخصيص `sk_buff` | متوسط (مشابه لـ `TC`) | التطوير والاختبار على بطاقات لا تدعم Native XDP |
| **Hardware Offload XDP** | مباشرةً على معالج بطاقة الشبكة الذكية (**SmartNIC**) | **الأقصى** (صفر CPU) | عتاد متخصص يدعم eBPF Offload بمجموعة مقيدة من الخرائط |

---

## 4. خرائط `eBPF` (`Maps`) ومعمارية `BTF` / `CO-RE`

**الخرائط (`BPF Maps`)** هي الجسر المشترك لحفظ الحالة ونقل البيانات بين برامج النواة وتطبيقات فضاء المستخدم في `aya`:

| نوع الخريطة (`BPF_MAP_TYPE_*`) | البنية والتزامن | الاستخدام الأمثل |
| --- | --- | --- |
| **`RingBuf`** (Linux `>= 5.8`) | مخزن حلقي مشترك عبر كل الأنوية بترتيب صارم بلا نسخ مزدوج؛ **يشترط `with_byte_size` قوة للعدد 2 ومضاعفًا لحجم الصفحة** (`4096` على x86؛ و`16KiB`/`64KiB` على ARM64) | **الخيار الأول** لتدفق أحداث EDR/IDS وسجلات الشبكة إلى فضاء المستخدم |
| **`PerfEventArray`** | مخزن منفصل لكل نواة (قد تصل الأحداث غير مرتّبة بين الأنوية) | الأنوية القديمة (`< 5.8`) فقط |
| **`PerCpuArray`** | نسخة مستقلة لكل نواة — **بلا أقفال وبلا تنازع كاش (No False Sharing)** | عدّادات الحزم (DDoS Metrics) ومخازن العمل لتجاوز حدّ 512B للمكدس |
| **`HashMap`** | جدول تجزئة ديناميكي (مفتاح ← قيمة) | تتبع الاتصالات، قيود المعدل، وسياسات الحظر لكل منفذ أو PID |
| **`LpmTrie`** | شجرة مطابقة أطول بادئة (**Longest Prefix Match**) | قوائم حظر/سماح شبكات **`CIDR`** (مثل `192.0.2.0/24`) |

- **كيف تحلّ `BTF` و`CO-RE` اختلاف إصدارات النواة؟** تتغيّر إزاحات الحقول داخل هياكل النواة (مثل `task_struct` و`sk_buff`) من إصدار Linux لآخر. تدمج النواة الحديثة صيغة الأنواع **`BTF` (BPF Type Format)** في `/sys/kernel/btf/vmlinux`، فتقارن مكتبة **`aya`** عند التحميل إزاحات البناء بـ `BTF` الحية وتُعيد ترقيعها تلقائيًا (**`CO-RE` — Compile Once, Run Everywhere**) فتعمل الثنائية نفسها عبر إصدارات Linux بلا `clang` ولا ترويسات نواة على الخادم!

---

## 5. مثال عملي: برنامج `XDP` في النواة بـ `aya-ebpf` ومحمّل `aya`

في بيئة `#![no_std]` لهدف **`bpfel-unknown-none`**، نضبط `panic = "abort"` ونعرّف `#[panic_handler]` (يحذفه LLVM عند غياب مسارات الـ `panic`). تعيش الأجزاء الثلاثة التالية (`1/3` و`2/3` و`3/3`) معًا في ملف واحد **`xdp-fw-ebpf/src/main.rs`**، وقد قسّمناها هنا لتتبع كل طبقة بوضوح دون تشتيت:

### أ) الخرائط (`#[map]`) ونقطة الدخول (`#[xdp]`) وإثبات الحدود (`ptr_at`)

تضع **`#[map]`** خريطتَي `BLOCKED_PORTS` و`DROP_EVENTS` في مقطع `.maps`، وتستدعي نقطة الدخول `xdp_firewall` دالة `try_xdp_firewall` (المعرّفة في الجزء `3/3` أدناه)، بينما تحرس **`ptr_at`** الإزاحة بسقف `MAX_FRAME_OFFSET = 14 + 0xFFFF` ثم تفحص `ptr + len > end` على **نفس سجل `PTR_TO_PACKET`**:

```rust,ignore
// [خارجي: الجزء 1/3 من xdp-fw-ebpf/src/main.rs — يتطلب هدف bpfel-unknown-none + aya-ebpf]
#![no_std]
#![no_main]
use aya_ebpf::{bindings::xdp_action, macros::{map, xdp}, maps::{HashMap, RingBuf}};
use aya_ebpf::programs::XdpContext;

#[repr(C)]
pub struct DropEvent {
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
}

#[map]
static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);
#[map]
// يشترط RingBuf حجمًا قوة للعدد 2 ومضاعفًا لحجم صفحة النظام (4KiB / 16KiB / 64KiB)
static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    try_xdp_firewall(ctx).unwrap_or(xdp_action::XDP_DROP) // Fail-Closed عند البتر أو الأنفاق
}

const MAX_FRAME_OFFSET: usize = 14 + 0xFFFF; // يسمح بإطار IPv4 بأقصى طول (14 + 65535)

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let (start, end, len) = (ctx.data(), ctx.data_end(), core::mem::size_of::<T>());
    if offset > MAX_FRAME_OFFSET || len > 0xFFFF {
        return Err(());
    }
    let ptr = start + offset;
    if ptr + len > end {
        return Err(());
    }
    Ok(ptr as *const T)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }
```

### ب) تحليل `L2`/`L3` (`parse_l2_l3`) وفحص `L4` (`try_xdp_firewall`)

نكمل في **الملف نفسه (`xdp-fw-ebpf/src/main.rs`)** باستخدام `XdpContext` و`xdp_action` و`ptr_at` والخرائط من الجزء `1/3`: تفحص `parse_l2_l3` قائمة `EtherType` المغلقة (`ARP = 0x0806` بـ 28 بايت أو `IPv4 = 0x0800`) وتثبت `total_len >= ipv4_hlen` و`ip_end` داخل الحزمة:

```rust,ignore
// [خارجي: الجزء 2/3 من xdp-fw-ebpf/src/main.rs — يستخدم XdpContext و xdp_action و ptr_at]
#[inline(always)]
fn parse_l2_l3(ctx: &XdpContext) -> Result<(u8, usize, usize), Result<u32, ()>> {
    // SAFETY: أثبتت `ptr_at` أن `[12..14]` داخل الحزمة ومحاذاة `[u8; 2]` تساوي 1.
    let eth_type = u16::from_be_bytes(unsafe { *ptr_at::<[u8; 2]>(ctx, 12).map_err(Err)? });
    match eth_type {
        0x0806 => {
            ptr_at::<[u8; 28]>(ctx, 14).map_err(Err)?; // ARP_MIN_HLEN = 28
            return Err(Ok(xdp_action::XDP_PASS));
        }
        0x0800 => {}
        _ => return Err(Err(())), // Fail-Closed: رفض MPLS/PPPoE وأي EtherType مجهول
    }
    // SAFETY: أثبتت `ptr_at` أن `[14..34]` داخل الحزمة ومحاذاة `[u8; 20]` تساوي 1.
    let ipv4 = unsafe { &*ptr_at::<[u8; 20]>(ctx, 14).map_err(Err)? };
    let (version, ihl) = (ipv4[0] >> 4, (ipv4[0] & 0x0F) as usize);
    let frag = u16::from_be_bytes([ipv4[6], ipv4[7]]);
    if version != 4 || ihl < 5 || (frag & 0x1FFF) != 0 {
        return Err(Err(()));
    }
    let ipv4_hlen = ihl.checked_mul(4).ok_or(Err(()))?;
    let total_len = usize::from(u16::from_be_bytes([ipv4[2], ipv4[3]]));
    if total_len < ipv4_hlen {
        return Err(Err(()));
    }
    let ip_end = 14usize.checked_add(total_len).ok_or(Err(()))?;
    let l4_off = 14usize.checked_add(ipv4_hlen).ok_or(Err(()))?;
    ptr_at::<[u8; 0]>(ctx, ip_end).map_err(Err)?;
    Ok((ipv4[9], l4_off, ip_end))
}
```

**نقطة تحقق ذهنية قبل الانتقال إلى `L4`:**
- أثبتت `parse_l2_l3` أن الإطار ليس مبتورًا وأن طول `IPv4` الحقيقي (`ip_end`) يقع داخل `[ctx.data(), ctx.data_end()]`.
- أي بروتوكول طبقة ثالثة غير `ARP`/`IPv4` أو أي شظية غير أولية (`frag & 0x1FFF != 0`) يُرفض فورًا بسياسة `Fail-Closed`.
- في الجزء `3/3` من **`xdp-fw-ebpf/src/main.rs`**، تفحص `try_xdp_firewall` طول ترويسة `L4` وحقل **`TCP data_offset`** (`>= 5` و`data_offset * 4 <= rem` وفق `RFC 9293 §3.1`) وحقل **`UDP length`** (`>= 8` و`length <= rem` وفق `RFC 768`) بحساب آمن، ثم تستعلم من `BLOCKED_PORTS.get_ptr(&dst_port)` داخل كتلة `unsafe` موثّقة وتختبر `.is_some()` فقط دون فكّ مرجعية المؤشّر:

```rust,ignore
// [خارجي: الجزء 3/3 من xdp-fw-ebpf/src/main.rs — يستخدم parse_l2_l3 والخرائط من 1/3 و 2/3]
#[inline(always)]
fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let (proto, l4_off, ip_end) = match parse_l2_l3(&ctx) {
        Ok(parsed) => parsed,
        Err(early) => return early,
    };
    let rem = ip_end.checked_sub(l4_off).ok_or(())?;
    let dst_port = match proto {
        1 => {
            (rem >= 4).then_some(()).ok_or(())?;
            ptr_at::<[u8; 4]>(&ctx, l4_off)?;
            return Ok(xdp_action::XDP_PASS);
        }
        6 => {
            (rem >= 20).then_some(()).ok_or(())?;
            // SAFETY: أثبتت `ptr_at` أن ترويسة TCP (20B) داخل الحزمة.
            let tcp = unsafe { &*ptr_at::<[u8; 20]>(&ctx, l4_off)? };
            let tcp_hlen = usize::from(tcp[12] >> 4).checked_mul(4).ok_or(())?;
            (20..=rem).contains(&tcp_hlen).then_some(()).ok_or(())?; // RFC 9293 §3.1
            u16::from_be_bytes([tcp[2], tcp[3]])
        }
        17 => {
            (rem >= 8).then_some(()).ok_or(())?;
            // SAFETY: أثبتت `ptr_at` أن ترويسة UDP (8B) داخل الحزمة.
            let udp = unsafe { &*ptr_at::<[u8; 8]>(&ctx, l4_off)? };
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            (8..=rem).contains(&udp_len).then_some(()).ok_or(())?; // RFC 768
            u16::from_be_bytes([udp[2], udp[3]])
        }
        _ => return Err(()), // Fail-Closed: رفض الأنفاق (4/41/47) وIPsec (50/51)
    };
    // SAFETY: خريطة `BLOCKED_PORTS` معرّفة بـ `#[map]` ويهيّئها محمّل النواة؛ نتحقق من
    // وجود المفتاح عبر `.is_some()` فقط دون فك مرجعية المؤشّر الخام العائد.
    if unsafe { BLOCKED_PORTS.get_ptr(&dst_port) }.is_some() {
        if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {
            entry.write(DropEvent { dst_port, proto, _pad: 0 });
            entry.submit(0);
        }
        return Ok(xdp_action::XDP_DROP);
    }
    Ok(xdp_action::XDP_PASS)
}
```

### ج) محمّل فضاء المستخدم بـ `aya`: الربط بـ `DRV_MODE` وقراءة `RingBuf` بـ `AsyncFd`

يحمّل فضاء المستخدم كائن `ELF` عبر `Ebpf::load_file` (أو مضمّنًا عبر `aya::include_bytes_aligned!`)، ويفرض وضع **`XdpFlags::DRV_MODE`** لمنع التراجع الصامت إلى `SKB`، ثم يُعيد ملكية الكائن **`Ebpf`** إلى المستدعي:

```rust
// [خارجي: يتطلب Linux + حزمة aya في فضاء المستخدم]
use aya::{maps::HashMap, programs::{Xdp, XdpFlags}, Ebpf};

pub fn attach_and_configure(iface: &str) -> Result<Ebpf, Box<dyn std::error::Error>> {
    // في الإنتاج المدمج: Ebpf::load(aya::include_bytes_aligned!("..."))?
    let mut ebpf = Ebpf::load_file("/usr/lib/ebpf/xdp-fw.o")?;
    let program: &mut Xdp = ebpf
        .program_mut("xdp_firewall")
        .ok_or("program xdp_firewall not found")?
        .try_into()?;
    program.load()?;
    program.attach(iface, XdpFlags::DRV_MODE)?; // فرض Native/Driver XDP صراحةً

    let mut blocked: HashMap<_, u16, u8> =
        HashMap::try_from(ebpf.map_mut("BLOCKED_PORTS").ok_or("map not found")?)?;
    blocked.insert(23u16, 1u8, 0)?;
    blocked.insert(2323u16, 1u8, 0)?;
    Ok(ebpf)
}
```

**نقطة تحقق ذهنية في فضاء المستخدم (الملكية و`Drop`):**
- فرض `XdpFlags::DRV_MODE` يضمن فشل التشغيل بصخب إذا لم يدعم مشغّل بطاقة الشبكة `Native XDP` بدل التراجع الصامت إلى وضع `SKB` البطيء.
- فكّ ربط برنامج `XDP` تلقائيًا (`RAII`) تحكمه **ملكية الكائن `Ebpf` (`Drop`)** لا الاستعارة: لو استقبلت `watch_drop_events` استعارةً مثل `ebpf: &mut Ebpf` فلن يُسقَط `Ebpf` عند خروجها بل يبقى مربوطًا حتى يُسقطه المستدعي!
- لذلك ننقل **ملكية `mut ebpf: Ebpf`** إلى `watch_drop_events`، ونأخذ خريطة `DROP_EVENTS` ونغلّفها بـ `AsyncFd`؛ وعند وصول `Ctrl+C` وخروج الدالة تُسقَط `async_fd` ثم `ebpf` المملوك، فينفصل `XDP` عن الواجهة تلقائيًا:

```rust
// [خارجي: يتطلب Linux + حزم aya و tokio في فضاء المستخدم]
use aya::{maps::RingBuf, Ebpf};
use tokio::io::unix::AsyncFd;

pub async fn watch_drop_events(
    mut ebpf: Ebpf,
    iface: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let ring = RingBuf::try_from(ebpf.take_map("DROP_EVENTS").ok_or("ringbuf not found")?)?;
    // SAFETY: `ring` يملك واصف خريطة eBPF صالحًا وثابتًا طوال عمر `AsyncFd`.
    let mut async_fd = unsafe { AsyncFd::register(ring) }?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("shutting down: detaching XDP from {iface}");
                break; // عند خروج الدالة يُسقَط `ebpf` المملوك فيفكّ ربط XDP بـ RAII
            }
            guard = async_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    if item.len() >= 4 {
                        let dst_port = u16::from_ne_bytes([item[0], item[1]]);
                        eprintln!("XDP_DROP proto={} dst_port={dst_port}", item[2]);
                    }
                }
                guard.clear_ready();
            }
        }
    }
    Ok(())
}
```

### خطأ قريب (Near-Miss)

استبدال مقارنة `ptr + len > end` على سجل `PTR_TO_PACKET` نفسه بطرح مؤشّرَين (`end - start`) يحوّل طول الحزمة إلى عدد قياسي منفصل (`SCALAR_VALUE`) فيرفض مدقّق `eBPF` القراءة اللاحقة رغم نجاح ترجمة LLVM:

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة]
// ❌ يترجم بنجاح على LLVM لكن مدقّق eBPF يرفضه: `invalid access to packet, R1 off=12 size=2`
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

إلى جانب الشبكة، تتيح `eBPF` بناء وكلاء **كشف والاستجابة لنقاط النهاية (`EDR/IDS`)** عبر عدة خطّافات (إضافةً إلى إطار **`sched_ext`** منذ Linux 6.12 لكتابة مجدولات معالج بـ Rust مثل `scx_rusty` و`scx_lavd`):

| الخطّاف (Hook) | الموقع في النواة | الاستخدام الأمني / الشبكي |
| --- | --- | --- |
| **`XDP`** (`eXpress Data Path`) | أقرب نقطة لبطاقة الشبكة (قبل `sk_buff`) | صدّ هجمات DDoS وجدران حماية فائقة السرعة (`XDP_DROP`) |
| **`TC`** (`Traffic Control`) | طبقة الشبكة (`Ingress/Egress`) | تعديل الحزم، تقييد السرعة، ومراقبة الاتصالات الصادرة |
| **`Tracepoint` / `Kprobe`** | أحداث النواة (`sched/sched_process_exec`, `sys_enter_openat`) | كشف الاختراق (**EDR/IDS**): تسجيل كل عملية مشبوهة عبر `RingBuf` |
| **`Uprobe` / `Uretprobe`** | دوال فضاء المستخدم (مثل `SSL_write`/`SSL_read`) | فحص حمولة TLS قبل التشفير وتتبع التطبيقات بلا إعادة ترجمة |
| **`LSM`** (`BPF_LSM`) | خطّافات أمن Linux (`lsm/bprm_check_security`) | فرض سياسات منع نشطة داخل النواة (إرجاع `-EPERM` لحظر `execve` من `/tmp`) |

يرصد برنامج النواة التالي تنفيذ كل عملية جديدة عبر نقطة التتبع المستقرة **`sched/sched_process_exec`** (المفضّلة على `Kprobes` لأنها واجهة مستقرة، وعلى `syscalls/sys_enter_execve` لأنها محصّنة ضد `TOCTOU` كما نوضح في الملحق) ويرسل `pid`/`tid` عبر `RingBuf`:

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf لرصد sched/sched_process_exec]
#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
    EbpfContext,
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
    // توفر `EbpfContext` تغليفًا آمنًا لـ `bpf_get_current_pid_tgid()`: `tgid()`=PID و`pid()`=TID
    if let Some(mut entry) = EXEC_EVENTS.reserve::<ExecEvent>(0) {
        entry.write(ExecEvent { pid: ctx.tgid(), tid: ctx.pid() });
        entry.submit(0);
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }
```

وفي محمّل `aya` بفضاء المستخدم نربط نقطة التتبع ونستهلك أحداث `ExecEvent`:

```rust
// [خارجي: يتطلب Linux + حزمة aya؛ يُستدعى داخل محمّل فضاء المستخدم]
use aya::{maps::RingBuf, programs::TracePoint, Ebpf};

pub fn attach_and_drain_exec_events(ebpf: &mut Ebpf) -> Result<(), Box<dyn std::error::Error>> {
    let tp: &mut TracePoint = ebpf
        .program_mut("trace_process_exec")
        .ok_or("program trace_process_exec not found")?
        .try_into()?;
    tp.load()?;
    tp.attach("sched", "sched_process_exec")?;

    let mut ring = RingBuf::try_from(ebpf.take_map("EXEC_EVENTS").ok_or("ringbuf not found")?)?;
    while let Some(item) = ring.next() {
        if item.len() >= 8 {
            let pid = u32::from_ne_bytes(item[0..4].try_into()?);
            let tid = u32::from_ne_bytes(item[4..8].try_into()?);
            eprintln!("EXEC pid={pid} tid={tid}");
        }
    }
    Ok(())
}
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح `eBPF` + `aya` بسرعة سلكية وبأمان داخل `Ring 0`؟** لأن **مدقّق `eBPF`** يثبت ساكنًا قبل التحميل أن البرنامج ينتهي حتميًا ولا يقرأ خارج حدود الحزمة أو الخريطة، ثم يترجمه محرك `JIT` إلى تعليمات أصلية داخل النواة دون تبديل سياق إلى فضاء المستخدم، بينما يضمن `BTF`/`CO-RE` عمل نفس الثنائية عبر إصدارات Linux المختلفة.
- **متى تتوقف عن التنفيذ داخل `eBPF` وتنقل العمل إلى فضاء المستخدم؟** عندما يتطلب التحليل مكدسًا أكبر من **512 بايت**، أو تخصيص `Heap`، أو فكّ تشفير/تحليل بروتوكولات L7 معقدة بحلقات غير محدودة؛ عندئذٍ اجعل برنامج النواة يكتفي بالتصفية السريعة وإرسال الأحداث أو الحزم عبر **`RingBuf`** أو **`AF_XDP`** إلى خدمة Rust معزولة في فضاء المستخدم.

## خطأ شائع

> **الخطأ:** استخدام `println!` أو `panic!` أو فهرسة غير مفحوصة `slice[i]` داخل كود النواة `aya-ebpf`، أو حجز مصفوفة كبيرة `[0u8; 1024]` على المكدس.
> **التصحيح:** كود `eBPF` يعمل في `#![no_std]` بلا مخصّص `Heap` وبسقف مكدس **512 بايت فقط**، وأي مسار `panic!` يولّد استدعاءات غير موجودة في النواة فيرفضها المدقّق! أرسل الأحداث عبر **`RingBuf`** (أو `aya-log-ebpf`)، واستخدم **`PerCpuArray`** للمخازن الكبيرة وفحوصات حدود صريحة قبل كل قراءة.

## توقّع النتيجة

لماذا يُفضَّل **`RingBuf`** على `PerfEventArray` لنقل أحداث كشف الاختراق (مثل تنبيهات `execve`) من النواة إلى فضاء المستخدم في Linux الحديثة (`>= 5.8`)؟

```rust
// محاكاة مخزن حلقي مشترك بين النواة وفضاء المستخدم:
// عند الامتلاء يُسقَط الحدث بأمان مع عدّاد أحداث مفقودة دون تعطيل النواة!
fn try_push_event(buf: &mut Vec<u32>, cap: usize, pid: u32, dropped: &mut u32) {
    if buf.len() < cap {
        buf.push(pid);
    } else {
        *dropped += 1;
    }
}

let (mut buf, mut dropped) = (Vec::new(), 0);
for pid in 100..104 { try_push_event(&mut buf, 2, pid, &mut dropped); }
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
enum XdpAction { Pass, Drop }

const ETH_HLEN: usize = 14;

fn xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction {
    if pkt.len() < ETH_HLEN || pkt.len() > max_len {
        return XdpAction::Drop;
    }
    if pkt.get(..6) == Some(&[0xFF; 6][..]) {
        return XdpAction::Drop;
    }
    XdpAction::Pass
}

assert_eq!(xdp_allow_or_drop(&[], 1500), XdpAction::Drop);
assert_eq!(xdp_allow_or_drop(&[0x00; 13], 1500), XdpAction::Drop);

let mut bcast = [0u8; 64];
bcast[..6].copy_from_slice(&[0xFF; 6]);
assert_eq!(xdp_allow_or_drop(&bcast, 1500), XdpAction::Drop);

let mut non_bcast = [0u8; 64];
non_bcast[0] = 0xFF;
non_bcast[1] = 0x01;
assert_eq!(xdp_allow_or_drop(&non_bcast, 1500), XdpAction::Pass);

assert_eq!(xdp_allow_or_drop(&[0x00; 2000], 1500), XdpAction::Drop);
assert_eq!(xdp_allow_or_drop(&[0x00; 64], 1500), XdpAction::Pass);
println!("xdp_allow_or_drop verified");
// xdp_allow_or_drop verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

### 1. تحصين محلّل حزم `XDP` وفق معايير RFC (`VLAN`/`QinQ` و`IPv4`/`IPv6` و`xdp_guard_udp_amp`)

في الإنتاج الحقيقي، قد تحمل إطارات `Ethernet` وسوم شبكات افتراضية (**`802.1Q VLAN`** أو **`802.1ad QinQ`** المحدَّدة عبر **معرّف بروتوكول الوسم `TPID`** — Tag Protocol Identifier: `0x8100` و`0x88A8` و`0x9100`)، وحشوًا صفريًا لإكمال الحد الأدنى (`60` بايت)، وسلاسل ترويسات امتداد `IPv6`:

```text
  ctx.data()                                                                      ctx.data_end()
  ▼                                                                                            ▼
  +----------------+-------------+---------------+-----------------+---------------+-----------+
  | Ethernet (14B) | 0..2 VLAN   | IPv4 (20..60B)| 0..4 IPv6 Ext   | UDP/TCP/ICMP  | Payload...|
  | [12..14]: ET   | (4B × 0..2) | أو IPv6 (40B) | (Hop/Rt/Frag/Dst)| (8B/20B/4B)  |           |
  +----------------+-------------+---------------+-----------------+---------------+-----------+
```

لإغلاق ثغرات التهريب وتجاوز الجدران النارية وفق **RFC 791** و**RFC 8200** و**RFC 5095** و**RFC 826**:

- **تقشير `VLAN`/`QinQ` بسقف ثابت (`MAX_VLAN_TAGS = 2`):** نرفض التكديس الزائد (`> 2`) بسياسة `Fail-Closed`، ولا نقبل خارج `IPv4`/`IPv6` إلا `ARP` (`0x0806`) بشرط اكتمال `ARP_MIN_HLEN = 28` بايت.
- **تقييد الشريحة بطول `L3` المعلن:** في `IPv4` نتحقّق أن `total_length >= IHL * 4` وأن `offset + total_length <= pkt.len()`، وفي `IPv6` أن `offset + 40 + payload_length <= pkt.len()` لإسقاط حشو `Ethernet` الصفري.
- **قواعد الشظايا وامتدادات `IPv6` (`MAX_IPV6_EXT_HEADERS = 4`):**
  - **قواعد التجزئة (`RFC 791` و `RFC 8200 §4.5`):** نرفض الشظايا غير الأولية (`& 0x1FFF != 0` في IPv4 و`& 0xFFF8 != 0` في IPv6)، ونشترط في الشظية الأولية ذات `MF = 1`/`M = 1` أن يكون طول الحمولة المتبقية مضاعفًا موجبًا لـ `8` بايت.
  - **قواعد امتدادات `IPv6`:** نفرض **`RFC 8200 §4.1`** (`Hop-by-Hop = 0` عند `ext_idx == 0` فقط) و **`RFC 8200 §4.4`** (رفض أي ترويسة توجيه `Routing = 43` تحمل `segments_left > 0` بما فيها `RH0` في `RFC 5095`)، ونسقط `ESP`/`AH` (`50`/`51`) والأنفاق (`4`/`41`/`47`) وامتدادات `RFC 7045` (`135`/`139`/`140`).
- **اكتمال ترويسات `L4` وحقول الطول الداخلية (`RFC 9293 §3.1` و`RFC 768`):** نُلزم `UDP` بـ `UDP_MIN_HLEN = 8` بايت وبصحة حقل `length` (`8 <= length <= rem`) مع حظر منافذ تضخيم UDP `[19, 11211]`، ونُلزم `TCP` بـ `TCP_MIN_HLEN = 20` بايت وبصحة حقل إزاحة البيانات (**Data Offset**، بحيث لا يقل عن `5` كلمات ولا يتجاوز `* 4` طول الحمولة المتبقية `rem`)، ونُلزم `ICMPv4` (`proto == 1` فوق `IPv4`) و`ICMPv6` (`proto == 58` فوق `IPv6`) بـ `ICMP_MIN_HLEN = 4` بايت.

نبدأ بمحلّلَي الطبقة الثالثة (`L3`) في `#![no_std]`: يتحقّق `parse_ipv4` من الإصدار و`IHL` و`total_length` وشظايا `RFC 791`، ويتتبّع `parse_ipv6` امتدادات `RFC 8200 §4.1`/`§4.4`/`§4.5` بسقف `4` ترويسات:

```rust
#![no_std]
fn u16_be(p: &[u8], o: usize) -> Option<u16> {
    p.get(o..o.checked_add(2)?).map(|b| u16::from_be_bytes([b[0], b[1]]))
}
pub fn parse_ipv4(pkt: &[u8], off: usize) -> Option<(&[u8], u8, usize)> {
    let h = pkt.get(off..off.checked_add(20)?)?;
    let hlen = usize::from(h[0] & 0x0F).checked_mul(4)?;
    let tot = usize::from(u16_be(h, 2)?);
    if h[0] >> 4 != 4 || hlen < 20 || tot < hlen {
        return None;
    }
    let ip = pkt.get(off..off.checked_add(tot)?)?;
    let (f, rem) = (u16_be(h, 6)?, ip.len().checked_sub(hlen)?);
    let ok = (f & 0x1FFF) == 0 && ((f & 0x2000) == 0 || (rem > 0 && rem.is_multiple_of(8)));
    ok.then_some((ip, h[9], hlen))
}
pub fn parse_ipv6(pkt: &[u8], off: usize) -> Option<(&[u8], u8, usize)> {
    let h = pkt.get(off..off.checked_add(40)?)?;
    let pay = usize::from(u16_be(h, 4)?);
    let end = (h[0] >> 4 == 6).then_some(off + 40)?.checked_add(pay)?;
    let (ip, mut cur, mut nh) = (pkt.get(off..end)?, 40usize, h[6]);
    for idx in 0..4 {
        if matches!(nh, 50 | 51) || (nh == 0 && idx != 0) {
            return None;
        }
        if matches!(nh, 0 | 43 | 60) {
            let p = ip.get(cur..cur.checked_add(if nh == 43 { 4 } else { 2 })?)?;
            let len = (nh != 43 || p[3] == 0).then_some((usize::from(p[1]) + 1) * 8)?;
            (cur, nh) = (cur.checked_add(len).filter(|&n| n <= ip.len())?, p[0]);
        } else if nh == 44 {
            let next = cur.checked_add(8).filter(|&n| n <= ip.len())?;
            let (f, rem) = (u16_be(ip, cur + 2)?, ip.len() - next);
            let bad = (f & 0xFFF8) != 0 || ((f & 1) != 0 && (rem == 0 || !rem.is_multiple_of(8)));
            if bad {
                return None;
            }
            (nh, cur) = (ip[cur], next);
        } else {
            return Some((ip, nh, cur));
        }
    }
    (!matches!(nh, 0 | 43 | 44 | 50 | 51 | 60)).then_some((ip, nh, cur))
}
```

ثم يجمع المرشّح الموحّد **`xdp_guard_udp_amp`** تقشير `VLAN`/`QinQ`، وفحص `ARP` (`28` بايت)، وتوجيه `IPv4` (`0x0800`) و`IPv6` (`0x86DD`)، مع التحقّق المغلق من `TCP data_offset` و`UDP length` ومنافذ التضخيم `[19, 11211]` و`ICMPv4`/`ICMPv6`:

```rust
#![no_std]
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum XdpVerdict { Pass, Drop }
fn u16_be(p: &[u8], o: usize) -> Option<u16> {
    p.get(o..o.checked_add(2)?).map(|b| u16::from_be_bytes([b[0], b[1]]))
}
fn check_l4(et: u16, proto: u8, l4: &[u8]) -> Option<XdpVerdict> {
    let ok = match proto {
        6 => l4.len() >= 20 && (20..=l4.len()).contains(&(usize::from(l4[12] >> 4) * 4)),
        17 => l4.len() >= 8 && (8..=l4.len()).contains(&usize::from(u16_be(l4, 4)?))
            && ![19, 11211].contains(&u16_be(l4, 2)?),
        1 => et == 0x0800 && l4.len() >= 4,
        58 => et == 0x86DD && l4.len() >= 4,
        _ => false,
    };
    ok.then_some(XdpVerdict::Pass)
}
pub fn xdp_guard_udp_amp(pkt: &[u8]) -> XdpVerdict {
    (|| -> Option<XdpVerdict> {
        let (mut et, mut off) = (u16_be(pkt, 12)?, 14usize);
        for _ in 0..2 {
            if !matches!(et, 0x8100 | 0x88A8 | 0x9100) {
                break;
            }
            let next_off = off.checked_add(4).filter(|&n| n <= pkt.len())?;
            (et, off) = (u16_be(pkt, off + 2)?, next_off);
        }
        let (proto, l4) = match et {
            0x0806 => return (off + 28 <= pkt.len()).then_some(XdpVerdict::Pass),
            0x0800 => {
                let h = pkt.get(off..off.checked_add(20)?)?;
                let (hl, tot) = (usize::from(h[0] & 0x0F) * 4, usize::from(u16_be(h, 2)?));
                let bad = h[0] >> 4 != 4 || hl < 20 || tot < hl || (u16_be(h, 6)? & 0x1FFF) != 0;
                (!bad).then_some(())?;
                (h[9], pkt.get(off + hl..off.checked_add(tot)?)?)
            }
            0x86DD => {
                let h = pkt.get(off..off.checked_add(40)?)?;
                let e = (h[0] >> 4 == 6).then_some(off + 40)?.checked_add(u16_be(h, 4)? as usize)?;
                (h[6], pkt.get(off + 40..e)?)
            }
            _ => return None,
        };
        check_l4(et, proto, l4)
    })().unwrap_or(XdpVerdict::Drop)
}
```

> **النسخة المرجعية الكاملة في `#![no_std]`:** افحص `parse_xdp_packet` و`xdp_filter_packet` مع `ARP_MIN_HLEN` و`MAX_IPV6_EXT_HEADERS` في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر البداية (`Starter Lab`):** طبّق `xdp_filter_packet` وفق العقد نفسه دون `panic!` في [`ex-10-nostd-mmio` (`xdp.rs`)](../exercises/ex-10-nostd-mmio/src/xdp.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### 2. اعتبارات نموذج التهديد (`Threat-Model Caveats`) و`TOCTOU` في وكلاء `EDR`

- **لماذا `sched/sched_process_exec` بدل `syscalls/sys_enter_execve`؟** قراءة `filename` من مؤشّر فضاء المستخدم داخل خطّاف `syscalls/sys_enter_execve` عرضة لثغرة **`TOCTOU`** (إذ يبدّل خيط ثانٍ المسار قبل نسخه للنواة)، بينما يعمل `sched/sched_process_exec` **بعد** تثبيت المسار داخل بنية `linux_binprm` المملوكة للنواة؛ وعند الحاجة إلى المنع النشط (إرجاع `-EPERM`) استخدم **`lsm/bprm_check_security`** (`BPF_LSM`).
- **فصل امتيازات المحمّل (`CAP_BPF` / `CAP_NET_ADMIN` / `CAP_PERFMON`):** لا تشغّل محمّل `aya` كـ `root` كامل؛ امنح الخدمة `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN` فقط، أو افصل عملية التحميل التي تثبّت الخرائط في `/sys/fs/bpf` وتنهي عملها عن عملية المستهلِك غير المميزة التي تقرأ `RingBuf` فقط.
- **إغلاق `eBPF` غير المميز (`kernel.unprivileged_bpf_disabled = 1`):** تاريخيًا استُغلت ثغرات منطقية في المدقّق وثغرات القنوات الجانبية لرفع الامتيازات محليًا عبر `eBPF` غير المميز؛ لذا تفرض الخوادم الحديثة `sysctl kernel.unprivileged_bpf_disabled=1` أو `2`.

---

- استخدم **`eBPF` + `aya`** في `#![no_std]` لتنفيذ جدران الحماية السلكية (**`XDP`** قبل `sk_buff` و **`TC`**) وتتبع النظام وكشف/منع الاختراق (**`Tracepoints` / `BPF_LSM`**) مع **`BTF` / `CO-RE`** للعمل عبر إصدارات Linux بلا ترويسات نواة.
- احترم قيود **مدقّق `eBPF`**: 11 سجلًا (`r10` للقراءة فقط)، مكدس ≤ 512 بايت، إثبات حدود صريح (`ptr + len <= data_end`) على سجل `PTR_TO_PACKET` نفسه، وحلقات محدودة (أو `bpf_loop` و`Tail Calls`) بلا `panic!`.
- اختر الخريطة المناسبة (**`RingBuf`** للأحداث المرتّبة، **`PerCpuArray`** للعدّادات بلا أقفال، **`LpmTrie`** لقوائم `CIDR`)، وفعّل **`unprivileged_bpf_disabled=1`** مع عزل عملية التحميل صاحبة `CAP_BPF`.

**المصادر:** [Aya Book (`aya-rs.dev`)](https://aya-rs.dev/book/)، [`docs.rs/aya`](https://docs.rs/aya/)، [`docs.rs/aya-ebpf`](https://docs.rs/aya-ebpf/)، [Linux Kernel eBPF, Verifier, BTF/CO-RE & XDP Documentation](https://docs.kernel.org/bpf/index.html)، [BPF Performance Tools (Brendan Gregg)](https://www.brendangregg.com/bpf-performance-tools-book.html) | **السابق:** [10.3 استدعاءات النظام (Syscalls) وعزل العمليات (Sandboxing)](03-syscalls-and-sandboxing.md) | **التالي:** [11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](../level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md) | **الدليل:** [دليل المستوى](./README.md)
