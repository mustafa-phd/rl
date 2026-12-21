# 9.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)

تتيح تقنية **eBPF** تشغيل برامج مصغّرة مدقَّقة ساكنًا عبر مدقّق eBPF **داخل نواة Linux نفسها** بسرعة سلكية (Wire-Speed) دون تعديل شفرة النواة أو إعادة تجميعها — لفحص حزم الشبكة وإسقاط هجمات DDoS عند بطاقة الشبكة (**XDP/TC**)، وتتبع استدعاءات النظام (**Tracepoints/Kprobes**)، وكشف الاختراق (**IDS**)؛ وتمنحك مكتبة **`aya`** كتابة كود النواة وفضاء المستخدم معًا بـ **Rust النقية** دون حاجة لمترجم C أو `libbpf`.

## مثال عملي: نموذج مرشّح حزم `XDP` يلتزم بقيود مدقّق eBPF (فحص الحدود وحلقات محدودة)

```rust
// محاكاة آمنة لنفس منطق برنامج XDP داخل النواة:
// 1) فحص حدود صريح (data + hdr_len <= data_end) قبل قراءة أي بايت (شرط إلزامي لمدقّق eBPF!)
// 2) حلقة محدودة السقف (Bounded Loop) وبدون أي تخصيص Heap أو panic!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpAction { Pass, Drop }

const ETH_HLEN: usize = 14;
const IPV4_MIN_HLEN: usize = 20; // الحد الأدنى لترويسة IPv4 (IHL=5)
const ETH_P_IPV4: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const BLOCKED_PORTS: [u16; 2] = [23, 2323]; // حظر Telnet فورًا عند بطاقة الشبكة

fn xdp_filter_packet(pkt: &[u8]) -> XdpAction {
    // 1) فحص الحد الأدنى: Ethernet (14B) + ترويسة IPv4 الأساسية (20B)
    if pkt.len() < ETH_HLEN + IPV4_MIN_HLEN {
        return XdpAction::Pass;
    }
    let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    if ethertype != ETH_P_IPV4 {
        return XdpAction::Pass;
    }
    // 2) التحقق من إصدار IPv4 وطول الترويسة الديناميكي IHL (≥ 5 أي ≥ 20 بايت)
    let version = pkt[14] >> 4;
    let ihl = (pkt[14] & 0x0F) as usize;
    if version != 4 || ihl < 5 {
        return XdpAction::Pass;
    }
    let ipv4_hlen = ihl * 4;
    if pkt.len() < ETH_HLEN + ipv4_hlen + 4 {
        return XdpAction::Pass;
    }
    // 3) قصر الفحص على بروتوكولي النقل TCP (6) و UDP (17) فقط
    let proto = pkt[23];
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return XdpAction::Pass;
    }
    let dst_port = u16::from_be_bytes([
        pkt[ETH_HLEN + ipv4_hlen + 2],
        pkt[ETH_HLEN + ipv4_hlen + 3],
    ]);

    // حلقة محدودة الطول (2 تكرارات فقط) — يقبلها مدقّق eBPF لأنها مضمونة التوقف
    for &blocked in &BLOCKED_PORTS {
        if dst_port == blocked {
            return XdpAction::Drop;
        }
    }
    XdpAction::Pass
}

fn main() {
    let mut telnet_pkt = [0u8; 38];
    telnet_pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    telnet_pkt[14] = 0x45; // IPv4 + IHL=5 (ترويسة 20 بايت بلا خيارات)
    telnet_pkt[23] = IPPROTO_TCP;
    telnet_pkt[36..38].copy_from_slice(&23u16.to_be_bytes());

    let mut https_pkt = telnet_pkt;
    https_pkt[36..38].copy_from_slice(&443u16.to_be_bytes());

    let mut telnet_opts_pkt = [0u8; 42];
    telnet_opts_pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    telnet_opts_pkt[14] = 0x46; // IPv4 + IHL=6 (ترويسة 24 بايت مع خيارات)
    telnet_opts_pkt[23] = IPPROTO_TCP;
    telnet_opts_pkt[40..42].copy_from_slice(&23u16.to_be_bytes());

    let mut icmp_pkt = telnet_pkt;
    icmp_pkt[23] = 1; // ICMP (ليست TCP/UDP رغم وجود القيمة 23 في البايتين 36..38)

    assert_eq!(xdp_filter_packet(&telnet_pkt), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&https_pkt), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&telnet_opts_pkt), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&icmp_pkt), XdpAction::Pass);
    println!(
        "Telnet={:?} | HTTPS={:?} | Telnet+Opts={:?} | ICMP={:?}",
        xdp_filter_packet(&telnet_pkt),
        xdp_filter_packet(&https_pkt),
        xdp_filter_packet(&telnet_opts_pkt),
        xdp_filter_packet(&icmp_pkt),
    );
}
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق مرشّح `xdp_filter_packet` بفحوصات حدود IPv4/IHL و TCP/UDP دون `panic!` في [`ex-09-nostd-mmio`](../exercises/ex-09-nostd-mmio/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-nostd-mmio`.

### برنامج **XDP** حقيقي في النواة باستخدام **`aya-ebpf`** (Rust `no_std`)

```rust
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة و aya في فضاء المستخدم]
#![no_std]
#![no_main]

use aya_ebpf::{bindings::xdp_action, macros::xdp, programs::XdpContext};

#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    let start = ctx.data();
    let end = ctx.data_end();
    // شرط مدقّق eBPF الإلزامي: لا يجوز قراءة أي مؤشر قبل إثبات (start + size <= end)!
    if start + 14 > end {
        return xdp_action::XDP_PASS;
    }
    // أي قرار XDP_DROP يُسقط الحزمة قبل أن يخصّص Linux بنية sk_buff لها (عشرات الملايين/ثانية!)
    xdp_action::XDP_PASS
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة إرجاع مرجع إلى مخزن محلي على المكدس (تمامًا كما يرفض مدقّق eBPF المؤشرات المعلّقة!)
fn bad_header_ref() -> &'static [u8] {
    let local_hdr = [0x45u8, 0x00, 0x00, 0x14];
    &local_hdr // خطأ ترجمة E0515: cannot return reference to local variable `local_hdr`
}

fn main() {}
```

**لماذا يفشل؟** كل من مدقّق Rust (Borrow Checker) و**مدقّق نواة Linux (eBPF Verifier)** يرفضان تسريب مؤشرات المكدس أو الوصول غير المثبَت الحدود؛ في eBPF يُرفض تحميل البرنامج أصلًا قبل تشغيله داخل النواة!

## مقارنة خطّافات (Hooks) eBPF الأمنية والشبكية

| الخطّاف (Hook) | الموقع في النواة | الاستخدام الأمني / الشبكي |
| --- | --- | --- |
| **`XDP`** (`eXpress Data Path`) | أقرب نقطة لبطاقة الشبكة (قبل `sk_buff`) | صدّ هجمات DDoS وجدران حماية فائقة السرعة (`XDP_DROP` بملايين الحزم/ثانية) |
| **`TC`** (`Traffic Control`) | طبقة الشبكة (دخول وخروج `Ingress/Egress`) | تعديل الحزم، تقييد السرعة (Rate Limiting)، ومراقبة الاتصالات الصادرة |
| **`Tracepoint` / `Kprobe`** | استدعاءات النظام (`sys_enter_execve`, `openat`) | كشف الاختراق (**IDS/EDR**): تسجيل كل عملية مشبوهة فور تنفيذها وإرسالها عبر `RingBuf` |
| **`LSM`** (`BPF_LSM`) | خطّافات أمن Linux (Linux Security Modules) | فرض سياسات منع نشطة داخل النواة (مثل حظر `execve` من `/tmp`) |

## قيود مدقّق eBPF (`Verifier`): لماذا يعمل هكذا ومتى يرفض برنامجك؟

- **لا حلقات غير محدودة ولا استدعاء ذاتي (Recursion):** يثبت المدقّق أن البرنامج **ينتهي حتمًا** في عدد محدود من التعليمات حتى لا يجمّد النواة.
- **مكدس صغير جدًا (512 بايت فقط!):** لا تضع مصفوفات كبيرة على Stack داخل برنامج eBPF؛ استخدم خرائط **`PerCpuArray`** أو **`RingBuf`** المشتركة بين النواة وفضاء المستخدم.
- **فحص حدود صريح لكل قراءة:** يجب التحقق من `ptr + len <= data_end` في الكود المترجَم مباشرة قبل قراءة الحزمة، وإلا يرفض المدقّق البرنامج برسالة `invalid access to packet`.

## خطأ شائع

> **الخطأ:** استخدام `println!` أو `panic!` أو فهرسة غير مفحوصة `slice[i]` داخل كود النواة `aya-ebpf`.
> **التصحيح:** كود eBPF يعمل في `#![no_std]` بلا مخصّص Heap، وأي مسار `panic!` يولّد استدعاءات غير موجودة في النواة فيرفضها المدقّق! أرسل الأحداث لفضاء المستخدم عبر **`RingBuf`** أو **`aya-log-ebpf`** واستخدم فحوصات حدود صريحة.

## توقّع النتيجة

لماذا يُفضَّل **`RingBuf`** على `PerfEventArray` لنقل أحداث كشف الاختراق (مثل تنبيهات `execve`) من النواة إلى فضاء المستخدم في Linux الحديثة (`>= 5.8`)؟

```rust
// محاكاة سعة مخزن حلقي (Ring Buffer) مشترك بين النواة وفضاء المستخدم:
// عند الامتلاء يُسقَط الحدث بأمان مع عدّاد أحداث مفقودة دون تعطيل النواة أبدًا!
fn try_push_event(buf: &mut Vec<u32>, cap: usize, pid: u32, dropped: &mut u32) {
    if buf.len() < cap { buf.push(pid); } else { *dropped += 1; }
}

fn main() {
    let (mut buf, mut dropped) = (Vec::new(), 0);
    for pid in 100..104 { try_push_event(&mut buf, 2, pid, &mut dropped); }
    println!("buffered={buf:?} | dropped={dropped}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`buffered=[100, 101] | dropped=2`**.
في النواة الحقيقية، **`BPF_MAP_TYPE_RINGBUF`** يحافظ على **ترتيب الأحداث عبر جميع الأنوية** ويستهلك ذاكرة أقل (مخزن مشترك واحد بدل مخزن لكل نواة) ويتفادى نسخًا مزدوجًا، مع إسقاط آمن عند الضغط العالي حتى لا يتباطأ النظام.

</details>

## تحدي

وسّع `xdp_filter_packet` لكتابة دالة `xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction` تُسقط أي حزمة يتجاوز طولها `max_len` (حماية من حزم ضخمة غير طبيعية)، أو يكون فيها `pkt[0] == 0xFF` (عنوان بث محظور)، وإلا تعيد `XdpAction::Pass` دون أي `panic!` حتى لو كانت `pkt` فارغة. اختبرها في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpAction { Pass, Drop }

fn xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction {
    if pkt.len() > max_len {
        return XdpAction::Drop;
    }
    match pkt.first() {
        Some(&0xFF) => XdpAction::Drop,
        _ => XdpAction::Pass,
    }
}

fn main() {
    assert_eq!(xdp_allow_or_drop(&[], 1500), XdpAction::Pass);
    assert_eq!(xdp_allow_or_drop(&[0xFF, 0x01], 1500), XdpAction::Drop);
    assert_eq!(xdp_allow_or_drop(&[0x00; 2000], 1500), XdpAction::Drop);
    assert_eq!(xdp_allow_or_drop(&[0x00; 64], 1500), XdpAction::Pass);
    println!("xdp_allow_or_drop verified");
}
```

</details>

---

- استخدم **eBPF + `aya`** لتنفيذ جدران الحماية (**XDP/TC**) وتتبع النظام وكشف الاختراق (**Tracepoints/LSM**) داخل النواة بـ Rust النقية.
- احترم قيود **مدقّق eBPF**: فحص حدود صريح (`ptr + len <= data_end`)، حلقات محدودة، مكدس ≤ 512 بايت، وبلا `panic!`.
- انقل أحداث المراقبة من النواة لفضاء المستخدم عبر **`RingBuf`** بترتيب موحّد وتكلفة شبه صفرية.

**المصادر:** Aya Book (`aya-rs.dev`)، Linux Kernel eBPF & XDP Documentation، BPF Performance Tools (Brendan Gregg) | **التالي:** [10.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](../level-10-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md)
