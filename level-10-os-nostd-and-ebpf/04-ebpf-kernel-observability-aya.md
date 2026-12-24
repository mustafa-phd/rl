# 10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)

تتيح تقنية **eBPF** تشغيل برامج مصغّرة تُدقَّق ساكنًا عبر **مدقّق eBPF (Verifier)** ثم تُترجَم إلى شفرة آلة أصلية (JIT) **داخل نواة Linux نفسها (Ring 0)** بسرعة سلكية (Wire-Speed) دون تعديل شفرة النواة أو المخاطرة بتحميل وحدات نواة غير آمنة (`LKM`).

تُستخدم هذه البرامج لفحص حزم الشبكة وإسقاط هجمات DDoS قبل تخصيص بنى النواة (**XDP/TC**)، وتتبع استدعاءات النظام (**Tracepoints/Kprobes**)، وفرض سياسات أمنية نشطة (**`BPF_LSM`**)؛ وتمنحك مكتبة **`aya`** كتابة كود النواة وفضاء المستخدم معًا بـ **Rust النقية** دون حاجة لمترجم C أو `libbpf`.

**خريطة الدرس:** نبدأ بالنموذج الذهني لمدقّق **eBPF**، ثم نبني مرشّح `XDP` متدرّجًا (`VLAN` ثم `IPv4`/`IPv6` والمنافذ) وبرنامج `aya-ebpf` حقيقي مع `ptr_at`، ثم نفصّل خرائط `Maps` و`Tracepoints`/`BPF_LSM` ونختم بتحدٍ عملي.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`10.4`):** برمجة **eBPF** داخل نواة Linux بلغة Rust (`aya`، `XDP`/`TC`، `Tracepoints`/`Kprobes`، `BPF_LSM`، وقيود المدقّق).
- **عزل الحاويات و`io_uring`:** مرجع **الـ 8 `Namespaces`** و`pivot_root` و **`Cgroups v2`** وإسقاط `Capabilities` و **`io_uring`** في [11.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)](../level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md).

## النموذج الذهني لمدقّق eBPF قبل كتابة أي شيفرة

قبل كتابة سطر واحد من برنامج `XDP`، تذكّر القواعد الأربع التي يفرضها **مدقّق eBPF (Verifier)** ساكنًا قبل السماح بتحميل البرنامج إلى النواة:

1. **إثبات التوقّف الحتمي (`Bounded Loops`):** كل حلقة يجب أن تمتلك سقفًا ثابتًا يثبته المدقّق ساكنًا (مثل تقشير حدّه الأقصى وسمَا `VLAN`)، وإلا يُرفض البرنامج فورًا.
2. **إثبات حدود الحزمة (`Packet Bounds Proof`):** كل قراءة من ذاكرة الحزمة يجب أن تُسبَق بفحص حدود صريح (`checked_add` + `.get(..)` في المحاكاة، ومقارنة مؤشّر واحد `ptr + len <= data_end` في النواة).
3. **انعدام مسارات الـ `panic!`:** لا فهرسة غير مفحوصة (`pkt[i]`) ولا `unwrap()`؛ لأن أي مسار `panic` يُبقي استدعاءات غير موجودة في النواة.
4. **سياسة الإغلاق الآمن (`Fail-Closed`):** أي ترويسة مبتورة أو مشوّهة أو تكديس `VLAN` يتجاوز السقف يُسقَط فورًا بـ `XdpVerdict::Drop`.

## مثال عملي: نموذج مرشّح حزم `XDP` يدعم **802.1Q / QinQ VLAN** و**IPv4 / IPv6** بسياسة **Fail-Closed**

```text
  ctx.data()                                                                        ctx.data_end()
  ▼                                                                                              ▼
  +----------------+-------------+----------------+-----------------+----------------+-----------+
  | Ethernet (14B) | 0..2 VLAN   | IPv4 (20..60B) | 0..4 IPv6 Ext   | UDP Header (8B)| Payload...|
  | [12..14]: ET   | (4B × 0..2) | أو IPv6 (40B)  | (Hop/Rt/Frag/Dst)| (UDP_HDR_LEN=8)|           |
  +----------------+-------------+----------------+-----------------+----------------+-----------+
  ▲                ▲             ▲                ▲                 ▲
  offset=0         offset=14     l3_off=14+4*n    ext_off (IPv6)    l4_off (إثبات ptr+len <= end)
```

### 1أ) قراءة بايتَين من الحزمة بلا `panic!` (شرط مدقّق eBPF الأساسي)

قبل تقشير وسوم `VLAN`، نعزل بدائية قراءة حقل `EtherType` ذي البايتَين بترتيب الشبكة (`Big-Endian`) عبر **`checked_add`** و **`.get(..)`** كي لا يبقى أي مسار `panic!` يرفضه مدقّق النواة:

```rust
fn read_be_u16(pkt: &[u8], off: usize) -> Option<u16> {
    let b = pkt.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

let eth = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
assert_eq!(read_be_u16(&eth, 12), Some(0x0800)); // IPv4
assert_eq!(read_be_u16(&eth, 13), None);         // مبتور -> Fail-Closed
```

### 1ب) تقشير طبقة `Ethernet` ووسوم `802.1Q` / `QinQ` بحلقة محدودة السقف

نبني الآن فوق `read_be_u16` حلقةً محدودة السقف (`0..MAX_VLAN_TAGS`) يثبت مدقّق eBPF توقفها ساكنًا، وترفض أي حزمة مكدّسة بأكثر من وسمَين بـ `None` (سياسة Fail-Closed):

```rust
const ETH_HLEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const MAX_VLAN_TAGS: usize = 2;
const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8; // QinQ (802.1ad S-TAG)
const ETH_P_IPV6: u16 = 0x86DD;

#[inline]
fn read_be_u16(pkt: &[u8], off: usize) -> Option<u16> {
    let b = pkt.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

// تقشير محدود (حد أقصى 2 وسم — يقبله مدقّق eBPF ساكنًا) مع Fail-Closed عند البتر أو > 2 وسم
fn peel_vlan_headers(pkt: &[u8]) -> Option<(u16, usize)> {
    if pkt.len() < ETH_HLEN { return None; }
    let mut ethertype = read_be_u16(pkt, 12)?;
    let mut offset = ETH_HLEN;
    for _ in 0..MAX_VLAN_TAGS {
        if ethertype != ETH_P_8021Q && ethertype != ETH_P_8021AD { break; }
        let next = offset.checked_add(VLAN_TAG_LEN).filter(|&n| n <= pkt.len())?;
        ethertype = read_be_u16(pkt, offset.checked_add(2)?)?;
        offset = next;
    }
    if ethertype == ETH_P_8021Q || ethertype == ETH_P_8021AD { return None; }
    Some((ethertype, offset))
}

fn main() {
    let mut qinq = [0u8; 26];
    qinq[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    qinq[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    qinq[20..22].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
    assert_eq!(peel_vlan_headers(&qinq), Some((ETH_P_IPV6, 22)));
    assert_eq!(peel_vlan_headers(&qinq[..10]), None); // مبتور -> Fail-Closed

    // تكديس 3 وسوم VLAN (محاولة تحايل) -> مرفوض بـ None
    let mut triple = [0u8; 30];
    triple[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple[20..22].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple[24..26].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    assert_eq!(peel_vlan_headers(&triple), None);
    println!("bounded VLAN/QinQ peeling verified"); // bounded VLAN/QinQ peeling verified
}
```

### 2) تحليل الطبقة الثالثة (`IPv4`/`IPv6`) وتصفية منافذ `UDP` (`xdp_guard_udp_amp`)

**ثوابت طبقة الربط (`L2`) قبل تحليل `IPv4`/`IPv6`:**
- **حلقة محدودة السقف (`0..MAX_VLAN_TAGS`):** سقف التكرار الثابت (`2`) يتيح لمدقّق eBPF إثبات التوقف الساكن دون فكّ غير محدود، بينما تُسقَط الحزمة التي تكدّس 3 وسوم `VLAN` بسياسة `Fail-Closed`.
- **صفر `panic!` عبر `.get(..)` و`checked_add`:** أي حزمة مبتورة (أقصر من `14` بايت أو ينقصها وسم `VLAN`) تعيد `None` بدل الفهرسة المباشرة.
- **الانتقال لـ `L3`/`L4` وأقنعة البتّات:** يقرأ `hdr[0] >> 4` إصدار البروتوكول (`4` أو `6`)، ويعزل `hdr[0] & 0x0F` طول ترويسة IPv4 (حقل IHL بكلمات 4-بايت)، بينما يفحص `& 0x1FFF` إزاحة التجزئة ذات 13-بت في IPv4 و `& 0xFFF8` إزاحة التجزئة في ترويسة IPv6 الامتدادية؛ وتجد النسخة `#![no_std]` الكاملة في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs).

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpVerdict { Pass, Drop }

const ETH_HLEN: usize = 14; const VLAN_TAG_LEN: usize = 4; const MAX_VLAN_TAGS: usize = 2;
const IPV4_MIN_HLEN: usize = 20; const IPV6_HLEN: usize = 40; const IPV6_FRAG_HLEN: usize = 8;
const MAX_IPV6_EXT_HEADERS: usize = 4; const UDP_HDR_LEN: usize = 8;
const ETH_P_IPV4: u16 = 0x0800; const ETH_P_8021Q: u16 = 0x8100; const ETH_P_8021AD: u16 = 0x88A8;
const ETH_P_IPV6: u16 = 0x86DD; const IPPROTO_UDP: u8 = 17;
const IPPROTO_HOPOPTS: u8 = 0; const IPPROTO_ROUTING: u8 = 43; const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_ESP: u8 = 50; const IPPROTO_AH: u8 = 51; const IPPROTO_DSTOPTS: u8 = 60;
const BLOCKED_UDP_AMP_PORTS: [u16; 2] = [19, 11211]; // حظر تضخيم Chargen/Memcached على UDP

#[inline]
fn read_be_u16(pkt: &[u8], off: usize) -> Option<u16> {
    let b = pkt.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn strip_vlan_tags(pkt: &[u8]) -> Option<(u16, usize)> {
    if pkt.len() < ETH_HLEN { return None; }
    let (mut et, mut off) = (read_be_u16(pkt, 12)?, ETH_HLEN);
    for _ in 0..MAX_VLAN_TAGS {
        if et != ETH_P_8021Q && et != ETH_P_8021AD { break; }
        let next = off.checked_add(VLAN_TAG_LEN).filter(|&n| n <= pkt.len())?;
        et = read_be_u16(pkt, off.checked_add(2)?)?;
        off = next;
    }
    (et != ETH_P_8021Q && et != ETH_P_8021AD).then_some((et, off))
}

fn walk_ipv6_exts(pkt: &[u8], mut cursor: usize, mut nh: u8) -> Option<(u8, usize)> {
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match nh {
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS => {
                let p = pkt.get(cursor..cursor.checked_add(2)?)?;
                let ext_len = usize::from(p[1]).checked_add(1)?.checked_mul(8)?;
                cursor = cursor.checked_add(ext_len).filter(|&n| n <= pkt.len())?;
                nh = p[0];
            }
            IPPROTO_FRAGMENT => {
                let f = pkt.get(cursor..cursor.checked_add(IPV6_FRAG_HLEN)?)?;
                if (u16::from_be_bytes([f[2], f[3]]) & 0xFFF8) != 0 { return None; }
                nh = f[0];
                cursor = cursor.checked_add(IPV6_FRAG_HLEN)?;
            }
            IPPROTO_ESP | IPPROTO_AH => return None, // ترويسة معتمة -> Fail-Closed
            _ => return Some((nh, cursor)),
        }
    }
    match nh {
        IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPTS | IPPROTO_ESP | IPPROTO_AH => None,
        _ => Some((nh, cursor)),
    }
}

fn xdp_guard_udp_amp(pkt: &[u8]) -> XdpVerdict {
    let Some((ethertype, offset)) = strip_vlan_tags(pkt) else { return XdpVerdict::Drop; };
    let (proto, l4_offset) = match ethertype {
        ETH_P_IPV4 => {
            let Some(hdr) = offset.checked_add(IPV4_MIN_HLEN).and_then(|e| pkt.get(offset..e)) else { return XdpVerdict::Drop; };
            let (version, ihl) = (hdr[0] >> 4, (hdr[0] & 0x0F) as usize);
            if version != 4 || ihl < 5 || (u16::from_be_bytes([hdr[6], hdr[7]]) & 0x1FFF) != 0 { return XdpVerdict::Drop; }
            let Some(l4) = ihl.checked_mul(4).and_then(|h| offset.checked_add(h)).filter(|&o| o <= pkt.len()) else { return XdpVerdict::Drop; };
            (hdr[9], l4)
        }
        ETH_P_IPV6 => {
            let Some(end) = offset.checked_add(IPV6_HLEN) else { return XdpVerdict::Drop; };
            let Some(hdr) = pkt.get(offset..end) else { return XdpVerdict::Drop; };
            if (hdr[0] >> 4) != 6 { return XdpVerdict::Drop; }
            let Some(res) = walk_ipv6_exts(pkt, end, hdr[6]) else { return XdpVerdict::Drop; };
            res
        }
        _ => return XdpVerdict::Pass,
    };
    if proto != IPPROTO_UDP { return XdpVerdict::Pass; }
    let Some(dst_port) = l4_offset.checked_add(UDP_HDR_LEN).filter(|&e| e <= pkt.len())
        .and_then(|_| read_be_u16(pkt, l4_offset.checked_add(2)?)) else { return XdpVerdict::Drop; };
    if BLOCKED_UDP_AMP_PORTS.contains(&dst_port) { XdpVerdict::Drop } else { XdpVerdict::Pass }
}

fn main() {
    let mut v4 = [0u8; 46];
    v4[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    v4[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    v4[18] = 0x45; v4[27] = IPPROTO_UDP; v4[40..42].copy_from_slice(&11211u16.to_be_bytes());
    let mut v6_ext = [0u8; 78];
    v6_ext[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    v6_ext[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    v6_ext[20..22].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
    v6_ext[22] = 6 << 4; v6_ext[28] = IPPROTO_HOPOPTS; v6_ext[62] = IPPROTO_UDP;
    v6_ext[72..74].copy_from_slice(&19u16.to_be_bytes());
    let mut v6_esp = v6_ext; v6_esp[28] = IPPROTO_ESP;
    assert_eq!(xdp_guard_udp_amp(&v4), XdpVerdict::Drop);
    assert_eq!(xdp_guard_udp_amp(&v6_ext), XdpVerdict::Drop);
    assert_eq!(xdp_guard_udp_amp(&v6_esp), XdpVerdict::Drop);
    println!("802.1Q+IPv4=Drop | QinQ+IPv6+HopOpts(19)=Drop | IPv6+ESP=Drop"); // 802.1Q+IPv4=Drop | QinQ+IPv6+HopOpts(19)=Drop | IPv6+ESP=Drop
}
```

**تنبيه أمني للإنتاج (تجزئة IPv4 وترويسات IPv6 الامتدادية):**

- **تجزئة IPv4:** يرفض هذا المرشّح **شظايا IPv4 غير الأولية** (`frag_offset != 0`) بسياسة **Fail-Closed** (`XdpVerdict::Drop`) لخلوّها من ترويسة L4، مع تحليل الحزم غير المجزّأة (`DF = 0x4000`) والشظايا الأولية (`MF = 0x2000` و`frag_offset == 0`) طبيعيًا.
- **ترويسات امتداد IPv6:** يتتبّع `walk_ipv6_exts` السلسلة بحلقة محدودة السقف (`MAX_IPV6_EXT_HEADERS = 4`) يقبلها مدقّق eBPF، ويُسقِط بسياسة **Fail-Closed** أي شظية IPv6 غير أولية (`frag_offset != 0`) أو ترويسة معتمة (`IPPROTO_ESP`/`IPPROTO_AH`) أو امتداد مبتور أو سلسلة تتجاوز السقف.
- **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية في `#![no_std]` (`parse_xdp_packet` لعناوين IPv6 ذات 128-بت مع تتبّع محدود لترويسات امتداد IPv6 بحد `MAX_IPV6_EXT_HEADERS` وإسقاط الشظايا غير الأولية و`IPPROTO_ESP`/`IPPROTO_AH` بسياسة Fail-Closed، و`xdp_filter_packet`) في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `xdp_filter_packet` بدعم 802.1Q/QinQ وIPv4/IPv6 وتتبع امتدادات IPv6 بسياسة Fail-Closed دون `panic!` في [`ex-10-nostd-mmio` (`xdp.rs`)](../exercises/ex-10-nostd-mmio/src/xdp.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### برنامج **XDP** حقيقي في النواة باستخدام **`aya-ebpf`** مع `#[panic_handler]`

في بيئة `#![no_std]` لهدف **`bpfel-unknown-none`**، يُلزم مترجم Rust بتعريف **`#[panic_handler]`** داخل الحزمة التنفيذية — لكن **مدقّق eBPF في نواة Linux يرفض تحميل أي برنامج يظل فيه مسار قابل للوصول إلى `panic`**!

- **لماذا يرفض المدقّق مسارات الـ `panic`؟** لأن `loop {}` حلقة لا نهائية تخالف إثبات التوقف الساكن (DAG Termination Proof)، واستدعاء رموز تنسيق `core::panicking::panic*` يولّد استدعاءات لدوال غير موجودة في جدول دوال eBPF المساعدة.
- **كيف نضمن قبول المدقّق في الإنتاج؟**
  - **إثبات حدود الحزمة على سجل واحد:** نضبط `panic = "abort"` في `Cargo.toml` لحزمة النواة، ونحرس `offset` و`len` أولًا ضمن سقف الحزمة (`<= 0xFFFF`) بلا `panic!`، ثم نشتق مؤشّر الحزمة **مرة واحدة** (`let ptr = start + offset;`) ونقارن `ptr + len > end` على **نفس** سجل `PTR_TO_PACKET` مقابل `PTR_TO_PACKET_END` (لأن حساب `start + (offset + len)` منفصلًا يفصل تتبّع سجلات المدقّق عند الإزاحات الديناميكية).
  - **حذف مسار `panic` عبر DCE:** باستخدام `.get(..)` في كود Rust المضيف بلا فهرسة غير مفحوصة (`slice[i]`) ولا `unwrap()`، يثبت محسّن LLVM بالتحليل الساكن (DCE) أن معالج الـ `panic` **غير قابل للوصول أبدًا** فيحذفه بالكامل من ELF الناتج!
  - **سمات `aya-ebpf` الأساسية:** تضع **`#[map]`** الخرائط المشتركة (`HashMap`/`RingBuf`) في مقطع `.maps` لملف ELF، وتوسم **`#[xdp]`** نقطة دخول المرشّح التي تستقبل `XdpContext`، بينما يثبّت **`#[repr(C)]`** تخطيط بنية الحدث `DropEvent` بين النواة وفضاء المستخدم.

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة]
#![no_std]
#![no_main]

use aya_ebpf::{bindings::xdp_action, macros::{map, xdp}, maps::{HashMap, RingBuf}, programs::XdpContext};

#[repr(C)]
pub struct DropEvent { pub dst_port: u16, pub proto: u8, pub _pad: u8 }

#[map]
static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);

#[map]
// يشترط BPF_MAP_TYPE_RINGBUF حجمًا قوة للعدد 2 ومضاعفًا لحجم صفحة النظام (4096B على x86؛ و16KiB أو 64KiB على ARM64)
static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    try_xdp_firewall(ctx).unwrap_or(xdp_action::XDP_DROP) // Fail-Closed عند بتر الحزمة
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let (start, end, len) = (ctx.data(), ctx.data_end(), core::mem::size_of::<T>());
    // حراسة الإزاحة وحجم النوع ضد الالتفاف وتجاوز سقف الحزمة (0xFFFF) بلا `panic!`,
    // ثم اشتقاق المؤشّر مرة واحدة وفحص `ptr + len > end` على نفس سجل `PTR_TO_PACKET`.
    if offset > 0xFFFF || len > 0xFFFF { return Err(()); }
    let ptr = start + offset;
    if ptr + len > end { return Err(()); }
    Ok(ptr as *const T)
}

#[inline(always)]
fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    // 1) ترويسة Ethernet (14B): قراءة EtherType عند الإزاحة 12..14 كـ `[u8; 2]` (محاذاة 1 بلا UB)
    // SAFETY: أثبتت `ptr_at` أن `[12..14]` داخل الحزمة ومحاذاة `[u8; 2]` تساوي 1.
    let eth_type = u16::from_be_bytes(unsafe { *ptr_at::<[u8; 2]>(&ctx, 12)? });
    if eth_type != 0x0800 { return Ok(xdp_action::XDP_PASS); }

    // 2) ترويسة IPv4 الثابتة (20B على الأقل عند الإزاحة 14..34)
    // SAFETY: أثبتت `ptr_at` أن `[14..34]` داخل الحزمة ومحاذاة `[u8; 20]` تساوي 1.
    let ipv4 = unsafe { &*ptr_at::<[u8; 20]>(&ctx, 14)? };
    let (version, ihl) = (ipv4[0] >> 4, (ipv4[0] & 0x0F) as usize);
    if version != 4 || ihl < 5 { return Err(()); } // ترويسة IPv4 مشوّهة -> Fail-Closed (XDP_DROP)
    // شظايا IPv4 غير الأولية (`frag_offset != 0`) لا تحمل ترويسة L4 -> Fail-Closed (XDP_DROP)
    if (u16::from_be_bytes([ipv4[6], ipv4[7]]) & 0x1FFF) != 0 { return Err(()); }

    // التحقق من كامل طول ترويسة IPv4 (شاملةً الخيارات IHL * 4) قبل التوجيه حسب البروتوكول -> Fail-Closed
    let l4_off = 14 + ihl * 4;
    ptr_at::<[u8; 0]>(&ctx, l4_off)?;

    let proto = ipv4[9];
    if proto != 6 && proto != 17 { return Ok(xdp_action::XDP_PASS); }

    // 3) منفذ الوجهة L4 (البايتان 2..4 من ترويسة TCP/UDP بعد ترويسة IPv4 الكاملة)
    // SAFETY: أثبتت `ptr_at` أن `[l4_off + 2..l4_off + 4]` داخل الحزمة ومحاذاة `[u8; 2]` تساوي 1.
    let dst_port = u16::from_be_bytes(unsafe { *ptr_at::<[u8; 2]>(&ctx, l4_off + 2)? });

    // تعيد `get_ptr` مؤشّرًا خامًا `Option<*const u8>` بلا `unsafe`، فتتجنّب إنشاء `&u8` وسباقات الترادف
    if BLOCKED_PORTS.get_ptr(&dst_port).is_some() {
        if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {
            entry.write(DropEvent { dst_port, proto, _pad: 0 });
            entry.submit(0);
        }
        return Ok(xdp_action::XDP_DROP);
    }
    Ok(xdp_action::XDP_PASS)
}

// معالج الفزع الإلزامي في #![no_std]: يحذفه LLVM (DCE) مع panic="abort" وانعدام مسارات الفزع
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }
```

### محمّل فضاء المستخدم الإنتاجي باستخدام **`aya`** (التحميل، الربط، الخرائط، والإيقاف الآمن)

**نقطة فحص على برنامج النواة (`aya-ebpf`) قبل كتابة المحمّل:**
- **إثبات حدود الحزمة على سجل واحد (`ptr_at`):** فحص `offset <= 0xFFFF` ثم اشتقاق `ptr = start + offset` ومقارنة `ptr + len > end` على نفس سجل `PTR_TO_PACKET` يحفظ تتبّع مدقّق النواة بلا `panic!`.
- **قراءة آمنة لخرائط النواة (`get_ptr` و`RingBuf`):** `BLOCKED_PORTS.get_ptr(&dst_port)` تعيد مؤشّرًا خامًا يتجنّب سباقات الترادف، وحجز `RingBuf` بحجم قوة للعدد 2 ينقل أحداث الإسقاط لفضاء المستخدم بلا نسخ متكرر.
- **دور فضاء المستخدم (`Userspace Loader`) وماكرو التضمين:** برنامج النواة وحده ملف كائن `ELF` خامل لا يعمل إلا بعد أن يحمّله `aya` (من قرص عبر `Ebpf::load_file` أو مضمّنًا في الثنائية بمحاذاة 32 بايت عبر **`aya::include_bytes_aligned!`**)، ثم يطبّق ترقيعات **CO-RE** ويربط `XdpFlags::DRV_MODE` ويراقب `RingBuf` غير متزامنًا عبر `AsyncFd` و`tokio::select!`.

```rust,ignore
// [خارجي: يتطلب Linux + حزم aya و tokio في فضاء المستخدم]
use aya::{
    maps::{HashMap, RingBuf},
    programs::{Xdp, XdpFlags},
    Ebpf,
};
use tokio::io::unix::AsyncFd;

#[repr(C)]
#[derive(Clone, Copy)]
struct DropEvent {
    dst_port: u16,
    proto: u8,
    _pad: u8,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let iface = std::env::args().nth(1).unwrap_or_else(|| "eth0".into());

    // الخيار 1 (ثنائية إنتاجية مفردة): تضمين كائن eBPF ELF محاذى لـ 32-بايت (`#[repr(C, align(32))]`) عبر `aya::include_bytes_aligned!`
    // let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp-fw")))?;
    // الخيار 2 (تحميل من مسار ملف ELF على القرص):
    let mut ebpf = Ebpf::load_file("/usr/lib/ebpf/xdp-fw.o")?;

    // استخراج برنامج XDP وتحميله لمدقّق النواة ثم ربطه ببطاقة الشبكة
    let program: &mut Xdp = ebpf
        .program_mut("xdp_firewall")
        .ok_or("program xdp_firewall not found")?
        .try_into()?;
    program.load()?;
    // XdpFlags::default() يترك للنواة اختيار الوضع (وقد يتراجع صامتًا إلى SKB)؛
    // لفرض Native/Driver XDP صراحةً دون تراجع صامت استخدم XdpFlags::DRV_MODE (مقابل XdpFlags::SKB_MODE للاختبار/التراجع العام)
    program.attach(&iface, XdpFlags::DRV_MODE)?;

    // تحديث خريطة السياسة (HashMap) ديناميكيًا من فضاء المستخدم دون إعادة تحميل البرنامج
    let mut blocked: HashMap<_, u16, u8> =
        HashMap::try_from(ebpf.map_mut("BLOCKED_PORTS").ok_or("map not found")?)?;
    blocked.insert(23u16, 1u8, 0)?;
    blocked.insert(2323u16, 1u8, 0)?;

    // الاستماع غير المتزامن لأحداث RingBuf حتى إشارة Ctrl+C (الإيقاف الآمن يفكّ ربط XDP عند Drop)
    let ring = RingBuf::try_from(ebpf.take_map("DROP_EVENTS").ok_or("ringbuf not found")?)?;
    let mut async_fd = AsyncFd::new(ring)?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("shutting down: detaching XDP from {iface}");
                break; // إسقاط `ebpf` يفكّ ربط برنامج XDP من بطاقة الشبكة تلقائيًا (RAII)
            }
            guard = async_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    if item.len() >= core::mem::size_of::<DropEvent>() {
                        // قراءة آمنة للبايتات الخام دون اشتراط محاذاة المؤشّر
                        let dst_port = u16::from_ne_bytes([item[0], item[1]]);
                        let proto = item[2];
                        eprintln!("XDP_DROP proto={proto} dst_port={dst_port}");
                    }
                }
                guard.clear_ready();
            }
        }
    }
    Ok(())
}
```

- **أقل صلاحية (`Least Privilege`) لمحمّل `aya`:** لا تشغّل المحمّل كمستخدم `root` كامل؛ امنح الوحدة الخدمية (مثل `systemd`) القدرتَين **`CAP_BPF`** (لتحميل برامج وخرائط eBPF) و **`CAP_NET_ADMIN`** (لربط `XDP`/`TC` بواجهة الشبكة) فقط عبر `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN`، أو افصل عملية التحميل التي تثبّت الخرائط في `/sys/fs/bpf` وتنهي عملها عن عملية المستهلِك غير المميزة التي تقرأ `RingBuf` فقط!
- **فكّ الربط الحتمي بـ `RAII`:** عند وصول `Ctrl+C` وخروج الحلقة، يُسقِط `Drop` كائن `Ebpf` فيفكّ ربط برنامج `XDP` من بطاقة الشبكة تلقائيًا دون ترك مرشّح يتيم في النواة.
- **توقّع الخطأ القريب:** كما يرفض مدقّق eBPF أي مؤشّر يتجاوز إطار المكدّس، كيف يوقف مترجم Rust محاولة إرجاع مرجع `&'static [u8]` إلى مصفوفة محلية على المكدّس؟

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة إرجاع مرجع إلى مخزن محلي على المكدس (تمامًا كما يرفض مدقّق eBPF المؤشرات المعلّقة!)
fn bad_header_ref() -> &'static [u8] {
    let local_hdr = [0x45u8, 0x00, 0x00, 0x14];
    &local_hdr // خطأ ترجمة E0515: cannot return reference to local variable `local_hdr`
}
```

**لماذا يفشل؟** كل من مدقّق Rust (Borrow Checker) و**مدقّق نواة Linux (eBPF Verifier)** يرفضان تسريب مؤشرات المكدس أو الوصول غير المثبَت الحدود؛ في eBPF يُرفض تحميل البرنامج أصلًا قبل تشغيله داخل النواة!

## تشريح تراكيب Rust في كود `eBPF` / `aya` (من المبادئ الأولى)

قبل الغوص في أحشاء الآلة الافتراضية للنواة، يجب فهم ثلاث ركائز لغوية في Rust تظهر مباشرةً في برامج `aya-ebpf`:

- **`&'static [u8]` مقابل الشريحة المستعارة `&[u8]` (ولماذا يظهر `E0515`):**
  - في `fn xdp_guard_udp_amp(pkt: &[u8])`، العمر محذوف بالإيجاز (**Lifetime Elision**) ويعني: «أعِرني شريحة بايتات صالحة طوال مدة هذا الاستدعاء فقط» — لذا لا تستطيع الدالة الاحتفاظ بها بعد عودتها.
  - أما **`&'static [u8]`** فتعد المترجم بأن البايتات تعيش طوال عمر البرنامج بالكامل (مثل ثابت في `.rodata`). في مثال الـ Near-Miss، المصفوفة `local_hdr` تُحجز على مكدس الدالة وتُدمّر فور `return`؛ إرجاع `&local_hdr` ينتج مؤشّرًا معلّقًا (Dangling Pointer)، فيرفضه المترجم بـ **`E0515`**.
- **الماكرو الإجرائي `#[xdp]`:** داخل `aya-ebpf`، يحوّل `#[xdp]` دالتك إلى نقطة دخول متوافقة مع محمّل eBPF في النواة: يضعها في مقطع ELF مخصص (`#[unsafe(link_section = "xdp")]`)، ويولّد غلافًا بواجهة `extern "C"` يستقبل مؤشّر السياق الخام (`*mut xdp_md`) ويغلّفه في `XdpContext` ويعيد كود القرار (`u32`).
- **`#![no_std]` مع `#![no_main]` و`#[panic_handler]` على الهدف `bpfel-unknown-none`:** برنامج eBPF لا يعمل كعملية مستخدم، فلا يملك مكتبة `std` ولا دالة إقلاع `crt0`/`main()` ولا مخصّص كومة (`Heap`)؛ يتوفر له فقط `core` ودوال النواة المساعدة (**BPF Helpers**). وبسبب غياب `std` يشترط `rustc` تعريف `#[panic_handler] fn panic(_: &PanicInfo) -> !`، لكننا نُبقيه غير قابل للوصول أبدًا عبر `panic = "abort"` وحسابات `checked_add` و`.get(..)` حتى يحذفه LLVM قبل المدقّق.
- **`include_bytes_aligned!` و`checked_add`:** الماكرو `include_bytes_aligned!` في `aya` يضمّن ملف كائن eBPF ELF داخل الثنائية بمحاذاة 32-بايت (`#[repr(C, align(32))]`) الإلزامية لمحلّل ELF، بينما تمنع `checked_add` فيضان الإزاحات (`offset`) عند تقشير وسوم 802.1Q/QinQ وقراءة ترويسات IPv4/IPv6 دون توليد فرع `panic!`.

## بنية الآلة الافتراضية لـ eBPF وأسرار المدقّق (`Verifier Internals`)

> **تشبيه وحدوده:** مدقّق eBPF (Verifier) كمراجع طيران يفحص خطة الرحلة رياضيًا قبل الإقلاع: إن لم يثبت عدم نفاد الوقود والبقاء ضمن المسار في *أي* سيناريو، منع الإقلاع. **أين ينكسر التشبيه؟** يعمل المدقّق بالتفسير المجرّد (Abstract Interpretation) على تعليمات الآلة، لذا قد يرفض كودًا *سليمًا منطقيًا* إذا أعاد LLVM ترتيبه فأضاع إثبات الحدود!

### 1. السجلات والمكدس والترجمة الفورية (VM Architecture)

- **11 سجلًا بعرض 64-بت (`r0`–`r10`):**
  - **`r0`**: قيمة العودة من برنامج eBPF ومن استدعاءات النواة المساعدة (BPF Helpers).
  - **`r1`–`r5`**: وسائط الدوال والـ Helpers (تُحفظ من جهة المستدعي — Caller-saved)؛ عند دخول البرنامج يحمل **`r1`** مؤشّر السياق (مثل `xdp_md`).
  - **`r6`–`r9`**: سجلات عامة محفوظة من جهة المستدعى (Callee-saved) للاحتفاظ بالقيم عبر استدعاءات Helpers.
  - **`r10`**: **مؤشّر إطار المكدس للقراءة فقط (Read-Only Frame Pointer)**؛ أي محاولة للكتابة في `r10` ترفضها النواة فورًا.
- **سقف المكدس الصارم (`512` بايت فقط):** مكدس النواة محدود جدًا لمنع فيضان مكدس الخيط في Ring 0. لا تضع هياكل أو مصفوفات كبيرة على المكدس؛ استخدم خريطة **`PerCpuArray`** كمساحة عمل مؤقتة (Scratch Buffer) خالية من الأقفال.
- **إثبات التوقف الساكن (DAG / Bounded Loops) و JIT:** يبني المدقّق مخطط تدفق (CFG) ويتحقق من عدم وجود حلقات لا نهائية أو استدعاء ذاتي غير مقيد عبر تحليل جميع المسارات (بسقف يصل إلى مليون تعليمة مُفحصة). بعد النجاح، يترجم محرك **JIT** الشفرة مباشرةً إلى تعليمات `x86_64` أو `ARM64` أصلية.

### 2. تتبّع أصل المؤشرات ونطاق القيم (`Pointer Provenance` & `Scalar Range Tracking`)

يتتبع المدقّق لكل سجل ليس فقط *قيمته*، بل **نوعه وأصله** (`PTR_TO_PACKET`, `PTR_TO_PACKET_END`, `PTR_TO_MAP_VALUE`, `SCALAR_VALUE`) وحدوده الحسابية الدقيقة (`umin`/`umax`/`smin`/`smax` وتمثيل البتّات المعلومة **`tnum`**):

1. عند قراءة `start = ctx.data()` و `end = ctx.data_end()`، يُوسَم `start` كـ `PTR_TO_PACKET` (بمدى آمن `r = 0`) و `end` كـ `PTR_TO_PACKET_END`.
2. بمجرد مقارنة `start + 14 > end` والخروج في فرع الإخفاق، يحدّث المدقّق في الفرع الناجح المدى الآمن للمؤشر إلى `r = 14`، فيسمح بقراءة البايتات `[0..14)`.
3. **لماذا تكسر تحسينات LLVM إثبات المدقّق أحيانًا؟** قد يقوم LLVM بتفريغ مؤشر مُتحقَّق منه إلى المكدس ثم إعادة تحميله (Register Spilling)، أو إعادة ترتيب حسابات الإزاحة (`offset`) بحيث يفقد المدقّق الرابط بين السجل الذي فُحص والسجل الذي يُقرأ منه، فيرفض البرنامج بخطأ `R1 offset is outside of the packet` رغم صحة الكود! الحلول العملية: فحص الحدود مباشرة قبل القراءة في دالة `#[inline(always)]`، أو تثبيت القيمة بـ `core::hint::black_box` / حاجز محسّن عند الضرورة.

### 3. تجاوز قيود التعقيد عبر `bpf_loop` والاستدعاء الذيلّي (`Tail Calls`)

- **`bpf_loop` (Linux `>= 5.17`):** دالة مساعدة تستدعي Callback بعدد تكرارات محدد ديناميكيًا (حتى 8 ملايين) فيتحقق المدقّق من جسم الدالة *مرة واحدة* بدل فك الحلقة بالكامل وتضخيم عدد التعليمات.
- **الاستدعاءات الذيلّية (`Tail Calls` عبر `ProgramArray`):** تسمح لبرنامج eBPF بالقفز إلى برنامج eBPF آخر (حتى **33 قفزة متسلسلة**) مع **إعادة استخدام نفس إطار المكدس** دون عودة، ما يتيح بناء جدران حماية متعددة المراحل (تحليل L3 ثم L4 ثم L7) دون تجاوز سقف المكدس أو تعقيد المدقّق.

## مسار البيانات السريع `XDP`: الإجراءات وأنماط التشغيل

### إجراءات `XDP` الأربعة (ومتى تختار كلًا منها)

| الإجراء | ماذا تفعل النواة بالحزمة؟ | حالة الاستخدام النموذجية |
| --- | --- | --- |
| **`XDP_DROP`** | يُسقط الإطار فورًا داخل حلقة استقبال بطاقة الشبكة (**قبل تخصيص `sk_buff`**) | صدّ هجمات DDoS وحظر المنافذ/العناوين بعشرات ملايين الحزم/ثانية لكل نواة |
| **`XDP_PASS`** | يمرّر الحزمة للمكدس الشبكي المعتاد في Linux (يُخصّص `sk_buff` لاحقًا) | حركة المرور الشرعية التي تحتاج معالجة TCP/UDP أو التطبيق |
| **`XDP_TX`** | يعيد إرسال الحزمة فورًا من **نفس بطاقة الشبكة** (Hairpin) بعد تعديل الترويسات | موازنات الحمل L4 (مثل Katran) وتوليد SYN-Cookies بسرعة سلكية |
| **`XDP_REDIRECT`** | يوجّه الحزمة لبطاقة شبكة أخرى (`DEVMAP`) أو نواة أخرى (`CPUMAP`) أو مقبس مستخدم صفري النسخ (**`AF_XDP` / `XSKMAP`**) | موجّهات البرمجيات (Routers)، جدران الحماية عالية الأداء، والتقاط الحزم بسرعة خطية |

*(يوجد أيضًا `XDP_ABORTED` الذي يُسقط الحزمة مع إطلاق أثر تشخيصي `xdp_exception` عند الأخطاء الفادحة).*

### مقارنة أنماط تشغيل `XDP`

| النمط | أين يعمل برنامج eBPF؟ | الأداء | المتطلبات والاستخدام |
| --- | --- | --- | --- |
| **Native / Driver XDP** | داخل مشغّل بطاقة الشبكة (NIC Driver) **قبل `sk_buff`** | **عالي جدًا** (عشرات Mpps) | الخيار الإنتاجي القياسي؛ يتطلب دعم المشغّل (`ixgbe`, `mlx5`, `virtio_net`, `veth`) |
| **Generic / SKB XDP** | في طبقة الشبكة العامة **بعد** تخصيص `sk_buff` | متوسط (مشابه لـ `TC`) | التطوير والاختبار على بطاقات لا تدعم Native XDP |
| **Hardware Offload XDP** | مباشرةً على معالج بطاقة الشبكة الذكية (**SmartNIC**) | **الأقصى** (صفر استهلاك CPU) | عتاد متخصص يدعم eBPF Offload مع مجموعة فرعية مقيدة من الخرائط والـ Helpers |

## خرائط eBPF (Maps) ومعمارية **BTF / CO-RE**

الخرائط هي الجسر المشترك لحفظ الحالة ونقل البيانات بين برامج النواة وتطبيقات فضاء المستخدم في `aya`:

| نوع الخريطة (`BPF_MAP_TYPE_*`) | البنية والتزامن | الاستخدام الأمثل |
| --- | --- | --- |
| **`RingBuf`** (Linux `>= 5.8`) | مخزن حلقي واحد مشترك عبر جميع الأنوية بترتيب صارم ودون نسخ مزدوج؛ **يشترط `with_byte_size` قوة للعدد 2 ومضاعفًا لحجم صفحة النظام** (`4096` على x86؛ حتى `16384` أو `65536` على ARM64/Apple Silicon/Linux) | **الخيار الأول** لتدفق أحداث EDR/IDS وسجلات الشبكة إلى فضاء المستخدم |
| **`PerfEventArray`** | مخزن منفصل لكل نواة (أقدم؛ قد تصل الأحداث بترتيب مختلف بين الأنوية) | الأنظمة ذات الأنوية القديمة (`< 5.8`) فقط |
| **`PerCpuArray`** | نسخة مستقلة لكل نواة — **بلا أقفال وبلا تنازع خطوط الكاش (No False Sharing)** | عدّادات الحزم (DDoS Metrics) ومخازن العمل المؤقتة لتجاوز حدّ 512B للمكدس |
| **`HashMap`** | جدول تجزئة ديناميكي (مفتاح ← قيمة) | تتبع الاتصالات، قيود المعدل (Rate Limiting)، وسياسات لكل PID |
| **`LpmTrie`** | شجرة مطابقة أطول بادئة (**Longest Prefix Match**) | قوائم حظر/سماح شبكات **CIDR** (مثل `192.0.2.0/24` أو `2001:db8::/32`) |

### كيف تحلّ **BTF** و **CO-RE** معضلة اختلاف إصدارات النواة؟

تتغيّر إزاحات الحقول داخل هياكل النواة الداخلية (مثل `task_struct` أو `sk_buff`) من إصدار Linux إلى آخر، وربما بين توزيعتين على نفس الإصدار بسبب خيارات بناء مختلفة. قديمًا كان لا بد من شحن مترجم `clang` وترويسات النواة (`kernel-headers`) على كل خادم إنتاجي لإعادة الترجمة محليًا!
- **BTF (BPF Type Format):** صيغة مضغوطة لبيانات الأنواع تدمجها النواة الحديثة في `/sys/kernel/btf/vmlinux` تصف بدقة تخطيط كل `struct` وإزاحة كل حقل.
- **CO-RE (Compile Once – Run Everywhere):** عند تحميل برنامج eBPF المترجَم مسبقًا، تقارن مكتبة التحميل (`aya` في فضاء المستخدم) الإزاحات المسجّلة وقت البناء ببيانات BTF الحية للنواة المستهدفة، ثم **تُعيد ترقيع إزاحات الحقول تلقائيًا** في تعليمات البايت كود قبل تسليمها للمدقّق — فتعمل نفس الثنائية المحمولة عبر إصدارات Linux المختلفة بصفر تبعيات بناء على الخادم الإنتاجي!

## مقارنة خطّافات (Hooks) eBPF الأمنية والشبكية

| الخطّاف (Hook) | الموقع في النواة | الاستخدام الأمني / الشبكي |
| --- | --- | --- |
| **`XDP`** (`eXpress Data Path`) | أقرب نقطة لبطاقة الشبكة (قبل `sk_buff`) | صدّ هجمات DDoS وجدران حماية فائقة السرعة (`XDP_DROP` بملايين الحزم/ثانية) |
| **`TC`** (`Traffic Control`) | طبقة الشبكة (دخول وخروج `Ingress/Egress`) | تعديل الحزم، تقييد السرعة (Rate Limiting)، ومراقبة الاتصالات الصادرة |
| **`Tracepoint` / `Kprobe`** | أحداث النواة واستدعاءات النظام (`sched/sched_process_exec`, `sys_enter_openat`) | كشف الاختراق (**IDS/EDR**): تسجيل كل عملية مشبوهة فور تنفيذها وإرسالها عبر `RingBuf` |
| **`Uprobe` / `Uretprobe`** | دوال فضاء المستخدم في الثنائيات والمكتبات المشتركة (مثل `SSL_write` / `SSL_read`) | فحص حمولة TLS غير المشفّرة قبل التشفير (Plaintext TLS Inspection) وتتبع تطبيقات الإنتاج بلا إعادة ترجمة |
| **`LSM`** (`BPF_LSM`) | خطّافات أمن Linux (Linux Security Modules) | فرض سياسات منع نشطة داخل النواة (مثل إرجاع `-EPERM` لحظر `execve` من `/tmp`) |

- **تحديث 2024–2026 (`sched_ext`):** منذ Linux 6.12، أتاح إطار **`sched_ext`** كتابة مجدولات مهام المعالج (CPU Task Schedulers) عبر eBPF، مع مجدولات إنتاجية مكتوبة بلغة Rust مثل **`scx_rusty`** و **`scx_lavd`**.

## مراقبة الأمن وبناء وكيل EDR/IDS (`Tracepoints` و `Kprobes` و `Uprobes` و `BPF_LSM`)

عند بناء وكيل كشف استجابة لنقاط النهاية (**EDR/IDS**) لمراقبة `execve` و `openat` وحركة التطبيقات الحساسة:
- **فضّل `Tracepoints` على `Kprobes` — وفضّل `sched/sched_process_exec` على `syscalls/sys_enter_execve` في وكلاء EDR:**
  - نقاط التتبع توفّر واجهة مستقرة عبر إصدارات النواة بعكس `Kprobes` المرتبطة بدوال داخلية قد تُضمَّن (`inlined`).
  - في رصد التنفيذ تحديدًا، قراءة `filename` من مؤشّر فضاء المستخدم داخل `syscalls/sys_enter_execve` عرضة لثغرة **TOCTOU** (إذ يمكن لخيط ثانٍ تعديل المخزن النصي في فضاء المستخدم بعد قراءة الخطّاف وقبل نسخ النواة للمسار)، بينما يعمل خطّاف **`sched/sched_process_exec`** **بعد** تحميل الثنائية وتثبيت مسارها داخل النواة فلا يمكن تزويره.
- **تتبّع فضاء المستخدم عبر `uprobe` / `uretprobe`:** عند الحاجة لرصد بيانات التطبيق قبل تشفيرها (مثل `libssl.so::SSL_write`/`SSL_read` أو أوامر الصدفة `bash::readline`)، يربط **`uprobe`** دخول الدالة و **`uretprobe`** عودتها دون تعديل الثنائية المستهدفة؛ لكن لأن كل استدعاء يُطلق فخّ نقطة توقّف برمجية (`int3`/`brk`) نحو النواة، اقصرها على الدوال الحساسة منخفضة التردد لتفادي استنزاف المعالج.
- **الانتقال من الكشف إلى المنع عبر `BPF_LSM`:** خطّافات `Tracepoint`/`Kprobe`/`Uprobe` للمراقبة فقط؛ أما لمنع تنفيذ ملفات مشبوهة (مثل حظر تشغيل أي ثنائية من `/tmp` أو `/dev/shm`) فنربط خطّاف **`lsm/bprm_check_security`** الذي يستطيع إرجاع `-EPERM` لإيقاف التنفيذ داخل النواة قبل أن يبدأ!

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf لرصد تنفيذ العمليات عبر sched/sched_process_exec وإرسال الحدث عبر RingBuf]
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_current_pid_tgid,
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

#[repr(C)]
pub struct ExecEvent {
    pub pid: u32,
    pub tid: u32,
}

#[map]
static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn trace_process_exec(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    if let Some(mut entry) = EXEC_EVENTS.reserve::<ExecEvent>(0) {
        entry.write(ExecEvent {
            pid: (pid_tgid >> 32) as u32,
            tid: pid_tgid as u32,
        });
        entry.submit(0);
    }
    0
}

// معالج الفزع الإلزامي في #![no_std] لبرنامج eBPF (يحذفه LLVM عند غياب مسارات panic)
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
```

وفي محمّل `aya` بفضاء المستخدم (باستخدام نفس نمط `AsyncFd<RingBuf>` و`tokio::select!` الموضَّح في محمّل XDP أعلاه)، نربط نقطة التتبع **`sched/sched_process_exec`** ونستهلك أحداث `ExecEvent` بقراءة آمنة للبايتات دون اشتراط محاذاة المؤشّر:

```rust,ignore
// [خارجي: يتطلب Linux + حزمة aya؛ يُستدعى داخل محمّل فضاء المستخدم الموضَّح أعلاه]
use aya::{maps::RingBuf, programs::TracePoint, Ebpf};

fn attach_and_drain_exec_events(ebpf: &mut Ebpf) -> Result<(), Box<dyn std::error::Error>> {
    let tp: &mut TracePoint = ebpf
        .program_mut("trace_process_exec")
        .ok_or("program trace_process_exec not found")?
        .try_into()?;
    tp.load()?;
    // نربط على sched/sched_process_exec (بعد تثبيت bprm/filename داخل النواة) لتفادي TOCTOU
    tp.attach("sched", "sched_process_exec")?;

    let mut ring = RingBuf::try_from(ebpf.take_map("EXEC_EVENTS").ok_or("ringbuf not found")?)?;
    // في الإنتاج: غلّف `ring` بـ AsyncFd داخل حلقة tokio::select! كما في محمّل XDP أعلاه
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

**لماذا `sched/sched_process_exec` هنا (وحدود كل خطّاف ضد `TOCTOU`)؟**

- **`sched/sched_process_exec` (الافتراضي لكشف EDR):** يعمل **بعد** أن تنسخ النواة مسار الثنائية وتثبّته داخل بنية `linux_binprm` (`bprm`) المملوكة للنواة، لذا تظل قراءة `filename` محصّنة ضد **TOCTOU** حتى عند توسيع الحدث لاحقًا.
- **`syscalls/sys_enter_execve`:** لا يكون آمنًا من TOCTOU إلا إذا اقتصر على بيانات وصفية مملوكة للنواة حصريًا (مثل `pid`/`tid` عبر `bpf_get_current_pid_tgid()`) دون الوثوق أبدًا بمؤشّر `filename` القادم من فضاء المستخدم.
- **`lsm/bprm_check_security` (`BPF_LSM`):** هو الخطّاف المطلوب متى انتقلت من المراقبة السلبية إلى **المنع النشط** (إرجاع `-EPERM` لرفض التنفيذ قبل بدء العملية).

### اعتبارات نموذج التهديد (`Threat-Model Caveats`)

- **امتيازات التحميل تعادل السيطرة على النواة:** تحميل برامج eBPF يتطلب **`CAP_BPF`** مع **`CAP_PERFMON`** (للتتبع) أو **`CAP_NET_ADMIN`** (لـ XDP/TC)، أو **`CAP_SYS_ADMIN`** في الأنوية الأقدم أو مع `BPF_LSM`. لأن البرنامج يعمل في Ring 0 ويستطيع قراءة ذاكرة العمليات والاتصالات، يجب معاملة عملية التحميل كعنصر شديد الحساسية: افصل **محمّل eBPF** عن **مستهلِك التحليلات**، وأسقِط الامتيازات فور تثبيت البرامج (Pinning في `/sys/fs/bpf`).
- **إغلاق eBPF غير المميز (`kernel.unprivileged_bpf_disabled = 1`):** تاريخيًا، استُغلت ثغرات منطقية في مدقّق eBPF وثغرات قنوات جانبية (Spectre) لرفع الامتيازات محليًا (LPE) عبر eBPF غير المميز؛ لذلك تفرض التوزيعات الحديثة تعطيله (`sysctl kernel.unprivileged_bpf_disabled=1` أو `2`) في جميع خوادم الإنتاج.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح eBPF + `aya` بسرعة سلكية وبأمان داخل Ring 0؟** لأن **مدقّق eBPF** يثبت ساكنًا قبل التحميل أن البرنامج ينتهي حتميًا ولا يقرأ خارج حدود الحزمة أو الخريطة، ثم يترجمه محرك **JIT** إلى تعليمات أصلية داخل النواة دون تبديل سياق إلى فضاء المستخدم، بينما يضمن **BTF / CO-RE** عمل نفس الثنائية عبر إصدارات Linux المختلفة.
- **متى تتوقف عن التنفيذ داخل eBPF وتنقل العمل إلى فضاء المستخدم؟** عندما يتطلب التحليل مكدسًا أكبر من **512 بايت**، أو تخصيص ذاكرة ديناميكي (`Heap`)، أو فكّ تشفير/تحليل بروتوكولات L7 معقدة بحلقات غير محدودة؛ عندئذٍ اجعل برنامج النواة يكتفي بالتصفية السريعة وإرسال الأحداث أو الحزم عبر **`RingBuf`** أو **`AF_XDP`** إلى خدمة Rust معزولة في فضاء المستخدم.

## خطأ شائع

> **الخطأ:** استخدام `println!` أو `panic!` أو فهرسة غير مفحوصة `slice[i]` داخل كود النواة `aya-ebpf`، أو حجز مصفوفة كبيرة `[0u8; 1024]` على المكدس.
> **التصحيح:** كود eBPF يعمل في `#![no_std]` بلا مخصّص Heap وبسقف مكدس **512 بايت فقط**، وأي مسار `panic!` يولّد استدعاءات غير موجودة في النواة فيرفضها المدقّق! أرسل الأحداث لفضاء المستخدم عبر **`RingBuf`** (أو `aya-log-ebpf`)، واستخدم **`PerCpuArray`** للمخازن الكبيرة وفحوصات حدود صريحة قبل كل قراءة.

## توقّع النتيجة

لماذا يُفضَّل **`RingBuf`** على `PerfEventArray` لنقل أحداث كشف الاختراق (مثل تنبيهات `execve`) من النواة إلى فضاء المستخدم في Linux الحديثة (`>= 5.8`)؟

```rust
// محاكاة سعة مخزن حلقي (Ring Buffer) مشترك بين النواة وفضاء المستخدم:
// عند الامتلاء يُسقَط الحدث بأمان مع عدّاد أحداث مفقودة دون تعطيل النواة أبدًا!
fn try_push_event(buf: &mut Vec<u32>, cap: usize, pid: u32, dropped: &mut u32) {
    if buf.len() < cap { buf.push(pid); } else { *dropped += 1; }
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

اكتب دالة حراسة تمهيدية مستقلة (Pre-Filter Guard) تعمل قبل تحليل طبقتَي L3/L4 باسم `xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction` وفق سياسة الإغلاق الآمن (**Fail-Closed**) ودون أي `panic!`:
- تُسقط أي إطار فارغ أو مبتور أقصر من ترويسة Ethernet القياسية (`pkt.len() < 14`)، أو يتجاوز طوله `max_len` (حماية من الحزم الضخمة غير الطبيعية).
- تُسقط إطارات البث الكامل على Ethernet حيث تساوي جميع بايتات عنوان الوجهة MAC الستة `ff:ff:ff:ff:ff:ff` (`pkt.get(..6) == Some(&[0xFF; 6][..])`)، ولا تُسقط إطارًا يبدأ بـ `0xFF` وحده دون اكتمال البايتات الستة.
- تُعيد `XdpAction::Pass` لما عدا ذلك. اختبر الإطار الفارغ والمبتور والبث الكامل وغير البث البادئ بـ `0xFF` والإطار الضخم في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpAction { Pass, Drop }

const ETH_HLEN: usize = 14;

fn xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction {
    // الإغلاق الآمن (Fail-Closed): إسقاط الإطارات الفارغة أو المبتورة (< 14B) أو الضخمة (> max_len)
    if pkt.len() < ETH_HLEN || pkt.len() > max_len {
        return XdpAction::Drop;
    }
    // فحص جميع بايتات عنوان الوجهة MAC الستة لمطابقة البث الكامل ff:ff:ff:ff:ff:ff
    if pkt.get(..6) == Some(&[0xFF; 6][..]) {
        return XdpAction::Drop;
    }
    XdpAction::Pass
}

fn main() {
    // 1) إطار فارغ أو مبتور (< 14 بايت) -> Fail-Closed (Drop)
    assert_eq!(xdp_allow_or_drop(&[], 1500), XdpAction::Drop);
    assert_eq!(xdp_allow_or_drop(&[0x00; 13], 1500), XdpAction::Drop);

    // 2) بث Ethernet كامل (ff:ff:ff:ff:ff:ff) -> Drop
    let mut bcast = [0u8; 64];
    bcast[..6].copy_from_slice(&[0xFF; 6]);
    assert_eq!(xdp_allow_or_drop(&bcast, 1500), XdpAction::Drop);

    // 3) إطار غير بث يبدأ بـ 0xFF فقط -> Pass
    let mut non_bcast = [0u8; 64];
    non_bcast[0] = 0xFF;
    non_bcast[1] = 0x01;
    assert_eq!(xdp_allow_or_drop(&non_bcast, 1500), XdpAction::Pass);

    // 4) إطار يتجاوز max_len -> Drop، وإطار قياسي صالح -> Pass
    assert_eq!(xdp_allow_or_drop(&[0x00; 2000], 1500), XdpAction::Drop);
    assert_eq!(xdp_allow_or_drop(&[0x00; 64], 1500), XdpAction::Pass);
    println!("xdp_allow_or_drop verified"); // xdp_allow_or_drop verified
}
```

</details>

---

- استخدم **eBPF + `aya`** في `#![no_std]` لتنفيذ جدران الحماية السلكية (**XDP** قبل `sk_buff` و **TC**) وتتبع النظام وكشف/منع الاختراق (**Tracepoints / `BPF_LSM`**) مع **BTF / CO-RE** للعمل عبر إصدارات Linux بلا ترويسات نواة.
- احترم قيود **مدقّق eBPF**: 11 سجلًا (`r10` للقراءة فقط)، مكدس ≤ 512 بايت، إثبات حدود صريح (`ptr + len <= data_end`) يراعي تتبّع أصل المؤشرات، وحلقات محدودة (أو `bpf_loop` و Tail Calls) بلا `panic!`.
- اختر الخريطة المناسبة (**`RingBuf`** للأحداث المرتّبة، **`PerCpuArray`** للعدّادات بلا أقفال، **`LpmTrie`** لقوائم CIDR)، وفعّل **`unprivileged_bpf_disabled=1`** مع عزل عملية التحميل صاحبة `CAP_BPF`.

**المصادر:** [Aya Book (`aya-rs.dev`)](https://aya-rs.dev/book/)، [`docs.rs/aya`](https://docs.rs/aya/)، [`docs.rs/aya-ebpf`](https://docs.rs/aya-ebpf/)، [Linux Kernel eBPF, Verifier, BTF/CO-RE & XDP Documentation](https://docs.kernel.org/bpf/index.html)، [BPF Performance Tools (Brendan Gregg)](https://www.brendangregg.com/bpf-performance-tools-book.html) | **السابق:** [10.3 استدعاءات النظام (Syscalls) وعزل العمليات (Sandboxing)](03-syscalls-and-sandboxing.md) | **التالي:** [11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](../level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md) | **الدليل:** [دليل المستوى](./README.md)
