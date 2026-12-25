# 10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)

تتيح تقنية **eBPF** تشغيل برامج مصغّرة تُدقَّق ساكنًا عبر **مدقّق eBPF (Verifier)** ثم تُترجَم إلى شفرة آلة أصلية (JIT) **داخل نواة Linux نفسها (Ring 0)** بسرعة سلكية (Wire-Speed) دون تعديل شفرة النواة أو المخاطرة بتحميل وحدات نواة غير آمنة (`LKM`).

تُستخدم هذه البرامج لفحص حزم الشبكة وإسقاط هجمات DDoS قبل تخصيص بنى النواة (**XDP/TC**)، وتتبع استدعاءات النظام (**Tracepoints/Kprobes**)، وفرض سياسات أمنية نشطة (**`BPF_LSM`**)؛ وتمنحك مكتبة **`aya`** كتابة كود النواة وفضاء المستخدم معًا بـ **Rust النقية** دون حاجة لمترجم C أو `libbpf`.

**خريطة الدرس:** نبدأ بالنموذج الذهني لمدقّق **eBPF** ونبني مرشّح `XDP` متدرّجًا (`VLAN` ثم `IPv4`/`IPv6` والمنافذ)، ثم ننتقل لبنية الآلة الافتراضية للمدقّق وأوضاع `XDP` وخرائط `Maps` و`BTF/CO-RE` قبل كتابة برنامج `aya-ebpf` في النواة ومحمّل `aya`، ونختم بـ `Tracepoints`/`BPF_LSM` وتحدٍ عملي.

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

يلخّص المخطط التالي إزاحات البايتات التي يتتبّعها المرشّح طبقةً بعد طبقة بين `ctx.data()` و`ctx.data_end()` قبل اتخاذ قرار التمرير أو الإسقاط:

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
const ETH_P_QINQ1: u16 = 0x9100;  // Legacy QinQ
const ETH_P_IPV6: u16 = 0x86DD;

fn read_be_u16(pkt: &[u8], off: usize) -> Option<u16> {
    let b = pkt.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}
fn is_vlan_tpid(et: u16) -> bool { matches!(et, ETH_P_8021Q | ETH_P_8021AD | ETH_P_QINQ1) }

fn peel_vlan_headers(pkt: &[u8]) -> Option<(u16, usize)> {
    if pkt.len() < ETH_HLEN { return None; }
    let (mut ethertype, mut offset) = (read_be_u16(pkt, 12)?, ETH_HLEN);
    for _ in 0..MAX_VLAN_TAGS {
        if !is_vlan_tpid(ethertype) { break; }
        let next = offset.checked_add(VLAN_TAG_LEN).filter(|&n| n <= pkt.len())?;
        ethertype = read_be_u16(pkt, offset.checked_add(2)?)?;
        offset = next;
    }
    (!is_vlan_tpid(ethertype)).then_some((ethertype, offset))
}

let mut qinq = [0u8; 26];
qinq[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
qinq[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
qinq[20..22].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
assert_eq!(peel_vlan_headers(&qinq), Some((ETH_P_IPV6, 22)));
assert_eq!(peel_vlan_headers(&qinq[..10]), None); // مبتور -> Fail-Closed

let mut triple = [0u8; 30];
for off in [12, 16, 20] { triple[off..off + 2].copy_from_slice(&ETH_P_8021Q.to_be_bytes()); }
triple[24..26].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
assert_eq!(peel_vlan_headers(&triple), None); // 3 وسوم VLAN -> مرفوض بـ None
println!("bounded VLAN/QinQ peeling verified");
// bounded VLAN/QinQ peeling verified
```

### 2) حدود الطبقة الثالثة (`L3`) والقائمة البيضاء للبروتوكولات (`xdp_guard_udp_amp`)

طول إطار `Ethernet` المستلَم من بطاقة الشبكة (`pkt.len()`) **لا يساوي دائمًا** طول حزمة `IP` الفعلية؛ فالمعيار يفرض حدًا أدنى قدره `60` بايت للإطار فيُلحِق حشوًا صفريًا (Padding) في نهايته. إن قرأ مرشّح `XDP` منافذ `TCP`/`UDP` اعتمادًا على `pkt.len()` وحده دون التحقق من `IPv4 total_length` أو `IPv6 payload_length`، فسيمرّ إطار محشوّ بحمولة صفرية عبر الجدار الناري!

**ثلاث ثوابت تحمي المسار السريع قبل فحص أي منفذ:**

- **تقييد الشريحة بطول `L3` المعلن:** في `IPv4` نتحقّق أن `total_length >= IHL * 4` وأن `offset + total_length <= pkt.len()`، وفي `IPv6` أن `offset + 40 + payload_length <= pkt.len()`، ثم نقصّ شريحة الحزمة على تلك الحدود حصريًا.
- **قائمة بيضاء مغلقة لـ `EtherType` وبروتوكولات `L4` (`Fail-Closed`):** نقبل فقط `IPv4` و `IPv6` و `ARP` (`0x0806` بشرط اكتمال `ARP_MIN_HLEN = 28` بايت) ونُسقِط أي `EtherType` مجهول (`0x8847` MPLS أو `0x8864` PPPoE). وداخل `IP` نمرّر `ICMP = 1` فوق `IPv4` و `ICMPv6 = 58` فوق `IPv6` (بشرط `ICMP_MIN_HLEN = 4` بايت) فقط لغير `TCP`/`UDP`، ونُسقِط الأنفاق (`4`/`41`/`47`) وامتدادات `RFC 7045` (`135`/`139`/`140`) و `ESP`/`AH` والشظايا غير الأولية (`& 0x1FFF` و `& 0xFFF8`).
- **اكتمال ترويسة `L4` وفحص الشظية الأولية:** يُلزم كل من `xdp_guard_udp_amp` وبرنامج `aya-ebpf` والعقد المحصَّن في `#![no_std]` وجود `UDP_MIN_HLEN = 8` بايت لترويسة `UDP` و `TCP_MIN_HLEN = 20` بايت لترويسة `TCP` (و`ICMP_MIN_HLEN = 4` بايت لـ `ICMP`/`ICMPv6`) داخل شريحة `L3` المقيّدة؛ وعند تفعيل علم مزيدٍ من الشظايا (`MF = 1`) على شظية أولية (`frag_offset = 0`)، يجب أن يكون طول حمولة الشظية مضاعفًا موجبًا لـ `8` بايت وفق `RFC 791` و `RFC 8200 §4.5`.

#### 2أ) تقييد شريحة `IPv4` بطول `L3` المعلن (`total_length`) لمنع قراءة حشو Ethernet

قبل دمج القواعد في المرشّح الكامل، لاحظ كيف نقيّد شريحة `IPv4` بـ `total_length` بلا `panic!` حتى لا تتسرّب بايتات حشو Ethernet الصفرية إلى محلّل الطبقة الرابعة:

```rust
let mut ip = [0u8; 46];
ip[0] = 0x45; // IPv4 مع IHL=5 (20B)
ip[3] = 20;   // total_length = 20 (حشو Ethernet اللاحق يُستبعد)
let ihl_len = ((ip[0] & 0x0F) as usize) * 4;
let tot_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
let l4_slice = (tot_len >= ihl_len).then(|| ip.get(ihl_len..tot_len)).flatten();
assert_eq!(l4_slice, Some(&[][..]));
```

#### 2ب) السير المحدود عبر ترويسات امتداد `IPv6` (`walk_ipv6_exts` بسقف `4` ترويسات)

في `IPv6` قد تسبق ترويسة `UDP`/`TCP` سلسلةُ ترويسات امتداد (`Hop-by-Hop = 0`، `Routing = 43`، `DestOpts = 60`، `Fragment = 44`).

حتى يثبت مدقّق eBPF التوقّف ساكنًا بلا ثغرات تهريب، نضع سقفًا ثابتًا (`MAX_IPV6_EXT_HEADERS = 4`)، ونفرض **RFC 8200 §4.1** (`Hop-by-Hop` عند `ext_idx == 0` فقط) و **RFC 8200 §4.4** (رفض أي ترويسة توجيه غير معروفة تحمل `segments_left > 0` بما يشمل RH0 في `RFC 5095`) و **RFC 8200 §4.5** (رفض الشظايا غير الأولية، والتحقّق في الشظية الأولية ذات `M = 1` أن طول الحمولة المتبقية مضاعف موجب لـ `8` بايت) مع إسقاط `ESP`/`AH`.

تُظهر الدالة التالية هذا السير المحدود على شريحة `IPv6` المقيّدة مسبقًا بـ `payload_length`:

```rust
const MAX_IPV6_EXT_HEADERS: usize = 4;
const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_ESP: u8 = 50;
const IPPROTO_AH: u8 = 51;
const IPPROTO_DSTOPTS: u8 = 60;

fn walk_ipv6_exts(ip_pkt: &[u8], mut cur: usize, mut nh: u8) -> Option<(u8, usize)> {
    for ext_idx in 0..MAX_IPV6_EXT_HEADERS {
        match nh {
            IPPROTO_HOPOPTS if ext_idx != 0 => return None, // RFC 8200 §4.1
            IPPROTO_ROUTING => {
                let p = ip_pkt.get(cur..cur.checked_add(4)?)?;
                if p[3] > 0 { return None; } // RFC 8200 §4.4 (segments_left > 0)
                let len = usize::from(p[1]).checked_add(1)?.checked_mul(8)?;
                (cur, nh) = (cur.checked_add(len).filter(|&n| n <= ip_pkt.len())?, p[0]);
            }
            IPPROTO_HOPOPTS | IPPROTO_DSTOPTS => {
                let p = ip_pkt.get(cur..cur.checked_add(2)?)?;
                let len = usize::from(p[1]).checked_add(1)?.checked_mul(8)?;
                (cur, nh) = (cur.checked_add(len).filter(|&n| n <= ip_pkt.len())?, p[0]);
            }
            IPPROTO_FRAGMENT => {
                let next = cur.checked_add(8)?;
                let f = ip_pkt.get(cur..next)?;
                let (field, rem) = (u16::from_be_bytes([f[2], f[3]]), ip_pkt.len() - next);
                if (field & 0xFFF8) != 0 || ((field & 1) != 0 && (rem == 0 || !rem.is_multiple_of(8))) {
                    return None;
                }
                (nh, cur) = (f[0], next);
            }
            IPPROTO_ESP | IPPROTO_AH => return None,
            _ => return Some((nh, cur)),
        }
    }
    (!matches!(nh, IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPTS | IPPROTO_ESP | IPPROTO_AH))
        .then_some((nh, cur))
}
let (mut v6, mut rt) = ([0u8; 56], [0u8; 56]);
v6[40] = IPPROTO_UDP;
(rt[40], rt[42], rt[43]) = (IPPROTO_UDP, 2, 1); // routing_type غير معروف + segments_left > 0
assert_eq!(walk_ipv6_exts(&v6, 40, IPPROTO_HOPOPTS), Some((IPPROTO_UDP, 48)));
assert_eq!(walk_ipv6_exts(&rt, 40, IPPROTO_ROUTING), None);
```

#### 2ج) تفكيك الطبقة الثالثة (`parse_ipv4` و `parse_ipv6`)

بدل حشر تحليل الطبقات الثلاث في دالة واحدة طويلة، نفصل أولًا محلّلي الطبقة الثالثة لإغلاق ثلاث ثغرات شائعة قبل الوصول إلى `L4`:

- **إسقاط حشو Ethernet الصفري:** تقصّ `parse_ipv4` الشريحة على `off..off + total_length`، وتقصّ `parse_ipv6` الشريحة على `off..off + 40 + payload_length`.
- **إغلاق التجزئة غير الأولية ومضاعفات `8` بايت:** ترفض `parse_ipv4` الشظايا غير الأولية (`(& 0x1FFF) != 0`) وتشترط في الشظية الأولية ذات `MF = 1` (`0x2000`) أن يكون طول الحمولة مضاعفًا موجبًا لـ `8` بايت؛ وبالمثل ترفض `parse_ipv6` الشظايا غير الأولية (`(& 0xFFF8) != 0`) والشظايا الأولية ذات `M = 1` (`0x0001`) التي لا تقبل حمولةً موجبة من مضاعفات `8` بايت.
- **تطبيق قيود امتدادات `IPv6`:** ترفض `parse_ipv6` ترويسات `ESP`/`AH` وأي ترويسة توجيه غير معروفة تحمل `segments_left > 0` (`RFC 8200 §4.4`) و`Hop-by-Hop` في غير الموضع الأول (`ext_idx != 0`).

نبدأ بمحلّل `parse_ipv4` الذي يثبت `version == 4` و`ihl >= 5` وقواعد الشظايا ثم يقصّ الشريحة على `off..off + total_length`:

```rust
fn parse_ipv4(pkt: &[u8], off: usize) -> Option<(&[u8], u8, usize)> {
    let h = pkt.get(off..off.checked_add(20)?)?;
    let (ver, ihl) = (h[0] >> 4, (h[0] & 0x0F) as usize);
    let frag = u16::from_be_bytes([h[6], h[7]]);
    if ver != 4 || ihl < 5 || (frag & 0x1FFF) != 0 { return None; }
    let hlen = ihl.checked_mul(4)?;
    let tot = usize::from(u16::from_be_bytes([h[2], h[3]]));
    let payload = tot.checked_sub(hlen)?;
    if (frag & 0x2000) != 0 && (payload == 0 || !payload.is_multiple_of(8)) { return None; }
    Some((pkt.get(off..off.checked_add(tot)?)?, h[9], hlen))
}

let mut v4 = [0u8; 42];
(v4[14], v4[17], v4[23]) = (0x45, 28, 17);
assert_eq!(parse_ipv4(&v4, 14).map(|(s, p, l4)| (s.len(), p, l4)), Some((28, 17, 20)));
```

وبالمقابل، يقصّ `parse_ipv6` الشريحة على `40 + payload_length` ثم يسير عبر ترويسات الامتداد المسموحة بحلقة من 4 تكرارات لإغلاق ترويسات التوجيه ذات `segments_left > 0` (`RFC 8200 §4.4`) و`ESP`/`AH` والشظايا المخالفة:

```rust
fn parse_ipv6(pkt: &[u8], off: usize) -> Option<(&[u8], u8, usize)> {
    let h = pkt.get(off..off.checked_add(40)?)?;
    if (h[0] >> 4) != 6 { return None; }
    let plen = usize::from(u16::from_be_bytes([h[4], h[5]]));
    let ip = pkt.get(off..off.checked_add(40)?.checked_add(plen)?)?;
    let (mut cur, mut nh) = (40usize, h[6]);
    for idx in 0..4 {
        match nh {
            0 if idx != 0 => return None,
            43 => {
                let p = ip.get(cur..cur.checked_add(4)?)?;
                if p[3] > 0 { return None; } // RFC 8200 §4.4
                let len = usize::from(p[1]).checked_add(1)?.checked_mul(8)?;
                (cur, nh) = (cur.checked_add(len).filter(|&n| n <= ip.len())?, p[0]);
            }
            0 | 60 => {
                let p = ip.get(cur..cur.checked_add(2)?)?;
                let len = usize::from(p[1]).checked_add(1)?.checked_mul(8)?;
                (cur, nh) = (cur.checked_add(len).filter(|&n| n <= ip.len())?, p[0]);
            }
            44 => {
                let next = cur.checked_add(8)?;
                let f = ip.get(cur..next)?;
                let field = u16::from_be_bytes([f[2], f[3]]);
                let rem = ip.len() - next;
                if (field & 0xFFF8) != 0 || ((field & 0x0001) != 0 && (rem == 0 || !rem.is_multiple_of(8))) {
                    return None;
                }
                (nh, cur) = (f[0], next);
            }
            50 | 51 => return None,
            _ => return Some((ip, nh, cur)),
        }
    }
    (!matches!(nh, 0 | 43 | 44 | 50 | 51 | 60)).then_some((ip, nh, cur))
}

let mut v6 = [0u8; 62];
(v6[14], v6[19], v6[20]) = (6 << 4, 8, 17);
assert_eq!(parse_ipv6(&v6, 14).map(|(s, p, l4)| (s.len(), p, l4)), Some((48, 17, 40)));
```

#### 2د) قرار `check_l4` ومرشّح `xdp_guard_udp_amp` بقائمة `EtherType` مغلقة (`ARP_MIN_HLEN = 28`)

الآن نركّب قرار الطبقة الرابعة (`check_l4`) مع تقشير `VLAN` ومحلّلَي `parse_ipv4` و `parse_ipv6` في نقطة الدخول الموحّدة **`xdp_guard_udp_amp`**:

- **تقشير `VLAN`/`QinQ` حتى وسمَين:** يدعم `strip_vlan_tags` معرّفات `0x8100` و `0x88A8` و `0x9100` ويُسقِط التكديس الزائد (`> 2`).
- **قائمة `EtherType` مغلقة (`Fail-Closed`):** نمرّر `ETH_P_ARP = 0x0806` فقط عند اكتمال `ARP_MIN_HLEN = 28` بايت، ونوجّه `IPv4` إلى `parse_ipv4` و`IPv6` إلى `parse_ipv6`، ونُسقِط أي `EtherType` مجهول (`0x8847` MPLS أو `0x8864` PPPoE).
- **اكتمال ترويسات `L4`:** نُلزم `UDP` بـ `UDP_MIN_HLEN = 8` بايت مع حظر منافذ التضخيم `[19, 11211]`، و`TCP` بـ `TCP_MIN_HLEN = 20` بايت، و`ICMP`/`ICMPv6` بـ `ICMP_MIN_HLEN = 4` بايت.

نبدأ بدالة `check_l4` التي تتحقّق من اكتمال ترويسة `UDP`/`TCP`/`ICMP` داخل شريحة `L3` المقيّدة وتُسقِط منافذ التضخيم `[19, 11211]` وكل بروتوكول غير مدرج:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpVerdict { Pass, Drop }
const BLOCKED_UDP_AMP_PORTS: [u16; 2] = [19, 11211];
const TCP_MIN_HLEN: usize = 20;
const UDP_MIN_HLEN: usize = 8;

fn check_l4(ip: &[u8], proto: u8, l4_off: usize, allowed_icmp: u8) -> XdpVerdict {
    match proto {
        17 => {
            let ok = l4_off.checked_add(UDP_MIN_HLEN).is_some_and(|e| e <= ip.len());
            let dst = ok.then(|| ip.get(l4_off + 2..l4_off + 4)).flatten()
                .map(|b| u16::from_be_bytes([b[0], b[1]]));
            if dst.is_some_and(|p| !BLOCKED_UDP_AMP_PORTS.contains(&p)) {
                XdpVerdict::Pass
            } else {
                XdpVerdict::Drop
            }
        }
        6 if l4_off.checked_add(TCP_MIN_HLEN).is_some_and(|e| e <= ip.len()) => XdpVerdict::Pass,
        p if p == allowed_icmp && l4_off.checked_add(4).is_some_and(|e| e <= ip.len()) => XdpVerdict::Pass,
        _ => XdpVerdict::Drop,
    }
}

let mut udp_memcache = [0u8; 28];
udp_memcache[22..24].copy_from_slice(&11211u16.to_be_bytes());
assert_eq!(check_l4(&udp_memcache, 17, 20, 1), XdpVerdict::Drop);
assert_eq!(check_l4(&[0u8; 40], 6, 20, 1), XdpVerdict::Pass);
assert_eq!(check_l4(&[0u8; 28], 47, 20, 1), XdpVerdict::Drop); // GRE tunnel -> Drop
```

ثم نجمع المراحل الأربع (`strip_vlan_tags` ثم `parse_ipv4`/`parse_ipv6` ثم `check_l4`) داخل **`xdp_guard_udp_amp`** للتحقّق من المسار الكامل من إطار `Ethernet` حتى قرار التمرير أو الإسقاط:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdpVerdict { Pass, Drop }
fn read_be_u16(p: &[u8], o: usize) -> Option<u16> { p.get(o..o.checked_add(2)?).map(|b| u16::from_be_bytes([b[0], b[1]])) }
fn strip_vlan_tags(pkt: &[u8]) -> Option<(u16, usize)> {
    let (mut et, mut off) = (read_be_u16(pkt, 12)?, 14usize);
    for _ in 0..2 {
        if !matches!(et, 0x8100 | 0x88A8 | 0x9100) { break; }
        (et, off) = (read_be_u16(pkt, off + 2)?, off.checked_add(4).filter(|&n| n <= pkt.len())?);
    }
    (!matches!(et, 0x8100 | 0x88A8 | 0x9100)).then_some((et, off))
}
fn parse_ipv4(pkt: &[u8], off: usize) -> Option<(&[u8], u8, usize)> {
    let h = pkt.get(off..off.checked_add(20)?)?;
    let (ihl, frag, tot) = ((h[0] & 0x0F) as usize, u16::from_be_bytes([h[6], h[7]]), usize::from(u16::from_be_bytes([h[2], h[3]])));
    if (h[0] >> 4) != 4 || ihl < 5 || (frag & 0x1FFF) != 0 { return None; }
    let pay = tot.checked_sub(ihl * 4)?;
    if (frag & 0x2000) != 0 && (pay == 0 || !pay.is_multiple_of(8)) { return None; }
    Some((pkt.get(off..off.checked_add(tot)?)?, h[9], ihl * 4))
}
fn parse_ipv6(pkt: &[u8], off: usize) -> Option<(&[u8], u8, usize)> {
    let h = pkt.get(off..off.checked_add(40)?)?;
    let end = ((h[0] >> 4) == 6).then(|| off.checked_add(40)?.checked_add(usize::from(u16::from_be_bytes([h[4], h[5]])))).flatten()?;
    Some((pkt.get(off..end)?, h[6], 40))
}
fn check_l4(ip: &[u8], proto: u8, l4: usize, icmp: u8) -> XdpVerdict {
    let ok = |min: usize| l4.checked_add(min).is_some_and(|e| e <= ip.len());
    if (proto == 17 && ok(8) && read_be_u16(ip, l4 + 2).is_some_and(|p| ![19, 11211].contains(&p)))
        || (proto == 6 && ok(20)) || (proto == icmp && ok(4)) { XdpVerdict::Pass } else { XdpVerdict::Drop }
}
fn xdp_guard_udp_amp(pkt: &[u8]) -> XdpVerdict {
    let Some((et, off)) = strip_vlan_tags(pkt) else { return XdpVerdict::Drop; };
    match et {
        0x0806 if off.checked_add(28).is_some_and(|e| e <= pkt.len()) => XdpVerdict::Pass,
        0x0800 => parse_ipv4(pkt, off).map_or(XdpVerdict::Drop, |(ip, p, l4)| check_l4(ip, p, l4, 1)),
        0x86DD => parse_ipv6(pkt, off).map_or(XdpVerdict::Drop, |(ip, p, l4)| check_l4(ip, p, l4, 58)),
        _ => XdpVerdict::Drop,
    }
}
let (mut arp, mut v4, mut v6) = ([0u8; 42], [0u8; 42], [0u8; 62]);
(arp[12], arp[13], v4[12], v4[14], v4[17], v4[23], v4[36], v4[37]) = (0x08, 0x06, 0x08, 0x45, 28, 17, 0x2B, 0xCB);
(v6[12], v6[13], v6[14], v6[19], v6[20]) = (0x86, 0xDD, 6 << 4, 8, 17);
let res = (xdp_guard_udp_amp(&arp), xdp_guard_udp_amp(&v4), xdp_guard_udp_amp(&v6));
assert_eq!(res, (XdpVerdict::Pass, XdpVerdict::Drop, XdpVerdict::Pass));
println!("hardened xdp_guard_udp_amp verified");
// hardened xdp_guard_udp_amp verified
```

**ملخّص السياسة الإنتاجية وتوحيد العقد الأمني:**

- **تقييد `L2`/`L3` وقائمة `EtherType`:** تقييد الشريحة بـ `total_length`/`payload_length` يُسقِط إطارات الحشو الصفري، وقائمة `EtherType` المغلقة (`ARP_MIN_HLEN = 28`، `0x8100`/`0x88A8`/`0x9100`) تُسقِط `MPLS`/`PPPoE` و`ARP` المبتور.
- **قائمة `L4` والامتدادات والشظايا:** تفرض القائمة (`TCP_MIN_HLEN = 20` و `UDP_MIN_HLEN = 8` و `ICMP_MIN_HLEN = 4`) إسقاط الأنفاق (`4`/`41`/`47`) و`RFC 7045` (`135`/`139`/`140`) و`ESP`/`AH`، وتُغلق `parse_ipv4` و `parse_ipv6` فحص مضاعفات `8` بايت للشظايا الأولية و`RFC 8200 §4.4` (`segments_left > 0`) و`Hop-by-Hop` في غير الموضع الأول (`RFC 8200 §4.1`).
- **النسخة المرجعية في `#![no_std]`:** افحص `parse_xdp_packet` و `xdp_filter_packet` مع `ARP_MIN_HLEN` و `MAX_IPV6_EXT_HEADERS` في [`examples/level-10-nostd/src/xdp.rs`](../examples/level-10-nostd/src/xdp.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.
- **مختبر البداية (`Starter Lab`):** طبّق `xdp_filter_packet` وفق العقد نفسه دون `panic!` في [`ex-10-nostd-mmio` (`xdp.rs`)](../exercises/ex-10-nostd-mmio/src/xdp.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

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
| **`RingBuf`** (Linux `>= 5.8`) | مخزن حلقي واحد مشترك عبر جميع الأنوية بترتيب صارم ودون نسخ مزدوج؛ **يشترط `with_byte_size` قوة للعدد 2 ومضاعفًا لحجم صفحة النظام** (`4096` على x86؛ حتى `16384` أو `65536` على ARM64 (16KiB / 64KiB)) | **الخيار الأول** لتدفق أحداث EDR/IDS وسجلات الشبكة إلى فضاء المستخدم |
| **`PerfEventArray`** | مخزن منفصل لكل نواة (أقدم؛ قد تصل الأحداث بترتيب مختلف بين الأنوية) | الأنظمة ذات الأنوية القديمة (`< 5.8`) فقط |
| **`PerCpuArray`** | نسخة مستقلة لكل نواة — **بلا أقفال وبلا تنازع خطوط الكاش (No False Sharing)** | عدّادات الحزم (DDoS Metrics) ومخازن العمل المؤقتة لتجاوز حدّ 512B للمكدس |
| **`HashMap`** | جدول تجزئة ديناميكي (مفتاح ← قيمة) | تتبع الاتصالات، قيود المعدل (Rate Limiting)، وسياسات لكل PID |
| **`LpmTrie`** | شجرة مطابقة أطول بادئة (**Longest Prefix Match**) | قوائم حظر/سماح شبكات **CIDR** (مثل `192.0.2.0/24` أو `2001:db8::/32`) |

### كيف تحلّ **BTF** و **CO-RE** معضلة اختلاف إصدارات النواة؟

تتغيّر إزاحات الحقول داخل هياكل النواة الداخلية (مثل `task_struct` أو `sk_buff`) من إصدار Linux إلى آخر، وربما بين توزيعتين على نفس الإصدار بسبب خيارات بناء مختلفة. قديمًا كان لا بد من شحن مترجم `clang` وترويسات النواة (`kernel-headers`) على كل خادم إنتاجي لإعادة الترجمة محليًا!
- **BTF (BPF Type Format):** صيغة مضغوطة لبيانات الأنواع تدمجها النواة الحديثة في `/sys/kernel/btf/vmlinux` تصف بدقة تخطيط كل `struct` وإزاحة كل حقل.
- **CO-RE (Compile Once – Run Everywhere):** عند تحميل برنامج eBPF المترجَم مسبقًا، تقارن مكتبة التحميل (`aya` في فضاء المستخدم) الإزاحات المسجّلة وقت البناء ببيانات BTF الحية للنواة المستهدفة، ثم **تُعيد ترقيع إزاحات الحقول تلقائيًا** في تعليمات البايت كود قبل تسليمها للمدقّق — فتعمل نفس الثنائية المحمولة عبر إصدارات Linux المختلفة بصفر تبعيات بناء على الخادم الإنتاجي!

## التطبيق الإنتاجي بـ `aya`: برنامج النواة ومحمّل فضاء المستخدم

الآن وقد اتضحت قواعد تتبّع `PTR_TO_PACKET` وأوضاع `XDP` وخرائط `HashMap`/`RingBuf` وترقيع **CO-RE**، ننتقل لكتابة برنامج النواة الحقيقي بـ **`aya-ebpf`** ومحمّل فضاء المستخدم بـ **`aya`**.

### برنامج **XDP** حقيقي في النواة باستخدام **`aya-ebpf`** مع `#[panic_handler]`

في بيئة `#![no_std]` لهدف **`bpfel-unknown-none`**، يُلزم مترجم Rust بتعريف **`#[panic_handler]`** داخل الحزمة التنفيذية — لكن **مدقّق eBPF في نواة Linux يرفض تحميل أي برنامج يظل فيه مسار قابل للوصول إلى `panic`** لأن `loop {}` يخالف إثبات التوقّف الساكن واستدعاءات التنسيق غير موجودة في جدول دوال eBPF المساعدة.

**كيف نطبّق نفس التحصين داخل النواة مع إرضاء مدقّق eBPF؟**

- **إثبات حدود الحزمة على سجل واحد (`ptr_at`):** نضبط `panic = "abort"` ونحرس `offset` ضمن `MAX_FRAME_OFFSET = 14 + 0xFFFF` (`0x1000D` ليقبل إطارات `IPv4` صالحة بأقصى طول `ip_end = 14 + 65535`) و`len <= 0xFFFF`، ثم نشتق المؤشّر مرة واحدة (`let ptr = start + offset;`) ونفحص `ptr + len > end` على **نفس** سجل `PTR_TO_PACKET` حتى لا يفقد المدقّق تتبّع السجل.
- **قائمة `EtherType` مغلقة وحدود `L3`/`L4` في النواة:** نسمح بـ `ARP` (`0x0806`) فقط عند إثبات `28` بايت كاملة عبر `ptr_at::<[u8; 28]>(&ctx, 14)?`، ونثبت في `IPv4` وجود `ip_end = 14 + total_len` داخل الحزمة، ثم نلزم `ICMP` بـ `4` بايت (`ptr_at::<[u8; 4]>`) و`TCP` بـ `20` بايت (`ptr_at::<[u8; 20]>`) و`UDP` بـ `8` بايت (`ptr_at::<[u8; 8]>`) داخل `ip_end`، ونُسقِط كل ما سواها بسياسة `Fail-Closed`.
- **حذف مسار `panic` وسمات `aya-ebpf`:** بغياب الفهرسة غير المفحوصة و `unwrap()`، يحذف محسّن LLVM معالج الـ `panic` بالكامل (DCE)، وتضع **`#[map]`** الخرائط (`HashMap`/`RingBuf`) في مقطع `.maps` وتولّد **`#[xdp]`** نقطة الدخول في مقطع `"xdp"` بينما يثبّت **`#[repr(C)]`** تخطيط `DropEvent`.

#### أ) الخرائط (`#[map]`) ونقطة الدخول (`#[xdp]`) وإثبات الحدود على سجل واحد (`ptr_at`)

في القسم الأول من برنامج النواة نعرّف هيكل الحدث `#[repr(C)] DropEvent` وخريطتَي `BLOCKED_PORTS` و`DROP_EVENTS`، ثم نكتب `ptr_at` التي تفحص `ptr + len > end` على نفس سجل `PTR_TO_PACKET` مع `#[panic_handler]` يحذفه LLVM عند غياب مسارات الـ panic:

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة]
#![no_std]
#![no_main]

use aya_ebpf::{bindings::xdp_action, macros::{map, xdp}, maps::{HashMap, RingBuf}, programs::XdpContext};

#[repr(C)]
pub struct DropEvent {
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
}

#[map]
static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);

#[map]
// يشترط BPF_MAP_TYPE_RINGBUF حجمًا قوة للعدد 2 ومضاعفًا لحجم صفحة النظام (4096B على x86؛ و16KiB أو 64KiB على ARM64)
static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    try_xdp_firewall(ctx).unwrap_or(xdp_action::XDP_DROP) // Fail-Closed عند البتر أو الأنفاق
}

const MAX_FRAME_OFFSET: usize = 14 + 0xFFFF; // 0x1000D: يسمح بإطار IPv4 بأقصى طول (14 + 65535)

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let (start, end, len) = (ctx.data(), ctx.data_end(), core::mem::size_of::<T>());
    if offset > MAX_FRAME_OFFSET || len > 0xFFFF { return Err(()); }
    let ptr = start + offset;
    if ptr + len > end { return Err(()); }
    Ok(ptr as *const T)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }
```

#### ب) قائمة `EtherType` المغلقة وتحليل ترويسة `IPv4` داخل النواة

المرحلة التالية داخل `try_xdp_firewall` تفحص `EtherType` (`ARP` بـ `28B` أو `IPv4`) وتتحقّق من الإصدار و`IHL` والشظايا غير الأولية، ثم تثبت لمدقّق النواة أن `ip_end = 14 + total_len` يقع داخل الحزمة:

- نعيد `Err(Ok(XDP_PASS))` للخروج المبكّر الآمن لحزم `ARP` الصالحة بعد إثبات `28` بايت كاملة، ونعيد `Err(Err(()))` للإسقاط الحتمي (`Fail-Closed`) عند أي نوع غير مدرَج أو شظية مقطوعة.
- يضمن التحقّق المزدوج `total_len >= ipv4_hlen` و`ptr_at::<[u8; 0]>(ctx, ip_end)` أن كل قراءة لاحقة في الطبقة الرابعة تبقى داخل حدود الحزمة الفعلية.

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة]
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
    if version != 4 || ihl < 5 || (u16::from_be_bytes([ipv4[6], ipv4[7]]) & 0x1FFF) != 0 {
        return Err(Err(()));
    }
    let ipv4_hlen = ihl.checked_mul(4).ok_or(Err(()))?;
    let total_len = usize::from(u16::from_be_bytes([ipv4[2], ipv4[3]]));
    if total_len < ipv4_hlen { return Err(Err(())); }
    let ip_end = 14usize.checked_add(total_len).ok_or(Err(()))?;
    let l4_off = 14usize.checked_add(ipv4_hlen).ok_or(Err(()))?;
    ptr_at::<[u8; 0]>(ctx, ip_end).map_err(Err)?;
    Ok((ipv4[9], l4_off, ip_end))
}
```

#### ج) فحص الطبقة الرابعة (`ICMP`/`TCP`/`UDP`) وتسجيل الإسقاط في `RingBuf`

أخيرًا نستخرج `dst_port` بعد إثبات اكتمال ترويسة `L4` داخل `ip_end`، ونستعلم من `BLOCKED_PORTS.get_ptr(&dst_port)`؛ وعند التطابق نحجز سجلًا في `DROP_EVENTS` ونُسقِط الحزمة بـ `XDP_DROP`:

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة]
#[inline(always)]
fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let (proto, l4_off, ip_end) = match parse_l2_l3(&ctx) {
        Ok(parsed) => parsed,
        Err(early) => return early,
    };
    let dst_port = match proto {
        1 => {
            if l4_off.checked_add(4).ok_or(())? > ip_end { return Err(()); }
            ptr_at::<[u8; 4]>(&ctx, l4_off)?;
            return Ok(xdp_action::XDP_PASS);
        }
        6 => {
            if l4_off.checked_add(20).ok_or(())? > ip_end { return Err(()); }
            // SAFETY: أثبتت `ptr_at` أن كامل ترويسة TCP (20B) داخل الحزمة ومحاذاة `[u8; 20]` تساوي 1.
            let tcp = unsafe { &*ptr_at::<[u8; 20]>(&ctx, l4_off)? };
            u16::from_be_bytes([tcp[2], tcp[3]])
        }
        17 => {
            if l4_off.checked_add(8).ok_or(())? > ip_end { return Err(()); }
            // SAFETY: أثبتت `ptr_at` أن كامل ترويسة UDP (8B) داخل الحزمة ومحاذاة `[u8; 8]` تساوي 1.
            let udp = unsafe { &*ptr_at::<[u8; 8]>(&ctx, l4_off)? };
            u16::from_be_bytes([udp[2], udp[3]])
        }
        _ => return Err(()), // Fail-Closed: رفض الأنفاق (4/41/47) وIPsec (50/51)
    };
    if BLOCKED_PORTS.get_ptr(&dst_port).is_some() {
        if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {
            entry.write(DropEvent { dst_port, proto, _pad: 0 });
            entry.submit(0);
        }
        return Ok(xdp_action::XDP_DROP);
    }
    Ok(xdp_action::XDP_PASS)
}
```

### محمّل فضاء المستخدم الإنتاجي باستخدام **`aya`** (التحميل، الربط، الخرائط، والإيقاف الآمن)

**نقطة فحص على برنامج النواة (`aya-ebpf`) قبل كتابة المحمّل:**
- **إثبات حدود الحزمة على سجل واحد (`ptr_at`):** فحص `offset <= 14 + 0xFFFF` (`0x1000D`) ثم اشتقاق `ptr = start + offset` ومقارنة `ptr + len > end` على نفس سجل `PTR_TO_PACKET` يحفظ تتبّع مدقّق النواة بلا `panic!` ولا يُسقِط إطارات `IPv4` القصوى.
- **قراءة آمنة لخرائط النواة (`get_ptr` و`RingBuf`):** `BLOCKED_PORTS.get_ptr(&dst_port)` تعيد مؤشّرًا خامًا يتجنّب سباقات الترادف، وحجز `RingBuf` بحجم قوة للعدد 2 ينقل أحداث الإسقاط لفضاء المستخدم بلا نسخ متكرر.
- **دور فضاء المستخدم (`Userspace Loader`) وماكرو التضمين:** برنامج النواة وحده ملف كائن `ELF` خامل لا يعمل إلا بعد أن يحمّله `aya` (من قرص عبر `Ebpf::load_file` أو مضمّنًا في الثنائية بمحاذاة 32 بايت عبر **`aya::include_bytes_aligned!`**)، ثم يطبّق ترقيعات **CO-RE** ويربط `XdpFlags::DRV_MODE` ويراقب `RingBuf` غير متزامنًا عبر `AsyncFd` و`tokio::select!`.

#### أ) تحميل كائن `ELF` وربط `XdpFlags::DRV_MODE` وتحديث خريطة `BLOCKED_PORTS`

في المرحلة الأولى من المحمّل، نقرأ ملف كائن `ELF` (أو نضمّنه عبر `aya::include_bytes_aligned!`) ونربط البرنامج بوضع السائق الأصلي (`XdpFlags::DRV_MODE` لمنع التراجع الصامت إلى `SKB`) ثم نُدرج المنافذ المحظورة ديناميكيًا في `BLOCKED_PORTS`:

```rust,ignore
// [خارجي: يتطلب Linux + حزمة aya في فضاء المستخدم]
use aya::{maps::HashMap, programs::{Xdp, XdpFlags}, Ebpf};

fn attach_and_configure(iface: &str) -> Result<Ebpf, Box<dyn std::error::Error>> {
    // في الإنتاج المدمج: Ebpf::load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp-fw")))?
    let mut ebpf = Ebpf::load_file("/usr/lib/ebpf/xdp-fw.o")?;
    let program: &mut Xdp = ebpf
        .program_mut("xdp_firewall")
        .ok_or("program xdp_firewall not found")?
        .try_into()?;
    program.load()?;
    // فرض Native/Driver XDP صراحةً دون تراجع صامت إلى SKB_MODE
    program.attach(iface, XdpFlags::DRV_MODE)?;

    let mut blocked: HashMap<_, u16, u8> =
        HashMap::try_from(ebpf.map_mut("BLOCKED_PORTS").ok_or("map not found")?)?;
    blocked.insert(23u16, 1u8, 0)?;
    blocked.insert(2323u16, 1u8, 0)?;
    Ok(ebpf)
}
```

#### ب) قراءة أحداث `RingBuf` غير المتزامنة عبر `AsyncFd` والإيقاف الآمن بـ `RAII`

بعد الربط، نُغلّف خريطة `DROP_EVENTS` داخل `tokio::io::unix::AsyncFd` للاستماع غير المتزامن حتى وصول إشارة `Ctrl+C`؛ وعند خروج الدالة يُسقِط `Drop` كائن `Ebpf` فيفكّ ربط `XDP` من بطاقة الشبكة تلقائيًا:

```rust,ignore
// [خارجي: يتطلب Linux + حزم aya و tokio في فضاء المستخدم]
use aya::{maps::RingBuf, Ebpf};
use tokio::io::unix::AsyncFd;

#[repr(C)]
#[derive(Clone, Copy)]
struct DropEvent { dst_port: u16, proto: u8, _pad: u8 }

async fn watch_drop_events(ebpf: &mut Ebpf, iface: &str) -> Result<(), Box<dyn std::error::Error>> {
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

- **أقل صلاحية (`Least Privilege`) لمحمّل `aya`:** لا تشغّل المحمّل كمستخدم `root` كامل؛ امنح الوحدة الخدمية (مثل `systemd`) القدرتَين **`CAP_BPF`** (لتحميل برامج وخرائط eBPF) و **`CAP_NET_ADMIN`** (لربط `XDP`/`TC` بواجهة الشبكة) فقط عبر `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN`، أو افصل عملية التحميل التي تثبّت الخرائط في `/sys/fs/bpf` وتنهي عملها عن عملية المستهلِك غير المميزة التي تقرأ `RingBuf` فقط!
- **فكّ الربط الحتمي بـ `RAII`:** عند وصول `Ctrl+C` وخروج الحلقة، يُسقِط `Drop` كائن `Ebpf` فيفكّ ربط برنامج `XDP` من بطاقة الشبكة تلقائيًا دون ترك مرشّح يتيم في النواة.

### خطأ قريب (Near-Miss)

استبدال مقارنة `ptr + len > end` على سجل `PTR_TO_PACKET` نفسه بطرح مؤشّرَين (`end - start`) يحوّل طول الحزمة إلى عدد قياسي منفصل (`SCALAR_VALUE`) فيرفض مدقّق eBPF القراءة اللاحقة رغم نجاح ترجمة LLVM:

```rust,ignore
// [خارجي: يتطلب هدف bpfel-unknown-none + حزمة aya-ebpf في النواة]
// ❌ يترجم بنجاح على LLVM لكن مدقّق eBPF يرفضه: `invalid access to packet, R1 off=12 size=2`
#[inline(always)]
fn broken_ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let (start, end, len) = (ctx.data(), ctx.data_end(), core::mem::size_of::<T>());
    let pkt_len = end.saturating_sub(start); // يتحوّل إلى SCALAR_VALUE منفصل عن `start`!
    if offset + len > pkt_len { return Err(()); }
    Ok((start + offset) as *const T) // لم يُقارَن `start + offset + len` مباشرة بـ `PTR_TO_PACKET_END`
}
```

**لماذا يفشل في النواة رغم نجاح الترجمة؟** لأن طرح `end - start` يُنتج سجلًا قياسيًا (`SCALAR_VALUE`) لا يربطه مدقّق eBPF بنطاق `PTR_TO_PACKET`؛ فيظل المدى الآمن لـ `start` يساوي `0` عند القراءة، ويرفض المدقّق تحميل البرنامج فورًا. الإصلاح هو فحص `let ptr = start + offset; if ptr + len > end` على **نفس السجل** كما في `ptr_at` أعلاه!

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
    // توفر `EbpfContext` تغليفًا آمنًا لـ `bpf_get_current_pid_tgid()`: `tgid()` = PID و`pid()` = TID
    if let Some(mut entry) = EXEC_EVENTS.reserve::<ExecEvent>(0) {
        entry.write(ExecEvent {
            pid: ctx.tgid(),
            tid: ctx.pid(),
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

اكتب دالة حراسة تمهيدية مستقلة (Pre-Filter Guard) تعمل قبل تحليل طبقتَي L3/L4 باسم `xdp_allow_or_drop(pkt: &[u8], max_len: usize) -> XdpAction` وفق سياسة الإغلاق الآمن (**Fail-Closed**) ودون أي `panic!`:
- تُسقط أي إطار فارغ أو مبتور أقصر من ترويسة Ethernet القياسية (`pkt.len() < 14`)، أو يتجاوز طوله `max_len` (حماية من الحزم الضخمة غير الطبيعية).
- تُسقط إطارات البث الكامل على Ethernet حيث تساوي جميع بايتات عنوان الوجهة MAC الستة `ff:ff:ff:ff:ff:ff` (`pkt.get(..6) == Some(&[0xFF; 6][..])`)، ولا تُسقط إطارًا يبدأ بـ `0xFF` وحده دون اكتمال البايتات الستة.
- تُعيد `XdpAction::Pass` لما عدا ذلك. اختبر الإطار الفارغ والمبتور والبث الكامل وغير البث البادئ بـ `0xFF` والإطار الضخم باختبار مصغّر.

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
println!("xdp_allow_or_drop verified");
// xdp_allow_or_drop verified
```

</details>

---

- استخدم **eBPF + `aya`** في `#![no_std]` لتنفيذ جدران الحماية السلكية (**XDP** قبل `sk_buff` و **TC**) وتتبع النظام وكشف/منع الاختراق (**Tracepoints / `BPF_LSM`**) مع **BTF / CO-RE** للعمل عبر إصدارات Linux بلا ترويسات نواة.
- احترم قيود **مدقّق eBPF**: 11 سجلًا (`r10` للقراءة فقط)، مكدس ≤ 512 بايت، إثبات حدود صريح (`ptr + len <= data_end`) يراعي تتبّع أصل المؤشرات، وحلقات محدودة (أو `bpf_loop` و Tail Calls) بلا `panic!`.
- اختر الخريطة المناسبة (**`RingBuf`** للأحداث المرتّبة، **`PerCpuArray`** للعدّادات بلا أقفال، **`LpmTrie`** لقوائم CIDR)، وفعّل **`unprivileged_bpf_disabled=1`** مع عزل عملية التحميل صاحبة `CAP_BPF`.

**المصادر:** [Aya Book (`aya-rs.dev`)](https://aya-rs.dev/book/)، [`docs.rs/aya`](https://docs.rs/aya/)، [`docs.rs/aya-ebpf`](https://docs.rs/aya-ebpf/)، [Linux Kernel eBPF, Verifier, BTF/CO-RE & XDP Documentation](https://docs.kernel.org/bpf/index.html)، [BPF Performance Tools (Brendan Gregg)](https://www.brendangregg.com/bpf-performance-tools-book.html) | **السابق:** [10.3 استدعاءات النظام (Syscalls) وعزل العمليات (Sandboxing)](03-syscalls-and-sandboxing.md) | **التالي:** [11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](../level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md) | **الدليل:** [دليل المستوى](./README.md)
