# 20.1 العنونة وطبقة الربط وترجمة العناوين (`IP`, `CIDR`, `ARP`/`NDP`, `ICMP`/`PMTUD`, `DHCP`, `NAT`/`CGNAT`)

قبل أن يصل أي طلب عبر **بروتوكول نقل النص الفائق (`HTTP`)** أو مصافحة أمان طبقة النقل (`TLS`) إلى خادمك، تعبر كل حزمة سلسلة قرارات حتمية: تصنيف عنوان الوجهة عبر **بروتوكول الإنترنت (`IP`)**، وإيجاد العنوان الفيزيائي للقفزة التالية، واكتشاف أكبر حجم حزمة يمرّ دون تقطيع، ومشاركة عنوان عام واحد بين آلاف المشتركين.

**خريطة الدرس:** خادم فحص بادئات `CIDR` عبر مقبس محلي ← توجيه البادئات (`CIDR`) لـ `IPv4/IPv6` ← تحليل العناوين (ARP) واكتشاف الجيران (NDP) ← رسائل التحكم (ICMP/ICMPv6) واكتشاف وحدة النقل القصوى (PMTUD) ← التهيئة التلقائية (DHCP/SLAAC) ← ترجمة العناوين (NAT) وترجمة المنافذ ومزوّد الخدمة (CGNAT) ← مثال عملي وخطأ شائع ← توقّع النتيجة وتحدي ← ملحق التحصين الإنتاجي.

## البوابة الأولى: خدمة تصنيف بادئة `CIDR` عبر مقبس محلي

عندما تمرّ ملايين الحزم في الثانية عبر موجّه أو بوابة حافة، يحتاج قرار التوجيه إلى فحص سريع وحتمي: هل يقع عنوان **بروتوكول الإنترنت الإصدار الرابع (`IPv4`)** الوارد في الطلب داخل نطاق توثيق محجوز (`198.51.100.0/24` وفق `RFC 5737`) أم خارجه؟

تخيّل قناع البادئة كشباك مثقوب يوضع فوق رقم بريدي ليُظهر خانات المدينة والحي فقط ويخفي رقم الشقة. غير أن الشباك البريدي يعمل على خانات عشرية، بينما يعمل قناع الشبكة على **البتّات الثنائية** مباشرةً (من `0` إلى `32` بتًا في `IPv4`).

لنبنِ الآن تبادل طلب واستجابة حقيقيًا فوق **بروتوكول حزم البيانات الخفيف (`UDP`)** باستخدام مقبس `UdpSocket` على عنوان الاسترجاع المحلي `127.0.0.1:0` (حيث يختار نظام التشغيل منفذًا مؤقتًا متاحًا بلا أي اتصال خارجي). يرسل العميل العنوان `"198.51.100.42"`، فيحوّله الخادم إلى `Ipv4Addr` ويطبّق قناع `/24` بتعليمات ثنائية ثم يعيد النتيجة عبر الشبكة:

```rust
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::thread;

fn in_ipv4_prefix(candidate: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool {
    let shift = 32u32.saturating_sub(u32::from(prefix_len));
    let mask = if prefix_len == 0 { 0 } else { !0u32 << shift };
    (u32::from(candidate) & mask) == (u32::from(network) & mask)
}

fn main() -> io::Result<()> {
    let doc_net = Ipv4Addr::new(198, 51, 100, 0);
    let server_socket = UdpSocket::bind("127.0.0.1:0")?;
    let server_addr = server_socket.local_addr()?;

    let server_handle = thread::spawn(move || -> io::Result<()> {
        let mut request_buf = [0u8; 64];
        let (request_len, peer_addr) = server_socket.recv_from(&mut request_buf)?;
        let raw_ip = std::str::from_utf8(&request_buf[..request_len]).unwrap_or("");
        let reply = match raw_ip.trim().parse::<Ipv4Addr>() {
            Ok(host) => {
                let in_test_net = in_ipv4_prefix(host, doc_net, 24);
                format!("host={host} doc_net={in_test_net}")
            }
            Err(_) => String::from("error=invalid_ipv4"),
        };
        server_socket.send_to(reply.as_bytes(), peer_addr)?;
        Ok(())
    });

    let client_socket = UdpSocket::bind("127.0.0.1:0")?;
    client_socket.send_to(b"198.51.100.42", server_addr)?;
    let mut reply_buf = [0u8; 64];
    let (reply_len, _) = client_socket.recv_from(&mut reply_buf)?;
    let reply_text = std::str::from_utf8(&reply_buf[..reply_len]).unwrap_or("");
    println!("{reply_text}");
    // host=198.51.100.42 doc_net=true

    server_handle
        .join()
        .map_err(|_| io::Error::other("udp server thread panicked"))??;
    Ok(())
}
```

**لماذا نحسب البادئة على `u32` بعد التحقق من العنوان الوارد؟**
يستلم الخادم حزمة `UDP` خامًا، فيتحقق أولًا من صلاحية العنوان عبر `parse::<Ipv4Addr>()` بدل افتراض سلامة المدخلات، ثم يحوّل العنوانين إلى `u32` ويقارن البتّات الأربع والعشرين العليا بقناع `!0u32 << (32 - 24)` بصفر تخصيص على الكومة؛ كما يمنع فرع `prefix_len == 0` ذعر الإزاحة عند فحص المسار الافتراضي `/0`.

---

## 1. العنونة ومطابقة `CIDR` في `IPv4` و`IPv6`

في **التوجيه بين النطاقات بلا فئات (`CIDR`)**، قد يستقبل الموجّه طول بادئة غير صالح (`prefix > 32`) أو البادئة الافتراضية `/0`؛ فإن حسب `32 - prefix` مباشرةً وقع في طفح سفلي (`underflow`) أو ذعر إزاحة (`shift overflow`).

يمكن تصوّر عنوان `IP` مع طول البادئة كرمز بريدي هرمي يضيق تدريجيًا من الدولة إلى المدينة فالحي، بحيث تعني بادئة `/0` «كل العناوين في العالم». لكن هذا التصوّر لا يكشف صرامة الحدود الثنائية: في `IPv4` يمتد طول البادئة من `0` إلى `32` بتًا فقط ويجب رفض أي قيمة فوق `32` قبل الحساب، بينما يمتد الطول في **بروتوكول الإنترنت الإصدار السادس (`IPv6`)** إلى `128` بتًا مع فصل صريح للنطاقات مثل الرابط المحلي (`fe80::/10`) والعالمي (`2000::/3`):

```rust
fn ipv4_prefix_address_count(prefix_len: u8) -> Option<u64> {
    if prefix_len > 32 {
        return None;
    }
    let host_bits = 32 - u32::from(prefix_len);
    Some(1u64 << host_bits)
}

fn ipv4_usable_host_count(prefix_len: u8) -> Option<u64> {
    let total_addresses = ipv4_prefix_address_count(prefix_len)?;
    match prefix_len {
        32 => Some(1),
        31 => Some(2), // RFC 3021: روابط نقطة-إلى-نقطة بلا عنوان بث
        _ => Some(total_addresses - 2),
    }
}

let slash_24_total = ipv4_prefix_address_count(24);
let slash_24_hosts = ipv4_usable_host_count(24);
let slash_0_total = ipv4_prefix_address_count(0);
let invalid = ipv4_prefix_address_count(33);
println!(
    "total={:?} usable={:?} slash_0={:?} invalid={:?}",
    slash_24_total, slash_24_hosts, slash_0_total, invalid
);
// total=Some(256) usable=Some(254) slash_0=Some(4294967296) invalid=None
```

**لماذا نفرّق بين إجمالي العناوين والمضيفين القابلين للتخصيص؟**
في شبكة `/24` يبلغ إجمالي العناوين `256` (`2^8`)، لكن عنوان الشبكة (`.0`) وعنوان البث (`.255`) محجوزان، فلا يبقى للتخصيص سوى **`254` مضيفًا** (مع استثناء `/31` لروابط نقطة-إلى-نقطة وفق `RFC 3021` و`/32` لمضيف مفرد).

كما يمنع فحص `prefix_len > 32` الطفح السفلي (`underflow`)، ويمنع حساب `1u64 << host_bits` في `u64` فيضان الإزاحة عند `/0` حيث يساوي `host_bits` القيمة `32` (`2^32` عنوانًا)؛ والقاعدة نفسها تحكم بناء قناع `u32` بحراسة `/0` صراحةً بقناع صفري (`0`).

---

## 2. اكتشاف الجيران: `ARP` في `IPv4` و`NDP` في `IPv6`

معرفة عنوان `IP` للقفزة التالية لا تكفي وحدها لإرسال إطار إيثرنت؛ فبطاقة الشبكة تحتاج إلى **عنوان التحكم في الوصول للوسائط (`MAC`)** المكوّن من 6 بايتات (وهو عنوان فيزيائي للبطاقة لا علاقة له برمز مصادقة الرسالة التشفيري) مع حماية جدول الجيران من انتحال البوابة.

يشبه هذا الاكتشاف مناداة زميل في قاعة اجتماعات لمعرفة مقعده، فيرفع يده فتسجّل رقم مقعده مؤقتًا بدل مناداته في كل مرة. لكن في القاعة تميّز صوت زميلك، أما في **بروتوكول تحليل العناوين (`ARP`)** و**بروتوكول اكتشاف الجيران (`NDP`)** فلا توجد مصادقة افتراضية؛ لذا يستطيع مهاجم على الشبكة المحلية بثّ ردّ مزوّر ما لم تُثبّت البوابة أو يُفعّل **الفحص الديناميكي لـ `ARP` (`DAI`)**:

```rust
use std::collections::HashMap;
use std::net::Ipv4Addr;

let mut neighbor_cache: HashMap<Ipv4Addr, ([u8; 6], bool)> = HashMap::new();
let gateway_ip = Ipv4Addr::new(192, 0, 2, 1);
neighbor_cache.insert(gateway_ip, ([0x00, 0x11, 0x22, 0x33, 0x44, 0x55], true));
let forged_mac = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01];
let spoof_rejected = matches!(
    neighbor_cache.get(&gateway_ip),
    Some((pinned_mac, true)) if *pinned_mac != forged_mac
);
println!("gateway_spoof_rejected={spoof_rejected}");
// gateway_spoof_rejected=true
```

**لماذا يمنع التثبيت إفساد جدول الجيران؟**
لأن `ARP` يفتقر للمصادقة، يكفي وسم مدخل البوابة بعلم التثبيت (`true`) لرفض أي إعلان يحمل عنوانًا فيزيائيًا مختلفًا (`forged_mac`) عن `pinned_mac` دون الكتابة فوقه.

ويضيف التنفيذ المرجعي في [`examples/level-20-network-edge/src/ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs) مدة بقاء وسقف سعة صارمًا عبر `BoundedTtlStore` ([`ttl-store`](../examples/ttl-store/)) لمنع استنزاف الذاكرة عند فيضان إعلانات الجيران.

---

## 3. رسائل التحكم `ICMP`/`ICMPv6` واكتشاف `PMTUD`

إذا أرسل الخادم حزمًا بحجم `1500` بايت عبر رابط سعته `1400` بايت وحجب جدار الحماية رسائل **بروتوكول رسائل التحكم للإنترنت (`ICMP` و`ICMPv6`)**، اختفت الحزم الكبيرة في «ثقب أسود» يُعطّل **اكتشاف أقصى وحدة نقل للمسار (`PMTUD`)**.

تخيّل شاحنة تعبر طريقًا فيه جسر منخفض؛ إذا أُزيلت لافتة الارتفاع توقفت الشاحنات الكبيرة بلا تفسير بينما تعبر السيارات الصغيرة بسلام.

والقاعدة أشد صرامة في `IPv6` حيث يُمنع تقطيع الحزم في الموجّهات الوسيطة نهائيًا (`RFC 8200`)؛ لذا تُعدّ رسالة `ICMPv6 Packet Too Big` (`Type 2, Code 0`) مع حد أدنى إلزامي لـ **أقصى وحدة نقل (`MTU`)** قدره `1280` بايتًا (و`68` بايتًا في `IPv4` عبر `Type 3, Code 4`) شرطًا أساسيًا لتقليص الحزم بأمان دون قبول قيم خبيثة شديدة الصغر:

```rust
fn effective_v6_path_mtu(hop_mtus: &[u32]) -> Option<u32> {
    let min_mtu = hop_mtus.iter().copied().min()?;
    (min_mtu >= 1_280).then_some(min_mtu)
}

let ok = effective_v6_path_mtu(&[1_500, 1_420, 1_280]);
let too_small = effective_v6_path_mtu(&[1_500, 900]);
println!("ok={ok:?} too_small={too_small:?}");
// ok=Some(1280) too_small=None
```

**لماذا نفرض حدًا أدنى صارمًا لاكتشاف `MTU`؟**
أضيق رابط على المسار (`min_mtu`) يحدّد سعة المسار كله، لكن قبول إعلان يقل عن `1280` بايتًا يخرق `RFC 8200` ويفتح باب هجمات تقليص `MTU` الخبيثة التي تُضعف الإنتاجية؛ لذا يُعيد الفحص `None` فور هبوط أي قفزة دون الحد المعياري.

---

## 4. التهيئة التلقائية للعناوين (`DHCP`، `DHCPv6`، و`SLAAC`)

عندما تتصل آلاف الأجهزة الجديدة بشبكة واحدة، كيف يحصل كل جهاز على عنوان `IP` وبوابة افتراضية دون تعارض يدوي، ومتى يجب تجديد العنوان قبل انتهاء صلاحيته؟

يعمل **بروتوكول تهيئة المضيف الديناميكي (`DHCP`)** كمكتب فندق يمنح كل نزيل غرفة بعقد إيجار مؤقت (`Lease`) يُجدَّد عند منتصف المدة قبل أن تُمنح الغرفة لغيره.

غير أن هذا النموذج المركزي لا يغطّي الصورة كلها في `IPv6`؛ فبينما يعتمد `IPv4` على خادم `DHCP` مركزي، يستطيع جهاز `IPv6` توليد عنوانه ذاتيًا بلا حالة عبر **التهيئة التلقائية عديمة الحالة (`SLAAC`)** استنادًا إلى إعلانات الموجّه (`RA`)، أو طلب عنوان مُدار عبر **`DHCPv6`** عندما تحتاج الشبكة تسجيلًا مركزيًا:

```rust
fn lease_needs_renewal(elapsed_secs: u32, lease_secs: u32) -> bool {
    let t1_threshold = lease_secs / 2;
    elapsed_secs >= t1_threshold
}

println!(
    "early={} halfway={}",
    lease_needs_renewal(1_200, 3_600),
    lease_needs_renewal(1_800, 3_600)
);
// early=false halfway=true
```

**لماذا يبدأ التجديد عند نصف مدة الإيجار، ولماذا نختم عقد الإيجار؟**
انطلاق مؤقت التجديد الأول (`T1`) عند `lease_secs / 2` يمنح العميل هامشًا زمنيًا واسعًا لتجديد العقد قبل انتهائه، ما يمنع سحب العنوان فجأة عند انقطاع مؤقت للخادم.

ولحماية عقود التخصيص من التزوير وتفادي المسح الخطي في التطبيق المرجعي ([`examples/level-20-network-edge/src/ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs))، تُخفى حقول `DhcpLease` خلف دوال قراءة فقط مع منع `Clone` ويستهلك `DhcpLeaseTable::release` المقبض بالملكية.

وفي الملف المرجعي نفسه ([`ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs))، يقسّم `DhcpLeaseTable` الموارد حسب عائلة العنوان إلى طابورَي عناوين متاحة (`free_v4` و`free_v6`) ومخزنَي عقود (`leases_v4` و`leases_v6`) من نوع `BoundedTtlStore`؛ فيتحقق البحث بزمن `O(1)` ويعود العنوان المنتهي إلى مسبح عائلته عبر `prune_expired_with` دون تداخل بين `IPv4` و`IPv6`.

---

## 5. ترجمة العناوين (`NAT`، `PAT`، `CGNAT`، و`EIM`)

مع نفاد عناوين `IPv4` العامة، يواجه كل مزوّد خدمة معضلة يومية: كيف يُشارك عنوانًا عامًا واحدًا بين آلاف المشتركين دون كسر جلسات **بروتوكول حزم البيانات الخفيف (`UDP`)**؟

تؤدي **ترجمة عناوين الشبكة (`NAT`)** و**ترجمة عناوين المنافذ (`PAT`)** دور مقسم هاتف في شركة يربط كل موظف داخلي بتحويلة خارجية فريدة عند الاتصال بالخارج.

لكن التشبيه الهاتفي يضيق عند **ترجمة العناوين على مستوى مزوّد الخدمة (`CGNAT`)** حيث يُخصَّص نطاق مشترك (`100.64.0.0/10` وفق `RFC 6598`) بين المشترك وبوابة المزوّد؛ ووفق `RFC 4787` يحدّد **التعيين المستقل عن نقطة النهاية (`EIM`)** ثبات المنفذ الخارجي للعميل نفسه عبر وجهات مختلفة، وهو شرط حاسم لنجاح **بروتوكول النقل السريع المشفّر فوق UDP (`QUIC`)**:

```rust
use std::collections::HashMap;
use std::net::Ipv4Addr;

let mut eim_bindings: HashMap<(Ipv4Addr, u16), u16> = HashMap::new();
let client_endpoint = (Ipv4Addr::new(100, 64, 1, 9), 51_000);
let first_ext_port = *eim_bindings.entry(client_endpoint).or_insert(40_000);
let second_ext_port = *eim_bindings.entry(client_endpoint).or_insert(40_001);
println!(
    "first={first_ext_port} second={second_ext_port} stable={}",
    first_ext_port == second_ext_port
);
// first=40000 second=40000 stable=true
```

**لماذا يُعدّ ثبات المنفذ الخارجي شرطًا لنجاح `QUIC` خلف `CGNAT`؟**
عندما تُربط نقطة النهاية الداخلية `client_endpoint` بمنفذ خارجي واحد عبر `entry(...).or_insert(...)` بغضّ النظر عن الوجهة، تتلقى الوجهات المختلفة المنفذ الخارجي نفسه (`40000`)؛ وهو ما تحتاجه بروتوكولات `UDP` و`QUIC` للحفاظ على استقرار الجلسات واجتياز `NAT` دون انقطاع متكرر.

---

## مثال عملي

في بوابة `NAT` مزدحمة، تمتلئ الذاكرة بسرعة إن بقيت الجلسات المنتهية عالقة داخل جدول التعيينات؛ لذا تحتاج البوابة إلى تنظيف الجلسات منتهية الصلاحية قبل حساب عدد الجلسات النشطة ومنع تسرب الذاكرة.

تخيّل جدول الجلسات كلوحة حجز مؤقتة في مقهى: كلما انتهت مدة حجز طاولة دون نشاط، أُزيلت البطاقة لإتاحة المكان لزبون جديد. الفرق أن موظف المقهى يراجع الطاولات بعينه كل فترة، بينما تعتمد بوابة `NAT` عالية السرعة على طوابع زمنية رتيبة (`monotonic timestamps`) ومهل خمول مضبوطة بدقة لكل بروتوكول حتى لا تُقطع جلسة نشطة أو تمتلئ الذاكرة بجلسات ميتة:

```rust
fn count_active_sessions(expiries: &[u64], now_secs: u64) -> usize {
    expiries.iter().filter(|&&expiry_secs| expiry_secs > now_secs).count()
}

let session_expiries = [120u64, 45, 300, 60];
let active_count = count_active_sessions(&session_expiries, 60);
println!("active_nat_sessions={active_count}");
// active_nat_sessions=2
```

**لماذا نستخدم مقارنة صارمة (`expiry_secs > now_secs`) ونفصل الجداول في `ttl-store` بدل مسح جدول موحّد؟**
الجلسة التي بلغت لحظة انتهائها (`60`) أو تجاوزتها (`45`) لم تعد صالحة ويجب إسقاطها فورًا كي لا تستهلك فتحات الجدول المحدودة. في المثال المصغّر أعلاه نفحص شريحةً صغيرةً لتوضيح شرط الصلاحية، لكن بوابة `NAT` الإنتاجية لا تمسح الجدول كاملًا عند كل حزمة.

بدلًا من ذلك، يقسّم `NatTable` في [`examples/level-20-network-edge/src/ip_link/nat.rs`](../examples/level-20-network-edge/src/ip_link/nat.rs) الارتباطات الصادرة إلى مخزنَين منفصلَين حسب البروتوكول (`by_internal_tcp` و`by_internal_udp`) من نوع `BoundedTtlStore` مع خريطة `by_external` للمسار الوارد.

وبالمنهج نفسه يفصل `DhcpLeaseTable` في [`examples/level-20-network-edge/src/ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs) العقود والمسبح إلى `leases_v4` و`leases_v6` و`free_v4` و`free_v6` لمنع أي مسح خطي شامل.

بهذا التقسيم تتحقّق عمليات البحث الصادر والوارد بزمن ثابت `O(1)`، ويُفوَّض تقليم السجلات المنتهية وإرجاع المنافذ والعناوين إلى `BoundedTtlStore::prune_expired_with` مع `MonotonicWatermark` بزمن `O(log N)` مطفّأ وبسقف سعة محصور دون كومات انتهاء يدوية.

أما فحص الموعد النهائي قبل تثبيت الساعة الرتيبة فيختلف بدقة حسب الدور: وحده `NeighborCache::upsert_dynamic` في [`ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs) يستدعي `FutureDeadline::after` ليرفض المهلة الصفرية أو فيضان `u64::MAX` بالخطأ `IpLinkError::ClockOverflow`.

بينما تعتمد `DhcpLeaseTable::allocate` في [`ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs) و`NatTable::translate_outbound` في [`nat.rs`](../examples/level-20-network-edge/src/ip_link/nat.rs) على علامات مائية مرحلية (`clock.stage(now_secs).try_deadline(...)`) تمنع تقدّم الساعة عند الفشل، مع تقييد `NatTable` لمهلة الخمول عبر `idle_ttl_secs.max(1)` كي تُضبط القيمة الصفرية على ثانية واحدة بدل رفضها.

### خطأ قريب

إزاحة `u32` بمقدار `32` عند بادئة `/0` يرفضها المترجم أو تُسبّب ذعرًا عند التشغيل:

```rust
// ❌ [runtime] إزاحة u32 بمقدار 32 عند prefix == 0 تسبّب ذعرًا في وضع التطوير
let prefix = std::hint::black_box(0u8);
let _mask = !0u32 << (32 - prefix);
```

**لماذا فشل هذا الكود؟**
عندما يكون `prefix == 0` (المسار الافتراضي `0.0.0.0/0`) يصبح مقدار الإزاحة `32 - 0 = 32` بتًا، وهو مساوٍ لعرض النوع `u32`. في Rust تُعدّ إزاحة عدد بمقدار يساوي عرضه أو يتجاوزه خطأً يطلق ذعرًا فوريًا في وضع التطوير، ويُلتفّ إلى إزاحة بمقدار `0` في وضع الإصدار فينتج قناعًا خاطئًا (`!0u32` بدل `0`) يكسر مطابقة المسار الافتراضي. الحل الصحيح هو معالجة `prefix == 0` صراحةً بقناع `0` أو استخدام `checked_shl`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

تعمل عمليات الأقنعة الثنائية (`CIDR`) وفحص `PMTUD` بزمن ثابت `O(1)` وصفر تخصيص على الكومة.

أما جداول الجيران و`DHCP` (`free_v4`/`free_v6` و`leases_v4`/`leases_v6`) و`NAT` (`by_internal_tcp`/`by_internal_udp`) المبنية فوق `BoundedTtlStore` فتوفّر بحثًا بزمن `O(1)` وتقليمًا بزمن `O(log N)` مطفّأ مع تخصيص كومة محصور عند الإدراج الجديد.

لكن هذه الآليات المحلية تتوقف عن كفايتها وحدها عندما تتغير طوبولوجيا المسار ديناميكيًا عبر الإنترنت؛ عندها تحتاج إلى **بروتوكول البوابة الحدودية (`BGP`)** للتوجيه العالمي في الدرس التالي (`20.2`).

## خطأ شائع

حجب جميع رسائل `ICMP` و`ICMPv6` في جدار الحماية اعتقادًا بأن ذلك «يزيد الأمان»؛ النتيجة الحقيقية هي كسر `PMTUD` وتعطّل مصافحات `TLS` الكبيرة ونقل الملفات، بينما تبقى رسائل `ping` الصغيرة تعمل وتُضلّل التشخيص.

## توقّع النتيجة

تستقبل بوابة شبكة إعلانات `PMTUD` متتالية على مسارَين أحدهما `IPv4` والآخر `IPv6`. ماذا تطبع الشيفرة التالية عند تقييم القيم الأربع؟

```rust
fn clamp_path_mtu(is_ipv6: bool, hop_mtus: &[u32]) -> Option<u32> {
    let floor = if is_ipv6 { 1_280 } else { 68 };
    let bottleneck = hop_mtus.iter().copied().min()?;
    (bottleneck >= floor).then_some(bottleneck)
}

let v4_tight = clamp_path_mtu(false, &[1_500, 576, 68]);
let v4_too_low = clamp_path_mtu(false, &[1_500, 64]);
let v6_exact = clamp_path_mtu(true, &[1_500, 1_420, 1_280]);
let v6_too_low = clamp_path_mtu(true, &[1_500, 1_200]);
println!("v4={v4_tight:?}/{v4_too_low:?} v6={v6_exact:?}/{v6_too_low:?}");
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `v4=Some(68)/None v6=Some(1280)/None`؛ لأن أضيق قفزة (`min`) هي التي تحكم المسار كله.

ويفرض معيار `IPv4` (RFC 791) حدًا أدنى قدره 68 بايتًا (فتُقبل 68 وتُرفض 64)، بينما يفرض `IPv6` (RFC 8200) حدًا أدنى إلزاميًا قدره 1280 بايتًا (فتُقبل 1280 وتُرفض 1200 لحماية الاتصال من هجمات تقليص `MTU`).

</details>

## تحدي

طبّق الدوال الخمس في [`exercises/ex-20-network-edge/src/ip_link.rs`](../exercises/ex-20-network-edge/src/ip_link.rs) وأصلح التدريب [`exercises/ex-20-network-edge/drills/01_cgnat_private_pool.rs`](../exercises/ex-20-network-edge/drills/01_cgnat_private_pool.rs) بحيث تجتاز اختبارات `ip_link` و`allocation_budgets` دون أي تخصيص على الكومة.

بعد اجتياز حزمة اختبارات `cargo test` والتحقق من ميزانيات التخصيص الصفرية، قارن حلك بالمرجع الكامل:

- **مفاتيح التوقيع الداخلية في [`lib.rs`](../examples/level-20-network-edge/src/lib.rs):** `Ed25519SigningKey` و`Ed25519VerifyingKey` (بمستوى رؤية داخلي `pub(crate)` داخل الوحدة `mod ed25519`).
- **العنونة واكتشاف الجيران في [`ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs):** `Ipv4Cidr`، `Ipv6Cidr`، `Ipv4Class`، `Ipv6Class`، `MacAddr`، `NeighborCache`، و`NeighborState`.
- **إدارة عقود التهيئة في [`ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs):** عقد `DhcpLease` المختوم (حقول خاصة و`!Clone` وإفراج بالملكية)، `DhcpLeaseTable` المبني فوق `BoundedTtlStore`، و`DhcpMode`.
- **رسائل التحكم في [`ip_link/icmp.rs`](../examples/level-20-network-edge/src/ip_link/icmp.rs):** `IcmpMessage` و`Icmpv6Message`.
- **ترجمة العناوين في [`ip_link/nat.rs`](../examples/level-20-network-edge/src/ip_link/nat.rs):** `FiveTuple`، `NatTable` (بتقليم `BoundedTtlStore::prune_expired_with`)، `TransportProto`، و`NatMode`.

---

## ملحق التحصين الإنتاجي: قائمة تدقيق طبقة الربط والحافة

- **تمرير `ICMP`/`ICMPv6` اللازم لـ `PMTUD`:** اسمح برسائل `Type 3 Code 4` (`IPv4`) و`Type 2 Code 0` (`IPv6`) مع تقييد المعدل وفحص الحد الأدنى (`>= 68` و`>= 1280`).
- **عزل نطاقات تزوير الطلبات من جهة الخادم (`SSRF`):** احجب `127.0.0.0/8` و`169.254.0.0/16` و`RFC 1918` (`10.0.0.0/8`، `172.16.0.0/12`، `192.168.0.0/16`) و`::ffff:0:0/96` و`100.64.0.0/10` و`RFC 6890`، وفوّض الفحص إلى [`authority_primitives::is_safe_ssrf_ip`](../examples/authority-primitives/).
- **حماية المبدّلات المحلية:** فعّل `DAI` و**التحقق من رسائل `DHCP` على المبدّلات (`DHCP Snooping`)** و**حارس إعلانات الموجّه (`RA Guard`)**، وقيّد حجم جدول الجيران لمنع استنزاف الذاكرة.
- **سجلات التدقيق تحت `CGNAT`:** سجّل المنفذ المصدر والطابع الزمني بجانب عنوان `IPv4` العام، وخطّط للتشغيل المزدوج مع `IPv6`.

**المصادر:** [RFC 4632 (CIDR)](https://datatracker.ietf.org/doc/html/rfc4632)، [RFC 8200 (IPv6)](https://datatracker.ietf.org/doc/html/rfc8200)، [RFC 4443 (ICMPv6)](https://datatracker.ietf.org/doc/html/rfc4443)، [RFC 4861 (NDP)](https://datatracker.ietf.org/doc/html/rfc4861)، [RFC 6598 (CGNAT)](https://datatracker.ietf.org/doc/html/rfc6598)، [RFC 4787 (NAT UDP)](https://datatracker.ietf.org/doc/html/rfc4787)، [توثيق `std::net::Ipv4Addr`](https://doc.rust-lang.org/std/net/struct.Ipv4Addr.html) | **السابق:** [12.5 المشروع الختامي ومعمارية الأنظمة](../level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md) | **التالي:** [20.2 التوجيه العالمي، أسماء النطاقات، وحافة الشبكة](02-routing-dns-and-edge.md) | **الدليل:** [دليل المستوى](./README.md)
