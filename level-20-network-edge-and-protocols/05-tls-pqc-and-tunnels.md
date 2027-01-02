# 20.5 أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة (`TLS 1.3`، `PQC`، `WireGuard`، `OpenVPN`، `IPsec`، و`WARP`)

حماية البيانات أثناء العبور لا تتوقف عند تشفير جلسة الويب عبر **أمان طبقة النقل (`TLS 1.3`)**؛ بل تمتد اليوم إلى التحصين ضد الحواسيب الكمّية المستقبلية عبر **التشفير الهجين ما بعد الكمّي (`Hybrid PQC`)**، وإلى تغليف حركة الشبكة بأكملها داخل أنفاق مشفّرة حديثة مثل `WireGuard` و`OpenVPN` و`IPsec` ومعمارية حافة `Cloudflare WARP`.

**خريطة الدرس:** كشف خفض إصدار `TLS 1.3` عبر تبادل `ServerHello` محلي ← مصافحة الجولة الواحدة (`1-RTT`) وقيم منع تحجّر البروتوكول (`GREASE`) ← إشارة اسم الخادم (`SNI`) والاسم البديل (`SAN`) وتفاوض بروتوكول طبقة التطبيق (`ALPN`) ← التشفير الهجين `X25519MLKEM768` ← أنفاق `WireGuard` و`OpenVPN` و`IPsec` و`WARP` ← مقارنة الأنفاق ← مثال عملي وخطأ قريب ← توقّع النتيجة وتحدي وملحق التحصين (وشاهد المصافحة المختوم).

## البوابة الأولى: كشف خفض إصدار `TLS 1.3` (`RFC 8446`) عبر تبادل محلي

أثناء التفاوض الأولي للاتصال المشفّر، يبرز تهديد خفي: ماذا لو حاول مهاجم وسط المصافحة خداع عميل وخادم يدعمان `TLS 1.3` (`0x0304`) للهبوط إلى إصدار أقدم مثل `TLS 1.2` (`0x0303`) أو `TLS 1.1` (`0x0301`)؟

تعمل آلية الحماية كعلامة مائية سرّية يطبعها البنك على أي شيك يُصدر بصيغة قديمة: إذا رأى العميل العلامة المائية عرف فورًا أن شخصًا ما خدعه لقبول الصيغة القديمة ورفض المعاملة.

وعلى مستوى البروتوكول يأمر معيار `RFC 8446` §4.1.3 الخادم الداعم لـ `TLS 1.3` بكتابة حارس خفض إصدار ثابت (`DOWNGRD\x01` لـ `TLS 1.2` أو `DOWNGRD\x00` لـ `TLS 1.1` فأقدم) في آخر 8 بايتات من `ServerHello.random` كلما تفاوض على إصدار أقدم؛ ومع تبادل المفاتيح المؤقت **`ECDHE`** يوقّع الخادم على `ServerHello.random` داخل `ServerKeyExchange` فيعجز الوسيط عن مسح الحارس دون كسر التوقيع.

في البرنامج التالي نحاكي تبادل `ClientHello` و`ServerHello.random` عبر `TcpListener` على `127.0.0.1:0`: يطلب العميل سجلّين من الخادم (أحدهما مخفوض الإصدار يحمل الحارس `DOWNGRD\x01` والآخر نظيف)، ويفحص آخر 8 بايتات عبر الشبكة فور وصولها:

```rust
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

const TLS12_SENTINEL: [u8; 8] = *b"DOWNGRD\x01";

fn is_downgrade_detected(server_random: &[u8; 32]) -> bool {
    server_random[24..32] == TLS12_SENTINEL
}

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let server_addr = listener.local_addr()?;

    let server_handle = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let mut client_hello = [0u8; 4];
        stream.read_exact(&mut client_hello)?;

        let mut downgraded_random = [0x42u8; 32];
        downgraded_random[24..32].copy_from_slice(&TLS12_SENTINEL);
        let clean_random = [0x11u8; 32];
        stream.write_all(&downgraded_random)?;
        stream.write_all(&clean_random)?;
        Ok(())
    });

    let mut client = TcpStream::connect(server_addr)?;
    client.write_all(b"CHLO")?;
    let mut first_random = [0u8; 32];
    let mut second_random = [0u8; 32];
    client.read_exact(&mut first_random)?;
    client.read_exact(&mut second_random)?;

    let forged_blocked = is_downgrade_detected(&first_random);
    let clean_blocked = is_downgrade_detected(&second_random);
    println!("forged_blocked={forged_blocked} clean_blocked={clean_blocked}");
    // forged_blocked=true clean_blocked=false

    server_handle
        .join()
        .map_err(|_| io::Error::other("tls server thread panicked"))??;
    Ok(())
}
```

**لماذا يكشف فحص ذيل `ServerHello.random` هجوم خفض الإصدار؟**
لأن عميلًا يدعم `TLS 1.3` لن يرى الحارس `DOWNGRD\x01` في مصافحة `TLS 1.2` سليمة أمام خادم لا يدعم `TLS 1.3`؛ فظهور الحارس في البايتات `[24..32]` الواردة عبر الشبكة يثبت أن الخادم يدعم `TLS 1.3` وأن وسيطًا حذفها من التفاوض، فيُسقط العميل الاتصال فورًا (`forged_blocked=true`).

في القسم التالي نرى كيف يختار الخادم الإصدار بقائمة سماح تتجاهل قيم الحشو `GREASE`، ثم نستعرض في **ملحق التحصين الإنتاجي** آخر الدرس كيفية ترقية هذا الفحص إلى مقارنة ثابتة الزمن وشاهد مصافحة مختوم (`VerifiedHandshake`) يمنع تجاوز الفحص وقت الترجمة.

---

## 1. من `SSL` المكسور إلى `TLS 1.3`: السرّية الأمامية ومصافحة الجولة الواحدة

عانت إصدارات **طبقة المقابس الآمنة (`SSL`)** و`TLS 1.0–1.1` من خوارزميات ضعيفة ومصافحة بطيئة تستغرق جولتين من **زمن الرحلة ذهابًا وإيابًا (`RTT`)** (`2-RTT`)، كما أتاح تبادل `RSA` الثابت فكّ تشفير جلسات مسجّلة قديمة بمجرد تسريب المفتاح الخاص للخادم.

في المقابل، يعمل `TLS 1.3` كقفل حديث يُغلق بدورة واحدة (`1-RTT`) ويُتلف مفتاح كل جلسة فور انتهائها (**السرّية الأمامية التامة — `Forward Secrecy`** عبر تبادل المفاتيح المؤقت **`ECDHE`**)، فلا ينفع المهاجم سرقة المفتاح الخاص للخادم لاحقًا.

ويتحقق اختصار الجولة الكاملة لأن العميل يُرسل حصة مفتاح `ECDHE` التخمينية داخل `ClientHello` نفسه، مع حصر التشفير في خوارزميات **التشفير المصادَق مع بيانات مرتبطة (`AEAD`)** مثل `AES-GCM` و`ChaCha20-Poly1305` دون أنماط الحشو الهشّة القديمة:

```rust
fn handshake_round_trips(tls_version: u16) -> Option<u8> {
    match tls_version {
        0x0304 => Some(1),
        0x0303 => Some(2),
        _ => None,
    }
}

println!(
    "tls13_rtt={:?} tls12_rtt={:?}",
    handshake_round_trips(0x0304),
    handshake_round_trips(0x0303)
);
// tls13_rtt=Some(1) tls12_rtt=Some(2)
```

**لماذا يختصر `TLS 1.3` جولةً كاملةً مع رفع الأمان؟**
بتقليص الخيارات التشفيرية إلى `ECDHE` و`AEAD` فقط، يستطيع العميل إرسال حصة المفتاح في أول رسالة (`1-RTT`)، فيقلّ زمن بدء الاتصال إلى النصف مقارنة بـ `TLS 1.2` (`2-RTT`)، وتُرفض الإصدارات القديمة غير المدعومة بإرجاع `None`.

### تفاوض الإصدار بقائمة سماح وتجاهل قيم `GREASE` (`RFC 8701`)

عند اختيار الإصدار في امتداد `supported_versions`، يضيف العميل عمدًا قيم حشو عشوائية تُسمّى **`GREASE`** (`RFC 8701` مثل `0xFAFA`) لمنع تصلّب المحلّلات الوسيطة. لذلك يطابق الخادم دائمًا **قائمة سماح صريحة** مرتّبة من الأحدث إلى الأقدم بدل مقارنة `>=`:

```rust
let client_versions = [0xFAFAu16, 0x0304, 0x0303];
let server_allowlist = [0x0304u16, 0x0303];
let negotiated = server_allowlist
    .iter()
    .copied()
    .find(|allowed| client_versions.contains(allowed));
println!("negotiated_tls=0x{:04x}", negotiated.unwrap_or(0));
// negotiated_tls=0x0304
```

**لماذا نطابق قائمة سماح صريحة بدل مقارنة `>=`؟**
لو قارن الخادم `version >= 0x0303` لاختار قيمة `GREASE` (`0xFAFA`) بالخطأ كأنها إصدار أحدث من `TLS 1.3`! التكرار على `server_allowlist` يضمن اختيار أعلى إصدار متوافق فعليًا (`0x0304`) مع رفض `TLS 1.0`/`1.1` قبل إكمال المصافحة.

---

## 2. فصل الأدوار في المصافحة: `SNI` مقابل `SAN` وتفاوض `ALPN`

يخلط كثير من المهندسين بين دور **إشارة اسم الخادم (`SNI`)** في اختيار الشهادة ودور التحقق من اسم المضيف داخل الشهادة نفسها، أو يظنون أن اختيار بروتوكول التطبيق يحتاج طلبًا منفصلًا بعد المصافحة.

لتفريق الأدوار بوضوح، فكّر في `SNI` كرقم الشقة الذي تناديه على البوابة ليخرج إليك الساكن المناسب، بينما يمثّل `SAN` بطاقة الهوية الرسمية التي تتأكد منها بعينيك قبل تسليمه الطرد. وعلى مستوى البروتوكول، تفصل مصافحة `TLS 1.3` بين ثلاث آليات مستقلة الدور تمامًا:
- **`SNI` (`RFC 6066`):** يرسله العميل في `ClientHello` فقط لإخبار الخادم *أيّ شهادة مضيف افتراضي* يعرضها — ولا يُعدّ تحققًا أمنيًا بحد ذاته.
- **التحقق من الشهادة (`SAN` وسلسلة الثقة):** يتحقق العميل محليًا من مطابقة اسم المضيف المطلوب لقيم **الاسم البديل للموضوع (`SAN`)** داخل الشهادة ومن صحة سلسلة الثقة نحو المرجع المصدّق (`CA`).
- **تفاوض بروتوكول التطبيق (`ALPN`):** يختار بروتوكول الطبقة العليا (`h3` أو `h2` أو `http/1.1`) داخل المصافحة نفسها دون جولة إضافية.

```rust
let offered_alpn = ["h3", "h2", "http/1.1"];
let server_alpn = ["h2", "http/1.1"];
let negotiated = server_alpn
    .iter()
    .find(|protocol| offered_alpn.contains(protocol))
    .copied();
println!("alpn={negotiated:?}");
// alpn=Some("h2")
```

**لماذا يُختار `ALPN` داخل المصافحة لا بعدها؟**
اختيار أعلى بروتوكول مشترك وفق تفضيل الخادم (`Some("h2")`) داخل المصافحة يوفّر جولة تفاوض إضافية، كما يُدمج الاختيار في محضر المصافحة الموقّع فيستحيل على وسيط شبكة خفض الاتصال سرًا إلى `http/1.1`.

---

## 3. التشفير الهجين ما بعد الكمّي (`X25519MLKEM768`)

يستطيع خصم اليوم تسجيل حركة `TLS` المشفّرة وتخزينها لفكّها لاحقًا عند نضج الحواسيب الكمّية — وهو تهديد **احصد الآن وفكّ التشفير لاحقًا (`Harvest Now, Decrypt Later — HNDL`)**.

لمواجهة هذا التهديد دون التخلّي عن الأمان الكلاسيكي، يضع التبادل الهجين وثائقك داخل خزنتين متداخلتين بقفلين من مدرستين رياضيتين مختلفتين: حتى لو كُسر أحد القفلين مستقبلًا، يظل الآخر يحمي السر بالكامل. عمليًا يجمع **`X25519MLKEM768`** بين سرّ **تبادل المفاتيح بالمنحنى الإهليلجي (`X25519`)** وسرّ **آلية تغليف المفاتيح الشبكية (`ML-KEM-768`)** وفق المعيار الفيدرالي (**`NIST FIPS 203`**) عبر **دالة اشتقاق مفاتيح (`KDF`)** مفصولة النطاق.

لكن لهذا الأمان كلفةً سلكيةً ملموسة: حصة مفتاح `ML-KEM-768` (`1184` بايتًا بالضبط وفق `FIPS 203`) ترفع حجم `ClientHello` فوق مقطع **بروتوكول التحكم في النقل (`TCP`)** واحد (`1460` بايتًا)، فتُقسّم عبر شريحتين — ما قد يكشف أجهزة فحص قديمة:

```rust
let x25519_share = 32usize;
let mlkem768_share = 1_184usize;
let client_hello_est = 320 + x25519_share + mlkem768_share;
let splits_over_1500_mtu = client_hello_est > 1_460;
println!("client_hello_bytes={client_hello_est} splits={splits_over_1500_mtu}");
// client_hello_bytes=1536 splits=true
```

**لماذا يؤثر حجم `ML-KEM-768` في طبقة النقل؟**
إضافة `1184` بايتًا لـ `ML-KEM-768` مع `32` بايتًا لـ `X25519` تدفع `ClientHello` إلى `1536` بايتًا فتتجاوز مقطع `TCP` القياسي (`1460` بايتًا) وتنقسم إلى شريحتين، وهو سبب تعثّر بعض الجدران النارية القديمة التي تفترض وصول `SNI` في حزمة واحدة.

وفي [`combine_hybrid_pqc_secrets`](../examples/level-20-network-edge/src/tls_pqc_tunnels.rs) ندمج السرّين عبر [`secret-primitives`](../examples/secret-primitives/) مع تصفير المفاتيح الوسطية ورفض أي سر صفري بزمن ثابت.

> **حدود التغطية والربط المتبادل:** يركّز هذا الدرس على دمج `X25519MLKEM768` سلكيًا داخل `TLS 1.3` وتجزئة `ClientHello` وبناء الأنفاق؛ أما التأسيس الرياضي لتهديدات الحوسبة الكمّية وتفاصيل خوارزميات ما بعد الكمّ فيمتلكها [الدرس 9.3: التهديدات الكمّية والتشفير ما بعد الكمّي](../level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md).

---

## 4. أساسيات الأنفاق و`WireGuard` (`Cryptokey Routing`)

عند بناء نفق مشفّر، كيف تنقل حزمة شبكة خاصة بأمان عبر الإنترنت العام دون أن تتجزّأ أو تدخل في **حلقة توجيه (`Routing Loop`)** تُعيد تغليف حزم النفق داخل نفسها؟

تعمل آلية التغليف (`Encapsulation`) كوضع ظرف داخلي (العناوين الخاصة) داخل ظرف خارجي مختوم (عناوين الإنترنت العامة)، ويمنع استثناء عنوان خادم النفق من التغليف وضع الظرف داخل نفسه إلى ما لا نهاية. غير أن الظرف الخارجي يقتطع من **أقصى وحدة نقل (`MTU`)** المتاحة: فعبء `WireGuard` يبلغ `60` بايتًا فوق `IPv4` (لذا يكون `MTU` الداخلي `1440` فوق رابط إيثرنت سعته `1500` بايت) و`80` بايتًا فوق `IPv6` (لذا يعتمد `wg-quick` افتراضيًا **`1420` بايتًا**).

أمّا على خطوط **بروتوكول نقطة لنقطة فوق الإيثرنت (`PPPoE`)** بحد 1492 بايتًا، فيُنقَص `MTU` الداخلي لـ `WireGuard` بمقدار 8 بايتات إضافية ليصبح **1412 بايتًا** فوق `IPv6` أو **1432 بايتًا** فوق `IPv4`. ويتميّز `WireGuard` بمصافحة **بروتوكول المصافحة (`Noise_IKpsk2`)**، وإسقاط الحزم غير المصادَقة بصمت، وجدول **توجيه المفاتيح التشفيرية (`Cryptokey Routing` — `AllowedIPs`)**:

```rust
fn tcp_mss_from_mtu(inner_mtu: u16, ipv6_inner: bool) -> u16 {
    let header = if ipv6_inner { 60 } else { 40 };
    inner_mtu.saturating_sub(header)
}

println!(
    "v4_mss={} v6_mss={} pppoe_v6_mss={}",
    tcp_mss_from_mtu(1_420, false),
    tcp_mss_from_mtu(1_420, true),
    tcp_mss_from_mtu(1_412, true),
);
// v4_mss=1380 v6_mss=1360 pppoe_v6_mss=1352
```

**لماذا نضبط الحد الأقصى لحجم المقطع (`MSS`) على أساس `MTU` الداخلي للنفق؟**
خصم 40 بايتًا (`IPv4+TCP`) أو 60 بايتًا (`IPv6+TCP`) من 1420 يُنتج قيمة `MSS` الآمنة (1380 أو 1360)، وعند العمل فوق خط `PPPoE` ذي `MTU` داخلي 1412 تهبط قيمة `MSS` لـ `IPv6` إلى 1352.

وهو ما يمنع تجزئة الحزم أو سقوطها بصمت عند حجب رسائل **بروتوكول رسائل التحكم في الإنترنت (`ICMP`)** الخاصة باكتشاف **أقصى وحدة نقل للمسار (`PMTU`)**.

وعلى مستوى توجيه الحزم داخل `WireGuard`، فإن مسح قائمة النظراء وجميع بادئات `AllowedIPs` خطيًا لكل حزمة (`O(P * C)`) يبطئ المعالجة كلما زاد عدد النظراء.

بدلًا من ذلك نفهرس البادئات عند البناء داخل **33 سلة حسب طول البادئة (`0..=32`)** مرتّبة تصاعديًا بعنوان الشبكة (على غرار `RoaTable` في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) من الدرس 20.2)، بحيث يبحث الموجّه تنازليًا من `/32` إلى `/0` بالبحث الثنائي ويتوقف عند أول تطابق — لأن أول تطابق مضمون أنه أطول بادئة — بزمن `O(32 * log R)` وبصفر تخصيص:

```rust
fn lpm_bucket_lookup<'a>(buckets: &[&'a [(u32, &'a str)]; 33], target_ip: u32) -> Option<&'a str> {
    for prefix_len in (0u8..=32).rev() {
        let bucket = buckets[usize::from(prefix_len)];
        if bucket.is_empty() {
            continue;
        }
        let mask = (!0u32).checked_shl(32 - u32::from(prefix_len)).unwrap_or(0);
        let masked = target_ip & mask;
        if let Ok(idx) = bucket.binary_search_by_key(&masked, |&(net, _)| net) {
            return Some(bucket[idx].1);
        }
    }
    None
}

let mut buckets: [&[(u32, &str)]; 33] = [&[]; 33];
buckets[16] = &[(0x0A14_0000, "peer-16")];
buckets[24] = &[(0x0A14_0500, "peer-24")];
let host_match = lpm_bucket_lookup(&buckets, 0x0A14_0509);
let wide_match = lpm_bucket_lookup(&buckets, 0x0A14_6301);
println!("host={host_match:?} wide={wide_match:?}");
// host=Some("peer-24") wide=Some("peer-16")
```

**لماذا يختصر البحث التنازلي من `/32` إلى `/0` زمن التوجيه؟**
البحث يبدأ بأكثر البادئات تحديدًا (`/32`) وينزل حتى `/0`؛ فأول سلة ينجح فيها `binary_search_by_key` تعيد النظير الفائز فورًا دون فحص البادئات الأوسع.

ويطبّق [`WireGuardCryptokeyRouter`](../examples/level-20-network-edge/src/tls_pqc_tunnels.rs) هذا الجدول المفهرس المكوّن من 33 سلة (`[Vec<(u32, [u8; 32])>; 33]`) لمطابقة أطول بادئة مع كسر تعادل حتمي وفحص المسار العكسي للنظير (`verify_inbound_source`) بمقارنة ثابتة الزمن عبر `constant_time_eq`.

---

## 5. `OpenVPN` وانهيار `TCP-over-TCP`

يتدهور أداء النفق بشدة عند تشغيل `OpenVPN` فوق `TCP` على شبكة فيها فقدان حزم بسيط، حتى لو بدت نسبة الفقدان ضئيلة في الظاهر.

السبب أن تشغيل `TCP` داخل نفق `TCP` (**انهيار `TCP-over-TCP Meltdown`**) يشبه سائقَين يتشاركان المقود والمكابح معًا: كلما ضغط أحدهما الفرامل بسبب مطبّ صغير، ظن الآخر أن هناك خطرًا أكبر فأوقف السيارة تمامًا.

ومع أن `OpenVPN` يفصل قناة التحكم بـ `TLS` عن قناة البيانات، فإن تشغيله فوق `TCP` يجعل مؤقتات إعادة الإرسال لـ `TCP` الداخلي والخارجي تتصادم معًا؛ لذا يُفضَّل دائمًا وضع **بروتوكول حزم البيانات الخفيف (`UDP`)** ولا يُلجأ إلى `TCP 443` إلا كخيار طوارئ عند حجب `UDP`:

```rust
fn select_openvpn_transport(udp_reachable: bool, allow_tcp_fallback: bool) -> &'static str {
    if udp_reachable {
        "udp"
    } else if allow_tcp_fallback {
        "tcp-fallback"
    } else {
        "blocked"
    }
}

println!(
    "normal={} restricted={}",
    select_openvpn_transport(true, true),
    select_openvpn_transport(false, true)
);
// normal=udp restricted=tcp-fallback
```

**لماذا نُفضّل `UDP` على `TCP` في الأنفاق؟**
يختار الإعداد الافتراضي وضع `udp` لتجنّب مضاعفة مؤقتات إعادة الإرسال والتحكم في الازدحام، ولا يُلجأ إلى `tcp-fallback` إلا في الشبكات المقيدة التي تحجب حركة `UDP` بالكامل. وفي كلتا الحالتين يُنصح بتفعيل خيار التفاوض الآمن وضبط **تقييد الحد الأقصى للمقطع (`MSS Clamping`)** لمنع تجزئة حزم `TCP` الداخلية.

---

## 6. `IPsec`: `IKEv2` و`ESP` و`AH` وتجاوز ترجمة العناوين `NAT` (`NAT-T`)

لربط مركزَي بيانات عبر نفق معياري مؤسسي باستخدام **أمان بروتوكول الإنترنت (`IPsec`)**، كيف نضمن ألا تنكسر الحزم عند مرورها خلف بوابات **ترجمة عناوين الشبكة (`NAT`)**؟

يشبه `IPsec` شاحنة مصفّحة يتفق حراسها أولًا على الشيفرة عبر **تبادل مفاتيح الإنترنت الإصدار الثاني (`IKEv2`)** ثم يغلفون الحمولة بختم وتشفير داخلي.

لكن اختيار الغلاف الداخلي حاسم هنا: يوفّر **تغليف الحمولة الأمنية (`ESP`)** التشفير والمصادقة معًا (في وضع النفق `Tunnel` أو النقل `Transport`)، بينما تكتفي **ترويسة المصادقة (`AH`)** بالمصادقة على ترويسة `IP` الخارجية دون تشفير فتنكسر فورًا خلف `NAT`؛ لذا يُعتمد **`ESP` مع اجتياز `NAT` (`NAT-T`) على منفذ `UDP 4500`**:

```rust
fn ipsec_udp_port(behind_nat: bool) -> u16 {
    if behind_nat { 4_500 } else { 500 }
}

println!("direct={} nat_t={}", ipsec_udp_port(false), ipsec_udp_port(true));
// direct=500 nat_t=4500
```

**لماذا ينتقل `IPsec` إلى المنفذ `UDP 4500` خلف `NAT`؟**
تبدأ مصافحة `IKEv2` على `UDP 500` وتكتشف وجود `NAT` عبر مقارنة بصمات العناوين، ثم تغلّف حزم `ESP` داخل `UDP 4500` (`NAT-T`) كي تعبر بوابات `NAT` و**ترجمة العناوين على مستوى مزوّد الخدمة (`CGNAT`)** بأمان، بينما ينكسر `AH` فور تغيير عنوان `IP` الخارجي.

---

## 7. معمارية `Cloudflare WARP` وتغليف الأنفاق `MASQUE`

عندما يعمل موظف من مقهى أو شبكة فندق تحجب منافذ **الشبكة الخاصة الافتراضية (`VPN`)** التقليدية، كيف يصل جهازه بأمان إلى أقرب **نقطة حضور بالإرسال الأقرب (`Anycast PoP`)**؟

يعمل `Cloudflare WARP` كممر سريع يأخذك إلى أقرب بوابة حافة، وحين يُغلق الممر الجانبي (`WireGuard`) يرتدي النفق زيّ حركة ويب عادية عبر **تعدد الأنفاق فوق `HTTP/3` وبروتوكول النقل السريع المشفّر (`QUIC`) (`MASQUE`)** على منفذ `UDP 443`.

يتم ذلك باستخدام **تغليف حزم `IP` فوق `HTTP` (`connect-ip` — RFC 9484)** لنقل حركة الشبكة الكاملة (على خلاف **`CONNECT-UDP` — RFC 9298** المخصّص لتمرير حزم `UDP` فقط). ورغم أن تغليف `MASQUE` يضيف عبء ترويسات `HTTP/3` و`QUIC` فوق حزم `IP` الداخلية، فإنه يمنح عبورًا سلسًا في الشبكات المقيدة وتكاملًا مباشرًا مع بوابات **الثقة الصفرية (`Zero-Trust`)**:

```rust
fn select_warp_transport(wireguard_open: bool, http3_udp_443_open: bool) -> &'static str {
    if wireguard_open {
        "wireguard"
    } else if http3_udp_443_open {
        "masque-connect-ip"
    } else {
        "unreachable"
    }
}

println!(
    "open={} hotel_wifi={}",
    select_warp_transport(true, true),
    select_warp_transport(false, true)
);
// open=wireguard hotel_wifi=masque-connect-ip
```

**لماذا يجمع `WARP` بين `WireGuard` و`MASQUE`؟**
يجرّب العميل `WireGuard` أولًا لخفّته وانخفاض عبء التغليف، وعند حجب منفذه يتحوّل تلقائيًا إلى `MASQUE` (`RFC 9484 connect-ip`) فوق `HTTP/3 + QUIC` على المنفذ `443`، ثم تُطبّق سياسات الخروج والوصول عند أقرب نقطة `PoP` قبل التوجيه عبر العمود الفقري.

### مقارنة سريعة بين بروتوكولات الأنفاق

يوضّح الجدول التالي الفروق الهندسية بين خيارات الأنفاق الأربعة عند التصميم الإنتاجي:

| البروتوكول | النقل والتغليف | المصافحة والتشفير | السلوك خلف `NAT` | ملاحظة تشغيلية |
| --- | --- | --- | --- | --- |
| **`WireGuard`** | `UDP` خالص (`MTU` افتراضي `1420` لـ `IPv6`، و`1440` لـ `IPv4` فقط) | `Noise_IKpsk2` حديث ومختصر | ممتاز مع **نبض الإبقاء المستمر (`PersistentKeepalive`)** | إسقاط صامت للحزم غير المصادَقة و`AllowedIPs` |
| **`OpenVPN`** | `UDP` (مفضّل) أو `TCP` طوارئ | `TLS` للتحكم + قناة بيانات | جيد عبر `UDP`/`TCP 443` | تجنّب `TCP` لتفادي انهيار `TCP-over-TCP` |
| **`IPsec`** | `ESP` مع `NAT-T` (`UDP 4500`) | `IKEv2` + `ESP` (`AEAD`) | ممتاز مع `NAT-T`؛ ينكسر مع `AH` | معيار ربط الشبكات المؤسسية ومراكز البيانات |
| **`WARP / MASQUE`** | `WireGuard` أو `HTTP/3 + QUIC` (`UDP 443`) | `Noise` أو `TLS 1.3` | ممتاز في الشبكات المقيدة | عبء تغليف أعلى قليلًا مقابل مرونة عبور عالية |

---

## مثال عملي

عند توجيه الحزم في عميل نفق `WARP`، كيف تقرّر سياسة النفق هل تُغلَّف الحزمة داخل النفق أم تخرج مباشرةً دون الوقوع في حلقة توجيه؟

تعمل السياسة كساعي بريد يضع جميع الرسائل داخل حقيبة الشحن ما عدا العنوان المكتوب عليه «مقر شركة الشحن نفسها» حتى لا تُشحن الحقيبة إلى نفسها. وفي النظام الفعلي تُفحص هذه الاستثناءات عبر جدول توجيه بأطول بادئة (`CIDR`) يشمل نطاقات الشبكة المحلية وخوادم `DNS` المحلية قبل تفعيل المسار الافتراضي `0.0.0.0/0` عبر النفق:

```rust
fn route_warp(destination_ip: [u8; 4], pop_ip: [u8; 4], full_tunnel: bool) -> &'static str {
    if destination_ip == pop_ip || (destination_ip[0] == 192 && destination_ip[1] == 168) {
        "bypass"
    } else if full_tunnel {
        "tunnel"
    } else {
        "bypass"
    }
}
let pop_ip = [162, 159, 192, 1];
let pop_route = route_warp(pop_ip, pop_ip, true);
let internet_route = route_warp([93, 184, 216, 34], pop_ip, true);
println!("pop={pop_route} internet={internet_route}");
// pop=bypass internet=tunnel
```

**لماذا يجب استثناء عنوان نقطة `Anycast PoP` وتقييد قواعد `CIDR` قبل التخصيص؟**
دون شرط `destination_ip == pop_ip`، ستُعاد حزم النفق المشفّرة المتجهة إلى `pop_ip` إلى داخل النفق نفسه في حلقة توجيه لا نهائية؛ بينما يتيح استثناء الشبكة المحلية (`192.168.0.0/16`) الوصول إلى الأجهزة المجاورة مع توجيه بقية الوجهات العامة عبر النفق.

وعند تحميل قوائم الاستثناء والتضمين من جدول توجيه غير موثوق، يبرز خطر حجب الخدمة باستنزاف الذاكرة قبل وصول أول حزمة.

لذلك تتحقق [`WarpEncapsulationPolicy`](../examples/level-20-network-edge/src/tls_pqc_tunnels.rs) داخل الباني القابل للفشل `try_new` من عدم تجاوز البادئات سقف `MAX_SPLIT_CIDRS` **قبل** تخصيص سلال `HashSet` الثلاث والثلاثين، وتعيد `TlsTunnelError::TooManySplitCidrs` مغلقًا عند التجاوز مع إبقاء `decide` بزمن ثابت `O(1)`.

### خطأ قريب

دمج مفتاح هجين (`X25519 + ML-KEM-768`) مع قبول سر مشترك صفري بالكامل يُضعف المصافحة ويكسر ضمان الأمان:

```rust
// ❌ [runtime] قبول سر مشترك صفري في دامج PQC الهجين يكسر سلامة الاشتقاق
fn accept_hybrid_buggy(_x25519: &[u8; 32], mlkem: &[u8; 32]) -> bool {
    mlkem.iter().any(|&byte| byte != 0)
}
let accepted = accept_hybrid_buggy(&[0u8; 32], &[0x22u8; 32]);
assert!(!accepted, "يجب رفض السر الصفري في الدامج الهجين!");
```

**لماذا فشل هذا الكود؟**
فحصت الدالة سر `ML-KEM` فقط وتجاهلت أن سر `X25519` يساوي أصفارًا بالكامل (`[0u8; 32]`)، وهو الناتج المعروف لنقاط الرتبة الصغيرة في `RFC 7748` §6.1. قبول سر صفري لأحد الطرفين يُسقط الضمان الهجين ويجعل أمان المصافحة معتمدًا على خوارزمية واحدة فقط؛ لذلك يجب رفض أي سر مشترك صفري في كلا الفرعين قبل اشتقاق مفتاح الجلسة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يجمع `TLS 1.3` مع التبادل الهجين `X25519MLKEM768` وأنفاق `WireGuard`/`MASQUE` بين السرعة ومقاومة التنصت الكلاسيكي والكمّي، لكنه يتوقف عن حماية الطرفيات إذا اختُرقت الشهادات أو نُسخت المفاتيح الخاصة من ذاكرة غير محصّنة.

لذلك يتكامل هذا الدرس مع [الدرس 9.3: التهديدات الكمّية والتشفير ما بعد الكمّي](../level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md) ومع **وحدة الأمان العتادية (`HSM`)** و**وحدة المنصة الموثوقة (`TPM`)** في [الدرس 11.3: النقل الآمن ومفاتيح العتاد](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

## خطأ شائع

استخدام وضع `IPsec AH` بدل `ESP` خلف بوابات `NAT` المنزلية أو `CGNAT`؛ لأن `AH` يوقّع على عنوان `IP` الخارجي فيُبطل `NAT` التوقيع فور ترجمة العنوان وتُسقط الحزم كلها.

## توقّع النتيجة

يُقيّم عميل `TLS` ثلاث مصافحات أمام خادمَين مختلفَين (أحدهما يدعم `TLS 1.3` والآخر `TLS 1.2` فقط)، مع وجود قيمة `GREASE` (`0xFAFA`) في `supported_versions`. وفق `RFC 8446` §4.1.3، متى يكتب الخادم حارس خفض الإصدار `DOWNGRD\x01` في آخر 8 بايتات من `ServerHello.random`، وماذا تطبع الشيفرة التالية؟

```rust
const TLS12_DOWNGRADE_SENTINEL: [u8; 8] = *b"DOWNGRD\x01";

fn evaluate_handshake(
    client_supported: &[u16],
    offered_on_wire: &[u16],
    server_supported: &[u16],
) -> Option<u16> {
    let negotiated = server_supported
        .iter()
        .copied()
        .find(|version| offered_on_wire.contains(version))?;
    let server_random_tail = if server_supported.contains(&0x0304) && negotiated == 0x0303 {
        TLS12_DOWNGRADE_SENTINEL
    } else {
        [0u8; 8]
    };
    if negotiated == 0x0303
        && client_supported.contains(&0x0304)
        && server_random_tail == TLS12_DOWNGRADE_SENTINEL
    {
        return None;
    }
    Some(negotiated)
}

let clean_v12 = evaluate_handshake(
    &[0xFAFA, 0x0304, 0x0303],
    &[0xFAFA, 0x0304, 0x0303],
    &[0x0303],
);
let legacy_client = evaluate_handshake(
    &[0xFAFA, 0x0303, 0x0301],
    &[0xFAFA, 0x0303, 0x0301],
    &[0x0304, 0x0303],
);
let downgraded = evaluate_handshake(
    &[0xFAFA, 0x0304, 0x0303],
    &[0xFAFA, 0x0303],
    &[0x0304, 0x0303],
);
println!("clean={clean_v12:?} legacy={legacy_client:?} downgraded={downgraded:?}");
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `clean=Some(771) legacy=Some(771) downgraded=None`:
- **خادم `TLS 1.2` فقط (`clean`):** يتجاهل قيمة `GREASE` (`0xFAFA`) ويختار `0x0303` (`771` عشريًا)؛ ولأنه لا يدعم `TLS 1.3` أصلًا فلا يكتب حارس `DOWNGRD\x01`، فيقبل العميل الداعم لـ `TLS 1.3` المصافحة بأمان (`Some(771)`).
- **عميل `TLS 1.2` فقط مع خادم `TLS 1.3` (`legacy`):** يختار الخادم `0x0303` ويكتب الحارس `DOWNGRD\x01` وجوبًا وفق `RFC 8446` §4.1.3 لأنه يدعم `TLS 1.3`؛ لكن العميل نفسه لا يدعم `0x0304` فيتجاهل الحارس وتنجح المصافحة (`Some(771)`).
- **هجوم خفض إصدار عبر وسيط (`downgraded`):** يدعم الطرفان `TLS 1.3` (`0x0304`)، لكن الوسيط حذف `0x0304` من `offered_on_wire`؛ فيهبط الخادم إلى `0x0303` ويكتب `DOWNGRD\x01`، فيكتشف العميل الحارس مع دعمه لـ `TLS 1.3` ويُسقط الاتصال فورًا (`None`).

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/tls_pqc_tunnels.rs`](../exercises/ex-20-network-edge/src/tls_pqc_tunnels.rs): تحقّق من حارس خفض `TLS 1.3` باستخدام تعداد `TlsVersion` والمقارنة ثابتة الزمن عبر `secret_primitives::constant_time_eq` لإصدار شاهد مصافحة مختوم أُحادي الاستهلاك (`TlsHandshakeWitness<DowngradeCheckedHandshake>`).

ثم أكمل توجيه `WireGuard AllowedIPs` وحساب `MTU` للأنفاق، وأصلح تدريب المترجم [`exercises/ex-20-network-edge/drills/04_wireguard_cryptokey_typestate.rs`](../exercises/ex-20-network-edge/drills/04_wireguard_cryptokey_typestate.rs) لفرض مصافحة `Noise` قبل تمرير أي حزمة.

بعد اجتياز الاختبارات، قارن حلك بالتنفيذ المرجعي الكامل في [`examples/level-20-network-edge/src/tls_pqc_tunnels.rs`](../examples/level-20-network-edge/src/tls_pqc_tunnels.rs)، والذي يعرّف الأنواع والثوابت التالية:

- **مصافحة النقل وحراس الخفض:** إصدار البروتوكول `TlsVersion` وثابتا كشف خفض الإصدار `TLS13_DOWNGRADE_TLS12_SENTINEL` و`TLS13_DOWNGRADE_TLS11_SENTINEL`.
- **توجيه الأنفاق وميزانية التغليف:** تعريف النظير `WireGuardPeer`، وميزانية التغليف `TunnelMtuBudget`، وسياسة التغليف `WarpEncapsulationPolicy` المقيّدة بـ `MAX_SPLIT_CIDRS` عبر `try_new` مع `TunnelEncapsulation` و`TunnelRouteDecision` (وتستضيف الوحدة الفرعية [`tls_pqc_tunnels/dnssec.rs`](../examples/level-20-network-edge/src/tls_pqc_tunnels/dnssec.rs) سلسلة ثقة DNSSEC المُصدَّرة في `routing_dns_edge`).

---

## ملحق التحصين الإنتاجي: تشفير الحافة والأنفاق المقاومة للكم

- **تفعيل `Hybrid PQC` بأمان:** فعّل `X25519MLKEM768` على الحافة مع مراقبة انقطاع `ClientHello` المقسّم أمام الجدران النارية القديمة، واستخدم دالة اشتقاق مفصولة النطاق لدمج السرّين.
- **صلابة `TLS 1.3`:** عطّل `TLS 1.0`/`1.1` كليًا، وافرض التحقق من حارس الخفض (`RFC 8446` §4.1.3) ومطابقة اسم المضيف مع حقول `SAN` وسلسلة الثقة، مع تفعيل `ALPN`.
- **تحصين `WireGuard` و`IPsec`:** قيّد `AllowedIPs` لكل نظير بأضيق بادئة ممكنة وفق **مبدأ أقل امتياز (`Least Privilege`)**، واضبط `MTU` (`1420` لـ `IPv6` أو `1440` لـ `IPv4` فقط، وأقل فوق `PPPoE` ذي `1492`)، وفعّل `NAT-T (UDP 4500)` مع `ESP` و`MSS Clamping`.
- **تجنّب حلقات `WARP` واستنزاف الذاكرة:** أضف مسار استثناء صريحًا لعناوين نقاط `Anycast PoP` قبل تفعيل المسار الافتراضي `0.0.0.0/0` عبر النفق، وافرض سقفًا صريحًا (`MAX_SPLIT_CIDRS`) على قوائم `CIDR` قبل تخصيص سلال البحث.

### تحصين إنتاجي (اختياري): شاهد المصافحة المختوم والمقارنة ثابتة الزمن (`VerifiedHandshake`)

في البوابة الأولى تحقّقنا من حارس خفض الإصدار بمقارنة بسيطة لتوضيح آلية `RFC 8446` §4.1.3، لكن تمثيل نتيجة التفاوض بقيمة منطقية خام (`bool`) ومقارنة البايتات بـ `==` العادية مع إرجاع `Result<(), Err>` يفتح في الإنتاج ثلاث ثغرات صامتة: يختلط `TLS 1.2` مع `TLS 1.1` في حالة `false` واحدة، وتُسرّب المقارنة قصيرة الدائرة توقيت تطابق البايتات، ويمكن للشيفرة التالية فتح الجلسة دون إثبات نوعي بأن فحص الخفض قد تمّ فعلًا.

لإغلاق هذه الثغرات في وقت الترجمة، نمثّل الإصدار بتعداد صريح (`TlsVersion`)، ونقارن الذيل بزمن ثابت (تراكم `XOR` على جميع البايتات الثمانية دون خروج مبكر، وهو ما توفّره `secret_primitives::constant_time_eq` في الإنتاج)، ونُعيد **شاهد مصافحة مختومًا أُحادي الاستهلاك** لا تُبنى الجلسة إلا بعد استهلاكه:

```rust
mod handshake {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TlsVersion {
        Tls11OrOlder,
        Tls12,
        Tls13,
    }

    pub const TLS12_SENTINEL: [u8; 8] = *b"DOWNGRD\x01";
    pub const TLS11_SENTINEL: [u8; 8] = *b"DOWNGRD\x00";

    fn ct_eq_8(lhs: &[u8], rhs: &[u8; 8]) -> bool {
        let mut diff = 0u8;
        for (left_byte, right_byte) in lhs.iter().zip(rhs.iter()) {
            diff |= left_byte ^ right_byte;
        }
        std::hint::black_box(diff) == 0
    }

    pub struct VerifiedHandshake {
        version: TlsVersion,
    }

    impl VerifiedHandshake {
        pub fn version(&self) -> TlsVersion {
            self.version
        }
    }

    pub fn verify_downgrade(version: TlsVersion, random: &[u8; 32]) -> Option<VerifiedHandshake> {
        if version == TlsVersion::Tls13 {
            return Some(VerifiedHandshake { version });
        }
        let tail = &random[24..32];
        if ct_eq_8(tail, &TLS12_SENTINEL) || ct_eq_8(tail, &TLS11_SENTINEL) {
            return None;
        }
        Some(VerifiedHandshake { version })
    }
}

fn main() {
    let mut forged = [0x42u8; 32];
    forged[24..32].copy_from_slice(&handshake::TLS12_SENTINEL);
    let blocked_12 = handshake::verify_downgrade(handshake::TlsVersion::Tls12, &forged).is_none();
    let mut forged_11 = [0x42u8; 32];
    forged_11[24..32].copy_from_slice(&handshake::TLS11_SENTINEL);
    let blocked_11 =
        handshake::verify_downgrade(handshake::TlsVersion::Tls11OrOlder, &forged_11).is_none();
    let ok = handshake::verify_downgrade(handshake::TlsVersion::Tls13, &forged)
        .map(|witness| witness.version());
    println!("blocked_12={blocked_12} blocked_11={blocked_11} tls13_witness={ok:?}");
    // blocked_12=true blocked_11=true tls13_witness=Some(Tls13)
}
```

فصل `Tls13` و`Tls12` و`Tls11OrOlder` يمنع التباس القيم المنطقية الخام، والمقارنة ثابتة الزمن تفحص جميع البايتات الثمانية دائمًا دون تسريب توقيت، أمّا إرجاع شاهد مختوم غير قابل للنسخ (`!Copy`/`!Clone`) فيجعل تجاوز فحص الخفض مستحيلًا وقت التصريف.

**المصادر:** [RFC 8446 (TLS 1.3)](https://datatracker.ietf.org/doc/html/rfc8446)، [RFC 6066 (TLS SNI)](https://datatracker.ietf.org/doc/html/rfc6066)، [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)، [RFC 4303 (IPsec ESP)](https://datatracker.ietf.org/doc/html/rfc4303)، [RFC 7296 (IKEv2)](https://datatracker.ietf.org/doc/html/rfc7296)، [RFC 9298 (MASQUE UDP)](https://datatracker.ietf.org/doc/html/rfc9298)، [RFC 9484 (MASQUE connect-ip)](https://datatracker.ietf.org/doc/html/rfc9484) | **السابق:** [20.4 بروتوكولات الويب والوسيط العكسي وموازن الأحمال](04-http-proxies-and-load-balancing.md) | **التالي:** [20.6 الجدار الناري، جدار تطبيقات الويب، والثقة الصفرية (`Firewall`، `WAF`، `Zero-Trust`، `Access`، و`Gateway`)](06-zero-trust-firewall-waf-and-gateway.md) | **الدليل:** [دليل المستوى](./README.md)
