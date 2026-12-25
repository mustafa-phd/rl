# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تستغل أخطر ثغرات طبقة الشبكة **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدع لجلب عنوان داخلي أو بيانات السحابة (**`SSRF` — Server-Side Request Forgery**)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (**`HTTP Request Smuggling`**) فيُسمّم المهاجم طلب المستخدم التالي.

**خريطة الدرس:** مختبر هجوم ودفاع `SSRF` في `Axum` ← `SSRF` وبيانات السحابة (`IMDSv2`) ← `DNS Rebinding` وفخّ العناوين الرقمية في `reqwest` ← تهريب `HTTP/1.1` (`CL.TE`/`TE.CL`/`TE.TE`) ← مراجعة الأعمار `'a` و`::<T>` ← مثال عملي: حراس `IP` و`Host` وتأطير `HTTP/1.1` ← ملحق التحصين المتقدّم للإنتاج (`ChunkedBodyIter` وتخفيض `HTTP/2` و`HTTP/3`).

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) ثم [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (تستخدم `HostHeader` و`ValidatedAuthority` من [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 1 (`is_safe_ssrf_ip`) وبقية تمارين البروتوكولات في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## مختبر الهجوم أولًا: استغلال `SSRF` وإغلاقه في `Axum` (4 خطوات)

### الخطوة 1: الخادم المُصاب — يقبل أي عنوان `IP` من المستخدم دون فحص النطاقات الداخلية

قبل كتابة أي دفاع، لنشغّل خادم **`Axum`** مصغّرًا يقرأ هدف الويب هوك من ترويسة `X-Target-Ip` ويتحقق فقط من أنه نص غير فارغ ثم يوافق على إرسال الطلب إليه. لاحظ غياب أي فحص لعناوين الشبكة الداخلية أو خدمة بيانات السحابة (`169.254.169.254`):

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

async fn vuln_webhook(h: HeaderMap) -> Result<String, StatusCode> {
    let target = h.get("x-target-ip").and_then(|v| v.to_str().ok()).unwrap_or("");
    if target.is_empty() { return Err(StatusCode::BAD_REQUEST); }
    Ok(format!("fetching internal metadata from http://{target}/latest/meta-data/"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/webhook-check", get(vuln_webhook));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2: تنفيذ الهجوم (`curl`) — استغلال `SSRF` ينجح على الخادم المُصاب

يُرسل المهاجم عنوان خدمة بيانات السحابة الداخلية (`169.254.169.254`) داخل ترويسة `X-Target-Ip`، فيقبله الخادم المُصاب بـ `200 OK` ويشرع في جلبه نيابةً عن المهاجم:

```bash
curl -i -H "X-Target-Ip: 169.254.169.254" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 200 OK
# fetching internal metadata from http://169.254.169.254/latest/meta-data/
```

### الخطوة 3: الشرح المعماري والإصلاح الجذري في `Axum`

لماذا نجح الهجوم؟ لأن الخادم تعامل مع عنوان الشبكة كنص خام (`&str`) ولم يحوّله إلى بنية عنوان حقيقية (**`std::net::IpAddr`**) ولم يطبّق قاعدة «السماح للعناوين العامة فقط». في الإصلاح التالي نُحلّل النص إلى `IpAddr`، ونفكّ تغليف `IPv4-mapped IPv6`، ونرفض فورًا النطاقات الخاصة (`RFC 1918`)، والمحلية (`127.0.0.0/8`)، و`Link-Local` (`169.254.0.0/16`)، و`CGNAT` (`100.64.0.0/10`) بـ `403 Forbidden`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};
use std::net::{IpAddr, Ipv4Addr};

fn is_public_v4(v: Ipv4Addr) -> bool {
    let [a, b, ..] = v.octets();
    !(v.is_private() || v.is_loopback() || v.is_link_local()
        || v.is_unspecified() || a == 0 || (a == 100 && (64..=127).contains(&b)))
}
async fn safe_webhook(h: HeaderMap) -> Result<&'static str, StatusCode> {
    let raw = h.get("x-target-ip").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ip: IpAddr = raw.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    let ok = match ip {
        IpAddr::V4(v) => is_public_v4(v),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(is_public_v4),
    };
    if ok { Ok("public target allowed") } else { Err(StatusCode::FORBIDDEN) }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/webhook-check", get(safe_webhook));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4: إعادة الهجوم نفسه (`curl`) — الآن يُرفَض بـ `403 Forbidden`

عند إعادة تشغيل **نفس أمر الهجوم بالضبط** ضد الخادم المحصَّن، يُرفَض العنوان الداخلي فورًا بينما يمرّ العنوان العام الصالح:

```bash
# 1) نفس هجوم SSRF ضد 169.254.169.254 يُرفَض الآن:
curl -i -H "X-Target-Ip: 169.254.169.254" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 403 Forbidden

# 2) عنوان عام صالح يمرّ بأمان:
curl -i -H "X-Target-Ip: 93.184.216.34" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 200 OK
# public target allowed
```

رأينا الهجوم ينجح ثم يسقط عمليًا؛ لكن في الإنتاج لا يكفي فحص العنوان الأولي وحده — ماذا عن `DNS Rebinding` وفخّ عناوين الـ `IP` الرقمية الحرفية في `reqwest::ClientBuilder::resolve`؟ لنفصّل كل طبقة خطوةً بخطوة.

---

## 1. تزوير الطلبات من جانب الخادم (`SSRF`) و`IMDSv2`

في هجوم **`SSRF`** يُرسل المهاجم رابطًا (مثل رابط ويب هوك أو صورة ملف شخصي) إلى خادمك ليقوم الخادم نفسه بالاتصال به نيابةً عن المهاجم. ولأن الخادم يقع داخل الشبكة الخاصة، يستطيع الوصول إلى خدمات محجوبة عن الإنترنت مثل لوحة الإدارة الداخلية أو **خدمة بيانات السحابة (`IMDS` — Instance Metadata Service)** على العنوان `169.254.169.254`.

- **سرقة مفاتيح السحابة عبر `IMDSv1`:** على AWS/GCP/Azure، طلب `GET` واحد إلى `http://169.254.169.254/latest/meta-data/iam/security-credentials/` يكشف مفاتيح `IAM` المؤقتة للخادم.
- **الإغلاق بـ `IMDSv2`:** يشترط **`IMDSv2`** طلب `PUT` أولًا مع ترويسة `X-aws-ec2-metadata-token-ttl-seconds` للحصول على رمز جلسة، ثم إرساله في `X-aws-ec2-metadata-token`؛ لذلك **ألزم `IMDSv2` وعطّل `IMDSv1`** على كل خادم سحابي.
- **تجاوزات المرشّحات النصية الساذجة:**
  1. **`IPv4-mapped IPv6`:** تغليف العنوان المحظور داخل `IPv6` مثل `http://[::ffff:169.254.169.254]/`.
  2. **التمثيل البديل للـ IP:** العشري (`http://2852039166/`) أو الثماني (`0251.0376.0251.0376`) أو المختصر (`127.1`).
  3. **إعادة التوجيه (`302 Redirect`):** رابط عام `https://attacker.com/r` يعيد التوجيه إلى `http://127.0.0.1:8080/admin`.

---

## 2. هجوم `DNS Rebinding` ونمط `Resolve-Once + Pinning`

حتى لو حلّلت اسم النطاق وفحصت عنوان `IP` الناتج قبل الاتصال، تبقى ثغرة زمنية خطيرة تُسمّى **`DNS Rebinding`**. يملك المهاجم نطاقًا بمدة تخزين صفرية (`TTL = 0`)؛ عند الفحص الأول يُرجع خادم `DNS` عنوانًا عامًا بريئًا (`93.184.216.34`) فينجح فحصك، ثم بعد ميلي ثانية — عندما يعيد عميل `HTTP` حلّ الاسم للاتصال الفعلي — يُرجع `169.254.169.254`.

الحل الجذري هو نمط **`Resolve-Once + Pinning`**: نحلّ اسم النطاق **مرة واحدة فقط** (`tokio::net::lookup_host`)، نفحص الـ `IpAddr` (بعد فك تغليف `to_ipv4_mapped()`)، ثم **نثبّت الـ `SocketAddr` المفحوص** داخل عميل `HTTP` (`reqwest::ClientBuilder::resolve`) ونعطّل إعادة التوجيه (`Policy::none()`) مع اشتراط `https://`.

---

## 3. تهريب طلبات `HTTP/1.1` (`CL.TE`, `TE.CL`, `TE.TE`)

تحدث ثغرة **تهريب طلبات `HTTP` (`HTTP Request Smuggling`)** عندما يجلس وكيل عكسي (`Front-End Proxy`) أمام خادم خلفي (`Back-End Server`) عبر اتصال `Keep-Alive` مشترك، ويختلف الاثنان على تحديد نهاية الطلب الأول وبداية الطلب الثاني. عندها يلتصق ذيل طلب المهاجم ببداية طلب الضحية التالي فيُسمّم طابور الطلبات (**Request Queue Poisoning**):

```text
  Attacker sends 1 HTTP/1.1 request with BOTH Content-Length & Transfer-Encoding:
    POST / HTTP/1.1
    Content-Length: 6
    Transfer-Encoding: chunked

    0\r\n\r\nG

  Front-End Proxy (uses Content-Length: 6)       Back-End Server (uses TE: chunked)
  +--------------------------------------+       +----------------------------------+
  | Forwards all 6 bytes ("0\r\n\r\nG")  | ----> | Reads "0\r\n\r\n" -> Request 1   |
  | on shared Keep-Alive TCP socket      |       | Leaves "G" buffered in socket!   |
  +--------------------------------------+       +----------------------------------+
                                                               |
  Next Victim Request: "GET /profile ..." ---------------------+
                                                               v
                                                 Back-End parses: "GGET /profile ..."
```

تتفرّع هجمات التهريب عبر `HTTP/1.1` و`HTTP/2` و`HTTP/3` إلى الأنماط الخمسة التالية:

| النمط | حمولة الهجوم على مستوى البروتوكول | سبب الاختلاف وثابت الحماية في Rust (`RFC 9112/9113/9114`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length: 6` مع `Transfer-Encoding: chunked` وجسم `0\r\n\r\nG` | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `CL` و`TE` بدل الترجيح |
| **`TE.CL`** | `Content-Length: 3` مع `Transfer-Encoding: chunked` وجسم `8\r\nSMUGGLED\r\n0\r\n\r\n` | فرض قاعدة تأطير واحدة ورفض أي بايتات ذيل بعد `0\r\n\r\n` |
| **`TE.TE`** | ترويسة مموّهة مثل `Transfer-Encoding: xchunked` أو مسافة قبل `:` أو `obs-fold` | `RFC 9112 §5.1–5.2`: رفض تكرار `TE` وأي قيمة غير `chunked` والمسافة قبل `:` |
| **`H2.CL` / `H2.TE`** | وكيل يخفض `HTTP/2` إلى `HTTP/1.1` فيُحقن `content-length: 0` أو `:authority` مخالف لـ `host` | تفعيل `End-to-End HTTP/2`؛ وعند الخفض إلزام `RFC 9113` بحظر `hop-by-hop` |
| **`HTTP/3 (QUIC)`** | وكيل حافة يخفض `HTTP/3` (`QPACK` فوق `QUIC`) إلى `HTTP/1.1` (`H3.CL`/`H3.H1`) | استخدام `HTTP/2` أو `HTTP/3` من الطرف إلى الطرف مع قواعد `RFC 9114` الصارمة |

---

## 4. مراجعة سريعة لصياغة Rust قبل التنفيذ: الأعمار `'a` وعامل Turbofish `::<T>`

تعرّفنا على `::<T>` في الدرس 6.1 والأعمار `'a` في الدرس 6.2؛ وهنا نراجع دورهما السريع في حراس البروتوكول بصفر نسخ قبل كتابة الشيفرة:

- **الأعمار (`'a` — Lifetimes):** عندما يخزّن هيكلٌ شريحةً مستعارةً (`&str` أو `&[u8]`) بدل نسخها إلى `String` على الكومة، نكتب معامل عمر `<'a>` على الهيكل لنُثبت للمترجم أن الهيكل لن يعيش أطول من المخزن الأصلي الذي يستعير منه.
- **عامل Turbofish (`::<T>`):** عندما تعيد دالةٌ نوعًا عامًا مثل `.parse()` ولا يستطيع المترجم تخمينه من السياق، نكتب النوع صراحةً بين `::<` و`>` مثل `parse::<u16>()`.

يوضح المقتطف التالي الفكرتين معًا في بضعة أسطر:

```rust
struct HeaderSlice<'a>(&'a str);

let raw = String::from("443");
let view = HeaderSlice(&raw);
let port = view.0.parse::<u16>().unwrap();
assert_eq!(port, 443);
println!("borrowed port={port}");
// borrowed port=443
```

الآن وقد أصبحت `'a` و`::<T>` واضحتين، ننتقل إلى بناء الدفاعات العملية خطوةً بخطوة.

---

## مثال عملي: بناء دفاعات `SSRF` وتأطير `HTTP/1.1` خطوة بخطوة

### 1. قائمة السماح لعناوين `IPv4` العامة ورفض النطاقات المحجوزة

الخطوة الأولى في حارس `SSRF` هي تحويل الهدف إلى `Ipv4Addr` ورفض جميع النطاقات غير العامة: النطاقات الخاصة (`RFC 1918`)، والـ `Link-Local` (`169.254.169.254`)، و`CGNAT` (`100.64.0.0/10`)، والنطاقات المحجوزة (`0.0.0.0/8` و`240.0.0.0/4`):

```rust
use std::net::Ipv4Addr;

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || reserved)
}

assert!(!is_public_ipv4(Ipv4Addr::new(169, 254, 169, 254)));
assert!(!is_public_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
assert!(is_public_ipv4(Ipv4Addr::new(93, 184, 216, 34)));
println!("IPv4 public allowlist verified");
// IPv4 public allowlist verified
```

### 2. فك تغليف `IPv4-mapped IPv6` وحصر `IPv6` في `2000::/3`

حماية `IPv4` وحدها تنكسر عندما يغلّف المهاجم `169.254.169.254` أو `100.64.0.1` داخل `IPv6` (`::ffff:100.64.0.1`) أو يستغل نطاقات `NAT64` (`64:ff9b::/96`) و`6to4` (`2002::/16`) و`Teredo` (`2001::/32`).

لذلك نفكّ التغليف عبر `to_ipv4_mapped()` أولًا ونفوّض الفحص إلى `is_public_ipv4`، ثم نحصر بقية `IPv6` في نطاق `Global Unicast (2000::/3)` مع استبعاد النطاقات الانتقالية والتوثيقية:

```rust
use std::net::{Ipv4Addr, Ipv6Addr};

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || reserved)
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let s = v6.segments();
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    let reserved = (s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
        || (s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x0010 | 0x0020))
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000)
        || s[0] == 0x2002;
    !reserved
}

assert!(!is_public_ipv6("::ffff:0.0.0.0".parse().unwrap()));
assert!(!is_public_ipv6("::ffff:100.64.0.1".parse().unwrap()));
assert!(!is_public_ipv6("2002::1".parse().unwrap()));
assert!(!is_public_ipv6("2001:db8::1".parse().unwrap()));
assert!(is_public_ipv6("2606:4700:4700::1111".parse().unwrap()));
println!("IPv6 Global Unicast & mapped-v4 guard verified");
// IPv6 Global Unicast & mapped-v4 guard verified
```

### 3. تثبيت العنوان المفحوص (`PinnedPublicEndpoint`) وقبول `IPv6` الحرفي بين قوسين

بإكمال حراس `IPv4` و`IPv6` نضمن رفض أي عنوان خاص أو ملتفّ داخل `IPv6`؛ لكن فحص العنوان وحده لا يكفي إذا أعاد عميل `HTTP` حلّ النطاق مرّة ثانية عند الاتصال الفعلي (`DNS Rebinding`).

لتجميد نتيجة `DNS` وإغلاق نافذة التبديل، نُغلّف المضيف و`SocketAddr` داخل نوع `PinnedPublicEndpoint` بحقول خاصة. كما نتحقق من صيغة المضيف (`is_valid_webhook_host`) بحيث يقبل أسماء النطاقات الصالحة **وعناوين `IPv6` الحرفية بين قوسين مربعين** (مثل `[2606:4700:4700::1111]`) مع رفض `@` و`/` و`\` و`?` و`#` وبايتات التحكم والنقطتين غير المحصورتين بقوسين:

وبهذا ينتقل التحقق من «دالة نصية يمكن نسيانها» إلى برهان نوعي لا يمكن تمرير اتصال خارجي من دونه:

```rust
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

fn is_valid_webhook_host(host: &str) -> bool {
    if host.is_empty() || !host.is_ascii() { return false; }
    if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v6.parse::<Ipv6Addr>().is_ok();
    }
    !host.bytes().any(|b| {
        b.is_ascii_control() || b.is_ascii_whitespace()
            || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b':' | b'[' | b']')
    })
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private() || v4.is_loopback() || v4.is_link_local()
                || v4.is_unspecified() || a == 0 || (a == 100 && (64..=127).contains(&b)))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(m) => is_public_ip(IpAddr::V4(m)),
            None => (v6.segments()[0] & 0xe000) == 0x2000 && v6.segments()[0] != 0x2002,
        },
    }
}

struct PinnedPublicEndpoint { host: String, addr: SocketAddr }
impl PinnedPublicEndpoint {
    fn from_resolved(host: &str, addr: SocketAddr) -> Result<Self, &'static str> {
        if !is_valid_webhook_host(host) { return Err("invalid webhook host"); }
        if !is_public_ip(addr.ip()) { return Err("SSRF blocked: non-public IP"); }
        Ok(Self { host: host.to_string(), addr })
    }
}

let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
let sa = SocketAddr::new(v6, 443);
let ep = PinnedPublicEndpoint::from_resolved("[2606:4700:4700::1111]", sa).unwrap();
assert_eq!(ep.host, "[2606:4700:4700::1111]");
assert!(PinnedPublicEndpoint::from_resolved("good@evil.com", sa).is_err());
assert!(PinnedPublicEndpoint::from_resolved("2606::1", sa).is_err());
println!("Pinned bracketed IPv6 host verified: {}", ep.addr);
// Pinned bracketed IPv6 host verified: [2606:4700:4700::1111]:443
```

**تحذير حرج — فخّ عناوين `IP` الرقمية في `reqwest::ClientBuilder::resolve`:** دالة `.resolve(host, pinned)` في `reqwest` تتجاوز محلّل `DNS` **لأسماء النطاقات فقط**، لكنها **لا تتجاوز عناوين `IP` الرقمية الحرفية** مثل `127.0.0.1` أو `169.254.169.254` أو `[::1]` أو `[::ffff:127.0.0.1]`! إذا مرّرت `host = "127.0.0.1"` مع `pinned = 93.184.216.34:443`، يتجاهل `reqwest` التثبيت ويتصل مباشرةً بـ `127.0.0.1`، مما ينسف الحماية بالكامل.

لإغلاق هذه الثغرة جذريًا، نفحص `pinned.ip()` بـ `is_public_ip`، ثم نحلّل الرابط بـ `reqwest::Url::parse` ونفحص `parsed.host()` (`Host::Ipv4` و`Host::Ipv6`): أي عنوان `IP` رقمي حرفي يجب أن يجتاز `is_public_ip` **ويطابق `pinned.ip()`**، وإلا يُرفض فورًا قبل بناء العميل أو فتح أي مقبس:

```rust
// [خارجي: يتطلب reqwest = "0.12" و tokio = { version = "1", features = ["full"] }]
use reqwest::{redirect::Policy, Client, Url};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let res = a == 0 || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()
        || ip.is_documentation() || ip.is_unspecified() || ip.is_multicast() || res)
}
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || (v6.segments()[0] & 0xe000) == 0x2000 && v6.segments()[0] != 0x2002,
            is_public_ipv4,
        ),
    }
}
async fn fetch_webhook_safely(
    host: &str, pinned: SocketAddr, path: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    if !is_public_ip(pinned.ip()) { return Err("SSRF: non-public pinned IP".into()); }
    let bad_path = !path.starts_with('/') || path.starts_with("//")
        || path.contains(['@', '\\']) || path.bytes().any(|b| b <= 0x20 || b == 0x7f);
    if bad_path { return Err("invalid webhook path".into()); }
    let parsed = Url::parse(&format!("https://{host}{path}"))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some(host) {
        return Err("URL scheme or host mismatch".into());
    }
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) if !is_public_ipv4(v4) || IpAddr::V4(v4) != pinned.ip() =>
            return Err("SSRF: numeric IPv4 literal bypass blocked".into()),
        Some(url::Host::Ipv6(v6)) if !is_public_ip(IpAddr::V6(v6))
            || IpAddr::V6(v6) != pinned.ip() =>
            return Err("SSRF: numeric IPv6 literal bypass blocked".into()),
        Some(_) => {}
        None => return Err("missing host".into()),
    }
    let client = Client::builder().resolve(host, pinned).redirect(Policy::none())
        .timeout(std::time::Duration::from_secs(5)).build()?;
    Ok(client.get(parsed).send().await?.text().await?)
}
```

والبرهان القابل للتشغيل التالي بـ `std` فقط يثبت أن أي رابط يحمل عنوان `IP` رقمي غير عام (مثل `http://127.0.0.1/admin` أو `169.254.169.254` أو `[::1]` أو `[::ffff:127.0.0.1]` أو `100.64.0.1` أو `[fc00::1]`) يُرفَض دائمًا **حتى لو مرّر المستدعي عنوانًا عامًا مثبّتًا (`93.184.216.34:443`)**.

لماذا نتحقق من مطابقة `lit_ip != pinned.ip()` أيضًا؟ لأن قبول أي عنوان `IP` حرفي مختلف عن العنوان المثبّت يفتح ثغرة التفاف صامتة يتصل فيها العميل بهدف غير الذي اعتمدته بوابة الفحص.

وباختبار الحالات السبع الخبيثة مع حالتَين صالحتَين نتحقق عمليًا من أن تثبيت `SocketAddr` لا يمكن تجاوزه بعناوين رقمية:

```rust
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let res = a == 0 || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()
        || ip.is_documentation() || ip.is_unspecified() || ip.is_multicast() || res)
}
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || (v6.segments()[0] & 0xe000) == 0x2000 && v6.segments()[0] != 0x2002,
            is_public_v4,
        ),
    }
}
fn validate_webhook_target(url: &str, pinned: SocketAddr) -> Result<(), &'static str> {
    if !is_public_ip(pinned.ip()) { return Err("non-public pinned IP"); }
    let rest = url.strip_prefix("https://").ok_or("https scheme required")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let raw_ip = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if let Ok(lit_ip) = raw_ip.parse::<IpAddr>() {
        if !is_public_ip(lit_ip) || lit_ip != pinned.ip() {
            return Err("SSRF blocked: numeric IP literal cannot bypass pinning");
        }
    }
    Ok(())
}

let pub_pin: SocketAddr = "93.184.216.34:443".parse().unwrap();
for evil in [
    "http://127.0.0.1/admin", "https://127.0.0.1/admin",
    "https://169.254.169.254/latest/meta-data/", "https://[::1]/admin",
    "https://[::ffff:127.0.0.1]/admin", "https://100.64.0.1/x", "https://[fc00::1]/ula",
] {
    assert!(validate_webhook_target(evil, pub_pin).is_err(), "must reject {evil}");
}
assert!(validate_webhook_target("https://hooks.example.com/v1", pub_pin).is_ok());
assert!(validate_webhook_target("https://93.184.216.34/v1", pub_pin).is_ok());
println!("Numeric-IP pinning bypass guard verified");
// Numeric-IP pinning bypass guard verified
```

الخطأ المعماري الشائع هنا هو الاكتفاء بفحص نصي جانبي ثم ترك دالة الإرسال تقبل `&str` خامًا؛ لاحظ كيف يمنع المترجم ذلك فورًا عندما نربط الإرسال بنوع `PinnedPublicEndpoint`:

### خطأ قريب (Near-Miss): قبول عنوان نصي خام بدل `PinnedPublicEndpoint`

عندما تقتصر دالة إرسال الـ Webhook على قبول `PinnedPublicEndpoint` الذي لا يُبنى إلا بعد تحليل `DNS` وفحص عمومية عنوان `IP`، يرفض المترجم أي رابط نصي خام قبل التشغيل:

```rust
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(_ep: PinnedPublicEndpoint) {}

let user_url = "http://169.254.169.254/latest/meta-data/";
// ❌ تمرير رابط المستخدم النصي مباشرة دون Resolve-Once + IP Check
dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
```

**لماذا يفشل؟** إجبار طبقة الشبكة على قبول `PinnedPublicEndpoint` فقط يمنع المطورين من تمرير روابط المستخدمين الخام مباشرة إلى `reqwest::get(url)` ويكفل مرور كل اتصال خارجي عبر فحص النطاقات الخاصة وتثبيت `DNS`.

### 4. مدقّق ترويسة `Host` والمنفذ القياسي (`RFC 9110`)

ننتقل الآن إلى تهريب طلبات `HTTP`. أول لبنة مشتركة بين `HTTP/1.1` و`HTTP/2` هي تحليل ترويسة `Host` (`uri-host [ ":" port ]`) إلى نوعٍ مُغلَقٍ ثلاثي المتغيرات `AuthorityHost<'a>`: إما اسم نطاق مختوم `DnsName(ValidatedDnsName<'a>)` خاضع لـ `RFC 1035`، أو عنوان `Ipv4(Ipv4Addr)` رباعي النقاط القياسي، أو عنوان `Ipv6(Ipv6Addr)` محصور بأقواس مربعة.

لماذا لا نُخزّن `127.0.0.1` داخل `ValidatedDnsName`؟ لأن `RFC 1035` يرفض التسميات الرقمية الخالصة في نهاية النطاق، وإدخال `IPv4` داخل `DnsName` يكسر هذا الضمان ويضطر `OwnedAuthority<HostHeader>` إلى حجز `String` على الكومة بدل تخزين 4 بايتات مضمّنة (`Ipv4Addr`) بصفر تخصيص.

في الحزمة المرجعية [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) نُفوّض التحقق إلى `ValidatedAuthority::<HostHeader>::parse` من [`authority-primitives`](../examples/authority-primitives/)؛ إليك المدقّق الصارم الذي يفصل المتغيرات الثلاثة ويفرض حدود مقاطع DNS (المقطع `<= 63`، الإجمالي `<= 253`، وبلا تسمية أخيرة رقمية):

```rust
use std::net::Ipv4Addr;
mod host {
    use std::net::{Ipv4Addr, Ipv6Addr};
    #[derive(Clone, Copy, Eq)]
    pub struct ValidatedDnsName<'a>(&'a str);
    impl PartialEq for ValidatedDnsName<'_> {
        fn eq(&self, other: &Self) -> bool { self.0.eq_ignore_ascii_case(other.0) }
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum AuthorityHost<'a> { DnsName(ValidatedDnsName<'a>), Ipv4(Ipv4Addr), Ipv6(Ipv6Addr) }
    fn valid_port(p: &str) -> Option<u16> {
        let ok = !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit());
        ok.then(|| p.parse::<u16>().ok().filter(|&n| n > 0)).flatten()
    }
    pub fn parse_authority(val: &str) -> Option<(AuthorityHost<'_>, Option<u16>)> {
        let bad = val.is_empty() || !val.is_ascii()
            || val.bytes().any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b));
        if bad { return None; }
        if let Some((ip, rest)) = val.strip_prefix('[').and_then(|s| s.split_once(']')) {
            let p = if rest.is_empty() { None } else { Some(valid_port(rest.strip_prefix(':')?)?) };
            return Some((AuthorityHost::Ipv6(ip.parse().ok()?), p));
        }
        let (h, p) = match val.split_once(':') {
            Some((h, p)) => (h, Some(valid_port(p)?)),
            None => (val, None),
        };
        if let Ok(v4) = h.parse::<Ipv4Addr>() { return Some((AuthorityHost::Ipv4(v4), p)); }
        let last = h.rsplit('.').next().unwrap_or("");
        let valid_dns = !h.is_empty() && h.len() <= 253 && !last.bytes().all(|b| b.is_ascii_digit())
            && !h.starts_with('.') && !h.ends_with('.') && !h.contains("..")
            && h.split('.').all(|l| {
                !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        valid_dns.then_some((AuthorityHost::DnsName(ValidatedDnsName(h)), p))
    }
}
use host::{AuthorityHost::Ipv4, parse_authority};
assert!(parse_authority("[2001:0db8::1]:443") == parse_authority("[2001:db8::1]:443"));
assert!(parse_authority("127.0.0.1:8080") == Some((Ipv4(Ipv4Addr::LOCALHOST), Some(8080))));
assert!(parse_authority("API.Ex.com:443") == parse_authority("api.ex.com:443"));
["evil@api.ex", "2130706433", "a:0443", "-bad.ex", "api.ex?q=1", "api.ex#frag"]
    .into_iter().for_each(|bad| assert!(parse_authority(bad).is_none()));
println!("Strict RFC 9110 authority parser verified");
// Strict RFC 9110 authority parser verified
```

### 5. مدقّق سطر الطلب وتأطير `HTTP/1.1` (`RFC 9112`) لصدّ `CL.TE` و`TE.CL` و`TE.TE`

بعد ضبط السلطة، نفحص سطر الطلب وكتلة الترويسات وفق `RFC 9112`: نرفض البايتات غير ASCII في `request-target`، ونرفض `obs-fold` (السطر الذي يبدأ بمسافة) والمسافة قبل `:` وبايتات التحكم، والأهم أننا **نرفض فورًا اجتماع `Content-Length` مع `Transfer-Encoding`** أو تكرار أيٍّ منهما:

```rust
fn is_http_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn validate_framing_headers(lines: &[&str]) -> Result<&'static str, &'static str> {
    let (mut has_cl, mut has_te) = (false, false);
    for &line in lines {
        if line.starts_with([' ', '\t']) { return Err("obs-fold rejected"); }
        let (name, raw_val) = line.split_once(':').ok_or("malformed header")?;
        if name.is_empty() || !name.bytes().all(is_http_token) { return Err("bad name"); }
        if raw_val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err("control byte in header value");
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            let valid = !has_cl && !val.is_empty()
                && val.bytes().all(|b| b.is_ascii_digit()) && val.parse::<usize>().is_ok();
            if !valid { return Err("bad CL"); }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.eq_ignore_ascii_case("chunked") { return Err("TE.TE rejected"); }
            has_te = true;
        }
    }
    match (has_cl, has_te) {
        (true, true) => Err("CL.TE rejected"),
        (false, true) => Ok("chunked"),
        (true, false) => Ok("content-length"),
        (false, false) => Ok("no-body"),
    }
}

assert_eq!(validate_framing_headers(&["X_Custom: ok", "Content-Length: 4"]), Ok("content-length"));
assert!(validate_framing_headers(&["X-Val: bad\x00byte"]).is_err());
assert!(validate_framing_headers(&["Content-Length: 6", "Transfer-Encoding: chunked"]).is_err());
println!("RFC 9112 HTTP/1.1 framing invariants verified");
// RFC 9112 HTTP/1.1 framing invariants verified
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `127.0.0.1` و`169.254.169.254` كنص (`String`) ضد `SSRF`؟** لأن تمثيلات `IP` متعددة (عشري، ثماني، ست عشري، `IPv4-mapped IPv6`، `NAT64`، وإعادة توجيه `DNS`). التحويل إلى `std::net::IpAddr` بعد حل `DNS` وتثبيت `SocketAddr` هو الطريقة الوحيدة التي تقضي على التباين النصي و`DNS Rebinding` معًا.
- **لماذا يكسر `HTTP/2` من الطرف إلى الطرف (`End-to-End HTTP/2`) تهريب `CL.TE`/`TE.CL` من الجذر؟** لأن `HTTP/2` بروتوكول ثنائي مؤطَّر بطول صريح في كل إطار (`DATA` Frame Length) ولا يعتمد على فواصل `\r\n` النصية؛ لكن متى يتوقف هذا الأمان؟ فور إدخال وكيل حافة يُخفض `HTTP/2` أو `HTTP/3` إلى `HTTP/1.1` نحو الخادم الخلفي، فتعود هجمات `H2.CL` و`H2.TE` و`H3.CL` ما لم يفرض الوكيل قواعد `RFC 9113/9114` الصارمة.

## خطأ شائع

> **الخطأ:** فحص رابط المستخدم عبر `dns_lookup` أولًا ثم تمرير الرابط الأصلي `https://user-host.com` إلى `reqwest::get` (ما يفتح نافذة `DNS Rebinding`)، أو قبول طلب يحمل `Content-Length` و`Transfer-Encoding` معًا والترجيح بينهما بدل رفضه.
> **التصحيح:** استخدم **`Resolve-Once + Pinned SocketAddr`** عبر `Client::builder().resolve(host, pinned).redirect(Policy::none())` مع التحقق من `host` قبل بناء الرابط، وفعّل **`IMDSv2`**، واعتمد **`RFC 9112/9113`** برفض أي غموض تأطير أو تعارض بين `:authority` و`Host` فورًا.

## توقّع النتيجة

أي من عناوين `IP` التالية يُمرّره حارس `is_public_ip_mini` وأيها يرفضه؟

```rust
use std::net::{IpAddr, Ipv6Addr};

fn is_public_ip_mini(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local()),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return !(mapped.is_private() || mapped.is_loopback() || mapped.is_link_local());
            }
            (v6.segments()[0] & 0xe000) == 0x2000
        }
    }
}

let cases = [
    IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), // ::ffff:169.254.169.254
    "64:ff9b::169.254.169.254".parse().unwrap(),                       // NAT64
    "93.184.216.34".parse().unwrap(),                                  // Public IPv4
    "2606:4700:4700::1111".parse().unwrap(),                           // Global Unicast IPv6
];
for ip in cases {
    println!("{ip} => {}", is_public_ip_mini(ip));
}
```

<details><summary>تحقق من توقعك</summary>

يرفض الأولَين (`false`) ويقبل الأخيرَين (`true`): العنوان `::ffff:169.254.169.254` يُفكّ تغليفه عبر `to_ipv4_mapped()` إلى `169.254.169.254` (وهو `link_local` لـ IMDS)، والعنوان `64:ff9b::...` يقع خارج نطاق Global Unicast (`2000::/3`)؛ بينما `93.184.216.34` و`2606:4700:4700::1111` عنوانان عامّان صالحان.
</details>

## تحدي

اكتب دالة `check_smuggling_headers(headers: &[(&str, &str)]) -> Result<(), &'static str>` ترفض أي طلب يحتوي على `Content-Length` و`Transfer-Encoding` معًا (`CL.TE`/`TE.CL`)، أو يكرّر `Content-Length`، أو يحتوي قيمة `Transfer-Encoding` غير `"chunked"` (دون حساسية لحالة الأحرف)، واختبر الحالات الأربع.

<details><summary>الحل المقترح</summary>

```rust
fn check_smuggling_headers(headers: &[(&str, &str)]) -> Result<(), &'static str> {
    let (mut has_cl, mut has_te) = (false, false);
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if has_cl || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("duplicate or invalid Content-Length");
            }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.trim().eq_ignore_ascii_case("chunked") {
                return Err("invalid or obfuscated Transfer-Encoding");
            }
            has_te = true;
        }
    }
    if has_cl && has_te {
        return Err("CL.TE / TE.CL smuggling rejected");
    }
    Ok(())
}

assert!(check_smuggling_headers(&[("Content-Length", "12")]).is_ok());
assert!(check_smuggling_headers(&[("Transfer-Encoding", "chunked")]).is_ok());
assert!(check_smuggling_headers(&[
    ("Content-Length", "6"),
    ("Transfer-Encoding", "chunked"),
]).is_err());
assert!(check_smuggling_headers(&[("Transfer-Encoding", "xchunked")]).is_err());
println!("HTTP smuggling header guard verified");
// HTTP smuggling header guard verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (بثّ `chunked` بصفر نسخ وتخفيض `HTTP/2` و`HTTP/3`)

بعد إتقان أساسيات `SSRF` وتأطير `HTTP/1.1`، يجمع هذا الملحق آليتين متقدمتين لوكلاء الحافة الإنتاجيين: بثّ جسم `chunked` بصفر تخصيص كومة، وآلة الحالة الصارمة لتخفيض `HTTP/2` (`RFC 9113`).

على عكس التجميع الكامل في `Vec<u8>`، يقرأ المكرّر الصفري كل قطعة من شريحة الذاكرة الأصلية ويعيدها فورًا بعد التحقق من سقف القطع وسقف الحجم الإجمالي.

### 1. بثّ جسم `Transfer-Encoding: chunked` بصفر نسخ (`ChunkedBodyIter<'a>`)

لتجنّب تهريب امتدادات القطع (`5;ext=smuggle\r\n`) واستنزاف الذاكرة (`Memory Exhaustion`)، نُغلّف الشريحة الخام داخل مكرّر صفري النسخ `ChunkedBodyIter<'a>` يُنتج `Result<&'a [u8], &'static str>` تحت حدود صريحة (`ChunkedDecodeLimits`):

```rust
#[derive(Clone, Copy)]
struct ChunkedLimits { max_tot: usize, max_n: usize, max_c: usize }
struct ChunkedBodyIter<'a> {
    rem: &'a [u8], lim: ChunkedLimits, chunks: usize, total: usize, done: bool,
}
impl<'a> ChunkedBodyIter<'a> {
    fn new(rem: &'a [u8], lim: ChunkedLimits) -> Self {
        Self { rem, lim, chunks: 0, total: 0, done: false }
    }
    fn fail(&mut self, m: &'static str) -> Option<Result<&'a [u8], &'static str>> {
        self.done = true;
        Some(Err(m))
    }
}
impl<'a> Iterator for ChunkedBodyIter<'a> {
    type Item = Result<&'a [u8], &'static str>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done { return None; }
        let Some(c) = self.rem.windows(2).position(|w| w == b"\r\n") else {
            return self.fail("no CRLF");
        };
        let (line, rest) = (&self.rem[..c], &self.rem[c + 2..]);
        if line.is_empty() || line.len() > 16 || !line.iter().all(u8::is_ascii_hexdigit) {
            return self.fail("bad chunk size or extension");
        }
        let Ok(sz) = usize::from_str_radix(std::str::from_utf8(line).unwrap_or(""), 16) else {
            return self.fail("overflow");
        };
        if sz == 0 {
            self.done = true;
            return (rest != b"\r\n").then_some(Err("trailing smuggled bytes"));
        }
        if self.chunks >= self.lim.max_n || sz > self.lim.max_c { return self.fail("limit"); }
        let Some(nt) = self.total.checked_add(sz).filter(|&t| t <= self.lim.max_tot) else {
            return self.fail("total limit");
        };
        let Some((d, t)) = rest.split_at_checked(sz) else { return self.fail("truncated"); };
        let Some(next) = t.strip_prefix(b"\r\n") else { return self.fail("missing CRLF"); };
        (self.rem, self.chunks, self.total) = (next, self.chunks + 1, nt);
        Some(Ok(d))
    }
}
let lim = ChunkedLimits { max_tot: 16, max_n: 3, max_c: 8 };
assert_eq!(ChunkedBodyIter::new(b"5\r\nhello\r\n0\r\n\r\n", lim).next(), Some(Ok(&b"hello"[..])));
assert!(ChunkedBodyIter::new(b"5;ext=1\r\nhello\r\n0\r\n\r\n", lim).next().unwrap().is_err());
```

### 2. آلة الحالة المغلقة لتخفيض `HTTP/2` إلى `HTTP/1.1` (`RFC 9113`)

عند تخفيض `HTTP/2` إلى `HTTP/1.1`، يجب إنفاذ قواعد `RFC 9113 §8.3` و`§8.5` في مرحلتين متسلسلتين باستخدام **نفس** مدقّق السلطة الصارم الذي يرفض أحرف التحكم و`?` و`#` ومقاطع DNS غير الصالحة، مع حصر `:scheme` في `http` أو `https` فقط:

| المرحلة / القاعدة | ما يُقبَل (`RFC 9113`) | ما يُرفَض فورًا ولماذا |
| --- | --- | --- |
| **1. ترتيب الترويسات الزائفة (`§8.3`)** | الرباعية `:method` و`:scheme` و`:authority` و`:path` قبل أي ترويسة عادية وبلا تكرار | أي ترويسة زائفة بعد عادية، أو مكرّرة، أو مجهولة مثل `:status` |
| **2. حصر `:scheme` و`:path` (`§8.3.1`)** | لغير `CONNECT`: `:scheme` حصريًا `http`/`https` و`:path` من ASCII المرئي بلا `#` يبدأ بـ `/` أو `OPTIONS *` | أي مخطط غير `http`/`https` (`ftp`/`urn`)، أو `#` أو بايت `>= 0x7f` في `:path` |
| **3. استثناء `CONNECT` (`§8.5`)** | `:method: CONNECT` مع `:authority` فقط، وبلا `:scheme` أو `:path` أو `content-length` وبجسم فارغ | `CONNECT` مع `:scheme` أو `:path` أو `content-length: 0` أو جسم غير فارغ |
| **4. السلطة و`H2.CL`/`H2.TE`** | تطابق `:authority` و`host` قياسيًا، `te: trailers` فقط، وتطابق `content-length` مع `actual_body_len` | `transfer-encoding`/`connection`/`upgrade`، أو اختلاف `:authority` عن `host` |

تتحقق المرحلة الأولى (`parse_strict_authority` + `collect_h2`) من ترتيب الترويسات الزائفة وحصر `:scheme` في `http`/`https` والسلطة الصارمة (ASCII، بلا تحكم أو `?` أو `#`، مع فحص مقاطع DNS):

```rust
use std::net::Ipv6Addr;

#[derive(Debug, PartialEq, Eq)]
enum ParsedHost { V6(Ipv6Addr), Dns(String) }
fn parse_strict_authority(v: &str) -> Option<(ParsedHost, Option<u16>)> {
    let bad = v.is_empty() || !v.is_ascii()
        || v.bytes().any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b));
    if bad { return None; }
    let port = |p: &str| {
        let ok = !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit());
        ok.then(|| p.parse::<u16>().ok().filter(|&n| n > 0)).flatten()
    };
    if let Some((ip, r)) = v.strip_prefix('[').and_then(|s| s.split_once(']')) {
        let p = if r.is_empty() { None } else { Some(port(r.strip_prefix(':')?)?) };
        return Some((ParsedHost::V6(ip.parse().ok()?), p));
    }
    let (h, p) = match v.split_once(':') { Some((h, p)) => (h, Some(port(p)?)), None => (v, None) };
    let valid_dns = !h.is_empty() && h.len() <= 253 && !h.starts_with('.') && !h.ends_with('.')
        && !h.contains("..") && h.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid_dns.then(|| (ParsedHost::Dns(h.to_ascii_lowercase()), p))
}

fn check_h2_scheme_and_auth(scheme: &str, authority: &str) -> Result<ParsedHost, &'static str> {
    if !matches!(scheme, "http" | "https") { return Err("invalid :scheme"); }
    parse_strict_authority(authority).map(|(h, _)| h).ok_or("invalid :authority")
}

assert_eq!(check_h2_scheme_and_auth("https", "api.ex:443"), Ok(ParsedHost::Dns("api.ex".into())));
let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
assert_eq!(check_h2_scheme_and_auth("https", "[2001:db8::1]"), Ok(ParsedHost::V6(v6)));
assert!(check_h2_scheme_and_auth("ftp", "api.example.com").is_err());
assert!(check_h2_scheme_and_auth("https", "api.ex?q=1").is_err());
assert!(check_h2_scheme_and_auth("https", "-bad.ex").is_err());
println!("RFC 9113 strict :scheme & authority gate verified");
// RFC 9113 strict :scheme & authority gate verified
```

وتُكمل المرحلة الثانية (`validate_h2_final`) فحص ترتيب الترويسات الزائفة قبل الترويسات العادية (`regular_seen`)، واستثناء CONNECT (`§8.5`)، وحصر `:scheme` و`:path` (بما فيها OPTIONS `*`)، ومطابقة `content-length` مع `actual_body_len` (والتنفيذ الموحّد الكامل في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs)):

```rust
fn validate_h2_final(
    headers: &[(&str, &str)], actual_body_len: usize,
) -> Result<(), &'static str> {
    let (mut regular_seen, mut method, mut scheme, mut path) = (false, None, None, None);
    let (mut has_auth, mut cl) = (false, None::<usize>);
    for &(k, v) in headers {
        if k.starts_with(':') {
            if regular_seen { return Err("pseudo-header after regular header"); }
            match k {
                ":method" if method.is_none() => method = Some(v),
                ":scheme" if scheme.is_none() => scheme = Some(v),
                ":path" if path.is_none() => path = Some(v),
                ":authority" if !has_auth => has_auth = true,
                _ => return Err("duplicate or unknown pseudo-header"),
            }
        } else {
            regular_seen = true;
            if k == "content-length" { cl = Some(v.parse::<usize>().map_err(|_| "bad CL")?); }
        }
    }
    let m = method.ok_or("missing :method")?;
    if m == "CONNECT" {
        if !has_auth || scheme.is_some() || path.is_some() || cl.is_some() { return Err("bad"); }
    } else {
        let (sc, pa) = (scheme.ok_or("missing :scheme")?, path.ok_or("missing :path")?);
        let ok_path = pa.starts_with('/') || (m == "OPTIONS" && pa == "*");
        if !matches!(sc, "http" | "https") || !ok_path || !has_auth { return Err("bad h2 req"); }
    }
    match cl {
        Some(n) if n != actual_body_len => Err("CL mismatch"),
        None if actual_body_len > 0 => Err("missing CL for non-empty body"),
        _ => Ok(()),
    }
}
assert!(validate_h2_final(&[(":method", "GET"), (":scheme", "https"),
    (":authority", "api.ex"), (":path", "/")], 0).is_ok());
assert!(validate_h2_final(&[("host", "api.ex"), (":method", "GET")], 0).is_err());
assert!(validate_h2_final(&[(":method", "CONNECT"), (":authority", "p:443"),
    ("content-length", "0")], 0).is_err());
assert!(validate_h2_final(&[(":method", "GET"), (":scheme", "https"),
    (":authority", "api.ex"), (":path", "/")], 5).is_err());
println!("RFC 9113 §8.3.1 & §8.5 final state-machine verified");
// RFC 9113 §8.3.1 & §8.5 final state-machine verified
```

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **Resolve-Once + فحص `IpAddr` (مع `to_ipv4_mapped` وقائمة سماح `2000::/3`) + تثبيت `SocketAddr`** مع قبول عناوين `IPv6` الحرفية بين قوسين وتعطيل `Redirects` وتفعيل **`IMDSv2`**.
- اعتمد **`HTTP/2` أو `HTTP/3` من الطرف إلى الطرف** وصرامة **`RFC 9112/9113/9114`** لرفض أي غموض تأطير (`CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`/`H2.TE`)، وحصر `:scheme` في `http`/`https`، وتوحيد مدقّق السلطة الصارم، مع بثّ قطع `chunked` عبر **`ChunkedBodyIter`** صفري النسخ.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1 Message Syntax](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
