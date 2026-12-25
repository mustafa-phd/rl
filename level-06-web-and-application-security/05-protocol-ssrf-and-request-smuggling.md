# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تستغل أخطر ثغرات طبقة الشبكة **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدع لجلب عنوان داخلي أو بيانات السحابة (**تزوير الطلبات من جانب الخادم `SSRF`**)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (**تهريب طلبات `HTTP` — `HTTP Request Smuggling`**) فيُسمّم المهاجم طلب المستخدم التالي.

**خريطة الدرس:** مختبر هجوم ودفاع `SSRF` في `Axum` ← `SSRF` وبيانات السحابة (`IMDSv2`) وقائمة السماح لـ `IPv4`/`IPv6` ← `DNS Rebinding` ونمط `PinnedPublicEndpoint` ← فخّ عناوين `IP` الرقمية في `reqwest` ← تهريب `HTTP/1.1` و`HTTP/2` و`HTTP/3` ← نوع السلطة ثلاثي المتغيرات `AuthorityHost<'a>` ← ملحق التحصين المتقدّم للإنتاج (`validate_webhook_target` و`ChunkedBodyIter` وتخفيض `HTTP/2`).

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) ثم [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (تستخدم `HostHeader` و`ValidatedAuthority` و`AuthorityHost<'a>` من [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر البداية (`Starter Lab`):** طبّق التمرين 1 (`is_safe_ssrf_ip`) وبقية تمارين البروتوكولات في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## 0. الهجوم أولًا: استغلال `SSRF` وإغلاقه في `Axum` (4 خطوات)

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

لنشغّل خادم **`Axum`** يقرأ هدف خطّاف الويب (`Webhook`) من ترويسة `X-Target-Ip` ويتحقق فقط من أنه غير فارغ دون فحص النطاقات الداخلية أو خدمة بيانات السحابة (`169.254.169.254`):

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn vuln_webhook(headers: HeaderMap) -> Result<String, StatusCode> {
    let target = headers.get("x-target-ip").and_then(|v| v.to_str().ok()).unwrap_or("");
    if target.is_empty() { return Err(StatusCode::BAD_REQUEST); }
    Ok(format!("fetching internal metadata from http://{target}/latest/meta-data/"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/webhook-check", get(vuln_webhook));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — تنفيذ الهجوم (`curl`)

يرسل المهاجم عنوان خدمة بيانات السحابة (`169.254.169.254`) في `X-Target-Ip`، فيقبله الخادم بـ `200 OK`:

```bash
curl -i -H "X-Target-Ip: 169.254.169.254" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 200 OK
# fetching internal metadata from http://169.254.169.254/latest/meta-data/
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

نجح الهجوم لأن الخادم عامل العنوان كنص خام ولم يحلّله إلى `std::net::IpAddr`. في الإصلاح التالي نتحقق من عمومية كلٍّ من `IPv4` (مع رفض `CGNAT` `100.64.0.0/10`) و`IPv6` (بعد فك تغليف `IPv4-mapped` وقبول العناوين العامة `2000::/3` باستثناء `6to4` `2002::/16` و`Teredo` `2001::/32` والتوثيقية):

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
fn is_pub_v4(v: Ipv4Addr) -> bool {
    let [a, b, ..] = v.octets();
    !(v.is_private()
        || v.is_loopback()
        || v.is_link_local()
        || v.is_unspecified()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b)))
}
fn is_pub_v6(v6: Ipv6Addr) -> bool {
    v6.to_ipv4_mapped().map_or_else(
        || {
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
        },
        is_pub_v4,
    )
}
async fn safe_webhook(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let ip: IpAddr = headers
        .get("x-target-ip")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if match ip {
        IpAddr::V4(v) => is_pub_v4(v),
        IpAddr::V6(v6) => is_pub_v6(v6),
    } {
        Ok("public target allowed")
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}
```

### الخطوة 4 — إعادة الهجوم نفسه (`curl`)

عند إعادة إرسال **نفس الهجوم** ضد الخادم المحصَّن يُرفَض العنوان الداخلي بـ `403 Forbidden`، بينما يمرّ كلٌّ من `IPv4` و`IPv6` العامَّين بأمان:

```bash
# 1) نفس هجوم SSRF ضد 169.254.169.254 يُرفَض الآن:
curl -i -H "X-Target-Ip: 169.254.169.254" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 403 Forbidden

# 2) عنوان IPv4 عام أو IPv6 عام صالح يمرّ بأمان:
curl -i -H "X-Target-Ip: 2606:4700:4700::1111" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 200 OK
# public target allowed
```

---

## 1. تزوير الطلبات من جانب الخادم (`SSRF`) و`IMDSv2` وفحص `IpAddr`

في هجوم **`SSRF`** يُرسل المهاجم رابطًا إلى خادمك ليقوم الخادم بالاتصال به نيابةً عنه والوصول إلى خدمات داخلية مثل **خدمة بيانات السحابة (`IMDS`)** على `169.254.169.254`.

**التشبيه:** `SSRF` يشبه زائرًا خارجيًا يطلب من ساعي البريد الداخلي إحضار ملف سري من خزنة الموظفين؛ الفحص النصي لاسم الغرفة لا يكفي إذا أعطاه الزائر رقم الغرفة بالنظام الثماني أو عبر نفق `IPv6`. **حدّ التشبيه:** فحص العنوان يغلق البوابة الأولى، ولا بد من إلزام **`IMDSv2`** (الذي يشترط طلب `PUT` برمز جلسة) وتعطيل `IMDSv1` في السحابة.

نرفض كل نطاقات `IPv4` غير العامة (`RFC 1918` و`Link-Local` و`CGNAT` `100.64.0.0/10` و`0.0.0.0/8` و`240.0.0.0/4`)، ونفكّ تغليف `IPv4-mapped IPv6` عبر `to_ipv4_mapped()`، ونرفض أنفاق `6to4` (`2002::/16`) و`Teredo` (`2001::/32`) و`NAT64`:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b)))
}
fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let s = v6.segments();
    (s[0] & 0xe000) == 0x2000
        && s[0] != 0x2002
        && !(s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
}
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => is_public_ipv4(v),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}
assert!(
    !is_public_ip("::ffff:100.64.0.1".parse().unwrap())
        && !is_public_ip("2002::1".parse().unwrap())
);
assert!(
    !is_public_ip("2001::1".parse().unwrap())
        && is_public_ip("2606:4700:4700::1111".parse().unwrap())
);
```

**تتبّع السطور:** ترفض الدالة `CGNAT` المغلَّف (`::ffff:100.64.0.1`) ونفق `6to4` (`2002::1`) ونفق `Teredo` (`2001::1`)، وتقبل `2606:4700:4700::1111` (وتجد القائمة الكاملة لنطاقات `RFC 6890` في الملحق).

---

## مثال عملي: هجوم `DNS Rebinding` ونمط `PinnedPublicEndpoint`

حتى بعد فحص الـ `IP`، يستطيع مهاجم يملك نطاقًا بمهلة صفرية (`TTL = 0`) إعادة عنوان عام وقت الفحص ثم `169.254.169.254` عند الاتصال الفعلي (**إعادة ربط `DNS` — `DNS Rebinding`**).

**التشبيه:** نمط **الحلّ مرة واحدة والتثبيت (`Resolve-Once + Pinning`)** يشبه قراءة عنوان البناية من الدليل مرة واحدة وكتابته على المظروف المغلق بدل سؤال الموظف مرتين حيث قد يغيّر الإجابة. **حدّ التشبيه:** يجب أيضًا تعطيل إعادة التوجيه (`Policy::none()`) حتى لا ينقلك `302` إلى عنوان داخلي.

نُغلّف المضيف و`SocketAddr` داخل `PinnedPublicEndpoint` مع قبول عناوين `IPv6` الحرفية بين قوسين (`[...]`) ورفض `@` و`\` وأحرف التحكم:

```rust
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
fn is_valid_webhook_host(host: &str) -> bool {
    if host.is_empty() || !host.is_ascii() {
        return false;
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v6.parse::<Ipv6Addr>().is_ok();
    }
    !host
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b"@/\\?#:[]".contains(&b))
}
struct PinnedPublicEndpoint {
    host: String,
    addr: SocketAddr,
}
impl PinnedPublicEndpoint {
    fn from_resolved(
        host: &str,
        addr: SocketAddr,
        is_pub: fn(IpAddr) -> bool,
    ) -> Result<Self, &'static str> {
        (is_valid_webhook_host(host) && is_pub(addr.ip()))
            .then(|| Self { host: host.into(), addr })
            .ok_or("SSRF blocked")
    }
}
let addr: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
let ep = PinnedPublicEndpoint::from_resolved("[2606:4700:4700::1111]", addr, |ip| {
    !ip.is_loopback()
})
.unwrap();
assert_eq!((ep.host.as_str(), ep.addr), ("[2606:4700:4700::1111]", addr));
```

**تتبّع السطور:** لا يُبنى `PinnedPublicEndpoint` إلا بعد اجتياز صيغة المضيف وفحص عمومية `addr.ip()`؛ لاحظ تمرير `is_pub` كمؤشر دالة صريح `fn(IpAddr) -> bool`.

### خطأ قريب (`Near-Miss`): تمرير رابط نصي خام بدل `PinnedPublicEndpoint`

عندما تشترط دالة إرسال خطّاف الويب نوعًا مثبّتًا `PinnedPublicEndpoint` بدل `&str`، يوقف المترجم تمرير أي رابط مستخدم خام قبل التشغيل:

```rust
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(_ep: PinnedPublicEndpoint) {}
let user_url = "http://169.254.169.254/latest/meta-data/";
// ❌ تمرير رابط المستخدم النصي مباشرة دون Resolve-Once + IP Check
dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
```

**لماذا يفشل؟** إجبار طبقة الشبكة على قبول `PinnedPublicEndpoint` يمنع استدعاء `reqwest::get(user_url)` مباشرة ويكفل مرور كل اتصال خارجي عبر التثبيت.

---

## 3. فخّ عناوين `IP` الرقمية في `reqwest::ClientBuilder::resolve`

**تحذير حرج:** دالة `.resolve(host, pinned)` في `reqwest` تتجاوز `DNS` **لأسماء النطاقات فقط**، لكنها **تتجاهل التثبيت إذا كان `host` عنوان `IP` رقميًا حرفيًا** مثل `127.0.0.1` أو `0x7f000001`!

**التشبيه:** `.resolve` يشبه دفتر هاتف يربط «الاسم» برقم هاتف محدّد؛ أما إذا كتبت رقمًا مباشرًا في خانة الاسم فيتصل الجهاز بالرقم المكتوب مباشرة متجاهلًا الدفتر. **حدّ التشبيه:** نغلق هذا الفخ بالتحقق من `pinned.ip()` ومطابقة أي `Host::Ipv4`/`Host::Ipv6` مع `pinned.ip()` حرفيًا.

```rust
// [خارجي: يتطلب reqwest = "0.12" و url = "2" و tokio = { version = "1", features = ["full"] }]
use reqwest::{Client, Url, redirect::Policy};
use std::net::{IpAddr, SocketAddr};
async fn fetch_webhook_safely(
    host: &str,
    pinned: SocketAddr,
    path: &str,
    is_public: fn(IpAddr) -> bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let bad_path = !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['@', '\\'])
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f);
    if !is_public(pinned.ip()) || bad_path {
        return Err("SSRF: non-public pinned IP or invalid path".into());
    }
    let parsed = Url::parse(&format!("https://{host}{path}"))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some(host) {
        return Err("scheme or host mismatch".into());
    }
    let lit = match parsed.host() {
        Some(url::Host::Ipv4(x)) => Some(IpAddr::V4(x)),
        Some(url::Host::Ipv6(x)) => Some(IpAddr::V6(x)),
        _ => None,
    };
    if lit.is_some_and(|ip| !is_public(ip) || ip != pinned.ip()) {
        return Err("SSRF: numeric IP literal bypass blocked".into());
    }
    let client = Client::builder()
        .resolve(host, pinned)
        .redirect(Policy::none())
        .timeout(std::time::Duration::from_secs(5))
        .build()?;
    Ok(client.get(parsed).send().await?.text().await?)
}
```

**تتبّع السطور:** تفحص الدالة `is_public(pinned.ip())` أولًا، وتتحقق من المسار والمخطط (`https`)، وترفض أي عنوان `IP` حرفي يخالف `pinned.ip()` (وتجد برهان `std` الكامل لرفض `0x7f000001` و`userinfo@` في الملحق).

---

## 4. تهريب طلبات `HTTP/1.1` (`CL.TE`/`TE.CL`/`TE.TE`) وخفض `HTTP/2` و`HTTP/3`

تقع ثغرة **تهريب طلبات `HTTP` (`HTTP Request Smuggling`)** عندما يختلف الوكيل العكسي والخادم الخلفي على حدود الطلب عبر اتصال `Keep-Alive` مشترك، فيلتصق ذيل طلب المهاجم ببداية طلب الضحية التالي (**تسميم طابور الطلبات `Request Queue Poisoning`**):

```text
  Attacker sends 1 HTTP/1.1 request with BOTH Content-Length & Transfer-Encoding:
    POST / HTTP/1.1  |  Content-Length: 6  |  Transfer-Encoding: chunked  |  Body: 0\r\n\r\nG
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

**التشبيه:** التهريب يشبه صندوقين يُحسب طول الأول عند البوابة بالوزن (`Content-Length`) وعند المخزن بعلامة نهاية الشريط (`Transfer-Encoding`)؛ فأي بقايا بعد العلامة تُضاف خطأً إلى صندوق العميل التالي. **حدّ التشبيه:** `End-to-End HTTP/2` أو `HTTP/3` يزيل هذا الغموض لأن كل إطار ثنائي يحمل طوله الصريح، لكن خفض البروتوكول إلى `HTTP/1.1` يُعيده ما لم تُطبَّق قواعد `RFC 9113`.

| النمط | حمولة الهجوم على مستوى البروتوكول | ثابت الحماية في Rust (`RFC 9112/9113/9114`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length: 6` مع `Transfer-Encoding: chunked` وجسم `0\r\n\r\nG` | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `CL` و`TE` بدل الترجيح |
| **`TE.CL`** | `Content-Length: 3` مع `Transfer-Encoding: chunked` وجسم `8\r\nSMUGGLED\r\n0\r\n\r\n` | فرض قاعدة تأطير واحدة ورفض أي بايتات ذيل بعد `0\r\n\r\n` |
| **`TE.TE`** | ترويسة مموّهة مثل `Transfer-Encoding: xchunked` أو مسافة قبل `:` أو `obs-fold` | `RFC 9112 §5.1–5.2`: رفض تكرار `TE` وأي قيمة غير `chunked` والمسافة قبل `:` |
| **`H2.CL` / `H2.TE`** | وكيل يخفض `HTTP/2` إلى `HTTP/1.1` فيُحقن `content-length: +5` أو `:authority` مخالف لـ `host` | تفعيل `End-to-End HTTP/2`؛ وعند الخفض إلزام `RFC 9113` بحظر `hop-by-hop` و`CR/LF` |
| **`HTTP/3 (QUIC)`** | وكيل حافة يخفض `HTTP/3` (`QPACK` فوق `QUIC`) إلى `HTTP/1.1` (`H3.CL`/`H3.H1`) | استخدام `HTTP/2` أو `HTTP/3` من الطرف إلى الطرف مع قواعد `RFC 9114` الصارمة |

---

## 5. نوع السلطة ثلاثي المتغيرات `AuthorityHost<'a>` (`RFC 9110`)

أول لبنة مشتركة بين `HTTP/1.1` و`HTTP/2` هي تحليل ترويسة `Host` أو `:authority` إلى النوع المغلق ثلاثي المتغيرات **`AuthorityHost<'a>`** المعتمد في [`authority-primitives`](../examples/authority-primitives/): إما اسم نطاق مختوم `DnsName(&'a str)`، أو عنوان `Ipv4(Ipv4Addr)`، أو `Ipv6(Ipv6Addr)`.

**التشبيه:** فصل اسم النطاق عن `IPv4` و`IPv6` في `enum` يشبه فرز البريد إلى ثلاثة صناديق واضحة بدل كيس نصي واحد؛ فلا يتسلّل `0x7f000001` أو `2130706433` بوصفه «اسم نطاق». **حدّ التشبيه:** يظل التحقق من تطابق `:authority` مع `Host` إلزاميًا في طبقة تخفيض `HTTP/2` (في الملحق).

```rust
use std::net::{Ipv4Addr, Ipv6Addr};
#[derive(Debug, PartialEq, Eq)]
enum AuthorityHost<'a> {
    DnsName(&'a str),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}
fn classify_host(host: &str) -> Option<AuthorityHost<'_>> {
    if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Some(AuthorityHost::Ipv6(v6.parse().ok()?));
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Some(AuthorityHost::Ipv4(v4));
    }
    let last = host.rsplit('.').next().unwrap_or("");
    let bad = host.is_empty()
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()));
    (!bad && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
        .then_some(AuthorityHost::DnsName(host))
}
assert_eq!(classify_host("127.0.0.1"), Some(AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST)));
assert_eq!(classify_host("0x7f000001"), None);
```

**تتبّع السطور:** يفرز `classify_host` عناوين `IPv6` و`IPv4` الحرفية أولًا، ويرفض التمثيل العشري أو الست‌عشري (`0x7f000001`) فلا يُعامل أبدًا كاسم نطاق.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `127.0.0.1` و`169.254.169.254` كنص (`String`) ضد `SSRF`؟** لأن تمثيلات `IP` متعددة (عشري، ثماني، ست‌عشري `0x7f000001`، `IPv4-mapped IPv6`، `CGNAT`، `6to4`، `Teredo`، `NAT64`، وإعادة توجيه `DNS`). التحويل إلى `IpAddr` بعد حل `DNS` وتثبيت `SocketAddr` يقضي على التباين النصي و`DNS Rebinding` معًا.
- **لماذا يكسر `HTTP/2` من الطرف إلى الطرف تهريب `CL.TE`/`TE.CL`؟** لأن `HTTP/2` بروتوكول ثنائي مؤطَّر بطول صريح في كل إطار؛ لكن متى يتوقف هذا الأمان؟ فور إدخال وكيل حافة يخفض `HTTP/2` إلى `HTTP/1.1` دون حظر `hop-by-hop` و`+5` في `Content-Length` وحقن `CR/LF`.

## خطأ شائع

> **الخطأ:** فحص رابط المستخدم عبر `dns_lookup` ثم تمرير الرابط الأصلي إلى `reqwest::get`، أو قبول `+5` في `Content-Length` لأن `usize::from_str` يقبل إشارة `+`، أو اعتبار نهاية البث المبتور في `chunked` نهايةً سليمة (`None`).
> **التصحيح:** استخدم **`Resolve-Once + Pinned SocketAddr`** مع فحص `is_public_ip(pin.ip())`، وافحص `is_ascii_digit()` قبل `parse::<usize>()`، وأعد خطأً صريحًا عند بتر بث `chunked`.

## توقّع النتيجة

أي من عناوين `IP` التالية يمرّره حارس `is_public_ip_mini` وأيها يرفضه؟

```rust
use std::net::{IpAddr, Ipv6Addr};
fn is_public_ip_mini(ip: IpAddr) -> bool {
    let pub_v4 =
        |v: std::net::Ipv4Addr| !(v.is_private() || v.is_loopback() || v.is_link_local());
    match ip {
        IpAddr::V4(v4) => pub_v4(v4),
        IpAddr::V6(v6) => {
            v6.to_ipv4_mapped().map_or((v6.segments()[0] & 0xe000) == 0x2000, pub_v4)
        }
    }
}
for ip in [
    IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), // ::ffff:169.254.169.254
    "64:ff9b::169.254.169.254".parse().unwrap(),                      // NAT64
    "93.184.216.34".parse().unwrap(),                                 // Public IPv4
    "2606:4700:4700::1111".parse().unwrap(),                          // Global Unicast IPv6
] {
    println!("{ip} => {}", is_public_ip_mini(ip));
}
```

<details><summary>تحقق من توقعك</summary>

يرفض الأولَين (`false`) ويقبل الأخيرَين (`true`): العنوان `::ffff:169.254.169.254` يُفكّ تغليفه عبر `to_ipv4_mapped()` إلى `169.254.169.254` (`link_local`)، و`64:ff9b::...` خارج نطاق `2000::/3`؛ بينما `93.184.216.34` و`2606:4700:4700::1111` عنوانان عامّان صالحان.
</details>

## تحدي

اكتب دالة `check_smuggling_headers(headers: &[(&str, &str)]) -> Result<(), &'static str>` ترفض أي طلب يحتوي على `Content-Length` و`Transfer-Encoding` معًا (`CL.TE`/`TE.CL`)، أو يكرّر `Content-Length` أو يضع إشارة `+` مثل `+5`، أو يحتوي قيمة `Transfer-Encoding` غير `"chunked"`، واختبر الحالات.

<details><summary>الحل المقترح</summary>

```rust
fn check_smuggling_headers(headers: &[(&str, &str)]) -> Result<(), &'static str> {
    let (mut has_cl, mut has_te) = (false, false);
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if has_cl || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("bad or duplicate CL");
            }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.trim().eq_ignore_ascii_case("chunked") {
                return Err("invalid or obfuscated TE");
            }
            has_te = true;
        }
    }
    if has_cl && has_te {
        return Err("CL.TE / TE.CL smuggling rejected");
    }
    Ok(())
}
assert!(
    check_smuggling_headers(&[("Content-Length", "12")]).is_ok()
        && check_smuggling_headers(&[("Content-Length", "+5")]).is_err()
        && check_smuggling_headers(&[
            ("Content-Length", "6"),
            ("Transfer-Encoding", "chunked")
        ])
        .is_err()
);
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (حارس الصادر الكامل وبثّ `chunked` وتخفيض `HTTP/2`)

يجمع هذا الملحق الحراس الإنتاجيين الكاملين المتطابقين مع [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) و[`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs):

### 1. برهان الصادر الكامل (`validate_webhook_target`) ضد `CGNAT`/`6to4`/`Teredo`/`0x`

يتحقق `validate_webhook_target` من عمومية `pin.ip()` عبر `is_public_pin` (شاملًا `CGNAT` `100.64.0.0/10` و`6to4` `2002::/16` و`Teredo` `2001::/32` و`IPv4-mapped`).
كما يرفض بايتات التحكم و`\` و`userinfo@` وعناوين `0x7f000001` الست‌عشرية، وأي اختلاف بين `IP` أو المنفذ في الرابط وبين `pin` المثبَّت (`pin.port() != p || ip.is_some_and(|x| x != pin.ip())`).
اختبر الدالة على حالات الالتفاف الحقيقية أدناه:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
fn is_public_pin(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !v.is_private() && !v.is_loopback() && !v.is_link_local()
            && !matches!(v.octets(), [0 | 240.., ..] | [100, 64..=127, ..]),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| {
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000 && s[0] != 0x2002
                && !(s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
        }, |v| is_public_pin(IpAddr::V4(v))),
    }
}
fn is_valid_dns(h: &str) -> bool {
    let last = h.rsplit('.').next().unwrap_or("");
    let num = last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));
    !h.is_empty() && h.len() <= 253 && !h.starts_with('.') && !h.ends_with('.') && !num
        && !h.contains("..") && !h.eq_ignore_ascii_case("localhost")
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-')
            && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
fn validate_webhook_target(url: &str, pin: SocketAddr) -> Result<(), &'static str> {
    if !is_public_pin(pin.ip()) || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err("non-public pin or bad url");
    }
    let a = url.strip_prefix("https://").ok_or("https")?.split(['/', '?', '#']).next().unwrap();
    if a.is_empty() || a.contains('@') { return Err("bad authority"); }
    let port = |s: &str| (!s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse::<u16>().ok().filter(|&n| n > 0)).flatten().ok_or("bad port");
    let (ip, p) = if let Some((v6, r)) = a.strip_prefix('[').and_then(|s| s.split_once(']')) {
        (Some(IpAddr::V6(v6.parse::<Ipv6Addr>().map_err(|_| "v6")?)),
            if r.is_empty() { 443 } else { port(r.strip_prefix(':').ok_or("p")?)? })
    } else {
        let (h, prt) = a.split_once(':').map_or(Ok((a, 443)), |(h, ps)| Ok((h, port(ps)?)))?;
        let parsed = h.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
        if parsed.is_none() && !is_valid_dns(h) { return Err("bad dns"); }
        (parsed, prt)
    };
    if pin.port() != p || ip.is_some_and(|x| x != pin.ip()) { Err("SSRF mismatch") } else { Ok(()) }
}
let pin: SocketAddr = "93.184.216.34:443".parse().unwrap();
assert!(validate_webhook_target("https://u@127.0.0.1/x", pin).is_err());
```

### 2. محلّل السلطة الموحَّد (`parse_authority` — `RFC 9110`)

يوحّد `parse_authority` تحليل ترويسة `Host` في `HTTP/1.1` وترويسة `:authority` في `HTTP/2` في تعداد واحد `AuthorityHost<'a>`.
ترفض الدالة أي محارف غير ASCII أو `userinfo@` أو منافذ تبدأ بصفر (`:080`) أو عناوين `0x` الست‌عشرية، وتقارن أسماء النطاق دون حساسية لحالة الأحرف عبر `ValidatedDnsName<'a>`.
وبذلك لا يقع أي تفاوت بين الوكيل والخادم الخلفي حول اسم المضيف:

```rust
use std::net::{Ipv4Addr, Ipv6Addr};
#[derive(Debug, Clone, Copy, Eq)]
struct ValidatedDnsName<'a>(&'a str);
impl PartialEq for ValidatedDnsName<'_> {
    fn eq(&self, other: &Self) -> bool { self.0.eq_ignore_ascii_case(other.0) }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorityHost<'a> { DnsName(ValidatedDnsName<'a>), Ipv4(Ipv4Addr), Ipv6(Ipv6Addr) }
fn parse_authority(val: &str) -> Option<(AuthorityHost<'_>, Option<u16>)> {
    if val.is_empty() || !val.is_ascii()
        || val.bytes().any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b))
    {
        return None;
    }
    let port = |p: &str| {
        (!p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u16>().ok().filter(|&n| n > 0)).flatten()
    };
    if let Some((ip, r)) = val.strip_prefix('[').and_then(|s| s.split_once(']')) {
        let prt = if r.is_empty() { None } else { Some(port(r.strip_prefix(':')?)?) };
        return Some((AuthorityHost::Ipv6(ip.parse().ok()?), prt));
    }
    let (h, p) = match val.split_once(':') {
        Some((h, p)) => (h, Some(port(p)?)),
        None => (val, None),
    };
    if let Ok(v4) = h.parse::<Ipv4Addr>() { return Some((AuthorityHost::Ipv4(v4), p)); }
    let last = h.rsplit('.').next().unwrap_or("");
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    let bad_end = last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit()));
    let valid_dns = !h.is_empty() && h.len() <= 253 && !h.starts_with('.') && !h.ends_with('.')
        && !h.contains("..") && !bad_end
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-')
            && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    valid_dns.then_some((AuthorityHost::DnsName(ValidatedDnsName(h)), p))
}
let lo = Some((AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST), Some(8080)));
assert_eq!(parse_authority("127.0.0.1:8080"), lo);
assert_eq!(parse_authority("API.Ex.com:443"), parse_authority("api.ex.com:443"));
assert!(parse_authority("0x7f000001").is_none());
```

### 3. مدقّق تأطير `HTTP/1.1` (`validate_framing_headers` — `RFC 9112`)

يرفض هذا المدقّق الأسطر المطوية (`obs-fold`) وأسماء الترويسات خارج رموز `HTTP` وبايتات التحكم داخل القيم.
كما يفرض صرامة `RFC 9112` برفض اجتماع `Content-Length` مع `Transfer-Encoding` (`CL.TE`/`TE.CL`)، ورفض أي إشارة `+` في `Content-Length` مثل `+5`، ورفض أي `Transfer-Encoding` غير `chunked`.
لاحظ كيف تمرّ الترويسات الصالحة وتُرفض محاولات التهريب فورًا:

```rust
fn is_http_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}
fn validate_framing_headers(lines: &[&str]) -> Result<&'static str, &'static str> {
    let (mut has_cl, mut has_te) = (false, false);
    for &line in lines {
        if line.starts_with([' ', '\t']) { return Err("obs-fold rejected"); }
        let (name, raw_val) = line.split_once(':').ok_or("malformed header")?;
        if name.is_empty() || !name.bytes().all(is_http_token) { return Err("bad header name"); }
        if raw_val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err("control byte in header value");
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            let ok = !has_cl && !val.is_empty()
                && val.bytes().all(|b| b.is_ascii_digit()) && val.parse::<usize>().is_ok();
            if !ok { return Err("bad CL"); }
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
        _ => Ok("no-body"),
    }
}
assert_eq!(validate_framing_headers(&["X_Custom: ok", "Content-Length: 4"]), Ok("content-length"));
assert!(validate_framing_headers(&["Content-Length: +5"]).is_err());
assert!(validate_framing_headers(&["Content-Length: 6", "Transfer-Encoding: chunked"]).is_err());
```

### 4. بثّ جسم `Transfer-Encoding: chunked` بصفر نسخ (`ChunkedBodyIter<'a>`)

يعيد `ChunkedBodyIter<'a>` خطأً صريحًا (`Err("truncated")`) عند بتر البث قبل `\r\n` بدل التوقف الصامت بـ `None`.
كما يفرض سقوفًا صارمة لحجم القطعة الواحدة وعدد القطع والحجم الإجمالي عبر `checked_add` و`split_at_checked` بصفر نسخ.
ويرفض أي امتدادات قطع أو بايتات ذيل مهربة بعد القطعة الصفرية `0\r\n\r\n`:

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
            return self.fail("truncated chunked");
        };
        let (line, rest) = (&self.rem[..c], &self.rem[c + 2..]);
        if line.is_empty() || line.len() > 16 || !line.iter().all(u8::is_ascii_hexdigit) {
            return self.fail("bad chunk size");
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
        let Some((d, t)) = rest.split_at_checked(sz) else { return self.fail("trunc"); };
        let Some(next) = t.strip_prefix(b"\r\n") else { return self.fail("missing CRLF"); };
        (self.rem, self.chunks, self.total) = (next, self.chunks + 1, nt);
        Some(Ok(d))
    }
}
let l = ChunkedLimits { max_tot: 16, max_n: 4, max_c: 8 };
assert_eq!(ChunkedBodyIter::new(b"4\r\nRust\r\n0\r\n\r\n", l).next(), Some(Ok(&b"Rust"[..])));
assert!(ChunkedBodyIter::new(b"4\r\nRust\r\n", l).collect::<Result<Vec<_>, _>>().is_err());
```

### 5. آلة الحالة المغلقة لتخفيض `HTTP/2` إلى `HTTP/1.1` (`RFC 9113`)

تفرض `validate_h2_final` قواعد `RFC 9113 §8.3` و`§8.5`: ترتيب الترويسات الزائفة قبل العادية، وحظر `hop-by-hop` مع قبول `te: trailers` فقط، ورفض `CR`/`LF` وبايتات التحكم في `:path` وقيم الترويسات.
كما ترفض `+5` في `content-length` وتتحقق من تطابق طول الجسم الفعلي `body_len` ومن تطابق `:authority` مع `host` عبر `auth.zip(host)`.
اختبر الآلة على طلب صالح، وعلى `content-length: +5`، وعلى حقن `CR/LF` في `:path`:

```rust
fn validate_h2_final(hdrs: &[(&str, &str)], body_len: usize) -> Result<(), &'static str> {
    let (mut reg, mut m, mut sc, mut pa) = (false, None, None, None);
    let (mut auth, mut host, mut cl) = (None::<&str>, None::<&str>, None::<usize>);
    for &(k, v) in hdrs {
        if v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0 | 0x7f) || (b < 0x20 && b != b'\t')) {
            return Err("CRLF or control byte");
        }
        match k {
            _ if k.starts_with(':') && reg => return Err("pseudo after regular"),
            ":method" if m.is_none() => m = Some(v),
            ":scheme" if sc.is_none() => sc = Some(v),
            ":path" if pa.is_none() => pa = Some(v),
            ":authority" if auth.is_none() => auth = Some(v),
            _ if k.starts_with(':') => return Err("dup/unknown pseudo"),
            _ if k.bytes().any(|b| b.is_ascii_uppercase()) => return Err("uppercase"),
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection"
            | "upgrade" => return Err("hop-by-hop forbidden"),
            "te" if !v.eq_ignore_ascii_case("trailers") => return Err("bad te"),
            "host" if host.replace(v).is_some() => return Err("dup host"),
            "content-length" if cl.is_none() && !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit()) => {
                reg = true;
                cl = Some(v.parse().map_err(|_| "bad CL")?);
            }
            "content-length" => return Err("bad/dup CL"),
            _ => reg = true,
        }
    }
    let m = m.ok_or("no :method")?;
    if m != "CONNECT" {
        let (s, p) = (sc.ok_or("no :scheme")?, pa.ok_or("no :path")?);
        if !matches!(s, "http" | "https") || p.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#')
            || !(p.starts_with('/') || (m == "OPTIONS" && p == "*")) { return Err("bad h2"); }
    } else if auth.is_none() || sc.is_some() || pa.is_some() || cl.is_some() {
        return Err("invalid CONNECT");
    }
    let bad = (auth.is_none() && host.is_none()) || cl.map_or(body_len > 0, |n| n != body_len);
    let mm = auth.zip(host).is_some_and(|(a, h)| !a.eq_ignore_ascii_case(h));
    if bad || mm { Err("authority or CL mismatch") } else { Ok(()) }
}
let ok = [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "a.ex")];
let plus = [(":method", "POST"), (":scheme", "https"), (":path", "/"),
    (":authority", "a.ex"), ("content-length", "+5")];
assert!(validate_h2_final(&ok, 0).is_ok() && validate_h2_final(&plus, 5).is_err());
```

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **Resolve-Once + فحص `IpAddr` (مع `to_ipv4_mapped` ورفض `CGNAT`/`6to4`/`Teredo`/`0x` hex) + تثبيت `SocketAddr`** وقبول `IPv6` العام وتعطيل `Redirects` وتفعيل **`IMDSv2`**.
- اعتمد **`HTTP/2` أو `HTTP/3` من الطرف إلى الطرف** وصرامة **`RFC 9112/9113/9114`** لرفض أي غموض تأطير (`CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`/`+5` CL/`CR/LF`)، وتوحيد تحليل السلطة على **`AuthorityHost<'a>`**، وإعادة خطأ صريح عند بتر بثّ `chunked`.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
