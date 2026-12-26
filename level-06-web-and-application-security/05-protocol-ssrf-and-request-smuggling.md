# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تستغل أخطر ثغرات طبقة الشبكة **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدع لجلب عنوان داخلي أو بيانات السحابة (**تزوير الطلبات من جانب الخادم `SSRF`**)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (**تهريب طلبات `HTTP` — `HTTP Request Smuggling`**) فيُسمّم المهاجم طلب المستخدم التالي.

**خريطة الدرس:** مختبر هجوم ودفاع `SSRF` في `Axum` ← `SSRF` وبيانات السحابة (`IMDSv2`) وفحص `IpAddr` ← `DNS Rebinding` ونمط `PinnedPublicEndpoint` ← فخّ عناوين `IP` الرقمية في `reqwest` ← تهريب `HTTP/1.1` ← تهريب الطلبات عند خفض `HTTP/2` و`HTTP/3` ← نوع السلطة ثلاثي المتغيرات `AuthorityHost<'a>` ← ملحق التحصين المتقدّم للإنتاج (`validate_webhook_target` و`ChunkedBodyIter` وتخفيض `HTTP/2`).

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) ثم [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (تستخدم `HostHeader` و`ValidatedAuthority` و`AuthorityHost<'a>` من [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر البداية (`Starter Lab`):** طبّق التمرين 1 (`is_safe_ssrf_ip`) وبقية تمارين البروتوكولات في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## 0. الهجوم أولًا: استغلال `SSRF` وإغلاقه في `Axum` (4 خطوات)

**التشبيه:** تمرير عنوان `X-Target-Ip` خام إلى طلب صادر يشبه موظف استقبال يرسل ساعي البريد إلى أي غرفة يكتبها زائر على ورقة دون التحقق إن كانت الغرفة داخلية سرية؛ **حدّ التشبيه** أن فحص `IpAddr` يمنع العناوين الخاصة المباشرة، لكن الإنتاج يتطلب أيضًا تثبيت الـ `SocketAddr` بعد حلّ `DNS` مرة واحدة ضد `DNS Rebinding`.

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

**ما يحدث خطوة خطوة:**
1. يقرأ `vuln_webhook` ترويسة `x-target-ip` كنص خام من `HeaderMap` ويرفضها فقط إذا كانت فارغة بـ `StatusCode::BAD_REQUEST`.
2. لا يحلّل المعالج العنوان إلى نوع عنوان شبكة ولا يرفض النطاقات الداخلية أو `169.254.169.254`.
3. يُدمج العنوان مباشرةً في رابط بيانات السحابة `http://{target}/latest/meta-data/` ويعيده بـ `200 OK`.

### الخطوة 2 — تنفيذ الهجوم (`curl`)

يرسل المهاجم عنوان خدمة بيانات السحابة (`169.254.169.254`) في `X-Target-Ip`، فيقبله الخادم بـ `200 OK`:

```bash
curl -i -H "X-Target-Ip: 169.254.169.254" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 200 OK
# fetching internal metadata from http://169.254.169.254/latest/meta-data/
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

نجح الهجوم لأن الخادم عامل العنوان كنص خام ولم يحلّله إلى `std::net::IpAddr`. في الإصلاح التالي نتحقق من عمومية `IPv4` (برفض النطاقات الخاصة والـ `Link-Local` و**البث المتعدد `Multicast` `224.0.0.0/4`** و**نطاق ترجمة عناوين شركات الاتصالات `CGNAT` `100.64.0.0/10`**) و`IPv6` (بعد فك تغليف `IPv4-mapped` وقبول العناوين العامة `2000::/3` فقط باستثناء **نفق `6to4`** `2002::/16` و**نفق `Teredo`** `2001::/32` والتوثيقية) مع تشغيل خادم `Axum` كاملًا:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
use std::net::{IpAddr, Ipv4Addr};
fn is_pub_v4(v: Ipv4Addr) -> bool { !(v.is_private() || v.is_loopback() || v.is_link_local()
    || v.is_unspecified() || v.is_broadcast() || v.is_documentation() || v.is_multicast()
  || matches!(v.octets(),[0|240..,..]|[100,64..=127,..]|[192,0,0,_]|[192,88,99,_]|[198,18|19,..])) }
fn is_pub_ip(a: IpAddr) -> bool { match a { IpAddr::V4(v) => is_pub_v4(v), IpAddr::V6(v) =>
  v.to_ipv4_mapped().map_or(matches!(v.segments(), [a,..] if a>>13==1 && a!=0x2002) && !matches!(
    v.segments(), [0x2001,0|0xdb8|16..=47,..]|[0x2001,2,0,..]|[0x3fff,0..4096,..]), is_pub_v4) } }
async fn safe_webhook(h: HeaderMap) -> Result<&'static str, StatusCode> {
    h.get("x-target-ip").and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok())
  .filter(|&a| is_pub_ip(a)).map_or(Err(StatusCode::FORBIDDEN), |_| Ok("public target allowed")) }
#[tokio::main] async fn main() -> std::io::Result<()> {
    let l = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(l, Router::new().route("/webhook-check", get(safe_webhook))).await }
```

**ما يحدث خطوة خطوة:**
1. يحلّل `safe_webhook` قيمة `x-target-ip` إلى `std::net::IpAddr` عبر `s.parse().ok()` ويرفض أي نص غير صالح.
2. تفحص `is_pub_ip` عناوين `IPv4` عبر `is_pub_v4` (رافضةً الخاصة والـ `Link-Local` و`Multicast` و`CGNAT`) وتفكّ تغليف `to_ipv4_mapped()` لعناوين `IPv6` مع رفض أنفاق `6to4` و`Teredo`.
3. يُمرّر `filter(|&a| is_pub_ip(a))` العناوين العامة الصالحة فقط ويعيد `StatusCode::FORBIDDEN` لأي عنوان داخلي أو محجوز.

### الخطوة 4 — إعادة الهجوم نفسه (`curl`)

عند إعادة إرسال **نفس الهجوم** ضد الخادم المحصَّن يُرفَض العنوان الداخلي (`169.254.169.254` وكذلك البث المتعدد `224.0.0.1`) بـ `403 Forbidden`، بينما يمرّ كلٌّ من `IPv4` و`IPv6` العامَّين بأمان:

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

**المشكلة في جملة:** يُرسل المهاجم رابطًا إلى خادمك ليقوم الخادم بالاتصال به نيابةً عنه والوصول إلى خدمات داخلية مثل **خدمة بيانات السحابة (`IMDS`)** على `169.254.169.254` أو شبكات داخلية محجوزة.

**تشبيه حسي واضح:** `SSRF` يشبه زائرًا خارجيًا يطلب من ساعي البريد الداخلي إحضار ملف سري من خزنة الموظفين؛ الفحص النصي لاسم الغرفة لا يكفي إذا أعطاه الزائر رقم الغرفة بالنظام الست‌عشري أو عبر نفق `IPv6`. **حدّ التشبيه:** فحص العنوان يغلق البوابة الأولى، ولا بد من إلزام **`IMDSv2`** (الذي يشترط طلب `PUT` برمز جلسة) وتعطيل `IMDSv1` في السحابة.

**كود قصير:** نرفض نطاقات `IPv4` غير العامة (الخاصة `RFC 1918`: `10/8` و`172.16/12` و`192.168/16`، و`Link-Local`، و**البث المتعدد `Multicast`** `224.0.0.0/4`، و **`CGNAT`** `100.64.0.0/10`، و`0/8` و`240/4`)، ونفكّ تغليف `IPv4-mapped IPv6` عبر `to_ipv4_mapped()` مع رفض **نفق `6to4`** (`2002::/16`) و **`Teredo`** (`2001::/32`) وترجمة `IPv6/IPv4` (**`NAT64`**):

```rust
use std::net::{IpAddr, Ipv4Addr};
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
        || ip.is_broadcast() || ip.is_documentation() || ip.is_multicast()
        || matches!(ip.octets(), [0|240..,..]|[100,64..=127,..]|[192,0,0,_]|[192,88,99,_]
            | [198,18|19,..])) }
fn is_public_ip(ip: IpAddr) -> bool { match ip {
    IpAddr::V4(v) => is_public_ipv4(v),
    IpAddr::V6(v6) => {
        if let Some(mapped) = v6.to_ipv4_mapped() { return is_public_ipv4(mapped); }
        let s = v6.segments();
        let r = s[0]==0x2001 && (matches!(s[1], 0|0x0db8|0x10..=0x2f) || (s[1]==2 && s[2]==0));
        (s[0] & 0xe000) == 0x2000 && s[0] != 0x2002 && !r && !(s[0] == 0x3fff && s[1] < 0x1000)
    } } }
assert!(!is_public_ip("224.0.0.1".parse().unwrap()) && !is_public_ip("3fff::1".parse().unwrap()));
```

**ما يحدث خطوة خطوة:**
1. تستبعد `is_public_ipv4` النطاقات الخاصة والحلقة المحلية و`Link-Local` والبث المتعدد (`224.0.0.1` عبر `is_multicast()`) ونطاق `CGNAT` (`100.64.0.0/10`) ونطاقات التوثيق.
2. تفكّ `is_public_ip` تغليف `::ffff:100.64.0.1` عبر `v6.to_ipv4_mapped()` فترفضه، وترفض نفق `6to4` (`2002::1`) ونفق `Teredo` (`2001::1`) و`3fff::/20` وتقبل `2606:4700:4700::1111` (وتجد التحقق الكامل في الملحق).

---

## 2. مثال عملي: هجوم `DNS Rebinding` ونمط `PinnedPublicEndpoint`

**المشكلة في جملة:** حتى بعد فحص الـ `IP`، يستطيع مهاجم يملك نطاقًا بمهلة صفرية (`TTL = 0`) إعادة عنوان عام وقت الفحص ثم `169.254.169.254` عند الاتصال الفعلي (**إعادة ربط `DNS` — `DNS Rebinding`**).

**تشبيه حسي واضح:** نمط **الحلّ مرة واحدة والتثبيت (`Resolve-Once + Pinning`)** يشبه قراءة عنوان البناية من الدليل مرة واحدة وكتابته على المظروف المغلق بدل سؤال الموظف مرتين حيث قد يغيّر الإجابة. **حدّ التشبيه:** يجب أيضًا تعطيل إعادة التوجيه (`Policy::none()`) حتى لا ينقلك `302` إلى عنوان داخلي.

**كود قصير:** نُغلّف المضيف و`SocketAddr` داخل `PinnedPublicEndpoint` مع قبول عناوين `IPv6` الحرفية بين قوسين (`[...]`) ورفض `@` و`\` وأحرف التحكم:

```rust
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
fn valid_host(h: &str) -> bool {
    if let Some(v) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v.parse::<Ipv6Addr>().is_ok();
    }
    !h.is_empty() && h.is_ascii()
        && !h.bytes().any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#:[]".contains(&b))
}
struct PinnedPublicEndpoint { host: String, addr: SocketAddr }
impl PinnedPublicEndpoint { fn new(h: &str, a: SocketAddr, ok: fn(IpAddr) -> bool) -> Option<Self> {
    (valid_host(h) && ok(a.ip())).then(|| Self { host: h.into(), addr: a }) } }
let e = PinnedPublicEndpoint::new("[::1]", "[::1]:443".parse().unwrap(), |_| true).unwrap();
assert_eq!((e.host.as_str(), e.addr.port()), ("[::1]", 443));
```

**ما يحدث خطوة خطوة:**
1. تتحقق `valid_host` من عناوين `IPv6` المحاطة بـ `[...]` عبر `Ipv6Addr`، وترفض لأسماء النطاقات أي بايت تحكم أو `@` أو `\` أو `?` أو `#`.
2. لا يُنشئ `PinnedPublicEndpoint::new` المثيل إلا عند نجاح `valid_host(h)` ومؤشر دالة الفحص `ok(a.ip())`.
3. يثبت التأكيد قبول `"[::1]"` مع المنفذ `443` وتخزين العنوان المثبّت داخل `PinnedPublicEndpoint`.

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

**المشكلة في جملة:** دالة `.resolve(host, pinned)` في `reqwest` تتجاوز `DNS` **لأسماء النطاقات فقط**، لكنها **تتجاهل التثبيت إذا كان `host` عنوان `IP` رقميًا حرفيًا** مثل `127.0.0.1` أو `0x7f000001`!

**تشبيه حسي واضح:** `.resolve` يشبه دفتر هاتف يربط «الاسم» برقم هاتف محدّد؛ أما إذا كتبت رقمًا مباشرًا في خانة الاسم فيتصل الجهاز بالرقم المكتوب مباشرة متجاهلًا الدفتر. **حدّ التشبيه:** نغلق هذا الفخ بالتحقق من `pinned.ip()` ومطابقة أي `Host::Ipv4`/`Host::Ipv6` مع `pinned.ip()` حرفيًا.

**كود قصير:** أولًا، التحقق من الرابط ومطابقة أي `IP` حرفي والمنفذ المحدَّد ضد `pin` قبل بناء العميل:

```rust
// [خارجي: يتطلب url = "2"]
use std::net::{IpAddr, SocketAddr};
use url::{Host, Url};
fn verify_pinned_url(h: &str, pin: SocketAddr, p: &str, ok: fn(IpAddr) -> bool)
    -> Result<Url, &'static str> {
    let bad = !p.starts_with('/') || p.starts_with("//") || p.contains(['@', '\\']);
    if !ok(pin.ip()) || bad { return Err("SSRF: bad pin or path"); }
    let u = Url::parse(&format!("https://{h}{p}")).map_err(|_| "bad url")?;
    if u.scheme() != "https" || u.host_str() != Some(h)
        || u.port_or_known_default() != Some(pin.port()) { return Err("mismatch"); }
    let lit = match u.host() { Some(Host::Ipv4(x)) => Some(IpAddr::V4(x)),
        Some(Host::Ipv6(x)) => Some(IpAddr::V6(x)), _ => None };
    if lit.is_some_and(|ip| !ok(ip) || ip != pin.ip()) { Err("IP bypass") } else { Ok(u) }
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `verify_pinned_url` أولًا أي `pin.ip()` غير عام أو مسار لا يبدأ بـ `/` أو يحوي `//` أو `@` أو `\`.
2. تحلّل الرابط بـ `Url::parse` وتطابق المخطط `https` واسم المضيف `u.host_str()` والمنفذ `u.port_or_known_default() == Some(pin.port())`.
3. تستخرج أي عنوان `Host::Ipv4` أو `Host::Ipv6` حرفي وتتحقق من مطابقته لـ `pin.ip()` وعموميته لإغلاق تجاوز `.resolve`.

ثانيًا، تمرير `Url` الموثّق إلى عميل `reqwest` مع `.resolve(host, pin)` والتحقق من المنفذ وتعطيل إعادة التوجيه (`Policy::none()`):

```rust
// [خارجي: يتطلب reqwest = "0.12" و url = "2"]
use reqwest::{Client, Url, redirect::Policy};
use std::net::{IpAddr, SocketAddr};
async fn send_pinned(host: &str, pin: SocketAddr, url: Url, pub_ip: fn(IpAddr) -> bool)
    -> Result<String, Box<dyn std::error::Error>> {
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let num = host.starts_with('[') || host.contains(':') || host.parse::<IpAddr>().is_ok()
        || last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")).is_some();
    let bad = url.scheme() != "https" || url.host_str() != Some(host)
        || url.port_or_known_default() != Some(pin.port())
        || !matches!(url.host(), Some(url::Host::Domain(_))) || !pub_ip(pin.ip());
    if num || bad { return Err("SSRF pin, port, or numeric IP blocked".into()); }
    let c = Client::builder().resolve(host, pin).redirect(Policy::none()).build()?;
    Ok(c.get(url).timeout(std::time::Duration::from_secs(5)).send().await?.text().await?) }
```

**ما يحدث خطوة خطوة:**
1. ترفض `send_pinned` أي مضيف رقمي أو `IPv6` أو ست‌عشري (`0x...`) وتتحقق من تطابق المخطط `https` والمضيف والمنفذ `pin.port()` وعمومية `pin.ip()`.
2. تبني عميل `reqwest` مع `.resolve(host, pin)` لتثبيت العنوان وتعطّل إعادة التوجيه عبر `.redirect(Policy::none())`.
3. ترسل الطلب بمهلة زمنية صارمة `5` ثوانٍ فلا يقفز الاتصال إلى منفذ مختلف أو شبكة داخلية (وتجد برهان `std` الكامل في الملحق).

---

## 4. تهريب طلبات `HTTP/1.1` (`CL.TE` و`TE.CL` و`TE.TE`)

**المشكلة في جملة:** تقع ثغرة **تهريب طلبات `HTTP` (`HTTP Request Smuggling`)** عندما يختلف الوكيل العكسي والخادم الخلفي على حدود الطلب عبر اتصال `Keep-Alive` مشترك، فيلتصق ذيل طلب المهاجم ببداية طلب الضحية التالي (**تسميم طابور الطلبات `Request Queue Poisoning`**).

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

**تشبيه حسي واضح:** التهريب يشبه صندوقين يُحسب طول الأول عند البوابة بالوزن (`Content-Length`) وعند المخزن بعلامة نهاية الشريط (`Transfer-Encoding`)؛ فأي بقايا بعد العلامة تُضاف خطأً إلى صندوق العميل التالي. **حدّ التشبيه:** حتى مع ترويسة واحدة، يمكن لمهاجم إرباك المحلّل بمسافة قبل `:` أو بـ **طيّ الأسطر القديم (`obs-fold` — استمرار قيمة ترويسة في سطر تالٍ يبدأ بمسافة أو جدولة)**.

| النمط | حمولة الهجوم في `HTTP/1.1` | ثابت الحماية في Rust (`RFC 9112`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length: 6` مع `Transfer-Encoding: chunked` وجسم `0\r\n\r\nG` | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `CL` و`TE` بدل الترجيح |
| **`TE.CL`** | `Content-Length: 3` مع `Transfer-Encoding: chunked` وجسم `8\r\nSMUGGLED\r\n0\r\n\r\n` | فرض قاعدة تأطير واحدة ورفض أي بايتات ذيل بعد `0\r\n\r\n` |
| **`TE.TE`** | ترويسة مموّهة مثل `Transfer-Encoding: xchunked` أو مسافة قبل `:` أو `obs-fold` | `RFC 9112 §5.1–5.2`: رفض تكرار `TE` وأي قيمة غير `chunked` والمسافة قبل `:` |

**كود قصير:** التحقق من أن كل اسم ترويسة غير فارغ وضمن بايتات `RFC 9110 tchar` (لرفض `"Transfer-Encoding "` بمسافة قبل `:`) مع رفض اجتماع `Content-Length` و`Transfer-Encoding` أو إشارة `+` (`RFC 9112`):

```rust
fn check_h1_framing(headers: &[(&str, &str)]) -> Result<(), &'static str> {
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let (mut cl, mut te) = (false, false);
    for &(name, val) in headers {
        if name.is_empty() || !name.bytes().all(tchar) { return Err("bad name"); }
        if name.eq_ignore_ascii_case("content-length") {
            if cl || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("bad CL"); }
            cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if te || !val.trim().eq_ignore_ascii_case("chunked") { return Err("bad TE"); }
            te = true;
        } }
    if cl && te { Err("CL.TE rejected") } else { Ok(()) } }
assert!(check_h1_framing(&[("Content-Length", "6"), ("Transfer-Encoding ", "chunked")]).is_err());
```

**ما يحدث خطوة خطوة:**
1. تتحقق `check_h1_framing` أن كل اسم ترويسة غير فارغ ومكوّن حصريًا من بايتات `tchar` وفق `RFC 9110`، فترفض `"Transfer-Encoding "` بمسافة قبل `:`.
2. تفرض أن تكون `Content-Length` وحيدة ومكوّنة من أرقام `ASCII` فقط، وأن تكون `Transfer-Encoding` وحيدة بقيمة `chunked` فقط.
3. ترفض اجتماع `cl && te` بخطأ `"CL.TE rejected"` لقطع التهريب بين الوكيل والخادم الخلفي.

---

## 5. تهريب الطلبات عند خفض البروتوكول (`HTTP/2` و`HTTP/3` Downgrade)

**المشكلة في جملة:** يحلّ `HTTP/2` و`HTTP/3` غموض حدود الطلبات عبر إطارات ثنائية بطول صريح، لكن إدخال وكيل حافة يخفض `HTTP/2` أو `HTTP/3` إلى `HTTP/1.1` يُعيد التهريب (**`H2.CL`** و **`H2.TE`** و **`H3.CL`**) إذا سُمح بحقن `CR`/`LF` أو ترويسات `hop-by-hop` أو بايتات غير ASCII في `:path`.

**تشبيه حسي واضح:** خفض `HTTP/2` إلى `HTTP/1.1` يشبه ترجمة وثيقة مرقّمة بجدول واضح إلى رسالة نصية متواصلة؛ إن لم تحظر الأسطر الجديدة داخل أسماء الحقول وقيمها، يستطيع المرسل كتابة بند جديد يزور توقيع الوثيقة. **حدّ التشبيه:** أفضل دفاع هو تفعيل **`End-to-End HTTP/2`** أو **`HTTP/3`** من الحافة حتى الخادم الخلفي؛ وعند استحالة ذلك نطبّق قواعد `RFC 9113`/`RFC 9114` الصارمة (كما في `validate_h2_final` بالملحق).

| النمط | حمولة الهجوم عند خفض البروتوكول | ثابت الحماية في Rust (`RFC 9113/9114`) |
| --- | --- | --- |
| **`H2.CL` / `H2.TE`** | حقن `content-length: +5` أو `\r\n` في اسم ترويسة أو قيمتها، أو `:authority` مخالف لـ `host` | رفض `CR`/`LF` وبايتات التحكم في **أسماء وقيم** الترويسات، وحظر `hop-by-hop` |
| **`HTTP/3 (QUIC)`** | وكيل حافة يخفض `HTTP/3` (ضغط الترويسات `QPACK` فوق بروتوكول النقل `QUIC`) إلى `HTTP/1.1` (`H3.CL`/`H3.H1`) | استخدام `HTTP/2` أو `HTTP/3` من الطرف إلى الطرف مع مطابقة `content-length` لطول الجسم |

**كود قصير:** رفض ترويسات `hop-by-hop` وحقن `\r`/`\n` وأي بايت غير ASCII (`>= 0x7f`) في `:path` عند خفض `HTTP/2`:

```rust
fn is_safe_h2_pair(name: &str, val: &str) -> bool {
    let is_tchar = |b: u8| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
    };
    let body = name.strip_prefix(':').unwrap_or(name);
    let ok_name = !body.is_empty() && body.bytes().all(is_tchar);
    let bad_val = val.bytes().any(|b| matches!(b, b'\r'|b'\n'|0|0x7f) || (b < 0x20 && b != b'\t'));
    let hop = matches!(name,
        "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade");
    let bad_path = name == ":path"
        && (val.is_empty() || val.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#'));
    ok_name && !bad_val && !hop && !bad_path
}
assert!(is_safe_h2_pair(":path", "/orders") && !is_safe_h2_pair("x\r\ny", "1"));
assert!(!is_safe_h2_pair("proxy-connection", "keep-alive") && !is_safe_h2_pair("keep-alive", "5"));
```

**ما يحدث خطوة خطوة:**
1. تتحقق `is_safe_h2_pair` من صلاحية اسم الترويسة بأحرف صغيرة فقط (`is_tchar`) وترفض `\r` و`\n` وبايتات التحكم داخل القيمة.
2. تحظر ترويسات `hop-by-hop` مثل `transfer-encoding` و`connection` و`keep-alive` و`proxy-connection` و`upgrade`.
3. ترفض في `:path` أي قيمة فارغة أو `#` أو بايت `<= 0x20` أو غير ASCII (`>= 0x7f`) قبل التحويل إلى `HTTP/1.1` (وتجد التحقق الكامل في `validate_h2_final` بالملحق).

---

## 6. نوع السلطة ثلاثي المتغيرات `AuthorityHost<'a>` (`RFC 9110`)

**المشكلة في جملة:** معاملة ترويسة `Host` أو `:authority` كنص واحد يتيح تمرير `0x7f000001` أو `2130706433` بوصفه «اسم نطاق»، ما يُحدث تفاوتًا بين الوكيل والخادم الخلفي.

**تشبيه حسي واضح:** فصل اسم النطاق عن `IPv4` و`IPv6` في `enum` ثلاثي المتغيرات يشبه فرز البريد إلى ثلاثة صناديق واضحة بدل كيس نصي واحد. **حدّ التشبيه:** يظل التحقق من تطابق `:authority` مع `Host` إلزاميًا في طبقة تخفيض `HTTP/2` (في الملحق).

**كود قصير:** تصنيف المضيف إلى `DnsName` أو `Ipv4` أو `Ipv6` مع رفض التمثيلات الرقمية والست‌عشرية:

```rust
use std::net::{Ipv4Addr, Ipv6Addr};
#[derive(Debug, PartialEq, Eq)]
enum AuthorityHost<'a> { DnsName(&'a str), Ipv4(Ipv4Addr), Ipv6(Ipv6Addr) }
fn classify_host(h: &str) -> Option<AuthorityHost<'_>> {
    if let Some(v) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Some(AuthorityHost::Ipv6(v.parse().ok()?)); }
    if let Ok(v4) = h.parse::<Ipv4Addr>() { return Some(AuthorityHost::Ipv4(v4)); }
    let last = h.rsplit('.').next().unwrap_or("");
    let bad = h.is_empty() || last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
            .is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit()));
    (!bad && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')))
        .then_some(AuthorityHost::DnsName(h))
}
assert_eq!(classify_host("127.0.0.1"), Some(AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST)));
```

**ما يحدث خطوة خطوة:**
1. تحاول `classify_host` تحليل المضيف أولًا كعنوان `IPv6` بين `[...]` ثم كعنوان `IPv4` حرفي وتُرجعه في المتغير المناسب من `AuthorityHost`.
2. تفحص المقطع الأخير `last` لرفض التمثيل الرقمي الخالص أو الست‌عشري (`0x7f000001`) فلا يُمرَّر كاسم نطاق.
3. لا تُعيد `AuthorityHost::DnsName(h)` إلا عند خلو الاسم من المحارف الشاذة ومطابقته لأحرف `ASCII` والشرطة والنقطة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `127.0.0.1` و`169.254.169.254` كنص (`String`) ضد `SSRF`؟** لأن تمثيلات `IP` متعددة (عشري، ثماني، ست‌عشري `0x7f000001`، `IPv4-mapped IPv6`، `Multicast`، `CGNAT`، `6to4`، `Teredo`، `NAT64`، وإعادة توجيه `DNS`). التحويل إلى `IpAddr` بعد حل `DNS` وتثبيت `SocketAddr` يقضي على التباين النصي و`DNS Rebinding` معًا.
- **لماذا يكسر `HTTP/2` من الطرف إلى الطرف تهريب `CL.TE`/`TE.CL`؟** لأن `HTTP/2` بروتوكول ثنائي مؤطَّر بطول صريح في كل إطار؛ لكن متى يتوقف هذا الأمان؟ فور إدخال وكيل حافة يخفض `HTTP/2` إلى `HTTP/1.1` دون حظر `hop-by-hop` و`+5` في `Content-Length` وحقن `CR/LF` في أسماء الترويسات وقيمها.

## خطأ شائع

> **الخطأ:** فحص رابط المستخدم عبر `dns_lookup` ثم تمرير الرابط الأصلي إلى `reqwest::get`، أو نسيان رفض البث المتعدد `224.0.0.0/4` (`is_multicast()`)، أو فحص `CR`/`LF` في قيم ترويسات `HTTP/2` دون أسمائها، أو قبول `+5` في `Content-Length`.
> **التصحيح:** استخدم **`Resolve-Once + Pinned SocketAddr`** مع فحص `is_public_ip(pin.ip())` شاملًا `is_multicast()`، وافحص أسماء وقيم ترويسات `HTTP/2`، وافحص `is_ascii_digit()` قبل `parse::<usize>()`.

## توقّع النتيجة

أي من عناوين `IP` التالية يمرّره حارس `is_public_ip_mini` وأيها يرفضه؟

```rust
use std::net::{IpAddr, Ipv6Addr};
fn is_public_ip_mini(ip: IpAddr) -> bool {
    let pub_v4 = |v: std::net::Ipv4Addr|
        !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_multicast());
    match ip {
        IpAddr::V4(v4) => pub_v4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or((v6.segments()[0] & 0xe000) == 0x2000, pub_v4),
    }
}
for ip in [
    IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), // ::ffff:169.254.169.254
    "224.0.0.1".parse().unwrap(),
    "93.184.216.34".parse().unwrap(),
] { println!("{ip} => {}", is_public_ip_mini(ip)); }
```

<details><summary>تحقق من توقعك</summary>

يرفض الأولَين (`false`) ويقبل الأخير (`true`): العنوان `::ffff:169.254.169.254` يُفكّ تغليفه عبر `to_ipv4_mapped()` إلى `169.254.169.254` (`link_local`)، و`224.0.0.1` يقع ضمن نطاق البث المتعدد (`is_multicast()`)؛ بينما `93.184.216.34` عنوان عام صالح.
</details>

## تحدي

اكتب دالة `check_smuggling_headers(headers: &[(&str, &str)]) -> Result<(), &'static str>` ترفض أي اسم ترويسة فارغ أو خارج مجموعة `RFC 9110 tchar` (مثل `"Transfer-Encoding "`)، وترفض اجتماع `Content-Length` و`Transfer-Encoding` معًا (`CL.TE`/`TE.CL`)، أو تكرار `Content-Length` أو وضع إشارة `+` مثل `+5`، أو قيمة `Transfer-Encoding` غير `"chunked"`، واختبر الحالات.

<details><summary>الحل المقترح</summary>

```rust
fn check_smuggling_headers(headers: &[(&str, &str)]) -> Result<(), &'static str> {
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let (mut cl, mut te) = (false, false);
    for &(name, v) in headers {
        if name.is_empty() || !name.bytes().all(tchar) { return Err("bad header name"); }
        if name.eq_ignore_ascii_case("content-length") {
            if cl || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) { return Err("CL"); }
            cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if te || !v.trim().eq_ignore_ascii_case("chunked") { return Err("bad TE"); }
            te = true;
        } }
    if cl && te { Err("CL.TE / TE.CL rejected") } else { Ok(()) } }
assert!(check_smuggling_headers(&[("Content-Length", "+5")]).is_err());
assert!(check_smuggling_headers(&[("Transfer-Encoding ", "chunked")]).is_err());
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (حارس الصادر الكامل وبثّ `chunked` وتخفيض `HTTP/2`)

يجمع هذا الملحق الحراس الإنتاجيين الكاملين المتطابقين مع [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) و[`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs):

### 1. برهان الصادر الكامل (`validate_webhook_target`) ضد `*.localhost` والنطاقات المحجوزة و`0x`

يتحقق `validate_webhook_target` من عمومية `pin.ip()` عبر `is_public_pin` (رافضًا `CGNAT` و`RFC 2544` و`3fff::/20` و`2001::/32` و`2002::/16`)، كما يدعم عناوين `IPv6` المربّعة وترفض `is_valid_dns` كلًّا من `*.localhost` وعناوين `0x` و`userinfo@` وتطابق المنفذ والـ `IP` ضد `pin`:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
fn is_public_pin(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_private() || v.is_loopback() || v.is_link_local()
            || v.is_unspecified() || v.is_broadcast() || v.is_documentation() || v.is_multicast()
            || matches!(v.octets(), [0 | 240.., ..] | [100, 64..=127, ..]
                | [192, 0, 0, _] | [192, 88, 99, _] | [198, 18 | 19, ..])),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| {
            let s = v6.segments();
            let a = s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8);
            let b = s[0] == 0x2001
                && ((s[1] == 2 && s[2] == 0) || matches!(s[1] & 0xfff0, 0x10 | 0x20));
            s[0] >> 13 == 1 && s[0] != 0x2002 && !a && !b && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
        }, |v| is_public_pin(IpAddr::V4(v))),
    }
}
fn is_valid_dns(h: &str) -> bool {
    let lo = h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost");
    let last = h.rsplit('.').next().unwrap_or("");
    let num = last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));
    !h.is_empty() && h.len() <= 253 && !h.starts_with('.') && !h.ends_with('.') && !num && !lo
        && !h.contains("..") && h.split('.').all(|l| !l.is_empty() && l.len() <= 63
            && !l.starts_with('-') && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
fn validate_webhook_target(url: &str, pin: SocketAddr) -> Result<(), &'static str> {
    if !is_public_pin(pin.ip()) { return Err("private pin"); }
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') { return Err("bad url"); }
    let a = url.strip_prefix("https://").ok_or("https")?.split(['/', '?', '#']).next().unwrap();
    if a.is_empty() || a.contains('@') { return Err("bad authority"); }
    let port = |s: &str| (!s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse::<u16>().ok().filter(|&n| n > 0)).flatten().ok_or("bad port");
    let (ip, p) = if let Some((h, r)) = a.strip_prefix('[').and_then(|s| s.split_once(']')) {
        let p = if r.is_empty() { 443 } else { port(r.strip_prefix(':').ok_or("port")?)? };
        (Some(IpAddr::V6(h.parse::<Ipv6Addr>().map_err(|_| "bad v6")?)), p)
    } else {
        let (h, p) = a.split_once(':').map_or(Ok((a, 443)), |(h, ps)| Ok((h, port(ps)?)))?;
        let ip = h.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
        if ip.is_none() && !is_valid_dns(h) { return Err("bad dns"); } else { (ip, p) }
    };
    if pin.port() != p || ip.is_some_and(|x| x != pin.ip()) { Err("mismatch") } else { Ok(()) }
}
assert!(validate_webhook_target("https://u@127.0.0.1/x", ([127, 0, 0, 1], 443).into()).is_err());
```

**ما يحدث خطوة خطوة:**
1. تفحص `validate_webhook_target` عمومية `pin.ip()` فورًا عبر `is_public_pin`، فترفض عناوين الـ loopback (`127.0.0.1`) والخاصة و`CGNAT` و`RFC 2544` ونطاقات `IPv6` المحجوزة (`2002::/16`، `3fff::/20`، `2001::/32`، `2001:db8::/32`).
2. تتحقق من مخطط `https://` وغياب بايتات التحكم و`\` و`userinfo@`، وتحلّل عناوين `IPv6` المربّعة عبر `Ipv6Addr` أو تتحقق من أسماء النطاق عبر `is_valid_dns` (رافضةً `*.localhost` وعناوين `0x`).
3. تطابق المنفذ والـ `IP` الحرفي ضد `pin` وتثبت رفض التثبيت على `127.0.0.1:443`.

### 2. محلّل السلطة الموحَّد (`parse_authority` — `RFC 9110`)

يوحّد `parse_authority` تحليل ترويسة `Host` في `HTTP/1.1` وترويسة `:authority` في `HTTP/2` في تعداد واحد `AuthorityHost<'a>` مع مقارنة نطاق غير حساسة لحالة الأحرف عبر `ValidatedDnsName<'a>`، رافضًا `userinfo@` والمنافذ البادئة بصفر (`:080`) وعناوين `0x`:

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
    let bad = |b: u8| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b);
    if val.is_empty() || !val.is_ascii() || val.bytes().any(bad) { return None; }
    let port = |p: &str| (!p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()))
        .then(|| p.parse::<u16>().ok().filter(|&n| n > 0)).flatten();
    if let Some((ip, r)) = val.strip_prefix('[').and_then(|s| s.split_once(']')) {
        let prt = if r.is_empty() { None } else { Some(port(r.strip_prefix(':')?)?) };
        return Some((AuthorityHost::Ipv6(ip.parse().ok()?), prt));
    }
    let (h, p) = val.split_once(':').map_or(Some((val, None)), |(h, q)| Some((h, Some(port(q)?))))?;
    if let Ok(v4) = h.parse::<Ipv4Addr>() { return Some((AuthorityHost::Ipv4(v4), p)); }
    let last = h.rsplit('.').next().unwrap_or("");
    let bad = last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")).is_some();
    (!h.is_empty() && h.len() <= 253 && !bad && !h.contains(".."))
        .then_some((AuthorityHost::DnsName(ValidatedDnsName(h)), p))
}
assert_eq!(parse_authority("API.Ex.com:443"), parse_authority("api.ex.com:443"));
assert!(parse_authority("0x7f000001").is_none() && parse_authority("a.com:080").is_none());
```

**ما يحدث خطوة خطوة:**
1. يقارن `ValidatedDnsName` أسماء النطاق عبر `eq_ignore_ascii_case` داخل تعداد `AuthorityHost<'a>` الموحّد.
2. ترفض `parse_authority` أي نص غير ASCII أو `userinfo@` أو منفذًا يبدأ بصفر أو تمثيلًا ست‌عشريًا مثل `0x7f000001`.

### 3. مدقّق تأطير `HTTP/1.1` (`validate_framing_headers` — `RFC 9112`)

يرفض هذا المدقّق الأسطر المطوية (`obs-fold`) وأسماء الترويسات خارج رموز `HTTP` وبايتات التحكم، كما يفرض صرامة `RFC 9112` برفض اجتماع `Content-Length` مع `Transfer-Encoding` (`CL.TE`) وإشارة `+` في `Content-Length`:

```rust
fn validate_framing_headers(lines: &[&str]) -> Result<&'static str, &'static str> {
    let is_t = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let (mut has_cl, mut has_te) = (false, false);
    for &line in lines {
        if line.starts_with([' ', '\t']) { return Err("obs-fold rejected"); }
        let (name, raw) = line.split_once(':').ok_or("malformed header")?;
        if name.is_empty() || !name.bytes().all(is_t) { return Err("bad header name"); }
        if raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) { return Err("bad value"); }
        let val = raw.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if has_cl || !val.bytes().all(|b| b.is_ascii_digit()) || val.parse::<u64>().is_err() {
                return Err("bad CL");
            }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.eq_ignore_ascii_case("chunked") { return Err("TE.TE rejected"); }
            has_te = true;
        }
    }
    match (has_cl, has_te) {
        (true, true) => Err("CL.TE rejected"), (false, true) => Ok("chunked"),
        (true, false) => Ok("content-length"), _ => Ok("no-body"),
    }
}
assert!(validate_framing_headers(&["Content-Length: +5"]).is_err());
assert!(validate_framing_headers(&["Content-Length: 6", "Transfer-Encoding: chunked"]).is_err());
```

**ما يحدث خطوة خطوة:**
1. ترفض `validate_framing_headers` الأسطر المطوية (`obs-fold`)، وتتحقّق عبر المغلَّقة `is_t` من أن كل بايت في اسم الترويسة رمز `HTTP` صالح، ثم تحظر بايتات التحكم في القيمة.
2. تفرض أرقام `ASCII` فقط في `Content-Length` (فيرفض `+5`) وقيمة `chunked` وحيدة في `Transfer-Encoding`، وترفض اجتماعهما بـ `"CL.TE rejected"`.

### 4. بثّ جسم `Transfer-Encoding: chunked` بصفر نسخ (`ChunkedBodyIter<'a>`)

يعيد `ChunkedBodyIter<'a>` خطأً صريحًا عند بتر البث قبل `\r\n`، ويفرض سقوف حجم القطعة وعدد القطع والحجم الإجمالي عبر `checked_add` و`split_at_checked` بصفر نسخ، ويرفض أي بايتات ذيل مهربة بعد `0\r\n\r\n`:

```rust
#[derive(Default)]
struct ChunkedBodyIter<'a> {
    rem: &'a [u8], max_tot: usize, max_n: usize, max_c: usize,
    chunks: usize, total: usize, done: bool,
}
impl<'a> ChunkedBodyIter<'a> {
    fn fail(&mut self, msg: &'static str) -> Option<Result<&'a [u8], &'static str>> {
        self.done = true;
        Some(Err(msg))
    }
}
impl<'a> Iterator for ChunkedBodyIter<'a> {
    type Item = Result<&'a [u8], &'static str>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done { return None; }
        let Some(c) = self.rem.windows(2).position(|w| w == b"\r\n")
            else { return self.fail("truncated chunked"); };
        let Ok(sz) = std::str::from_utf8(&self.rem[..c]).ok()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| usize::from_str_radix(s, 16).ok()).ok_or(())
            else { return self.fail("bad chunk size"); };
        let rest = &self.rem[c + 2..];
        if sz == 0 {
            self.done = true;
            return (rest != b"\r\n").then_some(Err("trailing smuggled bytes"));
        }
        if self.chunks >= self.max_n || sz > self.max_c { return self.fail("limit"); }
        let Some(nt) = self.total.checked_add(sz).filter(|&t| t <= self.max_tot)
            else { return self.fail("total limit"); };
        let Some((d, t)) = rest.split_at_checked(sz) else { return self.fail("trunc"); };
        let Some(next) = t.strip_prefix(b"\r\n") else { return self.fail("missing CRLF"); };
        (self.rem, self.chunks, self.total) = (next, self.chunks + 1, nt);
        Some(Ok(d))
    }
}
let mk = |rem| ChunkedBodyIter { rem, max_tot: 16, max_n: 4, max_c: 8, ..Default::default() };
assert_eq!(mk(b"4\r\nRust\r\n0\r\n\r\n").next(), Some(Ok(&b"Rust"[..])));
assert!(mk(b"+4\r\nRust\r\n0\r\n\r\n").next().unwrap().is_err());
assert!(mk(b"4\r\nRust\r\n").collect::<Result<Vec<_>, _>>().is_err());
```

**ما يحدث خطوة خطوة:**
1. يفرض `ChunkedBodyIter::next` أن تكون خانة الحجم أرقامًا ست‌عشرية خالصة (`is_ascii_hexdigit`) فيرفض `+4`، ويعيد `"truncated chunked"` عند البتر، ويرفض أي بايتات ذيل بعد `0\r\n\r\n`.
2. للقطع غير الصفرية يفرض السقوف عبر `checked_add` ويقتطع الحمولة بصفر نسخ بـ `split_at_checked(sz)`.

### 5. آلة الحالة المغلقة لتخفيض `HTTP/2` إلى `HTTP/1.1` (`RFC 9113`)

أولًا، نكتب `parse_auth` للتحقق الصارم من `:authority` و`host` (`Ipv6Addr` المربّع و`Ipv4Addr` وتسميات `DNS` ومنع `0x` و`userinfo@`):

```rust
use std::net::{Ipv4Addr, Ipv6Addr};
fn parse_auth(v: &str) -> Option<(&str, Option<u16>)> {
    let port = |p: &str| (!p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()))
        .then(|| p.parse::<u16>().ok().filter(|&n| n > 0)).flatten();
    let bad = |b: u8| b <= 32 || b == 127 || b"@/\\?#".contains(&b);
    if v.is_empty() || !v.is_ascii() || v.bytes().any(bad) { return None; }
    if let Some((ip, r)) = v.strip_prefix('[').and_then(|s| s.split_once(']')) {
        ip.parse::<Ipv6Addr>().ok()?;
        return Some((v, if r.is_empty() { None } else { Some(port(r.strip_prefix(':')?)?) }));
    }
    let (h, p) = match v.split_once(':') { Some((h, p)) => (h, Some(port(p)?)), None => (v, None) };
    if h.parse::<Ipv4Addr>().is_ok() { return Some((v, p)); }
    let last = h.rsplit('.').next().unwrap_or("");
    let hex = last.len() > 2 && matches!(&last[..2], "0x" | "0X")
        && last[2..].bytes().all(|b| b.is_ascii_hexdigit());
    let ok = h.len() <= 253 && !last.bytes().all(|b| b.is_ascii_digit()) && !hex
        && h.split('.').all(|s| !s.is_empty() && s.len() <= 63 && !s.starts_with('-')
            && !s.ends_with('-') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    ok.then_some((v, p))
}
assert_eq!(parse_auth("[2001:db8::1]:443"), Some(("[2001:db8::1]:443", Some(443))));
assert!(parse_auth("u@example.com").is_none() && parse_auth("0x7f000001").is_none());
```

**ما يحدث خطوة خطوة:**
1. ترفض `parse_auth` أي قيمة فارغة أو غير `ASCII` أو محارف التحكم و`userinfo@` والمسارات (`@/\\?#`).
2. تفحص عناوين `IPv6` المربّعة عبر `Ipv6Addr` مع منفذ اختياري صالح (دون صفر بادئ مثل `:080` أو منفذ `0`).
3. تقبل عناوين `Ipv4Addr` القياسية، وترفض نطاقات `DNS` التي تنتهي بتمثيل رقمي أو ست‌عشري (`0x7f000001`) أو تبدأ/تنتهي بشرطة.
4. تثبت الاختبارات قبول `IPv6` مع المنفذ ورفض `u@example.com` و`0x7f000001`.

ثانيًا، ننفّذ آلة الحالة `validate_h2_final` مع تفويض تحليل السلطة `parse_auth` إلى حزمة مساحة العمل `authority_primitives` لفرض ترتيب الترويسات الزائفة وحظر `hop-by-hop` (بما فيها `proxy-connection`) وبايتات التحكم `CR/LF` وإلزام `CONNECT` بمنفذ صريح:

```rust
// [خارجي: يتطلب authority_primitives]
use authority_primitives::{HostHeader, ValidatedAuthority};
fn parse_auth(v: &str) -> Option<(&str, bool)> {
    ValidatedAuthority::<HostHeader>::parse(v).ok().map(|a| (v, a.explicit_port().is_some()))
}
fn validate_h2_final(hdrs: &[(&str, &str)], body_len: usize) -> Result<(), &'static str> {
    let is_t = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let (mut r, [mut m, mut s, mut p, mut host], mut a, mut cl) = (false, [None; 4], None, None);
    for &(k, v) in hdrs {
        let ok_k = k.starts_with(':')
            || (!k.is_empty() && k.bytes().all(|b| !b.is_ascii_uppercase() && is_t(b)));
        let bad_v = v.trim_ascii() != v || v.bytes().any(|b| b == 127 || (b < 32 && b != 9));
        if !ok_k || bad_v { return Err("bad header name or control byte"); }
        r |= !k.starts_with(':');
        match k {
            _ if k.starts_with(':') && r => return Err("pseudo after regular"),
            ":method" if m.is_none() && !v.is_empty() && v.bytes().all(is_t) => m = Some(v),
            ":scheme" if s.is_none() => s = Some(v),
            ":path" if p.is_none() => p = Some(v),
            ":authority" if a.is_none() => a = Some(parse_auth(v).ok_or("bad auth")?),
            _ if k.starts_with(':') => return Err("bad/dup pseudo"),
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade" =>
                return Err("hop-by-hop forbidden"),
            "te" if !v.eq_ignore_ascii_case("trailers") => return Err("bad te"),
            "host" if host.is_none() => host = Some(parse_auth(v).ok_or("bad host")?.0),
            "content-length" if cl.is_none() && v.bytes().all(|b| b.is_ascii_digit()) =>
                cl = Some(v.parse::<usize>().map_err(|_| "bad cl")?),
            "host" | "content-length" => return Err("bad/dup host or CL"),
            _ => {}
        }
    }
    let (m, auth, ap) = (m.ok_or("no :method")?, a.map(|x| x.0), a.is_some_and(|x| x.1));
    if m != "CONNECT" {
        let (sc, pa) = (s.ok_or("no :scheme")?, p.ok_or("no :path")?);
        if !matches!(sc, "http" | "https") || pa.bytes().any(|b| b <= 32 || b >= 127 || b == b'#')
            || !(pa.starts_with('/') || (m == "OPTIONS" && pa == "*")) { return Err("bad h2"); }
    } else if auth.is_none() || !ap || s.or(p).is_some() || cl.is_some() || body_len > 0
        { return Err("bad connect"); }
    (!(auth.or(host).is_none() || cl.map_or(body_len > 0, |n| n != body_len)
    || auth.zip(host).is_some_and(|(a, h)| !a.eq_ignore_ascii_case(h)))).then_some(()).ok_or("m")
}
pub fn smoke_h2() {
    let ok = [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "a.com")];
    assert!(validate_h2_final(&ok, 0).is_ok() && validate_h2_final(&[("x\r\ny", "1")], 0).is_err());
}
```

**ما يحدث خطوة خطوة:**
1. تفوّض `parse_auth` تحليل `:authority` و`host` إلى `ValidatedAuthority::<HostHeader>::parse` في حزمة `authority_primitives`، فترفض `0x7f000001` و`userinfo@` والمنافذ البادئة بصفر وتقبل `IPv6` الصالح مثل `[2001:db8::1]:443`.
2. ترفض `validate_h2_final` أي اسم ترويسة غير مطابق لرمز `RFC 9110` بالأحرف الصغيرة أو أي بايت تحكم (`CR/LF/NUL/DEL`) أو فراغ طرفي برسالة `"bad header name or control byte"`، وتحظر ترويسات `hop-by-hop` (بما فيها `proxy-connection`).
3. تُلزم `CONNECT` بوجود `:authority` مع منفذ صريح (`auth.is_none() || !ap`) وغياب `:scheme`/`:path` و`content-length` والجسم، وتطابق `:authority` مع `host` و`content-length` مع `body_len`.

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **Resolve-Once + فحص `IpAddr` (شاملًا `is_multicast()` و`to_ipv4_mapped` ورفض `CGNAT`/`6to4`/`Teredo`/`0x` hex) + تثبيت `SocketAddr`** وقبول `IPv6` العام وتعطيل `Redirects` وتفعيل **`IMDSv2`**.
- اعتمد **`HTTP/2` أو `HTTP/3` من الطرف إلى الطرف** وصرامة **`RFC 9112/9113/9114`** لرفض أي غموض تأطير (`CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`/`+5` CL وحقن `CR/LF` في أسماء وقيم الترويسات)، وتوحيد تحليل السلطة على **`AuthorityHost<'a>`**، وإعادة خطأ صريح عند بتر بثّ `chunked`.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
