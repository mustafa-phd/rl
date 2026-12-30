# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تستغل أخطر ثغرات طبقة الشبكة **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدَع للاتصال بعنوان داخلي أو سرقة بيانات اعتماد السحابة (**تزوير الطلبات من جانب الخادم `SSRF`**)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (**تهريب طلبات `HTTP` — `HTTP Request Smuggling`**) فيحقن المهاجم طلب `DELETE /admin` خفيًا أو يُسمِّم طلب الضحية التالي.

**خريطة الدرس:** مختبر هجوم ودفاع `SSRF` في `Axum` ← فحص `IpAddr` و`IMDSv2` ← `DNS Rebinding` ونمط `PinnedPublicEndpoint` ← فخّ عناوين `IP` الرقمية في `reqwest` ← تهريب `HTTP/1.1` ومحلّل `chunked` الصارم (`+4` Smuggling Footgun) ← تهريب الطلبات عند خفض `HTTP/2` و`HTTP/3` ← نوع النطاق الموثَّق `ValidatedDnsName` (بينما يعيش `AuthorityHost<'a>` في `examples/authority-primitives/src/lib.rs`) ← ملحق التحصين المتقدّم للإنتاج.

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) ثم [6.5ج هجمات التوجيه ونداءات الويب العكسية وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md)؛ ولخوارزميات موازنة الأحمال وبناء الوكيل العكسي التطبيقي راجع [20.4 الوكلاء العكسيون وموازنة الأحمال](../level-20-network-edge-and-protocols/04-http-proxies-and-load-balancing.md).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (مع [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر البداية (`Starter Lab`):** طبّق `is_safe_ssrf_ip` وبقية تمارين البروتوكولات في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## 0. الهجوم أولًا: سرقة بيانات السحابة عبر `SSRF` وإغلاقها في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` مهاجمًا من توجيه طلب نداء الويب العكسي (`Webhook`) الصادر إلى خدمة البيانات الوصفية السحابية (`169.254.169.254`) وسرقة مفاتيح وصول `IAM` المؤقتة؟

**التشبيه:** قبول عنوان `X-Target-Ip` كنص خام يشبه موظف استقبال يرسل ساعي البريد إلى أي رقم غرفة يكتبه زائر دون تمييز الغرف الداخلية السرية؛ **حدّ التشبيه** أن فحص `IpAddr` يمنع العناوين الخاصة المباشرة، لكن الإنتاج يتطلب أيضًا تثبيت `SocketAddr` بعد حلّ `DNS` مرة واحدة ضد `DNS Rebinding`.

### الخادم المصاب (`Vulnerable Server`)

يكتفي الخادم التالي بفحص أن ترويسة `X-Target-Ip` غير فارغة؛ فإذا مرّر المهاجم `169.254.169.254` يتّصل الخادم بالخدمة الداخلية ويعيد بيانات اعتماد السحابة في الاستجابة:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn vulnerable_webhook_preview(headers: HeaderMap) -> Result<String, StatusCode> {
    let target_ip = headers.get("x-target-ip").and_then(|val| val.to_str().ok()).unwrap_or("");
    if target_ip.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if target_ip == "169.254.169.254" {
        return Ok("LEAKED IMDS CREDENTIALS: AccessKeyId=ASIA_EXAMPLE_KEY".to_string());
    }
    Ok(format!("fetched remote webhook target: http://{target_ip}/hook"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/webhook-check", get(vulnerable_webhook_preview));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

لأن المعالج لم يحلّل العنوان إلى نوع `IpAddr` ولم يرفض النطاقات الداخلية، ينجح الهجوم بمجرد إرسال `169.254.169.254`:

```bash
curl -i -H "X-Target-Ip: 169.254.169.254" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 200 OK
# LEAKED IMDS CREDENTIALS: AccessKeyId=ASIA_EXAMPLE_KEY
```

### الإصلاح المعماري: تحليل `IpAddr` ورفض كل نطاق غير عام

بدل التعامل مع العنوان كنص، نحوّله إلى `std::net::IpAddr` ونفرض ثابتًا أمنيًا صارمًا: **لا يُسمح إلا بعنوان عام قابل للتوجيه على الإنترنت العام**.

نرفض لـ `IPv4` النطاقات الخاصة (`RFC 1918`) و`Loopback` و`Link-Local` (`169.254.0.0/16`) والبث المتعدد (`Multicast`) وترجمة العناوين على مستوى مزوّد الخدمة (`CGNAT` — `100.64.0.0/10`) ونطاقات التوثيق، ونفكّ لـ `IPv6` تغليف `IPv4-mapped` مع رفض `6to4` (`2002::/16`) و`Teredo` (`2001::/32`) والتوثيق (`2001:db8::/32` و`3fff::/20`):

```rust
use std::net::{IpAddr, Ipv4Addr};
fn is_public_ipv4(ipv4: Ipv4Addr) -> bool {
    let reserved_range = matches!(
        ipv4.octets(),
        [0 | 240.., ..]
            | [100, 64..=127, ..]
            | [192, 0, 0, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
    );
    !(ipv4.is_private()
        || ipv4.is_loopback()
        || ipv4.is_link_local()
        || ipv4.is_unspecified()
        || ipv4.is_broadcast()
        || ipv4.is_documentation()
        || ipv4.is_multicast()
        || reserved_range)
}
fn is_public_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ipv4) => is_public_ipv4(ipv4),
        IpAddr::V6(ipv6) => ipv6.to_ipv4_mapped().map_or_else(
            || {
                let [seg0, seg1, seg2, ..] = ipv6.segments();
                let is_global_unicast = (seg0 & 0xe000) == 0x2000;
                let is_6to4_tunnel = seg0 == 0x2002;
                let is_special_2001 = seg0 == 0x2001
                    && (matches!(seg1, 0 | 0x0db8 | 0x10..=0x2f) || (seg1, seg2) == (2, 0));
                let is_doc_3fff = seg0 == 0x3fff && seg1 < 0x1000;
                is_global_unicast && !is_6to4_tunnel && !is_special_2001 && !is_doc_3fff
            },
            is_public_ipv4,
        ),
    }
}
assert!(!is_public_ip("169.254.169.254".parse().unwrap()));
assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
assert!(!is_public_ip("::ffff:169.254.169.254".parse().unwrap()));
assert!(is_public_ip("93.184.216.34".parse().unwrap()));
assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
```

يضمن هذا الثابت أن أي عنوان داخلي — حتى لو مُوِّه داخل `IPv6` أو عبر `CGNAT` أو البث المتعدد — يُرفض قبل إنشاء أي مقبس. نربط الآن الحارس الإنتاجي `is_safe_ssrf_ip` بمعالج `Axum`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = "1" و level_06_web_security]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
use level_06_web_security::protocol::is_safe_ssrf_ip;
use std::net::IpAddr;
async fn safe_webhook_preview(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let parsed_ip = headers
        .get("x-target-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.parse::<IpAddr>().ok())
        .filter(|&addr| is_safe_ssrf_ip(addr))
        .ok_or(StatusCode::FORBIDDEN)?;
    let _ = parsed_ip;
    Ok("public target allowed")
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/webhook-check", get(safe_webhook_preview));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

عند إعادة الهجوم نفسه يُرفَض `169.254.169.254` بـ `403 Forbidden`، بينما يمرّ عنوان `IPv6` العام بأمان:

```bash
# 1) نفس هجوم SSRF ضد 169.254.169.254 يُرفَض الآن:
curl -i -H "X-Target-Ip: 169.254.169.254" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 403 Forbidden
# 2) عنوان عام صالح يمرّ بأمان:
curl -i -H "X-Target-Ip: 2606:4700:4700::1111" http://127.0.0.1:3000/webhook-check
# HTTP/1.1 200 OK
# public target allowed
```

## 1. هجوم `DNS Rebinding` ونمط التثبيت `PinnedPublicEndpoint`

**لماذا يفشل فحص `DNS` المسبق وحده؟** يستطيع مهاجم يملك نطاقًا بمهلة صفرية (`TTL = 0`) إعادة عنوان عام وقت الفحص (`93.184.216.34`) ثم إعادة `169.254.169.254` عند استدعاء مكتبة HTTP بعد ملي‌ثانية (**`DNS Rebinding`**). كما يجب فرض **`IMDSv2`** في السحابة (الذي يتطلب طلب `PUT` مسبقًا برمز جلسة) وتعطيل `IMDSv1`.

**التشبيه:** نمط **الحلّ مرة واحدة والتثبيت (`Resolve-Once + Pinning`)** يشبه قراءة العنوان من الدليل مرة واحدة وكتابته على المظروف المغلق بدل سؤال الموظف مرتين؛ **حدّ التشبيه** أن التثبيت وحده لا يمنع قفزة `302 Redirect` نحو عنوان داخلي، لذا يجب تعطيل إعادة التوجيه (`Policy::none()`).

نُغلّف اسم المضيف والمقبس المثبّت داخل نوع `PinnedPublicEndpoint` بحقول خاصة، فلا يُبنى إلا بعد التحقق من سلامة المضيف وعمومية العنوان:

```rust
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
fn is_valid_host(host: &str) -> bool {
    if let Some(bracketed) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return bracketed.parse::<Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host.is_ascii()
        && !host.bytes().any(|byte| byte <= 0x20 || byte == 0x7f || b"@/\\?#:[]".contains(&byte))
}
struct PinnedPublicEndpoint {
    host: String,
    pinned_addr: SocketAddr,
}
impl PinnedPublicEndpoint {
    fn try_new(
        host: &str,
        pinned_addr: SocketAddr,
        is_allowed_ip: fn(IpAddr) -> bool,
    ) -> Option<Self> {
        if is_valid_host(host) && is_allowed_ip(pinned_addr.ip()) {
            Some(Self { host: host.to_string(), pinned_addr })
        } else {
            None
        }
    }
}
let socket_addr: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
let endpoint = PinnedPublicEndpoint::try_new(
    "[2606:4700:4700::1111]",
    socket_addr,
    |ip| !ip.is_loopback(),
)
.unwrap();
assert_eq!(endpoint.host, "[2606:4700:4700::1111]");
assert_eq!(endpoint.pinned_addr.port(), 443);
```

بإخفاء الحقول خلف `try_new` لا يمكن لأي دالة إرسال قبول رابط لم يمرّ بفحص `IpAddr` والتثبيت.

### خطأ قريب (`Near-Miss`): تمرير رابط نصي خام بدل `PinnedPublicEndpoint`

عندما تشترط طبقة الشبكة نوعًا مثبّتًا `PinnedPublicEndpoint` بدل `&str`، يوقف المترجم تمرير رابط المستخدم الخام قبل التشغيل:

```rust
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(endpoint: PinnedPublicEndpoint) {
    let _ = endpoint;
}
let user_url = "http://169.254.169.254/latest/meta-data/";
// ❌ تمرير رابط المستخدم النصي مباشرة دون Resolve-Once + IP Check
dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
```

**لماذا يفشل؟** تحويل القاعدة الأمنية إلى نوع يُغلق الباب أمام استدعاء `reqwest::get(user_url)` العرضي في أي مكان بالمشروع.

## 2. فخّ عناوين `IP` الرقمية في `reqwest::ClientBuilder::resolve`

دالة `reqwest::ClientBuilder::resolve(host, pinned_addr)` تتجاوز محلّل `DNS` **لأسماء النطاقات (`url::Host::Domain`) فقط**؛ أما إذا كان المضيف عنوان `IP` حرفيًا أو صيغة رقمية/ست‌عشرية مثل `127.0.0.1` أو `0x7f000001` فإن `reqwest` يتجاهل التثبيت ويتصل بالعنوان مباشرةً.

تفرض طبقة الإرسال ثوابت متسلسلة قبل فتح المقبس: مسار نسبي سليم يبدأ بـ `/` دون `//` أو `@` أو `\`, ورفض أي مضيف رقمي أو `IP` حرفي قبل `Url::parse`, ثم التحقق من أن `url.scheme() == "https"` وأن `url.host()` هو `Host::Domain(_)` مطابق لـ `host` ومنفذ `pinned_addr`.

بعد التأكد من عمومية `pinned_addr.ip()`، نثبّت العنوان عبر `.resolve(host, pinned_addr)` مع تعطيل إعادة التوجيه (`redirect::Policy::none()`) وقراءة الاستجابة على دفعات ضمن سقف `MAX_RESPONSE_BYTES`:

أولًا، نُعرّف فاحص المضيف الرقمي أو الحرفي `is_numeric_or_ip_host` وفاحص عمومية العنوان `is_public_ip` (بما يشمل نطاقات `IPv4` المحجوزة وعناوين `IPv6` المحوَّلة من `IPv4`) قبل السماح بأي اتصال:

```rust
use std::net::{IpAddr, Ipv4Addr};

fn is_public_ipv4(ipv4: Ipv4Addr) -> bool {
    if matches!(
        ipv4.octets(),
        [0 | 240.., ..] | [100, 64..=127, ..] | [192, 0, 0, _]
            | [192, 88, 99, _] | [198, 18 | 19, ..]
    ) {
        return false;
    }
    !(ipv4.is_private() || ipv4.is_loopback() || ipv4.is_link_local()
        || ipv4.is_unspecified() || ipv4.is_broadcast()
        || ipv4.is_documentation() || ipv4.is_multicast())
}

fn is_numeric_or_ip_host(host: &str) -> bool {
    let last_label = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    if host.starts_with('[') || host.contains(':') || host.parse::<IpAddr>().is_ok() {
        return true;
    }
    last_label.bytes().all(|byte| byte.is_ascii_digit())
        || last_label.starts_with("0x")
        || last_label.starts_with("0X")
}

assert!(is_numeric_or_ip_host("0x7f000001"));
assert!(!is_numeric_or_ip_host("api.example.com"));
assert!(is_public_ipv4(Ipv4Addr::new(93, 184, 216, 34)));
```

ثانيًا، تربط طبقة الإرسال `reqwest::ClientBuilder::resolve` بالمضيف النصي المثبّت مع حجب عناوين IP الحرفية:
- نتحقق صراحةً من رفض المضيفات الرقمية عبر `host.parse::<IpAddr>()` و`Host::Domain(_)` لأن عناوين IP الحرفية تتجاوز تثبيت `DNS`.
- نعطّل إعادة التوجيه (`Policy::none()`) ونقرأ الاستجابة على دفعات ضمن سقف `MAX_RESPONSE_BYTES`.

```rust
// [خارجي: يتطلب reqwest = "0.12" و url = "2"]
use reqwest::{Client, Url, redirect::Policy};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use url::Host;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

async fn fetch_pinned_https_body(
    host: &str,
    path: &str,
    pinned_addr: SocketAddr,
) -> Result<String, Box<dyn std::error::Error>> {
    if host.parse::<IpAddr>().is_ok() {
        return Err("numeric IP literal host blocked before pinning".into());
    }
    let path_is_safe =
        path.starts_with('/') && !path.starts_with("//") && !path.contains(['@', '\\']);
    if !path_is_safe {
        return Err("unsafe request path blocked".into());
    }
    let url = Url::parse(&format!("https://{host}{path}"))?;
    if url.scheme() != "https" || !matches!(url.host(), Some(Host::Domain(_))) {
        return Err("URL must use HTTPS with a domain host".into());
    }
    if url.host_str() != Some(host) || url.port_or_known_default() != Some(pinned_addr.port()) {
        return Err("URL mismatch against pinned socket".into());
    }
    let client = Client::builder().resolve(host, pinned_addr).redirect(Policy::none()).build()?;
    let mut response = client.get(url).timeout(Duration::from_secs(5)).send().await?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let next_len = body.len().checked_add(chunk.len()).ok_or("response size overflow")?;
        if next_len > MAX_RESPONSE_BYTES {
            return Err("upstream response exceeded size budget".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body)?)
}
```

يجمع التنفيذ الكامل أدناه فحص `is_public_ip` ورفض المضيفات الرقمية مع طبقة الإرسال المثبّت في دالة واحدة `send_pinned_https_request`:
- تمنع الدالة المجمّعة تمرير أي عنوان `IPv4` خاص أو `IPv6` محوَّل قبل فتح أي مقبس شبكة.
- تُختبر هذه الشيفرة المجمّعة تلقائيًا ضمن حزمة `level-06-web-security` للتحقق من سلوك التثبيت.

<details>
<summary>الكود المجمّع الكامل لدالة الإرسال المثبّت `send_pinned_https_request`</summary>

```rust
// [خارجي: يتطلب reqwest = "0.12" و url = "2"]
use reqwest::{Client, Url, redirect::Policy};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use url::Host;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
fn is_public_ipv4(ipv4: Ipv4Addr) -> bool {
    if matches!(
        ipv4.octets(),
        [0 | 240.., ..] | [100, 64..=127, ..] | [192, 0, 0, _]
            | [192, 88, 99, _] | [198, 18 | 19, ..]
    ) {
        return false;
    }
    if ipv4.is_private() || ipv4.is_loopback() {
        return false;
    }
    if ipv4.is_link_local() || ipv4.is_unspecified() {
        return false;
    }
    !(ipv4.is_broadcast() || ipv4.is_documentation() || ipv4.is_multicast())
}
fn is_public_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ipv4) => is_public_ipv4(ipv4),
        IpAddr::V6(ipv6) => {
            if let Some(mapped) = ipv6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            let [seg0, seg1, seg2, ..] = ipv6.segments();
            if (seg0 & 0xe000) != 0x2000 || seg0 == 0x2002 {
                return false;
            }
            if seg0 == 0x3fff && seg1 < 0x1000 {
                return false;
            }
            let is_special_2001 = seg0 == 0x2001
                && (matches!(seg1, 0 | 0x0db8 | 0x10..=0x2f) || (seg1, seg2) == (2, 0));
            !is_special_2001
        }
    }
}
fn is_numeric_or_ip_host(host: &str) -> bool {
    let last_label = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    if host.starts_with('[') || host.contains(':') || host.parse::<IpAddr>().is_ok() {
        return true;
    }
    last_label.bytes().all(|byte| byte.is_ascii_digit())
        || last_label.starts_with("0x")
        || last_label.starts_with("0X")
}
async fn send_pinned_https_request(
    host: &str, path: &str, pinned_addr: SocketAddr,
) -> Result<String, Box<dyn std::error::Error>> {
    let path_is_safe =
        path.starts_with('/') && !path.starts_with("//") && !path.contains(['@', '\\']);
    if !path_is_safe || is_numeric_or_ip_host(host) || !is_public_ip(pinned_addr.ip()) {
        return Err("SSRF pin, path, or numeric IP host blocked".into());
    }
    let url = Url::parse(&format!("https://{host}{path}"))?;
    if url.scheme() != "https" || url.host_str() != Some(host) {
        return Err("URL scheme or host mismatch against pinned socket".into());
    }
    if url.port_or_known_default() != Some(pinned_addr.port())
        || !matches!(url.host(), Some(Host::Domain(_)))
    {
        return Err("URL port or domain mismatch against pinned socket".into());
    }
    let client = Client::builder().resolve(host, pinned_addr).redirect(Policy::none()).build()?;
    let mut response = client.get(url).timeout(Duration::from_secs(5)).send().await?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let next_len = body.len().checked_add(chunk.len()).ok_or("response size overflow")?;
        if next_len > MAX_RESPONSE_BYTES {
            return Err("upstream response exceeded size budget".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body)?)
}
```

</details>

بتوحيد التحقق الداخلي من عمومية العنوان والمسار والرابط والمنفذ مع قراءة الاستجابة ضمن سقف `MAX_RESPONSE_BYTES` في دالة واحدة، يستحيل أن ينزلق عنوان داخلي أو رقمي (`0x7f000001`) أو قفزة `302` أو استجابة ضخمة لاستنزاف الذاكرة.

---

## مثال عملي

### 3. تهريب طلبات `HTTP/1.1` (`CL.TE` / `TE.CL`) وفخّ `+4` في محلّل `chunked`

**لماذا يقع تهريب الطلبات (`HTTP Request Smuggling`)؟** حين يشترك الوكيل العكسي والخادم الخلفي في اتصال `Keep-Alive` واحد، ويحسب الوكيل طول الطلب عبر `Content-Length` بينما يحسبه الخادم الخلفي عبر `Transfer-Encoding: chunked`، تبقى البايتات التالية لـ `0\r\n\r\n` في مخزن المقبس فتُقرأ كبداية طلب جديد (`DELETE /admin HTTP/1.1`) ينفّذ بصلاحيات الخادم أو يُسمِّم طلب الضحية التالي:

```text
  Attacker sends 1 HTTP/1.1 request with BOTH Content-Length & Transfer-Encoding:
    POST / HTTP/1.1 | Content-Length: 47 | Transfer-Encoding: chunked
    Body: 0\r\n\r\nDELETE /admin HTTP/1.1\r\nHost: internal\r\n\r\n
  Front-End Proxy (uses Content-Length: 47)       Back-End Server (uses TE: chunked)
  +---------------------------------------+       +----------------------------------------+
  | Forwards all 47 bytes on Keep-Alive   | ----> | Reads "0\r\n\r\n" -> Request 1 ends    |
  | TCP socket as a single request        |       | Executes smuggled "DELETE /admin" next!|
  +---------------------------------------+       +----------------------------------------+
```

| النمط | حمولة الهجوم في `HTTP/1.1` | ثابت الحماية في Rust (`RFC 9112`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length` مع `Transfer-Encoding: chunked` وجسم يحمل `DELETE /admin` بعد `0\r\n\r\n` | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `CL` و`TE` بدل الترجيح |
| **`TE.CL`** | `Content-Length: 4` مع `Transfer-Encoding: chunked` وجسم `1d\r\nDELETE /admin ...` | فرض قاعدة تأطير واحدة ورفض أي بايتات ذيل بعد `0\r\n\r\n` |
| **`TE.TE`** | ترويسة مموّهة مثل `Transfer-Encoding: xchunked` أو مسافة قبل `:` أو `obs-fold` | `RFC 9112 §5.1–5.2`: رفض تكرار `TE` وأي قيمة غير `chunked` والمسافة قبل `:` |

### أ) حارس ترويسات التأطير (`check_h1_framing` — `RFC 9112`)

نتحقق من أن كل اسم ترويسة مكوّن حصريًا من بايتات `RFC 9110 tchar` (دون مسافات قبل `:`)، ونشذّب فقط فراغات `OWS` (`[' ', '\t']`) بدل `.trim()` (لأن `.trim()` يبتلع محارف تحكم أخرى)، ونرفض بايتات التحكم داخل القيم، ونمنع اجتماع `Content-Length` مع `Transfer-Encoding`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum H1FramingError {
    InvalidHeader,
    BadContentLength,
    BadTransferEncoding,
    AmbiguousClTe,
}
fn check_h1_framing(headers: &[(&str, &str)]) -> Result<(), H1FramingError> {
    let is_tchar = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    let mut saw_content_length = false;
    let mut saw_transfer_encoding = false;
    for &(name, value) in headers {
        let valid_name = !name.is_empty() && name.bytes().all(is_tchar);
        let has_ctrl = value.bytes().any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f);
        if !valid_name || has_ctrl {
            return Err(H1FramingError::InvalidHeader);
        }
        let trimmed_ows = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            let valid_digits = !trimmed_ows.is_empty()
                && trimmed_ows.bytes().all(|byte| byte.is_ascii_digit())
                && trimmed_ows.parse::<u64>().is_ok();
            if saw_content_length || !valid_digits {
                return Err(H1FramingError::BadContentLength);
            }
            saw_content_length = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if saw_transfer_encoding || !trimmed_ows.eq_ignore_ascii_case("chunked") {
                return Err(H1FramingError::BadTransferEncoding);
            }
            saw_transfer_encoding = true;
        }
    }
    if saw_content_length && saw_transfer_encoding {
        return Err(H1FramingError::AmbiguousClTe);
    }
    Ok(())
}
assert!(check_h1_framing(&[("Host", "app.example"), ("Content-Length", "12")]).is_ok());
assert!(check_h1_framing(&[("Content-Length", "43"), ("Transfer-Encoding", "chunked")]).is_err());
assert!(check_h1_framing(&[("Content-Length", "+5")]).is_err());
assert!(check_h1_framing(&[("Transfer-Encoding ", "chunked")]).is_err());
```

بفحص بايتات `tchar` وتشذيب `OWS` فقط (`trim_matches([' ', '\t'])`) ورفض اجتماع `Content-Length` مع `Transfer-Encoding`، نُغلق ثغرات `CL.TE` و`TE.CL` و`TE.TE` قبل قراءة جسم الطلب.

### ب) فخّ `usize::from_str_radix("+4", 16)` في محلّل `chunked`

> **لماذا يُعدّ `usize::from_str_radix` وحده فخّ تهريب خطير في Rust؟**
> في Rust، الدالة `usize::from_str_radix("+4", 16)` **تقبل الإشارة `+` البادئة وتُعيد `Ok(4)`!** لكن معيار `RFC 9112 §7.1` يشترط أرقامًا ست‌عشرية خالصة (`1*HEXDIG`) بلا إشارة `+` أو `-` وبلا فراغات أو `0x`. إذا قَبِل خادمك `+4` بينما رفضه الوكيل العكسي، ينفصل تزامن تدفّق بروتوكول التحكم في النقل (`TCP`) ويُهرِّب المهاجم طلب `DELETE /admin` عبر الاتصال نفسه!

لذلك نتحقق **قبل** استدعاء `usize::from_str_radix(size_hex, 16)` من الشرط الصارم:
`!size_hex.is_empty() && size_hex.bytes().all(|byte| byte.is_ascii_hexdigit())`،
ثم نرفض أي بايتات ذيل مهرَّبة بعد قطعة الإنهاء `0\r\n\r\n`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum ChunkParseError {
    TruncatedSize, InvalidUtf8, InvalidHex, SizeOverflow,
    TrailingBytes, ExceedsMax, TruncatedPayload, MissingCrlf,
}
struct ChunkedBodyIter<'a> {
    remaining: &'a [u8],
    max_chunk_bytes: usize,
}
impl<'a> ChunkedBodyIter<'a> {
    fn new(raw_body: &'a [u8], max_chunk_bytes: usize) -> Self {
        Self { remaining: raw_body, max_chunk_bytes }
    }
    fn next_chunk(&mut self) -> Result<Option<&'a [u8]>, ChunkParseError> {
        let crlf_pos = self.remaining.windows(2).position(|win| win == b"\r\n")
            .ok_or(ChunkParseError::TruncatedSize)?;
        let size_hex = std::str::from_utf8(&self.remaining[..crlf_pos])
            .map_err(|_| ChunkParseError::InvalidUtf8)?;
        if size_hex.is_empty() || !size_hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ChunkParseError::InvalidHex);
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ChunkParseError::SizeOverflow)?;
        let after_size = &self.remaining[crlf_pos + 2..];
        if chunk_len == 0 {
            return if after_size == b"\r\n" {
                self.remaining = b"";
                Ok(None)
            } else {
                Err(ChunkParseError::TrailingBytes)
            };
        }
        if chunk_len > self.max_chunk_bytes {
            return Err(ChunkParseError::ExceedsMax);
        }
        let (chunk_data, tail) = after_size.split_at_checked(chunk_len)
            .ok_or(ChunkParseError::TruncatedPayload)?;
        self.remaining = tail.strip_prefix(b"\r\n").ok_or(ChunkParseError::MissingCrlf)?;
        Ok(Some(chunk_data))
    }
}
// 1) جسم chunked سليم:
let mut valid = ChunkedBodyIter::new(b"4\r\nRust\r\n0\r\n\r\n", 1024);
assert_eq!(valid.next_chunk(), Ok(Some(b"Rust".as_slice())));
assert_eq!(valid.next_chunk(), Ok(None));
// 2) رفض كل بادئة موقَّعة أو غير ست‌عشرية (+4، -4، مسافة، 0x4، فارغ):
for malformed in [
    b"+4\r\nRust\r\n0\r\n\r\n".as_slice(),
    b"-4\r\nRust\r\n0\r\n\r\n".as_slice(),
    b" 4\r\nRust\r\n0\r\n\r\n".as_slice(),
    b"0x4\r\nRust\r\n0\r\n\r\n".as_slice(),
    b"\r\n0\r\n\r\n".as_slice(),
] {
    assert!(ChunkedBodyIter::new(malformed, 1024).next_chunk().is_err());
}
// 3) رفض طلب DELETE /admin المهرَّب في ذيل 0\r\n\r\n:
let smuggled = b"0\r\n\r\nDELETE /admin HTTP/1.1\r\nHost: internal\r\n\r\n";
assert_eq!(ChunkedBodyIter::new(smuggled, 1024).next_chunk(), Err(ChunkParseError::TrailingBytes));
```

لاحظ أن كل قطعة تُقتطع بصفر نسخ عبر `split_at_checked` بلا `panic!`، وأن أي ذيل مهرَّب بعد `0\r\n\r\n` يسقط فورًا بدل أن ينزلق إلى الطلب التالي.

---

## 4. تهريب الطلبات عند خفض البروتوكول (`HTTP/2` و`HTTP/3` Downgrade)

**المشكلة:** خفض وكيل الحافة `HTTP/2` أو `HTTP/3` إلى `HTTP/1.1` يُعيد التهريب (**`H2.CL`** و **`H2.TE`** و **`H3.CL`**) إذا سُمح بحقن `\r`/`\n` في أسماء الترويسات أو قيمها، أو بتمرير ترويسات `hop-by-hop` المحظورة.

**التشبيه:** خفض `HTTP/2` إلى `HTTP/1.1` يشبه ترجمة استمارة ثنائية مرقّمة إلى رسالة نصية متواصلة؛ إن لم تحظر الأسطر الجديدة داخل الحقول يستطيع المرسل كتابة سطر ترويسة جديد يزوّر به الطلب. **حدّ التشبيه:** أفضل دفاع هو تفعيل **`End-to-End HTTP/2`** أو **`HTTP/3`** حتى الخادم الخلفي.

| النمط | حمولة الهجوم عند خفض البروتوكول | ثابت الحماية في Rust (`RFC 9113/9114`) |
| --- | --- | --- |
| **`H2.CL` / `H2.TE`** | حقن `\r\n` في اسم ترويسة أو قيمتها، أو تمرير `transfer-encoding: chunked`، أو `:authority` مخالف لـ `host` | رفض `CR`/`LF` وبايتات التحكم في الأسماء والقيم، وحظر `hop-by-hop` |
| **`HTTP/3`** | وكيل حافة يخفض `HTTP/3` (`QPACK` فوق بروتوكول النقل السريع المشفّر (`QUIC`)) إلى `HTTP/1.1` (`H3.CL`) | استخدام `HTTP/2`/`HTTP/3` من الطرف إلى الطرف ومطابقة `content-length` |

في الدالة التالية نتحقق من أن أسماء ترويسات `HTTP/2` بأحرف صغيرة فقط وفق `tchar`، ونحظر ترويسات `hop-by-hop` (`transfer-encoding`, `connection`, `keep-alive`, `proxy-connection`, `upgrade`)، ونسمح بـ `te` للقيمة `"trailers"` فقط (`RFC 9113 §8.2.2`):

```rust
fn is_safe_h2_pair(name: &str, value: &str) -> bool {
    let is_tchar = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&byte)
    };
    let valid_name = if name.starts_with(':') {
        matches!(name, ":method" | ":scheme" | ":authority" | ":path")
    } else {
        !name.is_empty() && name.bytes().all(is_tchar)
    };
    let has_forbidden_value_byte = value
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0 | 0x7f) || (byte < 0x20 && byte != b'\t'));
    let is_hop_by_hop = (name == "te" && value != "trailers")
        || matches!(
            name,
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade"
        );
    let has_invalid_path = name == ":path"
        && (!(value.starts_with('/') || value == "*")
            || value.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f || byte == b'#'));
    valid_name && !has_forbidden_value_byte && !is_hop_by_hop && !has_invalid_path
}
assert!(is_safe_h2_pair(":path", "/orders"));
assert!(is_safe_h2_pair(":path", "*"));
assert!(is_safe_h2_pair("te", "trailers"));
assert!(!is_safe_h2_pair(":evil", "1"));
assert!(!is_safe_h2_pair(":path", "relative"));
assert!(!is_safe_h2_pair("x\r\ny", "1"));
assert!(!is_safe_h2_pair("te", "chunked"));
assert!(!is_safe_h2_pair("proxy-connection", "keep-alive"));
```

بهذا يُسدّ حقن محرفي إرجاع السطر (`CRLF`) وتمرير `transfer-encoding`/`proxy-connection` قبل وصول الطلب إلى طبقة التحويل.

---

## 5. محلّل السلطة الموحَّد (`parse_authority` — `RFC 9110`)

**المشكلة:** معاملة ترويسة `Host` أو `:authority` كنص خام تتيح تمرير `0x7f000001` أو منفذ بإشارة `:+443` أو بصفر بادئ `:080`، ما يُحدث تفاوتًا بين الوكيل والخادم الخلفي.

يتحقّق `parse_authority` من تسميات `RFC 1035` (`1..=63` بايت دون شرطة طرفية)، ويرفض النطاقات ذات المقطع الأخير الرقمي أو الست‌عشري والمنافذ غير الرقمية عبر `is_ascii_digit()` قبل `.parse()`:

```rust
#[derive(Debug, PartialEq, Eq)]
struct ValidatedDnsName(String);
fn parse_authority(raw_authority: &str) -> Option<(ValidatedDnsName, Option<u16>)> {
    let (host, port_str) = match raw_authority.split_once(':') {
        Some((host_part, port_part)) => (host_part, Some(port_part)),
        None => (raw_authority, None),
    };
    let port = match port_str {
        Some(raw_port) => {
            if raw_port.is_empty()
                || raw_port.starts_with('0')
                || !raw_port.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let parsed_port: u16 = raw_port.parse().ok()?;
            Some((parsed_port != 0).then_some(parsed_port)?)
        }
        None => None,
    };
    let valid_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    let last_label = host.rsplit('.').next().unwrap_or("");
    let numeric_tld = last_label.bytes().all(|byte| byte.is_ascii_digit())
        || (last_label.starts_with('0') && last_label.len() > 1);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if numeric_tld || !host.split('.').all(valid_label) {
        return None;
    }
    Some((ValidatedDnsName(host.to_ascii_lowercase()), port))
}
assert_eq!(
    parse_authority("Example.COM:443"),
    Some((ValidatedDnsName("example.com".to_string()), Some(443)))
);
assert_eq!(parse_authority("example.com:+443"), None);
assert_eq!(parse_authority("example.com:080"), None);
assert_eq!(parse_authority("0x7f000001"), None);
```

وللتنفيذ الكامل ثلاثي المتغيرات (`AuthorityHost::{DnsName, Ipv4, Ipv6}`) راجع [`examples/authority-primitives/src/lib.rs`](../examples/authority-primitives/src/lib.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `"127.0.0.1"` و`"169.254.169.254"` كنص ضد `SSRF`؟** لأن تمثيلات `IP` متعددة (عشري، ست‌عشري `0x7f000001`، `IPv4-mapped IPv6`، `Multicast`، `CGNAT`، `6to4`، `Teredo`) إضافة إلى `DNS Rebinding`. التحويل إلى `IpAddr` وتثبيت `SocketAddr` مع تعطيل `Redirects` يغلق هذه المسارات معًا.
- **متى يتوقف أمان `HTTP/2` ضد التهريب؟** `HTTP/2` مؤطّر ثنائيًا بطول صريح في كل إطار، لكن هذا الأمان ينكسر فور إدخال وكيل حافة يخفض `HTTP/2` إلى `HTTP/1.1` دون حظر `hop-by-hop` وحقن `CR/LF` و`+4` في `chunked`.

## خطأ شائع

> **الخطأ:** استدعاء `usize::from_str_radix(size_hex, 16)` مباشرة في محلّل `chunked` (فيقبل `+4`!)، أو فحص `dns_lookup` ثم تمرير الرابط الأصلي إلى `reqwest::get`، أو نسيان `is_multicast()` و`CGNAT`.
> **التصحيح:** افرض `!size_hex.is_empty() && size_hex.bytes().all(|b| b.is_ascii_hexdigit())` قبل `from_str_radix`، واستخدم **`Resolve-Once + Pinned SocketAddr`** مع فحص `is_public_ip` الكامل.

## توقّع النتيجة

أي من عناوين `IP` التالية يمرّره حارس `is_public_ip_mini` وأيها يرفضه؟

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
fn is_public_ip_mini(ip: IpAddr) -> bool {
    let is_public_v4 = |ipv4: Ipv4Addr| {
        !(ipv4.is_private() || ipv4.is_loopback() || ipv4.is_link_local() || ipv4.is_multicast())
    };
    match ip {
        IpAddr::V4(ipv4) => is_public_v4(ipv4),
        IpAddr::V6(ipv6) => ipv6
            .to_ipv4_mapped()
            .map_or((ipv6.segments()[0] & 0xe000) == 0x2000, is_public_v4),
    }
}
for ip in [
    IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)),
    "224.0.0.1".parse().unwrap(),
    "93.184.216.34".parse().unwrap(),
] {
    println!("{ip} => {}", is_public_ip_mini(ip));
}
```

<details><summary>تحقق من توقعك</summary>

يرفض الأولَين (`false`) ويقبل الأخير (`true`): العنوان `::ffff:169.254.169.254` يُفكّ تغليفه عبر `to_ipv4_mapped()` إلى `169.254.169.254` (`link_local`)، و`224.0.0.1` يقع ضمن نطاق البث المتعدد (`is_multicast()`)؛ بينما `93.184.216.34` عنوان عام صالح.

</details>

## تحدي

اكتب دالة `parse_strict_chunk_size(size_hex: &str) -> Result<usize, ChunkSizeError>` ترفض القيم الفارغة وأي إشارة (`+4`، `-4`) أو مسافات أو بادئة `0x` قبل استدعاء `usize::from_str_radix(size_hex, 16)`.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum ChunkSizeError {
    InvalidHex,
    Overflow,
}
fn parse_strict_chunk_size(size_hex: &str) -> Result<usize, ChunkSizeError> {
    if size_hex.is_empty() || !size_hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ChunkSizeError::InvalidHex);
    }
    usize::from_str_radix(size_hex, 16).map_err(|_| ChunkSizeError::Overflow)
}
assert_eq!(parse_strict_chunk_size("1a"), Ok(26));
assert_eq!(parse_strict_chunk_size("+4"), Err(ChunkSizeError::InvalidHex));
assert_eq!(parse_strict_chunk_size("0x4"), Err(ChunkSizeError::InvalidHex));
assert_eq!(parse_strict_chunk_size(""), Err(ChunkSizeError::InvalidHex));
```

فحص `is_ascii_hexdigit()` قبل `from_str_radix` يغلق فخّ قبول `+4` في Rust ويطابق `RFC 9112 §7.1`.

</details>

## ملحق: التحصين المتقدّم للإنتاج (`SSRF` وتخفيض `HTTP/2` وحزمة `authority-primitives`)

يجمع هذا الملحق الحراس الإنتاجيين الكاملين المتطابقين مع [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) و[`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs):

### 1. برهان الصادر الكامل (`validate_pinned_webhook_target`)

نفوّض التحقق من رابط نداء الويب العكسي والمقبس المثبَّت إلى [`validate_pinned_webhook_target`](../examples/level-06-web-security/src/protocol/ssrf.rs) الذي يرفض `*.localhost` وعناوين IPv4 البديلة (`0x7f000001`، `0177.0.0.1`) وعناوين IPv6 الداخلية وتسميات DNS المخالفة لـ `RFC 1035`:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{SsrfError, validate_pinned_webhook_target};
use std::net::SocketAddr;
#[test]
fn webhook_target_rejects_legacy_ip_and_localhost() {
    let pinned_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
    assert!(validate_pinned_webhook_target("https://hooks.example.com/ev", pinned_addr).is_ok());
    let blocked = ["https://0x7f000001/", "https://0177.0.0.1/", "https://a.localhost/"];
    for blocked_url in blocked {
        assert_eq!(
            validate_pinned_webhook_target(blocked_url, pinned_addr).unwrap_err(),
            SsrfError::BlockedIp
        );
    }
    assert_eq!(
        validate_pinned_webhook_target("https://-bad.example/", pinned_addr).unwrap_err(),
        SsrfError::InvalidUrl
    );
}
```

يُظهر الاختبار أن الحارس يصدّ العناوين الست‌عشرية والثمانية و`*.localhost` و`[::1]` ويرفض أي اسم مضيف مخالف لقواعد `RFC 1035` عبر `SsrfError::InvalidUrl` قبل إنشاء أي اتصال صادر، فتتكامل طبقة تحليل الرابط مع فحص المقبس المثبَّت في نقطة تحقق واحدة.

### 2. مدقّق تأطير `HTTP/1.1` وتخفيض `HTTP/2` في الحزمة المرجعية

نفوّض التحقق الكامل من كتلة ترويسات `HTTP/1.1` وتخفيض `HTTP/2` إلى [`parse_http1_framing`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`validate_h2_downgrade_headers`](../examples/level-06-web-security/src/protocol/smuggling.rs):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{
    Http1Framing, parse_http1_framing, validate_h2_downgrade_headers,
};
#[test]
fn protocol_smuggling_guards_reject_h1_and_h2_desync() {
    let valid_h1 = "POST /p HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\n";
    assert_eq!(parse_http1_framing(valid_h1), Ok(Http1Framing::ContentLength(5)));
    for bad_h1 in [
        "POST /p HTTP/1.1\r\nHost: a.com\r\nContent-Length: +5\r\n\r\n",
        "POST /p HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding : chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST /p HTTP/1.1\r\nHost: a.com\r\nX-A: 1\r\n folded\r\n\r\n",
    ] {
        assert!(parse_http1_framing(bad_h1).is_err());
    }
    let valid_h2 =
        [(":method", "GET"), (":scheme", "https"), (":authority", "a.com"), (":path", "/")];
    assert!(validate_h2_downgrade_headers(&valid_h2, 0).is_ok());
    let bad_connect = [(":method", "CONNECT"), (":authority", "a.com:443"), (":path", "/")];
    assert!(validate_h2_downgrade_headers(&bad_connect, 0).is_err());
    for bad_header in [("X-Upper", "1"), ("proxy-connection", "keep-alive"), ("host", "b.com")] {
        let mut headers = valid_h2.to_vec();
        headers.push(bad_header);
        assert!(validate_h2_downgrade_headers(&headers, 0).is_err());
    }
}
```

يؤكّد هذا الاختبار رفض `+5` وترويسات `obs-fold` واجتماع `CL` مع `TE` في `HTTP/1.1`، وكذلك رفض `proxy-connection` وتضارب `:authority` مع `host` عند خفض `HTTP/2`.

### 3. بنية حزمة البدائيات المشتركة `authority-primitives`

لتوحيد تحليل المضيف والمنفذ وسياسات الأصل عبر المستويين 5 و6 دون تكرار محلّلات متضاربة:

- **تحليل المضيف والمنفذ (`host.rs`) والسياسات (`policy.rs`):** تفحص [`examples/authority-primitives/src/host.rs`](../examples/authority-primitives/src/host.rs) أسماء النطاقات والمنافذ (`ValidatedDnsName` و`AuthorityHost` و`parse_authority_host_and_port`)، وتحدّد [`examples/authority-primitives/src/policy.rs`](../examples/authority-primitives/src/policy.rs) سياسات القبول المختومة (`AuthorityPolicy` و`HostHeader` و`HttpsUrl` و`HttpOrigin`).
- **السلطة المستعارة والمملوكة (`authority.rs` و`owned.rs`):** تغلّف [`examples/authority-primitives/src/authority.rs`](../examples/authority-primitives/src/authority.rs) التحليل الصفري النسخ (`ValidatedAuthority`)، وتوفّر [`examples/authority-primitives/src/owned.rs`](../examples/authority-primitives/src/owned.rs) نظيره المملوك (`OwnedAuthority`).
- **مرشّح `SSRF` وأصول `CORS` ومُصدر HTTPS:** تعزل [`ssrf.rs`](../examples/authority-primitives/src/ssrf.rs) فحص `is_safe_ssrf_ip`، وتضبط [`cors.rs`](../examples/authority-primitives/src/cors.rs) سياسة الأصول، وتفرض [`issuer.rs`](../examples/authority-primitives/src/issuer.rs) مطابقة مُصدر HTTPS الحرفية الحساسة لحالة الأحرف (`HttpsIssuer`).

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **الحل لمرة واحدة (Resolve-Once) + فحص `IpAddr` (شاملًا `is_multicast()` و`to_ipv4_mapped` ورفض `CGNAT`/`6to4`/`Teredo`/`0x`) + تثبيت `SocketAddr`** وتعطيل `Redirects` وتفعيل **`IMDSv2`**.
- أغلق **تهريب الطلبات** برفض اجتماع `CL` و`TE` وفحص `!size_hex.is_empty() && size_hex.bytes().all(|b| b.is_ascii_hexdigit())` قبل `usize::from_str_radix` لمنع فخّ `+4`، واعتماد **`HTTP/2`/`HTTP/3` من الطرف إلى الطرف**.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
