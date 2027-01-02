# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تستغل أخطر ثغرات طبقة الشبكة **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدَع للاتصال بعنوان داخلي أو سرقة بيانات اعتماد السحابة (**تزوير الطلبات من جانب الخادم `SSRF`**)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (**تهريب طلبات `HTTP` — `HTTP Request Smuggling`**) فيحقن المهاجم طلب `DELETE /admin` خفيًا أو يُسمِّم طلب الضحية التالي.

**خريطة الدرس:** مختبر هجوم ودفاع `SSRF` في `Axum` ← فحص `IpAddr` و`IMDSv2` ← إعادة ربط النطاق (`DNS Rebinding`) ونمط `PinnedPublicEndpoint` ← فخّ عناوين IP الرقمية في `reqwest` ← تهريب `HTTP/1.1` ومحلّل التقطيع الصارم ← تهريب خفض `HTTP/2` وHTTP/3 ← نوع النطاق الموثَّق `ValidatedDnsName` (و`AuthorityHost<'a>`) ← ملحق التحصين المتقدّم.

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) ثم [6.5ج هجمات التوجيه ونداءات الويب العكسية وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md)؛ ولخوارزميات موازنة الأحمال وبناء الوكيل العكسي التطبيقي راجع [20.4 الوكلاء العكسيون وموازنة الأحمال](../level-20-network-edge-and-protocols/04-http-proxies-and-load-balancing.md).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (مع [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر البداية (`Starter Lab`):** طبّق `is_safe_ssrf_ip` و`validate_pinned_webhook_target` (بهدف `PinnedWebhookTarget` الموثَّق وأخطاء `SsrfError` المطبّعة) وبقية تمارين البروتوكولات في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## 0. الهجوم أولًا: سرقة بيانات السحابة عبر `SSRF` وإغلاقها في `Axum`

عندما يطلق خادم `Axum` طلب نداء ويب عكسيًا (`Webhook`) بناءً على عنوان يرسله العميل، يستطيع مهاجم توجيه الطلب نحو خدمة البيانات الوصفية السحابية (`169.254.169.254`) لسرقة مفاتيح وصول إدارة الهويات والصلاحيات (`IAM`) المؤقتة.

قبول عنوان `X-Target-Ip` كنص خام يشبه موظف استقبال يرسل ساعي البريد إلى أي رقم غرفة يكتبه زائر دون تمييز الغرف الداخلية السرية؛ ومع أن فحص `IpAddr` يمنع العناوين الخاصة المباشرة، يتطلب الإنتاج أيضًا تثبيت `SocketAddr` بعد حلّ `DNS` مرة واحدة ضد `DNS Rebinding`.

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

نحجب عناوين الشبكات الداخلية والانتقالية عبر قاعدتَين صريحتَين قبل أي اتصال صادر:

- **نطاقات `IPv4` المحظورة:** النطاقات الخاصة (`RFC 1918`)، والعنوان المحلي (`Loopback`)، والرابط المحلي (`169.254.0.0/16`)، والبث المتعدد (`Multicast`)، وترجمة العناوين على مستوى مزوّد الخدمة (`CGNAT` — `100.64.0.0/10`)، ونطاقات التوثيق.
- **نطاقات `IPv6` المحظورة:** نفكّ تغليف `IPv4-mapped` ونفحصه بالقواعد نفسها، مع رفض `6to4` (`2002::/16`) و`Teredo` (`2001::/32`) ونطاقات التوثيق (`2001:db8::/32` و`3fff::/20`):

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

**لماذا يفشل فحص `DNS` المسبق وحده؟** يستطيع مهاجم يملك نطاقًا بمهلة صفرية (`TTL = 0`) إعادة عنوان عام وقت الفحص (`93.184.216.34`) ثم إعادة `169.254.169.254` عند استدعاء مكتبة HTTP بعد ملي ثانية (**`DNS Rebinding`**). كما يجب فرض **`IMDSv2`** في السحابة (الذي يتطلب طلب `PUT` مسبقًا برمز جلسة) وتعطيل `IMDSv1`.

يعمل نمط **الحلّ مرة واحدة والتثبيت (`Resolve-Once + Pinning`)** كقراءة العنوان من الدليل مرة واحدة وكتابته على المظروف المغلق بدل سؤال الموظف مرتين؛ على أن التثبيت وحده لا يمنع قفزة `302 Redirect` نحو عنوان داخلي، لذا يجب تعطيل إعادة التوجيه (`Policy::none()`).

نُغلّف اسم المضيف والمقبس المثبّت داخل نوع `PinnedPublicEndpoint` بحقول خاصة، ونجعل وحدة `ssrf_pin` تملك قاعدة فحص `IP` داخليًا عبر الحارس الإنتاجي `level_06_web_security::protocol::is_safe_ssrf_ip` بدل قبول دالة فحص من المستدعي.

كما نربط التحقق من `host` بعنوان `pinned_addr.ip()` نفسه، ونطبّق **قائمة سماح صارمة لتسميات `DNS` (`RFC 1035` و`RFC 9110`)** بدل قوائم الحظر النصية التي تفوتها فواصل مثل الفاصلة والفاصلة المنقوطة وعلامة الاقتباس أو التسميات الفارغة `..`.

فإذا مرّر المستدعي عنوان `IP` حرفيًا (مثل `127.0.0.1` أو `[::1]`) فلا يُقبل إلا إذا طابق `pinned_addr.ip()` بالضبط بعد التحقق من عموميته؛ وإلا وجب أن يكون اسم نطاق بترميز المحارف الأساسي (`ASCII`) لا يتجاوز `253` بايتًا، كل تسمية فيه بطول `1..=63` من أحرف وأرقام أو شرطة داخلية، وبمقطع أخير غير رقمي وغير ست عشري، مطابقًا عقد `ValidatedAuthority::<HostHeader>::parse`.

بهذا التصميم لا يمكن لأي مستدعٍ تمرير مرشّح ضعيف أو `|_| true` أو حقن فواصل داخل اسم المضيف، ويُرفَض كل نطاق غير عام تلقائيًا بما في ذلك `0.0.0.0/8` و`192.0.0.0/24` و`192.88.99.0/24` و`198.18.0.0/15` و`240.0.0.0/4` وأنفاق `Teredo` (`2001::/32`) ونطاقات `2001:2::/48` و`2001:10::/28..2f` و`3fff::/20`:

```rust
// [خارجي: يتطلب level_06_web_security]
mod ssrf_pin {
    use level_06_web_security::protocol::is_safe_ssrf_ip;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    fn is_valid_host_for_ip(host: &str, pinned_ip: IpAddr) -> bool {
        if let Some(bracketed) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            return bracketed.parse::<Ipv6Addr>().is_ok_and(|ip| IpAddr::V6(ip) == pinned_ip);
        }
        if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
            return IpAddr::V4(ipv4) == pinned_ip;
        }
        let valid_label = |label: &str| {
            (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        };
        if host.is_empty() || host.len() > 253 || !host.split('.').all(valid_label) {
            return false;
        }
        let last = host.rsplit('.').next().unwrap_or("");
        let hex_tld = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        !(last.bytes().all(|byte| byte.is_ascii_digit()) || hex_tld)
    }
    pub struct PinnedPublicEndpoint {
        host: String,
        pinned_addr: SocketAddr,
    }
    impl PinnedPublicEndpoint {
        pub fn try_new(host: &str, pinned_addr: SocketAddr) -> Option<Self> {
            (is_safe_ssrf_ip(pinned_addr.ip()) && is_valid_host_for_ip(host, pinned_addr.ip()))
                .then(|| Self { host: host.to_string(), pinned_addr })
        }
        pub fn host(&self) -> &str {
            &self.host
        }
        pub const fn pinned_addr(&self) -> SocketAddr {
            self.pinned_addr
        }
    }
}
use ssrf_pin::PinnedPublicEndpoint;
fn main() {
    let addr: std::net::SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
    let endpoint = PinnedPublicEndpoint::try_new("[2606:4700:4700::1111]", addr).unwrap();
    assert_eq!(endpoint.host(), "[2606:4700:4700::1111]");
    assert_eq!(endpoint.pinned_addr().port(), 443);
    for rejected in [
        "[::1]", "127.0.0.1", "0x7f000001", "evil@host",
        "evil.com,good.com", "evil.com;x=1", "api..example.com", "evil.com\"injected",
    ] {
        assert!(PinnedPublicEndpoint::try_new(rejected, addr).is_none());
    }
    for blocked in [
        "0.0.0.1:443", "127.0.0.1:443", "169.254.169.254:80", "192.88.99.1:443",
        "198.18.0.1:443", "240.0.0.1:443", "[2001::1]:443", "[3fff::1]:443",
    ] {
        let socket: std::net::SocketAddr = blocked.parse().unwrap();
        assert!(PinnedPublicEndpoint::try_new("api.example.io", socket).is_none());
    }
}
```

بإخفاء الحقول خلف `try_new` وفرض قائمة سماح تسميات `DNS` الصارمة مع مطابقة أي مضيف `IP` حرفي مع `pinned_addr.ip()` وحصر سياسة فحص `IpAddr` داخل `ssrf_pin` عبر مصدر حقيقة واحد (`is_safe_ssrf_ip`)، لا يمكن لأي دالة إرسال قبول رابط لم يجتز التحقق الكامل والتثبيت أو تمرير فواصل محقونة في اسم المضيف.

### خطأ قريب (`Near-Miss`): تمرير رابط نصي خام بدل `PinnedPublicEndpoint`

عندما تشترط طبقة الشبكة نوعًا مثبّتًا `PinnedPublicEndpoint` بدل `&str`، يوقف المترجم تمرير رابط المستخدم الخام قبل التشغيل:

```rust
// ❌ تمرير رابط المستخدم النصي مباشرة دون Resolve-Once + IP Check
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(endpoint: PinnedPublicEndpoint) {
    let _ = endpoint;
}
let user_url = "http://169.254.169.254/latest/meta-data/";
dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
```

**لماذا يفشل؟** تحويل القاعدة الأمنية إلى نوع يُغلق الباب أمام استدعاء `reqwest::get(user_url)` العرضي في أي مكان بالمشروع.

## 2. فخّ عناوين `IP` الرقمية في `reqwest::ClientBuilder::resolve`

دالة `reqwest::ClientBuilder::resolve(host, pinned_addr)` تتجاوز محلّل `DNS` **لأسماء النطاقات (`url::Host::Domain`) فقط**؛ أما إذا كان المضيف عنوان `IP` حرفيًا أو صيغة رقمية/ست عشرية مثل `127.0.0.1` أو `0x7f000001` فإن `reqwest` يتجاهل التثبيت ويتصل بالعنوان مباشرةً.

تفرض طبقة الإرسال ثوابت متسلسلة قبل فتح المقبس: مسار نسبي سليم يبدأ بـ `/` دون `//` أو `@` أو `\`, ورفض أي مضيف رقمي أو `IP` حرفي قبل `Url::parse`, ثم التحقق من أن `url.scheme() == "https"` وأن `url.host()` هو `Host::Domain(_)` مطابق لـ `host` ومنفذ `pinned_addr`.

بعد التأكد من عمومية `pinned_addr.ip()` ورفض أي مضيف رقمي أو `IP` حرفي، نثبّت العنوان عبر `.resolve(host, pinned_addr)` مع تعطيل إعادة التوجيه (`redirect::Policy::none()`) وقراءة الاستجابة على دفعات ضمن سقف `MAX_RESPONSE_BYTES`:

```rust
// [خارجي: يتطلب reqwest = "0.12" و url = "2"]
use reqwest::{Client, Url, redirect::Policy};
use std::{net::{IpAddr, Ipv4Addr, SocketAddr}, time::Duration};
use url::Host;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
fn is_public_ip(addr: IpAddr) -> bool {
    let is_public_ipv4 = |ipv4: Ipv4Addr| -> bool {
        let special = matches!(
            ipv4.octets(),
            [0 | 240.., ..] | [100, 64..=127, ..] | [192, 0, 0, _]
                | [192, 88, 99, _] | [198, 18 | 19, ..]
        );
        !(special || ipv4.is_private() || ipv4.is_loopback() || ipv4.is_link_local()
            || ipv4.is_unspecified() || ipv4.is_broadcast() || ipv4.is_documentation()
            || ipv4.is_multicast())
    };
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
            !(seg0 == 0x2001
                && (matches!(seg1, 0 | 0x0db8 | 0x10..=0x2f) || (seg1, seg2) == (2, 0)))
        }
    }
}
async fn send_pinned_https_request(
    host: &str, path: &str, pinned_addr: SocketAddr,
) -> Result<String, Box<dyn std::error::Error>> {
    let is_numeric_or_ip_host = |host: &str| -> bool {
        let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
        if host.starts_with('[') || host.contains(':') || host.parse::<IpAddr>().is_ok() {
            return true;
        }
        last.bytes().all(|byte| byte.is_ascii_digit())
            || last.starts_with("0x") || last.starts_with("0X")
    };
    let path_ok = path.starts_with('/') && !path.starts_with("//") && !path.contains(['@', '\\']);
    if !path_ok || is_numeric_or_ip_host(host) || !is_public_ip(pinned_addr.ip()) {
        return Err("SSRF pin, path, or numeric IP host blocked".into());
    }
    let url = Url::parse(&format!("https://{host}{path}"))?;
    let host_ok = url.host_str() == Some(host) && matches!(url.host(), Some(Host::Domain(_)));
    if url.scheme() != "https" || !host_ok {
        return Err("URL scheme or host mismatch".into());
    }
    if url.port_or_known_default() != Some(pinned_addr.port()) {
        return Err("URL port mismatch against pinned socket".into());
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

بتوحيد التحقق الداخلي من عمومية العنوان والمسار والرابط والمنفذ مع قراءة الاستجابة ضمن سقف `MAX_RESPONSE_BYTES` في دالة واحدة، يستحيل أن ينزلق عنوان داخلي أو رقمي (`0x7f000001`) أو قفزة `302` أو استجابة ضخمة لاستنزاف الذاكرة.

---

## 3. مثال عملي: تهريب طلبات `HTTP/1.1` (`CL.TE` / `TE.CL`) وفخّ `+4` في محلّل `chunked`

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

نتحقق من أن كل اسم ترويسة مكوّن حصريًا من بايتات `RFC 9110 tchar` (دون مسافات قبل `:`)، ونشذّب فقط فراغات (`OWS` — `[' ', '\t']`) بدل `.trim()` (لأن `.trim()` يبتلع محارف تحكم أخرى)، ونرفض بايتات التحكم داخل القيم، ونمنع اجتماع `Content-Length` مع `Transfer-Encoding`:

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
> في Rust، الدالة `usize::from_str_radix("+4", 16)` **تقبل الإشارة `+` البادئة وتُعيد `Ok(4)`!** لكن معيار `RFC 9112 §7.1` يشترط أرقامًا ست عشرية خالصة (`1*HEXDIG`) بلا إشارة `+` أو `-` وبلا فراغات أو `0x`. إذا قَبِل خادمك `+4` بينما رفضه الوكيل العكسي، ينفصل تزامن تدفّق بروتوكول التحكم في النقل (`TCP`) ويُهرِّب المهاجم طلب `DELETE /admin` عبر الاتصال نفسه!

لذلك نتحقق **قبل** استدعاء `usize::from_str_radix(size_hex, 16)` من الشرط الصارم `!size_hex.is_empty() && size_hex.bytes().all(|byte| byte.is_ascii_hexdigit())`، ونرفض أي بايتات ذيل مهرَّبة بعد `0\r\n\r\n`.

ونمرّر إلى `ChunkedBodyIter::new` بنية حدود صريحة **`ChunkedDecodeLimits`** بدل رقم `usize` وحيد: لأن تقييد حجم القطعة الواحدة لا يمنع إغراق المعالج بملايين القطع الصغيرة (`1\r\na\r\n...`)؛ فتربط `ChunkedDecodeLimits` سقوف القطعة الواحدة وعدد القطع والحمولة الإجمالية معًا:

```rust
#[derive(Debug, PartialEq, Eq)]
enum ChunkParseError {
    TruncatedSize, InvalidUtf8, InvalidHex, SizeOverflow,
    TrailingBytes, ExceedsMax, TruncatedPayload, MissingCrlf,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkedDecodeLimits {
    max_total_bytes: usize,
    max_chunks: usize,
    max_chunk_bytes: usize,
}
impl Default for ChunkedDecodeLimits {
    fn default() -> Self {
        Self { max_total_bytes: 256 * 1024, max_chunks: 1_024, max_chunk_bytes: 64 * 1024 }
    }
}
struct ChunkedBodyIter<'a> {
    remaining: &'a [u8],
    limits: ChunkedDecodeLimits,
    chunks_decoded: usize,
    total_bytes: usize,
    done: bool,
}
impl<'a> ChunkedBodyIter<'a> {
    const fn new(raw_body: &'a [u8], limits: ChunkedDecodeLimits) -> Self {
        Self { remaining: raw_body, limits, chunks_decoded: 0, total_bytes: 0, done: false }
    }
    fn next_chunk(&mut self) -> Result<Option<&'a [u8]>, ChunkParseError> {
        if self.done {
            return Ok(None);
        }
        let pos = self.remaining.windows(2).position(|win| win == b"\r\n")
            .ok_or(ChunkParseError::TruncatedSize)?;
        let hex = str::from_utf8(&self.remaining[..pos]).map_err(|_| ChunkParseError::InvalidUtf8)?;
        if hex.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ChunkParseError::InvalidHex);
        }
        let len = usize::from_str_radix(hex, 16).map_err(|_| ChunkParseError::SizeOverflow)?;
        let after = &self.remaining[pos + 2..];
        if len == 0 {
            self.remaining = b"";
            self.done = after == b"\r\n";
            return self.done.then_some(None).ok_or(ChunkParseError::TrailingBytes);
        }
        let next_total = self.total_bytes.checked_add(len).ok_or(ChunkParseError::ExceedsMax)?;
        if len > self.limits.max_chunk_bytes || self.chunks_decoded >= self.limits.max_chunks
            || next_total > self.limits.max_total_bytes {
            return Err(ChunkParseError::ExceedsMax);
        }
        let (data, tail) = after.split_at_checked(len).ok_or(ChunkParseError::TruncatedPayload)?;
        self.remaining = tail.strip_prefix(b"\r\n").ok_or(ChunkParseError::MissingCrlf)?;
        self.chunks_decoded += 1;
        self.total_bytes = next_total;
        Ok(Some(data))
    }
}
let mut valid = ChunkedBodyIter::new(b"4\r\nRust\r\n0\r\n\r\n", ChunkedDecodeLimits::default());
assert_eq!(valid.next_chunk(), Ok(Some(b"Rust".as_slice())));
assert_eq!(valid.next_chunk(), Ok(None));
assert_eq!(valid.next_chunk(), Ok(None));
```

لاحظ أن كل قطعة تُقتطع بصفر نسخ عبر `split_at_checked` بلا `panic!`، وأن علم `done: bool` يجعل المكرّر خاملًا (`fused`) بعد القطعة الختامية `0\r\n\r\n` فيُعيد `Ok(None)` بثبات عند الاستدعاءات المتكررة بدل الوقوع في خطأ `TruncatedSize` زائف.

كما يُغلق فرض حدود `ChunkedDecodeLimits` الثلاثة مع رفض أي ذيل بعد `0\r\n\r\n` التهريب وهجمات إغراق القطع الصغيرة معًا؛ راجع التطبيق المرجعي الكامل مع `ChunkedDecodeLimits::try_new` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs).

---

## 4. تهريب الطلبات عند خفض البروتوكول (`HTTP/2` و`HTTP/3` Downgrade)

خفض وكيل الحافة `HTTP/2` أو `HTTP/3` إلى `HTTP/1.1` يُعيد التهريب (**`H2.CL`** و **`H2.TE`** و **`H3.CL`**) إذا سُمح بحقن `\r`/`\n` في أسماء الترويسات أو قيمها، أو بتمرير ترويسات `hop-by-hop` المحظورة.

يشبه خفض `HTTP/2` إلى `HTTP/1.1` ترجمة استمارة ثنائية مرقّمة إلى رسالة نصية متواصلة؛ فإن لم تحظر الأسطر الجديدة داخل الحقول استطاع المرسل كتابة سطر ترويسة جديد يزوّر به الطلب. وأفضل دفاع جذري هو تفعيل **`End-to-End HTTP/2`** أو **`HTTP/3`** حتى الخادم الخلفي.

| النمط | حمولة الهجوم عند خفض البروتوكول | ثابت الحماية في Rust (`RFC 9113/9114`) |
| --- | --- | --- |
| **`H2.CL` / `H2.TE`** | حقن `\r\n` في اسم ترويسة أو قيمتها، أو تمرير `transfer-encoding: chunked`، أو `:authority` مخالف لـ `host` | رفض `CR`/`LF` وبايتات التحكم في الأسماء والقيم، وحظر `hop-by-hop` |
| **`HTTP/3`** | وكيل حافة يخفض `HTTP/3` (`QPACK` فوق بروتوكول النقل السريع المشفّر (`QUIC`)) إلى `HTTP/1.1` (`H3.CL`) | استخدام `HTTP/2`/`HTTP/3` من الطرف إلى الطرف ومطابقة `content-length` |

في الدالة التالية نطبّق قواعد `RFC 9113` الصارمة على كل زوج ترويسة قبل خفض البروتوكول إلى `HTTP/1.1`: نتحقق من أن أسماء الترويسات العادية بأحرف صغيرة فقط وفق `tchar`، ونحظر ترويسات `hop-by-hop` (`transfer-encoding`, `connection`, `keep-alive`, `proxy-connection`, `upgrade`) ولا نسمح بـ `te` إلا للقيمة `"trailers"` (`RFC 9113 §8.2.2`).

كما نرفض الفراغات الطرفية (`OWS`: `' '` و`'\t'`) في بداية قيمة أي ترويسة أو نهايتها (`RFC 9113 §8.2.1`)، ونفحص **كل** ترويسة زائفة (`pseudo-header`) بقواعدها الخاصة لئلا يتسلّل حقن سطر الطلب:
- **`:method`**: يجب أن يكون رمز `HTTP` صالحًا (`1*tchar`) بلا فراغات؛ وإلا فالقيمة `"GET /admin HTTP/1.1"` تُعيد كتابة سطر الطلب بالكامل.
- **`:scheme`**: يجب أن يلتزم بصياغة `RFC 3986` (`ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")`) لرفض قيم محقونة مثل `"https://evil.com/"`.
- **`:authority`**: يُفحَص بـ **قائمة سماح صارمة** لا بقائمة حظر محارف: إما عنوان `IPv6` بين `[...]`، أو `IPv4` قياسي، أو اسم نطاق `RFC 1035` (`1..=253` بايتًا بتسميات `1..=63` ومقطع أخير غير رقمي)، مع منفذ اختياري رقمي صرف (`1..=65535`). بذلك تُرفَض فورًا حقن الفواصل والرموز مثل `evil.com,good.com` و`evil.com;x=1` و`api..example.com` و`evil.com"injected`.
- **`:path`**: يجب أن يبدأ بـ `/` أو يساوي `"*"` بلا فراغات أو محارف تحكم أو `#`.

```rust
fn is_safe_h2_pair(name: &str, value: &str) -> bool {
    let is_tchar = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&byte)
    };
    let is_token_char = |byte: u8| {
        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
    };
    let is_valid_port = |port: &str| {
        !port.is_empty()
            && !port.starts_with('0')
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    };
    let is_valid_dns_host = |host: &str| {
        let valid_label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        };
        if host.is_empty() || host.len() > 253 || !host.split('.').all(valid_label) {
            return false;
        }
        let last = host.rsplit('.').next().unwrap_or("");
        let hex_tld = last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        !(last.bytes().all(|byte| byte.is_ascii_digit()) || hex_tld)
    };
    let is_valid_authority = |authority: &str| {
        if authority.is_empty() || !authority.is_ascii() {
            return false;
        }
        if let Some(rest) = authority.strip_prefix('[') {
            let Some((ipv6, tail)) = rest.split_once(']') else {
                return false;
            };
            if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            return tail.is_empty()
                || tail.strip_prefix(':').is_some_and(is_valid_port);
        }
        let (host, port) = match authority.split_once(':') {
            Some((host_part, port_part)) => (host_part, Some(port_part)),
            None => (authority, None),
        };
        if !port.is_none_or(is_valid_port) {
            return false;
        }
        host.parse::<std::net::Ipv4Addr>().is_ok() || is_valid_dns_host(host)
    };
    let valid_name = if name.starts_with(':') {
        matches!(name, ":method" | ":scheme" | ":authority" | ":path")
    } else {
        !name.is_empty() && name.bytes().all(is_tchar)
    };
    let has_edge_ows = value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']);
    let has_forbidden_value_byte = value
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0 | 0x7f) || (byte < 0x20 && byte != b'\t'));
    let is_hop_by_hop = (name == "te" && value != "trailers")
        || matches!(
            name,
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade"
        );
    let valid_pseudo_value = match name {
        ":method" => !value.is_empty() && value.bytes().all(is_token_char),
        ":scheme" => {
            value.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && value
                    .bytes()
                    .skip(1)
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        }
        ":authority" => is_valid_authority(value),
        ":path" => {
            (value.starts_with('/') || value == "*")
                && !value.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f || byte == b'#')
        }
        _ => true,
    };
    valid_name && !has_edge_ows && !has_forbidden_value_byte && !is_hop_by_hop && valid_pseudo_value
}
assert!(is_safe_h2_pair(":method", "GET"));
assert!(is_safe_h2_pair(":scheme", "https"));
assert!(is_safe_h2_pair(":authority", "api.example.com:443"));
assert!(is_safe_h2_pair(":authority", "[2606:4700:4700::1111]:443"));
assert!(is_safe_h2_pair(":path", "/orders"));
assert!(is_safe_h2_pair(":path", "*"));
assert!(is_safe_h2_pair("te", "trailers"));
assert!(!is_safe_h2_pair(":evil", "1"));
assert!(!is_safe_h2_pair(":method", "GET /admin HTTP/1.1"));
assert!(!is_safe_h2_pair(":scheme", "https://evil.com/"));
assert!(!is_safe_h2_pair(":authority", "evil.com@good.com /admin"));
assert!(!is_safe_h2_pair(":authority", "evil.com,good.com"));
assert!(!is_safe_h2_pair(":authority", "evil.com;x=1"));
assert!(!is_safe_h2_pair(":authority", "api..example.com"));
assert!(!is_safe_h2_pair(":authority", "evil.com\"injected"));
assert!(!is_safe_h2_pair(":path", "relative"));
assert!(!is_safe_h2_pair("x-ok", " leading "));
assert!(!is_safe_h2_pair("x\r\ny", "1"));
assert!(!is_safe_h2_pair("te", "chunked"));
assert!(!is_safe_h2_pair("proxy-connection", "keep-alive"));
```

بهذا تُغلق قائمة السماح الصارمة حقن سطر الطلب وفواصل ترويسة `Host` عبر `:method` و`:scheme` و`:authority` و`:path`، وتُرفض الفراغات الطرفية (`OWS`) ومحرفا إرجاع السطر (`CRLF`) وترويسات `hop-by-hop` قبل وصول الطلب إلى طبقة التحويل.

---

## 5. محلّل السلطة الموحَّد (`parse_authority` — `RFC 9110`)

معاملة ترويسة `Host` أو `:authority` كنص خام تتيح تمرير `0x7f000001` أو منفذ بإشارة `:+443` أو بصفر بادئ `:080`، ما يُحدث تفاوتًا بين الوكيل والخادم الخلفي.

يتحقّق `parse_authority` من تسميات `RFC 1035` (`1..=63` بايت دون شرطة طرفية)، ويرفض النطاقات ذات المقطع الأخير الرقمي أو الست عشري والمنافذ غير الرقمية عبر `is_ascii_digit()` قبل `.parse()`:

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

- **لماذا لا يكفي منع `"127.0.0.1"` و`"169.254.169.254"` كنص ضد `SSRF`؟** لأن تمثيلات IP متعددة — كالصيغة العشرية والست عشرية (`0x7f000001`) وعناوين `IPv4-mapped IPv6` ونطاقات `Multicast` وCGNAT و6to4 وTeredo — فضلًا عن `DNS Rebinding`. التحويل إلى `IpAddr` وتثبيت `SocketAddr` مع تعطيل إعادة التوجيه يغلق هذه المسارات معًا.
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

نفوّض التحقق من رابط نداء الويب العكسي والمقبس المثبَّت إلى [`validate_pinned_webhook_target`](../examples/level-06-web-security/src/protocol/ssrf.rs) (الذي يعيد هدفًا موثَّقًا من نوع `PinnedWebhookTarget`) ويرفض `*.localhost` وعناوين IPv4 البديلة (`0x7f000001`، `0177.0.0.1`) وعناوين IPv6 الداخلية وتسميات DNS المخالفة لـ `RFC 1035`:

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

يُظهر الاختبار أن الحارس يصدّ العناوين الست عشرية والثمانية و`*.localhost` و`[::1]` ويرفض أي اسم مضيف مخالف لقواعد `RFC 1035` عبر `SsrfError::InvalidUrl` قبل إنشاء أي اتصال صادر، فتتكامل طبقة تحليل الرابط مع فحص المقبس المثبَّت في نقطة تحقق واحدة.

### 2. مدقّق تأطير `HTTP/1.1` وتخفيض `HTTP/2` في الحزمة المرجعية

نفوّض التحقق الكامل من كتلة ترويسات `HTTP/1.1` وتخفيض `HTTP/2` إلى [`parse_http1_framing`](../examples/level-06-web-security/src/protocol/smuggling.rs) (وحدود فكّ التقطيع `ChunkedDecodeLimits`) و[`validate_h2_downgrade_headers`](../examples/level-06-web-security/src/protocol/smuggling.rs):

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
- **مرشّح `SSRF` وسياسة مشاركة الموارد عبر الأصول (`CORS`) ومُصدر HTTPS:** تعزل [`ssrf.rs`](../examples/authority-primitives/src/ssrf.rs) فحص `is_safe_ssrf_ip`، وتضبط [`cors.rs`](../examples/authority-primitives/src/cors.rs) سياسة الأصول، وتفرض [`issuer.rs`](../examples/authority-primitives/src/issuer.rs) مطابقة مُصدر HTTPS الحرفية الحساسة لحالة الأحرف (`HttpsIssuer`).

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **الحل لمرة واحدة (Resolve-Once) + فحص `IpAddr` (شاملًا `is_multicast()` و`to_ipv4_mapped` ورفض `CGNAT`/`6to4`/`Teredo`/`0x`) + تثبيت `SocketAddr`** وتعطيل `Redirects` وتفعيل **`IMDSv2`**.
- أغلق **تهريب الطلبات** برفض اجتماع `CL` و`TE` وفحص `!size_hex.is_empty() && size_hex.bytes().all(|b| b.is_ascii_hexdigit())` قبل `usize::from_str_radix` لمنع فخّ `+4`، واعتماد **`HTTP/2`/`HTTP/3` من الطرف إلى الطرف**.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
