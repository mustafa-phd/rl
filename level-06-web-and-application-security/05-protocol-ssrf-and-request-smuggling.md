# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تستغل أخطر ثغرات طبقة الشبكة **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدع لجلب عنوان داخلي أو بيانات السحابة (**`SSRF` — Server-Side Request Forgery**)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (**`HTTP Request Smuggling`**) فيُسمّم المهاجم طلب المستخدم التالي.

**خريطة الدرس:** مختبر هجوم ودفاع `SSRF` في `Axum` ← `SSRF` وبيانات السحابة (`IMDSv2`) ← `DNS Rebinding` ونمط `Resolve-Once + Pinning` ← مثال عملي: حراس عزل الصادر ضد `SSRF` ← تهريب `HTTP/1.1` (`CL.TE`/`TE.CL`/`TE.TE`) وخفض `HTTP/2` و`HTTP/3` ← مدقّق `AuthorityHost<'a>` وتأطير `HTTP/1.1` ← ملحق التحصين المتقدّم للإنتاج (`ChunkedBodyIter` وتخفيض `HTTP/2` على `AuthorityHost<'a>`).

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) ثم [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (تستخدم `HostHeader` و`ValidatedAuthority` و`AuthorityHost<'a>` من [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 1 (`is_safe_ssrf_ip`) وبقية تمارين البروتوكولات في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## مختبر الهجوم أولًا: استغلال `SSRF` وإغلاقه في `Axum` (4 خطوات)

### الخطوة 1: الخادم المُصاب — يقبل أي عنوان `IP` من المستخدم دون فحص النطاقات الداخلية

قبل كتابة أي دفاع، لنشغّل خادم **`Axum`** مصغّرًا يقرأ هدف الويب هوك من ترويسة `X-Target-Ip` ويتحقق فقط من أنه نص غير فارغ ثم يوافق على إرسال الطلب إليه. لاحظ غياب أي فحص لعناوين الشبكة الداخلية أو خدمة بيانات السحابة (`169.254.169.254`):

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};
async fn vuln_webhook(h: HeaderMap) -> Result<String, StatusCode> {
    let target = h.get("x-target-ip").and_then(|v| v.to_str().ok()).unwrap_or("");
    if target.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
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

## 2. هجوم `DNS Rebinding` ونمط `Resolve-Once + Pinning`

حتى لو حلّلت اسم النطاق وفحصت عنوان `IP` الناتج قبل الاتصال، تبقى ثغرة زمنية خطيرة تُسمّى **`DNS Rebinding`**. يملك المهاجم نطاقًا بمدة تخزين صفرية (`TTL = 0`)؛ عند الفحص الأول يُرجع خادم `DNS` عنوانًا عامًا بريئًا (`93.184.216.34`) فينجح فحصك، ثم بعد ميلي ثانية — عندما يعيد عميل `HTTP` حلّ الاسم للاتصال الفعلي — يُرجع `169.254.169.254`.

الحل الجذري هو نمط **`Resolve-Once + Pinning`**: نحلّ اسم النطاق **مرة واحدة فقط** (`tokio::net::lookup_host`)، نفحص الـ `IpAddr` (بعد فك تغليف `to_ipv4_mapped()`)، ثم **نثبّت الـ `SocketAddr` المفحوص** داخل عميل `HTTP` (`reqwest::ClientBuilder::resolve`) ونعطّل إعادة التوجيه (`Policy::none()`) مع اشتراط `https://`.

---

## مثال عملي: بناء حراس عزل الصادر ضد `SSRF` و`DNS Rebinding`

*(للمراجعة السريعة لمدد الحياة `'a` والأنواع العامة قبل الشيفرة، راجع [1.5 مدد الحياة](../level-01-foundations/05-lifetimes.md) و[2.2 الأنواع العامة والسمات](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md)).*

### 1. قائمة السماح لعناوين `IPv4` و`IPv6` وفك تغليف `IPv4-mapped IPv6`

الخطوة الأولى في حارس `SSRF` هي رفض جميع نطاقات `IPv4` غير العامة (`RFC 1918`، و`Link-Local` `169.254.0.0/16`، و`CGNAT` `100.64.0.0/10`، و`0.0.0.0/8` و`240.0.0.0/4`)، وفكّ تغليف `IPv4-mapped IPv6` (`::ffff:100.64.0.1`) عبر `to_ipv4_mapped()` أولًا، ثم حصر بقية `IPv6` في `Global Unicast (2000::/3)` مع استبعاد `NAT64` و`6to4` (`2002::/16`) و`Teredo` (`2001::/32`) والنطاقات التوثيقية:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let r = a == 0 || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()
        || ip.is_documentation() || ip.is_unspecified() || ip.is_multicast() || r)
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
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000) || s[0] == 0x2002;
    !reserved
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip { IpAddr::V4(v4) => is_public_ipv4(v4), IpAddr::V6(v6) => is_public_ipv6(v6) }
}
assert!(!is_public_ip("::ffff:100.64.0.1".parse().unwrap()));
assert!(!is_public_ip("2002::1".parse().unwrap()));
assert!(is_public_ip("93.184.216.34".parse().unwrap()));
assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
println!("IPv4/IPv6 allowlist & mapped-v4 guard verified");
// IPv4/IPv6 allowlist & mapped-v4 guard verified
```

### 2. تثبيت العنوان المفحوص (`PinnedPublicEndpoint`) وقبول `IPv6` الحرفي بين قوسين

فحص العنوان وحده لا يكفي إذا أعاد عميل `HTTP` حلّ النطاق مرّة ثانية عند الاتصال الفعلي (`DNS Rebinding`).
لذلك نُغلّف المضيف و`SocketAddr` داخل نوع `PinnedPublicEndpoint` بحقول خاصة، مع قبول عناوين `IPv6` الحرفية المحصورة بقوسين مربعين (`[2606:4700:4700::1111]`) ورفض `@` و`/` و`\` و`?` و`#` وبايتات التحكم.
بهذا ينتقل التحقق من «تذكير يدوي» إلى برهان نوعي لا يمكن تمرير أي اتصال خارجي من دونه:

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
    let pub_v4 = |v: std::net::Ipv4Addr| {
        !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified())
    };
    match ip {
        IpAddr::V4(v4) => pub_v4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or((v6.segments()[0] & 0xe000) == 0x2000, pub_v4),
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
let addr: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
let ep = PinnedPublicEndpoint::from_resolved("[2606:4700:4700::1111]", addr).unwrap();
assert_eq!((ep.host.as_str(), ep.addr), ("[2606:4700:4700::1111]", addr));
assert!(PinnedPublicEndpoint::from_resolved("u@evil.ex", addr).is_err());
assert!(PinnedPublicEndpoint::from_resolved("ok.ex", "127.0.0.1:443".parse().unwrap()).is_err());
```

### 3. فخّ عناوين `IP` الرقمية في `reqwest::ClientBuilder::resolve` وبرهان الصادر

**تحذير حرج:** دالة `.resolve(host, pinned)` في `reqwest` تتجاوز محلّل `DNS` **لأسماء النطاقات فقط**، لكنها **لا تتجاوز عناوين `IP` الرقمية الحرفية** مثل `127.0.0.1` أو `169.254.169.254` أو `[::1]`. إذا مرّرت `host = "127.0.0.1"` مع `pinned = 93.184.216.34:443`، يتجاهل `reqwest` التثبيت ويتصل مباشرةً بـ `127.0.0.1`.

لإغلاق هذه الثغرة جذريًا، نفحص `pinned.ip()` بـ `is_public_ip`، ثم نحلّل الرابط بـ `reqwest::Url::parse` ونتأكد أن أي `Host::Ipv4` أو `Host::Ipv6` يجتاز `is_public_ip` **ويطابق `pinned.ip()`** قبل بناء العميل بتعطيل التوجيهات (`Policy::none()`):

- نرفض أي مسار لا يبدأ بـ `/` أو يحتوي على `//` أو `@` أو `\` أو بايتات التحكم قبل بناء الرابط.

```rust
// [خارجي: يتطلب reqwest = "0.12" و url = "2" و tokio = { version = "1", features = ["full"] }]
use reqwest::{redirect::Policy, Client, Url};
use std::net::{IpAddr, SocketAddr};

async fn fetch_webhook_safely(
    host: &str,
    pinned: SocketAddr,
    path: &str,
    is_public: impl Fn(IpAddr) -> bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let bad_path = !path.starts_with('/') || path.starts_with("//")
        || path.contains(['@', '\\']) || path.bytes().any(|b| b <= 0x20 || b == 0x7f);
    if !is_public(pinned.ip()) || bad_path {
        return Err("SSRF: non-public pinned IP or invalid path".into());
    }
    let parsed = Url::parse(&format!("https://{host}{path}"))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some(host) {
        return Err("scheme or host mismatch".into());
    }
    let literal_ip = match parsed.host() {
        Some(url::Host::Ipv4(x)) => Some(IpAddr::V4(x)),
        Some(url::Host::Ipv6(x)) => Some(IpAddr::V6(x)),
        Some(_) => None,
        None => return Err("missing host".into()),
    };
    if literal_ip.is_some_and(|ip| !is_public(ip) || ip != pinned.ip()) {
        return Err("SSRF: numeric IP literal bypass blocked".into());
    }
    let client = Client::builder().resolve(host, pinned).redirect(Policy::none())
        .timeout(std::time::Duration::from_secs(5)).build()?;
    Ok(client.get(parsed).send().await?.text().await?)
}
```

للتحقق من هذه القاعدة دون أي تبعيات خارجية، يطبّق البرهان التالي بـ `std` ثلاث طبقات فحص متتالية على الرابط قبل السماح بالاتصال.
يرفض الكود أولًا بايتات التحكم و`\` و`userinfo@`، ثم يطالب بنطاق `DNS` صالح بلا لواحق رقمية أو ست‌عشرية أو `localhost`.
وأخيرًا يتحقق من تطابق المنفذ الصريح أو الافتراضي (`443`) ومطابقة أي عنوان `IP` حرفي مع `pin.ip()`:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn is_valid_dns(h: &str) -> bool {
    let last = h.rsplit('.').next().unwrap_or("");
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));
    !h.is_empty() && h.len() <= 253 && !h.starts_with('.') && !h.ends_with('.') && !numeric
        && !h.contains("..") && !h.eq_ignore_ascii_case("localhost")
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-')
            && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn validate_webhook_target(url: &str, pin: SocketAddr) -> Result<(), &'static str> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err("control or backslash rejected");
    }
    let a = url.strip_prefix("https://").ok_or("https required")?
        .split(['/', '?', '#']).next().unwrap_or("");
    if a.is_empty() || a.contains('@') {
        return Err("bad authority");
    }
    let port = |s: &str| {
        let ok = !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit());
        ok.then(|| s.parse::<u16>().ok().filter(|&n| n > 0)).flatten().ok_or("bad port")
    };
    let (ip, p) = if let Some((v6, r)) = a.strip_prefix('[').and_then(|s| s.split_once(']')) {
        let prt = if r.is_empty() { 443 } else { port(r.strip_prefix(':').ok_or("p")?)? };
        (Some(IpAddr::V6(v6.parse::<Ipv6Addr>().map_err(|_| "v6")?)), prt)
    } else {
        let (h, prt) = a.split_once(':').map_or(Ok((a, 443)), |(h, ps)| Ok((h, port(ps)?)))?;
        let parsed = h.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
        if parsed.is_none() && !is_valid_dns(h) {
            return Err("bad dns");
        }
        (parsed, prt)
    };
    if pin.port() != p || ip.is_some_and(|x| x != pin.ip()) {
        return Err("SSRF IP or port mismatch");
    }
    Ok(())
}
let pin: SocketAddr = "93.184.216.34:443".parse().unwrap();
assert!(validate_webhook_target("https://u@127.0.0.1/x", pin).is_err());
assert!(validate_webhook_target("https://hooks.ex/v1", pin).is_ok());
```

### خطأ قريب (Near-Miss): قبول عنوان نصي خام بدل `PinnedPublicEndpoint`

الخطأ المعماري الشائع هنا هو الاكتفاء بفحص نصي جانبي ثم ترك دالة إرسال الـ Webhook تقبل `&str` خامًا؛ أما عندما تقتصر على قبول `PinnedPublicEndpoint` — الذي لا يُبنى إلا بعد تحليل `DNS` وفحص عمومية عنوان `IP` — فيرفض المترجم أي رابط نصي خام قبل التشغيل:

```rust
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(_ep: PinnedPublicEndpoint) {}
let user_url = "http://169.254.169.254/latest/meta-data/";
// ❌ تمرير رابط المستخدم النصي مباشرة دون Resolve-Once + IP Check
dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
```

**لماذا يفشل؟** إجبار طبقة الشبكة على قبول `PinnedPublicEndpoint` فقط يمنع المطورين من تمرير روابط المستخدمين الخام مباشرة إلى `reqwest::get(url)` ويكفل مرور كل اتصال خارجي عبر فحص النطاقات الخاصة وتثبيت `DNS`.

---

## 3. تهريب طلبات `HTTP/1.1` (`CL.TE`, `TE.CL`, `TE.TE`) وخفض `HTTP/2` و`HTTP/3`

ننتقل الآن من عزل الاتصالات الصادرة (`SSRF`) إلى **أمن تأطير الطلبات الواردة**. تحدث ثغرة **تهريب طلبات `HTTP` (`HTTP Request Smuggling`)** عندما يجلس وكيل عكسي (`Front-End Proxy`) أمام خادم خلفي (`Back-End Server`) عبر اتصال `Keep-Alive` مشترك، ويختلف الاثنان على تحديد نهاية الطلب الأول وبداية الطلب الثاني؛ عندها يلتصق ذيل طلب المهاجم ببداية طلب الضحية التالي فيُسمّم طابور الطلبات (**Request Queue Poisoning**):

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

تتفرّع هجمات التهريب عبر `HTTP/1.1` و`HTTP/2` و`HTTP/3` إلى الأنماط الخمسة التالية:

| النمط | حمولة الهجوم على مستوى البروتوكول | سبب الاختلاف وثابت الحماية في Rust (`RFC 9112/9113/9114`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length: 6` مع `Transfer-Encoding: chunked` وجسم `0\r\n\r\nG` | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `CL` و`TE` بدل الترجيح |
| **`TE.CL`** | `Content-Length: 3` مع `Transfer-Encoding: chunked` وجسم `8\r\nSMUGGLED\r\n0\r\n\r\n` | فرض قاعدة تأطير واحدة ورفض أي بايتات ذيل بعد `0\r\n\r\n` |
| **`TE.TE`** | ترويسة مموّهة مثل `Transfer-Encoding: xchunked` أو مسافة قبل `:` أو `obs-fold` | `RFC 9112 §5.1–5.2`: رفض تكرار `TE` وأي قيمة غير `chunked` والمسافة قبل `:` |
| **`H2.CL` / `H2.TE`** | وكيل يخفض `HTTP/2` إلى `HTTP/1.1` فيُحقن `content-length: 0` أو `:authority` مخالف لـ `host` | تفعيل `End-to-End HTTP/2`؛ وعند الخفض إلزام `RFC 9113` بحظر `hop-by-hop` |
| **`HTTP/3 (QUIC)`** | وكيل حافة يخفض `HTTP/3` (`QPACK` فوق `QUIC`) إلى `HTTP/1.1` (`H3.CL`/`H3.H1`) | استخدام `HTTP/2` أو `HTTP/3` من الطرف إلى الطرف مع قواعد `RFC 9114` الصارمة |

## 4. مدقّق `AuthorityHost<'a>` وتأطير `HTTP/1.1` (`RFC 9110/9112`)

### 1. تحليل السلطة بالنوع القياسي ثلاثي المتغيرات `AuthorityHost<'a>` (`RFC 9110`)

أول لبنة مشتركة بين `HTTP/1.1` و`HTTP/2` هي تحليل ترويسة `Host` أو `:authority` (`uri-host [ ":" port ]`) إلى النوع المُغلَق ثلاثي المتغيرات **`AuthorityHost<'a>`** المعتمد في [`authority-primitives`](../examples/authority-primitives/): إما اسم نطاق مختوم `DnsName(ValidatedDnsName<'a>)` خاضع لـ `RFC 1035`، أو عنوان `Ipv4(Ipv4Addr)` رباعي النقاط القياسي، أو عنوان `Ipv6(Ipv6Addr)` محصور بأقواس مربعة.

لماذا لا نُخزّن `127.0.0.1` داخل `ValidatedDnsName`؟ لأن `RFC 1035` يرفض التسميات الرقمية الخالصة في نهاية النطاق، وإدخال `IPv4` داخل `DnsName` يكسر هذا الضمان ويضطر `OwnedAuthority<HostHeader>` إلى حجز `String` على الكومة بدل تخزين 4 بايتات مضمّنة (`Ipv4Addr`) بصفر تخصيص:

```rust
use std::net::Ipv4Addr;

mod host {
    use std::net::{Ipv4Addr, Ipv6Addr};
    #[derive(Debug, Clone, Copy, Eq)]
    pub struct ValidatedDnsName<'a>(&'a str);
    impl PartialEq for ValidatedDnsName<'_> {
        fn eq(&self, other: &Self) -> bool { self.0.eq_ignore_ascii_case(other.0) }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AuthorityHost<'a> { DnsName(ValidatedDnsName<'a>), Ipv4(Ipv4Addr), Ipv6(Ipv6Addr) }

    fn valid_port(p: &str) -> Option<u16> {
        let ok = !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit());
        ok.then(|| p.parse::<u16>().ok().filter(|&n| n > 0)).flatten()
    }
    pub fn parse_authority(val: &str) -> Option<(AuthorityHost<'_>, Option<u16>)> {
        let bad = val.is_empty() || !val.is_ascii()
            || val.bytes().any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b));
        if bad {
            return None;
        }
        if let Some((ip, rest)) = val.strip_prefix('[').and_then(|s| s.split_once(']')) {
            let p = if rest.is_empty() { None } else { Some(valid_port(rest.strip_prefix(':')?)?) };
            return Some((AuthorityHost::Ipv6(ip.parse().ok()?), p));
        }
        let (h, p) = match val.split_once(':') {
            Some((h, p)) => (h, Some(valid_port(p)?)),
            None => (val, None),
        };
        if let Ok(v4) = h.parse::<Ipv4Addr>() {
            return Some((AuthorityHost::Ipv4(v4), p));
        }
        let last = h.rsplit('.').next().unwrap_or("");
        let valid_dns = !h.is_empty() && h.len() <= 253 && !last.bytes().all(|b| b.is_ascii_digit())
            && !h.starts_with('.') && !h.ends_with('.') && !h.contains("..")
            && h.split('.').all(|l| !l.is_empty() && l.len() <= 63
                && !l.starts_with('-') && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        valid_dns.then_some((AuthorityHost::DnsName(ValidatedDnsName(h)), p))
    }
}
use host::{AuthorityHost::Ipv4, parse_authority};
assert_eq!(parse_authority("127.0.0.1:8080"), Some((Ipv4(Ipv4Addr::LOCALHOST), Some(8080))));
assert_eq!(parse_authority("API.Ex.com:443"), parse_authority("api.ex.com:443"));
```

### 2. مدقّق تأطير `HTTP/1.1` (`RFC 9112`) لصدّ `CL.TE` و`TE.CL` و`TE.TE`

بعد ضبط السلطة، نفحص كتلة الترويسات وفق `RFC 9112`: نرفض `obs-fold` (السطر الذي يبدأ بمسافة) والمسافة قبل `:` وبايتات التحكم، والأهم أننا **نرفض فورًا اجتماع `Content-Length` مع `Transfer-Encoding`** أو تكرار أيٍّ منهما:

```rust
fn is_http_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn validate_framing_headers(lines: &[&str]) -> Result<&'static str, &'static str> {
    let (mut has_cl, mut has_te) = (false, false);
    for &line in lines {
        if line.starts_with([' ', '\t']) {
            return Err("obs-fold rejected");
        }
        let (name, raw_val) = line.split_once(':').ok_or("malformed header")?;
        if name.is_empty() || !name.bytes().all(is_http_token) {
            return Err("bad header name");
        }
        if raw_val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err("control byte in header value");
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            let valid = !has_cl && !val.is_empty()
                && val.bytes().all(|b| b.is_ascii_digit()) && val.parse::<usize>().is_ok();
            if !valid {
                return Err("bad or duplicate CL");
            }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.eq_ignore_ascii_case("chunked") {
                return Err("TE.TE rejected");
            }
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
    let pub_v4 = |v: std::net::Ipv4Addr| !(v.is_private() || v.is_loopback() || v.is_link_local());
    match ip {
        IpAddr::V4(v4) => pub_v4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or((v6.segments()[0] & 0xe000) == 0x2000, pub_v4),
    }
}
for ip in [
    IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), // ::ffff:169.254.169.254
    "64:ff9b::169.254.169.254".parse().unwrap(),                       // NAT64
    "93.184.216.34".parse().unwrap(),                                  // Public IPv4
    "2606:4700:4700::1111".parse().unwrap(),                           // Global Unicast IPv6
] {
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
let cl_te = [("Content-Length", "6"), ("Transfer-Encoding", "chunked")];
assert!(check_smuggling_headers(&cl_te).is_err());
assert!(check_smuggling_headers(&[("Transfer-Encoding", "xchunked")]).is_err());
println!("HTTP smuggling header guard verified");
// HTTP smuggling header guard verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (بثّ `chunked` بصفر نسخ وتخفيض `HTTP/2` و`HTTP/3`)

بعد إتقان أساسيات `SSRF` وتأطير `HTTP/1.1`، يجمع هذا الملحق آليتين متقدمتين لوكلاء الحافة الإنتاجيين: بثّ جسم `chunked` بصفر تخصيص كومة — حيث يقرأ المكرّر الصفري كل قطعة من الشريحة الأصلية ويعيدها فورًا ضمن سقف القطع والحجم الإجمالي بدل التجميع في `Vec<u8>` — وآلة الحالة الصارمة لتخفيض `HTTP/2` (`RFC 9113`) الموحّدة على **`AuthorityHost<'a>`**.

### 1. بثّ جسم `Transfer-Encoding: chunked` بصفر نسخ (`ChunkedBodyIter<'a>`)

لتجنّب تهريب امتدادات القطع (`5;ext=smuggle\r\n`) واستنزاف الذاكرة (`Memory Exhaustion`)، نُغلّف الشريحة الخام داخل مكرّر صفري النسخ `ChunkedBodyIter<'a>` يُنتج `Result<&'a [u8], &'static str>` تحت حدود صريحة (`ChunkedLimits`):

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
        let c = self.rem.windows(2).position(|w| w == b"\r\n")?;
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
let lim = ChunkedLimits { max_tot: 16, max_n: 4, max_c: 8 };
let ok: Result<Vec<_>, _> = ChunkedBodyIter::new(b"4\r\nRust\r\n0\r\n\r\n", lim).collect();
assert_eq!(ok, Ok(vec![&b"Rust"[..]]));
assert!(ChunkedBodyIter::new(b"0\r\n\r\nG", lim).collect::<Result<Vec<_>, _>>().is_err());
```

### 2. آلة الحالة المغلقة لتخفيض `HTTP/2` إلى `HTTP/1.1` (`RFC 9113`) على `AuthorityHost<'a>`

عند تخفيض `HTTP/2` إلى `HTTP/1.1`، نفرض قواعد `RFC 9113 §8.3` و`§8.5` في مرحلتين متسلسلتين باستخدام **النوع القياسي نفسه `AuthorityHost<'a>`** (`DnsName`, `Ipv4`, `Ipv6`) من [`authority-primitives`](../examples/authority-primitives/) حتى لا تتشعّب تمثيلات المضيف بين `HTTP/1.1` و`HTTP/2`:

| المرحلة / القاعدة | ما يُقبَل (`RFC 9113`) | ما يُرفَض فورًا ولماذا |
| --- | --- | --- |
| **1. ترتيب الترويسات الزائفة (`§8.3`)** | الرباعية `:method` و`:scheme` و`:authority` و`:path` قبل أي ترويسة عادية وبلا تكرار | أي ترويسة زائفة بعد عادية، أو مكرّرة، أو مجهولة مثل `:status` |
| **2. حصر `:scheme` و`:path` (`§8.3.1`)** | لغير `CONNECT`: `:scheme` حصريًا `http`/`https` و`:path` من ASCII المرئي بلا `#` يبدأ بـ `/` أو `OPTIONS *` | أي مخطط غير `http`/`https` (`ftp`/`urn`)، أو `#` أو بايت `>= 0x7f` في `:path` |
| **3. استثناء `CONNECT` (`§8.5`)** | `:method: CONNECT` مع `:authority` فقط، وبلا `:scheme` أو `:path` أو `content-length` وبجسم فارغ | `CONNECT` مع `:scheme` أو `:path` أو `content-length: 0` أو جسم غير فارغ |
| **4. السلطة و`H2.CL`/`H2.TE`** | تطابق `:authority` و`host` قياسيًا عبر `AuthorityHost<'a>`، `te: trailers` فقط، وتطابق `content-length` مع `body_len` | `transfer-encoding`/`connection`/`upgrade`، أو اختلاف `:authority` عن `host` |

المرحلة الأولى (`check_h2_scheme_and_auth`) تحصر `:scheme` في `http`/`https` وتحلّل `:authority` مباشرة إلى `AuthorityHost<'a>` (`DnsName(ValidatedDnsName<'a>)` أو `Ipv4(Ipv4Addr)` أو `Ipv6(Ipv6Addr)`) بصفر تخصيص كومة:

```rust
use std::net::{Ipv4Addr, Ipv6Addr};
#[derive(Debug, Clone, Copy, Eq)]
struct ValidatedDnsName<'a>(&'a str);
impl PartialEq for ValidatedDnsName<'_> {
    fn eq(&self, other: &Self) -> bool { self.0.eq_ignore_ascii_case(other.0) }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorityHost<'a> { DnsName(ValidatedDnsName<'a>), Ipv4(Ipv4Addr), Ipv6(Ipv6Addr) }

fn parse_h2_authority(v: &str) -> Option<(AuthorityHost<'_>, Option<u16>)> {
    if v.is_empty() || !v.is_ascii()
        || v.bytes().any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b))
    {
        return None;
    }
    let port = |p: &str| {
        let ok = !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit());
        ok.then(|| p.parse::<u16>().ok().filter(|&n| n > 0)).flatten()
    };
    if let Some((ip, r)) = v.strip_prefix('[').and_then(|s| s.split_once(']')) {
        let p = if r.is_empty() { None } else { Some(port(r.strip_prefix(':')?)?) };
        return Some((AuthorityHost::Ipv6(ip.parse().ok()?), p));
    }
    let (h, p) = match v.split_once(':') { Some((h, p)) => (h, Some(port(p)?)), None => (v, None) };
    if let Ok(v4) = h.parse::<Ipv4Addr>() {
        return Some((AuthorityHost::Ipv4(v4), p));
    }
    let last = h.rsplit('.').next().unwrap_or("");
    let bad_end = last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
            .is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit()));
    let valid_dns = !h.is_empty() && h.len() <= 253 && !h.starts_with('.') && !h.ends_with('.')
        && !h.contains("..") && !bad_end && h.split('.').all(|l| !l.is_empty() && l.len() <= 63
            && !l.starts_with('-') && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    valid_dns.then_some((AuthorityHost::DnsName(ValidatedDnsName(h)), p))
}
fn check_h2<'a>(s: &str, auth: &'a str) -> Result<AuthorityHost<'a>, &'static str> {
    if !matches!(s, "http" | "https") {
        return Err("invalid :scheme");
    }
    parse_h2_authority(auth).map(|(h, _)| h).ok_or("invalid :authority")
}
assert_eq!(check_h2("https", "127.0.0.1:8443"), Ok(AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST)));
assert!(check_h2("ftp", "api.ex").is_err() && check_h2("https", "2130706433").is_err());
```

وتُكمل المرحلة الثانية (`validate_h2_final`) فحص ترتيب الترويسات الزائفة قبل العادية، واستثناء طلبات نفق CONNECT (`§8.5`)، وحظر ترويسات `hop-by-hop` مع قبول `te: trailers` فقط، وتطابق `:authority` مع `host` ومطابقة `content-length` مع `body_len` (راجع التنفيذ الموحّد الكامل في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs)):

```rust
fn validate_h2_final(hdrs: &[(&str, &str)], body_len: usize) -> Result<(), &'static str> {
    let (mut reg, mut m, mut sc, mut pa) = (false, None, None, None);
    let (mut auth, mut host, mut cl) = (None::<&str>, None::<&str>, None::<usize>);
    for &(k, v) in hdrs {
        if k.starts_with(':') {
            match k {
                _ if reg => return Err("pseudo after regular"),
                ":method" if m.is_none() => m = Some(v),
                ":scheme" if sc.is_none() => sc = Some(v),
                ":path" if pa.is_none() => pa = Some(v),
                ":authority" if auth.is_none() => auth = Some(v),
                _ => return Err("dup/unknown pseudo"),
            }
        } else {
            reg = true;
            match k {
                _ if k.bytes().any(|b| b.is_ascii_uppercase()) => return Err("uppercase header"),
                "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection"
                | "upgrade" => return Err("hop-by-hop forbidden"),
                "te" if !v.eq_ignore_ascii_case("trailers") => return Err("bad te"),
                "host" => if host.replace(v).is_some() { return Err("dup host"); },
                "content-length" if cl.is_none() => cl = Some(v.parse().map_err(|_| "bad CL")?),
                "content-length" => return Err("dup CL"),
                _ => {}
            }
        }
    }
    let m = m.ok_or("no :method")?;
    if m == "CONNECT" && (auth.is_none() || sc.is_some() || pa.is_some() || cl.is_some()) {
        return Err("invalid CONNECT");
    }
    if m != "CONNECT" {
        let (s, p) = (sc.ok_or("no :scheme")?, pa.ok_or("no :path")?);
        if !matches!(s, "http" | "https") || !(p.starts_with('/') || (m == "OPTIONS" && p == "*")) {
            return Err("bad h2 request");
        }
    }
    let bad = (auth.is_none() && host.is_none()) || cl.map_or(body_len > 0, |n| n != body_len);
    let mismatch = auth.zip(host).is_some_and(|(a, h)| !a.eq_ignore_ascii_case(h));
    if bad || mismatch { Err("authority or CL invariant violated") } else { Ok(()) }
}
let ok = [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "a.ex")];
assert!(validate_h2_final(&ok, 0).is_ok());
let bad = [(":method", "GET"), (":scheme", "https"), (":path", "/"), ("upgrade", "h2c")];
assert!(validate_h2_final(&bad, 0).is_err());
```

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **Resolve-Once + فحص `IpAddr` (مع `to_ipv4_mapped` وقائمة سماح `2000::/3`) + تثبيت `SocketAddr`** مع قبول عناوين `IPv6` الحرفية بين قوسين وتعطيل `Redirects` وتفعيل **`IMDSv2`**.
- اعتمد **`HTTP/2` أو `HTTP/3` من الطرف إلى الطرف** وصرامة **`RFC 9112/9113/9114`** لرفض أي غموض تأطير (`CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`/`H2.TE`)، وتوحيد تحليل السلطة في `HTTP/1.1` و`HTTP/2` على **`AuthorityHost<'a>`** ثلاثي المتغيرات، مع بثّ قطع `chunked` عبر **`ChunkedBodyIter`** صفري النسخ.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1 Message Syntax](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
