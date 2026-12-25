# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تتجاوز أخطر ثغرات طبقة الشبكة والبروتوكول فحص التطبيق البسيط لتستغل **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدع لطلب رابط داخلي أو بيانات السحابة (`SSRF` و`DNS Rebinding`)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (`HTTP Request Smuggling`) فيُسمّم المهاجم طلب المستخدم التالي أو يتجاوز قيود الوصول.

**خريطة الدرس:** نبدأ بتشريح هجمات **`SSRF`** و **`DNS Rebinding`** و **تهريب طلبات `HTTP`** (`CL.TE`، `TE.CL`، `TE.TE`، `H2.CL`/`H2.TE`، و`HTTP/3`) مع مخطط البروتوكول وجدول التهديدات، ثم نبني خطوةً بخطوة حارس `IP` وتثبيت **`PinnedPublicEndpoint`** مع `reqwest`، ومدقّق `Host`، وتأطير `HTTP/1.1` وبثّ **`chunked`** بصفر نسخ (`ChunkedBodyIter`)، ومدقّق تخفيض **`HTTP/2` (`RFC 9113`)**.

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال](05b-cache-poisoning-and-race-conditions.md) ثم [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (تستخدم `HostHeader` و`ValidatedAuthority` من [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 1 (`is_safe_ssrf_ip`) وبقية تمارين البروتوكولات في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## تشريح هجمات `SSRF` وتهريب طلبات `HTTP`

### 1. تزوير الطلبات من جانب الخادم (`SSRF`) و`DNS Rebinding` و`IMDSv2`

فحص اسم النطاق قبل الاتصال ينكسر بطريقتين: قد يحلّ سجل `DNS` لعنوان سحابي داخلي (`169.254.169.254`) أو مغلَّف داخل **`IPv4-mapped IPv6`** (`::ffff:169.254.169.254`)، أو يتبدّل السجل بين لحظة الفحص ولحظة الاتصال (**`DNS Rebinding`**).

- **هدف السحابة الذهبي (`Cloud Metadata — 169.254.169.254`):** في AWS/GCP/Azure، طلب بسيط إلى `http://169.254.169.254/latest/meta-data/iam/security-credentials/` يسرق مفاتيح IAM المؤقتة للخادم.
  - **`IMDSv1` مقابل `IMDSv2`:** يعتمد `IMDSv1` على طلب `GET` عادي يسهل استغلاله عبر SSRF، بينما يشترط **`IMDSv2`** طلب `PUT` أولًا مع ترويسة `X-aws-ec2-metadata-token-ttl-seconds` للحصول على رمز جلسة ثم إرساله في `X-aws-ec2-metadata-token`؛ **ألزم `IMDSv2` وعطّل `IMDSv1`** على كل خادم AWS.
- **تجاوزات مرشّحات `IP` الساذجة:**
  1. **`IPv4-mapped IPv6`:** `http://[::ffff:169.254.169.254]/` أو `[::ffff:a9fe:a9fe]`.
  2. **التمثيل العشري/الثماني/الست عشري:** `http://2852039166/`، أو `http://0251.0376.0251.0376/`، أو `http://0xa9fea9fe/`، أو `http://127.1/`.
  3. **إعادة التوجيه (`302 Redirect`):** رابط عام `https://attacker.com/r` يعيد التوجيه إلى `http://127.0.0.1:8080/admin`.
- **هجوم `DNS Rebinding`:** يملك المهاجم نطاقًا بـ `TTL = 0`؛ عند الفحص الأول يُرجع DNS عنوانًا عامًا (`93.184.216.34`) فينجح الفحص، وعند الاتصال الفعلي بعد ميلي ثانية يُرجع العنوان `169.254.169.254`.
- **النموذج الذهني للحل الجذري (`Resolve-Once + Pinning`):** حلّ الاسم **مرة واحدة** (`tokio::net::lookup_host`)، فحص `IpAddr` بعد `to_ipv4_mapped()`، **تثبيت `SocketAddr`** في عميل HTTP (`reqwest::ClientBuilder::resolve`)، وتعطيل `Redirects` مع اشتراط `https://`.

### 2. تهريب طلبات `HTTP` (`CL.TE`, `TE.CL`, `TE.TE`, `H2.CL` / `H2.TE` و`HTTP/3`)

تحدث الثغرة عندما يختلف الوكيل العكسي (`Front-End`) عن الخادم الخلفي (`Back-End`) في تحديد نهاية الطلب الأول وبداية الثاني عبر اتصال `Keep-Alive` مشترك، فيُسمّم المهاجم طلب المستخدم التالي أو يتجاوز قيود الوصول:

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
                                                 (Desync -> Request Queue Poisoning!)
```

| النمط | حمولة الهجوم على مستوى البروتوكول (Wire Payload) | سبب الاختلاف وثابت الحماية في Rust (`RFC 9112/9113`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length: 6` + `Transfer-Encoding: chunked` وجسم `0\r\n\r\nG` (الوكيل يمرّر 6 بايتات، الخلفي ينهي الطلب عند `0\r\n\r\n` ويُلحق `G` بطلب الضحية التالي) | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `Content-Length` مع `Transfer-Encoding` بدل الترجيح بينهما |
| **`TE.CL`** | `Content-Length: 3` + `Transfer-Encoding: chunked` وجسم `8\r\nSMUGGLED\r\n0\r\n\r\n` (الوكيل يقرأ القطع كاملة، الخلفي يقف بعد 3 بايتات ويعامل الباقي كطلب ثانٍ) | فرض قاعدة تأطير واحدة غير غامضة، ورفض أي بايتات ذيل بعد `0\r\n\r\n` أو امتدادات قطع مشبوهة |
| **`TE.TE`** | ترويسة مموّهة مثل `Transfer-Encoding: xchunked` أو `Transfer-Encoding : chunked` (مسافة قبل `:`) أو `obs-fold` (سطر استمرار يبدأ بمسافة) | `RFC 9112 §5.1–5.2`: رفض تكرار `Transfer-Encoding`، رفض أي قيمة غير `chunked` الحرفية، رفض المسافة قبل `:` و`obs-fold` و`Bare LF` |
| **`H2.CL` / `H2.TE`** | وكيل يخفض `HTTP/2` إلى `HTTP/1.1`؛ يحقن المهاجم `content-length: 0` مع جسم فعلي أو `\r\n` داخل قيمة ترويسة أو `:authority` مختلف عن `host` | تفعيل **`End-to-End HTTP/2`**؛ وعند الخفض يُلزم `RFC 9113` بحظر `hop-by-hop` وأحرف التحكم وتطابق `content-length` وتطابق `:authority` مع `host` |
| **`HTTP/3 (QUIC)`** | وكيل حافة يخفض `HTTP/3` (`QPACK` فوق `QUIC`) إلى `HTTP/1.1` فتظهر تباينات بين `:authority` و`Host` أو ترويسات `hop-by-hop` (`H3.CL`/`H3.H1`) | استخدام `HTTP/2` أو `HTTP/3` من الطرف إلى الطرف، وفرض قواعد **`RFC 9114`** الصارمة عند أي تخفيض |

---

## مثال عملي: بناء دفاعات `SSRF` وتأطير `HTTP` خطوة بخطوة

### 1. قائمة السماح لعناوين `IPv4` العامة ورفض النطاقات الخاصة والسحابية

الخطوة الأولى في حارس `SSRF` هي التحويل إلى `Ipv4Addr` وفحص العنوان بقائمة منع شاملة تشمل النطاقات الخاصة (`RFC 1918`)، والـ `Link-Local` (`169.254.169.254` لخدمات السحابة)، و`CGNAT` (`100.64.0.0/10`)، والنطاقات المحجوزة (`0.0.0.0/8` و`240.0.0.0/4`):

```rust
use std::net::Ipv4Addr;

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0 || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local()
        || ip.is_broadcast() || ip.is_documentation() || ip.is_unspecified() || ip.is_multicast() || reserved)
}

assert!(!is_public_ipv4(Ipv4Addr::new(169, 254, 169, 254))); // IMDS محظور
assert!(!is_public_ipv4(Ipv4Addr::new(100, 64, 0, 1)));      // CGNAT محظور
assert!(is_public_ipv4(Ipv4Addr::new(93, 184, 216, 34)));    // عنوان عام
println!("IPv4 public allowlist verified");
// IPv4 public allowlist verified
```

### 2. فك تغليف `IPv4-mapped IPv6` وحصر `IPv6` في النطاق العالمي `2000::/3`

حماية `IPv4` وحدها لا تكفي لأن المهاجم يستطيع تغليف `169.254.169.254` أو `0.0.0.0` أو `100.64.0.1` داخل عنوان `IPv6` (`::ffff:100.64.0.1`) أو استخدام `NAT64` (`64:ff9b::/96`) أو `6to4` (`2002::/16`) أو `Teredo` (`2001::/32`).

لذلك نفكّ التغليف عبر `to_ipv4_mapped()` أولًا ونفوّض التحقق بالكامل إلى `is_public_ipv4` (لا فحص جزئي يغفل `0.0.0.0` و`CGNAT`).

بعدها نحصر بقية عناوين `IPv6` في نطاق `Global Unicast (2000::/3)` مع حظر النطاقات الانتقالية (`2002::/16` و`2001::/32`) والتوثيقية (`2001:db8::/32` و`3fff::/20`):

```rust
use std::net::{Ipv4Addr, Ipv6Addr};

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0 || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local()
        || ip.is_broadcast() || ip.is_documentation() || ip.is_unspecified()
        || ip.is_multicast() || reserved)
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() { return is_public_ipv4(mapped); }
    let s = v6.segments();
    if (s[0] & 0xe000) != 0x2000 { return false; } // يحظر ::1 وULA وNAT64 وLink-Local
    let reserved = (s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8)) // Teredo + Docs
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)        // Benchmarking
        || (s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x0010 | 0x0020)) // ORCHID
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000)               // Docs RFC 9637
        || s[0] == 0x2002;                                             // 6to4
    !reserved
}

assert!(!is_public_ipv6("::ffff:0.0.0.0".parse().unwrap()));
assert!(!is_public_ipv6("::ffff:100.64.0.1".parse().unwrap()));
assert!(!is_public_ipv6("2002::1".parse().unwrap()));
assert!(!is_public_ipv6("2001::1".parse().unwrap()));
assert!(!is_public_ipv6("2001:db8::1".parse().unwrap()));
assert!(!is_public_ipv6("3fff::1".parse().unwrap()));
assert!(is_public_ipv6("2606:4700:4700::1111".parse().unwrap()));
println!("IPv6 Global Unicast & mapped-v4 guard verified");
// IPv6 Global Unicast & mapped-v4 guard verified
```

### 3. تثبيت العنوان المفحوص (`PinnedPublicEndpoint`) وربطه بـ `reqwest`

فحص عنوان `IP` وحده لا يغلق هجوم **`DNS Rebinding`** إذا أعادت مكتبة الاتصال حلّ الاسم ثانيةً.

في هذا الهجوم يُرجع خادم DNS الخبيث عنوانًا عامًا صالحًا أثناء الفحص الأول، ثم يبدّل السجل إلى `169.254.169.254` عند إنشاء الاتصال الفعلي.

لذلك نُغلّف المضيف و`SocketAddr` المفحوص داخل نوع `PinnedPublicEndpoint` بحقول خاصة، ونفوّض التحقق داخله إلى نفس دالتَي `is_public_ipv4` و`is_public_ipv6` الكاملتين حتى لا يتسلل `0.0.0.0` أو `::ffff:100.64.0.1` أو `2002::/16` أو `2001::/32` أو نطاقات التوثيق:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0 || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local()
        || ip.is_broadcast() || ip.is_documentation() || ip.is_unspecified()
        || ip.is_multicast() || reserved)
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() { return is_public_ipv4(mapped); }
    let s = v6.segments();
    if (s[0] & 0xe000) != 0x2000 { return false; }
    let reserved = (s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
        || (s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x0010 | 0x0020))
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000)
        || s[0] == 0x2002;
    !reserved
}

struct PinnedPublicEndpoint { host: String, addr: SocketAddr }

impl PinnedPublicEndpoint {
    fn from_resolved(host: &str, resolved: SocketAddr) -> Result<Self, &'static str> {
        let ok = match resolved.ip() {
            IpAddr::V4(v4) => is_public_ipv4(v4),
            IpAddr::V6(v6) => is_public_ipv6(v6),
        };
        if !ok { return Err("SSRF blocked: non-public IP"); }
        Ok(Self { host: host.to_string(), addr: resolved })
    }
}

for blocked in ["0.0.0.0", "169.254.169.254", "::ffff:100.64.0.1", "2002::1", "2001::1", "2001:db8::1"] {
    let ip: IpAddr = blocked.parse().unwrap();
    assert!(PinnedPublicEndpoint::from_resolved("x", SocketAddr::new(ip, 80)).is_err());
}
let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
let ep = PinnedPublicEndpoint::from_resolved("example.com", SocketAddr::new(pub_ip, 443)).unwrap();
println!("Pinned {} -> {}", ep.host, ep.addr);
// Pinned example.com -> 93.184.216.34:443
```

عند تمرير `host` و`pinned` إلى `reqwest`، يجب التحقق من صلاحية `host` **قبل** بناء الرابط `format!("https://{host}{path}")` حتى لا يحقن المهاجم `@` أو منفذًا أو مسارًا داخل المضيف (`Authority Injection`)، ثم نثبّت `SocketAddr` عبر `.resolve(host, pinned)` ونعطّل إعادة التوجيه بـ `Policy::none()`:

```rust,ignore
// [خارجي: يتطلب reqwest و tokio]
use reqwest::{redirect::Policy, Client};
use std::net::SocketAddr;

async fn fetch_webhook_safely(host: &str, pinned: SocketAddr, path: &str) -> Result<String, Box<dyn std::error::Error>> {
    // 1) التحقق من host قبل دمجه في الرابط لمنع Authority Injection (مثل "good.com@169.254.169.254")
    if host.is_empty() || !host.is_ascii()
        || host.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b':'))
    {
        return Err("invalid webhook host".into());
    }
    if !path.starts_with('/') || path.starts_with("//") || path.contains(['@', '\\']) || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid webhook path".into());
    }
    let parsed = reqwest::Url::parse(&format!("https://{host}{path}"))?;
    if parsed.host_str() != Some(host) { return Err("parsed URL host mismatch".into()); }
    let client = Client::builder().resolve(host, pinned).redirect(Policy::none()).timeout(std::time::Duration::from_secs(5)).build()?;
    Ok(client.get(parsed).send().await?.text().await?)
}
```

الخطأ المعماري الشائع هنا هو الاكتفاء بفحص نصي جانبي ثم ترك دالة الإرسال تقبل `&str` خامًا؛ لاحظ كيف يمنع المترجم ذلك فورًا عندما نربط الإرسال بنوع `PinnedPublicEndpoint`:

### خطأ قريب (Near-Miss): قبول عنوان نصي خام بدل `PinnedPublicEndpoint`

عندما تقتصر دالة إرسال الـ Webhook على قبول `PinnedPublicEndpoint` الذي لا يُبنى إلا بعد تحليل DNS والتحقق من عمومية عنوان IP، يرفض المترجم أي رابط نصي خام:

```rust
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(_ep: PinnedPublicEndpoint) {}

let user_url = "http://169.254.169.254/latest/meta-data/";
// ❌ تمرير رابط المستخدم النصي مباشرة إلى مرسل الـ Webhook دون Resolve-Once + IP Check
dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
```

**لماذا يفشل؟** إجبار طبقة الشبكة على قبول `PinnedPublicEndpoint` فقط يمنع المطورين من تمرير روابط المستخدمين الخام مباشرة إلى `reqwest::get(url)` ويكفل مرور كل اتصال خارجي عبر فحص النطاقات الخاصة وتثبيت DNS.

### 4. مدقّق ترويسة `Host` والمنفذ القياسي (`RFC 9110`)

ننتقل الآن من `SSRF` إلى تهريب طلبات `HTTP`.

أول لبنة مشتركة بين `HTTP/1.1` و`HTTP/2` هي التحقق من ترويسة `Host` (`uri-host [ ":" port ]`) مرة واحدة لرفض `userinfo@` والشرطات والمنافذ ذات الأصفار البادئة (`:0443`) أو الإشارات (`:+443`).

نستخدم هنا صيغة تحديد النوع الصريح `parse::<u16>()` (عامل **Turbofish** `::<T>` لتوجيه المترجم للنوع الهدف عند التحليل النصي):

```rust
use std::net::Ipv6Addr;

fn is_valid_http_port(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) && matches!(p.parse::<u16>(), Ok(n) if n > 0)
}

fn is_valid_http_host_header(val: &str) -> bool {
    if val.is_empty()
        || !val.is_ascii()
        || val.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return false;
    }
    if let Some(rest_v6) = val.strip_prefix('[') {
        let Some((ip, rest)) = rest_v6.split_once(']') else { return false; };
        return ip.parse::<Ipv6Addr>().is_ok() && (rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_http_port));
    }
    let host = match val.split_once(':') { Some((h, p)) if is_valid_http_port(p) => h, Some(_) => return false, None => val };
    !host.is_empty() && host.len() <= 253 && !host.starts_with('.') && !host.ends_with('.') && !host.contains("..")
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

assert!(is_valid_http_host_header("api.example.com:443") && is_valid_http_host_header("[::1]:8080"));
assert!(!is_valid_http_host_header("evil.com@good.com") && !is_valid_http_host_header("a:0443") && !is_valid_http_host_header("a:+443"));
println!("RFC 9110 Host validator verified");
// RFC 9110 Host validator verified
```

### 5. مدقّق سطر الطلب وتأطير `HTTP/1.1` (`RFC 9112`) لصدّ `CL.TE` و`TE.CL` و`TE.TE`

بعد ضبط `is_valid_http_host_header` أعلاه، لا نحتاج لتكراره هنا؛ وتجد الدمج الموحّد في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs).

في سطر الطلب نرفض أي بايتات غير ASCII (`!b.is_ascii()`) أو أحرف تحكم في `request-target`.

كما نرفض `Bare CR/LF` وبايت الصفر وامتدادات السطر المهرَّبة قبل قراءة الترويسات:

```rust
fn is_http_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn validate_request_line(line: &str) -> Result<&str, &'static str> {
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if parts.next().is_some()
        || method.is_empty() || !method.bytes().all(is_http_token)
        || target.is_empty() || target.bytes().any(|b| !b.is_ascii() || b <= 0x20 || b == 0x7f)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err("invalid HTTP/1 request line rejected");
    }
    Ok(version)
}

assert_eq!(validate_request_line("POST /pay HTTP/1.1"), Ok("HTTP/1.1"));
assert!(validate_request_line("GET /café HTTP/1.1").is_err()); // بايتات غير ASCII مرفوضة
println!("RFC 9112 request-line validator verified");
// RFC 9112 request-line validator verified
```

الآن نفحص كتلة الترويسات نفسها وفق `RFC 9112`.

نرفض `obs-fold` (السطر الذي يبدأ بمسافة)، ونتحقق من اسم كل ترويسة بقاعدة `is_http_token` القياسية (التي تقبل ترويسات صالحة مثل `X_Custom` وترفض المسافات قبل `:`)، ونرفض أي بايت تحكم (`< 0x20` عدا `\t`، أو `0x7f`) داخل قيمة الترويسة.

والأهم أننا نرفض تكرار `Content-Length` أو تمويه `Transfer-Encoding` و**نرفض فورًا اجتماع `CL` مع `TE`** لصدّ `CL.TE` و`TE.CL`:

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
            if has_cl || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit()) || val.parse::<usize>().is_err()
            {
                return Err("bad CL");
            }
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

### 6. بثّ جسم `Transfer-Encoding: chunked` بصفر نسخ وحدود صريحة (`ChunkedBodyIter`)

حتى بعد التحقق من ترويسات `HTTP/1.1`، يبقى تفكيك جسم `Transfer-Encoding: chunked` نقطة خطر مزدوجة:

1. **خطر التهريب:** قبول امتدادات القطع (`5;ext=smuggle\r\n`) أو تجاهل بايتات لاحقة بعد القطعة الختامية `0\r\n\r\n` يتيح حقن طلب ثانٍ داخل نفس الاتصال.
2. **خطر استنزاف الذاكرة (`Memory Exhaustion`):** تجميع القطع داخل `Vec::new()` بلا سقف يُجبر الخادم على تكرار إعادة التخصيص على الكومة عند كل قطعة، ويسمح لمهاجم بإرسال آلاف القطع الصغيرة أو حمولة ضخمة تُنهك الذاكرة والمعالج.

**الحل الجذري:** بدل نسخ البايتات إلى متجه غير محدود، نُغلّف الشريحة الخام داخل **مكرّر صفري النسخ (`Zero-Copy Iterator`)** باسم `ChunkedBodyIter<'a>` يُنتج في كل خطوة شريحة مستعارة `Result<&'a [u8], &'static str>` مباشرةً من المخزن الأصلي **بصفر تخصيصات على الكومة** في الحالتين الصالحة والمشوّهة.

نربط المكرّر ببنية حدود صريحة **`ChunkedDecodeLimits`** تفرض ثلاثة سقوف لا يمكن تجاوزها: إجمالي البايتات المفكّكة (`max_total_bytes`)، وعدد القطع غير الفارغة (`max_chunks`)، وحجم القطعة الواحدة (`max_chunk_bytes`).

وفي الحزمة المرجعية [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) تفوّض `validate_chunked_body` و`validate_chunked_body_with_limits` القراءة إلى `ChunkedBodyIter` مع حجز سعة مسبقة مقيدة بـ `raw_body.len().min(limits.max_total_bytes)` عند الحاجة إلى `Vec<u8>`:

```rust
#[derive(Clone, Copy)]
struct ChunkedDecodeLimits { max_total: usize, max_chunks: usize, max_chunk: usize }

struct ChunkedBodyIter<'a> {
    rem: &'a [u8], limits: ChunkedDecodeLimits, chunks: usize, total: usize, done: bool,
}

impl<'a> ChunkedBodyIter<'a> {
    fn fail(&mut self, m: &'static str) -> Option<Result<&'a [u8], &'static str>> {
        self.done = true;
        Some(Err(m))
    }
}

impl<'a> Iterator for ChunkedBodyIter<'a> {
    type Item = Result<&'a [u8], &'static str>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done { return None; }
        let Some(crlf) = self.rem.windows(2).position(|w| w == b"\r\n") else { return self.fail("no CRLF"); };
        let line = &self.rem[..crlf];
        if line.is_empty() || line.len() > 16 || !line.iter().all(u8::is_ascii_hexdigit) {
            return self.fail("bad chunk size or extension");
        }
        let Ok(size) = usize::from_str_radix(std::str::from_utf8(line).unwrap_or(""), 16) else { return self.fail("overflow"); };
        let rest = &self.rem[crlf + 2..];
        if size == 0 {
            self.done = true;
            return (rest != b"\r\n").then_some(Err("trailing smuggled bytes"));
        }
        if self.chunks >= self.limits.max_chunks || size > self.limits.max_chunk {
            return self.fail("chunk limit");
        }
        let Some(nt) = self.total.checked_add(size).filter(|&t| t <= self.limits.max_total) else { return self.fail("total limit"); };
        let Some((data, tail)) = rest.split_at_checked(size) else { return self.fail("truncated"); };
        let Some(next_rem) = tail.strip_prefix(b"\r\n") else { return self.fail("missing CRLF"); };
        (self.rem, self.chunks, self.total) = (next_rem, self.chunks + 1, nt);
        Some(Ok(data))
    }
}

let lim = ChunkedDecodeLimits { max_total: 16, max_chunks: 3, max_chunk: 8 };
let mut ok = ChunkedBodyIter { rem: b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n", limits: lim, chunks: 0, total: 0, done: false };
assert_eq!((ok.next(), ok.next(), ok.next()), (Some(Ok(b"hello".as_slice())), Some(Ok(b"world".as_slice())), None));
let mut bad = ChunkedBodyIter { rem: b"5;ext=1\r\nhello\r\n0\r\n\r\n", limits: lim, chunks: 0, total: 0, done: false };
assert!(bad.next().unwrap().is_err());
```

### 7. مدقّق تخفيض `HTTP/2` إلى `HTTP/1.1` (`RFC 9113` — آلة حالة مغلقة على الفشل)

عندما يُخفّض وكيل الحافة طلب `HTTP/2` الثنائي إلى طلب `HTTP/1.1` نصي نحو الخادم الخلفي، تتسرب ثغرات التهريب (`H2.CL` و`H2.TE`) وتجاوز فحص المسار والتباس الوجهة (`Authority Confusion`) إذا لم يفرض الوكيل **آلة حالة ثنائية المراحل مغلقة على الفشل (`Fail-Closed`)** وفق `RFC 9113 §8.3` قبل توليد أي سطر `HTTP/1.1`.

يُعامل `RFC 9113` الترويسات الزائفة (`:method`، `:scheme`، `:authority`، `:path`) بوصفها بديلًا مهيكلًا عن سطر الطلب في `HTTP/1.1`. لذلك نُلزم جميع الطلبات العادية بثلاثية `:method` و`:scheme` (محصورًا في `http` أو `https` فقط حتى لا يتجاوز مخطط مثل `ftp` أو `urn` فحص `:path`) و`:path` (بأحرف ASCII مرئية بلا `#` وبلا بايتات `>= 0x7f`).

أما طلب النفق **`CONNECT`** (`§8.5`) فيشكّل الاستثناء الوحيد: يشترط `:authority` ويحظر `:scheme` و`:path` وأي ترويسة `content-length` (حتى `content-length: 0`) أو جسم غير فارغ (`actual_body_len > 0`).

يلخّص الجدول التالي قواعد `RFC 9113` الكاملة التي يجب إنفاذها قبل أي تخفيض:

| المرحلة / القاعدة | ما يُقبَل (`RFC 9113`) | ما يُرفَض فورًا ولماذا |
| --- | --- | --- |
| **1. ترتيب الترويسات الزائفة (`§8.3`)** | الرباعية `:method` و`:scheme` و`:authority` و`:path` فقط، قبل أي ترويسة عادية وبلا تكرار | أي ترويسة زائفة بعد ترويسة عادية، أو مكرّرة، أو مجهولة/استجابية مثل `:status` |
| **2. حصر `:scheme` وبنية `:path` (`§8.3.1`)** | لكل طلب غير `CONNECT`: حضور `:method` و`:scheme` حصريًا `http` أو `https` و`:path` من ASCII المرئي دون `#` يبدأ بـ `/` أو يساوي `*` حصريًا مع `OPTIONS` | أي مخطط غير `http`/`https` (مثل `ftp` أو `urn`)، أو `#` أو بايت `>= 0x7f` في `:path`، أو `:path` بلا `/`، أو `GET *` |
| **3. استثناء النفق `CONNECT` (`§8.5`)** | حضور `:method: CONNECT` مع `:authority` فقط، وبلا `:scheme` ولا `:path` ولا `content-length` ومع `actual_body_len == 0` | `CONNECT` بلا `:authority`، أو مع `:scheme` أو `:path`، أو مع `content-length` (ولو `0`) أو جسم غير فارغ |
| **4. السلطة والتطابق القياسي (`§8.3.1`)** | حضور `:authority` أو `host` على الأقل، وتطابقهما قياسيًا عند اجتماعهما (DNS غير حساس لحالة الأحرف، IPv6 قياسي، ومنفذ مطابق) | غياب `:authority` و`host` معًا، أو تكرار `host`، أو اختلافهما (`api.example.com` مقابل `evil.example.com`) |
| **5. الترويسات العادية و`H2.CL`/`H2.TE`** | أسماء بأحرف صغيرة (`is_http_token`)، `te: trailers` فقط، و`content-length` رقمية صافية تطابق `actual_body_len` | `transfer-encoding`/`connection`/`keep-alive`/`proxy-connection`/`upgrade`، بايتات تحكم/OWS، أو جسم غير فارغ بلا `content-length` |

قبل بناء المدقّق الكامل، نفكّك القاعدتين الجوهريتين خطوةً بخطوة: **التكافؤ القياسي للسلطة** أولًا، ثم **قواعد الإلزام لـ `§8.3.1` و`§8.5`**، وبعدها ندمجهما في آلة الحالة الكاملة.

#### أولًا: التكافؤ القياسي للسلطة وختم اسم النطاق وقت الترجمة

تفشل المقارنة النصية المباشرة بين `:authority` و`host` لسببين:

1. **التكافؤ القياسي:** العنوان `[2001:0db8::0001]:443` يكافئ `[2001:db8::1]:443` بعد التطبيع إلى `Ipv6Addr`، كما يكافئ `API.Example.com:443` العنوان `api.example.com:443` بالمقارنة غير الحساسة لحالة أحرف ASCII، بينما يختلف `api.example.com:443` عن `api.example.com` بلا منفذ.
2. **ختم المضيف وقت الترجمة:** لو احتوى المتغير `AuthorityHost::DnsName` على `&str` خامًا علنيًا، لاستطاع أي مستدعٍ خارجي تزوير اسم مضيف يحوي `CRLF` وتمريره مباشرة؛ لذا يُغلَّف الاسم داخل نوع جديد مختوم **`ValidatedDnsName<'a>(&'a str)`** حقله خاص ويُنفّذ `PartialEq` و`Eq` عبر `eq_ignore_ascii_case`.

في الحزمة المرجعية [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) نُفوّض هذا التحقق بصفر تخصيص إلى `ValidatedAuthority::<HostHeader>::parse` من [`authority-primitives`](../examples/authority-primitives/). يُبرهن المقتطف التالي على تكافؤ IPv6 وتكافؤ DNS غير الحساس لحالة الأحرف معًا:

```rust
mod host {
    use std::net::Ipv6Addr;
    #[derive(Clone, Copy, Eq)]
    pub struct ValidatedDnsName<'a>(&'a str);
    impl<'a> ValidatedDnsName<'a> {
        pub const fn as_str(&self) -> &'a str { self.0 }
    }
    impl PartialEq for ValidatedDnsName<'_> {
        fn eq(&self, other: &Self) -> bool { self.0.eq_ignore_ascii_case(other.0) }
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum AuthorityHost<'a> { DnsName(ValidatedDnsName<'a>), Ipv6(Ipv6Addr) }

    pub fn parse_authority(val: &str) -> Option<(AuthorityHost<'_>, Option<u16>)> {
        let bad = val.is_empty()
            || !val.is_ascii()
            || val.bytes().any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b));
        if bad { return None; }
        let port = |p: &str| p.starts_with(|c: char| ('1'..='9').contains(&c))
            .then(|| p.parse::<u16>().ok()).flatten();
        if let Some((ip, rest)) = val.strip_prefix('[').and_then(|s| s.split_once(']')) {
            let p = if rest.is_empty() { None } else { Some(port(rest.strip_prefix(':')?)?) };
            return Some((AuthorityHost::Ipv6(ip.parse().ok()?), p));
        }
        let (h, p) = match val.split_once(':') {
            Some((h, p)) => (h, Some(port(p)?)),
            None => (val, None),
        };
        (!h.is_empty() && !h.starts_with('.') && !h.ends_with('.') && !h.contains(".."))
            .then_some((AuthorityHost::DnsName(ValidatedDnsName(h)), p))
    }
}

let v6_a = host::parse_authority("[2001:0db8::0001]:443").unwrap();
let v6_b = host::parse_authority("[2001:db8::1]:443").unwrap();
let dns_a = host::parse_authority("API.Example.com:443").unwrap();
let dns_b = host::parse_authority("api.example.com:443").unwrap();
assert!(v6_a == v6_b && dns_a == dns_b);
assert!(host::parse_authority("evil@api.example.com").is_none());
assert!(host::parse_authority("a:0443").is_none());
if let host::AuthorityHost::DnsName(name) = dns_a.0 {
    println!("Sealed canonical host: {}", name.as_str());
    // Sealed canonical host: API.Example.com
}
```

#### ثانيًا: إنفاذ قواعد الإلزام (`§8.3.1`) واستثناء `CONNECT` (`§8.5`) بعد القراءة

الخطأ الخفي في كثير من المدقّقات مزدوج: الاكتفاء بأعلام `bool` دون فحص حضور الثلاثية بعد الحلقة، أو قبول مخطط غير `http`/`https` (مثل `ftp` أو `urn`) فيتخطى فحص `:path`.

كما يقع خطأ مماثل في طلبات `CONNECT` عند السماح بوجود `content-length` (ولو `0`) أو جسم غير فارغ، ما يفتح باب تهريب بايتات إضافية داخل النفق.

لتفادي ذلك نحتفظ بالقيم في `Option<&str>` ونفحصها بعد الحلقة في فرعين صارمين: في فرع `"CONNECT"` نُلزم `:authority` ونحظر `:scheme` و`:path` وأي `content-length` أو جسم (`actual_body_len > 0`)، وفي الفرع الآخر نحصر `:scheme` في `"http"` أو `"https"` ونُلزم `:path` بالبدء بـ `'/'` أو `"*"` حصريًا مع `OPTIONS`:

```rust
fn check_pseudo_rules(
    method: Option<&str>, scheme: Option<&str>, path: Option<&str>,
    has_authority: bool, has_cl: bool, body_len: usize,
) -> Result<(), &'static str> {
    let method = method.ok_or("missing :method")?;
    if method == "CONNECT" {
        if !has_authority || scheme.is_some() || path.is_some() || has_cl || body_len > 0 {
            return Err("CONNECT requires :authority and forbids :scheme/:path/body");
        }
        return Ok(());
    }
    let (scheme, path) = (scheme.ok_or("missing :scheme")?, path.ok_or("missing :path")?);
    if !matches!(scheme, "http" | "https") {
        return Err("downgrade only allows http or https :scheme");
    }
    if !(path.starts_with('/') || (method == "OPTIONS" && path == "*")) {
        return Err("http/https :path must start with '/' or be OPTIONS *");
    }
    Ok(())
}

assert!(check_pseudo_rules(Some("GET"), Some("https"), Some("/pay"), true, false, 0).is_ok());
assert!(check_pseudo_rules(Some("OPTIONS"), Some("https"), Some("*"), true, false, 0).is_ok());
assert!(check_pseudo_rules(Some("GET"), Some("ftp"), Some("/f"), true, false, 0).is_err());
assert!(check_pseudo_rules(Some("CONNECT"), None, None, true, false, 0).is_ok());
assert!(check_pseudo_rules(Some("CONNECT"), None, None, true, true, 0).is_err());
assert!(check_pseudo_rules(Some("CONNECT"), None, None, true, false, 5).is_err());
println!("RFC 9113 §8.3.1 & §8.5 fail-closed rules verified");
// RFC 9113 §8.3.1 & §8.5 fail-closed rules verified
```

#### ثالثًا: تجميع آلة الحالة الكاملة لتخفيض `HTTP/2` (`validate_h2_downgrade`)

نُقسّم التحقق الكامل لتخفيض `HTTP/2` إلى مرحلتين متسلسلتين تطابقان سلوك الدالة الإنتاجية `validate_h2_downgrade_headers` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs).

في المرحلة الأولى (`collect_h2_headers`)، تثبّت الحلقة علم `regular_seen` فور ظهور أول ترويسة عادية لمنع أي ترويسة زائفة لاحقة، وتحظر ترويسات `H2.TE` وتكرار `host`/`content-length`.

وفي المرحلة نفسها نُغلق ثغرتَي `:scheme` و`:path` مبكرًا: نحصر `:scheme` في `"http"` أو `"https"`، ونرفض في `:path` شظايا `#` وأحرف التحكم والمسافات والبايتات غير ASCII (`b <= 0x20 || b >= 0x7f || b == b'#'`):

```rust
type Authority = (Result<std::net::Ipv6Addr, String>, Option<u16>);
struct H2Parts<'a> {
    m: Option<&'a str>, s: Option<&'a str>, p: Option<&'a str>,
    auth: Option<Authority>, host: Option<Authority>, cl: Option<usize>,
}
fn parse_authority(v: &str) -> Option<Authority> {
    let port = |p: &str| p.starts_with(|c: char| ('1'..='9').contains(&c)).then(|| p.parse().ok()).flatten();
    if let Some((ip, r)) = v.strip_prefix('[').and_then(|s| s.split_once(']')) {
        return Some((Ok(ip.parse().ok()?), if r.is_empty() { None } else { Some(port(r.strip_prefix(':')?)?) }));
    }
    let (h, p) = v.split_once(':').map_or(Some((v, None)), |(h, p)| Some((h, Some(port(p)?))))?;
    (!h.is_empty() && !h.contains(['@', '/', ' '])).then(|| (Err(h.to_ascii_lowercase()), p))
}
fn collect_h2_headers<'a>(headers: &[(&'a str, &'a str)]) -> Result<H2Parts<'a>, &'static str> {
    let tok = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let (mut out, mut regular_seen) = (H2Parts { m: None, s: None, p: None, auth: None, host: None, cl: None }, false);
    for &(name, val) in headers {
        if name.is_empty() || val.starts_with([' ', '\t']) || val.ends_with([' ', '\t'])
            || val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) { return Err("OWS/CRLF"); }
        if name.starts_with(':') {
            if regular_seen { return Err("pseudo after regular"); }
        } else if !name.bytes().all(|b| !b.is_ascii_uppercase() && tok(b)) {
            return Err("name");
        } else { regular_seen = true; }
        match name {
            ":method" if out.m.is_none() && !val.is_empty() && val.bytes().all(tok) => out.m = Some(val),
            ":scheme" if out.s.is_none() && matches!(val, "http" | "https") => out.s = Some(val),
            ":authority" if out.auth.is_none() => out.auth = Some(parse_authority(val).ok_or("bad :authority")?),
            ":path" if out.p.is_none() && !val.is_empty()
                && !val.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#') => out.p = Some(val),
            n if n.starts_with(':') => return Err("bad pseudo-header"),
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade" => return Err("H2.TE"),
            "te" if !val.eq_ignore_ascii_case("trailers") => return Err("H2.TE non-trailers"),
            "host" if out.host.is_none() => out.host = Some(parse_authority(val).ok_or("bad host")?),
            "content-length" if out.cl.is_none() && val.bytes().all(|b| b.is_ascii_digit()) => {
                out.cl = Some(val.parse().map_err(|_| "CL")?);
            }
            "host" | "content-length" => return Err("bad or duplicate host/CL"),
            _ => {}
        }
    }
    Ok(out)
}
assert!(collect_h2_headers(&[(":scheme", "ftp")]).is_err());
assert!(collect_h2_headers(&[(":path", "/pay#frag")]).is_err() && collect_h2_headers(&[(":path", "/café")]).is_err());
```

بعد اكتمال قراءة الترويسات، تنتقل المرحلة الثانية (`validate_h2_final`) إلى فحص القواعد الدلالية لـ `RFC 9113` على الحقول المستخلَصة.

نفرض هنا استثناء `CONNECT` (`§8.5`) الذي يشترط حضور `:authority` ويحظر `:scheme` و`:path` وأي `content-length` (ولو `0`) أو جسم غير فارغ، بينما نُلزم الطلبات الأخرى بمخطط `http`/`https` وبمسار يبدأ بـ `'/'` أو `OPTIONS *`.

أخيرًا، نتحقّق من حضور السلطة وتطابق `:authority` مع `host` بعد التطبيع، ثم نُطابق `content-length` مع `actual_body_len` مع رفض أي جسم غير فارغ يفتقر إلى `content-length`:

```rust
type Authority = (Result<std::net::Ipv6Addr, String>, Option<u16>);
struct H2Parts<'a> {
    m: Option<&'a str>, s: Option<&'a str>, p: Option<&'a str>,
    auth: Option<Authority>, host: Option<Authority>, cl: Option<usize>,
}
fn validate_h2_final(parts: &H2Parts<'_>, actual_body_len: usize) -> Result<(), &'static str> {
    let m = parts.m.ok_or("missing :method")?;
    if m == "CONNECT" {
        if parts.auth.is_none() || parts.s.is_some() || parts.p.is_some()
            || parts.cl.is_some() || actual_body_len > 0
        {
            return Err("bad CONNECT");
        }
    } else {
        let (s, p) = (parts.s.ok_or("missing :scheme")?, parts.p.ok_or("missing :path")?);
        if !matches!(s, "http" | "https") || !(p.starts_with('/') || (m == "OPTIONS" && p == "*")) {
            return Err("bad :scheme or :path");
        }
    }
    if parts.auth.is_none() && parts.host.is_none()
        || matches!((&parts.auth, &parts.host), (Some(a), Some(h)) if a != h)
    {
        return Err("host");
    }
    match parts.cl {
        Some(n) if n != actual_body_len => Err("CL"),
        None if actual_body_len > 0 => Err("CL"),
        _ => Ok(()),
    }
}

let ip = Ok("2001:db8::1".parse().unwrap());
let ok = H2Parts {
    m: Some("GET"), s: Some("https"), p: Some("/"),
    auth: Some((ip.clone(), Some(443))), host: Some((ip, Some(443))), cl: None,
};
let conn = H2Parts { m: Some("CONNECT"), s: None, p: None, auth: Some((Err("p.ex".into()), Some(443))), host: None, cl: None };
let conn_cl = H2Parts { cl: Some(0), ..conn };
let bad_s = H2Parts { m: Some("GET"), s: Some("urn"), p: Some("isbn:1"), auth: Some((Err("a.ex".into()), None)), host: None, cl: None };
assert!(validate_h2_final(&ok, 0).is_ok() && validate_h2_final(&conn_cl, 0).is_err());
assert!(validate_h2_final(&bad_s, 0).is_err() && validate_h2_final(&ok, 5).is_err());
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `127.0.0.1` و`169.254.169.254` كنص (`String`) ضد `SSRF`؟** لأن تمثيلات IP متعددة (عشري، ثماني، ست عشري، `IPv4-mapped IPv6`، `NAT64`، وإعادة توجيه `DNS`). التحويل إلى `std::net::IpAddr` بعد حل DNS وتثبيت `SocketAddr` هو الطريقة الوحيدة التي تقضي على التباين النصي و`DNS Rebinding` معًا.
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
    if has_cl && has_te { return Err("CL.TE / TE.CL smuggling rejected"); }
    Ok(())
}

assert!(check_smuggling_headers(&[("Content-Length", "12")]).is_ok());
assert!(check_smuggling_headers(&[("Transfer-Encoding", "chunked")]).is_ok());
assert!(check_smuggling_headers(&[("Content-Length", "6"), ("Transfer-Encoding", "chunked")]).is_err());
assert!(check_smuggling_headers(&[("Transfer-Encoding", "xchunked")]).is_err());
println!("HTTP smuggling header guard verified");
// HTTP smuggling header guard verified
```

</details>

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **Resolve-Once + فحص `IpAddr` (مع `to_ipv4_mapped` وقائمة سماح `2000::/3`) + تثبيت `SocketAddr`** والتحقق من `host` قبل بناء الرابط مع تعطيل `Redirects` وتفعيل **`IMDSv2`**.
- اعتمد **`HTTP/2` أو `HTTP/3` من الطرف إلى الطرف** وصرامة **`RFC 9112/9113/9114`** لرفض أي غموض تأطير (`CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`/`H2.TE`)، وحصر `:scheme` في `http`/`https`، وحظر `#` والبايتات غير ASCII في `:path` وأي جسم أو `content-length` في `CONNECT`، مع بثّ قطع `chunked` عبر **`ChunkedBodyIter`** صفري النسخ وبحدود صريحة.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1 Message Syntax](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
