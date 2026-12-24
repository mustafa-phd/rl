# 6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)

تتجاوز أخطر ثغرات طبقة الشبكة والبروتوكول فحص التطبيق البسيط لتستغل **اختلاف التفسير بين طبقات البروتوكول وحلّ الأسماء (`DNS`)**: خادم يُخدع لطلب رابط داخلي أو بيانات السحابة (`SSRF` و`DNS Rebinding`)، أو وكيل عكسي وخادم خلفي يختلفان على حدود طلب `HTTP` عبر اتصال مشترك (`HTTP Request Smuggling`) فيُسمّم المهاجم طلب المستخدم التالي أو يتجاوز قيود الوصول.

**خريطة الدرس:** نبدأ بفهم سبب فشل فحص أسماء النطاقات ضد `SSRF` و`IPv4-mapped IPv6`، ثم نبني حارس **`SSRF`** الكامل وتثبيت **`PinnedPublicEndpoint` (Resolve-Once)** مع `reqwest` و **`IMDSv2`**؛ وبعدها نفكّك **تهريب طلبات `HTTP`** (`CL.TE`، `TE.CL`، `TE.TE`، `H2.CL`/`H2.TE`، و`HTTP/3`) مع مدقّقَي تأطير قابلَين للتشغيل وفق **`RFC 9112/9113`**.

> **الدروس المكمِّلة:** تواصل السلسلة في [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ](05b-cache-poisoning-and-race-conditions.md) (الكاش وسباقات `Single-Packet`/`TOCTOU` و`Idempotency`) ثم [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) (حقن `Host` و`Open Redirect` و`Webhooks` و`GraphQL`).

- **التطبيق المرجعي المرافق:** راجع حراس `SSRF` في [`src/protocol/ssrf.rs`](../examples/level-06-web-security/src/protocol/ssrf.rs) وتهريب `HTTP` (`RFC 9112/9113`) في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) (تستخدم `HostHeader` و`ValidatedAuthority` من [`authority-primitives`](../examples/authority-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 1 (`is_safe_ssrf_ip`) وبقية تمارين البروتوكولات في [`src/protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## لماذا يفشل حظر الأسماء فقط ضد `SSRF` و`DNS Rebinding`؟

فحص اسم النطاق قبل الاتصال ينكسر بطريقتين: قد يحلّ سجل `DNS` لعنوان سحابي داخلي (`169.254.169.254`) أو مغلَّف داخل **`IPv4-mapped IPv6`** (`::ffff:169.254.169.254`)، أو يتبدّل السجل بين لحظة الفحص ولحظة الاتصال (`DNS Rebinding`). لذلك نفكّ تغليف `IPv6` أولًا ونفحص عنوان `IP` النهائي ثم نثبّته للاتصال:

```rust
use std::net::Ipv6Addr;

fn unwrap_mapped_v4(v6: Ipv6Addr) -> bool {
    v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local())
}

let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe); // ::ffff:169.254.169.254
assert!(unwrap_mapped_v4(mapped)); // يُكشف كعنوان IMDS محظور
```

## مثال عملي: حارس `SSRF` (رفض النطاقات الخاصة و`IPv4-mapped IPv6`) وتثبيت `PinnedPublicEndpoint`

يفرض المثال التالي قائمة سماح صارمة لعناوين `IP` العامة فقط، ويفكّ تغليف عناوين **`IPv4-mapped IPv6`** (`::ffff:169.254.169.254`) قبل الفحص، ثم يغلّف العنوان المفحوص داخل نوع **`PinnedPublicEndpoint`** ليُمرَّر مباشرةً إلى طبقة الاتصال دون إعادة حلّ `DNS`:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// التحقق الصارم من أن العنوان عام (Public) وليس داخليًا أو محجوزًا أو سحابيًا (169.254.169.254)
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_this_network = a == 0;                          // 0.0.0.0/8
    let is_cgnat = a == 100 && (64..=127).contains(&b);    // 100.64.0.0/10
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;   // 192.0.0.0/24
    let is_benchmarking = a == 198 && (b == 18 || b == 19); // 198.18.0.0/15
    let is_reserved = a >= 240;                            // 240.0.0.0/4 (يشمل 255.255.255.255)
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local() // يحظر 169.254.169.254 (AWS/GCP/Azure IMDS!)
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_this_network
        || is_cgnat
        || is_ietf_protocol
        || is_benchmarking
        || is_reserved)
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            // حاسم: فك تغليف ::ffff:169.254.169.254 (IPv4-mapped IPv6) قبل الفحص!
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            let segs = v6.segments();
            // قائمة سماح Global Unicast (2000::/3): ترفض تلقائيًا النطاقات غير العالمية
            // (::1، ::، ULA، Link-Local، Site-Local، Multicast، NAT64، Discard، ::/96، وSIIT ::ffff:0:0/96)
            if (segs[0] & 0xe000) != 0x2000 {
                return false;
            }
            // استثناء النطاقات الفرعية المحجوزة داخل 2000::/3
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000; // 2001::/32
            let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
            let is_orchid = segs[0] == 0x2001
                && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020);
            let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000);
            let is_6to4 = segs[0] == 0x2002; // 2002::/16
            !(is_teredo || is_benchmarking || is_orchid || is_documentation || is_6to4)
        }
    }
}

// نوع مُثبَّت: يمنع DNS Rebinding عبر تمرير SocketAddr المفحوص مباشرة للاتصال (Resolve-Once)
struct PinnedPublicEndpoint {
    host: String,
    addr: SocketAddr,
}

impl PinnedPublicEndpoint {
    fn from_resolved(host: &str, resolved: SocketAddr) -> Result<Self, &'static str> {
        if !is_public_ip(resolved.ip()) {
            return Err("SSRF blocked: non-public IP");
        }
        Ok(Self { host: host.to_string(), addr: resolved })
    }
}

fn main() {
    let imds: IpAddr = "169.254.169.254".parse().unwrap();
    let mapped_imds: IpAddr = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe));
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();

    assert!(PinnedPublicEndpoint::from_resolved("meta", SocketAddr::new(imds, 80)).is_err());
    assert!(PinnedPublicEndpoint::from_resolved("meta6", SocketAddr::new(mapped_imds, 80)).is_err());
    for blocked in [
        "0.1.2.3", "198.18.0.1", "192.0.0.1", "240.0.0.1",
        "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "2002:a9fe:a9fe::1",
        "2001::1", "2001:db8::1", "fec0::1", "100::1",
        "::169.254.169.254", "::ffff:0:169.254.169.254",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_public_ip(ip), "expected {blocked} to be blocked");
    }
    assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));

    let ep = PinnedPublicEndpoint::from_resolved("example.com", SocketAddr::new(public_ip, 443)).unwrap();
    assert_eq!(ep.host, "example.com");
    assert_eq!(ep.addr.port(), 443);
    println!("SSRF pinned endpoint guard verified");
    // SSRF pinned endpoint guard verified
}
```

### تطبيق تثبيت `DNS` في `reqwest` ومنع إعادة التوجيه (`Redirect SSRF`)

**ثوابت `PinnedPublicEndpoint` قبل ربطه بـ `reqwest`:**
- **فك تغليف `IPv4-mapped IPv6` وقائمة سماح `2000::/3`:** فحص `v6.to_ipv4_mapped()` يسدّ تجاوز `::ffff:169.254.169.254`، وحصر IPv6 في النطاق العالمي يستبعد تلقائيًا `NAT64` و`ULA` و`Link-Local` و`6to4`.
- **لماذا لا يكفي فحص الـ `IP` ثم استدعاء `reqwest::get(url)`؟** لأن إعادة حلّ `DNS` تفتح نافذة **`DNS Rebinding`**؛ لذا نثبّت `SocketAddr` المفحوص عبر `.resolve(host, pinned)`.
- **منع اختطاف المضيف (`Authority Injection`):** التحقق من بدء `path` بـ `/` ومنع `//` و`@` و`\` ومطابقة `parsed.host_str() == Some(host)` يمنع تحويل `https://{host}{path}` إلى مضيف المهاجم.

```rust,ignore
// [خارجي: يتطلب reqwest و tokio]
use reqwest::{redirect::Policy, Client};
use std::net::SocketAddr;

// ✅ Resolve-Once + Pinning: نحل DNS مرة واحدة، نفحص كل IP، نتحقق من المسار، ونثبّته مع تعطيل Redirects
async fn fetch_webhook_safely(
    host: &str,
    pinned: SocketAddr,
    path: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    // منع اختطاف المضيف (Authority Injection) مثل path = ".evil.com/" أو "@169.254.169.254/" أو "//evil.com"
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['@', '\\'])
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid webhook path".into());
    }
    let parsed = reqwest::Url::parse(&format!("https://{host}{path}"))?;
    if parsed.host_str() != Some(host) {
        return Err("parsed URL host mismatch".into());
    }

    let client = Client::builder()
        .resolve(host, pinned) // تثبيت SocketAddr يمنع DNS Rebinding تمامًا!
        .redirect(Policy::none()) // منع تحويل 302 نحو http://169.254.169.254/
        .timeout(std::time::Duration::from_secs(5))
        .build()?;
    Ok(client.get(parsed).send().await?.text().await?)
}
```

**نقطة فحص قبل الخطأ القريب:**
- **تعطيل إعادة التوجيه (`Policy::none()`):** يمنع استجابة `302 Location: http://169.254.169.254/` من القفز خارج الـ `IP` المثبَّت؛ وعند الحاجة للتحويل يجب إعادة دورة `Resolve-Once` لكل قفزة.
- **لماذا نُشفّر هذا الثابت في نظام الأنواع؟** لأن فحصًا نصيًا في موضع واحد يسهل نسيانه في مسار كود آخر، بينما يفرض `PinnedPublicEndpoint` مرور كل طلب عبر البوابة وقت الترجمة.
- **توقّع الخطأ القريب:** ماذا يحدث عندما يقبل مرسل الـ `Webhook` النوع `PinnedPublicEndpoint` فقط ويحاول مطوّر تمرير `&str` قادم من المستخدم؟

### خطأ قريب (Near-Miss): قبول عنوان نصي خام بدل `PinnedPublicEndpoint`

```rust
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(_ep: PinnedPublicEndpoint) {}

let user_url = "http://169.254.169.254/latest/meta-data/";
// ❌ تمرير رابط المستخدم النصي مباشرة إلى مرسل الـ Webhook دون Resolve-Once + IP Check
dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
```

**لماذا يفشل؟** إجبار طبقة الشبكة على قبول `PinnedPublicEndpoint` فقط يمنع المطورين من تمرير روابط المستخدمين الخام مباشرة إلى `reqwest::get(url)` ويكفل مرور كل اتصال خارجي عبر فحص النطاقات الخاصة وتثبيت DNS.

---

## تشريح هجمات `SSRF` وتهريب طلبات `HTTP`

### 1. تزوير الطلبات من جانب الخادم (`SSRF`) و`DNS Rebinding` و`IMDSv2`

- **هدف السحابة الذهبي (`Cloud Metadata — 169.254.169.254`):** في AWS/GCP/Azure، طلب بسيط إلى `http://169.254.169.254/latest/meta-data/iam/security-credentials/` يسرق مفاتيح IAM المؤقتة للخادم!
  - **IMDSv1 مقابل IMDSv2:** يعتمد `IMDSv1` على طلب `GET` عادي يسهل استغلاله عبر SSRF، بينما يشترط **`IMDSv2`** طلب `PUT` أولًا مع ترويسة `X-aws-ec2-metadata-token-ttl-seconds` للحصول على رمز جلسة ثم إرساله في ترويسة `X-aws-ec2-metadata-token`، مما يُحبط أغلب ثغرات SSRF؛ **ألزم `IMDSv2` وعطّل `IMDSv1`** على كل خادم AWS.
- **تجاوزات مرشّحات IP الساذجة:**
  1. **`IPv4-mapped IPv6`:** `http://[::ffff:169.254.169.254]/` أو `[::ffff:a9fe:a9fe]`.
  2. **التمثيل العشري/الثماني/الست عشري:** `http://2852039166/` (عشري)، `http://0251.0376.0251.0376/` (ثماني)، `http://0xa9fea9fe/` (ست عشري)، أو `http://127.1/`.
  3. **إعادة التوجيه (`302 Redirect`):** رابط عام `https://attacker.com/r` يعيد التوجيه إلى `http://127.0.0.1:8080/admin`.
- **هجوم `DNS Rebinding`:** يملك المهاجم نطاقًا بـ `TTL = 0`؛ عند الفحص الأول يُرجع DNS عنوانًا عامًا (`93.184.216.34`) فينجح الفحص، وعند الاتصال الفعلي بعد ميلي ثانية يُرجع DNS العنوان `169.254.169.254`!
- **الحل الجذري في Rust:** حلّ الاسم **مرة واحدة** (`tokio::net::lookup_host`)، فحص `IpAddr` (بعد `to_ipv4_mapped()`)، **تثبيت `SocketAddr`** في عميل HTTP (`reqwest::ClientBuilder::resolve`)، تعطيل `Redirects` أو إعادة فحص كل قفزة، واستخدام بروتوكول `https://` فقط.

### 2. تهريب طلبات `HTTP` (`HTTP Request Smuggling`: `CL.TE`, `TE.CL`, `TE.TE`, `H2.CL` / `H2.TE`)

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

| النمط | حمولة الهجوم على مستوى البروتوكول (Wire Payload) | سبب الاختلاف وثابت الحماية في Rust (`RFC 9112/9113` و`hyper`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length: 6` + `Transfer-Encoding: chunked` وجسم `0\r\n\r\nG` (الوكيل يمرّر 6 بايتات، الخلفي ينهي الطلب عند `0\r\n\r\n` ويُلحق `G` بأول طلب الضحية التالي!) | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `Content-Length` مع `Transfer-Encoding` بدل الترجيح بينهما |
| **`TE.CL`** | `Content-Length: 3` + `Transfer-Encoding: chunked` وجسم `8\r\nSMUGGLED\r\n0\r\n\r\n` (الوكيل يقرأ القطع كاملة، الخلفي يقف بعد 3 بايتات ويعامل `SMUGGLED...` كطلب ثانٍ!) | فرض قاعدة تأطير واحدة غير غامضة، ورفض أي بايتات ذيل بعد `0\r\n\r\n` أو امتدادات قطع مشبوهة (`5;ext=x`) |
| **`TE.TE` (تمويه الترويسة)** | `Transfer-Encoding: chunked` مع ترويسة مموّهة `Transfer-Encoding: xchunked` أو `Transfer-Encoding : chunked` (مسافة قبل `:`) أو `obs-fold` (سطر استمرار يبدأ بمسافة) | `RFC 9112 §5.1–5.2`: رفض تكرار `Transfer-Encoding`، رفض أي قيمة غير `chunked` الحرفية، رفض المسافة قبل `:`، ورفض `obs-fold` و`Bare LF` |
| **`H2.CL` / `H2.TE` (`Downgrade`)** | وكيل يستقبل `HTTP/2` ويُخفضه إلى `HTTP/1.1`؛ يحقن المهاجم `content-length: 0` مع جسم فعلي أو ترويسة `x-foo: bar\r\nTransfer-Encoding: chunked` داخل إطار `HEADERS` الثنائي! | تفعيل **`End-to-End HTTP/2`** يلغي التخفيض من الجذر؛ وعند الاضطرار للخفض يُلزم `RFC 9113/9110` بحظر `transfer-encoding`/`connection` ورفض **جميع أحرف التحكم المحظورة `(b < 0x20 && b != b'\t') \|\| b == 0x7f`** ومطابقة `content-length` للطول الفعلي |
| **`HTTP/3 (QUIC)` Smuggling / Downgrade** | وكيل حافة ينهي `HTTP/3` (ترويسات `QPACK` فوق `QUIC`) ويخفضه إلى `HTTP/1.1` أو `HTTP/2` داخليًا؛ فتظهر تباينات بين `:authority` و`Host` أو ترويسات `hop-by-hop` أو أطوال جسم متعارضة (`H3.CL`/`H3.H1`) | استخدام `HTTP/2` أو `HTTP/3` من الطرف إلى الطرف، وفرض قواعد **`RFC 9114`** الصارمة عند أي تخفيض (رفض `:authority` المتعارض مع `Host`، رفض أحرف التحكم، وتطابق `content-length`) |

#### أ. التحقق القياسي من ترويسة `Host` والمنفذ (`RFC 9110`)

قبل فحص تأطير `HTTP/1.1` أو تخفيض `HTTP/2`، نضبط مدقّق `Host` (`uri-host [ ":" port ]`) مرة واحدة لرفض `userinfo@` والشرطات وأحرف التحكم والمنافذ ذات الأصفار البادئة (`:0443`، `:00080`) أو الإشارات (`:+443`):

```rust
use std::net::Ipv6Addr;

fn is_valid_http_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && !port_str.starts_with('0')
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

// RFC 9110 `uri-host [ ":" port ]`: يرفض المسافات وأحرف التحكم و@ والشرطات والمنافذ غير القياسية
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
    if val.starts_with('[') {
        let Some(close) = val.find(']') else { return false; };
        if val[1..close].parse::<Ipv6Addr>().is_err() { return false; }
        let rest = &val[close + 1..];
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_http_port);
    }
    let host = if let Some((h, port_str)) = val.split_once(':') {
        if !is_valid_http_port(port_str) { return false; }
        h
    } else {
        val
    };
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn main() {
    assert!(is_valid_http_host_header("api.example.com:443"));
    assert!(is_valid_http_host_header("[::1]:8080"));
    assert!(!is_valid_http_host_header("evil.com@good.com"));
    assert!(!is_valid_http_host_header("a/b"));
    assert!(!is_valid_http_host_header("a:0"));
    assert!(!is_valid_http_host_header("api.example.com:99999"));
    assert!(!is_valid_http_host_header("app.example.com:0443"));
    assert!(!is_valid_http_host_header("[::1]:00080"));
    assert!(!is_valid_http_host_header("api.example.com:+443"));
    println!("RFC 9110 Host & canonical port validator verified");
    // RFC 9110 Host & canonical port validator verified
}
```

#### ب. مدقّق تأطير `HTTP/1.1` (`RFC 9112`) لصدّ `CL.TE` و`TE.CL` و`TE.TE`

**لماذا نبدأ بمدقّق `Host` القياسي قبل تحليل تأطير `HTTP/1.1`؟**
- **رفض المنافذ غير القياسية (`:0443`، `:00080`، `:+443`، `:0`):** بعض المحلّلات تفسّر الأصفار البادئة كأعداد ثمانية أو تقبل إشارة `+`، مما يخلق تباين توجيه بين الوكيل والخادم الخلفي.
- **ترابط التحصين مع `RFC 9112`:** يضيف `validate_http1_framing` رفض `Bare CR/LF` و`obs-fold` والمسافة قبل `:` وتكرار `Host`/`Content-Length` واجتماع `CL` مع `TE` في خطوة واحدة.
- **مجموعة متجهات الاختبار الشاملة:** تجد التنفيذ الموحّد في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) واختبارات التوافق الكاملة في [`tests/protocol_integration.rs`](../examples/level-06-web-security/tests/protocol_integration.rs).

```rust
use std::net::Ipv6Addr;

fn is_http_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_valid_http_port(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) && matches!(p.parse::<u16>(), Ok(n) if n > 0)
}

fn is_valid_http_host_header(val: &str) -> bool {
    if val.is_empty() || !val.is_ascii() || val.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')) {
        return false;
    }
    if val.starts_with('[') {
        let Some(close) = val.find(']') else { return false; };
        if val[1..close].parse::<Ipv6Addr>().is_err() { return false; }
        let rest = &val[close + 1..];
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_http_port);
    }
    let host = match val.split_once(':') {
        Some((h, p)) if is_valid_http_port(p) => h,
        Some(_) => return false,
        None => val,
    };
    !host.is_empty() && host.len() <= 253 && !host.starts_with('.') && !host.ends_with('.') && !host.contains("..")
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn validate_http1_framing(raw_head: &str) -> Result<&'static str, &'static str> {
    if raw_head.is_empty() || raw_head.contains('\0') { return Err("empty or NUL header block rejected"); }
    let bytes = raw_head.as_bytes();
    if bytes.iter().enumerate().any(|(i, &b)| (b == b'\n' && (i == 0 || bytes[i - 1] != b'\r')) || (b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))) {
        return Err("bare CR/LF smuggling rejected");
    }
    let header_block = raw_head.strip_suffix("\r\n\r\n").ok_or("unterminated header block rejected")?;
    if header_block.contains("\r\n\r\n") { return Err("embedded smuggled header block rejected"); }
    let mut lines = header_block.split("\r\n");
    let mut parts = lines.next().ok_or("missing request line")?.split(' ');
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if parts.next().is_some() || method.is_empty() || !method.bytes().all(is_http_token)
        || target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err("invalid HTTP/1 request line rejected");
    }
    let (mut has_cl, mut has_te, mut host_count) = (false, false, 0usize);
    for line in lines {
        if line.is_empty() { return Err("unexpected empty header line"); }
        if line.starts_with([' ', '\t']) { return Err("obs-fold rejected"); }
        let (name, raw_val) = line.split_once(':').ok_or("malformed header")?;
        if name.is_empty() || !name.bytes().all(is_http_token) { return Err("invalid header name (e.g. space before colon)"); }
        if raw_val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) { return Err("control character in header value rejected"); }
        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 || !is_valid_http_host_header(val) { return Err("duplicate or invalid Host header rejected"); }
        } else if name.eq_ignore_ascii_case("content-length") {
            if has_cl || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) || val.parse::<usize>().is_err() {
                return Err("duplicate or invalid Content-Length");
            }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if version == "HTTP/1.0" || has_te || !val.eq_ignore_ascii_case("chunked") { return Err("TE.TE obfuscation rejected"); }
            has_te = true;
        }
    }
    if version == "HTTP/1.1" && host_count != 1 { return Err("HTTP/1.1 requires exactly one Host header"); }
    match (has_cl, has_te) {
        (true, true) => Err("CL.TE / TE.CL ambiguity rejected"),
        (false, true) => Ok("chunked"),
        (true, false) => Ok("content-length"),
        (false, false) => Ok("no-body"),
    }
}

fn main() {
    assert_eq!(validate_http1_framing("POST /pay HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n"), Ok("content-length"));
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nContent-Length: 999999999999999999999999999999\r\n\r\n").is_err());
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n").is_err());
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nTransfer-Encoding:\r\n chunked\r\n\r\n").is_err());
    assert!(validate_http1_framing("GET / HTTP/1.1\r\n\r\n").is_err());
    assert!(validate_http1_framing("GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n").is_err());
    assert!(validate_http1_framing("GET / HTTP/1.1\r\nHost: a\r\nX-Test: bad\x07val\r\n\r\n").is_err());
    for bad in ["evil.com@good.com", "a/b", "a b", "a?x=1", "a#f", "a:0", "a:0443", "a:+443", "a:99999", "[::1", "[::1]80", "[::1]:00080"] {
        assert!(validate_http1_framing(&format!("GET / HTTP/1.1\r\nHost: {bad}\r\n\r\n")).is_err());
    }
    assert_eq!(validate_http1_framing("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"), Ok("no-body"));
    println!("RFC 9112 HTTP/1.1 framing invariants verified");
    // RFC 9112 HTTP/1.1 framing invariants verified
}
```

#### ج. مدقّق تخفيض `HTTP/2` إلى `HTTP/1.1` (`RFC 9113` — `H2.CL` و`H2.TE`)

**مقارنة سريعة بين سطح هجوم `HTTP/1.1` وسطح تخفيض `HTTP/2`:**
- **أسماء الترويسات بالأحرف الصغيرة فقط (`RFC 9113`):** أي حرف كبير أو رمز غير `tchar` في اسم ترويسة `HTTP/2` يُعدّ خرقًا فوريًا للبروتوكول يُرفض قبل التحويل.
- **حظر ترويسات `hop-by-hop` وحقن `CRLF`:** يُمنع تمرير `transfer-encoding` و`connection` و`keep-alive` و`upgrade` وأي قيمة غير `trailers` لترويسة `te`، مع رفض أحرف التحكم `b < 0x20 && b != b'\t'` و`0x7f` التي تهرّب سطر ترويسة ثانٍ عند الخفض إلى `HTTP/1.1`.
- **مطابقة `content-length` للطول الفعلي:** يفرض `declared_cl == actual_body_len` منع `H2.CL`؛ وتجد التنفيذ في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) والاختبارات المشتركة في [`tests/protocol_integration.rs`](../examples/level-06-web-security/tests/protocol_integration.rs).

```rust
use std::net::Ipv6Addr;

fn is_valid_http_port(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) && matches!(p.parse::<u16>(), Ok(n) if n > 0)
}

fn is_valid_http_host_header(val: &str) -> bool {
    if val.is_empty() || !val.is_ascii() || val.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')) {
        return false;
    }
    if val.starts_with('[') {
        let Some(close) = val.find(']') else { return false; };
        if val[1..close].parse::<Ipv6Addr>().is_err() { return false; }
        let rest = &val[close + 1..];
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_http_port);
    }
    let host = match val.split_once(':') {
        Some((h, p)) if is_valid_http_port(p) => h,
        Some(_) => return false,
        None => val,
    };
    !host.is_empty() && host.len() <= 253 && !host.starts_with('.') && !host.ends_with('.') && !host.contains("..")
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn validate_h2_downgrade(headers: &[(&str, &str)], actual_body_len: usize) -> Result<(), &'static str> {
    let is_token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let mut declared_cl: Option<usize> = None;
    let mut host_seen = false;
    for &(name, val) in headers {
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_uppercase()) || !name.bytes().all(is_token) {
            return Err("H2 invalid header name rejected");
        }
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            || val.starts_with([' ', '\t'])
            || val.ends_with([' ', '\t'])
        {
            return Err("H2 CRLF/OWS smuggling rejected");
        }
        match name {
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade" => {
                return Err("H2.TE forbidden hop-by-hop header");
            }
            "te" if !val.eq_ignore_ascii_case("trailers") => {
                return Err("H2.TE non-trailers TE header rejected");
            }
            "host" => {
                if host_seen || !is_valid_http_host_header(val) {
                    return Err("H2 duplicate or invalid host header rejected");
                }
                host_seen = true;
            }
            "content-length" => {
                if declared_cl.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("H2.CL duplicate or invalid Content-Length");
                }
                declared_cl = Some(val.parse::<usize>().map_err(|_| "H2.CL overflow")?);
            }
            _ => {}
        }
    }
    if declared_cl.is_some_and(|cl| cl != actual_body_len) {
        return Err("H2.CL length mismatch");
    }
    Ok(())
}

fn main() {
    assert!(validate_h2_downgrade(&[("content-length", "0")], 19).is_err());
    assert!(validate_h2_downgrade(&[("content-length", "+5")], 5).is_err());
    assert!(validate_h2_downgrade(&[("content-length", "5"), ("content-length", "5")], 5).is_err());
    assert!(validate_h2_downgrade(&[("keep-alive", "timeout=5")], 0).is_err());
    assert!(validate_h2_downgrade(&[("te", "gzip")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "v\r\nTransfer-Encoding: chunked")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "bad\x0bval")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "bad\x7fval")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "ok\tval")], 0).is_ok());
    for bad in ["evil.com@good.com", "a/b", "a b", "a?x=1", "a#f", "a:0", "a:0443", "a:+443", "a:99999", "[::1", "[::1]80", "[::1]:00080"] {
        assert!(validate_h2_downgrade(&[("host", bad)], 0).is_err());
    }
    assert!(validate_h2_downgrade(&[("host", "api.example.com:443"), ("te", "trailers"), ("content-length", "5")], 5).is_ok());
    println!("RFC 9113 H2 downgrade smuggling invariants verified");
    // RFC 9113 H2 downgrade smuggling invariants verified
}
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `127.0.0.1` و`169.254.169.254` كنص (`String`) ضد `SSRF`؟** لأن تمثيلات IP متعددة (عشري، ثماني، ست عشري، `IPv4-mapped IPv6`، `NAT64`، وإعادة توجيه `DNS`). التحويل إلى `std::net::IpAddr` بعد حل DNS وتثبيت `SocketAddr` هو الطريقة الوحيدة التي تقضي على التباين النصي و`DNS Rebinding` معًا.
- **لماذا يكسر `HTTP/2` من الطرف إلى الطرف (`End-to-End HTTP/2`) تهريب `CL.TE`/`TE.CL` من الجذر؟** لأن `HTTP/2` بروتوكول ثنائي مؤطَّر بطول صريح في كل إطار (`DATA` Frame Length) ولا يعتمد على فواصل `\r\n` النصية؛ لكن متى يتوقف هذا الأمان؟ فور إدخال وكيل حافة يُخفض `HTTP/2` أو `HTTP/3` إلى `HTTP/1.1` نحو الخادم الخلفي، فتعود هجمات `H2.CL` و`H2.TE` و`H3.CL` ما لم يفرض الوكيل قواعد `RFC 9113/9114` الصارمة.

## خطأ شائع

> **الخطأ:** فحص رابط المستخدم عبر `dns_lookup` أولًا ثم تمرير الرابط الأصلي `https://user-host.com` إلى `reqwest::get` (ما يفتح نافذة `DNS Rebinding`!)، أو قبول طلب يحمل `Content-Length` و`Transfer-Encoding` معًا والترجيح بينهما بدل رفضه.
> **التصحيح:** استخدم **`Resolve-Once + Pinned SocketAddr`** عبر `Client::builder().resolve(host, pinned).redirect(Policy::none())`، وفعّل **`IMDSv2`** في السحابة، واعتمد **`RFC 9112/9113`** برفض أي غموض تأطير فورًا.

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

اكتب دالة `check_smuggling_headers(headers: &[(&str, &str)]) -> Result<(), &'static str>` ترفض أي طلب يحتوي على `Content-Length` و`Transfer-Encoding` معًا (`CL.TE`/`TE.CL`)، أو يكرّر `Content-Length`، أو يحتوي قيمة `Transfer-Encoding` غير `"chunked"` (دون حساسية لحالة الأحرف)، واختبر الحالات الأربع في `main`.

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

fn main() {
    assert!(check_smuggling_headers(&[("Content-Length", "12")]).is_ok());
    assert!(check_smuggling_headers(&[("Transfer-Encoding", "chunked")]).is_ok());
    assert!(check_smuggling_headers(&[("Content-Length", "6"), ("Transfer-Encoding", "chunked")]).is_err());
    assert!(check_smuggling_headers(&[("Transfer-Encoding", "xchunked")]).is_err());
    println!("HTTP smuggling header guard verified");
    // HTTP smuggling header guard verified
}
```

</details>

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **Resolve-Once + فحص `IpAddr` (مع `to_ipv4_mapped` وقائمة سماح `2000::/3`) + تثبيت `SocketAddr`** وتعطيل `Redirects` مع تفعيل **`IMDSv2`** في السحابة.
- اعتمد **`HTTP/2` أو `HTTP/3` من الطرف إلى الطرف** وصرامة **`RFC 9112/9113/9114`** لرفض أي غموض تأطير (`CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`/`H2.TE`) وأحرف التحكم وترويسات `hop-by-hop` فورًا.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)، [PortSwigger SSRF & Request Smuggling Labs](https://portswigger.net/web-security/all-labs)، [RFC 9112 — HTTP/1.1 Message Syntax](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)، [`docs.rs/hyper`](https://docs.rs/hyper/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **الدليل:** [دليل المستوى](./README.md)
