# 6.5 هجمات البروتوكولات والذاكرة المخبأة والتزامن و`GraphQL` (`SSRF`, `Smuggling`, `Cache`, `Race` & `GraphQL`)

تتجاوز أخطر ثغرات الويب الحديثة طبقة التطبيق البسيطة لتستغل **اختلاف التفسير بين طبقات البروتوكول والشبكة والتزامن**: خادم يطلب رابطًا داخليًا (`SSRF` و`DNS Rebinding`)، وكيل عكسي وخادم خلفي يختلفان على حدود طلب HTTP (`Request Smuggling`)، كاش يخلط صفحات المستخدمين (`Cache Poisoning/Deception`)، حزمة واحدة تستنزف رصيدًا مرتين (`Single-Packet Race Condition`)، أو استعلام `GraphQL` متداخل يُسقط الخادم.

**خريطة الدرس:** نبدأ بنموذج Rust يحظر نطاقات IP الداخلية وعناوين IPv4-mapped IPv6 ويطبّق **تثبيت العنوان المحلول (`Pinned SocketAddr`)** لمنع `SSRF` و`DNS Rebinding`، بالإضافة لمحاكاة `Idempotency Key` ضد سباقات `TOCTOU`، ثم نفصّل **كل فئة هجوم ودفاعها المعماري**: `SSRF` (IMDSv1/v2، تجاوزات IP، DNS Rebinding)، `HTTP Request Smuggling` (`CL.TE`/`TE.CL`/`H2.CL`/`H2.TE` وصرامة `hyper`)، `Web Cache Poisoning/Deception`، `Race Conditions`، `Host Header Injection & Open Redirect`، وأمن **`GraphQL`**.

> **تطبيق ومختبر عملي مرافق:** راجع التنفيذ المرجعي لحراس `SSRF` وتهريب `HTTP` (`RFC 9112/9113`) وتطبيع الكاش و`Open Redirect` (`/%5cevil.com`) وأمن `GraphQL` (المقاطع الدائرية وتفويض الحقول) و`AtomicQuotaGuard` في [`src/protocol.rs`](../examples/level-06-web-security/src/protocol.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق التمارين 1–4 (`is_safe_ssrf_ip`، `validate_safe_redirect`، `check_graphql_budget`، و`IdempotentReservationGuard`) في [`src/protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs) ضمن `ex-06-web-security` عبر:
> `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`

## مثال عملي: حارس `SSRF` (رفض النطاقات الخاصة و`IPv4-mapped IPv6`) ومفتاح التكافؤ (`Idempotency`)

```rust
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// التحقق الصارم من أن العنوان عام (Public) وليس داخليًا أو محجوزًا أو سحابيًا (169.254.169.254)
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_this_network = a == 0;                       // 0.0.0.0/8
    let is_cgnat = a == 100 && (64..=127).contains(&b); // 100.64.0.0/10
    let is_ietf_protocol = a == 192 && b == 0 && c == 0; // 192.0.0.0/24
    let is_benchmarking = a == 198 && (b == 18 || b == 19); // 198.18.0.0/15
    let is_reserved = a >= 240;                         // 240.0.0.0/4 (يشمل 255.255.255.255)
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
            let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000; // 2001:2::/48
            let is_orchid = segs[0] == 0x2001
                && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020); // 2001:10::/28 & 2001:20::/28
            let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000); // 2001:db8::/32 & 3fff::/20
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

// منع سباق Limit Overrun عبر فحص ذري + مفتاح Idempotency
struct CouponLedger {
    used_keys: HashSet<String>,
    remaining: u32,
}

impl CouponLedger {
    fn redeem(&mut self, idempotency_key: &str) -> Result<u32, &'static str> {
        if !self.used_keys.insert(idempotency_key.to_string()) {
            return Err("duplicate request (idempotent replay blocked)");
        }
        if self.remaining == 0 {
            return Err("coupon exhausted");
        }
        self.remaining -= 1;
        Ok(self.remaining)
    }
}

fn main() {
    let imds: IpAddr = "169.254.169.254".parse().unwrap();
    let mapped_imds: IpAddr = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe));
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();

    assert!(PinnedPublicEndpoint::from_resolved("meta", SocketAddr::new(imds, 80)).is_err());
    assert!(PinnedPublicEndpoint::from_resolved("meta6", SocketAddr::new(mapped_imds, 80)).is_err());
    // النطاقات المحجوزة الإضافية في IPv4 و IPv6 (NAT64 / 6to4 / Teredo / Site-Local / Discard / IPv4-compat)
    for blocked in [
        "0.1.2.3",
        "198.18.0.1",
        "192.0.0.1",
        "240.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::1",
        "2002:a9fe:a9fe::1",
        "2001::1",
        "2001:db8::1",
        "fec0::1",
        "100::1",
        "::169.254.169.254",
        "::ffff:0:169.254.169.254",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_public_ip(ip), "expected {blocked} to be blocked");
    }
    let public_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
    assert!(is_public_ip(public_v6));

    let ep = PinnedPublicEndpoint::from_resolved("example.com", SocketAddr::new(public_ip, 443)).unwrap();
    assert_eq!(ep.host, "example.com");
    assert_eq!(ep.addr.port(), 443);

    let mut ledger = CouponLedger { used_keys: HashSet::new(), remaining: 1 };
    assert_eq!(ledger.redeem("req-uuid-1"), Ok(0));
    assert!(ledger.redeem("req-uuid-1").is_err());
    println!("SSRF pinned endpoint & idempotency guard verified");
}
```

### تطبيق تثبيت `DNS` في `reqwest` ومنع إعادة التوجيه (`Redirect SSRF`)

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

### خطأ قريب (Near-Miss): قبول عنوان نصي خام بدل `PinnedPublicEndpoint`

```rust
struct PinnedPublicEndpoint(std::net::SocketAddr);
fn dispatch_webhook(_ep: PinnedPublicEndpoint) {}

fn main() {
    let user_url = "http://169.254.169.254/latest/meta-data/";
    // ❌ تمرير رابط المستخدم النصي مباشرة إلى مرسل الـ Webhook دون Resolve-Once + IP Check
    dispatch_webhook(user_url); // E0308: expected `PinnedPublicEndpoint`, found `&str`
}
```

**لماذا يفشل؟** إجبار طبقة الشبكة على قبول `PinnedPublicEndpoint` فقط يمنع المطورين من تمرير روابط المستخدمين الخام مباشرة إلى `reqwest::get(url)` ويكفل مرور كل اتصال خارجي عبر فحص النطاقات الخاصة وتثبيت DNS.

---

## تشريح هجمات البروتوكولات والكاش والتزامن و`GraphQL`

### 1. تزوير الطلبات من جانب الخادم (`SSRF`) و`DNS Rebinding`

- **هدف السحابة الذهبي (`Cloud Metadata — 169.254.169.254`):** في AWS/GCP/Azure، طلب بسيط إلى `http://169.254.169.254/latest/meta-data/iam/security-credentials/` يسرق مفاتيح IAM المؤقتة للخادم!
  - **IMDSv1 مقابل IMDSv2:** يعتمد `IMDSv1` على طلب `GET` عادي يسهل استغلاله عبر SSRF، بينما يشترط **`IMDSv2`** طلب `PUT` أولًا مع ترويسة `X-aws-ec2-metadata-token-ttl-seconds` للحصول على رمز جلسة ثم إرساله في ترويسة `X-aws-ec2-metadata-token`، مما يُحبط أغلب ثغرات SSRF؛ **ألزم `IMDSv2` وعطّل `IMDSv1`** على كل خادم AWS.
- **تجاوزات مرشّحات IP الساذجة:**
  1. **`IPv4-mapped IPv6`:** `http://[::ffff:169.254.169.254]/` أو `[::ffff:a9fe:a9fe]`.
  2. **التمثيل العشري/الثماني/الست عشري:** `http://2852039166/` (عشري)، `http://0251.0376.0251.0376/` (ثماني)، `http://0xa9fea9fe/` (ست عشري)، أو `http://127.1/`.
  3. **إعادة التوجيه (`302 Redirect`):** رابط عام `https://attacker.com/r` يعيد التوجيه إلى `http://127.0.0.1:8080/admin`.
- **هجوم `DNS Rebinding`:** يملك المهاجم نطاقًا بـ `TTL = 0`؛ عند الفحص الأول يُرجع DNS عنوانًا عامًا (`93.184.216.34`) فينجح الفحص، وعند الاتصال الفعلي بعد ميلي ثانية يُرجع DNS العنوان `169.254.169.254`!
- **الحل الجذري في Rust:** حلّ الاسم **مرة واحدة** (`tokio::net::lookup_host`), فحص `IpAddr` (بعد `to_ipv4_mapped()`), **تثبيت `SocketAddr`** في عميل HTTP (`reqwest::ClientBuilder::resolve`), تعطيل `Redirects` أو إعادة فحص كل قفزة، واستخدام بروتوكول `https://` فقط.

### 2. تهريب طلبات `HTTP` (`HTTP Request Smuggling`: `CL.TE`, `TE.CL`, `TE.TE`, `H2.CL` / `H2.TE`)

تحدث الثغرة عندما يختلف الوكيل العكسي (`Front-End`) عن الخادم الخلفي (`Back-End`) في تحديد نهاية الطلب الأول وبداية الثاني عبر اتصال `Keep-Alive` مشترك، فيُسمّم المهاجم طلب المستخدم التالي أو يتجاوز قيود الوصول:

| النمط | حمولة الهجوم على مستوى البروتوكول (Wire Payload) | سبب الاختلاف وثابت الحماية في Rust (`RFC 9112/9113` و`hyper`) |
| --- | --- | --- |
| **`CL.TE`** | `Content-Length: 6` + `Transfer-Encoding: chunked` وجسم `0\r\n\r\nG` (الوكيل يمرّر 6 بايتات، الخلفي ينهي الطلب عند `0\r\n\r\n` ويُلحق `G` بأول طلب الضحية التالي!) | `RFC 9112 §6.3`: **رفض فوري** لأي طلب يجمع `Content-Length` مع `Transfer-Encoding` بدل الترجيح بينهما |
| **`TE.CL`** | `Content-Length: 3` + `Transfer-Encoding: chunked` وجسم `8\r\nSMUGGLED\r\n0\r\n\r\n` (الوكيل يقرأ القطع كاملة، الخلفي يقف بعد 3 بايتات ويعامل `SMUGGLED...` كطلب ثانٍ!) | فرض قاعدة تأطير واحدة غير غامضة، ورفض أي بايتات ذيل بعد `0\r\n\r\n` أو امتدادات قطع مشبوهة (`5;ext=x`) |
| **`TE.TE` (تمويه الترويسة)** | `Transfer-Encoding: chunked` مع ترويسة مموّهة `Transfer-Encoding: xchunked` أو `Transfer-Encoding : chunked` (مسافة قبل `:`) أو `obs-fold` (سطر استمرار يبدأ بمسافة) | `RFC 9112 §5.1–5.2`: رفض تكرار `Transfer-Encoding`، رفض أي قيمة غير `chunked` الحرفية، رفض المسافة قبل `:`، ورفض `obs-fold` و`Bare LF` |
| **`H2.CL` / `H2.TE` (`Downgrade`)** | وكيل يستقبل `HTTP/2` ويُخفضه إلى `HTTP/1.1`؛ يحقن المهاجم `content-length: 0` مع جسم فعلي أو ترويسة `x-foo: bar\r\nTransfer-Encoding: chunked` داخل إطار `HEADERS` الثنائي! | تفعيل **`End-to-End HTTP/2`** يلغي التخفيض من الجذر؛ وعند الاضطرار للخفض يُلزم `RFC 9113/9110` بحظر `transfer-encoding`/`connection` ورفض **جميع أحرف التحكم المحظورة `(b < 0x20 && b != b'\t') \|\| b == 0x7f`** ومطابقة `content-length` للطول الفعلي |
| **`HTTP/3 (QUIC)` Smuggling / Downgrade** | وكيل حافة ينهي `HTTP/3` (ترويسات `QPACK` فوق `QUIC`) ويخفضه إلى `HTTP/1.1` أو `HTTP/2` داخليًا؛ فتظهر تباينات بين `:authority` و`Host` أو ترويسات `hop-by-hop` أو أطوال جسم متعارضة (`H3.CL`/`H3.H1`) | استخدام `HTTP/2` أو `HTTP/3` من الطرف إلى الطرف، وفرض قواعد **`RFC 9114`** الصارمة عند أي تخفيض (رفض `:authority` المتعارض مع `Host`، رفض أحرف التحكم، وتطابق `content-length`) |

**مثال Rust قابل للتشغيل: مدقّق تأطير `RFC 9112/9113` لصدّ `CL.TE`/`TE.CL`/`TE.TE` و`H2 Downgrade`**

```rust
fn is_http_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn validate_http1_framing(raw_head: &str) -> Result<&'static str, &'static str> {
    if raw_head.is_empty() || raw_head.contains('\0') {
        return Err("empty or NUL header block rejected");
    }
    if raw_head.bytes().enumerate().any(|(i, b)| {
        (b == b'\n' && (i == 0 || raw_head.as_bytes()[i - 1] != b'\r'))
            || (b == b'\r' && raw_head.as_bytes().get(i + 1) != Some(&b'\n'))
    }) {
        return Err("bare CR/LF smuggling rejected");
    }
    let header_block = raw_head
        .strip_suffix("\r\n\r\n")
        .ok_or("unterminated header block rejected")?;
    if header_block.contains("\r\n\r\n") {
        return Err("embedded smuggled header block rejected");
    }
    let mut lines = header_block.split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let mut parts = request_line.split(' ');
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(is_http_token)
        || target.is_empty()
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err("invalid HTTP/1 request line rejected");
    }
    let (mut has_cl, mut has_te, mut host_count) = (false, false, 0usize);
    for line in lines {
        if line.is_empty() { return Err("unexpected empty header line"); }
        if line.starts_with([' ', '\t']) { return Err("obs-fold rejected"); }
        let (name, raw_val) = line.split_once(':').ok_or("malformed header")?;
        if name.is_empty() || !name.bytes().all(is_http_token) {
            return Err("invalid header name (e.g. space before colon)");
        }
        if raw_val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err("control character in header value rejected");
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 || val.is_empty() {
                return Err("duplicate or empty Host header rejected");
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if has_cl
                || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
                || val.parse::<usize>().is_err()
            {
                return Err("duplicate or invalid Content-Length");
            }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if version == "HTTP/1.0" || has_te || !val.eq_ignore_ascii_case("chunked") {
                return Err("TE.TE obfuscation rejected");
            }
            has_te = true;
        }
    }
    if version == "HTTP/1.1" && host_count != 1 {
        return Err("HTTP/1.1 requires exactly one Host header");
    }
    match (has_cl, has_te) {
        (true, true) => Err("CL.TE / TE.CL ambiguity rejected"),
        (false, true) => Ok("chunked"),
        (true, false) => Ok("content-length"),
        (false, false) => Ok("no-body"),
    }
}

fn validate_h2_downgrade(headers: &[(&str, &str)], actual_body_len: usize) -> Result<(), &'static str> {
    let mut declared_cl: Option<usize> = None;
    let mut host_seen = false;
    for &(name, val) in headers {
        if name.is_empty()
            || name.bytes().any(|b| b.is_ascii_uppercase())
            || !name.bytes().all(is_http_token)
        {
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
                if host_seen || val.is_empty() {
                    return Err("H2 duplicate or empty host header rejected");
                }
                host_seen = true;
            }
            "content-length" => {
                if declared_cl.is_some()
                    || val.is_empty()
                    || !val.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err("H2.CL duplicate or invalid Content-Length");
                }
                let parsed = val.parse::<usize>().map_err(|_| "H2.CL overflow")?;
                declared_cl = Some(parsed);
            }
            _ => {}
        }
    }
    if let Some(cl) = declared_cl {
        if cl != actual_body_len {
            return Err("H2.CL length mismatch");
        }
    }
    Ok(())
}

fn main() {
    assert_eq!(validate_http1_framing("POST /pay HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n"), Ok("content-length"));
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nContent-Length: 999999999999999999999999999999\r\n\r\n").is_err());
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n").is_err());
    assert!(validate_http1_framing("POST / HTTP/1.1\r\nTransfer-Encoding:\r\n chunked\r\n\r\n").is_err());
    assert!(validate_http1_framing("GET / HTTP/1.1\r\n\r\n").is_err()); // missing Host
    assert!(validate_http1_framing("GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n").is_err());
    assert!(validate_http1_framing("GET / HTTP/1.1\r\nHost: a\r\nX-Test: bad\x07val\r\n\r\n").is_err());
    assert!(validate_h2_downgrade(&[("content-length", "0")], 19).is_err());
    assert!(validate_h2_downgrade(&[("content-length", "+5")], 5).is_err());
    assert!(validate_h2_downgrade(&[("content-length", "5"), ("content-length", "5")], 5).is_err());
    assert!(validate_h2_downgrade(&[("keep-alive", "timeout=5")], 0).is_err());
    assert!(validate_h2_downgrade(&[("te", "gzip")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "v\r\nTransfer-Encoding: chunked")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "bad\x0bval")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "bad\x7fval")], 0).is_err());
    assert!(validate_h2_downgrade(&[("x-hdr", "ok\tval")], 0).is_ok());
    assert!(validate_h2_downgrade(&[("te", "trailers"), ("content-length", "5")], 5).is_ok());
    println!("RFC 9112/9113 smuggling invariants verified");
}
```

### 3. تسميم وخداع الذاكرة المخبأة (`Web Cache Poisoning & Deception`)

- **`Web Cache Poisoning` (تسميم الكاش):** يخزّن الـ CDN الاستجابة بمفتاح كاش (`Cache Key`) يشمل عادةً `Host + Path` فقط، متجاهلًا مدخلات تؤثر في الاستجابة (**Unkeyed Inputs**):
  1. **الترويسات غير المفهرَسة (`Unkeyed Headers`):** إرسال `X-Forwarded-Host: evil.com` أو `X-Original-URL: /admin` أو `X-Forwarded-Scheme: http`؛ إذا عكس التطبيق `X-Forwarded-Host` داخل `<script src="https://evil.com/app.js">` تُخزَّن الصفحة المسمومة لكل الزوار.
  2. **`Fat GET`:** إرسال طلب `GET /api/data` يحمل جسمًا (`body: "callback=evil"`)؛ الـ CDN يتجاهل جسم `GET` في مفتاح الكاش بينما يقرأه التطبيق ويعكسه!
  3. **`Parameter Cloaking`:** إرسال `/js/app?utm_content=1;callback=evil`؛ الـ CDN يفصل المعاملات بـ `&` فقط فيستبعد `utm_content` بالكامل، بينما يفصل الخادم الخلفي بـ `;` وينفّذ `callback=evil`!
- **`Web Cache Deception` (خداع الكاش):** يرسل المهاجم للضحية رابطًا مثل `https://app.example.com/account/settings/nonexistent.css` (أو `/account/settings;v=1.js`). الخادم يعالج `/account/settings` ويرجع بيانات الضحية، بينما يرى الـ CDN الامتداد `.css` فيُخزّن الرد الخاص في الكاش العام!
- **تدافع الكاش (`Cache Stampede` / Thundering Herd) ومخاطر تخزين ترويسات الجلسات:**
  - **`Cache Stampede`:** عند انتهاء صلاحية مفتاح كاش ساخن، تضرب آلاف الطلبات المتزامنة قاعدة البيانات دفعة واحدة (`Self-Inflicted DoS`). **الدفاع:** دمج الطلبات المتماثلة (**`Singleflight` / Request Coalescing**) بحيث تحسب مهمة واحدة النتيجة وتنتظرها البقية، مع **عشوائية مهلة الصلاحية (`Jittered TTL`)** وتحديث خلفي (**`Stale-While-Revalidate`**).
  - **مخاطر تخزين `Set-Cookie` و`Authorization` و`Cookie`:** إذا خزّن CDN استجابةً تحوي **`Set-Cookie: session=...`** فسيحصل **كل زائر تالٍ** على جلسة الضحية (**استيلاء فوري على الحساب!**). وبالمثل، تخزين ردود تعتمد على `Authorization` أو `Cookie` دون `Cache-Control: private, no-store` يسرّب بيانات المستخدمين عبر الكاش المشترك؛ جرّد `Set-Cookie` دائمًا من المسارات القابلة للتخزين المؤقت.
- **الدفاع المعماري في Rust:** تطبيع مفتاح الكاش بقائمة سماح صارمة للمعاملات، رفض `Fat GET` و`;` في الاستعلام، رفض ترويسات `X-Forwarded-*` غير الموثوقة، رفض الامتدادات الثابتة تحت المسارات الحساسة، وفرض **`Cache-Control: no-store, private`** لكل استجابة مصادَق عليها وترويسة **`Vary`** لكل ترويسة مؤثرة.

```rust
use std::collections::BTreeMap;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> Result<(String, bool), &'static str> {
    let bytes = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(bytes.len()), false, 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1).ok_or("malformed % sequence")?)
                .ok_or("malformed % sequence")?;
            let lo = hex_nibble(*bytes.get(i + 2).ok_or("malformed % sequence")?)
                .ok_or("malformed % sequence")?;
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| "invalid utf-8")?;
    Ok((decoded, changed))
}

fn percent_encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn canonical_cache_key(
    method: &str,
    path: &str,
    query: Option<&str>,
    body_len: usize,
    headers: &[(&str, &str)],
    allowed_params: &[&str],
) -> Result<String, &'static str> {
    let method_upper = method.to_ascii_uppercase();
    if matches!(method_upper.as_str(), "GET" | "HEAD") && body_len > 0 {
        return Err("Fat GET rejected");
    }
    for &(h, _) in headers {
        if matches!(
            h.to_ascii_lowercase().as_str(),
            "forwarded"
                | "x-forwarded-host"
                | "x-forwarded-proto"
                | "x-forwarded-port"
                | "x-original-url"
                | "x-rewrite-url"
                | "x-forwarded-scheme"
                | "x-host"
                | "x-http-method-override"
                | "x-method-override"
        ) {
            return Err("unkeyed poison header rejected");
        }
    }
    if !path.starts_with('/')
        || path.contains(['\\', '#', '?', ';'])
        || path.contains("//")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path.split('/').map(|s| s.split(';').next().unwrap_or("")).any(|s| s == "." || s == "..")
    {
        return Err("unsafe cache path rejected");
    }
    if path.to_ascii_lowercase().contains("%2f") {
        return Err("encoded slash in cache path rejected");
    }
    let (decoded_path, changed) = percent_decode_once(path)?;
    if changed && percent_decode_once(&decoded_path)?.1 {
        return Err("multi-layer percent encoding rejected");
    }
    if !decoded_path.starts_with('/')
        || decoded_path.contains(['\\', '#', '?', ';'])
        || decoded_path.contains("//")
        || decoded_path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || decoded_path.split('/').map(|s| s.split(';').next().unwrap_or("")).any(|s| s == "." || s == "..")
    {
        return Err("unsafe decoded cache path rejected");
    }
    let lower = decoded_path.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    if (lower.starts_with("/account") || trimmed == "/account")
        && (lower.contains(';')
            || trimmed.ends_with(".css")
            || trimmed.ends_with(".js"))
    {
        return Err("Web Cache Deception path confusion rejected");
    }
    let mut kept: BTreeMap<String, String> = BTreeMap::new();
    if let Some(q) = query {
        if q.contains([';', '#']) || q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("Parameter Cloaking ';' or control byte rejected");
        }
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let (k, k_changed) = percent_decode_once(raw_k)?;
            let (v, v_changed) = percent_decode_once(raw_v)?;
            if (k_changed && percent_decode_once(&k)?.1)
                || (v_changed && percent_decode_once(&v)?.1)
            {
                return Err("multi-layer query encoding rejected");
            }
            if k.contains([';', '#'])
                || v.contains([';', '#'])
                || k.bytes().any(|b| b < 0x20 || b == 0x7f)
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err("encoded Parameter Cloaking ';' or control byte rejected");
            }
            if allowed_params.contains(&k.as_str()) && kept.insert(k, v).is_some() {
                return Err("duplicate allowed query parameter (HPP) rejected");
            }
        }
    }
    let qs: Vec<String> = kept
        .into_iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                percent_encode_query_component(&k),
                percent_encode_query_component(&v)
            )
        })
        .collect();
    Ok(if qs.is_empty() { decoded_path } else { format!("{decoded_path}?{}", qs.join("&")) })
}

fn main() {
    assert_eq!(canonical_cache_key("GET", "/docs", Some("utm=1&lang=ar"), 0, &[], &["lang"]), Ok("/docs?lang=ar".into()));
    assert!(canonical_cache_key("GET", "/docs", None, 16, &[], &[]).is_err()); // Fat GET
    assert!(canonical_cache_key("get", "/docs", None, 16, &[], &[]).is_err()); // lowercase Fat GET
    assert!(canonical_cache_key("GET", "/docs/foo\x07bar", None, 0, &[], &[]).is_err());
    assert!(canonical_cache_key("GET", "/static/..;/account/settings/x.css", None, 0, &[], &[]).is_err());
    assert!(canonical_cache_key("GET", "/static/..%3b/account/settings/x.css", None, 0, &[], &[]).is_err());
    assert!(canonical_cache_key("GET", "/docs", None, 0, &[("X-Forwarded-Host", "evil.com")], &[]).is_err());
    assert!(canonical_cache_key("GET", "/docs", Some("utm=1;cb=evil"), 0, &[], &["cb"]).is_err());
    assert!(canonical_cache_key("GET", "/docs", Some("lang=ar&lang=en"), 0, &[], &["lang"]).is_err());
    assert!(canonical_cache_key("GET", "/account/settings/nonexistent.css", None, 0, &[], &[]).is_err());
    assert!(canonical_cache_key("GET", "/account/settings/nonexistent.css%3fv=1", None, 0, &[], &[]).is_err());
    assert!(canonical_cache_key("GET", "/docs%3flang=ar", None, 0, &[], &["lang"]).is_err());
    assert!(canonical_cache_key("GET", "/account/settings%3bv=1.js", None, 0, &[], &[]).is_err());
    assert!(canonical_cache_key("GET", "/%61ccount/settings/x.css", None, 0, &[], &[]).is_err());
    let encoded_delim = canonical_cache_key("GET", "/docs", Some("lang=ar%26page%3d2"), 0, &[], &["lang", "page"]).unwrap();
    let separate_params = canonical_cache_key("GET", "/docs", Some("lang=ar&page=2"), 0, &[], &["lang", "page"]).unwrap();
    assert_eq!(encoded_delim, "/docs?lang=ar%26page%3D2");
    assert_ne!(encoded_delim, separate_params);
    assert!(canonical_cache_key("GET", "/files/a%2Fb", None, 0, &[], &[]).is_err());
    assert!(canonical_cache_key("GET", "/files/a%2fb", None, 0, &[], &[]).is_err());
    println!("Cache key canonicalizer & deception guard verified");
}
```

### 4. شروط السباق (`Race Conditions`: `TOCTOU`, `Limit Overrun`, `Single-Packet Attack`)

- **نموذج الفشل (`TOCTOU` + `Single-Packet Attack`):** قراءة الرصيد (`SELECT balance`)، ثم التحقق في التطبيق (`if balance >= 30`)، ثم الخصم (`UPDATE balance = balance - 30`). في هجوم **الحزمة الواحدة (`Single-Packet Attack` فوق HTTP/2)** يجمع المهاجم 20 طلبًا داخل **حزمة TCP واحدة** بإرسال البايت الأخير من كل تيار معًا، فيلغي تباين زمن الشبكة (`Jitter`) وتدخل الطلبات كلها نافذة الفحص في الميكروثانية نفسها!
- **الدفاع المعماري في Rust + قاعدة البيانات:**
  1. **التحديث الذرّي بـ CAS (`AtomicU64::compare_exchange_weak`)** في الذاكرة المحلية، أو **`UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`** في قاعدة البيانات (عملية ذرّية واحدة بلا نافذة TOCTOU).
  2. **مفاتيح التكافؤ (`Idempotency Keys`) وحدود الإخلاء بالذاكرة (`IdempotentReservationGuard`):** عمود `UNIQUE(tenant_id, idempotency_key)` يمنع الخصم المزدوج عند إعادة المحاولة أو الإرسال المتوازي. **تنبيه معماري حاسم:** حارس الذاكرة المحدود بإخلاء **`FIFO`** (مثل `IdempotentReservationGuard` في المختبر) مناسب للتوضيح المحلي فقط؛ إذ لو تسبّبت ذروة مرور في إخلاء مفتاح قبل انتهاء نافذة إعادة المحاولة (`Retry Window`) فستنجح إعادة الإرسال في خصم الرصيد مرتين! في الإنتاج اربط التكافؤ بقيد **`DB UNIQUE`** (أو `Redis SET NX EX`) بـ **`TTL` أطول صراحةً من نافذة إعادة المحاولة** (مثل 24–72 ساعة).
  3. **تفكيك صياغة `compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)`:** تقارن القيمة الذرّية الحالية بـ `current` وتستبدلها بـ `next` في تعليمة عتاد واحدة (مثل `LOCK CMPXCHG` على x86)؛ إن سبقها خيط آخر تعيد `Err(observed)` فتعيد الحلقة الفحص على القيمة الجديدة دون أي تجاوز للحد!

```rust
use std::sync::{atomic::{AtomicU64, Ordering}, Arc, Barrier};
use std::thread;

fn try_atomic_debit(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
    let mut cur = balance.load(Ordering::Acquire);
    loop {
        let next = cur.checked_sub(amount).ok_or("limit overrun")?;
        match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(next),
            Err(observed) => cur = observed,
        }
    }
}

fn main() {
    let threads = 10;
    let balance = Arc::new(AtomicU64::new(100));
    let barrier = Arc::new(Barrier::new(threads)); // محاكاة Single-Packet Attack متزامن
    let handles: Vec<_> = (0..threads).map(|_| {
        let (bal, bar) = (Arc::clone(&balance), Arc::clone(&barrier));
        thread::spawn(move || { bar.wait(); try_atomic_debit(&bal, 30).is_ok() })
    }).collect();
    let winners = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    assert_eq!(winners, 3); // 3 * 30 = 90 <= 100 فقط، ولا تجاوز أبدًا!
    assert_eq!(balance.load(Ordering::Acquire), 10);
    println!("Barrier CAS burst verified: winners={winners}, remaining=10");
}
```

### 5. حقن ترويسة `Host` (`Host Header Injection`) وإعادة التوجيه المفتوحة (`Open Redirect`)

- **`Host Header Injection` (تسميم رابط إعادة تعيين كلمة المرور):** إذا بنى الخادم رابط الاستعادة من `req.host()` أو `X-Forwarded-Host`، يرسل المهاجم `Host: evil.com` فيصل للضحية بريد رسمي يوجّهه نحو `evil.com`! **الدفاع:** بناء جميع الروابط المطلقة من ثابت إعدادات الخادم **`CANONICAL_BASE_URL`** فقط.
- **`Open Redirect` وتجاوز الشرطة المائلة العكسية المشفّرة (`/%5cevil.com`) وقائمة المنافذ (`Port Allowlist`):**
  - وفق **معيار WHATWG URL Standard**، تُطبّع المتصفحات الشرطة المائلة العكسية `\` إلى `/` داخل مخططات الويب الخاصة (`http`, `https`, `ws`, `wss`). لذلك يُفسَّر `/\evil.com` مباشرةً كـ `//evil.com` (رابط نسبي للبروتوكول يتّجه إلى `https://evil.com`)!
  - **أين يفشل الفحص السطحي `!next.contains('\\')`؟** إذا أرسل المهاجم **`/%5cevil.com`** أو **`/%5Cevil.com`** أو **`/%2f%2fevil.com`** أو الترميز المزدوج **`/%255cevil.com`**، ثم فكّ وكيل عكسي أو إطار عمل الترميز قبل إصدار ترويسة `Location`، ينقلب الرابط إلى `/\evil.com` ثم `//evil.com`!
  - **الدفاع:** للروابط النسبية: فكّ الترميز النسبي `%XX` بشكل تكراري محدود (حتى 4 جولات مع رفض أي `%` مشوّه) ورفض أي طبقة تحوي `\` أو تبدأ بـ `//` أو تحوي أحرف تحكم (`< 0x20` أو `0x7f`) أو مسافة مباشرةً بعد `/`. وللروابط المطلقة المسموحة في **`validate_safe_redirect`**: افرض قائمة بيضاء للمخطط (`https` فقط) والمضيف **والمنفذ أيضًا (`port == 443` افتراضيًا)** حتى لا يُعاد التوجيه إلى خدمة جانبية غير مقصودة على نفس المضيف (مثل `:8443` أو `:8080`).
- **اجتياز المسار من جانب العميل (`Client-Side Path Traversal — CSPT`):** عندما تبني واجهة JS طلبًا مصادَقًا بدمج معامل رابط دون ترميز (`fetch("/api/users/" + id + "/profile")`)، يمرّر المهاجم `id = "../admin/revoke?x="` فيطبّع المتصفح `..` ويرسل طلبًا مصادَقًا إلى `/api/admin/revoke` بنفس الأصل! **الدفاع:** ترميز كل معامل بـ `encodeURIComponent(id)` في العميل + التحقق الصارم من صيغة المعرّف (`UUID`/`u64`) في خادم Rust.
- **تلوّث معاملات `HTTP` (`HPP`) وتلوّث المعاملات من جانب الخادم (`SSPP`):**
  - **`HPP`:** إرسال `?id=1&id=2` فيفحص WAF القيمة الأولى (`1`) بينما يقرأ الخادم الخلفي القيمة الثانية (`2`) أو يدمجهما؛ الحل في Rust هو رفض تكرار المفاتيح الحساسة (كما في `canonical_cache_key` أعلاه).
  - **`SSPP`:** عندما يدمج الخادم مدخل المستخدم نصيًا داخل طلب HTTP داخلي (`http://internal/users?name={user}&role=user`)، يرسل المهاجم `alice%26role=admin%23` فيقرأ الخادم الداخلي `role=admin` ويقطع بقية الاستعلام! **الدفاع:** ابنِ الاستعلامات الداخلية دائمًا عبر مرمِّز مهيكل (`reqwest::RequestBuilder::query(&[("name", user)])` أو `url::form_urlencoded`)، لا `format!` أبدًا.
- **أمن الـ `Webhooks` (توقيع `HMAC` على الجسم الخام + نافذة الطابع الزمني + منع إعادة التشغيل `Nonce`):**
  - **خطأ قاتل:** فك تسلسل JSON ثم إعادة تسلسله قبل حساب `HMAC` (تغيير المسافات أو ترتيب المفاتيح يكسر التوقيع أو يفتح ثغرات تفاوت محلّلات!).
  - **المعيار الصحيح:** احسب `HMAC-SHA256` على **البايتات الخام للطلب (`axum::body::Bytes`)** مسبوقةً بالطابع الزمني (`{timestamp}.{raw_body}`), تحقّق من **حداثة الطابع الزمني** (`|now - ts| <= 300s`)، خزّن **`event_id`/`nonce`** في مخزن بـ `TTL > 300s` لرفض إعادة التشغيل داخل النافذة نفسها، وقارن التوقيع بزمن ثابت (`subtle::ConstantTimeEq`).

```rust
use std::collections::HashSet;

// تحذير: دالة `FNV-1a` هنا تعليمية فقط بصفر تبعيات خارجية — في الإنتاج يجب استخدام
// `HMAC-SHA256` الحقيقي عبر حزمتَي `hmac` و`sha2` (لا دالة تجزئة غير تشفيرية أبدًا).
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let ts_bytes = timestamp.to_be_bytes();
    let len_bytes = (raw_body.len() as u64).to_be_bytes();
    let mut acc: u64 = 0xcbf29ce484222325;
    for part in [secret, &ts_bytes, &len_bytes, raw_body] {
        for &b in part {
            acc ^= b as u64;
            acc = acc.wrapping_mul(0x100000001b3);
        }
    }
    acc
}

fn verify_webhook(
    secret: &[u8],
    now_unix: i64,
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
    provided_sig_hex: &str,
    seen_nonces: &mut HashSet<String>,
) -> Result<(), &'static str> {
    if now_unix.abs_diff(timestamp) > 300 {
        return Err("webhook timestamp outside 5m freshness window");
    }
    let expected = format!("{:016x}", webhook_mac(secret, timestamp, raw_body));
    // تحذير: مقارنة يدوية تعليمية فقط — في الإنتاج استخدم `subtle::ConstantTimeEq`
    // لأن المحسِّن (LLVM) قد يحوّل حلقة XOR/OR اليدوية إلى تفرّع مبكر عبر الأهداف.
    let ct_match = expected.len() == provided_sig_hex.len()
        && expected
            .bytes()
            .zip(provided_sig_hex.bytes())
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            == 0;
    if !ct_match {
        return Err("invalid webhook HMAC over raw body");
    }
    if !seen_nonces.insert(nonce.to_string()) {
        return Err("webhook nonce replay rejected");
    }
    Ok(())
}

fn main() {
    let secret = b"whsec_prod_key";
    let body = br#"{"event":"invoice.paid","amount":500}"#;
    let ts = 1_760_000_000i64;
    let sig = format!("{:016x}", webhook_mac(secret, ts, body));
    let mut seen = HashSet::new();
    assert!(verify_webhook(secret, ts + 20, ts, "evt_1", body, &sig, &mut seen).is_ok());
    assert!(verify_webhook(secret, ts + 25, ts, "evt_1", body, &sig, &mut seen).is_err()); // replay
    assert!(verify_webhook(secret, ts + 400, ts, "evt_2", body, &sig, &mut seen).is_err()); // stale
    let extreme_ts = ts.wrapping_sub(i64::MIN);
    let extreme_sig = format!("{:016x}", webhook_mac(secret, extreme_ts, body));
    assert!(verify_webhook(secret, ts, extreme_ts, "evt_3", body, &extreme_sig, &mut seen).is_err()); // extreme timestamp (no overflow)
    println!("Webhook raw-body HMAC + timestamp + nonce replay guard verified");
}
```

### 6. أمن **`GraphQL`** (التضخيم، المقاطع الدائرية والماسية، الاستكشاف، وتفويض كل محلّل)

> **المرجع التأسيسي القياسي:** يغطي [الدرس 5.1ج: `GraphQL` في Rust وتحصينها الإنتاجي](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) بناء `async-graphql` و`DataLoader` ومصفوفة التحصين القياسية (بما فيها `examples/level-05-web-db/src/graphql_guard.rs`)؛ ويبني هذا القسم عليها من زاوية الاستغلال المتقدم وكبح التضخيم الأسي وتفويض المحلّلات في `examples/level-06-web-security/src/protocol.rs`.

| هجوم `GraphQL` | حمولة الهجوم وآلية الاستغلال | الدفاع المعماري في Rust (`async-graphql` + حارس AST) |
| --- | --- | --- |
| **`Introspection` وتلميحات الحقول (`Field Suggestions`)** | استعلام `__schema` يكشف المخطط؛ وحتى بعد تعطيله، إرسال حقل محرّف (`salry`) يُرجع `Did you mean "salary"?` فيُعيد بناء المخطط! | تعطيل Introspection (`.disable_introspection()`) **وحجب** تلميحات `Did you mean ...` في رسائل خطأ الإنتاج |
| **`Batching` و`Aliasing` (تجاوز Rate Limit)** | مصفوفة JSON من 500 عملية أو 500 اسم مستعار (`a1: verifyOtp(...) a2: verifyOtp(...)`) في طلب HTTP واحد لتخمين `OTP` | فرض `max_batch_size` صارم + `max_aliases` + تطبيق Rate Limiting على مستوى **المحلّلات (`Resolvers`)** لا طلبات HTTP |
| **التداخل العميق والمقاطع الدائرية والماسية ومضاعفات الترقيم** | مقاطع دائرية `fragment A on User { ...B }`، أو **قنبلة مقاطع ماسية لا دائرية (`Acyclic Fragment Bomb`)** تتضاعف إلى $2^{21}-1$ عقدة، أو قنبلة ترقيم بعمق 3 (`users(first: 10000) { posts(first: 10000) { id } }`) | فرض حدود العمق والتكلفة و**سقف العقد الموسَّعة (`max_expanded_nodes`)** بتخزين مؤقت (`memoization`) بزمن خطي $O(V+E)$ مع كشف الدورات + **حساب التكلفة الضربية (`parent_multiplier * list_arg`)** في `validate_graphql_document` |
| **غياب التفويض على مستوى الحقل (`Field-Level Authz`)** | السماح للمستخدم بقراءة `user(id: 5) { name }` فينسى المطور حماية حقل `salary` أو `adminNotes` داخل نفس النوع `User` | تفويض صريح داخل **كل محلّل حقل (`Per-Resolver Guard`)** بمبدأ `Fail-Closed` (لا يكفي تفويض الاستعلام الجذري فقط!) |

```rust
use std::collections::{HashMap, HashSet};

fn validate_fragment_graph<'a>(
    root: &'a str,
    graph: &HashMap<&'a str, Vec<&'a str>>,
    max_expanded_nodes: usize,
) -> Result<usize, &'static str> {
    fn dfs<'a>(
        name: &'a str,
        graph: &HashMap<&'a str, Vec<&'a str>>,
        max_expanded_nodes: usize,
        visiting: &mut HashSet<&'a str>,
        memo: &mut HashMap<&'a str, usize>,
    ) -> Result<usize, &'static str> {
        if let Some(&cached) = memo.get(name) {
            return Ok(cached);
        }
        if !visiting.insert(name) {
            return Err("GraphQL cyclic fragment detected");
        }
        let mut expanded = 1usize;
        if let Some(children) = graph.get(name) {
            for &child in children {
                let child_count = dfs(child, graph, max_expanded_nodes, visiting, memo)?;
                expanded = expanded.saturating_add(child_count);
                if expanded > max_expanded_nodes {
                    visiting.remove(name);
                    return Err("GraphQL acyclic fragment bomb exceeded max_expanded_nodes");
                }
            }
        }
        visiting.remove(name);
        if expanded > max_expanded_nodes {
            return Err("GraphQL acyclic fragment bomb exceeded max_expanded_nodes");
        }
        memo.insert(name, expanded);
        Ok(expanded)
    }

    dfs(root, graph, max_expanded_nodes, &mut HashSet::new(), &mut HashMap::new())
}

fn authorize_field(type_name: &str, field: &str, is_admin: bool, is_owner: bool) -> Result<(), &'static str> {
    match (type_name, field) {
        ("User", "name") => Ok(()),
        ("User", "salary") if is_owner || is_admin => Ok(()),
        ("Admin", "auditLogs") if is_admin => Ok(()),
        _ => Err("GraphQL field authorization denied (fail-closed)"),
    }
}

fn main() {
    let cyclic: HashMap<&str, Vec<&str>> = HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]);
    assert!(validate_fragment_graph("A", &cyclic, 64).is_err());

    // مخطط ماسي صغير ضمن السقف يُقبل (Root + L + Leaf + R + Leaf = 5 عقد موسَّعة)
    let small_diamond: HashMap<&str, Vec<&str>> = HashMap::from([
        ("Root", vec!["L", "R"]),
        ("L", vec!["Leaf"]),
        ("R", vec!["Leaf"]),
        ("Leaf", vec![]),
    ]);
    assert_eq!(validate_fragment_graph("Root", &small_diamond, 64), Ok(5));

    // قنبلة مقاطع ماسية لا دائرية (F0 -> [F1, F1] .. F10 -> [F11, F11]) تتضخم إلى 4095 عقدة وتُرفض بزمن O(V+E)
    let diamond_bomb: HashMap<&str, Vec<&str>> = HashMap::from([
        ("F0", vec!["F1", "F1"]), ("F1", vec!["F2", "F2"]), ("F2", vec!["F3", "F3"]),
        ("F3", vec!["F4", "F4"]), ("F4", vec!["F5", "F5"]), ("F5", vec!["F6", "F6"]),
        ("F6", vec!["F7", "F7"]), ("F7", vec!["F8", "F8"]), ("F8", vec!["F9", "F9"]),
        ("F9", vec!["F10", "F10"]), ("F10", vec!["F11", "F11"]), ("F11", vec![]),
    ]);
    assert!(validate_fragment_graph("F0", &diamond_bomb, 128).is_err());

    assert!(authorize_field("User", "name", false, false).is_ok());
    assert!(authorize_field("User", "salary", false, true).is_ok());
    assert!(authorize_field("User", "salary", false, false).is_err());

    // حساب التكلفة الضربية لقوائم الترقيم: users(first: 10000) { posts(first: 10000) { id } }
    fn graphql_multiplicative_cost(list_limits: &[u64], max_cost: u64) -> Result<u64, &'static str> {
        let mut total = 0u64;
        let mut mult = 1u64;
        for &limit in list_limits {
            mult = mult.saturating_mul(limit.max(1));
            total = total.saturating_add(mult);
            if total > max_cost {
                return Err("GraphQL multiplicative pagination cost exceeded");
            }
        }
        Ok(total)
    }
    assert!(graphql_multiplicative_cost(&[20, 10], 10_000).is_ok());
    assert!(graphql_multiplicative_cost(&[10_000, 10_000], 10_000).is_err());
    println!("GraphQL fragment-bomb guard, multiplicative cost & per-resolver field authz verified");
}
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `127.0.0.1` و`169.254.169.254` كنص (`String`) ضد SSRF؟** لأن تمثيلات IP متعددة (عشري، ثماني، ست عشري، `IPv4-mapped IPv6`، وإعادة توجيه `DNS`). التحويل إلى `std::net::IpAddr` بعد حل DNS وتثبيت `SocketAddr` هو الطريقة الوحيدة التي تقضي على التباين النصي و`DNS Rebinding` معًا.
- **لماذا لا يكفي فحص `!next.contains('\\')` وحده ضد Open Redirect؟** لأن معيار WHATWG URL يحوّل `\` إلى `/` في المتصفح، فإذا مرّ `/%5cevil.com` أو `/%255cevil.com` عبر طبقة تفك الترميز لاحقًا يتحوّل إلى `/\evil.com` ثم `//evil.com`. فك الترميز التكراري الصارم قبل القرار يُغلق هذا التفاوت بين الطبقات.
- **أين يتوقف `AtomicU64` / `Mutex` المحلي في Rust ضد `Race Conditions`؟** الذرّية في الذاكرة تحمي نسخة واحدة فقط من الخادم؛ في النشر الأفقي (عدة حاويات خلف Load Balancer) لا تتشارك الحاويات نفس الذاكرة، ولذلك يجب أن يكون قفل السباق في **قاعدة البيانات** (`UPDATE ... WHERE balance >= $1` أو `FOR UPDATE` + عمود `UNIQUE(idempotency_key)`).

## خطأ شائع

> **الخطأ:** فحص رابط المستخدم عبر `dns_lookup` أولًا ثم تمرير الرابط الأصلي `https://user-host.com` إلى `reqwest::get` (ما يفتح نافذة `DNS Rebinding`!)، أو قبول `/%5cevil.com` في `Open Redirect` دون فك ترميز، أو الاكتفاء بتفويض استعلام `GraphQL` الجذري دون تفويض كل حقل حساس.
> **التصحيح:** استخدم `Resolve-Once + Pinned SocketAddr` مع `Policy::none()`، افحص كل طبقات فك الترميز `%XX` في `safe_relative_redirect`، وطبّق `Fail-Closed` على كل محلّل حقل في `GraphQL`.

## توقّع النتيجة

أي من روابط `next` التالية يقبله حارس `safe_relative_redirect` المحصَّن ضد تجاوزات WHATWG (`/%5cevil.com` والترميز المزدوج) وأيها يرفضه؟

```rust
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict(input: &str) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(bytes.len()), false, 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some((String::from_utf8(out).ok()?, changed))
}

fn safe_relative_redirect(next: &str) -> Option<&str> {
    if !next.starts_with('/')
        || next.starts_with("//")
        || next.bytes().any(|b| b == b'\\' || b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    let mut cur = next.to_string();
    for _ in 0..4 {
        let (decoded, changed) = percent_decode_strict(&cur)?;
        if !changed {
            return Some(next);
        }
        if !decoded.starts_with('/')
            || decoded.starts_with("//")
            || decoded.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f)
            || decoded.as_bytes().get(1).is_some_and(|&b| b == b'/' || b == b'\\' || b <= 0x20)
        {
            return None;
        }
        cur = decoded;
    }
    let (_, still_changing) = percent_decode_strict(&cur)?;
    (!still_changing).then_some(next)
}

fn main() {
    for candidate in [
        "/dashboard",
        "/search?q=rust%20sec",
        "//evil.com",
        "/\\evil.com",
        "/%5cevil.com",
        "/%5Cevil.com",
        "/%2f%2fevil.com",
        "/%255cevil.com",
        "https://evil.com",
    ] {
        println!("{candidate:?} => {:?}", safe_relative_redirect(candidate));
    }
}
```

<details><summary>تحقق من توقعك</summary>

يقبل **`Some("/dashboard")`** و **`Some("/search?q=rust%20sec")`** فقط ويرفض البقية (`None`). السبب: وفق **WHATWG URL Standard** تحوّل المتصفحات `\` إلى `/`، لذلك `/\evil.com`، و`/%5cevil.com` / `/%5Cevil.com` (بعد فك ترميز واحد)، و`/%255cevil.com` (بعد فك ترميز مزدوج)، و`/%2f%2fevil.com` تنقلب جميعها إلى `//evil.com` (إعادة توجيه مفتوحة نحو مضيف المهاجم) عند تمريرها لطبقة تفك الترميز!
</details>

## تحدي

اكتب دالة `check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), &'static str>` ودالة `atomic_withdraw(balance: &mut u64, amount: u64) -> Result<u64, &'static str>` تستخدم `checked_sub` لمنع السحب بأكثر من الرصيد أو الفيضان السالب، واختبرهما في `main`.

<details><summary>الحل المقترح</summary>

```rust
fn check_graphql_limits(
    depth: usize,
    aliases: usize,
    max_depth: usize,
    max_aliases: usize,
) -> Result<(), &'static str> {
    if depth > max_depth {
        return Err("GraphQL query depth exceeded");
    }
    if aliases > max_aliases {
        return Err("GraphQL alias batching limit exceeded");
    }
    Ok(())
}

fn atomic_withdraw(balance: &mut u64, amount: u64) -> Result<u64, &'static str> {
    if amount == 0 {
        return Err("amount must be positive");
    }
    let next = balance.checked_sub(amount).ok_or("insufficient funds")?;
    *balance = next;
    Ok(next)
}

fn main() {
    assert!(check_graphql_limits(6, 5, 8, 10).is_ok());
    assert!(check_graphql_limits(12, 5, 8, 10).is_err());
    assert!(check_graphql_limits(3, 50, 8, 10).is_err());

    let mut bal = 100u64;
    assert_eq!(atomic_withdraw(&mut bal, 60), Ok(40));
    assert!(atomic_withdraw(&mut bal, 60).is_err());
    assert_eq!(bal, 40);
    println!("GraphQL & atomic withdraw guards verified");
}
```

</details>

---

- اهزم **`SSRF` و`DNS Rebinding`** بنمط **Resolve-Once + فحص `IpAddr` (مع `to_ipv4_mapped`) + تثبيت `SocketAddr`** وتعطيل `Redirects` مع تفعيل **IMDSv2** في السحابة.
- اعتمد **`HTTP/2` من الطرف إلى الطرف** وصرامة **RFC 9112/9113** ضد `CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`، وطبّع مفتاح الكاش مع `Cache-Control: no-store, private` و`Vary` ضد **Cache Poisoning/Deception**، وفكّ الترميز التكراري لصدّ **`/%5cevil.com`** في `Open Redirect`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية في DB ومفاتيح `Idempotency`، وحصّن **`GraphQL`** بكشف المقاطع الدائرية وتعطيل Introspection/Field Suggestions وتفويض كل محلّل حقل.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html), [PortSwigger SSRF, Request Smuggling, Cache & Race Conditions Labs](https://portswigger.net/web-security/all-labs), [RFC 9112 — HTTP/1.1 Message Syntax](https://datatracker.ietf.org/doc/html/rfc9112), [RFC 9113 — HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113), [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114), [WHATWG URL Standard](https://url.spec.whatwg.org/), [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution), [`docs.rs/hyper`](https://docs.rs/hyper/), [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md)
