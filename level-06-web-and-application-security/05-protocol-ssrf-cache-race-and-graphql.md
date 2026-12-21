# 6.5 هجمات البروتوكولات والذاكرة المخبأة والتزامن و`GraphQL` (`SSRF`, `Smuggling`, `Cache`, `Race` & `GraphQL`)

تتجاوز أخطر ثغرات الويب الحديثة طبقة التطبيق البسيطة لتستغل **اختلاف التفسير بين طبقات البروتوكول والشبكة والتزامن**: خادم يطلب رابطًا داخليًا (`SSRF` و`DNS Rebinding`)، وكيل عكسي وخادم خلفي يختلفان على حدود طلب HTTP (`Request Smuggling`)، كاش يخلط صفحات المستخدمين (`Cache Poisoning/Deception`)، حزمة واحدة تستنزف رصيدًا مرتين (`Single-Packet Race Condition`)، أو استعلام `GraphQL` متداخل يُسقط الخادم.

**خريطة الدرس:** نبدأ بنموذج Rust يحظر نطاقات IP الداخلية وعناوين IPv4-mapped IPv6 ويطبّق **تثبيت العنوان المحلول (`Pinned SocketAddr`)** لمنع `SSRF` و`DNS Rebinding`، بالإضافة لمحاكاة `Idempotency Key` ضد سباقات `TOCTOU`، ثم نفصّل **كل فئة هجوم ودفاعها المعماري**: `SSRF` (IMDSv1/v2، تجاوزات IP، DNS Rebinding)، `HTTP Request Smuggling` (`CL.TE`/`TE.CL`/`H2.CL`/`H2.TE` وصرامة `hyper`)، `Web Cache Poisoning/Deception`، `Race Conditions`، `Host Header Injection & Open Redirect`، وأمن **`GraphQL`**.

> **تطبيق ومختبر عملي مرافق:** راجع التنفيذ المرجعي لحارس `SSRF` و`Open Redirect` وميزانية `GraphQL` وحارس التزامن المتكافئ في [`src/protocol.rs`](../examples/level-06-web-security/src/protocol.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرينين 3 و5 (`is_safe_ssrf_ip` و`validate_safe_redirect`) في [`ex-06-web-security`](../exercises/ex-06-web-security/src/lib.rs) عبر:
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
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;   // fe80::/10
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;   // fec0::/10
            let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0]; // ::/96
            let is_nat64_well_known = segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]; // 64:ff9b::/96
            let is_nat64_local = segs[0..3] == [0x0064, 0xff9b, 0x0001]; // 64:ff9b:1::/48
            let is_6to4 = segs[0] == 0x2002;                    // 2002::/16
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000; // 2001::/32
            let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
            let is_discard = segs[0..4] == [0x0100, 0, 0, 0];   // 100::/64
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local
                || is_site_local
                || is_ipv4_compat
                || is_nat64_well_known
                || is_nat64_local
                || is_6to4
                || is_teredo
                || is_documentation
                || is_discard)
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

### 2. تهريب طلبات `HTTP` (`HTTP Request Smuggling`) وصرامة `hyper`

تحدث الثغرة عندما يختلف الوكيل العكسي (Front-End مثل CDN/LB) عن الخادم الخلفي (Back-End) في تحديد نهاية الطلب الأول وبداية الثاني عبر اتصال `Keep-Alive` مشترك، فيُسمّم المهاجم طلب المستخدم التالي أو يتجاوز قيود الوصول:

| النمط | سبب الاختلاف بين Front-End و Back-End | كيف تحمي `hyper` (Rust) خدماتك؟ |
| --- | --- | --- |
| **`CL.TE`** | الوكيل يعتمد `Content-Length`، بينما الخلفي يعتمد `Transfer-Encoding: chunked` | `hyper` تطبّق **RFC 9112/9113** بصرامة: ترفض تلقائيًا الطلبات الغامضة التي تجمع `Content-Length` مع `Transfer-Encoding` أو تحوي ترويسات `Content-Length` مكررة مختلفة |
| **`TE.CL`** | الوكيل يعتمد `Transfer-Encoding` والخلفي يعتمد `Content-Length` | ترفض `hyper` الترويسات المشوّهة (`Transfer-Encoding: xchunked` أو مسافات قبل `:`) |
| **`H2.CL` / `H2.TE`** | الوكيل يستقبل `HTTP/2` ويُخفضه (`Downgrade`) إلى `HTTP/1.1` نحو الخلفي حاقنًا `CL` أو `TE` مزوَّرين (أو `\r\n` في أسماء/قيم الترويسات) | تفعيل **`HTTP/2` من الطرف إلى الطرف (End-to-End HTTP/2)** بين الوكيل وخادم `Axum`/`hyper` يلغي التخفيض (`Downgrade`) من الجذر! |

### 3. تسميم وخداع الذاكرة المخبأة (`Web Cache Poisoning & Deception`)

- **`Web Cache Poisoning` (تسميم الكاش):** يُخزّن الـ CDN الاستجابة باستخدام مفتاح كاش (`Cache Key`) يشمل عادةً `Host + Path` فقط، متجاهلًا ترويسات غير مفهرَسة (**Unkeyed Headers**) مثل `X-Forwarded-Host` أو `X-Original-URL`. إذا عكس التطبيق `X-Forwarded-Host: evil.com` داخل `<script src="https://evil.com/app.js">`، يُخزَّن الرد المسموم في الكاش ويُقدَّم لجميع الزوار!
  - **الدفاع:** لا تثق بأي ترويسة `X-Forwarded-*` إلا من الوكيل العكسي الموثوق، ولا تعكس ترويسات غير مفهرَسة في جسم الاستجابة، واضبط ترويسة `Vary` بدقة.
- **`Web Cache Deception` (خداع الكاش):** يرسل المهاجم للضحية رابطًا مثل `https://app.example.com/account/profile/nonexistent.css`. خادم التطبيق يتجاهل اللاحقة أو يعالج `/account/profile` ويرجع بيانات الضحية الخاصة، بينما يرى الـ CDN الامتداد `.css` فيُخزّن صفحة الضحية في الكاش العام ليقرأها المهاجم!
  - **الدفاع:** إرجاع **`Cache-Control: no-store, private`** في جميع الاستجابات المصادَق عليها، ورفض المسارات غير المطابقة حرفيًا (`404` بدل استغلال `Path Mapping` الرخو).

### 4. شروط السباق (`Race Conditions`: `TOCTOU`, `Limit Overrun`, `Single-Packet Attack`)

- **`TOCTOU` (Time-of-Check to Time-of-Use) و`Limit Overrun`:** قراءة الرصيد (`SELECT balance`)، ثم التحقق في التطبيق (`if balance >= 100`)، ثم الخصم (`UPDATE balance = balance - 100`). إذا وصلت 10 طلبات في اللحظة نفسها، تقرأ جميعها نفس الرصيد وتنجح جميعها!
- **هجوم الحزمة الواحدة (`Single-Packet Attack` فوق HTTP/2):** يجمع المهاجم 20 طلب `HTTP/2` داخل **حزمة TCP واحدة** (بإرسال البايت الأخير من كل تيار معًا)، فتلغي فوارق زمن الشبكة (`Jitter`) وتصل الطلبات للخادم في نفس الميكروثانية!
- **الدفاع المعماري:**
  1. **التحديث الذرّي في قاعدة البيانات:** `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance` (يُنفَّذ كعملية ذرّية واحدة لا تقبل السباق).
  2. **قفل الصف داخل المعاملة:** `SELECT ... FOR UPDATE` مع مستوى عزل `SERIALIZABLE` أو `REPEATABLE READ`.
  3. **مفاتيح التكافؤ (`Idempotency Keys`):** عمود `UNIQUE(idempotency_key)` يضمن تنفيذ العملية المالية مرة واحدة فقط حتى مع الإرسال المتوازي.

### 5. حقن ترويسة `Host` (`Host Header Injection`) وإعادة التوجيه المفتوحة (`Open Redirect`)

- **`Host Header Injection` (تسميم رابط إعادة تعيين كلمة المرور):** إذا بنى الخادم رابط الاستعادة هكذا: `format!("https://{}/reset?token={}", req.host(), token)`، يرسل المهاجم `Host: evil.com` (أو `X-Forwarded-Host: evil.com`)، فيصل للضحية بريد رسمي يحمل رابطًا نحو `evil.com` يسرق رمز الاستعادة فور النقر عليه!
  - **الدفاع:** بناء جميع الروابط المطلقة من ثابت إعدادات الخادم **`CANONICAL_BASE_URL`** فقط، وعدم قراءة `Host` لبناء الروابط أبدًا.
- **`Open Redirect`:** `/login?next=https://evil.com` أو `/login?next=//evil.com` (رابط نسبي للبروتوكول!).
  - **الدفاع:** السماح بالمسارات الداخلية النسبية فقط: يبدأ بـ `/` **ولا** يبدأ بـ `//` ولا يحوي `\` أو `@`.

### 6. أمن **`GraphQL`** (الاستكشاف، التجميع، الأسماء المستعارة، العمق والتعقيد)

| هجوم `GraphQL` | كيف يحدث؟ | الدفاع في Rust (مثل `async-graphql`) |
| --- | --- | --- |
| **`Introspection` المكشوف** | استعلام `__schema` يكشف كل الأنواع والحقول الإدارية المخفية | تعطيل Introspection في الإنتاج (`Schema::build(...).disable_introspection()`) |
| **`Batching` و`Aliasing` (تجاوز Rate Limit)** | إرسال مصفوفة من 500 طلب أو 500 اسم مستعار (`a1: verifyOtp(code:"0001") a2: verifyOtp(code:"0002") ...`) في **طلب HTTP واحد** لتخمين OTP! | تعطيل/تقييد `Batching`، وتطبيق Rate Limiting على مستوى **المحلّلات (`Resolvers`)** لا طلبات HTTP فقط |
| **`Depth & Complexity DoS`** | استعلام متداخل دائريًا (`user { friends { friends { friends { ... } } } }`) يستهلك CPU والذاكرة أسيًا | ضبط حدود صارمة: `.limit_depth(8).limit_complexity(200).limit_directives(10)` + سقف حجم الاستعلام |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي منع `127.0.0.1` و`169.254.169.254` كنص (`String`) ضد SSRF؟** لأن تمثيلات IP متعددة (عشري، ثماني، ست عشري، `IPv4-mapped IPv6`، وإعادة توجيه `DNS`). التحويل إلى `std::net::IpAddr` بعد حل DNS وتثبيت `SocketAddr` هو الطريقة الوحيدة التي تقضي على التباين النصي و`DNS Rebinding` معًا.
- **أين يتوقف `Mutex` المحلي في Rust ضد `Race Conditions`؟** `Mutex` في الذاكرة يحمي نسخة واحدة فقط من الخادم؛ في النشر الأفقي (عدة حاويات خلف Load Balancer) لا تتشارك الحاويات نفس الـ `Mutex`، ولذلك يجب أن يكون قفل السباق في **قاعدة البيانات** (`UPDATE ... WHERE balance >= $1` أو `FOR UPDATE` أو قفل موزع).

## خطأ شائع

> **الخطأ:** فحص رابط المستخدم عبر `dns_lookup` أولًا ثم تمرير الرابط الأصلي `https://user-host.com` إلى `reqwest::get` (ما يفتح نافذة `DNS Rebinding` في المرة الثانية!)، أو استخدام `Host` من الطلب لبناء روابط البريد الإلكتروني.
> **التصحيح:** استخدم `Resolve-Once + Pinned SocketAddr` مع `Policy::none()` لإعادة التوجيه، وابنِ جميع روابط الاستعادة من `BASE_URL` الثابت في إعدادات الخادم.

## توقّع النتيجة

أي من روابط `next` التالية يقبله حارس `Open Redirect` الصارم وأيها يرفضه؟

```rust
fn safe_relative_redirect(next: &str) -> Option<&str> {
    // مسار داخلي فقط: يبدأ بـ / واحدة، ليس //، ولا يحوي \ أو أحرف تحكم
    if next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains('\\')
        && !next.bytes().any(|b| b < 0x20)
    {
        Some(next)
    } else {
        None
    }
}

fn main() {
    for candidate in ["/dashboard", "//evil.com", "/\\evil.com", "https://evil.com"] {
        println!("{candidate:?} => {:?}", safe_relative_redirect(candidate));
    }
}
```

<details><summary>تحقق من توقعك</summary>

يقبل **`Some("/dashboard")`** فقط ويرفض البقية (`None`). لاحظ خطورة `//evil.com` (يُفسّره المتصفح كـ `https://evil.com`) و`/\evil.com` (تحوّل بعض المتصفحات `\` إلى `/` فتجعله `//evil.com`)!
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
- اعتمد **`HTTP/2` من الطرف إلى الطرف** وصرامة `hyper` لـ RFC 9112/9113 ضد **Request Smuggling**، وفرض `Cache-Control: no-store, private` ضد **Web Cache Deception**، وثابت `BASE_URL` ضد **Host Header Injection**.
- أغلق **شروط السباق (`Single-Packet Attack`)** بالتحديثات الذرّية في قاعدة البيانات ومفاتيح `Idempotency`، وحصّن **`GraphQL`** بتعطيل Introspection وفرض حدود العمق والتعقيد والأسماء المستعارة.

**المصادر:** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html), [PortSwigger SSRF, Request Smuggling, Cache & Race Conditions Labs](https://portswigger.net/web-security/all-labs), [RFC 9112 — HTTP/1.1 Message Syntax](https://datatracker.ietf.org/doc/html/rfc9112), [`docs.rs/hyper`](https://docs.rs/hyper/), [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات](04-injection-xss-file-upload-and-parsing.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md)
