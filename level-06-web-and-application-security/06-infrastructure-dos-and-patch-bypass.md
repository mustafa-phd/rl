# 6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)

حتى لو خلا كود التطبيق من ثغرات الحقن، يمكن إسقاط المنظومة عبر **سجل `DNS` معلّق (`Subdomain Takeover`)** أو غياب قيود **`DNS CAA`**، أو **طلب واحد غير مصادَق عليه يُطلق `panic!` أو `Zip Bomb`**، أو **ترقيع مسار سطحي يُكسر بـ `/health/.%2e/metrics` (`Patch Bypass`)**.

**خريطة الدرس:** مختبر هجوم ودفاع تجاوز الترقيع (`Patch Bypass`) في `Axum` ← `Subdomain Takeover` و`DNS CAA` (`RFC 8659`) و`IIS Tilde` ← هجمات التوافر (`Panics`/`HashDoS`/`Zip Bombs`/`Slowloris`/`HTTP/2`) ← مثال عملي: محلّل `TLV` وحارس `Zip Bomb` وتصنيف المسار وطيّ Fullwidth و`CAA` وطبقات `tower_http` ← ملحق التحصين المتقدّم للإنتاج (`Nginx`/`Envoy`، الاتصالات طويلة العمر، `K8s`، و`Core Dumps`).

- **التطبيق المرجعي المرافق:** راجع ضوابط البروتوكول والترميز بلا `panic!` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و[`src/protocol/encoding.rs`](../examples/level-06-web-security/src/protocol/encoding.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمارين 5–8 (`parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، و`detect_dangling_cname`) في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## مختبر الهجوم أولًا: كسر ترقيع مسار سطحي (`Patch Bypass`) وإغلاقه في `Axum` (4 خطوات)

### الخطوة 1: الخادم المُصاب — يحظر `..` الخام فقط ويسمح بـ `/health/.%2e/metrics`

لنشغّل أولًا خادم **`Axum`** مُصابًا يحاول حماية المسارات الداخلية عبر حظر `".."` النصية فقط والسماح بأي مسار يبدأ بـ `"/health"` — وهو بالضبط نمط الترقيع السطحي الذي يُكسر بـ `%2e`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

async fn vuln_gate(h: HeaderMap) -> Result<String, StatusCode> {
    let raw = h.get("x-route-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    if raw.contains("..") {
        return Err(StatusCode::BAD_REQUEST);
    }
    raw.starts_with("/health").then(|| format!("routed: {raw}")).ok_or(StatusCode::FORBIDDEN)
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/gate", get(vuln_gate));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2: تنفيذ الهجوم (`curl`) — تجاوز الترقيع عبر `.%2e` ينجح بـ `200 OK`

يرسل المهاجم نقطة مشفّرة (`%2e`) بدل الثانية، فتجتاز فحص `contains("..")` وتمرّ ببداية `/health` ليصل الطلب المطبَّع لاحقًا إلى `/metrics`:

```bash
curl -i -H "X-Route-Path: /health/.%2e/metrics" http://127.0.0.1:3000/gate
# HTTP/1.1 200 OK
# routed: /health/.%2e/metrics
```

### الخطوة 3: الشرح المعماري والإصلاح الجذري في `Axum`

لماذا سقط الترقيع؟ لأن حظر `..` أو `%2e%2e` يتجاهل الترميز الجزئي المختلط (`.%2e`)، كما أن الفحص بالبادئة `starts_with("/health")` يسمح بعبور لاحق بعد فك الترميز في الوكيل الخلفي. في الإصلاح التالي نطبّع إلى أحرف صغيرة، ونحظر `%2e` و`..` و`%2f` بفشل مغلق (`400 Bad Request`)، ونشترط مطابقة تامة لـ `"/health"`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

async fn safe_gate(h: HeaderMap) -> Result<&'static str, StatusCode> {
    let raw = h.get("x-route-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    let low = raw.to_ascii_lowercase();
    if low.contains("%2e") || low.contains("..") || low.contains("%2f") {
        return Err(StatusCode::BAD_REQUEST);
    }
    if low == "/health" { Ok("healthy") } else { Err(StatusCode::FORBIDDEN) }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/gate", get(safe_gate));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4: إعادة الهجوم نفسه (`curl`) — الآن يُرفَض بـ `400 Bad Request`

عند إرسال **نفس طلب الهجوم بالضبط** ضد الخادم المحصَّن يُرفَض فورًا، بينما يمرّ مسار فحص الصحة السليم:

```bash
# 1) نفس محاولة تجاوز الترقيع (/health/.%2e/metrics) تُرفَض الآن:
curl -i -H "X-Route-Path: /health/.%2e/metrics" http://127.0.0.1:3000/gate
# HTTP/1.1 400 Bad Request

# 2) مسار فحص الصحة السليم يمرّ:
curl -i -H "X-Route-Path: /health" http://127.0.0.1:3000/gate
# HTTP/1.1 200 OK
# healthy
```

رأينا كيف انكسر ترقيع `contains("..")` السطحي ثم أُغلق بفشل مغلق؛ الآن لنفصّل كل تهديد في البنية التحتية وتوافر الخدمة وتجاوز الترقيعات في قسم مستقل.

---

## 1. الاستيلاء على النطاقات الفرعية (`Subdomain Takeover`) و`IIS Tilde`

- **`Subdomain Takeover`:** تُنشئ المؤسسة سجل `DNS` مثل `docs.example.com CNAME old-bucket.s3-website.amazonaws.com`. عند حذف المورد السحابي دون حذف السجل يصبح **معلّقًا (`Dangling CNAME`)**، فيسجّل المهاجم الاسم المحذوف ويستضيف محتواه تحت نطاقك بشهادة `TLS` شرعية، ما يتيح **`Subdomain Cookie Tossing`** وتجاوز `CORS`/`CSP`/`OAuth`. **الدفاع:** حذف سجل `DNS` قبل المورد السحابي في `Terraform`/`OpenTofu` واستخدام بادئة `__Host-` للكوكيز الحساسة.
- **تعداد `IIS Tilde ~1`:** في خوادم `IIS` القديمة، يولّد نظام الملفات أسماءً قصيرة بتوافق `8.3` (`BACKUP~1.ZIP`)؛ **الدفاع:** تعطيل `8.3` ورفض `~` عند الوكيل العكسي أو تشغيل خوادم Rust (`Axum`/`hyper`) على Linux.

---

## 2. تقييد جهات إصدار الشهادات بسجلات `DNS CAA` (`RFC 8659`)

يتيح سجل **`CAA` (Certification Authority Authorization)** وفق **[`RFC 8659`](https://www.rfc-editor.org/rfc/rfc8659)** لمالك النطاق حصر جهات إصدار شهادات `TLS` المخوّلة:

- **الوسوم القياسية الثلاثة:** `issue` للشهادات العادية (`letsencrypt.org; validationmethods=dns-01`)، و `issuewild` للشهادات الشاملة (`*.example.com` وفق §4.3)، و `iodef` لعنوان الإبلاغ عن المخالفات.
- **السماح الافتراضي والمنع الصريح (`issue ";"`):** غياب أي سجل `issue` (أو وجود `iodef` فقط) يعني السماح الافتراضي؛ بينما `issue ";"` يفرض **منعًا صريحًا لجميع الجهات**.
- **بتّ الأهمية الحرجة (`flags & 0x80 != 0` — `RFC 8659 §4.1.1`):** إذا كان البتّ الأعلى مضبوطًا على **وسم غير معروف**، يجب على جهة الإصدار الرفض المغلق فورًا (`Fail-Closed`)؛ أما إذا كان `0` فيُتجاهل الوسم غير المعروف بأمان.

---

## 3. هجمات حجب الخدمة وانهيار واجهات الـ API (`DoS`)

| متجه `DoS` | كيف يُسقط الخدمة؟ | الدفاع المعماري في Rust |
| --- | --- | --- |
| **الانهيار على مدخلات الشبكة (`Panics`)** | `unwrap()`, `expect()`, أو الفهرسة المباشرة `s[i]` على إطار مبتور | حظر `unwrap_used`/`indexing_slicing` بـ Clippy واستخدام `.get()` و`split_at_checked` |
| **`HashDoS`** | مفاتيح مصمَّمة للتصادم ترفع كلفة جدول التجزئة إلى `O(n²)` | `std::collections::HashMap` يستخدم **`SipHash-1-3`** ببذرة عشوائية (لا تستخدم `FxHashMap`) |
| **قنابل فك الضغط (`Zip Bombs`)** | ملف `gzip` بحجم `10 KiB` يتمدد إلى `10 GiB` فيسقط بـ `OOMKilled` | `Read::take(MAX)` + تتبّع الحجم ونسبة التضخّم + `RequestBodyLimitLayer` |
| **التخصيص غير المحدود (`Unbounded Alloc`)** | `Vec::with_capacity(user_len)` حيث `user_len = u32::MAX` يسبب `OOM` | فرض سقف `user_len.min(MAX_CAP)` قبل `with_capacity` |
| **`Slowloris` / `Slow Read`** | إرسال بايت كل 10 ثوانٍ لإشغال جميع المقابس | `http1_header_read_timeout` في `hyper` + `TimeoutLayer` + `ConcurrencyLimitLayer` |
| **`HTTP/2 Rapid Reset` / `CONTINUATION`** | فتح تيار `HEADERS` ثم `RST_STREAM` (`CVE-2023-44487`) أو سيل `CONTINUATION` | تحديث `h2`/`hyper` وتفعيل حدود `max_pending_accept_reset_streams` و`max_header_list_size` |

---

## 4. لماذا تفشل الترقيعات السطحية (`Patch Bypass`)؟

| أسلوب تجاوز الترقيع | مثال على الترقيع الساذج وكيف يُكسر | الإصلاح الجذري المعماري |
| --- | --- | --- |
| **الترميز المزدوج والجزئي** | حظر `../` أو `%2e%2e` بينما يمرّ `/health/.%2e/metrics` أو `%252e%252e` | فك الترميز مرة واحدة ورفض `%2e` وأي ترميز متعدد الطبقات ومقاطع `..` بفشل مغلق |
| **تطبيع `Unicode` (`NFKC`)** | حظر `metrics` نصيًا فيمرّ `/ｍｅｔｒｉｃｓ` (`Fullwidth`) ثم يُطبّع لاحقًا | تطبيق `NFKC` (عبر `unicode-normalization`) **قبل** فحص السياسة لا بعدها |
| **معاملات المسار (`;`) وتباين الحالة** | حظر `/admin` بـ Regex في الوكيل فيمرّ `/admin;x=1` أو `/Admin` | تنفيذ التفويض داخل Rust بعد التطبيع الموحّد (`Deny-by-Default`) |
| **نقاط النهاية البديلة** | إصلاح `IDOR` في `/api/v2/` ونسيان `/api/v1/` أو `GraphQL` | فرض التفويض في طبقة النطاق المشتركة + اختبار تراجع أمني لكل مسار |

---

## مثال عملي: بناء حراس التوافر وتطبيع المسار و`DNS CAA` خطوة بخطوة

### 1. محلّل إطارات `TLV` بلا `panic!` (`split_at_checked` و`.get(..)`)

في واجهات الشبكة غير الموثوقة، يكفي إطار مبتور واحد لإطلاق `panic!` عند فهرسة `frame[..4]`. استبدال الفهرسة المباشرة بـ `split_at_checked` و`.get(..)` يحوّل الإطار التالف إلى `Err` رخيص:

```rust
#[derive(Debug, PartialEq, Eq)]
struct TlvRecord<'a> { tag: u8, flags: u8, value: &'a [u8] }

fn parse_tlv_record(frame: &[u8], max_value: usize) -> Result<TlvRecord<'_>, &'static str> {
    let (hdr, rest) = frame.split_at_checked(4).ok_or("truncated TLV header")?;
    let value_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if value_len > max_value {
        return Err("TLV value exceeds ceiling");
    }
    let value = rest.get(..value_len).ok_or("TLV length exceeds frame")?;
    Ok(TlvRecord { tag: hdr[0], flags: hdr[1], value })
}

assert!(parse_tlv_record(&[0x10, 0x01], 64).is_err());
assert!(parse_tlv_record(&[0x10, 0x01, 0, 200, 9], 64).is_err());
let rec = parse_tlv_record(&[0x2A, 0x03, 0, 2, b'O', b'K'], 64).unwrap();
assert_eq!((rec.tag, rec.flags, rec.value), (0x2A, 0x03, b"OK".as_slice()));
println!("Zero-panic TLV parser verified");
// Zero-panic TLV parser verified
```

### 2. متتبّع حصة التضخّم المتدفق ضد `Zip Bomb` (`StreamingInflationGuard`)

لفحص تدفق مضغوط على دفعات دون استنفاد الذاكرة، يجمع `StreamingInflationGuard` الحجم التراكمي بـ `saturating_add` ويفرض سقفين معًا (البايتات ونسبة التضخّم) دون تعديل الحالة عند الرفض:

```rust
#[derive(Debug, PartialEq, Eq)]
enum InflationError { ByteCeilingExceeded, RatioCeilingExceeded }

struct StreamingInflationGuard {
    max_bytes: u64,
    max_ratio: u64,
    compressed: u64,
    expanded: u64,
}

impl StreamingInflationGuard {
    fn record_chunk(&mut self, comp: u64, exp: u64) -> Result<(), InflationError> {
        let next_exp = self.expanded.saturating_add(exp);
        if next_exp > self.max_bytes {
            return Err(InflationError::ByteCeilingExceeded);
        }
        let next_comp = self.compressed.saturating_add(comp);
        if next_exp > next_comp.max(1).saturating_mul(self.max_ratio) {
            return Err(InflationError::RatioCeilingExceeded);
        }
        (self.compressed, self.expanded) = (next_comp, next_exp);
        Ok(())
    }
}

let mut g = StreamingInflationGuard {
    max_bytes: 16_384, max_ratio: 20, compressed: 0, expanded: 0,
};
assert!(g.record_chunk(512, 4_096).is_ok());
assert_eq!(g.record_chunk(16, 10_000), Err(InflationError::RatioCeilingExceeded));
assert_eq!(g.record_chunk(2_048, 20_000), Err(InflationError::ByteCeilingExceeded));
println!("StreamingInflationGuard Zip-Bomb limits verified");
// StreamingInflationGuard Zip-Bomb limits verified
```

### 3. طيّ محارف `Fullwidth ASCII` (`fold_fullwidth_ascii`) قبل تصنيف المسار

بانتهاء حراس `TLV` و`Zip Bomb` ننتقل من صدّ استنزاف الموارد إلى إغلاق **تجاوز الترقيعات (`Patch Bypass`)** في مسارات `HTTP`.

في الإنتاج نستخدم `unicode_normalization::UnicodeNormalization::nfkc` لتطبيع جميع محارف `Unicode` (`NFKC`) قبل الفحص حتى لا يمرّ `/ｍｅｔｒｉｃｓ` عبر قواعد التوجيه.

وللتوضيح بـ `std` فقط، تطوي دالة **`fold_fullwidth_ascii`** نطاق **Fullwidth ASCII** (`U+FF01..=U+FF5E`) إلى ASCII المقابل وترفض أي حرف تحكم أو غير ASCII:

```rust
fn fold_fullwidth_ascii(raw: &str) -> Result<String, &'static str> {
    raw.chars()
        .map(|c| match c {
            '\u{FF01}'..='\u{FF5E}' => Ok(char::from((c as u32 - 0xFEE0) as u8)),
            c if c.is_ascii() && (c as u8) >= 0x20 && (c as u8) != 0x7f => Ok(c),
            _ => Err("control or non-ASCII confusable rejected"),
        })
        .collect()
}

assert_eq!(fold_fullwidth_ascii("/ｍｅｔｒｉｃｓ"), Ok("/metrics".into()));
assert!(fold_fullwidth_ascii("/ok\r\n").is_err());
println!("Fullwidth ASCII folder verified");
// Fullwidth ASCII folder verified
```

### 4. تصنيف المسار بفشل مغلق وحظر `%2e` ضد `/health/.%2e/metrics`

بعد طيّ المحارف، تُحوّل `classify_route` المسار إلى أحرف صغيرة وترفض جميع الفواصل والعبور المرمَّزة — **بما فيها `%2e` المفردة** لإغلاق التجاوز المختلط `/health/.%2e/metrics` الذي يتخطى فحص `%2e%2e` وحده — كما ترفض أي مقطع `..` بـ `RejectReason::TraversalSegment` بدل حذفه صمتًا بـ `pop()`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RejectReason { TraversalSegment, EncodedDelimiter }
#[derive(Debug, PartialEq, Eq)]
enum RouteDecision { Public, Internal, Rejected(RejectReason) }

fn classify_route(norm_path: &str) -> RouteDecision {
    let lower = norm_path.to_ascii_lowercase();
    let blocked = ["%25", "%00", "%3f", "%2e", "%2f", "%5c", "%3b"];
    if blocked.iter().any(|pat| lower.contains(pat)) {
        return RouteDecision::Rejected(RejectReason::EncodedDelimiter);
    }
    let mut segs = Vec::new();
    for part in lower.split(['/', '\\']) {
        match part.split(';').next().unwrap_or("") {
            "" | "." => {}
            ".." => return RouteDecision::Rejected(RejectReason::TraversalSegment),
            clean => segs.push(clean),
        }
    }
    if segs.first().is_some_and(|&s| s == "metrics" || s == "debug") {
        RouteDecision::Internal
    } else {
        RouteDecision::Public
    }
}

assert_eq!(
    classify_route("/health/../metrics"),
    RouteDecision::Rejected(RejectReason::TraversalSegment)
);
assert_eq!(
    classify_route("/health/.%2e/metrics"),
    RouteDecision::Rejected(RejectReason::EncodedDelimiter)
);
assert_eq!(
    classify_route("/metrics%3Ffoo=1"),
    RouteDecision::Rejected(RejectReason::EncodedDelimiter)
);
assert_eq!(classify_route("/metrics;raw=1"), RouteDecision::Internal);
println!("Fail-closed traversal & %2e RouteDecision verified");
// Fail-closed traversal & %2e RouteDecision verified
```

### 5. فحص بتّ الأهمية الحرجة في سجلات `DNS CAA` (`RFC 8659 §4.1.1`)

بعد تحصين مسارات التطبيق نفسه، نعود إلى طبقة البنية التحتية للتحقق من سياسة إصدار شهادات `TLS` عبر سجلات `DNS CAA`.

يحمل كل سجل `CaaRecord` بايت أعلام `flags: u8` ووسمًا (`tag`) وقيمةً (`value`) تحدد جهة الإصدار المخوّلة.

إذا كان الوسم غير معروف وكان بتّ `0x80` مضبوطًا (`flags & 0x80 != 0`)، يجب على جهة الإصدار إغلاق الإصدار فورًا بفشل مغلق:

```rust
struct CaaRecord<'a> { flags: u8, tag: &'a str, value: &'a str }

fn has_critical_unknown_tag(records: &[CaaRecord<'_>]) -> bool {
    records.iter().any(|r| {
        let known = r.tag.eq_ignore_ascii_case("issue")
            || r.tag.eq_ignore_ascii_case("issuewild")
            || r.tag.eq_ignore_ascii_case("iodef");
        !known && (r.flags & 0x80 != 0)
    })
}

let safe = [CaaRecord { flags: 0x00, tag: "futureext", value: "hint=1" }];
let critical = [CaaRecord { flags: 0x80, tag: "futureext", value: "strict=1" }];
assert_eq!(safe[0].value, "hint=1");
assert!(!has_critical_unknown_tag(&safe));
assert!(has_critical_unknown_tag(&critical));
println!("RFC 8659 CAA critical-flag check verified");
// RFC 8659 CAA critical-flag check verified
```

### 6. طبقات حماية التوافر في `Axum` / `tower_http` مع `HandleErrorLayer`

في `Axum 0.8`، يشترط `Router::layer(...)` خطأً من نوع `Infallible`؛ وعند دمج طبقات `tower` القابلة للفشل (أو تغليف `ConcurrencyLimitLayer` ضمن سلسلة موحّدة الأخطاء بـ `BoxError`) نُغلّفها بـ **`HandleErrorLayer`** لتحويل أي خطأ طبقة إلى `503 Service Unavailable` حتى يترجم الكود مباشرةً كما يراه القارئ:

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tower_http = "0.6"]
use axum::{error_handling::HandleErrorLayer, http::StatusCode, routing::post, Router};
use std::time::Duration;
use tower::{limit::ConcurrencyLimitLayer, BoxError, ServiceBuilder};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

fn hardened_router() -> Router {
    Router::new()
        .route("/api/upload", post(|| async { "ok" }))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(|_: BoxError| async {
                    StatusCode::SERVICE_UNAVAILABLE
                }))
                .map_err(BoxError::from)
                .layer(RequestBodyLimitLayer::new(1024 * 1024))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(10),
                ))
                .layer(ConcurrencyLimitLayer::new(256)),
        )
}
```

### خطأ قريب (Near-Miss): فهرسة غير مفحوصة تُسقط الخادم عند Runtime (`Unauthenticated API Crash`)

الفهرسة المباشرة على شريحة شبكة (`&raw[2..2 + declared_len]`) دون التحقق من الحدود عبر `.get(...)` تسمح لطلب قصير ومُختَلق بإحداث `panic!` وإسقاط الخيط:

```rust
// ❌ [runtime] استخدام الفهرسة المباشرة payload[..declared_len] على طول غير موثوق يسبب panic!
fn parse_unsafe(raw: &[u8]) -> &[u8] {
    let declared_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    &raw[2..2 + declared_len] // panic: range end index 1002 out of range for slice of length 4
}

let malicious_packet = [0x03, 0xE8, b'A', b'B'];
let _ = parse_unsafe(&malicious_packet);
```

**لماذا يفشل؟** في خادم ويب غير مصادَق عليه، طلب واحد بحجم 4 بايتات يُطلق `panic!` في المهمة (أو يُسقط الخادم بأكمله مع `panic = "abort"`). استبدال `[..]` بـ `.get(..)` و`split_at_checked` يحوّل الانهيار إلى `Err` رخيص وآمن.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يمنع `SipHash` هجوم `HashDoS` لكن `Vec::with_capacity` لا يزال خطرًا؟** لأن `HashMap` يوزّع المفاتيح بمفتاح عشوائي لا يعرفه المهاجم، بينما `Vec::with_capacity(n)` يثق بالرقم `n` القادم من الشبكة ويطلب تخصيصه من النظام فورًا قبل استلام أي بايت من البيانات.
- **متى يتوقف `TimeoutLayer` في `tower` وحده ضد `Slowloris`؟** `TimeoutLayer` يقيس زمن تنفيذ المعالج بعد اكتمال قراءة الرؤوس؛ إذا أبطأ المهاجم إرسال ترويسات `HTTP` نفسها، فأنت بحاجة إلى **`http1_header_read_timeout`** في `hyper` بالإضافة إلى حدود الوكيل العكسي.

## خطأ شائع

> **الخطأ:** استبدال `HashMap` الافتراضي بـ `FxHashMap` على مفاتيح غير موثوقة، أو فحص `%2e%2e` دون `%2e` (ما يمرّر `/health/.%2e/metrics`)، أو إسقاط مقاطع `..` بـ `pop()` صمتًا دون تطبيع `NFKC`.
> **التصحيح:** أبقِ `SipHash` ضد `HashDoS`، احظر `%2e` و`..` بفشل مغلق بعد تطبيع `NFKC`، وثبّت اختبار تراجع أمني لكل ثغرة.

## توقّع النتيجة

لماذا تمنع دالة `safe_prealloc` انهيار الذاكرة (`OOM`) عند استلام طول خبيث من الشبكة؟

```rust
fn safe_prealloc(declared_len: usize) -> Vec<u8> {
    const MAX_INITIAL_CAP: usize = 64 * 1024; // 64 KiB حد أقصى للتخصيص المسبق
    Vec::with_capacity(declared_len.min(MAX_INITIAL_CAP))
}

let v = safe_prealloc(usize::MAX);
println!("allocated_cap={}", v.capacity());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`allocated_cap=65536`** بدل انهيار فوري بـ `memory allocation of ... bytes failed`! تقييد السعة الأولية بـ `min(MAX_INITIAL_CAP)` يجبر البيانات الحقيقية على التدفّق التدريجي مع الخضوع لـ `RequestBodyLimitLayer`.
</details>

## تحدي

اكتب دالة `is_ca_authorized(ca_domain: &str, records: &[CaaRecord<'_>]) -> bool` تتحقق من سجلات `CAA` (`RFC 8659`) لإصدار الشهادات غير الشاملة (`issue` بدلًا من `issuewild` وفق §4.3): ارفض فورًا أي وسم غير معروف يحمل بتّ الأهمية الحرجة (`flags & 0x80 != 0`، §4.1.1)، واسمح افتراضيًا عند غياب `issue`، وإلا اسمح فقط للمُصدِر المطابق قبل `;` (مع رفض `issue ";"` لجميع الجهات)، واختبر الحالات الأربع.

<details><summary>الحل المقترح</summary>

```rust
struct CaaRecord<'a> { flags: u8, tag: &'a str, value: &'a str }
fn is_ca_authorized(ca_domain: &str, records: &[CaaRecord<'_>]) -> bool {
    let ca = ca_domain.trim();
    if ca.is_empty() {
        return false;
    }
    let (mut has_issue_policy, mut matched_issue) = (false, false);
    for rec in records {
        let is_issue = rec.tag.eq_ignore_ascii_case("issue");
        let known = is_issue
            || rec.tag.eq_ignore_ascii_case("issuewild") || rec.tag.eq_ignore_ascii_case("iodef");
        if !known {
            if rec.flags & 0x80 != 0 {
                return false;
            }
            continue;
        }
        if !is_issue {
            continue;
        }
        has_issue_policy = true;
        let issuer = rec.value.split(';').next().unwrap_or("").trim();
        if !issuer.is_empty() && issuer.eq_ignore_ascii_case(ca) { matched_issue = true; }
    }
    !has_issue_policy || matched_issue
}
let caa = |flags, tag, value| CaaRecord { flags, tag, value };
assert!(is_ca_authorized("letsencrypt.org", &[]));
assert!(is_ca_authorized("letsencrypt.org", &[caa(0, "iodef", "mailto:sec@example.com")]));
assert!(!is_ca_authorized("letsencrypt.org", &[caa(0, "issue", ";")]));
let policy = [caa(0x80, "issue", "letsencrypt.org; validationmethods=dns-01")];
assert!(is_ca_authorized("LETSENCRYPT.ORG", &policy));
assert!(!is_ca_authorized("rogue-ca.example", &policy));
let crit_unknown = [caa(0, "issue", "letsencrypt.org"), caa(0x80, "futureext", "strict=1")];
let non_crit = [caa(0, "issue", "letsencrypt.org"), caa(0x00, "futureext", "hint=1")];
assert!(!is_ca_authorized("letsencrypt.org", &crit_unknown));
assert!(is_ca_authorized("letsencrypt.org", &non_crit));
println!("CAA issuer policy validator verified");
// CAA issuer policy validator verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (تطبيع `Nginx`/`Envoy`، الاتصالات طويلة العمر، والحاويات)

بعد ضبط حراس التوافر الأساسيين، يغطي هذا الملحق ضوابط طبقة البنية التحتية والتشغيل في الإنتاج:

| المحور | آلية الاستغلال والخطر التشغيلي | الدفاع الهندسي المعتمد في Rust والبنية التحتية |
| --- | --- | --- |
| **`Nginx` `off-by-slash` `alias` و`Envoy`** | غياب `/` في `location` مع وجوده في `alias` يتيح `/static../.env`، وتباين `merge_slashes` يكسر التفويض | مطابقة `/` بين `location` و`alias`، تفعيل `merge_slashes`، وتنفيذ التفويض داخل Rust بعد التطبيع |
| **الاتصالات طويلة العمر (`WS`/`SSE`/`gRPC`)** | بعد ترقية الاتصال تتوقف طبقات `HTTP` لكل طلب عن فحص الرسائل الفردية أو الجلسات المُلغاة | فرض سقف الإطار، حد معدل مع `mpsc::channel(N)` للضغط العكسي، وإلغاء فوري عبر `broadcast` |
| **مقابس `docker.sock` و`K8s API Server`** | ربط `docker.sock` يتيح هروبًا فوريًا إلى `root`، و`automountServiceAccountToken` يكشف توكن `kube-apiserver` | حظر `docker.sock`، تعطيل `automountServiceAccountToken: false`، تقييد `RBAC`، و`NetworkPolicy` |
| **`Padding Oracle` وتسريب `Core Dumps`** | `AES-CBC` بتباين أخطاء الحشو يتيح فك التشفير؛ وانهيار العملية يكتب الأسرار في `Core Dump` | استخدام **`AEAD`** (`AES-256-GCM`/`ChaCha20-Poly1305`) + تعطيل `Core Dumps` (`RLIMIT_CORE=0` و`PR_SET_DUMPABLE=0`) |
| **حدّ التزامن عبر مسارات متعددة** | تطبيق `ConcurrencyLimitLayer` بـ `Router::layer` على عدة مسارات ينشئ حدًّا منفصلًا لكل مسار | غلّف **`Router` كاملًا من الخارج** عبر `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(N)).service(router)` كما في [الدرس 5.1ب](../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md) |

### 1. ضبط مكدّس `hyper` / `h2` ضد `Rapid Reset` (`CVE-2023-44487`) و`Slowloris`

في خوادم `Axum`/`hyper` الإنتاجية، لا تكفي طبقات `tower` وحدها لحماية طبقة النقل قبل وصول الطلب إلى المعالج؛ بل يجب ضبط سقوف البروتوكول الصريحة على مستوى المحرّك:
- **صدّ `HTTP/1.1 Slowloris`:** فعّل **`http1_header_read_timeout(Duration::from_secs(5))`** وسقف الترويسات **`http1_max_buf_size`** حتى لا يُبقي مهاجم 10,000 مقبس مفتوحًا بإرسال بايت واحد كل بضع ثوانٍ.
- **صدّ `HTTP/2 Rapid Reset` و`CONTINUATION Flood` (`CVE-2024-27316`):** حافظ على أحدث إصدار من `h2`/`hyper` وقيّد **`max_concurrent_streams` (`100–256`)** و **`max_header_list_size` (`16–32 KiB`)** و **`http2_keep_alive_timeout`** مع فصل الاتصالات المسيئة على طبقة الحافة (`Envoy`/`Cloudflare`).

### 2. ثوابت تقليص امتيازات الحاوية وحماية الذاكرة في الإنتاج

حتى عند ثغرة تنفيذ غير متوقعة في تبعية خارجية (مثل محلّل وسائط C/FFI)، تقلّص ثوابت الحاوية الثلاثة التالية مساحة الانفجار إلى الحد الأدنى:
- **تشغيل بغير جذر وحذف الصلاحيات:** `runAsNonRoot: true` و`allowPrivilegeEscalation: false` و`capabilities.drop: ["ALL"]`.
- **نظام ملفات جذري للقراءة فقط:** `readOnlyRootFilesystem: true` مع مجلد `/tmp` محصور الحجم (`emptyDir.sizeLimit`) لمنع إسقاط ثنائيات ضارة.
- **منع تسريب الذاكرة وعزل النواة:** عطّل `Core Dumps` (`RLIMIT_CORE=0` و`PR_SET_DUMPABLE=0`) حتى لا تُكتب الأسرار إلى القرص عند الانهيار، وفعّل ملف عزل النظام الافتراضي للحاوية (راجع تفاصيل عزل استدعاءات النواة في [الدرس 10.3](../level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md)).

---

- امنع **Subdomain Takeover** بحذف سجلات `DNS` قبل الموارد السحابية، وقيّد إصدار الشهادات بسجلات **`DNS CAA` (`RFC 8659`)** مع الرفض المغلق عند بتّ الأهمية الحرجة (`flags & 0x80 != 0`).
- حصّن التوافر ضد **DoS وانهيار الـ API**: لا `unwrap()` ولا فهرسة غير مفحوصة، أبقِ `SipHash` ضد `HashDoS`، وافرض `RequestBodyLimitLayer` و`StreamingInflationGuard` و`TimeoutLayer` و`ConcurrencyLimitLayer` المغلَّفة بـ `HandleErrorLayer`.
- اهزم **Patch Bypass** بتطبيع `NFKC` (وطيّ `Fullwidth ASCII`) وحظر `%2e` و`..` بفشل مغلق، مع الإصلاح الجذري في طبقة النطاق وتثبيت اختبار تراجع أمني.

**المصادر:** [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)، [OWASP Subdomain Takeover Guidance (WSTG)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)، [RFC 8659 (DNS CAA Resource Record)](https://www.rfc-editor.org/rfc/rfc8659)، [NVD `CVE-2023-44487` (`HTTP/2 Rapid Reset`)](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)، [NVD `CVE-2024-27316` (`HTTP/2 CONTINUATION Flood`)](https://nvd.nist.gov/vuln/detail/CVE-2024-27316)، [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)، [`docs.rs/tower-http` (`RequestBodyLimitLayer` & `TimeoutLayer`)](https://docs.rs/tower-http/)، [Rust `std::collections::HashMap` SipHash Docs](https://doc.rust-lang.org/std/collections/struct.HashMap.html) | **السابق:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) | **التالي:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](07-owasp-2020-2026-matrix-and-rust-defenses.md) | **الدليل:** [دليل المستوى](./README.md)
