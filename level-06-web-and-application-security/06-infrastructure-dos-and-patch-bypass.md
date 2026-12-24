# 6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)

حتى لو كُتب كود التطبيق بلا ثغرة حقن واحدة، يمكن أن تسقط المنظومة بالكامل عبر **سجل DNS معلّق (`Subdomain Takeover`)**، أو **خادم قديم يسرّب أسماء الملفات (`IIS Tilde Enumeration`)**، أو **طلب واحد غير مصادَق عليه يُطلق `panic!` أو `Zip Bomb` (`Unauthenticated API Crash / DoS`)**، أو **ترقيع سطحي بـ Regex/Blocklist يُكسر خلال دقائق (`Patch Bypass`)**.

**خريطة الدرس:** نبدأ بقاعدة التحليل بلا `panic!` (`split_at_checked` و`.get(..)`)، ثم نبني دفاعات التوافر (`TLV` وحارس `Zip Bomb`) وتطبيع المسار ضد `Patch Bypass`، ثم طبقات `tower_http`، ونفصّل `Subdomain Takeover` و`IIS Tilde` و`HashDoS`/`Slowloris` ومنع تجاوز الترقيعات.

- **التطبيق المرجعي المرافق:** راجع ضوابط البروتوكول والترميز بلا `panic!` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و[`src/protocol/encoding.rs`](../examples/level-06-web-security/src/protocol/encoding.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمارين 5–8 (`parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، و`detect_dangling_cname`) في [`src/protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## لماذا يُسقِط `unwrap()` وفهرسة `[]` الخدمة قبل أي ثغرة ذاكرة؟

في واجهات الشبكة غير الموثوقة، يكفي إطار واحد مبتور لإطلاق `panic!` عند فهرسة `frame[..4]` أو `.unwrap()`، مما يُسقط خيط العامل أو الخدمة كاملةً (**Unauthenticated Crash DoS**). استبدالها بـ `split_at_checked` و`.get(..)` يحوّل الحزمة المبتورة إلى خطأ رخيص (`Err`):

```rust
fn read_header(frame: &[u8]) -> Result<&[u8], &'static str> {
    let (hdr, _rest) = frame.split_at_checked(4).ok_or("truncated header")?;
    Ok(hdr)
}

assert!(read_header(&[0x10, 0x01]).is_err()); // لا panic! مع حزمة قصيرة
assert_eq!(read_header(&[1, 2, 3, 4, 5]), Ok(&[1, 2, 3, 4][..]));
```

## مثال عملي: تحليل خالٍ من `panic!`، حارس `Zip Bomb`، وتطبيع المسار ضد `Patch Bypass`

### 1) محلّل إطارات `TLV` بلا `panic!` ومتتبّع حصة التضخّم المتدفق (`StreamingInflationGuard`)

```rust
// 1) محلّل TLV (1B tag + 1B flags + 2B length + value) بلا unwrap() ولا فهرسة [] لمنع إسقاط API
#[derive(Debug, PartialEq, Eq)]
struct TlvRecord<'a> {
    tag: u8,
    flags: u8,
    value: &'a [u8],
}

fn parse_tlv_record(frame: &[u8], max_value: usize) -> Result<TlvRecord<'_>, &'static str> {
    let (hdr, rest) = frame.split_at_checked(4).ok_or("truncated TLV header")?;
    let tag = hdr[0];
    let flags = hdr[1];
    let value_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if value_len > max_value {
        return Err("TLV value exceeds ceiling");
    }
    let value = rest.get(..value_len).ok_or("TLV length exceeds frame")?;
    Ok(TlvRecord { tag, flags, value })
}

// 2) متتبّع حصة تضخّم متدفق عبر إطارات متعددة: يفرض سقفًا تراكميًا للحجم ومعامل التضخّم
#[derive(Debug, PartialEq, Eq)]
enum InflationError {
    ByteCeilingExceeded,
    RatioCeilingExceeded,
}

struct StreamingInflationGuard {
    max_total_expanded: u64,
    max_ratio: u64,
    total_compressed: u64,
    total_expanded: u64,
}

impl StreamingInflationGuard {
    fn new(max_total_expanded: u64, max_ratio: u64) -> Self {
        Self { max_total_expanded, max_ratio, total_compressed: 0, total_expanded: 0 }
    }

    fn record_chunk(&mut self, compressed_delta: u64, expanded_delta: u64) -> Result<(), InflationError> {
        let next_expanded = self.total_expanded.saturating_add(expanded_delta);
        if next_expanded > self.max_total_expanded {
            return Err(InflationError::ByteCeilingExceeded);
        }
        let next_compressed = self.total_compressed.saturating_add(compressed_delta);
        let ratio_ceiling = next_compressed.max(1).saturating_mul(self.max_ratio);
        if next_expanded > ratio_ceiling {
            return Err(InflationError::RatioCeilingExceeded);
        }
        self.total_compressed = next_compressed;
        self.total_expanded = next_expanded;
        Ok(())
    }

    fn totals(&self) -> (u64, u64) {
        (self.total_compressed, self.total_expanded)
    }
}

fn main() {
    assert!(parse_tlv_record(&[0x10, 0x01], 64).is_err());
    assert!(parse_tlv_record(&[0x10, 0x01, 0, 200, 9], 64).is_err());
    let rec = parse_tlv_record(&[0x2A, 0x03, 0, 2, b'O', b'K'], 64).unwrap();
    assert_eq!((rec.tag, rec.flags, rec.value), (0x2A, 0x03, b"OK".as_slice()));

    let mut stream = StreamingInflationGuard::new(10 * 1024 * 1024, 20);
    assert!(stream.record_chunk(512, 4_096).is_ok());
    assert!(stream.record_chunk(512, 4_096).is_ok());
    assert_eq!(stream.totals(), (1_024, 8_192));
    assert_eq!(stream.record_chunk(16, 200_000), Err(InflationError::RatioCeilingExceeded));
    assert_eq!(stream.totals(), (1_024, 8_192)); // لا تتغير الحالة عند الرفض

    let mut capped = StreamingInflationGuard::new(16_384, 100);
    assert_eq!(capped.record_chunk(2_048, 20_000), Err(InflationError::ByteCeilingExceeded));
    println!("Zero-panic TLV parser & StreamingInflationGuard verified");
    // Zero-panic TLV parser & StreamingInflationGuard verified
}
```

### 2) مصنّف التوجيه التشخيصي (`RouteDecision`) وتطبيع المسار ضد `Patch Bypass`

**ثوابت التحليل المحدود قبل الانتقال لتطبيع المسارات:**
- **القراءة بلا `panic!` (`split_at_checked` + `.get(..)`):** رفض الترويسة المبتورة أو الطول المعلَن الأكبر من `max_value` يعيد `Err` رخيصًا بدل إسقاط الخادم.
- **سقفان تراكميان ضد `Zip Bomb` (`StreamingInflationGuard`):** يجمع المتتبّع الحجم التراكمي عبر الإطارات بـ `saturating_add`؛ فالحد المطلق (`max_total_expanded`) يمنع `OOM`، وحدّ النسبة (`next_compressed.max(1).saturating_mul(max_ratio)`) يكشف التضخم الشاذ مبكرًا دون تعديل الحالة عند الرفض.
- **مصنّف توجيه تشخيصي متعدد الأصناف (`RouteDecision::Public | Internal | Rejected(RejectReason)`):** بدل دالة منطقية صمّاء، يفصل `classify_route` المسار الصالح (`Public` مقابل `Internal` لمساري `/metrics` و`/debug`) عن المسار المرفوض تشخيصيًا (`Rejected(RejectReason)`) عبر فك طبقة `%` واحدة، ورفض أحرف التحكم والترميز متعدد الطبقات والفواصل المفكّكة، وتجريد معاملات `;` قبل حل `.` و`..`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RejectReason {
    ControlByte,
    MalformedEncoding,
    MultiLayerEncoding,
    DecodedDelimiter,
}

#[derive(Debug, PartialEq, Eq)]
enum RouteDecision {
    Public,
    Internal,
    Rejected(RejectReason),
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_once(raw: &str) -> Result<(String, bool), RejectReason> {
    let bytes = raw.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(bytes.len()), false, 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err(RejectReason::MalformedEncoding);
            };
            let (Some(hi), Some(lo)) = (hex_val(h1), hex_val(h2)) else {
                return Err(RejectReason::MalformedEncoding);
            };
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map(|s| (s, changed))
        .map_err(|_| RejectReason::MalformedEncoding)
}

fn classify_route(raw_uri: &str) -> RouteDecision {
    let path_only = raw_uri.split(['?', '#']).next().unwrap_or("");
    if path_only.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return RouteDecision::Rejected(RejectReason::ControlByte);
    }
    let (once, changed) = match decode_once(path_only) {
        Ok(res) => res,
        Err(reason) => return RouteDecision::Rejected(reason),
    };
    if changed {
        match decode_once(&once) {
            Ok((_, true)) => return RouteDecision::Rejected(RejectReason::MultiLayerEncoding),
            Err(reason) => return RouteDecision::Rejected(reason),
            Ok((_, false)) => {}
        }
    }
    if once.contains(['?', '#']) || once.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return RouteDecision::Rejected(RejectReason::DecodedDelimiter);
    }
    let mut segments: Vec<String> = Vec::new();
    for part in once.split(['/', '\\']) {
        match part.split(';').next().unwrap_or("") {
            "" | "." => {}
            ".." => { segments.pop(); }
            clean => segments.push(clean.to_ascii_lowercase()),
        }
    }
    if segments.first().is_some_and(|s| s == "metrics" || s == "debug") {
        RouteDecision::Internal
    } else {
        RouteDecision::Public
    }
}

fn main() {
    for internal in [
        "/metrics", "//METRICS/prom", "/metrics;format=text/raw", r"/debug\pprof",
        "/health/../metrics", "/health/..;/metrics", "/health/..%3b/metrics", "/%6detrics",
    ] {
        assert_eq!(classify_route(internal), RouteDecision::Internal, "missed {internal}");
    }
    assert_eq!(classify_route("/health/ready"), RouteDecision::Public);
    assert_eq!(classify_route("/%256detrics"), RouteDecision::Rejected(RejectReason::MultiLayerEncoding));
    assert_eq!(classify_route("/%3f/../metrics"), RouteDecision::Rejected(RejectReason::DecodedDelimiter));
    assert_eq!(classify_route("/metrics%00"), RouteDecision::Rejected(RejectReason::DecodedDelimiter));
    assert_eq!(classify_route("/%ZZ/ok"), RouteDecision::Rejected(RejectReason::MalformedEncoding));
    assert_eq!(classify_route("/ok\r\n"), RouteDecision::Rejected(RejectReason::ControlByte));
    println!("RouteDecision diagnostic classifier verified");
    // RouteDecision diagnostic classifier verified
}
```

### طبقات حماية التوافر في `Axum` / `tower_http` (`Body Limit`, `Timeout`, `ConcurrencyLimit`)

**كيف تتكامل حماية التطبيع السابقة مع طبقات توافر `Axum` / `tower_http`؟**
- **فشل مغلق تشخيصي على المسارات المشوّهة (`RouteDecision::Rejected(RejectReason)`):** أي مسار تالف (`/%` أو `/%ZZ` أو ترميز مزدوج `/%256detrics`) يُرفض صراحةً مع سبب الرفض بدل تمريره للخادم الخلفي.
- **عزل التوافر قبل الوصول للمعالج:** تطبيق `RequestBodyLimitLayer` (`1 MiB`) و`TimeoutLayer` (`10s`) و`ConcurrencyLimitLayer` (`256`) عبر `ServiceBuilder` يوقف `OOM DoS` و`Slowloris` في طبقة الوسيط.
- **ملاحظة تركيبية:** في الإنتاج، غلّف الطبقات القابلة للفشل بـ `HandleErrorLayer` لتحويل أخطاء `BoxError` إلى استجابات HTTP كما فصّلنا في [الدرس 5.1ب](../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md).

```rust,ignore
// [خارجي: يتطلب axum, tower, tower_http]
use axum::{http::StatusCode, routing::post, Router};
use std::time::Duration;
use tower::{limit::ConcurrencyLimitLayer, ServiceBuilder};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

fn hardened_router() -> Router {
    Router::new()
        .route("/api/upload", post(|| async { "ok" }))
        .layer(
            ServiceBuilder::new()
                // 1) منع استنفاد الذاكرة عبر أجسام طلبات ضخمة (1 MiB حد أقصى)
                .layer(RequestBodyLimitLayer::new(1024 * 1024))
                // 2) منع Slowloris والاتصالات المعلّقة بمهلة صارمة
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(10),
                ))
                // 3) ضغط عكسي (Backpressure) لمنع إغراق المعالج والـ Pool
                .layer(ConcurrencyLimitLayer::new(256)),
        )
}
```

**نقطة فحص قبل الخطأ القريب:**
- **لماذا نحتاج جميع الطبقات الثلاث معًا؟** حدّ الجسم وحده لا يمنع `Slowloris` (اتصالات بطيئة تبقى مفتوحة)، والمهلة وحدها لا تمنع إغراق المعالج بآلاف الطلبات المتزامنة.
- **تكلفة خطأ فهرسة واحد في خادم ويب:** حتى مع كل طبقات `tower_http`، فإن فهرسة شريحة مباشرةً على طول غير موثوق تفتح ثغرة `Unauthenticated API Crash`.
- **توقّع الخطأ القريب:** ماذا يحدث عند تمرير حزمة من 4 بايتات تدّعي أن طول الحمولة `1000` بايت إلى `parse_unsafe` أدناه؟

### خطأ قريب (Near-Miss): فهرسة غير مفحوصة تُسقط الخادم عند Runtime (`Unauthenticated API Crash`)

```rust
// ❌ [runtime] استخدام الفهرسة المباشرة payload[..declared_len] على طول قادم من الشبكة يسبب panic!
fn parse_unsafe(raw: &[u8]) -> &[u8] {
    let declared_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    &raw[2..2 + declared_len] // panic: range end index 1002 out of range for slice of length 4
}

let malicious_packet = [0x03, 0xE8, b'A', b'B']; // يدّعي طول 1000 بايت لكنه 4 بايتات فقط!
let _ = parse_unsafe(&malicious_packet);
```

**لماذا يفشل؟** في خادم ويب غير مصادَق عليه، طلب واحد بحجم 4 بايتات يُطلق `panic!` في المهمة (أو يُسقط الخادم بأكمله إن كان `panic = "abort"` في ملف الإطلاق). استبدال `[..]` بـ `.get(..)` و`split_at_checked` يحوّل الانهيار إلى `Err` رخيص وآمن.

---

## تشريح ثغرات البنية التحتية، توافر الخدمة، وتجاوز الترقيعات

### 1. الاستيلاء على النطاقات الفرعية (`Subdomain Takeover`)

- **كيف يحدث؟** تُنشئ المؤسسة سجل DNS مثل `docs.example.com CNAME my-old-bucket.s3-website.amazonaws.com` (أو Azure App Service / GitHub Pages / Heroku). لاحقًا، يُحذف المورد السحابي دون حذف سجل الـ DNS، فيصبح السجل **معلّقًا (`Dangling CNAME / A / NS`)**.
- **الأثر الأمني الكارثي:** يسجّل المهاجم الاسم المحذوف `my-old-bucket` على المنصة السحابية، فيستضيف محتواه تحت `https://docs.example.com` بشهادة TLS شرعية! عندها يستطيع:
  1. قراءة كوكيز النطاق الأب (`Domain=.example.com`) وتنفيذ **`Subdomain Cookie Tossing`** لكسر `Double-Submit CSRF` (الدرس 6.3).
  2. تجاوز قوائم `CORS` و`CSP` و`OAuth` التي تثق بـ `*.example.com`.
  3. تنفيذ تصيّد فائق المصداقية على النطاق الرسمي.
- **الدفاع الهندسي:** حذف سجل DNS **قبل** حذف المورد السحابي في قوالب Infrastructure-as-Code (`Terraform` / `OpenTofu`)، تشغيل فحص دوري آلي للكشف عن سجلات `CNAME`/`A`/`NS` المعلّقة (`NXDOMAIN` أو استجابات الخطأ للمزودين)، وعدم استخدام `Domain=.example.com` للكوكيز الحساسة (استخدم بادئة `__Host-`).

### 2. تعداد الملفات بعلامة التلدة في `Microsoft IIS` (`IIS Tilde ~1 Enumeration`)

- **كيف يحدث؟** في خوادم `Microsoft IIS` القديمة أو غير المحصّنة على Windows، يولّد نظام الملفات أسماءً قصيرة بتوافق `8.3` (`backup_2025.zip` → `BACKUP~1.ZIP`). عند إرسال طلب `OPTIONS /a*~1*/.aspx`، يعيد الخادم `404` إن تطابق النمط و`400` إن لم يتطابق، مما يسمح للمهاجم بتعداد أول 6 أحرف وأول 3 أحرف من امتداد **كل ملف ومجلد مخفي** (مثل `CONFIG~1.BAK` أو `ADMIN_~1`)!
- **الدفاع الهندسي:** تعطيل توليد أسماء `8.3` في Windows (`fsutil 8dot3name set 1`)، تفعيل قواعد تصفية الطلبات التي ترفض `~` في IIS أو الوكيل العكسي، واستخدام خوادم Rust الحديثة (`Axum`/`hyper`) على Linux في بيئة نظيفة لا تحتوي هذه الآليات الإرثية.

### 3. هجمات حجب الخدمة وانهيار واجهات الـ API (`DoS / Unauthenticated API Crash`)

| متجه `DoS` | كيف يُسقط الخدمة؟ | الدفاع المعماري في Rust |
| --- | --- | --- |
| **الانهيار على مدخلات غير موثوقة (`Panics`)** | `unwrap()`, `expect()`, الفهرسة المباشرة `s[i]`, القسمة على صفر، أو فيضان حسابي في وضع Debug | حظر `unwrap`/`expect`/`indexing` في مسارات الشبكة عبر Clippy (`#![deny(clippy::unwrap_used, clippy::indexing_slicing)]`) واستخدام `.get()` و`checked_*` |
| **`HashDoS`** | إرسال `n` مفتاح مصمَّم للتصادم في جدول التجزئة، ما يرفع كلفة البحث الواحد من `O(1)` إلى `O(n)` والتكلفة الإجمالية لإدراج `n` مفاتيح إلى `O(n²)` فيجمّد المعالج | **ميزة Rust المدمجة:** `std::collections::HashMap` يستخدم خوارزمية **`SipHash-1-3` ببذرة عشوائية لكل نسخة `HashMap`/`RandomState`** (وليس بذرة واحدة لكل عملية) — مقاوم لـ `HashDoS` افتراضيًا! (لا تستبدله بدوال تجزئة غير تشفيرية مثل `FxHashMap` أو `AHash` أو `FoldHash` على مفاتيح غير موثوقة) |
| **قنابل فك الضغط (`Zip / Gzip / Brotli Bombs`)** | ملف `gzip` بحجم 10 KiB يتمدد في الذاكرة إلى 10 GiB فيسقط الحاوية بـ `OOMKilled` | قراءة المخرج عبر `Read::take(MAX_DECOMPRESSED_BYTES)` + فحص نسبة التضخّم + تفعيل `RequestBodyLimitLayer` قبل فك الضغط |
| **التخصيص غير المحدود (`Unbounded Allocations`)** | `Vec::with_capacity(user_len)` حيث `user_len = u32::MAX` (4 GiB) يسبب `OOM Abort` فورًا | فرض سقف `user_len.min(MAX_CAP)` قبل `with_capacity`، أو التخصيص التزايدي بحدّ أقصى |
| **`Slowloris` / `Slow Read`** | فتح آلاف الاتصالات وإرسال بايت واحد كل 10 ثوانٍ لإشغال كل خيوط/مقابس الخادم | ضبط مهلات صارمة في `hyper`/`tower`: `header_read_timeout` و`TimeoutLayer` و`ConcurrencyLimitLayer` + وكيل عكسي أمامي (`Nginx`/`Envoy`) |
| **`HTTP/2 Rapid Reset` (`CVE-2023-44487`)** | يفتح المهاجم تيار `HEADERS` ثم يرسل `RST_STREAM` فورًا في حلقة سريعة؛ يتجاوز حد `MAX_CONCURRENT_STREAMS` بينما يُجبر الخادم على حجز الذاكرة وبدء التنفيذ بملايين الطلبات/ثانية! | تحديث حزم `h2`/`hyper` وتفعيل حدود إعادة ضبط التيارات (`max_pending_accept_reset_streams`, `max_concurrent_streams`) + حدود معدل `RST_STREAM` لكل اتصال عند الوكيل العكسي (`Envoy`/`Nginx`) |
| **`HTTP/2 CONTINUATION Flood`** | إرسال إطار `HEADERS` بلا علم `END_HEADERS` متبوعًا بسيل لا ينتهي من إطارات `CONTINUATION`؛ يستنزف الذاكرة والمعالج قبل وصول الطلب أصلًا لطبقة التوجيه! | تحديث `h2`/`hyper` وفرض سقف صارم لحجم قائمة الترويسات (`max_header_list_size`) وعدد إطارات `CONTINUATION` ومهلة قراءة الترويسات عند الحافة |

### 4. تطبيع مسارات `Nginx`/`Envoy`، الاتصالات طويلة العمر، وحدود الحاويات والتشفير التشغيلي

| المحور | آلية الاستغلال والخطر التشغيلي | الدفاع الهندسي المعتمد في Rust والبنية التحتية |
| --- | --- | --- |
| **تسميم `Nginx` `off-by-slash` `alias` وتباين `Envoy`** | في Nginx، غياب `/` في نهاية `location` مع وجوده في `alias` (`location /static { alias /var/www/static/; }`) يتيح طلب `/static../.env` فيُترجم إلى `/var/www/static/../.env` = `/var/www/.env`! كما يسبّب تفاوت `merge_slashes` أو `/admin/..;/` بين `Nginx`/`Envoy` وتطبيق Rust تجاوزًا لقواعد التفويض | مطابقة `/` الختامية دائمًا بين `location` و`alias`، تفعيل `merge_slashes on` في Nginx و`merge_slashes: true` في Envoy، وتطبيق **التفويض داخل تطبيق Rust نفسه** بعد التطبيع الموحّد |
| **الاتصالات طويلة العمر (`WebSocket` / `SSE` / `gRPC` Streaming)** | بعد ترقية الاتصال، تتوقف طبقات HTTP لكل طلب (`RequestBodyLimitLayer`, `TimeoutLayer`, Middleware الجلسة) عن العمل على الرسائل الفردية، مما يتيح إطارًا ضخمًا أو استمرار جلسة مُلغاة | فرض 3 ضوابط لكل اتصال: سقف الإطار (`Max Frame Size` / `max_decoding_message_size`)، حد معدل مع `mpsc::channel(N)` للضغط العكسي، وإلغاء فوري عبر `tokio::sync::broadcast`/Redis PubSub داخل `tokio::select!` |
| **مقابس Unix (`docker.sock`) وحدود `Kubernetes API Server`** | ربط `/var/run/docker.sock` داخل حاوية يمنح أي `SSRF`/`RCE` هروبًا فوريًا إلى `root` على المضيف بإنشاء حاوية مميّزة! وبالمثل، ترك `automountServiceAccountToken: true` في Pod يكشف توكن `kube-apiserver` (`https://kubernetes.default.svc`)؛ فيُستغل عبر `SSRF`/`LFI` لقراءة `Secrets` أو إنشاء `Pods` | حظر ربط `docker.sock` تمامًا في الحاويات الإنتاجية، تعطيل `automountServiceAccountToken: false`، تقييد `RBAC` بالحد الأدنى، وعزل الخروج عبر `NetworkPolicy` افتراضي المنع (`Default-Deny`) |
| **هجمات `Padding Oracle` وتسريب `Core Dumps`** | (1) `AES-CBC` مع خطأ أو زمن مختلف بين حشو `PKCS#7` والتوقيع يمكّن فك التشفير بايتًا بايتًا بلا مفتاح؛ (2) عند انهيار العملية (`SIGABRT`/`SIGSEGV`) تُكتب مفاتيح `TLS` وكلمات المرور على القرص في `Core Dump` | (1) استخدام **`AEAD`** (`AES-256-GCM`/`ChaCha20-Poly1305`) مع خطأ واحد مبهم؛ (2) تعطيل `Core Dumps` (`prctl(PR_SET_DUMPABLE, 0)` و `RLIMIT_CORE=0` و `LimitCORE=0` في `systemd`) مع `zeroize` |

### 5. لماذا تفشل الترقيعات السطحية (`Patch Bypass`) وكيف نبني إصلاحات جذرية؟

عندما تُكتشف ثغرة، يلجأ بعض الفرق لترقيع سريع بـ **قائمة سوداء (`Blocklist`) أو Regex** بدل معالجة السبب الجذري — فينجح الباحث الأمني في **تجاوز الترقيع (`Patch Bypass`)** خلال دقائق عبر أربعة أساليب كلاسيكية:

| أسلوب تجاوز الترقيع (`Patch Bypass`) | مثال على الترقيع الساذج وكيف يُكسر | الإصلاح الجذري المعماري |
| --- | --- | --- |
| **الترميز المزدوج (`Double Encoding`)** | حظر `../` بينما يُمرَّر `%252e%252e%252f` فيفك الوكيل الترميز الأول ويفك التطبيق الثاني! | فك الترميز **مرة واحدة فقط** في طبقة التوجيه ثم التحقق عبر `Path::components()` و`canonicalize` |
| **تطبيع `Unicode` (`Normalization`)** | حظر `<script>` أو `admin` نصيًا، فيمرّر المهاجم `ａｄｍｉｎ` (Fullwidth) الذي يتحوّل بعد `NFKC` إلى `admin` | التطبيع (`Canonicalization`) **قبل** فحص السياسة الأمنية، لا بعدها! |
| **معاملات المسار (`Path Parameters`) وتباين الحالة** | حظر `/admin` بـ Regex في الوكيل، فيرسل المهاجم `/admin;x=1` أو `/Admin` أو `//admin` أو `/public/../admin` | تنفيذ التفويض **داخل التطبيق نفسه** بعد التوجيه الموحّد (Deny-by-Default)، لا في قواعد Regex للوكيل |
| **نقاط النهاية البديلة (`Alternate Endpoints`)** | إصلاح `IDOR` في `/api/v2/users/5` ونسيان `/api/v1/users/5` أو نقطة `GraphQL` أو نقطة التصدير | فرض التفويض في **طبقة المستودع/الخدمة المشتركة (`Domain Layer`)** + كتابة **اختبار تراجع أمني (`Security Regression Test`)** يغطي جميع المسارات |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يمنع `SipHash` هجوم `HashDoS` لكن `Vec::with_capacity` لا يزال خطرًا؟** لأن `HashMap` يوزّع المفاتيح بمفتاح عشوائي لا يعرفه المهاجم، بينما `Vec::with_capacity(n)` يثق بالرقم `n` الذي يقرأه محلّل البروتوكول مباشرةً من الشبكة ويطلب تخصيصه من النظام فورًا قبل استلام أي بايت من البيانات!
- **متى يتوقف `TimeoutLayer` في `tower` وحده ضد `Slowloris`؟** `TimeoutLayer` يقيس زمن تنفيذ المعالج بعد اكتمال قراءة الرؤوس؛ إذا أبطأ المهاجم إرسال ترويسات HTTP نفسها، فأنت بحاجة إلى **`http1_header_read_timeout`** في `hyper` بالإضافة إلى حدود مستوى الشبكة/الوكيل العكسي.

## خطأ شائع

> **الخطأ:** استبدال `HashMap` الافتراضي بـ `FxHashMap` في خادم ويب عام «لتسريع الأداء» على مفاتيح قادمة من ترويسات أو JSON غير موثوق، أو كتابة ترقيع أمني بقائمة سوداء (`if path.contains("..")`) دون تطبيع مسبق أو اختبار تراجع.
> **التصحيح:** أبقِ `SipHash` (المُدمَج افتراضيًا في `std::collections::HashMap`) لأي خريطة مفاتيحها من المستخدم لأنه مصمَّم تشفيريًا لمقاومة `HashDoS`، عالج الجذر المعماري في طبقة النطاق (`Domain Layer`)، وأضف لكل ثغرة مُصلَحة اختبار تراجع يفشل تلقائيًا إن عادت الثغرة.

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

سيطبع **`allocated_cap=65536`** بدل انهيار فوري بـ `memory allocation of ... bytes failed`! تقييد السعة الأولية بـ `min(MAX_INITIAL_CAP)` يجبر البيانات الحقيقية على التدفّق التدريجي مع الخضوع لـ `RequestBodyLimitLayer`، فيُحبط هجوم التخصيص المسبق الخبيث.
</details>

## تحدي

اكتب دالة `is_ca_authorized(ca_domain: &str, records: &[CaaRecord<'_>]) -> bool` تتحقق من سجلات `CAA` (`RFC 8659`) لإصدار الشهادات غير الشاملة (`issue` بدلًا من `issuewild` وفق §4.3): ارفض فورًا أي وسم غير معروف يحمل بتّ الأهمية الحرجة (`flags & 0x80 != 0`، §4.1.1)، واسمح افتراضيًا عند غياب `issue`، وإلا اسمح فقط للمُصدِر المطابق قبل `;` (مع رفض `issue ";"` لجميع الجهات)، واختبر الحالات الأربع في `main`.

<details><summary>الحل المقترح</summary>

```rust
struct CaaRecord<'a> {
    flags: u8,
    tag: &'a str,
    value: &'a str,
}

fn is_ca_authorized(ca_domain: &str, records: &[CaaRecord<'_>]) -> bool {
    let ca = ca_domain.trim();
    if ca.is_empty() {
        return false;
    }

    let mut has_issue_policy = false;
    let mut matched_issue = false;
    for rec in records {
        let is_issue = rec.tag.eq_ignore_ascii_case("issue");
        let is_known_tag = is_issue
            || rec.tag.eq_ignore_ascii_case("issuewild")
            || rec.tag.eq_ignore_ascii_case("iodef");
        if !is_known_tag {
            // وفق RFC 8659 §4.1.1: بتّ الأهمية الحرجة (0x80) على وسم غير معروف يفرض المنع الفوري.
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
        if !issuer.is_empty() && issuer.eq_ignore_ascii_case(ca) {
            matched_issue = true;
        }
    }

    // وفق RFC 8659: غياب أي سجل issue يعني السماح الافتراضي؛ وجوده يتطلب تطابقًا صريحًا.
    !has_issue_policy || matched_issue
}

fn main() {
    // 1. غياب سجلات issue (أو وجود iodef فقط) -> سماح افتراضي وفق RFC 8659
    let only_iodef = [CaaRecord { flags: 0, tag: "iodef", value: "mailto:sec@example.com" }];
    assert!(is_ca_authorized("letsencrypt.org", &[]));
    assert!(is_ca_authorized("letsencrypt.org", &only_iodef));

    // 2. سياسة منع صريح للجميع عبر issue ";"
    let deny_all = [CaaRecord { flags: 0, tag: "issue", value: ";" }];
    assert!(!is_ca_authorized("letsencrypt.org", &deny_all));

    // 3. قائمة سماح صريحة مع معاملات إضافية بعد ; وحالة أحرف مختلطة
    let policy = [
        CaaRecord { flags: 0x80, tag: "issue", value: "letsencrypt.org; validationmethods=dns-01" },
        CaaRecord { flags: 0, tag: "issue", value: "pki.goog" },
    ];
    assert!(is_ca_authorized("LETSENCRYPT.ORG", &policy));
    assert!(!is_ca_authorized("rogue-ca.example", &policy));

    // 4. وسم غير معروف: بتّ الأهمية الحرجة (0x80) يرفض الإصدار، بينما flags=0x00 يُتجاهل (RFC 8659 §4.1.1)
    let critical_unknown = [
        CaaRecord { flags: 0, tag: "issue", value: "letsencrypt.org" },
        CaaRecord { flags: 0x80, tag: "futureext", value: "strict=1" },
    ];
    let non_critical_unknown = [
        CaaRecord { flags: 0, tag: "issue", value: "letsencrypt.org" },
        CaaRecord { flags: 0x00, tag: "futureext", value: "hint=1" },
    ];
    assert!(!is_ca_authorized("letsencrypt.org", &critical_unknown));
    assert!(is_ca_authorized("letsencrypt.org", &non_critical_unknown));
    println!("CAA issuer policy validator verified");
    // CAA issuer policy validator verified
}
```

</details>

---

- امنع **Subdomain Takeover** بحذف سجلات DNS قبل الموارد السحابية وفحص السجلات المعلّقة دوريًا، وتجنّب تسريب **IIS Tilde (`~1`)** بتعطيل أسماء `8.3` أو الترحيل لخوادم Rust الحديثة على Linux.
- حصّن التوافر ضد **DoS وانهيار الـ API**: لا `unwrap()` ولا فهرسة غير مفحوصة على مدخلات الشبكة، أبقِ `SipHash` ضد `HashDoS`، وافرض حدود `RequestBodyLimitLayer` وفك الضغط و`TimeoutLayer` و`ConcurrencyLimitLayer`.
- اهزم **Patch Bypass** بالتطبيع قبل الفحص، والإصلاح الجذري في طبقة النطاق بدل قوائم Regex السوداء، وتثبيت **اختبار تراجع أمني** لكل ثغرة مُغلَقة.

**المصادر:** [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)، [OWASP Subdomain Takeover Guidance (WSTG)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)، [RFC 8659 (DNS CAA Resource Record)](https://www.rfc-editor.org/rfc/rfc8659)، [NVD `CVE-2023-44487` (`HTTP/2 Rapid Reset`)](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)، [NVD `CVE-2024-27316` (`HTTP/2 CONTINUATION Flood`)](https://nvd.nist.gov/vuln/detail/CVE-2024-27316)، [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)، [`docs.rs/tower-http` (`RequestBodyLimitLayer` & `TimeoutLayer`)](https://docs.rs/tower-http/)، [Rust `std::collections::HashMap` SipHash Docs](https://doc.rust-lang.org/std/collections/struct.HashMap.html) | **السابق:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) | **التالي:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](07-owasp-2020-2026-matrix-and-rust-defenses.md) | **الدليل:** [دليل المستوى](./README.md)
