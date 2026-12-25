# 6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)

حتى لو كُتب كود التطبيق بلا ثغرة حقن واحدة، يمكن أن تسقط المنظومة بالكامل عبر **سجل DNS معلّق (`Subdomain Takeover`)** أو غياب قيود **`DNS CAA`**، أو **خادم قديم يسرّب أسماء الملفات (`IIS Tilde`)**، أو **طلب واحد غير مصادَق عليه يُطلق `panic!` أو `Zip Bomb`**، أو **ترقيع سطحي بـ Regex/Blocklist يُكسر خلال دقائق (`Patch Bypass`)**.

**خريطة الدرس:** نبدأ بتشريح ثغرات البنية التحتية (`Subdomain Takeover` وسجلات **`DNS CAA — RFC 8659`** و`IIS Tilde`)، ومصفوفة هجمات التوافر (`Panics`، `HashDoS`، `Zip Bombs`، `Slowloris`، `HTTP/2 Rapid Reset`)، وتطبيع `Nginx`/`Envoy` ومنع `Patch Bypass`؛ ثم نبني تدريجيًا محلّل `TLV` بلا `panic!`، وحارس `Zip Bomb`، ومصنّف مسار صارم بـ `NFKC` ورفض `..`، وحارس `CAA`، وطبقات `tower_http`.

- **التطبيق المرجعي المرافق:** راجع ضوابط البروتوكول والترميز بلا `panic!` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و[`src/protocol/encoding.rs`](../examples/level-06-web-security/src/protocol/encoding.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمارين 5–8 (`parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، و`detect_dangling_cname`) في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## تشريح ثغرات البنية التحتية، توافر الخدمة، وتجاوز الترقيعات

### 1. الاستيلاء على النطاقات الفرعية (`Subdomain Takeover`) وسجلات `DNS CAA` (`RFC 8659`)

- **كيف يحدث `Subdomain Takeover`؟** تُنشئ المؤسسة سجل DNS مثل `docs.example.com CNAME my-old-bucket.s3-website.amazonaws.com` (أو Azure/GitHub Pages). عند حذف المورد السحابي دون حذف سجل الـ DNS، يصبح السجل **معلّقًا (`Dangling CNAME/A/NS`)**، فيسجّل المهاجم الاسم المحذوف ويستضيف محتواه تحت `https://docs.example.com` بشهادة TLS شرعية.
- **الأثر الأمني:** قراءة كوكيز `Domain=.example.com` وتنفيذ **`Subdomain Cookie Tossing`** لكسر `CSRF` (الدرس 6.3)، وتجاوز قوائم `CORS`/`CSP`/`OAuth` التي تثق بـ `*.example.com`. **الدفاع:** حذف سجل DNS **قبل** حذف المورد السحابي في `Terraform`/`OpenTofu`، فحص السجلات المعلّقة دوريًا، واستخدام بادئة `__Host-` للكوكيز الحساسة.

#### تقييد جهات إصدار الشهادات بسجلات `DNS CAA` (`RFC 8659`)

حتى لو سيطر مهاجم مؤقتًا على نطاق فرعي أو حاول استصدار شهادة TLS من جهة إصدار متساهلة، يتيح سجل **`CAA` (Certification Authority Authorization)** وفق **[`RFC 8659`](https://www.rfc-editor.org/rfc/rfc8659)** لمالك النطاق تحديد الجهات المخوّلة بإصدار الشهادات:

- **الوسوم القياسية الثلاثة:**
  1. **`issue`:** يصرّح للجهة المحددة بإصدار شهادات غير شاملة (`example.com`)؛ ويمكن إلحاق معاملات بعد `;` مثل `letsencrypt.org; validationmethods=dns-01`.
  2. **`issuewild`:** يقيّد إصدار الشهادات الشاملة (`*.example.com`) بشكل منفصل عن `issue` (`RFC 8659 §4.3`).
  3. **`iodef`:** يحدّد عنوان بريد أو رابط HTTPS للإبلاغ عن محاولات إصدار غير مصرح بها (مثل `mailto:sec@example.com`).
- **قاعدة السماح الافتراضي والمنع الصريح (`issue ";"`):** وفق `RFC 8659`، **غياب أي سجل `issue`** (أو وجود `iodef` فقط) يعني السماح الافتراضي لأي جهة إصدار؛ بينما وجود `issue ";"` (مُصدِر فارغ قبل `;`) يفرض **منعًا صريحًا لجميع الجهات**.
- **بتّ الأهمية الحرجة (`Issuer Critical Flag — flags & 0x80 != 0`، `RFC 8659 §4.1.1`):** يحمل كل سجل `CAA` بايت أعلام `flags: u8`. إذا كان البتّ الأعلى مضبوطًا (`flags & 0x80 != 0`) على **وسم غير معروف** لجهة الإصدار، يجب على الجهة **الرفض المغلق الفوري (`Fail-Closed`)** وعدم إصدار الشهادة؛ أما إذا كان `flags & 0x80 == 0` فيُتجاهل الوسم غير المعروف بأمان.

### 2. تعداد الملفات بعلامة التلدة في `Microsoft IIS` (`IIS Tilde ~1 Enumeration`)

في خوادم `Microsoft IIS` القديمة، يولّد نظام الملفات أسماءً قصيرة بتوافق `8.3` (`backup_2025.zip` → `BACKUP~1.ZIP`). إرسال `OPTIONS /a*~1*/.aspx` يعيد `404` عند التطابق و`400` عند عدمه، مما يتيح تعداد أسماء الملفات المخفية (`CONFIG~1.BAK`). **الدفاع:** تعطيل أسماء `8.3` (`fsutil 8dot3name set 1`) ورفض `~` في الوكيل العكسي، أو الاعتماد على خوادم Rust الحديثة (`Axum`/`hyper`) على Linux.

### 3. هجمات حجب الخدمة وانهيار واجهات الـ API (`DoS / Unauthenticated API Crash`)

| متجه `DoS` | كيف يُسقط الخدمة؟ | الدفاع المعماري في Rust |
| --- | --- | --- |
| **الانهيار على مدخلات الشبكة (`Panics`)** | `unwrap()`, `expect()`, الفهرسة المباشرة `s[i]`, أو القسمة على صفر على إطار مبتور | حظر `unwrap`/`expect`/`indexing` عبر Clippy (`#![deny(clippy::unwrap_used, clippy::indexing_slicing)]`) واستخدام `.get()` و`split_at_checked` |
| **`HashDoS`** | إرسال `n` مفتاح مصمَّم للتصادم في جدول التجزئة، ما يرفع كلفة الإدراج إلى `O(n²)` | `std::collections::HashMap` يستخدم **`SipHash-1-3` ببذرة عشوائية لكل نسخة** — مقاوم لـ `HashDoS` افتراضيًا (لا تستبدله بـ `FxHashMap` على مفاتيح غير موثوقة) |
| **قنابل فك الضغط (`Zip / Gzip Bombs`)** | ملف `gzip` بحجم 10 KiB يتمدد إلى 10 GiB فيسقط الحاوية بـ `OOMKilled` | `Read::take(MAX_DECOMPRESSED_BYTES)` + تتبّع الحجم التراكمي ونسبة التضخّم + `RequestBodyLimitLayer` |
| **التخصيص غير المحدود (`Unbounded Alloc`)** | `Vec::with_capacity(user_len)` حيث `user_len = u32::MAX` يسبب `OOM Abort` فورًا | فرض سقف `user_len.min(MAX_CAP)` قبل `with_capacity` أو التخصيص التزايدي المحدود |
| **`Slowloris` / `Slow Read`** | فتح آلاف الاتصالات وإرسال بايت واحد كل 10 ثوانٍ لإشغال جميع المقابس | مهلات صارمة: `http1_header_read_timeout` في `hyper` + `TimeoutLayer` + `ConcurrencyLimitLayer` |
| **`HTTP/2 Rapid Reset` (`CVE-2023-44487`)** | فتح تيار `HEADERS` ثم `RST_STREAM` فورًا في حلقة سريعة لتجاوز `MAX_CONCURRENT_STREAMS` | تحديث `h2`/`hyper` وتفعيل حدود `max_pending_accept_reset_streams` وحدود معدل `RST_STREAM` عند الحافة |
| **`HTTP/2 CONTINUATION Flood`** | إرسال `HEADERS` بلا `END_HEADERS` متبوعًا بسيل لا ينتهي من إطارات `CONTINUATION` | تحديث `h2`/`hyper` وسقف صارم لـ `max_header_list_size` وعدد إطارات `CONTINUATION` |

### 4. تطبيع مسارات `Nginx`/`Envoy`، الاتصالات طويلة العمر، وحدود الحاويات

| المحور | آلية الاستغلال والخطر التشغيلي | الدفاع الهندسي المعتمد في Rust والبنية التحتية |
| --- | --- | --- |
| **`Nginx` `off-by-slash` `alias` و`Envoy`** | غياب `/` في `location` مع وجوده في `alias` يتيح `/static../.env` لقراءة `/var/www/.env`، وتباين `merge_slashes` يكسر التفويض | مطابقة `/` بين `location` و`alias`، تفعيل `merge_slashes`، وتطبيق **التفويض داخل Rust** بعد التطبيع الموحّد |
| **الاتصالات طويلة العمر (`WS`/`SSE`/`gRPC`)** | بعد ترقية الاتصال تتوقف طبقات HTTP لكل طلب عن فحص الرسائل الفردية أو الجلسات المُلغاة | فرض سقف الإطار، حد معدل مع `mpsc::channel(N)` للضغط العكسي، وإلغاء فوري عبر `tokio::sync::broadcast` |
| **مقابس `docker.sock` و`K8s API Server`** | ربط `docker.sock` يتيح هروبًا فوريًا إلى `root`، و`automountServiceAccountToken: true` يكشف توكن `kube-apiserver` | حظر `docker.sock`، تعطيل `automountServiceAccountToken: false`، تقييد `RBAC`، وعزل الخروج بـ `NetworkPolicy` |
| **`Padding Oracle` وتسريب `Core Dumps`** | `AES-CBC` بتباين أخطاء الحشو يتيح فك التشفير بلا مفتاح؛ وانهيار العملية يكتب الأسرار في `Core Dump` | استخدام **`AEAD`** (`AES-256-GCM`/`ChaCha20-Poly1305`) + تعطيل `Core Dumps` (`RLIMIT_CORE=0` و`PR_SET_DUMPABLE=0`) |

### 5. لماذا تفشل الترقيعات السطحية (`Patch Bypass`) وكيف نبني إصلاحات جذرية؟

| أسلوب تجاوز الترقيع (`Patch Bypass`) | مثال على الترقيع الساذج وكيف يُكسر | الإصلاح الجذري المعماري |
| --- | --- | --- |
| **الترميز المزدوج (`Double Encoding`)** | حظر `../` بينما يُمرَّر `%252e%252e%252f` فيفك الوكيل الطبقة الأولى والتطبيق الثانية | فك الترميز **مرة واحدة فقط** ورفض أي ترميز متعدد الطبقات أو مقاطع `..` بفشل مغلق |
| **تطبيع `Unicode` (`NFKC`)** | حظر `admin` أو `metrics` نصيًا، فيمرّر المهاجم `ａｄｍｉｎ` (`Fullwidth`) الذي يتحوّل بعد `NFKC` إلى `admin` | تطبيق تطبيع **`NFKC`** (عبر `unicode-normalization`) **قبل** فحص السياسة الأمنية، لا بعدها |
| **معاملات المسار (`;`) وتباين الحالة** | حظر `/admin` بـ Regex في الوكيل، فيرسل المهاجم `/admin;x=1` أو `/Admin` أو `//admin` | تنفيذ التفويض **داخل التطبيق نفسه** بعد التطبيع الموحّد (Deny-by-Default) |
| **نقاط النهاية البديلة** | إصلاح `IDOR` في `/api/v2/users/5` ونسيان `/api/v1/users/5` أو نقطة `GraphQL` | فرض التفويض في **طبقة النطاق المشتركة (`Domain Layer`)** + **اختبار تراجع أمني** لكل مسار |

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
    if value_len > max_value { return Err("TLV value exceeds ceiling"); }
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

لفحص تدفق مضغوط على دفعات دون استنفاد الذاكرة، يجمع `StreamingInflationGuard` الحجم التراكمي بالجمع المشبَع (`saturating_add`) ويفرض سقفين معًا: سقفًا مطلقًا للبايتات وسقفًا لنسبة التضخّم، دون تعديل الحالة عند الرفض:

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
        if next_exp > self.max_bytes { return Err(InflationError::ByteCeilingExceeded); }
        let next_comp = self.compressed.saturating_add(comp);
        if next_exp > next_comp.max(1).saturating_mul(self.max_ratio) {
            return Err(InflationError::RatioCeilingExceeded);
        }
        (self.compressed, self.expanded) = (next_comp, next_exp);
        Ok(())
    }
}

let mut g = StreamingInflationGuard { max_bytes: 16_384, max_ratio: 20, compressed: 0, expanded: 0 };
assert!(g.record_chunk(512, 4_096).is_ok());
assert_eq!(g.record_chunk(16, 10_000), Err(InflationError::RatioCeilingExceeded));
assert_eq!(g.record_chunk(2_048, 20_000), Err(InflationError::ByteCeilingExceeded));
println!("StreamingInflationGuard Zip-Bomb limits verified");
// StreamingInflationGuard Zip-Bomb limits verified
```

### 3. تطبيع المسار بـ `NFKC` ورفض مقاطع `..` بفشل مغلق (`Patch Bypass`)

تقع كثير من ترقيعات المسار في خطأين قاتلين: **إهمال تطبيع Unicode (`NFKC`)** فيمرّ `/ｍｅｔｒｉｃｓ` (`Fullwidth`) كمسار عام ثم يُفسَّر لاحقًا كـ `/metrics`، و**إسقاط مقاطع `..` صمتًا بـ `pop()`** مما يخلق تفاوتًا مع الوكيل العكسي.

في الإنتاج طبّق `unicode_normalization::UnicodeNormalization::nfkc` قبل الفحص.

أولًا نحوّل نطاق Fullwidth (`U+FF01..=U+FF5E`) إلى ASCII ونرفض أي حرف تحكم أو غير ASCII:

```rust
fn normalize_nfkc_ascii(raw: &str) -> Result<String, &'static str> {
    raw.chars().map(|c| match c {
        '\u{FF01}'..='\u{FF5E}' => Ok(char::from((c as u32 - 0xFEE0) as u8)),
        c if c.is_ascii() && (c as u8) >= 0x20 && (c as u8) != 0x7f => Ok(c),
        _ => Err("control or non-ASCII confusable rejected"),
    }).collect()
}

assert_eq!(normalize_nfkc_ascii("/ｍｅｔｒｉｃｓ"), Ok("/metrics".into()));
assert!(normalize_nfkc_ascii("/ok\r\n").is_err());
println!("NFKC ASCII normalizer verified");
// NFKC ASCII normalizer verified
```

ثانيًا نُصنّف المسار المطبَّع عبر `classify_route` بحيث نحول النص إلى أحرف صغيرة أولًا ونرفض دون حساسية لحالة الأحرف الترميز المزدوج والبايت الصفري وفواصل الاستعلام والمسار والعبور المرمَّزة (`%25`، `%00`، `%3f`، `%2e%2e`، `%2f`، `%5c`، `%3b`).

وعند ظهور أي مقطع `..` نرفض الطلب فورًا بـ `RejectReason::TraversalSegment` بفشل مغلق بدل حذفه صمتًا بـ `pop()`.

بهذا يتطابق قرار بوابة التوجيه مع الخادم الخلفي دون أي ثغرة تجاوز:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RejectReason { TraversalSegment, EncodedDelimiter }
#[derive(Debug, PartialEq, Eq)]
enum RouteDecision { Public, Internal, Rejected(RejectReason) }

fn classify_route(norm_path: &str) -> RouteDecision {
    let lower = norm_path.to_ascii_lowercase();
    let blocked = ["%25", "%00", "%3f", "%2e%2e", "%2f", "%5c", "%3b"];
    if blocked.iter().any(|pat| lower.contains(pat)) {
        return RouteDecision::Rejected(RejectReason::EncodedDelimiter);
    }
    let mut segs = Vec::new();
    for part in lower.split(['/', '\\']) {
        match part.split(';').next().unwrap_or("") {
            "" | "." => {}
            ".." => return RouteDecision::Rejected(RejectReason::TraversalSegment), // فشل مغلق بدل pop()!
            clean => segs.push(clean),
        }
    }
    if segs.first().is_some_and(|&s| s == "metrics" || s == "debug") {
        RouteDecision::Internal
    } else {
        RouteDecision::Public
    }
}

assert_eq!(classify_route("/health/../metrics"), RouteDecision::Rejected(RejectReason::TraversalSegment));
assert_eq!(classify_route("/metrics%3Ffoo=1"), RouteDecision::Rejected(RejectReason::EncodedDelimiter));
assert_eq!(classify_route("/health/%2e%2e/metrics"), RouteDecision::Rejected(RejectReason::EncodedDelimiter));
assert_eq!(classify_route("/metrics%2fsecret"), RouteDecision::Rejected(RejectReason::EncodedDelimiter));
assert_eq!(classify_route("/metrics%3braw=1"), RouteDecision::Rejected(RejectReason::EncodedDelimiter));
assert_eq!(classify_route("/metrics;raw=1"), RouteDecision::Internal);
println!("Fail-closed traversal RouteDecision verified");
// Fail-closed traversal RouteDecision verified
```

### 4. فحص بتّ الأهمية الحرجة في سجلات `DNS CAA` (`RFC 8659 §4.1.1`)

قبل الانتقال لتحدي `CAA` الكامل في نهاية الدرس، نختبر قاعدة بتّ الأهمية الحرجة على حدة.

يحمل كل سجل `CaaRecord` بايت أعلام `flags: u8` ووسمًا (`tag`) وقيمةً (`value`).

إذا كان الوسم غير معروف وكان بتّ `0x80` مضبوطًا (`flags & 0x80 != 0`)، يجب إغلاق الإصدار فورًا:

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
assert!(has_critical_unknown_tag(&critical)); // بتّ 0x80 يفرض الرفض المغلق
println!("RFC 8659 CAA critical-flag check verified");
// RFC 8659 CAA critical-flag check verified
```

### 5. طبقات حماية التوافر في `Axum` / `tower_http`

تكتمل حماية المعالج بتركيب ثلاث طبقات وسيطة عبر `ServiceBuilder`: سقف حجم الجسم (`RequestBodyLimitLayer`) ضد `OOM DoS`، ومهلة الطلب (`TimeoutLayer`) ضد الاتصالات المعلّقة، وسقف التزامن (`ConcurrencyLimitLayer`) للضغط العكسي (مع تغليفها بـ `HandleErrorLayer` في الإنتاج كما في [الدرس 5.1ب](../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md)):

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
                .layer(RequestBodyLimitLayer::new(1024 * 1024)) // 1 MiB حد أقصى
                .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(10)))
                .layer(ConcurrencyLimitLayer::new(256)),
        )
}
```

حتى مع طبقات `tower_http` الثلاث، يكفي سطر فهرسة واحد غير مفحوص داخل المعالج لإسقاط الخدمة بطلب بحجم 4 بايتات فقط:

### خطأ قريب (Near-Miss): فهرسة غير مفحوصة تُسقط الخادم عند Runtime (`Unauthenticated API Crash`)

الفهرسة المباشرة على شريحة شبكة (`&raw[2..2 + declared_len]`) دون التحقق من الحدود عبر `.get(...)` تسمح لطلب قصير ومُختَلق بإحداث `panic!` وإسقاط الخيط:

```rust
// ❌ [runtime] استخدام الفهرسة المباشرة payload[..declared_len] على طول قادم من الشبكة يسبب panic!
fn parse_unsafe(raw: &[u8]) -> &[u8] {
    let declared_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    &raw[2..2 + declared_len] // panic: range end index 1002 out of range for slice of length 4
}

let malicious_packet = [0x03, 0xE8, b'A', b'B']; // يدّعي طول 1000 بايت لكنه 4 بايتات فقط!
let _ = parse_unsafe(&malicious_packet);
```

**لماذا يفشل؟** في خادم ويب غير مصادَق عليه، طلب واحد بحجم 4 بايتات يُطلق `panic!` في المهمة (أو يُسقط الخادم بأكمله مع `panic = "abort"`). استبدال `[..]` بـ `.get(..)` و`split_at_checked` يحوّل الانهيار إلى `Err` رخيص وآمن.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يمنع `SipHash` هجوم `HashDoS` لكن `Vec::with_capacity` لا يزال خطرًا؟** لأن `HashMap` يوزّع المفاتيح بمفتاح عشوائي لا يعرفه المهاجم، بينما `Vec::with_capacity(n)` يثق بالرقم `n` القادم من الشبكة ويطلب تخصيصه من النظام فورًا قبل استلام أي بايت من البيانات.
- **متى يتوقف `TimeoutLayer` في `tower` وحده ضد `Slowloris`؟** `TimeoutLayer` يقيس زمن تنفيذ المعالج بعد اكتمال قراءة الرؤوس؛ إذا أبطأ المهاجم إرسال ترويسات HTTP نفسها، فأنت بحاجة إلى **`http1_header_read_timeout`** في `hyper` بالإضافة إلى حدود الوكيل العكسي.

## خطأ شائع

> **الخطأ:** استبدال `HashMap` الافتراضي بـ `FxHashMap` في خادم ويب عام على مفاتيح غير موثوقة، أو إسقاط مقاطع `..` بـ `pop()` صمتًا دون تطبيع `NFKC` أو اختبار تراجع.
> **التصحيح:** أبقِ `SipHash` (الافتراضي في `std::collections::HashMap`) ضد `HashDoS`، طبّق تطبيع `NFKC` وارفض `..` بفشل مغلق، وأضف لكل ثغرة مُصلَحة اختبار تراجع يفشل تلقائيًا إن عادت الثغرة.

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
    if ca.is_empty() { return false; }
    let (mut has_issue_policy, mut matched_issue) = (false, false);
    for rec in records {
        let is_issue = rec.tag.eq_ignore_ascii_case("issue");
        let is_known_tag = is_issue || rec.tag.eq_ignore_ascii_case("issuewild") || rec.tag.eq_ignore_ascii_case("iodef");
        if !is_known_tag {
            if rec.flags & 0x80 != 0 { return false; } // RFC 8659 §4.1.1
            continue;
        }
        if !is_issue { continue; }
        has_issue_policy = true;
        let issuer = rec.value.split(';').next().unwrap_or("").trim();
        if !issuer.is_empty() && issuer.eq_ignore_ascii_case(ca) { matched_issue = true; }
    }
    !has_issue_policy || matched_issue
}

let only_iodef = [CaaRecord { flags: 0, tag: "iodef", value: "mailto:sec@example.com" }];
assert!(is_ca_authorized("letsencrypt.org", &[]) && is_ca_authorized("letsencrypt.org", &only_iodef));
assert!(!is_ca_authorized("letsencrypt.org", &[CaaRecord { flags: 0, tag: "issue", value: ";" }]));
let policy = [CaaRecord { flags: 0x80, tag: "issue", value: "letsencrypt.org; validationmethods=dns-01" }];
assert!(is_ca_authorized("LETSENCRYPT.ORG", &policy) && !is_ca_authorized("rogue-ca.example", &policy));
let crit_unknown = [
    CaaRecord { flags: 0, tag: "issue", value: "letsencrypt.org" },
    CaaRecord { flags: 0x80, tag: "futureext", value: "strict=1" },
];
let non_crit = [
    CaaRecord { flags: 0, tag: "issue", value: "letsencrypt.org" },
    CaaRecord { flags: 0x00, tag: "futureext", value: "hint=1" },
];
assert!(!is_ca_authorized("letsencrypt.org", &crit_unknown) && is_ca_authorized("letsencrypt.org", &non_crit));
println!("CAA issuer policy validator verified");
// CAA issuer policy validator verified
```

</details>

---

- امنع **Subdomain Takeover** بحذف سجلات DNS قبل الموارد السحابية، وقيّد إصدار الشهادات بسجلات **`DNS CAA` (`RFC 8659`)** مع الرفض المغلق عند بتّ الأهمية الحرجة (`flags & 0x80 != 0`).
- حصّن التوافر ضد **DoS وانهيار الـ API**: لا `unwrap()` ولا فهرسة غير مفحوصة على مدخلات الشبكة، أبقِ `SipHash` ضد `HashDoS`، وافرض حدود `RequestBodyLimitLayer` و`StreamingInflationGuard` و`TimeoutLayer` و`ConcurrencyLimitLayer`.
- اهزم **Patch Bypass** بتطبيع `NFKC` قبل الفحص ورفض مقاطع `..` بفشل مغلق، مع الإصلاح الجذري في طبقة النطاق وتثبيت اختبار تراجع أمني لكل ثغرة.

**المصادر:** [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)، [OWASP Subdomain Takeover Guidance (WSTG)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)، [RFC 8659 (DNS CAA Resource Record)](https://www.rfc-editor.org/rfc/rfc8659)، [NVD `CVE-2023-44487` (`HTTP/2 Rapid Reset`)](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)، [NVD `CVE-2024-27316` (`HTTP/2 CONTINUATION Flood`)](https://nvd.nist.gov/vuln/detail/CVE-2024-27316)، [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)، [`docs.rs/tower-http` (`RequestBodyLimitLayer` & `TimeoutLayer`)](https://docs.rs/tower-http/)، [Rust `std::collections::HashMap` SipHash Docs](https://doc.rust-lang.org/std/collections/struct.HashMap.html) | **السابق:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) | **التالي:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](07-owasp-2020-2026-matrix-and-rust-defenses.md) | **الدليل:** [دليل المستوى](./README.md)
