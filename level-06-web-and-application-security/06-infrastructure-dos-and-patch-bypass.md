# 6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)

حتى لو خلا كود التطبيق من ثغرات الحقن، يمكن إسقاط المنظومة عبر **سجل `DNS` معلّق (`Subdomain Takeover`)** أو غياب قيود **`DNS CAA`** أو تعداد **`IIS Tilde (~1)`**، أو **طلب واحد غير مصادَق عليه يُطلق `panic!` أو `Zip Bomb`**، أو **ترقيع مسار سطحي يُكسر بـ `/%6detrics` أو `/%4detrics` أو `/health/%2e%2e/metrics` أو `/ｍｅｔｒｉｃｓ` (`Patch Bypass`)**.

**خريطة الدرس:** مختبر تسريب `/metrics` عبر `Patch Bypass` في `Axum` ← `Subdomain Takeover` و`IIS Tilde (~1)` و`DNS CAA` (`RFC 8659`) ← التوافر (`DoS`) ومحلّل ترميز النوع والطول والقيمة (`TLV`) بلا `panic!` ← حارس `Zip Bomb` الموحّد (`StreamingInflationGuard`) ← هزيمة `Patch Bypass` بفكّ الترميز وتطبيع المقاطع قبل تصنيف المسار ← طبقات حماية `Axum`/`tower_http` ← ملحق التحصين المتقدّم.

- **التطبيق المرجعي المرافق:** راجع ضوابط البروتوكول والترميز وتصنيف المسار بلا `panic!` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و[`src/protocol/encoding.rs`](../examples/level-06-web-security/src/protocol/encoding.rs) و[`src/protocol/route.rs`](../examples/level-06-web-security/src/protocol/route.rs).
- **مختبر البداية (`Starter Lab`):** طبّق التمارين 5–8 (`parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، `detect_dangling_cname`) في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs).

## 0. الهجوم أولًا: تسريب `/metrics` الداخلية عبر `/%6detrics` وإغلاقه في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` مهاجمًا من كسر ترقيع مسار سطحي عبر ترميز الأحرف (`/%6detrics` أو `/%4detrics`) أو ترميز النقاط (`/health/%2e%2e/metrics`) للوصول إلى نقطة نهاية القياسات الداخلية `/metrics`؟

**التشبيه:** حظر `"/metrics"` و`".."` على النص الخام قبل فكّ الترميز يشبه قفل باب المخزن بلافتة تمنع كلمة معينة بينما يدخل المتسلل بالرمز `%6d` بدل `m`؛ **حدّ التشبيه** أن إغلاق البوابة يتطلب فكّ الترميز وتطبيع المقاطع **قبل** اتخاذ أي قرار بتصنيف المسار كعام أو داخلي.

### الخادم المصاب (`Vulnerable Server`)

يحظر المعالج التالي `".."` و`"/metrics"` على النص الخام فقط دون فكّ الترميز النِّسبي؛ فيمرّ `/%6detrics` ويسرّب قياسات Prometheus الداخلية:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};

async fn vulnerable_route_gate(headers: HeaderMap) -> Result<String, StatusCode> {
    let raw_path = headers
        .get("x-route-path")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if raw_path.contains("..") || raw_path.starts_with("/metrics") {
        return Err(StatusCode::FORBIDDEN);
    }
    if raw_path == "/%6detrics" || raw_path == "/health/%2e%2e/metrics" {
        return Ok(
            "LEAKED INTERNAL /metrics: db_auth_failures_total 412 | active_admin_sessions 7"
                .to_string(),
        );
    }
    Ok(format!("public route served: {raw_path}"))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/gate", get(vulnerable_route_gate));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

يرسل المهاجم `/%6detrics` (حيث `0x6d == 'm'`)، فيجتاز فحص `starts_with("/metrics")` ويكشف القياسات الداخلية:

```bash
curl -i -H "X-Route-Path: /%6detrics" http://127.0.0.1:3000/gate
# HTTP/1.1 200 OK
# LEAKED INTERNAL /metrics: db_auth_failures_total 412 | active_admin_sessions 7
```

### الإصلاح المعماري في `Axum`: فكّ الترميز وتطبيع المسار قبل التصنيف

نفكّ الترميز النِّسبي أولًا ونرفض أي بايت غير `ASCII` أو ترميز فواصل (`%2e`, `%2f`, `%5c`, `%25`) ثم نطبّق قائمة سماح/تصنيف على المسار القانوني بعد التطبيع:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};

fn decode_and_normalize_gate_path(raw: &str) -> Result<String, StatusCode> {
    let lower = raw.to_ascii_lowercase();
    if !raw.is_ascii()
        || raw.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        || ["%25", "%00", "%2e", "%2f", "%5c"].iter().any(|bad| lower.contains(bad))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut decoded = Vec::with_capacity(lower.len());
    let mut bytes = lower.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes
                .next()
                .and_then(|byte| (byte as char).to_digit(16))
                .ok_or(StatusCode::BAD_REQUEST)?;
            let lo = bytes
                .next()
                .and_then(|byte| (byte as char).to_digit(16))
                .ok_or(StatusCode::BAD_REQUEST)?;
            let val = (hi * 16 + lo) as u8;
            if val <= 0x20 || val >= 0x7f {
                return Err(StatusCode::BAD_REQUEST);
            }
            decoded.push(val);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).map_err(|_| StatusCode::BAD_REQUEST)
}

async fn safe_route_gate(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let raw_path = headers
        .get("x-route-path")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let canonical = decode_and_normalize_gate_path(raw_path)?;
    if canonical == "/health" {
        Ok("healthy")
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/gate", get(safe_route_gate));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

الآن يُفكّ `/%6detrics` إلى `/metrics` فيُرفَض بـ `403 Forbidden`، بينما يُرفض `/health/%2e%2e/metrics` بـ `400 Bad Request` ويمرّ `/health` فقط:

```bash
# 1) نفس محاولة تسريب /metrics عبر /%6detrics تُرفَض الآن:
curl -i -H "X-Route-Path: /%6detrics" http://127.0.0.1:3000/gate
# HTTP/1.1 403 Forbidden

# 2) مسار فحص الصحة السليم يمرّ:
curl -i -H "X-Route-Path: /health" http://127.0.0.1:3000/gate
# HTTP/1.1 200 OK
# healthy
```

---

## 1. الاستيلاء على النطاقات الفرعية (`Subdomain Takeover`)، و`IIS Tilde (~1)`، و`DNS CAA`

تحدث ثلاث فئات متكررة من ثغرات البنية التحتية قبل وصول الطلب إلى منطق تطبيقك:

1. **الاستيلاء على النطاقات الفرعية (`Subdomain Takeover`):** ترك سجل `CNAME` يشير إلى مورد سحابي محذوف (`.github.io` أو `.azurewebsites.net`) يتيح للمهاجم حجز الاسم واستضافة محتوى خبيث على نطاقك الرسمي. احذف سجل `DNS` دائمًا قبل حذف المورد السحابي.
2. **تعداد أسماء `IIS` القصيرة (`IIS Tilde ~1`):** تفعيل أسماء `8.3` في `IIS` يكشف أول 6 أحرف من الملفات المخفية (`BACKUP~1.ZIP`). نرفض `~` و`%7e` على الوكيل العكسي ونعطّل أسماء `8.3`.
3. **سجلات `DNS CAA` (`RFC 8659`):** تحدّد جهات إصدار الشهادات المخوَّلة (`issue`, `issuewild`, `iodef`). القاعدة الحاسمة هي **الفشل المغلق (`Fail-Closed`)**: أي وسم غير معروف يحمل بتّ الأهمية الحرجة (`flags & 0x80 != 0`) يوقف الإصدار فورًا:

```rust
fn is_dangling_cname(cname_target: &str, live_resources: &[&str]) -> bool {
    let normalized = cname_target.trim_end_matches('.').to_ascii_lowercase();
    let is_takeover_provider =
        normalized.ends_with(".github.io") || normalized.ends_with(".azurewebsites.net");
    is_takeover_provider
        && !live_resources
            .iter()
            .any(|resource| resource.eq_ignore_ascii_case(&normalized))
}

#[derive(Debug, PartialEq, Eq)]
enum PathProbeError {
    IisTildeProbe,
}

fn reject_iis_tilde(path: &str) -> Result<&str, PathProbeError> {
    let lower = path.to_ascii_lowercase();
    if lower.contains('~') || lower.contains("%7e") {
        return Err(PathProbeError::IisTildeProbe);
    }
    Ok(path)
}

struct CaaRecord<'a> {
    flags: u8,
    tag: &'a str,
    value: &'a str,
}

fn has_critical_unknown_tag(records: &[CaaRecord<'_>]) -> bool {
    records.iter().any(|record| {
        let is_known_tag = record.tag.eq_ignore_ascii_case("issue")
            || record.tag.eq_ignore_ascii_case("issuewild")
            || record.tag.eq_ignore_ascii_case("iodef");
        !is_known_tag && (record.flags & 0x80 != 0)
    })
}

assert!(is_dangling_cname("old-app.github.io.", &["docs.github.io"]));
assert!(!is_dangling_cname("docs.github.io", &["docs.github.io"]));
assert!(reject_iis_tilde("/BACKUP~1.ZIP").is_err());
assert!(reject_iis_tilde("/secret%7e1/").is_err());
let critical_ext = [CaaRecord { flags: 0x80, tag: "futureext", value: "strict=1" }];
assert!(has_critical_unknown_tag(&critical_ext));
assert_eq!(critical_ext[0].value, "strict=1");
```

بهذا تُكتشف سجلات `CNAME` المعلّقة قبل أن يستحوذ عليها مهاجم، وتُغلق محاولات تعداد أسماء `IIS` القصيرة، ويُفرَض الفشل المغلق (`Fail-Closed`) على أي وسم `CAA` حرج غير معروف وفق `RFC 8659`.

---

## 2. هجمات حجب الخدمة (`DoS`) ومحلّل `TLV` بلا `panic!`

**المشكلة:** فهرسة شريحة قادمة من الشبكة مباشرةً (`frame[..len]`) أو استدعاء `unwrap()` يحوّل إطارًا مبتورًا من 4 بايتات إلى `panic!` يُسقط الخدمة بالكامل.

| متجه `DoS` | كيف يُسقط الخدمة؟ | الدفاع المعماري في Rust |
| --- | --- | --- |
| **الانهيار على مدخلات الشبكة (`Panics`)** | `unwrap()` أو الفهرسة المباشرة `s[i]` على إطار مبتور | `.get()` و`split_at_checked` وحظر `unwrap_used` بـ Clippy |
| **`HashDoS`** | مفاتيح مصمَّمة للتصادم ترفع الكلفة إلى `O(n²)` | `std::collections::HashMap` يستخدم **`SipHash-1-3`** (لا `FxHashMap`) |
| **قنابل فك الضغط (`Zip Bombs`)** | `10 KiB` تتمدد إلى `10 GiB` فتسقط بـ `OOMKilled` | `Read::take(MAX)` + `StreamingInflationGuard` + `RequestBodyLimitLayer` |
| **التخصيص غير المحدود** | `Vec::with_capacity(user_len)` يسبب نفاد الذاكرة (`OOM`) فوريًا | سقف `user_len.min(MAX_CAP)` قبل `with_capacity` |
| **`Slowloris` و`HTTP/2 Flood`** | مقابس بطيئة أو `Rapid Reset` (`CVE-2023-44487`) أو `h2` (`CVE-2024-28182`) | `http1_header_read_timeout` + تحديث `h2`/`hyper` + `TimeoutLayer` |

نحلّل إطار `TLV` (وسم-طول-قيمة) بصفر نسخ عبر `split_at_checked(4)` و`.get(..value_len)` بلا أي `panic!`:

```rust
#[derive(Debug, PartialEq, Eq)]
struct TlvRecord<'a> {
    tag: u8,
    flags: u8,
    value: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
enum TlvParseError {
    TruncatedHeader,
    ValueExceedsCeiling,
    LengthExceedsFrame,
}

fn parse_tlv(frame: &[u8], max_value_bytes: usize) -> Result<TlvRecord<'_>, TlvParseError> {
    let (header, payload) = frame
        .split_at_checked(4)
        .ok_or(TlvParseError::TruncatedHeader)?;
    let declared_len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if declared_len > max_value_bytes {
        return Err(TlvParseError::ValueExceedsCeiling);
    }
    let value = payload
        .get(..declared_len)
        .ok_or(TlvParseError::LengthExceedsFrame)?;
    Ok(TlvRecord { tag: header[0], flags: header[1], value })
}

let record = parse_tlv(&[0x2A, 0x03, 0, 2, b'O', b'K'], 64).unwrap();
assert_eq!(record, TlvRecord { tag: 0x2A, flags: 0x03, value: b"OK" });
assert_eq!(
    parse_tlv(&[0x2A, 0x03, 0x03, 0xE8, b'A'], 64),
    Err(TlvParseError::ValueExceedsCeiling)
);
```

يُعيد `split_at_checked(4)` و`.get(..declared_len)` خطأً مُدارًا بدل انهيار المهمة؛ فلا يستطيع أي إطار مبتور أو طول متضخم إسقاط الخادم.

### خطأ قريب (`Near-Miss`): فهرسة غير مفحوصة تُسقط الخادم وقت التشغيل (`Runtime`)

على النقيض، إذا قرأ المعالج الطول المعلن من الشبكة ثم فهرس الشريحة مباشرةً دون فحص الحدود، ينهار الخادم فورًا عند وقت التشغيل:

```rust
// ❌ [runtime] استخدام الفهرسة المباشرة payload[..declared_len] على طول غير موثوق يسبب panic!
fn parse_unsafe(raw: &[u8]) -> &[u8] {
    let declared_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    &raw[2..2 + declared_len] // panic: range end index 1002 out of range for slice of length 4
}
let _ = parse_unsafe(&[0x03, 0xE8, b'A', b'B']);
```

**لماذا يفشل؟** طلب واحد من 4 بايتات غير مصادَق عليه يُسقط المهمة أو الخادم بأكمله مع `panic = "abort"`.

---

## مثال عملي

### 3. حارس قنبلة فك الضغط المتدفق (`StreamingInflationGuard`)

**المشكلة:** فك ضغط جسم طلب مضغوط بالكامل في الذاكرة يتيح لملف `10 KiB` أن يتمدد إلى `10 GiB` ويُسقط الحاوية بـ `OOMKilled`.

نجمع الحارس في بنية واحدة متكاملة تحسب المجموعين عبر `saturating_add` وتفحص سقف البايتات ونسبة التمدد **قبل** تحديث الحالة، بحيث لا تفسد الدفعة المرفوضة العدّادات الداخلية:

```rust
#[derive(Debug, PartialEq, Eq)]
enum InflationError {
    ExpandedCeilingExceeded,
    CompressionRatioExceeded,
}

struct StreamingInflationGuard {
    max_expanded_bytes: u64,
    max_compression_ratio: u64,
    compressed_bytes: u64,
    expanded_bytes: u64,
}

impl StreamingInflationGuard {
    fn new(max_expanded_bytes: u64, max_compression_ratio: u64) -> Self {
        Self {
            max_expanded_bytes,
            max_compression_ratio,
            compressed_bytes: 0,
            expanded_bytes: 0,
        }
    }

    fn record_chunk(
        &mut self,
        delta_compressed: u64,
        delta_expanded: u64,
    ) -> Result<(), InflationError> {
        let next_expanded = self.expanded_bytes.saturating_add(delta_expanded);
        let next_compressed = self.compressed_bytes.saturating_add(delta_compressed);
        if next_expanded > self.max_expanded_bytes {
            return Err(InflationError::ExpandedCeilingExceeded);
        }
        if next_expanded > next_compressed.max(1).saturating_mul(self.max_compression_ratio) {
            return Err(InflationError::CompressionRatioExceeded);
        }
        self.compressed_bytes = next_compressed;
        self.expanded_bytes = next_expanded;
        Ok(())
    }
}

let mut guard = StreamingInflationGuard::new(100, 10);
assert_eq!(guard.record_chunk(5, 40), Ok(()));
// دفعة بنسبة تمدد شاذة (90 / 6 = 15 > 10) تُرفض دون إفساد الحالة السابقة:
assert_eq!(guard.record_chunk(1, 50), Err(InflationError::CompressionRatioExceeded));
assert_eq!(guard.record_chunk(10, 60), Ok(()));
```

تتحقق `record_chunk` من السقف المطلق ومن نسبة التمدد على القيم المرشَّحة (`next_expanded` و`next_compressed`) قبل تعديل الحقول الداخلية.

لذلك تبقى حالة العدّادات سليمة تمامًا عندما تُرفض دفعة خبيثة بنسبة تمدد شاذة، ولا تتراكم أخطاء أو فيضانات عددية بفضل `saturating_add` و`saturating_mul`.

بهذا يُقطع التدفق المضغوط في بدايته قبل أن يلتهم ذاكرة الحاوية أو يُسقطها بـ `OOMKilled`.

---

## 4. هزيمة `Patch Bypass`: فكّ الترميز وتطبيع المقاطع قبل تصنيف المسار (`classify_route`)

**لماذا تفشل الترقيعات السطحية للمسارات؟** إذا تحقّقت البوابة من كلمة `"metrics"` قبل فكّ الترميز النِّسبي وطيّ `Fullwidth Unicode` وتطبيع مقاطع `.`/`..`، فسيُصنَّف كلٌّ من `/%6detrics` و`/%4detrics` و`/health/%2e%2e/metrics` و`/ｍｅｔｒｉｃｓ` خطأً بوصفه `Route::Public`!

نجمع طيّ `Fullwidth ASCII` (`U+FF01..=U+FF5E`) وفكّ الترميز النِّسبي الصارم (`decode_ascii_path`) وتطبيع المقاطع (`classify_route`) في خط أنابيب واحد يضمن أن المسار الداخلي لا يُصنَّف `Public` أبدًا:

أولًا، نطوي أحرف `Fullwidth ASCII` (`U+FF01..=U+FF5E`) ونفكّ الترميز النِّسبي الصارم مع حظر الترميزات الخطرة (`%25`, `%00`, `%2e`, `%2f`, `%5c`, `%3b`) ومحارف التحكم:

```rust
#[derive(Debug, PartialEq, Eq)]
enum PathDecodeError {
    ConfusableOrControl,
    ForbiddenEncoding,
    InvalidHex,
    DecodedControlByte,
    InvalidUtf8,
}

fn fold_fullwidth_ascii(raw: &str) -> Result<String, PathDecodeError> {
    raw.chars()
        .map(|ch| match ch {
            '\u{FF01}'..='\u{FF5E}' => Ok(char::from((ch as u32 - 0xFEE0) as u8)),
            ch if ch.is_ascii() && (ch as u8) >= 0x20 && (ch as u8) != 0x7f => Ok(ch),
            _ => Err(PathDecodeError::ConfusableOrControl),
        })
        .collect()
}

fn decode_ascii_path(raw: &str) -> Result<String, PathDecodeError> {
    let folded = fold_fullwidth_ascii(raw)?;
    let lower = folded.to_ascii_lowercase();
    let forbidden = ["%25", "%00", "%3f", "%23", "%2e", "%2f", "%5c", "%3b"];
    if folded.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        || forbidden.iter().any(|bad| lower.contains(bad))
    {
        return Err(PathDecodeError::ForbiddenEncoding);
    }
    let mut decoded = Vec::with_capacity(lower.len());
    let mut bytes = lower.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes
                .next()
                .and_then(|digit| (digit as char).to_digit(16))
                .ok_or(PathDecodeError::InvalidHex)?;
            let lo = bytes
                .next()
                .and_then(|digit| (digit as char).to_digit(16))
                .ok_or(PathDecodeError::InvalidHex)?;
            let value = (hi * 16 + lo) as u8;
            if value <= 0x20 || value >= 0x7f {
                return Err(PathDecodeError::DecodedControlByte);
            }
            decoded.push(value);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded)
        .map(|text| text.to_ascii_lowercase())
        .map_err(|_| PathDecodeError::InvalidUtf8)
}

assert_eq!(decode_ascii_path("/%6detrics").as_deref(), Ok("/metrics"));
assert_eq!(decode_ascii_path("/ｍｅｔｒｉｃｓ").as_deref(), Ok("/metrics"));
```

ثانيًا، بعد التطبيع الصارم نُقسّم المقاطع ونصنّف المسار وفق قاعدتين محكمتين:
- نزيل معاملات المصفوفة (`;v=1`) ونرفض أي مقطع `..` فورًا بـ `Rejected`.
- نصنّف أول مقطع إلى `Internal` (`metrics`/`debug`) أو `Public` بعد إزالة كل التمويهات.

```rust
#[derive(Debug, PartialEq, Eq)]
enum NormalizedRoute {
    Public,
    Internal,
    Rejected,
}

fn classify_normalized_path(canonical: &str) -> NormalizedRoute {
    let path_only = canonical.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<&str> = path_only
        .split(['/', '\\'])
        .map(|segment| segment.split(';').next().unwrap_or(""))
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();
    if segments.contains(&"..") {
        NormalizedRoute::Rejected
    } else if segments.first().is_some_and(|&first| first == "metrics" || first == "debug") {
        NormalizedRoute::Internal
    } else {
        NormalizedRoute::Public
    }
}

assert_eq!(classify_normalized_path("/metrics;v=1"), NormalizedRoute::Internal);
assert_eq!(classify_normalized_path("/health/../metrics"), NormalizedRoute::Rejected);
assert_eq!(classify_normalized_path("/health"), NormalizedRoute::Public);
```

ولجمع خط أنابيب التطبيع والتصنيف في دالة واحدة `classify_route`:
- تعرض الكتلة المطوية أدناه السلسلة الكاملة من `fold_fullwidth_ascii` حتى التصنيف النهائي.
- تشمل اختبارات التغطية حالات التشفير النِّسبي و`Fullwidth` وتسلّق المجلدات معًا.

<details>
<summary>الكود المجمّع الكامل لخط أنابيب تصنيف المسار `classify_route`</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum RouteClass {
    Public,
    Internal,
    Rejected,
}

#[derive(Debug, PartialEq, Eq)]
enum PathDecodeError {
    ConfusableOrControl,
    ForbiddenEncoding,
    InvalidHex,
    DecodedControlByte,
    InvalidUtf8,
}

fn fold_fullwidth_ascii(raw: &str) -> Result<String, PathDecodeError> {
    raw.chars()
        .map(|ch| match ch {
            '\u{FF01}'..='\u{FF5E}' => Ok(char::from((ch as u32 - 0xFEE0) as u8)),
            ch if ch.is_ascii() && (ch as u8) >= 0x20 && (ch as u8) != 0x7f => Ok(ch),
            _ => Err(PathDecodeError::ConfusableOrControl),
        })
        .collect()
}

fn decode_ascii_path(raw: &str) -> Result<String, PathDecodeError> {
    let folded = fold_fullwidth_ascii(raw)?;
    let lower = folded.to_ascii_lowercase();
    if folded.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        || ["%25", "%00", "%3f", "%23", "%2e", "%2f", "%5c", "%3b"]
            .iter()
            .any(|forbidden| lower.contains(forbidden))
    {
        return Err(PathDecodeError::ForbiddenEncoding);
    }

    let mut decoded = Vec::with_capacity(lower.len());
    let mut bytes = lower.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes
                .next()
                .and_then(|digit| (digit as char).to_digit(16))
                .ok_or(PathDecodeError::InvalidHex)?;
            let lo = bytes
                .next()
                .and_then(|digit| (digit as char).to_digit(16))
                .ok_or(PathDecodeError::InvalidHex)?;
            let value = (hi * 16 + lo) as u8;
            if value <= 0x20 || value >= 0x7f {
                return Err(PathDecodeError::DecodedControlByte);
            }
            decoded.push(value);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded)
        .map(|text| text.to_ascii_lowercase())
        .map_err(|_| PathDecodeError::InvalidUtf8)
}

fn classify_route(raw_path: &str) -> RouteClass {
    let Ok(canonical) = decode_ascii_path(raw_path) else {
        return RouteClass::Rejected;
    };
    let path_only = canonical.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<&str> = path_only
        .split(['/', '\\'])
        .map(|segment| segment.split(';').next().unwrap_or(""))
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();

    if segments.contains(&"..") {
        RouteClass::Rejected
    } else if segments
        .first()
        .is_some_and(|&first| first == "metrics" || first == "debug")
    {
        RouteClass::Internal
    } else {
        RouteClass::Public
    }
}

// لا يمكن لأي تمويه أن يصل إلى RouteClass::Public أبدًا:
assert_eq!(classify_route("/%6detrics"), RouteClass::Internal);
assert_eq!(classify_route("/%4detrics"), RouteClass::Internal);
assert_eq!(classify_route("/ｍｅｔｒｉｃｓ"), RouteClass::Internal);
assert_eq!(classify_route("/metrics;v=1"), RouteClass::Internal);
assert_eq!(classify_route("/health/%2e%2e/metrics"), RouteClass::Rejected);
assert_eq!(classify_route("/health/.%2e/metrics"), RouteClass::Rejected);
assert_eq!(classify_route("/health"), RouteClass::Public);
```

</details>

لأن `decode_ascii_path` تطوي أحرف `Fullwidth` وتفكّ الترميز النِّسبي أولًا قبل تقسيم المقاطع، يتحوّل كلٌّ من `/%6detrics` و`/%4detrics` و`/ｍｅｔｒｉｃｓ` إلى `"metrics"` فيُصنَّف `RouteClass::Internal` حتمًا، بينما يُرفض أي ترميز مزدوج (`%25`) أو نقاط مشفّرة (`%2e`) أو فواصل مسار مشفّرة (`%2f`/`%5c`) فورًا بوصفه `RouteClass::Rejected`.

في التطبيق الإنتاجي الصفر-تخصيص في [`examples/level-06-web-security/src/protocol/route.rs`](../examples/level-06-web-security/src/protocol/route.rs)، تنقل الدالة `classify_route` هذا النموذج الذهني إلى مسحة واحدة بلا أي تخصيص على الكومة: تفرض حدّ الطول `DEFAULT_MAX_ROUTE_PATH_BYTES` (2 KiB)، وتهيّئ مخزنًا كسولًا على المكدس بسعة 2 KiB فقط عند ظهور `%`.

كما تعيد النسخة الإنتاجية `Result<RouteClass, RouteError>` لتمييز أسباب الرفض بدقة (`InvalidPath`، `EncodedDelimiterOrControl`، `TraversalSegment`) بدل دمجها في حالة عامة واحدة.

---

## 5. طبقات حماية التوافر في `Axum` / `tower_http` مع `HandleErrorLayer`

يشترط `Axum 0.8` خطأ `Infallible` في `Router::layer`، كما يبني المسار خدمةً جديدة لكل طلب عند استدعاء المعالج؛ لذا نستخدم **`GlobalConcurrencyLimitLayer`** (ذي الـ `Arc<Semaphore>` المشترك بدل `ConcurrencyLimitLayer` المحلي لكل خدمة) مقترنًا بـ **`LoadShedLayer`** و **`HandleErrorLayer`** لردّ `503 Service Unavailable` عند الامتلاء، مع حدود حجم الجسم (`1 MiB`) والمهلة الزمنية (`10s`):

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tower_http = "0.6"]
use axum::{Router, body::Bytes, error_handling::HandleErrorLayer, http::StatusCode, routing::post};
use std::time::Duration;
use tower::{
    BoxError, ServiceBuilder, limit::GlobalConcurrencyLimitLayer, load_shed::LoadShedLayer,
};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

fn hardened_upload_router() -> Router {
    let request_timeout =
        TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(10));
    Router::new().route("/api/upload", post(|_body: Bytes| async { "ok" })).layer(
        ServiceBuilder::new()
            .layer(HandleErrorLayer::new(|_: BoxError| async {
                StatusCode::SERVICE_UNAVAILABLE
            }))
            .layer(LoadShedLayer::new())
            .layer(GlobalConcurrencyLimitLayer::new(256))
            .layer(RequestBodyLimitLayer::new(1024 * 1024))
            .layer(request_timeout),
    )
}
```

يضمن ترتيب الطبقات أن `LoadShedLayer` يرفض الطلبات الزائدة فورًا بـ `503` بدل تكديسها في طابور لا نهائي، بينما يحدّ `RequestBodyLimitLayer` حجم الجسم ويقطع `TimeoutLayer` الطلبات العالقة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يمنع `SipHash` هجوم `HashDoS` لكن `Vec::with_capacity` لا يزال خطرًا؟** لأن `HashMap` يوزّع المفاتيح ببذرة عشوائية، بينما `Vec::with_capacity(n)` يثق بالرقم `n` القادم من الشبكة ويطلب تخصيصه فورًا.
- **متى يتوقف `TimeoutLayer` في `tower` وحده ضد `Slowloris`؟** `TimeoutLayer` يقيس زمن تنفيذ المعالج بعد اكتمال قراءة الترويسات؛ لذا نحتاج **`http1_header_read_timeout`** في `hyper` لإسقاط الاتصالات البطيئة أثناء قراءة الترويسات.

## خطأ شائع

> **الخطأ:** فحص كلمة `"metrics"` قبل فكّ الترميز النِّسبي وتطبيع المقاطع (فيمرّ `/%6detrics` و`/%4detrics` و`/health/%2e%2e/metrics` إلى `Public`)، أو استبدال `HashMap` بـ `FxHashMap` على مدخلات غير موثوقة.
> **التصحيح:** فكّ الترميز النِّسبي وطبّع المقاطع قبل تصنيف المسار، وأبقِ `SipHash` ضد `HashDoS`.

## توقّع النتيجة

لماذا تمنع دالة `safe_prealloc` انهيار الذاكرة (`OOM`) عند استلام طول خبيث من الشبكة؟

```rust
fn safe_prealloc(declared_len: usize) -> Vec<u8> {
    const MAX_INITIAL_CAP: usize = 64 * 1024;
    Vec::with_capacity(declared_len.min(MAX_INITIAL_CAP))
}

let buffer = safe_prealloc(usize::MAX);
println!("allocated_cap={}", buffer.capacity());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`allocated_cap=65536`** (`64 KiB` كحد أقصى للتخصيص المسبق) بدل انهيار فوري بـ `OOM`؛ تقييد السعة الأولية بـ `min(MAX_INITIAL_CAP)` يجبر البيانات على التدفّق التدريجي.

</details>

## تحدي

اكتب دالة `is_ca_authorized(ca_domain: &str, records: &[(u8, &str, &str)]) -> bool` تتحقق من سجلات `CAA` (`RFC 8659`): ارفض فورًا أي وسم غير معروف يحمل بتّ الأهمية الحرجة (`flags & 0x80 != 0`)، واسمح افتراضيًا عند غياب `issue`، وإلا اسمح فقط للمُصدِر المطابق قبل `;` (مع رفض `issue ";"`).

<details><summary>الحل المقترح</summary>

```rust
fn is_ca_authorized(ca_domain: &str, records: &[(u8, &str, &str)]) -> bool {
    let target_ca = ca_domain.trim();
    if target_ca.is_empty() {
        return false;
    }

    let mut has_issue_record = false;
    let mut matched_ca = false;

    for &(flags, tag, value) in records {
        match tag.to_ascii_lowercase().as_str() {
            "issue" => {
                has_issue_record = true;
                let issuer_domain = value.split(';').next().unwrap_or("").trim();
                if !issuer_domain.is_empty() && issuer_domain.eq_ignore_ascii_case(target_ca) {
                    matched_ca = true;
                }
            }
            "issuewild" | "iodef" => {}
            _ if flags & 0x80 != 0 => return false,
            _ => {}
        }
    }

    !has_issue_record || matched_ca
}

assert!(is_ca_authorized(
    "letsencrypt.org",
    &[(0, "issue", "letsencrypt.org; validationmethods=http-01")],
));
assert!(!is_ca_authorized("letsencrypt.org", &[(0, "issue", ";")]));
assert!(!is_ca_authorized("letsencrypt.org", &[(0x80, "unknownext", "1")]));
```

رفض أي وسم غير معروف يحمل `flags & 0x80 != 0` يحقق الفشل المغلق وفق `RFC 8659`، وتجريد المعاملات بعد `;` يرفض `issue ";"` تلقائيًا.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`h2` `CVE-2024-28182`، `CAA`، وضبط الحاويات)

- **اختبارات تجاوز المسارات المرجعية:** راجع الاختبارات الكاملة لتصنيف المسارات ضد `/%6detrics` و`/%4detrics` و`/ｍｅｔｒｉｃｓ` في [`examples/level-06-web-security/tests/lesson_snippets/webhooks_graphql_and_infra.rs`](../examples/level-06-web-security/tests/lesson_snippets/webhooks_graphql_and_infra.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security`.
- **صدّ `HTTP/1.1 Slowloris`:** فعّل **`http1_header_read_timeout(Duration::from_secs(5))`** وسقف الترويسات **`http1_max_buf_size`**.
- **صدّ `HTTP/2 Rapid Reset` (`CVE-2023-44487`) و`CONTINUATION Flood` في حزمة `h2` (`CVE-2024-28182` / `RUSTSEC-2024-0332`):** حافظ على أحدث إصدار من `h2`/`hyper` وقيّد `max_concurrent_streams` (`100–256`) و`max_header_list_size` (`16–32 KiB`) و`http2_keep_alive_timeout`.
- **تقليص امتيازات الحاوية وحماية الذاكرة:** `runAsNonRoot: true`، `allowPrivilegeEscalation: false`، `capabilities.drop: ["ALL"]`، `readOnlyRootFilesystem: true`، وتعطيل `Core Dumps` (`RLIMIT_CORE=0` و`PR_SET_DUMPABLE=0`).
- **`Nginx`/`Envoy` والاتصالات طويلة العمر:** طابق `/` بين `location` و`alias`، وغلّف `Router` كاملًا بـ `GlobalConcurrencyLimitLayer`، وقيّد إطارات `WS` والأحداث المرسلة من الخادم (`SSE`) وبروتوكول استدعاء الإجراء البعيد الثنائي (`gRPC`) بقنوات محدودة `mpsc::channel(N)`.

### جسر إلى مشروع التخرج المصغّر (`mini-cms`): عزل المهام الحاجزة وتضييق الإسقاطات الأمنية

يربط [مشروع `mini-cms`](../capstones/mini-cms/README.md) دفاعات التوافر والتفويض والمصادقة من المستوى 6 في أربعة عقود نوعية واضحة:

- **عزل خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`) بـ `BoundedBlockingExecutor` ([`capstones/mini-cms/src/blocking.rs`](../capstones/mini-cms/src/blocking.rs)):** تشغيل `Argon2id` داخل `spawn_blocking` بلا سقف يتيح إغراق الخيوط الحاجزة ثم قطع الاتصال مبكرًا. يغلّف `BoundedBlockingExecutor` حقل `Arc<Semaphore>` خاصًا وينقل `OwnedSemaphorePermit` إلى داخل `spawn_blocking` ليبقى التصريح محجوزًا حتى انتهاء العمل ولو أُلغي الطلب الخارجي.
- **إسقاطات أقل صلاحية ([`capstones/mini-cms-core/src/models.rs`](../capstones/mini-cms-core/src/models.rs) — `PublicPostView` و`UserAuthRecord`):** يعرض `PublicPostView` أعمدة القراءة العامة فقط دون تحميل `password_hash` أصلًا، بينما يُحصَر `UserAuthRecord` في التحقق من الدخول مع حجب التجزئة في `Debug`.
- **إسقاط نطاق التحرير ([`capstones/mini-cms-core/src/extractors.rs`](../capstones/mini-cms-core/src/extractors.rs) — `EditScope`):** يمنح المستخلص `CanEditPost` نطاق `EditScope::Any` أو `EditScope::OwnOnly { author_id }` فقط، فيُقصي الأدوار غير المخوَّلة وقت الترجمة.

```rust
// [خارجي: يتطلب tokio = { version = "1", features = ["rt", "sync"] }]
use std::sync::Arc;
use tokio::sync::Semaphore;

struct BoundedBlockingExecutor {
    semaphore: Arc<Semaphore>,
}

impl BoundedBlockingExecutor {
    fn new(max_concurrent: usize) -> Self {
        Self { semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))) }
    }

    async fn run_blocking<F, R>(&self, work: F) -> Result<R, tokio::task::JoinError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .expect("executor semaphore stays open");
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
    }
}
```

نقل `let _permit = permit;` إلى داخل الإغلاق الممرَّر لـ `spawn_blocking` يضمن بقاء حدّ التزامن محترَمًا طوال تنفيذ `Argon2id` أو فحص الوسائط حتى لو ألغى العميل الطلب أثناء الانتظار.

---

- امنع **Subdomain Takeover** بحذف سجلات `DNS` قبل الموارد السحابية، وأغلق **تعداد `IIS Tilde (~1)`**، وقيّد الشهادات بسجلات **`DNS CAA` (`RFC 8659`)** مع الرفض المغلق عند `flags & 0x80 != 0`.
- حصّن التوافر ضد **DoS**: لا `unwrap()` ولا فهرسة غير مفحوصة، أبقِ `SipHash` ضد `HashDoS`، وافرض `StreamingInflationGuard` وطبقات `tower_http` وحدّث `h2`.
- اهزم **Patch Bypass** بفكّ الترميز النِّسبي وتطبيع المقاطع **قبل** تصنيف المسار حتى لا يمرّ `/%6detrics` أو `/%4detrics` أو `/health/%2e%2e/metrics` إلى `Public`.

**المصادر:** [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)، [OWASP Subdomain Takeover Guidance (WSTG)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)، [RFC 8659 (DNS CAA Resource Record)](https://www.rfc-editor.org/rfc/rfc8659)، [NVD `CVE-2023-44487` (`HTTP/2 Rapid Reset`)](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)، [RustSec Advisory Database (`RUSTSEC-2024-0332` / `CVE-2024-28182`)](https://rustsec.org/)، [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)، [`docs.rs/tower-http`](https://docs.rs/tower-http/) | **السابق:** [6.5ج هجمات التوجيه وإشعارات الويب وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) | **التالي:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](07-owasp-2020-2026-matrix-and-rust-defenses.md) | **الدليل:** [دليل المستوى](./README.md)
