# 6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)

حتى لو خلا كود التطبيق من ثغرات الحقن، يمكن إسقاط المنظومة عبر **سجل `DNS` معلّق (`Subdomain Takeover`)** أو غياب **سجل تفويض سلطة الشهادات (`DNS CAA`)** أو تعداد أسماء الملفات القصيرة في **خادم الويب `IIS` (`IIS Tilde ~1`)**، أو **طلب واحد غير مصادَق عليه يُطلق `panic!` أو `Zip Bomb`**، أو **ترقيع مسار سطحي يُكسر بـ `/%6detrics` أو `/%4detrics` أو `/health/%2e%2e/metrics` أو `/ｍｅｔｒｉｃｓ` (`Patch Bypass`)**.

**خريطة الدرس:** مختبر تسريب `/metrics` عبر تجاوز الرقعة (`Patch Bypass`) في `Axum` ← الاستيلاء على النطاق الفرعي (`Subdomain Takeover`) ← تعداد أسماء `IIS Tilde (~1)` ← سجلات `DNS CAA` (RFC 8659) ← التوافر (`DoS`) ومحلّل ترميز النوع والطول والقيمة (`TLV`) بلا `panic!` ← حارس قنابل الضغط الموحّد (`StreamingInflationGuard`) ← هزيمة تجاوز الرقعة بتطبيع المقاطع قبل التصنيف ← طبقات حماية `Axum`/`tower_http` ← ملحق التحصين المتقدّم.

- **التطبيق المرجعي المرافق:** راجع ضوابط البروتوكول والترميز وتصنيف المسار بلا `panic!` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و[`src/protocol/encoding.rs`](../examples/level-06-web-security/src/protocol/encoding.rs) و[`src/protocol/route.rs`](../examples/level-06-web-security/src/protocol/route.rs).
- **مختبر البداية (`Starter Lab`):** طبّق التمارين 5–8 (`parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، `detect_dangling_cname`) في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs).

## 0. الهجوم أولًا: تسريب `/metrics` الداخلية عبر `/%6detrics` وإغلاقه في `Axum`

قد يكسر مهاجم ترقيع مسار سطحيًا في `Axum` عبر ترميز الأحرف (`/%6detrics` أو `/%4detrics`) أو ترميز النقاط (`/health/%2e%2e/metrics`) ليصل إلى نقطة نهاية القياسات الداخلية `/metrics`.

حظر `"/metrics"` و`".."` على النص الخام قبل فكّ الترميز يشبه قفل باب المخزن بلافتة تمنع كلمة معينة بينما يدخل المتسلل بالرمز `%6d` بدل `m`؛ لذلك يتطلب إغلاق البوابة فكّ الترميز وتطبيع المقاطع **قبل** اتخاذ أي قرار بتصنيف المسار كعام أو داخلي.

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

## 1. الاستيلاء على النطاقات الفرعية (`Subdomain Takeover`) وكشف سجلات `CNAME` المعلّقة

ترك **سجل الاسم المستعار (`CNAME`)** في `DNS` يشير إلى مورد سحابي محذوف (مثل `.github.io` أو `.azurewebsites.net`) يتيح لأي مهاجم حجز ذلك الاسم السحابي واستضافة محتوى خبيث تحت نطاقك الرسمي، مع وراثة ثقة ملفات تعريف الارتباط والشهادات.

يشبه ذلك الإبقاء على لافتة توجيه رسمية تشير إلى مكتب أخليته، فيستأجر متسلل المكتب نفسه ويستقبل عملاءك باسمك؛ ولإغلاق الثغرة من جذورها يجب حذف سجل `DNS` قبل حذف المورد السحابي نفسه.

نطبع النقطة الختامية وحالة الأحرف في اسم الهدف ثم نتحقق من وجوده في قائمة الموارد السحابية الفعّالة لاكتشاف أي سجل معلّق مبكرًا:

```rust
fn is_dangling_cname(cname_target: &str, live_resources: &[&str]) -> bool {
    let normalized = cname_target.trim_end_matches('.').to_ascii_lowercase();
    let is_takeover_provider =
        normalized.ends_with(".github.io") || normalized.ends_with(".azurewebsites.net");
    is_takeover_provider
        && !live_resources
            .iter()
            .any(|resource| resource.trim_end_matches('.').eq_ignore_ascii_case(&normalized))
}

assert!(is_dangling_cname("old-app.github.io.", &["docs.github.io"]));
assert!(!is_dangling_cname("docs.github.io", &["docs.github.io"]));
assert!(!is_dangling_cname("docs.github.io", &["docs.github.io."]));
```

بتطبيع النقطة الختامية (`trim_end_matches('.')`) وحالة الأحرف قبل المقارنة بقائمة الموارد السحابية الفعّالة، تُكتشف سجلات `CNAME` المعلّقة فورًا دون إنذارات كاذبة أو ثغرات اختلاف صياغة.

---

## 2. تعداد أسماء الملفات القصيرة في خادم `IIS` (`IIS Tilde ~1`)

تفعيل أسماء `8.3` القصيرة في خادم الويب `IIS` يكشف أول 6 أحرف من أسماء الملفات والمجلدات المخفية (مثل `BACKUP~1.ZIP`) عبر استجابات خطأ متباينة تُمكّن المهاجم من تخمين أسماء النسخ الاحتياطية تدريجيًا.

**لماذا لا يكفي الفحص الحرفي للسلاسل الفرعية؟** إذا اكتفى الوكيل العكسي بالبحث عن نصوص ثابتة مثل `~` و`%7e` و`%257e` و`\u{FF5E}`، فسيُخترَق بسهولة عبر تنويعات الترميز: تشفير الأرقام الست عشرية نفسها (`/secret%25%37%651/`)، أو تكديس ثلاث طبقات ترميز (`/secret%25257e1/`)، أو استبدال علامة `%` أو أرقامها بمحارف `Fullwidth Unicode` (`/secret\u{FF05}7e1/` و`/secret%\u{FF17}\u{FF45}1/`).

**آلية الدفاع (التطبيع قبل المطابقة — `Canonicalize Before Match`):** نُغلق هذا المتجه بتعطيل أسماء `8.3` على الخادم وتوحيد المسار على الوكيل العكسي قبل فحص `~`، على خطوتين متكاملتين — وهو المبدأ نفسه الذي سنوسّعه لاحقًا في القسم السادس (`decode_ascii_path`):

1. **طيّ محارف `Fullwidth ASCII` (`\u{FF01}`..=`\u{FF5E}`):** تحويل أي محرف كامل العرض (مثل `％` و`７` و`ｅ` و`～`) إلى نظيره القياسي في `ASCII` قبل أي تحليل.
2. **فكّ الترميز النِّسبي التكراري المحدود (`MAX_DECODE_ROUNDS`):** فكّ `%XX` جولةً تلو الأخرى حتى سقف صارم مع إعادة الطيّ وفحص `~` بعد كل جولة، والفشل المغلق (`Fail-Closed`) فورًا إذا صادف الفاحص تسلسلًا مبتورًا أو غير ست عشري (مثل `%7` أو `%ZZ`) أو تكديسًا يتجاوز السقف المسموح.

```rust
#[derive(Debug, PartialEq, Eq)]
enum PathProbeError {
    IisTildeProbe,
    MalformedPercentEncoding,
    ExcessiveEncodingDepth,
}
const MAX_DECODE_ROUNDS: usize = 3;

fn fold_fullwidth_ascii(input: &str) -> String {
    input.chars().map(|ch| match ch {
        '\u{FF01}'..='\u{FF5E}' => char::from((ch as u32 - 0xFEE0) as u8),
        other => other,
    }).collect()
}
fn decode_percent_once(input: &str) -> Result<String, PathProbeError> {
    let mut out = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let to_hex = |opt: Option<u8>| opt.and_then(|digit| (digit as char).to_digit(16));
        match (to_hex(bytes.next()), to_hex(bytes.next())) {
            (Some(hi), Some(lo)) => out.push(((hi << 4) | lo) as u8),
            _ => return Err(PathProbeError::MalformedPercentEncoding),
        }
    }
    String::from_utf8(out).map_err(|_| PathProbeError::MalformedPercentEncoding)
}
fn reject_iis_tilde(path: &str) -> Result<&str, PathProbeError> {
    let mut current = fold_fullwidth_ascii(path);
    if current.contains('~') {
        return Err(PathProbeError::IisTildeProbe);
    }
    for _ in 0..MAX_DECODE_ROUNDS {
        if !current.contains('%') {
            return Ok(path);
        }
        current = fold_fullwidth_ascii(&decode_percent_once(&current)?);
        if current.contains('~') {
            return Err(PathProbeError::IisTildeProbe);
        }
    }
    if current.contains('%') {
        return Err(PathProbeError::ExcessiveEncodingDepth);
    }
    Ok(path)
}
assert!(reject_iis_tilde("/BACKUP~1.ZIP").is_err());
assert_eq!(reject_iis_tilde("/secret%25%37%651/"), Err(PathProbeError::IisTildeProbe));
assert_eq!(reject_iis_tilde("/secret%25257e1/"), Err(PathProbeError::IisTildeProbe));
assert_eq!(reject_iis_tilde("/secret\u{FF05}7e1/"), Err(PathProbeError::IisTildeProbe));
assert_eq!(reject_iis_tilde("/secret%\u{FF17}\u{FF45}1/"), Err(PathProbeError::IisTildeProbe));
assert_eq!(reject_iis_tilde("/secret%7"), Err(PathProbeError::MalformedPercentEncoding));
assert_eq!(reject_iis_tilde("/secret%2525257e1/"), Err(PathProbeError::ExcessiveEncodingDepth));
assert_eq!(reject_iis_tilde("/public/report.pdf"), Ok("/public/report.pdf"));
```

بإخضاع المسار لطيّ `Fullwidth` وفكّ الترميز التكراري المحدود قبل مطابقة `~`، تُسدّ جميع طرق التمويه — من تشفير الأرقام الست عشرية وتكديس الطبقات إلى محارف `Unicode` كاملة العرض والترميزات المشوّهة — قبل أن يبلغ الطلب طبقة التطبيق.

---

## 3. سجلات تفويض سلطة الشهادات (`DNS CAA` — `RFC 8659`) وبتّ الأهمية الحرجة

تحدّد سجلات `DNS CAA` جهات إصدار الشهادات المخوَّلة لنطاقك عبر الوسوم القياسية (`issue` و`issuewild` و`iodef`)، لكن تجاهل وسم مستقبلي غير معروف قد يُسقط قيدًا أمنيًا جديدًا أضافه مالك النطاق.

**قاعدة الفشل المغلق (`Fail-Closed`):** ينص معيار `RFC 8659` على أنه إذا صادف الفاحص وسمًا غير معروف يحمل بتّ الأهمية الحرجة (`flags & 0x80 != 0`) وجب إيقاف إصدار الشهادة فورًا بدل تجاهله.

تتحقق الدالة التالية من قائمة سجلات `CAA` وترصد أي وسم غير معروف مُعلَّم ببتّ الأهمية الحرجة:

```rust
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

let critical_ext = [CaaRecord { flags: 0x80, tag: "futureext", value: "strict=1" }];
assert!(has_critical_unknown_tag(&critical_ext));
assert_eq!(critical_ext[0].value, "strict=1");
```

فحص بتّ الأهمية الحرجة (`0x80`) لأي وسم غير معروف يفرض الفشل المغلق وفق `RFC 8659`، ويمنع إصدار شهادات غير مصرّح بها عند وجود امتدادات سياسية لم يطّلع عليها المدقّق بعد.

---

## 4. هجمات حجب الخدمة (`DoS`) ومحلّل `TLV` بلا `panic!`

فهرسة شريحة قادمة من الشبكة مباشرةً (`frame[..len]`) أو استدعاء `unwrap()` يحوّل إطارًا مبتورًا من 4 بايتات إلى `panic!` يُسقط الخدمة بالكامل.

| متجه `DoS` | كيف يُسقط الخدمة؟ | الدفاع المعماري في Rust |
| --- | --- | --- |
| **الانهيار على مدخلات الشبكة (`Panics`)** | `unwrap()` أو الفهرسة المباشرة `s[i]` على إطار مبتور | `.get()` و`split_at_checked` وحظر `unwrap_used` بـ Clippy |
| **حجب الخدمة بتصادم التجزئة (`HashDoS`)** | مفاتيح مصمَّمة للتصادم ترفع الكلفة إلى `O(n²)` | `std::collections::HashMap` يستخدم **`SipHash-1-3`** (لا `FxHashMap`) |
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

## 5. مثال عملي: حارس قنبلة فك الضغط المتدفق (`StreamingInflationGuard`)

فك ضغط جسم طلب مضغوط بالكامل في الذاكرة يتيح لملف `10 KiB` أن يتمدد إلى `10 GiB` ويُسقط الحاوية بـ `OOMKilled`.

نجمع الحارس في بنية واحدة متكاملة تستخدم **الحساب المفحوص (`checked_add` و`u128`)** بدل `saturating_*` وتفحص سقف البايتات ونسبة التمدد **قبل** تحديث الحالة، بحيث يفشل الحارس إغلاقًا عند أي فيضان في `u64` ويرفض أي تمدد ناتج عن صفر بايت مضغوط (`next_compressed == 0 && next_expanded > 0`) دون إفساد العدّادات الداخلية:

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
        let next_expanded = self
            .expanded_bytes
            .checked_add(delta_expanded)
            .ok_or(InflationError::ExpandedCeilingExceeded)?;
        let next_compressed = self
            .compressed_bytes
            .checked_add(delta_compressed)
            .ok_or(InflationError::CompressionRatioExceeded)?;
        if next_expanded > self.max_expanded_bytes {
            return Err(InflationError::ExpandedCeilingExceeded);
        }
        if next_compressed == 0 && next_expanded > 0 {
            return Err(InflationError::CompressionRatioExceeded);
        }
        let max_allowed = u128::from(next_compressed) * u128::from(self.max_compression_ratio);
        if u128::from(next_expanded) > max_allowed {
            return Err(InflationError::CompressionRatioExceeded);
        }
        self.compressed_bytes = next_compressed;
        self.expanded_bytes = next_expanded;
        Ok(())
    }
}

let mut guard = StreamingInflationGuard::new(100, 10);
assert_eq!(guard.record_chunk(0, 10), Err(InflationError::CompressionRatioExceeded));
assert_eq!(guard.record_chunk(5, 40), Ok(()));
// دفعة بنسبة تمدد شاذة (90 / 6 = 15 > 10) تُرفض دون إفساد الحالة السابقة:
assert_eq!(guard.record_chunk(1, 50), Err(InflationError::CompressionRatioExceeded));
assert_eq!(guard.record_chunk(10, 60), Ok(()));
```

لماذا نتجنب `saturating_add` و`next_compressed.max(1)` هنا؟ لأن الحساب المُشبَع يثبّت القيمة عند `u64::MAX` بدل الإبلاغ عن فيضان، ما قد يُخفي تجاوز السقف؛ كما أن تعويض `0` بـ `1` عبر `.max(1)` يقبل دفعة بلا بايتات مضغوطة أصلًا (`record_chunk(0, max_compression_ratio)`).

أما استخدام `checked_add` ومقارنة `u128` ورفض التمدد الصفري صراحةً قبل تعديل الحقول الداخلية فيضمن فشلًا مغلقًا وبقاء العدّادات سليمة، فيُقطع التدفق المضغوط في بدايته قبل أن يُسقط الحاوية بـ `OOMKilled`.

---

## 6. هزيمة `Patch Bypass`: فكّ الترميز وتطبيع المقاطع قبل تصنيف المسار (`classify_route`)

**لماذا تفشل الترقيعات السطحية للمسارات؟** إذا تحقّقت البوابة من `"metrics"` قبل عزل الاستعلام والجزء (`?` و`#`) وفكّ الترميز وتطبيع `.` و`..`، فسيُصنَّف `/%6detrics` و`/%4detrics` و`/health/%2e%2e/metrics` خطأً بوصفه مسارًا عامًّا! وعلى النقيض، إذا فكّت البوابة الترميز على الرابط كاملًا قبل فصل `?` و`#`، فسترفض روابط عامة سليمة مثل `/public?next=%2fhome` و`/search?q=a%20b`.

**ماذا عن متجه التجاوز بـ `Fullwidth Unicode`؟** قد يُرسل المهاجم `/ｍｅｔｒｉｃｓ` أو صورته المرمَّزة `/%ef%bd%8detrics` على أمل أن يطويها خادم خلفي إلى `/metrics` بينما تتجاهلها البوابة. بدل طيّ محارف `Fullwidth` إلى `ASCII` — ما يفتح فجوة عدم تطابق مع الوسطاء — يعتمد التصنيف مبدأ **الفشل المغلق**: أي بايت خام أو مفكوك `<= 0x20` أو `>= 0x7F` (بما فيها كل محارف غير `ASCII`) يُرفَض فورًا بـ `RouteError::EncodedDelimiterOrControl`.

لذا نفصل جزء المسار عند `?` و`#` أولًا، ثم نمرّره إلى `decode_ascii_path` التي تحظر `\` خامًا والترميزات المزدوجة والخطرة (`%25/%2f/%5c/%3f/%23/%3b/%00`) وتسمح بفكّ `%2e` إلى `.` كي يلتقط تطبيع المقاطع كل تنقّل `..` بـ `RouteError::TraversalSegment`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RouteClass {
    InternalOnly,
    Public,
}
#[derive(Debug, PartialEq, Eq)]
enum RouteError {
    InvalidPath,
    EncodedDelimiterOrControl,
    TraversalSegment,
}
fn decode_ascii_path(path: &str) -> Result<String, RouteError> {
    let mut out = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        let value = if byte == b'%' {
            let hex = |opt: Option<u8>| opt.and_then(|digit| (digit as char).to_digit(16));
            let val = match (hex(bytes.next()), hex(bytes.next())) {
                (Some(hi), Some(lo)) => ((hi << 4) | lo) as u8,
                _ => return Err(RouteError::EncodedDelimiterOrControl),
            };
            if val <= 0x20 || val >= 0x7F || b"%/\\?#;".contains(&val) {
                return Err(RouteError::EncodedDelimiterOrControl);
            }
            val
        } else if byte <= 0x20 || byte >= 0x7F || byte == b'\\' {
            return Err(RouteError::EncodedDelimiterOrControl);
        } else {
            byte
        };
        out.push(value);
    }
    String::from_utf8(out).map_err(|_| RouteError::EncodedDelimiterOrControl)
}
fn classify_route(raw_path: &str) -> Result<RouteClass, RouteError> {
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    if path_only.is_empty() || !path_only.starts_with('/') {
        return Err(RouteError::InvalidPath);
    }
    let decoded = decode_ascii_path(path_only)?;
    let mut first_seg: Option<&str> = None;
    for part in decoded.split('/') {
        match part.split(';').next().unwrap_or("") {
            "" | "." => {}
            ".." => return Err(RouteError::TraversalSegment),
            seg if first_seg.is_none() => first_seg = Some(seg),
            _ => {}
        }
    }
    let internal = first_seg.is_some_and(|seg| {
        seg.eq_ignore_ascii_case("metrics") || seg.eq_ignore_ascii_case("debug")
    });
    Ok(if internal { RouteClass::InternalOnly } else { RouteClass::Public })
}
assert_eq!(classify_route("/%6detrics"), Ok(RouteClass::InternalOnly));
assert_eq!(classify_route("/ｍｅｔｒｉｃｓ"), Err(RouteError::EncodedDelimiterOrControl));
assert_eq!(classify_route("/%ef%bd%8detrics"), Err(RouteError::EncodedDelimiterOrControl));
assert_eq!(classify_route("/health/%2e%2e/metrics"), Err(RouteError::TraversalSegment));
assert_eq!(classify_route("/public?next=%2fhome"), Ok(RouteClass::Public));
assert_eq!(classify_route("/search?q=a%20b#top"), Ok(RouteClass::Public));
```

بهذا الترتيب الصارم تُحسم جميع الحالات بدقة دون كسر الروابط العامة المشروعة:

- تُعزَل `?` و`#` قبل فكّ الترميز، فتمرّ الروابط العامة مثل `/public?next=%2fhome` و`/search?q=a%20b#top` بوصفها `Ok(RouteClass::Public)`، بينما يتحوّل `/%6detrics` و`/%4detrics` إلى `Ok(RouteClass::InternalOnly)`.
- يُرفَض `Fullwidth Unicode` (`/ｍｅｔｒｉｃｓ` و`/%ef%bd%8detrics`) والترميز المزدوج (`%25`) والفواصل المرمَّزة (`%2f/%5c/%3f/%23/%3b/%00`) فورًا بـ `Err(RouteError::EncodedDelimiterOrControl)`، بينما يُرفَض `/health/%2e%2e/metrics` و`/health/../metrics` بـ `Err(RouteError::TraversalSegment)`.

في التطبيق الإنتاجي الصفر-تخصيص في [`examples/level-06-web-security/src/protocol/route.rs`](../examples/level-06-web-security/src/protocol/route.rs)، تنقل الدالة `classify_route` هذا العقد نفسه إلى مسحة واحدة بلا أي تخصيص على الكومة: تفرض حدّ الطول `DEFAULT_MAX_ROUTE_PATH_BYTES` (2 KiB)، وتهيّئ مخزنًا كسولًا على المكدس بسعة 2 KiB فقط عند ظهور `%`.

---

## 7. طبقات حماية التوافر في `Axum` / `tower_http` مع `HandleErrorLayer`

يشترط `Axum 0.8` خطأ `Infallible` في `Router::layer`، كما يبني المسار خدمةً جديدة لكل طلب عند استدعاء المعالج؛ لذا نستخدم **`GlobalConcurrencyLimitLayer`** (ذي المؤشّر المشترك `Arc<Semaphore>` بدل `ConcurrencyLimitLayer` المحلي لكل خدمة) مقترنًا بـ **`LoadShedLayer`** و **`HandleErrorLayer`** لردّ `503 Service Unavailable` عند الامتلاء، مع حدود حجم الجسم (`1 MiB`) والمهلة الزمنية (`10s`):

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tower_http = "0.6"]
use axum::{Router, body::Bytes, error_handling::HandleErrorLayer, http::StatusCode, routing::post};
use std::time::Duration;
use tower::{
    BoxError, ServiceBuilder, limit::GlobalConcurrencyLimitLayer, load_shed::LoadShedLayer,
};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

fn hardened_upload_router_with_timeout(timeout: Duration) -> Router {
    let request_timeout = TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, timeout);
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

fn hardened_upload_router() -> Router {
    hardened_upload_router_with_timeout(Duration::from_secs(10))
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

يربط [مشروع `mini-cms`](../capstones/mini-cms/README.md) دفاعات التوافر والتفويض والمصادقة من المستوى 6 عبر عقود النواة [`capstones/mini-cms-core`](../capstones/mini-cms-core/src/lib.rs) (`MAX_CONCURRENT_PASSWORD_VERIFICATIONS` و`MAX_CONCURRENT_MEDIA_PREPARATIONS`) وتطبيق الخادم [`capstones/mini-cms`](../capstones/mini-cms/src/lib.rs):

#### أ) عزل المهام الحاجزة وإسقاطات البيانات والقدرات

- **عزل خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`) ([`blocking.rs`](../capstones/mini-cms/src/blocking.rs)):** يغلّف `BoundedBlockingExecutor` حقل `Arc<Semaphore>` خاصًا وينقل `OwnedSemaphorePermit` إلى داخل `spawn_blocking` ليبقى التصريح محجوزًا حتى انتهاء العمل ولو أُلغي الطلب الخارجي.
- **إسقاطات أقل صلاحية ([`models.rs`](../capstones/mini-cms-core/src/models.rs)):** يعرض `PublicPostView` و`PublicPostLookup` أعمدة القراءة العامة فقط دون `password_hash`، بينما يُحصَر `UserAuthRecord` في الدخول مع حجب `Debug`، وتُكمِل `UserIdentity` و`Slug` و`SlugLookup` و`ContentKind` و`ContentStatus` و`ContentRecord` و`RevisionRecord` و`MediaRecord` و`AuditLogRecord` و`StackEtag` (`ETAG_STACK_CAPACITY`) عقود المجال.
- **حدود الاستعلام المقيّدة ([`query_limit.rs`](../capstones/mini-cms-core/src/query_limit.rs)):** يمنع النوع `QueryLimit` الاستعلامات غير المحدودة عبر التحقق من أن حجم الصفحة يقع ضمن `1..=MAX` قبل ربط جملة `LIMIT`.
- **القدرات النوعية ([`extractors.rs`](../capstones/mini-cms-core/src/extractors.rs) و[`routes/extractors.rs`](../capstones/mini-cms/src/routes/extractors.rs)):** تُسقِط `CanEditPost` (`EditScope`) و`CanCreatePost` و`CanPublishPost` و`CanUploadMedia` و`CanReadAuditLogs` فوق `PolicyActor` و`ClientSourceIp` و`RateLimitSink` التفويضَ إلى أنواع، مع `ValidatedJson` و`AuthorizedActor` و`CsrfActor` و`CsrfAuthorizedActor`.

#### ب) ترويسات الأمان والتوافر وحماية المسارات

- **سياسة أمان المحتوى (`CSP`) والتوافر ([`csp.rs`](../capstones/mini-cms-core/src/csp.rs) و[`state.rs`](../capstones/mini-cms-core/src/state.rs) و[`server.rs`](../capstones/mini-cms-core/src/server.rs)):** تولّد `CspNonce` (`CSP_NONCE_LEN`) و`CspHeader` (`CSP_HEADER_LEN`) الترويسة لكل طلب، وتضبط `ServerConfig` و`CmsRuntimeComponents` و`SharedAppState` وسقوف `MAX_CONCURRENT_REQUESTS` و`DEFAULT_REQUEST_TIMEOUT_SECS` و`BODY_LIMIT_OVERHEAD_BYTES` حدود الخادم.
- **عقود واجهة البرمجة (`API`) واعتراض النشر ([`routes.rs`](../capstones/mini-cms-core/src/routes.rs) و[`hooks.rs`](../capstones/mini-cms-core/src/hooks.rs) و[`mini-cms/src/hooks.rs`](../capstones/mini-cms/src/hooks.rs)):** توثّق `LoginRequest` و`CreateContentRequest` و`UpdateContentRequest` و`RenameSlugRequest` و`ContentWithRevisionResponse` العقود، وتفحص `ContentHook` و`PublishHookContext` و`HookRegistry` و`ForbiddenTermHook` المحتوى قبل النشر.
- **الجلسات ([`auth.rs`](../capstones/mini-cms/src/auth.rs) و[`routes/auth.rs`](../capstones/mini-cms/src/routes/auth.rs)):** تحكم `AuthContext` و`AuthenticatedActor` و`SessionManager` و`SessionRecord` (`SESSION_COOKIE_NAME` و`MIN_PASSWORD_LEN` و`DEFAULT_MAX_SESSIONS` و`UNKNOWN_LOGIN_ACTOR_ID` و`LoginResponse`) المصادقة.
- **تزوير الطلبات عبر المواقع (`CSRF`) والتحديد ([`security.rs`](../capstones/mini-cms/src/security.rs) و[`routes/mod.rs`](../capstones/mini-cms/src/routes/mod.rs)):** تحمي `CsrfProtector` (`CSRF_HEADER_NAME`) و`RateLimiter` (`DEFAULT_MAX_RATE_LIMIT_ENTRIES`) و`CachedIdempotentResponse` (`DEFAULT_IDEMPOTENCY_TTL_SECS` و`DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS`) المسارات.
- **التخزين والوسائط والقوالب ([`db/mod.rs`](../capstones/mini-cms/src/db/mod.rs) و[`media.rs`](../capstones/mini-cms/src/media.rs) و[`templates.rs`](../capstones/mini-cms/src/templates.rs)):** تحفظ `CmsStore` (`DEFAULT_WAL_READER_POOL_SIZE`) و`MediaStorage` و`PreparedMedia` (`MEDIA_CSP_HEADER` و`MEDIA_NOSNIFF_HEADER`) و`PostListTemplate` و`PostPageTemplate` و`PostSummaryItem` و`SanitizedHtml` و`SanitizedHtmlCache` سلامة التخزين والعرض.

```rust
// [خارجي: يتطلب tokio = { version = "1", features = ["rt", "sync"] }]
use std::borrow::Cow;
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Debug)]
enum CmsError {
    Internal(Cow<'static, str>),
}

struct BoundedBlockingExecutor {
    semaphore: Arc<Semaphore>,
}

impl BoundedBlockingExecutor {
    fn new(max_concurrent: usize) -> Self {
        Self { semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))) }
    }

    fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    fn close(&self) {
        self.semaphore.close();
    }

    async fn run_blocking<F, R>(&self, label: &'static str, task: F) -> Result<R, CmsError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| CmsError::Internal(Cow::Owned(format!("{label} pool closed"))))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            task()
        })
        .await
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("{label} task failed: {err}"))))
    }
}
```

إغلاق السيمافور عبر `close()` ومراقبة السعة عبر `available_permits()`، مع تحويل فشل `acquire_owned()` و`spawn_blocking` إلى `CmsError::Internal` بدل `.expect()`، يجعل الإيقاف التدريجي آمنًا بلا ذعر؛ بينما يضمن نقل `let _permit = permit;` إلى داخل الإغلاق الممرَّر لـ `spawn_blocking` بقاء حدّ التزامن محترَمًا طوال تنفيذ `Argon2id` أو فحص الوسائط حتى لو ألغى العميل الطلب أثناء الانتظار.

---

- امنع **Subdomain Takeover** بحذف سجلات `DNS` قبل الموارد السحابية، وأغلق **تعداد `IIS Tilde (~1)`**، وقيّد الشهادات بسجلات **`DNS CAA` (`RFC 8659`)** مع الرفض المغلق عند `flags & 0x80 != 0`.
- حصّن التوافر ضد **DoS**: لا `unwrap()` ولا فهرسة غير مفحوصة، أبقِ `SipHash` ضد `HashDoS`، وافرض `StreamingInflationGuard` وطبقات `tower_http` وحدّث `h2`.
- اهزم **Patch Bypass** بفكّ الترميز النِّسبي وتطبيع المقاطع **قبل** تصنيف المسار حتى لا يمرّ `/%6detrics` أو `/%4detrics` أو `/health/%2e%2e/metrics` إلى `Public`.

**المصادر:** [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)، [OWASP Subdomain Takeover Guidance (WSTG)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)، [RFC 8659 (DNS CAA Resource Record)](https://www.rfc-editor.org/rfc/rfc8659)، [NVD `CVE-2023-44487` (`HTTP/2 Rapid Reset`)](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)، [RustSec Advisory Database (`RUSTSEC-2024-0332` / `CVE-2024-28182`)](https://rustsec.org/)، [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)، [`docs.rs/tower-http`](https://docs.rs/tower-http/) | **السابق:** [6.5ج هجمات التوجيه وإشعارات الويب وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) | **التالي:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](07-owasp-2020-2026-matrix-and-rust-defenses.md) | **الدليل:** [دليل المستوى](./README.md)
