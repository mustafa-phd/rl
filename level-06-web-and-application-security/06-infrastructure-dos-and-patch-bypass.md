# 6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)

حتى لو خلا كود التطبيق من ثغرات الحقن، يمكن إسقاط المنظومة عبر **سجل `DNS` معلّق (`Subdomain Takeover`)** أو غياب قيود **تفويض جهات إصدار الشهادات (`DNS CAA`)** أو تعداد أسماء **`IIS Tilde (~1)`**، أو **طلب واحد غير مصادَق عليه يُطلق `panic!` أو `Zip Bomb`**، أو **ترقيع مسار سطحي يُكسر بـ `/health/.%2e/metrics` أو `/%6detrics` أو `/ｍｅｔｒｉｃｓ` (`Patch Bypass`)**.

**خريطة الدرس:** مختبر هجوم ودفاع تجاوز الترقيع في `Axum` ← `Subdomain Takeover` ← تعداد `IIS Tilde (~1)` ← سجلات `DNS CAA` (`RFC 8659`) ← التوافر (`DoS`) ومحلّل ترميز النوع والطول والقيمة (`TLV`) بلا `panic!` ← حارس `Zip Bomb` (`StreamingInflationGuard`) ← طيّ `Fullwidth` وتصنيف المسار ضد `/%6detrics` و`Unicode` ← طبقات حماية `Axum`/`tower_http` ← ملحق التحصين المتقدّم (`classify_route` و`CAA` و`h2` والحاويات).

- **التطبيق المرجعي المرافق:** راجع ضوابط البروتوكول والترميز بلا `panic!` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و[`src/protocol/encoding.rs`](../examples/level-06-web-security/src/protocol/encoding.rs).
- **مختبر البداية (`Starter Lab`):** طبّق التمارين 5–8 (`parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، `detect_dangling_cname`) في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs).

## 0. الهجوم أولًا: كسر ترقيع مسار سطحي (`Patch Bypass`) وإغلاقه في `Axum` (4 خطوات)

**المشكلة:** كيف يمنع خادم `Axum` مهاجمًا من تجاوز فحص مسار سطحي عبر ترميز النقاط (`%2e`) أو الأحرف البديلة للوصول إلى نقاط نهاية داخلية محظورة؟

**التشبيه:** حظر `".."` النصية فقط والسماح بكل ما يبدأ بـ `"/health"` يشبه قفل باب المخزن بلافتة «ممنوع دخول من يكتب كلمتي عودة للخلف» بينما يدخل المتسلل بالرمز المرمَّز `%2e`؛ **حدّ التشبيه** أن مطابقة `"/health"` حرفيًا تغلق هذه البوابة، بينما يتطلب الإنتاج فكّ ترميز `ASCII` كاملًا وتطبيعًا قانونيًا لكل مسار.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**التشبيه:** منع `".."` الحرفية فقط وقبول أي مسار يبدأ بـ `"/health"` يشبه حارسًا يفتّش عن جملة واحدة بعينها ويغفل عن كتابتها مشفّرةً (`%2e`)؛ ويتوقف التشبيه لأن تجاوز المسار قد يمرّ أيضًا عبر محارف `Unicode Fullwidth` أو التطبيع في الوكيل العكسي.

لنشغّل خادم **`Axum`** يحظر `".."` النصية فقط ويسمح بأي مسار يبدأ بـ `"/health"` — وهو نمط الترقيع السطحي الذي يُكسر بـ `%2e`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn vuln_gate(headers: HeaderMap) -> Result<String, StatusCode> {
    let raw = headers.get("x-route-path").and_then(|v| v.to_str().ok()).unwrap_or("");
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

**ما يحدث خطوة خطوة:**
1. يقرأ `vuln_gate` ترويسة `x-route-path` ويرفض النص فقط إذا احتوى `".."` الحرفية عبر `raw.contains("..")`.
2. يفحص بعدها `raw.starts_with("/health")` دون فكّ الترميز النِّسبي أو توحيد مقاطع المسار.
3. ينزلق المسار `/health/.%2e/metrics` عبر الفحصين ويعود بـ `200 OK` متجاوزًا الترقيع نحو `/metrics`.

### الخطوة 2 — تنفيذ الهجوم (`curl`)

يرسل المهاجم نقطة مرمَّزة (`%2e`) بدل الثانية، فتجتاز فحص `contains("..")` وتمرّ ببداية `/health`:

```bash
curl -i -H "X-Route-Path: /health/.%2e/metrics" http://127.0.0.1:3000/gate
# HTTP/1.1 200 OK
# routed: /health/.%2e/metrics
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

**التشبيه:** حظر `%2e` و`%2f` واشتراط مطابقة `"/health"` حرفيًا يشبه قائمة سماح مغلقة لا تقبل إلا الاسم الكامل بلا أي ملحقات أو رموز مقنَّعة؛ ويتوقف التشبيه لأن الإنتاج يحتاج أيضًا إلى تطبيع المسار بعد فكّ الترميز النِّسبي الكامل.

سقط الترقيع لأن حظر `..` يتجاهل الترميز الجزئي (`.%2e`) والبادئة تسمح بالعبور اللاحق. نحظر `%2e` و`..` و`%2f` ونشترط مطابقة حرفية لـ `"/health"` بعد فحص ASCII:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn safe_gate(h: HeaderMap) -> Result<&'static str, StatusCode> {
    let raw = h.get("x-route-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    let low = raw.to_ascii_lowercase();
    if !raw.is_ascii() || low.contains("%2e") || low.contains("..") || low.contains("%2f") {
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

**ما يحدث خطوة خطوة:**
1. يحوّل `safe_gate` المسار إلى أحرف صغيرة `low` ويرفض أي نص غير `ASCII` أو يحوي `%2e` أو `..` أو `%2f` بـ `StatusCode::BAD_REQUEST`.
2. يستبدل فحص البادئة الفضفاض بمطابقة حرفية تامة `low == "/health"`.
3. يُعيد `"healthy"` لمسار الصحة الصريح فقط، ويرفض أي مسار آخر بـ `StatusCode::FORBIDDEN`.

### الخطوة 4 — إعادة الهجوم نفسه (`curl`)

عند إرسال **نفس الهجوم** ضد الخادم المحصَّن يُرفَض فورًا بـ `400 Bad Request`، بينما يمرّ `/health`:

```bash
# 1) نفس محاولة تجاوز الترقيع (/health/.%2e/metrics) تُرفَض الآن:
curl -i -H "X-Route-Path: /health/.%2e/metrics" http://127.0.0.1:3000/gate
# HTTP/1.1 400 Bad Request

# 2) مسار فحص الصحة السليم يمرّ:
curl -i -H "X-Route-Path: /health" http://127.0.0.1:3000/gate
# HTTP/1.1 200 OK
# healthy
```

---

## 1. الاستيلاء على النطاقات الفرعية (`Subdomain Takeover`)

**المشكلة في جملة:** ترك سجل `CNAME` يشير إلى مورد سحابي محذوف (مثل صفحة `GitHub Pages` أو `Azure`) يسمح للمهاجم بحجز الاسم السحابي واستضافة محتوى خبيث على نطاقك الرسمي.

**تشبيه حسي واضح:** السجل المعلّق يشبه لافتة رسمية لشركتك ما زالت تشير إلى مكتب أخليته؛ فيستأجر غريب المكتب نفسه ويستقبل عملاءك باسمك. **حدّ التشبيه:** احذف سجل `DNS` قبل حذف المورد السحابي في `Terraform`/`OpenTofu`، واستخدم بادئة `__Host-` لملفات تعريف الارتباط الحساسة.

**كود قصير:** كشف سجل `CNAME` معلّق يشير إلى نطاق سحابي غير موجود في قائمة الموارد الحية:

```rust
fn is_dangling_cname(target: &str, live_resources: &[&str]) -> bool {
    let t = target.trim_end_matches('.').to_ascii_lowercase();
    let cloud = t.ends_with(".github.io") || t.ends_with(".azurewebsites.net");
    cloud && !live_resources.iter().any(|r| r.eq_ignore_ascii_case(&t))
}
let live = ["docs.github.io"];
assert!(is_dangling_cname("old-app.github.io.", &live));
assert!(!is_dangling_cname("docs.github.io", &live));
assert!(!is_dangling_cname("cdn.example.com", &live));
```

**ما يحدث خطوة خطوة:**
1. تزيل `is_dangling_cname` النقطة الختامية (`trim_end_matches('.')`) وتطبّع حالة الأحرف إلى صغيرة.
2. تتحقق إن كان الهدف ضمن نطاقات السحابة المعرّضة للاستيلاء (`.github.io` أو `.azurewebsites.net`).
3. تعيد `true` لـ `old-app.github.io.` عند غيابه عن قائمة `live_resources`، و`false` للموارد الحية أو غير السحابية.

---

## 2. تعداد أسماء ملفات `Microsoft IIS` القصيرة (`IIS Tilde ~1`)

**المشكلة في جملة:** تفعيل أسماء التوافق القصيرة `8.3` في خوادم `Microsoft IIS` يتيح للمهاجم اكتشاف أول 6 أحرف من الملفات والمجلدات المخفية (مثل `BACKUP~1.ZIP`) عبر طلبات استطلاع تحتوي `~1`.

**تشبيه حسي واضح:** أسماء `8.3` القصيرة تشبه ترك فهرس مختصر على باب الأرشيف يخبر المتطفل ببداية اسم كل ملف سري حتى قبل فتحه. **حدّ التشبيه:** الدفاع الجذري هو تعطيل توليد أسماء `8.3` أو تشغيل خدمات Rust (`Axum`/`hyper`) على Linux مع رفض `~` عند الوكيل العكسي.

**كود قصير:** رفض أي مسار يحوي `~` أو ترميزه النسبي `%7e` على بوابة الوكيل العكسي:

```rust
fn reject_iis_tilde(path: &str) -> Result<&str, &'static str> {
    let low = path.to_ascii_lowercase();
    if low.contains('~') || low.contains("%7e") {
        return Err("IIS tilde short-name probe rejected");
    }
    Ok(path)
}
assert_eq!(reject_iis_tilde("/static/app.js"), Ok("/static/app.js"));
assert!(reject_iis_tilde("/BACKUP~1.ZIP").is_err());
assert!(reject_iis_tilde("/secret%7e1/").is_err());
```

**ما يحدث خطوة خطوة:**
1. تحوّل `reject_iis_tilde` المسار إلى أحرف صغيرة عبر `to_ascii_lowercase()`.
2. تفحص وجود `~` الخام أو ترميزها النسبي `%7e` وتعيد خطأً فوريًا عند العثور على أيٍّ منهما.
3. تمرّر المسارات الطبيعية مثل `/static/app.js` وترفض `/BACKUP~1.ZIP` و`/secret%7e1/`.

---

## 3. سجلات `DNS CAA` (`RFC 8659`) وبتّ الأهمية الحرجة

**المشكلة في جملة:** غياب سجلات **`DNS CAA`** يسمح لأي جهة إصدار شهادات بإصدار شهادة أمان طبقة النقل (`TLS`) لنطاقك، كما أن تجاهل وسم غير معروف يحمل **بتّ الأهمية الحرجة (`0x80`)** يكسر قاعدة الفشل المغلق (`Fail-Closed`).

**تشبيه حسي واضح:** سجل `CAA` يشبه توكيلًا رسميًا معلّقًا على باب الشركة يحدد أسماء كُتّاب العدل المخوّلين بإصدار ختم الشركة (`issue` و`issuewild` و`iodef`، و`issue ";"` لمنع الجميع)؛ وأي شرط مختوم بعلامة «حرج» لا يفهمه الموظف يوقف المعاملة فورًا. **حدّ التشبيه:** غياب أي سجل `issue` يعني السماح الافتراضي لكل الجهات.

**كود قصير:** كشف الوسوم المجهولة التي تحمل بتّ الأهمية الحرجة `0x80` في سجلات `CAA`:

```rust
struct CaaRecord<'a> {
    flags: u8,
    tag: &'a str,
    value: &'a str,
}
fn has_critical_unknown_tag(records: &[CaaRecord<'_>]) -> bool {
    records.iter().any(|r| {
        let known = r.tag.eq_ignore_ascii_case("issue")
            || r.tag.eq_ignore_ascii_case("issuewild")
            || r.tag.eq_ignore_ascii_case("iodef");
        !known && (r.flags & 0x80 != 0)
    })
}
let crit = [CaaRecord { flags: 0x80, tag: "futureext", value: "strict=1" }];
assert!(has_critical_unknown_tag(&crit) && crit[0].value == "strict=1");
```

**ما يحدث خطوة خطوة:**
1. تمرّ `has_critical_unknown_tag` على جميع سجلات `CaaRecord` وتتحقق إن كان الوسم معروفًا (`issue` أو `issuewild` أو `iodef`).
2. تفحص للوسوم المجهولة بتّ الأهمية الحرجة `r.flags & 0x80 != 0`.
3. تتجاهل `futureext` عند `flags == 0x00` وتعيد `true` فورًا عند `0x80` لتفعيل الفشل المغلق (وتجد `is_ca_authorized` في الملحق).

---

## 4. هجمات حجب الخدمة (`DoS`) ومحلّل النوع-الطول-القيمة (`TLV`) بلا `panic!`

**المشكلة في جملة:** فهرسة شريحة قادمة من الشبكة مباشرة (`frame[..n]`) أو استخدام `unwrap()` يحوّل إطارًا مبتورًا من 4 بايتات إلى `panic!` يُسقط الخدمة بالكامل.

| متجه `DoS` | كيف يُسقط الخدمة؟ | الدفاع المعماري في Rust |
| --- | --- | --- |
| **الانهيار على مدخلات الشبكة (`Panics`)** | `unwrap()` أو الفهرسة المباشرة `s[i]` على إطار مبتور | استخدام `.get()` و`split_at_checked` وحظر `unwrap_used` بـ Clippy |
| **`HashDoS`** | مفاتيح مصمَّمة للتصادم ترفع الكلفة إلى `O(n²)` | `std::collections::HashMap` يستخدم **`SipHash-1-3`** (لا `FxHashMap`) |
| **قنابل فك الضغط (`Zip Bombs`)** | `10 KiB` تتمدد إلى `10 GiB` فتسقط بـ `OOMKilled` | `Read::take(MAX)` + `StreamingInflationGuard` + `RequestBodyLimitLayer` |
| **التخصيص غير المحدود** | `Vec::with_capacity(user_len)` يسبب نفاد الذاكرة (`OOM`) فوريًا | سقف `user_len.min(MAX_CAP)` قبل `with_capacity` |
| **`Slowloris` و`HTTP/2 Flood`** | مقابس بطيئة أو `Rapid Reset` (`CVE-2023-44487`) أو `h2` (`CVE-2024-28182`) | `http1_header_read_timeout` + تحديث `h2`/`hyper` + `TimeoutLayer` |

**تشبيه حسي واضح:** استبدال الفهرسة المباشرة `frame[..n]` بـ `split_at_checked` و`.get(..n)` في محلّل إطارات **وسم-طول-قيمة (`TLV` — Tag-Length-Value)** يشبه فحص طول الحبل قبل قطعه؛ بدل أن ينقطع الجهاز كله (`panic!`) يعيد رسالة خطأ رخيصة (`Err`). **حدّ التشبيه:** التحقق من الحدود يمنع الانهيار، ولا بد معه من سقف للحجم `max_value` ضد استهلاك الذاكرة.

**كود قصير:** تحليل إطار `TLV` بصفر نسخ عبر `split_at_checked` و`.get(..len)` بلا أي `panic!`:

```rust
#[derive(Debug, PartialEq, Eq)]
struct TlvRecord<'a> {
    tag: u8,
    flags: u8,
    value: &'a [u8],
}
fn parse_tlv(frame: &[u8], max_val: usize) -> Result<TlvRecord<'_>, &'static str> {
    let (hdr, rest) = frame.split_at_checked(4).ok_or("truncated header")?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if len > max_val { Err("value exceeds ceiling") }
    else { Ok(TlvRecord { tag: hdr[0], flags: hdr[1], value: rest.get(..len).ok_or("len")? }) }
}
let r = parse_tlv(&[0x2A, 0x03, 0, 2, b'O', b'K'], 64).unwrap();
assert_eq!((r.tag, r.flags, r.value), (0x2A, 0x03, b"OK".as_slice()));
```

**ما يحدث خطوة خطوة:**
1. تفصل `parse_tlv` أول `4` بايتات للترويسة عبر `split_at_checked(4)` وترفض الإطار المبتور بـ `Err("truncated header")` بلا `panic!`.
2. تقرأ الطول `len` من `hdr[2..4]` بترتيب Big-Endian وترفض تجاوز السقف `max_val`.
3. تقتطع الحمولة بصفر نسخ عبر `rest.get(..len)` فتُرجع `TlvRecord` آمنًا أو `Err("length exceeds frame")` دون انهيار.

### خطأ قريب (`Near-Miss`): فهرسة غير مفحوصة تُسقط الخادم عند Runtime

استخدام الفهرسة المباشرة `payload[..declared_len]` على طول قادم من الشبكة يسبب `panic!` فوريًا عند أول حزمة خبيثة؛ لاحظ كيف يُسقط السطر التالي الخيط:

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

## 5. حارس قنبلة فك الضغط المتدفق (`StreamingInflationGuard`)

**المشكلة في جملة:** فك ضغط جسم طلب مضغوط بالكامل في الذاكرة يتيح لملف `10 KiB` أن يتمدد إلى `10 GiB` ويُسقط الحاوية بـ `OOMKilled` (**قنبلة فك الضغط `Zip Bomb`**).

**تشبيه حسي واضح:** الحارس يشبه عدّاد ماء يقطع الصنبور فور تجاوز الحد اليومي (`max_bytes`) أو سرعة التدفق الشاذة (`max_ratio`)، دون أن يفسد قراءة العداد السابقة عند الرفض. **حدّ التشبيه:** يجب إقرانه بـ `RequestBodyLimitLayer` على جسم الطلب المضغوط نفسه.

**كود قصير:** تتبّع البايتات المضغوطة والمفكوكة بـ `saturating_add` ورفض تجاوز السقف أو النسبة:

```rust,lib
#[allow(dead_code)]
pub struct InflationGuard {
    max_bytes: u64,
    max_ratio: u64,
    compressed: u64,
    expanded: u64,
}
impl InflationGuard {
    pub fn new(max_bytes: u64, max_ratio: u64) -> Self {
        Self { max_bytes, max_ratio, compressed: 0, expanded: 0 }
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُخفي البنية `InflationGuard` حقول السقف والعدّادين عن الخارج فلا تُهيّأ إلا عبر `InflationGuard::new(max_bytes, max_ratio)`.
2. تبدأ العدّادات `compressed` و`expanded` من الصفر لضمان تتبّع دقيق من أول دفعة.

وعند استقبال كل دفعة، تحسب `record` المجموعين عبر `saturating_add` ولا تحدّث الحالة إلا بعد اجتياز السقف والنسبة معًا:

```rust,lib
pub struct InflationGuard {
    limits: (u64, u64),
    compressed: u64,
    expanded: u64,
}
impl InflationGuard {
    pub fn record(&mut self, c: u64, e: u64) -> Result<(), &'static str> {
        let (ne, nc) = (self.expanded.saturating_add(e), self.compressed.saturating_add(c));
        if ne > self.limits.0 || ne > nc.max(1).saturating_mul(self.limits.1) {
            return Err("ceiling");
        }
        (self.compressed, self.expanded) = (nc, ne);
        Ok(())
    }
}
```

**ما يحدث خطوة خطوة:**
1. تحسب `record` المجموعين `ne` و`nc` عبر `saturating_add` لمنع فيضان `u64` وترفض الدفعة بـ `Err("ceiling")` فور تجاوز سقف البايتات أو نسبة التمدد.
2. لا تحدّث `(self.compressed, self.expanded)` إلا بعد اجتياز الفحصين معًا، فتبقى الحالة متسقة عند الرفض.

وهنا منطق `record_chunk` مع برهان قابل للتشغيل يثبت عدم تغيّر الحالة عند رفض تجاوز النسبة (`Err(2)`):

```rust
fn record_chunk(mb: u64, mr: u64, c: &mut u64, e: &mut u64, dc: u64, de: u64) -> Result<(), u8> {
    let (ne, nc) = (e.saturating_add(de), c.saturating_add(dc));
    if ne > mb { Err(1) }
    else if ne > nc.max(1).saturating_mul(mr) { Err(2) }
    else {
        (*c, *e) = (nc, ne);
        Ok(())
    }
}
let mut c = 0;
let mut e = 0;
assert_eq!(record_chunk(100, 10, &mut c, &mut e, 5, 40), Ok(()));
assert_eq!(record_chunk(100, 10, &mut c, &mut e, 1, 50), Err(2));
assert_eq!(record_chunk(100, 10, &mut c, &mut e, 10, 60), Ok(()));
```

**ما يحدث خطوة خطوة:**
1. يهيّئ `InflationGuard::new(max_bytes, max_ratio)` السقفين مع إبقاء العدّادين خاصّين، وتحسب `record_chunk` المجموعين `ne` و`nc` عبر `saturating_add` لمنع فيضان `u64`.
2. تتحقق الدالة من سقف البايتات `ne > mb` (`Err(1)`) ثم من نسبة التمدد `ne > nc.max(1).saturating_mul(mr)` (`Err(2)`).
3. تُعيد `Err` قبل تعديل `(*c, *e)`، فتثبت `assert_eq!` أن رفض تجاوز النسبة لم يُفسد الحالة وأن الدفعة التالية `(10, 60)` تنجح ضمن السقف `100`.

---

## 6. مثال عملي: هزيمة `Patch Bypass` برفض `Unicode` وطيّ `Fullwidth` وفك الترميز الكامل

**المشكلة في جملة:** يتجاوز المهاجم حظر `"/metrics"` أو `"%2e%2e"` النصي بالترميز الجزئي أو محارف `Unicode Fullwidth` قبل **التطبيع التوافقي لـ Unicode (`NFKC` — Normalization Form KC)**.

**تشبيه حسي واضح:** فحص المسار قبل فك الترميز ورفض `Unicode` يشبه تفتيش حقيبة وهي مغلقة؛ لا بد من فتحها وتوحيد تمثيلها إلى ASCII قياسي قبل اتخاذ قرار السماح أو الرفض. **حدّ التشبيه:** في الإنتاج نطبّع `NFKC` (عبر `unicode-normalization`) أو نرفض أي بايت غير ASCII في المسارات الداخلية.

**كود قصير:** طيّ محارف **`Fullwidth ASCII`** (`U+FF01..=U+FF5E`) ورفض أي حرف تحكم أو غير ASCII:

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
```

**ما يحدث خطوة خطوة:**
1. تمرّ `fold_fullwidth_ascii` على كل محرف وتطوي نطاق `Fullwidth ASCII` (`U+FF01..=U+FF5E`) بطرح `0xFEE0` إلى `ASCII` قياسي.
2. تقبل فقط محارف `ASCII` القابلة للطباعة (`>= 0x20` و`!= 0x7f`) وترفض أي تحكم أو `Unicode` مضلّل.
3. تحوّل `/ｍｅｔｒｉｃｓ` إلى `/metrics` وترفض `/ok\r\n` (وتجد `classify_route` الكاملة في الملحق).

---

## 7. طبقات حماية التوافر في `Axum` / `tower_http` مع `HandleErrorLayer`

**المشكلة في جملة:** ترك نقطة رفع ملفات بلا سقف لحجم الجسم أو مهلة زمنية أو حدّ للتزامن يجعل خادم `Axum` عرضة لاستنزاف الذاكرة والمقابس بطلبات بطيئة أو متزامنة.

**تشبيه حسي واضح:** مكدس `ServiceBuilder` يشبه بوابة مطار بأربعة فحوص: ميزان الحقيبة (`RequestBodyLimitLayer`)، وساعة العبور (`TimeoutLayer`)، وعدّاد السعة (`ConcurrencyLimitLayer`)، وحاجز الإسقاط (`LoadShedLayer`). **حدّ التشبيه:** يشترط `Axum 0.8` خطأ `Infallible` في `Router::layer`، لذا نُقرن `ConcurrencyLimitLayer` بـ **`LoadShedLayer`** + **`HandleErrorLayer`** لردّ `503 Service Unavailable`.

**كود قصير:** تجميع طبقات الحجم والمهلة والتزامن مع `LoadShedLayer` وتحويل حملها الزائد إلى `503 Service Unavailable`:

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tower_http = "0.6"]
use axum::{Router, error_handling::HandleErrorLayer, http::StatusCode, routing::post};
use std::time::Duration;
use tower::{BoxError, ServiceBuilder, limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
fn hardened_router() -> Router {
    let to = TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(10));
    Router::new().route("/api/upload", post(|| async { "ok" })).layer(
        ServiceBuilder::new()
            .layer(HandleErrorLayer::new(|_: BoxError| async { StatusCode::SERVICE_UNAVAILABLE }))
            .layer(LoadShedLayer::new())
            .layer(ConcurrencyLimitLayer::new(256))
            .layer(RequestBodyLimitLayer::new(1024 * 1024)).layer(to),
    )
}
```

**ما يحدث خطوة خطوة:**
1. يبني `hardened_router` مسار `/api/upload` ويغلّفه بمكدس `ServiceBuilder` يبدأ بـ `HandleErrorLayer` و`LoadShedLayer`.
2. يحدّ `ConcurrencyLimitLayer::new(256)` الطلبات المتزامنة، وعند الامتلاء تُسقط `LoadShedLayer` الزائد ويحوّله `HandleErrorLayer` إلى `503 Service Unavailable`.
3. تفرض الطبقتان الداخليتان `RequestBodyLimitLayer` (`1 MiB`) و`TimeoutLayer` (`10s` بـ `408 Request Timeout`) حدود الحجم والوقت.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يمنع `SipHash` هجوم `HashDoS` لكن `Vec::with_capacity` لا يزال خطرًا؟** لأن `HashMap` يوزّع المفاتيح ببذرة عشوائية، بينما `Vec::with_capacity(n)` يثق بالرقم `n` القادم من الشبكة ويطلب تخصيصه فورًا.
- **متى يتوقف `TimeoutLayer` في `tower` وحده ضد `Slowloris`؟** `TimeoutLayer` يقيس زمن تنفيذ المعالج بعد اكتمال قراءة الترويسات؛ لذا نحتاج **`http1_header_read_timeout`** في `hyper` لإسقاط الاتصالات البطيئة أثناء قراءة الترويسات.

## خطأ شائع

> **الخطأ:** حظر `%2e%2e` دون `%2e`، أو فحص كلمة `"metrics"` قبل فك الترميز النِّسبي (فيمرّ `/%6detrics` و`/ｍｅｔｒｉｃｓ` إلى `Route::Public`!)، أو استبدال `HashMap` بـ `FxHashMap` على مدخلات غير موثوقة.
> **التصحيح:** ارفض غير ASCII وفكّ الترميز النِّسبي كاملًا قبل مطابقة قائمة السماح القانونية للمسارات، وأبقِ `SipHash` ضد `HashDoS`.

## توقّع النتيجة

لماذا تمنع دالة `safe_prealloc` انهيار الذاكرة (`OOM`) عند استلام طول خبيث من الشبكة؟

```rust
fn safe_prealloc(declared_len: usize) -> Vec<u8> {
    const MAX_INITIAL_CAP: usize = 64 * 1024;
    Vec::with_capacity(declared_len.min(MAX_INITIAL_CAP))
}
let v = safe_prealloc(usize::MAX);
println!("allocated_cap={}", v.capacity());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`allocated_cap=65536`** (`64 KiB` كحد أقصى للتخصيص المسبق) بدل انهيار فوري بـ `OOM`؛ تقييد السعة الأولية بـ `min(MAX_INITIAL_CAP)` يجبر البيانات على التدفّق التدريجي.
</details>

## تحدي

اكتب دالة `is_ca_authorized_core(ca_domain: &str, records: &[(u8, &str, &str)]) -> bool` تتحقق من سجلات `CAA` (`RFC 8659`): ارفض فورًا أي وسم غير معروف يحمل بتّ الأهمية الحرجة (`flags & 0x80 != 0`)، واسمح افتراضيًا عند غياب `issue`، وإلا اسمح فقط للمُصدِر المطابق قبل `;` (مع رفض `issue ";"`).

<details><summary>الحل المقترح</summary>

```rust,lib
pub fn is_ca_authorized_core(ca: &str, records: &[(u8, &str, &str)]) -> bool {
    let ca = ca.trim();
    let res = records.iter().try_fold((false, false), |(has, hit), &(fl, tag, val)| {
        match tag.to_ascii_lowercase().as_str() {
            "issue" => {
                let iss = val.split(';').next().unwrap_or("").trim();
                Some((true, hit || (!iss.is_empty() && iss.eq_ignore_ascii_case(ca))))
            }
            "issuewild" | "iodef" => Some((has, hit)),
            _ if fl & 0x80 != 0 => None,
            _ => Some((has, hit)),
        }
    });
    !ca.is_empty() && res.is_some_and(|(has, hit)| !has || hit)
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `is_ca_authorized_core` اسم `ca` الفارغ وأي سجل بوسم غير معروف يحمل راية الحرج (`flags & 0x80 != 0`) بفشل مغلق وفق `RFC 8659`.
2. إذا وُجدت سجلات `issue` فلا تُجيز الإصدار إلا عند تطابق المصدِّر قبل `;` مع `ca`، فيُرفض السجل `";"` الصريح.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`classify_route` المحصَّن، `CAA` الكامل، `h2` `CVE-2024-28182`، والحاويات)

### 1. تصنيف المسار المحصَّن (`classify_route`) ضد `/%6detrics` و`/ｍｅｔｒｉｃｓ` و`/%2e`

أولًا، ترفض `decode_ascii_path` أي محرف غير `ASCII` أو بايت تحكم (`<= 0x20`) والفواصل المرمَّزة (`%25`, `%2e`, `%2f`, `%5c`) وتفكّ الترميز النِّسبي المتبقي:

```rust,lib
pub fn decode_ascii_path(raw: &str) -> Result<String, &'static str> {
    let lo = raw.to_ascii_lowercase();
    let mut out = Vec::with_capacity(raw.len());
    let mut it = lo.bytes();
    while let Some(b) = it.next() {
        out.push(if b == b'%' {
            it.next().and_then(|a| (a as char).to_digit(16))
                .zip(it.next().and_then(|c| (c as char).to_digit(16)))
                .map(|(a, c)| (a * 16 + c) as u8).filter(|&v| v > 0x20 && v < 0x7f).ok_or("h")?
        } else { b });
    }
    let bad = !raw.is_ascii() || raw.bytes().any(|b| b <= 32 || b == 127)
        || ["%25","%00","%3f","%23","%2e","%2f","%5c","%3b"].iter().any(|p| lo.contains(p));
    String::from_utf8(out).ok().filter(|_| !bad).map(|s| s.to_ascii_lowercase()).ok_or("bad path")
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `decode_ascii_path` المحارف غير الـ `ASCII` (`/ｍｅｔｒｉｃｓ`) والفواصل المرمَّزة (`%2e`/`%2f`) والمسافات المرمَّزة (`%20`)، وتفكّ كل خانتين عبر `char::to_digit(16)` لرفض المدخلات غير الست‌عشرية الملتوية مثل `/%+a`.
2. تفكّ الترميز النِّسبي الصالح وتحوّله إلى أحرف صغيرة فتعيد `/metrics` عند تمرير `/%6detrics`.

ثانيًا، تستدعي `classify_route` دالة التطبيع `decode_ascii_path` ثم تجرّد `?` و`#` و`;` وترفض أي مقطع اجتياز `..`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Public,
    Internal,
    Rejected,
}
fn classify_route(raw: &str, decode_ascii_path: fn(&str) -> Result<String, &'static str>) -> Route {
    let Ok(c) = decode_ascii_path(raw) else { return Route::Rejected };
    let segs: Vec<_> = c.split(['?', '#']).next().unwrap_or("").split(['/', '\\'])
        .map(|p| p.split(';').next().unwrap_or("")).filter(|&p| p != "" && p != ".").collect();
    if segs.contains(&"..") { Route::Rejected }
    else if segs.first().is_some_and(|&s| s == "metrics" || s == "debug") { Route::Internal }
    else { Route::Public }
}
assert_eq!(classify_route("/metrics;v=1", |s| Ok(s.into())), Route::Internal);
```

**ما يحدث خطوة خطوة:**
1. تستدعي `classify_route` دالة `decode_ascii_path` أولًا ثم تجرّد `?` و`#` ومعاملات `;` وترفض `..` فتصنّف `/metrics` كـ `Route::Internal`.
2. راجع الاختبارات الكاملة في [`examples/level-06-web-security/tests/lesson_snippets/seven_bypass_guards.rs`](../examples/level-06-web-security/tests/lesson_snippets/seven_bypass_guards.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security`.

### 2. مدقّق `DNS CAA` الكامل (`is_ca_authorized` — `RFC 8659`)

يفحص المدقّق جميع سجلات `CAA` ويطبّق الرفض المغلق فورًا إذا ظهر وسم مجهول مع بتّ الأهمية الحرجة `flags & 0x80 != 0`، ويجرّد المعاملات خلف `;` ويرفض `issue ";"`:

```rust,lib
pub struct CaaRecord<'a> {
    pub flags: u8,
    pub tag: &'a str,
    pub value: &'a str,
}
pub fn is_ca_authorized(ca: &str, recs: &[CaaRecord<'_>]) -> bool {
    let ca = ca.trim();
    let known = |t: &str| ["issue", "issuewild", "iodef"].iter().any(|k| t.eq_ignore_ascii_case(k));
    let crit_unk = recs.iter().any(|r| r.flags & 0x80 != 0 && !known(r.tag));
    let mut issues = recs.iter().filter(|r| r.tag.eq_ignore_ascii_case("issue")).peekable();
    !ca.is_empty() && !crit_unk && (issues.peek().is_none() || issues.any(|r| {
        r.value.split(';').next().is_some_and(|v| v.trim().eq_ignore_ascii_case(ca))
    }))
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `is_ca_authorized` أي وسم مجهول يحمل بتّ الأهمية الحرجة `0x80` بفشل مغلق.
2. تجرّد معاملات `;` فترفض `issue ";"` وتسمح للجهة المطابقة أو عند غياب أي سجل `issue`.

### 3. ضبط مكدّس `hyper` / `h2` والحاويات في الإنتاج

- **صدّ `HTTP/1.1 Slowloris`:** فعّل **`http1_header_read_timeout(Duration::from_secs(5))`** وسقف الترويسات **`http1_max_buf_size`**.
- **صدّ `HTTP/2 Rapid Reset` (`CVE-2023-44487`) و`CONTINUATION Flood` في حزمة Rust `h2` (`CVE-2024-28182` / `RUSTSEC-2024-0332`):** حافظ على أحدث إصدار من `h2`/`hyper` وقيّد `max_concurrent_streams` (`100–256`) و`max_header_list_size` (`16–32 KiB`) و`http2_keep_alive_timeout`.
- **تقليص امتيازات الحاوية وحماية الذاكرة:** `runAsNonRoot: true`، `allowPrivilegeEscalation: false`، `capabilities.drop: ["ALL"]`، `readOnlyRootFilesystem: true`، وتعطيل `Core Dumps` (`RLIMIT_CORE=0` و`PR_SET_DUMPABLE=0`).
- **`Nginx`/`Envoy` والاتصالات طويلة العمر:** طابق `/` بين `location` و`alias`، وغلّف `Router` كاملًا بـ `ConcurrencyLimitLayer` من الخارج، وقيّد إطارات `WS` والأحداث المرسلة من الخادم (`SSE`) وخدمات الاستدعاء البعيد `gRPC` بقنوات محدودة `mpsc::channel(N)`.

---

- امنع **Subdomain Takeover** بحذف سجلات `DNS` قبل الموارد السحابية، وأغلق **تعداد `IIS Tilde (~1)`** بتعطيل أسماء `8.3`، وقيّد إصدار الشهادات بسجلات **`DNS CAA` (`RFC 8659`)** مع الرفض المغلق عند `flags & 0x80 != 0`.
- حصّن التوافر ضد **DoS**: لا `unwrap()` ولا فهرسة غير مفحوصة، أبقِ `SipHash` ضد `HashDoS`، وافرض `StreamingInflationGuard` وطبقات `tower_http` وحدّث `h2` (`CVE-2024-28182` / `RUSTSEC-2024-0332`).
- اهزم **Patch Bypass** برفض غير ASCII وفك الترميز النِّسبي الكامل وحظر `%2e` و`..` حتى لا يمرّ `/%6detrics` أو `/ｍｅｔｒｉｃｓ` إلى `Route::Public`.

**المصادر:** [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)، [OWASP Subdomain Takeover Guidance (WSTG)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)، [RFC 8659 (DNS CAA Resource Record)](https://www.rfc-editor.org/rfc/rfc8659)، [NVD `CVE-2023-44487` (`HTTP/2 Rapid Reset`)](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)، [RustSec Advisory Database (`RUSTSEC-2024-0332` / `CVE-2024-28182`)](https://rustsec.org/)، [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)، [`docs.rs/tower-http`](https://docs.rs/tower-http/) | **السابق:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) | **التالي:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](07-owasp-2020-2026-matrix-and-rust-defenses.md) | **الدليل:** [دليل المستوى](./README.md)
