# 6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)

حتى لو خلا كود التطبيق من ثغرات الحقن، يمكن إسقاط المنظومة عبر **سجل `DNS` معلّق (`Subdomain Takeover`)** أو غياب قيود **تفويض جهات إصدار الشهادات (`DNS CAA`)** أو تعداد أسماء **`IIS Tilde (~1)`**، أو **طلب واحد غير مصادَق عليه يُطلق `panic!` أو `Zip Bomb`**، أو **ترقيع مسار سطحي يُكسر بـ `/health/.%2e/metrics` أو `/%6detrics` أو `/ｍｅｔｒｉｃｓ` (`Patch Bypass`)**.

**خريطة الدرس:** مختبر هجوم ودفاع تجاوز الترقيع في `Axum` ← `Subdomain Takeover` ← تعداد `IIS Tilde (~1)` ← سجلات `DNS CAA` (`RFC 8659`) ← التوافر (`DoS`) ومحلّل `TLV` بلا `panic!` ← حارس `Zip Bomb` (`StreamingInflationGuard`) ← طيّ `Fullwidth` وتصنيف المسار ضد `/%6detrics` و`Unicode` ← طبقات حماية `Axum`/`tower_http` ← ملحق التحصين المتقدّم (`classify_route` و`CAA` و`h2` والحاويات).

- **التطبيق المرجعي المرافق:** راجع ضوابط البروتوكول والترميز بلا `panic!` في [`src/protocol/smuggling.rs`](../examples/level-06-web-security/src/protocol/smuggling.rs) و[`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و[`src/protocol/encoding.rs`](../examples/level-06-web-security/src/protocol/encoding.rs).
- **مختبر البداية (`Starter Lab`):** طبّق التمارين 5–8 (`parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، `detect_dangling_cname`) في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs).

## 0. الهجوم أولًا: كسر ترقيع مسار سطحي (`Patch Bypass`) وإغلاقه في `Axum` (4 خطوات)

**التشبيه:** حظر `".."` النصية فقط والسماح بكل ما يبدأ بـ `"/health"` يشبه قفل باب المخزن بلافتة «ممنوع دخول من يكتب كلمتي عودة للخلف» بينما يدخل المتسلل بالرمز المرمَّز `%2e`؛ **حدّ التشبيه** أن مطابقة `"/health"` حرفيًا تغلق هذه البوابة، بينما يتطلب الإنتاج فكّ ترميز `ASCII` كاملًا وتطبيعًا قانونيًا لكل مسار.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

لنشغّل خادم **`Axum`** يحظر `".."` النصية فقط ويسمح بأي مسار يبدأ بـ `"/health"` — وهو نمط الترقيع السطحي الذي يُكسر بـ `%2e`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn vuln_gate(headers: HeaderMap) -> Result<String, StatusCode> {
    let raw = headers.get("x-route-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    if raw.contains("..") { return Err(StatusCode::BAD_REQUEST); }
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

**تشبيه حسي واضح:** السجل المعلّق يشبه لافتة رسمية لشركتك ما زالت تشير إلى مكتب أخليته؛ فيستأجر غريب المكتب نفسه ويستقبل عملاءك باسمك. **حدّ التشبيه:** احذف سجل `DNS` قبل حذف المورد السحابي في `Terraform`/`OpenTofu`، واستخدم بادئة `__Host-` للكوكيز الحساسة.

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

**المشكلة في جملة:** غياب سجلات **`DNS CAA`** يسمح لأي جهة إصدار شهادات بإصدار شهادة `TLS` لنطاقك، كما أن تجاهل وسم غير معروف يحمل **بتّ الأهمية الحرجة (`0x80`)** يكسر قاعدة الفشل المغلق (`Fail-Closed`).

**تشبيه حسي واضح:** سجل `CAA` يشبه توكيلًا رسميًا معلّقًا على باب الشركة يحدد أسماء كُتّاب العدل المخوّلين بإصدار ختم الشركة (`issue` و`issuewild` و`iodef`، و`issue ";"` لمنع الجميع)؛ وأي شرط مختوم بعلامة «حرج» لا يفهمه الموظف يوقف المعاملة فورًا. **حدّ التشبيه:** غياب أي سجل `issue` يعني السماح الافتراضي لكل الجهات.

**كود قصير:** كشف الوسوم المجهولة التي تحمل بتّ الأهمية الحرجة `0x80` في سجلات `CAA`:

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
let crit = [CaaRecord { flags: 0x80, tag: "futureext", value: "strict=1" }];
assert!(!has_critical_unknown_tag(&safe) && has_critical_unknown_tag(&crit));
assert_eq!(safe[0].value, "hint=1");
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
| **التخصيص غير المحدود** | `Vec::with_capacity(user_len)` يسبب `OOM` فوريًا | سقف `user_len.min(MAX_CAP)` قبل `with_capacity` |
| **`Slowloris` و`HTTP/2 Flood`** | مقابس بطيئة أو `Rapid Reset` (`CVE-2023-44487`) أو `h2` (`CVE-2024-28182`) | `http1_header_read_timeout` + تحديث `h2`/`hyper` + `TimeoutLayer` |

**تشبيه حسي واضح:** استبدال الفهرسة المباشرة `frame[..n]` بـ `split_at_checked` و`.get(..n)` في محلّل إطارات **وسم-طول-قيمة (`TLV` — Tag-Length-Value)** يشبه فحص طول الحبل قبل قطعه؛ بدل أن ينقطع الجهاز كله (`panic!`) يعيد رسالة خطأ رخيصة (`Err`). **حدّ التشبيه:** التحقق من الحدود يمنع الانهيار، ولا بد معه من سقف للحجم `max_value` ضد استهلاك الذاكرة.

**كود قصير:** تحليل إطار `TLV` بصفر نسخ عبر `split_at_checked` و`.get(..len)` بلا أي `panic!`:

```rust
#[derive(Debug, PartialEq, Eq)]
struct TlvRecord<'a> { tag: u8, flags: u8, value: &'a [u8] }
fn parse_tlv(frame: &[u8], max_val: usize) -> Result<TlvRecord<'_>, &'static str> {
    let (hdr, rest) = frame.split_at_checked(4).ok_or("truncated header")?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if len > max_val { return Err("value exceeds ceiling"); }
    let value = rest.get(..len).ok_or("length exceeds frame")?;
    Ok(TlvRecord { tag: hdr[0], flags: hdr[1], value })
}
assert!(parse_tlv(&[0x10, 0x01], 64).is_err() && parse_tlv(&[0x10, 0x01, 0, 200, 9], 64).is_err());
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

```rust
#[derive(Debug, PartialEq, Eq)]
enum InflErr { ByteCeiling, RatioCeiling }
struct InflationGuard { max_bytes: u64, max_ratio: u64, comp: u64, exp: u64 }
impl InflationGuard {
    fn record(&mut self, c: u64, e: u64) -> Result<(), InflErr> {
        let (ne, nc) = (self.exp.saturating_add(e), self.comp.saturating_add(c));
        if ne > self.max_bytes { return Err(InflErr::ByteCeiling); }
        if ne > nc.max(1).saturating_mul(self.max_ratio) { return Err(InflErr::RatioCeiling); }
        (self.comp, self.exp) = (nc, ne);
        Ok(())
    }
}
let mut g = InflationGuard { max_bytes: 16_384, max_ratio: 20, comp: 0, exp: 0 };
assert!(g.record(512, 4_096).is_ok() && g.record(16, 10_000) == Err(InflErr::RatioCeiling));
assert_eq!(g.record(2_048, 20_000), Err(InflErr::ByteCeiling));
```

**ما يحدث خطوة خطوة:**
1. تحسب `InflationGuard::record` المجموعين الجديدين `ne` و`nc` عبر `saturating_add` لمنع فيضان `u64`.
2. تتحقق من سقف البايتات `ne > self.max_bytes` ثم من نسبة التمدد `ne > nc.max(1).saturating_mul(self.max_ratio)`.
3. تُعيد `Err` قبل تعديل `self.comp` و`self.exp`، فتبقى قراءة العداد متسقة حتى بعد رفض محاولة قنبلة فك الضغط.

---

## 6. مثال عملي: هزيمة `Patch Bypass` برفض `Unicode` وطيّ `Fullwidth` وفك الترميز الكامل

**المشكلة في جملة:** حظر `"/metrics"` أو `"%2e%2e"` نصيًا يتجاوزه المهاجم بالترميز الجزئي (`/health/.%2e/metrics`) أو ترميز أحرف عادية (`/%6detrics`) أو محارف `Unicode Fullwidth` (`/ｍｅｔｒｉｃｓ`) قبل **التطبيع التوافقي لـ Unicode (`NFKC` — Normalization Form KC)**.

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

> **الخطأ:** حظر `%2e%2e` دون `%2e`، أو فحص كلمة `"metrics"` قبل فك الترميز النِّسبي (فيمرّ `/%6detrics` و`/ｍｅｔｒｉｃｓ` إلى `RouteDecision::Public`!)، أو استبدال `HashMap` بـ `FxHashMap` على مدخلات غير موثوقة.
> **التصحيح:** ارفض غير ASCII وفكّ الترميز النِّسبي كاملًا قبل مطابقة قائمة السماح القانونية للمسارات، وأبقِ `SipHash` ضد `HashDoS`.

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

سيطبع **`allocated_cap=65536`** بدل انهيار فوري بـ `OOM`؛ تقييد السعة الأولية بـ `min(MAX_INITIAL_CAP)` يجبر البيانات على التدفّق التدريجي.
</details>

## تحدي

اكتب دالة `is_ca_authorized_core(ca_domain: &str, records: &[(u8, &str, &str)]) -> bool` تتحقق من سجلات `CAA` (`RFC 8659`): ارفض فورًا أي وسم غير معروف يحمل بتّ الأهمية الحرجة (`flags & 0x80 != 0`)، واسمح افتراضيًا عند غياب `issue`، وإلا اسمح فقط للمُصدِر المطابق قبل `;` (مع رفض `issue ";"`).

<details><summary>الحل المقترح</summary>

```rust
fn is_ca_authorized_core(ca: &str, records: &[(u8, &str, &str)]) -> bool {
    let (ca, mut has_issue, mut matched) = (ca.trim(), false, false);
    if ca.is_empty() { return false; }
    for &(flags, tag, value) in records {
        let eq = |s: &str| tag.eq_ignore_ascii_case(s);
        if !(eq("issue") || eq("issuewild") || eq("iodef")) && flags & 0x80 != 0 { return false; }
        if !eq("issue") { continue; }
        has_issue = true;
        let iss = value.split(';').next().unwrap_or("").trim();
        if !iss.is_empty() && iss.eq_ignore_ascii_case(ca) { matched = true; }
    }
    !has_issue || matched
}
assert!(!is_ca_authorized_core("letsencrypt.org", &[(0, "issue", ";")]));
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`classify_route` المحصَّن، `CAA` الكامل، `h2` `CVE-2024-28182`، والحاويات)

### 1. تصنيف المسار المحصَّن (`classify_route`) ضد `/%6detrics` و`/ｍｅｔｒｉｃｓ` و`/%2e`

يرفض `decode_ascii_path` أي محرف غير ASCII (بما في ذلك `/ｍｅｔｒｉｃｓ`) أو بايت تحكم، ويرفض الفواصل المرمَّزة (`%25`, `%00`, `%3f`, `%2e`, `%2f`, `%5c`, `%3b`).
ثم يفكّ الترميز النِّسبي المتبقي بالكامل عبر `u8::from_str_radix` بعد التحقق من `is_ascii_hexdigit()` فيكشف `/%6detrics` كـ `/metrics`.
بهذا نغلق ثغرات `Patch Bypass` المعتمدة على التشفير الجزئي أو أحرف `Fullwidth` قبل وصول المسار إلى الموزّع:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RejectReason {
    EncodedDelimiter,
    NonAsciiOrControl,
}
fn decode_ascii_path(raw: &str) -> Result<String, RejectReason> {
    if !raw.is_ascii() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(RejectReason::NonAsciiOrControl);
    }
    let lower = raw.to_ascii_lowercase();
    if ["%25", "%00", "%3f", "%23", "%2e", "%2f", "%5c", "%3b"].iter().any(|p| lower.contains(p)) {
        return Err(RejectReason::EncodedDelimiter);
    }
    let (b, mut out, mut i) = (lower.as_bytes(), Vec::with_capacity(lower.len()), 0);
    while i < b.len() {
        if b[i] == b'%' {
            let pair = lower.get(i + 1..i + 3).ok_or(RejectReason::EncodedDelimiter)?;
            if !pair.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(RejectReason::EncodedDelimiter);
            }
            let dec =
                u8::from_str_radix(pair, 16).map_err(|_| RejectReason::EncodedDelimiter)?;
            if dec <= 0x20 || dec >= 0x7f {
                return Err(RejectReason::NonAsciiOrControl);
            }
            out.push(dec);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8(out)
        .map_err(|_| RejectReason::NonAsciiOrControl)?
        .to_ascii_lowercase())
}
assert_eq!(decode_ascii_path("/%6detrics"), Ok("/metrics".into()));
assert_eq!(decode_ascii_path("/ｍｅｔｒｉｃｓ"), Err(RejectReason::NonAsciiOrControl));
assert_eq!(decode_ascii_path("/health/.%2e/metrics"), Err(RejectReason::EncodedDelimiter));
```

**ما يحدث خطوة خطوة:**
1. ترفض `decode_ascii_path` أي محرف غير `ASCII` (مثل `/ｍｅｔｒｉｃｓ`) أو بايت تحكم (`<= 0x20`, `0x7f`)، ثم ترفض الفواصل المرمَّزة (`%25`, `%00`, `%3f`, `%23`, `%2e`, `%2f`, `%5c`, `%3b`).
2. تفكّ بقية الرموز الست‌عشرية بعد التحقق من `is_ascii_hexdigit()` وترفض أي بايت ناتج `<= 0x20` أو `>= 0x7f`.
3. تحوّل `/%6detrics` إلى `/metrics` وتعيد خطأً صريحًا على `/ｍｅｔｒｉｃｓ` و`/health/.%2e/metrics`.

بعد فك الترميز ورفض المسافات (`<= 0x20` بما في ذلك `%20`)، تجرّد `classify_route` الاستعلام (`?`) والجزء المرجعي (`#`) ثم تقسّم المسار على `/` و`\` وتجرّد معاملات `;` وترفض `..` بفشل مغلق (`TraversalSegment`).
تأكّد من تصنيف `/%6detrics` و`/metrics?a=1` كـ `Internal` ورفض `/metrics%20` كـ `NonAsciiOrControl`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RejectReason { TraversalSegment, EncodedDelimiter, NonAsciiOrControl }
#[derive(Debug, PartialEq, Eq)]
enum RouteDecision { Public, Internal, Rejected(RejectReason) }
fn decode_ascii_path(raw: &str) -> Result<String, RejectReason> {
    if !raw.is_ascii() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(RejectReason::NonAsciiOrControl);
    }
    let lo = raw.to_ascii_lowercase();
    if ["%25", "%00", "%3f", "%23", "%2e", "%2f", "%5c", "%3b"].iter().any(|p| lo.contains(p)) {
        return Err(RejectReason::EncodedDelimiter);
    }
    let (b, mut out, mut i) = (lo.as_bytes(), Vec::with_capacity(lo.len()), 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let p = lo.get(i + 1..i + 3).filter(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or(RejectReason::EncodedDelimiter)?;
            let d = u8::from_str_radix(p, 16).map_err(|_| RejectReason::EncodedDelimiter)?;
            if d <= 0x20 || d >= 0x7f { return Err(RejectReason::NonAsciiOrControl); }
            (d, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    Ok(String::from_utf8(out).map_err(|_| RejectReason::NonAsciiOrControl)?.to_ascii_lowercase())
}
fn classify_route(norm_path: &str) -> RouteDecision {
    let canonical = match decode_ascii_path(norm_path) {
        Ok(c) => c,
        Err(reason) => return RouteDecision::Rejected(reason),
    };
    let mut segs = Vec::new();
    for part in canonical.split(['?', '#']).next().unwrap_or("").split(['/', '\\']) {
        match part.split(';').next().unwrap_or("") {
            "" | "." => {}
            ".." => return RouteDecision::Rejected(RejectReason::TraversalSegment),
            clean => segs.push(clean),
        }
    }
    if segs.first().is_some_and(|&s| s == "metrics" || s == "debug") {
        RouteDecision::Internal
    } else { RouteDecision::Public }
}
assert_eq!(classify_route("/metrics?a=1"), RouteDecision::Internal);
assert_eq!(classify_route("/metrics%20"), RouteDecision::Rejected(RejectReason::NonAsciiOrControl));
```

**ما يحدث خطوة خطوة:**
1. تفكّ `classify_route` المسار وتطبّعه عبر `decode_ascii_path`، وتعيد `RouteDecision::Rejected(reason)` فور أي خلل.
2. تجرّد الاستعلام `?` والمرجع `#` ومعاملات `;`، وتقسّم على `/` و`\` مع رفض أي مقطع `..` بـ `TraversalSegment`.
3. تفحص أول مقطع لتصنيف `/metrics?a=1` كـ `RouteDecision::Internal` ورفض `/metrics%20` بسبب المسافة المرمَّزة.

### 2. مدقّق `DNS CAA` الكامل (`is_ca_authorized` — `RFC 8659`)

يفحص المدقّق جميع سجلات `CAA` للنطاق ويطبّق الرفض المغلق فورًا إذا ظهر وسم مجهول مع بتّ الأهمية الحرجة `flags & 0x80 != 0`.
وعند غياب أي سجل `issue` يسمح المدقّق افتراضيًا وفق المعيار، أما عند وجود سياسة `issue` واحدة على الأقل فلا يُسمح إلا للجهة المطابقة.
كما يجرّد المعاملات الاختيارية خلف `;` ويرفض `issue ";"` الذي يمنع إصدار أي شهادة للنطاق:

```rust
struct CaaRecord<'a> { flags: u8, tag: &'a str, value: &'a str }
fn is_ca_authorized(ca_domain: &str, records: &[CaaRecord<'_>]) -> bool {
    let ca = ca_domain.trim();
    if ca.is_empty() { return false; }
    let (mut has_issue_policy, mut matched_issue) = (false, false);
    for rec in records {
        let is_issue = rec.tag.eq_ignore_ascii_case("issue");
        let known = is_issue
            || rec.tag.eq_ignore_ascii_case("issuewild")
            || rec.tag.eq_ignore_ascii_case("iodef");
        if !known {
            if rec.flags & 0x80 != 0 { return false; }
            continue;
        }
        if !is_issue { continue; }
        has_issue_policy = true;
        let issuer = rec.value.split(';').next().unwrap_or("").trim();
        if !issuer.is_empty() && issuer.eq_ignore_ascii_case(ca) { matched_issue = true; }
    }
    !has_issue_policy || matched_issue
}
let caa = |flags, tag, value| CaaRecord { flags, tag, value };
assert!(is_ca_authorized("letsencrypt.org", &[]));
assert!(!is_ca_authorized("letsencrypt.org", &[caa(0, "issue", ";")]));
assert!(is_ca_authorized("LETSENCRYPT.ORG", &[caa(0x80, "issue", "letsencrypt.org; v=dns-01")]));
let crit = [caa(0, "issue", "letsencrypt.org"), caa(0x80, "x", "1")];
assert!(!is_ca_authorized("letsencrypt.org", &crit));
```

**ما يحدث خطوة خطوة:**
1. ترفض `is_ca_authorized` اسم جهة فارغًا، ثم تمرّ على كل سجل `CAA` وترفض فورًا أي وسم مجهول يحمل بتّ الأهمية الحرجة `0x80`.
2. عند وجود سجلات `issue` ترفع العلم `has_issue_policy` وتجرّد معاملات `;` وتقارن اسم المُصدِر دون حساسية لحالة الأحرف.
3. تسمح افتراضيًا عند غياب `issue`، وترفض `issue ";"` كليًا، ولا تسمح إلا للجهة المطابقة عند وجود سياسة.

### 3. ضبط مكدّس `hyper` / `h2` والحاويات في الإنتاج

- **صدّ `HTTP/1.1 Slowloris`:** فعّل **`http1_header_read_timeout(Duration::from_secs(5))`** وسقف الترويسات **`http1_max_buf_size`**.
- **صدّ `HTTP/2 Rapid Reset` (`CVE-2023-44487`) و`CONTINUATION Flood` في حزمة Rust `h2` (`CVE-2024-28182` / `RUSTSEC-2024-0332`):** حافظ على أحدث إصدار من `h2`/`hyper` وقيّد `max_concurrent_streams` (`100–256`) و`max_header_list_size` (`16–32 KiB`) و`http2_keep_alive_timeout`.
- **تقليص امتيازات الحاوية وحماية الذاكرة:** `runAsNonRoot: true`، `allowPrivilegeEscalation: false`، `capabilities.drop: ["ALL"]`، `readOnlyRootFilesystem: true`، وتعطيل `Core Dumps` (`RLIMIT_CORE=0` و`PR_SET_DUMPABLE=0`).
- **`Nginx`/`Envoy` والاتصالات طويلة العمر:** طابق `/` بين `location` و`alias`، وغلّف `Router` كاملًا بـ `ConcurrencyLimitLayer` من الخارج، وقيّد إطارات `WS`/`SSE`/`gRPC` بقنوات محدودة `mpsc::channel(N)`.

---

- امنع **Subdomain Takeover** بحذف سجلات `DNS` قبل الموارد السحابية، وأغلق **تعداد `IIS Tilde (~1)`** بتعطيل أسماء `8.3`، وقيّد إصدار الشهادات بسجلات **`DNS CAA` (`RFC 8659`)** مع الرفض المغلق عند `flags & 0x80 != 0`.
- حصّن التوافر ضد **DoS**: لا `unwrap()` ولا فهرسة غير مفحوصة، أبقِ `SipHash` ضد `HashDoS`، وافرض `StreamingInflationGuard` وطبقات `tower_http` وحدّث `h2` (`CVE-2024-28182` / `RUSTSEC-2024-0332`).
- اهزم **Patch Bypass** برفض غير ASCII وفك الترميز النِّسبي الكامل وحظر `%2e` و`..` حتى لا يمرّ `/%6detrics` أو `/ｍｅｔｒｉｃｓ` إلى `RouteDecision::Public`.

**المصادر:** [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)، [OWASP Subdomain Takeover Guidance (WSTG)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)، [RFC 8659 (DNS CAA Resource Record)](https://www.rfc-editor.org/rfc/rfc8659)، [NVD `CVE-2023-44487` (`HTTP/2 Rapid Reset`)](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)، [RustSec Advisory Database (`RUSTSEC-2024-0332` / `CVE-2024-28182`)](https://rustsec.org/)، [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)، [`docs.rs/tower-http`](https://docs.rs/tower-http/) | **السابق:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](05c-routing-webhooks-and-graphql-security.md) | **التالي:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](07-owasp-2020-2026-matrix-and-rust-defenses.md) | **الدليل:** [دليل المستوى](./README.md)
