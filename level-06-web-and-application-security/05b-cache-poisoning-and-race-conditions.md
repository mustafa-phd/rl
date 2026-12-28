# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)

تستغل هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال ثلاث ثغرات بنيوية لا يوقفها جدار حماية سطحي: **تفاوت التفسير بين شبكة توصيل المحتوى (`CDN`) والخادم (`Cache Poisoning/Deception`)**، و**نوافذ التزامن (سباق وقت الفحص للاستخدام `TOCTOU` و`Single-Packet Attack`)**، و**خرق ثوابت منطق الأعمال (`Workflow`/`Pricing`/`Coupon Stacking`)**.

**خريطة الدرس:** مختبر هجوم ودفاع تسميم الذاكرة المخبأة في `Axum` ← بوابة الطريقة و`Fat GET` والترويسات المسمّمة ← فك الترميز المفرد ورفض `%+a` ← تطبيع الاستعلام بلا ترميز مزدوج ← شروط السباق بالمقارنة والتبديل الذرّي (`AtomicU64` `CAS`) ← مفاتيح التكافؤ (`Idempotency Keys`) ← آلة الحالة (`Typestate`) ← حماية الأسعار والعملات بـ `NonZeroU32` ← منع تكديس القسائم (`AppliedDiscount`) ← ملحق التحصين المتقدّم.

> **حدود الملكية:** يُكمِّل هذا الدرس [6.5: `SSRF` (تزوير الطلب من جانب الخادم) وتهريب طلبات `HTTP`](05-protocol-ssrf-and-request-smuggling.md)؛ بينما تغطّي هجمات التوجيه و`Webhooks` و`GraphQL` [6.5ج](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي:** راجع تطبيع الذاكرة المخبأة وتحليل `Cache-Control` وفق `RFC 9111 §5.2` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و`AtomicQuotaGuard` في [`src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs).
- **مختبر البداية (`Starter Lab`):** طبّق `canonicalize_cache_key` و`validate_cache_response_headers` في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) و`IdempotentReservationGuard` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: تسميم وخداع الذاكرة المخبأة وإغلاقهما في `Axum` (4 خطوات)

**المشكلة:** كيف يمنع خادم `Axum` مهاجمًا من حقن ترويسة غير مدرجة في مفتاح الذاكرة المخبأة لتسميم الاستجابة المخزَّنة وتوزيعها على بقية المستخدمين؟

**التشبيه:** عكس ترويسة `X-Forwarded-Host` دون إدراجها في مفتاح الذاكرة المخبأة يشبه موظف استقبال يكتب اسم الموقع الذي أملاه أول زائر على لوحة الإعلانات العامة؛ **حدّ التشبيه** أن رفض الترويسات المسمّمة وإرسال `Cache-Control: no-store, private` يحمي الخادم، لكن يجب أيضًا ضبط قواعد الـ `CDN` نفسها.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**التشبيه:** عكس `X-Forwarded-Host` دون إضافتها لمفتاح الذاكرة المخبأة يشبه طباعة رابط يمليه زائر غريب على لوحة إعلانات عامة يقرؤها الجميع؛ ويتوقف التشبيه لأن غياب `Cache-Control: no-store, private` يسمح أيضًا بتخزين بيانات الحساب الخاصة نفسها في الـ `CDN`.

لنشغّل خادم **`Axum`** يعكس ترويسة `X-Forwarded-Host` القادمة من الطلب ويعيد صفحة حساب خاصة دون إرسال `Cache-Control: no-store, private`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::HeaderMap, routing::get};
async fn vuln_account(h: HeaderMap) -> String {
    let host = h.get("x-forwarded-host").and_then(|v| v.to_str().ok()).unwrap_or("app.example");
    format!("<script src='https://{host}/app.js'></script> private: sara")
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/account", get(vuln_account));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يقرأ `vuln_account` ترويسة `x-forwarded-host` غير المفهرَسة من `HeaderMap` دون تحقق، ويستخدم `"app.example"` كقيمة افتراضية.
2. يدمج `host` مباشرةً داخل وسم `<script src='https://{host}/app.js'>` مع بيانات الحساب الخاصة.
3. يُعيد الاستجابة بـ `200 OK` دون ترويسة `Cache-Control: no-store, private`، فيخزّنها الـ `CDN` ويوزّع الشيفرة المسمّمة على بقية الزوار.

### الخطوة 2 — تنفيذ الهجوم (`curl`)

يرسل المهاجم ترويسة غير مفهرَسة (`X-Forwarded-Host: evil.com`)، فيعكسها الخادم في ردّ قابل للتخزين (`200 OK`):

```bash
curl -i -H "X-Forwarded-Host: evil.com" http://127.0.0.1:3000/account
# HTTP/1.1 200 OK
# <script src='https://evil.com/app.js'></script> private: sara
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

**التشبيه:** رفض ترويسات التسميم وفرض `Cache-Control: no-store, private` يشبه منع الزوار من الكتابة على اللوحة وختم كل ملف شخصي بعبارة «سري لا يُصوَّر»؛ ويتوقف التشبيه لأن الـ `CDN` يحتاج أيضًا إلى تهيئة مطابقة لا تتجاهل ترويسة `Cache-Control`.

نجح التسميم لأن `X-Forwarded-Host` لا تدخل في مفتاح التخزين (`Cache Key`) لدى الـ `CDN` بينما عكسها الخادم. نرفض ترويسات التسميم بـ `400 Bad Request` ونُلزم الاستجابة الخاصة بـ **`Cache-Control: no-store, private`**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode, header}, routing::get};
async fn safe_account(headers: HeaderMap) -> Result<(HeaderMap, &'static str), StatusCode> {
    if headers.contains_key("x-forwarded-host") || headers.contains_key("x-original-url") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut out = HeaderMap::new();
    out.insert(header::CACHE_CONTROL, "no-store, private".parse().unwrap());
    Ok((out, "private account data: sara"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/account", get(safe_account));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يفحص `safe_account` وجود ترويستَي التسميم `x-forwarded-host` و`x-original-url` ويرفض الطلب فورًا بـ `StatusCode::BAD_REQUEST`.
2. يبني `HeaderMap` للاستجابة ويُدرج فيها `header::CACHE_CONTROL` بالقيمة `"no-store, private"`.
3. يعيد بيانات الحساب الخاصة ثابتةً دون عكس أي ترويسة غير موثوقة في الردّ.

### الخطوة 4 — إعادة الهجوم نفسه (`curl`)

عند إرسال **نفس الهجوم** إلى الخادم المحصَّن يُرفَض فورًا، بينما يحصل الطلب النظيف على `cache-control: no-store, private`:

```bash
# 1) نفس محاولة تسميم الذاكرة المخبأة تُرفَض الآن:
curl -i -H "X-Forwarded-Host: evil.com" http://127.0.0.1:3000/account
# HTTP/1.1 400 Bad Request

# 2) طلب نظيف يحصل على ترويسة منع التخزين الصارمة:
curl -i http://127.0.0.1:3000/account
# HTTP/1.1 200 OK
# cache-control: no-store, private
# private account data: sara
```

---

## 1. تسميم التخزين المؤقت (`Web Cache Poisoning`) و`Fat GET` وبوابة الدخول

**المشكلة في جملة:** يعتمد **`CDN`** عادةً على `Host + Path` كمفتاح تخزين مؤقت متجاهلًا **المدخلات غير المفهرَسة (`Unkeyed Inputs`)** مثل `X-Forwarded-Host` أو **`Fat GET`** أو **إخفاء المعاملات (`Parameter Cloaking`)**.

**تشبيه حسي واضح:** تسميم التخزين المؤقت يشبه وضع إعلان مزوّر على لوحة إعلانات مركزية مرة واحدة فيقرؤه كل زائر لاحقًا. **حدّ التشبيه:** بالإضافة إلى بوابة الدخول، يجب ضبط ترويسات الاستجابة (`Cache-Control: no-store, private` و`Vary`) لمنع تخزين الردود الخاصة.

**كود قصير:** ترفض البوابة الأولى أي طريقة غير `GET`/`HEAD`، وأي جسم داخل `GET`/`HEAD` (`Fat GET`)، وأي ترويسة توجيه غير موثوقة:

```rust
fn check_cache_entry(m: &str, body_len: usize, hdrs: &[(&str, &str)]) -> Result<(), &'static str> {
    if !matches!(m.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
        return Err("non-cacheable method");
    }
    if body_len != 0 {
        return Err("Fat GET/HEAD rejected");
    }
    let bad = hdrs.iter().any(|&(h, _)| {
        matches!(h.to_ascii_lowercase().as_str(),
            "forwarded" | "x-forwarded-host" | "x-original-url" | "x-host")
    });
    if bad { Err("unkeyed poison header rejected") } else { Ok(()) }
}
assert!(check_cache_entry("GET", 0, &[]).is_ok() && check_cache_entry("GET", 12, &[]).is_err());
assert!(check_cache_entry("GET", 0, &[("X-Forwarded-Host", "evil.com")]).is_err());
```

**ما يحدث خطوة خطوة:**
1. ترفض `check_cache_entry` أي طريقة خارج `GET` و`HEAD` بعد التطبيع عبر `to_ascii_uppercase()`.
2. ترفض أي جسم مرفق بطلب `GET`/`HEAD` (`body_len > 0`) لسدّ ثغرة `Fat GET`.
3. تمسح `hdrs` وترفض أي ترويسة توجيه غير مفهرَسة (`forwarded`, `x-forwarded-host`, `x-original-url`, `x-host`) قبل بناء مفتاح التخزين المؤقت.

---

## 2. فك الترميز المفرد الصارم (`percent_decode_once`) ورفض `%+a`

**المشكلة في جملة:** استدعاء `u8::from_str_radix(pair, 16)` مباشرةً بعد `%` يقبل إشارة `+` البادئة في Rust، فتُحوّل السلسلة الشاذة **`%+a`** إلى `0x0A` (`\n`)!

**تشبيه حسي واضح:** التحقق من `is_ascii_hexdigit()` قبل التحويل يشبه فحص أختام الورقة النقدية قبل عدّها؛ فلا تتسلل إشارة `+` بوصفها رقمًا ست‌عشريًا. **حدّ التشبيه:** فك الترميز المفرد وحده لا يكفي؛ نعيد استدعاءه ثانيةً لكشف **الترميز المزدوج (`%252f`)** ورفضه.

**كود قصير:** فكّ ترميز نسبي مفرد يتحقق من `is_ascii_hexdigit()` ويعيد `(decoded, changed)`:

```rust
fn percent_decode_once(s: &str) -> Result<(String, bool), &'static str> {
    let mut out = Vec::with_capacity(s.len());
    let mut ch = false;
    let mut it = s.as_bytes().iter();
    while let Some(&b) = it.next() {
        if b == b'%' {
            let h = [*it.next().ok_or("hex")?, *it.next().ok_or("hex")?];
            let p = str::from_utf8(&h).ok().filter(|_| h.iter().all(|c| c.is_ascii_hexdigit()));
            ch = true;
            out.push(u8::from_str_radix(p.ok_or("bad hex")?, 16).map_err(|_| "bad hex")?);
        } else { out.push(b); }
    }
    Ok((String::from_utf8(out).map_err(|_| "invalid utf-8")?, ch))
}
assert!(percent_decode_once("user%2fprofile").is_ok() && percent_decode_once("%+a").is_err());
```

**ما يحدث خطوة خطوة:**
1. تمرّ `percent_decode_once` على بايتات النص، وعند مصادفة `%` تقتطع الحرفين التاليين وتتحقق أنهما `is_ascii_hexdigit()` لرفض `%+a`.
2. تحوّل الزوج عبر `u8::from_str_radix(p, 16)` وتضبط العلم `ch = true` لتسجيل حدوث فك ترميز.
3. تعيد `(decoded, changed)`؛ فإذا أعاد استدعاؤها ثانيةً `changed == true` كُشف الترميز المزدوج ورُفض المسار (وتجد حارس تطبيع مفتاح الذاكرة المخبأة في الملحق).

---

## 3. مثال عملي: تطبيع الاستعلام بلا ترميز مزدوج ضد `Parameter Cloaking` وتلوّث المعاملات (`HPP`)

**المشكلة في جملة:** في **إخفاء المعاملات (`Parameter Cloaking`)** يرسل المهاجم `/docs?utm=1;cb=evil`، وفي **تلوّث معاملات `HTTP` (`HPP`)** يكرّر المفتاح (`lang=ar&lang=en`).

**تشبيه حسي واضح:** تطبيع الاستعلام يشبه إعادة كتابة الفاتورة في جدول مرتّب (`BTreeMap`) بالخانات المصرّح بها فقط بعد فك ترميز كل قيمة مرة واحدة ثم إعادة ترميزها قياسيًا؛ فلا يتضاعف `%20` ليصبح `%2520`. **حدّ التشبيه:** إذا احتوت القيمة أصلًا على ترميز غير صالح أو مزدوج نرفضها فورًا.

**كود قصير:** فرز المعاملات المسموحة في `BTreeMap` ورفض `;` و`#` والمفاتيح المكررة (وتجد `canonicalize_query_full` الكاملة مع `percent_decode_once` في الملحق):

```rust,lib
pub fn canonicalize_query(path: &str, q: Option<&str>, ok: &[&str],
    dec: fn(&str) -> Result<String, &'static str>) -> Result<String, &'static str> {
    let mut m = std::collections::BTreeMap::new();
    q.unwrap_or("").split('&').filter(|s| !s.is_empty()).try_for_each(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        let (dk, dv) = (dec(k)?, dec(v)?);
        if p.bytes().any(|b| b < 32 || b == 127 || b";#".contains(&b))
            || (ok.contains(&dk.as_str()) && m.insert(dk, dv).is_some()) { Err("dup") }
        else { Ok(()) }
    })?;
    let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b)
        { String::from(b as char) } else { format!("%{b:02X}") }).collect::<String>();
    let qs: Vec<_> = m.into_iter().map(|(k, v)| format!("{}={}", enc(&k), enc(&v))).collect();
    Ok(if qs.is_empty() { path.into() } else { format!("{path}?{}", qs.join("&")) })
}
```

**ما يحدث خطوة خطوة:**
1. تقسم `canonicalize_query` سلسلة الاستعلام على `&` وترفض أي زوج يحوي `;` أو `#` أو بايت تحكم لسدّ `Parameter Cloaking`، ثم تفكّ ترميز `k` و`v` عبر `dec` وترفض أي مفتاح مسموح مكرر (`HPP`).
2. تعيد `enc` ترميز كل مفتاح وقيمة مفكّكين وفق مجموعة بايتات `RFC 3986` غير المحجوزة (`A-Za-z0-9-._~`) لمنع تصادم `?a=1%26b%3D2` مع `?a=1&b=2`، وتحذف `?` تلقائيًا عند عدم بقاء أي معامل مسموح (وتجد `canonicalize_query_full` في الملحق).

### خطأ قريب (`Near-Miss`): تهريب توجيهات `Cache-Control` عبر `split(',')` الساذج (`RFC 9111 §5.2`)

تقطيع ترويسة `Cache-Control` بـ `split(',')` يتجاهل السلاسل المقتبسة (`"..."`) وقيم التوجيهات والتوجيهات المتعارضة مثل `public`:

```rust
// ❌ [runtime] محلّل split(',') الساذج يُخدَع بالاقتباسات وتعارض public
fn naive_auth_cache_control_ok(header: &str) -> bool {
    let mut has_no_store = false;
    let mut has_private = false;
    for part in header.split(',') {
        let name = part.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        has_no_store |= name == "no-store";
        has_private |= name == "private";
    }
    has_no_store && has_private
}
let smuggled = r#"no-cache="X-Foo, no-store, private, X-Bar""#;
let conflicting = "no-store, private, public, s-maxage=3600";
assert!(!naive_auth_cache_control_ok(smuggled) && !naive_auth_cache_control_ok(conflicting));
```

**لماذا يفشل؟** يقطع `split(',')` السلسلة المقتبسة فيقرأ `no-store` و`private` كتوجيهين مستقلّين، ولا يرفض `public`. تجد المحلّل الواعي بالاقتباسات `split_quoted_csv` في الملحق.

---

## 4. شروط السباق (`TOCTOU` و`Single-Packet Attack`) والذرّية بالمقارنة والاستبدال (`AtomicU64` CAS)

**المشكلة في جملة:** في ثغرة **`TOCTOU` (Time-of-Check to Time-of-Use)** يفحص التطبيق الرصيد ثم يخصم في خطوتين منفصلتين؛ وفي **هجوم الحزمة الواحدة (`Single-Packet Attack`)** تصل 20 طلبًا في الميكروثانية نفسها فتخصم الرصيد عدة مرات.

**تشبيه حسي واضح:** `compare_exchange_weak` (`CAS`) تشبه توقيع سجل الصندوق بقلم واحد فقط في الغرفة: إن تغيّر الرصيد قبل توقيعك تعيد قراءة الرصيد الجديد وتحاول مجددًا. **حدّ التشبيه:** `AtomicU64` تحمي نسخة خادم واحدة فقط؛ بين عدة حاويات نعتمد التحديث الذرّي في قاعدة البيانات (`UPDATE ... WHERE balance >= $1`).

| الأداة في `std` | الوظيفة في محاكاة وحماية السباق | ملاحظة حاسمة |
| --- | --- | --- |
| `Arc<T>` و`Arc::clone(&x)` | ملكية مشتركة آمنة بين الخيوط بعدّاد مراجع ذرّي | كل خيط يرى نفس `AtomicU64` |
| `thread::spawn(move \|\| ...)` | يُطلق خيط نظام تشغيل وينقل إليه مقابض `Arc` | `JoinHandle::join()` يعيد نتيجة الخيط |
| `Barrier::new(n)` + `wait()` | يُطلق `n` خيوط في اللحظة نفسها | يحاكي وصول طلبات `Single-Packet Attack` |
| `compare_exchange_weak` | قراءة-تعديل-كتابة ذرّية (`CAS`) داخل `loop` | `AcqRel` عند النجاح و`Acquire` عند الفشل |

**كود قصير:** أولًا، حلقة الخصم الذرّي `try_atomic_debit` بـ `compare_exchange_weak`:

```rust
use std::sync::atomic::{AtomicU64, Ordering};
fn try_atomic_debit(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
    let mut cur = balance.load(Ordering::Acquire);
    loop {
        let next = cur.checked_sub(amount).ok_or("limit overrun")?;
        match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(next),
            Err(obs) => cur = obs,
        }
    }
}
let bal = AtomicU64::new(100);
assert_eq!(try_atomic_debit(&bal, 30), Ok(70));
assert!(try_atomic_debit(&bal, 80).is_err());
```

**ما يحدث خطوة خطوة:**
1. تقرأ `try_atomic_debit` الرصيد الحالي بترتيب `Ordering::Acquire` وتطرح `amount` عبر `checked_sub` لرفض السحب الزائد.
2. تحاول تبديل الرصيد ذرّيًا بـ `compare_exchange_weak(cur, next, AcqRel, Acquire)`.
3. إذا غيّر خيط آخر الرصيد في الأثناء تعود الحلقة عبر `Err(obs)` وتعيد الحساب على القيمة الأحدث (وتجد اختبار 8 خيوط عبر `Barrier` في «توقّع النتيجة»).

---

## 5. مفاتيح التكافؤ (`Idempotency Keys`) مع رفض المفتاح الفارغ

**المشكلة في جملة:** حتى مع الذرّية، قد يعيد العميل إرسال طلب دفع ناجح عند انقطاع الشبكة، وإذا قَبِل الخادم مفتاحًا فارغًا `""` أو مسافات `"   "` فسيتشارك العملاء مفتاحًا واحدًا!

**تشبيه حسي واضح:** مفتاح التكافؤ يشبه رقم إيصال فريد على تذكرة السحب؛ إن قُدّمت تذكرة بلا رقم أصلًا تُرفض فورًا قبل البحث في السجل. **حدّ التشبيه:** في الإنتاج يُربط المفتاح بقيد `UNIQUE(tenant_id, idempotency_key)` في قاعدة البيانات.

**كود قصير:** سجل `CouponLedger` يشذّب المسافات ويرفض المفتاح الفارغ `""` أو المكوّن من مسافات فقط `"   "` قبل منع تكرار الاستهلاك:

```rust
struct CouponLedger(std::collections::HashSet<String>, u32);
impl CouponLedger {
    fn redeem(&mut self, idempotency_key: &str) -> Result<u32, &'static str> {
        let key = idempotency_key.trim();
        if key.is_empty() { Err("empty idempotency key") }
        else if !self.0.insert(key.to_string()) { Err("duplicate replay") }
        else {
            self.1 = self.1.checked_sub(1).ok_or("exhausted")?;
            Ok(self.1)
        }
    }
}
let mut l = CouponLedger(Default::default(), 1);
assert!(l.redeem("").is_err() && l.redeem("   ").is_err());
assert_eq!((l.redeem("req-1"), l.redeem("req-1")), (Ok(0), Err("duplicate replay")));
```

**ما يحدث خطوة خطوة:**
1. تشذّب `CouponLedger::redeem` المفتاح عبر `trim()` وترفض المفتاح الفارغ `""` أو المكوّن من مسافات `"   "` فورًا بـ `Err("empty idempotency key")`، كما يؤكد سطر التحقق الأول.
2. تُدرج المفتاح المنظَّف في المجموعة `self.0` وترفض أي إعادة إرسال للمفتاح نفسه (`"req-1"`) بـ `Err("duplicate replay")`.
3. تخصم `1` من العدّاد `self.1` عبر `checked_sub(1)` وتعيد الرصيد المتبقي أو `Err("exhausted")` عند نفاد الرصيد.

---

## 6. آلة الحالة بالأنواع (`Typestate`) لمنع تجاوز مراحل الطلب

**المشكلة في جملة:** الاعتماد على حقل نصي `status: String` يسمح بشحن طلب قبل دفعه أو شحنه مرتين عند نسيان فحص شرط واحد في معالج ما.

**تشبيه حسي واضح:** تمثيل مراحل الطلب بأنواع مستقلة (`PendingOrder` ← `PaidOrder` ← `ShippedOrder`) يشبه بطاقة صعود طائرة لا تُطبع إلا بعد ختم الدفع؛ فلا يمكن لموظف البوابة قبول تذكرة غير مدفوعة. **حدّ التشبيه:** عند الحفظ في قاعدة البيانات نُردف هذا التصميم بقيد حالة صريح (`CHECK` / معاملة).

**كود قصير:** استهلاك `self` في `pay(self)` و`ship(self)` يضمن الانتقال الأحادي وقت الترجمة:

```rust,lib
pub mod order_flow {
    pub struct PendingOrder(pub u64, pub u32);
    pub struct PaidOrder(u64, String);
    pub struct ShippedOrder(#[allow(dead_code)] u64, #[allow(dead_code)] String);
    impl PendingOrder {
        pub fn pay(self, r: &str) -> Option<PaidOrder> {
            (self.1 > 0 && !r.trim().is_empty()).then(|| PaidOrder(self.0, r.into()))
        }
    }
    impl PaidOrder {
        pub fn ship(self) -> ShippedOrder {
            ShippedOrder(self.0, self.1)
        }
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُبقي وحدة `mod order_flow` حقول `PaidOrder` و`ShippedOrder` خاصةً فلا يمكن تزوير طلب مدفوع أو مشحون من الخارج، بينما يقبل `PendingOrder(id, cents)` بيانات الطلب الأولية قبل التحقق منها في `pay`.
2. تستهلك `pay(self, r)` الطلب المعلّق ولا تُنتج `PaidOrder` إلا لمبلغ موجب (`self.1 > 0`) وإيصال غير فارغ.
3. تستهلك `ship(self)` الطلب المدفوع وتُنتج `ShippedOrder` بحقول خاصة، فيغدو شحن طلب غير مدفوع أو شحنه مرتين خطأ ترجمة.

---

## 7. حماية الأسعار والعملات بـ `NonZeroU32` و`checked_mul`

**المشكلة في جملة:** قبول كمية صفرية أو سالبة أو خلط عملتين (`Usd`/`Eur`) أو ضرب غير مفحوص يسمح بصفر الفاتورة أو بفيضان السعر إلى مبلغ تافه.

**تشبيه حسي واضح:** `NonZeroU32` وتعداد `Currency` يشبهان ميزانًا إلكترونيًا يرفض وضع وزن صفري ويرفض جمع كيلوغرام مع لتر في خانة واحدة. **حدّ التشبيه:** لا تنسَ التحقق من العملة عند استلام إشعار بوابة الدفع أيضًا.

**كود قصير:** حساب سطر الفاتورة مع `NonZeroU32` ومطابقة العملة و`checked_mul`:

```rust
use std::num::NonZeroU32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Currency {
    Usd,
    Eur,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Money(u64, Currency);
fn quote(unit: Money, qty: NonZeroU32, exp: Currency) -> Result<Money, &'static str> {
    let total = unit.0.checked_mul(u64::from(qty.get())).ok_or("overflow")?;
    if unit.1 != exp { Err("currency mismatch") } else { Ok(Money(total, exp)) }
}
let (it, q) = (Money(1500, Currency::Usd), NonZeroU32::new(3).unwrap());
assert_eq!(quote(it, q, Currency::Usd), Ok(Money(4500, Currency::Usd)));
assert!(quote(it, q, Currency::Eur).is_err());
```

**ما يحدث خطوة خطوة:**
1. تفرض `quote` تطابق عملة المنتج `unit.1` مع العملة المتوقعة `exp` وترفض أي خلط بين `Usd` و`Eur`.
2. يضمن النوع `NonZeroU32` استحالة تمرير كمية صفرية أو سالبة قبل دخول الدالة.
3. تحسب `unit.0.checked_mul(u64::from(qty.get()))` الإجمالي مع رفض الفيضان بـ `Err("overflow")`.

---

## 8. منع تكديس القسائم (`Coupon Stacking`) عبر `Option<AppliedDiscount>`

**المشكلة في جملة:** تخزين الخصومات في `Vec<AppliedDiscount>` يسمح للمهاجم بتطبيق عدة قسائم معًا لتخفيض السعر إلى الصفر (**`Coupon Stacking`**).

**تشبيه حسي واضح:** تمثيل الخصم بـ `Option<AppliedDiscount>` يشبه خانة قسيمة واحدة فقط على إيصال المتجر؛ إن كانت ممتلئة (`Some`) تُرفض أي قسيمة ثانية تلقائيًا. **حدّ التشبيه:** يجب أيضًا فرض سقف للنسبة المئوية (`p <= 50`) وحساب الصافي بتوسيع إلى `u128` و`saturating_sub` حتى لا يفيض الضرب عند المبالغ الكبيرة.

**كود قصير:** فرض خصم حصري واحد بسقف `50%`:

```rust,lib
pub enum AppliedDiscount {
    Pct(u8),
    LoyaltyCents(u64),
}
pub struct Checkout(pub u64, Option<AppliedDiscount>);
impl Checkout {
    pub fn apply(&mut self, d: AppliedDiscount) -> Result<(), &'static str> {
        if self.1.is_some() { Err("stacking") }
        else if matches!(d, AppliedDiscount::Pct(p) if p > 50) { Err("cap") }
        else {
            self.1 = Some(d);
            Ok(())
        }
    }
}
```

**ما يحدث خطوة خطوة:**
1. يضمن حقل `Option<AppliedDiscount>` قبول قسيمة واحدة فقط، فتعيد `apply` خطأ `"stacking"` عند محاولة إضافة خصم ثانٍ.
2. ترفض `apply` أي نسبة مئوية تتجاوز `50%` بخطأ `"cap"` قبل تخزين الخصم في `self.1`.

بعد تثبيت الخصم، تحسب `payable` الصافي بتوسيع الضرب إلى `u128` لتجنّب الفيضان أو بـ `saturating_sub` لخصم النقاط:

```rust
enum AppliedDiscount {
    Pct(u8),
    LoyaltyCents(u64),
}
fn payable(total: u64, discount: Option<AppliedDiscount>) -> u64 {
    discount.map_or(total, |d| match d {
        AppliedDiscount::Pct(p) => total - ((u128::from(total) * u128::from(p)) / 100) as u64,
        AppliedDiscount::LoyaltyCents(o) => total.saturating_sub(o),
    })
}
assert_eq!(payable(100, Some(AppliedDiscount::Pct(20))), 80);
assert_eq!(payable(100, Some(AppliedDiscount::LoyaltyCents(15))), 85);
```

**ما يحدث خطوة خطوة:**
1. تحسب `payable` خصم النسبة المئوية `AppliedDiscount::Pct(p)` بتوسيع `total` و`p` إلى `u128` (`(u128::from(total) * u128::from(p)) / 100`) حتى لا يفيض الضرب عند `u64::MAX`.
2. تستخدم `saturating_sub` لمبلغ الولاء `AppliedDiscount::LoyaltyCents(o)` دون رصيد سالب، وتثبت توكيدات `assert_eq!` النتيجتين `80` و`85`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح `Web Cache Deception` حتى مع مصادقة صحيحة؟** لأن الـ `CDN` يقرر التخزين حسب الامتداد (`.css`/`.png`/`.svg`) بينما يتجاهل الخادم اللاحقة ويعيد ردًا خاصًا؛ فرض `Cache-Control: no-store, private` ورفض اللواحق الوهمية يغلق التفاوت.
- **أين يتوقف `AtomicU64` المحلي؟** يحمي نسخة خادم واحدة فقط؛ في النشر الأفقي يجب وضع قفل السباق في قاعدة البيانات (`UPDATE ... WHERE balance >= $1` + `UNIQUE(tenant_id, idempotency_key)`).

## خطأ شائع

> **الخطأ:** السماح للـ `CDN` بتخزين ردود تحمل `Set-Cookie`، أو استدعاء `u8::from_str_radix` دون `is_ascii_hexdigit()` (فيقبل `%+a`)، أو إعادة ترميز قيمة استعلام مرمَّزة أصلًا (`%20` -> `%2520`)، أو قبول مفتاح تكافؤ فارغ `""`.
> **التصحيح:** افرض `Cache-Control: no-store, private`، تحقّق من `is_ascii_hexdigit()`، فكّ الترميز مرة واحدة قبل إعادة الترميز، وارفض مفاتيح التكافؤ الفارغة.

## توقّع النتيجة

إذا انطلقت 8 خيوط متزامنة عبر `Barrier` لسحب `40` من رصيد ابتدائي `100` باستخدام `debit` (`try_update`)، كم خيطًا سينجح وما الرصيد النهائي؟

```rust
use std::sync::{Arc, Barrier, atomic::{AtomicU64, Ordering::{AcqRel, Acquire}}};
fn debit(bal: &AtomicU64, amt: u64) -> bool {
    bal.try_update(AcqRel, Acquire, |c| c.checked_sub(amt)).is_ok()
}
let (bal, bar) = (Arc::new(AtomicU64::new(100)), Arc::new(Barrier::new(8)));
let hs: Vec<_> = (0..8).map(|_| {
    let (b, r) = (Arc::clone(&bal), Arc::clone(&bar));
    std::thread::spawn(move || {
        r.wait();
        debit(&b, 40)
    })
}).collect();
let w = hs.into_iter().filter_map(|h| h.join().ok().filter(|&ok| ok)).count();
println!("winners={w}, bal={}", bal.load(Acquire));
```

<details><summary>تحقق من توقعك</summary>

سيطبع دائمًا **`winners=2, bal=20`**؛ لأن كل سحب يُنفَّذ ذرّيًا (`100 -> 60 -> 20`) ثم يفشل `20u64.checked_sub(40)` لجميع الخيوط المتبقية.
</details>

## تحدي

اكتب دالة `atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str>` ترفض المبلغ الصفري قبل حلقة CAS، وتستخدم `checked_sub` مع `compare_exchange_weak` (`Ordering::AcqRel` للنجاح و`Ordering::Acquire` للفشل)، واختبرها على الصفر والرصيد غير الكافي والخصم السليم.

<details><summary>الحل المقترح</summary>

```rust
use std::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire}};
fn atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
    if amount == 0 {
        return Err("amount must be positive");
    }
    let mut cur = balance.load(Acquire);
    loop {
        let next = cur.checked_sub(amount).ok_or("insufficient funds")?;
        match balance.compare_exchange_weak(cur, next, AcqRel, Acquire) {
            Ok(_) => return Ok(next),
            Err(obs) => cur = obs,
        }
    }
}
assert_eq!(atomic_withdraw(&AtomicU64::new(100), 30), Ok(70));
```

**ما يحدث خطوة خطوة:**
1. ترفض `atomic_withdraw` المبلغ الصفري قبل دخول حلقة `CAS`، ثم تقرأ الرصيد بترتيب `Ordering::Acquire` وتحسب `next` عبر `checked_sub` لرفض السحب الزائد.
2. تنفّذ `compare_exchange_weak` بترتيب `AcqRel`/`Acquire`، فتُعيد `Ok(next)` عند النجاح أو تعيد المحاولة بالقيمة المرصودة `obs` عند التنافس المتزامن.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`Web Cache Deception` وتطبيع الاستعلام و`RFC 9111 §5.2`)

### 1. حارس مسار التخزين المؤقت الكامل (`percent_decode_once` و`canonicalize_cache_key`)

أولًا، تفكّ `percent_decode_once` كل `%XX` صالح بـ `is_ascii_hexdigit()` وتُعيد علمًا يبيّن هل تغيّر النص حتى نكشف الترميز المزدوج:

```rust
fn percent_decode_once(s: &str) -> Result<(String, bool), &'static str> {
    let mut out = Vec::with_capacity(s.len());
    let mut ch = false;
    let mut it = s.as_bytes().iter();
    while let Some(&b) = it.next() {
        if b == b'%' {
            let h = [*it.next().ok_or("hex")?, *it.next().ok_or("hex")?];
            let p = std::str::from_utf8(&h).ok().filter(|_| h.iter().all(u8::is_ascii_hexdigit));
            ch = true;
            out.push(u8::from_str_radix(p.ok_or("bad hex")?, 16).map_err(|_| "bad hex")?);
        } else { out.push(b); }
    }
    Ok((String::from_utf8(out).map_err(|_| "bad utf-8")?, ch))
}
assert_eq!(percent_decode_once("user%2fprofile"), Ok(("user/profile".into(), true)));
```

**ما يحدث خطوة خطوة:**
1. تفكّ `percent_decode_once` كل `%XX` صالح وتُعيد `(String, true)` عند وجود ترميز نسبي.
2. تُعيد خطأً صريحًا عند أي ترميز مبتور أو غير ست‌عشري أو بايت `UTF-8` غير صالح.

ثانيًا، نفوّض صدّ خداع التخزين المؤقت والترميز المزدوج (`%252e`/`%2f`) إلى [`canonicalize_cache_key`](../examples/level-06-web-security/src/protocol/cache.rs) الذي يرفض `/account/x.css` و`/account/%252e%252e/x.css` مع السماح لـ `/accountant/logo.css`:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{CacheKeyPolicy, CacheKeyRequest, canonicalize_cache_key};
#[test]
fn cache_key_rejects_deception_and_double_encoding() {
    let pol = CacheKeyPolicy::untrusted_edge(&[], &["/account"]);
    let mk = |path| CacheKeyRequest {
        method: "GET", scheme: "https", canonical_host: "a.com",
        path, query: None, body_len: 0, headers: &[],
    };
    assert!(canonicalize_cache_key(&mk("/account/x.css"), &pol).is_err());
    assert!(canonicalize_cache_key(&mk("/account/%252e%252e/x.css"), &pol).is_err());
    assert!(canonicalize_cache_key(&mk("/accountant/logo.css"), &pol).is_ok());
}
```

**ما يحدث خطوة خطوة:**
1. تفحص `canonicalize_cache_key` فكّ الترميز الصارم وترفض الترميز المزدوج (`%252e`) وخداع الامتدادات تحت `/account` (`/account/x.css`) دون تعطيل `/accountant/logo.css`.
2. للتنفيذ المرجعي الكامل راجع [`examples/level-06-web-security/src/protocol/cache/path.rs`](../examples/level-06-web-security/src/protocol/cache/path.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security cache`.

### 2. تطبيع الاستعلام بلا ترميز مزدوج (`canonicalize_query_full`)

يرفض `canonicalize_query_full` فواصل `;` و`#` والترميز المزدوج عبر `decode_strict` وأي مفتاح مكرر (`HPP`)، ثم يعيد ترميز المفاتيح والقيم المسموحة وفق `RFC 3986` ويحذف `?` عند فراغ الاستعلام:

```rust
fn canonicalize_query_full(p: &str, q: Option<&str>, allow: &[&str],
  decode_strict: fn(&str) -> Result<String, &'static str>) -> Result<String, &'static str> {
  let mut m = std::collections::BTreeMap::new();
  q.unwrap_or("").split('&').filter(|s| !s.is_empty()).try_for_each(|a| {
    let (k, v) = a.split_once('=').unwrap_or((a, ""));
    let (dk, dv) = (decode_strict(k)?, decode_strict(v)?);
    let dup = allow.contains(&dk.as_str()) && m.insert(dk, dv).is_some();
    if dup || a.bytes().any(|b| matches!(b, ..32 | 127 | b';' | b'#')) { Err("h") } else { Ok(()) }
  })?;
  let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b)
    { String::from(b as char) } else { format!("%{b:02X}") }).collect::<String>();
  let qs: Vec<_> = m.into_iter().map(|(k, v)| format!("{}={}", enc(&k), enc(&v))).collect();
  Ok(if qs.is_empty() { p.into() } else { format!("{p}?{}", qs.join("&")) })
}
assert_eq!(canonicalize_query_full("/p", Some("k=1"), &["k"], |s| Ok(s.into())).unwrap(), "/p?k=1");
```

**ما يحدث خطوة خطوة:**
1. يرفض `canonicalize_query_full` رموز `;` و`#` وبايتات التحكم ويفكّ الترميز عبر `decode_strict` لرفض الترميز المزدوج والمفاتيح المكررة (`HPP`).
2. يعيد الترميز القياسي للمفاتيح والقيم وفق مجموعة `RFC 3986` غير المحجوزة ويحذف `?` عند فراغ `qs`؛ وللتنفيذ الكامل راجع [`examples/level-06-web-security/src/protocol/cache/query.rs`](../examples/level-06-web-security/src/protocol/cache/query.rs).

### 3. تحليل التوجيهات المقتبسة (`Quoted-String`) في `Cache-Control` و`Vary`

الفاصلة داخل سلسلة مقتبسة مثل `no-cache="X-Foo, no-store"` جزء من القيمة وليست فاصلًا بين توجيهين، لذلك يتتبّع `split_quoted_csv` حالة الاقتباس `in_q` والهروب `\` ويرفض البايتات غير الـ `ASCII` والاقتباس غير المغلق:

```rust,lib
pub fn split_quoted_csv(raw: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut st = (false, false);
    for b in raw.bytes().chain([b',']) {
        if b == b',' && !st.0 && !st.1 {
            out.push(std::mem::take(&mut cur).trim().into());
            continue;
        }
        st = (st.0 ^ (!st.1 && b == b'"'), !st.1 && st.0 && b == b'\\');
        (!st.1).then(|| cur.push(char::from(b)));
    }
    let bad = raw.bytes().any(|b| !b.is_ascii() || (b < 32 && b != 9) || b == 127) || st.0 || st.1;
    if bad || out.iter().any(String::is_empty) { Err("e") } else { Ok(out) }
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `split_quoted_csv` البايتات غير الـ `ASCII` وبايتات التحكم والاقتباس غير المغلق والعناصر الفارغة، ولا تقسم الفواصل الواقعة داخل `"..."`.
2. للتنفيذ المرجعي الكامل مع فحص ترويسات الاستجابة (`CacheVisibility`) راجع [`examples/level-06-web-security/src/protocol/cache/headers.rs`](../examples/level-06-web-security/src/protocol/cache/headers.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security cache`.

### 4. تدافع الذاكرة المخبأة (`Cache Stampede`) والتكافؤ الموزّع

- **تدافع الذاكرة المخبأة (`Cache Stampede`) وتخزين `Set-Cookie`:** أغلق التدافع بـ `Singleflight` ومدة بقاء متذبذبة (`Jittered TTL`) و`Stale-While-Revalidate`، وجرّد `Set-Cookie` من أي استجابة قابلة للتخزين العام مع ضبط `Vary` (`RFC 9110 §12.5.5`).
- **التكافؤ والذرّية الموزّعة:** اربط مفاتيح التكافؤ بقيد `UNIQUE(tenant_id, idempotency_key)` أو `Redis SET NX EX`، ونفّذ الخصم في استعلام ذرّي واحد: `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`.
- **بوابة البروتوكولات وتطبيع المفتاح والمسار:** تجمع [`examples/level-06-web-security/src/protocol.rs`](../examples/level-06-web-security/src/protocol.rs) دفاعات البروتوكولات، فتفحص [`cache/key_format.rs`](../examples/level-06-web-security/src/protocol/cache/key_format.rs) رأس الطلب وتجميع المفتاح، وتطبّع [`cache/path.rs`](../examples/level-06-web-security/src/protocol/cache/path.rs) المسار ضد خداع الذاكرة المخبأة.
- **تطبيع الاستعلام وترويسات الاستجابة:** تطبّع [`cache/query.rs`](../examples/level-06-web-security/src/protocol/cache/query.rs) معاملات الاستعلام لمنع إخفاء المعاملات، وتفحص [`cache/headers.rs`](../examples/level-06-web-security/src/protocol/cache/headers.rs) (`CacheVisibility` و`validate_cache_response_headers`) ترويسات الاستجابة القابلة للتخزين.

---

- طبّع مفتاح الذاكرة المخبأة بقائمة سماح وارفض الترويسات غير المفهرَسة و`Fat GET` و`Parameter Cloaking` (`;`) وتحقق من `is_ascii_hexdigit()`، وفكّ ترميز قيم الاستعلام مرة واحدة قبل إعادة الترميز، واحظر لواحق `.css`/`.js`/`.png`/`.ico`/`.svg`/`.woff2` تحت `/account`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية ومفاتيح `Idempotency` غير الفارغة المربوطة بقيد `UNIQUE`.
- سدّ **ثغرات منطق الأعمال** بالأنواع (`Typestate` و`NonZeroU32` و`checked_mul` و`AppliedDiscount`).

**المصادر:** [PortSwigger Web Cache Poisoning & Deception Labs](https://portswigger.net/web-security/web-cache-poisoning)، [PortSwigger Race Conditions & Single-Packet Attack](https://portswigger.net/web-security/race-conditions)، [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)، [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Open Redirect`, `Webhooks` & `GraphQL`)](05c-routing-webhooks-and-graphql-security.md) | **الدليل:** [دليل المستوى](./README.md)
