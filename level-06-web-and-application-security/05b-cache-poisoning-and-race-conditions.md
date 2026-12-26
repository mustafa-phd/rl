# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)

تستغل هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال ثلاث ثغرات بنيوية لا يوقفها جدار حماية سطحي: **تفاوت التفسير بين شبكة توصيل المحتوى (`CDN`) والخادم (`Cache Poisoning/Deception`)**، و**نوافذ التزامن (سباق وقت الفحص للاستخدام `TOCTOU` و`Single-Packet Attack`)**، و**خرق ثوابت منطق الأعمال (`Workflow`/`Pricing`/`Coupon Stacking`)**.

**خريطة الدرس:** مختبر هجوم ودفاع تسميم الكاش في `Axum` ← بوابة الطريقة و`Fat GET` والترويسات المسمّمة ← فك الترميز المفرد ورفض `%+a` ← تطبيع الاستعلام بلا ترميز مزدوج ← شروط السباق بـ `AtomicU64` CAS ← مفاتيح التكافؤ (`Idempotency Keys`) ← آلة الحالة (`Typestate`) ← حماية الأسعار والعملات بـ `NonZeroU32` ← منع تكديس القسائم (`AppliedDiscount`) ← ملحق التحصين المتقدّم.

> **حدود الملكية:** يُكمِّل هذا الدرس [6.5: `SSRF` وتهريب طلبات `HTTP`](05-protocol-ssrf-and-request-smuggling.md)؛ بينما تغطّي هجمات التوجيه و`Webhooks` و`GraphQL` [6.5ج](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي:** راجع تطبيع الكاش وتحليل `Cache-Control` وفق `RFC 9111 §5.2` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و`AtomicQuotaGuard` في [`src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs).
- **مختبر البداية (`Starter Lab`):** طبّق `canonicalize_cache_key` و`validate_cache_response_headers` في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) و`IdempotentReservationGuard` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: تسميم وخداع الكاش وإغلاقهما في `Axum` (4 خطوات)

**التشبيه:** عكس ترويسة `X-Forwarded-Host` دون إدراجها في مفتاح الكاش يشبه موظف استقبال يكتب اسم الموقع الذي أملاه أول زائر على لوحة الإعلانات العامة؛ **حدّ التشبيه** أن رفض الترويسات المسمّمة وإرسال `Cache-Control: no-store, private` يحمي الخادم، لكن يجب أيضًا ضبط قواعد الـ `CDN` نفسها.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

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
# 1) نفس محاولة تسميم الكاش تُرفَض الآن:
curl -i -H "X-Forwarded-Host: evil.com" http://127.0.0.1:3000/account
# HTTP/1.1 400 Bad Request

# 2) طلب نظيف يحصل على ترويسة منع التخزين الصارمة:
curl -i http://127.0.0.1:3000/account
# HTTP/1.1 200 OK
# cache-control: no-store, private
# private account data: sara
```

---

## 1. تسميم الكاش (`Web Cache Poisoning`) و`Fat GET` وبوابة الدخول

**المشكلة في جملة:** يخزّن الـ **`CDN`** الاستجابة بمفتاح كاش يشمل عادةً `Host + Path` فقط، متجاهلًا **المدخلات غير المفهرَسة (`Unkeyed Inputs`)** مثل `X-Forwarded-Host` أو جسم طلب `GET` (**`Fat GET`**) أو معاملات `;` (**إخفاء المعاملات `Parameter Cloaking`**).

**تشبيه حسي واضح:** تسميم الكاش يشبه وضع إعلان مزوّر على لوحة إعلانات مركزية مرة واحدة فيقرؤه كل زائر لاحقًا. **حدّ التشبيه:** بالإضافة إلى بوابة الدخول، يجب ضبط ترويسات الاستجابة (`Cache-Control: no-store, private` و`Vary`) لمنع تخزين الردود الخاصة.

**كود قصير:** ترفض البوابة الأولى أي طريقة غير `GET`/`HEAD`، وأي جسم داخل `GET`/`HEAD` (`Fat GET`)، وأي ترويسة توجيه غير موثوقة:

```rust
fn check_cache_entry(
    method: &str, body_len: usize, hdrs: &[(&str, &str)],
) -> Result<(), &'static str> {
    if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
        return Err("non-cacheable method");
    }
    if body_len > 0 { return Err("Fat GET/HEAD rejected"); }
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
3. تمسح `hdrs` وترفض أي ترويسة توجيه غير مفهرَسة (`forwarded`, `x-forwarded-host`, `x-original-url`, `x-host`) قبل بناء مفتاح الكاش.

---

## 2. فك الترميز المفرد الصارم (`percent_decode_once`) ورفض `%+a`

**المشكلة في جملة:** استدعاء `u8::from_str_radix(pair, 16)` مباشرةً بعد `%` يقبل إشارة `+` البادئة في Rust، فتُحوّل السلسلة الشاذة **`%+a`** إلى `0x0A` (`\n`)!

**تشبيه حسي واضح:** التحقق من `is_ascii_hexdigit()` قبل التحويل يشبه فحص أختام الورقة النقدية قبل عدّها؛ فلا تتسلل إشارة `+` بوصفها رقمًا ست‌عشريًا. **حدّ التشبيه:** فك الترميز المفرد وحده لا يكفي؛ نعيد استدعاءه ثانيةً لكشف **الترميز المزدوج (`%252f`)** ورفضه.

**كود قصير:** فكّ ترميز نسبي مفرد يتحقق من `is_ascii_hexdigit()` ويعيد `(decoded, changed)`:

```rust
fn percent_decode_once(s: &str) -> Result<(String, bool), &'static str> {
    let (b, mut out, mut ch, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), false, 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let p = s.get(i + 1..i + 3).filter(|p| p.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or("bad hex")?;
            ch = true;
            (u8::from_str_radix(p, 16).map_err(|_| "bad hex")?, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    Ok((String::from_utf8(out).map_err(|_| "invalid utf-8")?, ch))
}
assert!(percent_decode_once("user%2fprofile").is_ok() && percent_decode_once("%+a").is_err());
```

**ما يحدث خطوة خطوة:**
1. تمرّ `percent_decode_once` على بايتات النص، وعند مصادفة `%` تقتطع الحرفين التاليين وتتحقق أنهما `is_ascii_hexdigit()` لرفض `%+a`.
2. تحوّل الزوج عبر `u8::from_str_radix(p, 16)` وتضبط العلم `ch = true` لتسجيل حدوث فك ترميز.
3. تعيد `(decoded, changed)`؛ فإذا أعاد استدعاؤها ثانيةً `changed == true` كُشف الترميز المزدوج ورُفض المسار (وتجد `check_cache_deception` في الملحق).

---

## 3. مثال عملي: تطبيع الاستعلام بلا ترميز مزدوج ضد `Parameter Cloaking` وتلوّث المعاملات (`HPP`)

**المشكلة في جملة:** في **إخفاء المعاملات (`Parameter Cloaking`)** يرسل المهاجم `/docs?utm=1;cb=evil`، وفي **تلوّث معاملات `HTTP` (`HPP`)** يكرّر المفتاح (`lang=ar&lang=en`).

**تشبيه حسي واضح:** تطبيع الاستعلام يشبه إعادة كتابة الفاتورة في جدول مرتّب (`BTreeMap`) بالخانات المصرّح بها فقط بعد فك ترميز كل قيمة مرة واحدة ثم إعادة ترميزها قياسيًا؛ فلا يتضاعف `%20` ليصبح `%2520`. **حدّ التشبيه:** إذا احتوت القيمة أصلًا على ترميز غير صالح أو مزدوج نرفضها فورًا.

**كود قصير:** فرز المعاملات المسموحة في `BTreeMap` ورفض `;` و`#` والمفاتيح المكررة (وتجد `canonicalize_query_full` الكاملة مع `percent_decode_once` في الملحق):

```rust
use std::collections::BTreeMap;
fn canonicalize_query(
    path: &str, q: Option<&str>, ok: &[&str], dec: fn(&str) -> Result<String, &'static str>,
) -> Result<String, &'static str> {
    let mut kept = BTreeMap::new();
    for p in q.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        if p.contains([';', '#']) || p.bytes().any(|b| b < 0x20 || b == 0x7f) { return Err("!"); }
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        let dk = dec(k)?;
        if ok.contains(&dk.as_str()) && kept.insert(dk, dec(v)?).is_some() { return Err("dup"); }
    }
    let qs: Vec<_> = kept.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
    Ok(format!("{path}?{}", qs.join("&")))
}
assert_eq!(canonicalize_query("/d", Some("a=1"), &["a"], |s| Ok(s.into())), Ok("/d?a=1".into()));
```

**ما يحدث خطوة خطوة:**
1. تقسم `canonicalize_query` سلسلة الاستعلام على `&` وترفض أي زوج يحوي `;` أو `#` أو بايت تحكم لسدّ `Parameter Cloaking`.
2. تفكّ ترميز المفتاح `k` والقيمة `v` عبر `dec`، وتُدرج المفاتيح المسموحة فقط في `BTreeMap` مرتّب مع رفض أي مفتاح مكرر (`HPP`).
3. تجمع الأزواج المطبّعة في صيغة ثابتة `{path}?{qs}` تضمن مفتاح كاش موحّدًا (وتجد `canonicalize_query_full` في الملحق).

### خطأ قريب (`Near-Miss`): تهريب توجيهات `Cache-Control` عبر `split(',')` الساذج (`RFC 9111 §5.2`)

تقطيع ترويسة `Cache-Control` بـ `split(',')` يتجاهل السلاسل المقتبسة (`"..."`) وقيم التوجيهات والتوجيهات المتعارضة مثل `public`:

```rust
// ❌ [runtime] محلّل split(',') الساذج يُخدَع بالاقتباسات وتعارض public
fn naive_auth_cache_control_ok(header: &str) -> bool {
    let (mut has_no_store, mut has_private) = (false, false);
    for part in header.split(',') {
        let name = part.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        if name == "no-store" { has_no_store = true; }
        if name == "private" { has_private = true; }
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

**كود قصير:** سجل `CouponLedger` يرفض المفتاح الفارغ ويمنع تكرار الاستهلاك:

```rust
use std::collections::HashSet;
struct CouponLedger { used_keys: HashSet<String>, remaining: u32 }
impl CouponLedger {
    fn redeem(&mut self, idempotency_key: &str) -> Result<u32, &'static str> {
        let key = idempotency_key.trim();
        if key.is_empty() { return Err("empty idempotency key"); }
        if !self.used_keys.insert(key.to_string()) { return Err("duplicate replay"); }
        self.remaining = self.remaining.checked_sub(1).ok_or("exhausted")?;
        Ok(self.remaining)
    }
}
let mut l = CouponLedger { used_keys: HashSet::new(), remaining: 1 };
assert!(l.redeem("").is_err() && l.redeem("   ").is_err());
assert_eq!((l.redeem("req-1"), l.redeem("req-1")), (Ok(0), Err("duplicate replay")));
```

**ما يحدث خطوة خطوة:**
1. تزيل `CouponLedger::redeem` المسافات عبر `trim()` وترفض المفتاح الفارغ `""` أو `"   "` بـ `Err("empty idempotency key")`.
2. تُدرج المفتاح في `self.used_keys` وترفض أي إعادة إرسال (`"req-1"`) فورًا بـ `Err("duplicate replay")`.
3. تخصم `1` من `self.remaining` عبر `checked_sub(1)` وتعيد الرصيد المتبقي أو `"exhausted"` عند النفاد.

---

## 6. آلة الحالة بالأنواع (`Typestate`) لمنع تجاوز مراحل الطلب

**المشكلة في جملة:** الاعتماد على حقل نصي `status: String` يسمح بشحن طلب قبل دفعه أو شحنه مرتين عند نسيان فحص شرط واحد في معالج ما.

**تشبيه حسي واضح:** تمثيل مراحل الطلب بأنواع مستقلة (`PendingOrder` ← `PaidOrder` ← `ShippedOrder`) يشبه بطاقة صعود طائرة لا تُطبع إلا بعد ختم الدفع؛ فلا يمكن لموظف البوابة قبول تذكرة غير مدفوعة. **حدّ التشبيه:** عند الحفظ في قاعدة البيانات نُردف هذا التصميم بقيد حالة صريح (`CHECK` / معاملة).

**كود قصير:** استهلاك `self` في `pay(self)` و`ship(self)` يضمن الانتقال الأحادي وقت الترجمة:

```rust
mod order_flow {
    pub struct PendingOrder { id: u64, cents: u64 }
    pub struct PaidOrder { id: u64, receipt: String }
    pub struct ShippedOrder(u64, String);
    impl PendingOrder {
        pub fn new(id: u64, cents: u64) -> Self { Self { id, cents } }
        pub fn pay(self, r: &str) -> Option<PaidOrder> {
            (self.cents > 0 && !r.trim().is_empty())
                .then(|| PaidOrder { id: self.id, receipt: r.into() })
        } }
    impl PaidOrder { pub fn ship(self) -> ShippedOrder { ShippedOrder(self.id, self.receipt) } }
    impl ShippedOrder {
        pub fn info(&self) -> (u64, &str) { (self.0, &self.1) } } }
let s = order_flow::PendingOrder::new(42, 2500).pay("r1").unwrap().ship();
assert_eq!(s.info(), (42, "r1"));
```

**ما يحدث خطوة خطوة:**
1. تُبقي وحدة `mod order_flow` حقول `PendingOrder` و`PaidOrder` و`ShippedOrder` خاصةً فلا يمكن تزوير طلب مشحون من الخارج.
2. تستهلك `pay(self, r)` الطلب المعلّق ولا تُنتج `PaidOrder` إلا لمبلغ موجب وإيصال غير فارغ.
3. تستهلك `ship(self)` الطلب المدفوع وتُنتج `ShippedOrder` بقراءة فقط عبر `info()`, فيغدو شحن طلب غير مدفوع أو شحنه مرتين خطأ ترجمة.

---

## 7. حماية الأسعار والعملات بـ `NonZeroU32` و`checked_mul`

**المشكلة في جملة:** قبول كمية صفرية أو سالبة أو خلط عملتين (`Usd`/`Eur`) أو ضرب غير مفحوص يسمح بصفر الفاتورة أو بفيضان السعر إلى مبلغ تافه.

**تشبيه حسي واضح:** `NonZeroU32` وتعداد `Currency` يشبهان ميزانًا إلكترونيًا يرفض وضع وزن صفري ويرفض جمع كيلوغرام مع لتر في خانة واحدة. **حدّ التشبيه:** لا تنسَ التحقق من العملة عند استلام إشعار بوابة الدفع أيضًا.

**كود قصير:** حساب سطر الفاتورة مع `NonZeroU32` ومطابقة العملة و`checked_mul`:

```rust
use std::num::NonZeroU32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Currency { Usd, Eur }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Money { cents: u64, currency: Currency }
fn quote(unit: Money, qty: NonZeroU32, exp: Currency) -> Result<Money, &'static str> {
    if unit.currency != exp { return Err("currency mismatch"); }
    let cents = unit.cents.checked_mul(u64::from(qty.get())).ok_or("overflow")?;
    Ok(Money { cents, currency: exp })
}
let (it, q) = (Money { cents: 1500, currency: Currency::Usd }, NonZeroU32::new(3).unwrap());
assert_eq!(quote(it, q, Currency::Usd), Ok(Money { cents: 4500, currency: Currency::Usd }));
assert!(quote(it, q, Currency::Eur).is_err());
```

**ما يحدث خطوة خطوة:**
1. تفرض `quote` تطابق عملة المنتج `unit.currency` مع العملة المتوقعة `exp` وترفض أي خلط بين `Usd` و`Eur`.
2. يضمن النوع `NonZeroU32` استحالة تمرير كمية صفرية أو سالبة قبل دخول الدالة.
3. تحسب `unit.cents.checked_mul(u64::from(qty.get()))` الإجمالي مع رفض الفيضان بـ `Err("overflow")`.

---

## 8. منع تكديس القسائم (`Coupon Stacking`) عبر `Option<AppliedDiscount>`

**المشكلة في جملة:** تخزين الخصومات في `Vec<AppliedDiscount>` يسمح للمهاجم بتطبيق عدة قسائم معًا لتخفيض السعر إلى الصفر (**`Coupon Stacking`**).

**تشبيه حسي واضح:** تمثيل الخصم بـ `Option<AppliedDiscount>` يشبه خانة قسيمة واحدة فقط على إيصال المتجر؛ إن كانت ممتلئة (`Some`) تُرفض أي قسيمة ثانية تلقائيًا. **حدّ التشبيه:** يجب أيضًا فرض سقف للنسبة المئوية (`p <= 50`) وحساب الصافي بـ `checked_mul`/`saturating_sub`.

**كود قصير:** فرض خصم حصري واحد بسقف `50%`:

```rust
enum AppliedDiscount { Pct(u8), LoyaltyCents(u64) }
struct Checkout { sub: u64, disc: Option<AppliedDiscount> }
impl Checkout {
    fn apply(&mut self, d: AppliedDiscount) -> Result<(), &'static str> {
        if self.disc.is_some() { return Err("stacking"); }
        if matches!(d, AppliedDiscount::Pct(p) if p > 50) { return Err("cap"); }
        self.disc = Some(d);
        Ok(()) }
    fn payable(&self) -> u64 { match self.disc { None => self.sub,
        Some(AppliedDiscount::Pct(p)) =>
            self.sub - self.sub.checked_mul(u64::from(p)).unwrap_or(0) / 100,
        Some(AppliedDiscount::LoyaltyCents(o)) => self.sub.saturating_sub(o) } } }
let mut c = Checkout { sub: 10_000, disc: None };
assert!(c.apply(AppliedDiscount::Pct(20)).is_ok() && c.payable() == 8_000);
assert!(c.apply(AppliedDiscount::LoyaltyCents(500)).is_err());
```

**ما يحدث خطوة خطوة:**
1. يمثّل `Checkout::disc` الخصم بـ `Option<AppliedDiscount>`، فترفض `apply` أي قسيمة ثانية بـ `Err("stacking")` متى كان `is_some()`.
2. تفرض `apply` سقف `50%` على `AppliedDiscount::Pct(p)` لرفض نسب الخصم المفرطة.
3. تحسب `payable` الصافي بـ `checked_mul` للنسبة و`saturating_sub` لمبلغ الولاء دون فيضان أو رصيد سالب.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح `Web Cache Deception` حتى مع مصادقة صحيحة؟** لأن الـ `CDN` يقرر التخزين حسب الامتداد (`.css`/`.png`/`.svg`) بينما يتجاهل الخادم اللاحقة ويعيد ردًا خاصًا؛ فرض `Cache-Control: no-store, private` ورفض اللواحق الوهمية يغلق التفاوت.
- **أين يتوقف `AtomicU64` المحلي؟** يحمي نسخة خادم واحدة فقط؛ في النشر الأفقي يجب وضع قفل السباق في قاعدة البيانات (`UPDATE ... WHERE balance >= $1` + `UNIQUE(tenant_id, idempotency_key)`).

## خطأ شائع

> **الخطأ:** السماح للـ `CDN` بتخزين ردود تحمل `Set-Cookie`، أو استدعاء `u8::from_str_radix` دون `is_ascii_hexdigit()` (فيقبل `%+a`)، أو إعادة ترميز قيمة استعلام مرمَّزة أصلًا (`%20` -> `%2520`)، أو قبول مفتاح تكافؤ فارغ `""`.
> **التصحيح:** افرض `Cache-Control: no-store, private`، تحقّق من `is_ascii_hexdigit()`، فكّ الترميز مرة واحدة قبل إعادة الترميز، وارفض مفاتيح التكافؤ الفارغة.

## توقّع النتيجة

إذا انطلقت 8 خيوط متزامنة عبر `Barrier` لسحب `40` من رصيد ابتدائي `100` باستخدام `debit` (`compare_exchange_weak`)، كم خيطًا سينجح وما الرصيد النهائي؟

```rust
use std::sync::{Arc, Barrier, atomic::{AtomicU64, Ordering}};
fn debit(bal: &AtomicU64, amt: u64) -> bool {
    let mut c = bal.load(Ordering::Acquire);
    while let Some(n) = c.checked_sub(amt) {
        match bal.compare_exchange_weak(c, n, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true, Err(obs) => c = obs,
        }
    }
    false
}
let (bal, bar) = (Arc::new(AtomicU64::new(100)), Arc::new(Barrier::new(8)));
let hs: Vec<_> = (0..8).map(|_| { let (b, r) = (Arc::clone(&bal), Arc::clone(&bar));
    std::thread::spawn(move || (r.wait(), debit(&b, 40)).1) }).collect();
let w = hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count();
println!("winners={w}, bal={}", bal.load(Ordering::Acquire));
```

<details><summary>تحقق من توقعك</summary>

سيطبع دائمًا **`winners=2, bal=20`**؛ لأن كل سحب يُنفَّذ ذرّيًا (`100 -> 60 -> 20`) ثم يفشل `20u64.checked_sub(40)` لجميع الخيوط المتبقية.
</details>

## تحدي

اكتب دالة `atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str>` ترفض المبلغ الصفري قبل حلقة CAS، وتستخدم `checked_sub` مع `compare_exchange_weak` (`Ordering::AcqRel` للنجاح و`Ordering::Acquire` للفشل)، واختبرها على الصفر والرصيد غير الكافي والخصم السليم.

<details><summary>الحل المقترح</summary>

```rust
use std::sync::atomic::{AtomicU64, Ordering};
fn atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
    if amount == 0 { return Err("amount must be positive"); }
    let mut cur = balance.load(Ordering::Acquire);
    loop {
        let next = cur.checked_sub(amount).ok_or("insufficient funds")?;
        match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(next),
            Err(obs) => cur = obs,
        }
    }
}
let bal = AtomicU64::new(100);
assert!(atomic_withdraw(&bal, 0).is_err() && atomic_withdraw(&bal, 150).is_err());
assert_eq!(atomic_withdraw(&bal, 30), Ok(70));
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`Web Cache Deception` وتطبيع الاستعلام و`RFC 9111 §5.2`)

### 1. حارس مسار الكاش الكامل (`check_cache_deception`)

يفحص هذا الحارس كل مقطع من المسار بعد فك ترميز نسبي مفرد صارم (`percent_decode_once`) مع التحقق من `is_ascii_hexdigit()`.
كما يرفض الترميز المزدوج وبايتات التحكم و`\` و`.` و`..` ثم يمنع امتدادات الملفات الثابتة وفواصل `;` تحت `/account`.
ويحفظ الشرطات المائلة المرمَّزة `%2F` داخل المقطع الواحد، فيميّز بين `/account/x.css` (مرفوض) و`/accountant/logo.css` (مقبول):

أولًا، ننفّذ `percent_decode_once` التي تفكّ الترميز النسبي مرة واحدة مع التحقق الصارم من `is_ascii_hexdigit()` وتُعيد علمًا يشير لوقوع فكّ ترميز:

```rust
fn percent_decode_once(s: &str) -> Result<(String, bool), &'static str> {
    let (b, mut out, mut ch, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), false, 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let p = s.get(i + 1..i + 3).ok_or("truncated %")?;
            if !p.bytes().all(|c| c.is_ascii_hexdigit()) { return Err("bad hex"); }
            ch = true;
            (u8::from_str_radix(p, 16).map_err(|_| "bad hex")?, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    Ok((String::from_utf8(out).map_err(|_| "bad utf-8")?, ch))
}

assert_eq!(percent_decode_once("user%2fprofile"), Ok(("user/profile".into(), true)));
assert!(percent_decode_once("bad%+a").is_err());
```

**ما يحدث خطوة خطوة:**
1. تقرأ `percent_decode_once` كل زوج ست‌عشري بعد `%` وترفض البتر أو أي محرف خارج `is_ascii_hexdigit()`.
2. تُعيد `(decoded, ch)` ليتمكّن المتصل من كشف الترميز المزدوج عند تمرير الناتج مرة ثانية.
3. تثبت الاختبارات فك `"user%2fprofile"` ورفض `"bad%+a"`.

ثانيًا، نطبّق `check_cache_deception` على المسار بعد فكّ المقاطع، ونحفظ `%2F` داخل المقطع ونرفض امتدادات الملفات الثابتة تحت `/account`:

```rust
const STATIC_EXTS: &[&str] = &[".css", ".js", ".png", ".ico", ".svg", ".woff2"];

fn check_cache_deception(raw_path: &str) -> Result<String, &'static str> {
    if !raw_path.starts_with('/') || raw_path.contains("//") { return Err("unsafe path"); }
    let mut segs = Vec::new();
    for seg in raw_path[1..].split('/') {
        let dec = seg.replace("%2f", "/").replace("%2F", "/");
        if dec.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
            || matches!(dec.split(';').next(), Some("." | ".."))
        {
            return Err("unsafe segment");
        }
        segs.push(dec.replace('/', "%2F"));
    }
    let canonical = format!("/{}", segs.join("/"));
    let lower = canonical.to_ascii_lowercase();
    let trim = lower.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    let under_acc = trim == "/account"
        || (trim.starts_with("/account")
            && matches!(trim.as_bytes().get(8), Some(b'/' | b'.' | b';' | b'%')));
    if under_acc && (lower.contains(';') || STATIC_EXTS.iter().any(|e| trim.ends_with(e))) {
        return Err("Web Cache Deception rejected");
    }
    Ok(canonical)
}
assert_eq!(check_cache_deception("/docs/user%2fprofile"), Ok("/docs/user%2Fprofile".into()));
assert!(check_cache_deception("/account/x.css").is_err());
assert!(check_cache_deception("/accountant/logo.css").is_ok());
```

**ما يحدث خطوة خطوة:**
1. ترفض `check_cache_deception` الشرطات المزدوجة وبايتات التحكم و`\` و`.` و`..` وتحفظ `%2F` داخل المقطع (وفي الإنتاج تستخدم `percent_decode_once` لكشف الترميز المزدوج).
2. تفحص بدقة حدود المسار `/account` (`b'/' | b'.' | b';' | b'%'`) فترفض `/account/x.css` وتقبل `/accountant/logo.css`.
3. تثبت الاختبارات تطبيع `%2f` إلى `%2F` والتمييز الدقيق بين `/account` و`/accountant`.

### 2. تطبيع الاستعلام بلا ترميز مزدوج (`canonicalize_query_full`)

بعد التحقق من المسار، نطبّع سلسلة الاستعلام عبر قائمة سماح صريحة للمفاتيح (`allow`).
يرفض الحارس فواصل `;` و`#` وبايتات التحكم، كما يرفض أي مفتاح مكرر (`HPP`) فورًا.
ويفكّ الترميز النسبي مرة واحدة (`decode_once`) ويرفض أي ترميز مزدوج (مثل `lang=a%2520b`، اتساقًا مع القسم 3) قبل إعادة الترميز (`encode_component`) فتبقى `lang=a%20b` دون تحوّل إلى `lang=a%2520b`:

أولًا، نبني `decode_strict` التي تفكّ الترميز مرة واحدة وترفض الترميز المزدوج مثل `%2520`:

```rust
fn decode_once(s: &str) -> Result<String, &'static str> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let p = s.get(i + 1..i + 3)
                .filter(|x| x.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or("bad hex")?;
            (u8::from_str_radix(p, 16).map_err(|_| "bad hex")?, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    String::from_utf8(out).map_err(|_| "bad utf-8")
}

fn decode_strict(s: &str) -> Result<String, &'static str> {
    let d = decode_once(s)?;
    if d.contains('%') && decode_once(&d).is_ok_and(|y| y != d) { return Err("double encoding"); }
    Ok(d)
}
assert_eq!(decode_strict("a%20b"), Ok("a b".into()));
assert!(decode_strict("a%2520b").is_err());
```

**ما يحدث خطوة خطوة:**
1. تفكّ `decode_once` كل `%XX` صالح وتتحقق من سلامة `UTF-8` للناتج.
2. تتحقق `decode_strict` من أن الناتج لا يحتوي ترميزًا نسبيًا ثانيًا فترفض `a%2520b` بخطأ `"double encoding"`.
3. تثبت الاختبارات فك `"a%20b"` إلى `"a b"` ورفض الترميز المزدوج.

ثانيًا، ننفّذ `canonicalize_query_full` التي تصفّي المفاتيح عبر قائمة السماح `allow` وترفض `HPP` وتعيد ترميز المكونات بـ `encode_component`:

```rust
use std::collections::BTreeMap;

fn encode_component(s: &str) -> String {
    s.bytes().fold(String::with_capacity(s.len()), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { out.push(char::from(b)); }
        else { out.push_str(&format!("%{b:02X}")); }
        out
    })
}

fn canonicalize_query_full(
    path: &str, q: Option<&str>, allow: &[&str],
) -> Result<String, &'static str> {
    let mut kept = BTreeMap::new();
    for pair in q.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        if pair.contains([';', '#']) || pair.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("Parameter Cloaking rejected");
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if allow.contains(&k) && kept.insert(k.to_string(), v.replace("%20", " ")).is_some() {
            return Err("duplicate HPP param rejected");
        }
    }
    let qs: Vec<_> = kept
        .into_iter()
        .map(|(k, v)| format!("{}={}", encode_component(&k), encode_component(&v)))
        .collect();
    Ok(if qs.is_empty() { path.into() } else { format!("{path}?{}", qs.join("&")) })
}
let res = canonicalize_query_full("/docs", Some("lang=a%20b&utm=1"), &["lang"]);
assert_eq!(res, Ok("/docs?lang=a%20b".into()));
```

**ما يحدث خطوة خطوة:**
1. ترفض `canonicalize_query_full` فواصل `;` و`#` وبايتات التحكم وأي مفتاح مكرر (`HPP`) ضمن قائمة السماح.
2. تحتفظ بالمفاتيح المسموحة مرتّبة داخل `BTreeMap` وتعيد ترميزها عبر `encode_component` (بعد `decode_strict` في الإنتاج).
3. يُثبت الاختبار حذف `utm=1` وإبقاء `lang=a%20b` دون تضاعف للترميز.

### 3. تحليل التوجيهات المقتبسة (`Quoted-String`) في `Cache-Control` و`Vary`

الفاصلة داخل سلسلة مقتبسة مثل `no-cache="X-Foo, no-store, private"` جزء من القيمة وليست فاصلًا بين توجيهين، لذلك يفصل `split_quoted_csv` العناصر بتتبّع الاقتباس `in_q` وهروب `\`.
كما يرفض المحلّل أي بايت غير ASCII أو بايت تحكم أو عنصر فارغ أو فاصلة زائدة في النهاية أو اقتباس غير مغلق وفق `RFC 9111 §5.2`:

```rust
fn split_quoted_csv(raw: &str) -> Result<Vec<String>, &'static str> {
    if raw.bytes().any(|b| !b.is_ascii() || (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err("non-ASCII or control byte rejected");
    }
    let (mut items, mut cur, mut in_q, mut esc) = (Vec::new(), String::new(), false, false);
    for b in raw.bytes() {
        if esc {
            cur.push(char::from(b));
            esc = false;
            continue;
        }
        match b {
            b'\\' if in_q => esc = true,
            b'"' => {
                in_q = !in_q;
                cur.push('"');
            }
            b',' if !in_q => {
                let item = cur.trim();
                if item.is_empty() { return Err("empty CSV item rejected"); }
                items.push(item.to_string());
                cur.clear();
            }
            _ => cur.push(char::from(b)),
        }
    }
    if in_q || esc || cur.trim().is_empty() { return Err("unclosed quote or trailing comma"); }
    items.push(cur.trim().to_string());
    Ok(items)
}
let parts = split_quoted_csv(r#"no-cache="X-Foo, no-store, private", max-age=0"#).unwrap();
assert_eq!(parts.len(), 2);
assert!(split_quoted_csv("no-store, ").is_err() && split_quoted_csv("no-store, café").is_err());
```

**ما يحدث خطوة خطوة:**
1. ترفض `split_quoted_csv` أي بايت غير ASCII أو بايت تحكم قبل معالجة كل محرف.
2. تتتبّع حالتَي الاقتباس `in_q` والهروب `esc` فلا تقسم عند الفواصل الموجودة داخل `"..."`.
3. ترفض الاقتباس غير المغلق والهروب المعلّق والعناصر الفارغة والفاصلة الختامية، فتعيد عنصرين سليمين فقط للترويسة المقتبسة.

### 4. تدافع الكاش (`Cache Stampede`) والتكافؤ الموزّع

- **تدافع الكاش (`Cache Stampede`) وتخزين `Set-Cookie`:** أغلق التدافع بـ `Singleflight` ومدة بقاء متذبذبة (`Jittered TTL`) و`Stale-While-Revalidate`، وجرّد `Set-Cookie` من أي استجابة قابلة للتخزين العام مع ضبط `Vary` (`RFC 9110 §12.5.5`).
- **التكافؤ والذرّية الموزّعة:** اربط مفاتيح التكافؤ بقيد `UNIQUE(tenant_id, idempotency_key)` أو `Redis SET NX EX`، ونفّذ الخصم في استعلام ذرّي واحد: `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`.

---

- طبّع مفتاح الكاش بقائمة سماح وارفض الترويسات غير المفهرَسة و`Fat GET` و`Parameter Cloaking` (`;`) وتحقق من `is_ascii_hexdigit()`، وفكّ ترميز قيم الاستعلام مرة واحدة قبل إعادة الترميز، واحظر لواحق `.css`/`.js`/`.png`/`.ico`/`.svg`/`.woff2` تحت `/account`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية ومفاتيح `Idempotency` غير الفارغة المربوطة بقيد `UNIQUE`.
- سدّ **ثغرات منطق الأعمال** بالأنواع (`Typestate` و`NonZeroU32` و`checked_mul` و`AppliedDiscount`).

**المصادر:** [PortSwigger Web Cache Poisoning & Deception Labs](https://portswigger.net/web-security/web-cache-poisoning)، [PortSwigger Race Conditions & Single-Packet Attack](https://portswigger.net/web-security/race-conditions)، [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)، [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Open Redirect`, `Webhooks` & `GraphQL`)](05c-routing-webhooks-and-graphql-security.md) | **الدليل:** [دليل المستوى](./README.md)
