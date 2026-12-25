# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)

تستغل هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال ثلاث ثغرات بنيوية لا يوقفها جدار حماية سطحي: **تفاوت التفسير بين شبكة توصيل المحتوى (`CDN`) والخادم (`Cache Poisoning/Deception`)**، و**نوافذ التزامن (`TOCTOU` و`Single-Packet Attack`)**، و**خرق ثوابت منطق الأعمال (`Workflow`/`Pricing`/`Coupon Stacking`)**.

**خريطة الدرس:** مختبر هجوم ودفاع تسميم الكاش في `Axum` ← بوابة الطريقة و`Fat GET` والترويسات المسمّمة ← فك الترميز المفرد ورفض `%+a` ← خداع الكاش (`Web Cache Deception`) ← تطبيع الاستعلام بلا ترميز مزدوج ← شروط السباق بـ `AtomicU64` CAS ← مفاتيح التكافؤ (`Idempotency Keys`) ← منطق الأعمال بالأنواع (`Typestate` و`NonZeroU32` و`AppliedDiscount`) ← ملحق التحصين المتقدّم.

> **حدود الملكية:** يُكمِّل هذا الدرس [6.5: `SSRF` وتهريب طلبات `HTTP`](05-protocol-ssrf-and-request-smuggling.md)؛ بينما تغطّي هجمات التوجيه و`Webhooks` و`GraphQL` [6.5ج](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي:** راجع تطبيع الكاش وتحليل `Cache-Control` وفق `RFC 9111 §5.2` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و`AtomicQuotaGuard` في [`src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs).
- **مختبر البداية (`Starter Lab`):** طبّق `canonicalize_cache_key` و`validate_cache_response_headers` في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) و`IdempotentReservationGuard` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: تسميم وخداع الكاش وإغلاقهما في `Axum` (4 خطوات)

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

لنشغّل خادم **`Axum`** يعكس ترويسة `X-Forwarded-Host` القادمة من الطلب ويعيد صفحة حساب خاصة دون إرسال `Cache-Control: no-store, private`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::HeaderMap, routing::get};
async fn vuln_account(headers: HeaderMap) -> String {
    let host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("app.example");
    format!("<script src='https://{host}/app.js'></script> private: sara")
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/account", get(vuln_account));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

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
use axum::{
    Router,
    http::{HeaderMap, StatusCode, header},
    routing::get,
};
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

يخزّن الـ **`CDN`** الاستجابة بمفتاح كاش يشمل عادةً `Host + Path` فقط، متجاهلًا **المدخلات غير المفهرَسة (`Unkeyed Inputs`)** مثل `X-Forwarded-Host` أو جسم طلب `GET` (**`Fat GET`**) أو معاملات `;` (**إخفاء المعاملات `Parameter Cloaking`**).

**التشبيه:** تسميم الكاش يشبه وضع إعلان مزوّر على لوحة إعلانات مركزية مرة واحدة فيقرؤه كل زائر لاحقًا. **حدّ التشبيه:** بالإضافة إلى بوابة الدخول، يجب ضبط ترويسات الاستجابة (`Cache-Control: no-store, private` و`Vary`) لمنع تخزين الردود الخاصة.

ترفض البوابة الأولى أي طريقة غير `GET`/`HEAD`، وأي جسم داخل `GET`/`HEAD` (`Fat GET`)، وأي ترويسة توجيه غير موثوقة:

```rust
fn check_cache_entry(
    method: &str,
    body_len: usize,
    headers: &[(&str, &str)],
) -> Result<(), &'static str> {
    if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
        return Err("non-cacheable method");
    }
    if body_len > 0 {
        return Err("Fat GET/HEAD rejected");
    }
    let bad = headers.iter().any(|&(h, _)| {
        matches!(
            h.to_ascii_lowercase().as_str(),
            "forwarded" | "x-forwarded-host" | "x-original-url" | "x-host"
        )
    });
    if bad {
        return Err("unkeyed poison header rejected");
    }
    Ok(())
}
assert!(
    check_cache_entry("GET", 0, &[]).is_ok() && check_cache_entry("GET", 12, &[]).is_err()
);
assert!(check_cache_entry("GET", 0, &[("X-Forwarded-Host", "evil.com")]).is_err());
```

**تتبّع السطور:** ترفض الدالة الطلب قبل بناء مفتاح التخزين إذا كان يحمل جسمًا في `GET` أو أي ترويسة توجيه غير موثوقة.

---

## 2. فك الترميز المفرد الصارم (`percent_decode_once`) ورفض `%+a`

لماذا لا يكفي استدعاء `u8::from_str_radix(pair, 16)` مباشرةً بعد `%`؟ لأن `from_str_radix` في Rust تقبل إشارة `+` البادئة، فتُحوّل السلسلة الشاذة **`%+a`** إلى `0x0A` (`\n`)!

**التشبيه:** التحقق من `is_ascii_hexdigit()` قبل التحويل يشبه فحص أختام الورقة النقدية قبل عدّها؛ فلا تتسلل إشارة `+` بوصفها رقمًا ست‌عشريًا. **حدّ التشبيه:** فك الترميز المفرد وحده لا يكفي؛ نعيد استدعاءه ثانيةً لكشف **الترميز المزدوج (`%252f`)** ورفضه.

```rust
fn percent_decode_once(input: &str) -> Result<(String, bool), &'static str> {
    let (b, mut out, mut changed, mut i) =
        (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let pair = input.get(i + 1..i + 3).ok_or("malformed %")?;
            if !pair.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("bad hex");
            }
            changed = true;
            (u8::from_str_radix(pair, 16).map_err(|_| "bad hex")?, 3)
        } else {
            (b[i], 1)
        };
        out.push(byte);
        i += step;
    }
    Ok((String::from_utf8(out).map_err(|_| "invalid utf-8")?, changed))
}
assert_eq!(percent_decode_once("user%2fprofile"), Ok(("user/profile".into(), true)));
assert!(percent_decode_once("%+a").is_err());
```

**تتبّع السطور:** تعيد الدالة `(decoded, changed)`؛ فإذا أعاد استدعاؤها على `decoded` القيمة `changed == true` نعلم فورًا بوجود ترميز مزدوج ونرفض المسار (وتجد حارس `check_cache_deception` الكامل في الملحق).

---

## مثال عملي: تطبيع الاستعلام بلا ترميز مزدوج ضد `Parameter Cloaking` و`HPP`

في **إخفاء المعاملات (`Parameter Cloaking`)** يرسل المهاجم `/docs?utm=1;cb=evil`، وفي **تلوّث معاملات `HTTP` (`HPP`)** يكرّر المفتاح (`lang=ar&lang=en`).

**التشبيه:** تطبيع الاستعلام يشبه إعادة كتابة الفاتورة في جدول مرتّب (`BTreeMap`) بالخانات المصرّح بها فقط بعد فك ترميز كل قيمة مرة واحدة ثم إعادة ترميزها قياسيًا؛ فلا يتضاعف `%20` ليصبح `%2520`. **حدّ التشبيه:** إذا احتوت القيمة أصلًا على ترميز غير صالح أو مزدوج نرفضها فورًا.

```rust
use std::collections::BTreeMap;
fn encode_comp(s: &str) -> String {
    s.bytes().fold(String::new(), |mut o, b| {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
        o
    })
}
fn canonicalize_query(
    path: &str,
    query: Option<&str>,
    allowed: &[&str],
    dec: fn(&str) -> Result<String, &'static str>,
) -> Result<String, &'static str> {
    let mut kept = BTreeMap::new();
    for pair in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        if pair.contains([';', '#']) || pair.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("cloaking");
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if allowed.contains(&dec(k)?.as_str()) && kept.insert(dec(k)?, dec(v)?).is_some() {
            return Err("duplicate HPP");
        }
    }
    let qs: Vec<_> = kept
        .into_iter()
        .map(|(k, v)| format!("{}={}", encode_comp(&k), encode_comp(&v)))
        .collect();
    Ok(if qs.is_empty() { path.into() } else { format!("{path}?{}", qs.join("&")) })
}
assert_eq!(
    canonicalize_query("/d", Some("lang=a%20b&utm=1"), &["lang"], |s| Ok(
        s.replace("%20", " ")
    )),
    Ok("/d?lang=a%20b".into())
);
```

**تتبّع السطور:** تفكّ الدالة ترميز `k` و`v` مرة واحدة عبر `dec` قبل التخزين وإعادة الترميز بـ `encode_component`؛ فتبقى `lang=a%20b` مطبّعة كـ `lang=a%20b` لا `lang=a%2520b` (راجع التنفيذ الكامل مع `percent_decode_once` في الملحق).

### خطأ قريب (`Near-Miss`): تهريب توجيهات `Cache-Control` عبر `split(',')` الساذج (`RFC 9111 §5.2`)

تقطيع ترويسة `Cache-Control` بـ `split(',')` يتجاهل السلاسل المقتبسة (`"..."`) وقيم التوجيهات والتوجيهات المتعارضة مثل `public`:

```rust
// ❌ [runtime] محلّل split(',') الساذج يُخدَع بالاقتباسات وprivate="Set-Cookie" وتعارض public
fn naive_auth_cache_control_ok(header: &str) -> bool {
    let (mut has_no_store, mut has_private) = (false, false);
    for part in header.split(',') {
        let name = part.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        if name == "no-store" {
            has_no_store = true;
        }
        if name == "private" {
            has_private = true;
        }
    }
    has_no_store && has_private
}
let smuggled = r#"no-cache="X-Foo, no-store, private, X-Bar""#;
let conflicting = "no-store, private, public, s-maxage=3600";
assert!(
    !naive_auth_cache_control_ok(smuggled) && !naive_auth_cache_control_ok(conflicting),
    "Naive split(',') accepted unsafe Cache-Control!"
);
```

**لماذا يفشل؟** يقطع `split(',')` السلسلة المقتبسة فيقرأ `no-store` و`private` كتوجيهين مستقلّين، ولا يرفض `public`. تجد المحلّل الواعي بالاقتباسات `split_quoted_csv` في الملحق.

---

## 4. شروط السباق (`TOCTOU` و`Single-Packet Attack`) والذرّية بـ `AtomicU64` CAS

في ثغرة **`TOCTOU` (Time-of-Check to Time-of-Use)** يفحص التطبيق الرصيد ثم يخصم في خطوتين منفصلتين؛ وفي **هجوم الحزمة الواحدة (`Single-Packet Attack`)** تصل 20 طلبًا في الميكروثانية نفسها.

**التشبيه:** `compare_exchange_weak` (`CAS`) تشبه توقيع سجل الصندوق بقلم واحد فقط في الغرفة: إن تغيّر الرصيد قبل توقيعك تعيد قراءة الرصيد الجديد وتحاول مجددًا. **حدّ التشبيه:** `AtomicU64` تحمي نسخة خادم واحدة فقط؛ بين عدة حاويات نعتمد التحديث الذرّي في قاعدة البيانات (`UPDATE ... WHERE balance >= $1`).

| الأداة في `std` | الوظيفة في محاكاة وحماية السباق | ملاحظة حاسمة |
| --- | --- | --- |
| `Arc<T>` و`Arc::clone(&x)` | ملكية مشتركة آمنة بين الخيوط بعدّاد مراجع ذرّي | كل خيط يرى نفس `AtomicU64` |
| `thread::spawn(move \|\| ...)` | يُطلق خيط نظام تشغيل وينقل إليه مقابض `Arc` | `JoinHandle::join()` يعيد نتيجة الخيط |
| `Barrier::new(n)` + `wait()` | يُطلق `n` خيوط في اللحظة نفسها | يحاكي وصول طلبات `Single-Packet Attack` |
| `compare_exchange_weak` | قراءة-تعديل-كتابة ذرّية (`CAS`) داخل `loop` | `AcqRel` عند النجاح و`Acquire` عند الفشل |

```rust
use std::sync::{Arc, Barrier, atomic::{AtomicU64, Ordering}};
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
let (bal, bar) = (Arc::new(AtomicU64::new(100)), Arc::new(Barrier::new(10)));
let hs: Vec<_> = (0..10).map(|_| {
    let (b, br) = (Arc::clone(&bal), Arc::clone(&bar));
    std::thread::spawn(move || {
        br.wait();
        try_atomic_debit(&b, 30).is_ok()
    })
}).collect();
let ok = hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count();
assert_eq!((ok, bal.load(Ordering::Acquire)), (3, 10));
```

**تتبّع السطور:** رغم إطلاق 10 خيوط في اللحظة نفسها عبر `Barrier`، ينجح 3 خيوط فقط (`100 -> 70 -> 40 -> 10`) ويفشل الباقون دون تجاوز الرصيد.

---

## 5. مفاتيح التكافؤ (`Idempotency Keys`) مع رفض المفتاح الفارغ

حتى مع الذرّية، قد يعيد العميل إرسال طلب دفع ناجح عند انقطاع الشبكة. **مفتاح التكافؤ (`Idempotency Key`)** معرّف فريد يرسله العميل؛ لكن يجب **رفض المفتاح الفارغ أو المكون من مسافات** فورًا حتى لا يتشارك العملاء مفتاح `""` واحدًا!

**التشبيه:** مفتاح التكافؤ يشبه رقم إيصال فريد على تذكرة السحب؛ إن قُدّمت تذكرة بلا رقم أصلًا تُرفض فورًا قبل البحث في السجل. **حدّ التشبيه:** في الإنتاج يُربط المفتاح بقيد `UNIQUE(tenant_id, idempotency_key)` في قاعدة البيانات.

```rust
use std::collections::HashSet;
struct CouponLedger {
    used_keys: HashSet<String>,
    remaining: u32,
}
impl CouponLedger {
    fn redeem(&mut self, idempotency_key: &str) -> Result<u32, &'static str> {
        let key = idempotency_key.trim();
        if key.is_empty() {
            return Err("empty idempotency key rejected");
        }
        if !self.used_keys.insert(key.to_string()) {
            return Err("duplicate request (idempotent replay blocked)");
        }
        self.remaining = self.remaining.checked_sub(1).ok_or("coupon exhausted")?;
        Ok(self.remaining)
    }
}
let mut ledger = CouponLedger { used_keys: HashSet::new(), remaining: 1 };
assert!(ledger.redeem("").is_err() && ledger.redeem("   ").is_err());
assert_eq!(
    (ledger.redeem("req-uuid-1"), ledger.redeem("req-uuid-1")),
    (Ok(0), Err("duplicate request (idempotent replay blocked)"))
);
```

**تتبّع السطور:** ترفض `redeem` المفتاح الفارغ `""` ومسافات `"   "` أولًا، ثم تمنع إعادة استهلاك `"req-uuid-1"`.

---

## 6. ثغرات منطق الأعمال: آلة الحالة (`Typestate`) و`NonZeroU32` ومنع تكديس القسائم

تنشأ **ثغرات منطق الأعمال (`Business Logic Flaws`)** عندما يلتزم المهاجم بالبروتوكول لكنه يخرق قواعد النطاق: شحن طلب قبل دفعه، أو تمرير كمية `0`/سالبة أو عملة مخالفة، أو تكديس قسيمتي خصم.

**التشبيه:** تمثيل مراحل الطلب بأنواع مستقلة (`PendingOrder` ← `PaidOrder` ← `ShippedOrder`) يشبه بطاقة صعود طائرة لا تُطبع إلا بعد ختم الدفع؛ فلا يمكن لموظف البوابة قبول تذكرة غير مدفوعة. **حدّ التشبيه:** عند الحفظ في قاعدة البيانات نُردف هذا التصميم بقيد حالة صريح (`CHECK` / معاملة).

أولًا، آلة حالة الطلب بالأنواع (`Typestate`):

```rust
mod order_flow {
    pub struct PendingOrder { id: u64, total_cents: u64 }
    pub struct PaidOrder { id: u64, receipt: String }
    pub struct ShippedOrder { id: u64, receipt: String }
    impl PendingOrder {
        pub fn new(id: u64, total_cents: u64) -> Self { Self { id, total_cents } }
        pub fn pay(self, receipt: &str) -> Result<PaidOrder, &'static str> {
            (self.total_cents > 0 && !receipt.trim().is_empty())
                .then(|| PaidOrder { id: self.id, receipt: receipt.into() })
                .ok_or("missing receipt")
        }
    }
    impl PaidOrder {
        pub fn ship(self) -> ShippedOrder { ShippedOrder { id: self.id, receipt: self.receipt } }
    }
    impl ShippedOrder {
        pub fn summary(&self) -> (u64, &str) { (self.id, &self.receipt) }
    }
}
let shipped = order_flow::PendingOrder::new(42, 2_500).pay("rcpt_991").unwrap().ship();
assert_eq!(shipped.summary(), (42, "rcpt_991"));
```

**تتبّع السطور:** استهلاك `self` في `pay(self)` و`ship(self)` يمنع استدعاء `ship` على طلب غير مدفوع أو شحنه مرتين وقت الترجمة.
لاحظ أننا لم نحتج إلى حقل `status: String` ولا فحوصات وقت التشغيل؛ لأن الانتقال بين `PendingOrder` و`PaidOrder` و`ShippedOrder` مضمون في نظام الأنواع.
وبعد ضمان تسلسل مراحل الطلب، ننتقل إلى تحصين الحسابات المالية ضد الكميات الصفرية وتبديل العملات وفيضان الأعداد.

ثانيًا، حصر الكمية في `NonZeroU32` ومطابقة العملة والضرب المفحوص `checked_mul`:

```rust
use std::num::NonZeroU32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Currency { Usd, Eur }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Money { cents: u64, currency: Currency }
fn quote_line_item(
    unit: Money, qty: NonZeroU32, expected: Currency,
) -> Result<Money, &'static str> {
    if unit.currency != expected { return Err("currency mismatch rejected"); }
    let cents = unit.cents.checked_mul(u64::from(qty.get())).ok_or("price overflow")?;
    Ok(Money { cents, currency: expected })
}
let (item, qty) = (Money { cents: 1_500, currency: Currency::Usd }, NonZeroU32::new(3).unwrap());
let want = Ok(Money { cents: 4_500, currency: Currency::Usd });
assert_eq!(quote_line_item(item, qty, Currency::Usd), want);
let ovf = Money { cents: u64::MAX, currency: Currency::Usd };
assert!(quote_line_item(item, qty, Currency::Eur).is_err());
assert!(quote_line_item(ovf, qty, Currency::Usd).is_err());
```

**تتبّع السطور:** تمنع `NonZeroU32` الكمية الصفرية أو السالبة، ويمنع `checked_mul` فيضان السعر.
كما يمنع تعداد `Currency` خلط عملة `Usd` بـ `Eur` عند جمع الفاتورة أو تطبيق الخصم.
وأخيرًا نغلق ثغرة تكديس القسائم (`Coupon Stacking`) بتمثيل الخصم كقيمة اختيارية واحدة لا كمصفوفة مفتوحة.

ثالثًا، منع تكديس القسائم عبر `Option<AppliedDiscount>`:

```rust
#[derive(Clone, Copy)]
enum AppliedDiscount {
    ExclusivePercent(u8),
    LoyaltyCents(u64),
}
struct Checkout {
    subtotal_cents: u64,
    discount: Option<AppliedDiscount>,
}
impl Checkout {
    fn apply(&mut self, d: AppliedDiscount) -> Result<(), &'static str> {
        if self.discount.is_some() {
            return Err("coupon stacking forbidden");
        }
        if let AppliedDiscount::ExclusivePercent(p) = d
            && p > 50
        {
            return Err("percent cap exceeded");
        }
        self.discount = Some(d);
        Ok(())
    }
    fn payable(&self) -> Result<u64, &'static str> {
        match self.discount {
            None => Ok(self.subtotal_cents),
            Some(AppliedDiscount::ExclusivePercent(p)) => Ok(self.subtotal_cents
                - self.subtotal_cents.checked_mul(u64::from(p)).ok_or("ovf")? / 100),
            Some(AppliedDiscount::LoyaltyCents(off)) => {
                Ok(self.subtotal_cents.saturating_sub(off))
            }
        }
    }
}
let mut c = Checkout { subtotal_cents: 10_000, discount: None };
assert!(
    c.apply(AppliedDiscount::ExclusivePercent(20)).is_ok()
        && c.apply(AppliedDiscount::LoyaltyCents(500)).is_err()
        && c.payable() == Ok(8_000)
);
```

**تتبّع السطور:** يقبل `Checkout` خصمًا حصريًا واحدًا فقط بسقف `50%` ويحسب الصافي بـ `checked_mul` و`saturating_sub`.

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
fn debit(balance: &AtomicU64, amount: u64) -> bool {
    let mut cur = balance.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_sub(amount) else { return false; };
        match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(obs) => cur = obs,
        }
    }
}
let (balance, bar) = (Arc::new(AtomicU64::new(100)), Arc::new(Barrier::new(8)));
let hs: Vec<_> = (0..8).map(|_| {
    let (b, br) = (Arc::clone(&balance), Arc::clone(&bar));
    std::thread::spawn(move || {
        br.wait();
        debit(&b, 40)
    })
}).collect();
let winners = hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count();
println!("winners={winners}, final_balance={}", balance.load(Ordering::Acquire));
```

<details><summary>تحقق من توقعك</summary>

سيطبع دائمًا **`winners=2, final_balance=20`**؛ لأن كل سحب يُنفَّذ ذرّيًا (`100 -> 60 -> 20`) ثم يفشل `20u64.checked_sub(40)` لجميع الخيوط المتبقية.
</details>

## تحدي

اكتب دالة `atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str>` ترفض المبلغ الصفري قبل حلقة CAS.
استخدم `checked_sub` مع `compare_exchange_weak` بترتيب `Ordering::AcqRel` للنجاح و`Ordering::Acquire` للفشل.
ثم اختبر الدالة على الصفر والرصيد غير الكافي و8 خيوط متزامنة عبر `Barrier`:

<details><summary>الحل المقترح</summary>

```rust
use std::sync::{Arc, Barrier, atomic::{AtomicU64, Ordering}};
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
let (bal, bar) = (Arc::new(AtomicU64::new(100)), Arc::new(Barrier::new(8)));
assert!(atomic_withdraw(&bal, 0).is_err() && atomic_withdraw(&bal, 150).is_err());
let hs: Vec<_> = (0..8).map(|_| {
    let (b, br) = (Arc::clone(&bal), Arc::clone(&bar));
    std::thread::spawn(move || {
        br.wait();
        atomic_withdraw(&b, 30).is_ok()
    })
}).collect();
let ok = hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count();
assert_eq!((ok, bal.load(Ordering::Acquire)), (3, 10));
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`Web Cache Deception` وتطبيع الاستعلام و`RFC 9111 §5.2`)

### 1. حارس مسار الكاش الكامل (`check_cache_deception`)

يفحص هذا الحارس كل مقطع من المسار بعد فك ترميز نسبي مفرد صارم (`percent_decode_once`) مع التحقق من `is_ascii_hexdigit()`.
كما يرفض الترميز المزدوج وبايتات التحكم و`\` و`.` و`..` ثم يمنع امتدادات الملفات الثابتة وفواصل `;` تحت `/account`.
ويحفظ الشرطات المائلة المرمَّزة `%2F` داخل المقطع الواحد، فيميّز بين `/account/x.css` (مرفوض) و`/accountant/logo.css` (مقبول):

```rust
const STATIC_EXTS: &[&str] = &[".css", ".js", ".png", ".ico", ".svg", ".woff2"];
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
fn check_cache_deception(raw_path: &str) -> Result<String, &'static str> {
    if !raw_path.starts_with('/') || raw_path.contains("//") { return Err("unsafe path"); }
    let mut segs = Vec::new();
    for seg in raw_path[1..].split('/') {
        let (dec, _) = percent_decode_once(seg)?;
        let bad = percent_decode_once(&dec)?.1
            || dec.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
            || matches!(dec.split(';').next(), Some("." | ".."));
        if bad { return Err("unsafe segment"); }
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

### 2. تطبيع الاستعلام بلا ترميز مزدوج (`canonicalize_query_full`)

بعد التحقق من المسار، نطبّع سلسلة الاستعلام عبر قائمة سماح صريحة للمفاتيح (`allow`).
يرفض الحارس فواصل `;` و`#` وبايتات التحكم، كما يرفض أي مفتاح مكرر (`HPP`) فورًا.
ويفكّ الترميز النسبي مرة واحدة (`decode_once`) قبل إعادة الترميز (`encode_component`) فتبقى `lang=a%20b` دون تحوّل إلى `lang=a%2520b` (مطابقًا لـ `examples/level-06-web-security/src/protocol/cache.rs`):

```rust
use std::collections::BTreeMap;
fn decode_once(s: &str) -> Result<String, &'static str> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        if b[i] == b'%' {
            let p = s.get(i + 1..i + 3).ok_or("truncated %")?;
            if !p.bytes().all(|c| c.is_ascii_hexdigit()) { return Err("bad hex"); }
            out.push(u8::from_str_radix(p, 16).map_err(|_| "bad hex")?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "bad utf-8")
}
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
        let (dk, dv) = (decode_once(k)?, decode_once(v)?);
        if allow.contains(&dk.as_str()) && kept.insert(dk, dv).is_some() {
            return Err("duplicate HPP param rejected");
        }
    }
    let qs: Vec<_> = kept.into_iter()
        .map(|(k, v)| format!("{}={}", encode_component(&k), encode_component(&v)))
        .collect();
    Ok(if qs.is_empty() { path.into() } else { format!("{path}?{}", qs.join("&")) })
}
let norm = canonicalize_query_full("/docs", Some("lang=a%20b&utm=1"), &["lang"]);
assert_eq!(norm, Ok("/docs?lang=a%20b".into()));
```

### 3. تحليل التوجيهات المقتبسة (`Quoted-String`) في `Cache-Control` و`Vary`

الفاصلة داخل سلسلة مقتبسة مثل `no-cache="X-Foo, no-store, private"` جزء من القيمة وليست فاصلًا بين توجيهين، لذلك يفصل `split_quoted_csv` العناصر بتتبّع الاقتباس `in_q` وهروب `\`.
كما يرفض المحلّل أي بايت غير ASCII أو بايت تحكم أو عنصر فارغ أو فاصلة زائدة في النهاية أو اقتباس غير مغلق.
وبذلك يغلق ثغرات إرباك التوجيهات في `Cache-Control` و`Vary` وفق `RFC 9111 §5.2`:

```rust
fn split_quoted_csv(raw: &str) -> Result<Vec<String>, &'static str> {
    let (mut items, mut cur, mut in_q, mut esc) = (Vec::new(), String::new(), false, false);
    for b in raw.bytes() {
        if !b.is_ascii() || (b < 0x20 && b != b'\t') || b == 0x7f {
            return Err("non-ASCII or control byte rejected");
        }
        let ch = char::from(b);
        if esc {
            cur.push(ch);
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
                if item.is_empty() {
                    return Err("empty CSV item rejected");
                }
                items.push(item.to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if in_q || esc {
        return Err("unclosed quote or dangling escape");
    }
    let tail = cur.trim();
    if tail.is_empty() {
        return Err("trailing comma or empty header rejected");
    }
    items.push(tail.to_string());
    Ok(items)
}
let parts = split_quoted_csv(r#"no-cache="X-Foo, no-store, private", max-age=0"#).unwrap();
assert_eq!(parts.len(), 2);
assert!(
    split_quoted_csv("no-store, ").is_err() && split_quoted_csv("no-store, café").is_err()
);
```

### 4. تدافع الكاش (`Cache Stampede`) والتكافؤ الموزّع

- **تدافع الكاش (`Cache Stampede`) وتخزين `Set-Cookie`:** أغلق التدافع بـ `Singleflight` و`Jittered TTL` و`Stale-While-Revalidate`، وجرّد `Set-Cookie` من أي استجابة قابلة للتخزين العام مع ضبط `Vary` (`RFC 9110 §12.5.5`).
- **التكافؤ والذرّية الموزّعة:** اربط مفاتيح التكافؤ بقيد `UNIQUE(tenant_id, idempotency_key)` أو `Redis SET NX EX`، ونفّذ الخصم في استعلام ذرّي واحد: `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`.

---

- طبّع مفتاح الكاش بقائمة سماح وارفض الترويسات غير المفهرَسة و`Fat GET` و`Parameter Cloaking` (`;`) وتحقق من `is_ascii_hexdigit()`، وفكّ ترميز قيم الاستعلام مرة واحدة قبل إعادة الترميز، واحظر لواحق `.css`/`.js`/`.png`/`.ico`/`.svg`/`.woff2` تحت `/account`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية ومفاتيح `Idempotency` غير الفارغة المربوطة بقيد `UNIQUE`.
- سدّ **ثغرات منطق الأعمال** بالأنواع (`Typestate` و`NonZeroU32` و`checked_mul` و`AppliedDiscount`).

**المصادر:** [PortSwigger Web Cache Poisoning & Deception Labs](https://portswigger.net/web-security/web-cache-poisoning)، [PortSwigger Race Conditions & Single-Packet Attack](https://portswigger.net/web-security/race-conditions)، [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)، [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Open Redirect`, `Webhooks` & `GraphQL`)](05c-routing-webhooks-and-graphql-security.md) | **الدليل:** [دليل المستوى](./README.md)
