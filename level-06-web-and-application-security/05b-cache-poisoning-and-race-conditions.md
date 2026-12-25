# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)

تستغل هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال ثلاث ثغرات بنيوية لا يوقفها جدار حماية سطحي: **تفاوت التفسير بين الـ CDN والخادم (`Cache Poisoning/Deception`)**، و**نوافذ التزامن (`TOCTOU` و`Single-Packet Attack`)**، و**خرق ثوابت منطق الأعمال (`Workflow`/`Pricing`/`Coupon Stacking`)**.

**خريطة الدرس:** مختبر هجوم ودفاع تسميم الكاش في `Axum` ← هجمات الكاش الخمس ← مثال عملي: حارس الطريقة وفك الترميز المفرد وخداع الكاش وتطبيع الاستعلام ← شروط السباق والتكافؤ (`AtomicU64` CAS و`Idempotency`) ← ثغرات منطق الأعمال ودفاعاتها النوعية ← ملحق التحصين المتقدّم للإنتاج (تحليل `RFC 9111 §5.2` المقتبس وتدافع الكاش والتكافؤ الموزّع).

> **حدود الملكية والترابط المنهجي:** يُكمِّل هذا الدرس [الدرس 6.5: `SSRF` وتهريب طلبات `HTTP`](05-protocol-ssrf-and-request-smuggling.md) بتغطية **الكاش وسباقات التزامن ومنطق الأعمال**؛ بينما تغطّي هجمات التوجيه و`Webhooks` و`GraphQL` [الدرس 6.5ج](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي:** راجع تطبيع الكاش وتحليل `Cache-Control` وفق `RFC 9111 §5.2` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) (يستخدم `HostHeader` و`ValidatedAuthority` من [`authority-primitives`](../examples/authority-primitives/)) و`AtomicQuotaGuard` في [`src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs).
- **مختبر البداية (`Starter Lab`):** طبّق `canonicalize_cache_key` و`validate_cache_response_headers` في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) و`IdempotentReservationGuard` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security protocol_dos`.

## مختبر الهجوم أولًا: تسميم وخداع الكاش وإغلاقهما في `Axum` (4 خطوات)

### الخطوة 1: الخادم المُصاب — يعكس `X-Forwarded-Host` بلا ترويسة منع تخزين

لنشغّل أولًا خادم **`Axum`** مُصابًا يبني رابط السكربت من ترويسة `X-Forwarded-Host` القادمة من الطلب ويعيد صفحة حساب خاصة دون إرسال `Cache-Control: no-store, private`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::HeaderMap, routing::get, Router};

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

### الخطوة 2: تنفيذ الهجوم (`curl`) — تسميم الاستجابة ينجح بـ `200 OK`

يرسل المهاجم ترويسة غير مفهرَسة (`X-Forwarded-Host: evil.com`)، فيعكسها الخادم في ردّ قابل للتخزين (`200 OK` بلا `Cache-Control: no-store, private`):

```bash
curl -i -H "X-Forwarded-Host: evil.com" http://127.0.0.1:3000/account
# HTTP/1.1 200 OK
# <script src='https://evil.com/app.js'></script> private: sara
```

### الخطوة 3: الشرح المعماري والإصلاح الجذري في `Axum`

لماذا نجح التسميم؟ لأن ترويسة `X-Forwarded-Host` لا تدخل عادةً في مفتاح التخزين (`Cache Key`) لدى الـ `CDN`، بينما عكسها الخادم في المحتوى وترك الردّ الخاص بلا ترويسة منع تخزين. في الإصلاح التالي نرفض ترويسات التسميم غير الموثوقة بـ `400 Bad Request` ونُلزم الاستجابة الخاصة بـ **`Cache-Control: no-store, private`**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{header, HeaderMap, StatusCode}, routing::get, Router};

async fn safe_account(h: HeaderMap) -> Result<(HeaderMap, &'static str), StatusCode> {
    if h.contains_key("x-forwarded-host") || h.contains_key("x-original-url") {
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

### الخطوة 4: إعادة الهجوم نفسه (`curl`) — الآن يُرفَض بـ `400 Bad Request`

عند إرسال **نفس طلب الهجوم بالضبط** إلى الخادم المحصَّن يُرفَض فورًا، بينما يحصل الطلب النظيف على ترويسة `Cache-Control: no-store, private`:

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

رؤية التسميم ينجح ثم يسقط مع `cache-control: no-store, private` توضّح الفكرة المركزية؛ الآن لنفصّل كل ثغرة كاش وسباق ومنطق أعمال في قسم مستقل.

---

## 1. تسميم الذاكرة المخبأة (`Web Cache Poisoning`) و`Fat GET`

يخزّن الـ **`CDN`** (شبكة توصيل المحتوى) الاستجابة بمفتاح كاش (`Cache Key`) يشمل عادةً `Host + Path` فقط، متجاهلًا مدخلات أخرى تؤثر في الاستجابة (**Unkeyed Inputs**):

- **الترويسات غير المفهرَسة (`Unkeyed Headers`):** إرسال `X-Forwarded-Host: evil.com` أو `X-Original-URL: /admin`؛ إذا عكس التطبيق الترويسة داخل `<script src="https://evil.com/app.js">` خُزّنت الصفحة المسمومة لكل الزوار.
- **`Fat GET`:** إرسال `GET /api/data` بجسم (`body: "callback=evil"`)؛ الـ CDN يتجاهل جسم `GET` في مفتاح الكاش بينما يقرأه التطبيق ويعكسه في الاستجابة.
- **`Parameter Cloaking`:** إرسال `/js/app?utm_content=1;callback=evil`؛ الـ CDN يفصل بـ `&` فقط فيستبعد `utm_content`، بينما يفصل الخادم الخلفي بـ `;` وينفّذ `callback=evil`.

---

## 2. خداع الذاكرة المخبأة (`Web Cache Deception`)

في **`Web Cache Deception`** يُرسل المهاجم للضحية رابطًا يجمع مسارًا مصادَقًا عليه مع لاحقة ملف ثابت مثل `/account/settings/nonexistent.css` أو `/account/profile.png`. يعالج الخادم المسار الحساس ويعيد بيانات الضحية الخاصة، بينما يرى الـ CDN الامتداد `.css` أو `.png` فيخزّن الرد الخاص في الكاش العام ليقرأه المهاجم لاحقًا!

لذلك يقف الدفاع المعماري على بوابتين متتاليتين:

```text
  Incoming Request             Cache Key Gate (Path & Query Canonicalization)
  ----------------             ----------------------------------------------
  Method + Body   ---> [Reject non-GET/HEAD & Fat GET (body_len > 0)]
  Headers         ---> [Reject unkeyed poison headers if !trusted_proxy]
  Path (%XX)      ---> [Single-layer decode, keep %2F != /, block static ext on /account/*]
  Query (?a=1&b)  ---> [Reject ';' cloaking & HPP duplicates; BTreeMap allowlist]
                                              |
                                              v
                       Response Header Gate (RFC 9111 §5.2 & Vary)
                       -------------------------------------------
  Authenticated?  ---> MUST have bare `no-store` + `private`; REJECT `public`/`max-age`
  Public/Shared?  ---> `Vary` (RFC 9110 §12.5.5) MUST cover all influencing_headers
```

---

## مثال عملي: بناء حارس الكاش والسباقات ومنطق الأعمال خطوة بخطوة

### 1. بوابة الطريقة و`Fat GET` والترويسات المسمّمة

تبدأ البوابة الأولى برفض أي طريقة غير `GET`/`HEAD`، وأي جسم داخل `GET`/`HEAD` (`Fat GET`)، وأي ترويسة توجيه غير موثوقة (`X-Forwarded-Host`، `X-Original-URL`، `Forwarded`):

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

assert!(check_cache_entry("GET", 0, &[]).is_ok());
assert!(check_cache_entry("GET", 12, &[]).is_err());
assert!(check_cache_entry("GET", 0, &[("X-Forwarded-Host", "evil.com")]).is_err());
println!("Cache method, Fat GET & poison-header gate verified");
// Cache method, Fat GET & poison-header gate verified
```

### 2. فك الترميز المفرد الصارم (`percent_decode_once`) ورفض `%+a`

لماذا لا يكفي استدعاء `u8::from_str_radix(pair, 16)` مباشرةً على محرفَين بعد `%`؟ لأن دالة `from_str_radix` في Rust تقبل إشارة `+` البادئة، فتُحوّل السلسلة الشاذة **`%+a`** إلى الرقم `0x0A` (سطر جديد `\n`)!

لذلك نلزم كل بايت في `pair` بفحص **`is_ascii_hexdigit()`** قبل `u8::from_str_radix`، ونعيد راية `changed` لكشف أي **ترميز مزدوج** (`%252f`) عند استدعاء الدالة مرة ثانية (والتنفيذ الموحّد في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs)):

```rust
fn percent_decode_once(input: &str) -> Result<(String, bool), &'static str> {
    let b = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(b.len()), false, 0);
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

let (once, ch) = percent_decode_once("/%61ccount/x%252f").unwrap();
assert_eq!(percent_decode_once("user%2fprofile").unwrap(), ("user/profile".into(), true));
assert!(percent_decode_once("%+a").is_err()); // يرفض %+a قبل from_str_radix!
assert!(ch && percent_decode_once(&once).unwrap().1);
println!("Single-layer strict percent decoder verified: {once}");
// Single-layer strict percent decoder verified: /account/x%2f
```

### 3. حارس مسار الكاش ضد `Web Cache Deception` وتصادم `%2F`

بضبط `percent_decode_once` أصبح لدينا أداة آمنة تكشف أي `%` شاذ مثل `%+a` وأي ترميز مزدوج مثل `%252f` قبل اتخاذ أي قرار توجيه أو تخزين.

نطبّق الآن هذا المحلّل على كل مقطع مسار، ونُغلق ثلاث ثغرات معًا: رفض الترميز المزدوج ومقاطع `.`/`..`، وإعادة ترميز `/` المفكّكة داخل المقطع إلى `%2F` لمنع تصادمها مع فاصل المسار، وحظر جميع اللواحق الثابتة الشائعة (`.css` و`.js` و`.png` و`.ico` و`.svg` و`.woff2` و`;`) تحت `/account`.

ولمنع الإيجابيات الكاذبة، نتحقق من حدود المقطع بحيث يبقى المسار الشرعي `/accountant/logo.css` مقبولًا بينما تُرفض جميع اللواحق الثابتة تحت `/account`:

```rust
const STATIC_EXTS: &[&str] = &[".css", ".js", ".png", ".ico", ".svg", ".woff2"];
fn percent_decode_once(s: &str) -> Result<(String, bool), &'static str> {
    let (b, mut out, mut ch, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), false, 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let p = s.get(i + 1..i + 3).ok_or("truncated %")?;
            let _ = p.bytes().all(|c| c.is_ascii_hexdigit()).then_some(()).ok_or("bad hex")?;
            ch = true;
            (u8::from_str_radix(p, 16).map_err(|_| "bad hex")?, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    Ok((String::from_utf8(out).map_err(|_| "bad utf-8")?, ch))
}
fn check_cache_deception(raw_path: &str) -> Result<String, &'static str> {
    let ok_start = raw_path.starts_with('/') && !raw_path.contains("//");
    let _ = ok_start.then_some(()).ok_or("unsafe path")?;
    let mut segs = Vec::new();
    for seg in raw_path[1..].split('/') {
        let (dec, _) = percent_decode_once(seg)?;
        let bad = percent_decode_once(&dec)?.1
            || dec.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
            || matches!(dec.split(';').next(), Some("." | ".."));
        let _ = (!bad).then_some(()).ok_or("unsafe segment")?;
        segs.push(dec.replace('/', "%2F"));
    }
    let canonical = format!("/{}", segs.join("/"));
    let lower = canonical.to_ascii_lowercase();
    let trim = lower.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    let under_acc = trim == "/account" || (trim.starts_with("/account")
        && matches!(trim.as_bytes().get(8), Some(b'/' | b'.' | b';' | b'%')));
    if under_acc && (lower.contains(';') || STATIC_EXTS.iter().any(|e| trim.ends_with(e))) {
        return Err("Web Cache Deception rejected");
    }
    Ok(canonical)
}
assert_eq!(check_cache_deception("/docs/user%2fprofile"), Ok("/docs/user%2Fprofile".into()));
assert!(check_cache_deception("/account/x%+a").is_err());
for ext in STATIC_EXTS { assert!(check_cache_deception(&format!("/account/a{ext}")).is_err()); }
assert!(check_cache_deception("/accountant/logo.css").is_ok());
println!("Web Cache Deception path guard verified");
// Web Cache Deception path guard verified
```

### 4. تطبيع الاستعلام بقائمة سماح ضد `Parameter Cloaking` و`HPP`

بعد حماية المسار نفسه ضد `Web Cache Deception`، يبقى سطح التسميم الثاني هو **سلسلة الاستعلام (`Query String`)** التي تمرّ عبر الـ CDN إلى الخادم الخلفي.

قبل بناء مفتاح الكاش للاستعلام، نرفض الفاصلة المنقوطة `;` ورمز التجزئة `#` وبايتات التحكم (لمنع `Parameter Cloaking`)، ثم نُبقي المعاملات المصرّح بها فقط داخل `BTreeMap` مرتّب ونرفض أي مفتاح مكرر (`HPP`).

أخيرًا نعيد ترميز كل مفتاح وقيمة بقاعدة `RFC 3986` حتى لا تتصادم قيمة `ar%26page%3D2` مع معاملَين منفصلين داخل مفتاح التخزين:

```rust
use std::collections::BTreeMap;

fn encode_component(s: &str) -> String {
    s.bytes().fold(String::with_capacity(s.len()), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        out
    })
}

fn canonicalize_query(
    path: &str,
    query: Option<&str>,
    allowed: &[&str],
) -> Result<String, &'static str> {
    let mut kept = BTreeMap::new();
    if let Some(q) = query {
        if q.contains([';', '#']) || q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("Parameter Cloaking rejected");
        }
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if allowed.contains(&k) && kept.insert(k.to_string(), v.to_string()).is_some() {
                return Err("duplicate HPP param rejected");
            }
        }
    }
    let qs: Vec<String> = kept
        .into_iter()
        .map(|(k, v)| format!("{}={}", encode_component(&k), encode_component(&v)))
        .collect();
    Ok(if qs.is_empty() { path.into() } else { format!("{path}?{}", qs.join("&")) })
}

assert_eq!(
    canonicalize_query("/docs", Some("utm=1&lang=ar"), &["lang"]),
    Ok("/docs?lang=ar".into())
);
assert!(canonicalize_query("/docs", Some("utm=1;cb=evil"), &["cb"]).is_err());
assert!(canonicalize_query("/docs", Some("lang=ar&lang=en"), &["lang"]).is_err());
println!("Cache query allowlist & HPP guard verified");
// Cache query allowlist & HPP guard verified
```

### خطأ قريب (Near-Miss): تهريب توجيهات `Cache-Control` عبر `split(',')` الساذج (`RFC 9111 §5.2`)

تقطيع ترويسة `Cache-Control` بـ `split(',')` يتجاهل السلاسل المقتبسة (`"..."`) وقيم التوجيهات والتوجيهات المتعارضة مثل `public`، فيخدع الخادم ليقبل استجابة غير آمنة:

```rust
// ❌ [runtime] محلّل split(',') الساذج يُخدَع بالاقتباسات وprivate="Set-Cookie" وتعارض public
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
let field_qualified = r#"no-store, private="Set-Cookie""#;
let conflicting = "no-store, private, public, s-maxage=3600";
assert!(
    !naive_auth_cache_control_ok(smuggled)
        && !naive_auth_cache_control_ok(field_qualified)
        && !naive_auth_cache_control_ok(conflicting),
    "Naive split(',') parser accepted smuggled/qualified/conflicting Cache-Control!"
);
```

**لماذا يفشل؟** يقطع `split(',')` السلسلة المقتبسة فيقرأ `no-store` وprivate كتوجيهين مستقلّين، ويقبل `private="Set-Cookie"` التي تحجب حقلًا واحدًا فقط، ولا يرفض `public`/`s-maxage`. ستجد المحلّل الواعي بالاقتباسات في الملحق الختامي وفي [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).

---

## 3. شروط السباق (`TOCTOU` و`Single-Packet Attack`) والذرّية بـ `AtomicU64` CAS

في ثغرة **`TOCTOU` (Time-of-Check to Time-of-Use)** يقرأ التطبيق الرصيد ثم يتحقق (`if balance >= 30`) ثم يخصم؛ وفي **هجوم الحزمة الواحدة (`Single-Packet Attack` فوق HTTP/2)** يرسل المهاجم 20 طلبًا في حزمة TCP واحدة فتدخل كلها نافذة الفحص في الميكروثانية نفسها.

قبل محاكاة السباق، نضبط أربع أدوات قياسية في `std`:

| الأداة في `std` | الوظيفة في محاكاة وحماية السباق | ملاحظة حاسمة |
| --- | --- | --- |
| `Arc<T>` و`Arc::clone(&x)` | ملكية مشتركة آمنة بين الخيوط بعدّاد مراجع ذرّي | ينسخ المؤشر فقط؛ كل خيط يرى نفس `AtomicU64` |
| `thread::spawn(move \|\| ...)` | يُطلق خيط نظام تشغيل وينقل إليه مقابض `Arc` | `JoinHandle::join()` ينتظر انتهاء الخيط ويعيد نتيجته |
| `Barrier::new(n)` + `wait()` | يُوقف الخيوط الـ `n` ثم يطلقها في اللحظة نفسها | يحاكي وصول طلبات `Single-Packet Attack` معًا |
| `compare_exchange_weak` | قراءة-تعديل-كتابة ذرّية (`CAS`) داخل `loop` | `AcqRel` عند النجاح و`Acquire` عند الفشل لترتيب الذاكرة |

نختبر الآن الخصم الذرّي تحت هجوم 10 خيوط متزامنة عبر `Barrier`:

```rust
use std::sync::{atomic::{AtomicU64, Ordering}, Arc, Barrier};
use std::thread;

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
let hs: Vec<_> = (0..10)
    .map(|_| {
        let (b, br) = (Arc::clone(&bal), Arc::clone(&bar));
        thread::spawn(move || {
            br.wait();
            try_atomic_debit(&b, 30).is_ok()
        })
    })
    .collect();
let winners = hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count();
assert_eq!((winners, bal.load(Ordering::Acquire)), (3, 10));
println!("Barrier CAS burst verified: winners={winners}, remaining=10");
// Barrier CAS burst verified: winners=3, remaining=10
```

---

## 4. مفاتيح التكافؤ (`Idempotency Keys`) لمنع الخصم المزدوج

حتى مع التحديث الذرّي، قد يُعيد العميل إرسال طلب دفع ناجح بسبب انقطاع الشبكة. **مفتاح التكافؤ (`Idempotency Key`)** معرّف فريد يرسله العميل مع العملية؛ يسجّله الخادم قبل تنفيذ الخصم ليرفض أي إعادة إرسال مكررة:

```rust
use std::collections::HashSet;

struct CouponLedger { used_keys: HashSet<String>, remaining: u32 }
impl CouponLedger {
    fn redeem(&mut self, idempotency_key: &str) -> Result<u32, &'static str> {
        if !self.used_keys.insert(idempotency_key.to_string()) {
            return Err("duplicate request (idempotent replay blocked)");
        }
        self.remaining = self.remaining.checked_sub(1).ok_or("coupon exhausted")?;
        Ok(self.remaining)
    }
}

let mut ledger = CouponLedger { used_keys: HashSet::new(), remaining: 1 };
assert_eq!(ledger.redeem("req-uuid-1"), Ok(0));
assert!(ledger.redeem("req-uuid-1").is_err());
println!("Idempotency coupon guard verified");
// Idempotency coupon guard verified
```

---

## 5. ثغرات منطق الأعمال: آلة حالة الطلب (`Typestate Order Workflow`)

تنشأ **ثغرات منطق الأعمال (`Business Logic Flaws`)** عندما يلتزم المهاجم بالبروتوكول والمصادقة وترويسات الكاش لكنه يخرق قواعد النطاق نفسها، مثل إرسال `POST /orders/42/ship` قبل الدفع.

في التصميم التقليدي المعتمد على `status: String` يسهل تخطّي خطوة التحقق أو إعادة ترتيب الحالات في مسار فرعي من التطبيق.

بدل ذلك، تمثّل Rust كل مرحلة بنوع مستقل (`PendingOrder` ← `PaidOrder` ← `ShippedOrder`) فتجعل الشحن قبل الدفع مستحيلًا وقت الترجمة:

```rust
mod order_flow {
    pub struct PendingOrder { id: u64, total_cents: u64 }
    pub struct PaidOrder { id: u64, receipt: String }
    pub struct ShippedOrder { id: u64, receipt: String }

    impl PendingOrder {
        pub fn new(id: u64, total_cents: u64) -> Self { Self { id, total_cents } }
        pub fn pay(self, receipt: &str) -> Result<PaidOrder, &'static str> {
            if self.total_cents == 0 || receipt.trim().is_empty() {
                return Err("missing payment receipt");
            }
            Ok(PaidOrder { id: self.id, receipt: receipt.to_string() })
        }
    }
    impl PaidOrder {
        pub fn ship(self) -> ShippedOrder {
            ShippedOrder { id: self.id, receipt: self.receipt }
        }
    }
    impl ShippedOrder {
        pub fn id(&self) -> u64 { self.id }
        pub fn receipt(&self) -> &str { &self.receipt }
    }
}

let paid = order_flow::PendingOrder::new(42, 2_500).pay("rcpt_991").unwrap();
let shipped = paid.ship();
assert_eq!((shipped.id(), shipped.receipt()), (42, "rcpt_991"));
println!("Typed order state machine verified: order #{}", shipped.id());
// Typed order state machine verified: order #42
```

---

## 6. ثوابت التسعير والكمية والعملة (`NonZeroU32` + `checked_mul`)

يستغل المهاجمون أحيانًا إرسال كمية سالبة (`qty = -5`) أو سعر مزوّر أو خلط `USD` بـ `EUR` أو فيضان ضرب `price * qty`. نغلق ذلك بقراءة السعر من الخادم، وحصر الكمية في `NonZeroU32`، والضرب المفحوص `checked_mul`، ومطابقة `Currency`:

```rust
use std::num::NonZeroU32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Currency { Usd, Eur }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Money { cents: u64, currency: Currency }

fn quote_line_item(
    unit_price: Money,
    qty: NonZeroU32,
    expected: Currency,
) -> Result<Money, &'static str> {
    if unit_price.currency != expected {
        return Err("currency mismatch rejected");
    }
    let cents = unit_price.cents.checked_mul(u64::from(qty.get())).ok_or("price overflow")?;
    Ok(Money { cents, currency: expected })
}

let item = Money { cents: 1_500, currency: Currency::Usd };
let qty = NonZeroU32::new(3).unwrap();
assert_eq!(
    quote_line_item(item, qty, Currency::Usd),
    Ok(Money { cents: 4_500, currency: Currency::Usd })
);
assert!(quote_line_item(item, qty, Currency::Eur).is_err());
let max_item = Money { cents: u64::MAX, currency: Currency::Usd };
assert!(quote_line_item(max_item, qty, Currency::Usd).is_err());
println!("Pricing, NonZeroU32 & currency invariants verified");
// Pricing, NonZeroU32 & currency invariants verified
```

---

## 7. منع تكديس القسائم والرصيد (`Coupon & Credit Stacking`)

عند تطبيق الخصومات، يضمن حقل `discount: Option<AppliedDiscount>` وجود قسيمة حصرية واحدة كحد أقصى، وتستخدم `payable()` الضرب المفحوص `checked_mul` مع `saturating_sub` لمنع الفيضان أو النزول تحت الصفر:

```rust
#[derive(Clone, Copy)]
enum AppliedDiscount { ExclusivePercent(u8), LoyaltyCents(u64) }
struct Checkout { subtotal_cents: u64, discount: Option<AppliedDiscount> }

impl Checkout {
    fn apply(&mut self, d: AppliedDiscount) -> Result<(), &'static str> {
        if self.discount.is_some() {
            return Err("coupon stacking forbidden");
        }
        if let AppliedDiscount::ExclusivePercent(p) = d && p > 50 {
            return Err("percent cap exceeded");
        }
        self.discount = Some(d);
        Ok(())
    }
    fn payable(&self) -> Result<u64, &'static str> {
        match self.discount {
            None => Ok(self.subtotal_cents),
            Some(AppliedDiscount::ExclusivePercent(p)) => {
                let off = self.subtotal_cents
                    .checked_mul(u64::from(p))
                    .ok_or("discount overflow")? / 100;
                Ok(self.subtotal_cents - off)
            }
            Some(AppliedDiscount::LoyaltyCents(off)) => Ok(self.subtotal_cents.saturating_sub(off)),
        }
    }
}

let mut cart = Checkout { subtotal_cents: 10_000, discount: None };
assert!(cart.apply(AppliedDiscount::ExclusivePercent(20)).is_ok());
assert!(cart.apply(AppliedDiscount::LoyaltyCents(500)).is_err());
assert_eq!(cart.payable(), Ok(8_000));
println!("Anti-stacking discount policy verified: payable={}", cart.payable().unwrap());
// Anti-stacking discount policy verified: payable=8000
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح `Web Cache Deception` حتى مع مصادقة صحيحة؟** لأن الـ CDN يقرر قابلية التخزين بناءً على امتداد المسار (`.css`/`.png`/`.svg`) بينما يتجاهل الخادم اللاحقة ويعيد ردًا خاصًا؛ فرض `Cache-Control: no-store, private` على كل مسار مصادَق عليه ورفض اللواحق الوهمية يغلق التفاوت بين الطبقتين.
- **أين يتوقف `AtomicU64` المحلي في Rust ضد `Race Conditions`؟** الذرّية في الذاكرة تحمي نسخة واحدة فقط من الخادم؛ في النشر الأفقي (عدة حاويات خلف Load Balancer) يجب أن يكون قفل السباق في **قاعدة البيانات** (`UPDATE ... WHERE balance >= $1` أو `FOR UPDATE` + عمود `UNIQUE(tenant_id, idempotency_key)`).

## خطأ شائع

> **الخطأ:** السماح للـ CDN بتخزين ردود تحمل `Set-Cookie`، أو استدعاء `u8::from_str_radix(pair, 16)` دون فحص `is_ascii_hexdigit()` (ما يقبل `%+a`)، أو قبول `price`/`status` من جسم طلب العميل.
> **التصحيح:** افرض `Cache-Control: no-store, private` على الردود الخاصة، تحقّق من `is_ascii_hexdigit()` قبل فك `%XX`، واربط مفاتيح التكافؤ بقيد `DB UNIQUE` واحسب السعر من حالة الخادم الموثوقة.

## توقّع النتيجة

إذا انطلقت 8 خيوط متزامنة عبر `Barrier` لسحب `40` من رصيد ابتدائي قدره `100` باستخدام `debit` (`compare_exchange_weak`)، كم خيطًا سينجح وما الرصيد النهائي؟

```rust
use std::sync::{atomic::{AtomicU64, Ordering}, Arc, Barrier};
use std::thread;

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
    thread::spawn(move || {
        br.wait();
        debit(&b, 40)
    })
}).collect();
let ok = hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count();
println!("winners={ok}, final_balance={}", balance.load(Ordering::Acquire));
```

<details><summary>تحقق من توقعك</summary>

سيطبع دائمًا **`winners=2, final_balance=20`**؛ لأن كل سحب ناجح يُنفَّذ بتعليمة CAS ذرّية (`100 -> 60 -> 20`)، وبعدها يفشل `20u64.checked_sub(40)` فيعيد `None` لجميع الخيوط المتبقية دون أي تجاوز للحد (`Limit Overrun`).
</details>

## تحدي

اكتب دالة `atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str>` ترفض المبلغ الصفري قبل الدخول في حلقة CAS، وتستخدم `checked_sub` مع `compare_exchange_weak` (`Ordering::AcqRel` و`Ordering::Acquire`) لمنع السحب المتزامن بأكثر من الرصيد، ثم اختبرها مع الصفر والرصيد غير الكافي وسحب متزامن متعدد الخيوط عبر `Arc<AtomicU64>` و`Barrier`.

<details><summary>الحل المقترح</summary>

```rust
use std::sync::{Arc, Barrier, atomic::{AtomicU64, Ordering}};
use std::thread;

fn atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
    if amount == 0 {
        return Err("amount must be positive");
    }
    let mut cur = balance.load(Ordering::Acquire);
    loop {
        let next = cur.checked_sub(amount).ok_or("insufficient funds")?;
        match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(next),
            Err(obs) => cur = obs,
        }
    }
}

let balance = Arc::new(AtomicU64::new(100));
assert_eq!(atomic_withdraw(&balance, 0), Err("amount must be positive"));
assert_eq!(atomic_withdraw(&balance, 150), Err("insufficient funds"));
let barrier = Arc::new(Barrier::new(8));
let handles: Vec<_> = (0..8).map(|_| {
    let (b, bar) = (Arc::clone(&balance), Arc::clone(&barrier));
    thread::spawn(move || {
        bar.wait();
        atomic_withdraw(&b, 30)
    })
}).collect();
let succeeded = handles.into_iter().map(|h| h.join().unwrap()).filter(Result::is_ok).count();
assert_eq!((succeeded, balance.load(Ordering::Acquire)), (3, 10));
println!("Atomic withdraw CAS guard verified");
// Atomic withdraw CAS guard verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (تحليل `RFC 9111 §5.2` وتدافع الكاش والتكافؤ الموزّع)

### 1. تحليل التوجيهات المقتبسة (`Quoted-String`) في `Cache-Control` و`Vary`

الفاصلة داخل سلسلة مقتبسة مثل `no-cache="X-Foo, no-store, private"` جزء من القيمة وليست فاصلًا بين توجيهين؛ لذلك يفصل المحلّل التالي العناصر بتتبّع حالة الاقتباس `in_q` وهروب `\` بدل `split(',')`، وتستقبل `validate_cache_response_headers` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) تعداد **`CacheVisibility::{Authenticated, Public}`** الصريح بدل `bool` لتفريق الردود المصادَق عليها عن العامة بوضوح:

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
                let _ = (!item.is_empty()).then_some(()).ok_or("empty CSV item rejected")?;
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
assert!(split_quoted_csv("no-store, ").is_err());
assert!(split_quoted_csv("no-store, café").is_err());
println!("Quote-aware HTTP header splitter verified");
// Quote-aware HTTP header splitter verified
```

### 2. تدافع الكاش (`Cache Stampede`) وتكافؤ الإنتاج الموزّع

- **تدافع الكاش (`Cache Stampede`) وتخزين `Set-Cookie`:** عند انتهاء مفتاح ساخن تضرب آلاف الطلبات قاعدة البيانات دفعة واحدة؛ يُغلق ذلك بـ `Singleflight` و `Jittered TTL` و `Stale-While-Revalidate`. وجرّد `Set-Cookie` دائمًا من أي استجابة قابلة للتخزين العام مع ضبط `Vary` (`RFC 9110 §12.5.5`) ليغطي كل الترويسات المؤثرة.
- **التكافؤ الموزّع (`Distributed Idempotency`):** مخزن الذاكرة المحدود في [`examples/level-06-web-security/src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs) (مع `KeyBlinder`/`BlindedKey` و`ZeroizeOnDrop`) للتوضيح المحلي فقط؛ وفي الإنتاج اربطه بقيد `UNIQUE(tenant_id, idempotency_key)` أو `Redis SET NX EX` بمهلة 24–72 ساعة.
- **الذرّية عبر النسخ المتعددة:** لإغلاق سباق TOCTOU عبر عدة حاويات، نفّذ الخصم في استعلام ذرّي واحد: `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`.

---

- طبّع مفتاح الكاش بقائمة سماح وارفض الترويسات غير المفهرَسة و`Fat GET` و`Parameter Cloaking` (`;`) وتحقق من `is_ascii_hexdigit()` لمنع `%+a`، واحظر لواحق `.css`/`.js`/`.png`/`.ico`/`.svg`/`.woff2` تحت `/account` مع فرض `Cache-Control: no-store, private`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية في قاعدة البيانات ومفاتيح `Idempotency` المربوطة بقيد `UNIQUE`.
- سدّ **ثغرات منطق الأعمال** بتحويل مراحل الطلب والكمية والعملة والقسائم إلى ثوابت نوعية (`Typestate` و`NonZeroU32` و`checked_mul` و`AppliedDiscount`).

**المصادر:** [PortSwigger Web Cache Poisoning & Deception Labs](https://portswigger.net/web-security/web-cache-poisoning)، [PortSwigger Race Conditions & Single-Packet Attack](https://portswigger.net/web-security/race-conditions)، [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)، [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Open Redirect`, `Webhooks` & `GraphQL`)](05c-routing-webhooks-and-graphql-security.md) | **الدليل:** [دليل المستوى](./README.md)
