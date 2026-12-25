# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)

تستغل هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال ثلاث ثغرات بنيوية لا يوقفها جدار حماية سطحي: **تفاوت التفسير بين الـ CDN والخادم (`Cache Poisoning/Deception`)**، و **نوافذ التزامن (`TOCTOU` و`Single-Packet Attack`)**، و **خرق ثوابت منطق الأعمال (`Workflow`/`Pricing`/`Coupon Stacking`)**.

الحل الجذري في Rust يجمع بين تطبيع صارم لمفتاح الكاش، وعمليات ذرّية (`CAS` / `UPDATE ... WHERE`) مع `Idempotency Keys`، ونمذجة قواعد العمل داخل نظام الأنواع.

**خريطة الدرس:** نبدأ بتشريح هجمات الذاكرة المخبأة الخمس مع مخطط بوابة الكاش، ثم نبني تدريجيًا فك الترميز المفرد وحارس المسار والاستعلام وتحليل الاقتباسات (`RFC 9111/9110`) وخطأ `split(',')` القريب؛ بعدها نعالج **شروط السباق والتكافؤ** (`AtomicU64` CAS و`Barrier`)، ثم نخصّص قسمًا متكاملًا لـ **ثغرات منطق الأعمال (`Business Logic Flaws`)** ودفاعاتها النوعية في Rust.

> **حدود الملكية والترابط المنهجي:** يُكمِّل هذا الدرس [الدرس 6.5: `SSRF` وتهريب طلبات `HTTP`](05-protocol-ssrf-and-request-smuggling.md) بتغطية **الكاش وسباقات التزامن ومنطق الأعمال**؛ بينما تغطّي هجمات التوجيه (`Open Redirect`/`HPP`/`SSPP`) و`Webhooks` و`GraphQL` [الدرس 6.5ج](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي:** راجع تطبيع الكاش وتحليل `Cache-Control` وفق `RFC 9111 §5.2` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) (يستخدم `HostHeader` و`ValidatedAuthority` من [`authority-primitives`](../examples/authority-primitives/)) و`AtomicQuotaGuard` في [`src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs).
- **مختبر البداية (`Starter Lab`):** طبّق `canonicalize_cache_key` و`validate_cache_response_headers` في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) و`IdempotentReservationGuard` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security protocol_dos`.

## تشريح هجمات الذاكرة المخبأة (`Web Cache Poisoning & Deception`)

تنشأ هجمات تسميم وخداع الذاكرة المخبأة حين يُدرج الخادم الخلفي مدخلًا في الاستجابة بينما يستبعده الـ CDN من مفتاح الكاش؛ لذلك يقف الدفاع المعماري على بوابتين متتاليتين: بوابة **تطبيع مفتاح الطلب (`Cache Key Gate`)** قبل وصول الطلب للخادم، وبوابة **ترويسات الاستجابة (`Cache-Control` و`Vary`)** قبل السماح بأي تخزين مؤقت:

```text
  Incoming Request             Cache Key Gate (validate_cache_request_path / canonicalize_query)
  ----------------             -----------------------------------------------------------------
  Method + Body   ---> [Reject non-GET/HEAD & Fat GET (body_len > 0)]
  Headers         ---> [Reject unkeyed poison headers if !trusted_proxy]
  Path (%XX)      ---> [Single-layer decode, keep %2F != /, block .css on /account/*]
  Query (?a=1&b)  ---> [Reject ';' cloaking & HPP duplicates; BTreeMap allowlist]
                                              |
                                              v
                               Canonical Key -> Origin Server
                                              |
                                              v
                       Response Header Gate (RFC 9111 §5.2 & Vary)
                       -------------------------------------------
  Authenticated?  ---> MUST have bare `no-store` + `private` (RFC 9111 §5.2 parser);
                       REJECT `public`, `max-age`, `s-maxage`, or quoted smuggling.
  Public/Shared?  ---> `Vary` (RFC 9110 §12.5.5) MUST cover all influencing_headers
                       (or `*`), with zero control bytes or malformed tokens.
```

يخزّن الـ CDN الاستجابة بمفتاح كاش (`Cache Key`) يشمل عادةً `Host + Path` فقط، متجاهلًا مدخلات تؤثر في الاستجابة (**Unkeyed Inputs**):

1. **الترويسات غير المفهرَسة (`Unkeyed Headers`):** إرسال `X-Forwarded-Host: evil.com` أو `X-Original-URL: /admin`؛ إذا عكس التطبيق الترويسة داخل `<script src="https://evil.com/app.js">` تُخزَّن الصفحة المسمومة لكل الزوار.
2. **`Fat GET`:** إرسال `GET /api/data` بجسم (`body: "callback=evil"`)؛ الـ CDN يتجاهل جسم `GET` في مفتاح الكاش بينما يقرأه التطبيق ويعكسه.
3. **`Parameter Cloaking`:** إرسال `/js/app?utm_content=1;callback=evil`؛ الـ CDN يفصل بـ `&` فقط فيستبعد `utm_content`، بينما يفصل الخادم الخلفي بـ `;` وينفّذ `callback=evil`.
4. **`Web Cache Deception`:** إرسال رابط `/account/settings/nonexistent.css` للضحية؛ الخادم يعالج `/account/settings` ويعيد بيانات الضحية، بينما يرى الـ CDN `.css` فيُخزّن الرد الخاص في الكاش العام.
5. **تدافع الكاش (`Cache Stampede`) وتخزين `Set-Cookie`:** عند انتهاء صلاحية مفتاح ساخن تضرب آلاف الطلبات قاعدة البيانات دفعة واحدة (يُغلق بـ **`Singleflight`** و **`Jittered TTL`** و **`Stale-While-Revalidate`**). أما تخزين استجابة تحوي `Set-Cookie` أو تعتمد على `Authorization`/`Cookie` فيمنح جلسة الضحية لكل زائر تالٍ؛ جرّد `Set-Cookie` وافرض `Cache-Control: no-store, private`.

---

## مثال عملي: بناء حارس الكاش والسباقات ومنطق الأعمال خطوة بخطوة

### 1. بوابة الطريقة و`Fat GET` والترويسات المسمّمة (`Unkeyed Headers`)

تبدأ البوابة الأولى برفض أي طريقة غير `GET`/`HEAD`، وأي جسم داخل `GET`/`HEAD` (`Fat GET`)، وأي ترويسة توجيه غير موثوقة (`X-Forwarded-Host`، `X-Original-URL`، `Forwarded`):

```rust
fn check_cache_entry(method: &str, body_len: usize, headers: &[(&str, &str)]) -> Result<(), &'static str> {
    if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
        return Err("non-cacheable method");
    }
    if body_len > 0 { return Err("Fat GET/HEAD rejected"); }
    let bad = headers.iter().any(|&(h, _)| matches!(
        h.to_ascii_lowercase().as_str(), "forwarded" | "x-forwarded-host" | "x-original-url" | "x-host"
    ));
    if bad { return Err("unkeyed poison header rejected"); }
    Ok(())
}

assert!(check_cache_entry("GET", 0, &[]).is_ok() && check_cache_entry("GET", 12, &[]).is_err());
assert!(check_cache_entry("GET", 0, &[("X-Forwarded-Host", "evil.com")]).is_err());
println!("Cache method, Fat GET & poison-header gate verified");
// Cache method, Fat GET & poison-header gate verified
```

### 2. فك الترميز المفرد (`percent_decode_once`) ومنع الترميز متعدد الطبقات

بعد قبول الطريقة والترويسات، نحتاج دالة فك ترميز واحدة صارمة (`percent_decode_once`) تفكّ `%XX` لطبقة واحدة فقط وتتحقق من صلاحية المحارف السداسية و`UTF-8` وتُعيد راية `changed`؛ وباستدعائها مرةً ثانيةً على الناتج نكتشف فورًا أي **ترميز مزدوج** (`%252f`) (والتنفيذ الموحّد موجود في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs)):

```rust
fn percent_decode_once(input: &str) -> Result<(String, bool), &'static str> {
    let b = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(b.len()), false, 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let pair = input.get(i + 1..i + 3).ok_or("malformed %")?;
            if !pair.bytes().all(|c| c.is_ascii_hexdigit()) { return Err("bad hex"); }
            changed = true;
            (u8::from_str_radix(pair, 16).map_err(|_| "bad hex")?, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    Ok((String::from_utf8(out).map_err(|_| "invalid utf-8")?, changed))
}

let (once, ch) = percent_decode_once("/%61ccount/x%252f").unwrap();
assert_eq!(percent_decode_once("user%2fprofile").unwrap(), ("user/profile".into(), true));
assert!(ch && percent_decode_once(&once).unwrap().1); // يكشف الترميز المزدوج!
println!("Single-layer percent decoder verified: {once}");
// Single-layer percent decoder verified: /account/x%2f
```

### 3. حارس مسار الكاش ضد `Web Cache Deception` وتصادم `%2F`

نطبّق فكّ الترميز المفرد على كل مقطع مسار، مع ثلاثة ضوابط مترابطة تمنع خداع الذاكرة المخبأة (`Web Cache Deception`) وتصادم المفاتيح:

- **رفض الترميز المزدوج والاجتياز:** نرفض أي مقطع تتغير قيمته عند تمريره لـ `decode_once` مرةً ثانيةً، كما نرفض بايتات التحكم (`< 0x20` أو `0x7f`) والشرطة العكسية `\` ومقاطع `.` و`..`.
- **توحيد `%2F` دون كسر حدود المسار:** نعيد ترميز `/` المفكّكة داخل المقطع إلى `%2F` حتى يتطابق `/docs/user%2fprofile` مع `/docs/user%2Fprofile` دون أن يصطدما بفاصل المسار الحرفي `/docs/user/profile`.
- **حماية المسارات الحسّاسة بدقة:** نمنع اللواحق الثابتة (`.css` و`.js` و`;`) تحت `/account` مع الإبقاء على المسارات الشبيهة البريئة مثل `/accountant/logo.css`:

```rust
fn decode_once(s: &str) -> Result<(String, bool), &'static str> {
    let (b, mut out, mut ch, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), false, 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let p = s.get(i + 1..i + 3).ok_or("truncated %")?;
            ch = true;
            (u8::from_str_radix(p, 16).map_err(|_| "bad hex")?, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    Ok((String::from_utf8(out).map_err(|_| "bad utf-8")?, ch))
}

fn check_cache_deception(raw_path: &str) -> Result<String, &'static str> {
    if !raw_path.starts_with('/') || raw_path.contains("//") { return Err("unsafe cache path"); }
    let mut canon_segs = Vec::new();
    for seg in raw_path[1..].split('/') {
        let (dec, _) = decode_once(seg)?;
        let bad_seg = decode_once(&dec)?.1
            || dec.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
            || matches!(dec.split(';').next(), Some("." | ".."));
        if bad_seg { return Err("unsafe cache segment rejected"); }
        canon_segs.push(dec.replace('/', "%2F"));
    }
    let canonical = format!("/{}", canon_segs.join("/"));
    let lower = canonical.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    let under_account = trimmed == "/account"
        || (trimmed.starts_with("/account")
            && matches!(trimmed.as_bytes().get(8), Some(b'/' | b'.' | b';' | b'%')));
    if under_account && (lower.contains(';') || trimmed.ends_with(".css") || trimmed.ends_with(".js")) {
        return Err("Web Cache Deception path confusion rejected");
    }
    Ok(canonical)
}

assert_eq!(check_cache_deception("/docs/user%2fprofile"), Ok("/docs/user%2Fprofile".into()));
assert_ne!(check_cache_deception("/docs/user%2fprofile"), check_cache_deception("/docs/user/profile"));
assert!(check_cache_deception("/account/settings/nonexistent.css").is_err());
assert!(check_cache_deception("/account;v=1.png").is_err());
assert!(check_cache_deception("/accountant/logo.css").is_ok());
println!("Web Cache Deception path guard verified");
// Web Cache Deception path guard verified
```

### 4. تطبيع الاستعلام بقائمة سماح ضد `Parameter Cloaking` و`HPP`

قبل بناء مفتاح الكاش للاستعلام، نعيد ترميز كل مفتاح وقيمة عبر **`encode_component`** (تُبقي محارف `RFC 3986` غير المحجوزة وتُرمّز `&` إلى `%26` و`=` إلى `%3D`) حتى لا تتصادم قيمة مشفّرة مثل `lang=ar%26page%3D2` مع معامِلَين منفصلين `lang=ar&page=2`:

```rust
fn encode_component(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0f) as usize]));
        }
    }
    out
}

assert_eq!(encode_component("ar&page=2"), "ar%26page%3D2");
println!("RFC 3986 component encoder verified");
// RFC 3986 component encoder verified
```

بعد تجهيز `decode_once` و`encode_component`، نجمّع حارس الاستعلام **`canonicalize_query`** الذي يغلق ثلاث ثغرات متزامنة عند بناء مفتاح الكاش:

- **منع `Parameter Cloaking`:** نرفض الفاصلة المنقوطة `;` ورمز التجزئة `#` وبايتات التحكم قبل تقطيع الاستعلام على `&` لأن بعض الخوادم (مثل Ruby/Tomcat) تفسّر `;` كفاصل معاملات بينما يتجاهلها الـ CDN.
- **حتمية الترتيب وقائمة السماح:** نُبقي المعاملات المصرّح بها فقط داخل `BTreeMap` حتى يعطي `?b=2&a=1` و`?a=1&b=2` نفس المفتاح القانوني.
- **رفض `HPP` (تكرار المفتاح):** إذا تكرّر أي مفتاح مسموح (`lang=ar&lang=en`)، نرفض الطلب فورًا بدل ترجيح الأول أو الأخير:

```rust
fn decode_once(s: &str) -> Result<(String, bool), &'static str> {
    let (b, mut out, mut ch, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), false, 0);
    while i < b.len() {
        let (byte, step) = if b[i] == b'%' {
            let p = s.get(i + 1..i + 3).ok_or("truncated %")?;
            ch = true;
            (u8::from_str_radix(p, 16).map_err(|_| "bad hex")?, 3)
        } else { (b[i], 1) };
        out.push(byte);
        i += step;
    }
    Ok((String::from_utf8(out).map_err(|_| "bad utf-8")?, ch))
}

fn decode_safe_pair(pair: &str) -> Result<(String, String), &'static str> {
    let (rk, rv) = pair.split_once('=').unwrap_or((pair, ""));
    let ((k, _), (v, _)) = (decode_once(rk)?, decode_once(rv)?);
    let has_ctrl = |s: &str| s.bytes().any(|b| b < 0x20 || b == 0x7f);
    if decode_once(&k)?.1 || decode_once(&v)?.1 || has_ctrl(&k) || has_ctrl(&v) {
        return Err("unsafe encoded query param");
    }
    Ok((k, v))
}

assert_eq!(decode_safe_pair("lang=ar%26page%3d2"), Ok(("lang".into(), "ar&page=2".into())));
assert!(decode_safe_pair("lang=ar%2526x").is_err());
```

بعد التحقق من كل زوج مفكّك عبر `decode_safe_pair`، تجمع الدالة التالية **`canonicalize_query`** حراس `Parameter Cloaking` وقائمة السماح ورفض `HPP` وإعادة الترميز القياسي `RFC 3986`.

نرفض أولًا أي استعلام خام يحمل `;` أو `#` أو محارف تحكم قبل تقطيعه على `&`، حتى لا تتباين حدود المعاملات بين الـ CDN وخادم التطبيق.

ثم نُدرج المعاملات المسموحة فقط داخل `BTreeMap` مرتَّب، ونرفض أي تكرار (`kept.insert(k, v).is_some()`) باعتباره هجوم `HPP` قبل إعادة ترميز كل مفتاح وقيمة:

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

fn canonicalize_query(path: &str, query: Option<&str>, allowed: &[&str]) -> Result<String, &'static str> {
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

assert_eq!(canonicalize_query("/docs", Some("utm=1&lang=ar"), &["lang"]), Ok("/docs?lang=ar".into()));
assert!(canonicalize_query("/docs", Some("utm=1;cb=evil"), &["cb"]).is_err());
assert!(canonicalize_query("/docs", Some("lang=ar&lang=en"), &["lang"]).is_err());
println!("Cache query allowlist & HPP guard verified");
// Cache query allowlist & HPP guard verified
```

### 5. تحليل التوجيهات المقتبسة (`Quoted-String`) وقواعد `Cache-Control` و`Vary`

تطبيع الطلب وحده لا يكفي؛ إذ يجب تحليل ترويسات الاستجابة بوعيٍ كامل بالسلاسل المقتبسة (`"..."`) وأزواج الهروب (`\"` و`\\`) قبل اتخاذ أي قرار تخزين:

| الترويسة والمعيار | قاعدة التحليل النحوي الصارم | قاعدة السياسة الأمنية (Fail-Closed) |
| --- | --- | --- |
| **`Cache-Control`** (`RFC 9111 §5.2`) | تتبّع `"..."` والهروب `\"` / `\\`؛ ارفض بايتات التحكم والاقتباس غير المغلق والفاصلة المتدلية والتوكن غير الصالح | للاستجابات المصادَق عليها: اشترط `no-store` و `private` **بلا قيمة** (`has_value == false`)، وارفض `private="Set-Cookie"` و `no-store=1` و `public`/`s-maxage`/`max-age` |
| **`Vary`** (`RFC 9110 §12.5.5` و `RFC 9111 §4.1`) | ارفض بايتات التحكم والعناصر الفارغة وأي توكن خارج `tchar` أو `*` **قبل** أي مطابقة | إذا صحّت الصيغة واحتوت `*` فإنها تغطي كل الترويسات المؤثّرة؛ وإلا يجب حضور جميع `influencing_headers` دون حساسية لحالة الأحرف؛ وترفض `"*, "` و `"*, Bad\r\nHeader"` |

الفاصلة داخل سلسلة مقتبسة مثل `no-cache="X-Foo, no-store, private"` جزء من القيمة وليست فاصلًا بين توجيهين؛ لذلك يفصل المحلّل التالي العناصر بتتبّع حالة الاقتباس `in_quotes` وهروب `\` بدل `split(',')`، مع رفض بايتات التحكم وأي بايت غير ASCII (بدل التحويل المفسِد `b as char`) ورفض الفواصل المتدلية والعناصر الفارغة:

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
                if item.is_empty() { return Err("empty CSV item rejected"); }
                items.push(item.to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if in_q || esc { return Err("unclosed quote or dangling escape"); }
    let tail = cur.trim();
    if tail.is_empty() { return Err("trailing comma or empty header rejected"); }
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

لرؤية خطورة الاستعجال واستخدام `split(',')` الساذج على ترويسة `Cache-Control`، تفحّص هذا الخطأ القريب الذي ينكسر بثلاث حمولات `RFC 9111 §5.2` فورًا:

### خطأ قريب (Near-Miss): تهريب توجيهات `Cache-Control` عبر `split(',')` الساذج (`RFC 9111 §5.2`)

تقطيع ترويسة `Cache-Control` بـ `split(',')` يتجاهل السلاسل المقتبسة (`"..."`) وقيم التوجيهات والتوجيهات المتعارضة مثل `public`، فيخدع الخادم ليقبل استجابة غير آمنة:

```rust
// ❌ [runtime] محلّل split(',') الساذج يُخدَع بتهريب الفواصل داخل الاقتباسات وprivate="Set-Cookie" وتعارض public/s-maxage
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

**لماذا يفشل وكيف نغلقه بـ `RFC 9111 §5.2`؟** يقطع `split(',')` السلسلة المقتبسة فيقرأ `no-store` و`private` كتوجيهين مستقلّين، ويقبل `private="Set-Cookie"` التي تحجب حقلًا واحدًا فقط بدل الاستجابة كاملة، ولا يرفض التوجيهات المتعارضة `public`/`s-maxage`.

راجع التنفيذ الكامل بفشل مغلق في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).

---

## شروط السباق والتكافؤ (`Race Conditions`: `TOCTOU`, `Single-Packet Attack` & `Idempotency`)

في ثغرة **`TOCTOU`** يقرأ التطبيق الرصيد (`SELECT balance`) ثم يتحقق (`if balance >= 30`) ثم يخصم (`UPDATE`)؛ وفي **هجوم الحزمة الواحدة (`Single-Packet Attack` فوق HTTP/2)** يجمع المهاجم 20 طلبًا داخل حزمة TCP واحدة بإرسال البايت الأخير من كل تيار معًا، فيلغي تباين الشبكة وتدخل الطلبات كلها نافذة الفحص في الميكروثانية نفسها.

- **الدفاع المعماري في Rust + قاعدة البيانات:**
  1. **التحديث الذرّي بـ CAS (`AtomicU64::compare_exchange_weak`)** في الذاكرة المحلية، أو **`UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`** في قاعدة البيانات (عملية ذرّية واحدة بلا نافذة TOCTOU).
  2. **مفاتيح التكافؤ (`Idempotency Keys`):** عمود `UNIQUE(tenant_id, idempotency_key)` يمنع الخصم المزدوج عند إعادة المحاولة؛ أما مخزن الذاكرة المحدود في [`examples/level-06-web-security/src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs) (مع `KeyBlinder`/`BlindedKey` وحجب `Debug` وتصفير `Drop` و **`ZeroizeOnDrop`**) فهو للتوضيح المحلي فقط، وفي الإنتاج يُربط بـ `DB UNIQUE` أو `Redis SET NX EX` بمهلة أطول من نافذة الإعادة (24–72 ساعة).

### تمهيد تزامن مستقل: `Arc` و`Barrier` و`thread::spawn` وترتيبات `AtomicU64`

قبل كتابة محاكاة السباق، نضبط أربع أدوات قياسية في `std` لنبقى مستقلين داخل المستوى 6:

| الأداة في `std` | الوظيفة في محاكاة وحماية السباق | ملاحظة حاسمة |
| --- | --- | --- |
| `Arc<T>` و `Arc::clone(&x)` | ملكية مشتركة آمنة بين الخيوط بعدّاد مراجع ذرّي | ينسخ المؤشر فقط لا القيمة الداخلية؛ كل خيط يرى نفس `AtomicU64` |
| `thread::spawn(move \|\| ...)` | يُطلق خيط نظام تشغيل وينقل إليه مقابض `Arc` المنسوخة | `JoinHandle::join()` ينتظر انتهاء الخيط ويعيد نتيجته |
| `Barrier::new(n)` + `bar.wait()` | يُوقف جميع الخيوط الـ `n` ثم يطلقها في اللحظة نفسها | يحاكي وصول طلبات `Single-Packet Attack` في الميكروثانية نفسها |
| `compare_exchange_weak(..., AcqRel, Acquire)` | قراءة-تعديل-كتابة ذرّية داخل حلقة `loop` | `_weak` أسرع على ARM/RISC-V وتتحمل الإخفاق العارض لأنها داخل `loop` |

- **لماذا `Ordering::AcqRel` عند النجاح و`Ordering::Acquire` عند الفشل لا `Ordering::Relaxed`؟** لأن `Relaxed` يضمن ذرّية العدّاد وحده بلا ترتيب زمني (`Happens-Before`) لبقية الذاكرة، فيسمح للمعالج بإعادة ترتيب قراءة بيانات الحساب مع `CAS`؛ بينما ينشر `AcqRel` الحالة الجديدة ويرى `Acquire` آخر تحديث ناجح بأمان.

الآن نختبر دالة الخصم الذرّي تحت هجوم 10 خيوط متزامنة عبر `Barrier`:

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

وبالمثل يمنع مفتاح التكافؤ (`Idempotency Key`) إعادة صرف القسيمة نفسها مرتين عند إعادة إرسال الطلب:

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

## ثغرات منطق الأعمال (`Business Logic Flaws`) ودفاعاتها النوعية في Rust

تنشأ **ثغرات منطق الأعمال (`Business Logic Flaws`)** عندما يلتزم المهاجم بقواعد البروتوكول والمصادقة حرفيًا، لكنه يستغل **ثغرات في قواعد النطاق نفسها** (لا حقن ولا تلف ذاكرة). تتكرر ثلاث عائلات خطيرة في أنظمة التجارة والدفع والـ APIs:

| فئة ثغرة منطق الأعمال | آلية الاستغلال الواقعية | الدفاع المعماري بنظام أنواع Rust |
| --- | --- | --- |
| **تجاوز سير العمل وآلة الحالة (`Workflow / State-Machine Bypass`)** | إرسال `POST /orders/42/ship` مباشرةً قبل الدفع، أو تكرار خطوة الاسترداد على طلب مُلغى | تمثيل كل مرحلة بنوع مستقل (`PendingOrder` → `PaidOrder` → `ShippedOrder`) بحقول خاصة؛ دالة الشحن تقبل `PaidOrder` فقط |
| **اختراق ثوابت التسعير والكمية والعملة (`Pricing, Quantity & Currency`)** | إرسال كمية سالبة (`qty = -5`) لزيادة الرصيد، أو سعر من العميل (`price = 1`)، أو فيضان ضرب `price * qty`، أو خلط `USD` مع `EUR` | قراءة السعر من الكتالوج الخادمي فقط، `NonZeroU32` للكمية، `checked_mul` ضد الفيضان، وفحص تطابق `Currency` الصريح |
| **تكديس القسائم والرصيد (`Coupon & Credit Stacking`)** | تطبيق قسيمة 50% مرتين أو دمج قسيمة حصرية مع خصم آخر للوصول إلى سعر صفري أو سالب | نمذجة الخصم بـ `enum AppliedDiscount` يمنع التكديس ويفرض سقف خصم وحسابًا مشبَعًا (`saturating_sub`) |

### أ. منع تجاوز سير العمل بآلة حالة نوعية (`Typestate Order Workflow`)

بدل تخزين `status: String` قابل للتخطي في مسار كود منسي، تجعل Rust الانتقال غير الشرعي (شحن طلب قبل دفعه) خطأ ترجمة مستحيل الوقوع:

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
let shipped = paid.ship(); // يستحيل استدعاء ship() على PendingOrder!
assert_eq!((shipped.id(), shipped.receipt()), (42, "rcpt_991"));
println!("Typed order state machine verified: order #{}", shipped.id());
// Typed order state machine verified: order #42
```

### ب. فرض ثوابت التسعير والكمية والعملة (`NonZeroU32` + `checked_mul` + `Currency`)

لا تثق أبدًا بالسعر القادم من المتصفح، وارفض الكمية الصفرية بـ `NonZeroU32`، وامنع فيضان الحساب بـ `checked_mul`، واطابق العملة قبل الدمج:

```rust
use std::num::NonZeroU32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Currency { Usd, Eur }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Money { cents: u64, currency: Currency }

fn quote_line_item(unit_price: Money, qty: NonZeroU32, expected: Currency) -> Result<Money, &'static str> {
    if unit_price.currency != expected { return Err("currency mismatch rejected"); }
    let cents = unit_price.cents.checked_mul(u64::from(qty.get())).ok_or("price overflow")?;
    Ok(Money { cents, currency: expected })
}

let item = Money { cents: 1_500, currency: Currency::Usd };
let qty = NonZeroU32::new(3).unwrap();
assert_eq!(quote_line_item(item, qty, Currency::Usd), Ok(Money { cents: 4_500, currency: Currency::Usd }));
assert!(quote_line_item(item, qty, Currency::Eur).is_err());
assert!(quote_line_item(Money { cents: u64::MAX, currency: Currency::Usd }, qty, Currency::Usd).is_err());
println!("Pricing, NonZeroU32 & currency invariants verified");
// Pricing, NonZeroU32 & currency invariants verified
```

### ج. منع تكديس القسائم والرصيد (`Coupon & Credit Stacking`)

عند تطبيق الخصومات، يضمن حقل `discount: Option<AppliedDiscount>` وجود قسيمة حصرية واحدة كحد أقصى، وتستخدم `payable()` الضرب المفحوص **`checked_mul`** بدل `*` غير المفحوص لمنع أي فيضان عددي مع `saturating_sub` لمنع انخفاض الفاتورة تحت الصفر:

```rust
#[derive(Clone, Copy)]
enum AppliedDiscount { ExclusivePercent(u8), LoyaltyCents(u64) }
struct Checkout { subtotal_cents: u64, discount: Option<AppliedDiscount> }

impl Checkout {
    fn apply(&mut self, d: AppliedDiscount) -> Result<(), &'static str> {
        if self.discount.is_some() { return Err("coupon stacking forbidden"); }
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
                let off = self.subtotal_cents.checked_mul(u64::from(p)).ok_or("discount overflow")? / 100;
                Ok(self.subtotal_cents - off)
            }
            Some(AppliedDiscount::LoyaltyCents(off)) => Ok(self.subtotal_cents.saturating_sub(off)),
        }
    }
}

let mut cart = Checkout { subtotal_cents: 10_000, discount: None };
assert!(cart.apply(AppliedDiscount::ExclusivePercent(20)).is_ok() && cart.apply(AppliedDiscount::LoyaltyCents(500)).is_err());
assert_eq!(cart.payable(), Ok(8_000));
let huge = Checkout { subtotal_cents: u64::MAX, discount: Some(AppliedDiscount::ExclusivePercent(20)) };
assert!(huge.payable().is_err());
println!("Anti-stacking discount policy verified: payable={}", cart.payable().unwrap());
// Anti-stacking discount policy verified: payable=8000
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح `Web Cache Deception` حتى مع مصادقة صحيحة؟** لأن الـ CDN يقرر قابلية التخزين بناءً على امتداد المسار (`.css`/`.js`) بينما يتجاهل الخادم اللاحقة ويعيد ردًا خاصًا؛ فرض `Cache-Control: no-store, private` على كل مسار مصادَق عليه ورفض اللواحق الوهمية يغلق التفاوت بين الطبقتين.
- **أين يتوقف `AtomicU64` المحلي في Rust ضد `Race Conditions`؟** الذرّية في الذاكرة تحمي نسخة واحدة فقط من الخادم؛ في النشر الأفقي (عدة حاويات خلف Load Balancer) يجب أن يكون قفل السباق في **قاعدة البيانات** (`UPDATE ... WHERE balance >= $1` أو `FOR UPDATE` + عمود `UNIQUE(tenant_id, idempotency_key)`).

## خطأ شائع

> **الخطأ:** السماح للـ CDN بتخزين ردود تحمل `Set-Cookie`، أو الاعتماد على مخزن `Idempotency` في الذاكرة بـ `FIFO` قصير العمر مع نشر متعدد النسخ، أو قبول `price`/`status` من جسم طلب العميل.
> **التصحيح:** افرض `Cache-Control: no-store, private` على الردود الخاصة، واربط مفاتيح التكافؤ بقيد `DB UNIQUE` بـ `TTL` أطول من نافذة الإعادة، واحسب السعر والتحقق من المرحلة دائمًا من حالة الخادم الموثوقة.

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

- طبّع مفتاح الكاش بقائمة سماح وارفض الترويسات غير المفهرَسة و`Fat GET` و`Parameter Cloaking` (`;`) وافرض **`Cache-Control: no-store, private`** بتحليل واعٍ بالاقتباسات ضد **Cache Poisoning/Deception**.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية في قاعدة البيانات (`UPDATE ... WHERE balance >= $1`) ومفاتيح `Idempotency` المربوطة بقيد `UNIQUE`.
- سدّ **ثغرات منطق الأعمال (`Business Logic Flaws`)** بتحويل مراحل الطلب والكمية والعملة والقسائم إلى ثوابت نوعية (`Typestate` و`NonZeroU32` و`checked_mul` و`AppliedDiscount`) لا يمكن تجاوزها من العميل.

**المصادر:** [PortSwigger Web Cache Poisoning & Deception Labs](https://portswigger.net/web-security/web-cache-poisoning)، [PortSwigger Race Conditions & Single-Packet Attack](https://portswigger.net/web-security/race-conditions)، [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)، [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Open Redirect`, `Webhooks` & `GraphQL`)](05c-routing-webhooks-and-graphql-security.md) | **الدليل:** [دليل المستوى](./README.md)
