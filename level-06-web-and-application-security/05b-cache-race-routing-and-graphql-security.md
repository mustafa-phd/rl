# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتوجيه وأمن `GraphQL` (`Cache`, `Race`, `Redirect`, `Webhooks` & `GraphQL`)

حتى بعد تحصين طبقة النقل ضد `SSRF` وتهريب `HTTP`، تستغل هجمات التطبيقات المتقدمة **تفاوت التفسير بين الـ CDN والخادم (`Cache Poisoning/Deception`)**، و**نوافذ التزامن بالميكروثانية (`Single-Packet Race Conditions`)**، و**تطبيع الروابط والتوقيعات (`Open Redirect`, `Host Header`, `HPP/SSPP`, `Webhooks`)**، و**تضخيم استعلامات `GraphQL` وتفويض حقولها**.

**خريطة الدرس:** نبدأ بحارس تطبيع مفتاح الكاش (`canonical_cache_key`) لصدّ **`Web Cache Poisoning & Deception`** وتدافع الكاش، ثم نعالج **شروط السباق (`TOCTOU`، `Limit Overrun`، `Single-Packet Attack`)** عبر `Idempotency` و`AtomicU64` CAS، ثم نفصّل **`Host Header Injection` و`Open Redirect` (`/%5cevil.com`) و`CSPT` و`HPP/SSPP` وأمن `Webhooks`**، ونختم بسطح الهجوم المتقدم لـ **`GraphQL`** (قنابل المقاطع الماسية، التكلفة الضربية، وتفويض كل محلّل) مع ربط مباشر بمرجع البناء والتحصين في [الدرس 5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md).

> **تطبيق ومختبر عملي مرافق:** راجع التنفيذ المرجعي لتطبيع الكاش و`Open Redirect` (`/%5cevil.com`) وأمن `GraphQL` (المقاطع الدائرية وتفويض الحقول) و`AtomicQuotaGuard` في [`src/protocol.rs`](../examples/level-06-web-security/src/protocol.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق التمارين 2–4 (`validate_safe_redirect`، `check_graphql_budget`، و`IdempotentReservationGuard`) في [`src/protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs) ضمن `ex-06-web-security` عبر:
> `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`

## مثال عملي: حارس مفتاح الكاش وتطبيع المسار والاستعلام (`Web Cache Poisoning & Deception`)

يخزّن الـ CDN الاستجابة بمفتاح كاش (`Cache Key`) يشمل عادةً `Host + Path` فقط، متجاهلًا مدخلات تؤثر في الاستجابة (**Unkeyed Inputs**):
1. **الترويسات غير المفهرَسة (`Unkeyed Headers`):** إرسال `X-Forwarded-Host: evil.com` أو `X-Original-URL: /admin` أو `X-Forwarded-Scheme: http`؛ إذا عكس التطبيق `X-Forwarded-Host` داخل `<script src="https://evil.com/app.js">` تُخزَّن الصفحة المسمومة لكل الزوار.
2. **`Fat GET`:** إرسال طلب `GET /api/data` يحمل جسمًا (`body: "callback=evil"`)؛ الـ CDN يتجاهل جسم `GET` في مفتاح الكاش بينما يقرأه التطبيق ويعكسه!
3. **`Parameter Cloaking`:** إرسال `/js/app?utm_content=1;callback=evil`؛ الـ CDN يفصل المعاملات بـ `&` فقط فيستبعد `utm_content` بالكامل، بينما يفصل الخادم الخلفي بـ `;` وينفّذ `callback=evil`!
4. **`Web Cache Deception` (خداع الكاش):** يرسل المهاجم للضحية رابطًا مثل `https://app.example.com/account/settings/nonexistent.css` (أو `/account/settings;v=1.js`). الخادم يعالج `/account/settings` ويرجع بيانات الضحية، بينما يرى الـ CDN الامتداد `.css` فيُخزّن الرد الخاص في الكاش العام!
5. **تدافع الكاش (`Cache Stampede` / Thundering Herd) ومخاطر تخزين `Set-Cookie`:**
   - **`Cache Stampede`:** عند انتهاء صلاحية مفتاح كاش ساخن، تضرب آلاف الطلبات المتزامنة قاعدة البيانات دفعة واحدة (`Self-Inflicted DoS`). **الدفاع:** دمج الطلبات المتماثلة (**`Singleflight` / Request Coalescing**) بحيث تحسب مهمة واحدة النتيجة وتنتظرها البقية، مع **عشوائية مهلة الصلاحية (`Jittered TTL`)** وتحديث خلفي (**`Stale-While-Revalidate`**).
   - **مخاطر تخزين `Set-Cookie` و`Authorization` و`Cookie`:** إذا خزّن CDN استجابةً تحوي **`Set-Cookie: session=...`** فسيحصل **كل زائر تالٍ** على جلسة الضحية (**استيلاء فوري على الحساب!**). وبالمثل، تخزين ردود تعتمد على `Authorization` أو `Cookie` دون `Cache-Control: private, no-store` يسرّب بيانات المستخدمين عبر الكاش المشترك؛ جرّد `Set-Cookie` دائمًا من المسارات القابلة للتخزين المؤقت وافرض **`Cache-Control: no-store, private`** وترويسة **`Vary`** لكل ترويسة مؤثرة.

### الجزء 1: فك الترميز الصارم وحارس مسار وترويسات الكاش (`Fat GET` و`Unkeyed Headers` و`Cache Deception`)

```rust
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> Result<(String, bool), &'static str> {
    let bytes = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(bytes.len()), false, 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1).ok_or("malformed %")?).ok_or("malformed %")?;
            let lo = hex_nibble(*bytes.get(i + 2).ok_or("malformed %")?).ok_or("malformed %")?;
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok((String::from_utf8(out).map_err(|_| "invalid utf-8")?, changed))
}

fn validate_cache_request_path(
    method: &str,
    path: &str,
    body_len: usize,
    headers: &[(&str, &str)],
) -> Result<String, &'static str> {
    let method_upper = method.to_ascii_uppercase();
    if method_upper != "GET" && method_upper != "HEAD" {
        return Err("non-cacheable HTTP method rejected");
    }
    if body_len > 0 {
        return Err("Fat GET/HEAD rejected");
    }
    for &(h, _) in headers {
        if matches!(
            h.to_ascii_lowercase().as_str(),
            "forwarded" | "x-forwarded-host" | "x-forwarded-proto" | "x-forwarded-port"
                | "x-original-url" | "x-rewrite-url" | "x-forwarded-scheme"
                | "x-host" | "x-http-method-override" | "x-method-override"
        ) {
            return Err("unkeyed poison header rejected");
        }
    }
    let bad_path = |p: &str| {
        !p.starts_with('/')
            || p.contains(['\\', '#', '?', ';'])
            || p.contains("//")
            || p.bytes().any(|b| b < 0x20 || b == 0x7f)
            || p.split('/').map(|s| s.split(';').next().unwrap_or("")).any(|s| s == "." || s == "..")
    };
    if bad_path(path) || path.to_ascii_lowercase().contains("%2f") {
        return Err("unsafe or encoded-slash cache path rejected");
    }
    let (decoded, changed) = percent_decode_once(path)?;
    if (changed && percent_decode_once(&decoded)?.1) || bad_path(&decoded) {
        return Err("multi-layer or unsafe decoded cache path rejected");
    }
    let lower = decoded.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    if (lower.starts_with("/account") || trimmed == "/account")
        && (lower.contains(';') || trimmed.ends_with(".css") || trimmed.ends_with(".js"))
    {
        return Err("Web Cache Deception path confusion rejected");
    }
    Ok(format!("{method_upper} {decoded}"))
}

fn main() {
    assert!(validate_cache_request_path("POST", "/docs", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/docs", 16, &[]).is_err());
    assert!(validate_cache_request_path("get", "/docs", 16, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/docs", 0, &[("X-Forwarded-Host", "evil.com")]).is_err());
    assert!(validate_cache_request_path("GET", "/static/..;/account/settings/x.css", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account/settings/nonexistent.css", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account/settings/x.css%20", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account/settings%3bv=1.js", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/%61ccount/settings/x.css", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/files/a%2Fb", 0, &[]).is_err());
    assert_eq!(validate_cache_request_path("GET", "/docs", 0, &[]), Ok("GET /docs".into()));
    assert_eq!(validate_cache_request_path("HEAD", "/docs", 0, &[]), Ok("HEAD /docs".into()));
    println!("Cache path & poison-header guard verified");
}
```

### الجزء 2: تطبيع معاملات الاستعلام (`Parameter Cloaking` و`HPP` وإعادة الترميز القياسي)

بعد قبول المسار، نُطبّع معاملات الاستعلام بقائمة سماح (`allowed_params`) ونرفض `;` (صدّ `Parameter Cloaking`) وتكرار المفاتيح (`HPP`) والترميز متعدد الطبقات، ثم نعيد ترميز كل مفتاح وقيمة لمنع تصادم `lang=ar%26page%3d2` مع `lang=ar&page=2`:

```rust
use std::collections::BTreeMap;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> Result<(String, bool), &'static str> {
    let bytes = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(bytes.len()), false, 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1).ok_or("malformed %")?).ok_or("malformed %")?;
            let lo = hex_nibble(*bytes.get(i + 2).ok_or("malformed %")?).ok_or("malformed %")?;
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok((String::from_utf8(out).map_err(|_| "invalid utf-8")?, changed))
}

fn percent_encode_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.extend(['%', HEX[(b >> 4) as usize] as char, HEX[(b & 0x0f) as usize] as char]);
        }
    }
    out
}

fn canonicalize_query(path: &str, query: Option<&str>, allowed: &[&str]) -> Result<String, &'static str> {
    let mut kept = BTreeMap::new();
    if let Some(q) = query {
        if q.contains([';', '#']) || q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("Parameter Cloaking ';' or control byte rejected");
        }
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let (k, kc) = percent_decode_once(raw_k)?;
            let (v, vc) = percent_decode_once(raw_v)?;
            if (kc && percent_decode_once(&k)?.1) || (vc && percent_decode_once(&v)?.1) {
                return Err("multi-layer query encoding rejected");
            }
            if k.contains([';', '#']) || v.contains([';', '#'])
                || k.bytes().any(|b| b < 0x20 || b == 0x7f)
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err("encoded Parameter Cloaking rejected");
            }
            if allowed.contains(&k.as_str()) && kept.insert(k, v).is_some() {
                return Err("duplicate allowed query parameter (HPP) rejected");
            }
        }
    }
    let qs: Vec<String> = kept
        .into_iter()
        .map(|(k, v)| format!("{}={}", percent_encode_component(&k), percent_encode_component(&v)))
        .collect();
    Ok(if qs.is_empty() { path.into() } else { format!("{path}?{}", qs.join("&")) })
}

fn main() {
    assert_eq!(canonicalize_query("/docs", Some("utm=1&lang=ar"), &["lang"]), Ok("/docs?lang=ar".into()));
    assert!(canonicalize_query("/docs", Some("utm=1;cb=evil"), &["cb"]).is_err());
    assert!(canonicalize_query("/docs", Some("lang=ar&lang=en"), &["lang"]).is_err());
    let encoded_delim = canonicalize_query("/docs", Some("lang=ar%26page%3d2"), &["lang", "page"]).unwrap();
    let separate_params = canonicalize_query("/docs", Some("lang=ar&page=2"), &["lang", "page"]).unwrap();
    assert_eq!(encoded_delim, "/docs?lang=ar%26page%3D2");
    assert_ne!(encoded_delim, separate_params);
    println!("Cache query canonicalizer verified");
}
```

### خطأ قريب (Near-Miss): كاش `Set-Cookie` أو تجاهل التحقق من `Cache-Control: private`

```rust
// ❌ [runtime] السماح للـ CDN بتخزين استجابة مصادَق عليها تحمل Set-Cookie يُسرّب الجلسة لكل الزوار!
fn may_store_in_shared_cdn(has_set_cookie: bool, is_authenticated: bool) -> bool {
    let _ = (has_set_cookie, is_authenticated);
    true // خطأ فادح: يخزّن استجابة خاصة في الكاش المشترك!
}

fn main() {
    assert!(
        !may_store_in_shared_cdn(true, true),
        "Shared CDN stored authenticated Set-Cookie response!"
    );
}
```

**لماذا يفشل؟** أي استجابة مصادَق عليها أو تحمل `Set-Cookie` يجب أن تُوسم بـ `Cache-Control: no-store, private` وتُستثنى كليًا من الكاش المشترك؛ وإلا تحوّل الـ CDN إلى أداة توزيع جماعي لجلسات الضحايا.

---

## تشريح شروط السباق، التوجيه، الـ `Webhooks`، وأمن `GraphQL`

### 1. شروط السباق (`Race Conditions`: `TOCTOU`, `Limit Overrun`, `Single-Packet Attack` & `Idempotency`)

- **نموذج الفشل (`TOCTOU` + `Single-Packet Attack`):** قراءة الرصيد (`SELECT balance`)، ثم التحقق في التطبيق (`if balance >= 30`)، ثم الخصم (`UPDATE balance = balance - 30`). في هجوم **الحزمة الواحدة (`Single-Packet Attack` فوق HTTP/2)** يجمع المهاجم 20 طلبًا داخل **حزمة TCP واحدة** بإرسال البايت الأخير من كل تيار معًا، فيلغي تباين زمن الشبكة (`Jitter`) وتدخل الطلبات كلها نافذة الفحص في الميكروثانية نفسها!
- **الدفاع المعماري في Rust + قاعدة البيانات:**
  1. **التحديث الذرّي بـ CAS (`AtomicU64::compare_exchange_weak`)** في الذاكرة المحلية، أو **`UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`** في قاعدة البيانات (عملية ذرّية واحدة بلا نافذة TOCTOU).
  2. **مفاتيح التكافؤ (`Idempotency Keys`) وحدود الإخلاء بالذاكرة (`IdempotentReservationGuard`):** عمود `UNIQUE(tenant_id, idempotency_key)` يمنع الخصم المزدوج عند إعادة المحاولة أو الإرسال المتوازي. **تنبيه معماري حاسم:** حارس الذاكرة المحدود بإخلاء **`FIFO`** (مثل `IdempotentReservationGuard` في المختبر) مناسب للتوضيح المحلي فقط؛ إذ لو تسبّبت ذروة مرور في إخلاء مفتاح قبل انتهاء نافذة إعادة المحاولة (`Retry Window`) فستنجح إعادة الإرسال في خصم الرصيد مرتين! في الإنتاج اربط التكافؤ بقيد **`DB UNIQUE`** (أو `Redis SET NX EX`) بـ **`TTL` أطول صراحةً من نافذة إعادة المحاولة** (مثل 24–72 ساعة).
  3. **تفكيك صياغة `compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)`:** تقارن القيمة الذرّية الحالية بـ `current` وتستبدلها بـ `next` في تعليمة عتاد واحدة (مثل `LOCK CMPXCHG` على x86)؛ إن سبقها خيط آخر تعيد `Err(observed)` فتعيد الحلقة الفحص على القيمة الجديدة دون أي تجاوز للحد!

```rust
use std::collections::HashSet;
use std::sync::{atomic::{AtomicU64, Ordering}, Arc, Barrier};
use std::thread;

fn try_atomic_debit(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
    let mut cur = balance.load(Ordering::Acquire);
    loop {
        let next = cur.checked_sub(amount).ok_or("limit overrun")?;
        match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(next),
            Err(observed) => cur = observed,
        }
    }
}

struct CouponLedger {
    used_keys: HashSet<String>,
    remaining: u32,
}

impl CouponLedger {
    fn redeem(&mut self, idempotency_key: &str) -> Result<u32, &'static str> {
        if !self.used_keys.insert(idempotency_key.to_string()) {
            return Err("duplicate request (idempotent replay blocked)");
        }
        if self.remaining == 0 {
            return Err("coupon exhausted");
        }
        self.remaining -= 1;
        Ok(self.remaining)
    }
}

fn main() {
    let threads = 10;
    let balance = Arc::new(AtomicU64::new(100));
    let barrier = Arc::new(Barrier::new(threads)); // محاكاة Single-Packet Attack متزامن
    let handles: Vec<_> = (0..threads).map(|_| {
        let (bal, bar) = (Arc::clone(&balance), Arc::clone(&barrier));
        thread::spawn(move || { bar.wait(); try_atomic_debit(&bal, 30).is_ok() })
    }).collect();
    let winners = handles.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count();
    assert_eq!(winners, 3); // 3 * 30 = 90 <= 100 فقط، ولا تجاوز أبدًا!
    assert_eq!(balance.load(Ordering::Acquire), 10);

    let mut ledger = CouponLedger { used_keys: HashSet::new(), remaining: 1 };
    assert_eq!(ledger.redeem("req-uuid-1"), Ok(0));
    assert!(ledger.redeem("req-uuid-1").is_err());
    println!("Barrier CAS burst & idempotency verified: winners={winners}, remaining=10");
}
```

### 2. حقن ترويسة `Host` وإعادة التوجيه المفتوحة (`Open Redirect`) و`HPP`/`SSPP` وأمن `Webhooks`

- **`Host Header Injection` (تسميم رابط إعادة تعيين كلمة المرور):** إذا بنى الخادم رابط الاستعادة من `req.host()` أو `X-Forwarded-Host`، يرسل المهاجم `Host: evil.com` فيصل للضحية بريد رسمي يوجّهه نحو `evil.com`! **الدفاع:** بناء جميع الروابط المطلقة من ثابت إعدادات الخادم **`CANONICAL_BASE_URL`** فقط.
- **`Open Redirect` وتجاوز الشرطة المائلة العكسية المشفّرة (`/%5cevil.com`) وقائمة المنافذ (`Port Allowlist`):**
  - وفق **معيار WHATWG URL Standard**، تُطبّع المتصفحات الشرطة المائلة العكسية `\` إلى `/` داخل مخططات الويب الخاصة (`http`, `https`, `ws`, `wss`). لذلك يُفسَّر `/\evil.com` مباشرةً كـ `//evil.com` (رابط نسبي للبروتوكول يتّجه إلى `https://evil.com`)!
  - **أين يفشل الفحص السطحي `!next.contains('\\')`؟** إذا أرسل المهاجم **`/%5cevil.com`** أو **`/%5Cevil.com`** أو **`/%2f%2fevil.com`** أو الترميز المزدوج **`/%255cevil.com`**، ثم فكّ وكيل عكسي أو إطار عمل الترميز قبل إصدار ترويسة `Location`، ينقلب الرابط إلى `/\evil.com` ثم `//evil.com`!
  - **الدفاع:** للروابط النسبية: فكّ الترميز النسبي `%XX` بشكل تكراري محدود (حتى 4 جولات مع رفض أي `%` مشوّه) ورفض أي طبقة تحوي `\` أو تبدأ بـ `//` أو تحوي أحرف تحكم أو مسافات Unicode (`char::is_control()` / `char::is_whitespace()`, مثل `/%c2%85/evil.com`) أو مسافة مباشرةً بعد `/`. وللروابط المطلقة المسموحة في **`validate_safe_redirect`**: افرض قائمة بيضاء للمخطط (`https` فقط) والمضيف **والمنفذ أيضًا (`port == 443` افتراضيًا)** حتى لا يُعاد التوجيه إلى خدمة جانبية غير مقصودة على نفس المضيف (مثل `:8443` أو `:8080`).
- **اجتياز المسار من جانب العميل (`Client-Side Path Traversal — CSPT`):** عندما تبني واجهة JS طلبًا مصادَقًا بدمج معامل رابط دون ترميز (`fetch("/api/users/" + id + "/profile")`)، يمرّر المهاجم `id = "../admin/revoke?x="` فيطبّع المتصفح `..` ويرسل طلبًا مصادَقًا إلى `/api/admin/revoke` بنفس الأصل! **الدفاع:** ترميز كل معامل بـ `encodeURIComponent(id)` في العميل + التحقق الصارم من صيغة المعرّف (`UUID`/`u64`) في خادم Rust.
- **تلوّث معاملات `HTTP` (`HPP`) وتلوّث المعاملات من جانب الخادم (`SSPP`):**
  - **`HPP`:** إرسال `?id=1&id=2` فيفحص WAF القيمة الأولى (`1`) بينما يقرأ الخادم الخلفي القيمة الثانية (`2`) أو يدمجهما؛ الحل في Rust هو رفض تكرار المفاتيح الحساسة (كما في `canonicalize_query` أعلاه).
  - **`SSPP`:** عندما يدمج الخادم مدخل المستخدم نصيًا داخل طلب HTTP داخلي (`http://internal/users?name={user}&role=user`)، يرسل المهاجم `alice%26role=admin%23` فيقرأ الخادم الداخلي `role=admin` ويقطع بقية الاستعلام! **الدفاع:** ابنِ الاستعلامات الداخلية دائمًا عبر مرمِّز مهيكل (`reqwest::RequestBuilder::query(&[("name", user)])` أو `url::form_urlencoded`)، لا `format!` أبدًا.
- **أمن الـ `Webhooks` (توقيع `HMAC` على الجسم الخام + نافذة الطابع الزمني + منع إعادة التشغيل `Nonce`):**
  - **خطأ قاتل:** فك تسلسل JSON ثم إعادة تسلسله قبل حساب `HMAC` (تغيير المسافات أو ترتيب المفاتيح يكسر التوقيع أو يفتح ثغرات تفاوت محلّلات!).
  - **المعيار الصحيح:** احسب `HMAC-SHA256` على **البايتات الخام للطلب (`axum::body::Bytes`)** مسبوقةً بالطابع الزمني (`{timestamp}.{raw_body}`)، تحقّق من **حداثة الطابع الزمني** (`|now - ts| <= 300s`)، خزّن **`event_id`/`nonce`** في مخزن بـ `TTL > 300s` لرفض إعادة التشغيل داخل النافذة نفسها، وقارن التوقيع بزمن ثابت (`subtle::ConstantTimeEq`).

```rust
use std::collections::HashSet;

// تحذير: دالة `FNV-1a` هنا تعليمية فقط بصفر تبعيات خارجية — في الإنتاج يجب استخدام
// `HMAC-SHA256` الحقيقي عبر حزمتَي `hmac` و`sha2` (لا دالة تجزئة غير تشفيرية أبدًا).
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let ts_bytes = timestamp.to_be_bytes();
    let len_bytes = (raw_body.len() as u64).to_be_bytes();
    let mut acc: u64 = 0xcbf29ce484222325;
    for part in [secret, &ts_bytes, &len_bytes, raw_body] {
        for &b in part {
            acc ^= b as u64;
            acc = acc.wrapping_mul(0x100000001b3);
        }
    }
    acc
}

fn verify_webhook(
    secret: &[u8],
    now_unix: i64,
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
    provided_sig_hex: &str,
    seen_nonces: &mut HashSet<String>,
) -> Result<(), &'static str> {
    if now_unix.abs_diff(timestamp) > 300 {
        return Err("webhook timestamp outside 5m freshness window");
    }
    let expected = format!("{:016x}", webhook_mac(secret, timestamp, raw_body));
    // تحذير: مقارنة يدوية تعليمية فقط — في الإنتاج استخدم `subtle::ConstantTimeEq`
    // لأن المحسِّن (LLVM) قد يحوّل حلقة XOR/OR اليدوية إلى تفرّع مبكر عبر الأهداف.
    let ct_match = expected.len() == provided_sig_hex.len()
        && expected
            .bytes()
            .zip(provided_sig_hex.bytes())
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            == 0;
    if !ct_match {
        return Err("invalid webhook HMAC over raw body");
    }
    if !seen_nonces.insert(nonce.to_string()) {
        return Err("webhook nonce replay rejected");
    }
    Ok(())
}

fn main() {
    let secret = b"whsec_prod_key";
    let body = br#"{"event":"invoice.paid","amount":500}"#;
    let ts = 1_760_000_000i64;
    let sig = format!("{:016x}", webhook_mac(secret, ts, body));
    let mut seen = HashSet::new();
    assert!(verify_webhook(secret, ts + 20, ts, "evt_1", body, &sig, &mut seen).is_ok());
    assert!(verify_webhook(secret, ts + 25, ts, "evt_1", body, &sig, &mut seen).is_err());
    assert!(verify_webhook(secret, ts + 400, ts, "evt_2", body, &sig, &mut seen).is_err());
    let extreme_ts = ts.wrapping_sub(i64::MIN);
    let extreme_sig = format!("{:016x}", webhook_mac(secret, extreme_ts, body));
    assert!(verify_webhook(secret, ts, extreme_ts, "evt_3", body, &extreme_sig, &mut seen).is_err());
    println!("Webhook raw-body HMAC + timestamp + nonce replay guard verified");
}
```

### 3. أمن **`GraphQL`** الهجومي (التضخيم، المقاطع الدائرية والماسية، الاستكشاف، وتفويض كل محلّل)

> **المرجع التأسيسي القياسي (رابط متبادل):** يغطي [الدرس 5.1ج: `GraphQL` في Rust وتحصينه الإنتاجي](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) بناء `async-graphql` و`DataLoader` ومصفوفة التحصين القياسية (بما فيها [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs))؛ ويبني هذا القسم عليها من زاوية الاستغلال الهجومي وكبح التضخيم الأسي وتفويض المحلّلات في [`examples/level-06-web-security/src/protocol.rs`](../examples/level-06-web-security/src/protocol.rs).

| هجوم `GraphQL` | حمولة الهجوم وآلية الاستغلال | الدفاع المعماري في Rust (`async-graphql` + حارس AST) |
| --- | --- | --- |
| **`Introspection` وتلميحات الحقول (`Field Suggestions`)** | استعلام `__schema` يكشف المخطط؛ وحتى بعد تعطيله، إرسال حقل محرّف (`salry`) يُرجع `Did you mean "salary"?` فيُعيد بناء المخطط! | تعطيل Introspection (`.disable_introspection()`) **وحجب** تلميحات `Did you mean ...` في رسائل خطأ الإنتاج |
| **`Batching` و`Aliasing` (تجاوز Rate Limit)** | مصفوفة JSON من 500 عملية أو 500 اسم مستعار (`a1: verifyOtp(...) a2: verifyOtp(...)`) في طلب HTTP واحد لتخمين `OTP` | فرض `max_batch_size` صارم + `max_aliases` + تطبيق Rate Limiting على مستوى **المحلّلات (`Resolvers`)** لا طلبات HTTP |
| **التداخل العميق والمقاطع الدائرية والماسية ومضاعفات الترقيم** | مقاطع دائرية `fragment A on User { ...B }`، أو **قنبلة مقاطع ماسية لا دائرية (`Acyclic Fragment Bomb`)** تتضاعف إلى $2^{21}-1$ عقدة، أو قنبلة ترقيم بعمق 3 (`users(first: 10000) { posts(first: 10000) { id } }`) | فرض حدود العمق والتكلفة و**سقف العقد الموسَّعة (`max_expanded_nodes`)** بتخزين مؤقت (`memoization`) بزمن خطي $O(V+E)$ مع كشف الدورات + **حساب التكلفة الضربية (`parent_multiplier * list_arg`)** في `validate_graphql_document` |
| **غياب التفويض على مستوى الحقل (`Field-Level Authz`)** | السماح للمستخدم بقراءة `user(id: 5) { name }` فينسى المطور حماية حقل `salary` أو `adminNotes` داخل نفس النوع `User` | تفويض صريح داخل **كل محلّل حقل (`Per-Resolver Guard`)** بمبدأ `Fail-Closed` (لا يكفي تفويض الاستعلام الجذري فقط!) |

```rust
use std::collections::{HashMap, HashSet};

fn validate_fragment_graph<'a>(
    root: &'a str,
    graph: &HashMap<&'a str, Vec<&'a str>>,
    max_expanded_nodes: usize,
) -> Result<usize, &'static str> {
    enum Frame<'a> {
        Enter(&'a str),
        Exit(&'a str),
    }

    let (mut visiting, mut memo) = (HashSet::<&'a str>::new(), HashMap::<&'a str, usize>::new());
    let mut stack = vec![Frame::Enter(root)];

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(node) => {
                if memo.contains_key(node) {
                    continue;
                }
                if !visiting.insert(node) {
                    return Err("GraphQL cyclic fragment detected");
                }
                stack.push(Frame::Exit(node));
                if let Some(children) = graph.get(node) {
                    for &child in children.iter().rev() {
                        if !memo.contains_key(child) {
                            stack.push(Frame::Enter(child));
                        }
                    }
                }
            }
            Frame::Exit(node) => {
                visiting.remove(node);
                let mut expanded = 1usize;
                if let Some(children) = graph.get(node) {
                    for &child in children {
                        if let Some(&child_count) = memo.get(child) {
                            expanded = expanded.saturating_add(child_count);
                            if expanded > max_expanded_nodes {
                                return Err("GraphQL acyclic fragment bomb exceeded max_expanded_nodes");
                            }
                        }
                    }
                }
                if expanded > max_expanded_nodes {
                    return Err("GraphQL acyclic fragment bomb exceeded max_expanded_nodes");
                }
                memo.insert(node, expanded);
            }
        }
    }
    Ok(*memo.get(root).unwrap_or(&0))
}

fn authorize_field(type_name: &str, field: &str, is_admin: bool, is_owner: bool) -> Result<(), &'static str> {
    match (type_name, field) {
        ("User", "name") => Ok(()),
        ("User", "salary") if is_owner || is_admin => Ok(()),
        ("Admin", "auditLogs") if is_admin => Ok(()),
        _ => Err("GraphQL field authorization denied (fail-closed)"),
    }
}

fn graphql_multiplicative_cost(list_limits: &[u64], max_cost: u64) -> Result<u64, &'static str> {
    let (mut total, mut mult) = (0u64, 1u64);
    for &limit in list_limits {
        mult = mult.saturating_mul(limit.max(1));
        total = total.saturating_add(mult);
        if total > max_cost {
            return Err("GraphQL multiplicative pagination cost exceeded");
        }
    }
    Ok(total)
}

fn main() {
    let cyclic = HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]);
    assert!(validate_fragment_graph("A", &cyclic, 64).is_err());

    let small_diamond = HashMap::from([
        ("Root", vec!["L", "R"]), ("L", vec!["Leaf"]), ("R", vec!["Leaf"]), ("Leaf", vec![]),
    ]);
    assert_eq!(validate_fragment_graph("Root", &small_diamond, 64), Ok(5));

    let diamond_bomb = HashMap::from([
        ("F0", vec!["F1", "F1"]), ("F1", vec!["F2", "F2"]), ("F2", vec!["F3", "F3"]),
        ("F3", vec!["F4", "F4"]), ("F4", vec!["F5", "F5"]), ("F5", vec!["F6", "F6"]),
        ("F6", vec!["F7", "F7"]), ("F7", vec!["F8", "F8"]), ("F8", vec!["F9", "F9"]),
        ("F9", vec!["F10", "F10"]), ("F10", vec!["F11", "F11"]), ("F11", vec![]),
    ]);
    assert!(validate_fragment_graph("F0", &diamond_bomb, 128).is_err());

    // سلسلة خطية عميقة (20,000 مقطع) داخل خيط بمكدس 512 KiB لإثبات انعدام الاستدعاء العودي (O(1) stack)
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            const CHAIN_LEN: usize = 20_000;
            let names: Vec<String> = (0..CHAIN_LEN).map(|i| format!("C{i}")).collect();
            let mut deep_chain: HashMap<&str, Vec<&str>> = HashMap::with_capacity(CHAIN_LEN);
            for i in 0..CHAIN_LEN {
                let next = if i + 1 < CHAIN_LEN { vec![names[i + 1].as_str()] } else { vec![] };
                deep_chain.insert(names[i].as_str(), next);
            }
            assert_eq!(validate_fragment_graph("C0", &deep_chain, CHAIN_LEN), Ok(CHAIN_LEN));
            assert!(validate_fragment_graph("C0", &deep_chain, 1_000).is_err());
        })
        .unwrap()
        .join()
        .unwrap();

    assert!(authorize_field("User", "name", false, false).is_ok());
    assert!(authorize_field("User", "salary", false, true).is_ok());
    assert!(authorize_field("User", "salary", false, false).is_err());
    assert!(graphql_multiplicative_cost(&[20, 10], 10_000).is_ok());
    assert!(graphql_multiplicative_cost(&[10_000, 10_000], 10_000).is_err());
    println!("GraphQL fragment-bomb guard, multiplicative cost & per-resolver field authz verified");
}
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي فحص `!next.contains('\\')` وحده ضد `Open Redirect`؟** لأن معيار WHATWG URL يحوّل `\` إلى `/` في المتصفح، فإذا مرّ `/%5cevil.com` أو `/%255cevil.com` عبر طبقة تفك الترميز لاحقًا يتحوّل إلى `/\evil.com` ثم `//evil.com`. فك الترميز التكراري الصارم قبل القرار يُغلق هذا التفاوت بين الطبقات.
- **أين يتوقف `AtomicU64` / `Mutex` المحلي في Rust ضد `Race Conditions`؟** الذرّية في الذاكرة تحمي نسخة واحدة فقط من الخادم؛ في النشر الأفقي (عدة حاويات خلف Load Balancer) لا تتشارك الحاويات نفس الذاكرة، ولذلك يجب أن يكون قفل السباق في **قاعدة البيانات** (`UPDATE ... WHERE balance >= $1` أو `FOR UPDATE` + عمود `UNIQUE(idempotency_key)`).

## خطأ شائع

> **الخطأ:** قبول `/%5cevil.com` في `Open Redirect` دون فك ترميز، أو السماح للـ CDN بتخزين ردود تحمل `Set-Cookie`، أو الاكتفاء بتفويض استعلام `GraphQL` الجذري دون تفويض كل حقل حساس.
> **التصحيح:** افحص كل طبقات فك الترميز `%XX` في `safe_relative_redirect`، افرض `Cache-Control: no-store, private` على الردود الخاصة، وطبّق `Fail-Closed` على كل محلّل حقل في `GraphQL`.

## توقّع النتيجة

أي من روابط `next` التالية يقبله حارس `safe_relative_redirect` المحصَّن ضد تجاوزات WHATWG (`/%5cevil.com` والترميز المزدوج) وأيها يرفضه؟

```rust
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict(input: &str) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(bytes.len()), false, 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some((String::from_utf8(out).ok()?, changed))
}

fn safe_relative_redirect(next: &str) -> Option<&str> {
    if !next.starts_with('/')
        || next.starts_with("//")
        || next.chars().any(|c| c == '\\' || c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let mut cur = next.to_string();
    for _ in 0..4 {
        let (decoded, changed) = percent_decode_strict(&cur)?;
        if !changed {
            return Some(next);
        }
        if !decoded.starts_with('/')
            || decoded.starts_with("//")
            || decoded
                .chars()
                .any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
            || decoded
                .chars()
                .nth(1)
                .is_some_and(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
        {
            return None;
        }
        cur = decoded;
    }
    let (_, still_changing) = percent_decode_strict(&cur)?;
    (!still_changing).then_some(next)
}

fn main() {
    for candidate in [
        "/dashboard",
        "/search?q=rust%20sec",
        "//evil.com",
        "/\\evil.com",
        "/%5cevil.com",
        "/%5Cevil.com",
        "/%2f%2fevil.com",
        "/%255cevil.com",
        "/%c2%85/evil.com",
        "https://evil.com",
    ] {
        println!("{candidate:?} => {:?}", safe_relative_redirect(candidate));
    }
}
```

<details><summary>تحقق من توقعك</summary>

يقبل **`Some("/dashboard")`** و **`Some("/search?q=rust%20sec")`** فقط ويرفض البقية (`None`). السبب: وفق **WHATWG URL Standard** تحوّل المتصفحات `\` إلى `/`، لذلك `/\evil.com`، و`/%5cevil.com` / `/%5Cevil.com` (بعد فك ترميز واحد)، و`/%255cevil.com` (بعد فك ترميز مزدوج)، و`/%2f%2fevil.com` تنقلب جميعها إلى `//evil.com`، كما يُرفض `/%c2%85/evil.com` (حرف التحكم Unicode `U+0085 NEXT LINE`) عبر فحص `char::is_control()` و`char::is_whitespace()` عبر جميع طبقات فك الترميز!
</details>

## تحدي

اكتب دالة `check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), &'static str>` ودالة `atomic_withdraw(balance: &mut u64, amount: u64) -> Result<u64, &'static str>` تستخدم `checked_sub` لمنع السحب بأكثر من الرصيد أو الفيضان السالب، واختبرهما في `main`.

<details><summary>الحل المقترح</summary>

```rust
fn check_graphql_limits(
    depth: usize,
    aliases: usize,
    max_depth: usize,
    max_aliases: usize,
) -> Result<(), &'static str> {
    if depth > max_depth {
        return Err("GraphQL query depth exceeded");
    }
    if aliases > max_aliases {
        return Err("GraphQL alias batching limit exceeded");
    }
    Ok(())
}

fn atomic_withdraw(balance: &mut u64, amount: u64) -> Result<u64, &'static str> {
    if amount == 0 {
        return Err("amount must be positive");
    }
    let next = balance.checked_sub(amount).ok_or("insufficient funds")?;
    *balance = next;
    Ok(next)
}

fn main() {
    assert!(check_graphql_limits(6, 5, 8, 10).is_ok());
    assert!(check_graphql_limits(12, 5, 8, 10).is_err());
    assert!(check_graphql_limits(3, 50, 8, 10).is_err());

    let mut bal = 100u64;
    assert_eq!(atomic_withdraw(&mut bal, 60), Ok(40));
    assert!(atomic_withdraw(&mut bal, 60).is_err());
    assert_eq!(bal, 40);
    println!("GraphQL & atomic withdraw guards verified");
}
```

</details>

---

- طبّع مفتاح الكاش بقائمة سماح وافرض **`Cache-Control: no-store, private`** و`Vary` ضد **Cache Poisoning/Deception**، وفكّ الترميز التكراري لصدّ **`/%5cevil.com`** في `Open Redirect`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية في DB ومفاتيح `Idempotency`، ووقّع الـ **`Webhooks`** على الجسم الخام مع الطابع الزمني و`Nonce`.
- حصّن **`GraphQL`** بكشف المقاطع الدائرية والماسية والتكلفة الضربية وتعطيل Introspection/Field Suggestions وتفويض كل محلّل حقل.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html), [PortSwigger Web Cache & Race Conditions Labs](https://portswigger.net/web-security/all-labs), [WHATWG URL Standard](https://url.spec.whatwg.org/), [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution), [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md)
