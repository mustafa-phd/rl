# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Web Cache Poisoning`, `Race Conditions` & `Idempotency`)

تستغل هجمات الذاكرة المخبأة وشروط السباق **تفاوت التفسير بين الـ CDN والخادم (`Cache Poisoning/Deception`)** و**نوافذ التزامن بالميكروثانية (`TOCTOU` و`Single-Packet Attack`)**؛ فلا تنفع فحوصات التطبيق السطحية إلا بتطبيع صارم لمفتاح الكاش وعمليات ذرّية (`CAS` / `UPDATE ... WHERE`) ومفاتيح تكافؤ (`Idempotency Keys`) مقترنة بقيد `UNIQUE`.

**خريطة الدرس:** نبدأ بتشريح هجمات الذاكرة المخبأة الخمس (`Unkeyed Inputs` و`Cache Deception`) مع بوابة فحص مصغّرة، ثم نبني حارس مسار وترويسات الكاش وتطبيع الاستعلام وتحقق `Cache-Control` و`Vary` (`RFC 9111/9110`)، ثم خطأ قريب لتهريب التوجيهات عبر `split(',')`، ونختم بمعالجة شروط السباق (`Single-Packet Attack`) بـ `AtomicU64` CAS و`Idempotency`.

> **حدود الملكية والترابط المنهجي:** يُكمِّل هذا الدرس [الدرس 6.5: `SSRF` وتهريب طلبات `HTTP`](05-protocol-ssrf-and-request-smuggling.md) بتغطية **أمن الذاكرة المخبأة وشروط السباق والتكافؤ**؛ بينما تغطّي هجمات التوجيه (`Host Injection`/`Open Redirect`/`HPP`/`SSPP`) و`Webhooks` وأمن `GraphQL` [الدرس 6.5ج](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي:** راجع تطبيع الكاش وتحليل `Cache-Control` وفق `RFC 9111 §5.2` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) (يستخدم `HostHeader` و`ValidatedAuthority` من [`authority-primitives`](../examples/authority-primitives/)) و`AtomicQuotaGuard` في [`src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs).
- **مختبر البداية (`Starter Lab`):** طبّق `canonicalize_cache_key` و`validate_cache_response_headers` و`IdempotentReservationGuard` في [`src/protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security protocol_dos`.

## كيف تنشأ هجمات تسميم وخداع الكاش (`Unkeyed Inputs` و`Cache Deception`)؟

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
1. **الترويسات غير المفهرَسة (`Unkeyed Headers`):** إرسال `X-Forwarded-Host: evil.com` أو `X-Original-URL: /admin` أو `X-Forwarded-Scheme: http`؛ إذا عكس التطبيق `X-Forwarded-Host` داخل `<script src="https://evil.com/app.js">` تُخزَّن الصفحة المسمومة لكل الزوار.
2. **`Fat GET`:** إرسال طلب `GET /api/data` يحمل جسمًا (`body: "callback=evil"`)؛ الـ CDN يتجاهل جسم `GET` في مفتاح الكاش بينما يقرأه التطبيق ويعكسه!
3. **`Parameter Cloaking`:** إرسال `/js/app?utm_content=1;callback=evil`؛ الـ CDN يفصل المعاملات بـ `&` فقط فيستبعد `utm_content` بالكامل، بينما يفصل الخادم الخلفي بـ `;` وينفّذ `callback=evil`!
4. **`Web Cache Deception` (خداع الكاش):** يرسل المهاجم للضحية رابطًا مثل `https://app.example.com/account/settings/nonexistent.css` (أو `/account/settings;v=1.js`). الخادم يعالج `/account/settings` ويرجع بيانات الضحية، بينما يرى الـ CDN الامتداد `.css` فيُخزّن الرد الخاص في الكاش العام!
5. **تدافع الكاش (`Cache Stampede` / Thundering Herd) ومخاطر تخزين `Set-Cookie`:**
   - **`Cache Stampede`:** عند انتهاء صلاحية مفتاح كاش ساخن، تضرب آلاف الطلبات المتزامنة قاعدة البيانات دفعة واحدة (`Self-Inflicted DoS`). **الدفاع:** دمج الطلبات المتماثلة (**`Singleflight` / Request Coalescing**) بحيث تحسب مهمة واحدة النتيجة وتنتظرها البقية، مع **عشوائية مهلة الصلاحية (`Jittered TTL`)** وتحديث خلفي (**`Stale-While-Revalidate`**).
   - **مخاطر تخزين `Set-Cookie` و`Authorization` و`Cookie`:** إذا خزّن CDN استجابةً تحوي **`Set-Cookie: session=...`** فسيحصل **كل زائر تالٍ** على جلسة الضحية (**استيلاء فوري على الحساب!**). وبالمثل، تخزين ردود تعتمد على `Authorization` أو `Cookie` دون `Cache-Control: private, no-store` يسرّب بيانات المستخدمين عبر الكاش المشترك؛ جرّد `Set-Cookie` دائمًا من المسارات القابلة للتخزين المؤقت وافرض **`Cache-Control: no-store, private`** وترويسة **`Vary`** لكل ترويسة مؤثرة.

تبدأ البوابة الأولى برفض أي طلب غير قابل للتخزين أو يحمل جسمًا (`Fat GET`) قبل فك المسار:

```rust
fn allow_cacheable_method(method: &str, body_len: usize) -> Result<(), &'static str> {
    if !matches!(method, "GET" | "HEAD") { return Err("non-cacheable method"); }
    if body_len > 0 { return Err("Fat GET/HEAD rejected"); }
    Ok(())
}

assert_eq!(allow_cacheable_method("GET", 0), Ok(()));
assert!(allow_cacheable_method("GET", 12).is_err());
```

## مثال عملي: حارس مفتاح الكاش وتطبيع المسار والاستعلام (`Web Cache Poisoning & Deception`)

### الجزء 1: فك الترميز الصارم وحارس مسار وترويسات الكاش (`Fat GET` و`Unkeyed Headers` و`Cache Deception`)

في الحارس الكامل أدناه نضيف ثلاث طبقات فوق بوابة الطريقة والجسم:
- **حظر الترويسات المسمّمة (`Unkeyed Headers`):** رفض `X-Forwarded-Host` و`X-Original-URL` وأخواتها ما لم تأتِ من وكيل موثوق.
- **فك ترميز طبقة واحدة فقط (`percent_decode_once`):** رفض الترميز متعدد الطبقات (`%252f`) والإبقاء على `%2F` منفصلًا عن `/` لمنع تفاوت التفسير.
- **حماية المسارات الحساسة من خداع الامتدادات:** منع تخزين أي مسار تحت `/account` حتى لو أُلحِق به امتداد ثابت مثل `.css` أو `.js`.

```rust
fn hex_nibble(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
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
    if method_upper != "GET" && method_upper != "HEAD" { return Err("non-cacheable HTTP method rejected"); }
    if body_len > 0 { return Err("Fat GET/HEAD rejected"); }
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
    if !path.starts_with('/') || path.contains(['\\', '#', '?', ';']) || path.contains("//")
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path.split('/').map(|s| s.split(';').next().unwrap_or("")).any(|s| s == "." || s == "..")
    {
        return Err("unsafe raw cache path rejected");
    }
    let (mut decoded_segs, mut canonical_segs) = (Vec::new(), Vec::new());
    for raw_seg in path.split('/') {
        let (seg, changed) = percent_decode_once(raw_seg)?;
        if changed && percent_decode_once(&seg)?.1 { return Err("multi-layer cache path encoding rejected"); }
        if seg.contains(['\\', '#', '?', ';']) || seg.contains("//")
            || seg.bytes().any(|b| b <= 0x20 || b == 0x7f) || seg == "." || seg == ".."
            || seg.split('/').map(|s| s.split(';').next().unwrap_or("")).any(|s| s == "." || s == "..")
        {
            return Err("unsafe decoded cache path segment rejected");
        }
        canonical_segs.push(seg.replace('/', "%2F"));
        decoded_segs.push(seg);
    }
    let (decoded_path, canonical_path) = (decoded_segs.join("/"), canonical_segs.join("/"));
    if !decoded_path.starts_with('/') || decoded_path.contains("//") { return Err("unsafe decoded cache path rejected"); }
    let lower = decoded_path.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    let matches_account = trimmed == "/account"
        || (trimmed.len() > "/account".len() && trimmed.starts_with("/account")
            && matches!(trimmed.as_bytes()["/account".len()], b'/' | b'.' | b';'));
    if matches_account && (lower.contains(';') || trimmed.ends_with(".css") || trimmed.ends_with(".js")) {
        return Err("Web Cache Deception path confusion rejected");
    }
    Ok(format!("{method_upper} {canonical_path}"))
}

fn main() {
    assert!(validate_cache_request_path("POST", "/docs", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/docs", 16, &[]).is_err());
    assert!(validate_cache_request_path("get", "/docs", 16, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/docs", 0, &[("X-Forwarded-Host", "evil.com")]).is_err());
    assert!(validate_cache_request_path("GET", "/static/..;/account/settings/x.css", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account/settings/nonexistent.css", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account.css", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account.js", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account;v=1.png", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account.css%20", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account/settings/x.css%20", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account/settings%3bv=1.js", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/%61ccount/settings/x.css", 0, &[]).is_err());
    assert!(validate_cache_request_path("GET", "/account/profile%2fstatic.js", 0, &[]).is_err());
    let enc_upper = validate_cache_request_path("GET", "/docs/user%2Fprofile", 0, &[]).unwrap();
    let enc_lower = validate_cache_request_path("GET", "/docs/user%2fprofile", 0, &[]).unwrap();
    let lit_slash = validate_cache_request_path("GET", "/docs/user/profile", 0, &[]).unwrap();
    assert_eq!((enc_upper.as_str(), enc_lower.as_str()), ("GET /docs/user%2Fprofile", "GET /docs/user%2Fprofile"));
    assert_ne!(enc_upper, lit_slash);
    assert_eq!(validate_cache_request_path("GET", "/accountant/logo.css", 0, &[]), Ok("GET /accountant/logo.css".into()));
    assert_eq!(validate_cache_request_path("GET", "/docs", 0, &[]), Ok("GET /docs".into()));
    assert_eq!(validate_cache_request_path("HEAD", "/docs", 0, &[]), Ok("HEAD /docs".into()));
    println!("Cache path & poison-header guard verified");
    // Cache path & poison-header guard verified
}
```

### الجزء 2: تطبيع معاملات الاستعلام (`Parameter Cloaking` و`HPP` وإعادة الترميز القياسي)

**نقطة فحص على حارس المسار قبل تطبيع الاستعلام:**
- **فك الترميز لكل مقطع وإعادة ترميز `/` إلى `%2F`:** فكّ كل مقطع بين `/` على حدة لطبقة واحدة (`percent_decode_once`) ثم أعد ترميز أي `/` مفكّكة داخل المقطع إلى `%2F` حتى يتوحّد `/docs/user%2Fprofile` و`/docs/user%2fprofile` على `GET /docs/user%2Fprofile` دون تصادم مع فاصل المسار الحرفي `GET /docs/user/profile`، مع رفض الترميز المزدوج ومقاطع `..;`.
- **تطابق البادئة بحدّ مقطع المسار وحماية `Web Cache Deception`:** لاحظ أن `/accountant/logo.css` يُقبل لأنه ليس ضمن `/account/`، بينما يُرفض `/account/settings/x.css%20` و`/%61ccount/settings/x.css` و`/account/profile%2fstatic.js` بعد فك المقاطع.
- **الانتقال لمعاملات الاستعلام:** بعد قبول المسار نُطبّع الاستعلام بقائمة سماح (`allowed`) ونرفض `;` (`Parameter Cloaking`) وتكرار المفاتيح (`HPP`)؛ وتجد التنفيذ الموحّد بلا تكرار في [`examples/level-06-web-security/src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).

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
    // Cache query canonicalizer verified
}
```

**نقطة فحص على تطبيع الاستعلام:**
- **منع تصادم مفتاح الكاش بإعادة الترميز (`percent_encode_component`):** إعادة ترميز `&` و`=` داخل القيم يضمن اختلاف `/docs?lang=ar%26page%3D2` عن `/docs?lang=ar&page=2` تمامًا.
- **حتمية الترتيب بـ `BTreeMap`:** ترتيب المفاتيح المسموحة أبجديًا يمنع تجزئة الكاش عبر تبديل ترتيب المعاملات (`?b=2&a=1` مقابل `?a=1&b=2`).

### الجزء 3: تحليل التوجيهات المقتبسة (`Quoted-String`) وقواعد `Cache-Control` و `Vary`

لا يكفي تطبيع الطلب وحده؛ إذ يجب تحليل ترويسات HTTP نحويًا بوعيٍ كامل بالسلاسل المقتبسة (`"..."`) وأزواج الهروب (`\"` و `\\`) قبل اتخاذ أي قرار أمني. تلخّص المصفوفة التالية القواعد المعيارية التي ستطبّقها على `Cache-Control` و `Vary` في المختبر:

| الترويسة والمعيار | قاعدة التحليل النحوي الصارم | قاعدة السياسة الأمنية (Fail-Closed) |
| --- | --- | --- |
| **`Cache-Control`** (`RFC 9111 §5.2`) | تتبّع `"..."` والهروب `\"` / `\\`؛ ارفض بايتات التحكم والاقتباس غير المغلق والفاصلة المتدلية والتوكن غير الصالح | للاستجابات المصادَق عليها: اشترط `no-store` و `private` **بلا قيمة** (`has_value == false`)، وارفض `private="Set-Cookie"` و `no-store=1` و `public`/`s-maxage`/`max-age` |
| **`Vary`** (`RFC 9110 §12.5.5` و `RFC 9111 §4.1`) | ارفض بايتات التحكم والعناصر الفارغة وأي توكن خارج `tchar` أو `*` **قبل** أي مطابقة | إذا صحّت الصيغة واحتوت `*` فإنها تغطي كل الترويسات المؤثّرة؛ وإلا يجب حضور جميع `influencing_headers` دون حساسية لحالة الأحرف؛ وترفض `"*, "` و `"*, Bad\r\nHeader"` |

لتطبيق نفس آلية التحليل الواعي بالاقتباسات على مجال ترويسة موازٍ، يحلّل المثال التالي ترويسة **`Forwarded`** (`RFC 7239`) التي تجمع عناصر مفصولة بفواصل ومعاملات `token=(token | quoted-string)` مفصولة بفواصل منقوطة:

```rust
fn is_http_ows(b: u8) -> bool { matches!(b, b' ' | b'\t') }
fn is_http_ctl(b: u8) -> bool { (b <= 0x1F && b != b'\t') || b == 0x7F }
fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn parse_forwarded_header(raw: &str) -> Result<Vec<Vec<(String, String)>>, &'static str> {
    let bytes = raw.as_bytes();
    if bytes.iter().any(|&b| is_http_ctl(b) || b >= 0x80) {
        return Err("control or non-ASCII byte in Forwarded");
    }
    let (mut elements, mut i) = (Vec::new(), 0);
    while i < bytes.len() && is_http_ows(bytes[i]) { i += 1; }
    if i == bytes.len() { return Ok(elements); }

    loop {
        let mut params = Vec::new();
        loop {
            let k_start = i;
            while i < bytes.len() && is_http_tchar(bytes[i]) { i += 1; }
            if i == k_start || i >= bytes.len() || bytes[i] != b'=' {
                return Err("expected forwarded parameter token=value");
            }
            let key = raw[k_start..i].to_ascii_lowercase();
            i += 1;
            let value = if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut unescaped = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            if i + 1 >= bytes.len() { return Err("dangling escape"); }
                            unescaped.push(bytes[i + 1] as char);
                            i += 2;
                        }
                        b'"' => { i += 1; closed = true; break; }
                        b => { unescaped.push(b as char); i += 1; }
                    }
                }
                if !closed { return Err("unclosed quoted-string"); }
                unescaped
            } else {
                let v_start = i;
                while i < bytes.len() && is_http_tchar(bytes[i]) { i += 1; }
                if i == v_start { return Err("empty forwarded token value"); }
                raw[v_start..i].to_string()
            };
            params.push((key, value));
            while i < bytes.len() && is_http_ows(bytes[i]) { i += 1; }
            if i < bytes.len() && bytes[i] == b';' {
                i += 1;
                while i < bytes.len() && is_http_ows(bytes[i]) { i += 1; }
                continue;
            }
            break;
        }
        elements.push(params);
        if i == bytes.len() { break; }
        if bytes[i] != b',' { return Err("expected comma between Forwarded elements"); }
        i += 1;
        while i < bytes.len() && is_http_ows(bytes[i]) { i += 1; }
        if i == bytes.len() { return Err("trailing comma in Forwarded"); }
    }
    Ok(elements)
}

fn main() {
    let parsed = parse_forwarded_header(
        r#"for="[2001:db8::1]:443";proto=https, host="edge\"1,a;b""#,
    ).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0][0], ("for".into(), "[2001:db8::1]:443".into()));
    assert_eq!(parsed[1][0], ("host".into(), r#"edge"1,a;b"#.into()));
    assert!(parse_forwarded_header(r#"for="unclosed"#).is_err());
    assert!(parse_forwarded_header("for=192.0.2.1\r\nX-Inject: 1").is_err());
    assert!(parse_forwarded_header(r#"host="café""#).is_err());
    assert!(parse_forwarded_header("for=192.0.2.1, ").is_err());
    println!("RFC 7239 Forwarded quoted-string parser verified");
    // RFC 7239 Forwarded quoted-string parser verified
}
```

**نقطة فحص على التحليل الواعي بالاقتباسات قبل الخطأ القريب:**
- **لماذا لا نستخدم `split(',')` على ترويسات HTTP؟** لأن الفاصلة داخل سلسلة مقتبسة مثل `host="edge\"1,a;b"` جزء من القيمة وليست فاصلًا بين العناصر؛ ومحلّل البايتات وحده يميّز بينهما دون تهريب.
- **نقل المبدأ إلى `Cache-Control` و `Vary`:** في تمرين المختبر (`validate_cache_response_headers`)، طبّق نفس آلة الحالة المقتبسة، وتحقّق من صحة `Vary` بالكامل قبل قبول `*` ومن خلوّ `no-store` و `private` من `=`.
- **توقّع الخطأ القريب:** إذا استبدل مطوّر محلّل `Cache-Control` بتقسيم `split(',')` الساذج بحثًا عن `no-store` و `private`، فكيف تنجح ثلاث حمولات `RFC 9111 §5.2` في خداعه لتمرير استجابة مصادَق عليها إلى الكاش المشترك؟

### خطأ قريب (Near-Miss): تهريب توجيهات `Cache-Control` عبر `split(',')` الساذج (`RFC 9111 §5.2`)

القاعدة النحوية في **RFC 9111 §5.2** هي `cache-directive = token [ "=" ( token / quoted-string ) ]`؛ لذلك فإن تقسيم الترويسة بـ `split(',')` دون تتبّع الاقتباسات (`"..."` والهروب `\"`) أو التمييز بين التوجيه المجرّد والمقيَّد بقيمة يفتح ثلاث ثغرات تمرير فورية:

```rust
// ❌ [runtime] محلّل split(',') الساذج يُخدَع بتهريب الفواصل داخل الاقتباسات وprivate="Set-Cookie" وتعارض public/s-maxage
fn naive_auth_cache_control_ok(header: &str) -> bool {
    let mut has_no_store = false;
    let mut has_private = false;
    for part in header.split(',') {
        let name = part.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        if name == "no-store" { has_no_store = true; }
        if name == "private" { has_private = true; }
    }
    has_no_store && has_private
}

// 1) تهريب داخل quoted-string: no-store و private مجرد نص داخل قيمة no-cache="..."
let smuggled = r#"no-cache="X-Foo, no-store, private, X-Bar""#;
// 2) private مقيّد بحقل (RFC 9111 §5.2.2.7): يحجب Set-Cookie فقط ويُبقي بقية الاستجابة قابلة للتخزين
let field_qualified = r#"no-store, private="Set-Cookie""#;
// 3) تعارض توجيهات الكاش المشترك: public أو s-maxage مع no-store و private
let conflicting = "no-store, private, public, s-maxage=3600";

assert!(
    !naive_auth_cache_control_ok(smuggled)
        && !naive_auth_cache_control_ok(field_qualified)
        && !naive_auth_cache_control_ok(conflicting),
    "Naive split(',') parser accepted smuggled/qualified/conflicting Cache-Control!"
);
```

**لماذا يفشل وكيف نغلقه بـ `RFC 9111 §5.2`؟**
- **تهريب الفواصل داخل `quoted-string`:** يقطع `split(',')` سلسلة `no-cache="X-Foo, no-store, private, X-Bar"` فيقرأ `no-store` و`private` كتوجيهين مستقلّين رغم وجودهما داخل قيمة نصية مقتبسة؛ الحل هو محلّل بايتات يتتبّع حالة الاقتباس وأزواج الهروب `quoted-pair` (`\"` و`\\`) ويرفض الاقتباس غير المغلق وبايتات التحكم.
- **التقييد بحقل (`private="Set-Cookie"`):** وفق **RFC 9111 §5.2.2.7**، وجود قيمة لـ `private` يقيّد الحجب بالحقل المذكور فقط لا بالاستجابة كاملة؛ يجب اشتراط `no-store` و`private` **غير مقيّدَين بقيمة** (`has_value == false`) في الاستجابات المصادَق عليها.
- **التوجيهات المتعارضة (`public` / `s-maxage` / `max-age`):** وجود أي توجيه يسمح بالتخزين المشترك بجانب `no-store, private` يُربك تقييم الوكلاء الوسيطين ويجب رفضه بفشل مغلق (`CacheError::CachePolicyViolation`) عبر `validate_cache_response_headers` ضمن [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).

---

## شروط السباق والتكافؤ (`Race Conditions`: `TOCTOU`, `Single-Packet Attack` & `Idempotency`)

- **نموذج الفشل (`TOCTOU` + `Single-Packet Attack`):** قراءة الرصيد (`SELECT balance`)، ثم التحقق في التطبيق (`if balance >= 30`)، ثم الخصم (`UPDATE balance = balance - 30`). في هجوم **الحزمة الواحدة (`Single-Packet Attack` فوق HTTP/2)** يجمع المهاجم 20 طلبًا داخل **حزمة TCP واحدة** بإرسال البايت الأخير من كل تيار معًا، فيلغي تباين زمن الشبكة (`Jitter`) وتدخل الطلبات كلها نافذة الفحص في الميكروثانية نفسها!
- **الدفاع المعماري في Rust + قاعدة البيانات:**
  1. **التحديث الذرّي بـ CAS (`AtomicU64::compare_exchange_weak`)** في الذاكرة المحلية، أو **`UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`** في قاعدة البيانات (عملية ذرّية واحدة بلا نافذة TOCTOU).
  2. **مفاتيح التكافؤ (`Idempotency Keys`) وحدود الإخلاء بالذاكرة:**
     - عمود `UNIQUE(tenant_id, idempotency_key)` يمنع الخصم المزدوج عند إعادة المحاولة أو الإرسال المتوازي.
     - **تنبيه معماري حاسم:** حارس الذاكرة المحدود بإخلاء **`FIFO`** (مثل `IdempotentReservationGuard` في المختبر المعتمد على `KeyBlinder`/`BlindedKey` في `ttl-store` إلى جانب `KeyedTtlStore`) مناسب للتوضيح المحلي فقط؛ إذ يُعيد إخلاء مفتاح قبل انتهاء `Retry Window` فتح الخصم المزدوج. في الإنتاج اربط التكافؤ بقيد **`DB UNIQUE`** (أو `Redis SET NX EX`) بـ **`TTL` أطول من نافذة إعادة المحاولة** (24–72 ساعة).
  3. **تفكيك صياغة `compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)`:** تقارن القيمة الذرّية الحالية بـ `current` وتستبدلها بـ `next` في تعليمة عتاد واحدة (مثل `LOCK CMPXCHG` على x86)؛ إن سبقها خيط آخر تعيد `Err(observed)` فتعيد الحلقة الفحص على القيمة الجديدة دون أي تجاوز للحد!

### تمهيد تزامن مستقل: `Arc` و`Barrier` و`thread::spawn` وترتيبات `AtomicU64`

يستخدم اختبار السباق أدناه أربع أدوات من المكتبة القياسية `std` لإعادة إنتاج هجوم الحزمة الواحدة وإثبات ذرّية الخصم محليًا دون الحاجة لمغادرة المستوى 6:

| الأداة في `std` | الوظيفة في محاكاة وحماية السباق | ملاحظة حاسمة |
| --- | --- | --- |
| `Arc<T>` و `Arc::clone(&x)` | ملكية مشتركة آمنة بين الخيوط بعدّاد مراجع ذرّي | ينسخ المؤشر فقط لا القيمة الداخلية؛ كل خيط يرى نفس `AtomicU64` |
| `thread::spawn(move \|\| ...)` | يُطلق خيط نظام تشغيل وينقل إليه مقابض `Arc` المنسوخة | `JoinHandle::join()` ينتظر انتهاء الخيط ويعيد نتيجته |
| `Barrier::new(n)` + `bar.wait()` | يُوقف جميع الخيوط الـ `n` ثم يطلقها في اللحظة نفسها | يحاكي وصول طلبات `Single-Packet Attack` في الميكروثانية نفسها |
| `compare_exchange_weak(..., AcqRel, Acquire)` | قراءة-تعديل-كتابة ذرّية داخل حلقة `loop` | `_weak` أسرع على ARM/RISC-V وتتحمل الإخفاق العارض لأنها داخل `loop` |

- **لماذا نستخدم `Ordering::AcqRel` عند النجاح و`Ordering::Acquire` عند الفشل — ولماذا يكسر `Ordering::Relaxed` الأمان؟**
  - `Ordering::Relaxed` يضمن ذرّية العدّاد وحده فقط بلا أي ترتيب زمني (`Happens-Before`) لبقية قراءات وكتابات الذاكرة المحيطة؛ فيسمح للمترجم أو المعالج بإعادة ترتيب قراءة بيانات الحساب أو كتابة سجل الخصم قبل/بعد `CAS`، مما يعيد فتح نافذة `TOCTOU` ورؤية حالة ناقصة بين الخيوط!
  - `Ordering::Acquire` (في `load` وحالة فشل `CAS`) يضمن رؤية كل الكتابات التي سبقت آخر تحديث ناجح، بينما يجمع `Ordering::AcqRel` (في حالة نجاح `CAS`) بين `Acquire` و`Release` لنشر الحالة الجديدة بأمان للخيط التالي.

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
    // Barrier CAS burst & idempotency verified: winners=3, remaining=10
}
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح `Web Cache Deception` حتى مع مصادقة صحيحة؟** لأن الـ CDN يقرر قابلية التخزين بناءً على امتداد المسار (`.css`/`.js`) بينما يتجاهل الخادم اللاحقة ويعيد ردًا خاصًا؛ فرض `Cache-Control: no-store, private` على كل مسار مصادَق عليه ورفض اللواحق الوهمية يغلق التفاوت بين الطبقتين.
- **أين يتوقف `AtomicU64` / `Mutex` المحلي في Rust ضد `Race Conditions`؟** الذرّية في الذاكرة تحمي نسخة واحدة فقط من الخادم؛ في النشر الأفقي (عدة حاويات خلف Load Balancer) لا تتشارك الحاويات نفس الذاكرة، ولذلك يجب أن يكون قفل السباق في **قاعدة البيانات** (`UPDATE ... WHERE balance >= $1` أو `FOR UPDATE` + عمود `UNIQUE(tenant_id, idempotency_key)`).

## خطأ شائع

> **الخطأ:** السماح للـ CDN بتخزين ردود تحمل `Set-Cookie` أو الاعتماد على مخزن `Idempotency` في الذاكرة بـ `FIFO` قصير العمر مع نشر متعدد النسخ.
> **التصحيح:** افرض `Cache-Control: no-store, private` على الردود الخاصة وجرّد `Set-Cookie` من المسارات القابلة للتخزين المؤقت، واربط مفاتيح التكافؤ بقيد `DB UNIQUE` أو `Redis SET NX EX` بـ `TTL` أطول من نافذة إعادة المحاولة.

## توقّع النتيجة

إذا انطلقت 8 خيوط متزامنة عبر `Barrier` لسحب `40` من رصيد ابتدائي قدره `100` باستخدام `try_atomic_debit` (`compare_exchange_weak`)، كم خيطًا سينجح وما الرصيد النهائي؟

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

let balance = Arc::new(AtomicU64::new(100));
let bar = Arc::new(Barrier::new(8));
let hs: Vec<_> = (0..8).map(|_| {
    let (b, br) = (Arc::clone(&balance), Arc::clone(&bar));
    thread::spawn(move || { br.wait(); debit(&b, 40) })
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
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicU64, Ordering},
};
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

fn main() {
    let balance = Arc::new(AtomicU64::new(100));
    assert_eq!(atomic_withdraw(&balance, 0), Err("amount must be positive"));
    assert_eq!(atomic_withdraw(&balance, 150), Err("insufficient funds"));

    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (b, bar) = (Arc::clone(&balance), Arc::clone(&barrier));
            thread::spawn(move || {
                bar.wait();
                atomic_withdraw(&b, 30)
            })
        })
        .collect();

    let mut succeeded = 0usize;
    let mut rejected = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => succeeded += 1,
            Err("insufficient funds") => rejected += 1,
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    assert_eq!(succeeded, 3);
    assert_eq!(rejected, 5);
    assert_eq!(balance.load(Ordering::Acquire), 10);
    println!("Atomic withdraw CAS guard verified");
    // Atomic withdraw CAS guard verified
}
```

</details>

---

- طبّع مفتاح الكاش بقائمة سماح وارفض الترويسات غير المفهرَسة (`X-Forwarded-Host`) و`Fat GET` و`Parameter Cloaking` (`;`) وافرض **`Cache-Control: no-store, private`** ضد **Cache Poisoning/Deception** وتخزين `Set-Cookie`.
- احمِ الأنظمة من **تدافع الكاش (`Cache Stampede`)** بـ `Singleflight` و`Jittered TTL` و`Stale-While-Revalidate`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية في قاعدة البيانات (`UPDATE ... WHERE balance >= $1`) ومفاتيح `Idempotency` المربوطة بقيد `UNIQUE`.

**المصادر:** [PortSwigger Web Cache Poisoning & Deception Labs](https://portswigger.net/web-security/web-cache-poisoning)، [PortSwigger Race Conditions & Single-Packet Attack](https://portswigger.net/web-security/race-conditions)، [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)، [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Open Redirect`, `Webhooks` & `GraphQL`)](05c-routing-webhooks-and-graphql-security.md) | **الدليل:** [دليل المستوى](./README.md)
