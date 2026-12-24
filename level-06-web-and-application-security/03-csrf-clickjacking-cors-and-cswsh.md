# 6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)

تقع ثغرة **تزوير الطلبات عبر المواقع (`CSRF`)** لأن المتصفح يرفق ملفات تعريف الارتباط (`Cookies`) — وأوراق اعتماد المصادقة التلقائية — مع الطلبات العابرة للمواقع **بشكل افتراضي**، مما يمكّن صفحة خبيثة يزورها الضحية من تنفيذ أفعال حساسة باسمه.

لذلك لا يعتمد الدفاع الإنتاجي على حيلة واحدة بل على **مكدّس دفاع متعدد الطبقات**: رمز `CSRF` مربوط بالجلسة وموقّع بـ `HMAC` + `SameSite` + التحقق من `Origin`/`Fetch Metadata` + `CORS` صارم + حظر التأطير (`Clickjacking`).

**خريطة الدرس:** نبدأ بالمنطق الدفاعي الأول ضد `CSRF` (حارس `Sec-Fetch-Site` و`Origin`)، ثم نبني نموذج **HMAC-Signed Session-Bound Double-Submit Cookie**، ثم نفكّك Middleware في Rust، ثم نفصّل أنماط هجوم `CSRF` السبعة و`CSWSH`، ونختم بمكدّس الدفاع (`SameSite`، `CORS`، و`Clickjacking`).

- **التطبيق المرجعي المرافق:** راجع رموز `Double-Submit` الموقّعة (بمفتاح `MinLenSecret<32>` وإرجاع الرمز داخل `SecretString` مع استهلاك `CsrfOutboundNonce` بالملكية `move` في `issue_token_with_nonce` لمنع إعادة استخدامه وقت الترجمة مقابل `CsrfInboundNonce` للتحقق الوارد) وسياسة `Fetch Metadata` و`CORS` وترويسات `Clickjacking` في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`.
- **تحقق الأصول الصفري النسخ:** تعتمد [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs) على `HttpOrigin` و`ValidatedAuthority` و`CorsAllowOrigin` في [`authority-primitives`](../examples/authority-primitives/) لمطابقة ترويسات Origin وReferer وCORS دون تخصيص كومة.
- **مختبر بداية عملي (`Starter Lab`):** طبّق التمرينين 1–2 (`verify_fetch_metadata` و`validate_cors_policy`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs) ضمن `ex-06-web-security` عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## لماذا لا يكفي `Cookie` وحده؟ (بوابة `Fetch Metadata` وفشلها المغلق)

يرفق المتصفح ملفات `Cookie` تلقائيًا حتى عندما يصدر الطلب من موقع خبيث؛ لكن المتصفحات الحديثة ترسل ترويسة محمية لا تستطيع `JavaScript` تزويرها هي **`Sec-Fetch-Site`**. في الطلبات المغيِّرة للحالة (`POST`/`PUT`/`DELETE`) نرفض `cross-site` و`same-site` (النطاقات الفرعية) فورًا، وعند `none` أو غياب الترويسة **نفشل بشكل مغلق (`Fail-Closed`)** ونُحوّل القرار إلى مطابقة `Origin` حرفيًا:

```rust
fn allow_mutating_fetch(site: Option<&str>, origin: Option<&str>, allowed: &str) -> bool {
    match site {
        Some("same-origin") => origin.is_none_or(|o| o == allowed),
        Some("none") | None => origin == Some(allowed), // فشل مغلق + تحويل صارم إلى Origin
        _ => false, // رفض cross-site و same-site (النطاقات الفرعية)
    }
}

let app = "https://app.example.com";
assert!(allow_mutating_fetch(Some("same-origin"), Some(app), app));
assert!(!allow_mutating_fetch(Some("same-site"), Some(app), app));
assert!(!allow_mutating_fetch(Some("none"), None, app)); // none بلا Origin -> مرفوض
assert!(allow_mutating_fetch(Some("none"), Some(app), app));
println!("Fetch Metadata fail-closed gate verified");
// Fetch Metadata fail-closed gate verified
```

## مثال عملي

لإحباط `Subdomain Cookie Tossing` وهجمات `CSRF` في الخدمات عديمة الحالة، نجمع ثلاث لبنات: توقيعًا مسبوقًا بالطول (`Length-Prefixed MAC`)، ومقارنة ثابتة الزمن، وحارسًا خفيفًا يستعير المفتاح والأصل المسموح دون نسخ (`CsrfGuard<'a>`).

### 1) توقيع مسبوق بالطول (`Length-Prefixed MAC`) لمنع تصادم الحدود

لو وقّعنا `format!("{session_id}|{nonce}")` لَتطابق توقيع `("a|b", "c")` مع `("a", "b|c")`! إدراج طول كل حقل بـ 8 بايت (`u64::to_be_bytes`) قبل بياناته يمنع هذا التصادم نهائيًا:

```rust
// توقيع تعليمي مسبوق بالطول في std (في الإنتاج استخدم Hmac<Sha256> + subtle)
fn compute_mac(secret: &[u8], session_id: &str, nonce: &str) -> u64 {
    let (sl, nl) = ((session_id.len() as u64).to_be_bytes(), (nonce.len() as u64).to_be_bytes());
    [secret, &sl, session_id.as_bytes(), &nl, nonce.as_bytes()]
        .into_iter().flatten()
        .fold(0xcbf29ce484222325u64, |acc, &b| (acc ^ u64::from(b)).wrapping_mul(0x100000001b3))
}

let secret = b"k_prod_32byte_secret_key";
assert_ne!(compute_mac(secret, "a|b", "c"), compute_mac(secret, "a", "b|c"));
println!("Length-prefixed MAC boundary separation verified");
// Length-prefixed MAC boundary separation verified
```

### 2) حارس `CsrfGuard<'a>` ومدة الصلاحية `'a` (ربط الجلسة بالتوقيع ضد `Subdomain Cookie Tossing`)

لماذا نكتب `struct CsrfGuard<'a>` بمعامِل مدة صلاحية **`'a`**؟ لأنه يحتفظ بمرجعين مستعارين (`server_secret: &'a [u8]` و`allowed_origin: &'a str`) دون نسخ المفتاح أو سلسلة الأصل في كل طلب؛ ويضمن المترجم استحالة بقاء الحارس حيًا بعد تحرير المفتاح السري.

المقارنة الساذجة بين الكوكي والترويسة وحدها تسقط فورًا أمام **`Subdomain Cookie Tossing`**: إذ يستطيع نطاق فرعي مخترَق (`blog.example.com`) زرع كوكي متطابق مع الترويسة (`evil.0000...`) وتجاوز فحص التطابق دون معرفة سر الخادم!

لذلك تفرض دالة `verify` أربع بوابات متتابعة: فحص `Sec-Fetch-Site`، ثم تطابق `Origin`، ثم مقارنة ثابتة الزمن بين الكوكي والترويسة (`ct_eq`)، وأخيرًا إعادة حساب التوقيع المسبوق بالطول والمربوط بـ `session_id` ومقارنته بزمن ثابت:

```rust
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |d, (&x, &y)| d | std::hint::black_box(x ^ y));
    a.len() == b.len() && std::hint::black_box(diff) == 0
}

fn compute_mac(secret: &[u8], session_id: &str, nonce: &str) -> u64 {
    let sl = (session_id.len() as u64).to_be_bytes();
    let nl = (nonce.len() as u64).to_be_bytes();
    [secret, &sl, session_id.as_bytes(), &nl, nonce.as_bytes()]
        .into_iter().flatten()
        .fold(0xcbf29ce484222325u64, |acc, &b| (acc ^ u64::from(b)).wrapping_mul(0x100000001b3))
}

struct CsrfGuard<'a> { server_secret: &'a [u8], allowed_origin: &'a str }

impl<'a> CsrfGuard<'a> {
    fn issue(&self, session_id: &str, nonce: &str) -> String {
        let mac = compute_mac(self.server_secret, session_id, nonce);
        format!("{nonce}.{mac:016x}")
    }

    fn verify(
        &self, site: Option<&str>, origin: Option<&str>,
        session_id: &str, cookie_tok: &str, hdr_tok: &str,
    ) -> Result<(), &'static str> {
        if matches!(site, Some("cross-site" | "same-site")) { return Err("blocked site"); }
        if origin != Some(self.allowed_origin) { return Err("origin mismatch"); }
        if !ct_eq(cookie_tok.as_bytes(), hdr_tok.as_bytes()) { return Err("token mismatch"); }
        let (nonce, mac_hex) = hdr_tok.split_once('.').ok_or("malformed token")?;
        if nonce.is_empty() || mac_hex.len() != 16 { return Err("malformed token"); }
        let expected = format!("{:016x}", compute_mac(self.server_secret, session_id, nonce));
        if !ct_eq(expected.as_bytes(), mac_hex.as_bytes()) { return Err("invalid MAC"); }
        Ok(())
    }
}

let guard = CsrfGuard {
    server_secret: b"k_prod_32byte_secret_key",
    allowed_origin: "https://app.example.com",
};
let valid = guard.issue("sess-victim", "n123");
assert_eq!(guard.verify(Some("same-origin"), Some("https://app.example.com"), "sess-victim", &valid, &valid), Ok(()));
// هجوم Subdomain Cookie Tossing: المهاجم يزرع كوكي وترويسة متطابقتين لكن بلا توقيع صالح للجلسة!
let tossed = "evil.0000000000000000";
assert_eq!(guard.verify(Some("same-origin"), Some("https://app.example.com"), "sess-victim", tossed, tossed), Err("invalid MAC"));
// إعادة استخدام رمز صالح لجلسة أخرى تفشل فورًا أيضًا:
assert_eq!(guard.verify(Some("same-origin"), Some("https://app.example.com"), "sess-other", &valid, &valid), Err("invalid MAC"));
println!("CsrfGuard<'a> session-bound MAC check verified");
// CsrfGuard<'a> session-bound MAC check verified
```

### 3) الترقية للإنتاج: `Hmac<Sha256>` مع `subtle` وطبقة `CorsLayer` الصارمة

في الإنتاج نستبدل الدالة التعليمية بتوقيع **`Hmac<Sha256>`** المسبوق بالطول (`u64::to_be_bytes`) والمقارنة عبر **`subtle::ConstantTimeEq`**:

```rust,ignore
// [خارجي: يتطلب hmac و sha2 و subtle]
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

fn sign_csrf_token(secret: &[u8], session_id: &str, nonce: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(&(session_id.len() as u64).to_be_bytes());
    mac.update(session_id.as_bytes());
    mac.update(&(nonce.len() as u64).to_be_bytes());
    mac.update(nonce.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn verify_hmac_ct(expected: &[u8], provided: &[u8]) -> bool {
    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
}
```

وعلى طبقة **`CORS`**، القاعدة الذهبية عند تفعيل `allow_credentials(true)` هي تثبيت أصل صريح واحد — لا عكس ديناميكي لـ `Origin` ولا قبول لقيمة `"null"` أبدًا:

```rust,ignore
// [خارجي: يتطلب axum و tower_http]
use axum::http::{HeaderValue, Method, header};
use tower_http::cors::CorsLayer;

fn strict_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin("https://app.example.com".parse::<HeaderValue>().unwrap())
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([header::CONTENT_TYPE, header::HeaderName::from_static("x-csrf-token")])
        .allow_credentials(true)
}
```

**توقّع الخطأ القريب (قنوات البث والتدفق عابرة الأصول):** لا يفرض المتصفح سياسة `Same-Origin` على مصافحات القنوات الحية مثل `WebSocket`؛ كيف يمنع نوع مستقل مثل `TrustedSseOrigin` نسيان فحص `Origin` وقت الترجمة قبل فتح قناة أحداث (`SSE`)؟

### خطأ قريب (Near-Miss): تمرير سلسلة غير موثوقة مكان أصل `TrustedSseOrigin`

```rust
struct TrustedSseOrigin(String); // يُبنى فقط عبر دالة تحقق صارمة من قائمة السماح

fn accept_sse_stream(_origin: TrustedSseOrigin) {}

let raw_origin_header = "https://evil.com".to_string();
// ❌ محاولة فتح قناة بث أحداث (SSE) بتمرير ترويسة Origin الخام دون التحقق منها!
accept_sse_stream(raw_origin_header); // E0308: expected `TrustedSseOrigin`, found `String`
```

**لماذا يفشل؟** إجبار نقطة فتح قناة البث على قبول نوع `TrustedSseOrigin` فقط يجعل نسيان فحص ترويسة `Origin` — وهو المبدأ الدفاعي نفسه ضد **CSWSH** عند ترقية `WebSocket` — خطأ ترجمة لا يمكن نشره!

---

## تشريح جميع أنماط الهجوم السبعة (`CSRF`, `Clickjacking`, `CORS`, `CSWSH`)

| نمط الهجوم | كيف ينفّذه المهاجم؟ | لماذا ينجح في الأنظمة الضعيفة؟ | الدفاع الحاسم |
| --- | --- | --- | --- |
| **1. `Form CSRF`** | نموذج HTML مخفي (`<form method="POST" action="https://bank.com/transfer">`) يُرسل تلقائيًا عبر `form.submit()` | الطلب البسيط (`application/x-www-form-urlencoded`) لا يطلق `CORS Preflight` والمتصفح يرفق الكوكيز تلقائيًا | رمز CSRF موقع + `SameSite=Lax/Strict` + `Sec-Fetch-Site` |
| **2. `JSON CSRF` (`text/plain` Bypass)** | نموذج HTML بـ `enctype="text/plain"` يرسل جسمًا يبدو كـ JSON: `<input name='{"email":"evil@x.com","x":"' value='"}'>` | الخادم يقرأ الجسم ويحلّله كـ JSON دون اشتراط `Content-Type: application/json`؛ `text/plain` لا يطلق Preflight! | **اشتراط `Content-Type: application/json`** حرفيًا (في Axum، مستخرج `Json<T>` يرفض `text/plain` تلقائيًا بـ `415`) + رمز CSRF |
| **3. `Login CSRF`** | يجبر المهاجم الضحية على تسجيل الدخول في حساب **المهاجم** (مثل محرك بحث أو موقع دفع) ليتتبع نشاطه أو يلتقط بطاقة الدفع التي سيضيفها الضحية | إهمال حماية CSRF في نموذج `/login` بحجة أن المستخدم «غير مسجل بعد» | حماية `/login` برمز CSRF قبل المصادقة (`Pre-Session Token`) وتدويره فور الدخول |
| **4. `Site-wide CSRF + Clickjacking`** | تضمين الموقع داخل `<iframe>` شفاف فوق زر خادع («اربح جائزة!») أو دمج ثغرة `Clickjacking` للضغط على زر يحتوي رمز CSRF صالحًا بالفعل! | غياب `CSP frame-ancestors 'none'`؛ رمز CSRF **لا يمنع Clickjacking** لأن الطلب يخرج من داخل الصفحة الشرعية نفسها! | `Content-Security-Policy: frame-ancestors 'none'` + `X-Frame-Options: DENY` |
| **5. `Stored XSS via CSRF`** | إجبار المشرف عبر CSRF على حفظ سيرة ذاتية أو إعداد نظام يحوي `<script>` (أو استغلال Self-XSS عبر Login CSRF + CSRF) | غياب CSRF على نقاط التحديث + غياب ترميز المخرجات | دمج حماية CSRF مع ترميز HTML السياقي و`CSP` صارم |
| **6. `CSRF → ATO`** | إجبار الضحية عبر CSRF على تغيير بريده الإلكتروني أو إضافة مفتاح SSH أو ربط حساب OAuth للمهاجم | عدم طلب إعادة المصادقة (`Re-Auth`) + غياب CSRF على نقاط الإعدادات الحساسة | رمز CSRF + إعادة مصادقة (`Password`/`WebAuthn`) لتغيير البريد/كلمة المرور |
| **7. `Cross-Site WebSocket Hijacking (CSWSH)`** | صفحة `evil.com` تفتح `new WebSocket("wss://app.example.com/ws")`؛ المتصفح يرفق كوكيز الجلسة مع مصافحة `HTTP Upgrade` ويقرأ المهاجم **كل الرسائل ذهابًا وإيابًا**! | سياسة `SOP` و`CORS` **لا تمنع** فتح WebSocket عابر للمواقع، والخادم لا يفحص ترويسة `Origin` عند المصافحة! | فحص `Origin` بصرامة على الخادم قبل `Upgrade` + تمرير تذكرة مصادقة قصيرة العمر (`One-Time Ticket`) بعد المصافحة |

---

## أنماط رموز `CSRF` ومفاضلات التخزين (لماذا ينهار النمط الساذج؟)

| النمط | آلية العمل | نقطة الضعف الحرجة | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **1. `Synchronizer Token Pattern`** | يولّد الخادم رمزًا عشوائيًا (`CSPRNG` 256-bit) ويخزّنه داخل **حالة الجلسة على الخادم**، ويرسله في حقل مخفي أو ترويسة `X-CSRF-Token` | يتطلب تخزين حالة على الخادم (`Stateful Session` / Redis) | **الأقوى** للتطبيقات ذات الجلسات الخادمية (SSR أو BFF) |
| **2. `Naive Double-Submit Cookie`** | يضع الخادم رمزًا عشوائيًا في Cookie غير `HttpOnly` ويطلب من JS إرسال القيمة نفسها في `X-CSRF-Token` | **ينهار أمام `Subdomain Cookie Tossing`:** إذا سيطر مهاجم على `blog.example.com` (XSS أو Subdomain Takeover) يمكنه زرع `Set-Cookie: csrf=ATTACKER_VAL; Domain=.example.com` وإرسال طلب `Form CSRF` بالقيمة نفسها! | **لا تستخدمه ساذجًا** في الإنتاج إذا وُجدت نطاقات فرعية أو HTTP قديم |
| **3. `HMAC-Signed Session-Bound Double-Submit` (توصية OWASP)** | الرمز هو `nonce \|\| HMAC(server_secret, session_id \|\| nonce)`؛ يطابق الخادم الكوكي مع الرأس **ويتحقق من التوقيع وربطه بالجلسة** | لا توجد نقطة ضعف Subdomain Tossing لأن المهاجم لا يملك `server_secret` ولا `session_id` الخاص بالضحية؛ أضف بادئة `__Host-` للكوكي (`__Host-csrf=...; Secure; Path=/` بلا `Domain`) | **الأمثل** للخدمات عديمة الحالة (`Stateless` / Microservices) |

### مفاضلات تخزين الرموز وتدويرها (`Token Rotation & Storage`)

- **توليد الرموز وتدويرها:** استخدم دائمًا `CSPRNG` (`rand::rngs::OsRng` أو `getrandom`) بطول لا يقل عن 256 بت (32 بايت)، و **دوّر رمز CSRF** عند كل تسجيل دخول أو ترقية صلاحية.
- **مفاضلات التخزين:**
  - **`HttpOnly; Secure; SameSite=Lax/Strict` Cookie (لرمز الجلسة):** محمي من سرقة `XSS` عبر `document.cookie`، لكنه يُرسل تلقائيًا فيتطلب حماية CSRF.
  - **ذاكرة JavaScript (In-Memory للـ Access Token في SPA):** غير مُرفق تلقائيًا (مقاوم لـ CSRF)، لكنه يضيع عند إعادة تحميل الصفحة ويظل معرضًا للسرقة عند وجود `XSS`.
  - **`localStorage` و`sessionStorage`:** **غير مناسبين للأسرار طويلة الأمد** — **`localStorage`** مشترك عبر جميع تبويبات الأصل نفسه ويبقى بعد إغلاق المتصفح وإعادة تشغيله، بينما **`sessionStorage`** محصور بتبويب واحد فقط ويُمسح عند إغلاق التبويب؛ لكن **كليهما مقروء مباشرةً عبر JavaScript**، لذا تسرق أي ثغرة `XSS` الرموز المخزَّنة في أيّ منهما فورًا.

---

## مكدّس الدفاع متعدد الطبقات (`Defense-in-Depth Stack`)

```text
  Browser Request (POST /transfer)
         |
         v
  [1] Cookie: __Host-sid; HttpOnly; Secure; SameSite=Lax/Strict
         |  (blocks cross-site form POST; NOT subdomain tossing)
         v
  [2] Fetch Metadata: Sec-Fetch-Site == "same-origin" (fail-closed on mutating)
         |  (blocks cross-site & same-site/subdomain mutations)
         v
  [3] Origin / CORS Policy: exact allowlist match (reject "*" w/ creds; always reject "null")
         |  (blocks CSWSH & cross-origin credentialed reads)
         v
  [4] HMAC Session-Bound Double-Submit Token: ct_eq(cookie, header) + HMAC(sid, nonce)
         |  (blocks Subdomain Cookie Tossing & stateless replay)
         v
  [5] Response Headers: CSP frame-ancestors 'none' + X-Frame-Options: DENY
            (blocks Clickjacking framing of legitimate CSRF-bearing UI)
```

### أ. الكوكيز (`SameSite`) وترويسات `Fetch Metadata` و`Origin`

1. **سمة `SameSite` في الكوكيز وتحفّظات `Lax`:**
   - **`Strict`:** لا يُرسل الكوكي في أي طلب خارجي (حتى عند النقر على رابط من بريد إلكتروني، ما قد يكسر تجربة الدخول).
   - **`Lax` (الافتراضي الحديث):** يمنع إرسال الكوكي في طلبات `POST` العابرة للمواقع، لكنه **يُرسله في تنقلات `GET` العلوية (`Top-Level Navigation`)** — لذلك أي عملية تعديل حالة عبر `GET` (`/delete?id=5`) أو قبول `_method=POST` يكسر `SameSite=Lax`! كما أن Chrome يمنح مهلة دقيقتين لـ `Lax+POST` للكوكيز التي لم تُحدِّد `SameSite` صراحةً؛ لذا اكتب `SameSite=Lax` أو `Strict` دائمًا، ولا تستخدم `SameSite=None` إلا مع `Secure` وضرورة قصوى.
   - **ثغرة `Same-Site` مقابل `Same-Origin`:** تذكر أن `evil.example.com` و`app.example.com` هما **`same-site`**! لذا `SameSite` وحده لا يحمي من نطاق فرعي مخترَق.
2. **التحقق من `Origin` و`Referer` و`Fetch Metadata`:**
   - ترويسات المتصفح المحمية **`Sec-Fetch-Site`** (`same-origin` / `same-site` / `cross-site` / `none`) و **`Sec-Fetch-Mode`** (`cors` / `navigate` / `no-cors`) لا يستطيع JavaScript في صفحة المهاجم تزويرها؛ ارفض أي طلب تعديل حالة يحمل `Sec-Fetch-Site: cross-site` أو `same-site`.
   - **قاعدة `Sec-Fetch-Site: none` والغياب:** قيمة `none` تشير إلى تنقّل مباشر بادر به المستخدم (شريط العنوان/المفضلة) وتُسمح لطلبات القراءة الآمنة (`GET`/`HEAD`/`OPTIONS`) فقط؛ أما في طلبات **`POST`/`PUT`/`PATCH`/`DELETE`** المغيِّرة للحالة فإن حارس `Fetch Metadata` **يفشل بشكل مغلق (`Fail-Closed`)** عند `Sec-Fetch-Site: none` أو غياب الترويسة (`None`).
   - **مسار التحويل الصارم (`verify_fetch_metadata_or_origin`):** تُحوّل هذه الدالة حالتَي `none` وغياب الترويسة إلزاميًا إلى التحقق الصارم من قائمة سماح `Origin`/`Referer` بمطابقة حرفية تامة (مع استخدام `Referer` كاحتياط للعملاء القدامى الذين لا يرسلون `Origin` فقط)، بدل اعتبار `none` تصريحًا مجانيًا!

### ب. فخاخ `CORS` والترويسات المخصّصة وحماية `Clickjacking`

3. **فخاخ `CORS` القاتلة وتعداد `CorsCredentialsMode` الصريح:**
   - **فخ عكس `Origin` مع `Access-Control-Allow-Credentials: true`:** نسخ قيمة ترويسة `Origin` القادمة من الطلب إلى `Access-Control-Allow-Origin` مع تفعيل `Credentials` يمنح **كل موقع على الإنترنت** صلاحية قراءة بيانات المستخدم المصادَق عليها بالكامل (أخطر من CSRF!).
   - **فخ `Origin: null`:** يمكن لأي مهاجم توليد `Origin: null` عبر `<iframe sandbox="allow-scripts">`؛ لذلك ترفض سياسة `CORS` القيمة `null` **دائمًا وبلا استثناء** بغض النظر عن حالة `Access-Control-Allow-Credentials` (وليس عند تفعيلها فقط).
   - **تجنّب الأعلام المنطقية الملتبسة (`bool`):** تمرير `validate_cors_policy("*", false)` يخفي نية القرار الأمني وراء `true`/`false`؛ لذلك تستخدم [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs) (بالتفويض إلى `CorsAllowOrigin::validate_with_credentials` في `authority-primitives`) تعدادًا صريحًا هو **`CorsCredentialsMode`** في `validate_cors_policy_with_mode` بحيث يُمنع البدل `*` صراحةً مع `AllowCredentials`:

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
enum CorsCredentialsMode { DisallowCredentials, AllowCredentials }

fn allow_wildcard(mode: CorsCredentialsMode) -> bool {
    mode == CorsCredentialsMode::DisallowCredentials
}

assert!(allow_wildcard(CorsCredentialsMode::DisallowCredentials));
assert!(!allow_wildcard(CorsCredentialsMode::AllowCredentials));
println!("CorsCredentialsMode policy verified");
// CorsCredentialsMode policy verified
```
4. **فرض `Content-Type: application/json` وترويسات مخصصة:**
   - اشتراط `Content-Type: application/json` أو ترويسة مخصصة مثل `X-Requested-With` يجبر المتصفح على إرسال طلب `OPTIONS Preflight` يخضع لسياسة `CORS` الصارمة.
5. **الدفاع ضد `Clickjacking`:**
   - أرسل الترويستين معًا في كل استجابة HTML:
     - `Content-Security-Policy: frame-ancestors 'none'` (المعيار الحديث القاطع)
     - `X-Frame-Options: DENY` (دعم المتصفحات القديمة)

---

## أمن المتصفح والعميل المتقدم (`XS-Leaks`, `postMessage`, `Reverse Tabnabbing` & هجمات `localhost`)

لا تتوقف هجمات المتصفح العابرة للأصول عند `CSRF` و`CORS`؛ بل تستغل أربع فئات متقدمة حدود العزل داخل المتصفح نفسه أو جسر الثقة مع الخدمات المحلية على جهاز الضحية:

| الثغرة / الفئة | آلية الهجوم | الدفاع المعماري القاطع |
| --- | --- | --- |
| **`XS-Leaks` وترويسات العزل (`COOP`, `COEP`, `CORP`)** | يستنتج موقع خبيث معلومات من حساب الضحية (مثل وجود نتائج بحث) عبر قنوات جانبية: زمن الاستجابة، أحداث `onload`/`onerror`، `win.length`، أو الكاش | تفعيل ثلاثية العزل: **`Cross-Origin-Opener-Policy: same-origin` (`COOP`)** لقطع `window.opener`، **`Cross-Origin-Resource-Policy: same-origin` (`CORP`)** لمنع تضمين الموارد، و **`Cross-Origin-Embedder-Policy: require-corp` (`COEP`)** ضد Spectre |
| **اختطاف `postMessage` (`postMessage Hijacking`)** | (1) المرسِل يرسل سرًا بأصل جامح `postMessage(secret, "*")` فتلتقطه صفحة مهاجم؛ (2) المستقبِل لا يفحص `event.origin` حرفيًا فيسمح بحقن حالة أو `DOM XSS` | تمرير أصل صريح تام في `targetOrigin` (لا `"*"` مع بيانات حساسة) + فحص **`event.origin === "https://app.example.com"`** حرفيًا في أول سطر (لا `startsWith`/`includes`) والتحقق من مخطط الرسالة |
| **`Reverse Tabnabbing`** | فتح رابط خارجي بـ `<a href="https://evil.com" target="_blank">` أو `window.open(url)` يمنح الصفحة المفتوحة مرجع `window.opener`؛ فتغيّر عنوان التبويب الأصلي بصمت (`window.opener.location = "https://phish.example/login"`) لخداع الضحية! | إضافة **`rel="noopener noreferrer"`** على كل رابط `target="_blank"`، وتمرير `"noopener,noreferrer"` في `window.open()`، وتفعيل **`COOP: same-origin`** كحماية شاملة على مستوى الاستجابة |
| **مهاجمة `localhost` (`DNS Rebinding` و `CSWSH`)** | خدمات `127.0.0.1` تفترض الثقة بالمحلي، فتُهاجَم بـ **`DNS Rebinding`** (تبديل DNS لنطاق المهاجم إلى `127.0.0.1` لتجاوز `SOP`) أو **`CSWSH`** عبر `new WebSocket("ws://127.0.0.1:<port>")` | لا تثق بـ `127.0.0.1` وحده؛ افرض فحص `Origin` و `Host` الصارم، الزم رمز مصادقة عالي الإنتروبيا مع `Rate Limit`، وفضّل **Unix Domain Socket** بصلاحية `0600` |

> **دراسة حالة — `ClawJacked` (`CVE-2026-28363`):** استغلّت صفحة ويب خبيثة اتصال WebSocket مباشرًا نحو بوابة وكيل ذكاء اصطناعي محلية على `localhost` مع تخمين سريع لكلمة المرور واستغلال افتراض الثقة التلقائية بالاتصالات المحلية لتسجيل جهاز موثوق وتنفيذ أوامر (`RCE`). في Rust: افرض فحص `Origin` و `Host` الصارم حتى محليًا، أو انقل الواجهات غير المتصفحية إلى **مقابس Unix (`Unix Domain Socket`)** بصلاحية `0600`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز `CSRF` و`SameSite` و`Fetch Metadata` بدل الاكتفاء بأحدها؟** لأن لكل طبقة فجوة: `SameSite=Lax` لا يحمي النطاقات الفرعية ولا طلبات `GET` المعدِّلة للحالة، و`Fetch Metadata` لا تغطي العملاء غير المتصفحيين القدامى، بينما **الجمع بينها** يغلق كل المتجهات بما فيها `Subdomain Cookie Tossing` و`JSON CSRF`.
- **متى تنهار كل دفاعات `CSRF` دفعة واحدة؟** عند وجود ثغرة **`XSS`** على نفس الأصل (`same-origin`): لأن الشيفرة الخبيثة تعمل داخل الأصل الموثوق نفسه فتستطيع قراءة رمز CSRF وإرسال `Sec-Fetch-Site: same-origin`! لذلك فإن حماية `CSRF` و`XSS` (الدرس 6.4) متلازمتان.

## خطأ شائع

> **الخطأ:** الاعتماد على `SameSite=Lax` وحده كحماية «كافية» ضد CSRF، أو استخدام `Double-Submit Cookie` بدون توقيع `HMAC` وربط بالجلسة، أو تفعيل `CORS` يعكس أي `Origin` مع `allow_credentials(true)`.
> **التصحيح:** استخدم `HMAC-Signed Session-Bound Double-Submit` (أو `Synchronizer Token`) مع بادئة `__Host-` للكوكي، افحص `Sec-Fetch-Site` و`Origin` حرفيًا، ارفض `Origin: null` تمامًا، وافرض `frame-ancestors 'none'` ضد `Clickjacking`.

## توقّع النتيجة

هل يقبل حارس `CORS` التالي أصلًا خبيثًا أم يرفضه؟ ولماذا؟

```rust
fn is_cors_origin_allowed(origin: &str) -> bool {
    const ALLOWED: [&str; 2] = ["https://app.example.com", "https://admin.example.com"];
    // مقارنة حرفية تامة فقط — لا عكس ديناميكي، لا null، لا ends_with
    ALLOWED.contains(&origin)
}

for candidate in [
    "https://app.example.com",
    "null",
    "https://app.example.com.evil.com",
    "https://evilapp.example.com",
] {
    println!("{candidate} => {}", is_cors_origin_allowed(candidate));
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع `true` فقط لـ **`https://app.example.com`** و`false` للثلاثة الباقية (`null` و`app.example.com.evil.com` و`evilapp.example.com`). لاحظ أن `ends_with("example.com")` أو `starts_with("https://app.example.com")` كانتا ستسمحان بهجوم سرقة بيانات كامل عبر `CORS`!
</details>

## تحدي

اكتب دالة `validate_request(origin: Option<&str>, sec_fetch_site: Option<&str>, content_type: Option<&str>, is_json_api: bool) -> Result<(), &'static str>` تطبق قاعدتين حاسمتين:
1. ترفض أي طلب لا يطابق فيه `origin` الأصل `"https://app.example.com"` أو يحمل `sec_fetch_site` بقيمة خارج القائمة البيضاء الصريحة (`"same-origin" | "none"`) عند وجود الترويسة (منع **CSWSH** و **CSRF** بما في ذلك `same-site`).
2. إذا كانت `is_json_api == true`، ترفض أي `content_type` لا يطابق فيه نوع الوسائط (Media Type قبل `;` بعد التطبيع) القيمة `"application/json"` مطابقةً تامةً (منع **`JSON CSRF`** عبر `text/plain` أو `application/json-evil`).
تحقّق من الحالات الصالحة والهجمات بتأكيدات `assert!`.

<details><summary>الحل المقترح</summary>

```rust
fn validate_request(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    content_type: Option<&str>,
    is_json_api: bool,
) -> Result<(), &'static str> {
    if let Some(site) = sec_fetch_site && !matches!(site, "same-origin" | "none") {
        return Err("blocked fetch metadata");
    }
    if origin != Some("https://app.example.com") {
        return Err("blocked untrusted origin");
    }
    if is_json_api {
        let ct = content_type.unwrap_or("").to_ascii_lowercase();
        if ct.split(';').next().unwrap_or("").trim() != "application/json" {
            return Err("blocked non-json content-type");
        }
    }
    Ok(())
}

assert!(validate_request(Some("https://app.example.com"), Some("same-origin"), None, false).is_ok());
assert!(validate_request(Some("https://evil.com"), Some("cross-site"), None, false).is_err());
assert!(validate_request(Some("https://app.example.com"), Some("same-site"), None, false).is_err());
assert!(validate_request(Some("https://app.example.com"), Some("same-origin"), Some("text/plain"), true).is_err());
assert!(validate_request(Some("https://app.example.com"), Some("same-origin"), Some("application/json-evil"), true).is_err());
assert!(validate_request(Some("https://app.example.com"), Some("same-origin"), Some("application/json; charset=utf-8"), true).is_ok());
println!("CSRF/CSWSH/JSON-CSRF guard verified");
// CSRF/CSWSH/JSON-CSRF guard verified
```

</details>

---

- قاوم **CSRF** بنمط **`HMAC-Signed Session-Bound Double-Submit`** (أو `Synchronizer Token`) مع كوكي `__Host-` ومقارنة ثابتة الزمن؛ فنمط `Double-Submit` الساذج يسقط أمام `Subdomain Cookie Tossing`.
- طبّق **الدفاع متعدد الطبقات**: `SameSite=Lax/Strict` + `Sec-Fetch-Site` + مطابقة حرفية لـ `Origin` + اشتراط `Content-Type: application/json` (لمنع `JSON CSRF`) + فحص `Origin` عند مصافحة WebSocket (لمنع `CSWSH`).
- احمِ ضد **Clickjacking** بـ `CSP: frame-ancestors 'none'` و`X-Frame-Options: DENY`، ولا تعكس `Origin` مع `Allow-Credentials: true`، وارفض `Origin: null` **دائمًا** في `CORS` بغض النظر عن `Allow-Credentials`.

**المصادر:** [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)، [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)، [PortSwigger CSRF, CORS, Clickjacking & WebSockets Labs](https://portswigger.net/web-security/csrf)، [W3C Fetch Metadata Request Headers](https://w3c.github.io/webappsec-fetch-metadata/)، [XS-Leaks Wiki](https://xsleaks.dev/)، [MDN `Cross-Origin-Opener-Policy` & Isolation Headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy)، [MDN `Window.postMessage()` Security Concerns](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage#security_concerns)، [NVD `CVE-2026-28363` (`ClawJacked`)](https://nvd.nist.gov/vuln/detail/CVE-2026-28363)، [RFC 6265bis — Cookies & SameSite](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)، [`docs.rs/hmac`](https://docs.rs/hmac/) | **السابق:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات](02-authorization-idor-and-data-exposure.md) | **التالي:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **الدليل:** [دليل المستوى](./README.md)
