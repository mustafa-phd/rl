# 6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)

تقع ثغرة **تزوير الطلبات عبر المواقع (`CSRF` — Cross-Site Request Forgery)** لأن المتصفح يرفق ملفات تعريف الارتباط (`Cookies`) تلقائيًا مع الطلبات العابرة للمواقع، ما يمكّن صفحة خبيثة يزورها الضحية من تنفيذ أفعال حساسة باسمه.

لذلك نعتمد على **مكدّس دفاع متعدد الطبقات**: ترويسة `Sec-Fetch-Site` بقائمة سماح مغلقة + مطابقة `Origin` + رمز `CSRF` مربوط بالجلسة وموقّع بـ `HMAC` + سمة `SameSite` + سياسة **`CORS` (`Cross-Origin Resource Sharing`)** صارمة + حظر التأطير (**`Clickjacking`**).

**خريطة الدرس:** هجوم `CSRF` عمليًا على خادم `Axum` وإغلاقه بـ `Sec-Fetch-Site` و`Origin` ← بوابة `Fetch Metadata` المغلقة ← مدة الحياة `'a` وحارس `CsrfGuard<'a, M: MacVerifier>` مع `frame_csrf_payload` ← التنفيذ الإنتاجي (`Hmac<Sha256>` و`CorsLayer`) ← أنماط هجوم `CSRF` السبعة و`CSWSH` ← أنماط الرموز و`CorsCredentialsMode` ← ملحق التحصين المتقدّم ضد هجمات المتصفح العابرة للأصول.

- **الحزمة المرجعية والمختبر:** راجع `CsrfTokenManager` وسياسة `Fetch Metadata` و`CORS` في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs) و[`authority-primitives`](../examples/authority-primitives/)، وطبّق التمرينين 1–2 (`verify_fetch_metadata` و`validate_cors_policy`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).

## 0. الهجوم أولًا: تنفيذ `CSRF` عابر للمواقع ثم إغلاقه في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

تخيّل خادم **`Axum`** ينفّذ تحويلًا ماليًا على `POST /transfer` اعتمادًا على وجود كوكي الجلسة فقط، دون فحص ترويسة `Sec-Fetch-Site` أو `Origin`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::post, Router};

async fn transfer(h: HeaderMap) -> StatusCode {
    let has_cookie = h.get("cookie").is_some();
    if has_cookie { StatusCode::OK } else { StatusCode::UNAUTHORIZED } // ثغرة: يقبل cross-site!
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/transfer", post(transfer));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يرسل موقع خبيث (`https://evil.example`) نموذج `POST` مخفيًا من متصفح الضحية، فيرفق المتصفح الكوكي تلقائيًا وترويسة `Sec-Fetch-Site: cross-site`. الخادم المصاب ينفّذ التحويل بـ `200 OK`:

```bash
# طلب مزوّر قادم من https://evil.example مع كوكي الضحية -> ينجح التحويل!
curl -i -X POST -H "Cookie: sid=victim-1" \
  -H "Sec-Fetch-Site: cross-site" -H "Origin: https://evil.example" \
  http://127.0.0.1:3000/transfer
# HTTP/1.1 200 OK
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

نجح الهجوم لأن المتصفح يرسل الكوكي مع الطلبات العابرة للمواقع افتراضيًا، والخادم لم يتحقق من مصدر الطلب. نحافظ أولًا على فحص وجود كوكي الجلسة (`401 Unauthorized` عند غيابه)، ثم نضيف بوابة **قائمة سماح مغلقة** على **`Sec-Fetch-Site`** و **`Origin`**: نقبل `same-origin` (مع تطابق `Origin` إن وُجد) أو `none`/غياب الترويسة بشرط تطابق `Origin` حرفيًا، ونرفض `cross-site` و`same-site` فورًا بـ `403 Forbidden`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::post, Router};

async fn transfer(h: HeaderMap) -> StatusCode {
    if h.get("cookie").is_none() {
        return StatusCode::UNAUTHORIZED;
    }
    let get = |k| h.get(k).and_then(|v| v.to_str().ok());
    match (get("sec-fetch-site"), get("origin")) {
        (Some("same-origin"), None | Some("https://app.example.com"))
        | (Some("none") | None, Some("https://app.example.com")) => StatusCode::OK,
        _ => StatusCode::FORBIDDEN,
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/transfer", post(transfer));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4 — إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** الطلب العابر للمواقع ضد الخادم المُصلَح، فيُرفض فورًا بـ `403 Forbidden`، ولا يُقبل إلا الطلب المصادَق بكوكي الجلسة والقادم من نفس الأصل:

```bash
# نفس الهجوم السابق (cross-site من evil.example) -> مرفوض الآن بـ 403!
curl -i -X POST -H "Cookie: sid=victim-1" \
  -H "Sec-Fetch-Site: cross-site" -H "Origin: https://evil.example" \
  http://127.0.0.1:3000/transfer
# HTTP/1.1 403 Forbidden

# الطلب الشرعي بكوكي الجلسة ومن نفس الأصل يمرّ بنجاح:
curl -i -X POST -H "Cookie: sid=victim-1" \
  -H "Sec-Fetch-Site: same-origin" -H "Origin: https://app.example.com" \
  http://127.0.0.1:3000/transfer
# HTTP/1.1 200 OK
```

الآن وقد رأينا البوابة الأولى عاملةً على `HTTP`، لنختبرها كدالة صافية ثم نضيف طبقة التوقيع التشفيري المربوط بالجلسة ضد اختطاف النطاقات الفرعية.

---

## 1. بوابة `Fetch Metadata` وفشلها المغلق (`Fail-Closed`)

تُرسل المتصفحات الحديثة ترويسة محمية لا تستطيع `JavaScript` تزويرها هي **`Sec-Fetch-Site`** (`same-origin` / `same-site` / `cross-site` / `none`). في الطلبات المغيِّرة للحالة (`POST`/`PUT`/`DELETE`) نعتمد **قائمة سماح مغلقة**: نقبل `same-origin`، ونُحوّل `none` أو غياب الترويسة إلزاميًا إلى مطابقة `Origin` حرفيًا، ونرفض كل ما سواهما بما في ذلك `same-site` (النطاقات الفرعية):

```rust
fn allow_mutating_fetch(site: Option<&str>, origin: Option<&str>, allowed: &str) -> bool {
    match site {
        Some("same-origin") => origin.is_none_or(|o| o == allowed),
        Some("none") | None => origin == Some(allowed), // فشل مغلق + تحويل صارم إلى Origin
        _ => false, // رفض cross-site و same-site وأي قيمة غير معروفة
    }
}

let app = "https://app.example.com";
assert!(allow_mutating_fetch(Some("same-origin"), Some(app), app));
assert!(!allow_mutating_fetch(Some("same-site"), Some(app), app));
assert!(!allow_mutating_fetch(Some("none"), None, app));
assert!(allow_mutating_fetch(Some("none"), Some(app), app));
println!("Fetch Metadata fail-closed gate verified");
// Fetch Metadata fail-closed gate verified
```

---

## مثال عملي: حارس `CsrfGuard<'a, M: MacVerifier>` والتأطير المسبوق بالطول

المقارنة الساذجة بين الكوكي وترويسة `X-CSRF-Token` تسقط أمام **`Subdomain Cookie Tossing`**: يستطيع نطاق فرعي مخترَق (`blog.example.com`) زرع كوكي متطابق مع الترويسة (`evil.00`) وتجاوز التحقق!

قبل قراءة الهيكل التالي، لاحظ معامِلَي النوع في **`CsrfGuard<'a, M: MacVerifier>`**:
- **مدة الحياة `'a`:** تعني أن الحقل `allowed_origin: &'a str` يستعير النص المسموح به دون نسخ (`Zero-Copy`) ويضمن المترجم بقاء الأصل حيًّا طوال عمر الحارس.
- **المعامل العام `M: MacVerifier`:** يفصل منطق البوابات عن محرك التوقيع (نستخدم `StubHmac` في الاختبار المستقل، و`Hmac<Sha256>` في الإنتاج).
- **`frame_csrf_payload`:** يسبق طول كل من `session_id` و`nonce` بـ `8` بايت (`u64::to_be_bytes`) فيمنع تصادم الحدود بين `("a|b", "c")` و`("a", "b|c")`.

```rust
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |d, (&x, &y)| d | std::hint::black_box(x ^ y));
    a.len() == b.len() && std::hint::black_box(diff) == 0
}
fn frame_csrf_payload(sid: &str, nonce: &str) -> Vec<u8> {
    let (sl, nl) = ((sid.len() as u64).to_be_bytes(), (nonce.len() as u64).to_be_bytes());
    [&sl[..], sid.as_bytes(), &nl[..], nonce.as_bytes()].concat()
}
trait MacVerifier { fn sign(&self, framed: &[u8]) -> String; }
struct StubHmac; // بديل اختباري فقط؛ الإنتاج يستخدم HMAC-SHA256
impl MacVerifier for StubHmac { fn sign(&self, f: &[u8]) -> String { format!("{f:02x?}") } }
struct CsrfGuard<'a, M: MacVerifier> { allowed_origin: &'a str, mac: M }
impl<'a, M: MacVerifier> CsrfGuard<'a, M> {
    fn issue(&self, sid: &str, nonce: &str) -> Result<String, &'static str> {
        let ok = !nonce.is_empty() && !nonce.contains('.');
        ok.then(|| format!("{nonce}.{}", self.mac.sign(&frame_csrf_payload(sid, nonce))))
            .ok_or("invalid nonce")
    }
    fn verify(
        &self, site: Option<&str>, origin: Option<&str>, sid: &str, cookie: &str, hdr: &str,
    ) -> Result<(), &'static str> {
        let site_ok = match site {
            Some("same-origin") => origin.is_none_or(|o| o == self.allowed_origin),
            Some("none") | None => origin == Some(self.allowed_origin),
            _ => false,
        };
        let _ = site_ok.then_some(()).ok_or("blocked fetch metadata or origin")?;
        let _ = ct_eq(cookie.as_bytes(), hdr.as_bytes()).then_some(()).ok_or("token mismatch")?;
        let (nonce, tag) = hdr.split_once('.').ok_or("malformed token")?;
        let exp = self.mac.sign(&frame_csrf_payload(sid, nonce));
        (!nonce.is_empty() && ct_eq(exp.as_bytes(), tag.as_bytes()))
            .then_some(()).ok_or("invalid MAC")
    }
}
let app = "https://app.example.com";
let g = CsrfGuard { allowed_origin: app, mac: StubHmac };
assert!(g.issue("sess-victim", "").is_err() && g.issue("sess-victim", "a.b").is_err());
let tok = g.issue("sess-victim", "n123").unwrap();
assert_eq!(g.verify(Some("same-origin"), Some(app), "sess-victim", &tok, &tok), Ok(()));
assert!(g.verify(Some("unknown"), Some(app), "sess-victim", &tok, &tok).is_err());
assert_eq!(g.verify(Some("same-origin"), Some(app), "sess-v", "e.0", "e.0"), Err("invalid MAC"));
assert_eq!(g.verify(Some("same-origin"), Some(app), "sess-other", &tok, &tok), Err("invalid MAC"));
println!("CsrfGuard<'a, M> fail-closed & session-bound MAC verified");
// CsrfGuard<'a, M> fail-closed & session-bound MAC verified
```

---

## 3. التنفيذ الإنتاجي: `Hmac<Sha256>` مع `subtle` وطبقة `CorsLayer`

في الإنتاج، نُثبّت توقيع **`Hmac<Sha256>`** المسبوق بالطول (`u64::to_be_bytes`) مع مقارنة ثابتة الزمن عبر **`subtle::ConstantTimeEq`** (كما في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs)):

```rust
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

وعلى طبقة **`CORS`** في `tower-http`، القاعدة الحاسمة مع `allow_credentials(true)` هي تثبيت أصل صريح واحد — لا عكس ديناميكي لـ `Origin` ولا قبول لـ `"null"` أبدًا:

```rust
// [خارجي: يتطلب axum و tower_http = { version = "0.6", features = ["cors"] }]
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

### خطأ قريب (`Near-Miss`): تمرير ترويسة `Origin` خام قبل التحقق منها

لا يفرض المتصفح سياسة `Same-Origin` على مصافحات `WebSocket` أو قنوات البث (`SSE`). عندما تشترط دالة قبول القناة نوعًا مُتحقَّقًا منه مثل **`TrustedSseOrigin`**، يمنع المترجم تمرير `String` خام بخطأ **`E0308`**:

```rust
struct TrustedSseOrigin(String); // يُبنى فقط عبر دالة تحقق صارمة من قائمة السماح

fn accept_sse_stream(_origin: TrustedSseOrigin) {}

let raw_origin_header = "https://evil.com".to_string();
// ❌ محاولة فتح قناة بث أحداث (SSE) بتمرير ترويسة Origin الخام دون التحقق منها!
accept_sse_stream(raw_origin_header); // E0308: expected `TrustedSseOrigin`, found `String`
```

**لماذا يفشل؟** تحويل فحص `Origin` إلى قيد نوعي يجعل نسيان التحقق — وهو المبدأ نفسه ضد **اختطاف `WebSocket` عبر المواقع (`CSWSH`)** — خطأ ترجمة لا يُنشر أبدًا.

---

## 4. تشريح أنماط هجوم `CSRF` السبعة و`CSWSH`

| نمط الهجوم | كيف ينفّذه المهاجم؟ | الدفاع الحاسم |
| --- | --- | --- |
| **1. `Form CSRF`** | نموذج HTML مخفي (`POST`) يُرسل تلقائيًا مع الكوكيز بلا `CORS Preflight` | رمز `CSRF` موقّع + `SameSite=Lax/Strict` + `Sec-Fetch-Site` |
| **2. `JSON CSRF`** | نموذج `enctype="text/plain"` يرسل جسمًا يشبه JSON دون `Preflight` | اشتراط `Content-Type: application/json` (يرفض `Json<T>` في Axum `text/plain` بـ `415`) |
| **3. `Login CSRF`** | إجبار الضحية على الدخول بحساب المهاجم لتتبّع نشاطه أو التقاط بطاقته | حماية `/login` برمز `CSRF` قبل المصادقة وتدويره فور الدخول |
| **4. `Clickjacking`** | تضمين الصفحة داخل `<iframe>` شفاف فوق زر خادع فيضغط الضحية زرًا يحمل رمز `CSRF` صالحًا | `Content-Security-Policy: frame-ancestors 'none'` + `X-Frame-Options: DENY` |
| **5. `Stored XSS via CSRF`** | إجبار المشرف عبر `CSRF` على حفظ سيرة ذاتية تحوي `<script>` | دمج حماية `CSRF` مع ترميز `HTML` السياقي و`CSP` صارم |
| **6. `CSRF → ATO`** | إجبار الضحية عبر `CSRF` على تغيير بريده أو ربط حساب `OAuth` للمهاجم | رمز `CSRF` + إعادة مصادقة (`Password`/`WebAuthn`) للعمليات الحساسة |
| **7. `CSWSH` (`WebSocket`)** | تفتح `evil.com` اتصال `wss://app.example.com/ws` فيرفق المتصفح الكوكيز مع `Upgrade` | فحص `Origin` بصرامة قبل `Upgrade` + تذكرة مصادقة لمرة واحدة (`One-Time Ticket`) |

---

## 5. أنماط رموز `CSRF` وتعداد `CorsCredentialsMode` الصريح

- **`Synchronizer Token`:** الأقوى للتطبيقات ذات الجلسات الخادمية (`SSR`/`BFF`)؛ يُحفظ رمز `256-bit CSPRNG` في حالة الجلسة.
- **`Naive Double-Submit Cookie`:** **ينهار أمام `Subdomain Cookie Tossing`**؛ لا تستخدمه بلا توقيع.
- **`HMAC-Signed Session-Bound Double-Submit` (توصية OWASP):** الأمثل للخدمات عديمة الحالة مع بادئة `__Host-` للكوكي (`__Host-csrf=...; Secure; Path=/` بلا `Domain`).
- **تجنّب `bool` الملتبس في `CORS`:** بدل تمرير علم منطقي غامض (`true`/`false`)، تعتمد `validate_cors_policy_with_mode` في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs) التعداد الصريح **`CorsCredentialsMode`** الذي يرفض البدل `*` مع `AllowCredentials` ويرفض `Origin: null` دائمًا:

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
enum CorsCredentialsMode {
    DisallowCredentials,
    AllowCredentials,
}

fn allow_wildcard(mode: CorsCredentialsMode) -> bool {
    mode == CorsCredentialsMode::DisallowCredentials
}

assert!(allow_wildcard(CorsCredentialsMode::DisallowCredentials));
assert!(!allow_wildcard(CorsCredentialsMode::AllowCredentials));
println!("CorsCredentialsMode policy verified");
// CorsCredentialsMode policy verified
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز `CSRF` و`SameSite` و`Fetch Metadata`؟** لأن لكل طبقة فجوة: `SameSite=Lax` لا يحمي النطاقات الفرعية ولا طلبات `GET` المعدِّلة للحالة، و`Fetch Metadata` لا تغطي العملاء القدامى، بينما الجمع بينها يغلق كل المتجهات.
- **متى تنهار كل دفاعات `CSRF` دفعة واحدة؟** عند وجود ثغرة **`XSS`** على نفس الأصل (`same-origin`)؛ لأن الشيفرة الخبيثة تقرأ رمز `CSRF` وتُرسل `Sec-Fetch-Site: same-origin`! لذلك فإن حماية `CSRF` و`XSS` (الدرس 6.4) متلازمتان.

## خطأ شائع

> **الخطأ:** الاعتماد على `SameSite=Lax` وحده كحماية كافية ضد `CSRF`، أو استخدام `Double-Submit Cookie` بلا توقيع `HMAC`، أو عكس `Origin` ديناميكيًا مع `allow_credentials(true)`.
> **التصحيح:** استخدم `HMAC-Signed Session-Bound Double-Submit` (أو `Synchronizer Token`) مع كوكي `__Host-`، وافحص `Sec-Fetch-Site` و`Origin` بقائمة سماح مغلقة، وارفض `Origin: null` دائمًا.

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

سيطبع `true` فقط لـ **`https://app.example.com`** و`false` للثلاثة الباقية (`null` و`app.example.com.evil.com` و`evilapp.example.com`). لو استُخدم `ends_with` أو `starts_with` لسُمِح بسرقة بيانات المستخدم عبر `CORS`!
</details>

## تحدي

اكتب دالة `validate_request(origin: Option<&str>, sec_fetch_site: Option<&str>, content_type: Option<&str>, is_json_api: bool) -> Result<(), &'static str>` تطبق قاعدتين:
1. ترفض أي طلب لا يطابق فيه `origin` الأصل `"https://app.example.com"` أو يحمل `sec_fetch_site` بقيمة خارج القائمة البيضاء الصريحة (`"same-origin" | "none"`) عند وجود الترويسة.
2. إذا كانت `is_json_api == true`، ترفض أي `content_type` لا يطابق فيه نوع الوسائط (قبل `;` بعد التطبيع) القيمة `"application/json"` مطابقةً تامةً لمنع **`JSON CSRF`**.

<details><summary>الحل المقترح</summary>

```rust
fn validate_request(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    content_type: Option<&str>,
    is_json_api: bool,
) -> Result<(), &'static str> {
    if let Some(site) = sec_fetch_site
        && !matches!(site, "same-origin" | "none")
    {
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

let app = Some("https://app.example.com");
assert!(validate_request(app, Some("same-origin"), None, false).is_ok());
assert!(validate_request(Some("https://evil.com"), Some("cross-site"), None, false).is_err());
assert!(validate_request(app, Some("same-site"), None, false).is_err());
assert!(validate_request(app, Some("same-origin"), Some("text/plain"), true).is_err());
assert!(validate_request(app, Some("same-origin"), Some("application/json-evil"), true).is_err());
let ok_ct = Some("application/json; charset=utf-8");
assert!(validate_request(app, Some("same-origin"), ok_ct, true).is_ok());
println!("CSRF/CSWSH/JSON-CSRF guard verified");
// CSRF/CSWSH/JSON-CSRF guard verified
```

</details>

---

## ملحق: التحصين المتقدّم ضد هجمات المتصفح العابرة للأصول (Hardening Appendix)

بعد إتقان مكدّس `CSRF` و`CORS` أعلاه، يجمع هذا الملحق تفاصيل تخزين الرموز وأربع فئات متقدمة تستغل حدود العزل داخل المتصفح:

### 1. مفاضلات تخزين الرموز وتفاصيل `SameSite`

- **التخزين الآمن:** استخدم `HttpOnly; Secure; SameSite=Lax/Strict` لكوكي الجلسة (محمي من `XSS` عبر `document.cookie`)، وتجنّب `localStorage` و`sessionStorage` للأسرار طويلة الأمد لأنهما مقروءان مباشرة من JavaScript عند أي ثغرة `XSS`.
- **تحفّظات `SameSite=Lax`:** يُرسل الكوكي في تنقلات `GET` العلوية، لذا لا تغيّر الحالة عبر `GET` أبدًا، وتذكّر أن `evil.example.com` و`app.example.com` هما `same-site`.

### 2. `XS-Leaks` و`postMessage` و`Reverse Tabnabbing` وهجمات `localhost`

- **`XS-Leaks` وترويسات العزل:** فعّل ثلاثية **`Cross-Origin-Opener-Policy: same-origin` (`COOP`)**، و **`Cross-Origin-Resource-Policy: same-origin` (`CORP`)**، و **`Cross-Origin-Embedder-Policy: require-corp` (`COEP`)** لمنع تسريب المعلومات عبر القنوات الجانبية.
- **`postMessage` و`Reverse Tabnabbing`:** مرّر أصلًا صريحًا في `targetOrigin` وافحص `event.origin` حرفيًا في أول سطر؛ وأضف `rel="noopener noreferrer"` على كل رابط `target="_blank"` مع `COOP: same-origin`.
- **مهاجمة `localhost` (`DNS Rebinding` و`CSWSH`):** لا تثق بالاستماع على `127.0.0.1` وحده؛ فأي صفحة ويب يزورها المستخدم تستطيع فتح اتصال `WebSocket` نحو `ws://127.0.0.1` (لأن المتصفح لا يفرض `Same-Origin` على مصافحة `WebSocket`). افرض فحص `Origin` و`Host` الصارم مع رمز مصادقة، أو انقل الخدمات المحلية إلى **Unix Domain Socket** بصلاحية `0600`.

### 3. أنماط الفشل الإنتاجية في `CORS` و`SameSite` وترويسات العزل

| نمط الفشل في الإنتاج | آلية الكسر الأمني | الثابت الهندسي المعتمد |
| --- | --- | --- |
| **تسميم كاش `CDN` بغياب `Vary: Origin`** | خادم يعكس أصلًا مسموحًا (`ACAO: https://app.example.com`) دون إرسال `Vary: Origin` فيُخزّن الـ CDN الاستجابة ويعيدها لأصل مختلف أو يسقط `CORS` | إرسال **`Vary: Origin`** دائمًا مع أي استجابة `CORS` ديناميكية (وحزمة `tower-http::cors::CorsLayer` تضيفها تلقائيًا) |
| **نافذة الدقيقتين في `SameSite=Lax` (`Lax+POST`)** | متصفح Chromium يُرسل الكوكيز غير المصرَّح بـ `SameSite` في طلبات `POST` العابرة للمواقع خلال أول `120` ثانية من إصدار الكوكي لتوافق `SSO` | التصريح دائمًا بـ **`SameSite=Lax` أو `Strict`** صراحةً وعدم الاعتماد على السلوك الافتراضي للمتصفح، مع فرض رمز `CSRF` على كل `POST` |
| **نسيان `Sec-Fetch-Mode` و`Sec-Fetch-Dest`** | قبول طلب `Sec-Fetch-Site: cross-site` عندما يكون `mode=no-cors` أو `dest=image` يسمح بـ `XS-Leaks` وتوقيت الاستجابات | في نقاط النهاية الحساسة للـ API، السماح فقط بـ `Sec-Fetch-Site: same-origin` ورفض `Sec-Fetch-Mode: no-cors` على المسارات الموثّقة |
| **تضارب `COEP: require-corp` مع موارد الطرف الثالث** | تفعيل `COEP` يكسر تحميل الصور والخطوط الخارجية إن لم تُرسل `CORP: cross-origin`، فيتراجع الفريق عن العزل كاملًا | تطبيق `COOP: same-origin` و`CORP: same-origin` أولًا على لوحات التحكم، وتفعيل `COEP: credentialless` عند الحاجة لعزل `SharedArrayBuffer` |

---

- قاوم **CSRF** بنمط **`HMAC-Signed Session-Bound Double-Submit`** (أو `Synchronizer Token`) مع كوكي `__Host-` وتأطير مسبوق بالطول ومقارنة ثابتة الزمن.
- طبّق **قائمة سماح مغلقة** لـ `Sec-Fetch-Site` + مطابقة حرفية لـ `Origin` + اشتراط `Content-Type: application/json` (ضد `JSON CSRF`) + فحص `Origin` عند مصافحة `WebSocket` (ضد `CSWSH`).
- احمِ ضد **Clickjacking** بـ `CSP: frame-ancestors 'none'` و`X-Frame-Options: DENY`، ولا تعكس `Origin` مع `Allow-Credentials: true`، وارفض `Origin: null` دائمًا.

**المصادر:** [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)، [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)، [PortSwigger CSRF, CORS, Clickjacking & WebSockets Labs](https://portswigger.net/web-security/csrf)، [W3C Fetch Metadata Request Headers](https://w3c.github.io/webappsec-fetch-metadata/)، [XS-Leaks Wiki](https://xsleaks.dev/)، [MDN `Cross-Origin-Opener-Policy` & Isolation Headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy)، [MDN `Window.postMessage()` Security Concerns](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage#security_concerns)، [RFC 6265bis — Cookies & SameSite](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)، [`docs.rs/hmac`](https://docs.rs/hmac/) | **السابق:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات](02-authorization-idor-and-data-exposure.md) | **التالي:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **الدليل:** [دليل المستوى](./README.md)
