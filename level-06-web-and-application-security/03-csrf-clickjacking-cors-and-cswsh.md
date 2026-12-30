# 6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)

تقع ثغرة **تزوير الطلبات عبر المواقع (`CSRF` — Cross-Site Request Forgery)** لأن المتصفح يرفق ملفات تعريف الارتباط (`Cookies`) تلقائيًا مع الطلبات العابرة للمواقع، ما يمكّن صفحة خبيثة يزورها الضحية من تنفيذ أفعال حساسة باسمه.

لذلك نعتمد على **مكدّس دفاع متعدد الطبقات**: ترويسة سياق المصدر (`Sec-Fetch-Site`) بقائمة سماح مغلقة + مطابقة ترويسة الأصل (`Origin`) + رمز `CSRF` مربوط بالجلسة وموقّع بوسم مصادقة الرسالة `HMAC` + سمة `SameSite` + سياسة مشاركة الموارد عبر الأصول (**`CORS`**) صارمة + حظر التأطير (**`Clickjacking`**).

**خريطة الدرس:** هجوم `CSRF` عمليًا لسحب رصيد الضحية على خادم `Axum` وإغلاقه ← بوابة ترويسات بيانات الجلب الوصفية (`Fetch Metadata`) وحدود `Origin` أمام `Evilginx` ← حارس `CsrfGuard<'a, M>` بالتأطير المسبوق بالطول ← التوقيع الإنتاجي بـ `Hmac<Sha256>` و`subtle` ← طبقة `CorsLayer` الصارمة ← أنماط رموز `CSRF` وتعداد `CorsCredentialsMode` ← ملحق التحصين المتقدّم (أنماط `CSRF` واختطاف `WebSocket` عبر المواقع `CSWSH`).

- **الحزمة المرجعية والمختبر:** راجع `CsrfTokenManager` وسياسة `Fetch Metadata` و`CORS` في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs) و[`authority-primitives`](../examples/authority-primitives/)، وطبّق التمرينين 1–2 (`verify_fetch_metadata` و`validate_cors_policy`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).

## 0. الهجوم أولًا: تنفيذ `CSRF` عابر للمواقع لسحب الرصيد ثم إغلاقه في `Axum`

كيف يمنع خادم `Axum` موقعًا خارجيًا خبيثًا من استغلال ملف تعريف ارتباط الجلسة الذي يرسله المتصفح تلقائيًا لتنفيذ تحويل مالي باسم الضحية؟

قبول تحويل مالي لمجرد وجود ملف تعريف ارتباط الجلسة يشبه بنكًا يصرف أي أمر تحويل يصل بالبريد ما دام الظرف يحمل اسم العميل، دون التأكد أن العميل نفسه أرسله من داخل البنك. **حدّ التشبيه:** فحص `Sec-Fetch-Site` و`Origin` يحمي ضد الطلبات العابرة للمواقع من المتصفح، لكنه يسقط أمام البرمجة النصية عبر المواقع (`XSS`) على الأصل نفسه ولا يوقف وكيل التصيّد العكسي (`Evilginx`) الذي يعيد كتابة ترويسات `HTTP`.

### الخادم المصاب (`Vulnerable Server`)

يدير خادم **`Axum`** التالي رصيد الضحية (`$1,000`) ويخصم `$500` عند كل طلب `POST /transfer` لمجرد وجود ملف تعريف ارتباط الجلسة، دون فحص `Sec-Fetch-Site` أو `Origin`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::sync::{Arc, Mutex};

async fn transfer_funds(
    State(balance): State<Arc<Mutex<u64>>>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    if headers.get("cookie").is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    // ثغرة CSRF: لا يتحقق من مصدر الطلب (Sec-Fetch-Site / Origin) أو رمز CSRF!
    let mut current_balance = balance.lock().unwrap_or_else(|err| err.into_inner());
    *current_balance = current_balance.saturating_sub(500);
    Ok(format!("transferred $500; remaining balance=${}", *current_balance))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let balance = Arc::new(Mutex::new(1_000u64));
    let app = Router::new()
        .route("/transfer", post(transfer_funds))
        .with_state(balance);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

لأن المتصفح يرفق `Cookie: sid=victim-1` تلقائيًا مع أي نموذج `POST` ترسله صفحة خارجية، ينفّذ الخادم الخصم الفعلي من رصيد الضحية دون علمه.

### الاستغلال الفعلي (`curl`)

يرسل موقع خبيث (`https://evil.example`) نموذج `POST` مخفيًا من متصفح الضحية، فيرفق المتصفح ملف تعريف الارتباط تلقائيًا مع `Sec-Fetch-Site: cross-site`. الخادم المصاب يخصم `$500` فورًا:

```bash
# طلب مزوّر قادم من https://evil.example مع ملف تعريف ارتباط الضحية -> يُخصم الرصيد!
curl -i -X POST -H "Cookie: sid=victim-1" \
  -H "Sec-Fetch-Site: cross-site" -H "Origin: https://evil.example" \
  http://127.0.0.1:3000/transfer
# HTTP/1.1 200 OK
# transferred $500; remaining balance=$500
```

### الشرح الجذري والإصلاح المعماري في `Axum`

نحافظ على فحص ملف تعريف الارتباط (`401`)، ثم نضيف بوابة **قائمة سماح مغلقة** على `Sec-Fetch-Site` و`Origin`: نقبل `same-origin` (مع تطابق `Origin` إن وُجد) أو `none`/غياب الترويسة بشرط تطابق `Origin` حرفيًا، ونرفض `cross-site` و`same-site` فورًا بـ `403 Forbidden` دون لمس الرصيد:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::sync::{Arc, Mutex};

const ALLOWED_ORIGIN: &str = "https://app.example.com";

async fn transfer_funds(
    State(balance): State<Arc<Mutex<u64>>>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    if headers.get("cookie").is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let header_str = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let fetch_allowed = matches!(
        (header_str("sec-fetch-site"), header_str("origin")),
        (Some("same-origin"), None | Some(ALLOWED_ORIGIN))
            | (Some("none") | None, Some(ALLOWED_ORIGIN))
    );
    if !fetch_allowed {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut current_balance = balance.lock().unwrap_or_else(|err| err.into_inner());
    *current_balance = current_balance.saturating_sub(500);
    Ok(format!("transferred $500; remaining balance=${}", *current_balance))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let balance = Arc::new(Mutex::new(1_000u64));
    let app = Router::new()
        .route("/transfer", post(transfer_funds))
        .with_state(balance);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

فحص `Sec-Fetch-Site` و`Origin` قبل تعديل الرصيد يوقف طلبات النماذج العابرة للمواقع والنطاقات الفرعية المخترقة (`same-site`)، وفي الإنتاج نُردفه برمز `CSRF` موقّع بـ `HMAC`.

### إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** الطلب العابر للمواقع ضد الخادم المُصلَح، فيُرفض فورًا بـ `403 Forbidden` دون خصم أي مبلغ، ولا ينجح إلا الطلب القادم من نفس الأصل:

```bash
# نفس الهجوم السابق (cross-site من evil.example) -> مرفوض الآن بـ 403!
curl -i -X POST -H "Cookie: sid=victim-1" \
  -H "Sec-Fetch-Site: cross-site" -H "Origin: https://evil.example" \
  http://127.0.0.1:3000/transfer
# HTTP/1.1 403 Forbidden

# الطلب الشرعي بملف تعريف ارتباط الجلسة ومن نفس الأصل يمرّ بنجاح:
curl -i -X POST -H "Cookie: sid=victim-1" \
  -H "Sec-Fetch-Site: same-origin" -H "Origin: https://app.example.com" \
  http://127.0.0.1:3000/transfer
# HTTP/1.1 200 OK
# transferred $500; remaining balance=$500
```

---

## 1. بوابة `Fetch Metadata` وفشلها المغلق (`Fail-Closed`) وحدود `Origin` أمام `Evilginx`

قبول الطلبات المغيِّرة للحالة (`POST`/`PUT`/`DELETE`) القادمة بـ `Sec-Fetch-Site: cross-site` أو `same-site` (النطاقات الفرعية) يفتح باب `CSRF` حتى مع ملفات تعريف الارتباط.

`Sec-Fetch-Site` تشبه ختم «بريد داخلي» يضعه ساعي البريد الرسمي (المتصفح) ولا تستطيع `JavaScript` تعديله؛ فإذا جاءت رسالة تحويل مالي بختم «بريد خارجي» (`cross-site`) تُرفض فورًا. **حدّ التشبيه:** العملاء القدامى قد لا يرسلون الترويسة، لذلك نحوّل حالة `None` إلى مطابقة `Origin` حرفيًا.

يجب التمييز بين تهديدَين: **فحص `Origin` و`Sec-Fetch-Site` يوقف هجمات المتصفح العابرة للأصول (`CSRF` و`CSWSH`)، لكنه لا يوقف وكيل التصيّد العكسي (`AiTM` مثل `Evilginx`)**؛ لأن الوكيل يعيد كتابة `Origin` قبل تمرير الطلب. لإحباط `Evilginx` يلزم ربط تشفيري للأصل عبر معيار مصادقة الويب المقاوم للتصيّد (`WebAuthn`) أو بروتوكول أمان طبقة النقل المتبادل (`mTLS`) (انظر [الدرس 6.1ب](01b-passkeys-argon2id-and-mfa-hardening.md)).

```rust
fn allow_mutating_fetch(
    sec_fetch_site: Option<&str>,
    origin_header: Option<&str>,
    allowed_origin: &str,
) -> bool {
    match sec_fetch_site {
        Some("same-origin") => origin_header.is_none_or(|origin| origin == allowed_origin),
        Some("none") | None => origin_header == Some(allowed_origin),
        _ => false,
    }
}

let trusted_origin = "https://app.example.com";
assert!(allow_mutating_fetch(Some("same-origin"), Some(trusted_origin), trusted_origin));
assert!(!allow_mutating_fetch(Some("same-site"), Some(trusted_origin), trusted_origin));
assert!(!allow_mutating_fetch(Some("none"), None, trusted_origin));
assert!(allow_mutating_fetch(Some("none"), Some(trusted_origin), trusted_origin));
```

إغلاق الذراع `_ => false` يضمن فشلًا مغلقًا أمام `cross-site` و`same-site` وأي قيمة غير معروفة.

---

## 2. مثال عملي: حارس `CsrfGuard<'a, M: MacVerifier>` والتأطير المسبوق بالطول

المقارنة الساذجة بين ملف تعريف الارتباط والترويسة تسقط أمام **`Subdomain Cookie Tossing`**، كما أن دمج `session_id` و`nonce` بفاصل `|` يسمح بتصادم الحدود بين `("a|b", "c")` و`("a", "b|c")`.

الرمز الموقّع بـ `HMAC` المربوط بالجلسة يشبه شيكًا ممهورًا بختم البنك السري ومكتوبًا عليه رقم حساب العميل؛ حتى لو طبع محتال نسختين متطابقتين من ورقة عادية، لا يستطيع تقليد ختم البنك المرتبط برقم الجلسة. **حدّ التشبيه:** تنهار الحماية إذا وُجدت ثغرة `XSS` على الأصل نفسه لأن الشيفرة تقرأ الرمز.

نوحّد هنا التأطير المسبوق بالطول (`u64::to_be_bytes`) مع سمة التوقيع `MacVerifier` وحارس **`CsrfGuard<'a, M>`** (بمدة الحياة `'a` للأصل المستعار دون نسخ):

أولًا، نبني دالة التأطير المسبوق بالطول `frame_csrf_payload` التي تسبق كلًا من `session_id` و`nonce` بطولهما الثابت (`u64::to_be_bytes`) لمنع تصادم الحدود بين `("a|b", "c")` و`("a", "b|c")`:

```rust
fn frame_csrf_payload(session_id: &str, nonce: &str) -> Vec<u8> {
    let session_len = (session_id.len() as u64).to_be_bytes();
    let nonce_len = (nonce.len() as u64).to_be_bytes();
    [&session_len[..], session_id.as_bytes(), &nonce_len[..], nonce.as_bytes()].concat()
}

assert_ne!(frame_csrf_payload("a|b", "c"), frame_csrf_payload("a", "b|c"));
```

ثانيًا، نعرّف سمة التوقيع `MacVerifier` وحارس الإصدار الذي يتحقق من صحة المدخلات قبل التوقيع:
- يُرفض الأصل الفارغ ومعرّف الجلسة الفارغ فورًا بأخطاء محددة ضمن `CsrfIssueError`.
- يُرفض أي `nonce` فارغ أو يحتوي على `.` حتى لا يختلط بفاصل الصيغة `nonce.mac`.

```rust
#[derive(Debug, PartialEq, Eq)]
enum CsrfIssueError {
    EmptyOrigin,
    EmptySessionId,
    InvalidNonce,
}

trait MacVerifier {
    fn sign(&self, framed_payload: &[u8]) -> String;
}

struct StubHmac;
impl MacVerifier for StubHmac {
    fn sign(&self, framed_payload: &[u8]) -> String {
        framed_payload.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

struct CsrfTokenIssuer<'a, M: MacVerifier> {
    allowed_origin: &'a str,
    mac_verifier: M,
}

impl<'a, M: MacVerifier> CsrfTokenIssuer<'a, M> {
    fn issue(&self, session_id: &str, nonce: &str) -> Result<String, CsrfIssueError> {
        if self.allowed_origin.is_empty() {
            return Err(CsrfIssueError::EmptyOrigin);
        }
        if session_id.is_empty() {
            return Err(CsrfIssueError::EmptySessionId);
        }
        if nonce.is_empty() || nonce.contains('.') {
            return Err(CsrfIssueError::InvalidNonce);
        }
        let mut framed = (session_id.len() as u64).to_be_bytes().to_vec();
        framed.extend_from_slice(session_id.as_bytes());
        framed.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
        framed.extend_from_slice(nonce.as_bytes());
        Ok(format!("{nonce}.{}", self.mac_verifier.sign(&framed)))
    }
}

let issuer = CsrfTokenIssuer { allowed_origin: "https://app.example.com", mac_verifier: StubHmac };
assert_ne!(issuer.issue("a|b", "c").unwrap(), issuer.issue("a", "b|c").unwrap());
assert_eq!(issuer.issue("", "nonce-1"), Err(CsrfIssueError::EmptySessionId));
```

يجمع التنفيذ الكامل أدناه بين التحقق من `Origin` والتأطير المسبوق بالطول داخل الحارس `CsrfGuard<'a, M>`:
- يفحص الحارس ترويسة `Origin` ومطابقة رمز مصادقة الرسالة (`MAC`) في بوابة واحدة قبل السماح بأي عملية تغيير حالة.
- تُختبر هذه الشيفرة المجمّعة مباشرةً ضمن حزمة أمثلة المستوى السادس للتأكد من مطابقتها.

<details>
<summary>الكود المجمّع الكامل لحارس الإصدار `CsrfGuard<'a, M>`</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum CsrfIssueError {
    EmptyOrigin,
    EmptySessionId,
    InvalidNonce,
}

trait MacVerifier {
    fn sign(&self, framed_payload: &[u8]) -> String;
}

struct StubHmac;

impl MacVerifier for StubHmac {
    fn sign(&self, framed_payload: &[u8]) -> String {
        framed_payload
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

fn frame_csrf_payload(session_id: &str, nonce: &str) -> Vec<u8> {
    let session_len = (session_id.len() as u64).to_be_bytes();
    let nonce_len = (nonce.len() as u64).to_be_bytes();
    [
        &session_len[..],
        session_id.as_bytes(),
        &nonce_len[..],
        nonce.as_bytes(),
    ]
    .concat()
}

struct CsrfGuard<'a, M: MacVerifier> {
    allowed_origin: &'a str,
    mac_verifier: M,
}

impl<'a, M: MacVerifier> CsrfGuard<'a, M> {
    fn new(allowed_origin: &'a str, mac_verifier: M) -> Self {
        Self {
            allowed_origin,
            mac_verifier,
        }
    }

    fn issue(&self, session_id: &str, nonce: &str) -> Result<String, CsrfIssueError> {
        if self.allowed_origin.is_empty() {
            return Err(CsrfIssueError::EmptyOrigin);
        }
        if session_id.is_empty() {
            return Err(CsrfIssueError::EmptySessionId);
        }
        if nonce.is_empty() || nonce.contains('.') {
            return Err(CsrfIssueError::InvalidNonce);
        }
        let framed = frame_csrf_payload(session_id, nonce);
        let tag = self.mac_verifier.sign(&framed);
        Ok(format!("{nonce}.{tag}"))
    }
}

let guard = CsrfGuard::new("https://app.example.com", StubHmac);
assert_ne!(
    guard.issue("a|b", "c").unwrap(),
    guard.issue("a", "b|c").unwrap()
);
assert_eq!(guard.issue("", "nonce-1"), Err(CsrfIssueError::EmptySessionId));
```

</details>

تأطير كل حقل بطوله (`8` بايت بترتيب Big-Endian) يجعل تصادم حدود الحقول مستحيلًا، ورفض `session_id` الفارغ يمنع إصدار رموز غير مربوطة بجلسة.

أما عند استلام الطلب المغيّر للحالة، فيجب أن نتحقق أولًا من عدم فراغ الجلسة وتطابق نسختَي الرمز (في ملف تعريف الارتباط والترويسة) بزمن ثابت.

بعد ذلك نعيد حساب التوقيع للجلسة نفسها ونقارنه بالتوقيع الوارد عبر دالة محقونة `constant_time_eq` (في الإنتاج تُمرَّر دالة مبنية على **`subtle::ConstantTimeEq`** كما في القسم 3 أدناه):

```rust
fn verify_csrf(
    session_id: &str,
    cookie_token: &str,
    header_token: &str,
    sign_fn: fn(&str, &str) -> String,
    constant_time_eq: fn(&[u8], &[u8]) -> bool,
) -> bool {
    if session_id.is_empty() || !constant_time_eq(cookie_token.as_bytes(), header_token.as_bytes())
    {
        return false;
    }
    let Some((nonce, provided_tag)) = header_token.split_once('.') else {
        return false;
    };
    if nonce.is_empty() {
        return false;
    }
    let expected_tag = sign_fn(session_id, nonce);
    constant_time_eq(expected_tag.as_bytes(), provided_tag.as_bytes())
}

let demo_sign = |session_id: &str, nonce: &str| {
    format!("{}:{session_id}:{}:{nonce}", session_id.len(), nonce.len())
};
// اختبار فقط — في الإنتاج نمرّر دالة مبنية على subtle::ConstantTimeEq
let stub_eq = |left: &[u8], right: &[u8]| left == right;

let valid_token = format!("nonce1.{}", demo_sign("session-1", "nonce1"));
let empty_sid_token = format!("nonce1.{}", demo_sign("", "nonce1"));
assert!(verify_csrf("session-1", &valid_token, &valid_token, demo_sign, stub_eq));
assert!(!verify_csrf("session-2", &valid_token, &valid_token, demo_sign, stub_eq));
assert!(!verify_csrf("", &empty_sid_token, &empty_sid_token, demo_sign, stub_eq));
```

ربط التحقق بـ `session_id` يبطل أي رمز سُرق من جلسة أخرى أو زُرع من نطاق فرعي.

---

## 3. التوقيع الإنتاجي: `Hmac<Sha256>` مع `subtle::ConstantTimeEq`

استخدام توقيع توضيحي أو مقارنة `==` عادية أو مفتاح `HMAC` قصير مع `.expect()` في الإنتاج يعرّض رموز `CSRF` للتزوير وقنوات التوقيت الجانبية وإسقاط الخادم بالهلع (`panic!`).

استبدال `StubHmac` بـ `Hmac<Sha256>` و`subtle` وفحص طول المفتاح يشبه استبدال قفل تدريبي بلاستيكي بقفل فولاذي معتمد يرفض أي مفتاح ناقص الأسنان قبل تركيبه. **حدّ التشبيه:** يجب حفظ مفتاح `secret_key` خارج الشيفرة المصدرية وتدويره دوريًا.

**لماذا نتحقق من `secret_key.len() < 32` ونعيد `Result` بدل `.expect()`؟** لأن `Hmac::<Sha256>::new_from_slice` تقبل تقنيًا أي طول مفتاح (حتى مفتاح فارغ!)، لذا فإن ترك فحص الإنتروبيا أو استدعاء `.expect()` يفتح بابًا إما لمفاتيح ضعيفة أو لتعطل الخادم.

لذلك نرفض أي سرّ أقصر من 32 بايت (`256` بت) بخطأ `CsrfSignError::WeakSecret`، ثم نؤطّر `(session_id, nonce)` بالطول ونقارن الوسم بزمن ثابت عبر `subtle` (كما في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs)):

```rust
// [خارجي: يتطلب hmac و sha2 و subtle]
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

const MIN_CSRF_SECRET_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CsrfSignError {
    WeakSecret,
}

fn sign_csrf_token(
    secret_key: &[u8],
    session_id: &str,
    nonce: &str,
) -> Result<Vec<u8>, CsrfSignError> {
    if secret_key.len() < MIN_CSRF_SECRET_LEN {
        return Err(CsrfSignError::WeakSecret);
    }
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret_key).map_err(|_| CsrfSignError::WeakSecret)?;
    for part in [session_id.as_bytes(), nonce.as_bytes()] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().to_vec())
}

fn verify_hmac_constant_time(expected_tag: &[u8], provided_tag: &[u8]) -> bool {
    expected_tag.len() == provided_tag.len() && bool::from(expected_tag.ct_eq(provided_tag))
}
```

الجمع بين اشتراط `32` بايت على الأقل وإعادة `Result` والتأطير المسبوق بالطول و`subtle::ConstantTimeEq` يغلق المفاتيح الضعيفة والهلع وقت التشغيل وتصادم الحدود وقناة التوقيت الجانبية معًا.

---

## 4. طبقة `CorsLayer` الصارمة في `tower-http`

عكس ترويسة `Origin` ديناميكيًا أو قبول `Origin: null` مع `allow_credentials(true)` يتيح لأي موقع خبيث قراءة استجابات الـ API المصادَقة باسم الضحية.

`CorsLayer` مثل قائمة ضيوف مكتوبة بالحبر الدائم على باب القاعة: إذا كتبتَ اسمًا واحدًا صريحًا (`https://app.example.com`) لا يدخل غيره، أما إذا قلت للحارس «اسمح لكل من ينادي باسمه» فقد فتحت القاعة للجميع! **حدّ التشبيه:** `CORS` يحمي قراءة الاستجابة في المتصفح ولا يمنع إرسال الطلب نفسه؛ لذا لا يغني عن حماية `CSRF`.

وعندما تكون قيمة الترويسة ثابتة معروفة مسبقًا نستخدم **`HeaderValue::from_static("https://app.example.com")`** بدل `.parse().unwrap()` لتجنّب أي تحليل قابل للهلع في وقت التشغيل:

```rust
// [خارجي: يتطلب axum و tower_http = { version = "0.6", features = ["cors"] }]
use axum::http::{HeaderValue, Method, header};
use tower_http::cors::CorsLayer;

fn strict_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(HeaderValue::from_static("https://app.example.com"))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::HeaderName::from_static("x-csrf-token"),
        ])
        .allow_credentials(true)
}
```

تثبيت أصل صريح واحد عبر `HeaderValue::from_static` يضمن تفعيل `allow_credentials(true)` بأمان وخلوّ التهيئة من `.unwrap()` مع إضافة `tower-http` لترويسة `Vary: Origin` تلقائيًا.

### خطأ قريب (`Near-Miss`): تمرير ترويسة `Origin` خام قبل التحقق منها

لا يفرض المتصفح سياسة `Same-Origin` على مصافحات `WebSocket` أو قنوات الأحداث المرسلة من الخادم (`SSE`). عندما تشترط دالة القبول نوعًا موثَّقًا مثل **`TrustedSseOrigin`**، يمنع المترجم تمرير `String` خام بخطأ **`E0308`**:

```rust
struct TrustedSseOrigin(String); // يُبنى فقط عبر دالة تحقق صارمة من قائمة السماح

fn accept_sse_stream(origin: TrustedSseOrigin) {
    let _ = origin;
}

let raw_origin_header = "https://evil.com".to_string();
// ❌ محاولة فتح قناة بث أحداث (SSE) بتمرير ترويسة Origin الخام دون التحقق منها!
accept_sse_stream(raw_origin_header); // E0308: expected `TrustedSseOrigin`, found `String`
```

تحويل فحص `Origin` إلى قيد نوعي يجعل نسيان التحقق — وهو المبدأ نفسه ضد **اختطاف `WebSocket` عبر المواقع (`CSWSH`)** — خطأ ترجمة لا يُنشر أبدًا.

---

## 5. أنماط رموز `CSRF` وتعداد `CorsCredentialsMode` الصريح

اختيار نمط `CSRF` غير موقّع يسقط أمام النطاقات الفرعية، كما أن تمرير `bool` غامض لخيار اعتماد `CORS` (`allow_credentials`) يسهّل الجمع الكارثي بين البدل `*` والاعتماد.

استبدال `bool` بتعداد `CorsCredentialsMode::{DisallowCredentials, AllowCredentials}` يشبه استبدال مفتاح غير موسوم بزرّين واضحَي الوظيفة فلا يُضغط الزر الخطأ سهوًا.

**حدّ التشبيه:** لتطبيقات الجلسات الخادمية (`SSR`/`BFF`) يُفضّل **`Synchronizer Token`** عبر مولّد أرقام عشوائية آمن تشفيريًا (`256-bit CSPRNG`)، وللخدمات عديمة الحالة يُفضّل **`HMAC-Signed Session-Bound Double-Submit`** مع بادئة `__Host-`:

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
enum CorsCredentialsMode {
    DisallowCredentials,
    AllowCredentials,
}

fn allow_wildcard_origin(mode: CorsCredentialsMode) -> bool {
    mode == CorsCredentialsMode::DisallowCredentials
}

assert!(allow_wildcard_origin(CorsCredentialsMode::DisallowCredentials));
assert!(!allow_wildcard_origin(CorsCredentialsMode::AllowCredentials));
println!("CorsCredentialsMode policy verified");
// CorsCredentialsMode policy verified
```

التعداد الصريح يمنع الالتباس في موقع الاستدعاء ويفرض حظر البدل `*` فور طلب الاعتمادات (راجع `validate_cors_policy_with_mode` في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs)).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز `CSRF` و`SameSite` و`Fetch Metadata`؟** لأن لكل طبقة فجوة: `SameSite=Lax` لا يحمي النطاقات الفرعية ولا طلبات `GET` المعدِّلة للحالة، و`Fetch Metadata` لا تغطي العملاء القدامى، بينما الجمع بينها يغلق كل المتجهات.
- **متى تنهار دفاعات `Origin` و`CSRF`؟** في حالتين أساسيتين: (1) عند وجود ثغرة **`XSS`** على نفس الأصل (`same-origin`) لأن الشيفرة الخبيثة تقرأ رمز `CSRF` وتُرسل `Sec-Fetch-Site: same-origin`؛ (2) أمام وكيل تصيّد عكسي **`Evilginx`** الذي يستطيع إعادة كتابة ترويسة `Origin` في `HTTP`، ولذا يحتاج تسجيل الدخول الحساس إلى ربط تشفيري عبر **`WebAuthn`** (`clientDataJSON.origin` + `rpIdHash`) أو **`mTLS`**.

## خطأ شائع

> **الخطأ:** الاعتماد على `SameSite=Lax` وحده كحماية كافية ضد `CSRF`، أو استخدام `Double-Submit Cookie` بلا توقيع `HMAC`، أو عكس `Origin` ديناميكيًا مع `allow_credentials(true)`.
> **التصحيح:** استخدم `HMAC-Signed Session-Bound Double-Submit` (أو `Synchronizer Token`) مع ملف تعريف ارتباط يحمل بادئة `__Host-`، وافحص `Sec-Fetch-Site` و`Origin` بقائمة سماح مغلقة، وارفض `Origin: null` دائمًا.

## توقّع النتيجة

هل يقبل حارس `CORS` التالي أصلًا خبيثًا أم يرفضه؟ ولماذا؟

```rust
fn is_cors_origin_allowed(origin: &str) -> bool {
    const ALLOWED_ORIGINS: [&str; 2] = ["https://app.example.com", "https://admin.example.com"];
    ALLOWED_ORIGINS.contains(&origin)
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

سيطبع `true` فقط لـ **`https://app.example.com`** و`false` للثلاثة الباقية (`null` و`app.example.com.evil.com` و`evilapp.example.com`)؛ لأن الحارس يعتمد **مقارنة حرفية تامة فقط** بقائمة سماح مغلقة (بلا عكس ديناميكي للأصل، وبلا قبول لـ `null` أو `ends_with`/`starts_with` التي كانت ستسمح بسرقة بيانات المستخدم عبر `CORS`).

</details>

## تحدي

اكتب دالة `validate_request(origin: Option<&str>, sec_fetch_site: Option<&str>, content_type: Option<&str>, endpoint_kind: EndpointKind)` باستخدام التعداد الصريح `enum EndpointKind { Form, JsonApi }` بحيث:
1. ترفض أي طلب لا يطابق فيه `origin` الأصل `"https://app.example.com"` أو يحمل `sec_fetch_site` بقيمة خارج القائمة البيضاء (`"same-origin" | "none"`) عند وجود الترويسة.
2. إذا كان `endpoint_kind == EndpointKind::JsonApi`، ترفض أي `content_type` لا يطابق فيه نوع الوسائط (قبل `;` بعد التطبيع) القيمة `"application/json"` لمنع **`JSON CSRF`**.

<details><summary>الحل المقترح</summary>

```rust,lib
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EndpointKind {
    Form,
    JsonApi,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RequestValidationError {
    ForbiddenFetchSite,
    OriginMismatch,
    ExpectedJsonContentType,
}

pub fn validate_request(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    content_type: Option<&str>,
    endpoint_kind: EndpointKind,
) -> Result<(), RequestValidationError> {
    if sec_fetch_site.is_some_and(|site| !matches!(site, "same-origin" | "none")) {
        return Err(RequestValidationError::ForbiddenFetchSite);
    }
    if origin != Some("https://app.example.com") {
        return Err(RequestValidationError::OriginMismatch);
    }
    if endpoint_kind == EndpointKind::JsonApi {
        let media_type = content_type
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if !media_type.eq_ignore_ascii_case("application/json") {
            return Err(RequestValidationError::ExpectedJsonContentType);
        }
    }
    Ok(())
}
```

فحص `sec_fetch_site` ثم مطابقة `origin` حرفيًا ثم نوع الوسائط (`media_type`) يغلق `Form CSRF` و`JSON CSRF` عبر `text/plain` في بوابة واحدة واضحة الأخطاء.

</details>

---

## ملحق: التحصين المتقدّم ضد هجمات المتصفح العابرة للأصول (Hardening Appendix)

بعد إتقان مكدّس `CSRF` و`CORS` أعلاه، يجمع هذا الملحق تفاصيل تخزين الرموز وأربع فئات متقدمة تستغل حدود العزل داخل المتصفح:

### 1. تشريح أنماط هجوم `CSRF` السبعة و`CSWSH`

| نمط الهجوم | كيف ينفّذه المهاجم؟ | الدفاع الحاسم |
| --- | --- | --- |
| **1. `Form CSRF`** | نموذج HTML مخفي (`POST`) يُرسل تلقائيًا مع ملفات تعريف الارتباط بلا `CORS Preflight` | رمز `CSRF` موقّع + `SameSite=Lax/Strict` + `Sec-Fetch-Site` |
| **2. `JSON CSRF`** | نموذج `enctype="text/plain"` يرسل جسمًا يشبه JSON دون `Preflight` | اشتراط `Content-Type: application/json` (يرفض `Json<T>` في Axum `text/plain` بـ `415`) |
| **3. `Login CSRF`** | إجبار الضحية على الدخول بحساب المهاجم لتتبّع نشاطه أو التقاط بطاقته | حماية `/login` برمز `CSRF` قبل المصادقة وتدويره فور الدخول |
| **4. `Clickjacking`** | تضمين الصفحة داخل `<iframe>` شفاف فوق زر خادع فيضغط الضحية زرًا يحمل رمز `CSRF` صالحًا | `Content-Security-Policy: frame-ancestors 'none'` + `X-Frame-Options: DENY` |
| **5. `Stored XSS via CSRF`** | إجبار المشرف عبر `CSRF` على حفظ سيرة ذاتية تحوي `<script>` | دمج حماية `CSRF` مع ترميز `HTML` السياقي وسياسة أمن المحتوى (`CSP`) الصارمة |
| **6. `CSRF → ATO`** | إجبار الضحية عبر `CSRF` على تغيير بريده أو ربط حساب `OAuth` للاستيلاء على الحساب | رمز `CSRF` + إعادة مصادقة (`Password`/مصادقة الويب `WebAuthn`) للعمليات الحساسة |
| **7. `CSWSH` (`WebSocket`)** | تفتح `evil.com` اتصال `wss://app.example.com/ws` فيرفق المتصفح ملفات تعريف الارتباط مع `Upgrade` | فحص `Origin` بصرامة قبل `Upgrade` + تذكرة مصادقة لمرة واحدة (`One-Time Ticket`) |

### 2. مفاضلات تخزين الرموز وتفاصيل `SameSite`

- **التخزين الآمن:** استخدم `HttpOnly; Secure; SameSite=Lax/Strict` لملف تعريف ارتباط الجلسة (محمي من `XSS` عبر `document.cookie`)، وتجنّب `localStorage` و`sessionStorage` للأسرار طويلة الأمد لأنهما مقروءان مباشرة من JavaScript عند أي ثغرة `XSS`.
- **تحفّظات `SameSite=Lax`:** يُرسل ملف تعريف الارتباط في تنقلات `GET` العلوية، لذا لا تغيّر الحالة عبر `GET` أبدًا، وتذكّر أن `evil.example.com` و`app.example.com` هما `same-site`.

### 3. `XS-Leaks` و`postMessage` و`Reverse Tabnabbing` وهجمات `localhost`

- **`XS-Leaks` وترويسات العزل:** فعّل ثلاثية **سياسة فتح النوافذ عبر الأصول (`Cross-Origin-Opener-Policy: same-origin` — `COOP`)**، و**سياسة الموارد عبر الأصول (`Cross-Origin-Resource-Policy: same-origin` — `CORP`)**، و**سياسة التضمين عبر الأصول (`Cross-Origin-Embedder-Policy: require-corp` — `COEP`)** لمنع تسريب المعلومات عبر القنوات الجانبية.
- **`postMessage` و`Reverse Tabnabbing`:** مرّر أصلًا صريحًا في `targetOrigin` وافحص `event.origin` حرفيًا في أول سطر؛ وأضف `rel="noopener noreferrer"` على كل رابط `target="_blank"` مع `COOP: same-origin`.
- **مهاجمة `localhost` (`DNS Rebinding` و`CSWSH`):** لا تثق بالاستماع على `127.0.0.1` وحده؛ فأي صفحة ويب يزورها المستخدم تستطيع فتح اتصال `WebSocket` نحو `ws://127.0.0.1`. افرض فحص `Origin` و`Host` الصارم مع رمز مصادقة، أو انقل الخدمات المحلية إلى **Unix Domain Socket** بصلاحية `0600`.

### 4. أنماط الفشل الإنتاجية في `CORS` و`SameSite` وترويسات العزل

| نمط الفشل في الإنتاج | آلية الكسر الأمني | الثابت الهندسي المعتمد |
| --- | --- | --- |
| **تسميم التخزين المؤقت في شبكة توصيل المحتوى (`CDN`) بغياب `Vary: Origin`** | خادم يعكس أصلًا مسموحًا (`ACAO: https://app.example.com`) دون إرسال `Vary: Origin` فيُخزّن الـ CDN الاستجابة ويعيدها لأصل مختلف أو يسقط `CORS` | إرسال **`Vary: Origin`** دائمًا مع أي استجابة `CORS` ديناميكية (وحزمة `tower-http::cors::CorsLayer` تضيفها تلقائيًا) |
| **نافذة الدقيقتين في `SameSite=Lax` (`Lax+POST`)** | متصفح Chromium يُرسل ملفات تعريف الارتباط غير المصرَّح بـ `SameSite` في طلبات `POST` العابرة للمواقع خلال أول `120` ثانية من إصدارها لتوافق `SSO` | التصريح دائمًا بـ **`SameSite=Lax` أو `Strict`** صراحةً وعدم الاعتماد على السلوك الافتراضي للمتصفح، مع فرض رمز `CSRF` على كل `POST` |
| **نسيان `Sec-Fetch-Mode` و`Sec-Fetch-Dest`** | قبول طلب `Sec-Fetch-Site: cross-site` عندما يكون `mode=no-cors` أو `dest=image` يسمح بـ `XS-Leaks` وتوقيت الاستجابات | في نقاط النهاية الحساسة للـ API، السماح فقط بـ `Sec-Fetch-Site: same-origin` ورفض `Sec-Fetch-Mode: no-cors` على المسارات الموثّقة |
| **تضارب `COEP: require-corp` مع موارد الطرف الثالث** | تفعيل `COEP` يكسر تحميل الصور والخطوط الخارجية إن لم تُرسل `CORP: cross-origin`، فيتراجع الفريق عن العزل كاملًا | تطبيق `COOP: same-origin` و`CORP: same-origin` أولًا على لوحات التحكم، وتفعيل `COEP: credentialless` عند الحاجة لعزل `SharedArrayBuffer` |

---

- قاوم **CSRF** بنمط **`HMAC-Signed Session-Bound Double-Submit`** (أو `Synchronizer Token`) مع ملف تعريف ارتباط ببادئة `__Host-` وتأطير مسبوق بالطول ومقارنة ثابتة الزمن.
- طبّق **قائمة سماح مغلقة** لـ `Sec-Fetch-Site` + مطابقة حرفية لـ `Origin` + اشتراط `Content-Type: application/json` (ضد `JSON CSRF`) + فحص `Origin` عند مصافحة `WebSocket` (ضد `CSWSH`)، مع تذكّر أن `Origin` وحده لا يوقف وكيل `Evilginx` الذي يتطلب `WebAuthn` أو `mTLS`.
- احمِ ضد **اختطاف النقرات (`Clickjacking`)** بـ `CSP: frame-ancestors 'none'` و`X-Frame-Options: DENY`، ولا تعكس `Origin` مع `Allow-Credentials: true`، وارفض `Origin: null` دائمًا.

**المصادر:** [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)، [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)، [PortSwigger CSRF, CORS, Clickjacking & WebSockets Labs](https://portswigger.net/web-security/csrf)، [W3C Fetch Metadata Request Headers](https://w3c.github.io/webappsec-fetch-metadata/)، [XS-Leaks Wiki](https://xsleaks.dev/)، [MDN `Cross-Origin-Opener-Policy` & Isolation Headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy)، [MDN `Window.postMessage()` Security Concerns](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage#security_concerns)، [RFC 6265bis — Cookies & SameSite](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)، [`docs.rs/hmac`](https://docs.rs/hmac/) | **السابق:** [6.2ب نماذج التفويض المتقدّمة ومحرّكات السياسات (`RBAC`، `ABAC`، `ReBAC` & `Policy Engines`)](02b-rbac-abac-rebac-and-policy-engines.md) | **التالي:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **الدليل:** [دليل المستوى](./README.md)
