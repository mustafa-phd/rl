# 6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)

تقع ثغرة **تزوير الطلبات عبر المواقع (`CSRF` — Cross-Site Request Forgery)** لأن المتصفح يرفق ملفات تعريف الارتباط (`Cookies`) تلقائيًا مع الطلبات العابرة للمواقع، ما يمكّن صفحة خبيثة يزورها الضحية من تنفيذ أفعال حساسة باسمه.

لذلك نعتمد على **مكدّس دفاع متعدد الطبقات**: ترويسة `Sec-Fetch-Site` بقائمة سماح مغلقة + مطابقة `Origin` + رمز `CSRF` مربوط بالجلسة وموقّع بوسم مصادقة الرسالة `HMAC` + سمة `SameSite` + سياسة مشاركة الموارد عبر الأصول (**`CORS`**) صارمة + حظر التأطير (**`Clickjacking`**).

**خريطة الدرس:** هجوم `CSRF` عمليًا على خادم `Axum` وإغلاقه ← بوابة `Fetch Metadata` المغلقة ← حارس `CsrfGuard<'a, M>` بالتأطير المسبوق بالطول ← التوقيع الإنتاجي بـ `Hmac<Sha256>` و`subtle` ← طبقة `CorsLayer` الصارمة ← أنماط رموز `CSRF` وتعداد `CorsCredentialsMode` ← ملحق التحصين المتقدّم (بما فيه تشريح أنماط `CSRF` واختطاف `WebSocket` عبر المواقع `CSWSH`).

- **الحزمة المرجعية والمختبر:** راجع `CsrfTokenManager` وسياسة `Fetch Metadata` و`CORS` في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs) و[`authority-primitives`](../examples/authority-primitives/)، وطبّق التمرينين 1–2 (`verify_fetch_metadata` و`validate_cors_policy`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).

## 0. الهجوم أولًا: تنفيذ `CSRF` عابر للمواقع ثم إغلاقه في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` موقعًا خارجيًا خبيثًا من استغلال ملف تعريف ارتباط الجلسة الذي يرسله المتصفح تلقائيًا لتنفيذ إجراءات حساسة باسم الضحية؟

**التشبيه:** قبول تحويل مالي لمجرد وجود ملف تعريف ارتباط الجلسة يشبه بنكًا ينفّذ أي أمر تحويل يصل بالبريد ما دام الظرف يحمل اسم العميل، دون التأكد أن العميل نفسه أرسله من داخل البنك؛ **حدّ التشبيه** أن فحص `Sec-Fetch-Site` و`Origin` يحمي على حدود المتصفح، لكنه يسقط أمام البرمجة النصية عبر المواقع (`XSS`) على الأصل نفسه.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**التشبيه:** هذا المعالج يشبه **موظّف شباك يصرف الشيك بمجرّد رؤية توقيعك على الظرف دون التحقّق ممن سلّمه للشباك**؛ **حدّ التشبيه** أن المصادقة بملف تعريف الارتباط تثبت هوية المتصفح لكنها لا تثبت نية المستخدم في طلب عابر للمواقع.

تخيّل خادم **`Axum`** ينفّذ تحويلًا ماليًا على `POST /transfer` اعتمادًا على وجود ملف تعريف ارتباط الجلسة فقط، دون فحص ترويسة `Sec-Fetch-Site` أو `Origin`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::post};

async fn transfer(h: HeaderMap) -> StatusCode {
    if h.get("cookie").is_some() { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/transfer", post(transfer));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يستقبل معالج `transfer` جميع ترويسات الطلب في `HeaderMap` على المسار `POST /transfer`.
2. يتحقق فقط من وجود ترويسة `cookie` عبر `h.get("cookie").is_some()` ويعيد `StatusCode::OK` فورًا عند وجودها.
3. يهمل المعالج فحص مصدر الطلب وترويسات الأصل، فيُنفّذ أي طلب عابر للمواقع يرفق المتصفح معه ملف تعريف ارتباط الضحية تلقائيًا.

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يرسل موقع خبيث (`https://evil.example`) نموذج `POST` مخفيًا من متصفح الضحية، فيرفق المتصفح ملف تعريف الارتباط تلقائيًا وترويسة `Sec-Fetch-Site: cross-site`. الخادم المصاب ينفّذ التحويل بـ `200 OK`:

```bash
# طلب مزوّر قادم من https://evil.example مع ملف تعريف ارتباط الضحية -> ينجح التحويل!
curl -i -X POST -H "Cookie: sid=victim-1" \
  -H "Sec-Fetch-Site: cross-site" -H "Origin: https://evil.example" \
  http://127.0.0.1:3000/transfer
# HTTP/1.1 200 OK
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

**التشبيه:** قائمة السماح المغلقة لـ `Sec-Fetch-Site` و`Origin` تعمل كـ **حارس بوابة لا يقبل سوى الرسائل القادمة من داخل المبنى نفسه (`same-origin`)**؛ **حدّ التشبيه** أن الطلبات غير المرسلة من متصفح تحتاج حمايةً مكمّلة برمز `CSRF` موقّع.

نحافظ على فحص ملف تعريف الارتباط (`401`)، ثم نضيف بوابة **قائمة سماح مغلقة** على **`Sec-Fetch-Site`** و **`Origin`**: نقبل `same-origin` (مع تطابق `Origin` إن وُجد) أو `none`/غياب الترويسة بشرط تطابق `Origin` حرفيًا، ونرفض `cross-site` و`same-site` فورًا بـ `403 Forbidden`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::post};
async fn transfer(h: HeaderMap) -> StatusCode {
    let Some(_) = h.get("cookie") else { return StatusCode::UNAUTHORIZED; };
    let g = |k| h.get(k).and_then(|v| v.to_str().ok());
    let ok = matches!((g("sec-fetch-site"), g("origin")),
        (Some("same-origin"), None | Some("https://app.example.com"))
        | (Some("none") | None, Some("https://app.example.com")));
    if ok { StatusCode::OK } else { StatusCode::FORBIDDEN }
}
#[tokio::main] async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/transfer", post(transfer));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يرفض المعالج أي طلب بلا ملف تعريف ارتباط للجلسة عبر `StatusCode::UNAUTHORIZED` قبل فحص المصدر.
2. يقرأ `sec-fetch-site` و`origin` عبر الإغلاق المساعد `g` ويطبّق قائمة سماح مغلقة بـ `matches!`.
3. لا يمرّر إلا `same-origin` (مع أصل مطابق إن وُجد) أو `none`/`None` مع `Origin` مطابق حرفيًا، ويرفض `cross-site` و`same-site` بـ `StatusCode::FORBIDDEN`.

### الخطوة 4 — إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** الطلب العابر للمواقع ضد الخادم المُصلَح، فيُرفض فورًا بـ `403 Forbidden`، ولا يُقبل إلا الطلب المصادَق بملف تعريف ارتباط الجلسة والقادم من نفس الأصل:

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
```

---

## 1. بوابة `Fetch Metadata` وفشلها المغلق (`Fail-Closed`)

**المشكلة في جملة:** قبول الطلبات المغيِّرة للحالة (`POST`/`PUT`/`DELETE`) القادمة بـ `Sec-Fetch-Site: cross-site` أو `same-site` (النطاقات الفرعية) يفتح باب `CSRF` حتى مع ملفات تعريف الارتباط.

**تشبيه حسي واضح:** `Sec-Fetch-Site` تشبه ختم «بريد داخلي» يضعه ساعي البريد الرسمي (المتصفح) ولا تستطيع `JavaScript` تعديله؛ فإذا جاءت رسالة تحويل مالي بختم «بريد خارجي» (`cross-site`) تُرفض فورًا. **حدّ التشبيه:** العملاء القدامى قد لا يرسلون الترويسة، لذلك نحوّل حالة `None` إلى مطابقة `Origin` حرفيًا.

**كود قصير:** بوابة قائمة سماح مغلقة تقبل `same-origin` فقط، وتُلزم `none`/`None` بأصل مطابق حرفيًا:

```rust
fn allow_mutating_fetch(site: Option<&str>, origin: Option<&str>, allowed: &str) -> bool {
    match site {
        Some("same-origin") => origin.is_none_or(|orig| orig == allowed),
        Some("none") | None => origin == Some(allowed),
        _ => false,
    }
}
let app = "https://app.example.com";
assert!(allow_mutating_fetch(Some("same-origin"), Some(app), app));
assert!(!allow_mutating_fetch(Some("same-site"), Some(app), app));
assert!(!allow_mutating_fetch(Some("none"), None, app));
assert!(allow_mutating_fetch(Some("none"), Some(app), app));
```

**ما يحدث خطوة خطوة:**
1. يقبل الذراع `Some("same-origin")` الطلب بشرط تطابق `origin` مع `allowed` عند وجوده عبر `is_none_or`.
2. يُلزم الذراع `Some("none") | None` بوجود `origin == Some(allowed)` حرفيًا حتى لا يتسلل طلب بلا مصدر.
3. يُغلق الذراع `_ => false` الباب أمام `same-site` و`cross-site` وأي قيمة مجهولة بفشل مغلق.

---

## 2. مثال عملي: حارس `CsrfGuard<'a, M: MacVerifier>` والتأطير المسبوق بالطول

**المشكلة في جملة:** المقارنة الساذجة بين ملف تعريف الارتباط والترويسة تسقط أمام **`Subdomain Cookie Tossing`**، كما أن دمج `session_id` و`nonce` بفاصل `|` يسمح بتصادم الحدود بين `("a|b", "c")` و`("a", "b|c")`.

**تشبيه حسي واضح:** الرمز الموقّع بـ `HMAC` المربوط بالجلسة يشبه شيكًا ممهورًا بختم البنك السري ومكتوبًا عليه رقم حساب العميل؛ حتى لو طبع محتال نسختين متطابقتين من ورقة عادية، لا يستطيع تقليد ختم البنك المرتبط برقم الجلسة. **حدّ التشبيه:** تنهار الحماية إذا وُجدت ثغرة `XSS` على الأصل نفسه لأن الشيفرة تقرأ الرمز.

**كود قصير:** أولًا، تأطير `session_id` و`nonce` بطول `8` بايت (`u64::to_be_bytes`) لمنع تصادم الحدود:

```rust
fn frame_csrf_payload(session_id: &str, nonce: &str) -> Vec<u8> {
    let sid_len = (session_id.len() as u64).to_be_bytes();
    let nonce_len = (nonce.len() as u64).to_be_bytes();
    [&sid_len[..], session_id.as_bytes(), &nonce_len[..], nonce.as_bytes()].concat()
}
assert_ne!(frame_csrf_payload("a|b", "c"), frame_csrf_payload("a", "b|c"));
```

**ما يحدث خطوة خطوة:**
1. تحوّل `frame_csrf_payload` طول `session_id` وطول `nonce` إلى `8` بايت بترتيب Big-Endian عبر `u64::to_be_bytes()`.
2. تجمع `[sid_len, session_id, nonce_len, nonce]` في مصفوفة بايتات واحدة عبر `concat()`.
3. يثبت `assert_ne!` أن `("a|b", "c")` و`("a", "b|c")` ينتجان بايتات مختلفة تمامًا فلا تتصادم حدود الحقول.

ثانيًا، حارس **`CsrfGuard<'a, M: MacVerifier>`** (بمدة الحياة `'a` للأصل المستعار دون نسخ، ومعامل `M` لفصل محرك التوقيع) يستخدم **التأطير المسبوق بالطول نفسه** داخل `issue` لا فاصل `|`:

```rust
trait MacVerifier {
    fn sign(&self, framed: &[u8]) -> String;
}
struct StubHmac;
impl MacVerifier for StubHmac {
    fn sign(&self, f: &[u8]) -> String {
        format!("{f:02x?}")
    }
}
assert!(!StubHmac.sign(b"test").is_empty());
```

**ما يحدث خطوة خطوة:**
1. تفصل السمة `MacVerifier` عقد التوقيع `sign(&self, framed: &[u8])` عن التفاصيل التشفيرية الفعلية.
2. يوفّر `StubHmac` تطبيقًا اختباريًا بسيطًا يحوّل البايتات المؤطَّرة إلى سلسلة سداسية عشرية.

ثم نربط التوقيع بحارس **`CsrfGuard`** الذي يؤطّر طول كل حقل بـ 8 بايتات (`Length-Prefixed Framing`) لمنع تصادم الحقول:

```rust,lib
pub trait MacVerifier {
    fn sign(&self, f: &[u8]) -> String;
}
pub struct CsrfGuard<'a, M: MacVerifier>(&'a str, M);
impl<'a, M: MacVerifier> CsrfGuard<'a, M> {
    pub fn new(allowed_origin: &'a str, mac: M) -> Self {
        Self(allowed_origin, mac)
    }
    pub fn issue(&self, s: &str, n: &str) -> Result<String, &'static str> {
        let f = |x: &str| [&(x.len() as u64).to_be_bytes()[..], x.as_bytes()].concat();
        let ok = !self.0.is_empty() && !s.is_empty() && !n.is_empty() && !n.contains('.');
        ok.then(|| format!("{n}.{}", self.1.sign(&[f(s), f(n)].concat()))).ok_or("bad")
    }
}
```

**ما يحدث خطوة خطوة:**
1. يفصل `CsrfGuard<'a, M: MacVerifier>` محرك التوقيع كسمة عامة ويستعير `allowed_origin` عبر الباني `CsrfGuard::new` دون نسخ.
2. ترفض `issue` أي أصل أو معرّف جلسة فارغ أو رمز `n` فارغ أو يحوي `.` بـ `Err("bad")` قبل التوقيع.
3. تؤطّر الدالة `s` و`n` بطوليهما ثم تستدعي `self.1.sign(...)` وتعيد الصيغة `"{n}.{tag}"` بلا تصادم حدود (`g.issue("a|b", "c") != g.issue("a", "b|c")`).

ثالثًا، التحقق في `verify_csrf` برفض `session_id` الفارغ أولًا ثم تمرير مقارنة ملف تعريف الارتباط والترويسة ومطابقة وسم مصادقة الرسالة (`MAC`) عبر دالة مقارنة محقونة `ct_eq` (في الإنتاج تُمرَّر دالة مبنية على **`subtle::ConstantTimeEq`** كما في القسم 3 أدناه بدل كتابة حلقة يدوية):

```rust
fn verify_csrf(
    sid: &str, ck: &str, hdr: &str, sign: fn(&str, &str) -> String, ct_eq: fn(&[u8], &[u8]) -> bool,
) -> bool {
    if sid.is_empty() || !ct_eq(ck.as_bytes(), hdr.as_bytes()) {
        return false;
    }
    let Some((nonce, tag)) = hdr.split_once('.') else { return false };
    !nonce.is_empty() && ct_eq(sign(sid, nonce).as_bytes(), tag.as_bytes())
}
let sign = |sid: &str, n: &str| format!("{}:{sid}:{}:{n}", sid.len(), n.len());
let stub_eq = |a: &[u8], b: &[u8]| a == b; // اختبار فقط — للإنتاج: subtle::ConstantTimeEq
let (tok, bad) = (format!("n1.{}", sign("s1", "n1")), format!("n1.{}", sign("", "n1")));
assert!(verify_csrf("s1", &tok, &tok, sign, stub_eq));
assert!(!verify_csrf("s2", &tok, &tok, sign, stub_eq));
assert!(!verify_csrf("", &bad, &bad, sign, stub_eq));
```

**ما يحدث خطوة خطوة:**
1. ترفض `verify_csrf` أي `sid` فارغ أولًا، ثم تفوّض مقارنة ملف تعريف الارتباط `ck` والترويسة `hdr` إلى المعامل المحقون `ct_eq`.
2. تفصل `hdr.split_once('.')` الرمز إلى `(nonce, tag)` وتتحقق من عدم فراغ `nonce`.
3. تعيد حساب التوقيع `sign(sid, nonce)` وتقارنه مع `tag` عبر `ct_eq` نفسه، فترفض تزوير النطاق الفرعي وإعادة استخدام رمز جلسة أخرى.

---

## 3. التوقيع الإنتاجي: `Hmac<Sha256>` مع `subtle::ConstantTimeEq`

**المشكلة في جملة:** استخدام توقيع توضيحي أو مقارنة `==` عادية في الإنتاج يعرّض رموز `CSRF` للتزوير وقنوات التوقيت الجانبية.

**تشبيه حسي واضح:** استبدال `StubHmac` بـ `Hmac<Sha256>` و`subtle` يشبه استبدال قفل تدريبي بلاستيكي بقفل فولاذي معتمد دوليًا قبل افتتاح الخزنة للجمهور. **حدّ التشبيه:** يجب حفظ مفتاح `secret` خارج الشيفرة المصدرية وتدويره دوريًا.

**كود قصير:** رمز مصادقة الرسالة `HMAC-SHA256` مسبوق بالطول مع مقارنة ثابتة الزمن عبر `subtle` (كما في [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs)):

```rust
// [خارجي: يتطلب hmac و sha2 و subtle]
use {hmac::{Hmac, KeyInit, Mac}, sha2::Sha256, subtle::ConstantTimeEq};

fn sign_csrf_token(secret: &[u8], session_id: &str, nonce: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("valid key");
    for part in [session_id.as_bytes(), nonce.as_bytes()] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.finalize().into_bytes().to_vec()
}
fn verify_hmac_ct(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
```

**ما يحدث خطوة خطوة:**
1. تهيّئ `sign_csrf_token` محرك `Hmac::<Sha256>` بالمفتاح السري `secret`.
2. تمرّ على `session_id` و`nonce` وتحدّث التوقيع بطول كل جزء (`u64::to_be_bytes`) ثم بايتاته لمنع تصادم الحدود.
3. تقارن `verify_hmac_ct` الطولين وتستخدم `a.ct_eq(b)` من حزمة `subtle` للتحقق بزمن ثابت دون تسريب توقيت.

---

## 4. طبقة `CorsLayer` الصارمة في `tower-http`

**المشكلة في جملة:** عكس ترويسة `Origin` ديناميكيًا أو قبول `Origin: null` مع `allow_credentials(true)` يتيح لأي موقع خبيث قراءة استجابات الـ API المصادَقة باسم الضحية.

**تشبيه حسي واضح:** `CorsLayer` مثل قائمة ضيوف مكتوبة بالحبر الدائم على باب القاعة: إذا كتبتَ اسمًا واحدًا صريحًا (`https://app.example.com`) لا يدخل غيره، أما إذا قلت للحارس «اسمح لكل من ينادي باسمه» فقد فتحت القاعة للجميع! **حدّ التشبيه:** `CORS` يحمي قراءة الاستجابة في المتصفح ولا يمنع إرسال الطلب نفسه؛ لذا لا يغني عن حماية `CSRF`.

**صياغة Rust قبل استخدامها — `::<T>` (Turbofish):** في السطر `"https://app.example.com".parse::<HeaderValue>()` نكتب `::<HeaderValue>` لإخبار الدالة العامة `parse` بالنوع المستهدف تحويل النص إليه.

**كود قصير:** تثبيت أصل صريح واحد مع `allow_credentials(true)` في `tower-http`:

```rust
// [خارجي: يتطلب axum و tower_http = { version = "0.6", features = ["cors"] }]
use axum::http::{HeaderValue, Method, header};
use tower_http::cors::CorsLayer;

fn strict_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin("https://app.example.com".parse::<HeaderValue>().unwrap())
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::HeaderName::from_static("x-csrf-token"),
        ])
        .allow_credentials(true)
}
```

**ما يحدث خطوة خطوة:**
1. تثبّت `strict_cors_layer` أصلًا صريحًا واحدًا عبر `allow_origin` بعد تحويله بـ `parse::<HeaderValue>()`.
2. تحصر الطرق في `GET`/`POST`/`PUT`/`DELETE` والترويسات في `CONTENT_TYPE` و`x-csrf-token` فقط.
3. تفعّل `allow_credentials(true)` بأمان مع إضافة `tower-http` لترويسة `Vary: Origin` تلقائيًا.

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

**لماذا يفشل؟** تحويل فحص `Origin` إلى قيد نوعي يجعل نسيان التحقق — وهو المبدأ نفسه ضد **اختطاف `WebSocket` عبر المواقع (`CSWSH`)** — خطأ ترجمة لا يُنشر أبدًا.

---

## 5. أنماط رموز `CSRF` وتعداد `CorsCredentialsMode` الصريح

**المشكلة في جملة:** اختيار نمط `CSRF` غير موقّع يسقط أمام النطاقات الفرعية، كما أن تمرير `bool` غامض لخيار اعتماد `CORS` (`allow_credentials`) يسهّل الجمع الكارثي بين البدل `*` والاعتماد.

**تشبيه حسي واضح:** استبدال `bool` بتعداد `CorsCredentialsMode::{DisallowCredentials, AllowCredentials}` يشبه استبدال مفتاح كهربائي غير موسوم بزرّين مكتوب على كل منهما وظيفته بخط عريض، فلا يضغط المهندس الزر الخطأ سهوًا.

**حدّ التشبيه:** لتطبيقات الجلسات الخادمية (`SSR` أو `BFF`) يُفضّل **`Synchronizer Token`** المولّد عبر مولّد عشوائي تشفيري `256-bit CSPRNG`، وللخدمات عديمة الحالة يُفضّل **`HMAC-Signed Session-Bound Double-Submit`** مع بادئة `__Host-` لملف تعريف الارتباط.

**كود قصير:** استخدام التعداد الصريح **`CorsCredentialsMode`** لمنع البدل `*` مع الاعتماد (كما في `validate_cors_policy_with_mode` داخل [`src/csrf.rs`](../examples/level-06-web-security/src/csrf.rs)):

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

**ما يحدث خطوة خطوة:**
1. يستبدل التعداد `CorsCredentialsMode` أي `bool` غامض بخيارين صريحين: `DisallowCredentials` و`AllowCredentials`.
2. تسمح `allow_wildcard` بالبدل `*` فقط عند `CorsCredentialsMode::DisallowCredentials`.
3. تؤكد التأكيدات منع البدل `*` فورًا متى طُلبت الاعتمادات (`AllowCredentials`).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز `CSRF` و`SameSite` و`Fetch Metadata`؟** لأن لكل طبقة فجوة: `SameSite=Lax` لا يحمي النطاقات الفرعية ولا طلبات `GET` المعدِّلة للحالة، و`Fetch Metadata` لا تغطي العملاء القدامى، بينما الجمع بينها يغلق كل المتجهات.
- **متى تنهار كل دفاعات `CSRF` دفعة واحدة؟** عند وجود ثغرة **`XSS`** على نفس الأصل (`same-origin`)؛ لأن الشيفرة الخبيثة تقرأ رمز `CSRF` وتُرسل `Sec-Fetch-Site: same-origin`! لذلك فإن حماية `CSRF` و`XSS` (الدرس 6.4) متلازمتان.

## خطأ شائع

> **الخطأ:** الاعتماد على `SameSite=Lax` وحده كحماية كافية ضد `CSRF`، أو استخدام `Double-Submit Cookie` بلا توقيع `HMAC`، أو عكس `Origin` ديناميكيًا مع `allow_credentials(true)`.
> **التصحيح:** استخدم `HMAC-Signed Session-Bound Double-Submit` (أو `Synchronizer Token`) مع ملف تعريف ارتباط يحمل بادئة `__Host-`، وافحص `Sec-Fetch-Site` و`Origin` بقائمة سماح مغلقة، وارفض `Origin: null` دائمًا.

## توقّع النتيجة

هل يقبل حارس `CORS` التالي أصلًا خبيثًا أم يرفضه؟ ولماذا؟

```rust
fn is_cors_origin_allowed(origin: &str) -> bool {
    const ALLOWED: [&str; 2] = ["https://app.example.com", "https://admin.example.com"];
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

سيطبع `true` فقط لـ **`https://app.example.com`** و`false` للثلاثة الباقية (`null` و`app.example.com.evil.com` و`evilapp.example.com`)؛ لأن الحارس يعتمد **مقارنة حرفية تامة فقط** بقائمة سماح مغلقة (بلا عكس ديناميكي للأصل، وبلا قبول لـ `null` أو `ends_with`/`starts_with` التي كانت ستسمح بسرقة بيانات المستخدم عبر `CORS`).
</details>

## تحدي

اكتب دالة `validate_request(origin: Option<&str>, sec_fetch_site: Option<&str>, content_type: Option<&str>, kind: EndpointKind) -> Result<(), &'static str>` باستخدام التعداد الصريح `enum EndpointKind { Form, JsonApi }` بحيث:
1. ترفض أي طلب لا يطابق فيه `origin` الأصل `"https://app.example.com"` أو يحمل `sec_fetch_site` بقيمة خارج القائمة البيضاء (`"same-origin" | "none"`) عند وجود الترويسة.
2. إذا كان `kind == EndpointKind::JsonApi`، ترفض أي `content_type` لا يطابق فيه نوع الوسائط (قبل `;` بعد التطبيع) القيمة `"application/json"` لمنع **`JSON CSRF`**.

<details><summary>الحل المقترح</summary>

```rust,lib
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum EndpointKind {
    Form,
    JsonApi,
}
pub fn validate_request(
    origin: Option<&str>, site: Option<&str>, ct: Option<&str>, k: EndpointKind,
) -> Result<(), &'static str> {
    let m = ct.unwrap_or("").split(';').next().unwrap_or("").trim();
    if site.is_some_and(|s| !matches!(s, "same-origin" | "none")) { Err("site") }
    else if origin != Some("https://app.example.com") { Err("bad origin") }
    else if k != EndpointKind::Form && !m.eq_ignore_ascii_case("application/json") { Err("j") }
    else { Ok(()) }
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `validate_request` أي قيمة لـ `site` خارج `"same-origin" | "none"` عند وجودها، ثم تتحقق من تطابق `origin` حرفيًا مع `"https://app.example.com"`.
2. إذا كان المسار `EndpointKind::JsonApi`، تقتطع نوع الوسائط `m` قبل `;` وترفض أي قيمة لا تطابق `"application/json"` دون حساسية لحالة الأحرف.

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
- طبّق **قائمة سماح مغلقة** لـ `Sec-Fetch-Site` + مطابقة حرفية لـ `Origin` + اشتراط `Content-Type: application/json` (ضد `JSON CSRF`) + فحص `Origin` عند مصافحة `WebSocket` (ضد `CSWSH`).
- احمِ ضد **Clickjacking** بـ `CSP: frame-ancestors 'none'` و`X-Frame-Options: DENY`، ولا تعكس `Origin` مع `Allow-Credentials: true`، وارفض `Origin: null` دائمًا.

**المصادر:** [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)، [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)، [PortSwigger CSRF, CORS, Clickjacking & WebSockets Labs](https://portswigger.net/web-security/csrf)، [W3C Fetch Metadata Request Headers](https://w3c.github.io/webappsec-fetch-metadata/)، [XS-Leaks Wiki](https://xsleaks.dev/)، [MDN `Cross-Origin-Opener-Policy` & Isolation Headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy)، [MDN `Window.postMessage()` Security Concerns](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage#security_concerns)، [RFC 6265bis — Cookies & SameSite](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)، [`docs.rs/hmac`](https://docs.rs/hmac/) | **السابق:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات](02-authorization-idor-and-data-exposure.md) | **التالي:** [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](04-injection-xss-file-upload-and-parsing.md) | **الدليل:** [دليل المستوى](./README.md)
