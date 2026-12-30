# 6.5ج هجمات التوجيه وإشعارات الويب وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل وذاكرة التخزين المؤقت، تفتح هجمات التوجيه وتطبيع الروابط (**حقن ترويسة المضيف `Host Header Injection`**، و**إعادة التوجيه المفتوحة `Open Redirect`** عبر `/%5cevil.com` أو `%09` أو `%255c`)، والتحقق المختل من **إشعارات الويب (`Webhooks`)**، وتضخيم استعلامات **`GraphQL`** مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** مختبر هجوم ودفاع `Open Redirect` في `Axum` ← حقن `Host` وإعادة التوجيه المفتوحة ← اجتياز المسار في العميل (`CSPT`) وتلوّث المعاملات (`HPP`/`SSPP`) ← تحصين `Webhooks` بسمة `MacVerifier` المعمَّمة وتوقيع داخلي مسبوق بالطول ومنع الإعادة ← ماسح `GraphQL` الواعي بالرموز وحدّ العمق (رفض عمق 31) ← تفويض الحقول بـ `ActorContext` والتكلفة الضربية ← ملحق التحصين المتقدّم.

> **حدود الملكية (`6.5ج`):** يمتلك هذا الدرس هجمات **`GraphQL`** ودفاعات الـ `Webhooks` والتوجيه؛ بينما يمتلك [5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) المعمارية والمخطط و`DataLoader`.

- **حزمة تحصين `GraphQL` المشتركة:** يرتكز التحقق التكراري وتفويض الحقول على [`document/`](../examples/graphql-guard-primitives/src/document/) و[`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) و[`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs).
- **مدقّق إشعارات الويب وإعادة التوجيه والمختبر:** راجع `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) و[`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs)، وطبّق `validate_safe_redirect` و`check_graphql_budget` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: تصيّد المستخدمين عبر `Open Redirect` (`/%5cevil.com`) وإغلاقه في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` مهاجمًا من تمرير رابط عودة مرمَّز (`/%5cevil.com`) بعد تسجيل الدخول، فيطبّعه المتصفح إلى `//evil.com` ويحوّل الضحية إلى صفحة تصيّد مطابقة لموقعك؟

**التشبيه:** فحص `!next.contains('\\')` وحده يشبه حارسًا يفتّش عن كلمة محظورة بحروفها الظاهرة فقط ويغفل عن كتابتها مشفّرة (`%5c`) فيفكّها المتصفح لاحقًا؛ **حدّ التشبيه** أن حظر الترميزات الخطرة خطوة أولى، بينما يتطلب الإنتاج فكّ ترميز تكراريًا وفحص كل طبقة.

### الخادم المصاب (`Vulnerable Server`)

يتحقق المعالج التالي من بدء المسار بـ `/` وعدم احتوائه على `//` أو `\` خام، متجاهلًا `%5c` و`%255c` ومحارف التحكم مثل `\t` (`%09`) التي يطبّعها المتصفح وفق **معيار عناوين الويب `WHATWG URL`**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn vulnerable_login_redirect(headers: HeaderMap) -> Result<String, StatusCode> {
    let next_path = headers.get("x-next-path").and_then(|val| val.to_str().ok()).unwrap_or("");
    if next_path.starts_with('/') && !next_path.starts_with("//") && !next_path.contains('\\') {
        Ok(format!("302 Found -> Location: {next_path} (redirects to //evil.com phishing)"))
    } else {
        Err(StatusCode::BAD_REQUEST)
    }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/login-next", get(vulnerable_login_redirect));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

يرسل المهاجم رابط الدخول بـ `/%5cevil.com` فيقبلها الخادم ويُصدر ترويسة التحويل:

```bash
curl -i -H "X-Next-Path: /%5cevil.com" http://127.0.0.1:3000/login-next
# HTTP/1.1 200 OK
# 302 Found -> Location: /%5cevil.com (redirects to //evil.com phishing)
```

### الإصلاح المعماري في `Axum`

نغلق جميع مسارات التهريب بفحص المسار ثم فكّ الترميز النِّسبي تكراريًا حتى أربع طبقات مع التحقق من أمان كل طبقة: نرفض أي مسار لا يبدأ بـ `/` أو يبدأ بـ `//`، ونرفض `\` والمسافات الأولية أو المضمَّنة (`is_whitespace()`) وجميع محارف التحكم (`is_control()`) سواءً وردت خامًا أو مرمَّزة (`%20`، `%00`..`%1f`، `%7f`)، ونرفض أي هروب نسبي تالف أو مقطوع (`%+a`، `%2`) وأي `%` متبقٍ بعد الطبقة الرابعة:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
fn is_safe_redirect_layer(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.chars().any(|ch| ch == '\\' || ch.is_control() || ch.is_whitespace())
}
fn decode_percent_once(input: &str) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    let mut changed = false;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hex = input.get(idx + 1..idx + 3)?;
            if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            idx += 3;
            changed = true;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok().map(|decoded| (decoded, changed))
}
async fn safe_login_redirect(headers: HeaderMap) -> Result<String, StatusCode> {
    let next_path = headers.get("x-next-path").and_then(|val| val.to_str().ok()).unwrap_or("");
    if !is_safe_redirect_layer(next_path) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut current = next_path.to_string();
    for _ in 0..4 {
        let (decoded, changed) = decode_percent_once(&current).ok_or(StatusCode::BAD_REQUEST)?;
        if !changed {
            return Ok(format!("Location: {next_path}"));
        }
        if !is_safe_redirect_layer(&decoded) {
            return Err(StatusCode::BAD_REQUEST);
        }
        current = decoded;
    }
    if current.contains('%') {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(format!("Location: {next_path}"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/login-next", get(safe_login_redirect));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

فكّ الترميز التكراري حتى أربع طبقات يضمن أن حمولات التشفير المتعدد مثل `/%255cevil.com` أو `/%20/evil.com` أو محارف التحكم `%00`..`%1f` و`%7f` تُكشف وتُرفض في طبقتها قبل إصدار ترويسة `Location`.
كما أن اشتراط `is_ascii_hexdigit()` يرفض أي هروب نسبي تالف مثل `/%+a` أو مقطوع مثل `/%2` فورًا بدل تمريره أو إساءة تفسيره.
الآن يُرفَض `/%5cevil.com` وجميع حمولات المسافات والتحكم والهروب التالف بـ `400 Bad Request` بينما يمرّ المسار الداخلي `/dashboard`:

```bash
# 1) نفس هجوم /%5cevil.com يُرفَض الآن:
curl -i -H "X-Next-Path: /%5cevil.com" http://127.0.0.1:3000/login-next
# HTTP/1.1 400 Bad Request
# 2) مسار داخلي آمن يمرّ:
curl -i -H "X-Next-Path: /dashboard" http://127.0.0.1:3000/login-next
# HTTP/1.1 200 OK
# Location: /dashboard
```

## 1. حقن ترويسة المضيف (`Host`) وإعادة التوجيه المفتوحة (`Open Redirect`)

**لماذا يقع حقن `Host`؟** بناء رابط إعادة تعيين كلمة المرور من `req.host()` يسمح لمهاجم يرسل `Host: evil.com` بتسميم البريد الرسمي وسرقة رمز الاستعادة عند نقر الضحية. القاعدة الحتمية: ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط وتحقق من تنقية الرمز:

أولًا، نبني رابط إعادة التعيين من ثابت `CANONICAL_BASE_URL` فقط مع تنقية الرمز وفحص طبقة مسار إعادة التوجيه `is_safe_redirect_layer`:

```rust
const CANONICAL_BASE_URL: &str = "https://app.example.com";

fn build_reset_link(reset_code: &str) -> Option<String> {
    if reset_code.is_empty() || !reset_code.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("{CANONICAL_BASE_URL}/reset?code={reset_code}"))
}

fn is_safe_redirect_layer(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.chars().any(|ch| ch == '\\' || ch.is_control() || ch.is_whitespace())
}

assert_eq!(
    build_reset_link("abc123").as_deref(),
    Some("https://app.example.com/reset?code=abc123")
);
assert!(build_reset_link("x&host=evil.com").is_none());
assert!(is_safe_redirect_layer("/dashboard") && !is_safe_redirect_layer("//evil.com"));
```

ثانيًا، نفكّ الترميز النِّسبي تكراريًا حتى أربع طبقات لمنع تهريب المسارات عبر الترميز المتعدد:
- نشترط `is_ascii_hexdigit()` لكل زوج ست‌عشري ونفحص كل طبقة مفكّكة بـ `is_safe_redirect_layer`.
- نرفض أي `%` متبقٍ بعد أربع جولات لإغلاق `/%5cevil.com` ومحرفَي إرجاع السطر (`CRLF`).

```rust
fn decode_percent_once(input: &str) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    let mut changed = false;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hex = input.get(idx + 1..idx + 3)?;
            if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            idx += 3;
            changed = true;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok().map(|decoded| (decoded, changed))
}

fn verify_redirect_layers(next_path: &str) -> Option<&str> {
    let safe = |path: &str| {
        path.starts_with('/')
            && !path.starts_with("//")
            && !path.chars().any(|ch| ch == '\\' || ch.is_control() || ch.is_whitespace())
    };
    if !safe(next_path) {
        return None;
    }
    let mut current = next_path.to_string();
    for _ in 0..4 {
        let (decoded, changed) = decode_percent_once(&current)?;
        if !changed {
            return Some(next_path);
        }
        if !safe(&decoded) {
            return None;
        }
        current = decoded;
    }
    if current.contains('%') {
        None
    } else {
        Some(next_path)
    }
}

assert_eq!(verify_redirect_layers("/dashboard"), Some("/dashboard"));
assert!(verify_redirect_layers("/%5cevil.com").is_none());
```

وللجمع بين بناء رابط الاستعادة والتحقق من طبقات إعادة التوجيه في وحدة واحدة قابلة للنسخ:
- تُعيد النسخة المجمّعة أدناه الدالتين معًا مع فحوصات الاختبار الكاملة.
- يُنصح بتشغيلها كاملة قبل اعتماد سياسة إعادة التوجيه في بوابة الدخول.

<details>
<summary>الكود المجمّع الكامل لحارس روابط الاستعادة وإعادة التوجيه `safe_redirect_path`</summary>

```rust
const CANONICAL_BASE_URL: &str = "https://app.example.com";
fn build_reset_link(reset_code: &str) -> Option<String> {
    if reset_code.is_empty() || !reset_code.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("{CANONICAL_BASE_URL}/reset?code={reset_code}"))
}
fn is_safe_redirect_layer(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.chars().any(|ch| ch == '\\' || ch.is_control() || ch.is_whitespace())
}
fn decode_percent_once(input: &str) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    let mut changed = false;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hex = input.get(idx + 1..idx + 3)?;
            if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            idx += 3;
            changed = true;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok().map(|decoded| (decoded, changed))
}
fn safe_redirect_path(next_path: &str) -> Option<&str> {
    if !is_safe_redirect_layer(next_path) {
        return None;
    }
    let mut current = next_path.to_string();
    for _ in 0..4 {
        let (decoded, changed) = decode_percent_once(&current)?;
        if !changed {
            return Some(next_path);
        }
        if !is_safe_redirect_layer(&decoded) {
            return None;
        }
        current = decoded;
    }
    if current.contains('%') {
        return None;
    }
    Some(next_path)
}
assert_eq!(
    build_reset_link("abc123").as_deref(),
    Some("https://app.example.com/reset?code=abc123")
);
assert!(build_reset_link("x&host=evil.com").is_none());
assert_eq!(safe_redirect_path("/dashboard"), Some("/dashboard"));
for bad in ["/%5cevil.com", "/%0a/evil.com", "/%0d%0aSet-Cookie:a=b", "/dashboard evil"] {
    assert!(safe_redirect_path(bad).is_none());
}
```

</details>

بناء رابط الاستعادة من ثابت `CANONICAL_BASE_URL` يقطع حقن ترويسة `Host` من جذوره مهما أرسل المهاجم. وتفكّ `safe_redirect_path` الترميز النِّسبي تكراريًا حتى أربع طبقات بشرط `is_ascii_hexdigit()` وفحص `is_whitespace()` و`is_control()` ورفض أي `%` متبقٍ، فتغلق المسافات المرمَّزة ومحارف التحكم وحقن محرفَي إرجاع السطر (`CRLF`) والهروب التالف مثل `/%+a` و`/%2`. بذلك يبقى المستخدم داخل نطاق التطبيق الأصلي.

### خطأ قريب (`Near-Miss`): فحص `Open Redirect` سطحي يتجاهل `%5c`

لاحظ كيف يفشل `!next.contains('\\')` أمام `/%5cevil.com` لأن الشرطة المائلة العكسية مرمَّزة نسبيًا ثم يطبّعها المتصفح إلى `//evil.com`:

```rust
// ❌ [runtime] فحص `!next.contains('\\')` وحده يقبل `/%5cevil.com` الذي ينقلب إلى `//evil.com`!
fn naive_redirect_ok(next_path: &str) -> bool {
    next_path.starts_with('/') && !next_path.starts_with("//") && !next_path.contains('\\')
}
assert!(
    !naive_redirect_ok("/%5cevil.com"),
    "Naive redirect check accepted percent-encoded backslash /%5cevil.com!"
);
```

## 2. اجتياز المسار في العميل (`CSPT`) وتلوّث المعاملات (`HPP` / `SSPP`)

- **اجتياز المسار في العميل (`CSPT`):** دمج معرّف مستخدم نصيًا في مسار مثل `/api/invoices/${id}` يتيح تمرير `../admin` لاستدعاء نقطة نهاية إدارية بجلسة الضحية. نقيّد كل مقطع مسار بقائمة سماح حرفية (`A-Za-z0-9-_`).
- **تلوّث المعاملات (`HPP` / `SSPP`):** لصق مدخل المستخدم داخل سلسلة استعلام خلفية (`?user={u}`) يتيح حقن `&role=admin`. ترميز كل قيمة نسبيًا يحوّل `&` و`=` إلى نص عادي (`%26` و`%3D`):

```rust
fn safe_path_segment(segment: &str) -> Option<&str> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return None;
    }
    if !segment.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) {
        return None;
    }
    Some(segment)
}
fn encode_query_param(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}
assert_eq!(safe_path_segment("inv_42"), Some("inv_42"));
assert!(safe_path_segment("../admin").is_none());
assert_eq!(
    format!("user={}", encode_query_param("ali&role=admin")),
    "user=ali%26role%3Dadmin"
);
```

تقييد كل مقطع مسار بقائمة سماح حرفية يقطع اجتياز المسار في العميل (`CSPT`)، وترميز قيم الاستعلام يمنع حقن معاملات خلفية إضافية (`SSPP`/`HPP`).

## مثال عملي

### 3. تحصين إشعارات الويب (`Webhooks`): حساب رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) داخليًا ومنع الإعادة

**لماذا تُخترَق معظم بوابات الـ `Webhooks`؟**
1. **تمرير التوقيع المتوقَّع كمعامل من المستدعي:** خطأ كارثي يفرغ التحقق من مضمونه. يجب أن **يحتفظ المدقّق بالسرّ داخليًا** ويحسب التوقيع المتوقَّع بنفسه ثم يقارنه بزمن ثابت مع التوقيع الوارد.
2. **تصادم الحدود بلا تأطير بالطول:** لصق `nonce` و`body` بلا أطوال يجعل `"ab" + "c"` يطابق `"a" + "bc"`. التأطير بـ 8 بايت لطول كل حقل (`u64::to_be_bytes()`) يمنع أي تصادم حدود.
3. **إعادة تشغيل (`Replay Attack`) إشعار دفع قديم:** نتحقق من نافذة الطابع الزمني (`abs_diff`) ثم نسجّل الـ `nonce` مع إخلاء الرموز المنتهية.

نفصل البوابة إلى مرحلتين متدرّجتين: **المرحلة 1 — التأطير بالطول وحساب `HMAC-SHA256` داخليًا** داخل `HmacSha256Verifier` دون تمرير أي توقيع متوقَّع من المستدعي:

```rust
// [خارجي: يتطلب hmac = "0.13" و sha2 = "0.11" و subtle = "2"]
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
type HmacSha256 = Hmac<Sha256>;
fn frame_webhook_payload(timestamp_unix: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(24 + nonce.len() + body.len());
    framed.extend_from_slice(&timestamp_unix.to_be_bytes());
    framed.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
    framed.extend_from_slice(nonce.as_bytes());
    framed.extend_from_slice(&(body.len() as u64).to_be_bytes());
    framed.extend_from_slice(body);
    framed
}
trait MacVerifier {
    fn verify_mac(&self, message: &[u8], provided_signature: &[u8]) -> bool;
}
struct HmacSha256Verifier {
    secret: Vec<u8>,
}
impl HmacSha256Verifier {
    fn new(secret: Vec<u8>) -> Result<Self, &'static str> {
        if secret.len() < 32 {
            return Err("secret too short");
        }
        Ok(Self { secret })
    }
}
impl MacVerifier for HmacSha256Verifier {
    fn verify_mac(&self, message: &[u8], provided_signature: &[u8]) -> bool {
        HmacSha256::new_from_slice(&self.secret).is_ok_and(|mut mac| {
            mac.update(message);
            bool::from(mac.finalize().into_bytes().as_slice().ct_eq(provided_signature))
        })
    }
}
```

يمنع التأطير بـ `u64::to_be_bytes()` تصادم حدود `nonce` و`body`، ويحفظ `HmacSha256Verifier` السرّ داخليًا ويقارن التوقيع بزمن ثابت عبر `ct_eq`.

لكن التوقيع الصحيح وحده لا يمنع مهاجمًا من إعادة إرسال إشعار دفع قديم صحيح التوقيع مرّةً ثانية.
لذلك نبني فوق `MacVerifier` حارسًا يفحص نافذة الطابع الزمني ويتحقق من التوقيع **قبل** لمس جدول الـ `nonce` حتى لا يستنزف مهاجم الذاكرة بتواقيع مزوّرة.

**المرحلة 2 — حارس منع الإعادة (`WebhookGuard<V: MacVerifier>`):** يتحقق من التوقيع أولًا ثم يخلي الرموز المنتهية (`*exp >= now_unix`) ويحفظ الـ `nonce` عبر `saturating_add`:

```rust,lib
use std::collections::HashMap;
pub trait MacVerifier {
    fn verify_mac(&self, message: &[u8], provided_signature: &[u8]) -> bool;
}
pub fn frame_webhook_payload(timestamp_unix: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(24 + nonce.len() + body.len());
    framed.extend_from_slice(&timestamp_unix.to_be_bytes());
    framed.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
    framed.extend_from_slice(nonce.as_bytes());
    framed.extend_from_slice(&(body.len() as u64).to_be_bytes());
    framed.extend_from_slice(body);
    framed
}
#[derive(Debug, PartialEq, Eq)]
pub enum WebhookVerifyError {
    EmptyNonce, StaleTimestamp, ReplayedNonce, NonceStoreFull, InvalidSignature,
}
pub struct WebhookGuard<V: MacVerifier> {
    verifier: V,
    max_skew_secs: u64,
    max_nonces: usize,
    seen_nonces: HashMap<String, i64>,
}
impl<V: MacVerifier> WebhookGuard<V> {
    pub fn new(verifier: V, max_skew_secs: u64, max_nonces: usize) -> Self {
        Self { verifier, max_skew_secs, max_nonces, seen_nonces: HashMap::new() }
    }
    pub fn verify_webhook(
        &mut self, now_unix: i64, timestamp_unix: i64,
        nonce: &str, body: &[u8], provided_signature: &[u8],
    ) -> Result<(), WebhookVerifyError> {
        if nonce.trim().is_empty() {
            return Err(WebhookVerifyError::EmptyNonce);
        }
        if now_unix.abs_diff(timestamp_unix) > self.max_skew_secs {
            return Err(WebhookVerifyError::StaleTimestamp);
        }
        let framed = frame_webhook_payload(timestamp_unix, nonce, body);
        if !self.verifier.verify_mac(&framed, provided_signature) {
            return Err(WebhookVerifyError::InvalidSignature);
        }
        self.seen_nonces.retain(|_, exp| *exp >= now_unix);
        if self.seen_nonces.contains_key(nonce) {
            return Err(WebhookVerifyError::ReplayedNonce);
        }
        if self.seen_nonces.len() >= self.max_nonces {
            return Err(WebhookVerifyError::NonceStoreFull);
        }
        let skew = i64::try_from(self.max_skew_secs).unwrap_or(i64::MAX);
        self.seen_nonces.insert(nonce.to_string(), timestamp_unix.saturating_add(skew));
        Ok(())
    }
}
```

تجد التنفيذ الإنتاجي الكامل بـ `HMAC-SHA256` و`subtle::ConstantTimeEq` في `WebhookVerifier` بالملحق.

## 4. أمن `GraphQL`: الماسح الواعي بالرموز وإنفاذ حدّ العمق (رفض استعلام بعمق 31)

**المشكلة:** يواجه خادم `GraphQL` هجمات **تضخيم ما قبل التنفيذ (`Pre-Execution DoS`)** مثل استعلام متداخل بعمق 31 مستوى يستنزف المعالج وقاعدة البيانات، أو تكديس الأسماء المستعارة (`a1: verifyOtp(...)`)، أو استكشاف المخطط (`__schema`).

على سبيل المثال، قارن بين استعلام شرعي محدود العمق (`depth = 3`) يطلب بيانات فاتورة وبنودها، وبين استعلام متداخل خبيث يتجاوز السقف:

```graphql
query GetOrder {
  order(id: "ord_42") { id items { sku priceCents } }
}
```

**لماذا يفشل عدّ الأقواس `{` الخام؟** لأن الأقواس الواقعة داخل سلسلة نصية عادية (`"hello { __schema }"`) أو سلسلة كتلية (`""" { } """`) أو تعليق (`# {`) ليست مجموعات اختيار حقيقية؛ والماسح غير الواعي بها إما يرفض استعلامات شرعية أو يُخدَع بأقواس داخل التعليقات.

في الحارس الموحّد التالي، نتخطى تعليقات `#` (المنتهية بـ `\n` أو `\r` وفق مواصفة `GraphQL`)، والسلاسل النصية العادية مع الهروب `\"`/`\\`، والسلاسل الكتلية `"""..."""` مع الهروب `\"""`، ونحسب عمق مجموعات الاختيار `{ ... }` بدقة فينهار أي استعلام بعمق 31 فورًا عند `max_depth = 3`:

أولًا، نُعرّف متخطّي السلاسل النصية `skip_graphql_string` الذي يتعامل مع السلاسل الكتلية `"""..."""` (مع هروب `\"""`) والسلاسل العادية (مع هروب `\"` وحظر الأسطر الجديدة غير المهروبة) كي لا تُحسب الأقواس داخل النصوص:

```rust
#[derive(Debug, PartialEq, Eq)]
enum StringScanError {
    UnterminatedBlockString,
    TruncatedEscape,
    UnescapedNewline,
    UnterminatedString,
}

fn skip_graphql_string(bytes: &[u8], start: usize) -> Result<usize, StringScanError> {
    if bytes[start..].starts_with(b"\"\"\"") {
        let mut cursor = start + 3;
        while cursor < bytes.len() {
            if bytes[cursor..].starts_with(b"\\\"\"\"") {
                cursor += 4;
            } else if bytes[cursor..].starts_with(b"\"\"\"") {
                return Ok(cursor + 3);
            } else {
                cursor += 1;
            }
        }
        return Err(StringScanError::UnterminatedBlockString);
    }
    let mut cursor = start + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => {
                cursor += 2;
                if cursor > bytes.len() {
                    return Err(StringScanError::TruncatedEscape);
                }
            }
            b'"' => return Ok(cursor + 1),
            b'\n' | b'\r' => return Err(StringScanError::UnescapedNewline),
            _ => cursor += 1,
        }
    }
    Err(StringScanError::UnterminatedString)
}

assert_eq!(skip_graphql_string(br#""a\"b { }" rest"#, 0), Ok(10));
```

ثانيًا، يمسح فاحص العمق الاستعلام كاملًا قبل وصوله إلى محلّل `GraphQL`:
- يتخطى تعليقات `#` حتى نهاية السطر ويفرض سقف البايتات وسقف العمق فورًا.
- يتحقق من توازن الأقواس `}` وإغلاق جميع مجموعات الاختيار عند نهاية المدخل.

```rust
#[derive(Debug, PartialEq, Eq)]
enum DepthError {
    ExceedsByteBudget,
    DepthLimitExceeded,
    UnbalancedBrace,
    UnclosedSelection,
}

fn measure_selection_depth(
    query: &str,
    max_bytes: usize,
    max_depth: usize,
) -> Result<usize, DepthError> {
    let bytes = query.as_bytes();
    if bytes.len() > max_bytes {
        return Err(DepthError::ExceedsByteBudget);
    }
    let mut cursor = 0usize;
    let mut current_depth = 0usize;
    let mut max_seen = 0usize;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'#' => {
                while cursor < bytes.len() && !matches!(bytes[cursor], b'\n' | b'\r') {
                    cursor += 1;
                }
            }
            b'{' => {
                current_depth += 1;
                if current_depth > max_depth {
                    return Err(DepthError::DepthLimitExceeded);
                }
                max_seen = max_seen.max(current_depth);
                cursor += 1;
            }
            b'}' => {
                current_depth = current_depth.checked_sub(1).ok_or(DepthError::UnbalancedBrace)?;
                cursor += 1;
            }
            _ => cursor += 1,
        }
    }
    if current_depth != 0 {
        return Err(DepthError::UnclosedSelection);
    }
    Ok(max_seen)
}

let depth_31_attack = format!("query {{ {}id{} }}", "nested { ".repeat(30), " }".repeat(30));
assert_eq!(
    measure_selection_depth(&depth_31_attack, 4096, 3),
    Err(DepthError::DepthLimitExceeded)
);
```

ولربط متخطّي السلاسل النصية مع ماسح العمق في دالة فحص مسبق واحدة `preflight_depth`:
- تعرض الكتلة المطوية أدناه التعداد الموحّد `GraphqlScanError` ومسار المسح الكامل.
- يضمن الدمج عدم احتساب الأقواس الواقعة داخل السلاسل النصية أو الكتلية في عمق الاستعلام.

<details>
<summary>الكود المجمّع الكامل لفاحص عمق استعلامات GraphQL `preflight_depth`</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum GraphqlScanError {
    UnterminatedBlockString, TruncatedEscape, UnescapedNewline, UnterminatedString,
    ExceedsByteBudget, DepthLimitExceeded, UnbalancedBrace, UnclosedSelection,
}
fn skip_graphql_string(bytes: &[u8], start: usize) -> Result<usize, GraphqlScanError> {
    if bytes[start..].starts_with(b"\"\"\"") {
        let mut cursor = start + 3;
        while cursor < bytes.len() {
            if bytes[cursor..].starts_with(b"\\\"\"\"") {
                cursor += 4;
            } else if bytes[cursor..].starts_with(b"\"\"\"") {
                return Ok(cursor + 3);
            } else {
                cursor += 1;
            }
        }
        return Err(GraphqlScanError::UnterminatedBlockString);
    }
    let mut cursor = start + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => {
                cursor += 2;
                if cursor > bytes.len() {
                    return Err(GraphqlScanError::TruncatedEscape);
                }
            }
            b'"' => return Ok(cursor + 1),
            b'\n' | b'\r' => return Err(GraphqlScanError::UnescapedNewline),
            _ => cursor += 1,
        }
    }
    Err(GraphqlScanError::UnterminatedString)
}
fn preflight_depth(
    query: &str, max_bytes: usize, max_depth: usize,
) -> Result<usize, GraphqlScanError> {
    let bytes = query.as_bytes();
    if bytes.len() > max_bytes {
        return Err(GraphqlScanError::ExceedsByteBudget);
    }
    let mut cursor = 0usize;
    let mut current_depth = 0usize;
    let mut max_depth_seen = 0usize;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'#' => {
                cursor += 1;
                while cursor < bytes.len() && !matches!(bytes[cursor], b'\n' | b'\r') {
                    cursor += 1;
                }
            }
            b'"' => cursor = skip_graphql_string(bytes, cursor)?,
            b'{' => {
                current_depth += 1;
                if current_depth > max_depth {
                    return Err(GraphqlScanError::DepthLimitExceeded);
                }
                max_depth_seen = max_depth_seen.max(current_depth);
                cursor += 1;
            }
            b'}' => {
                current_depth = current_depth
                    .checked_sub(1)
                    .ok_or(GraphqlScanError::UnbalancedBrace)?;
                cursor += 1;
            }
            _ => cursor += 1,
        }
    }
    if current_depth != 0 {
        return Err(GraphqlScanError::UnclosedSelection);
    }
    Ok(max_depth_seen)
}
let legitimate = "query { user(note: \"a\\\"b { { { }\") { name } # {{{ \n}";
assert_eq!(preflight_depth(legitimate, 4096, 3), Ok(2));
let depth_31_attack = format!("query {{ {}id{} }}", "nested { ".repeat(30), " }".repeat(30));
assert_eq!(preflight_depth(&depth_31_attack, 4096, 3), Err(GraphqlScanError::DepthLimitExceeded));
```

</details>

| هجوم `GraphQL` | آلية الاستغلال | الدفاع المعماري في Rust (`graphql-guard-primitives`) |
| --- | --- | --- |
| **تضخيم العمق والرموز** | استعلام بعمق 31+ أو `50,000` قوس `(` | سقوف `max_query_bytes` و`max_depth` و`max_tokens` قبل التحليل |
| **`Introspection` والتلميحات** | `__schema` أو استنتاج الحقول من `Did you mean "salary"?` | تعطيل `IntrospectionPolicy` وحجب التلميحات عبر `FieldSuggestionPolicy` |
| **`Batching` و`Aliasing`** | 500 اسم مستعار (`a1: verifyOtp(...)`) في طلب واحد | فرض `max_batch_size` + `max_aliases` + Rate Limiting |
| **المقاطع الدائرية والماسية** | دورة `A -> B -> A` أو قنبلة ماسية بـ $2^{21}-1$ عقدة | طوبولوجيا خطية `O(V+E)` بمكدس صريح + التكلفة الضربية |
| **غياب تفويض الحقل** | تفويض `user(id: 5)` فقط ونسيان حماية `salary` | تفويض صريح لكل حقل عبر `ActorContext` و`FieldAuthzPolicy` |

## 5. تفويض كل محلّل حقل بـ `ActorContext` و`FieldAuthzPolicy` والتكلفة الضربية

**لماذا لا نمرّر `is_admin: bool` أو نُعيد `bool` خامًا من بوابة التفويض؟** لأن أعلام `bool` الخام تسمح بخلط الترتيب أو عكس الشرط خطأً، كما أن ترك حقل بلا سياسة يفتحه افتراضيًا. نُغلق حقول `ActorContext` داخل وحدة `authz` بحيث لا يُصكّ إلا عبر `authz::verify(token)` (مطابقة حرفية حساسة لحالة الأحرف)، ونُعيد قرارًا نوعيًا صريحًا `FieldAccessDecision` يفرض الفشل المغلق عند غياب السياسة (`None => FieldAccessDecision::Deny`):

```rust
mod authz {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Role {
        Member, Admin,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FieldAuthzPolicy {
        Public, OwnerOrAdmin, AdminOnly,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FieldAccessDecision {
        Allow, Deny,
    }
    pub struct ActorContext {
        user_id: u64, role: Role,
    }
    pub fn verify(token: &str) -> Option<ActorContext> {
        match token {
            "tok_admin_live" => Some(ActorContext { user_id: 1, role: Role::Admin }),
            "tok_member_9" => Some(ActorContext { user_id: 9, role: Role::Member }),
            _ => None,
        }
    }
    pub fn can_read(
        actor: &ActorContext, policy: Option<FieldAuthzPolicy>, owner_id: u64,
    ) -> FieldAccessDecision {
        let allowed = match policy {
            None => false,
            Some(FieldAuthzPolicy::Public) => true,
            Some(FieldAuthzPolicy::OwnerOrAdmin) => {
                actor.role == Role::Admin || actor.user_id == owner_id
            }
            Some(FieldAuthzPolicy::AdminOnly) => actor.role == Role::Admin,
        };
        if allowed { FieldAccessDecision::Allow } else { FieldAccessDecision::Deny }
    }
}
use authz::{FieldAccessDecision as Decision, FieldAuthzPolicy as Policy};
let member = authz::verify("tok_member_9").unwrap();
let admin = authz::verify("tok_admin_live").unwrap();
assert_eq!(authz::can_read(&member, Some(Policy::Public), 42), Decision::Allow);
assert_eq!(authz::can_read(&member, Some(Policy::OwnerOrAdmin), 9), Decision::Allow);
assert_eq!(authz::can_read(&member, Some(Policy::OwnerOrAdmin), 42), Decision::Deny);
assert_eq!(authz::can_read(&member, Some(Policy::AdminOnly), 9), Decision::Deny);
assert_eq!(authz::can_read(&admin, Some(Policy::AdminOnly), 42), Decision::Allow);
assert_eq!(authz::can_read(&admin, None, 42), Decision::Deny);
```

لأن حقول `ActorContext` خاصة داخل `mod authz`، يستحيل على أي محلّل حقل بناء هوية غير موثّقة، بينما يُغلق `None => FieldAccessDecision::Deny` أي حقل نُسي تعيين سياسته بقرار نوعي صريح.

### خطأ قريب (`Near-Miss`): محاولة تزوير `ActorContext` من خارج الوحدة

بفضل إغلاق حقول `ActorContext` داخل `mod authz`، يرفض المترجم أي محاولة خارجية لصكّ هوية مشرف مباشرةً:

```rust
mod authz {
    #[derive(Clone, Copy)]
    pub enum Role {
        Admin,
    }
    pub struct ActorContext<'a> {
        id: &'a str,
        role: Role,
    }
}
// ❌ محاولة تزوير هوية مشرف مباشرةً تتوقف وقت الترجمة!
let _forged = authz::ActorContext { id: "root", role: authz::Role::Admin };
// E0451: field `id` is private
```

### كبح قنبلة الترقيم المتداخل بالتكلفة الضربية

استعلام بعمق 2 فقط مثل `users(first: 10000) { posts(first: 10000) }` يمرّ من فحص العمق لكنه يطلب `100,000,000` صف! نراكم التكلفة **ضربيًا** بـ `saturating_mul` و`saturating_add` حتى لا يلتف `u64`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum GraphqlCostError { CostLimitExceeded }
fn graphql_multiplicative_cost(limits: &[u64], max_cost: u64) -> Result<u64, GraphqlCostError> {
    let mut total_nodes = 0u64;
    let mut multiplier = 1u64;
    for &page_limit in limits {
        multiplier = multiplier.saturating_mul(page_limit.max(1));
        total_nodes = total_nodes.saturating_add(multiplier);
        if total_nodes > max_cost {
            return Err(GraphqlCostError::CostLimitExceeded);
        }
    }
    Ok(total_nodes)
}
assert_eq!(graphql_multiplicative_cost(&[20, 10], 10_000), Ok(220));
assert_eq!(
    graphql_multiplicative_cost(&[10_000, 10_000], 10_000),
    Err(GraphqlCostError::CostLimitExceeded)
);
```

بفضل `saturating_mul` و`saturating_add` يُكتشف تضخّم الصفوف الضربي (`10,000 × 10,000`) فورًا قبل إرسال الاستعلام إلى قاعدة البيانات ودون خطر التفاف `u64`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي `!next.contains('\\')` وحده ضد `Open Redirect`؟** لأن المتصفح يطبّع `%5c` و`%255c` إلى `\` ثم `/` ويحذف `\t`/`%09`؛ فكّ الترميز التكراري الصارم وفحص كل طبقة يغلق التفاوت.
- **لماذا يجب أن يحسب مدقّق `Webhook` التوقيع داخليًا من السرّ؟** لأن قبول التوقيع المتوقَّع كمعامل خارجي يفتح باب تمرير قيمة غير موثوقة أو الخلط بين معاملين.

## خطأ شائع

> **الخطأ:** تمرير `expected_sig` من المستدعي إلى مدقّق الـ `Webhook`، أو عدّ `{` الخام في `GraphQL` دون تخطي السلاسل وتعليقات `#`، أو تمرير `is_admin: bool` خام إلى محلّل الحقل.
> **التصحيح:** احسب `HMAC-SHA256` داخليًا من السرّ المخزَّن، استخدم ماسح `GraphQL` واعيًا بالسلاسل والتعليقات يرفض عمق 31، ومرّر `&ActorContext` المختوم.

## توقّع النتيجة

ما نتيجة فحص الروابط التالية عبر `is_safe_layer` (التي ترفض `\` و`//` وأحرف التحكم كالجدولة `\t` وجميع المسافات البيضاء بما فيها المسافة الخام ` ` مطابقًا القسمين 0 و1)؟

```rust
fn is_safe_layer(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path
            .chars()
            .any(|ch| ch == '\\' || ch.is_control() || ch.is_whitespace())
}
for path in [
    "/dashboard",
    "/dashboard evil",
    "//evil.com",
    "/\tevil.com",
    "/\\evil.com",
] {
    println!("{path:?} => {}", is_safe_layer(path));
}
```

<details><summary>تحقق من توقعك</summary>

يقبل `"/dashboard"` فقط (`true`) ويرفض `"/dashboard evil"` و`//evil.com` و`/\tevil.com` و`/\evil.com` (`false`)؛ وتجد دالة `safe_relative_redirect` التكرارية الكاملة ذات الجولات الأربع في الملحق.

</details>

## تحدي

اكتب دالة `check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), GraphqlLimitError>` ترفض أي استعلام يتجاوز حد العمق أو حد الأسماء المستعارة، واختبرها على حالة صالحة وحالتَي تجاوز.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum GraphqlLimitError {
    DepthExceeded, AliasesExceeded,
}
fn check_graphql_limits(
    depth: usize, aliases: usize, max_depth: usize, max_aliases: usize,
) -> Result<(), GraphqlLimitError> {
    if depth > max_depth {
        return Err(GraphqlLimitError::DepthExceeded);
    }
    if aliases > max_aliases {
        return Err(GraphqlLimitError::AliasesExceeded);
    }
    Ok(())
}
assert_eq!(check_graphql_limits(3, 5, 3, 10), Ok(()));
assert_eq!(check_graphql_limits(31, 1, 3, 10), Err(GraphqlLimitError::DepthExceeded));
assert_eq!(check_graphql_limits(2, 11, 3, 10), Err(GraphqlLimitError::AliasesExceeded));
```

فحص كل قيد على حدة عبر خطأ نوعي محدد يسهّل التشخيص في سجلات المراقبة مع منع تجاوز أي من الحدّين.

</details>

## ملحق: التحصين المتقدّم للإنتاج (`safe_relative_redirect`، `WebhookVerifier`، و`check_graphql_budget`)

### 1. حارس إعادة التوجيه التكراري (`safe_relative_redirect`) حتى 4 طبقات

تكرّر `safe_relative_redirect` فكّ الترميز حتى 4 جولات وتتحقق في كل طبقة من رفض `\` وأحرف التحكم وجميع المسافات البيضاء (`c.is_whitespace()`) وأي `%` متبقٍ بعد الجولة الرابعة كما في القسمين 0 و1 و[`validate_redirect_percent_layers`](../examples/level-06-web-security/src/protocol/redirect.rs):

```rust
fn safe_relative_redirect(
    next_path: &str, decode_once: fn(&str) -> Option<(String, bool)>,
) -> Option<&str> {
    let safe_layer = |path: &str| {
        path.starts_with('/')
            && !path.starts_with("//")
            && !path
                .chars()
                .any(|ch| ch == '\\' || ch.is_control() || ch.is_whitespace())
    };
    if !safe_layer(next_path) {
        return None;
    }
    let mut current = next_path.to_string();
    for _ in 0..4 {
        let (decoded, changed) = decode_once(&current)?;
        if !changed {
            return Some(next_path);
        }
        if !safe_layer(&decoded) {
            return None;
        }
        current = decoded;
    }
    if current.contains('%') {
        return None;
    }
    Some(next_path)
}
fn decode_percent_once(input: &str) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    let mut changed = false;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hex = input.get(idx + 1..idx + 3)?;
            if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            idx += 3;
            changed = true;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    Some((String::from_utf8(out).ok()?, changed))
}
assert_eq!(safe_relative_redirect("/dashboard", decode_percent_once), Some("/dashboard"));
assert_eq!(safe_relative_redirect("/dashboard evil", decode_percent_once), None);
assert_eq!(safe_relative_redirect("/\\evil.com", decode_percent_once), None);
assert_eq!(safe_relative_redirect("/%255cevil.com", decode_percent_once), None);
assert_eq!(safe_relative_redirect("/%+a", decode_percent_once), None);
assert_eq!(safe_relative_redirect("/%25252525252f", decode_percent_once), None);
```

فحص كل طبقة بعد فكّ الترميز حتى 4 جولات يكشف الترميز المتعدد مثل `/%255cevil.com` ويرفض المسافات الخام مثل `/dashboard evil` وأي `%` متبقٍ بعد الجولة الرابعة، كما أن اشتراط `is_ascii_hexdigit()` يغلق قبول `+` في `/%+a` و`/%+9` مطابقًا [`validate_redirect_percent_layers`](../examples/level-06-web-security/src/protocol/redirect.rs).

### 2. بوابة `WebhookVerifier` الإنتاجية بـ `HMAC-SHA256` داخلي ومنع الإعادة الرتيب

يحفظ [`WebhookVerifier`](../examples/level-06-web-security/src/protocol/webhook.rs) السرّ داخليًا (`MinLenSecret<32>`)، ويحسب `HMAC-SHA256` على `(timestamp, nonce, raw_body)` المؤطّر بالطول ويقارن عبر `subtle::ConstantTimeEq`، ثم يوثّق الـ `nonce` داخل [`MonotonicReplayStore`](../examples/ttl-store/src/replay.rs).

**لماذا لا يكفي مخزن مدة البقاء (`TTL`) الخام لمنع إعادة تشغيل الـ `Webhooks`؟** لأنه إذا تقدّمت ساعة الخادم وقُلّمت الـ `nonces` المنتهية، ثم حدث **تراجع في ساعة النظام (`NTP Clock Rollback`)** إلى داخل نافذة الحداثة السابقة، فسيقبل المخزن الخام إعادة الطلب نفسه وكأنه جديد!

أما ربط المخزن بعلامة مائية رتيبة (`MonotonicWatermark`) داخل `MonotonicReplayStore` فيجعل فحص الحداثة والتقليم يعتمدان دائمًا على أعلى طابع زمني مرصود، فيُرفض الطلب المُعاد بـ `StaleTimestamp` حتى بعد تراجع الساعة:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{WebhookError, WebhookVerifier};
#[test]
fn webhook_verifier_enforces_internal_hmac_and_replay() {
    let verifier = WebhookVerifier::try_with_config(vec![0xAB; 32], 300, 16).unwrap();
    let body = br#"{"event":"payment.succeeded","amount_cents":50000}"#;
    let sig = verifier.sign(1_000, "n1", body).unwrap();
    assert!(verifier.verify(1_050, 1_000, "n1", body, &sig).is_ok());
    assert_eq!(verifier.verify(1_050, 1_000, "n1", body, &sig), Err(WebhookError::ReplayedNonce));
    let bad_sig = verifier.verify(1_050, 1_000, "n2", body, "bad");
    assert_eq!(bad_sig, Err(WebhookError::MalformedSignature));
    assert_eq!(verifier.verify(2_000, 1_000, "n3", body, &sig), Err(WebhookError::StaleTimestamp));
    let fresh = verifier.sign(2_000, "n4", body).unwrap();
    assert!(verifier.verify(2_000, 2_000, "n4", body, &fresh).is_ok());
    assert_eq!(verifier.verify(1_050, 1_000, "n1", body, &sig), Err(WebhookError::StaleTimestamp));
}
```

يؤكّد هذا الاختبار أن `WebhookVerifier` يحسب التوقيع المتوقَّع داخليًا من السرّ المخزَّن ويصدّ الإعادة والتوقيع المزوَّر والطابع المنتهي وإعادة التشغيل بعد تراجع `NTP`، بينما يمنع تأطير الطول تصادم حدود `nonce` مع جسم الطلب وتمنع `subtle::ConstantTimeEq` تسريب التوقيت.

### 3. ماسح `GraphQL` الإنتاجي (`check_graphql_budget`) وبنية `graphql-guard-primitives`

يتخطى [`check_graphql_budget`](../examples/graphql-guard-primitives/src/document/mod.rs) (المُعاد تصديره في [`examples/level-06-web-security/src/protocol/graphql.rs`](../examples/level-06-web-security/src/protocol/graphql.rs)) السلاسل النصية وتعليقات `#`، ويرفض استعلام عمق 31 عند `max_depth = 3` وتكديس الأسماء المستعارة واستكشاف المخطط:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{GraphQlGuardPolicy, check_graphql_budget};
#[test]
fn graphql_budget_rejects_depth_31_aliases_and_introspection() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(3).unwrap().try_with_max_aliases(1).unwrap();
    let valid_query = r#"query { user(note: "a\"b", block: """ " """) { id } # }
}"#;
    assert_eq!(check_graphql_budget(valid_query, &policy).unwrap().max_depth_seen, 2);
    let depth_31_query = format!("query {{ {}id{} }}", "nested { ".repeat(30), " }".repeat(30));
    assert!(check_graphql_budget(&depth_31_query, &policy).is_err());
    for bad in ["query { a: u { id } b: u { id } }", "query { __schema { types { name } } }"] {
        assert!(check_graphql_budget(bad, &policy).is_err());
    }
}
```

يُثبت هذا الاختبار رفض عمق 31 وتكديس الأسماء المستعارة واستبطان المخطط قبل تنفيذ أي محلّل حقل؛ ولمراجعة كشف دورات المقاطع (`A -> B -> A`) بمكدس صريح وبنية الحزمة المشتركة `graphql-guard-primitives`:
- **الواجهة والسياسة والمكدّس:** يصدّر [`lib.rs`](../examples/graphql-guard-primitives/src/lib.rs) (`is_blocked_introspection_field`)، وتحدّد [`policy.rs`](../examples/graphql-guard-primitives/src/policy.rs) سقوف `GraphQlGuardPolicy`، وتمنع [`stack.rs`](../examples/graphql-guard-primitives/src/stack.rs) (`HybridStack`) و[`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) فيضان المكدس ودورات المقاطع.
- **تحليل المستند (`document/`):** تنسّق [`document/mod.rs`](../examples/graphql-guard-primitives/src/document/mod.rs) (`validate_graphql_document`) التقطيع في [`document/lexer.rs`](../examples/graphql-guard-primitives/src/document/lexer.rs) والتحليل في [`document/parser.rs`](../examples/graphql-guard-primitives/src/document/parser.rs) و[`document/parser_args.rs`](../examples/graphql-guard-primitives/src/document/parser_args.rs).
- **الساحة والشجرة والتفويض:** تخزّن [`document/arena.rs`](../examples/graphql-guard-primitives/src/document/arena.rs) و[`tree.rs`](../examples/graphql-guard-primitives/src/tree.rs) العقد وتقيّمها [`document/eval.rs`](../examples/graphql-guard-primitives/src/document/eval.rs) (`evaluate_document`)، وتُعرّف [`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs) الاسم المستعار `AuthIssuer` فوق `SessionAuthIssuer` لإصدار `ActorContext`.
---
- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط، وافحص طبقات فكّ الترميز لصدّ `/%5cevil.com` و`/%255cevil.com` و`/%09evil.com`.
- احسب توقيع `Webhook` (`HMAC-SHA256`) **داخليًا من السرّ المخزَّن** على الحمولة المؤطّرة بالطول `(timestamp, nonce, raw_body)` دون قبول التوقيع المتوقَّع من المستدعي.
- حصّن **`GraphQL`** بماسح واعٍ بالسلاسل والتعليقات يرفض استعلام عمق 31، وكشف دورات المقاطع بمكدس صريح، والتكلفة الضربية، وتفويض كل حقل عبر `ActorContext`.
**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
