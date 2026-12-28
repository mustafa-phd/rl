# 6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل وذاكرة التخزين المؤقت، تفتح هجمات التوجيه وتطبيع الروابط (**حقن ترويسة المضيف `Host Header Injection`**، و**إعادة التوجيه المفتوحة `Open Redirect`** عبر `/%5cevil.com` أو `%09` أو `%255c`)، والتحقق المختل من **خطافات الويب (`Webhooks`)**، وتضخيم استعلامات **`GraphQL`** مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** مختبر هجوم ودفاع `Open Redirect` في `Axum` ← حقن ترويسة المضيف (`Host`) ← إعادة التوجيه المفتوحة (`Open Redirect`) ← اجتياز المسار في العميل (`CSPT`) ← تلوّث المعاملات (`HPP`/`SSPP`) ← `impl Trait` لبوابات الهوية ← تأطير `Webhooks` ومنع الإعادة ← حراس `GraphQL` الواعون بالرموز ← تفويض الحقول عبر `ActorContext` و`FieldAuthzPolicy` ← التكلفة الضربية لـ `GraphQL` ← ملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية (`6.5ج`):** يمتلك هذا الدرس هجمات **`GraphQL`** ودفاعات الـ `Webhooks` والتوجيه؛ بينما يمتلك [5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) المعمارية والمخطط و`DataLoader`.

- **حزمة تحصين `GraphQL` المشتركة:** يرتكز التحقق التكراري وتفويض الحقول على [`document/`](../examples/graphql-guard-primitives/src/document/) و[`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) و[`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs).
- **مدقّق Webhooks وإعادة التوجيه والمختبر:** راجع `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) و[`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs)، وطبّق `validate_safe_redirect` و`check_graphql_budget` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: استغلال `Open Redirect` عبر `/%5cevil.com` وإغلاقه في `Axum` (4 خطوات)

**المشكلة:** كيف يمنع خادم `Axum` تجاوز فحص رابط العودة وإعادة توجيه المستخدم إلى نطاق خارجي خبيث عبر الشرطات المائلة المرمَّزة مثل `/%5cevil.com`؟

**التشبيه:** فحص رابط العودة بـ `!next.contains('\\')` وحده يشبه حارسًا يفتّش عن كلمة محظورة بحروفها الظاهرة فقط ويغفل عن كتابتها مشفّرةً (`%5c`) فيتولّى المتصفح فكّها وتحويل الضحية لموقع خارجي؛ **حدّ التشبيه** أن القائمة السوداء للترميزات خطوة أولى، بينما يتطلب الإنتاج فكّ ترميز تكراريًا وفحص كل طبقة.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**التشبيه:** فحص وجود `\` خام فقط دون الترميز النسبي يشبه حارسًا يمنع دخول كلمة محظورة بحروفها الظاهرة بينما يمرّرها مكتوبةً برموز مشفّرة يفكّها المتصفح لاحقًا؛ ويتوقف التشبيه لأن المتصفح يطبّع أيضًا محارف التحكم مثل `\t` (`%09`).

لنشغّل خادم **`Axum`** يتحقق من بدء مسار العودة بـ `/` ومن غياب `//` و`\` الخام فقط، متجاهلًا `%5c` و`%255c` وعلامة الجدولة `\t` (`%09`) التي يطبّعها المتصفح وفق **معيار `WHATWG URL` (محدّد موقع الموارد الموحّد)**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn vuln_next(h: HeaderMap) -> Result<String, StatusCode> {
    let next = h.get("x-next-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') {
        Ok(format!("Location: {next}"))
    } else { Err(StatusCode::BAD_REQUEST) }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/login-next", get(vuln_next));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يقرأ `vuln_next` ترويسة `x-next-path` من `HeaderMap` ويتأكد أنها تبدأ بـ `/` ولا تبدأ بـ `//` ولا تحتوي `\` خامًا.
2. لا يفحص المعالج الترميزات النسبية مثل `%5c` أو `%255c` ولا محارف التحكم مثل `%09`.
3. يُعيد `Location: /%5cevil.com` بـ `200 OK`، ليطبّعها المتصفح لاحقًا إلى `//evil.com` ويحوّل الضحية لموقع المهاجم.

### الخطوة 2 — تنفيذ الهجوم (`curl`)

يرسل المهاجم `/%5cevil.com` (أو `/%255cevil.com` أو `/%09evil.com`) فتمرّ عبر الخادم المصاب بـ `200 OK`:

```bash
curl -i -H "X-Next-Path: /%5cevil.com" http://127.0.0.1:3000/login-next
# HTTP/1.1 200 OK
# Location: /%5cevil.com
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

**التشبيه:** حظر الترميزات الخطرة (`%5c`/`%2f`/`%25`/`%09`) مع محارف التحكم يشبه تفتيش الرسالة قبل دخولها ورفض أي رموز مخفية قد تُغيّر وجهتها عند القراءة؛ ويتوقف التشبيه لأن الإنتاج يضيف فكّ ترميز تكراريًا وفحصًا لكل طبقة.

نجح الهجوم لأن النص الخام لا يحوي `\` قبل فك الترميز، كما قد يتسرّب الترميز المزدوج `%255c` أو علامة الجدولة `\t`/`%09` التي يحذفها المتصفح قبل تطبيع `//evil.com`. نرفض `\` وأحرف التحكم و`%5c` و`%2f` و`%25` و`%09`/`%0a`/`%0d` بـ `400 Bad Request`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn safe_next(h: HeaderMap) -> Result<String, StatusCode> {
    let next = h.get("x-next-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    let low = next.to_ascii_lowercase();
    let bad = !next.starts_with('/') || next.starts_with("//")
        || next.chars().any(|c| c == '\\' || c.is_control())
        || ["%5c", "%2f", "%25", "%09", "%0a", "%0d"].iter().any(|p| low.contains(p));
    if !bad { Ok(format!("Location: {next}")) } else { Err(StatusCode::BAD_REQUEST) }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/login-next", get(safe_next));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يحوّل `safe_next` المسار إلى أحرف صغيرة `low` ويفحص البادئة `/` ورفض `//` وأي `\` أو محرف تحكم (`c.is_control()`).
2. يرفض وجود أي ترميز نسبي خطر (`%5c`, `%2f`, `%25`, `%09`, `%0a`, `%0d`) قد يطبّعه المتصفح أو يحقن محرفي إرجاع السطر (`CRLF`).
3. يعيد `StatusCode::BAD_REQUEST` لأي محاولة تحويل خارجي ولا يمرّر إلا المسار الداخلي النظيف مثل `/dashboard`.

### الخطوة 4 — إعادة الهجوم نفسه (`curl`)

عند إرسال **نفس الهجوم** ضد الخادم المحصَّن يُرفَض فورًا بـ `400 Bad Request`، بينما يمرّ المسار الداخلي `/dashboard`:

```bash
# 1) نفس هجوم /%5cevil.com (وكذلك /%255cevil.com و /%09evil.com) يُرفَض الآن:
curl -i -H "X-Next-Path: /%5cevil.com" http://127.0.0.1:3000/login-next
# HTTP/1.1 400 Bad Request

# 2) مسار داخلي آمن يمرّ:
curl -i -H "X-Next-Path: /dashboard" http://127.0.0.1:3000/login-next
# HTTP/1.1 200 OK
# Location: /dashboard
```

---

## 1. حقن ترويسة المضيف (`Host Header Injection`)

**المشكلة في جملة:** بناء رابط إعادة تعيين كلمة المرور من `req.host()` يسمح لمهاجم يرسل `Host: evil.com` بتسميم البريد الرسمي وسرقة رمز الاستعادة عند نقر الضحية.

**تشبيه حسي واضح:** بناء الروابط من ترويسة `Host` القادمة من العميل يشبه كتابة عنوان إعادة البريد من بطاقة سلمها لك الغريب نفسه؛ أما **ثابت `CANONICAL_BASE_URL`** فيشبه ختم عنوان الشركة المطبوع مسبقًا على المظروف. **حدّ التشبيه:** يجب أيضًا تنقية رمز الاستعادة نفسه حتى لا يحقن معاملات إضافية داخل الرابط.

**كود قصير:** بناء رابط الاستعادة من `CANONICAL_BASE_URL` الثابت مع رفض أي رمز غير حرفي رقمي:

```rust
const CANONICAL_BASE_URL: &str = "https://app.example.com";
fn build_reset_link(code: &str) -> Option<String> {
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("{CANONICAL_BASE_URL}/reset?code={code}"))
}
assert_eq!(
    build_reset_link("abc123").as_deref(),
    Some("https://app.example.com/reset?code=abc123")
);
assert!(build_reset_link("x&host=evil.com").is_none());
```

**ما يحدث خطوة خطوة:**
1. تتحقق `build_reset_link` أن `code` غير فارغ ومكوّن حصريًا من أحرف وأرقام `ASCII`، وتركّب الرابط من `CANONICAL_BASE_URL` الثابت دون قراءة `Host`.
2. ترفض أي محاولة حقن معاملات مثل `"x&host=evil.com"` بإرجاع `None`.

---

## 2. إعادة التوجيه المفتوحة (`Open Redirect`) وتطبيع `WHATWG URL`

**المشكلة في جملة:** تطبيع **WHATWG URL** في المتصفح يحوّل `\` و`%5c` إلى `/` ويحذف `\t`/`\r`/`\n` (`%09`/`%0a`/`%0d`)، فيكسر الفحص السطحي `!next.contains('\\')` ويحوّل المسار النسبي إلى تحويل لموقع خبيث.

**تشبيه حسي واضح:** فحص `next` قبل تنظيف الشرطات المائلة العكسية والترميز النسبي يشبه فحص تذكرة سفر بالعين دون قراءة الرموز المرمَّزة في الهامش؛ أما التحقق الصارم من المسار النسبي فيرفض أي محرف قد يبدّل الوجهة. **حدّ التشبيه:** في الإنتاج يلزم فكّ ترميز تكراري حتى 4 جولات مع فحص كل طبقة (`safe_relative_redirect` في الملحق).

**كود قصير:** قبول مسار داخلي يبدأ بـ `/` فقط مع رفض `//` و`\` ومحارف التحكم والترميزات الخطرة:

```rust
fn safe_redirect_path(next: &str) -> Option<&str> {
    let low = next.to_ascii_lowercase();
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.chars().any(|c| c == '\\' || c.is_control())
        && !["%5c", "%2f", "%25", "%09", "%0a", "%0d"].iter().any(|p| low.contains(p));
    ok.then_some(next)
}
assert_eq!(safe_redirect_path("/dashboard"), Some("/dashboard"));
assert!(safe_redirect_path("/%5cevil.com").is_none());
assert!(safe_redirect_path("/%0a/evil.com").is_none());
assert!(safe_redirect_path("/%0d%0aSet-Cookie:a=b").is_none());
```

**ما يحدث خطوة خطوة:**
1. تفحص `safe_redirect_path` بدء `next` بـ `/` واحدة واستبعاد `//` و`\` ومحارف التحكم والترميزات الخطرة (`%5c`, `%2f`, `%25`, `%09`, `%0a`, `%0d`).
2. تؤكد التأكيدات قبول `/dashboard` ورفض `/%5cevil.com` و`/%0a/evil.com` و`/%0d%0aSet-Cookie:a=b`.

### خطأ قريب (`Near-Miss`): فحص `Open Redirect` سطحي يتجاهل `%5c`

لاحظ كيف يفشل التحقق البسيط `!next.contains('\\')` أمام `/%5cevil.com` لأن الشرطة المائلة العكسية مرمَّزة نسبيًا ثم تتحول في المتصفح إلى `//evil.com`:

```rust
// ❌ [runtime] فحص `!next.contains('\\')` وحده يقبل `/%5cevil.com` الذي ينقلب إلى `//evil.com`!
fn naive_redirect_ok(next: &str) -> bool {
    next.starts_with('/') && !next.starts_with("//") && !next.contains('\\')
}
assert!(
    !naive_redirect_ok("/%5cevil.com"),
    "Naive redirect check accepted percent-encoded backslash /%5cevil.com!"
);
```

**لماذا يفشل؟** السلسلة `/%5cevil.com` لا تحتوي `\` قبل فك الترميز، لكنها تنقلب إلى `//evil.com` فور تطبيعها في المتصفح.

---

## 3. اجتياز المسار في العميل (`CSPT` — Client-Side Path Traversal)

**المشكلة في جملة:** دمج معرّف قادم من المستخدم نصيًا داخل مسار `fetch` في المتصفح (مثل `/api/invoices/${id}`) يتيح للمهاجم تمرير `../admin` لتوجيه الطلب الداخلي إلى نقطة نهاية حساسة بصلاحيات الجلسة نفسها.

**تشبيه حسي واضح:** تقييد مقطع المسار بقائمة أحرف مسموحة يشبه إدخال رقم ملف داخل خانة مخصصة لا تقبل شرطة مائلة أو نقطتين؛ فلا يستطيع الرقم القفز إلى خزانة أخرى. **حدّ التشبيه:** في المتصفح نُردف هذا التقييد باستخدام `encodeURIComponent` لكل مقطع مسار قبل إرساله.

**كود قصير:** التحقق من أن مقطع المسار غير فارغ ولا يحوي `.` أو `..` أو `/` أو `?`:

```rust
fn safe_path_segment(seg: &str) -> Option<&str> {
    let ok = !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    ok.then_some(seg)
}
assert_eq!(safe_path_segment("inv_42"), Some("inv_42"));
assert!(safe_path_segment("../admin").is_none());
assert!(safe_path_segment("42?role=admin").is_none());
```

**ما يحدث خطوة خطوة:**
1. ترفض `safe_path_segment` المقطع الفارغ و`.` و`..` وتحصر بايتاته في الأحرف والأرقام و`-` و`_`.
2. تؤكد التأكيدات قبول `"inv_42"` ورفض `"../admin"` و`"42?role=admin"` قبل تركيب المسار.

---

## 4. تلوّث المعاملات (`HPP` و`SSPP` — HTTP/Server-Side Parameter Pollution)

**المشكلة في جملة:** لصق مدخل المستخدم داخل سلسلة استعلام يرسلها خادمك إلى خدمة خلفية عبر `format!("?user={u}")` يتيح للمهاجم حقن `&role=admin` لتجاوز التفويض في الخدمة الخلفية.

**تشبيه حسي واضح:** ترميز كل قيمة استعلام (عبر `reqwest::RequestBuilder::query` أو `url::form_urlencoded`) يشبه وضع كل قيمة داخل ظرف مختوم يحوّل `&` و`=` و`#` إلى نص عادي، بدل لصقها في سطر واحد. **حدّ التشبيه:** يجب أيضًا رفض المعاملات المكررة في الوكيل العكسي إذا كانت الخدمة الخلفية تأخذ آخر قيمة بينما يفحص الوكيل أول قيمة.

**كود قصير:** ترميز محارف القيمة الخاصة نسبيًا (`%XX`) لمنع حقن معامل إضافي:

```rust
fn encode_param(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
let q = format!("user={}", encode_param("ali&role=admin"));
assert_eq!(q, "user=ali%26role%3Dadmin");
```

**ما يحدث خطوة خطوة:**
1. تُبقي `encode_param` المحارف الآمنة كما هي وتحوّل المحارف الخاصة مثل `&` و`=` إلى `%{b:02X}`.
2. تؤكد النتيجة تحوّل `"ali&role=admin"` إلى `"user=ali%26role%3Dadmin"` فلا يُحقن معامل `role` مستقل.

---

## 5. صياغة `impl Trait` لبوابات الهوية المختومة

**المشكلة في جملة:** تمرير الكائنات عبر `Box<dyn GuardRule>` يفرض تخصيصًا ديناميكيًا على الكومة وتوجيهًا غير مباشر رغم أن نوع البوابة معروف وقت الترجمة.

**تشبيه حسي واضح:** `impl Trait` يشبه مقبس كهرباء قياسي؛ الجهاز يطلب «مصدر طاقة يلتزم بالمقبس» (`&impl GuardRule` في موضع المعامل أو `-> impl GuardRule` في موضع الإرجاع) دون معرفة الشركة المصنّعة خلف الجدار. **حدّ التشبيه:** كل دالة ترجع `-> impl Trait` يجب أن تعيد نوعًا ملموسًا واحدًا فقط في جميع فروعها.

**كود قصير:** إخفاء نوع `NonZero` خلف `-> impl GuardRule` وقبوله عبر `&impl GuardRule` بصفر تخصيص:

```rust,lib
pub trait GuardRule {
    fn allow(&self, n: u64) -> bool;
}
struct NonZero;
impl GuardRule for NonZero {
    fn allow(&self, n: u64) -> bool {
        n > 0
    }
}
pub fn default_rule() -> impl GuardRule {
    NonZero
}
pub fn check(n: u64, rule: &impl GuardRule) -> bool {
    rule.allow(n)
}
```

**ما يحدث خطوة خطوة:**
1. تخفي `default_rule() -> impl GuardRule` نوع `NonZero` وتقبله `check` عبر `&impl GuardRule` بتوزيع ساكن دون تخصيص `Box`.
2. تسمح القاعدة بأي قيمة موجبة (`n > 0`) وترفض الصفر بصفر تكلفة تخصيص إضافية.

---

## 6. تحصين خطافات الويب (`Webhooks`): التأطير المسبوق بالطول ومنع الإعادة

**المشكلة في جملة:** فك تسلسل `JSON` ثم إعادة تسلسله قبل حساب رمز المصادقة على الرسائل (`HMAC`) يفتح ثغرات تفاوت محلّلات، كما أن لصق `nonce` و`raw_body` بلا أطوال يتيح تصادم الحدود (`"ab" + "c"` يطابق `"a" + "bc"`).

**تشبيه حسي واضح:** التأطير بالطول يشبه وضع كل حقل في مظروف مختوم مكتوب عليه عدد صفحاته؛ فلا يستطيع مهاجم نقل حرف من `nonce` إلى `body` مع بقاء التوقيع مطابقًا. **حدّ التشبيه:** لا بد من رفض `nonce` الفارغ والتحقق من نافذة `timestamp` عبر `abs_diff` قبل تسجيل `nonce` لمنع هجمات الإعادة (`Replay`).

**كود قصير:** تأطير `timestamp` و`nonce` و`raw_body` بأطوال `8` بايت قبل التوقيع:

```rust
fn frame_webhook_payload(ts: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + nonce.len() + body.len());
    out.extend_from_slice(&ts.to_be_bytes());
    let nonce_len = (nonce.len() as u64).to_be_bytes();
    out.extend_from_slice(&nonce_len);
    out.extend_from_slice(nonce.as_bytes());
    out.extend_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(body);
    out
}
assert_ne!(frame_webhook_payload(1_760_000_000, "ab", b"c"),
    frame_webhook_payload(1_760_000_000, "a", b"bc"));
```

**ما يحدث خطوة خطوة:**
1. تكتب `frame_webhook_payload` الطابع `ts` وتسبق كلًّا من `nonce` و`body` بطوله في `8` بايت عبر `u64::to_be_bytes()`.
2. يثبت `assert_ne!` اختلاف الحمولتين رغم تطابق حروف `"abc"` لمنع تصادم الحدود (وتجد `WebhookVerifier` في الملحق).

---

## 7. أمن `GraphQL`: الماسح الواعي بالرموز وسقوف ما قبل التحليل

**المشكلة في جملة:** يواجه خادم `GraphQL` هجمات **تضخيم ما قبل التنفيذ (`Pre-Execution DoS`)** (آلاف الحقول أو الأقواس `((((...))))` أو الأسماء المستعارة `a1: verifyOtp(...)`) واستكشاف المخطط (`__schema`/`__type`).

**تشبيه حسي واضح:** الماسح الواعي بالرموز يشبه قارئ نص يفهم علامات التنصيص والتعليقات؛ فإذا كتب مستخدم داخل سلسلة نصية `"hello { __schema }"` لا يُنذر بالخطر، لكنه يرفض `__schema` الحقيقي أو القوس غير المغلق فورًا. **حدّ التشبيه:** في الإنتاج نُعطّل الاستكشاف عبر **`IntrospectionPolicy`** ونحجب تلميحات الحقول عبر **`FieldSuggestionPolicy`**، وتُغلق قنابل المقاطع الماسية بتحليل الطوبولوجيا الخطي (في الملحق).

**كود قصير:** فحص سقف الحجم وعمق الأقواس قبل التحليل مع تتبّع التعليقات `#` والسلاسل النصية العادية والكتلية (`"""..."""`):

```rust,lib
pub fn scan_gql_str(mut s: &[u8], delim: &[u8], esc: &[u8]) -> Result<usize, &'static str> {
    let start = s.len();
    while !s.starts_with(delim) {
        let step = if s.starts_with(esc) { esc.len().max(2) } else { 1 };
        s = s.get(step..).ok_or("eof")?;
    }
    Ok(start - s.len() + delim.len())
}
```

**ما يحدث خطوة خطوة:**
1. تتخطى `scan_gql_str` محتوى السلسلة النصية العادية (`"..."` مع هروب `\` لبايتين) والكتلية (`"""..."""` مع هروب `\"""` لأربعة بايتات) حتى الوصول لمحدّد الإغلاق `delim`.
2. ترفض فورًا أي سلسلة غير مغلقة (`unterminated`) بـ `Err("eof")` وتعيد عدد البايتات المستهلكة لاستئناف مسح الأقواس.

ثم تفحص `preflight_depth(q: &str, ...)` سقف حجم الاستعلام `mb` وعمق الأقواس المتداخلة `md`، بتحويل النص إلى بايتات وتخطّي التعليقات `#` والسلاسل العادية والكتلية عبر الدالة `f`:

```rust,lib
type Scan = fn(&[u8], &[u8], &[u8]) -> Result<usize, &'static str>;
pub fn preflight_depth(q: &str, mb: usize, md: usize, f: Scan) -> Result<usize, &'static str> {
  let (b, mut s) = (q.as_bytes(), (0usize, 0i64, 0i64));
  while s.0 < b.len() && b.len() <= mb {
    match b[s.0] {
      b'#' => s.0 += b[s.0..].iter().take_while(|&&c| !matches!(c, b'\n' | b'\r')).count(),
      b'"' if b[s.0..].starts_with(b"\"\"\"") => s.0 += 2 + f(&b[s.0+3..], b"\"\"\"", b"\\\"\"\"")?,
      b'"' => s.0 += f(&b[s.0 + 1..], b"\"", &[b'\\'])?,
      b'{' | b'}' => s.1 += if b[s.0] == b'{' { 1 } else { -1 },
      _ => {}
    }
    s = (s.0 + 1, s.1, if s.1 >= 0 && s.1 as usize <= md { s.2.max(s.1) } else { return Err("d") });
  }
  if s.1 == 0 && b.len() <= mb { Ok(s.2 as usize) } else { Err("unbalanced") }
}
```

**ما يحدث خطوة خطوة:**
1. تحوّل `preflight_depth` الاستعلام `q` إلى شريحة بايتات `b` وتحتفظ بالحالة في الثلاثية `s = (s.0, s.1, s.2)` (المؤشر، والعمق الحالي، وأقصى عمق مسجّل)، وترفض أي استعلام يتجاوز سقف البايتات `mb`.
2. تتخطى التعليقات `#` حتى أول `\n` أو `\r` (وفق `GraphQL §2.1.3–2.1.4`)، وتمرّر السلاسل الكتلية (`"""..."""` مع الهروب `\"""` وفق `GraphQL §2.9.4`) والعادية (`"..."` مع `\`) إلى `f` لرفض أي سلسلة غير مغلقة (`unterminated`) فورًا.
3. تعدّل العمق `s.1` عند `{` و`}` مع رفض الهبوط دون الصفر أو تجاوز `md` بـ `Err("d")`، ثم تشترط في النهاية توازن الأقواس (`s.1 == 0 && b.len() <= mb`) لتعيد أقصى عمق `s.2`.

```graphql
# 1) استعلام شرعي (عمق 2، 0 أسماء مستعارة، نص يحوي قوسًا لا يُحسب عمقًا):
query { user(note: "hello { __schema }") { name } }

# 2) هجوم تكديس الأسماء المستعارة (Alias Batching) لتجاوز حدّ معدل OTP:
mutation { a1: verifyOtp(c: "0001") a2: verifyOtp(c: "0002") }
```

| هجوم `GraphQL` | آلية الاستغلال | الدفاع المعماري في Rust (`graphql-guard-primitives`) |
| --- | --- | --- |
| **تضخيم ما قبل التحليل** | نص ضخم أو `100,000` حقل أو `50,000` قوس `(` | سقوف `max_query_bytes` و`max_tokens` و`max_paren_depth` في الماسح |
| **`Introspection` والتلميحات** | استعلام `__schema` أو حقل محرّف يعيد `Did you mean "salary"?` | تعطيل `Introspection` وحجب التلميحات عبر `sanitize_graphql_error` |
| **`Batching` و`Aliasing`** | 500 اسم مستعار (`a1: verifyOtp(...)`) في طلب واحد | فرض `max_batch_size` + `max_aliases` + Rate Limiting |
| **المقاطع الدائرية والماسية** | دورة `A -> B -> A` أو قنبلة ماسية بـ $2^{21}-1$ عقدة | طوبولوجيا خطية `O(V+E)` بمكدس صريح + التكلفة الضربية |
| **غياب تفويض الحقل** | تفويض `user(id: 5)` فقط ونسيان حماية `salary` | تفويض صريح لكل حقل عبر `ActorContext` و`FieldAuthzPolicy` |

## 8. مثال عملي: تفويض كل محلّل حقل بـ `ActorContext` و`FieldAuthzPolicy`

**المشكلة في جملة:** تمرير أعلام خام مثل `is_admin: bool` و`is_owner: bool` إلى دالة تفويض الحقل يسمح بخلط ترتيب المعاملين أو تمرير `true` خطأً، كما أن ترك حقل بلا سياسة يفتحه افتراضيًا.

**تشبيه حسي واضح:** تمرير `ActorContext` بدل `bool` يشبه تسليم البطاقة الجامعية المختومة للموظف ليفحصها بنفسه بدل سؤاله شفهيًا «هل أنت مشرف؟». **حدّ التشبيه:** يجب إغلاق حقول `ActorContext` وختم سمة `SessionVerifier` داخل وحدة خاصة حتى لا يُزوَّر خارجيًا.

**كود قصير:** أولًا نختم سمة `SessionVerifier: sealed::S` ونُخفي حقول `ActorContext(u64, Role)` و`Issuer(())`، مع توفير المُصدِر المختوم `ISSUER` وتنفيذ `SessionVerifier` عليه لاستمداد الهوية والدور `Role::{Member, Admin}` من الرمز فقط (بلا `id: u64` من المستدعي وبلا `admin: bool` خام):

```rust,lib
mod sealed { pub trait S {} }
#[derive(Copy, Clone)] pub enum Role {
    Member,
    Admin,
}
pub struct ActorContext(#[allow(dead_code)] Role);
pub struct Issuer(#[allow(dead_code)] ());
pub const ISSUER: Issuer = Issuer(());
impl sealed::S for Issuer {}
pub trait SessionVerifier: sealed::S {
  fn verify(&self, t: &str) -> Option<ActorContext> {
  [("adm", Role::Admin), ("mem", Role::Member)].iter().find(|p| p.0 == t).map(|p| ActorContext(p.1))
  }
}
impl SessionVerifier for Issuer {}
```

**ما يحدث خطوة خطوة:**
1. تختم الوحدة الخاصة `mod sealed` سمة `SessionVerifier: sealed::S`، بينما يُتيح الثابت `ISSUER` للمستدعي الخارجي استخدام `Issuer` دون القدرة على تزوير حقله الخاص أو بناء `ActorContext`.
2. ينفّذ `Issuer` سمة `SessionVerifier` لاستخلاص `ActorContext` بدور `Role::Admin` أو `Role::Member` للرموز المسجّلة فقط ورفض غيرها بـ `None`.

ثم نوفّر الباني المختوم `Issuer::from_store()` مع `verify(&self, t)` لاستخلاص `ActorContext(u64, Role)` من الرمز المسجّل وحده (`"adm"` أو `"mem"`):

```rust,lib
#[derive(Copy, Clone)] pub enum Role {
    Member,
    Admin,
}
pub struct ActorContext(#[allow(dead_code)] u64, #[allow(dead_code)] Role);
pub struct Issuer(());
impl Issuer {
    pub fn from_store() -> Self {
        Self(())
    }
    pub fn verify(&self, t: &str) -> Option<ActorContext> {
        [("adm", 1, Role::Admin), ("mem", 9, Role::Member)].iter()
            .find(|p| p.0 == t).map(|p| ActorContext(p.1, p.2))
    }
}
```

**ما يحدث خطوة خطوة:**
1. يبني `Issuer::from_store()` المُصدِر المختوم مع إبقاء حقول `ActorContext(u64, Role)` و`Issuer(())` خاصة فلا يمكن تزوير فاعل أو مُصدِر من خارج الوحدة.
2. يستخلص `Issuer::verify(&self, t)` معرّف المستخدم وتعداد `Role::{Member, Admin}` من الرمز المسجّل وحده (`"adm"` أو `"mem"`) ويرفض أي رمز مجهول بـ `None`.

ثم نجمع الهوية والسياسة والتحقق داخل وحدة مختومة `pub mod authz`؛ فلا تُبنى قيمة `ActorContext` إلا عبر `authz::verify(t)` من الرمز المسجّل، وتفحص `authz::can_read` سياسة الحقل `Option<FieldAuthzPolicy>` بفشل مغلق (`None => false`) مع فحص صريح لدور المشرف `a.0.1 == Some(Role::Admin)`:

```rust,lib
pub mod authz {
    #[derive(PartialEq, Eq)] pub enum Role { Admin }
    #[derive(Clone, Copy)] pub enum FieldAuthzPolicy {
        Public, OwnerOrAdmin,
        AdminOnly,
    }
    pub struct ActorContext((u64, Option<Role>));
    pub fn verify(t: &str) -> Option<ActorContext> {
        [("adm", (1, Some(Role::Admin))), ("mem", (9, None))].into_iter()
            .find(|(k, _)| *k == t).map(|(_, v)| ActorContext(v))
    }
    pub fn can_read(a: &ActorContext, p: Option<FieldAuthzPolicy>, o: u64) -> bool {
        p.is_some_and(|f| a.0.1 == Some(Role::Admin) || f as u8 == 0 || f as u8 == 1 && a.0.0 == o)
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُغلق وحدة `pub mod authz` الحقل الداخلي لهيكل `ActorContext` فلا يستطيع أي مستدعٍ خارجها إنشاءه مباشرة، بل يجب المرور حصرًا عبر `authz::verify(t)` الذي يقبل الرموز المسجّلة فقط.
2. تستقبل `authz::can_read` مرجعًا مختومًا `&ActorContext` وسياسة `Option<FieldAuthzPolicy>` بفشل مغلق؛ فترفض `None` تلقائيًا ولا تسمح بالقراءة إلا للمشرف (`a.0.1 == Some(Role::Admin)`) أو الحقل العام (`Public`) أو المالك المطابق (`a.0.0 == o`) عند `OwnerOrAdmin`.

### خطأ قريب (`Near-Miss`): محاولة تزوير `ActorContext` من خارج الوحدة

بفضل إغلاق حقول `ActorContext` داخل وحدة `authz`، يرفض المترجم أي محاولة خارجية لصكّ هوية مباشرة بصيغة الهيكل (سواء بحقول مسمّاة أو هيكل صفّي):

```rust
mod authz {
    #[derive(Clone, Copy)]
    pub enum Role { Admin }
    pub struct ActorContext<'a> {
        id: &'a str,
        role: Role,
    }
}
// ❌ محاولة تزوير هوية مشرف مباشرةً تتوقف وقت الترجمة!
let _forged = authz::ActorContext { id: "root", role: authz::Role::Admin };
// E0451: field `id` is private
```

**لماذا يفشل؟** إغلاق حقول `ActorContext` داخل `mod authz` (إلى جانب ختم `SessionVerifier` عبر `mod sealed`) يمنع أي شيفرة خارج الوحدة من صكّ هوية `Role::Admin` دون المرور بدالة التحقق `verify`.

## 9. كبح قنبلة الترقيم المتداخل بالتكلفة الضربية

**المشكلة في جملة:** استعلام `GraphQL` بعمق 2 فقط مثل `users(first: 10000) { posts(first: 10000) }` يمرّ من فحص العمق لكنه يطلب `100,000,000` صف!

**تشبيه حسي واضح:** حساب التكلفة ضربيًا يشبه حساب عدد الكراسي في مسرح بضرب عدد الصفوف في عدد المقاعد بكل صف، لا بجمعهما. **حدّ التشبيه:** استخدم `saturating_mul` و`saturating_add` حتى لا يلتف حاصل الضرب الضخم (`u64` overflow) إلى رقم صغير.

**كود قصير:** مراكمة التكلفة الضربية بـ `saturating_mul` ورفض تجاوز `max_cost`:

```rust
fn graphql_multiplicative_cost(limits: &[u64], max_cost: u64) -> Result<u64, &'static str> {
    let mut total = 0u64;
    let mut mult = 1u64;
    for &limit in limits {
        mult = mult.saturating_mul(limit.max(1));
        total = total.saturating_add(mult);
        if total > max_cost {
            return Err("multiplicative cost exceeded");
        }
    }
    Ok(total)
}
assert!(graphql_multiplicative_cost(&[20, 10], 10_000).is_ok());
assert!(graphql_multiplicative_cost(&[10_000, 10_000], 10_000).is_err());
```

**ما يحدث خطوة خطوة:**
1. تضرب `graphql_multiplicative_cost` كل حدّ في المضاعف `mult` عبر `saturating_mul` وتضيفه إلى `total` عبر `saturating_add` منعًا لفيضان `u64`.
2. ترفض `[10_000, 10_000]` فور تجاوز `max_cost` رغم أن عمق الاستعلام `2` فقط.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي `!next.contains('\\')` وحده ضد `Open Redirect`؟** لأن المتصفح يطبّع `%5c` و`%255c` إلى `\` ثم `/` ويحذف علامات الجدولة `\t`/`%09`؛ فكّ الترميز التكراري الصارم وفحص كل طبقة يغلق التفاوت.
- **لماذا يجب أن يتخطى ماسح `GraphQL` السلاسل النصية وتعليقات `#`؟** لأن الفحص النصي الساذج بـ `.contains("__schema")` أو عدّ `{` الخام إما يرفض نصوصًا شرعية أو يُخدَع بأقواس داخل السلاسل والتعليقات.

## خطأ شائع

> **الخطأ:** تمرير `is_admin: bool` و`is_owner: bool` خامًا إلى دوال تفويض الحقول، أو توقيع `nonce` وحده دون `timestamp` و`raw_body` في `Webhooks`، أو فحص `GraphQL` بالبحث النصي الخام دون تخطي السلاسل وتعليقات `#`.
> **التصحيح:** مرّر `ActorContext` المختوم مع `FieldAuthzPolicy`، ووقّع `Webhook` برمز مصادقة الرسالة `HMAC-SHA256` المؤطّر بالطول، واستخدم ماسحًا واعيًا بالرموز والتعليقات والسلاسل.

## توقّع النتيجة

ما نتيجة فحص الروابط التالية عبر `is_safe_layer` (التي ترفض `\` و`//` وأحرف التحكم كالجدولة `\t` والمسافات الخفية)؟

```rust
fn is_safe_layer(s: &str) -> bool {
    let bad_second = |c: char| c == '/' || c == '\\' || c.is_control() || c.is_whitespace();
    s.starts_with('/')
        && !s.starts_with("//")
        && !s.chars().any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
        && !s.chars().nth(1).is_some_and(bad_second)
}
for path in ["/dashboard", "//evil.com", "/\tevil.com", "/\\evil.com"] {
    println!("{path:?} => {}", is_safe_layer(path));
}
```

<details><summary>تحقق من توقعك</summary>

يقبل `"/dashboard"` فقط (`true`) ويرفض `//evil.com` و`/\tevil.com` و`/\evil.com` (`false`)؛ وتجد دالة `safe_relative_redirect` التكرارية الكاملة ذات الجولات الأربع في الملحق.
</details>

## تحدي

اكتب دالة `check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), &'static str>` ترفض أي استعلام يتجاوز حد العمق أو حد الأسماء المستعارة، واختبرها على حالة صالحة وحالتَي تجاوز.

<details><summary>الحل المقترح</summary>

```rust
fn check_graphql_limits(
    depth: usize, aliases: usize, max_depth: usize, max_aliases: usize,
) -> Result<(), &'static str> {
    if depth > max_depth {
        return Err("GraphQL query depth exceeded");
    }
    if aliases > max_aliases {
        return Err("GraphQL alias batching limit exceeded");
    }
    Ok(())
}
assert!(check_graphql_limits(6, 5, 8, 10).is_ok());
assert!(check_graphql_limits(12, 5, 8, 10).is_err());
assert!(check_graphql_limits(3, 50, 8, 10).is_err());
```

**ما يحدث خطوة خطوة:**
1. ترفض `check_graphql_limits` الاستعلام فور تجاوز `depth > max_depth` أو `aliases > max_aliases` برسالة خطأ محددة لكل قيد.
2. تثبت اختبارات `assert!` قبول الاستعلام السليم `(6, 5)` ورفض تجاوز العمق `(12, 5)` وتكديس الأسماء المستعارة `(3, 50)`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`safe_relative_redirect`، `WebhookVerifier`، وماسح `GraphQL` الواعي بالرموز)

### 1. حارس إعادة التوجيه التكراري (`safe_relative_redirect`) حتى 4 طبقات

أولًا، تتحقق `is_safe_layer` في كل طبقة من بدء المسار بـ `/` وحيدة وخلوّه من `\` ومحارف التحكم أو المسافة بعد أول `/`:

```rust
fn is_safe_layer(s: &str) -> bool {
    let bad = |c: char| c == '/' || c == '\\' || c.is_control() || c.is_whitespace();
    s.starts_with('/') && !s.starts_with("//")
        && !s.chars().any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
        && !s.chars().nth(1).is_some_and(bad)
}
assert!(is_safe_layer("/dashboard"));
assert!(!is_safe_layer("//evil.com") && !is_safe_layer("/\\evil.com") && !is_safe_layer("/\tevil"));
```

**ما يحدث خطوة خطوة:**
1. ترفض `is_safe_layer` المسارات المزدوجة `//` والشرطة المائلة العكسية `\` ومحارف التحكم (`\t`) وأي مسافة تلي `/` مباشرة.
2. تُستدعى هذه القاعدة في كل طبقة فكّ ترميز داخل الدالة التكرارية `safe_relative_redirect` أدناه.

ثانيًا، تكرّر `safe_relative_redirect` فكّ الترميز عبر دالة `dec` حتى `4` جولات، فتتحقق من أمان كل طبقة وترفض أي `%` متبقٍ بعد الجولة الرابعة كما في [`validate_redirect_percent_layers`](../examples/level-06-web-security/src/protocol/redirect.rs):

```rust,lib
pub fn safe_relative_redirect(next: &str, dec: fn(&str) -> Option<(String, bool)>) -> Option<&str> {
    let bad = |c: char| matches!(c, '/' | '\\') || c.is_control() || c.is_whitespace();
    let ok = |s: &str| s.starts_with('/') && !s.starts_with("//")
        && !s.chars().any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
        && !s.chars().nth(1).is_some_and(bad);
    let mut cur = if ok(next) { next.to_string() } else { return None };
    for _ in 0..4 {
        let (d, ch) = dec(&cur)?;
        if !ch {
            return Some(next);
        }
        cur = if ok(&d) { d } else { return None };
    }
    if cur.contains('%') { None } else { Some(next) }
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `safe_relative_redirect` أي مسار غير آمن مبدئيًا ثم تفكّ الترميز حتى `4` جولات، وتتوقف مبكرًا بإعادة `Some(next)` إذا لم يتغيّر النص (`!ch`).
2. تتحقق من `ok(&d)` بعد كل جولة، وترفض أي `%` متبقٍ بعد الجولة الرابعة لإسقاط التجاوزات متعددة الطبقات مثل `/%255cevil.com`؛ وراجع التنفيذ الإنتاجي الكامل في [`examples/level-06-web-security/src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security redirect`.

### 2. بوابة `WebhookVerifier` بـ `HMAC-SHA256` المسبوق بالطول ومنع إعادة التشغيل

نفوّض التحقق من توقيعات خطافات الويب إلى [`WebhookVerifier`](../examples/level-06-web-security/src/protocol/webhook.rs) الذي يربط `(timestamp, nonce, raw_body)` بـ `HMAC-SHA256` مسبوق بالطول ومقارنة `subtle::ConstantTimeEq` ومخزن `nonce` محدود السعة (يرفض أي توقيع مزوَّر أو إعادة تشغيل أو طابع خارج النافذة):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{WebhookError, WebhookVerifier};
#[test]
fn webhook_verifier_enforces_hmac_and_replay() {
    let v = WebhookVerifier::try_with_config(vec![0xAB; 32], 300, 16).unwrap();
    let body = br#"{"event":"paid"}"#;
    let sig = v.sign(1_000, "n1", body).unwrap();
    assert!(v.verify(1_050, 1_000, "n1", body, &sig).is_ok());
    assert_eq!(v.verify(1_050, 1_000, "n1", body, &sig).unwrap_err(), WebhookError::ReplayedNonce);
    let bad_sig = v.verify(1_050, 1_000, "n2", body, "ok").unwrap_err();
    assert_eq!(bad_sig, WebhookError::MalformedSignature);
    assert_eq!(v.verify(2_000, 1_000, "n3", body, &sig).unwrap_err(), WebhookError::StaleTimestamp);
}
```

**ما يحدث خطوة خطوة:**
1. يوقّع `WebhookVerifier::sign` الحمولة `body` مع `timestamp` و`nonce` بـ `HMAC-SHA256`، وترفض `verify` إعادة التشغيل (`ReplayedNonce`) والتوقيعات المزوَّرة مثل `"ok"` (`MalformedSignature`) والطلبات المتأخرة (`StaleTimestamp`).
2. للمدقّق الإنتاجي الكامل راجع [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security webhook`.

### 3. ماسح `GraphQL` الواعي بالرموز (`check_graphql_budget`)

نفوّض حساب العمق والأسماء المستعارة وحجب استكشاف المخطط إلى [`check_graphql_budget`](../examples/level-06-web-security/src/protocol/graphql.rs) الذي يدعم السلاسل المقتبسة مع الهروب `\"` والسلاسل الكتلية `"""..."""` وتعليقات `#` المنتهية بـ `\n` أو `\r`:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{GraphQlGuardPolicy, check_graphql_budget};
#[test]
fn graphql_budget_handles_escapes_block_strings_and_aliases() {
    let pol = GraphQlGuardPolicy::production()
        .try_with_max_depth(3).unwrap()
        .try_with_max_aliases(1).unwrap();
    let ok = r#"query { u(s: "a\"b", b: """ " """) { id } # }
}"#;
    assert_eq!(check_graphql_budget(ok, &pol).unwrap().max_depth_seen, 2);
    assert!(check_graphql_budget("query { a: u { id } b: u { id } }", &pol).is_err());
    assert!(check_graphql_budget("query { __schema { types { name } } }", &pol).is_err());
}
```

**ما يحدث خطوة خطوة:**
1. يتخطى `check_graphql_budget` الهروب `\"` والسلاسل الكتلية `"""..."""` وتعليقات `#` (المنتهية بـ `\n` أو `\r`)، ويحسب عمق الأقواس والأسماء المستعارة بدقة مع حجب `__schema`.
2. للماسح الكامل الذي يكتشف المقاطع الدائرية والماسية راجع [`examples/level-06-web-security/src/protocol/graphql.rs`](../examples/level-06-web-security/src/protocol/graphql.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security graphql`.

### 4. كشف المقاطع الدائرية وقنابل المقاطع الماسية بزمن خطي

يستخدم `has_cycle` مكدسًا صريحًا (`(node, exit)`) مع مجموعة المسار النشط `vis` لاكتشاف أي دورة (`A -> B -> A`) دون استدعاء عودي يسبّب فيضان المكدس:

```rust,lib
pub fn has_cycle<'a>(root: &'a str, g: &std::collections::HashMap<&'a str, Vec<&'a str>>) -> bool {
    let mut vis = std::collections::HashMap::new();
    let mut st = vec![(root, false)];
    while let Some((n, exit)) = st.pop() {
        if exit { vis.insert(n, true); }
        else if vis.get(n) == Some(&false) {
            return true;
        } else if !vis.contains_key(n) {
            vis.insert(n, false);
            st.push((n, true));
            st.extend(g.get(n).into_iter().flatten().map(|&c| (c, false)));
        }
    }
    false
}
```

**ما يحدث خطوة خطوة:**
1. يكتشف `has_cycle` أي دورة فور تكرار عقدة داخل `vis` بمكدس صريح دون فيضان مكدس.
2. لحساب تكلفة المقاطع الماسية بزمن `O(V + E)` عبر التخزين المؤقت و`saturating_add` وسقف العقد راجع [`examples/level-06-web-security/src/protocol/graphql.rs`](../examples/level-06-web-security/src/protocol/graphql.rs).

- **سياق الفاعل المختوم (`AuthIssuer::try_new`):** تُصدر [`examples/graphql-guard-primitives/src/authz.rs`](../examples/graphql-guard-primitives/src/authz.rs) سياق `ActorContext` عبر `ttl_store::AuthIssuer::try_new()`، وتعيد تصديره [`examples/level-06-web-security/src/protocol/graphql.rs`](../examples/level-06-web-security/src/protocol/graphql.rs).
- **المدقّق الإنتاجي للخطافات:** يوفّر [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) المدقّق `WebhookVerifier` فوق `MinLenSecret<32>` و`subtle::ConstantTimeEq`.

### بنية حزمة البدائيات المشتركة `graphql-guard-primitives`

لعزل سقوف السياسة عن التخصيص الصفري وخط تحليل المستند، قُسِّمت الحزمة إلى وحدات صغيرة قابلة للتدقيق:

- **واجهة الحزمة والسياسة:** يصدّر [`lib.rs`](../examples/graphql-guard-primitives/src/lib.rs) (`is_blocked_introspection_field`) حجب الاستبطان، وتحدّد [`policy.rs`](../examples/graphql-guard-primitives/src/policy.rs) سقوف `GraphQlGuardPolicy` والأخطاء المعقّمة.
- **المكدّس الهجين وشجرة الاختيار:** تمنع [`stack.rs`](../examples/graphql-guard-primitives/src/stack.rs) (`HybridStack` و`HybridVec`) تخصيصات الكومة المتكررة، بينما تفحص [`tree.rs`](../examples/graphql-guard-primitives/src/tree.rs) (`validate_selection_tree`) أشجار الاختيار مباشرةً.
- **تقطيع المستند وتحليله (`document/`):** تنسّق [`document/mod.rs`](../examples/graphql-guard-primitives/src/document/mod.rs) (`validate_graphql_document`) التقطيع في [`document/lexer.rs`](../examples/graphql-guard-primitives/src/document/lexer.rs) وتحليل العمليات والمعاملات في [`document/parser.rs`](../examples/graphql-guard-primitives/src/document/parser.rs) و[`document/parser_args.rs`](../examples/graphql-guard-primitives/src/document/parser_args.rs).
- **ساحة العقد والتقييم:** تخزّن [`document/arena.rs`](../examples/graphql-guard-primitives/src/document/arena.rs) العقد بتمثيل مسطّح، وتحسب [`document/eval.rs`](../examples/graphql-guard-primitives/src/document/eval.rs) (`evaluate_document`) التكلفة والمقاطع بمكدس صريح.

---

- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط، وفكّ الترميز التكراري مع `is_ascii_hexdigit()` لصدّ `/%5cevil.com` و`/%255cevil.com` و`/%09evil.com` و`/%+a`.
- وقّع الـ **`Webhooks`** بـ `HMAC-SHA256` (`WebhookVerifier`) على البايتات الخام المؤطّرة بالطول مع ربط `timestamp` و`nonce` و`raw_body`.
- حصّن **`GraphQL`** بماسح واعٍ بالرموز يتخطى السلاسل وتعليقات `#`، وكشف دورات المقاطع بمكدس صريح، والتكلفة الضربية، وتفويض كل حقل عبر `ActorContext` و`FieldAuthzPolicy`.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
