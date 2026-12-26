# 6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل وذاكرة التخزين المؤقت، تفتح هجمات التوجيه وتطبيع الروابط (**حقن ترويسة المضيف `Host Header Injection`**، و**إعادة التوجيه المفتوحة `Open Redirect`** عبر `/%5cevil.com` أو `%09` أو `%255c`)، والتحقق المختل من **خطافات الويب (`Webhooks`)**، وتضخيم استعلامات **`GraphQL`** مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** مختبر هجوم ودفاع `Open Redirect` في `Axum` ← حقن ترويسة المضيف (`Host`) ← إعادة التوجيه المفتوحة (`Open Redirect`) ← اجتياز المسار في العميل (`CSPT`) ← تلوّث المعاملات (`HPP`/`SSPP`) ← `impl Trait` لبوابات الهوية ← تأطير `Webhooks` ومنع الإعادة ← حراس `GraphQL` الواعون بالرموز ← تفويض الحقول عبر `ActorContext` و`FieldAuthzPolicy` ← التكلفة الضربية لـ `GraphQL` ← ملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية (`6.5ج`):** يمتلك هذا الدرس هجمات **`GraphQL`** ودفاعات الـ `Webhooks` والتوجيه؛ بينما يمتلك [5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) المعمارية والمخطط و`DataLoader`.

- **حزمة تحصين `GraphQL` المشتركة:** يرتكز التحقق التكراري وتفويض الحقول على [`document/`](../examples/graphql-guard-primitives/src/document/) و[`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) و[`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs).
- **مدقّق Webhooks وإعادة التوجيه والمختبر:** راجع `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) و[`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs)، وطبّق `validate_safe_redirect` و`check_graphql_budget` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: استغلال `Open Redirect` عبر `/%5cevil.com` وإغلاقه في `Axum` (4 خطوات)

**التشبيه:** فحص رابط العودة بـ `!next.contains('\\')` وحده يشبه حارسًا يفتّش عن كلمة محظورة بحروفها الظاهرة فقط ويغفل عن كتابتها مشفّرةً (`%5c`) فيتولّى المتصفح فكّها وتحويل الضحية لموقع خارجي؛ **حدّ التشبيه** أن القائمة السوداء للترميزات خطوة أولى، بينما يتطلب الإنتاج فكّ ترميز تكراريًا وفحص كل طبقة.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

لنشغّل خادم **`Axum`** يتحقق من بدء مسار العودة بـ `/` ومن غياب `//` و`\` الخام فقط، متجاهلًا `%5c` و`%255c` وعلامة الجدولة `\t` (`%09`) التي يطبّعها المتصفح وفق **WHATWG URL**:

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
2. يرفض وجود أي ترميز نسبي خطر (`%5c`, `%2f`, `%25`, `%09`, `%0a`, `%0d`) قد يطبّعه المتصفح أو يحقن `CRLF`.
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

```rust
trait GuardRule { fn allow(&self, n: u64) -> bool; }
struct NonZero;
impl GuardRule for NonZero {
    fn allow(&self, n: u64) -> bool { n > 0 }
}
fn default_rule() -> impl GuardRule { NonZero }
fn check(n: u64, rule: &impl GuardRule) -> bool { rule.allow(n) }
assert!(check(7, &default_rule()) && !check(0, &default_rule()));
```

**ما يحدث خطوة خطوة:**
1. تخفي `default_rule() -> impl GuardRule` نوع `NonZero` وتقبله `check` عبر `&impl GuardRule` بتوزيع ساكن دون تخصيص `Box`.
2. تؤكد التأكيدات سماح القاعدة بـ `7` ورفض `0` بصفر تكلفة إضافية.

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
2. يثبت `assert_ne!` اختلاف الحمولتين رغم تطابق حروف `"abc"` لمنع تصادم الحدود (وتجد `WebhookGuard` في الملحق).

---

## 7. أمن `GraphQL`: الماسح الواعي بالرموز وسقوف ما قبل التحليل

**المشكلة في جملة:** يواجه خادم `GraphQL` هجمات **تضخيم ما قبل التنفيذ (`Pre-Execution DoS`)** (آلاف الحقول أو الأقواس `((((...))))` أو الأسماء المستعارة `a1: verifyOtp(...)`) واستكشاف المخطط (`__schema`/`__type`).

**تشبيه حسي واضح:** الماسح الواعي بالرموز يشبه قارئ نص يفهم علامات التنصيص والتعليقات؛ فإذا كتب مستخدم داخل سلسلة نصية `"hello { __schema }"` لا يُنذر بالخطر، لكنه يرفض `__schema` الحقيقي أو القوس غير المغلق فورًا. **حدّ التشبيه:** في الإنتاج نُعطّل الاستكشاف عبر **`IntrospectionPolicy`** ونحجب تلميحات الحقول عبر **`FieldSuggestionPolicy`**، وتُغلق قنابل المقاطع الماسية بتحليل الطوبولوجيا الخطي (في الملحق).

**كود قصير:** فحص سقف الحجم وعمق الأقواس قبل التحليل مع تجاهل الأقواس داخل السلاسل النصية:

```rust
fn preflight_depth(q: &str, max_bytes: usize, max_depth: usize) -> Result<usize, &'static str> {
    if q.len() > max_bytes { return Err("too large"); }
    let (mut d, mut peak, mut s, mut esc, mut cmt) = (0usize, 0usize, false, false, false);
    for b in q.bytes() {
        if cmt { cmt = !matches!(b, b'\n' | b'\r'); }
        else if s { (s, esc) = (esc || b != b'"', !esc && b == b'\\'); }
        else if b == b'#' { cmt = true; }
        else if b == b'"' { s = true; }
        else if b == b'{' { if d == max_depth { return Err("depth"); } d += 1; }
        else if b == b'}' { d = d.checked_sub(1).ok_or("unbalanced")?; }
        peak = peak.max(d);
    }
    if s || d != 0 { Err("malformed") } else { Ok(peak) } }
assert_eq!(preflight_depth(r#"query { u(n: "{a}") { id } }"#, 256, 3), Ok(2));
assert!(preflight_depth("#x\r{a{b}}\n", 256, 1).is_err());
```

**ما يحدث خطوة خطوة:**
1. ترفض `preflight_depth` النص المتجاوز لـ `max_bytes` ثم تمسح البايتات مع تتبّع التعليقات `#` المنتهية بـ `\n` أو `\r` (وفق `GraphQL §2.1.3–2.1.4`).
2. تتخطى الأقواس داخل السلاسل النصية مع معالجة الهروب `\"` و`\\`، وتزيد العمق `d` عند `{` مع رفض تجاوز `max_depth` أو عدم التوازن عند `}`.
3. ترفض أي سلسلة غير مغلقة أو عمق نهائي غير صفري، وتثبت التأكيدات حساب العمق `2` فقط ورفض التعليق المنتهي بـ `\r` منفردة.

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

---

## 8. مثال عملي: تفويض كل محلّل حقل بـ `ActorContext` و`FieldAuthzPolicy`

**المشكلة في جملة:** تمرير أعلام خام مثل `is_admin: bool` و`is_owner: bool` إلى دالة تفويض الحقل يسمح بخلط ترتيب المعاملين أو تمرير `true` خطأً، كما أن ترك حقل بلا سياسة يفتحه افتراضيًا.

**تشبيه حسي واضح:** تمرير `ActorContext` بدل `bool` يشبه تسليم البطاقة الجامعية المختومة للموظف ليفحصها بنفسه بدل سؤاله شفهيًا «هل أنت مشرف؟». **حدّ التشبيه:** يجب إغلاق حقول `ActorContext` وختم سمة `SessionVerifier` داخل وحدة خاصة حتى لا يُزوَّر خارجيًا.

**كود قصير:** فحص `Option<FieldAuthzPolicy>` بفشل مغلق (`Fail-Closed`) مع `ActorContext` بحقول خاصة وسمة `SessionVerifier` مختومة بـ `mod sealed`:

```rust
mod authz {
    mod sealed { pub trait S {} impl S for super::Issuer {} }
    #[derive(Clone, Copy)] pub enum Role { Member, Admin }
    #[derive(Clone, Copy)] pub enum FieldAuthzPolicy { Public, OwnerOrAdmin, AdminOnly }
    pub struct ActorContext { id: u64, role: Role }
    pub struct Issuer;
    pub trait SessionVerifier: sealed::S { fn verify(id: u64, t: &str) -> Option<ActorContext>; }
    impl SessionVerifier for Issuer { fn verify(id: u64, t: &str) -> Option<ActorContext> {
        let r = match t { "adm" => Role::Admin, "mem" => Role::Member, _ => return None };
        Some(ActorContext { id, role: r }) } }
    pub fn can_read(a: &ActorContext, p: Option<FieldAuthzPolicy>, own: u64) -> bool {
        matches!(p, Some(FieldAuthzPolicy::Public)) || matches!((p, a.role), (Some(_), Role::Admin))
            || (matches!(p, Some(FieldAuthzPolicy::OwnerOrAdmin)) && a.id == own) } }
use authz::{FieldAuthzPolicy::*, Issuer as I, SessionVerifier, can_read as f};
for p in [Public, OwnerOrAdmin, AdminOnly] { assert!(f(&I::verify(1, "adm").unwrap(), Some(p), 1)) }
```

**ما يحدث خطوة خطوة:**
1. تختم وحدة `mod authz` سمة `SessionVerifier: sealed::S` وتُبقي حقول `ActorContext` خاصة فلا يُبنى إلا عبر `Issuer::verify`.
2. تفحص `can_read` سياسة الحقل `Option<FieldAuthzPolicy>` بفشل مغلق، فترفض `None` تلقائيًا وتسمح بـ `Public` أو `Role::Admin` أو مالك الحقل عند `OwnerOrAdmin`.
3. تؤكد الحلقة السماح للمشرف بالوصول للسياسات الثلاث بعد المصادقة المختومة عبر `I::verify(1, "adm")`.

### خطأ قريب (`Near-Miss`): محاولة تزوير `ActorContext` من خارج الوحدة

لأن حقول `ActorContext` خاصة داخل وحدة `authz`، يفشل أي كود خارجي يحاول بناءه مباشرة وقت الترجمة:

```rust
mod authz {
    #[derive(Clone, Copy)]
    pub enum Role { Admin }
    pub struct ActorContext<'a> { id: &'a str, role: Role }
}
// ❌ محاولة تزوير هوية مشرف مباشرةً تتوقف وقت الترجمة!
let _forged = authz::ActorContext { id: "root", role: authz::Role::Admin };
// E0451: field `id` is private
```

**لماذا يفشل؟** إغلاق حقول `ActorContext` داخل `mod authz` مع سمة `SessionVerifier` المختومة (`mod sealed`) يمنع أي شيفرة خارجية من صكّ هوية `Admin` أو تنفيذ `SessionVerifier` خارج الوحدة.

---

## 9. كبح قنبلة الترقيم المتداخل بالتكلفة الضربية

**المشكلة في جملة:** استعلام `GraphQL` بعمق 2 فقط مثل `users(first: 10000) { posts(first: 10000) }` يمرّ من فحص العمق لكنه يطلب `100,000,000` صف!

**تشبيه حسي واضح:** حساب التكلفة ضربيًا يشبه حساب عدد الكراسي في مسرح بضرب عدد الصفوف في عدد المقاعد بكل صف، لا بجمعهما. **حدّ التشبيه:** استخدم `saturating_mul` و`saturating_add` حتى لا يلتف حاصل الضرب الضخم (`u64` overflow) إلى رقم صغير.

**كود قصير:** مراكمة التكلفة الضربية بـ `saturating_mul` ورفض تجاوز `max_cost`:

```rust
fn graphql_multiplicative_cost(limits: &[u64], max_cost: u64) -> Result<u64, &'static str> {
    let (mut total, mut mult) = (0u64, 1u64);
    for &limit in limits {
        mult = mult.saturating_mul(limit.max(1));
        total = total.saturating_add(mult);
        if total > max_cost { return Err("multiplicative cost exceeded"); }
    }
    Ok(total)
}
assert!(
    graphql_multiplicative_cost(&[20, 10], 10_000).is_ok()
        && graphql_multiplicative_cost(&[10_000, 10_000], 10_000).is_err()
);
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
> **التصحيح:** مرّر `ActorContext` المختوم مع `FieldAuthzPolicy`، ووقّع `Webhook` بـ `HMAC-SHA256` المؤطّر بالطول، واستخدم ماسحًا واعيًا بالرموز والتعليقات والسلاسل.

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
    if depth > max_depth { return Err("GraphQL query depth exceeded"); }
    if aliases > max_aliases { return Err("GraphQL alias batching limit exceeded"); }
    Ok(())
}
assert!(check_graphql_limits(6, 5, 8, 10).is_ok());
assert!(check_graphql_limits(12, 5, 8, 10).is_err());
assert!(check_graphql_limits(3, 50, 8, 10).is_err());
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`safe_relative_redirect`، `WebhookGuard`، وماسح `GraphQL` الواعي بالرموز)

### 1. حارس إعادة التوجيه التكراري (`safe_relative_redirect`) حتى 4 طبقات

يفكّ الحارس الترميز النسبي حتى 4 جولات متتالية مع التحقق الصارم من `is_ascii_hexdigit()` لصدّ الحيل غير القياسية مثل `/%+a`.
كما يفحص كل طبقة بعد فك الترميز فيرفض `\t`/`%09` و`/%5cevil.com` و`/%255cevil.com` و`/%25%25%255cevil.com`.
ويرفض كذلك أي ترميز متبقٍ بعد الجولة الرابعة لضمان عدم تسرب مسار مشفّر إلى المتصفح:

أولًا، نكتب دالة فكّ الترميز المفرد `decode_once` وفاحص الطبقة `is_safe_layer` اللذين يرفضان `/%+a` و`//` و`\` ومحارف التحكم والمسافات بعد أول `/`:

```rust
fn decode_once(input: &str) -> Option<(String, bool)> {
    let (b, mut out, mut ch, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
    while i < b.len() {
        if b[i] == b'%' {
            let pair = input.get(i + 1..i + 3)
                .filter(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            ch = true;
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some((String::from_utf8(out).ok()?, ch))
}
fn is_safe_layer(s: &str) -> bool {
    let bad = |c: char| c == '/' || c == '\\' || c.is_control() || c.is_whitespace();
    s.starts_with('/') && !s.starts_with("//")
        && !s.chars().any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
        && !s.chars().nth(1).is_some_and(bad)
}
fn safe_relative_redirect(next: &str) -> Option<&str> {
    let mut cur = next.to_string();
    for _ in 0..4 {
        if !is_safe_layer(&cur) { return None; }
        let (decoded, changed) = decode_once(&cur)?;
        if !changed { return Some(next); }
        cur = decoded;
    }
    (is_safe_layer(&cur) && !cur.contains('%')).then_some(next)
}
assert_eq!(safe_relative_redirect("/dashboard"), Some("/dashboard"));
assert!(safe_relative_redirect("/%+a").is_none());
assert!(safe_relative_redirect("/%09evil.com").is_none());
assert!(safe_relative_redirect("/%255cevil.com").is_none());
```

**ما يحدث خطوة خطوة:**
1. تفكّ `decode_once` كل `%XX` صالح وتُعيد `None` فور مصادفة ترميز مكسور مثل `/%+a`.
2. تتحقق `is_safe_layer` من بدء المسار بـ `/` وحيدة وخلوّه من `\` ومحارف التحكم أو المسافة بعد `/` في كل طبقة حتى `4` جولات.
3. ترفض `safe_relative_redirect` أي ترميز متبقٍ بعد الجولة الرابعة، فتمرّر `/dashboard` وترفض `/%09evil.com` و`/%255cevil.com`.

### 2. بوابة `WebhookGuard` مع مقارنة ثابتة الزمن ومخزن `nonce` محدود السعة والمدة

ترفض البوابة أي `nonce` فارغ ثم تتحقق من النافذة الزمنية عبر `now_unix.abs_diff(timestamp) > self.window_secs` قبل فحص التوقيع بمقارنة ثابتة الزمن (`ct_eq`).

وبعد نجاح التوقيع، تُخلي الرموز المنتهية حصريًا (`retain(|_, exp| *exp >= now_unix)`) وتُرسّي انتهاء الصلاحية إلى `ts.saturating_add(self.window_secs as i64)` وترفض أي إعادة (`ReplayDetected`) أو امتلاء للسعة (`CapacityExceeded`) (مطابقًا لـ `WebhookVerifier` في `examples/level-06-web-security/src/protocol/webhook.rs`):

```rust
use std::collections::HashMap;
#[derive(Debug, PartialEq, Eq)]
enum WebhookReject { EmptyNonce, StaleTimestamp, InvalidMac, ReplayDetected, CapacityExceeded }
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | std::hint::black_box(x ^ y));
    a.len() == b.len() && std::hint::black_box(diff) == 0
}
trait MacVerifier { fn verify_hmac(&self, ts: i64, nonce: &str, body: &[u8], sig: &str) -> bool; }
struct WebhookGuard<M> {
    verifier: M, window_secs: u64, max_nonces: usize, seen_nonces: HashMap<String, i64>,
}
impl<M: MacVerifier> WebhookGuard<M> {
    fn verify_webhook(
        &mut self, now_unix: i64, ts: i64, nonce: &str, body: &[u8], sig: &str,
    ) -> Result<(), WebhookReject> {
        if nonce.is_empty() { return Err(WebhookReject::EmptyNonce); }
        if now_unix.abs_diff(ts) > self.window_secs { return Err(WebhookReject::StaleTimestamp); }
        if !self.verifier.verify_hmac(ts, nonce, body, sig) {
            return Err(WebhookReject::InvalidMac);
        }
        self.seen_nonces.retain(|_, exp| *exp >= now_unix);
        if self.seen_nonces.contains_key(nonce) { return Err(WebhookReject::ReplayDetected); }
        if self.seen_nonces.len() >= self.max_nonces {
            return Err(WebhookReject::CapacityExceeded);
        }
        let exp = ts.saturating_add(self.window_secs as i64);
        self.seen_nonces.insert(nonce.to_string(), exp);
        Ok(())
    }
}
struct StubHmac;
impl MacVerifier for StubHmac {
    fn verify_hmac(&self, ts: i64, n: &str, body: &[u8], sig: &str) -> bool {
        let expected = format!("hmac:{ts}:{}:{n}:{}:{body:?}", n.len(), body.len());
        ct_eq(sig.as_bytes(), expected.as_bytes())
    }
}
let mut g = WebhookGuard {
    verifier: StubHmac, window_secs: 300, max_nonces: 1, seen_nonces: HashMap::new(),
};
let s1 = format!("hmac:1000:5:evt_1:2:{:?}", b"{}");
let s2 = format!("hmac:1000:5:evt_2:2:{:?}", b"{}");
assert_eq!(g.verify_webhook(1000, 1000, "evt_1", b"{}", &s1), Ok(()));
assert_eq!(g.verify_webhook(1300, 1000, "evt_1", b"{}", &s1), Err(WebhookReject::ReplayDetected));
assert_eq!(g.verify_webhook(1026, 1000, "evt_2", b"{}", &s2), Err(WebhookReject::CapacityExceeded));
```

**ما يحدث خطوة خطوة:**
1. ترفض `WebhookGuard::verify_webhook` أي `nonce` فارغ أو طابع خارج `window_secs` عبر `abs_diff`، ثم تتحقق من ربط الطابع والـ `nonce` وجسم الطلب `body: &[u8]` بالتوقيع عبر سمة `MacVerifier` والمقارنة ثابتة الزمن `ct_eq`.
2. تُخلي الرموز المنتهية حصريًا عبر `retain(|_, exp| *exp >= now_unix)` وتُرسّي انتهاء الصلاحية إلى `ts.saturating_add(self.window_secs as i64)`.
3. تثبت الاختبارات رفض إعادة `evt_1` عند `now = 1300` ورفض `evt_2` عند امتلاء السعة.

### 3. ماسح `GraphQL` الواعي بالرموز (تخطي السلاسل وتعليقات `#`)

يتخطى `scan_graphql_budget` تعليقات `#` المنتهية بـ `\n` أو `\r` (وفق مواصفة `GraphQL §2.1.3–2.1.4`) والسلاسل الكتلية `"""..."""` (مع هروب `\"""`) والسلاسل المقتبسة `"..."` مع معالجة الهروب `\"` و`\\`.

بفضل هذا الوعي بالرموز لا تنخدع حدود العمق أو فحص `__schema`/`__type` بمحتوى النصوص أو التعليقات المنتهية بـ `\r` منفردة، كما يميّز `paren_depth` بين `:` داخل الوسائط (`user(id: 7)`) وبين الاسم المستعار (`a1: user`):

```rust
fn scan_graphql_budget(
    d: &str, max_depth: usize, max_aliases: usize,
) -> Result<(usize, usize), &'static str> {
    let (b, mut i, mut dep, mut peak, mut ali, mut par) = (d.as_bytes(), 0, 0usize, 0, 0, 0usize);
    while i < b.len() {
        match b[i] {
            b'#' => while i < b.len() && !matches!(b[i], b'\n' | b'\r') { i += 1; },
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                i += 3;
                while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    i += if b[i..].starts_with(b"\\\"\"\"") { 4 } else { 1 };
                }
                if !b[i..].starts_with(b"\"\"\"") { return Err("UnterminatedString"); }
                i += 3;
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' { i += if b[i] == b'\\' { 2 } else { 1 }; }
                if i >= b.len() { return Err("UnterminatedString"); }
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
                if matches!(&d[s..i], "__schema" | "__type") {
                    return Err("IntrospectionDisabled");
                }
            }
            c => {
                i += 1;
                match c {
                    b'(' => par += 1, b')' => par = par.checked_sub(1).ok_or("Malformed")?,
                    b'{' => dep += 1, b'}' => dep = dep.checked_sub(1).ok_or("Malformed")?,
                    b':' if par == 0 => ali += 1, _ => {}
                }
                peak = peak.max(dep);
            }
        }
    }
    if dep != 0 || par != 0 { return Err("Malformed"); }
    (peak <= max_depth && ali <= max_aliases).then_some((peak, ali)).ok_or("BudgetExceeded")
}
assert!(scan_graphql_budget("query { x(b: \"\"\"a \\\"\"\"\"\"\") { __schema } }", 3, 2).is_err());
assert!(scan_graphql_budget("query { #x\r a1: __schema { types { name } }\n }", 3, 2).is_err());
assert_eq!(scan_graphql_budget("query { x(a: \"{{{{\") { id } }", 3, 1), Ok((2, 0)));
```

**ما يحدث خطوة خطوة:**
1. يتجاوز `scan_graphql_budget` تعليقات `#` المنتهية بـ `\n` أو `\r` والسلاسل الكتلية `"""..."""` والعادية `"..."` مع معالجة الهروب، فلا تغيّر الأقواس `{` داخل النصوص حساب العمق.
2. يرفض المعرّفات `__schema` و`__type` بخطأ `"IntrospectionDisabled"`، ويميّز `par == 0` بين `:` داخل الوسائط (`user(id: 7)`) وبين الاسم المستعار الحقيقي (`a1: user`).
3. تثبت الاختبارات كشف `__schema` بعد سلسلة كتلية مهروبة أو تعليق `\r`، وحساب عمق `2` بدقة مع وجود `"{{{{"` داخل نص.

### 4. كشف المقاطع الدائرية وقنابل المقاطع الماسية بزمن خطي

تضاعف المقاطع الماسية (`Diamond Fragments`) عدد العقد أسيًا إذا نُفّذت بالتكرار الساذج.
لذلك نستخدم مكدسًا صريحًا `Vec<Frame<'a>>` مع **التخزين المؤقت للنتائج المحسوبة (`Memoization` عبر `memo`)** لاكتشاف أي دورة (`A -> B -> A`).
ويضمن هذا التصميم كشف تجاوز سقف العقد `max_nodes` بزمن خطي `O(V + E)` دون فيضان مكدس (`Stack Overflow`):

```rust
use std::collections::{HashMap, HashSet};

fn validate_fragment_graph<'a>(
    root: &'a str, graph: &HashMap<&'a str, Vec<&'a str>>, max_nodes: usize,
) -> Result<usize, &'static str> {
    enum Frame<'a> { Enter(&'a str), Exit(&'a str) }
    let (mut vis, mut memo, mut stack) = (HashSet::new(), HashMap::new(), vec![Frame::Enter(root)]);
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(n) if memo.contains_key(n) => {}
            Frame::Enter(n) => {
                if !vis.insert(n) { return Err("GraphQL cyclic fragment"); }
                stack.push(Frame::Exit(n));
                for &c in graph.get(n).into_iter().flatten().rev() {
                    if !memo.contains_key(c) { stack.push(Frame::Enter(c)); }
                }
            }
            Frame::Exit(n) => {
                vis.remove(n);
                let tot = graph.get(n).into_iter().flatten().try_fold(1usize, |a, c| {
                    let next = a.saturating_add(*memo.get(c).unwrap_or(&0));
                    (next <= max_nodes).then_some(next).ok_or("GraphQL fragment bomb")
                })?;
                memo.insert(n, tot);
            }
        }
    }
    Ok(*memo.get(root).unwrap_or(&0))
}
let cyc = HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]);
assert!(validate_fragment_graph("A", &cyc, 64).is_err());
```

**ما يحدث خطوة خطوة:**
1. يدفع `validate_fragment_graph` إطارات `Frame::Enter`/`Exit` على مكدس صريح ليكتشف أي دورة فور تكرار عقدة في `vis` دون فيضان مكدس.
2. عند الخروج يجمع تكلفة الأبناء المحفوظة في `memo` عبر `saturating_add` ويرفض الرسم البياني فور تجاوز `max_nodes` بزمن `O(V + E)`.

- **سياق الفاعل المختوم (`AuthIssuer::try_new`):** تُصدر [`examples/graphql-guard-primitives/src/authz.rs`](../examples/graphql-guard-primitives/src/authz.rs) سياق `ActorContext` عبر `ttl_store::AuthIssuer::try_new()`، وتعيد تصديره [`examples/level-06-web-security/src/protocol/graphql.rs`](../examples/level-06-web-security/src/protocol/graphql.rs).
- **المدقّق الإنتاجي للخطافات:** يوفّر [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) المدقّق `WebhookVerifier` فوق `MinLenSecret<32>` و`subtle::ConstantTimeEq`.

---

- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط، وفكّ الترميز التكراري مع `is_ascii_hexdigit()` لصدّ `/%5cevil.com` و`/%255cevil.com` و`/%09evil.com` و`/%+a`.
- وقّع الـ **`Webhooks`** بـ `HMAC-SHA256` (`WebhookVerifier`) على البايتات الخام المؤطّرة بالطول مع ربط `timestamp` و`nonce` و`raw_body`.
- حصّن **`GraphQL`** بماسح واعٍ بالرموز يتخطى السلاسل وتعليقات `#`، وكشف دورات المقاطع بمكدس صريح، والتكلفة الضربية، وتفويض كل حقل عبر `ActorContext` و`FieldAuthzPolicy`.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
