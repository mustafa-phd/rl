# 6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل والكاش، تفتح هجمات التوجيه وتطبيع الروابط (**حقن ترويسة المضيف `Host Header Injection`**، و**إعادة التوجيه المفتوحة `Open Redirect`** عبر `/%5cevil.com` أو `%09` أو `%255c`)، والتحقق المختل من **خطافات الويب (`Webhooks`)**، وتضخيم استعلامات **`GraphQL`** مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** مختبر هجوم ودفاع `Open Redirect` في `Axum` ← حقن `Host` و`Open Redirect` ← اجتياز المسار وتلوّث المعاملات (`CSPT`/`HPP`/`SSPP`) ← `impl Trait` لبوابات الهوية ← تأطير `Webhooks` ومنع الإعادة ← حراس `GraphQL` الواعون بالرموز ← تفويض الحقول عبر `ActorContext` و`FieldAuthzPolicy` ← التكلفة الضربية لـ `GraphQL` ← ملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية (`6.5ج`):** يمتلك هذا الدرس هجمات **`GraphQL`** ودفاعات الـ `Webhooks` والتوجيه؛ بينما يمتلك [5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) المعمارية والمخطط و`DataLoader`.

- **حزمة تحصين `GraphQL` المشتركة:** يرتكز التحقق التكراري وتفويض الحقول على [`document/`](../examples/graphql-guard-primitives/src/document/) و[`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) و[`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs).
- **مدقّق Webhooks وإعادة التوجيه والمختبر:** راجع `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) و[`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs)، وطبّق `validate_safe_redirect` و`check_graphql_budget` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: استغلال `Open Redirect` عبر `/%5cevil.com` وإغلاقه في `Axum` (4 خطوات)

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

## 1. حقن `Host` وإعادة التوجيه المفتوحة (`Open Redirect`)

**المشكلة في جملة:** بناء رابط إعادة تعيين كلمة المرور من `req.host()` يسمح لـ `Host: evil.com` بتسميم البريد الرسمي، كما أن تطبيع **WHATWG URL** في المتصفح يحوّل `\` إلى `/` ويحذف `\t`/`\r`/`\n` فيكسر الفحص السطحي `!next.contains('\\')`.

**تشبيه حسي واضح:** بناء الروابط من `Host` القادم من العميل يشبه كتابة عنوان إعادة البريد من بطاقة سلمها لك الغريب نفسه؛ أما **ثابت `CANONICAL_BASE_URL`** فيشبه ختم عنوان الشركة المطبوع مسبقًا على المظروف. **حدّ التشبيه:** في `Open Redirect` لا يكفي رفض `\` الخام بل يلزم فكّ ترميز تكراري حتى 4 جولات مع فحص كل طبقة (في الملحق).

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

## 2. اجتياز المسار وتلوّث المعاملات (`CSPT` و`HPP` و`SSPP`)

**المشكلة في جملة:** دمج مدخل المستخدم نصيًا داخل مسار `fetch` في المتصفح (**اجتياز المسار في العميل `CSPT`**) أو داخل استعلام داخلي يرسله خادمك لخدمة خلفية عبر `format!` (**تلوّث المعاملات من جانب الخادم `SSPP` — Server-Side Parameter Pollution** و**تلوّث معاملات `HTTP` `HPP`**) يتيح للمهاجم حقن `&role=admin` أو `../admin`.

**تشبيه حسي واضح:** استخدام `reqwest::RequestBuilder::query(...)` أو `url::form_urlencoded` يشبه وضع كل قيمة داخل ظرف مختوم يحوّل `&` و`/` و`#` إلى نص عادي، بدل لصق النص مباشرة في السطر. **حدّ التشبيه:** في العميل (`JavaScript`) نستخدم `encodeURIComponent` لكل مقطع مسار أو معامل قبل إرساله.

---

## 3. صياغة `impl Trait` لبوابات الهوية المختومة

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

**ما يحدث خطوة خطوة:** تعيد `default_rule()` قيمةً محقّقة لعقد `GuardRule` دون كشف نوع `NonZero` للمستدعي.

---

## 4. تحصين خطافات الويب (`Webhooks`): التأطير المسبوق بالطول ومنع الإعادة

**المشكلة في جملة:** فك تسلسل `JSON` ثم إعادة تسلسله قبل حساب `HMAC` يفتح ثغرات تفاوت محلّلات، كما أن لصق `nonce` و`raw_body` بلا أطوال يتيح تصادم الحدود (`"ab" + "c"` يطابق `"a" + "bc"`).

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

**ما يحدث خطوة خطوة:** تختلف المصفوفتان رغم تطابق تسلسل الحروف `"abc"` بفضل إسباق كل حقل بطوله (`u64::to_be_bytes`)؛ وتجد `WebhookGuard` الكامل في الملحق.

---

## 5. أمن `GraphQL`: الماسح الواعي بالرموز وسقوف ما قبل التحليل

**المشكلة في جملة:** يواجه خادم `GraphQL` هجمات **تضخيم ما قبل التنفيذ (`Pre-Execution DoS`)** (آلاف الحقول أو الأقواس `((((...))))` أو الأسماء المستعارة `a1: verifyOtp(...)`) واستكشاف المخطط (`__schema`/`__type`).

**تشبيه حسي واضح:** الماسح الواعي بالرموز يشبه قارئ نص يفهم علامات التنصيص والتعليقات؛ فإذا كتب مستخدم داخل سلسلة نصية `"hello { __schema }"` لا يُنذر بالخطر، لكنه يرفض `__schema` الحقيقي أو القوس غير المغلق فورًا. **حدّ التشبيه:** في الإنتاج نُعطّل الاستكشاف عبر **`IntrospectionPolicy`** ونحجب تلميحات الحقول عبر **`FieldSuggestionPolicy`**، وتُغلق قنابل المقاطع الماسية بتحليل الطوبولوجيا الخطي (في الملحق).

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

## 6. مثال عملي: تفويض كل محلّل حقل بـ `ActorContext` و`FieldAuthzPolicy`

**المشكلة في جملة:** تمرير أعلام خام مثل `is_admin: bool` و`is_owner: bool` إلى دالة تفويض الحقل يسمح بخلط ترتيب المعاملين أو تمرير `true` خطأً، كما أن ترك حقل بلا سياسة يفتحه افتراضيًا.

**تشبيه حسي واضح:** تمرير `ActorContext` بدل `bool` يشبه تسليم البطاقة الجامعية المختومة للموظف ليفحصها بنفسه بدل سؤاله شفهيًا «هل أنت مشرف؟». **حدّ التشبيه:** يجب إغلاق حقول `ActorContext` داخل وحدة خاصة حتى لا يُزوَّر خارجيًا.

**كود قصير:** فحص `Option<FieldAuthzPolicy>` بفشل مغلق (`Fail-Closed`) مع `ActorContext` بحقول خاصة وتعداد `Role` (دون أي `bool` خام):

```rust
mod authz {
    #[derive(Clone, Copy)] pub enum Role { Member, Admin }
    #[derive(Clone, Copy)] pub enum FieldAuthzPolicy { Public, OwnerOrAdmin, AdminOnly }
    pub struct ActorContext<'a> { id: &'a str, role: Role }
    pub struct SessionVerifier;
    impl SessionVerifier {
        pub fn verify<'a>(id: &'a str, tok: &str) -> Option<ActorContext<'a>> {
            match tok { "adm" => Some(Role::Admin), "mem" => Some(Role::Member), _ => None }
                .map(|role| ActorContext { id, role }) } }
    pub fn can_read(a: &ActorContext<'_>, p: Option<FieldAuthzPolicy>, own: &str) -> bool {
        matches!(p, Some(FieldAuthzPolicy::Public)) || matches!((p, a.role), (Some(_), Role::Admin))
            || (matches!(p, Some(FieldAuthzPolicy::OwnerOrAdmin)) && a.id == own) } }
use authz::{FieldAuthzPolicy::*, SessionVerifier as V, can_read as f};
let (m, a) = (V::verify("u", "mem").unwrap(), V::verify("r", "adm").unwrap());
assert!(f(&m, Some(Public), "x") && f(&m, Some(OwnerOrAdmin), "u") && f(&a, Some(AdminOnly), "x"));
```

**ما يحدث خطوة خطوة:** ترفض الدالة أي حقل غير مسجّل (`None`) وأي محاولة لعضو عادي لقراءة حقل `AdminOnly`.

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

**لماذا يفشل؟** إغلاق حقول `ActorContext` داخل `mod authz` مع سمة `SessionVerifier` المختومة (`mod sealed`) يمنع أي شيفرة خارجية من صكّ هوية `Admin` دون `AuthIssuer::try_new()`.

---

## 7. كبح قنبلة الترقيم المتداخل بالتكلفة الضربية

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

**ما يحدث خطوة خطوة:** طلب بعمق 2 فقط (`[10_000, 10_000]`) يتجاوز السقف فورًا لأن التكلفة تُحسب ضربيًا (`10_000 * 10_000`) لا جمعيًا.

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

```rust
fn decode_once(input: &str) -> Option<(String, bool)> {
    let (b, mut out, mut ch, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
    while i < b.len() {
        if b[i] == b'%' {
            let pair = input.get(i + 1..i + 3)?;
            pair.bytes().all(|c| c.is_ascii_hexdigit()).then_some(())?;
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
    let bad_second = |c: char| c == '/' || c == '\\' || c.is_control() || c.is_whitespace();
    s.starts_with('/')
        && !s.starts_with("//")
        && !s.chars().any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
        && !s.chars().nth(1).is_some_and(bad_second)
}
fn safe_relative_redirect(next: &str) -> Option<&str> {
    is_safe_layer(next).then_some(())?;
    let mut cur = next.to_string();
    for _ in 0..4 {
        let (decoded, ch) = decode_once(&cur)?;
        if !ch { return Some(next); }
        is_safe_layer(&decoded).then_some(())?;
        cur = decoded;
    }
    (!decode_once(&cur)?.1).then_some(next)
}
assert_eq!(safe_relative_redirect("/dashboard"), Some("/dashboard"));
assert!(safe_relative_redirect("/%+a").is_none());
assert!(safe_relative_redirect("/%09evil.com").is_none());
assert!(safe_relative_redirect("/%255cevil.com").is_none());
assert!(safe_relative_redirect("/%25%25%255cevil.com").is_none());
```

### 2. بوابة `WebhookGuard` مع ربط `timestamp` و`nonce` و`raw_body`

ترفض البوابة أي `nonce` فارغ قبل أي عملية فحص أخرى لحماية مخزن الإعادة من مفاتيح فارغة.
ثم تتحقق من نافذة الصلاحية الزمنية عبر `now_unix.abs_diff(timestamp) > self.window_secs` قبل التحقق من توقيع `HMAC`.
وبذلك لا يُسجَّل `nonce` في `seen_nonces` إلا بعد نجاح التوقيع (مطابقًا لـ `WebhookVerifier` في `examples/level-06-web-security/src/protocol/webhook.rs`):

```rust
use std::collections::HashSet;
#[derive(Debug, PartialEq, Eq)]
enum WebhookReject { EmptyNonce, StaleTimestamp, InvalidMac, ReplayDetected }
trait MacVerifier {
    fn verify_hmac(&self, timestamp: i64, nonce: &str, body: &[u8], sig: &str) -> bool;
}
struct WebhookGuard<M> { verifier: M, window_secs: u64, seen_nonces: HashSet<String> }
impl<M: MacVerifier> WebhookGuard<M> {
    fn verify_webhook(
        &mut self, now_unix: i64, timestamp: i64, nonce: &str, raw_body: &[u8], sig: &str,
    ) -> Result<(), WebhookReject> {
        if nonce.is_empty() { return Err(WebhookReject::EmptyNonce); }
        if now_unix.abs_diff(timestamp) > self.window_secs {
            return Err(WebhookReject::StaleTimestamp);
        }
        if !self.verifier.verify_hmac(timestamp, nonce, raw_body, sig) {
            return Err(WebhookReject::InvalidMac);
        }
        if !self.seen_nonces.insert(nonce.to_string()) {
            return Err(WebhookReject::ReplayDetected);
        }
        Ok(())
    }
}
struct StubHmac;
impl MacVerifier for StubHmac {
    fn verify_hmac(&self, timestamp: i64, n: &str, body: &[u8], sig: &str) -> bool {
        sig == format!("hmac:{timestamp}:{}:{n}:{}:{body:?}", n.len(), body.len())
    }
}
let mut g = WebhookGuard { verifier: StubHmac, window_secs: 300, seen_nonces: HashSet::new() };
let sig = format!("hmac:1000:5:evt_1:2:{:?}", b"{}");
assert_eq!(g.verify_webhook(1020, 1000, "evt_1", b"{}", &sig), Ok(()));
assert_eq!(g.verify_webhook(1025, 1000, "evt_1", b"{}", &sig), Err(WebhookReject::ReplayDetected));
```

### 3. ماسح `GraphQL` الواعي بالرموز (تخطي السلاسل وتعليقات `#`)

يتخطى `scan_graphql_budget` تعليقات `# ... \n` والسلاسل الكتلية `"""..."""` (مع هروب `\"""`) والسلاسل المقتبسة `"..."` مع معالجة الهروب `\"` و`\\`.
بفضل هذا الوعي بالرموز لا تنخدع حدود العمق أو فحص `__schema`/`__type` بمحتوى النصوص أو السلاسل الكتلية أو التعليقات.
كما يتتبّع عمق الأقواس عبر `paren_depth` فيميّز بين النقطتين `:` داخل وسائط الحقل (`user(id: 7)`) وبين الاسم المستعار (`a1: user`):

```rust
fn scan_graphql_budget(d: &str, md: usize, ma: usize) -> Result<(usize, usize), &'static str> {
    let (b, mut i, mut dep, mut peak, mut ali, mut par) = (d.as_bytes(), 0, 0usize, 0, 0, 0usize);
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => while i < b.len() && b[i] != b'\n' { i += 1; },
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
                    return Err("IntrospectionDisabled"); }
            }
            c => {
                i += 1;
                match c {
                    b'(' => par += 1,
                    b')' => par = par.checked_sub(1).ok_or("Malformed")?,
                    b'{' => dep += 1,
                    b'}' => dep = dep.checked_sub(1).ok_or("Malformed")?,
                    b':' if par == 0 => ali += 1,
                    _ => {}
                }
                peak = peak.max(dep);
            }
        }
    }
    if dep != 0 || par != 0 { return Err("Malformed"); }
    if peak > md || ali > ma { return Err("BudgetExceeded"); }
    Ok((peak, ali))
}
assert!(scan_graphql_budget("query { x(b: \"\"\"a \\\"\"\"\"\"\") { __schema } }", 3, 2).is_err());
```

### 4. كشف المقاطع الدائرية وقنابل المقاطع الماسية بزمن خطي

تضاعف المقاطع الماسية (`Diamond Fragments`) عدد العقد أسيًا إذا نُفّذت بالتكرار الساذج.
لذلك نستخدم مكدسًا صريحًا `Vec<Frame<'a>>` مع **التخزين المؤقت للنتائج المحسوبة (`Memoization` عبر `memo`)** لاكتشاف أي دورة (`A -> B -> A`).
ويضمن هذا التصميم كشف تجاوز سقف العقد `max_nodes` بزمن خطي `O(V + E)` دون فيضان مكدس (`Stack Overflow`):

```rust
use std::collections::{HashMap, HashSet};
fn validate_fragment_graph<'a>(
    root: &'a str,
    graph: &HashMap<&'a str, Vec<&'a str>>,
    max_nodes: usize,
) -> Result<usize, &'static str> {
    enum Frame<'a> {
        Enter(&'a str),
        Exit(&'a str),
    }
    let (mut vis, mut memo, mut stack) =
        (HashSet::new(), HashMap::<&'a str, usize>::new(), vec![Frame::Enter(root)]);
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(n) if memo.contains_key(n) => {}
            Frame::Enter(n) => {
                if !vis.insert(n) {
                    return Err("GraphQL cyclic fragment");
                }
                stack.push(Frame::Exit(n));
                for &c in graph.get(n).into_iter().flatten().rev() {
                    if !memo.contains_key(c) {
                        stack.push(Frame::Enter(c));
                    }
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
assert!(
    validate_fragment_graph("A", &HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]), 64)
        .is_err()
);
```

- **سياق الفاعل المختوم (`AuthIssuer::try_new`) والوحدات الإنتاجية:** في [`examples/graphql-guard-primitives/src/authz.rs`](../examples/graphql-guard-primitives/src/authz.rs) يُصدَر `ActorContext` عبر `ttl_store::AuthIssuer::try_new()` وسمة `SessionVerifier` المختومة، بينما يوفّر [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) المدقّق الإنتاجي `WebhookVerifier` فوق `MinLenSecret<32>` و`subtle::ConstantTimeEq`.

---

- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط، وفكّ الترميز التكراري مع `is_ascii_hexdigit()` لصدّ `/%5cevil.com` و`/%255cevil.com` و`/%09evil.com` و`/%+a`.
- وقّع الـ **`Webhooks`** بـ `HMAC-SHA256` (`WebhookVerifier`) على البايتات الخام المؤطّرة بالطول مع ربط `timestamp` و`nonce` و`raw_body`.
- حصّن **`GraphQL`** بماسح واعٍ بالرموز يتخطى السلاسل وتعليقات `#`، وكشف دورات المقاطع بمكدس صريح، والتكلفة الضربية، وتفويض كل حقل عبر `ActorContext` و`FieldAuthzPolicy`.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
