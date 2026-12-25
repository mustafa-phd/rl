# 6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل والكاش، تفتح هجمات التوجيه وتطبيع الروابط (`Host Header Injection`، `Open Redirect` عبر `/%5cevil.com`، `HPP`/`SSPP`، و`CSPT`)، والتحقق المختل من `Webhooks`، وتضخيم استعلامات `GraphQL` مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** مختبر هجوم ودفاع `Open Redirect` في `Axum` ← حقن `Host` و`Open Redirect` (`/%5cevil.com`) ← `CSPT` و`HPP`/`SSPP` ← `impl Trait` لبوابات الهوية المختومة ← مثال عملي: تأطير `Webhooks` ومنع الإعادة وحراس `GraphQL` (سقوف ما قبل التحليل، المقاطع الدائرية والماسية، سياق الفاعل المختوم، وتفويض الحقول) ← ملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية (`6.5ج`):** يمتلك هذا الدرس هجمات **`GraphQL`** (**سقوف ما قبل التحليل، قنابل المقاطع، إساءة العمق والتعقيد، وتفويض الحقول**) ودفاعات الـ `Webhooks`؛ بينما يمتلك [5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) المعمارية والمخطط و`DataLoader` ويمتلك [5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) مفاتيح API.

- **حزمة تحصين `GraphQL` المشتركة:** يرتكز التحقق التكراري والساحات المسطّحة وتفويض الحقول في المستويين 5 و6 على [`document/`](../examples/graphql-guard-primitives/src/document/) (`lexer.rs`، `arena.rs`، `parser.rs`، `eval.rs`) و[`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) و[`tree.rs`](../examples/graphql-guard-primitives/src/tree.rs) و[`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs).
- **مدقّق Webhooks الإنتاجي والمختبر:** يوفّر [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) المدقّق `WebhookVerifier`، مع تمارين `validate_safe_redirect` و`check_graphql_budget` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).
- **تحقق سلطات التوجيه:** يعتمد [`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs) على `AuthorityHost` و`HttpsUrl` و`ValidatedAuthority` في [`authority-primitives`](../examples/authority-primitives/).

## مختبر الهجوم أولًا: استغلال `Open Redirect` عبر `/%5cevil.com` وإغلاقه في `Axum` (4 خطوات)

### الخطوة 1: الخادم المُصاب — يفحص `\` الخام فقط ويمرّر `%5c`

لنشغّل أولًا خادم **`Axum`** مُصابًا يتحقق من بدء مسار العودة بـ `/` ومن غياب `//` و`\` الخام فقط، متجاهلًا الترميز النِّسبي `%5c` الذي يحوّله المتصفح إلى `\` ثم `/` وفق معيار **WHATWG URL**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

async fn vuln_next(h: HeaderMap) -> Result<String, StatusCode> {
    let next = h.get("x-next-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') {
        Ok(format!("Location: {next}"))
    } else {
        Err(StatusCode::BAD_REQUEST)
    }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/login-next", get(vuln_next));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2: تنفيذ الهجوم (`curl`) — تجاوز الفحص بـ `/%5cevil.com` ينجح بـ `200 OK`

يرسل المهاجم شرطة مائلة عكسية مرمَّزة (`%5c`)، فتمرّ عبر الخادم المُصاب بـ `200 OK` ويصدر التوجيه نحو موقع المهاجم:

```bash
curl -i -H "X-Next-Path: /%5cevil.com" http://127.0.0.1:3000/login-next
# HTTP/1.1 200 OK
# Location: /%5cevil.com
```

### الخطوة 3: الشرح المعماري والإصلاح الجذري في `Axum`

لماذا نجح الهجوم؟ لأن النص الخام لا يحوي `\` قبل فك الترميز، لكن المتصفح يفكّ `%5c` إلى `\` ثم يطبّع `/\evil.com` إلى `//evil.com`. في الإصلاح التالي نطبّع الأحرف إلى صغيرة ونحظر `\` و`%5c` و`%2f` و`//` بـ `400 Bad Request` قبل إصدار التوجيه (وسنوسّعه لاحقًا بفك ترميز تكراري متعدد الطبقات):

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

async fn safe_next(h: HeaderMap) -> Result<String, StatusCode> {
    let next = h.get("x-next-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    let low = next.to_ascii_lowercase();
    let ok = next.starts_with('/') && !next.starts_with("//")
        && !low.contains('\\') && !low.contains("%5c") && !low.contains("%2f");
    if ok { Ok(format!("Location: {next}")) } else { Err(StatusCode::BAD_REQUEST) }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/login-next", get(safe_next));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4: إعادة الهجوم نفسه (`curl`) — الآن يُرفَض بـ `400 Bad Request`

عند إرسال **نفس طلب الهجوم بالضبط** ضد الخادم المحصَّن يُرفَض فورًا، بينما يمرّ المسار الداخلي السليم `/dashboard`:

```bash
# 1) نفس هجوم /%5cevil.com يُرفَض الآن:
curl -i -H "X-Next-Path: /%5cevil.com" http://127.0.0.1:3000/login-next
# HTTP/1.1 400 Bad Request

# 2) مسار داخلي آمن يمرّ:
curl -i -H "X-Next-Path: /dashboard" http://127.0.0.1:3000/login-next
# HTTP/1.1 200 OK
# Location: /dashboard
```

انظر كيف سقطت حيلة `/%5cevil.com`؛ لكن ماذا عن الترميز المزدوج (`/%255cevil.com`) والطبقة الرابعة (`/%25%25%255cevil.com`) وهجمات `Webhooks` و`GraphQL`؟ لنفصّل كل فئة على حدة.

---

## 1. حقن ترويسة `Host` وإعادة التوجيه المفتوحة (`Open Redirect`)

- **حقن `Host` (`Host Header Injection`):** إذا بنى الخادم رابط إعادة تعيين كلمة المرور من `req.host()` أو `X-Forwarded-Host`، يرسل المهاجم `Host: evil.com` فيصل للضحية بريد رسمي يوجّهه إلى موقع المهاجم. **الدفاع:** بناء جميع الروابط المطلقة من ثابت إعدادات الخادم **`CANONICAL_BASE_URL`** فقط.
- **إعادة التوجيه المفتوحة (`Open Redirect` وتجاوز `/%5cevil.com`):** وفق **WHATWG URL Standard**، تطبّع المتصفحات `\` إلى `/` فينقلب `/\evil.com` إلى `//evil.com`. لذلك ينكسر فحص `!next.contains('\\')` أمام `/%5cevil.com` و`/%255cevil.com` و`/%c2%85/evil.com`؛ والدفاع هو فكّ الترميز التكراري المحدود (حتى 4 جولات مع رفض `%` المشوّه) وفحص كل طبقة، وقائمة بيضاء لـ `https` والمضيف والمنفذ (`443`) للروابط المطلقة.

---

## 2. اجتياز المسار في العميل (`CSPT`) وتلوّث المعاملات (`HPP`/`SSPP`)

- **اجتياز المسار في العميل (`CSPT` — Client-Side Path Traversal):** دمج `fetch("/api/users/" + id + "/profile")` دون ترميز يتيح `id = "../admin/revoke?x="`؛ **الدفاع:** `encodeURIComponent(id)` في العميل + تحقق صارم (`UUID`/`u64`) في Rust.
- **تلوّث المعاملات (`HPP` و`SSPP`):** يرسل مهاجم `HPP` معاملًا مكررًا (`?id=1&id=2`) لخداع الـ WAF (يُغلق برفض التكرار كما في الدرس 6.5ب)، بينما يحقن مهاجم `SSPP` (تلوّث المعاملات من جانب الخادم) القيمة `alice%26role=admin%23` داخل رابط داخلي مبني بـ `format!`. **الدفاع:** استخدم `reqwest::RequestBuilder::query(...)` أو `url::form_urlencoded` دائمًا.

---

## 3. صياغة `impl Trait` لبوابات الهوية المختومة

تعرّفنا على نمط السمات المختومة (`mod sealed`) بعمق في مرجعه الأساسي [الدرس 6.1](01-authentication-identity-and-ato.md)؛ لذلك لن نعيد شرحه هنا، بل نربطه مباشرةً بـ **`impl Trait`** لصياغة بوابات تفويض خفيفة بصفر تخصيص كومة:

- **`impl Trait` في موضع المعامل (`APIT`):** كتابة `v: &impl Rule` تقبل أي نوع ينفّذ السمة بتوجيه ساكن (`static dispatch`) دون `Box<dyn Rule>`.
- **`impl Trait` في موضع الإرجاع (`RPIT`):** كتابة `-> impl Rule` تُخفي النوع الملموس خلف عقد السمة حتى لا يعتمد المستدعي على تفاصيله الداخلية.

```rust
trait GuardRule {
    fn allow(&self, n: u64) -> bool;
}

struct NonZero;
impl GuardRule for NonZero {
    fn allow(&self, n: u64) -> bool { n > 0 }
}

fn default_rule() -> impl GuardRule { NonZero }
fn check(n: u64, rule: &impl GuardRule) -> bool { rule.allow(n) }

assert!(check(7, &default_rule()));
assert!(!check(0, &default_rule()));
println!("impl Trait guard contract verified");
// impl Trait guard contract verified
```

---

## مثال عملي: تحصين الـ `Webhooks` ومنع إعادة التوجيه المفتوحة

### 1. تأطير حمولة `Webhook` مسبوقًا بالطول

فك تسلسل `JSON` ثم إعادة تسلسله قبل حساب `HMAC` يفتح ثغرات تفاوت محلّلات؛ لذلك نحسب التوقيع على **البايتات الخام (`axum::body::Bytes`)** بعد **تأطير مسبوق بالطول** يربط `timestamp` و`nonce` و`raw_body` حتى لا تصطدم حدودها أبدًا:

```rust
fn frame_webhook_payload(timestamp: i64, nonce: &str, raw_body: &[u8]) -> Vec<u8> {
    let ts_bytes = timestamp.to_be_bytes();
    let nonce_len = (nonce.len() as u64).to_be_bytes();
    let body_len = (raw_body.len() as u64).to_be_bytes();
    let mut framed = Vec::with_capacity(8 + 8 + nonce.len() + 8 + raw_body.len());
    framed.extend_from_slice(&ts_bytes);
    framed.extend_from_slice(&nonce_len);
    framed.extend_from_slice(nonce.as_bytes());
    framed.extend_from_slice(&body_len);
    framed.extend_from_slice(raw_body);
    framed
}

let a = frame_webhook_payload(1_760_000_000, "ab", b"c");
let b = frame_webhook_payload(1_760_000_000, "a", b"bc");
assert_ne!(a, b);
println!("Length-prefixed webhook framing verified");
// Length-prefixed webhook framing verified
```

### 2. بوابة `WebhookGuard` مع ربط `timestamp` و`nonce` و`raw_body` في التوقيع

نركّب الآن `WebhookGuard` الذي يتحقق من عدم فراغ `nonce` وحداثة الطابع الزمني عبر `abs_diff` (بلا فيضان حتى مع `i64::MIN`)، ثم يفوّض التحقق إلى سمة `MacVerifier` (التي تربط **الطابع الزمني و`nonce` والجسم الخام معًا** حتى يسقط أي تعديل في أي حقل)، قبل تسجيل `nonce` لمنع الإعادة:

```rust
use std::collections::HashSet;

#[derive(Debug, PartialEq, Eq)]
enum WebhookReject { EmptyNonce, StaleTimestamp, InvalidMac, ReplayDetected }
trait MacVerifier {
    fn verify_hmac(&self, ts: i64, nonce: &str, body: &[u8], sig: &str) -> bool;
}
struct WebhookGuard<M> { verifier: M, window_secs: u64, seen_nonces: HashSet<String> }

impl<M: MacVerifier> WebhookGuard<M> {
    fn verify_webhook(
        &mut self, now_unix: i64, timestamp: i64, nonce: &str, raw_body: &[u8], sig: &str,
    ) -> Result<(), WebhookReject> {
        if nonce.is_empty() {
            return Err(WebhookReject::EmptyNonce);
        }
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

struct StubHmac; // بديل تعليمي؛ في الإنتاج: WebhookVerifier (HMAC-SHA256 + subtle)
impl MacVerifier for StubHmac {
    fn verify_hmac(&self, ts: i64, n: &str, body: &[u8], sig: &str) -> bool {
        let expected = format!("hmac:{ts}:{}:{n}:{}:{body:?}", n.len(), body.len());
        sig == expected
    }
}

let mut g = WebhookGuard { verifier: StubHmac, window_secs: 300, seen_nonces: HashSet::new() };
let sig = format!("hmac:1000:5:evt_1:2:{:?}", b"{}");
assert_eq!(g.verify_webhook(1020, 1000, "evt_1", b"{}", &sig), Ok(()));
assert_eq!(g.verify_webhook(1025, 1000, "evt_1", b"{}", &sig), Err(WebhookReject::ReplayDetected));
assert_eq!(g.verify_webhook(1020, 1001, "evt_2", b"{}", &sig), Err(WebhookReject::InvalidMac));
assert_eq!(g.verify_webhook(1020, 1000, "evt_2", b"{1}", &sig), Err(WebhookReject::InvalidMac));
println!("WebhookGuard bound timestamp/body/nonce invariants verified");
// WebhookGuard bound timestamp/body/nonce invariants verified
```

### خطأ قريب (Near-Miss): فحص `Open Redirect` سطحي يتجاهل `%5c`

الاكتفاء بفحص السلسلة الخام عبر `!next.contains('\\')` يمرّر `%5c` الذي يفسّره المتصفح لاحقًا كشرطة مائلة فيحوّل `/%5cevil.com` إلى إعادة توجيه خارجية:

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

**لماذا يفشل؟** السلسلة `/%5cevil.com` لا تحتوي الحرف `\` قبل فك الترميز، فتجتاز الفحص السطحي؛ لكن فور فك الترميز تصبح `/\evil.com` ويحوّلها المتصفح وفق **WHATWG URL** إلى `//evil.com`.

---

## 4. تشريح أمن `GraphQL`: سقوف ما قبل التحليل وهجمات التضخيم والمقاطع

قبل الوصول إلى فحص التعقيد وتوسعة المقاطع، يواجه خادم `GraphQL` هجمات **ما قبل التنفيذ (`Pre-Execution DoS`)**: استعلام مسطّح بعمق `1` يضم `100,000` حقل، أو `50,000` قوس متداخل `((((...))))`، أو مئات العمليات والمقاطع في وثيقة واحدة. إذا لم يوقف الماسح المعجمي والمحلّل هذه الحمولات فورًا، يتضخم استهلاك الذاكرة والمعالج قبل أن يبدأ حساب التكلفة أصلًا.

انظر إلى شكل **وثيقة استعلام `GraphQL` حقيقية** مقابل ثلاث هجمات واقعية (استكشاف المخطط `__schema`، وتكديس الأسماء المستعارة `Alias Batching` لتخمين `OTP`، وتداخل الأقواس):

```graphql
# 1) استعلام شرعي (عمق 2، 0 أسماء مستعارة):
query { user(id: 7) { name } }

# 2) هجوم استكشاف المخطط (Introspection):
query { __schema { types { name } } }

# 3) هجوم تكديس الأسماء المستعارة (Alias Batching) لتجاوز حدّ معدل OTP:
mutation { a1: verifyOtp(c: "0001") a2: verifyOtp(c: "0002") a3: verifyOtp(c: "0003") }
```

يطبّق الحارس التالي خط الدفاع الأول في تمريرة واحدة بصفر تخصيصات كومة: يرفض النص المتجاوز لـ `max_query_bytes` قبل مسح بايت واحد، ثم يفرض `max_tokens` و`max_paren_depth` و`max_depth` و`max_aliases` وحجب `__schema`/`__type` أثناء المسح مباشرةً:

```rust
#[derive(Clone, Copy)]
struct PreLimits {
    max_bytes: usize, max_tokens: usize, max_paren: usize, max_depth: usize, max_aliases: usize,
}

fn scan_graphql_budget(doc: &str, lim: PreLimits) -> Result<(usize, usize), &'static str> {
    (doc.len() <= lim.max_bytes).then_some(()).ok_or("QueryTooLarge")?;
    if doc.contains("__schema") || doc.contains("__type") {
        return Err("IntrospectionDisabled");
    }
    let (mut depth, mut peak, mut aliases, mut parens, mut tokens) = (0usize, 0, 0, 0usize, 0);
    for b in doc.bytes() {
        if !b.is_ascii_whitespace() {
            tokens += 1;
            (tokens <= lim.max_tokens).then_some(()).ok_or("TokenLimitExceeded")?;
        }
        match b {
            b'(' => {
                parens += 1;
                (parens <= lim.max_paren).then_some(()).ok_or("ParenDepthExceeded")?;
            }
            b')' => parens = parens.checked_sub(1).ok_or("Malformed")?,
            b'{' => {
                depth += 1;
                peak = peak.max(depth);
            }
            b'}' => depth = depth.checked_sub(1).ok_or("Malformed")?,
            b':' if parens == 0 => aliases += 1,
            _ => {}
        }
    }
    (depth == 0 && parens == 0).then_some(()).ok_or("Malformed")?;
    (peak <= lim.max_depth).then_some(()).ok_or("DepthExceeded")?;
    (aliases <= lim.max_aliases).then_some((peak, aliases)).ok_or("AliasLimitExceeded")
}

let lim = PreLimits { max_bytes: 96, max_tokens: 64, max_paren: 3, max_depth: 3, max_aliases: 2 };
assert_eq!(scan_graphql_budget("query { user(id: 7) { name } }", lim), Ok((2, 0)));
assert_eq!(scan_graphql_budget("query { a((((1)))) }", lim), Err("ParenDepthExceeded"));
assert_eq!(scan_graphql_budget("query { __schema { types } }", lim), Err("IntrospectionDisabled"));
println!("GraphQL pre-budget document guard verified");
// GraphQL pre-budget document guard verified
```

تتجمع أخطر ثغرات **`GraphQL`** إذن في خمس طبقات دفاعية متتالية:

| هجوم `GraphQL` | حمولة الهجوم وآلية الاستغلال | الدفاع المعماري في Rust (`graphql-guard-primitives`) |
| --- | --- | --- |
| **تضخيم ما قبل التحليل (`Pre-Budget DoS`)** | نص ضخم أو `100,000` حقل مسطّح أو `50,000` قوس `(` أو عشرات العمليات/المقاطع | سقوف `max_query_bytes` و`max_tokens` و`max_paren_depth` في الماسح + `max_operations`/`max_fragments` والتكلفة الجارية في المحلّل |
| **`Introspection` وتلميحات الحقول** | استعلام `__schema` أو حقل محرّف يعيد `Did you mean "salary"?` | ضبط `IntrospectionPolicy` و`FieldSuggestionPolicy` عبر `sanitize_graphql_error` |
| **`Batching` و`Aliasing`** | مصفوفة من 500 عملية أو 500 اسم مستعار (`a1: verifyOtp(...)`) في طلب واحد | فرض `max_batch_size` + `max_aliases` + Rate Limiting على مستوى المحلّلات |
| **المقاطع الدائرية والماسية والترقيم** | دورة `A -> B -> A` أو قنبلة ماسية بـ $2^{21}-1$ عقدة أو `first: 10000` متداخل | تحليل طوبولوجيا خطي `O(V+E)` مرّة واحدة بمكدس صريح + سقف `max_fragment_expansions` + التكلفة الضربية |
| **غياب تفويض الحقل (`Field Authz`)** | تفويض `user(id: 5)` فقط ونسيان حماية `salary` أو `adminNotes` | تفويض صريح داخل **كل محلّل حقل** بمبدأ `Fail-Closed` |

لكشف الدورات والقنابل الماسية مرّة واحدة دون فيضان مكدس (`Stack Overflow`)، نستخدم مكدسًا صريحًا `Vec<Frame<'a>>` مع `vis` للدورات و`memo` للجمع المشبَع (`saturating_add`):

```rust
use std::collections::{HashMap, HashSet};

fn validate_fragment_graph<'a>(
    root: &'a str,
    graph: &HashMap<&'a str, Vec<&'a str>>,
    max_nodes: usize,
) -> Result<usize, &'static str> {
    enum Frame<'a> { Enter(&'a str), Exit(&'a str) }
    let (mut vis, mut memo) = (HashSet::new(), HashMap::<&'a str, usize>::new());
    let mut stack = vec![Frame::Enter(root)];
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

let cyclic = HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]);
assert!(validate_fragment_graph("A", &cyclic, 64).is_err());
println!("GraphQL iterative fragment-bomb guard verified");
// GraphQL iterative fragment-bomb guard verified
```

---

## 5. سياق الفاعل المختوم (`AuthIssuer::try_new`) ومنع تزوير الهوية ودور `Admin`

بعد صدّ تضخيم الاستعلامات، ننتقل إلى تفويض الهوية داخل محلّلات `GraphQL`. يكمن خطران شائعان هنا: السماح لشيفرة خارجية بتنفيذ سمة `SessionVerifier` وهمية، أو فتح باني مُصدِر يسمح لأي مستدعٍ بتزوير جلسة `Admin` برمز ثابت.

لإغلاق الخطرَين معًا، نختم `SessionVerifier` عبر `mod sealed`، ونُبقي جميع حقول `AuthIssuer` و`ActorContext<'a>` **خاصة**، ولا نصدر دور `Role::Admin` إلا عبر قدرة إقلاع خاصة (`AdminCap`) ومخزن جلسات داخلي، مع فشل مغلق لـ `CSPRNG` ومهلة الانتهاء (`now >= expires_at`).

وبذلك يضمن المترجم أن أي `ActorContext<'a>` يصل إلى محلّل حقل في `GraphQL` لم يُزوَّر خارجيًا ولم تتجاوز جلسته وقت الانتهاء:

```rust
mod authz {
    mod sealed { pub trait Sealed {} }
    type E = &'static str;
    #[derive(Clone, Copy)]
    pub enum Role { Member, Admin }
    pub trait SessionVerifier: sealed::Sealed {
        fn verify_at<'a>(&'a self, tok: &str, now: u64) -> Result<ActorContext<'a>, E>;
    }
    pub struct AdminCap(());
    pub struct AuthIssuer { sessions: Vec<(String, String, Role, u64)> }
    impl AuthIssuer {
        pub fn try_new(rng: Result<[u8; 16], E>) -> Result<(Self, AdminCap), E> {
            rng.map(|_| (Self { sessions: Vec::new() }, AdminCap(())))
        }
        pub fn add_member(&mut self, tok: &str, uid: &str, exp: u64) -> Result<(), E> {
            (!tok.is_empty() && exp > 0).then_some(()).ok_or("invalid session")?;
            self.sessions.push((tok.into(), uid.into(), Role::Member, exp));
            Ok(())
        }
        pub fn add_admin(&mut self, _: &AdminCap, t: &str, u: &str, exp: u64) {
            self.sessions.push((t.into(), u.into(), Role::Admin, exp));
        }
    }
    impl sealed::Sealed for AuthIssuer {}
    impl SessionVerifier for AuthIssuer {
        fn verify_at<'a>(&'a self, tok: &str, now: u64) -> Result<ActorContext<'a>, E> {
            let (_, id, role, exp) = self.sessions.iter().find(|s| s.0 == tok).ok_or("auth")?;
            (now < *exp).then_some(()).ok_or("expired")?;
            Ok(ActorContext { id: id.as_str(), role: *role })
        }
    }
    pub struct ActorContext<'a> { id: &'a str, role: Role }
    impl<'a> ActorContext<'a> {
        pub fn auth(t: &str, v: &'a impl SessionVerifier, n: u64) -> Result<Self, E> {
            v.verify_at(t, n)
        }
        pub const fn is_admin(&self) -> bool { matches!(self.role, Role::Admin) }
        pub fn owns(&self, owner: &str) -> bool { self.id == owner }
    }
}
let (mut iss, cap) = authz::AuthIssuer::try_new(Ok([0x42; 16])).unwrap();
iss.add_member("t-a", "alice", 1060).unwrap();
iss.add_admin(&cap, "t-r", "root", 1060);
let a = authz::ActorContext::auth("t-a", &iss, 1059).unwrap();
assert!(!a.is_admin() && a.owns("alice") && authz::ActorContext::auth("t-a", &iss, 1060).is_err());
```

### خطأ قريب (Near-Miss): محاولة تزوير `ActorContext` أو `AdminCap` من خارج الوحدة

بسبب الحقول الخاصة وسمة `mod sealed`، يمنع المترجم أي شيفرة خارجية من صكّ هوية `Admin` مباشرةً دون المرور عبر `AuthIssuer`:

```rust
mod authz {
    #[derive(Clone, Copy)]
    pub enum Role { Admin }
    pub struct ActorContext<'a> { id: &'a str, role: Role }
}

// ❌ محاولة تزوير هوية مشرف مباشرةً تتوقف وقت الترجمة!
let _forged = authz::ActorContext { id: "root", role: authz::Role::Admin };
// E0451: field `id` of struct `ActorContext` is private
```

**لماذا يفشل؟** إغلاق الحقول داخل `mod authz` وختم `SessionVerifier` عبر `mod sealed` يعني أن أي دالة تستقبل `ActorContext<'a>` تضمن وقت الترجمة أن الهوية والرتبة صُدِقتا فعلًا من `AuthIssuer` قبل انتهاء صلاحية الجلسة؛ وفي حزم الإنتاج تُوحَّد هذه البنية عبر `ttl_store::SessionVerifier` و`ttl_store::AuthIssuer` فوق `BlindedSessionRegistry` مع البناء الآمن `AuthIssuer::try_new()`.

---

## 6. تفويض كل محلّل حقل (`Fail-Closed`) والتكلفة الضربية للترقيم

تغلق بوابة التفويض الحقلي الوصول افتراضيًا عند أي حقل غير مسجّل، وتكبح التكلفة الضربية قنبلة الترقيم المتداخل (`users(first: 10000) { posts(first: 10000) }`) عبر `saturating_mul`:

```rust
#[derive(Clone, Copy)]
enum FieldRule { Public, OwnerOrAdmin, AdminOnly }

fn authorize_field(
    rule: Option<FieldRule>,
    is_admin: bool,
    is_owner: bool,
) -> Result<(), &'static str> {
    match rule {
        Some(FieldRule::Public) => Ok(()),
        Some(FieldRule::OwnerOrAdmin) if is_admin || is_owner => Ok(()),
        Some(FieldRule::AdminOnly) if is_admin => Ok(()),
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

assert!(authorize_field(Some(FieldRule::Public), false, false).is_ok());
assert!(authorize_field(Some(FieldRule::OwnerOrAdmin), false, true).is_ok());
assert!(authorize_field(Some(FieldRule::AdminOnly), true, false).is_ok());
assert!(authorize_field(None, true, true).is_err());
assert!(graphql_multiplicative_cost(&[20, 10], 10_000).is_ok());
assert!(graphql_multiplicative_cost(&[10_000, 10_000], 10_000).is_err());
println!("GraphQL per-field authz & multiplicative cost verified");
// GraphQL per-field authz & multiplicative cost verified
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي فحص `!next.contains('\\')` وحده ضد `Open Redirect`؟** لأن معيار WHATWG URL يحوّل `\` إلى `/` في المتصفح، فإذا مرّ `/%5cevil.com` أو `/%255cevil.com` عبر طبقة تفك الترميز لاحقًا يتحوّل إلى `/\evil.com` ثم `//evil.com`. فك الترميز التكراري الصارم قبل القرار يُغلق هذا التفاوت بين الطبقات.
- **لماذا لا يكفي حدّ العمق (`max_depth`) وحده ضد تضخيم `GraphQL`؟** لأن قنبلة المقاطع الماسية (`Acyclic Fragment Bomb`) أو ترقيمًا بعمق 2 فقط (`10_000 * 10_000`) يمرّان تحت حد العمق بسهولة بينما يُنتجان ملايين العقد؛ لذا يجب الجمع بين `max_expanded_nodes` (بمكدس صريح لمنع `Stack Overflow`) والتكلفة الضربية وتفويض كل محلّل حقل.

## خطأ شائع

> **الخطأ:** استخدام دالة تجزئة غير تشفيرية (مثل `FNV-1a`) أو توقيع `nonce` فقط دون `timestamp` و`raw_body` في `Webhooks`، أو تجاهل `is_ascii_hexdigit()` عند فك `%XX`، أو الاكتفاء بتفويض استعلام `GraphQL` الجذري دون تفويض كل حقل حساس.
> **التصحيح:** احسب `HMAC-SHA256` عبر `WebhookVerifier` على البايتات الخام المؤطّرة مسبوقة الطول (مع `timestamp` و`nonce` و`raw_body`) ومقارنة ثابتة الزمن (`subtle`)، وافحص `is_ascii_hexdigit()` قبل `from_str_radix`، وطبّق `Fail-Closed` على كل محلّل حقل في `GraphQL`.

## توقّع النتيجة

أي من روابط `next` التالية يقبله حارس `safe_relative_redirect` المحصَّن ضد `%5c` و`%+a` والترميز المزدوج، وأيها يرفضه؟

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
    s.starts_with('/') && !s.starts_with("//")
        && !s.chars().any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
        && !s.chars().nth(1).is_some_and(bad_second)
}

fn safe_relative_redirect(next: &str) -> Option<&str> {
    is_safe_layer(next).then_some(())?;
    let mut cur = next.to_string();
    for _ in 0..4 {
        let (decoded, ch) = decode_once(&cur)?;
        if !ch {
            return Some(next);
        }
        is_safe_layer(&decoded).then_some(())?;
        cur = decoded;
    }
    (!decode_once(&cur)?.1).then_some(next)
}

assert!(safe_relative_redirect("/%+a").is_none());
assert!(safe_relative_redirect("/%25%25%255cevil.com").is_none());
for c in ["/dashboard", "/search?q=rust%20sec", "//evil.com", "/%5cevil.com", "/%c2%85/evil.com"] {
    println!("{c:?} => {:?}", safe_relative_redirect(c));
}
```

<details><summary>تحقق من توقعك</summary>

يقبل `Some("/dashboard")` و `Some("/search?q=rust%20sec")` فقط ويرفض البقية (`None`) بما فيها `/%+a` (بفضل `is_ascii_hexdigit()`). السبب: وفق **WHATWG URL Standard** تحوّل المتصفحات `\` إلى `/`، وبإعادة الفحص بعد كل جولة `decode_once` يُرفض `/%5cevil.com` وحرف التحكم `U+0085` (`/%c2%85/evil.com`).
</details>

## تحدي

اكتب دالة `check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), &'static str>` ترفض أي استعلام يتجاوز حد العمق أو حد الأسماء المستعارة، واختبرها على حالة صالحة وحالتَي تجاوز.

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

assert!(check_graphql_limits(6, 5, 8, 10).is_ok());
assert!(check_graphql_limits(12, 5, 8, 10).is_err());
assert!(check_graphql_limits(3, 50, 8, 10).is_err());
println!("GraphQL depth & alias limits verified");
// GraphQL depth & alias limits verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (`WebhookVerifier` و`redirect.rs` وهندسة حارس `GraphQL`)

### أ) تحصين `Webhooks` وإعادة التوجيه (`WebhookVerifier` و`validate_safe_redirect`)

- **مدقّق الويب هوك الإنتاجي (`WebhookVerifier`):** في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) يُحفظ السر داخل `MinLenSecret<32>` مع `ZeroizeOnDrop` وحجب `Debug`، ويُحسب التوقيع عبر `compute_hs256_mac_framed` ومقارنة `subtle::ConstantTimeEq`، وتُخزَّن القيم العشوائية في `BoundedTtlStore` مع `KeyBlinder`/`BlindedKey` بمهلة صلاحية أطول من نافذة الطابع الزمني (`> 300s`).
- **حصر رفض `@` في السلطة فقط (`validate_safe_redirect`):** في [`examples/level-06-web-security/src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs) نُطبّق فك الترميز التكراري حتى 4 طبقات مع حصر رفض `@` (الخام والمفكوكة من `%40`) في **مكوّن السلطة (`authority`)** وحده قبل `/` و`?` و`#`، فتُرفض محاولات مثل `https://user@host/` و`https://user%40host/` بينما تبقى المسارات الشرعية مثل `/@alice` و`/reset?email=a@b.com` مقبولة.

### ب) هندسة حارس `GraphQL` الصفري التخصيص (`examples/graphql-guard-primitives/src/document/`)

تُوزَّع مسؤوليات الحارس على خمس وحدات مركَّزة تحت [`src/document/`](../examples/graphql-guard-primitives/src/document/) مع الحفاظ الكامل على `#![forbid(unsafe_code)]` واختبارات `rl-alloc-counter` التي تثبت صفر تخصيصات كومة للمسار الساخن ومسارات الرفض:

1. **خط الدفاع الأول في الماسح (`lexer.rs`):** يرفض `query.len() > policy.max_query_bytes` قبل مسح أول بايت (`QueryTooLarge`)، ويوقف استعلامات الحقول المسطّحة والأقواس المتداخلة داخل `scan_and_tokenize` فور تجاوز `max_tokens` (`TokenLimitExceeded`) أو `max_paren_depth` (`ParenDepthExceeded`) قبل أي انسكاب على الكومة.
2. **الساحات المسطّحة على المكدس (`arena.rs`):** تستبدل `DocumentArena` كل `Vec` داخل العقدة بـ `CopyHybridVec` متجاور لحدود التكلفة المتغيّرة (`var_cost_terms`) وانتشارات المقاطع (`spreads`)، بينما يحتفظ كل `SelectionSummary` (من نوع `Copy`) بشريحتين مضغوطتين فقط `ArenaSlice { start: u32, len: u32 }`. وبسبب ترتيب التحليل البعدي على مكدس صريح، يتم دمج الأبناء في موضعهم داخل الساحة بزمن `O(1)` وبصفر تخصيصات كومة.
3. **الإنهاء المبكّر أثناء التحليل (`parser.rs`):** يرفض `parse_document` فورًا عند تجاوز `max_operations` (`OperationLimitExceeded`) أو `max_fragments` (`FragmentLimitExceeded`)، ويراكم التكلفة الساكنة الجارية للعمليات ليقطع الاستعلام المتضخم مبكّرًا بـ `CostExceeded` قبل إتمام تحليل بقية المستند.
4. **طوبولوجيا خطية `O(V + E)` مرّة واحدة (`eval.rs`):** تفصل `analyze_fragment_topology` التحقق الهيكلي (الدورات، الانتشارات المفقودة، قنابل المقاطع الماسية، العمق، الأسماء المستعارة، والتكلفة الساكنة) وتُجريه **مرّة واحدة للوثيقة كاملة**؛ أما العمليات التي تحوي قيمًا افتراضية مختلفة للمتغيرات فتقيّم المقاطع المعتمدة على المتغيرات فقط (`has_var_cost`) عبر ذاكرة مؤقتة موسومة بجيل العملية (`op_gen: u32`) دون إعادة تصفير `frag_states` بين العمليات.
5. **خرائط مستعارة وأخطاء `Copy` (`mod.rs` و`policy.rs`):** تقبل `validate_graphql_document_with_variables<K, S>` مفاتيح `K: Borrow<str> + Eq + Hash`، وتُعيد `GraphQlGuardError` من نوع `Copy` مع `InlineLabel` الموحّد من `stack-buf-primitives` (`#![no_std]` بسعة 48 بايتًا وبتر `UTF-8` آمن)، كما تحجب `sanitize_graphql_error` تلميحات `Did you mean ...` وحقول `__*` عدا `__typename`.

أما مصدّر الجلسات المختوم في `authz.rs` (ونظيره في `level-06-web-security`) فيفوّض مباشرة إلى `ttl_store::AuthIssuer` و`ttl_store::SessionVerifier` (خلف ميزة `keyed`) فوق `BlindedSessionRegistry` عبر `try_new()` دون تكرار شيفرة التسجيل والتحقق والتصفير.

---

- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط ضد `Host Header Injection`، وفكّ الترميز التكراري مع `is_ascii_hexdigit()` لصدّ `/%5cevil.com` و `/%+a` في `Open Redirect`.
- وقّع الـ **`Webhooks`** بـ `HMAC-SHA256` (`WebhookVerifier`) على البايتات الخام المؤطّرة بالطول مع ربط `timestamp` و`nonce` و`raw_body` ومقارنة ثابتة الزمن.
- حصّن **`GraphQL`** بخمسة سقوف ما قبل التحليل (`max_query_bytes`/`max_tokens`/`max_paren_depth`/`max_operations`/`max_fragments`)، وساحات `CopyHybridVec` مسطّحة، وتقييم طوبولوجيا مقاطع خطي `O(V + E)` مرّة واحدة، وخرائط متغيرات مستعارة (`Borrow<str>`) مع تفويض كل محلّل حقل.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
