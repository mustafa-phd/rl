# 6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل والكاش، تفتح هجمات التوجيه وتطبيع الروابط (`Host Header Injection`، `Open Redirect` عبر `/%5cevil.com`، `HPP`/`SSPP`، و`CSPT`)، والتحقق المختل من `Webhooks`، وتضخيم استعلامات `GraphQL` مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** خادم `Axum` يحرس إعادة التوجيه ← حقن `Host` و`Open Redirect` (`/%5cevil.com`) ← `CSPT` و`HPP`/`SSPP` ← تمهيد `mod sealed` و`impl Trait` ← مثال عملي: تأطير `Webhooks` ومنع الإعادة وحراس `GraphQL` (المقاطع الدائرية والماسية وتفويض الحقول والتكلفة الضربية) ← ملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والمرجع الهجومي الموحّد:** هذا الدرس (**6.5ج**) هو المرجع الهجومي الوحيد لدفاعات إعادة تشغيل الـ Webhooks وقنابل مقاطع `GraphQL` وتفويض الحقول المغلق؛ أما الأساسيات المعمارية فتعيش في [الدرس 5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) و[الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md).

- **حزمة تحصين `GraphQL` المشتركة:** يرتكز التحقق التكراري وتفويض الحقول في المستويين 5 و6 على [`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) (`validate_fragment_graph`) و[`tree.rs`](../examples/graphql-guard-primitives/src/tree.rs) (`validate_selection_tree`) و[`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs) (`FieldAuthzPolicy` و`ActorContext`).
- **مدقّق Webhooks الإنتاجي والمختبر:** يوفّر [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) المدقّق `WebhookVerifier`، مع تمارين `validate_safe_redirect` و`check_graphql_budget` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).
- **تحقق سلطات التوجيه:** يعتمد [`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs) على `AuthorityHost` و`HttpsUrl` و`ValidatedAuthority` في [`authority-primitives`](../examples/authority-primitives/).

## خادمك الأول المحمي ضد `Open Redirect` في `Axum`

قبل تفصيل ثغرات التوجيه و`Webhooks` و`GraphQL`، لنبنِ خادم **`Axum`** مصغّرًا يقرأ مسار العودة من ترويسة `X-Next-Path`، ويرفض أي مسار لا يبدأ بـ `/` أو يحمل `//` أو `\` أو `%5c` (دون حساسية لحالة الأحرف) بـ `400 Bad Request` قبل إصدار التوجيه:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

async fn safe_next(h: HeaderMap) -> Result<String, StatusCode> {
    let next = h.get("x-next-path").and_then(|v| v.to_str().ok()).unwrap_or("");
    let low = next.to_ascii_lowercase();
    let ok = next.starts_with('/') && !next.starts_with("//")
        && !low.contains('\\') && !low.contains("%5c") && !low.contains("%2f");
    if ok { Ok(format!("redirecting to {next}")) } else { Err(StatusCode::BAD_REQUEST) }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/login-next", get(safe_next));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```bash
# 1) مسار داخلي آمن:
curl -i -H "X-Next-Path: /dashboard" http://127.0.0.1:3000/login-next
# HTTP/1.1 200 OK
# redirecting to /dashboard

# 2) محاولة إعادة توجيه مفتوحة عبر شرطة مائلة مشفّرة (WHATWG bypass):
curl -i -H "X-Next-Path: /%5cevil.com" http://127.0.0.1:3000/login-next
# HTTP/1.1 400 Bad Request
```

انظر كيف أوقف الحارس `/%5cevil.com` قبل إصدار التوجيه؛ لكن ماذا عن الترميز المزدوج (`/%255cevil.com`) وبقية هجمات التوجيه والخطافات؟ لنشرح كل فئة على حدة.

---

## 1. حقن ترويسة `Host` وإعادة التوجيه المفتوحة (`Open Redirect`)

- **حقن `Host` (`Host Header Injection`):** إذا بنى الخادم رابط إعادة تعيين كلمة المرور من `req.host()` أو `X-Forwarded-Host`، يرسل المهاجم `Host: evil.com` فيصل للضحية بريد رسمي يوجّهه إلى موقع المهاجم. **الدفاع:** بناء جميع الروابط المطلقة من ثابت إعدادات الخادم **`CANONICAL_BASE_URL`** فقط.
- **إعادة التوجيه المفتوحة (`Open Redirect` وتجاوز `/%5cevil.com`):** وفق **WHATWG URL Standard**، تطبّع المتصفحات `\` إلى `/` فينقلب `/\evil.com` إلى `//evil.com`. لذلك ينكسر فحص `!next.contains('\\')` أمام `/%5cevil.com` و`/%255cevil.com` و`/%c2%85/evil.com`؛ والدفاع هو فكّ الترميز التكراري المحدود (حتى 4 جولات مع رفض `%` المشوّه) وفحص كل طبقة، وقائمة بيضاء لـ `https` والمضيف والمنفذ (`443`) للروابط المطلقة.

---

## 2. اجتياز المسار في العميل (`CSPT`) وتلوّث المعاملات (`HPP`/`SSPP`)

- **اجتياز المسار في العميل (`CSPT` — Client-Side Path Traversal):** دمج `fetch("/api/users/" + id + "/profile")` دون ترميز يتيح `id = "../admin/revoke?x="`؛ **الدفاع:** `encodeURIComponent(id)` في العميل + تحقق صارم (`UUID`/`u64`) في Rust.
- **تلوّث المعاملات (`HPP` و`SSPP`):** يرسل مهاجم `HPP` معاملًا مكررًا (`?id=1&id=2`) لخداع الـ WAF (يُغلق برفض التكرار كما في الدرس 6.5ب)، بينما يحقن مهاجم `SSPP` (تلوّث المعاملات من جانب الخادم) القيمة `alice%26role=admin%23` داخل رابط داخلي مبني بـ `format!`. **الدفاع:** استخدم `reqwest::RequestBuilder::query(...)` أو `url::form_urlencoded` دائمًا.

---

## 3. تمهيد صياغة Rust الأمنية: `mod sealed` و`impl Trait`

تعلّمنا الأعمار `'a` وعامل Turbofish `::<T>` في الدرس 6.5. قبل بناء حراس `Webhooks` و`GraphQL`، نضبط أداتَين إضافيتين ستظهران في الكود التالي:

- **السمات المختومة (`mod sealed`):** لإغلاق سمة أمنية بحيث لا تستطيع أي شيفرة خارج وحدتنا تنفيذ مدقّق مزيَّف يعيد `Ok(())` دائمًا، نُعرّف سمةً خاصةً داخل `mod sealed` ونجعلها شرطًا للسمة العامة.
- **`impl Trait` في موضع المعامل (`APIT`) والإرجاع (`RPIT`):** كتابة `v: &impl Rule` تقبل أي نوع ينفّذ السمة بتوجيه ساكن بلا تخصيص كومة، وكتابة `-> impl Rule` تُخفي النوع الملموس خلف عقد السمة.

يوضح المقتطف التالي الآليتين معًا:

```rust
mod gate {
    mod sealed { pub trait Sealed {} }
    pub trait Rule: sealed::Sealed { fn allow(&self, n: u64) -> bool; }
    pub struct NonZero;
    impl sealed::Sealed for NonZero {}
    impl Rule for NonZero { fn allow(&self, n: u64) -> bool { n > 0 } }
    pub fn default_rule() -> impl Rule { NonZero }
}

fn check(n: u64, r: &impl gate::Rule) -> bool { r.allow(n) }
assert!(check(7, &gate::default_rule()));
assert!(!check(0, &gate::default_rule()));
println!("Sealed trait & impl Trait verified");
// Sealed trait & impl Trait verified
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

## 4. تشريح أمن `GraphQL` وكشف المقاطع الدائرية والماسية

تتجمع أخطر ثغرات **`GraphQL`** في أربعة متجهات رئيسية:

| هجوم `GraphQL` | حمولة الهجوم وآلية الاستغلال | الدفاع المعماري في Rust (`async-graphql` + حارس AST) |
| --- | --- | --- |
| **`Introspection` وتلميحات الحقول** | استعلام `__schema` أو حقل محرّف يعيد `Did you mean "salary"?` | ضبط `IntrospectionPolicy` و`FieldSuggestionPolicy` عبر `sanitize_graphql_error` |
| **`Batching` و`Aliasing`** | مصفوفة من 500 عملية أو 500 اسم مستعار (`a1: verifyOtp(...)`) في طلب واحد | فرض `max_batch_size` + `max_aliases` + Rate Limiting على مستوى المحلّلات |
| **المقاطع الدائرية والماسية والترقيم** | دورة `A -> B -> A` أو قنبلة ماسية بـ $2^{21}-1$ عقدة أو `first: 10000` متداخل | سقف `max_expanded_nodes` بمكدس صريح و`memo` بزمن $O(V+E)$ + التكلفة الضربية |
| **غياب تفويض الحقل (`Field Authz`)** | تفويض `user(id: 5)` فقط ونسيان حماية `salary` أو `adminNotes` | تفويض صريح داخل **كل محلّل حقل** بمبدأ `Fail-Closed` |

لكشف الدورات والقنابل الماسية دون فيضان مكدس (`Stack Overflow`)، نستخدم مكدسًا صريحًا `Vec<Frame<'a>>` على الكومة مع `vis` للدورات و`memo` للجمع المشبَع (`saturating_add`):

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

let cyclic = HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]);
assert!(validate_fragment_graph("A", &cyclic, 64).is_err());
println!("GraphQL iterative fragment-bomb guard verified");
// GraphQL iterative fragment-bomb guard verified
```

---

## 5. سياق الفاعل المختوم (`AuthIssuer::try_new`) مع فشل مغلق لـ `CSPRNG` و`TTL`

بعد صدّ تضخيم الاستعلامات، ننتقل إلى تفويض الهوية داخل محلّلات `GraphQL`. يمنع الختم عبر `mod sealed` أي حزمة خارجية من تزوير أعلام `is_admin: bool` أو حقن مدقّق وهمي.

ولأن تهيئة مُصدِر الجلسات تعتمد على مولّد عشوائية تشفيري (`CSPRNG`)، يقبل الباني القابل للفشل **`AuthIssuer::try_new`** نتيجة البذرة (`Result<[u8; 16], &'static str>`) ويُعيد خطأً بفشل مغلق إذا تعذّر الـ `CSPRNG` أو كانت مهلة الانتهاء صفرية.

كما يفرض المدقّق رفض أي جلسة بلغت `now_unix >= expires_at_unix` قبل إصدار `ActorContext<'a>`:

```rust
mod authz {
    mod sealed { pub trait Sealed {} }
    #[derive(Clone, Copy)]
    pub enum Role { Member, Admin }
    pub trait SessionVerifier: sealed::Sealed {
        fn verify_at<'a>(&'a self, tok: &str, now: u64) -> Result<ActorContext<'a>, &'static str>;
    }
    pub struct AuthIssuer { expires_at: u64, key_id: u8 }
    impl AuthIssuer {
        pub fn try_new(
            expires_at: u64, csprng: Result<[u8; 16], &'static str>,
        ) -> Result<Self, &'static str> {
            let seed = csprng?; // فشل مغلق عند تعذّر مولّد العشوائية (CSPRNG)
            if expires_at == 0 { return Err("invalid session expiry"); }
            Ok(Self { expires_at, key_id: seed[0] })
        }
        pub const fn key_id(&self) -> u8 { self.key_id }
    }
    impl sealed::Sealed for AuthIssuer {}
    impl SessionVerifier for AuthIssuer {
        fn verify_at<'a>(&'a self, tok: &str, now: u64) -> Result<ActorContext<'a>, &'static str> {
            if now >= self.expires_at { return Err("unauthenticated"); }
            match tok {
                "tok-alice" => Ok(ActorContext { id: "alice", role: Role::Member }),
                "tok-admin" => Ok(ActorContext { id: "root", role: Role::Admin }),
                _ => Err("unauthenticated"),
            }
        }
    }
    #[derive(Clone, Copy)]
    pub struct ActorContext<'a> { id: &'a str, role: Role }
    impl<'a> ActorContext<'a> {
        pub fn auth_at(tok: &str, v: &'a impl SessionVerifier, now: u64)
            -> Result<Self, &'static str> { v.verify_at(tok, now) }
        pub const fn is_admin(&self) -> bool { matches!(self.role, Role::Admin) }
        pub fn owns(&self, owner: &str) -> bool { self.id == owner }
    }
}

assert!(authz::AuthIssuer::try_new(1_060, Err("csprng unavailable")).is_err());
assert!(authz::AuthIssuer::try_new(0, Ok([0x42; 16])).is_err());
let issuer = authz::AuthIssuer::try_new(1_060, Ok([0x42; 16])).unwrap();
let alice = authz::ActorContext::auth_at("tok-alice", &issuer, 1_059).unwrap();
assert!(!alice.is_admin() && alice.owns("alice") && issuer.key_id() == 0x42);
assert!(authz::ActorContext::auth_at("tok-alice", &issuer, 1_060).is_err());
```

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
        if total > max_cost { return Err("GraphQL multiplicative pagination cost exceeded"); }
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
            if !pair.bytes().all(|c| c.is_ascii_hexdigit()) { return None; }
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
    if !is_safe_layer(next) { return None; }
    let mut cur = next.to_string();
    for _ in 0..4 {
        let (decoded, ch) = decode_once(&cur)?;
        if !ch { return Some(next); }
        if !is_safe_layer(&decoded) { return None; }
        cur = decoded;
    }
    (!decode_once(&cur)?.1).then_some(next)
}

assert!(safe_relative_redirect("/%+a").is_none());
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
    if depth > max_depth { return Err("GraphQL query depth exceeded"); }
    if aliases > max_aliases { return Err("GraphQL alias batching limit exceeded"); }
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

## ملحق: التحصين المتقدّم للإنتاج (`WebhookVerifier` و`redirect.rs` وسياسات `GraphQL`)

- **مدقّق الويب هوك الإنتاجي (`WebhookVerifier`):** في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) يُحفظ السر داخل `MinLenSecret<32>` مع `ZeroizeOnDrop` وحجب `Debug`، ويُحسب التوقيع عبر `compute_hs256_mac_framed` ومقارنة `subtle::ConstantTimeEq`، وتُخزَّن القيم العشوائية في `BoundedTtlStore` مع `KeyBlinder`/`BlindedKey` بمهلة صلاحية أطول من نافذة الطابع الزمني (`> 300s`).
- **حصر رفض `@` في السلطة فقط (`validate_safe_redirect`):** في [`examples/level-06-web-security/src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs) نُطبّق فك الترميز التكراري حتى 4 طبقات مع حصر رفض `@` (الخام والمفكوكة من `%40`) في **مكوّن السلطة (`authority`)** وحده قبل `/` و`?` و`#`، فتُرفض محاولات مثل `https://user@host/` و`https://user%40host/` بينما تبقى المسارات الشرعية مثل `/@alice` و`/reset?email=a@b.com` مقبولة.
- **حجب الاستكشاف وتلميحات الحقول في `GraphQL`:** راجع `IntrospectionPolicy` و`FieldSuggestionPolicy` ودالة `sanitize_graphql_error` في [`src/protocol/graphql.rs`](../examples/level-06-web-security/src/protocol/graphql.rs) لتعطيل تلميحات `Did you mean ...` في الإنتاج.
  - **قاعدة حقول النظام:** احجب أي حقل يبدأ بـ `__` عدا `__typename` عند إيقاف استكشاف المخطط في الإنتاج.

---

- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط ضد `Host Header Injection`، وفكّ الترميز التكراري مع `is_ascii_hexdigit()` لصدّ `/%5cevil.com` و `/%+a` في `Open Redirect`.
- وقّع الـ **`Webhooks`** بـ `HMAC-SHA256` (`WebhookVerifier`) على البايتات الخام المؤطّرة بالطول مع ربط `timestamp` و`nonce` و`raw_body` ومقارنة ثابتة الزمن.
- حصّن **`GraphQL`** بكشف المقاطع الدائرية والماسية بمكدس صريح والتكلفة الضربية وسياق فاعل مختوم (`AuthIssuer::try_new` بفشل مغلق لـ `CSPRNG`) وتفويض كل محلّل حقل.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
