# 6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل والكاش، تفتح هجمات التوجيه وتطبيع الروابط (`Host Header Injection`، `Open Redirect` عبر `/%5cevil.com`، `HPP`/`SSPP`، و`CSPT`)، والتحقق المختل من `Webhooks`، وتضخيم استعلامات `GraphQL` (المقاطع الدائرية والماسية وغياب تفويض الحقول) مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** نبدأ بتشريح هجمات التوجيه وتحقّق `Webhooks`، ثم نمهّد أربع بدائيات صياغة في Rust (`'a` و`::<T>` و`mod sealed` و`impl Trait`) بأمثلة مصغّرة قبل استخدامها، بعدها نبني حارس `Webhooks` المجرّد المربوط بـ `WebhookVerifier` (`HMAC-SHA256`) وخطأ `/%5cevil.com` القريب، ونختم بحارس مقاطع `GraphQL` التكراري وتفويض الحقول والتكلفة الضربية.

> **حدود الملكية والمرجع الهجومي الموحّد:** هذا الدرس (**6.5ج**) هو المرجع الهجومي الوحيد لدفاعات إعادة تشغيل الـ Webhooks وقنابل مقاطع `GraphQL` وتفويض الحقول المغلق؛ أما الأساسيات المعمارية فتعيش في [الدرس 5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) و[الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md).

- **حزمة تحصين `GraphQL` المشتركة:** يرتكز التحقق التكراري وتفويض الحقول في المستويين 5 و6 على [`fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) (`validate_fragment_graph`) و[`tree.rs`](../examples/graphql-guard-primitives/src/tree.rs) (`validate_selection_tree`) و[`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs) (`FieldAuthzPolicy` و`ActorContext`).
- **مدقّق Webhooks الإنتاجي والمختبر:** يوفّر [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) المدقّق `WebhookVerifier` (بسر `MinLenSecret<32>` و`ZeroizeOnDrop` وتوقيع `compute_hs256_mac_framed` ومخزن `BoundedTtlStore` مع `KeyBlinder`/`BlindedKey`)، مع تمارين `validate_safe_redirect` و`check_graphql_budget` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).
- **تحقق سلطات التوجيه:** يعتمد [`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs) على `AuthorityHost` و`HttpsUrl` و`ValidatedAuthority` في [`authority-primitives`](../examples/authority-primitives/) لفرض قائمة السماح للمضيف والمنفذ دون تخصيص كومة.

## تشريح هجمات التوجيه وتلوّث المعاملات وتوقيع الـ `Webhooks`

### أ. تسميم `Host` وإعادة التوجيه المفتوحة واجتياز المسار في العميل

- **`Host Header Injection`:** إذا بنى الخادم رابط إعادة تعيين كلمة المرور من `req.host()` أو `X-Forwarded-Host`، يرسل المهاجم `Host: evil.com` فيصل للضحية بريد رسمي يوجّهه نحو `evil.com`. **الدفاع:** بناء جميع الروابط المطلقة من ثابت إعدادات الخادم **`CANONICAL_BASE_URL`** فقط.
- **`Open Redirect` وتجاوز `/%5cevil.com` وقائمة المنافذ:**
  - وفق **WHATWG URL Standard**، تُطبّع المتصفحات `\` إلى `/` داخل مخططات الويب، فيُفسَّر `/\evil.com` كـ `//evil.com` (رابط نسبي للبروتوكول يتّجه إلى `https://evil.com`).
  - فحص `!next.contains('\\')` وحده يُكسر بـ `/%5cevil.com` أو `/%255cevil.com` أو `/%c2%85/evil.com`؛ **الدفاع للروابط النسبية:** فكّ الترميز التكراري المحدود (حتى 4 جولات مع رفض أي `%` مشوّه) ورفض أي طبقة تحوي `\` أو `//` أو `is_control()`/`is_whitespace()`. **وللروابط المطلقة:** قائمة بيضاء لـ `https` والمضيف والمنفذ (`port == 443` افتراضيًا).
- **اجتياز المسار في العميل (`CSPT`):** دمج `fetch("/api/users/" + id + "/profile")` دون ترميز يتيح `id = "../admin/revoke?x="`؛ **الدفاع:** `encodeURIComponent(id)` في العميل + تحقق صارم (`UUID`/`u64`) في Rust.

### ب. تلوّث المعاملات (`HPP`/`SSPP`) وأمن الـ `Webhooks`

- **`HPP` و`SSPP`:** يرسل مهاجم `HPP` معاملًا مكررًا (`?id=1&id=2`) لخداع الـ WAF (يُغلق برفض التكرار كما في الدرس 6.5ب)، بينما يحقن مهاجم `SSPP` القيمة `alice%26role=admin%23` داخل رابط داخلي مبني بـ `format!`. **الدفاع:** استخدم `reqwest::RequestBuilder::query(...)` أو `url::form_urlencoded` دائمًا.
- **أمن الـ `Webhooks`:** فك تسلسل JSON ثم إعادة تسلسله قبل حساب `HMAC` يفتح ثغرات تفاوت محلّلات؛ **المعيار الصحيح:** احسب **`HMAC-SHA256`** على **البايتات الخام (`axum::body::Bytes`)** مع تأطير مسبوق بالطول لـ `timestamp` و`nonce` و`raw_body`، وتحقق من حداثة الطابع الزمني (`now_unix.abs_diff(ts) <= 300`)، وسجّل `nonce` في مخزن بـ `TTL > 300s`، وقارن التوقيع بزمن ثابت عبر `subtle::ConstantTimeEq`.

---

## تمهيد صياغة Rust الأمنية قبل التنفيذ (`'a`، `::<T>`، `mod sealed`، و`impl Trait`)

قبل أن نكتب حارس الـ `Webhooks` وحارس `GraphQL`، نضبط أربع أدوات صياغة في Rust ستظهر مباشرةً في الدفاعات التالية حتى تكون كل سمة وعمر نوع واضحةً تمامًا قبل رؤيتها في الكود:

1. **الأعمار (`'a` — Lifetimes):** عندما يحفظ هيكلٌ مرجعًا مستعارًا بدل نسخ النص، نكتب `<'a>` لنُخبر المترجم أن الهيكل لا يجوز أن يعيش أطول من البيانات التي يشير إليها:

```rust
struct TokenView<'a>(&'a str);
let raw = String::from("tok-alice");
let view = TokenView(&raw);
assert_eq!(view.0, "tok-alice");
```

2. **عامل Turbofish (`::<T>`):** عندما تعيد دالةٌ نوعًا عامًا لا يظهر في معاملاتها (مثل `.parse()` أو `HashSet::new()`), نمرّر النوع صراحةً بين `::<` و`>` ليحسمه المترجم بلا لبس:

```rust
let order_id = "4021".trim().parse::<u64>().unwrap();
assert_eq!(order_id, 4021);
```

3. **السمات المختومة (`mod sealed`):** لإغلاق سمة أمنية بحيث لا تستطيع أي شيفرة خارج وحدتنا تنفيذ مدقّق مزيَّف يعيد `Ok(())` دائمًا، نُعرّف سمةً خاصةً داخل `mod sealed` ونجعلها شرطًا للسمة العامة:

```rust
mod gate {
    mod sealed { pub trait Sealed {} }
    pub trait Verifier: sealed::Sealed { fn ok(&self) -> bool; }
    pub struct StrictVerifier;
    impl sealed::Sealed for StrictVerifier {}
    impl Verifier for StrictVerifier { fn ok(&self) -> bool { true } }
}
assert!(gate::Verifier::ok(&gate::StrictVerifier));
```

4. **`impl Trait` في موضع المعامل (`APIT`) وموضع الإرجاع (`RPIT`):** كتابة `v: &impl Verifier` (APIT) تقبل أي نوع ينفّذ السمة بتوجيه ساكن بلا تخصيص كومة، وكتابة `-> impl Verifier` (RPIT) تُخفي النوع الملموس خلف عقد السمة فقط:

```rust
trait Rule { fn allow(&self, n: u64) -> bool; }
struct NonZero;
impl Rule for NonZero { fn allow(&self, n: u64) -> bool { n > 0 } }
fn default_rule() -> impl Rule { NonZero }                 // RPIT
fn check(n: u64, r: &impl Rule) -> bool { r.allow(n) }     // APIT
assert!(check(7, &default_rule()));
```

---

## مثال عملي: تحصين الـ `Webhooks` ومنع إعادة التوجيه المفتوحة

### 1. تأطير حمولة `Webhook` مسبوقًا بالطول والتحقق عبر واجهة `MacVerifier`

تجنّبًا لكتابة أي دالة تجزئة غير تشفيرية (مثل `FNV-1a` غير الصالحة للأمن)، نفصل هنا **تأطير الرسالة المسبوق بالطول** (`frame_webhook_payload`) و**بوابة الحداثة ومنع الإعادة** (`WebhookGuard`) عن محرك التشفير خلف سمة `MacVerifier`.

في الإنتاج يُفوَّض التحقق التشفيري بالكامل إلى **`WebhookVerifier`** (`HMAC-SHA256` + `subtle::ConstantTimeEq` + حجب `Debug` وتصفير `Drop` و **`ZeroizeOnDrop`** للسر ومخزن الـ nonces المعمّى ومفتاح التعمية) في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs):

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
assert_ne!(a, b); // التأطير المسبوق بالطول يمنع تصادم الحدود بين nonce و raw_body!
println!("Length-prefixed webhook framing verified");
// Length-prefixed webhook framing verified
```

الآن نركّب `WebhookGuard` الذي يفحص أولًا عدم فراغ `nonce` وحداثة الطابع الزمني عبر `abs_diff` (بلا فيضان حتى مع `i64::MIN`)، ثم يفوّض التحقق التشفيري لـ `impl MacVerifier` (حيث يستدعي الإنتاج `WebhookVerifier` في `examples/level-06-web-security/src/protocol/webhook.rs`) قبل تسجيل `nonce` لمنع الإعادة:

```rust
use std::collections::HashSet;

#[derive(Debug, PartialEq, Eq)]
enum WebhookReject { EmptyNonce, StaleTimestamp, InvalidMac, ReplayDetected }
trait MacVerifier {
    fn verify_hmac(&self, ts: i64, nonce: &str, body: &[u8], sig: &str) -> bool;
}
struct WebhookGuard<M> { verifier: M, window_secs: u64, seen_nonces: HashSet<String> }

impl<M: MacVerifier> WebhookGuard<M> {
    fn verify_webhook(&mut self, now_unix: i64, timestamp: i64, nonce: &str, raw_body: &[u8], sig: &str) -> Result<(), WebhookReject> {
        if nonce.is_empty() { return Err(WebhookReject::EmptyNonce); }
        if now_unix.abs_diff(timestamp) > self.window_secs {
            return Err(WebhookReject::StaleTimestamp);
        }
        if !self.verifier.verify_hmac(timestamp, nonce, raw_body, sig) {
            return Err(WebhookReject::InvalidMac);
        }
        if !self.seen_nonces.insert(nonce.to_string()) { return Err(WebhookReject::ReplayDetected); }
        Ok(())
    }
}

struct StubHmac; // في الإنتاج: WebhookVerifier (HMAC-SHA256 + subtle)
impl MacVerifier for StubHmac {
    fn verify_hmac(&self, _t: i64, n: &str, _b: &[u8], s: &str) -> bool {
        s == format!("hmac:{n}")
    }
}
let mut g = WebhookGuard { verifier: StubHmac, window_secs: 300, seen_nonces: HashSet::new() };
assert_eq!(g.verify_webhook(1020, 1000, "evt_1", b"{}", "hmac:evt_1"), Ok(()));
assert_eq!(g.verify_webhook(1025, 1000, "evt_1", b"{}", "hmac:evt_1"), Err(WebhookReject::ReplayDetected));
println!("WebhookGuard replay & timestamp invariants verified");
// WebhookGuard replay & timestamp invariants verified
```

### خطأ قريب (Near-Miss): فحص `Open Redirect` سطحي يتجاهل `%5c` (الشرطة المائلة العكسية المشفّرة)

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

**لماذا يفشل؟** السلسلة `/%5cevil.com` لا تحتوي الحرف `\` حرفيًا قبل فك الترميز، فتجتاز الفحص السطحي؛ لكن فور فك الترميز تصبح `/\evil.com` ويحوّلها المتصفح وفق **WHATWG URL** إلى `//evil.com`.

وفي المدقّق الإنتاجي **`validate_safe_redirect`** ([`protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs)) نُطبّق فك الترميز التكراري حتى 4 طبقات مع حصر رفض علامة `@` (الخام والمفكوكة من `%40`) في **مكوّن السلطة (authority)** وحده قبل `/` و`?` و`#`، فتُرفض محاولات حقن بيانات المستخدم مثل `https://user@host/` و`https://user%40host/` بينما تبقى المسارات والاستعلامات الشرعية مثل `/@alice` و`/reset?email=a@b.com` مقبولة.

---

## تشريح أمن `GraphQL` الهجومي (المقاطع الدائرية والماسية وتفويض كل محلّل)

| هجوم `GraphQL` | حمولة الهجوم وآلية الاستغلال | الدفاع المعماري في Rust (`async-graphql` + حارس AST) |
| --- | --- | --- |
| **`Introspection` وتلميحات الحقول** | استعلام `__schema` أو حقل محرّف (`salry`) يُرجع `Did you mean "salary"?` لإعادة بناء المخطط | ضبط **`IntrospectionPolicy`** لحجب أي حقل يبدأ بـ `__` عدا `__typename`، وضبط **`FieldSuggestionPolicy`** لحجب `Did you mean ...` عبر `sanitize_graphql_error` |
| **`Batching` و`Aliasing`** | مصفوفة من 500 عملية أو 500 اسم مستعار (`a1: verifyOtp(...)`) في طلب HTTP واحد لتخمين `OTP` | فرض `max_batch_size` + `max_aliases` + تطبيق Rate Limiting على مستوى **المحلّلات (`Resolvers`)** |
| **المقاطع الدائرية والماسية والترقيم الضربي** | مقاطع دائرية `A -> B -> A`، أو **قنبلة مقاطع ماسية** تتضاعف إلى $2^{21}-1$ عقدة، أو `users(first: 10000) { posts(first: 10000) }` | فرض سقف العقد الموسَّعة (`max_expanded_nodes`) بمكدس صريح و`memo` بزمن $O(V+E)$ + **التكلفة الضربية** |
| **غياب تفويض الحقل (`Field-Level Authz`)** | تفويض `user(id: 5)` فقط ونسيان حماية حقل `salary` أو `adminNotes` داخل نفس النوع `User` | تفويض صريح داخل **كل محلّل حقل (`Per-Resolver Guard`)** بمبدأ `Fail-Closed` |

راجع التنفيذ الكامل لسياسات `IntrospectionPolicy` و`FieldSuggestionPolicy` ودالة `sanitize_graphql_error` في [`src/protocol/graphql.rs`](../examples/level-06-web-security/src/protocol/graphql.rs).

### 1. كشف المقاطع الدائرية والماسية بمكدس صريح على الكومة ($O(1)$ Stack)

نستخدم مكدسًا صريحًا `Vec<Frame<'a>>` على الكومة مع `visiting` لكشف الدورات و`memo` للجمع المشبَع (`saturating_add`)، فتتوقف الدورات والقنابل الماسية وسلاسل الآلاف دون فيضان مكدس (`Stack Overflow`):

```rust
use std::collections::{HashMap, HashSet};

fn validate_fragment_graph<'a>(root: &'a str, graph: &HashMap<&'a str, Vec<&'a str>>, max_nodes: usize) -> Result<usize, &'static str> {
    enum Frame<'a> { Enter(&'a str), Exit(&'a str) }
    let (mut vis, mut memo, mut stack) = (HashSet::new(), HashMap::<&'a str, usize>::new(), vec![Frame::Enter(root)]);
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(n) if memo.contains_key(n) => {}
            Frame::Enter(n) => {
                if !vis.insert(n) { return Err("GraphQL cyclic fragment"); }
                stack.push(Frame::Exit(n));
                for &c in graph.get(n).into_iter().flatten().rev() { if !memo.contains_key(c) { stack.push(Frame::Enter(c)); } }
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

### 2. سياق الفاعل المختوم (`mod sealed` + `AuthIssuer::try_new`) بمهلة صلاحية (`TTL`)

يمنع الختم عبر `mod sealed` أي حزمة خارجية من تزوير أعلام مثل `is_admin: bool` أو انتحال معرّف مالك داخل محلّلات `GraphQL`.

غير أن الختم وحده لا يكفي إذا أُنشئ مُصدِر الجلسات بحقول عامة مكشوفة أو تجاهلت المصادقة عمر الجلسة؛ لأن غياب تهيئة قابلة للفشل (`AuthIssuer::try_new()`) يخفي أخطاء مولّد العشوائية (`CSPRNG`)، وتجاهل وقت الانتهاء يُبقي الرمز المسروق صالحًا إلى الأبد.

لذلك نحصر بناء المُصدِر في الباني القابل للفشل `AuthIssuer::try_new` (الذي يرفض القيم غير الصالحة بفشل مغلق بدل الهلع)، ونمرّر الطابع الزمني `now_unix` صراحةً إلى `verify_actor_at` و`ActorContext::authenticate_at` بحيث تُرفض أي جلسة بلغت لحظة انتهائها (`now_unix >= expires_at_unix`) فورًا وبصفر تخصيصات كومة:

```rust
mod authz {
    mod sealed { pub trait Sealed {} }
    #[derive(Clone, Copy)]
    pub enum Role { Member, Admin }
    pub trait SessionVerifier: sealed::Sealed {
        fn verify_actor_at<'a>(&'a self, tok: &str, now_unix: u64) -> Result<ActorContext<'a>, &'static str>;
    }
    pub struct AuthIssuer { expires_at_unix: u64 }
    impl AuthIssuer {
        pub fn try_new(expires_at_unix: u64) -> Result<Self, &'static str> {
            if expires_at_unix == 0 { return Err("invalid session expiry"); }
            Ok(Self { expires_at_unix })
        }
    }
    impl sealed::Sealed for AuthIssuer {}
    impl SessionVerifier for AuthIssuer {
        fn verify_actor_at<'a>(&'a self, tok: &str, now_unix: u64) -> Result<ActorContext<'a>, &'static str> {
            if now_unix >= self.expires_at_unix { return Err("unauthenticated"); }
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
        pub fn authenticate_at(tok: &str, v: &'a impl SessionVerifier, now_unix: u64) -> Result<Self, &'static str> {
            v.verify_actor_at(tok, now_unix)
        }
        pub const fn is_admin(&self) -> bool { matches!(self.role, Role::Admin) }
        pub fn owns(&self, owner: &str) -> bool { self.id == owner }
    }
}

let issuer = authz::AuthIssuer::try_new(1_060).unwrap();
let alice = authz::ActorContext::authenticate_at("tok-alice", &issuer, 1_059).unwrap();
let admin = authz::ActorContext::authenticate_at("tok-admin", &issuer, 1_059).unwrap();
assert!(!alice.is_admin() && alice.owns("alice") && admin.is_admin());
assert!(authz::ActorContext::authenticate_at("tok-alice", &issuer, 1_060).is_err());
assert!(authz::ActorContext::authenticate_at("forged", &issuer, 1_059).is_err());
println!("Sealed ActorContext verifier with TTL verified");
// Sealed ActorContext verifier with TTL verified
```

### 3. تفويض كل محلّل حقل (`Fail-Closed`) والتكلفة الضربية للترقيم

تستقبل بوابة التفويض الحقلي `FieldRule` وتغلق الوصول افتراضيًا عند أي حقل غير مسجّل:

```rust
#[derive(Clone, Copy)]
enum FieldRule { Public, OwnerOrAdmin, AdminOnly }

fn authorize_field(rule: Option<FieldRule>, is_admin: bool, is_owner: bool) -> Result<(), &'static str> {
    match rule {
        Some(FieldRule::Public) => Ok(()),
        Some(FieldRule::OwnerOrAdmin) if is_admin || is_owner => Ok(()),
        Some(FieldRule::AdminOnly) if is_admin => Ok(()),
        _ => Err("GraphQL field authorization denied (fail-closed)"),
    }
}

assert!(authorize_field(Some(FieldRule::Public), false, false).is_ok());
assert!(authorize_field(Some(FieldRule::OwnerOrAdmin), false, true).is_ok());
assert!(authorize_field(Some(FieldRule::AdminOnly), false, true).is_err());
assert!(authorize_field(None, true, true).is_err()); // فشل مغلق لأي حقل غير مسجّل
println!("GraphQL per-field Fail-Closed authz verified");
// GraphQL per-field Fail-Closed authz verified
```

ولكبح قنبلة الترقيم المتداخل (`users(first: 10000) { posts(first: 10000) }`)، نحسب التكلفة الضربية بالضرب المشبَع (`saturating_mul`) ونرفض الاستعلام فور تجاوز الميزانية:

```rust
fn graphql_multiplicative_cost(list_limits: &[u64], max_cost: u64) -> Result<u64, &'static str> {
    let (mut total, mut mult) = (0u64, 1u64);
    for &limit in list_limits {
        mult = mult.saturating_mul(limit.max(1));
        total = total.saturating_add(mult);
        if total > max_cost { return Err("GraphQL multiplicative pagination cost exceeded"); }
    }
    Ok(total)
}

assert!(graphql_multiplicative_cost(&[20, 10], 10_000).is_ok());
assert!(graphql_multiplicative_cost(&[10_000, 10_000], 10_000).is_err());
println!("GraphQL multiplicative cost guard verified");
// GraphQL multiplicative cost guard verified
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي فحص `!next.contains('\\')` وحده ضد `Open Redirect`؟** لأن معيار WHATWG URL يحوّل `\` إلى `/` في المتصفح، فإذا مرّ `/%5cevil.com` أو `/%255cevil.com` عبر طبقة تفك الترميز لاحقًا يتحوّل إلى `/\evil.com` ثم `//evil.com`. فك الترميز التكراري الصارم قبل القرار يُغلق هذا التفاوت بين الطبقات.
- **لماذا لا يكفي حدّ العمق (`max_depth`) وحده ضد تضخيم `GraphQL`؟** لأن قنبلة المقاطع الماسية (`Acyclic Fragment Bomb`) أو ترقيمًا بعمق 2 فقط (`10_000 * 10_000`) يمرّان تحت حد العمق بسهولة بينما يُنتجان ملايين العقد؛ لذا يجب الجمع بين `max_expanded_nodes` (بمكدس صريح لمنع `Stack Overflow`) والتكلفة الضربية وتفويض كل محلّل حقل.

## خطأ شائع

> **الخطأ:** استخدام دالة تجزئة غير تشفيرية (مثل `FNV-1a`) لتوقيع `Webhooks`، أو فك تسلسل JSON ثم إعادة تسلسله قبل حساب `HMAC`، أو الاكتفاء بتفويض استعلام `GraphQL` الجذري دون تفويض كل حقل حساس.
> **التصحيح:** احسب `HMAC-SHA256` عبر `WebhookVerifier` على البايتات الخام (`axum::body::Bytes`) مع تأطير الطول والطابع الزمني و`Nonce` ومقارنة ثابتة الزمن (`subtle`)، وطبّق `Fail-Closed` على كل محلّل حقل في `GraphQL`.

## توقّع النتيجة

أي من روابط `next` التالية يقبله حارس `safe_relative_redirect` المحصَّن ضد تجاوزات WHATWG (`/%5cevil.com` والترميز المزدوج) وأيها يرفضه؟

```rust
fn decode_once(input: &str) -> Option<(String, bool)> {
    let (b, mut out, mut ch, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(input.get(i + 1..i + 3)?, 16).ok()?);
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
    s.starts_with('/') && !s.starts_with("//")
        && !s.chars().any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
        && !s.chars().nth(1).is_some_and(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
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

for c in ["/dashboard", "/search?q=rust%20sec", "//evil.com", "/%5cevil.com", "/%25%25%255cevil.com", "/%c2%85/evil.com"] {
    println!("{c:?} => {:?}", safe_relative_redirect(c));
}
```

<details><summary>تحقق من توقعك</summary>

يقبل **`Some("/dashboard")`** و **`Some("/search?q=rust%20sec")`** فقط ويرفض البقية (`None`). السبب: وفق **WHATWG URL Standard** تحوّل المتصفحات `\` إلى `/`، وبإعادة الفحص **بعد كل جولة `decode_once`** (بما فيها الجولة الرابعة) يُرفض `/%5cevil.com` و`/%25%25%255cevil.com` (الذي يفكّ إلى `/\evil.com` في الجولة الرابعة!)، كما يُرفض `/%c2%85/evil.com` (حرف التحكم `U+0085`) عبر `char::is_control()` و`char::is_whitespace()`.
</details>

## تحدي

اكتب دالة `check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), &'static str>` ترفض أي استعلام يتجاوز حد العمق أو حد الأسماء المستعارة، واختبرها على حالة صالحة وحالتَي تجاوز.

<details><summary>الحل المقترح</summary>

```rust
fn check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), &'static str> {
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

- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط ضد `Host Header Injection`، وفكّ الترميز التكراري لصدّ **`/%5cevil.com`** في `Open Redirect`، ورمّز معاملات `SSPP`/`CSPT` عبر مرمّز مهيكل.
- وقّع الـ **`Webhooks`** بـ `HMAC-SHA256` (`WebhookVerifier`) على الجسم الخام المسبوق بالطول مع نافذة طابع زمني (`abs_diff`) ومخزن `Nonce` ومقارنة ثابتة الزمن.
- حصّن **`GraphQL`** بكشف المقاطع الدائرية والماسية بمكدس صريح والتكلفة الضربية وسياق فاعل مختوم (`mod sealed`) وتفويض كل محلّل حقل.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
