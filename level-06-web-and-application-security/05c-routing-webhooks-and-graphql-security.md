# 6.5ج هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)

حتى مع حصانة طبقة النقل والكاش، تفتح هجمات التوجيه وتطبيع الروابط (`Host Header Injection`، `Open Redirect` عبر `/%5cevil.com`، `HPP`/`SSPP`، و`CSPT`)، والتحقق المختل من `Webhooks`، وتضخيم استعلامات `GraphQL` (المقاطع الدائرية والماسية وغياب تفويض الحقول) مسارات استغلال مباشرة دون لمس الذاكرة.

**خريطة الدرس:** نبدأ بتشريح هجمات التوجيه وتحقّق `Webhooks` (توقيع الجسم الخام + الطابع الزمني + `Nonce`)، ثم خطأ قريب لـ `/%5cevil.com`، ثم سطح هجوم `GraphQL` بجزأين متدرجين (حارس المقاطع التكراري بلا عودية، ثم تفويض الحقول والتكلفة الضربية).

> **المرجع التأسيسي والمختبر:** يغطي [الدرس 5.1ج](../level-05-web-and-databases/01c-graphql-in-rust-and-security.md) بناء `async-graphql` و`DataLoader`؛ ويفوّض كلّ من `level-05-web-db` و`level-06-web-security` حراسة `GraphQL` إلى [`graphql-guard-primitives`](../examples/graphql-guard-primitives/).

- **الاستغلال الهجومي والمختبر:** يبني الدرس عليها بمدقّق `WebhookVerifier` في [`src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs) (سر `MinLenSecret<32>` بـ `ZeroizeOnDrop` وتوقيع `compute_hs256_mac_framed` ومخزن `KeyBlinder`/`BlindedKey` بجانب `KeyedTtlStore`) مع تمارين `validate_safe_redirect` و`check_graphql_budget` في [`protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs).
- **تحقق سلطات التوجيه:** يعتمد [`src/protocol/redirect.rs`](../examples/level-06-web-security/src/protocol/redirect.rs) على `AuthorityHost` و`HttpsUrl` و`ValidatedAuthority` في [`authority-primitives`](../examples/authority-primitives/) لفرض قائمة السماح للمضيف والمنفذ دون تخصيص كومة.

## تشريح هجمات التوجيه وتلوّث المعاملات وتوقيع الـ `Webhooks`

### أ. تسميم `Host` وإعادة التوجيه المفتوحة واجتياز المسار في العميل

- **`Host Header Injection` (تسميم رابط إعادة تعيين كلمة المرور):** إذا بنى الخادم رابط الاستعادة من `req.host()` أو `X-Forwarded-Host`، يرسل المهاجم `Host: evil.com` فيصل للضحية بريد رسمي يوجّهه نحو `evil.com`! **الدفاع:** بناء جميع الروابط المطلقة من ثابت إعدادات الخادم **`CANONICAL_BASE_URL`** فقط.
- **`Open Redirect` وتجاوز الشرطة المائلة العكسية المشفّرة (`/%5cevil.com`) وقائمة المنافذ (`Port Allowlist`):**
  - وفق **معيار WHATWG URL Standard**، تُطبّع المتصفحات الشرطة المائلة العكسية `\` إلى `/` داخل مخططات الويب الخاصة (`http`, `https`, `ws`, `wss`). لذلك يُفسَّر `/\evil.com` مباشرةً كـ `//evil.com` (رابط نسبي للبروتوكول يتّجه إلى `https://evil.com`)!
  - **أين يفشل الفحص السطحي `!next.contains('\\')`؟** إذا أرسل المهاجم **`/%5cevil.com`** أو **`/%5Cevil.com`** أو **`/%2f%2fevil.com`** أو الترميز المزدوج **`/%255cevil.com`**، ثم فكّ وكيل عكسي أو إطار عمل الترميز قبل إصدار ترويسة `Location`، ينقلب الرابط إلى `/\evil.com` ثم `//evil.com`!
  - **الدفاع للروابط النسبية:** فكّ الترميز النسبي `%XX` بشكل تكراري محدود (حتى 4 جولات مع رفض أي `%` مشوّه) ورفض أي طبقة تحوي `\` أو تبدأ بـ `//` أو تحوي أحرف تحكم أو مسافات Unicode (`char::is_control()` / `char::is_whitespace()`, مثل `/%c2%85/evil.com`) أو مسافة مباشرةً بعد `/`.
  - **الدفاع للروابط المطلقة:** افرض قائمة بيضاء للمخطط (`https` فقط) والمضيف **والمنفذ أيضًا (`port == 443` افتراضيًا)** حتى لا يُعاد التوجيه إلى خدمة جانبية غير مقصودة على نفس المضيف (مثل `:8443` أو `:8080`).
- **اجتياز المسار من جانب العميل (`Client-Side Path Traversal — CSPT`):** عندما تبني واجهة JS طلبًا مصادَقًا بدمج معامل رابط دون ترميز (`fetch("/api/users/" + id + "/profile")`)، يمرّر المهاجم `id = "../admin/revoke?x="` فيطبّع المتصفح `..` ويرسل طلبًا مصادَقًا إلى `/api/admin/revoke` بنفس الأصل! **الدفاع:** ترميز كل معامل بـ `encodeURIComponent(id)` في العميل + التحقق الصارم من صيغة المعرّف (`UUID`/`u64`) في خادم Rust.

### ب. تلوّث المعاملات (`HPP`/`SSPP`) وأمن الـ `Webhooks`

- **تلوّث معاملات `HTTP` (`HPP`) وتلوّث المعاملات من جانب الخادم (`SSPP`):**
  - **`HPP`:** إرسال `?id=1&id=2` فيفحص WAF القيمة الأولى (`1`) بينما يقرأ الخادم الخلفي القيمة الثانية (`2`) أو يدمجهما؛ الحل في Rust هو رفض تكرار المفاتيح الحساسة (كما في `canonicalize_query` في [الدرس 6.5ب](05b-cache-poisoning-and-race-conditions.md)).
  - **`SSPP`:** عندما يدمج الخادم مدخل المستخدم نصيًا داخل طلب HTTP داخلي (`http://internal/users?name={user}&role=user`)، يرسل المهاجم `alice%26role=admin%23` فيقرأ الخادم الداخلي `role=admin` ويقطع بقية الاستعلام! **الدفاع:** ابنِ الاستعلامات الداخلية دائمًا عبر مرمِّز مهيكل (`reqwest::RequestBuilder::query(&[("name", user)])` أو `url::form_urlencoded`)، لا `format!` أبدًا.
- **أمن الـ `Webhooks` (توقيع `HMAC` على الجسم الخام + نافذة الطابع الزمني + منع إعادة التشغيل `Nonce`):**
  - **خطأ قاتل:** فك تسلسل JSON ثم إعادة تسلسله قبل حساب `HMAC` (تغيير المسافات أو ترتيب المفاتيح يكسر التوقيع أو يفتح ثغرات تفاوت محلّلات!).
  - **المعيار الصحيح:** احسب `HMAC-SHA256` على **البايتات الخام للطلب (`axum::body::Bytes`)** مع ربط الطابع الزمني و`nonce` مسبوقًا بطوله داخل مدخل `MAC` الموقع (لمنع إعادة تشغيل التوقيع بـ `nonce` مزوَّر)، تحقّق من **حداثة الطابع الزمني** (`|now - ts| <= 300s`)، خزّن **`event_id`/`nonce`** في مخزن بـ `TTL > 300s`، وقارن التوقيع بزمن ثابت (`subtle::ConstantTimeEq`).

قبل التحقق من التوقيع التشفيري، يرفض الخادم الطوابع الزمنية القديمة بعملية `abs_diff` لا تفيض حتى مع `i64::MIN`:

```rust
fn is_fresh_timestamp(now_unix: i64, ts: i64, window_secs: u64) -> bool {
    now_unix.abs_diff(ts) <= window_secs
}

assert!(is_fresh_timestamp(1_760_000_020, 1_760_000_000, 300));
assert!(!is_fresh_timestamp(1_760_000_000, i64::MIN, 300)); // بلا فيضان طرح
```

## مثال عملي: تحصين الـ `Webhooks` (`WebhookGuard`) ومنع إعادة التوجيه المفتوحة

```rust
use std::collections::HashSet;

#[derive(Debug, PartialEq, Eq)]
enum WebhookReject { EmptyNonce, StaleTimestamp, InvalidMac, ReplayDetected }

struct WebhookGuard<'a> { secret: &'a [u8], window_secs: u64, seen_nonces: HashSet<String> }

// تحذير: دالة `FNV-1a` هنا تعليمية فقط بصفر تبعيات خارجية — في الإنتاج استخدم
// `WebhookVerifier` (`HMAC-SHA256` + `subtle` + `zeroize`) في `examples/level-06-web-security/src/protocol/webhook.rs`.
fn framed_mac(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> [u8; 8] {
    let ts_bytes = timestamp.to_be_bytes();
    let nonce_len = (nonce.len() as u64).to_be_bytes();
    let body_len = (raw_body.len() as u64).to_be_bytes();
    let mut acc: u64 = 0xcbf29ce484222325;
    for part in [secret, &ts_bytes, &nonce_len, nonce.as_bytes(), &body_len, raw_body] {
        for &b in part { acc = (acc ^ u64::from(b)).wrapping_mul(0x100000001b3); }
    }
    acc.to_be_bytes()
}

// مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
// لأن `black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا ضد تحسينات LLVM.
fn ct_eq_tag(expected: &[u8; 8], provided: &[u8]) -> bool {
    let diff = expected.iter().zip(provided.iter())
        .fold(0u8, |d, (&a, &b)| d | std::hint::black_box(a ^ b));
    expected.len() == provided.len() && std::hint::black_box(diff) == 0
}

impl<'a> WebhookGuard<'a> {
    fn new(secret: &'a [u8], window_secs: u64) -> Self {
        Self { secret, window_secs, seen_nonces: HashSet::new() }
    }

    fn verify_webhook(
        &mut self, now_unix: i64, timestamp: i64, nonce: &str, raw_body: &[u8], provided_tag: &[u8],
    ) -> Result<(), WebhookReject> {
        if nonce.is_empty() { return Err(WebhookReject::EmptyNonce); }
        // `abs_diff` يتفادى فيضان الطرح عند طوابع زمنية خبيثة مثل `i64::MIN`
        if now_unix.abs_diff(timestamp) > self.window_secs { return Err(WebhookReject::StaleTimestamp); }
        let expected = framed_mac(self.secret, timestamp, nonce, raw_body);
        if !ct_eq_tag(&expected, provided_tag) { return Err(WebhookReject::InvalidMac); }
        if !self.seen_nonces.insert(nonce.to_string()) { return Err(WebhookReject::ReplayDetected); }
        Ok(())
    }
}

fn main() {
    let (secret, body, ts) = (b"whsec_prod_key", br#"{"event":"invoice.paid","amount":500}"#, 1_760_000_000i64);
    let tag = framed_mac(secret, ts, "evt_1", body);
    let mut guard = WebhookGuard::new(secret, 300);
    let empty_tag = framed_mac(secret, ts, "", body);
    assert_eq!(guard.verify_webhook(ts + 20, ts, "", body, &empty_tag), Err(WebhookReject::EmptyNonce));
    assert_eq!(guard.verify_webhook(ts + 20, ts, "evt_1", body, &tag), Ok(()));
    assert_eq!(guard.verify_webhook(ts + 25, ts, "evt_1", body, &tag), Err(WebhookReject::ReplayDetected));
    assert_eq!(guard.verify_webhook(ts + 26, ts, "evt_forged", body, &tag), Err(WebhookReject::InvalidMac));
    assert_eq!(guard.verify_webhook(ts + 400, ts, "evt_2", body, &tag), Err(WebhookReject::StaleTimestamp));
    let extreme_ts = ts.wrapping_sub(i64::MIN);
    let extreme_tag = framed_mac(secret, extreme_ts, "evt_3", body);
    assert_eq!(guard.verify_webhook(ts, extreme_ts, "evt_3", body, &extreme_tag), Err(WebhookReject::StaleTimestamp));
    println!("WebhookGuard threat-model replay & constant-time MAC hardening verified");
    // WebhookGuard threat-model replay & constant-time MAC hardening verified
}
```

### خطأ قريب (Near-Miss): فحص `Open Redirect` سطحي يتجاهل `%5c` (الشرطة المائلة العكسية المشفّرة)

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

**لماذا يفشل؟** السلسلة `/%5cevil.com` لا تحتوي الحرف `\` حرفيًا قبل فك الترميز، فتجتاز الفحص السطحي؛ لكن فور فك الترميز تصبح `/\evil.com` ويحوّلها المتصفح وفق **WHATWG URL** إلى `//evil.com`!

---

## تشريح أمن `GraphQL` الهجومي (التضخيم، المقاطع الدائرية والماسية، وتفويض كل محلّل)

| هجوم `GraphQL` | حمولة الهجوم وآلية الاستغلال | الدفاع المعماري في Rust (`async-graphql` + حارس AST) |
| --- | --- | --- |
| **`Introspection` وتلميحات الحقول (`Field Suggestions`)** | استعلام `__schema` أو أي حقل محجوز يبدأ بـ `__` يكشف المخطط؛ وحتى بعد تعطيله، إرسال حقل محرّف (`salry`) يُرجع `Did you mean "salary"?` فيُعيد بناء المخطط! | حجب أي حقل يبدأ بـ `__` عدا `__typename` (في حارسَي الشجرة والمستند) وحجب تلميحات `Did you mean ...` بصفر تخصيص عبر `sanitize_graphql_error` |
| **`Batching` و`Aliasing` (تجاوز Rate Limit)** | مصفوفة JSON من 500 عملية أو 500 اسم مستعار (`a1: verifyOtp(...) a2: verifyOtp(...)`) في طلب HTTP واحد لتخمين `OTP` | فرض `max_batch_size` صارم + `max_aliases` + تطبيق Rate Limiting على مستوى **المحلّلات (`Resolvers`)** لا طلبات HTTP |
| **التداخل العميق والمقاطع الدائرية والماسية ومضاعفات الترقيم** | مقاطع دائرية `fragment A on User { ...B }`، أو **قنبلة مقاطع ماسية لا دائرية (`Acyclic Fragment Bomb`)** تتضاعف إلى $2^{21}-1$ عقدة، أو قنبلة ترقيم بعمق 3 (`users(first: 10000) { posts(first: 10000) { id } }`) | فرض حدود العمق والتكلفة و**سقف العقد الموسَّعة (`max_expanded_nodes`)** بتخزين مؤقت (`memoization`) بزمن خطي $O(V+E)$ مع كشف الدورات + **حساب التكلفة الضربية (`parent_multiplier * list_arg`)** في `validate_graphql_document` |
| **غياب التفويض على مستوى الحقل (`Field-Level Authz`)** | السماح للمستخدم بقراءة `user(id: 5) { name }` فينسى المطور حماية حقل `salary` أو `adminNotes` داخل نفس النوع `User` | تفويض صريح داخل **كل محلّل حقل (`Per-Resolver Guard`)** بمبدأ `Fail-Closed` (لا يكفي تفويض الاستعلام الجذري فقط!) |

### الجزء 1: كشف المقاطع الدائرية والماسية بمكدس صريح على الكومة ($O(1)$ Stack)

نستخدم مكدسًا صريحًا `Vec<Frame>` بإطارات `Enter`/`Exit` وتخزينًا مؤقتًا `memo` حتى نصدّ الدورات وقنابل المقاطع الماسية وسلاسل 20,000 عقدة دون فيضان مكدس (`Stack Overflow`):

```rust
use std::collections::{HashMap, HashSet};

fn validate_fragment_graph<'a>(
    root: &'a str,
    graph: &HashMap<&'a str, Vec<&'a str>>,
    max_expanded_nodes: usize,
) -> Result<usize, &'static str> {
    enum Frame<'a> { Enter(&'a str), Exit(&'a str) }
    let (mut visiting, mut memo) = (HashSet::<&'a str>::new(), HashMap::<&'a str, usize>::new());
    let mut stack = vec![Frame::Enter(root)];

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(node) => {
                if memo.contains_key(node) { continue; }
                if !visiting.insert(node) { return Err("GraphQL cyclic fragment detected"); }
                stack.push(Frame::Exit(node));
                if let Some(children) = graph.get(node) {
                    for &child in children.iter().rev() {
                        if !memo.contains_key(child) { stack.push(Frame::Enter(child)); }
                    }
                }
            }
            Frame::Exit(node) => {
                visiting.remove(node);
                let mut expanded = 1usize;
                if let Some(children) = graph.get(node) {
                    for &child in children {
                        if let Some(&child_count) = memo.get(child) {
                            expanded = expanded.saturating_add(child_count);
                            if expanded > max_expanded_nodes {
                                return Err("GraphQL acyclic fragment bomb exceeded max_expanded_nodes");
                            }
                        }
                    }
                }
                if expanded > max_expanded_nodes {
                    return Err("GraphQL acyclic fragment bomb exceeded max_expanded_nodes");
                }
                memo.insert(node, expanded);
            }
        }
    }
    Ok(*memo.get(root).unwrap_or(&0))
}

fn main() {
    let cyclic = HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]);
    assert!(validate_fragment_graph("A", &cyclic, 64).is_err());

    let small_diamond = HashMap::from([
        ("Root", vec!["L", "R"]), ("L", vec!["Leaf"]), ("R", vec!["Leaf"]), ("Leaf", vec![]),
    ]);
    assert_eq!(validate_fragment_graph("Root", &small_diamond, 64), Ok(5));

    let diamond_bomb = HashMap::from([
        ("F0", vec!["F1", "F1"]), ("F1", vec!["F2", "F2"]), ("F2", vec!["F3", "F3"]),
        ("F3", vec!["F4", "F4"]), ("F4", vec!["F5", "F5"]), ("F5", vec!["F6", "F6"]),
        ("F6", vec!["F7", "F7"]), ("F7", vec!["F8", "F8"]), ("F8", vec!["F9", "F9"]),
        ("F9", vec!["F10", "F10"]), ("F10", vec!["F11", "F11"]), ("F11", vec![]),
    ]);
    assert!(validate_fragment_graph("F0", &diamond_bomb, 128).is_err());

    // سلسلة خطية عميقة (20,000 مقطع) داخل خيط بمكدس 512 KiB لإثبات انعدام الاستدعاء العودي
    std::thread::Builder::new().stack_size(512 * 1024).spawn(|| {
        const CHAIN_LEN: usize = 20_000;
        let names: Vec<String> = (0..CHAIN_LEN).map(|i| format!("C{i}")).collect();
        let mut deep_chain: HashMap<&str, Vec<&str>> = HashMap::with_capacity(CHAIN_LEN);
        for i in 0..CHAIN_LEN {
            let next = if i + 1 < CHAIN_LEN { vec![names[i + 1].as_str()] } else { vec![] };
            deep_chain.insert(names[i].as_str(), next);
        }
        assert_eq!(validate_fragment_graph("C0", &deep_chain, CHAIN_LEN), Ok(CHAIN_LEN));
        assert!(validate_fragment_graph("C0", &deep_chain, 1_000).is_err());
    }).unwrap().join().unwrap();
    println!("GraphQL iterative fragment-bomb guard verified");
    // GraphQL iterative fragment-bomb guard verified
}
```

### الجزء 2: تفويض كل محلّل حقل (`Fail-Closed`) والتكلفة الضربية للترقيم

**نقطة فحص على مدقّق المقاطع التكراري قبل التفويض الحقلي:**
- **إثبات `O(1)` لمكدس الخيط:** اجتياز سلسلة من `20,000` مقطع داخل خيط بمكدس `512 KiB` ينجح دون `Stack Overflow` لأن الإطارات تعيش على `Vec` في الكومة.
- **صدّ القنبلة الماسية بزمن خطي (`memo`):** حساب عدد العقد الموسَّعة لكل مقطع مرة واحدة بالجمع المشبَع (`saturating_add`) يوقف التضخم الأسي `2^11` فور تجاوز `max_expanded_nodes`.
- **ما الذي يبقى مفتوحًا بعد فحص المقاطع؟** التفويض على مستوى كل حقل (`Fail-Closed` داخل كل محلّل) وكبح التكلفة الضربية للترقيم المتداخل (`10_000 * 10_000`)؛ وبدل تمرير أعلام `is_admin: bool` و`is_owner: bool` خام (عمى منطقي قابل للتزوير أو عكس المعاملات)، نُصدر سياق `ActorContext` مختومًا عبر `AuthIssuer`/`SessionVerifier` ثم تفحص `FieldAuthzPolicy` الدور والملكية داخليًا:

```rust
mod authz {
    use std::collections::HashMap;

    mod sealed { pub trait Sealed {} }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ActorRole { Anonymous, Member, Admin }

    // سمة مختومة تمنع الشيفرة الخارجية من تنفيذ مدقّق يزوّر سياق مدير أو مالك
    pub trait SessionVerifier: sealed::Sealed {
        fn verify_actor<'a>(&'a self, token: &str) -> Result<ActorContext<'a>, &'static str>;
    }

    pub struct AuthIssuer { sessions: HashMap<&'static str, (&'static str, ActorRole)> }
    impl AuthIssuer {
        pub fn new() -> Self { Self { sessions: HashMap::new() } }
        pub fn register_session(&mut self, tok: &'static str, id: &'static str, role: ActorRole) -> Result<(), &'static str> {
            if matches!(role, ActorRole::Anonymous) || id.trim().is_empty() { return Err("invalid actor"); }
            self.sessions.insert(tok, (id, role));
            Ok(())
        }
    }
    impl sealed::Sealed for AuthIssuer {}
    impl SessionVerifier for AuthIssuer {
        fn verify_actor<'a>(&'a self, token: &str) -> Result<ActorContext<'a>, &'static str> {
            let &(id, role) = self.sessions.get(token).ok_or("unauthenticated")?;
            Ok(ActorContext { actor_id: Some(id), role })
        }
    }

    // سياق فاعل مغلَّف بحقول خاصة؛ لا يُسكّ إلا عبر SessionVerifier مختوم
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ActorContext<'a> { actor_id: Option<&'a str>, role: ActorRole }
    impl<'a> ActorContext<'a> {
        pub const fn anonymous() -> Self { Self { actor_id: None, role: ActorRole::Anonymous } }
        pub fn authenticate(token: &str, v: &'a impl SessionVerifier) -> Result<Self, &'static str> { v.verify_actor(token) }
        pub const fn is_admin(&self) -> bool { matches!(self.role, ActorRole::Admin) }
        pub fn owns_resource(&self, owner: Option<&str>) -> bool {
            matches!((self.actor_id, owner), (Some(a), Some(o)) if !a.is_empty() && a == o)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FieldAuthzRule { Public, OwnerOrAdmin, AdminOnly }

    pub struct FieldAuthzPolicy { rules: HashMap<(&'static str, &'static str), FieldAuthzRule> }
    impl FieldAuthzPolicy {
        pub fn new() -> Self { Self { rules: HashMap::new() } }
        pub fn register(&mut self, ty: &'static str, field: &'static str, rule: FieldAuthzRule) {
            self.rules.insert((ty, field), rule);
        }
        pub fn authorize_field(&self, ty: &str, field: &str, actor: &ActorContext<'_>, owner: Option<&str>) -> Result<(), &'static str> {
            match self.rules.get(&(ty, field)).copied() {
                Some(FieldAuthzRule::Public) => Ok(()),
                Some(FieldAuthzRule::OwnerOrAdmin) if actor.is_admin() || actor.owns_resource(owner) => Ok(()),
                Some(FieldAuthzRule::AdminOnly) if actor.is_admin() => Ok(()),
                _ => Err("GraphQL field authorization denied (fail-closed)"),
            }
        }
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

fn main() {
    use authz::{ActorContext, ActorRole, AuthIssuer, FieldAuthzPolicy, FieldAuthzRule};
    let mut issuer = AuthIssuer::new();
    issuer.register_session("tok-alice", "user-alice", ActorRole::Member).unwrap();
    issuer.register_session("tok-admin", "admin-root", ActorRole::Admin).unwrap();

    let mut policy = FieldAuthzPolicy::new();
    policy.register("User", "name", FieldAuthzRule::Public);
    policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
    policy.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);

    let anon = ActorContext::anonymous();
    let alice = ActorContext::authenticate("tok-alice", &issuer).unwrap();
    let admin = ActorContext::authenticate("tok-admin", &issuer).unwrap();
    assert!(ActorContext::authenticate("forged-token", &issuer).is_err());
    assert!(policy.authorize_field("User", "name", &anon, Some("user-alice")).is_ok());
    assert!(policy.authorize_field("User", "salary", &alice, Some("user-alice")).is_ok());
    assert!(policy.authorize_field("User", "salary", &alice, Some("user-bob")).is_err());
    assert!(policy.authorize_field("Admin", "auditLogs", &alice, None).is_err());
    assert!(policy.authorize_field("Admin", "auditLogs", &admin, None).is_ok());
    assert!(graphql_multiplicative_cost(&[20, 10], 10_000).is_ok());
    assert!(graphql_multiplicative_cost(&[10_000, 10_000], 10_000).is_err());
    println!("GraphQL sealed ActorContext field authz & multiplicative cost verified");
    // GraphQL sealed ActorContext field authz & multiplicative cost verified
}
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي فحص `!next.contains('\\')` وحده ضد `Open Redirect`؟** لأن معيار WHATWG URL يحوّل `\` إلى `/` في المتصفح، فإذا مرّ `/%5cevil.com` أو `/%255cevil.com` عبر طبقة تفك الترميز لاحقًا يتحوّل إلى `/\evil.com` ثم `//evil.com`. فك الترميز التكراري الصارم قبل القرار يُغلق هذا التفاوت بين الطبقات.
- **لماذا لا يكفي حدّ العمق (`max_depth`) وحده ضد تضخيم `GraphQL`؟** لأن قنبلة المقاطع الماسية (`Acyclic Fragment Bomb`) أو ترقيمًا بعمق 2 فقط (`10_000 * 10_000`) يمرّان تحت حد العمق بسهولة بينما يُنتجان ملايين العقد؛ لذا يجب الجمع بين `max_expanded_nodes` (بمكدس صريح لمنع `Stack Overflow`) والتكلفة الضربية وتفويض كل محلّل حقل.

## خطأ شائع

> **الخطأ:** فك تسلسل جسم `Webhook` بصيغة JSON ثم إعادة تسلسله قبل حساب `HMAC`، أو الاكتفاء بتفويض استعلام `GraphQL` الجذري دون تفويض كل حقل حساس.
> **التصحيح:** احسب `HMAC-SHA256` دائمًا على البايتات الخام (`axum::body::Bytes`) مع الطابع الزمني و`Nonce` ومقارنة ثابتة الزمن، وطبّق `Fail-Closed` على كل محلّل حقل في `GraphQL`.

## توقّع النتيجة

أي من روابط `next` التالية يقبله حارس `safe_relative_redirect` المحصَّن ضد تجاوزات WHATWG (`/%5cevil.com` والترميز المزدوج) وأيها يرفضه؟

```rust
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict(input: &str) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let (mut out, mut changed, mut i) = (Vec::with_capacity(bytes.len()), false, 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some((String::from_utf8(out).ok()?, changed))
}

fn safe_relative_redirect(next: &str) -> Option<&str> {
    if !next.starts_with('/')
        || next.starts_with("//")
        || next.chars().any(|c| c == '\\' || c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let mut cur = next.to_string();
    for _ in 0..4 {
        let (decoded, changed) = percent_decode_strict(&cur)?;
        if !changed {
            return Some(next);
        }
        if !decoded.starts_with('/')
            || decoded.starts_with("//")
            || decoded
                .chars()
                .any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
            || decoded
                .chars()
                .nth(1)
                .is_some_and(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
        {
            return None;
        }
        cur = decoded;
    }
    let (_, still_changing) = percent_decode_strict(&cur)?;
    (!still_changing).then_some(next)
}

fn main() {
    for candidate in [
        "/dashboard",
        "/search?q=rust%20sec",
        "//evil.com",
        "/\\evil.com",
        "/%5cevil.com",
        "/%5Cevil.com",
        "/%2f%2fevil.com",
        "/%255cevil.com",
        "/%c2%85/evil.com",
        "https://evil.com",
    ] {
        println!("{candidate:?} => {:?}", safe_relative_redirect(candidate));
    }
}
```

<details><summary>تحقق من توقعك</summary>

يقبل **`Some("/dashboard")`** و **`Some("/search?q=rust%20sec")`** فقط ويرفض البقية (`None`).

السبب: وفق **WHATWG URL Standard** تحوّل المتصفحات `\` إلى `/`، لذلك `/\evil.com`، و`/%5cevil.com` / `/%5Cevil.com` (بعد فك ترميز واحد)، و`/%255cevil.com` (بعد فك ترميز مزدوج)، و`/%2f%2fevil.com` تنقلب جميعها إلى `//evil.com`، كما يُرفض `/%c2%85/evil.com` (حرف التحكم Unicode `U+0085 NEXT LINE`) عبر فحص `char::is_control()` و`char::is_whitespace()` عبر جميع طبقات فك الترميز!
</details>

## تحدي

اكتب دالة `check_graphql_limits(depth: usize, aliases: usize, max_depth: usize, max_aliases: usize) -> Result<(), &'static str>` ترفض أي استعلام يتجاوز حد العمق أو حد الأسماء المستعارة، واختبرها في `main`.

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

fn main() {
    assert!(check_graphql_limits(6, 5, 8, 10).is_ok());
    assert!(check_graphql_limits(12, 5, 8, 10).is_err());
    assert!(check_graphql_limits(3, 50, 8, 10).is_err());
    println!("GraphQL depth & alias limits verified");
    // GraphQL depth & alias limits verified
}
```

</details>

---

- ابنِ الروابط المطلقة من ثابت `CANONICAL_BASE_URL` فقط ضد `Host Header Injection`، وفكّ الترميز التكراري لصدّ **`/%5cevil.com`** في `Open Redirect`، ورمّز معاملات `SSPP`/`CSPT` عبر مرمّز مهيكل.
- وقّع الـ **`Webhooks`** بـ `HMAC-SHA256` على الجسم الخام (`axum::body::Bytes`) مع نافذة طابع زمني ومخزن `Nonce` ومقارنة ثابتة الزمن.
- حصّن **`GraphQL`** بكشف المقاطع الدائرية والماسية بمكدس صريح والتكلفة الضربية وتعطيل Introspection/Field Suggestions وتفويض كل محلّل حقل.

**المصادر:** [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [WHATWG URL Standard](https://url.spec.whatwg.org/)، [PortSwigger Server-Side Parameter Pollution](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql/) | **السابق:** [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ (`Cache`, `Race` & `Idempotency`)](05b-cache-poisoning-and-race-conditions.md) | **التالي:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](06-infrastructure-dos-and-patch-bypass.md) | **الدليل:** [دليل المستوى](./README.md)
