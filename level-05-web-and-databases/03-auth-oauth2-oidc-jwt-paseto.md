# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`

المصادقة (**Authentication — من أنت؟**) تثبت الهوية عبر **OpenID Connect (OIDC)** أو جلسة موقَّعة، بينما التفويض (**Authorization — ماذا يحق لك؟**) يفوّض الصلاحيات عبر **OAuth 2.0 Authorization Code + PKCE (`S256`)** ورموز وصول مقيَّدة (**JWT** مثبَّت الخوارزمية مع تحديث **JWKS** محمي بالتبريد وقائمة إلغاء **`jti`** محدودة بـ **TTL**، أو **PASETO v4**).

يُفرض كلاهما معماريًا في **`Axum`** و **`Tower`** عبر مستخرجات **`FromRequestParts<S>`** مع نمط **`Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> State>`)** بحيث يستحيل وصول أو تزوير رمز غير مُتحقَّق منه وقت الترجمة.

**خريطة الدرس:** نبدأ بالنموذج الذهني لبوابات المصادقة الثلاث (`PKCE`/`OIDC`/`JWKS` + `jti`)، ثم نبني خط الأنابيب المتكامل و`Token<State>` المختوم وتكامل `Axum`/`Tower` الإنتاجي، ثم نشرح `BoxFuture` و`PhantomData<fn() -> State>`، ونفصّل `OAuth 2.0` و`OIDC` ومقارنة `JWT` ضد `PASETO v4` وإلغاء `jti`.

> **حدود الملكية المعمارية في الدورة:** يمتلك هذا الدرس **التكامل التشغيلي داخل `Axum`/`Tower`** (`FromRequestParts`، لقطات `JWKS` عبر `tokio::sync::watch`، تبريد `Anti-DoS Cooldown` ثلاثي الطبقات مع `Cancel-Safety`، وإلغاء `jti` بهامش `retention_leeway_secs`).

- **مفاتيح API وأساليب الوصول الحديثة:** راجع [الدرس 5.3ب: معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md).
- **البنية السلكية (`JWS`/`JWE`/`PAE`) ومقارنة `JWT` مقابل `PASETO v4`:** ملخَّصة كمرجع ذاتي أدناه، ويملك تفصيلها القياسي [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **مصفوفة هجمات `JWT`/`SAML`/`OAuth`/`ATO` وتجاوز `MFA`:** يملكها [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).
- **الحزمة العملية المرافقة:** [`level-05-web-db`](../examples/level-05-web-db/) (واجهة `src/auth.rs` ووحداتها `src/auth/{jwks,jwt,oidc,paseto,pkce,revocation,typestate}.rs` مع `src/web.rs` — تفوّض البدائيات السلكية إلى [`token-primitives`](../examples/token-primitives/)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`.

## لماذا يحتاج خط المصادقة ثلاث بوابات متتابعة قبل إصدار الجلسة؟

فصل المصادقة إلى ثلاث بوابات يغلق ثلاث فئات هجوم قبل لمس الجلسة: **`PKCE`/`OIDC`** ضد اعتراض الرمز و`Login CSRF`، وتبريد **`JWKS`** ضد `Cache-Busting DoS`، و **`Typestate` + `jti`** ضد الرموز غير المحقّقة أو الملغاة؛ وأصغر قاعدة هنا هي الفشل المغلق عند مطابقة `state`:

```rust
fn check_state(expected: &str, got: &str) -> Result<(), &'static str> {
    if expected.is_empty() || got != expected { return Err("state mismatch"); }
    Ok(())
}

assert_eq!(check_state("st-1", "st-1"), Ok(()));
assert!(check_state("st-1", "bad").is_err());
```

## مثال عملي: خط أنابيب `PKCE` + `OIDC` + `JWKS` ديناميكي وإلغاء `jti` بـ `Typestate` مختوم

نبني خط أنابيب المصادقة على ثلاث مراحل مستقلة وقابلة للتشغيل (تجد التكامل الكامل في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs)):

### 1) تحقق `PKCE S256` وحارس `OIDC` (`state` و`nonce`)

قبل إصدار أي رمز وصول، يفرض `RFC 7636` طول `code_verifier` بين `43..=128` محرفًا ومطابقة التحدّي (`S256`) مع ربط `state` (ضد CSRF) و`nonce` (ضد إعادة تشغيل `ID Token`):

```rust
// دالة تجزئة تعليمية حتمية لنمذجة PKCE S256 (في الإنتاج: SHA-256 + Base64URL بدون حشو)
fn demo_hash(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325u64, |h, &b| h.wrapping_mul(0x100000001b3) ^ u64::from(b))
}

fn verify_pkce_s256(code_verifier: &str, expected_challenge: u64) -> Result<(), &'static str> {
    if !(43..=128).contains(&code_verifier.len()) { return Err("invalid verifier length (RFC 7636 requires 43..=128)"); }
    if demo_hash(code_verifier.as_bytes()) != expected_challenge { return Err("pkce challenge mismatch"); }
    Ok(())
}

fn verify_oidc_callback(expected_state: &str, got_state: &str, expected_nonce: &str, got_nonce: &str) -> Result<(), &'static str> {
    if expected_state.is_empty() || got_state != expected_state { return Err("oidc state mismatch (possible Login CSRF)"); }
    if expected_nonce.is_empty() || got_nonce != expected_nonce { return Err("oidc nonce mismatch (possible ID token replay)"); }
    Ok(())
}

fn main() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"; // 43 محرفًا حسب RFC 7636
    assert_eq!(verify_pkce_s256(verifier, demo_hash(verifier.as_bytes())), Ok(()));
    assert!(verify_pkce_s256("too-short", 0).is_err());
    assert_eq!(verify_oidc_callback("st-1", "st-1", "n-77", "n-77"), Ok(()));
    assert!(verify_oidc_callback("st-1", "st-evil", "n-77", "n-77").is_err());
    println!("PKCE S256 & OIDC state/nonce guard verified");
    // PKCE S256 & OIDC state/nonce guard verified
}
```

### 2) تدوير مفاتيح التوقيع بحارس تبريد وسجل حظر محدود بـ `TTL` (نموذج `Webhook` و`DPoP` متماثل البنية)

**نقطة فحص ذهنية قبل الانتقال إلى تدوير المفاتيح:**
- **لماذا فشل مغلق قبل إصدار الرمز؟** رفض `code_verifier` خارج النطاق `43..=128` أو عدم تطابق `state`/`nonce` يمنع اعتراض رمز التفويض (PKCE)، وهجوم `Login CSRF` (`state`)، وإعادة تشغيل `ID Token` (`nonce`) قبل لمس طبقة الجلسة.
- **ما الخطر المشترك عند تدوير المفاتيح عن بُعد؟** سواء كنت تجلب مفاتيح `JWKS` لرموز `JWT` أو مفاتيح توقيع **`Webhook`** لشريك خارجي، فإن طلبًا بمعرّف مفتاح مزوّر يمكنه إطلاق **Cache-Busting DoS** ما لم تحمِ المسار ببوابة فحص مسبقة وحارس تبريد (`cooldown_secs`).
- **المرجع التنفيذي الكامل لـ `JWKS` و`jti`:** يختبر [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) مسارات `PKCE S256` وتبريد `JWKS` وتقليم `jti` ببدائيات تشفيرية فعلية.

لترسيخ نقل المبدأ عبر النطاقات، نُطبّق الثوابت المعمارية نفسها هنا على حلقة مفاتيح `Webhook` (`WebhookKeyRing`) وسجل إعادة تشغيل `DPoP` (`DpopReplayGuard`):

```rust
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum SigScheme { Ed25519 }

fn is_safe_signer_id(id: &str) -> bool {
    !id.is_empty() && id != "." && id.len() <= 128 && !id.contains("..")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

struct WebhookKeyRing { signers: HashMap<&'static str, (SigScheme, u64)>, cooldown_secs: u64, last_sync_tick: Option<u64> }

impl WebhookKeyRing {
    fn new(initial: Vec<(&'static str, SigScheme, u64)>, cooldown_secs: u64) -> Self {
        Self { signers: initial.into_iter().map(|(k, s, v)| (k, (s, v))).collect(), cooldown_secs, last_sync_tick: None }
    }
    fn sync_and_resolve<F>(&mut self, signer_id: &str, declared_scheme: &str, now_tick: u64, fetch: F) -> Result<(SigScheme, u64), &'static str>
    where F: FnOnce() -> Result<Vec<(&'static str, SigScheme, u64)>, &'static str> {
        if declared_scheme != "Ed25519" { return Err("unsupported scheme (pre-lookup allowlist)"); }
        if !is_safe_signer_id(signer_id) { return Err("unsafe signer id rejected before lookup"); }
        if let Some(&entry) = self.signers.get(signer_id) { return Ok(entry); }
        if self.last_sync_tick.is_some_and(|last| now_tick.saturating_sub(last) < self.cooldown_secs) {
            return Err("unknown signer (sync cooldown active)");
        }
        let fetched = fetch();
        self.last_sync_tick = Some(now_tick); // ختم التبريد فور الجلب قبل فحص الخطأ أو الحمولة
        let fetched = fetched?;
        if fetched.is_empty() { return Err("empty keyring rejected"); }
        let mut staged = HashMap::with_capacity(fetched.len());
        for (id, scheme, pub_fp) in fetched {
            if !is_safe_signer_id(id) { return Err("unsafe signer id in keyring rejected"); }
            if staged.insert(id, (scheme, pub_fp)).is_some() { return Err("duplicate signer id rejected"); }
        }
        self.signers = staged;
        self.signers.get(signer_id).copied().ok_or("unknown signer after sync")
    }
}

fn main() {
    let mut ring = WebhookKeyRing::new(vec![("wh-2026-01", SigScheme::Ed25519, 9917)], 30);
    let mut fetches = 0usize;
    assert!(ring.sync_and_resolve("unknown-id", "HMAC-SHA256", 1500, || { fetches += 1; Ok(vec![]) }).is_err());
    assert!(ring.sync_and_resolve("../etc/passwd", "Ed25519", 1500, || { fetches += 1; Ok(vec![]) }).is_err());
    assert_eq!(fetches, 0);
    let entry = ring.sync_and_resolve("wh-2026-02", "Ed25519", 1500, || { fetches += 1; Ok(vec![("wh-2026-01", SigScheme::Ed25519, 9917), ("wh-2026-02", SigScheme::Ed25519, 4242)]) }).unwrap();
    assert_eq!((entry, fetches), ((SigScheme::Ed25519, 4242), 1));
    assert!(ring.sync_and_resolve("wh-attacker", "Ed25519", 1505, || { fetches += 1; Ok(vec![]) }).is_err());
    assert_eq!(ring.sync_and_resolve("wh-missing", "Ed25519", 1530, || { fetches += 1; Err("partner 503") }), Err("partner 503"));
    assert_eq!(ring.sync_and_resolve("wh-missing", "Ed25519", 1560, || { fetches += 1; Ok(vec![]) }), Err("empty keyring rejected"));
    assert_eq!((fetches, ring.sync_and_resolve("wh-2026-01", "Ed25519", 1565, || unreachable!())), (3, Ok((SigScheme::Ed25519, 9917))));
    println!("Webhook keyring pre-lookup allowlist & cooldown rotation verified");
    // Webhook keyring pre-lookup allowlist & cooldown rotation verified
}
```

**ثوابت التبريد وسجل الحظر الشامل لهامش الساعة (تُطبَّق بالمبدأ نفسه على `JWKS` وإلغاء `jti`):**
- **قائمة السماح قبل البحث (`Pre-Lookup Allowlist`):** رفض الخوارزمية غير المسموحة أو المعرّف غير الآمن قبل لمس الكاش أو استدعاء `fetch` يمنع المهاجم من حرق نافذة التبريد.
- **ختم التبريد فور الجلب (`last_sync_tick = Some(now_tick)`):** يُسجَّل التوقيت قبل فحص الخطأ (`?`) أو فراغ الحمولة، ثم تُفحص اللقطة الجديدة كاملةً في `staged` قبل استبدال الكاش، فلا تتحوّل أعطال المزوّد (`503`) إلى عاصفة إعادة محاولة ولا يُمسح الكاش الصالح.
- **سقف الاحتفاظ بهامش الساعة (`exp + skew_leeway_secs`):** حذف قيد الحظر عند `exp` وحده قبل انقضاء هامش انحراف الساعة (`30s`) يبعث برهانًا أو رمزًا ملغًى للحياة ("Zombie Proof / Zombie Token")؛ كما يثبت `DpopReplayGuard` أدناه (والمختبر الكامل لـ `jti` في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs)):

```rust
use std::collections::HashMap;

struct DpopReplayGuard { blocked: HashMap<&'static str, u64>, skew_leeway_secs: u64 }
impl Default for DpopReplayGuard {
    fn default() -> Self { Self { blocked: HashMap::new(), skew_leeway_secs: 30 } }
}
impl DpopReplayGuard {
    fn block_until(&mut self, proof_id: &'static str, expires_at_unix: u64) {
        let retain_until = expires_at_unix.saturating_add(self.skew_leeway_secs);
        self.blocked.entry(proof_id).and_modify(|u| *u = (*u).max(retain_until)).or_insert(retain_until);
    }
    fn is_blocked_at(&self, proof_id: &str, now: u64) -> bool { self.blocked.get(proof_id).is_some_and(|&u| now < u) }
    fn sweep_expired(&mut self, now: u64) -> usize {
        let before = self.blocked.len();
        self.blocked.retain(|_, until| *until > now);
        before - self.blocked.len()
    }
}

fn main() {
    let mut guard = DpopReplayGuard::default();
    guard.block_until("dpop-proof-1", 1400); // يُحتفَظ به حتى 1430 (exp + 30s leeway)
    assert_eq!((guard.sweep_expired(1400), guard.is_blocked_at("dpop-proof-1", 1429), guard.sweep_expired(1430)), (0, true, 1));
    println!("DPoP replay guard with clock-skew leeway retention verified");
    // DPoP replay guard with clock-skew leeway retention verified
}
```

### 3) خط أنابيب المطالبات بـ `Typestate` المختوم (`ClaimEnvelope<RawClaim>` ← `ClaimEnvelope<CheckedClaim>`)

**ترابط مراحل التحقق قبل تسليم الهوية للمعالج:**
- **استهلاك `ClaimEnvelope<RawClaim>` بالقيمة:** لا توجد طريقة عامة لبناء `ClaimEnvelope<CheckedClaim>` إلا عبر `validate(self, ...)` داخل `mod claim_gate` المختوم بـ `mod sealed`.
- **تثبيت الخوارزمية قبل التوقيع:** رفض `Alg::None` وأي خوارزمية لا تطابق `pinned_key.0` يغلق خلط `EdDSA -> HS256` قبل فحص المطالبات.
- **قيد `Send + Sync` غير المالك:** استخدام `PhantomData<fn() -> State>` يبقي `ClaimEnvelope<CheckedClaim>` آمنًا للنقل بين خيوط `Tokio` كما يتحقق `assert_send_sync` أدناه:

```rust
fn demo_hash(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325u64, |h, &b| h.wrapping_mul(0x100000001b3) ^ u64::from(b))
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Alg { EdDsa, Rs256, Hs256, None }

struct RawJwt {
    alg: Alg, iss: &'static str, aud: &'static str, sub: &'static str,
    nonce: &'static str, scope: &'static str, exp: u64, nbf: u64, jti: &'static str, sig_tag: u64,
}

mod claim_gate {
    use std::marker::PhantomData;
    use super::{demo_hash, Alg, RawJwt};
    mod sealed { pub trait Sealed {} }
    pub trait ClaimStage: sealed::Sealed {}
    pub struct RawClaim(());
    pub struct CheckedClaim(());
    impl sealed::Sealed for RawClaim {} impl sealed::Sealed for CheckedClaim {}
    impl ClaimStage for RawClaim {} impl ClaimStage for CheckedClaim {}
    pub struct ClaimEnvelope<State: ClaimStage> { sub: String, scope: String, _state: PhantomData<fn() -> State> }
    impl ClaimEnvelope<RawClaim> {
        pub fn ingest(raw: &RawJwt) -> Self { Self { sub: raw.sub.into(), scope: raw.scope.into(), _state: PhantomData } }
        pub fn validate(self, raw: &RawJwt, pinned: (Alg, u64), nonce: &str, now: u64, revoked: &[&str]) -> Result<ClaimEnvelope<CheckedClaim>, &'static str> {
            if raw.alg == Alg::None { return Err("alg:none rejected"); }
            if raw.alg != pinned.0 { return Err("disallowed algorithm"); }
            let sig = demo_hash(format!("{}:{}:{}:{}", raw.iss, raw.sub, raw.jti, pinned.1).as_bytes());
            if raw.sig_tag != sig { return Err("invalid signature"); }
            if raw.iss != "https://idp.example.com" || raw.aud != "api.example.com" { return Err("bad iss/aud"); }
            if now < raw.nbf || now >= raw.exp { return Err("token not active or expired"); }
            if raw.nonce != nonce { return Err("oidc nonce mismatch"); }
            if raw.jti.trim().is_empty() || revoked.contains(&raw.jti) { return Err("token revoked"); }
            Ok(ClaimEnvelope { sub: self.sub, scope: self.scope, _state: PhantomData })
        }
    }
    impl ClaimEnvelope<CheckedClaim> { pub fn sub(&self) -> &str { &self.sub } pub fn scope(&self) -> &str { &self.scope } }
}

fn protected_handler(env: &claim_gate::ClaimEnvelope<claim_gate::CheckedClaim>) -> String { format!("user={} scope={}", env.sub(), env.scope()) }
fn assert_send_sync<T: Send + Sync>() {}

fn main() {
    assert_send_sync::<claim_gate::ClaimEnvelope<claim_gate::CheckedClaim>>();
    let jwt = RawJwt { alg: Alg::EdDsa, iss: "https://idp.example.com", aud: "api.example.com", sub: "usr_42", nonce: "n-77", scope: "orders:read", exp: 2000, nbf: 1000, jti: "jti-900", sig_tag: demo_hash(b"https://idp.example.com:usr_42:jti-900:4242") };
    let ok = claim_gate::ClaimEnvelope::ingest(&jwt).validate(&jwt, (Alg::EdDsa, 4242), "n-77", 1500, &[]).unwrap();
    assert_eq!(protected_handler(&ok), "user=usr_42 scope=orders:read");
    for bad_alg in [Alg::None, Alg::Hs256, Alg::Rs256] {
        let bad = RawJwt { alg: bad_alg, ..jwt };
        assert!(claim_gate::ClaimEnvelope::ingest(&bad).validate(&bad, (Alg::EdDsa, 4242), "n-77", 1500, &[]).is_err());
    }
    assert_eq!(claim_gate::ClaimEnvelope::ingest(&jwt).validate(&jwt, (Alg::EdDsa, 4242), "n-77", 1500, &["jti-900"]).err(), Some("token revoked"));
    println!("sealed typestate auth pipeline verified: {}", protected_handler(&ok));
    // sealed typestate auth pipeline verified: user=usr_42 scope=orders:read
}
```

### التكامل الإنتاجي في `Axum` + `Tower` مع `jsonwebtoken` و`pasetors` و`oauth2`/`openidconnect`

**كيف يترجم نموذج `Typestate` السابق إلى خادم `Axum` إنتاجي؟**
- **إلغاء المسارات غير المحمية وقت الترجمة:** أي معالج يطلب مستخرج هوية مُغلَّفًا مثل `VerifiedUser` أدناه (أو `AuthenticatedUser` في `GET /me` داخل [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)) يجبر `Axum` على تشغيل `FromRequestParts` قبل تنفيذ سطر واحد من منطق العمل.
- **قراءة `JWKS` بلا أقفال كتابة:** استخدام `tokio::sync::watch::Sender<Arc<HashMap<...>>>` يعزل المسار السريع عن قفل `refresh_gate` (المبني على `Instant` الرتيب ضد قفزات `NTP`).
- **تطابق هامش الإلغاء بفشل مغلق (`Fail-Closed`):** إذا كان `retention_leeway_secs() < val.leeway` يُرجع المستخرج `500` فورًا بدل السماح بقبول رمز مُلغى.

#### أ) حالة المصادقة وبوابة فحص الترويسة قبل `JWKS`

```rust
// [خارجي: يتطلب axum = "0.8" و tokio و serde و jsonwebtoken و pasetors]
use axum::http::StatusCode;
use jsonwebtoken::{Algorithm, DecodingKey, Header};
use pasetors::{keys::SymmetricKey, version4::V4};
use std::{collections::HashMap, sync::Arc};

struct JwksEntry { alg: Algorithm, key: DecodingKey } // مثبَّتة بـ Algorithm::EdDSA (لا HS256 أبدًا)
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
    fn retention_leeway_secs(&self) -> u64;
}
struct AuthState {
    jwks_tx: tokio::sync::watch::Sender<Arc<HashMap<String, JwksEntry>>>, // لقطات قراءة حرة من القفل
    refresh_gate: tokio::sync::Mutex<Option<std::time::Instant>>,          // بوابة بساعة رتيبة ضد قفزات NTP
    jwks_cooldown: std::time::Duration,
    revocations: Arc<dyn RevocationStore>,
    paseto_key: SymmetricKey<V4>,
}
#[derive(serde::Deserialize)] #[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) } // RFC 7519 §4.1.3: aud قد يكون نصًا أو مصفوفة
#[derive(serde::Deserialize)]
struct AccessClaims { sub: String, iss: String, aud: Audience, iat: u64, exp: u64, nbf: u64, jti: String }
struct VerifiedUser { iss: String, sub: String } // المفتاح الفريد للهوية هو الزوج (iss, sub) معًا

fn validate_bearer_header(header: Header) -> Result<String, StatusCode> {
    if header.alg != Algorithm::EdDSA { return Err(StatusCode::UNAUTHORIZED); }
    let norm_typ = header.typ.as_deref().and_then(|t| match t.split_once('/') {
        Some((p, sub)) if p.eq_ignore_ascii_case("application") && !sub.is_empty() && !sub.contains('/') => Some(sub),
        None if !t.is_empty() => Some(t),
        _ => None,
    });
    if !norm_typ.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) { return Err(StatusCode::UNAUTHORIZED); }
    header.kid.filter(|k| {
        !k.is_empty() && k != "." && k.len() <= 128 && !k.contains("..")
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }).ok_or(StatusCode::UNAUTHORIZED)
}
```

**عزل بوابة الترويسة عن مستخرج `FromRequestParts`:**
- **فصل `validate_bearer_header`:** فحص `Algorithm::EdDSA` وتطبيع `at+jwt` وسلامة `kid` قبل لمس `jwks_tx` يمنع استنزاف نافذة التبريد.
- **مسار القراءة السريع:** يستنسخ المستخرج `Arc` من `state.jwks_tx.borrow()` بلا أقفال كتابة، بينما يُحجَز `refresh_gate` للمسار البطيء فقط.
- **التحقق من المطالبات والإلغاء:** يطبّق `FromRequestParts` أدناه تثبيت `pinned_alg` وفحص الزمن وتطابق `retention_leeway_secs` بفشل مغلق:

```rust
// [خارجي: يتطلب axum = "0.8" و axum_extra و jsonwebtoken]
use axum::{extract::FromRequestParts, http::{request::Parts, StatusCode}};
use axum_extra::{headers::{authorization::Bearer, Authorization}, TypedHeader};
use jsonwebtoken::{decode, decode_header, Validation};
use std::sync::Arc;

impl FromRequestParts<Arc<AuthState>> for VerifiedUser {
    type Rejection = StatusCode;
    async fn from_request_parts(parts: &mut Parts, state: &Arc<AuthState>) -> Result<Self, Self::Rejection> {
        let TypedHeader(Authorization(bearer)) = TypedHeader::<Authorization<Bearer>>::from_request_parts(parts, state)
            .await.map_err(|_| StatusCode::UNAUTHORIZED)?;
        let kid = validate_bearer_header(decode_header(bearer.token()).map_err(|_| StatusCode::UNAUTHORIZED)?)?;
        let (pinned_alg, key) = {
            let snapshot = Arc::clone(&*state.jwks_tx.borrow());
            snapshot.get(&kid).map(|e| (e.alg, e.key.clone()))
        }.ok_or(StatusCode::UNAUTHORIZED)?; // المسار البطيء: refresh_gate.lock().await ثم ختم Instant فور اكتمال fetch_jwks().await

        let mut val = Validation::new(pinned_alg);
        val.leeway = 30; // ضبط صريح ≤ 30s (DEFAULT_JWT_MAX_LEEWAY_SECS في token-primitives)
        val.set_issuer(&["https://idp.example.com"]);
        val.set_audience(&["api.example.com"]);
        val.validate_nbf = true;
        val.set_required_spec_claims(&["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]);

        let data = decode::<AccessClaims>(bearer.token(), &key, &val).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let now_unix = 1_700_000_100; // في الإنتاج: SystemTime::now()
        if data.claims.nbf >= data.claims.exp || data.claims.exp <= data.claims.iat
            || data.claims.exp.saturating_sub(data.claims.iat) > 900
            || now_unix.saturating_sub(data.claims.iat) > 900
            || data.claims.iat > now_unix.saturating_add(val.leeway) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if state.revocations.retention_leeway_secs() < val.leeway { return Err(StatusCode::INTERNAL_SERVER_ERROR); }
        if data.claims.jti.trim().is_empty() || state.revocations.is_revoked_at(&data.claims.jti, now_unix.saturating_sub(val.leeway)) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(VerifiedUser { iss: data.claims.iss, sub: data.claims.sub })
    }
}
```

#### ب) فك تشفير `PASETO v4.local` بربط `Implicit Assertion`، وبدء `OIDC PKCE`، وربط `Router`

**نقطة فحص قبل الانتقال إلى `PASETO v4.local` و`OIDC`:**
- **لماذا نُطبّع `header.typ`؟** يسمح `RFC 9068` بـ `at+jwt` أو `application/at+jwt` بأحرف كبيرة أو صغيرة؛ التطبيع غير الحساس لحالة الأحرف يرفض رموز الهوية (`ID Token`) أو رموز التحديث من التسلل كرموز وصول.
- **لماذا نجمع `nbf < exp` و `iat <= now + leeway` وسقف العمر الثلاثي؟** يطابق `token_primitives::validate_jwt_temporal_claims` (بسقف افتراضي `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`، ومضيَّق هنا إلى `900s` لرموز الوصول) لرفض النوافذ الفارغة/المعكوسة (`nbf >= exp`) تحت `2 * leeway` وقمع التواريخ المستقبلية.
  - **شروط العمر المشبعة الثلاثة:** `exp - iat <= max_age` و `now - iat <= max_age` (لإغلاق تمدّد العمر داخل هامش ما بعد `exp`)، والاحتياطي `exp - now <= max_age` عند غياب `iat`.
- **متى نستخدم `PASETO v4.local`؟** للجلسات الداخلية المشفّرة حيث يُربط `tenant_id` عبر `Implicit Assertion` (`Option<&[u8]>`) في وسوم المصادقة دون كتابته داخل الحمولة المكشوفة.

بعد عزل التحقق من `JWT` في المستخرج، نفصل منطق رموز الجلسة الداخلية (`PASETO v4.local`) وطلبات تفويض `OIDC + PKCE S256` وربطها بموجّه `Axum`:

```rust
// [خارجي: يتطلب axum = "0.8" و pasetors = "0.7" و oauth2 و openidconnect]
use axum::{routing::get, Router};
use oauth2::{CsrfToken, PkceCodeChallenge};
use openidconnect::Nonce;
use pasetors::{claims::ClaimsValidationRules, keys::SymmetricKey, local, version4::V4};
use std::sync::Arc;

fn verify_paseto_v4_local(token: &str, key: &SymmetricKey<V4>, tenant_id: &str) -> Result<String, pasetors::errors::Error> {
    let untrusted = pasetors::token::UntrustedToken::<pasetors::Local, V4>::try_from(token)?;
    // Implicit Assertion: يربط التشفير بـ tenant_id عبر Option<&[u8]> دون كتابته داخل الرمز! (ومرّر Some(&footer) عند استخدام Footer)
    let trusted = local::decrypt(key, &untrusted, &ClaimsValidationRules::new(), None, Some(tenant_id.as_bytes()))?;
    Ok(trusted.payload().to_string())
}
fn start_oidc_pkce_request() -> (String, String, String) {
    let (pkce_challenge, _pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (csrf_state, nonce) = (CsrfToken::new_random(), Nonce::new_random());
    (pkce_challenge.as_str().to_string(), csrf_state.secret().clone(), nonce.secret().clone())
}
fn build_auth_router(state: Arc<AuthState>) -> Router {
    Router::new().route("/me", get(|user: VerifiedUser| async move { user.sub })).with_state(state)
}
```

> **حزمة عملية:** جرّب اختبارات `PKCE S256` و`OIDC` و`JWT` و`PASETO` في [`examples/level-05-web-db`](../examples/level-05-web-db) (راجع `src/auth.rs` ومسار `GET /me` في `src/web.rs`).

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 6 (`validate_pkce_verifier` و`verify_pkce_challenge_ct` و`validate_oidc_callback` في [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs)، و`guard_jwt_header` و`RefreshTokenStore` و`JtiRevocationStore` و`JwksCache` و`AuthToken<State>` في [`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

**توقّع الخطأ القريب قبل القراءة:** لو حاول معالج استدعاء `delete_account` بمغلف مطالبات خام قبل استدعاء `validate(...)`، هل يُكتشف الخلل في وقت التشغيل أم يرفضه المترجم قبل بناء الثنائي أصلًا؟

### خطأ قريب (Near-Miss): تمرير مطالبات غير مُتحقَّق منها أو تزوير حالة `Typestate` مختومة

```rust
mod claim_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait ClaimStage: sealed::Sealed {}
    pub struct RawClaim(());
    pub struct CheckedClaim(());
    impl sealed::Sealed for RawClaim {} impl sealed::Sealed for CheckedClaim {}
    impl ClaimStage for RawClaim {} impl ClaimStage for CheckedClaim {}
    pub struct ClaimEnvelope<State: ClaimStage> { _sub: String, _state: PhantomData<fn() -> State> }
    impl ClaimEnvelope<RawClaim> { pub fn ingest(sub: &str) -> Self { Self { _sub: sub.into(), _state: PhantomData } } }
}

fn delete_account(_env: &claim_gate::ClaimEnvelope<claim_gate::CheckedClaim>) {}

let raw = claim_gate::ClaimEnvelope::ingest("attacker");
// ❌ تمرير مطالبات خام مباشرة دون المرور بدالة التحقق من التوقيع والمطالبات
delete_account(&raw); // E0308: expected `&ClaimEnvelope<CheckedClaim>`, found `&ClaimEnvelope<RawClaim>`
```

**لماذا يفشل؟** علامة **`PhantomData<fn() -> State>`** تجعل `ClaimEnvelope<RawClaim>` و`ClaimEnvelope<CheckedClaim>` نوعين مختلفين تمامًا وقت الترجمة (`E0308`) بصفر كلفة في الذاكرة ودون ادّعاء ملكية `State`؛ وبدمج الحقول الخاصة مع وحدة **`mod sealed { pub trait Sealed {} }`** وعلامات `RawClaim(())`/`CheckedClaim(())`، يستحيل على أي وحدة خارجية اصطناع `ClaimEnvelope<CheckedClaim>` أو تنفيذ `ClaimStage` لحالة مزوّرة.

## تشريح التوقيعات في مصادقة Rust من المبادئ الأولى (Rust Signature Anatomy)

### 1. `FromRequestParts<S>` وتفكيك `async fn` إلى `Pin<Box<dyn Future>>` (`BoxFuture`)

عندما تكتب مستخرج مصادقة في `Axum` (`impl<S> FromRequestParts<S> for VerifiedUser`)، كيف ينفّذ `Axum` دالة `async fn from_request_parts` داخل سمة (`trait`) قد تستعير `parts: &'a mut Parts` و`state: &'a S`؟
- في `Axum 0.7` (قبل استقرار RPITIT بالكامل مع قيد `+ Send`) كان الماكرو `#[async_trait]` يفكّ الدالة إلى **`BoxFuture<'a, Result<Self, Self::Rejection>>`** أي **`Pin<Box<dyn Future<Output = ...> + Send + 'a>>`**.
- في `Axum 0.8+` تستخدم السمة توقيعًا صريحًا يُرجع `impl Future<Output = Result<Self, Self::Rejection>> + Send`، بينما تظل طبقات **`tower::Service`** الديناميكية تستخدم **`Pin<Box<dyn Future<...> + Send>>`** (`BoxFuture`) عند الحاجة لتوحيد نوع `Future` عبر فروع مصادقة مختلفة.
- لماذا **`Pin`**؟ لأن `Future` المولَّد من `async` هو آلة حالة ذاتية الإشارة (قد تحتوي مؤشرات داخلية نحو `parts` أو متغيرات محلية)، و`Pin<Box<...>>` يضمن عدم تحريكها في الذاكرة أثناء الـ `poll`.
- لماذا **`+ Send`**؟ لأن منفّذ `Tokio` متعدد الخيوط قد ينقل مهمة HTTP بين الخيوط عبر نقاط `.await`.

> **مرجع الأساس ضمن المستوى 5:** راجع [الدرس 5.1](01-web-apis-axum-hyper-reqwest.md) لتفصيل ملكية `FromRequestParts<S>` (`&mut Parts` مقابل استهلاك `Request`) وتحليل ترويسة `Bearer` غير الحساسة لحالة الأحرف وفق `RFC 9110`؛ وهنا نركّز على قيد `Send + Sync` المطلوب لمشاركة مخزن إلغاء الرموز `RevocationStore` عبر خيوط `Tokio`.

#### خطأ قريب: إسقاط قيد `+ Sync` من كائن سمة `Arc<dyn RevocationStore + Send>` (`E0277`)

```rust
use std::sync::Arc;

trait RevocationStore {
    fn is_revoked(&self, jti: &str) -> bool;
}

fn require_send_sync<T: Send + Sync>(_: T) {}

// ❌ Arc<T> يتطلب T: Send + Sync ليكون Send؛ الاكتفاء بـ + Send وحده يمنع مشاركته بين خيوط Tokio
fn share_auth_state(store: Arc<dyn RevocationStore + Send>) {
    require_send_sync(store); // خطأ ترجمة E0277: `dyn RevocationStore + Send` cannot be shared between threads safely
}

let _ = share_auth_state;
```

**لماذا يفشل؟** لأن `Arc<T>` يمنح عدة خيوط مراجع مشتركة `&T` في الوقت نفسه، لذا لا يطبّق `Send + Sync` إلا عندما يكون `T: Send + Sync`. إسقاط `+ Sync` من `dyn RevocationStore` يُطلق `E0277` (`Sync` is not implemented)؛ أضف `+ Sync` إلى `Arc<dyn RevocationStore + Send + Sync>` أو كسمة فائقة `trait RevocationStore: Send + Sync`.

### 2. تمهيد ذاتي: `mod sealed` و `pub struct State(());` و `PhantomData<fn() -> State>` وقيود `Send + Sync`

يمنع نمط **`Typestate` المختوم** وصول رمز غير مُتحقَّق منه إلى معالج محمي **وقت الترجمة** وبصفر كلفة تشغيلية عبر ثلاث ركائز متكاملة (قراءة تعمّقية اختيارية في [الدرس 2.2](../level-02-domain-and-abstractions/02-typestate-and-invariants.md)):

| المفهوم | الشكل الآمن في Rust | الخطأ الذي يمنعه وقت الترجمة |
| --- | --- | --- |
| **سمة مختومة (`Sealed Trait`)** | `mod sealed { pub trait Sealed {} }` مع `pub trait ClaimStage: sealed::Sealed {}` | يمنع أي حزمة خارجية من تزوير حالة جديدة عبر `impl ClaimStage for FakeAdmin {}`. |
| **علامة حالة خاصة (`Private ZST`)** | `pub struct CheckedClaim(());` بدل `pub struct CheckedClaim;` | الحقل الخاص `()` يمنع أي كود خارجي من إنشاء `CheckedClaim` مباشرة (`E0451`) مع الحفاظ على حجم `0` بايت. |
| **شاهد التباين (`PhantomData`)** | `PhantomData<fn() -> State>` بدل `PhantomData<State>` | يعرّف شاهدًا غير مالك (متغيرًا طرديًا / Covariant) بلا `Drop Check` ولا يسرّب `!Send`/`!Sync` إلى `ClaimEnvelope<State>`. |

التطبيق الكامل القابل للتشغيل لهذه الركائز — بما فيها التحقق `assert_send_sync::<claim_gate::ClaimEnvelope<claim_gate::CheckedClaim>>()` — موجود في وحدة `mod claim_gate` ضمن المثال العملي أعلاه.

- **قيود `RevocationStore: Send + Sync` و `JwksProvider: Send + Sync` والتحديث غير الحاجب:**
  - **مشاركة حالة `Axum` وتصفير الأسرار:** لأن `Arc<AppState>` تُشارَك عبر جميع خيوط `Tokio`، يشترط المترجم أن تكون كائنات السمات (`&dyn RevocationStore`) والمزوّدات غير المتزامنة (`P: JwksProvider`) آمنة للنقل والمشاركة المتزامنة (`Send + Sync`)؛ كما يطبّق `AppState` (في `src/web.rs`) و`RevocationList` (في `src/auth/revocation.rs`) سمة **`ZeroizeOnDrop`** وحجب `fmt::Debug` (`[REDACTED]`) لمسح مفاتيح التوقيع والتعمية عند الإسقاط ومنع تسريبها في السجلات.
  - **تحديث `JWKS` بلا حجب:** لا تحجز أبدًا `std::sync::RwLock` عبر جلب شبكة `fetch_jwks` داخل مستخرج `async`؛ بل انشر لقطات الكاش كـ **`Arc<HashMap<String, JwkEntry>>`** عبر **`tokio::sync::watch`** للقراءة الحرة من القفل، وسلسِل التحديث البطيء خلف **`tokio::sync::Mutex<Option<std::time::Instant>>`** بساعة `MonotonicClock` (انظر [`src/auth/jwks.rs`](../examples/level-05-web-db/src/auth/jwks.rs)).

## المعايير الأربعة للهوية والرموز (OAuth 2.0، OIDC، JWT، PASETO)

### 1. `OAuth 2.0 Authorization Code + PKCE (S256)` و `OpenID Connect Core` (ملخّص تطبيقي)

- **التدفق المعتمد وحده (`RFC 9700`):** يُلغي معيار **OAuth 2.0 Security BCP** كلًا من **Implicit Flow** و **ROPC**، ويفرض **Authorization Code + PKCE (`S256`)** حتى على العملاء السريّين (**Confidential Clients**): يولّد العميل `code_verifier` عشوائيًا (`43..=128` محرفًا من أحرف `unreserved`)، ويحسب التحدي بالمعادلة **`code_challenge = BASE64URL_NOPAD(SHA256(ASCII(code_verifier)))`**، ويقارن التحدي عند التبادل بزمن ثابت دون خروج مبكر (مع رفض `plain` ومطابقة `redirect_uri` حرفيًا `==`).
- **`ID Token` مقابل `Access Token` ومفتاح الهوية `(iss, sub)`:** يثبت `ID Token` هوية المستخدم لتطبيقك ولا يُمرَّر لـ APIs خارجية، بينما يفوّض `Access Token` الوصول للـ Resource Server. اربط حساب المستخدم في قاعدة بياناتك دائمًا بالزوج **`(iss, sub)` معًا** (وليس `sub` وحده أبدًا) لمنع **Account Takeover** عند تعدّد مزوّدي الهوية (`IdPs`).
- **دور `state` و `nonce` باختصار:** يربط **`state`** (عشوائي `256-bit` في `HttpOnly; SameSite=Lax` Cookie) استجابة `/callback` بنفس المتصفح ضد **Login CSRF**، بينما يُوقَّع **`nonce`** داخل `ID Token` لمنع إعادة تشغيله (**Replay**) *(قراءة تعمّقية اختيارية في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md))*.

### 1ب. مرساة مفاهيمية: التأطير مسبوق الطول (`PAE`) ضد غموض اللصق

توقيع أو تجزئة حقول ملتصقة (`"ab" + "c"` مقابل `"a" + "bc"`) ينهار بسبب **غموض اللصق**؛ لذلك يسبق **`PAE`** (في `PASETO v4` ومفاتيح `api_keys.rs`) عدد القطع وطول كل قطعة بـ `u64::to_le_bytes()` لجعل الترميز متباينًا (`Injective`). للتشريح السلكي والمثال التنفيذي الكامل لـ `PAE` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

### 2. تدوير `JWKS` غير المتماثل بلقطات `watch` وتحصين التحديث (`Anti-DoS Cooldown`)

يوضح المخطط التالي بوابات التحقق المتسلسلة قبل منح المعالج كائن `ClaimEnvelope<CheckedClaim>` المختوم:

```text
Authorization: Bearer <jwt>  (مطابقة Bearer دون حساسية لحالة الأحرف - RFC 9110)
  ├─► 1. Pre-Lookup Gate: alg ∈ {EdDSA} (لا none/HS256) + typ == at+jwt + safe kid
  │      (يرفض الهجمات قبل لمس الكاش حتى لا تُحرَق نافذة التبريد!)
  ├─► 2. Fast Path (Lock-Free): Arc<HashMap<kid, JwkEntry>> عبر tokio::sync::watch
  │      └─► عند غياب kid -> Slow Path (Single-Flight Mutex + Instant Cooldown)
  ├─► 3. Crypto & Claims: تثبيت entry.alg + iss/aud/azp + nbf<exp + iat + max_age
  ├─► 4. Fail-Closed jti Check: retention_leeway >= val.leeway ثم is_revoked_at(now-leeway)
  └─► 5. Affine Typestate: ClaimEnvelope<RawClaim> ──validate()──► ClaimEnvelope<CheckedClaim> (للمعالج فقط)
```

- **تدوير `JWKS` غير المتماثل (`Ed25519`/`EdDSA`) بلقطات حرة من القفل وتحصين التحديث (`Anti-DoS Cooldown`):** تخزّن مجموعة `JWKS` **المفاتيح العامة غير المتماثلة فقط** (مثل `Ed25519` مع `alg = EdDSA` — لا تُخزّن مفاتيح `HS256` متماثلة داخل `JWKS` أبدًا) داخل لقطة `Arc<HashMap<String, JwkEntry>>` منشورة عبر **`tokio::sync::watch`**، ويرفض الباني أي `kid` مبدئي فارغ أو غير آمن أو مكرر بفشل مغلق عند الإقلاع. عند ورود طلب:
  1. **قائمة سماح الخوارزميات وفحص `kid` الآمن قبل الكاش (`Pre-Lookup Gate`):** قبل أي قراءة من `watch` أو دخول إلى `refresh_gate`، ارفض فورًا `alg: none` وأي خوارزمية غير مدرجة في قائمة السماح الصريحة (`EdDSA` فقط) وروابط `jku`/`x5u`، وارفض أي `kid` فارغ أو غير آمن (`"."` أو `".."` أو محارف خارج `[A-Za-z0-9._-]` أو أطول من 128 بايت). هذا الحارس يمنع إرسال رموز `HS256` بـ `kid` عشوائي لإطلاق `fetch_jwks` أو حرق نافذة التبريد.
  2. **المسار السريع (بلا انتظار):** يقرأ الطلب أحدث لقطة `Arc` من `watch`، ويثبّت `header.alg == entry.alg` ضد المفتاح الموثوق، ويتحقق من توقيع `Ed25519` مباشرةً حتى لو كان هناك تحديث `JWKS` شبكي بطيء قيد التنفيذ في مهمة أخرى.
  3. **المسار البطيء (أحادي الرحلة + تبريد رتيب وآمن ضد الإلغاء):** عند غياب `kid`، تنتظر المهام المتنافسة خلف **`tokio::sync::Mutex<Option<Instant>>`**، فتعيد فحص اللقطة بعد أخذ القفل (**Single-Flight Deduplication**)، ثم تفحص مدة التبريد بساعة رتيبة (**`Instant`**) لتجنّب قفزات **NTP** ومنع **تضخيم الحرمان من الخدمة (`DoS Amplification`)**. ميّز بوضوح بين حالتين عند **`fetch_jwks().await`**:
     - **إلغاء المستقبل قبل اكتمال `.await` (`Cancel-Safety`):** لا تختم `last_refresh` قبل `.await`؛ فإذا أُسقط المستقبل تحت `TimeoutLayer` يظل `last_refresh` دون تغيير ويستطيع الطلب التالي إعادة المحاولة فورًا دون حظر.
     - **اكتمال `.await` بفشل شبكي أو حمولة مشوَّهة:** اختم `last_refresh = Some(clock.now())` **فور عودة `.await`** قبل معالجة الخطأ (`?`) وقبل فحص الحمولة — فترك التبريد مفتوحًا عند تعطل مزوّد الهوية أو عودة `JWKS` فارغًا/مكررًا يتيح لطلبات `kid` مجهولة إغراق المزوّد المعطَّل. وبعد ختم التبريد، **ارفض القوائم الفارغة (`[]`) أو أي `kid` فارغ أو غير آمن أو مكرر قبل `send_replace`** حتى تبقى اللقطة الصالحة المخزَّنة فعّالة دون انقطاع.

### 3. اختيار `JWT` مقابل `PASETO v4` وعقد `RFC 8725` وإلغاء `jti`

- **قاعدة الاختيار السريعة (`JWT` مقابل `PASETO v4`):**
  - اختر **`JWT` (`RFC 7519` / `RFC 8725`)** حصرًا للتكامل الخارجي مع **OIDC** ومزوّدي الهوية (`IdPs`) مع تثبيت الخوارزمية على الخادم.
  - اختر **`PASETO v4`** (`v4.local` مع `PasetoLocalOutboundNonce` الخطّي الذي يُستهلك بالملكية في `seal_paseto_v4_local` لمنع إعادة استخدام الـ `nonce` وقت الترجمة و `PasetoLocalInboundNonce` للتحليل الوارد المعاد تصديرهما في `src/auth/paseto.rs`، و `v4.public` بـ `Ed25519` مع `ImplicitAssertion`) للرموز الداخلية (`First-Party`) لإلغاء مرونة الخوارزمية جذريًا *(المقارنة الكاملة في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md))*.

#### أ) ملخّص عقد `RFC 8725` في `token-primitives`

- **توحيد عقد `RFC 8725` في [`examples/token-primitives/src/jwt/mod.rs`](../examples/token-primitives/src/jwt/mod.rs):** تفرض الحزمة فحص `iss` و`aud`/`azp`، وتطبيع `header.typ`، ورفض `crit` و`null` الصريح (`deserialize_non_null_u64`/`deserialize_non_null_string`).
- **ثوابت النافذة الزمنية والمرجعية:** تطبّق `validate_jwt_temporal_claims` سقفي **`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`** و **`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`** *(راجع مصفوفة الهجمات في [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) والتشريح السلكي في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md))*.

#### ب) إلغاء `jti` الشامل لهامش الساعة (`claims.exp + leeway`)

يظل رمز `JWT` مقبولًا لدى المحقّق طوال نافذة `[claims.exp, claims.exp + val.leeway)` (30 ثانية مع سقفنا القياسي، أو 60 ثانية إن تُرك افتراضي `jsonwebtoken`). أي مخزن يُقلّم القيد عند `claims.exp` يبعث الرمز الملغى حيًّا خلال تلك النافذة؛ أغلق الفجوة بأربع خطوات (مطابقة لـ `src/auth/revocation.rs`):

1. **الاحتفاظ المحدود والتعمية والتصفير:** تحفظ `RevocationList` بصمات `jti` المعمّاة (`BlindedKey<JwtRevocationDomain>` عبر `KeyBlinder`) في `BoundedTtlStore` (`OverflowPolicy::RejectOnFull`) حتى `claims.exp.saturating_add(max_leeway_secs)` (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`)، وتصرّح بالهامش عبر `RevocationStore::retention_leeway_secs()` مع تطبيق **`ZeroizeOnDrop`** وحجب `Debug` (`[REDACTED]`).
2. **اختصار `jti` المنتهي والتعافي من التشبّع:** تختصر `revoke_until_at` أي `jti` انقضت نافذة احتفاظه (`retain_until_unix <= now_unix`) فورًا دون قفل أو استهلاك سعة؛ وعند امتلاء السعة يدخل المسار السريع الذرّي (`AtomicU64`) وضع الفشل المغلق، ويتعافى تلقائيًا من التشبّع المؤقت عند بلوغ `prune_expired(now_unix)` علامة `saturated_until_unix` (بينما يبقى تعذّر الإلغاء الدائم في `permanent_saturated`).
3. **فحص تطابق الهامش بفشل مغلق قبل الاستعلام:** إذا كان `revocations.retention_leeway_secs() < val.leeway`، ارفض الطلب فورًا بـ **`RevocationLeewayMismatch`** (أو `500 Internal Server Error` في المستخرج) **قبل** استدعاء `is_revoked_at`؛ فكل مخزن خارجي يجب أن يضمن الاحتفاظ حتى `claims.exp + leeway` أو يفشل مغلقًا.
4. **الإزاحة الخلفية في المحقّق (`Verifier Lookback`):** اضبط `val.leeway = 30` صراحةً، وارفض أي `jti` فارغ أو ملغًى بفشل مغلق عبر `is_revoked_at(&claims.jti, now_unix.saturating_sub(val.leeway))`.

> **تنبيه تعدّد النسخ (`Multi-Replica`):** قائمة `RevocationList` في الذاكرة المحلية لا تتشارك بين نسخ الخدمة المتعددة (Pods/Replicas)؛ في الإنتاج متعدد النسخ انقلها إلى مخزن مشترك سريع (مثل Redis بـ TTL لا يقل عن `claims.exp + max_leeway_secs`) أو زامنها عبر بث أحداث (`Pub/Sub`).

#### ج) الربط بالمُرسِل (`DPoP`/`mTLS`) وتدوير `Refresh Token`

- **ملاحظات إنتاجية متقدمة (`DPoP`/`mTLS` و`Footer` في `pasetors`):** في الأنظمة الحساسة (المالية/الإدارية) لا تكفي رموز `Bearer` وحدها لأن سرقة الرمز تتيح إعادة استخدامه؛ قيّد الرمز بالمُرسِل عبر **`DPoP` (RFC 9449)** أو **`mTLS`**. وعند استخدام **`Footer`** في **`pasetors`** (مثل تمرير `kid` أو بيانات وصفية غير مشفّرة)، مرّر كائن **`Footer`** صراحةً للتحقق التشفيري منه لأن الـ `Footer` يدخل في مصادقة `PAE`.
- **تدوير `Refresh Token` وكشف إعادة الاستخدام (`Reuse Detection`):** اجعل `Access Token` قصير العمر (5–15 دقيقة) و`Refresh Token` أحادي الاستخدام يُدوَّر مع كل تجديد ضمن **عائلة رموز (`token_family_id`)** في قاعدة البيانات (مثل `sqlx`/`libsql` من الدرس 5.2). إذا أُعيد تقديم `Refresh Token` سبق استهلاكه، فهذا مؤشر سرقة مؤكد -> **أبطِل العائلة كلها فورًا** وأجبر المستخدم على إعادة الدخول.

### 4. متى تستخدم `FromRequestParts` مقابل `tower::Layer` في `Axum`؟

- **استخدم مستخرج `FromRequestParts<S>` (`VerifiedUser` / `AdminClaims`):** عندما تريد أن يصرّح توقيع المعالج نفسه بنوع الهوية المطلوبة؛ أي مسار يطلب `VerifiedUser` يُجبر وقت الترجمة على التحقق، والمسارات العامة ببساطة لا تطلب المستخرج.
- **استخدم طبقة `tower::Layer` (`middleware::from_fn_with_state`):** عندما تريد سياسة شاملة على مجموعة مسارات فرعية (`Router::nest("/api", ...).route_layer(...)`) مثل التحقق من المفتاح، حقن `VerifiedUser` في `req.extensions_mut()`، أو ربط تقييد المعدل بمعرّف المستأجر قبل وصول الطلب للمعالج.

> **الخطوة التالية:** لدراسة معمارية مفاتيح API الإنتاجية والتدوير بلا توقف (`src/api_keys.rs`) والمصفوفة المقارنة لأساليب الوصول الحديثة السبعة (`HMAC`، `DPoP`، `mTLS`، `WebAuthn`، و`Webhooks`)، انتقل إلى [الدرس 5.3ب: معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز وصول قصير العمر (`JWT`/`PASETO`) و`Refresh Token` مُخزَّن خادميًا؟** لأن الرمز عديم الحالة (`Stateless`) يلغي رحلة قاعدة البيانات في كل طلب API (قابلية توسع عالية)، بينما يظل `Refresh Token` في قاعدة البيانات نقطة التحكم الفورية للإلغاء وتدوير الجلسات.
- **أين تتوقف الرموز عديمة الحالة؟** إذا طردت موظفًا أو أُبلغ عن سرقة جهاز، يظل الـ `Access Token` صالحًا حتى ينتهي `exp` ما لم تحتفظ بـ **قائمة إلغاء قصيرة (`jti` denylist)** في كاش سريع أو تستخدم جلسات خادمية (`Opaque Session ID` في `Redis`/`redb`) للعمليات فائقة الحساسية (التحويلات المالية، لوحات الإدارة).

## خطأ شائع

> **الخطأ:** قراءة حقل `alg` من رأس الـ `JWT` وتمريره لدالة التحقق، أو الاكتفاء بتجاهل `PKCE` في العملاء الخادميين (Confidential Clients)، أو تخزين `Refresh Token` طويل العمر في `localStorage` المكشوف لأي ثغرة XSS.
> **التصحيح:** ثبّت خوارزمية التحقق صراحةً في إعدادات الخادم (`Algorithm::EdDSA` أو `Algorithm::RS256`، أو استخدم `PASETO v4` للرموز الداخلية)، فرض **PKCE `S256`** على جميع العملاء (وفق **RFC 9700**)، واحفظ `Refresh Token` في **`HttpOnly; Secure; SameSite=Lax/Strict` Cookie** مع تدوير وكشف إعادة الاستخدام.

## توقّع النتيجة

ماذا يطبع البرنامج التالي عند محاولة استخدام `Refresh Token` قديم للمرة الثانية بعد تدويره؟

```rust
use std::collections::HashSet;

struct RefreshFamily { current: &'static str, used: HashSet<&'static str>, revoked: bool }
impl RefreshFamily {
    fn rotate(&mut self, presented: &'static str, next: &'static str) -> &'static str {
        if self.revoked { return "family_revoked"; }
        if self.used.contains(presented) { self.revoked = true; return "reuse_detected_revoked_all"; }
        if presented != self.current { return "invalid_token"; }
        self.used.insert(presented);
        self.current = next;
        "rotated"
    }
}
let mut fam = RefreshFamily { current: "rt_1", used: HashSet::new(), revoked: false };
println!("{} | {} | {}", fam.rotate("rt_1", "rt_2"), fam.rotate("rt_1", "rt_3"), fam.rotate("rt_2", "rt_4"));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`rotated | reuse_detected_revoked_all | family_revoked`**؛ لأن إعادة تقديم `rt_1` بعد استهلاكه تكشف سرقة الرمز وتُبطل العائلة بأكملها، فلا يعود حتى `rt_2` الشرعي صالحًا ويُجبر المهاجم والضحية على إعادة المصادقة.
</details>

## تحدي

اكتب هيكل `PasetoGuard` يمثّل تحققًا مبسّطًا لـ **`PASETO v4.local`** مع **`ImplicitAssertion`**: يقبل فقط الرموز التي تبدأ بالبادئة `"v4.local."`، ويتحقق من تطابق وسم التشفير المحسوب من `(payload, implicit_tenant, secret_key)` بمقارنة ثابتة الزمن، ويرفض أي رمز يُمرَّر بمستأجر (`tenant`) مختلف حتى لو كانت الحمولة والسرّ متطابقين. أثبت القبول والرفض في `main`.

> **تنبيه تشفيري للتمرين:** دالة **`FNV-1a`** في الحل التعليمي أدناه **ليست دالة تجزئة تشفيرية ولا MAC آمنًا** (استُخدمت للتمرين فقط دون تبعيات خارجية؛ في الإنتاج استخدم `pasetors` بـ `BLAKE2b-256`). كما أن الفاصل `0xff` يمنع التداخل هنا **فقط لأن نصوص UTF-8 الصالحة (`&str`) لا يمكن أن تحتوي البايت `0xff`**، بخلاف **`PAE`** الحقيقي في PASETO الذي يعتمد **تأطير الطول (`Length-Prefixing`)** لدعم أي بايتات اعتباطية.

<details><summary>الحل المقترح</summary>

```rust
struct PasetoGuard { key: u64 }
impl PasetoGuard {
    // تعليمي فقط: FNV-1a ليس هاشًا تشفيريًا؛ والفاصل 0xff يعمل هنا فقط لأن &str (UTF-8) لا يحتوي 0xff بخلاف PAE الحقيقي
    fn tag(&self, payload: &str, implicit_tenant: &str) -> u64 {
        let mut h = 0xcbf29ce484222325u64 ^ self.key;
        for b in payload.bytes().chain([0xff]).chain(implicit_tenant.bytes()) {
            h = h.wrapping_mul(0x100000001b3) ^ u64::from(b);
        }
        h
    }
    fn seal(&self, payload: &str, implicit_tenant: &str) -> String { format!("v4.local.{payload}.{:016x}", self.tag(payload, implicit_tenant)) }
    fn open<'a>(&self, token: &'a str, implicit_tenant: &str) -> Result<&'a str, &'static str> {
        let body = token.strip_prefix("v4.local.").ok_or("unsupported version/purpose")?;
        let (payload, hex_tag) = body.rsplit_once('.').ok_or("malformed token")?;
        let expected = format!("{:016x}", self.tag(payload, implicit_tenant));
        if hex_tag.len() != expected.len() { return Err("invalid-mac"); }
        // مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
        let mut diff = 0u8;
        for (&a, &b) in hex_tag.as_bytes().iter().zip(expected.as_bytes()) { diff |= std::hint::black_box(a ^ b); }
        if std::hint::black_box(diff) == 0 { Ok(payload) } else { Err("auth tag or implicit assertion mismatch") }
    }
}
fn main() {
    let g = PasetoGuard { key: 0x51a7_9921_c0de_4411 };
    let tok = g.seal("sub=usr_7;exp=9999", "tenant-a");
    assert_eq!(g.open(&tok, "tenant-a"), Ok("sub=usr_7;exp=9999"));
    assert_eq!(g.open(&tok, "tenant-b"), Err("auth tag or implicit assertion mismatch"));
    assert_eq!(g.open(&format!("{tok}{}", "0".repeat(256)), "tenant-a"), Err("invalid-mac"));
    assert_eq!(g.open("v2.public.abc.00", "tenant-a"), Err("unsupported version/purpose"));
    println!("PasetoGuard verified");
    // PasetoGuard verified
}
```

</details>

---

- اعتمد **OAuth 2.0 Authorization Code + PKCE (`S256`)** ومطابقة حرفية لـ `redirect_uri` مع **`state` + `nonce`** في **OIDC** وتدوير **JWKS** الديناميكي المحمي بحارس التبريد (`Cooldown`) والمثبَّت بـ `kid` و`entry.alg` دون الوثوق بـ `jku`/`x5u`.
- ثبّت خوارزمية **`JWT`** صراحةً على الخادم مع `iss`/`aud`/`exp`/`nbf` وفحص إلغاء **`jti`** بفشل مغلق مع تقليم **TTL** وتدوير **`Refresh Token`** بكشف إعادة الاستخدام، وفضّل **`PASETO v4`** مع **`ImplicitAssertion`** للرموز الداخلية لإلغاء ثغرات مرونة الخوارزمية جذريًا.
- ادمج المصادقة في **`Axum`** و **`Tower`** عبر **`FromRequestParts<S>`** ونمط **`Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> State>`)** مع احترام قيد **`Pin<Box<dyn Future + Send>>`** لضمان سلامة الخيوط ومنع وصول أو تزوير الرموز غير المُتحقَّق منها وقت الترجمة.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
