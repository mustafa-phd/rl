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

قبل إصدار أي رمز وصول، يفرض RFC 7636 طول code_verifier بين `43..=128` محرفًا من أحرف unreserved فقط، ومطابقة التحدّي S256 بزمن ثابت عبر **`PkceS256Hasher`** مع ربط `state` و`nonce` (وتُفوَّض التجزئة الفعلية إلى `derive_pkce_s256_challenge` و`verify_pkce_s256` في [`examples/level-05-web-db/src/auth/pkce.rs`](../examples/level-05-web-db/src/auth/pkce.rs)):

```rust
use std::hint::black_box;

trait PkceS256Hasher { fn derive_s256(&self, verifier: &str) -> String; }

fn verify_pkce_s256<H: PkceS256Hasher>(hasher: &H, v: &str, expected: &str) -> Result<(), &'static str> {
    let valid = (43..=128).contains(&v.len())
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if !valid { return Err("invalid RFC 7636 verifier"); }
    let derived = hasher.derive_s256(v);
    let eq = derived.len() == expected.len()
        && black_box(derived.bytes().zip(expected.bytes()).fold(0u8, |d, (x, y)| d | black_box(x ^ y))) == 0;
    if !eq { return Err("pkce mismatch"); }
    Ok(())
}

fn verify_oidc_callback(exp_st: &str, got_st: &str, exp_nc: &str, got_nc: &str) -> Result<(), &'static str> {
    if exp_st.is_empty() || got_st != exp_st { return Err("oidc state mismatch"); }
    if exp_nc.is_empty() || got_nc != exp_nc { return Err("oidc nonce mismatch"); }
    Ok(())
}

struct KnownVectorS256; // متجه RFC 7636 الرسمي؛ في الإنتاج استدعِ token_primitives::derive_pkce_s256_challenge
impl PkceS256Hasher for KnownVectorS256 {
    fn derive_s256(&self, v: &str) -> String {
        match v { "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(), _ => "".into() }
    }
}

let (v, c) = ("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
assert_eq!(verify_pkce_s256(&KnownVectorS256, v, c), Ok(()));
assert!(verify_pkce_s256(&KnownVectorS256, "too-short", c).is_err());
assert_eq!(verify_oidc_callback("st-1", "st-1", "n-77", "n-77"), Ok(()));
assert!(verify_oidc_callback("st-1", "st-evil", "n-77", "n-77").is_err());
println!("PKCE S256 & OIDC state/nonce guard verified");
// PKCE S256 & OIDC state/nonce guard verified
```

### 2) تدوير مفاتيح التوقيع بحارس تبريد وسجل حظر محدود بـ `TTL` (نموذج `Webhook` و`DPoP` متماثل البنية)

**نقطة فحص ذهنية قبل الانتقال إلى تدوير المفاتيح:**
- **لماذا فشل مغلق قبل إصدار الرمز؟** رفض `code_verifier` خارج النطاق `43..=128` أو عدم تطابق `state`/`nonce` يمنع اعتراض رمز التفويض (PKCE)، وهجوم `Login CSRF` (`state`)، وإعادة تشغيل `ID Token` (`nonce`) قبل لمس طبقة الجلسة.
- **ما الخطر المشترك عند تدوير المفاتيح عن بُعد؟** سواء كنت تجلب مفاتيح `JWKS` لرموز `JWT` أو مفاتيح توقيع **`Webhook`** لشريك خارجي، فإن طلبًا بمعرّف مفتاح مزوّر يمكنه إطلاق **Cache-Busting DoS** ما لم تحمِ المسار ببوابة فحص مسبقة وحارس تبريد (`cooldown_secs`).
- **المرجع التنفيذي الكامل لـ `JWKS` و`jti`:** يختبر [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) مسارات `PKCE S256` وتبريد `JWKS` وتقليم `jti` ببدائيات تشفيرية فعلية.

لترسيخ نقل المبدأ عبر النطاقات، نُطبّق الثوابت المعمارية نفسها هنا على خطوتين. أولًا نُحصّن بوابة الفحص المسبقة (`Pre-Lookup Gate`) التي تتحقّق من الخوارزمية المسموحة وسلامة معرّف الموقّع قبل لمس الكاش أو إطلاق أي طلب شبكة:

```rust
fn is_safe_signer_id(id: &str) -> bool {
    !id.is_empty() && id != "." && id.len() <= 128 && !id.contains("..")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn pre_lookup_gate(id: &str, scheme: &str) -> Result<(), &'static str> {
    if scheme != "Ed25519" || !is_safe_signer_id(id) { return Err("rejected input"); }
    Ok(())
}

assert_eq!(pre_lookup_gate("wh-01", "Ed25519"), Ok(()));
assert!(pre_lookup_gate("u", "HS256").is_err() && pre_lookup_gate("../x", "Ed25519").is_err());
```

بعد تمرير المدخل عبر بوابة الفحص المسبقة، تدير حلقة المفاتيح **`WebhookKeyRing`** التحديث الشبكي بحارس تبريد زمني وتجهيز مرحلي (`staged`):
- **ختم التبريد قبل فحص الخطأ:** يُسجَّل `last_sync = Some(now)` فور عودة `fetch()` حتى لا تتحوّل أعطال المزوّد إلى عاصفة إعادة محاولة.
- **التجهيز المرحلي (`staged`):** نتحقّق من خلوّ اللقطة الجديدة من التكرار أو المعرّفات غير الصالحة قبل استبدال `self.signers`، فتبقى اللقطة الصالحة فعّالة عند أي فشل.

```rust
use std::{cell::Cell, collections::HashMap};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum SigScheme { Ed25519 }

struct WebhookKeyRing {
    signers: HashMap<&'static str, (SigScheme, u64)>, cooldown: u64, last_sync: Option<u64>,
}

impl WebhookKeyRing {
    fn sync_and_resolve<F>(&mut self, id: &str, now: u64, fetch: F) -> Result<(SigScheme, u64), &'static str>
    where F: FnOnce() -> Result<Vec<(&'static str, SigScheme, u64)>, &'static str> {
        if let Some(&entry) = self.signers.get(id) { return Ok(entry); }
        if self.last_sync.is_some_and(|t| now.saturating_sub(t) < self.cooldown) {
            return Err("cooldown");
        }
        let fetched = fetch();
        self.last_sync = Some(now); // ختم التبريد فور الجلب قبل فحص الخطأ أو الحمولة
        let fetched = fetched?;
        if fetched.is_empty() { return Err("empty keyring"); }
        let mut staged = HashMap::with_capacity(fetched.len());
        for (sid, s, fp) in fetched {
            if sid.is_empty() || staged.insert(sid, (s, fp)).is_some() { return Err("invalid keyring"); }
        }
        self.signers = staged;
        self.signers.get(id).copied().ok_or("unknown signer")
    }
}

let mut ring = WebhookKeyRing { signers: HashMap::from([("wh-01", (SigScheme::Ed25519, 9917))]), cooldown: 30, last_sync: None };
let fetches = Cell::new(0usize);
let e = ring.sync_and_resolve("wh-02", 1500, || {
    fetches.set(fetches.get() + 1);
    Ok(vec![("wh-01", SigScheme::Ed25519, 9917), ("wh-02", SigScheme::Ed25519, 4242)])
}).unwrap();
assert_eq!((e, fetches.get(), ring.sync_and_resolve("wh-bad", 1505, || Ok(vec![])).is_err()), ((SigScheme::Ed25519, 4242), 1, true));
println!("Webhook keyring pre-lookup allowlist & cooldown rotation verified");
// Webhook keyring pre-lookup allowlist & cooldown rotation verified
```

**ثوابت التبريد وسجل الحظر الشامل لهامش الساعة (تُطبَّق بالمبدأ نفسه على `JWKS` وإلغاء `jti`):**
- **قائمة السماح قبل البحث (`Pre-Lookup Allowlist`):** رفض الخوارزمية غير المسموحة أو المعرّف غير الآمن قبل لمس الكاش أو استدعاء `fetch` يمنع المهاجم من حرق نافذة التبريد.
- **ختم التبريد فور الجلب (`last_sync_tick = Some(now_tick)`):** يُسجَّل التوقيت قبل فحص الخطأ (`?`) أو فراغ الحمولة، ثم تُفحص اللقطة الجديدة كاملةً في `staged` قبل استبدال الكاش، فلا تتحوّل أعطال المزوّد (`503`) إلى عاصفة إعادة محاولة ولا يُمسح الكاش الصالح.
- **سقف الاحتفاظ بهامش الساعة (`exp + skew_leeway_secs`):** حذف قيد الحظر عند `exp` وحده قبل انقضاء هامش انحراف الساعة (`30s`) يبعث برهانًا أو رمزًا ملغًى للحياة ("Zombie Proof / Zombie Token")؛ كما يثبت `DpopReplayGuard` أدناه (والمختبر الكامل لـ `jti` في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs)):

```rust
use std::collections::HashMap;

struct DpopReplayGuard { blocked: HashMap<&'static str, u64>, leeway: u64 }

impl DpopReplayGuard {
    fn block_until(&mut self, id: &'static str, exp: u64) {
        let until = exp.saturating_add(self.leeway);
        self.blocked.entry(id).and_modify(|u| *u = (*u).max(until)).or_insert(until);
    }
    fn is_blocked_at(&self, id: &str, now: u64) -> bool { self.blocked.get(id).is_some_and(|&u| now < u) }
    fn sweep_expired(&mut self, now: u64) -> usize {
        let before = self.blocked.len();
        self.blocked.retain(|_, until| *until > now);
        before - self.blocked.len()
    }
}

let mut guard = DpopReplayGuard { blocked: HashMap::new(), leeway: 30 };
guard.block_until("dpop-proof-1", 1400); // يُحتفَظ به حتى 1430 (exp + 30s leeway)
assert_eq!((guard.sweep_expired(1400), guard.is_blocked_at("dpop-proof-1", 1429), guard.sweep_expired(1430)), (0, true, 1));
println!("DPoP replay guard with clock-skew leeway retention verified");
// DPoP replay guard with clock-skew leeway retention verified
```

### 3) خط أنابيب المطالبات بـ `Typestate` المختوم (`ClaimEnvelope<RawClaim>` ← `ClaimEnvelope<CheckedClaim>`)

**ترابط مراحل التحقق قبل تسليم الهوية للمعالج:**
- **ختم المراحل داخل `mod sealed`:** نبدأ ببناء وحدة `claim_gate` المختومة بعلامتي `RawClaim(())` و`CheckedClaim(())` وشاهد `PhantomData<fn() -> S>` الذي يحافظ على `Send + Sync` للنقل بين خيوط `Tokio`.
- **تثبيت الخوارزمية وفحص المطالبات:** نفصل نموذج المطالبات الخام `RawJwt` وفحص السياسة (`Alg::EdDsa`، `iss`/`aud`، الزمن، `nonce`، وقائمة `jti`) حتى لا تتكدّس التعاريف في كتلة واحدة.

في الخطوة الأولى نُعرّف الهيكل المختوم `ClaimEnvelope<S>` ونتحقّق وقت الترجمة من أنه يطبّق `Send + Sync`:

```rust
mod claim_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait ClaimStage: sealed::Sealed {}
    pub struct RawClaim(());
    pub struct CheckedClaim(());
    impl sealed::Sealed for RawClaim {}
    impl sealed::Sealed for CheckedClaim {}
    impl ClaimStage for RawClaim {}
    impl ClaimStage for CheckedClaim {}
    pub struct ClaimEnvelope<S: ClaimStage> {
        sub: String, scope: String, _stage: PhantomData<fn() -> S>,
    }
    impl ClaimEnvelope<RawClaim> {
        pub fn ingest(sub: &str, scope: &str) -> Self { Self { sub: sub.into(), scope: scope.into(), _stage: PhantomData } }
        pub fn promote(self) -> ClaimEnvelope<CheckedClaim> { ClaimEnvelope { sub: self.sub, scope: self.scope, _stage: PhantomData } }
    }
    impl ClaimEnvelope<CheckedClaim> {
        pub fn info(&self) -> String { format!("{} {}", self.sub, self.scope) }
    }
}

fn assert_send_sync<T: Send + Sync>() {}
assert_send_sync::<claim_gate::ClaimEnvelope<claim_gate::CheckedClaim>>();
assert_eq!(claim_gate::ClaimEnvelope::ingest("usr_42", "orders:read").promote().info(), "usr_42 orders:read");
```

الآن نربط بوابة الانتقال بسياسة التحقق الفعلية لـ `RawJwt`:
- **تثبيت الخوارزمية قبل التوقيع:** رفض `Alg::None` وأي خوارزمية تخالف `pinned` يغلق هجوم خلط `EdDSA -> HS256`.
- **مطابقة الهوية والزمن و`jti`:** فحص `iss`/`aud` ونافذة `[nbf, exp)` و`nonce` ورفض أي `jti` فارغ أو ملغًى بفشل مغلق.

```rust
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Alg { EdDsa, Hs256, None }
struct RawJwt {
    alg: Alg, iss: &'static str, aud: &'static str,
    sub: &'static str, exp: u64, jti: &'static str,
}
fn validate_jwt(r: &RawJwt, pinned: Alg, now: u64, rev: &[&str]) -> Result<String, &'static str> {
    if r.alg == Alg::None || r.alg != pinned { return Err("disallowed algorithm"); }
    if r.iss != "https://idp.example.com" || r.aud != "api.example.com" {
        return Err("bad iss/aud");
    }
    if now >= r.exp || r.jti.trim().is_empty() || rev.contains(&r.jti) {
        return Err("expired or revoked");
    }
    Ok(r.sub.into())
}

let jwt = RawJwt { alg: Alg::EdDsa, iss: "https://idp.example.com", aud: "api.example.com", sub: "usr_42", exp: 2000, jti: "jti-900" };
let ok = validate_jwt(&jwt, Alg::EdDsa, 1500, &[]).unwrap();
assert_eq!(ok, "usr_42");
assert!(validate_jwt(&jwt, Alg::Hs256, 1500, &[]).is_err());
println!("sealed typestate verified: {ok}");
// sealed typestate verified: usr_42
```

### التكامل الإنتاجي في `Axum` + `Tower` مع `jsonwebtoken` و`pasetors` و`oauth2`/`openidconnect`

**كيف يترجم نموذج `Typestate` السابق إلى خادم `Axum` إنتاجي؟**
- **إلغاء المسارات غير المحمية وقت الترجمة:** أي معالج يطلب مستخرج هوية مُغلَّفًا مثل `VerifiedUser` أدناه (أو `AuthenticatedUser` في `GET /me` داخل [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)) يجبر `Axum` على تشغيل `FromRequestParts` قبل تنفيذ سطر واحد من منطق العمل.
- **قراءة `JWKS` بلا أقفال كتابة:** استخدام `tokio::sync::watch::Sender<Arc<HashMap<...>>>` يعزل المسار السريع عن قفل `refresh_gate` (المبني على `Instant` الرتيب ضد قفزات `NTP`).
- **تطابق هامش الإلغاء بفشل مغلق (`Fail-Closed`):** إذا كان `retention_leeway_secs() < val.leeway` يُرجع المستخرج `500` فورًا بدل السماح بقبول رمز مُلغى.

#### أ) حالة المصادقة وبوابة فحص الترويسة قبل `JWKS`

تُغلق البوابة الأولى ترويسة `JWT` قبل لمس الشبكة أو ذاكرة مفاتيح `JWKS`، فتفرض خوارزميةً مسموحةً ومعرّف مفتاح `kid` صالحًا وتُخزّن مفاتيح التحقق داخل حالة المصادقة المشتركة:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio و serde و jsonwebtoken و pasetors]
use axum::http::StatusCode;
use jsonwebtoken::{Algorithm, DecodingKey, Header};
use std::{collections::HashMap, sync::Arc};

struct JwksEntry { alg: Algorithm, key: DecodingKey }
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
    fn retention_leeway_secs(&self) -> u64;
}
struct AuthState {
    jwks_tx: tokio::sync::watch::Sender<Arc<HashMap<String, JwksEntry>>>,
    refresh_gate: tokio::sync::Mutex<Option<std::time::Instant>>,
    revocations: Arc<dyn RevocationStore>,
}
#[derive(serde::Deserialize)]
struct AccessClaims { sub: String, iss: String, iat: u64, exp: u64, nbf: u64, jti: String }
struct VerifiedUser { iss: String, sub: String }

fn validate_bearer_header(header: Header) -> Result<String, StatusCode> {
    if header.alg != Algorithm::EdDSA { return Err(StatusCode::UNAUTHORIZED); }
    let norm_typ = header.typ.as_deref().and_then(|t| t.strip_prefix("application/").or(Some(t)));
    if !norm_typ.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    header.kid.filter(|k| !k.is_empty() && k != "." && k.len() <= 128 && !k.contains("..")
        && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))).ok_or(StatusCode::UNAUTHORIZED)
}
```

**عزل بوابة الترويسة عن مستخرج `FromRequestParts`:** فحص `Algorithm::EdDSA` وتطبيع `at+jwt` وسلامة `kid` قبل لمس `jwks_tx` يمنع استنزاف التبريد؛ ثم يستنسخ المستخرج `Arc` من `jwks_tx.borrow()` بلا أقفال كتابة، ويثبّت `pinned_alg` ويفحص الزمن وتطابق `retention_leeway_secs` بفشل مغلق:

```rust
// [خارجي: يتطلب axum = "0.8" و axum_extra و jsonwebtoken]
use axum::{extract::FromRequestParts, http::{request::Parts, StatusCode}};
use axum_extra::{headers::{authorization::Bearer, Authorization}, TypedHeader};
use jsonwebtoken::{decode, decode_header, Validation};

impl FromRequestParts<std::sync::Arc<AuthState>> for VerifiedUser {
    type Rejection = StatusCode;
    async fn from_request_parts(parts: &mut Parts, state: &std::sync::Arc<AuthState>) -> Result<Self, Self::Rejection> {
        let TypedHeader(Authorization(b)) = TypedHeader::<Authorization<Bearer>>::from_request_parts(parts, state)
            .await.map_err(|_| StatusCode::UNAUTHORIZED)?;
        let kid = validate_bearer_header(decode_header(b.token()).map_err(|_| StatusCode::UNAUTHORIZED)?)?;
        let snap = std::sync::Arc::clone(&*state.jwks_tx.borrow());
        let (alg, key) = snap.get(&kid).map(|e| (e.alg, e.key.clone())).ok_or(StatusCode::UNAUTHORIZED)?;
        let mut val = Validation::new(alg);
        val.leeway = 30;
        val.validate_nbf = true;
        val.set_issuer(&["https://idp.example.com"]);
        val.set_audience(&["api.example.com"]);
        val.set_required_spec_claims(&["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]);
        let c = decode::<AccessClaims>(b.token(), &key, &val).map_err(|_| StatusCode::UNAUTHORIZED)?.claims;
        let now = 1_700_000_100; // في الإنتاج: SystemTime::now()
        if c.nbf >= c.exp || c.exp <= c.iat || c.exp.saturating_sub(c.iat) > 900
            || now.saturating_sub(c.iat) > 900 || c.iat > now.saturating_add(val.leeway) { return Err(StatusCode::UNAUTHORIZED); }
        if state.revocations.retention_leeway_secs() < val.leeway {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        if c.jti.trim().is_empty() || state.revocations.is_revoked_at(&c.jti, now.saturating_sub(val.leeway)) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(VerifiedUser { iss: c.iss, sub: c.sub })
    }
}
```

#### ب) فك تشفير `PASETO v4.local` بربط `Implicit Assertion`، وبدء `OIDC PKCE`، وربط `Router`

- **تطبيع `header.typ` والنافذة الزمنية:** يسمح `RFC 9068` بـ `at+jwt` أو `application/at+jwt`، وتطابق فحوص `nbf < exp` و`iat <= now + leeway` وسقف العمر المشبع (`exp - iat <= max_age` و`now - iat <= max_age`) دالة `token_primitives::validate_jwt_temporal_claims`.
- **الجلسات الداخلية عبر `PASETO v4.local`:** يُربط `tenant_id` عبر `Implicit Assertion` (`Option<&[u8]>`) في وسوم المصادقة دون كتابته داخل الحمولة المكشوفة، بينما يُنشئ `OIDC + PKCE S256` تحدّيًا عشوائيًا مع `state` و`nonce`:

```rust
// [خارجي: يتطلب axum = "0.8" و pasetors = "0.7" و oauth2 و openidconnect]
use pasetors::{claims::ClaimsValidationRules, errors::Error, keys::SymmetricKey, local, token::UntrustedToken, version4::V4, Local};

fn verify_paseto_v4_local(tok: &str, key: &SymmetricKey<V4>, tenant: &str) -> Result<String, Error> {
    let untrusted = UntrustedToken::<Local, V4>::try_from(tok)?;
    let rules = ClaimsValidationRules::new();
    Ok(local::decrypt(key, &untrusted, &rules, None, Some(tenant.as_bytes()))?.payload().to_string())
}
fn build_auth_router(state: std::sync::Arc<AuthState>) -> axum::Router {
    axum::Router::new().route("/me", axum::routing::get(|u: VerifiedUser| async move { u.sub })).with_state(state)
}
```

> **حزمة عملية:** جرّب اختبارات `PKCE S256` و`OIDC` و`JWT` و`PASETO` في [`examples/level-05-web-db`](../examples/level-05-web-db) (راجع `src/auth.rs` و`src/web.rs`).
> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 6 في [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) و[`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

**توقّع الخطأ القريب قبل القراءة:** لو حاول معالج استدعاء `delete_account` بمغلف مطالبات خام قبل استدعاء `validate(...)`، هل يُكتشف الخلل في وقت التشغيل أم يرفضه المترجم قبل بناء الثنائي أصلًا؟

### خطأ قريب (Near-Miss): تمرير مطالبات غير مُتحقَّق منها أو تزوير حالة `Typestate` مختومة

إذا حاول معالج حساس مثل `delete_account` قبول مغلف مطالبات خام `ClaimEnvelope<RawClaim>` قبل مروره عبر بوابة التحقق، يرفضه نظام الأنواع وقت الترجمة بخطأ `E0308`:

```rust
mod claim_gate {
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait ClaimStage: sealed::Sealed {}
    pub struct RawClaim(());
    pub struct CheckedClaim(());

    impl sealed::Sealed for RawClaim {}
    impl sealed::Sealed for CheckedClaim {}
    impl ClaimStage for RawClaim {}
    impl ClaimStage for CheckedClaim {}

    pub struct ClaimEnvelope<State: ClaimStage> {
        _sub: String, _state: PhantomData<fn() -> State>,
    }
    impl ClaimEnvelope<RawClaim> {
        pub fn ingest(sub: &str) -> Self { Self { _sub: sub.into(), _state: PhantomData } }
    }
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

قد يظن المبرمج أن إضافة `+ Send` وحدها تكفي لمشاركة مخزن الإلغاء عبر `Arc` بين مهام `Tokio`، لكن `Arc<T>` يمنح مراجع مشتركة `&T` من عدة خيوط معًا، لذا يفشل الترجمة بـ `E0277` عند غياب `+ Sync`:

```rust
use std::sync::Arc;

trait RevocationStore { fn is_revoked(&self, jti: &str) -> bool; }
fn require_send_sync<T: Send + Sync>(_: T) {}

// ❌ Arc<T> يتطلب T: Send + Sync ليكون Send؛ الاكتفاء بـ + Send وحده يمنع مشاركته بين خيوط Tokio
fn share_auth_state(store: Arc<dyn RevocationStore + Send>) {
    require_send_sync(store); // خطأ ترجمة E0277: `dyn RevocationStore + Send` cannot be shared between threads safely
}
let _ = share_auth_state;
```

**لماذا يفشل؟** لأن `Arc<T>` يمنح عدة خيوط مراجع مشتركة `&T` في الوقت نفسه، لذا لا يطبّق `Send + Sync` إلا عندما يكون `T: Send + Sync`. إسقاط `+ Sync` من `dyn RevocationStore` يُطلق `E0277` (`Sync` is not implemented)؛ أضف `+ Sync` إلى `Arc<dyn RevocationStore + Send + Sync>` أو كسمة فائقة `trait RevocationStore: Send + Sync`.

### 2. تمهيد ذاتي: `mod sealed` و `pub struct State(());` و `PhantomData<fn() -> State>` وقيود `Send + Sync`

يمنع نمط **`Typestate` المختوم** وصول رمز غير مُتحقَّق منه إلى معالج محمي **وقت الترجمة** وبصفر كلفة تشغيلية عبر ثلاث ركائز متكاملة (قراءة تعمّقية اختيارية في [الدرس 2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md)):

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

#### أ) ملخّص عقد `RFC 8725` وتحصينات `token-primitives`

- **توزيع مسؤوليات `RFC 8725` و`OIDC` بين الحزمتين:**
  - تفرض [`examples/token-primitives/src/jwt/mod.rs`](../examples/token-primitives/src/jwt/mod.rs) فحص `iss` و`aud` وتطبيع `header.typ` ورفض `crit` و`null` الصريح (`deserialize_non_null_u64`/`deserialize_non_null_string`)، كما تتحقّق **`SafeJwtHeader::with_typ`** و **`SafeJwtHeader::with_kid`** بفشل صريح (`Result<Self, JwtError>`).
  - تتولّى [`examples/level-05-web-db/src/auth/oidc.rs`](../examples/level-05-web-db/src/auth/oidc.rs) فرض مطالبات **`OIDC`** الخاصة بالهوية ورد النداء وهي **`azp`** (عند تعدّد الجماهير) و **`state`** و **`nonce`**.
- **قوائم سماح `jku`/`x5u` المحقَّقة مسبقًا وتفادي تصفير المكدّس:** تقبل سياسات التحقق شريحة سلطات محقَّقة مرة واحدة عند الإقلاع (`&[ValidatedAuthority<'_, HttpsUrl>]`) بلا إعادة تحليل في كل طلب؛ بينما تفكّ الترويسة والمطالبات داخل مخزن **`StackScratch`** (من `stack-buf-primitives`) لتهيئة الطول الفعلي فقط بدل تصفير 15 KiB على المكدّس في كل طلب.
- **سقوف `PASETO v4.local` وثوابت النافذة الزمنية:** تفرض `seal_paseto_v4_local` سقفي 64 KiB للجسم و 4 KiB للتذييل داخل `Zeroizing<Vec<u8>>`، وتطبّق `validate_jwt_temporal_claims` سقفي **`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`** و **`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`** *(راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) و[الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md))*.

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
        if self.used.contains(presented) {
            self.revoked = true;
            return "reuse_detected_revoked_all";
        }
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

اكتب هيكل **`PasetoGuard<F: PaeFramer, M: PasetoMac>`** يمثّل بوابة التحقق السلكية لـ **`PASETO v4.local`** مع **`ImplicitAssertion`**: يقبل فقط الرموز التي تبدأ بالبادئة `"v4.local."`، ويفوّض تأطير القطع `(header, payload, implicit_tenant)` إلى عقد السمة المجرد **`PaeFramer`** (دون إعادة كتابة ترميز `PAE` التفصيلي بـ `u64::to_le_bytes`، والذي ستبنيه بنفسك في مختبر المستوى 9).

فوّض حساب الوسم التشفيري والتحقق منه بزمن ثابت إلى سمة **`PasetoMac`** (في الإنتاج: `BLAKE2b-256` في `pasetors`/`token-primitives`)، وارفض أي رمز يُمرَّر بمستأجر مختلف أو ببادئة غير `"v4.local."`.

<details><summary>الحل المقترح</summary>

```rust
use std::hint::black_box;

trait PaeFramer { fn frame_pieces(&self, pieces: &[&[u8]]) -> Vec<u8>; }
trait PasetoMac {
    fn tag_framed(&self, input: &[u8]) -> String;
    fn verify_framed(&self, input: &[u8], tag: &str) -> bool {
        let exp = self.tag_framed(input);
        tag.len() == exp.len() && black_box(tag.bytes().zip(exp.bytes()).fold(0u8, |d, (a, b)| d | black_box(a ^ b))) == 0
    }
}

struct PasetoGuard<F, M> { framer: F, mac: M }
impl<F: PaeFramer, M: PasetoMac> PasetoGuard<F, M> {
    fn seal(&self, payload: &str, tenant: &str) -> String {
        let framed = self.framer.frame_pieces(&[b"v4.local.", payload.as_bytes(), tenant.as_bytes()]);
        format!("v4.local.{payload}.{}", self.mac.tag_framed(&framed))
    }
    fn open<'a>(&self, token: &'a str, tenant: &str) -> Result<&'a str, &'static str> {
        let body = token.strip_prefix("v4.local.").ok_or("unsupported version/purpose")?;
        let (payload, tag) = body.rsplit_once('.').ok_or("malformed token")?;
        let framed = self.framer.frame_pieces(&[b"v4.local.", payload.as_bytes(), tenant.as_bytes()]);
        if self.mac.verify_framed(&framed, tag) { Ok(payload) } else { Err("auth tag or implicit assertion mismatch") }
    }
}

struct TaggedBoundaryMock; // بديل تعليمي؛ في الإنتاج فوّض إلى PAE القياسي و BLAKE2b-256
impl PaeFramer for TaggedBoundaryMock {
    fn frame_pieces(&self, pieces: &[&[u8]]) -> Vec<u8> {
        pieces.iter().map(|p| format!("{}:{}", p.len(), String::from_utf8_lossy(p))).collect::<Vec<_>>().join("|").into_bytes()
    }
}
impl PasetoMac for TaggedBoundaryMock {
    fn tag_framed(&self, input: &[u8]) -> String { input.iter().map(|b| format!("{b:02x}")).collect() }
}

let g = PasetoGuard { framer: TaggedBoundaryMock, mac: TaggedBoundaryMock };
let tok = g.seal("sub=usr_7;exp=9999", "tenant-a");
assert_eq!(g.open(&tok, "tenant-a"), Ok("sub=usr_7;exp=9999"));
assert_eq!(g.open(&tok, "tenant-b"), Err("auth tag or implicit assertion mismatch"));
assert_eq!(g.open("v2.public.abc.00", "tenant-a"), Err("unsupported version/purpose"));
println!("PasetoGuard abstract PaeFramer & typed MAC boundary verified");
// PasetoGuard abstract PaeFramer & typed MAC boundary verified
```
</details>

---

- اعتمد **OAuth 2.0 Authorization Code + PKCE (`S256`)** ومطابقة حرفية لـ `redirect_uri` مع **`state` + `nonce`** في **OIDC** وتدوير **JWKS** الديناميكي المحمي بحارس التبريد (`Cooldown`) والمثبَّت بـ `kid` و`entry.alg` دون الوثوق بـ `jku`/`x5u`.
- ثبّت خوارزمية **`JWT`** صراحةً على الخادم مع `iss`/`aud`/`exp`/`nbf` وفحص إلغاء **`jti`** بفشل مغلق مع تقليم **TTL** وتدوير **`Refresh Token`** بكشف إعادة الاستخدام، وفضّل **`PASETO v4`** مع **`ImplicitAssertion`** للرموز الداخلية لإلغاء ثغرات مرونة الخوارزمية جذريًا.
- ادمج المصادقة في **`Axum`** و **`Tower`** عبر **`FromRequestParts<S>`** ونمط **`Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> State>`)** مع احترام قيد **`Pin<Box<dyn Future + Send>>`** لضمان سلامة الخيوط ومنع وصول أو تزوير الرموز غير المُتحقَّق منها وقت الترجمة.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
