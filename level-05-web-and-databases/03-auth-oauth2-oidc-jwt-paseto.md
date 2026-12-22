# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`

المصادقة (**Authentication — من أنت؟**) تثبت الهوية عبر **OpenID Connect (OIDC)** أو جلسة موقَّعة، بينما التفويض (**Authorization — ماذا يحق لك؟**) يفوّض الصلاحيات عبر **OAuth 2.0 Authorization Code + PKCE (`S256`)** ورموز وصول مقيَّدة (**JWT** مثبَّت الخوارزمية مع تحديث **JWKS** محمي بالتبريد وقائمة إلغاء **`jti`** محدودة بـ **TTL**، أو **PASETO v4**)، ويُفرض كلاهما معماريًا في **`Axum`** و **`Tower`** عبر مستخرجات **`FromRequestParts<S>`** مع نمط **`Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> State>`)** بحيث يستحيل وصول أو تزوير رمز غير مُتحقَّق منه وقت الترجمة.

> **حدود الملكية المعمارية في الدورة:** يركّز هذا الدرس على **هندسة وبناء** خط أنابيب المصادقة والتفويض داخل `Axum`/`Tower` (تدفقات `OAuth 2.0` و`OIDC` ومستخرجات `FromRequestParts` وقائمة إلغاء `jti`). أما البدائيات السلكية التشفيرية وتأطير `PAE` وبناء `PASETO v4.local` بـ `nonce` طوله 32 بايت فيغطّيها المرجع القياسي في [الدرس 9.2ب: أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)، بينما يغوص [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) في الاستغلال الهجومي المتقدم (`SAML XSW`، `Pre-Hijacking`، تجاوز `MFA`، و`ATO`).
>
> **الحزمة العملية المرافقة:** [`level-05-web-db`](../examples/level-05-web-db/) (`src/auth.rs` و`src/web.rs` و`src/api_keys.rs` لمعمارية مفاتيح API والتدوير بلا توقف — تفوّض البدائيات السلكية إلى [`token-primitives`](../examples/token-primitives/) المُعاد تصديرها من `level-09-crypto-pqc`) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`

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
    if code_verifier.len() < 43 || code_verifier.len() > 128 {
        return Err("invalid verifier length (RFC 7636 requires 43..=128)");
    }
    if demo_hash(code_verifier.as_bytes()) != expected_challenge {
        return Err("pkce challenge mismatch");
    }
    Ok(())
}

fn verify_oidc_callback(
    expected_state: &str,
    got_state: &str,
    expected_nonce: &str,
    got_nonce: &str,
) -> Result<(), &'static str> {
    if expected_state.is_empty() || got_state != expected_state {
        return Err("oidc state mismatch (possible Login CSRF)");
    }
    if expected_nonce.is_empty() || got_nonce != expected_nonce {
        return Err("oidc nonce mismatch (possible ID token replay)");
    }
    Ok(())
}

fn main() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"; // 43 محرفًا حسب RFC 7636
    assert_eq!(verify_pkce_s256(verifier, demo_hash(verifier.as_bytes())), Ok(()));
    assert!(verify_pkce_s256("too-short", 0).is_err());
    assert_eq!(verify_oidc_callback("st-1", "st-1", "n-77", "n-77"), Ok(()));
    assert!(verify_oidc_callback("st-1", "st-evil", "n-77", "n-77").is_err());
    println!("PKCE S256 & OIDC state/nonce guard verified");
}
```

### 2) تدوير `JWKS` محمي بالتبريد ومخزن إلغاء `jti` محدود بـ `TTL`

عند ظهور `kid` جديد أثناء تدوير المفاتيح، يحدّث `JwksCache` اللقطة مرةً واحدةً فقط مع حارس تبريد (`cooldown_secs`) يمنع إغراق مزوّد الهوية بطلبات `kid` عشوائية، بينما يقلّم `RevocationStore` قيود `jti` المنتهية لمنع تسرب الذاكرة:

```rust
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Alg { EdDsa }

struct RevocationStore {
    entries: HashMap<&'static str, u64>, // jti -> retain_until_unix (exp + max_leeway_secs)
    max_leeway_secs: u64,
}

impl Default for RevocationStore {
    fn default() -> Self {
        Self { entries: HashMap::new(), max_leeway_secs: 30 }
    }
}

impl RevocationStore {
    fn revoke_until(&mut self, jti: &'static str, expires_at_unix: u64) {
        let retain_until = expires_at_unix.saturating_add(self.max_leeway_secs);
        self.entries
            .entry(jti)
            .and_modify(|until| *until = (*until).max(retain_until))
            .or_insert(retain_until);
    }

    fn is_revoked_at(&self, jti: &str, now: u64) -> bool {
        self.entries.get(jti).is_some_and(|&until| now < until)
    }

    fn prune_expired(&mut self, now: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, until| *until > now);
        before - self.entries.len()
    }
}

struct JwksCache {
    keys: HashMap<&'static str, (Alg, u64)>, // kid -> (pinned_alg, key_material)
    cooldown_secs: u64,
    last_refresh_tick: Option<u64>,
}

impl JwksCache {
    fn new(initial: Vec<(&'static str, Alg, u64)>, cooldown_secs: u64) -> Self {
        Self { keys: initial.into_iter().map(|(k, a, v)| (k, (a, v))).collect(), cooldown_secs, last_refresh_tick: None }
    }

    fn resolve_with_refresh<F>(&mut self, kid: &str, now_tick: u64, refresh: F) -> Result<(Alg, u64), &'static str>
    where
        F: FnOnce() -> Vec<(&'static str, Alg, u64)>,
    {
        if let Some(&entry) = self.keys.get(kid) { return Ok(entry); }
        if self.last_refresh_tick.is_some_and(|last| now_tick.saturating_sub(last) < self.cooldown_secs) {
            return Err("unknown kid (refresh cooldown active)");
        }
        let fetched = refresh();
        if fetched.is_empty() { return Err("empty jwks rejected"); }
        let mut next = HashMap::with_capacity(fetched.len());
        for (k, a, v) in fetched {
            if next.insert(k, (a, v)).is_some() { return Err("duplicate kid in jwks rejected"); }
        }
        // تسجيل وقت التحديث فقط بعد نجاح الجلب والتحقق (آمن ضد الإلغاء والفشل)
        self.last_refresh_tick = Some(now_tick);
        self.keys = next;
        self.keys.get(kid).copied().ok_or("unknown kid after refresh")
    }
}

fn main() {
    let mut jwks = JwksCache::new(vec![("key-2026-01", Alg::EdDsa, 9917)], 30);
    let mut refresh_calls = 0usize;
    let entry = jwks.resolve_with_refresh("key-2026-02", 1500, || {
        refresh_calls += 1;
        vec![("key-2026-01", Alg::EdDsa, 9917), ("key-2026-02", Alg::EdDsa, 4242)]
    }).unwrap();
    assert_eq!((entry, refresh_calls), ((Alg::EdDsa, 4242), 1));
    // إغراق kid مجهول أثناء التبريد (1505 - 1500 < 30) لا يُشغّل التحديث
    assert!(jwks.resolve_with_refresh("kid-attacker", 1505, || { refresh_calls += 1; vec![] }).is_err());
    assert_eq!(refresh_calls, 1);

    let mut rev = RevocationStore::default();
    rev.revoke_until("jti-old-1", 1400); // يُحتفَظ به حتى 1430 (exp + 30s leeway)
    rev.revoke_until("jti-900", 2000);
    assert_eq!(rev.prune_expired(1400), 0); // لا يُقلَّم عند exp أثناء نافذة الـ leeway
    assert!(rev.is_revoked_at("jti-old-1", 1429));
    assert_eq!(rev.prune_expired(1430), 1);
    assert!(rev.is_revoked_at("jti-900", 1500));
    println!("JWKS cooldown rotation & jti TTL revocation verified");
}
```

### 3) خط أنابيب الرمز بـ `Typestate` المختوم (`Token<Unverified>` ← `Token<Verified>`)

يفرض `mod auth_token` مع `mod sealed` و`PhantomData<fn() -> State>` أن المعالجات المحمية لا تقبل إلا `Token<Verified>` بعد تثبيت الخوارزمية والتحقق من التوقيع والمطالبات و`jti`:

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

mod auth_token {
    use std::marker::PhantomData;
    use super::{demo_hash, Alg, RawJwt};

    mod sealed { pub trait Sealed {} }
    pub trait TokenState: sealed::Sealed {}

    pub struct Unverified(());
    pub struct Verified(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl TokenState for Unverified {}
    impl TokenState for Verified {}

    pub struct Token<State: TokenState> {
        sub: String,
        scope: String,
        // PhantomData<fn() -> State>: علامة غير مالِكة (بلا Drop Check ولا تسرّب لـ !Send/!Sync)
        _state: PhantomData<fn() -> State>,
    }

    impl Token<Unverified> {
        pub fn from_raw(raw: &RawJwt) -> Self {
            Self { sub: raw.sub.into(), scope: raw.scope.into(), _state: PhantomData }
        }

        pub fn verify(
            self,
            raw: &RawJwt,
            pinned_key: (Alg, u64),
            expected_nonce: &str,
            now: u64,
            revoked_jti: &[&str],
        ) -> Result<Token<Verified>, &'static str> {
            if raw.alg == Alg::None { return Err("alg:none rejected"); }
            if raw.alg != pinned_key.0 { return Err("disallowed algorithm"); }
            let expected_sig = demo_hash(format!("{}:{}:{}:{}", raw.iss, raw.sub, raw.jti, pinned_key.1).as_bytes());
            if raw.sig_tag != expected_sig { return Err("invalid signature"); }
            if raw.iss != "https://idp.example.com" || raw.aud != "api.example.com" { return Err("bad iss/aud"); }
            if now < raw.nbf || now >= raw.exp { return Err("token not active or expired"); }
            if raw.nonce != expected_nonce { return Err("oidc nonce mismatch"); }
            if raw.jti.trim().is_empty() || revoked_jti.contains(&raw.jti) { return Err("token revoked"); }
            Ok(Token { sub: self.sub, scope: self.scope, _state: PhantomData })
        }
    }

    impl Token<Verified> {
        pub fn sub(&self) -> &str { &self.sub }
        pub fn scope(&self) -> &str { &self.scope }
    }
}

fn protected_handler(tok: &auth_token::Token<auth_token::Verified>) -> String {
    format!("user={} scope={}", tok.sub(), tok.scope())
}

fn main() {
    let sig_v2 = demo_hash(b"https://idp.example.com:usr_42:jti-900:4242");
    let jwt = RawJwt {
        alg: Alg::EdDsa, iss: "https://idp.example.com", aud: "api.example.com", sub: "usr_42",
        nonce: "n-77", scope: "orders:read", exp: 2000, nbf: 1000, jti: "jti-900", sig_tag: sig_v2,
    };
    let verified = auth_token::Token::from_raw(&jwt)
        .verify(&jwt, (Alg::EdDsa, 4242), "n-77", 1500, &[])
        .unwrap();
    assert_eq!(protected_handler(&verified), "user=usr_42 scope=orders:read");

    for bad_alg in [Alg::None, Alg::Hs256, Alg::Rs256] {
        let bad = RawJwt { alg: bad_alg, ..jwt };
        assert!(auth_token::Token::from_raw(&bad).verify(&bad, (Alg::EdDsa, 4242), "n-77", 1500, &[]).is_err());
    }
    assert_eq!(
        auth_token::Token::from_raw(&jwt).verify(&jwt, (Alg::EdDsa, 4242), "n-77", 1500, &["jti-900"]).err(),
        Some("token revoked")
    );
    println!("sealed typestate auth pipeline verified: {}", protected_handler(&verified));
}
```

### التكامل الإنتاجي في `Axum` + `Tower` مع `jsonwebtoken` و`pasetors` و`oauth2`/`openidconnect`

يربط المستخرج `FromRequestParts<Arc<AuthState>>` لقطة `JWKS` الخالية من الأقفال (`tokio::sync::watch`) بحارس التبريد (`refresh_gate`) وفحص `typ == "at+jwt"` و`exp - iat <= 900s` وفحص إلغاء `jti` قبل تسليم `VerifiedUser` لأي معالج `Axum`:

```rust
// [خارجي: يتطلب axum = "0.8" و axum_extra و tower و jsonwebtoken و pasetors و oauth2 و openidconnect]
use axum::{extract::FromRequestParts, http::{request::Parts, StatusCode}, routing::get, Router};
use axum_extra::{headers::{authorization::Bearer, Authorization}, TypedHeader};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use oauth2::{PkceCodeChallenge, CsrfToken};
use openidconnect::Nonce;
use pasetors::{claims::{Claims, ClaimsValidationRules}, keys::SymmetricKey, local, version4::V4, ImplicitAssertion};
use std::{collections::HashMap, sync::Arc};

struct JwksEntry {
    alg: Algorithm,    // مثبَّتة بـ Algorithm::EdDSA (غير متماثلة، لا HS256 أبدًا)
    key: DecodingKey,  // مفتاح تحقق عام Ed25519 فقط
}

trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
}

struct AuthState {
    // لقطات قراءة حرة من القفل عبر watch حتى لا تنتظر الطلبات المخزَّنة أثناء تحديث الشبكة
    jwks_tx: tokio::sync::watch::Sender<Arc<HashMap<String, JwksEntry>>>,
    // بوابة غير متزامنة بساعة رتيبة (Instant) لتجنّب قفزات NTP وتسلسل التحديث البطيء
    refresh_gate: tokio::sync::Mutex<Option<tokio::time::Instant>>,
    jwks_cooldown: std::time::Duration,
    revocations: Arc<dyn RevocationStore>, // مخزن إلغاء jti محدود بـ TTL
    paseto_key: SymmetricKey<V4>,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) } // RFC 7519 §4.1.3: aud قد يكون نصًا أو مصفوفة

#[derive(serde::Deserialize)]
struct AccessClaims { sub: String, iss: String, aud: Audience, iat: u64, exp: u64, nbf: u64, jti: String }

struct VerifiedUser { iss: String, sub: String } // المفتاح الفريد للهوية هو الزوج (iss, sub) معًا لا sub وحده

impl FromRequestParts<Arc<AuthState>> for VerifiedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AuthState>) -> Result<Self, Self::Rejection> {
        let TypedHeader(Authorization(bearer)) =
            TypedHeader::<Authorization<Bearer>>::from_request_parts(parts, state)
                .await
                .map_err(|_| StatusCode::UNAUTHORIZED)?;

        let header = decode_header(bearer.token()).map_err(|_| StatusCode::UNAUTHORIZED)?;
        // تحصين RFC 8725 / RFC 9068: تطبيع header.typ (إزالة بادئة application/ اختياريًا) ومقارنة غير حساسة لحالة الأحرف (يطابق token_primitives::jwt::normalize_jwt_typ)
        let normalized_typ = header.typ.as_deref().and_then(|t| match t.split_once('/') {
            Some((prefix, sub))
                if prefix.eq_ignore_ascii_case("application")
                    && !sub.is_empty()
                    && !sub.contains('/') =>
            {
                Some(sub)
            }
            Some(_) => None,
            None if !t.is_empty() => Some(t),
            None => None,
        });
        if !normalized_typ.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let kid = header.kid.filter(|k| !k.is_empty()).ok_or(StatusCode::UNAUTHORIZED)?;

        // المسار السريع: استنساخ Arc لأحدث لقطة من watch دون أي قفل كتابة
        let (pinned_alg, key) = {
            let snapshot = Arc::clone(&*state.jwks_tx.borrow());
            snapshot.get(&kid).map(|e| (e.alg, e.key.clone()))
        }
        .ok_or(StatusCode::UNAUTHORIZED)?; // المسار البطيء: refresh_gate.lock().await ثم رفض JWKS الفارغ/kid المكرر قبل send_replace وتسجيل Instant بعد نجاح الجلب فقط

        // تثبيت الخوارزمية وفق المفتاح العام الموثوق في JWKS (يرفض خلط EdDSA -> HS256 فورًا)
        let mut val = Validation::new(pinned_alg);
        val.leeway = 30; // ضبط صريح ≤ 30s (افتراضي jsonwebtoken هو 60s)
        val.set_issuer(&["https://idp.example.com"]);
        val.set_audience(&["api.example.com"]);
        val.validate_nbf = true;
        val.set_required_spec_claims(&["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]);

        let data = decode::<AccessClaims>(bearer.token(), &key, &val).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let now_unix = 1_700_000_100; // في الإنتاج: SystemTime::now()
        // فحص عمر الرمز بصرامة (exp > iat، exp - iat <= 900s، ورفض iat المستقبلي) وفق RFC 8725
        if data.claims.exp <= data.claims.iat
            || data.claims.exp - data.claims.iat > 900
            || data.claims.iat > now_unix.saturating_add(val.leeway)
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        // فحص إلغاء jti بفشل مغلق مع إزاحة خلفية بمقدار val.leeway لمنع بعث الرمز الملغى أثناء نافذة هامش الساعة
        if data.claims.jti.trim().is_empty()
            || state
                .revocations
                .is_revoked_at(&data.claims.jti, now_unix.saturating_sub(val.leeway))
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(VerifiedUser { iss: data.claims.iss, sub: data.claims.sub })
    }
}

fn verify_paseto_v4_local(token: &str, key: &SymmetricKey<V4>, tenant_id: &str) -> Result<String, pasetors::errors::Error> {
    let untrusted = pasetors::token::UntrustedToken::<pasetors::Local, V4>::try_from(token)?;
    let rules = ClaimsValidationRules::new();
    // Implicit Assertion: يربط التشفير بـ tenant_id دون كتابته داخل الرمز! (ومرّر Some(&footer) للتحقق من Footer عند استخدامه)
    let trusted = local::decrypt(key, &untrusted, &rules, None, Some(&ImplicitAssertion::from(tenant_id.as_bytes())))?;
    Ok(trusted.payload().to_string())
}

fn start_oidc_pkce_request() -> (String, String, String) {
    let (pkce_challenge, _pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (csrf_state, nonce) = (CsrfToken::new_random(), Nonce::new_random());
    (pkce_challenge.as_str().to_string(), csrf_state.secret().clone(), nonce.secret().clone())
}

fn build_auth_router(state: Arc<AuthState>) -> Router {
    Router::new()
        .route("/me", get(|user: VerifiedUser| async move { user.sub }))
        .with_state(state)
}
```

> **حزمة عملية:** جرّب اختبارات `PKCE S256` و`OIDC` و`JWT` و`PASETO` في [`examples/level-05-web-db`](../examples/level-05-web-db) (راجع `src/auth.rs` ومسار `GET /me` في `src/web.rs`).

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 6 (`validate_pkce_verifier` و`verify_pkce_challenge_ct` و`validate_oidc_callback` و`guard_jwt_header` و`RefreshTokenStore` و`JtiRevocationStore` و`JwksCache` و`AuthToken<State>`) في [`ex-05-web-db`](../exercises/ex-05-web-db/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss): تمرير رمز غير مُتحقَّق منه أو تزوير حالة `Typestate` مختومة

```rust
mod auth_token {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait TokenState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Verified(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl TokenState for Unverified {}
    impl TokenState for Verified {}

    pub struct Token<State: TokenState> {
        _sub: String,
        _state: PhantomData<fn() -> State>,
    }

    impl Token<Unverified> {
        pub fn from_raw(sub: &str) -> Self {
            Self { _sub: sub.into(), _state: PhantomData }
        }
    }
}

fn delete_account(_tok: &auth_token::Token<auth_token::Verified>) {}

fn main() {
    let raw = auth_token::Token::from_raw("attacker");
    // ❌ تمرير رمز خام مباشرة دون المرور بدالة التحقق من التوقيع والمطالبات
    delete_account(&raw); // E0308: expected `&Token<Verified>`, found `&Token<Unverified>`
}
```

**لماذا يفشل؟** علامة **`PhantomData<fn() -> State>`** تجعل `Token<Unverified>` و`Token<Verified>` نوعين مختلفين تمامًا وقت الترجمة (`E0308`) بصفر كلفة في الذاكرة ودون ادّعاء ملكية `State`؛ وبدمج الحقول الخاصة مع وحدة **`mod sealed { pub trait Sealed {} }`** وعلامات `Unverified(())`/`Verified(())`، يستحيل على أي وحدة خارجية اصطناع `Token<Verified>` أو تنفيذ `TokenState` لحالة مزوّرة.

---

## تشريح التوقيعات في مصادقة Rust من المبادئ الأولى (Rust Signature Anatomy)

### 1. `FromRequestParts<S>` وتفكيك `async fn` إلى `Pin<Box<dyn Future>>` (`BoxFuture`)

عندما تكتب مستخرج مصادقة في `Axum` (`impl<S> FromRequestParts<S> for VerifiedUser`)، كيف ينفّذ `Axum` دالة `async fn from_request_parts` داخل سمة (`trait`) قد تستعير `parts: &'a mut Parts` و`state: &'a S`؟
- في `Axum 0.7` (قبل استقرار RPITIT بالكامل مع قيد `+ Send`) كان الماكرو `#[async_trait]` يفكّ الدالة إلى **`BoxFuture<'a, Result<Self, Self::Rejection>>`** أي **`Pin<Box<dyn Future<Output = ...> + Send + 'a>>`**.
- في `Axum 0.8+` تستخدم السمة توقيعًا صريحًا يُرجع `impl Future<Output = Result<Self, Self::Rejection>> + Send`، بينما تظل طبقات **`tower::Service`** الديناميكية تستخدم **`Pin<Box<dyn Future<...> + Send>>`** (`BoxFuture`) عند الحاجة لتوحيد نوع `Future` عبر فروع مصادقة مختلفة.
- لماذا **`Pin`**؟ لأن `Future` المولَّد من `async` هو آلة حالة ذاتية الإشارة (قد تحتوي مؤشرات داخلية نحو `parts` أو متغيرات محلية)، و`Pin<Box<...>>` يضمن عدم تحريكها في الذاكرة أثناء الـ `poll`.
- لماذا **`+ Send`**؟ لأن منفّذ `Tokio` متعدد الخيوط قد ينقل مهمة HTTP بين الخيوط عبر نقاط `.await`.

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

// محاكاة BoxFuture<'a, T> المستخدَمة في طبقات Tower و Axum (async_trait)
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

struct ReqParts { auth_header: Option<String> }

trait AuthExtractor<S>: Sized {
    type Rejection;
    fn extract<'a>(parts: &'a mut ReqParts, state: &'a S) -> BoxFuture<'a, Result<Self, Self::Rejection>>;
}

struct AuthUser(String);

impl AuthExtractor<String> for AuthUser {
    type Rejection = u16;
    fn extract<'a>(parts: &'a mut ReqParts, expected_iss: &'a String) -> BoxFuture<'a, Result<Self, u16>> {
        Box::pin(async move {
            let hdr = parts.auth_header.as_deref().ok_or(401u16)?;
            let sub = hdr.strip_prefix("Bearer ").ok_or(401u16)?;
            if expected_iss.is_empty() { return Err(500); }
            Ok(AuthUser(sub.to_string()))
        })
    }
}

fn block_on_ready<F: Future + ?Sized>(mut fut: Pin<Box<F>>) -> F::Output {
    fn noop(_: *const ()) {}
    fn clone(p: *const ()) -> RawWaker { RawWaker::new(p, &VTABLE) }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: vtable دوال فارغة لا تفك أي مؤشر؛ صالحة لاستطلاع Future جاهز فورًا
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => unreachable!("demo future completes immediately"),
    }
}

fn main() {
    let mut parts = ReqParts { auth_header: Some("Bearer usr_9".into()) };
    let iss = String::from("https://idp.example.com");
    let user = block_on_ready(AuthUser::extract(&mut parts, &iss)).unwrap();
    assert_eq!(user.0, "usr_9");
}
```

#### خطأ قريب: إمساك نوع غير `Send` (`Rc`) عبر `.await` داخل مستخرج `BoxFuture`

```rust
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

async fn check_remote() {}

// ❌ Rc<String> ليس Send -> لا يمكن حفظه عبر نقطة .await داخل Future مشروط بـ + Send
fn bad_extract<'a>() -> BoxFuture<'a, String> {
    Box::pin(async move {
        let token = Rc::new(String::from("tok"));
        check_remote().await;
        (*token).clone()
    }) // error: future cannot be sent between threads safely (`Rc<String>` cannot be sent between threads safely)
}

fn main() { let _ = bad_extract(); }
```

**لماذا يفشل؟** لأن `token` (`Rc<String>`) يعيش عبر نقطة `.await` فيصبح جزءًا من آلة حالة الـ `Future`، فيفقد الـ `Future` سمة `Send` ويرفضه المترجم برسالة غير مرقّمة `error: future cannot be sent between threads safely` (لأن `Rc<String>` لا يمكن إرساله بأمان بين الخيوط)؛ استخدم `Arc<String>` أو أَسقط `Rc` قبل `.await`.

### 2. لماذا `PhantomData<fn() -> State>` و`mod sealed` وقيود `Send + Sync` في محقّق المصادقة؟

- **`PhantomData<fn() -> State>` بدل `PhantomData<State>`:** كما فصّلنا في [الدرس 2.2](../level-02-domain-and-abstractions/02-typestate-and-invariants.md)، صيغة `PhantomData<State>` تخبر المترجم أن الهيكل **يملك** قيمة من `State` فتفعّل فحص التدمير (**Drop Check**) وتسرّب `!Send`/`!Sync` من `State` إلى `Token<State>`؛ بينما **`PhantomData<fn() -> State>`** تعبّر عن علامة نوع غير مالِكة (متغيرة طرديًا / Covariant) بصفر بايت وبلا كود تدمير (`Drop Glue`) وتحافظ دائمًا على `Send + Sync` داخل مهام `Tokio`/`Axum`.
- **السمات المختومة (`mod sealed { pub trait Sealed {} }`) والحقول الخاصة:** تمنع أي حزمة خارجية من كتابة `impl TokenState for ForgedAdmin {}` أو بناء `Token<Verified>` مباشرةً عبر البنية الحرفية، وتُحصر بوابة الدخول في `Token::<Unverified>::from_raw` والانتقال الأفيني الوحيد `verify(self, ...)`.
- **قيود `RevocationStore: Send + Sync` و`JwksProvider: Send + Sync` والتحديث غير الحاجب:** لأن حالة `Axum` تُشارَك داخل `Arc<AppState>` عبر جميع خيوط `Tokio`، يشترط المترجم أن تكون كائنات السمات (`&dyn RevocationStore`) والمزوّدات غير المتزامنة (`P: JwksProvider`) آمنة للنقل والمشاركة المتزامنة (`Send + Sync`). لا تحجز أبدًا `std::sync::RwLock` عبر جلب شبكة `fetch_jwks` داخل مستخرج `async` (لأن ذلك يشلّ خيوط `Tokio` ويحجب كل القارئين)؛ بل انشر لقطات الكاش كـ **`Arc<HashMap<String, JwkEntry>>`** عبر **`tokio::sync::watch`** للقراءة الحرة من القفل، وسلسِل التحديث البطيء وحده خلف **`tokio::sync::Mutex<Option<tokio::time::Instant>>`** (انظر التنفيذ والاختبارات المتزامنة في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs)).

---

## المعايير الأربعة للهوية والرموز (OAuth 2.0، OIDC، JWT، PASETO)

### 1. `OAuth 2.0 Authorization Code + PKCE (S256)` (`RFC 6749` / `RFC 7636` / `RFC 9700`)

- **لماذا Authorization Code + PKCE (`S256`) حصرًا؟** معيار **RFC 9700 (OAuth 2.0 Security BCP)** يُلغي تمامًا **Implicit Flow** (`response_type=token`) و **Resource Owner Password Credentials (ROPC)**، ويفرض **PKCE بـ `S256`** حتى على العملاء السريّين (**Confidential Clients**) لمنع سرقة `authorization_code` أو حقنه.
- **آلية PKCE (`S256`):**
  1. يولّد العميل سرًّا عشوائيًا `code_verifier` بطول **43–128 محرفًا** (`256-bit` إنتروبيا من `CSPRNG`) ويحفظه محليًا.
  2. يحسب `code_challenge = BASE64URL(SHA256(code_verifier))` ويرسله مع `code_challenge_method=S256` في طلب `/authorize`.
  3. عند استبدال `code` في `/token`، يرسل العميل `code_verifier` الأصلي؛ فيعيد خادم التفويض حساب `SHA256` ويطابقه بـ `code_challenge` قبل إصدار الرموز. (ارفض `plain` دائمًا).
- **التحقق من `redirect_uri`:** مطابقة حرفية تامة (`==`) ضد قائمة مسجّلة مسبقًا (لا `starts_with` ولا Wildcards) لمنع توجيه `code` نحو نطاق مهاجم.

### 2. `OpenID Connect Core` (التحقق من `ID Token`، تدوير `JWKS`، و`state`/`nonce`)

- **`ID Token` مقابل `Access Token` ومفتاح الهوية الفريد `(iss, sub)`:** `ID Token` هو `JWT` موجَّه **لتطبيقك أنت** لإثبات هوية المستخدم (`sub`, `iss`, `aud`, `exp`, `iat`, `nonce`) ولا يُرسَل لـ APIs خارجية؛ أما `Access Token` فموجَّه لـ **Resource Server (API)** لتفويض الطلبات. **قاعدة ربط الهوية الحاسمة:** المفتاح الفريد للمستخدم في قاعدة بياناتك هو الزوج **`(iss, sub)` معًا**، **وليس `sub` وحده أبدًا** — لأن `sub` فريد داخل مزوّد الهوية الواحد فقط، والاعتماد عليه منفردًا يفتح ثغرة **الاستيلاء على الحسابات (`Account Takeover`)** عند دعم أكثر من `IdP`.
- **حماية `state` و`nonce`:**
  - **`state`:** قيمة عشوائية (256-bit) مربوطة بجلسة المتصفح (`HttpOnly` + `SameSite=Lax` Cookie) لمنع **Login CSRF** وربط استجابة `/callback` بنفس المتصفح الذي بدأ الدخول.
  - **`nonce`:** قيمة عشوائية يُرسلها التطبيق في طلب `/authorize` ويوقّعها المزوّد داخل `ID Token` لمنع **Replay Attack** واستبدال `ID Token`.
- **تدوير `JWKS` غير المتماثل (`Ed25519`/`EdDSA`) بلقطات حرة من القفل وتحصين التحديث (`Anti-DoS Cooldown`):** تخزّن مجموعة `JWKS` **المفاتيح العامة غير المتماثلة فقط** (مثل `Ed25519` مع `alg = EdDSA` — لا تُخزّن مفاتيح `HS256` متماثلة داخل `JWKS` أبدًا) داخل لقطة `Arc<HashMap<String, JwkEntry>>` منشورة عبر **`tokio::sync::watch`**. عند ورود طلب:
  1. **المسار السريع (بلا انتظار):** يقرأ الطلب أحدث لقطة `Arc` من `watch` ويتحقق من توقيع `Ed25519` مباشرةً، حتى لو كان هناك تحديث `JWKS` شبكي بطيء قيد التنفيذ في مهمة أخرى.
  2. **المسار البطيء (أحادي الرحلة + تبريد رتيب وآمن ضد الإلغاء):** عند غياب `kid`، تنتظر المهام المتنافسة خلف **`tokio::sync::Mutex<Option<Instant>>`**، فتعيد فحص اللقطة بعد أخذ القفل (**Single-Flight Deduplication**)، ثم تفحص مدة التبريد باستخدام **ساعة رتيبة (`Instant`)** لتجنّب قفزات **NTP** ومنع **تضخيم الحرمان من الخدمة (`DoS Amplification`)**. **تحصين حتمي:** سجّل `last_refresh` **فقط بعد نجاح `fetch_jwks().await`** (أو تراجع عنه عند الإلغاء/الفشل — **Cancel-Safe Cooldown**) حتى لا يُقفل التحديث عند إلغاء مهمة أو خطأ عابر، و **ارفض قوائم JWKS الفارغة (`[]`) أو أي `kid` مكرر قبل `send_replace`** للإبقاء على اللقطة الصالحة الحالية دون كسر المصادقة.
  3. **الدفاع ضد خلط الخوارزميات (`EdDSA -> HS256`):** لا تثق أبدًا بحقول `jku`/`x5u` ولا بـ `header.alg`؛ طابق `header.alg` بصرامة ضد `entry.alg` الموثوق في `JWKS` حتى يُرفض أي رمز `alg: "HS256"` موقَّع ببايتات المفتاح العام `Ed25519` فورًا بـ `UnsupportedAlgorithm`.

### 3. `JWT` (`RFC 7519`) مقابل `PASETO` (`v4.local` / `v4.public`) وتدوير `Refresh Token`

| البُعد الهندسي | `JWT` (`RFC 7519` / `RFC 8725`) | `PASETO` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية (Algorithm Agility)** | يضع `alg` داخل رأس غير موثوق -> يفتح ثغرات **`alg: none`** و **خلط `RS256 → HS256`** إن لم تُثبِّت الخوارزمية صراحةً | **ممنوعة تصميميًا:** الإصدار `v4` يثبّت الخوارزمية حتميًا (`XChaCha20` للتشفير التدفّقي + وسم `BLAKE2b-256` بمفتاح فوق `PAE` في `v4.local`، و`Ed25519` في `v4.public`) |
| **السرية مقابل التوقيع العام** | `JWS` موقَّع مكشوف (Base64URL قابل للقراءة)؛ التشفير يتطلب `JWE` معقّدًا | **`v4.local`:** تشفير مُصادَق (AEAD) بمفتاح متماثل للخدمات الداخلية؛ **`v4.public`:** توقيع عام (`Ed25519`) للخدمات الموزَّعة |
| **الربط السياقي (`Implicit Assertions`)** | غير مدمج؛ أي ربط بمستأجر أو مسار يتطلب كتابته داخل الـ Payload | **`ImplicitAssertion`:** بيانات إضافية تدخل في المصادقة التشفيرية (`AAD`/توقيع) **دون إرسالها داخل الرمز** (مثل `tenant_id` أو `service_id`) |
| **التوافق القياسي** | إلزامي للتكامل الخارجي مع **OIDC** و **OAuth 2.0 IdPs** | الخيار الأنظف والأكثر أمانًا للرموز التي **يصدرها ويتحقق منها نظامك أنت** |

- **تحصين `JWT` وفق `RFC 8725` وقائمة إلغاء `jti` المحدودة بـ `TTL`:** (لجدول هجمات `JWT` الكامل راجع المرجع القياسي في [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)، ولتفاصيل السلك التشفيري لـ `JWS`/`JWE`/`PAE` و`DPoP`/`mTLS` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md))
  - افحص دائمًا `iss` (المُصدِر)، `aud` (الجمهور المستهدَف — مع دعم **`aud` كمصفوفة** `["api-a", "api-b"]` وفق **RFC 7519 §4.1.3**، والتحقق من **`azp`** في **OIDC** عند وجود أكثر من جمهور)، `exp` (مع هامش ساعة ضيق ≤ 30 ثانية عبر `DEFAULT_JWT_MAX_LEEWAY_SECS` في `token-primitives`)، `nbf`، و **سقف أقصى لعمر الرمز (`exp - iat`)** لمنع قبول رموز طويلة العمر غير مقصودة.
  - تحقّق صراحةً من **`header.typ`** (بمقارنة غير حساسة لحالة الأحرف مثل `AT+JWT` مقابل `at+jwt` وفق RFC 7515 / RFC 9068) لمنع خلط أنواع الرموز بين **`at+jwt`** و **`id_token`** و **`logout+jwt`**، وارفض أي امتدادات **`header.crit`** (بما فيها `crit: null` و`crit: []`) وروابط `jku`/`x5u` غير الموثوقة عبر `token-primitives`.
  - **إلغاء `jti` الشامل لهامش الساعة (`claims.exp + leeway`) ومنع بعث الرموز الملغاة:** يظل رمز `JWT` مقبولًا لدى المحقّق حتى `claims.exp + leeway`؛ لذلك فإن **الخطأ الشائع** بتخزين قيد الإلغاء حتى `claims.exp` فقط أو تقليمه عند `claims.exp` يُعيد بعث الرمز الملغى حيًّا طوال نافذة `[claims.exp, claims.exp + leeway)` (30 ثانية مع سقفنا القياسي، أو 60 ثانية إذا تُرك افتراضي `jsonwebtoken` دون ضبط `val.leeway = 30`). أغلق هذه الفجوة بطبقتين متكاملتين:
    1. **الاحتفاظ والتقليم الشامل للهامش في المخزن:** احسب وقت الاحتفاظ بـ `claims.exp.saturating_add(max_leeway_secs)` (عبر `revocation_retain_until_unix` في `token-primitives` و`RevocationList` بسقف `DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) ولا تُقلّم القيد قبل `now_unix >= claims.exp + max_leeway_secs`.
    2. **الإزاحة الخلفية في المحقّق (`Verifier Lookback`):** اضبط `val.leeway = 30` صراحةً، وارفض أي `jti` فارغ أو ملغًى **بفشل مغلق (`Fail-Closed`)** عبر استعلام `is_revoked_at(&claims.jti, now_unix.saturating_sub(val.leeway))` — حتى لو كان مخزن الإلغاء الخارجي يخزّن `claims.exp` الخام.
    **تنبيه تعدّد النسخ (`Multi-Replica`):** قائمة `RevocationList` في الذاكرة المحلية لا تتشارك بين نسخ الخدمة المتعددة (Pods/Replicas)؛ في الإنتاج متعدد النسخ انقلها إلى مخزن مشترك سريع (مثل Redis بـ TTL لا يقل عن `claims.exp + max_leeway_secs`) أو زامنها عبر بث أحداث (`Pub/Sub`).
- **ملاحظات إنتاجية متقدمة (`DPoP`/`mTLS` و`Footer` في `pasetors`):** في الأنظمة الحساسة (المالية/الإدارية) لا تكفي رموز `Bearer` وحدها لأن سرقة الرمز تتيح إعادة استخدامه؛ قيّد الرمز بالمُرسِل عبر **`DPoP` (RFC 9449)** أو **`mTLS`**. وعند استخدام **`Footer`** في **`pasetors`** (مثل تمرير `kid` أو بيانات وصفية غير مشفّرة)، مرّر كائن **`Footer`** صراحةً للتحقق التشفيري منه لأن الـ `Footer` يدخل في مصادقة `PAE`.
- **تدوير `Refresh Token` وكشف إعادة الاستخدام (`Reuse Detection`):** اجعل `Access Token` قصير العمر (5–15 دقيقة) و`Refresh Token` أحادي الاستخدام يُدوَّر مع كل تجديد ضمن **عائلة رموز (`token_family_id`)** في قاعدة البيانات (مثل `sqlx`/`libsql` من الدرس 5.2). إذا أُعيد تقديم `Refresh Token` سبق استهلاكه، فهذا مؤشر سرقة مؤكد -> **أبطِل العائلة كلها فورًا** وأجبر المستخدم على إعادة الدخول.

### 4. متى تستخدم `FromRequestParts` مقابل `tower::Layer` في `Axum`؟

- **استخدم مستخرج `FromRequestParts<S>` (`VerifiedUser` / `AdminClaims`):** عندما تريد أن يصرّح توقيع المعالج نفسه بنوع الهوية المطلوبة؛ أي مسار يطلب `VerifiedUser` يُجبر وقت الترجمة على التحقق، والمسارات العامة ببساطة لا تطلب المستخرج.
- **استخدم طبقة `tower::Layer` (`middleware::from_fn_with_state`):** عندما تريد سياسة شاملة على مجموعة مسارات فرعية (`Router::nest("/api", ...).route_layer(...)`) مثل التحقق من المفتاح، حقن `VerifiedUser` في `req.extensions_mut()`، أو ربط تقييد المعدل بمعرّف المستأجر قبل وصول الطلب للمعالج.

### 5. معمارية مفاتيح API الإنتاجية (`Production API Key Architecture`)

مفتاح API العشوائي الساذج المخزّن كنص خام في قاعدة البيانات هو قنبلة أمنية؛ عند أول تسريب لنسخة احتياطية (`SQL Dump`) تصبح كل حسابات عملائك مكشوفة. التصميم الإنتاجي الحديث (المعتمد في Stripe وGitHub) يلتزم بست ركائز:

1. **بادئة غير سرّية مميّزة وهيكلة ثلاثية (`sk_live_<key_id>_<secret>`):**
   - البادئة **`sk_live_`** / **`sk_test_`** تمنع خلط مفاتيح الاختبار بالإنتاج وتمكّن أدوات المسح السري (`GitHub Secret Scanning` و`gitleaks`) من كشف التسريب وإلغائه آليًا خلال ثوانٍ.
   - المعرّف العلني **`<key_id>`** يتيح البحث بـ `O(1)` عبر فهرس قاعدة البيانات (والتسجيل الآمن في السجلات `audit logs` دون كشف السرّ!).
2. **إنتروبيا `CSPRNG` لا تقل عن `256 bit` (32 بايت):** يُولَّد `<secret>` من مولّد عشوائي تشفيري (`OsRng` / `getrandom`) ويُرمَّز بـ Base64url/Base62، ويُعرض للعميل **مرة واحدة فقط عند الإنشاء**.
3. **تخزين البصمة المفتاحية فقط (`HMAC-SHA256` مع `Pepper` وربط `PAE`) — ولماذا لا نحتاج `Argon2`/`bcrypt` هنا؟**
   - لا تخزّن السرّ الخام أبدًا! خزّن `HMAC-SHA256(server_pepper, PAE([env_prefix, key_id, secret]))` داخل مخزن مؤقّت يُصفَّر عند التحرير (`Zeroizing<Vec<u8>>`) حتى يرتبط الوسم بالبيئة وبمعرّف المفتاح بلا غموض لصق.
   - **لماذا `HMAC-SHA256` السريع وليس `Argon2id`؟** لأن `Argon2id` صُمّم لإبطاء تخمين **كلمات مرور بشرية منخفضة الإنتروبيا** (`~40 bit`)؛ أما مفتاح عشوائي بـ **`256 bit`** ففضاء البحث فيه $2^{256}$ يستحيل تخمينه بالقوة الغاشمة حتى مع أسرع هاش، بينما تشغيل `Argon2id` على كل طلب API سيحرق المعالج ويفتح ثغرة `CPU DoS`!
4. **التحقق من البصمة أولًا وبزمن ثابت (`MAC-First` + `subtle::ConstantTimeEq`):** تحقّق من بصمة `HMAC` **قبل** فحص `revoked` أو `expires_at` أو `scopes`، ونفّذ مقارنة وهمية ثابتة الزمن عند غياب `key_id` مع إرجاع خطأ واحد معتم (`InvalidKey`) لأي فشل مصادقة.
   - **لماذا تُنشئ الفحوصات السابقة للـ MAC كاشفًا (`State Oracle`)؟** لأن `key_id` قيمة غير سرّية تظهر في السجلات؛ فإذا أعاد الخادم `unknown` أو `revoked` أو `expired` قبل إثبات ملكية `<secret>` عبر الـ `MAC`، يستطيع مهاجم غير مصادَق فحص قائمة `key_id` مسرَّبة لمعرفة المفاتيح الحية والملغاة والمنتهية مجانًا. أرجِع `Revoked`/`Expired`/`MissingScope` **فقط بعد نجاح التحقق من الـ `MAC`**.
5. **أقل صلاحية وانتهاء وإلغاء (`Least-Privilege Scopes`, `Expiry`, `Revocation`):** اربط كل مفتاح بقائمة نطاقات ضيقة (`invoices:read`) وتاريخ انتهاء اختياري وحقل `revoked_at` للإلغاء الفوري.
6. **التدوير بلا توقف (`Zero-Downtime Key Rotation`):** أصدر مفتاحًا جديدًا بـ `key_id` جديد مع تحديد **نافذة سماح زمنية (Dual-Active Window)** يُقبل خلالها المفتاحان القديم والجديد معًا، ثم ينتهي القديم تلقائيًا بعد تحديث العملاء دون لحظة انقطاع (مع منع تدوير أي مفتاح مُلغًى أو منتهٍ حتى لا يُبعَث إلى الحياة).

```rust
use std::collections::{HashMap, HashSet};
use std::hint::black_box;

// دالة تجزئة تعليمية بـ std فقط (في الإنتاج: HMAC-SHA256 فوق PAE بمفتاح Pepper كما في examples/level-05-web-db/src/api_keys.rs)
fn keyed_digest(pepper: u64, env_prefix: &str, key_id: &str, secret: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64 ^ pepper;
    for part in [env_prefix.as_bytes(), key_id.as_bytes(), secret.as_bytes()] {
        for b in (part.len() as u64).to_le_bytes().into_iter().chain(part.iter().copied()) {
            h = h.wrapping_mul(0x100000001b3) ^ u64::from(b);
        }
    }
    h
}

fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct KeyRecord { digest: u64, scopes: HashSet<&'static str>, expires_at: Option<u64>, revoked: bool }

struct MiniApiKeyStore { pepper: u64, records: HashMap<&'static str, KeyRecord> }
impl MiniApiKeyStore {
    fn issue(&mut self, key_id: &'static str, secret: &str, scopes: &[&'static str], exp: Option<u64>) -> String {
        let digest = keyed_digest(self.pepper, "sk_live", key_id, secret);
        self.records.insert(key_id, KeyRecord {
            digest,
            scopes: scopes.iter().copied().collect(),
            expires_at: exp,
            revoked: false,
        });
        format!("sk_live_{key_id}_{secret}")
    }

    fn verify(&self, raw: &str, req_scope: &str, now: u64) -> Result<&'static str, &'static str> {
        let rest = raw.strip_prefix("sk_live_").ok_or("bad format")?;
        let (key_id, secret) = rest.split_once('_').ok_or("bad format")?;
        let candidate = keyed_digest(self.pepper, "sk_live", key_id, secret);

        // MAC-أولًا: غياب key_id أو خطأ السرّ يُعيدان نفس الخطأ المعتم دون كشف الحالة
        let Some((&stored_id, rec)) = self.records.get_key_value(key_id) else {
            black_box(ct_eq_u64(candidate, 0));
            return Err("invalid key");
        };
        if !ct_eq_u64(candidate, rec.digest) { return Err("invalid key"); }

        // فحوصات الحالة بعد إثبات ملكية السرّ فقط (لا كاشف حالة قبل الـ MAC)
        if rec.revoked { return Err("revoked"); }
        if rec.expires_at.is_some_and(|e| now >= e) { return Err("expired"); }
        if !rec.scopes.contains(req_scope) { return Err("missing scope"); }
        Ok(stored_id)
    }
}

fn main() {
    let mut store = MiniApiKeyStore { pepper: 0x9e37_79b9_7f4a_7c15, records: HashMap::new() };
    let k1 = store.issue("k01", "entropy256bit_secret_v1_00000000000000000000", &["orders:read"], Some(1300));
    let k2 = store.issue("k02", "entropy256bit_secret_v2_00000000000000000000", &["orders:read"], None);

    // نافذة التدوير (now=1200): كلا المفتاحين يعمل بلا توقف
    assert_eq!(store.verify(&k1, "orders:read", 1200), Ok("k01"));
    assert_eq!(store.verify(&k2, "orders:read", 1200), Ok("k02"));
    assert_eq!(store.verify(&k1, "admin:write", 1200), Err("missing scope"));
    // سرّ مزوّر على مفتاح منتهٍ أو غير موجود يُعيد نفس الخطأ المعتم (لا كشف لحالة الانتهاء)
    assert_eq!(store.verify("sk_live_k01_forged_secret", "orders:read", 1300), Err("invalid key"));
    assert_eq!(store.verify("sk_live_k99_forged_secret", "orders:read", 1300), Err("invalid key"));
    // بعد انتهاء نافذة السماح (now=1300) ومع السرّ الصحيح: ينتهي k01 ويبقى k02
    assert_eq!(store.verify(&k1, "orders:read", 1300), Err("expired"));
    assert_eq!(store.verify(&k2, "orders:read", 1300), Ok("k02"));
    println!("API key rotation & MAC-first constant-time verify ok");
}
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 10 (`ParsedApiKey::parse` و`ct_digest_eq` والتحقق **MAC-first** مع `InvalidKey` وتدوير `rotate_with_grace` في `ApiKeyStore`) في [`ex-05-web-db::api_keys`](../exercises/ex-05-web-db/src/api_keys.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db api_keys`.

### 6. المصفوفة المقارنة الشاملة لجميع أساليب الوصول والمصادقة الحديثة

| أسلوب الوصول / المصادقة | الآلية الجوهرية | الحالة (`Stateful`/`Stateless`) | مقاومة السرقة وإعادة التشغيل (`Replay`) | الأنسب لـ | حزمة / نمط Rust | أخطر مطب شائع |
| --- | --- | --- | --- | --- | --- | --- |
| **1. API Keys** (بادئة + بصمة) | `sk_live_<id>_<secret>` + `HMAC-SHA256(pepper)` | Stateful (فحص `key_id`/إلغاء) | ضعيفة عند تسريب السرّ (رمز حامل بلا توقيع طلب) | تكاملات M2M بسيطة ومطوّرين | `hmac`/`sha2` + `subtle` + `zeroize` (`src/api_keys.rs`) | تخزين السرّ نصًا خامًا أو استخدام `Argon2` لكل طلب |
| **2. HMAC Request Signing** | توقيع الطلب المعياري `(method, path, body_hash, timestamp, nonce)` | هجين (كاش `nonce` قصير) | **عالية جدًا** (يربط التوقيع بالحمولة ونافذة زمنية) | APIs عالية الحساسية (مثل AWS SigV4) | `hmac` + `sha2` + `subtle` | نسيان توقيع الـ Query/Body أو غياب نافذة زمنية |
| **3. Bearer: `JWT` vs `PASETO v4`** | رمز موقَّع/مشفّر يحمل المطالبات (`exp`/`aud`/`jti`) | Stateless (مع قائمة إلغاء `jti` اختيارية) | متوسطة (قابل لإعادة الاستخدام إن سُرق حتى `exp`) | APIs موزّعة وOIDC (`JWT`) أو داخلية (`PASETO`) | `jsonwebtoken` / `pasetors` / `token-primitives` | قبول `alg: none` أو خلط `RS256/EdDSA → HS256` |
| **4. `OAuth 2.0` / `OIDC` + `PKCE` + `DPoP`** | تفويض `Auth Code + S256` + ربط الرمز بمفتاح العميل (`DPoP` RFC 9449) | هجين (`Refresh` خادمي + `Access` قصير) | **عالية جدًا مع `DPoP`** (الرمز المسروق لا يعمل بلا المفتاح الخاص) | تطبيقات الويب (SPA/SSR) والجوال وتكامل الهوية | `oauth2` + `openidconnect` + `FromRequestParts` | تعطيل `PKCE` أو حفظ `Refresh Token` في `localStorage` |
| **5. Mutual TLS (`mTLS` / `SPIFFE`)** | مصادقة متبادلة بشهادات X.509 للعميل والخادم (RFC 8705) | Stateless في طبقة النقل (مع تدوير شهادات قصيرة) | **قصوى** (المفتاح الخاص لا يغادر العميل ولا يُرسَل كـ Bearer) | اتصال داخلي بين خدمات مصغّرة (`gRPC`/Mesh) | `rustls` + `tonic` TLS + `SPIFFE/SPIRE` | شهادات طويلة العمر بلا تدوير آلي أو فحص SAN |
| **6. Passkeys / `WebAuthn` (`FIDO2`)** | توقيع تحدّي عشوائي بمفتاح عام/خاص مربوط بنطاق `RP ID` | Stateful (تحدّي `challenge` + عدّاد) | **مقاومة للتصيّد (`Phishing-Resistant`)** بحكم الربط التشفيري بـ Origin | تسجيل دخول البشر في المتصفح والتطبيقات | `webauthn-rs` | عدم فحص `origin`/`rpId` أو قبول إعادة استخدام `challenge` |
| **7. Webhook Signature Verification** | ترويسة `HMAC-SHA256(secret, timestamp + "." + raw_body)` | Stateless (مع فحص نافذة زمنية ±5 د) | عالية ضد التزوير وReplay ضمن النافذة | استقبال أحداث غير متزامنة (Stripe/GitHub) | مستخرج `Bytes` واحد + `hmac` + `subtle` | تحليل JSON قبل التحقق من البايتات الخام أو مقارنة `==` العادية |

---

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
            self.revoked = true; // كشف إعادة استخدام -> إبطال العائلة بالكامل
            return "reuse_detected_revoked_all";
        }
        if presented != self.current { return "invalid_token"; }
        self.used.insert(presented);
        self.current = next;
        "rotated"
    }
}

fn main() {
    let mut fam = RefreshFamily { current: "rt_1", used: HashSet::new(), revoked: false };
    println!("{} | {} | {}", fam.rotate("rt_1", "rt_2"), fam.rotate("rt_1", "rt_3"), fam.rotate("rt_2", "rt_4"));
}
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
    // تعليمي فقط: FNV-1a ليس هاشًا تشفيريًا؛ والفاصل 0xff يعمل هنا فقط لأن &str (UTF-8) لا يحتوي 0xff بخلاف PAE الحقيقي (Length-Prefixing)
    fn tag(&self, payload: &str, implicit_tenant: &str) -> u64 {
        let mut h = 0xcbf29ce484222325u64 ^ self.key;
        for b in payload.bytes().chain([0xff]).chain(implicit_tenant.bytes()) {
            h = h.wrapping_mul(0x100000001b3) ^ u64::from(b);
        }
        h
    }

    fn seal(&self, payload: &str, implicit_tenant: &str) -> String {
        format!("v4.local.{payload}.{:016x}", self.tag(payload, implicit_tenant))
    }

    fn open<'a>(&self, token: &'a str, implicit_tenant: &str) -> Result<&'a str, &'static str> {
        let body = token.strip_prefix("v4.local.").ok_or("unsupported version/purpose")?;
        let (payload, hex_tag) = body.rsplit_once('.').ok_or("malformed token")?;
        let expected = format!("{:016x}", self.tag(payload, implicit_tenant));
        if hex_tag.len() != expected.len() {
            return Err("invalid-mac");
        }
        let mut diff = 0u8;
        for (&a, &b) in hex_tag.as_bytes().iter().zip(expected.as_bytes()) {
            diff |= a ^ b;
        }
        if diff == 0 { Ok(payload) } else { Err("auth tag or implicit assertion mismatch") }
    }
}

fn main() {
    let g = PasetoGuard { key: 0x51a7_9921_c0de_4411 };
    let tok = g.seal("sub=usr_7;exp=9999", "tenant-a");
    assert_eq!(g.open(&tok, "tenant-a"), Ok("sub=usr_7;exp=9999"));
    assert_eq!(g.open(&tok, "tenant-b"), Err("auth tag or implicit assertion mismatch"));
    let forged = format!("{tok}{}", "0".repeat(256));
    assert_eq!(g.open(&forged, "tenant-a"), Err("invalid-mac"));
    assert_eq!(g.open("v2.public.abc.00", "tenant-a"), Err("unsupported version/purpose"));
    println!("PasetoGuard verified");
}
```

</details>

---

- اعتمد **OAuth 2.0 Authorization Code + PKCE (`S256`)** ومطابقة حرفية لـ `redirect_uri` مع **`state` + `nonce`** في **OIDC** وتدوير **JWKS** الديناميكي المحمي بحارس التبريد (`Cooldown`) والمثبَّت بـ `kid` و`entry.alg` دون الوثوق بـ `jku`/`x5u`.
- ثبّت خوارزمية **`JWT`** صراحةً على الخادم مع `iss`/`aud`/`exp`/`nbf` وفحص إلغاء **`jti`** بفشل مغلق مع تقليم **TTL** وتدوير **`Refresh Token`** بكشف إعادة الاستخدام، وفضّل **`PASETO v4`** مع **`ImplicitAssertion`** للرموز الداخلية لإلغاء ثغرات مرونة الخوارزمية جذريًا.
- ادمج المصادقة في **`Axum`** و **`Tower`** عبر **`FromRequestParts<S>`** ونمط **`Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> State>`)** مع احترام قيد **`Pin<Box<dyn Future + Send>>`** لضمان سلامة الخيوط ومنع وصول أو تزوير الرموز غير المُتحقَّق منها وقت الترجمة.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749), [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636), [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700), [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449), [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705), [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519), [W3C WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/), [PASETO Specification](https://paseto.io/), [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/), [`docs.rs/pasetors`](https://docs.rs/pasetors/), [`docs.rs/oauth2`](https://docs.rs/oauth2/), [`docs.rs/openidconnect`](https://docs.rs/openidconnect/), [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)
