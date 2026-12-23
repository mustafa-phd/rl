# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`

المصادقة (**Authentication — من أنت؟**) تثبت الهوية عبر **OpenID Connect (OIDC)** أو جلسة موقَّعة، بينما التفويض (**Authorization — ماذا يحق لك؟**) يفوّض الصلاحيات عبر **OAuth 2.0 Authorization Code + PKCE (`S256`)** ورموز وصول مقيَّدة (**JWT** مثبَّت الخوارزمية مع تحديث **JWKS** محمي بالتبريد وقائمة إلغاء **`jti`** محدودة بـ **TTL**، أو **PASETO v4**).

يُفرض كلاهما معماريًا في **`Axum`** و **`Tower`** عبر مستخرجات **`FromRequestParts<S>`** مع نمط **`Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> State>`)** بحيث يستحيل وصول أو تزوير رمز غير مُتحقَّق منه وقت الترجمة.

**خريطة الدرس:** نبدأ ببناء خط أنابيب `PKCE`/`OIDC`/`JWKS` و`Token<State>` المختوم ثم تكامل `Axum`/`Tower` الإنتاجي، ثم نشرح `BoxFuture` و`PhantomData<fn() -> State>`، ونفصّل `OAuth 2.0` و`OIDC` ومقارنة `JWT` ضد `PASETO v4` وإلغاء `jti`.

> **حدود الملكية المعمارية في الدورة:** يركّز هذا الدرس على **هندسة وبناء** خط أنابيب المصادقة والتفويض داخل `Axum`/`Tower` (تدفقات `OAuth 2.0` و`OIDC` ومستخرجات `FromRequestParts` وقائمة إلغاء `jti` و`JWT` مقابل `PASETO v4`).

- **مفاتيح API وأساليب الوصول الحديثة:** راجع [الدرس 5.3ب: معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md).
- **تأطير `PAE` ومعادلة `PKCE S256`:** مشروحة ذاتيًا داخل هذا الدرس أدناه (وقراءة تعمّقية اختيارية للبدائيات السلكية التشفيرية في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)).
- **الاستغلال الهجومي المتقدم (`SAML XSW`، `Pre-Hijacking`، تجاوز `MFA`، و`ATO`):** راجع [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).
- **الحزمة العملية المرافقة:** [`level-05-web-db`](../examples/level-05-web-db/) (`src/auth.rs` و`src/web.rs` — تفوّض البدائيات السلكية إلى [`token-primitives`](../examples/token-primitives/) المُعاد تصديرها من `level-09-crypto-pqc`) عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`.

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

**نقطة فحص ذهنية قبل الانتقال إلى `JWKS`:**
- **لماذا فشل مغلق قبل إصدار الرمز؟** رفض `code_verifier` خارج النطاق `43..=128` أو عدم تطابق `state`/`nonce` يمنع اعتراض رمز التفويض (PKCE)، وهجوم `Login CSRF` (`state`)، وإعادة تشغيل `ID Token` (`nonce`) قبل لمس طبقة الجلسة.
- **ماذا يحدث بعد إصدار الرمز؟** ينتقل عبء التحقق إلى خادم الموارد الذي يحتاج مفتاح التحقق العام من نقطة `JWKS` دون أن يفتح سطح هجوم **JWKS Cache-Busting DoS** عبر مفاتيح `kid` مزوّرة.
- **المرجع التنفيذي الكامل:** يختبر [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) مسارات `PKCE S256` وتبريد `JWKS` وتقليم `jti` ببدائيات تشفيرية فعلية.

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
    fn default() -> Self { Self { entries: HashMap::new(), max_leeway_secs: 30 } }
}

impl RevocationStore {
    fn revoke_until(&mut self, jti: &'static str, expires_at_unix: u64) {
        let retain_until = expires_at_unix.saturating_add(self.max_leeway_secs);
        self.entries.entry(jti).and_modify(|u| *u = (*u).max(retain_until)).or_insert(retain_until);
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

fn is_safe_kid(kid: &str) -> bool {
    !kid.is_empty() && kid != "." && kid.len() <= 128 && !kid.contains("..")
        && kid.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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

    fn resolve_with_refresh<F>(&mut self, kid: &str, header_alg: &str, now_tick: u64, refresh: F) -> Result<(Alg, u64), &'static str>
    where
        F: FnOnce() -> Result<Vec<(&'static str, Alg, u64)>, &'static str>,
    {
        // 1. قائمة السماح وفحص kid الآمن قبل الكاش والتحديث (يمنع حرق التبريد بـ HS256/none)
        if header_alg != "EdDSA" { return Err("unsupported algorithm (pre-lookup allowlist)"); }
        if !is_safe_kid(kid) { return Err("unsafe kid rejected before lookup"); }
        if let Some(&entry) = self.keys.get(kid) { return Ok(entry); }
        if self.last_refresh_tick.is_some_and(|last| now_tick.saturating_sub(last) < self.cooldown_secs) {
            return Err("unknown kid (refresh cooldown active)");
        }
        let fetched = refresh();
        self.last_refresh_tick = Some(now_tick); // ختم التبريد فور الجلب قبل فحص الخطأ/الحمولة
        let fetched = fetched?;
        if fetched.is_empty() { return Err("empty jwks rejected"); }
        let mut next = HashMap::with_capacity(fetched.len());
        for (k, a, v) in fetched {
            if !is_safe_kid(k) { return Err("unsafe kid in jwks rejected"); }
            if next.insert(k, (a, v)).is_some() { return Err("duplicate kid in jwks rejected"); }
        }
        self.keys = next;
        self.keys.get(kid).copied().ok_or("unknown kid after refresh")
    }
}

fn main() {
    let mut jwks = JwksCache::new(vec![("key-2026-01", Alg::EdDsa, 9917)], 30);
    let mut refresh_calls = 0usize;
    // خوارزمية غير مدعومة (HS256) أو kid غير آمن يُرفضان قبل التحديث ولا يحرقان التبريد
    assert!(jwks.resolve_with_refresh("unknown-kid", "HS256", 1500, || { refresh_calls += 1; Ok(vec![]) }).is_err());
    assert!(jwks.resolve_with_refresh("../etc/passwd", "EdDSA", 1500, || { refresh_calls += 1; Ok(vec![]) }).is_err());
    assert_eq!(refresh_calls, 0);
    // لأن التبريد لم يُحرق، ينجح التدوير الشرعي لـ key-2026-02 في نفس اللحظة (1500)
    let entry = jwks.resolve_with_refresh("key-2026-02", "EdDSA", 1500, || {
        refresh_calls += 1;
        Ok(vec![("key-2026-01", Alg::EdDsa, 9917), ("key-2026-02", Alg::EdDsa, 4242)])
    }).unwrap();
    assert_eq!((entry, refresh_calls), ((Alg::EdDsa, 4242), 1));
    assert!(jwks.resolve_with_refresh("kid-attacker", "EdDSA", 1505, || { refresh_calls += 1; Ok(vec![]) }).is_err());
    assert_eq!(jwks.resolve_with_refresh("kid-missing", "EdDSA", 1530, || { refresh_calls += 1; Err("idp 503") }), Err("idp 503"));
    assert_eq!(jwks.resolve_with_refresh("kid-missing", "EdDSA", 1560, || { refresh_calls += 1; Ok(vec![]) }), Err("empty jwks rejected"));
    assert_eq!((refresh_calls, jwks.resolve_with_refresh("key-2026-01", "EdDSA", 1565, || unreachable!())), (3, Ok((Alg::EdDsa, 9917))));

    let mut rev = RevocationStore::default();
    rev.revoke_until("jti-old-1", 1400); // يُحتفَظ به حتى 1430 (exp + 30s leeway)
    assert_eq!((rev.prune_expired(1400), rev.is_revoked_at("jti-old-1", 1429), rev.prune_expired(1430)), (0, true, 1));
    println!("JWKS pre-lookup allowlist, cooldown rotation & jti TTL revocation verified");
}
```

### 3) خط أنابيب الرمز بـ `Typestate` المختوم (`Token<Unverified>` ← `Token<Verified>`)

**ثوابت `JWKS` والإلغاء التي تثبتها المرحلة السابقة:**
- **قائمة السماح قبل البحث والتبريد (`Pre-Lookup Allowlist`):** رفض `header_alg != "EdDSA"` أو `kid` غير الآمن (`..` أو مسار ملف) قبل استدعاء `refresh` يمنع المهاجم من حرق نافذة التبريد وتعطيل التدوير الشرعي للمفاتيح.
- **ختم ساعة التبريد فور الجلب (`last_refresh_tick = Some(now_tick)`):** يُسجَّل التوقيت قبل فحص نجاح الاستجابة أو فراغ الحمولة، بحيث لا تتحوّل أعطال مزوّد الهوية (`503`) إلى عاصفة إعادة محاولة.
- **سقف الاحتفاظ بـ `jti` (`exp + max_leeway_secs`):** تقليم القيد قبل انتهاء هامش انحراف الساعة يسمح لرمز مُلغى بالعودة للحياة ("Zombie Token") خلال نافذة الـ `30s`، وتغطّي [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) هذه الحالات الحدية بالكامل.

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

**كيف يترجم نموذج `Typestate` السابق إلى خادم `Axum` إنتاجي؟**
- **إلغاء المسارات غير المحمية وقت الترجمة:** أي معالج يطلب `VerifiedUser` (مثل `GET /me` في [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)) يجبر `Axum` على تشغيل `FromRequestParts<Arc<AuthState>>` قبل تنفيذ سطر واحد من منطق العمل.
- **قراءة `JWKS` بلا أقفال كتابة:** استخدام `tokio::sync::watch::Sender<Arc<HashMap<...>>>` يعزل المسار السريع عن قفل `refresh_gate` (المبني على `Instant` الرتيب ضد قفزات `NTP`).
- **تطابق هامش الإلغاء بفشل مغلق (`Fail-Closed`):** إذا كان `retention_leeway_secs() < val.leeway` يُرجع المستخرج `500` فورًا بدل السماح بقبول رمز مُلغى.

#### أ) مستخرج `VerifiedUser` (تحقق `JWT` + `JWKS` + `RevocationStore` بفشل مغلق)

```rust
// [خارجي: يتطلب axum = "0.8" و axum_extra و tokio و serde و jsonwebtoken و pasetors]
use axum::{extract::FromRequestParts, http::{request::Parts, StatusCode}};
use axum_extra::{headers::{authorization::Bearer, Authorization}, TypedHeader};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use pasetors::{keys::SymmetricKey, version4::V4};
use std::{collections::HashMap, sync::Arc};

struct JwksEntry { alg: Algorithm, key: DecodingKey } // مثبَّتة بـ Algorithm::EdDSA (لا HS256 أبدًا)

trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
    fn retention_leeway_secs(&self) -> u64;
}

struct AuthState {
    jwks_tx: tokio::sync::watch::Sender<Arc<HashMap<String, JwksEntry>>>, // لقطات قراءة حرة من القفل
    refresh_gate: tokio::sync::Mutex<Option<tokio::time::Instant>>,        // بوابة بساعة رتيبة ضد قفزات NTP
    jwks_cooldown: std::time::Duration,
    revocations: Arc<dyn RevocationStore>,
    paseto_key: SymmetricKey<V4>,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) } // RFC 7519 §4.1.3: aud قد يكون نصًا أو مصفوفة

#[derive(serde::Deserialize)]
struct AccessClaims { sub: String, iss: String, aud: Audience, iat: u64, exp: u64, nbf: u64, jti: String }
struct VerifiedUser { iss: String, sub: String } // المفتاح الفريد للهوية هو الزوج (iss, sub) معًا

impl FromRequestParts<Arc<AuthState>> for VerifiedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AuthState>) -> Result<Self, Self::Rejection> {
        let TypedHeader(Authorization(bearer)) = TypedHeader::<Authorization<Bearer>>::from_request_parts(parts, state)
            .await.map_err(|_| StatusCode::UNAUTHORIZED)?;

        let header = decode_header(bearer.token()).map_err(|_| StatusCode::UNAUTHORIZED)?;
        // 1. قائمة سماح الخوارزمية قبل أي بحث في الكاش أو تحديث JWKS (يمنع حرق التبريد بـ HS256/none)
        if header.alg != Algorithm::EdDSA {
            return Err(StatusCode::UNAUTHORIZED);
        }
        // تحصين RFC 8725 / RFC 9068: تطبيع header.typ (إزالة بادئة application/ اختياريًا) ومقارنة غير حساسة لحالة الأحرف
        let normalized_typ = header.typ.as_deref().and_then(|t| match t.split_once('/') {
            Some((prefix, sub)) if prefix.eq_ignore_ascii_case("application") && !sub.is_empty() && !sub.contains('/') => Some(sub),
            Some(_) => None,
            None if !t.is_empty() => Some(t),
            None => None,
        });
        if !normalized_typ.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let kid = header
            .kid
            .filter(|k| {
                !k.is_empty()
                    && k != "."
                    && k.len() <= 128
                    && !k.contains("..")
                    && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
            .ok_or(StatusCode::UNAUTHORIZED)?;

        // المسار السريع: استنساخ Arc لأحدث لقطة من watch دون أي قفل كتابة
        let (pinned_alg, key) = {
            let snapshot = Arc::clone(&*state.jwks_tx.borrow());
            snapshot.get(&kid).map(|e| (e.alg, e.key.clone()))
        }
        .ok_or(StatusCode::UNAUTHORIZED)?; // المسار البطيء: refresh_gate.lock().await ثم ختم Instant فور اكتمال fetch_jwks().await

        // تثبيت الخوارزمية وفق المفتاح العام الموثوق في JWKS (يرفض خلط EdDSA -> HS256 فورًا)
        let mut val = Validation::new(pinned_alg);
        val.leeway = 30; // ضبط صريح ≤ 30s (افتراضي jsonwebtoken هو 60s)
        val.set_issuer(&["https://idp.example.com"]);
        val.set_audience(&["api.example.com"]);
        val.validate_nbf = true;
        val.set_required_spec_claims(&["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]);

        let data = decode::<AccessClaims>(bearer.token(), &key, &val).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let now_unix = 1_700_000_100; // في الإنتاج: SystemTime::now()
        if data.claims.nbf >= data.claims.exp || data.claims.exp <= data.claims.iat
            || data.claims.exp.saturating_sub(data.claims.iat) > 900
            || now_unix.saturating_sub(data.claims.iat) > 900
            || data.claims.iat > now_unix.saturating_add(val.leeway)
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        // فحص تطابق هامش الاحتفاظ بفشل مغلق قبل الاستعلام عن الإلغاء لمنع بعث الرموز الملغاة
        if state.revocations.retention_leeway_secs() < val.leeway {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        if data.claims.jti.trim().is_empty()
            || state.revocations.is_revoked_at(&data.claims.jti, now_unix.saturating_sub(val.leeway))
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(VerifiedUser { iss: data.claims.iss, sub: data.claims.sub })
    }
}
```

#### ب) فك تشفير `PASETO v4.local` بربط `Implicit Assertion`، وبدء `OIDC PKCE`، وربط `Router`

**نقطة فحص قبل الانتقال إلى `PASETO v4.local` و`OIDC`:**
- **لماذا نُطبّع `header.typ`؟** يسمح `RFC 9068` بـ `at+jwt` أو `application/at+jwt` بأحرف كبيرة أو صغيرة؛ التطبيع غير الحساس لحالة الأحرف يرفض رموز الهوية (`ID Token`) أو رموز التحديث من التسلل كرموز وصول.
- **لماذا نجمع `nbf < exp` و`iat <= now + leeway` وسقف العمر الثلاثي؟** يطابق `token_primitives::validate_jwt_temporal_claims` (بسقف افتراضي `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`، ومضيَّق هنا إلى `900s` لرموز الوصول) لرفض النوافذ الفارغة أو المعكوسة (`nbf >= exp`) تحت هامش `2 * leeway`، وقمع الرموز المؤرَّخة مستقبليًا، وضبط العمر بثلاثة شروط مشبعة: `exp - iat <= max_age` و`now - iat <= max_age` (لإغلاق فجوة تمدّد العمر داخل هامش ما بعد انتهاء `exp`)، والشرط الاحتياطي `exp - now <= max_age` عند غياب `iat`.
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
    let rules = ClaimsValidationRules::new();
    // Implicit Assertion: يربط التشفير بـ tenant_id عبر Option<&[u8]> دون كتابته داخل الرمز! (ومرّر Some(&footer) عند استخدام Footer)
    let trusted = local::decrypt(key, &untrusted, &rules, None, Some(tenant_id.as_bytes()))?;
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

**توقّع الخطأ القريب قبل القراءة:** لو حاول معالج استدعاء `delete_account` برمز خام قبل استدعاء `verify(...)`، هل يُكتشف الخلل في وقت التشغيل أم يرفضه المترجم قبل بناء الثنائي أصلًا؟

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
            // RFC 9110 §11.1: مخطط المصادقة غير حساس لحالة الأحرف (Bearer / bearer / BEARER)
            let (scheme, sub) = hdr.split_once(' ').ok_or(401u16)?;
            if !scheme.eq_ignore_ascii_case("Bearer") || sub.is_empty() {
                return Err(401);
            }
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
    let mut parts = ReqParts { auth_header: Some("bearer usr_9".into()) };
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

### 2. تمهيد ذاتي: `mod sealed` و `pub struct State(());` و `PhantomData<fn() -> State>` وقيود `Send + Sync`

يمنع نمط **`Typestate` المختوم** وصول رمز غير مُتحقَّق منه إلى معالج محمي **وقت الترجمة** وبصفر كلفة تشغيلية عبر ثلاث ركائز متكاملة (قراءة تعمّقية اختيارية في [الدرس 2.2](../level-02-domain-and-abstractions/02-typestate-and-invariants.md)):

| المفهوم | الشكل الآمن في Rust | الخطأ الذي يمنعه وقت الترجمة |
| --- | --- | --- |
| **سمة مختومة (`Sealed Trait`)** | `mod sealed { pub trait Sealed {} }` مع `pub trait TokenState: sealed::Sealed {}` | يمنع أي حزمة خارجية من تزوير حالة جديدة عبر `impl TokenState for FakeAdmin {}`. |
| **علامة حالة خاصة (`Private ZST`)** | `pub struct Verified(());` بدل `pub struct Verified;` | الحقل الخاص `()` يمنع أي كود خارجي من إنشاء `Verified` مباشرة (`E0451`) مع الحفاظ على حجم `0` بايت. |
| **شاهد التباين (`PhantomData`)** | `PhantomData<fn() -> State>` بدل `PhantomData<State>` | يعرّف شاهدًا غير مالك (متغيرًا طرديًا / Covariant) بلا `Drop Check` ولا يسرّب `!Send`/`!Sync` إلى `Token<State>`. |

- **قيود `RevocationStore: Send + Sync` و `JwksProvider: Send + Sync` والتحديث غير الحاجب:**
  - **مشاركة حالة `Axum`:** لأن `Arc<AppState>` تُشارَك عبر جميع خيوط `Tokio`، يشترط المترجم أن تكون كائنات السمات (`&dyn RevocationStore`) والمزوّدات غير المتزامنة (`P: JwksProvider`) آمنة للنقل والمشاركة المتزامنة (`Send + Sync`).
  - **تحديث `JWKS` بلا حجب:** لا تحجز أبدًا `std::sync::RwLock` عبر جلب شبكة `fetch_jwks` داخل مستخرج `async` (لأن ذلك يشلّ خيوط `Tokio` ويحجب كل القارئين)؛ بل انشر لقطات الكاش كـ **`Arc<HashMap<String, JwkEntry>>`** عبر **`tokio::sync::watch`** للقراءة الحرة من القفل، وسلسِل التحديث البطيء وحده خلف **`tokio::sync::Mutex<Option<tokio::time::Instant>>`** (انظر [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs)).

يُثبت المثال المختصر أدناه كيف يحصر `mod sealed` و `pub struct State(());` و `PhantomData<fn() -> State>` الانتقال إلى الحالة المُتحقَّق منها مع بقاء `Token<State>` قابلًا للإرسال والمشاركة (`Send + Sync`):

```rust
mod auth_primer {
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
        subject: String,
        _state: PhantomData<fn() -> State>,
    }

    impl Token<Unverified> {
        pub fn from_raw(subject: &str) -> Self {
            Self { subject: subject.to_string(), _state: PhantomData }
        }
        pub fn verify(self, valid: bool) -> Result<Token<Verified>, &'static str> {
            if !valid { return Err("invalid token"); }
            Ok(Token { subject: self.subject, _state: PhantomData })
        }
    }

    impl Token<Verified> {
        pub fn subject(&self) -> &str { &self.subject }
    }
}

fn assert_send_sync<T: Send + Sync>() {}

fn main() {
    assert_send_sync::<auth_primer::Token<auth_primer::Verified>>();
    let verified = auth_primer::Token::from_raw("user-42").verify(true).unwrap();
    assert_eq!(verified.subject(), "user-42");
}
```

- اختِم سمة الحالة بـ `mod sealed { pub trait Sealed {} }`، واستخدم `pub struct State(());` لمنع الإنشاء الخارجي (`E0451`).
- اختر `PhantomData<fn() -> State>` دائمًا للحالات الشبحية داخل خدمات `async` حتى لا تسرّب قيود `Drop Check` أو `!Send`/`!Sync`.

---

## المعايير الأربعة للهوية والرموز (OAuth 2.0، OIDC، JWT، PASETO)

### 1. `OAuth 2.0 Authorization Code + PKCE (S256)` و `OpenID Connect Core` (ملخّص تطبيقي)

- **التدفق المعتمد وحده (`RFC 9700`):** يُلغي معيار **OAuth 2.0 Security BCP** كلًا من **Implicit Flow** و **ROPC**، ويفرض **Authorization Code + PKCE (`S256`)** حتى على العملاء السريّين (**Confidential Clients**): يولّد العميل `code_verifier` عشوائيًا (`43..=128` محرفًا من أحرف `unreserved`)، ويحسب التحدي بالمعادلة **`code_challenge = BASE64URL_NOPAD(SHA256(ASCII(code_verifier)))`**، ويقارن التحدي عند التبادل بزمن ثابت دون خروج مبكر (مع رفض `plain` ومطابقة `redirect_uri` حرفيًا `==`).
- **`ID Token` مقابل `Access Token` ومفتاح الهوية `(iss, sub)`:** يثبت `ID Token` هوية المستخدم لتطبيقك ولا يُمرَّر لـ APIs خارجية، بينما يفوّض `Access Token` الوصول للـ Resource Server. اربط حساب المستخدم في قاعدة بياناتك دائمًا بالزوج **`(iss, sub)` معًا** (وليس `sub` وحده أبدًا) لمنع **Account Takeover** عند تعدّد مزوّدي الهوية (`IdPs`).
- **دور `state` و `nonce` باختصار:** يربط **`state`** (عشوائي `256-bit` في `HttpOnly; SameSite=Lax` Cookie) استجابة `/callback` بنفس المتصفح ضد **Login CSRF**، بينما يُوقَّع **`nonce`** داخل `ID Token` لمنع إعادة تشغيله (**Replay**) *(قراءة تعمّقية اختيارية في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md))*.

### 1ب. تمهيد ذاتي: التأطير السلكي مسبوق الطول (`PAE` و `u64::to_be_bytes` / `u64::to_le_bytes`)

لماذا تفشل التجزئة أو التوقيع فوق حقول ملتصقة مباشرةً (`"ab" + "c"` مقابل `"a" + "bc"`) أو مفصولة بفاصل `:`؟ لأن المهاجم يستطيع إزاحة الحدود بين الحقول فيتطابق توقيع حقلَين مختلفَين (**Concatenation Ambiguity**). الحل الهندسي هو **التأطير مسبوق الطول (Length-Prefixed Wire Framing)**: كتابة عدد الحقول ثم طول كل حقل بعرض ثابت قبل بايتاته، فيصبح الترميز حقنًا أحاديًا (**Injective**) لا يلتبس أبدًا حتى لو احتوت الحقول فواصل أو بايتات صفرية.

- **تأطير `PAE` في `PASETO` ومفاتيح API (`api_keys.rs`):** يكتب عدد الأجزاء كـ `u64::to_le_bytes()` (8 بايت Little-Endian)، ثم لكل جزء يكتب طوله `u64::to_le_bytes()` متبوعًا ببايتاته الخام.
- **التأطير الشبكي القياسي (`gRPC-Web` و TLV):** تعتمد بروتوكولات الشبكة ترتيب **`Big-Endian`** (`u32::to_be_bytes()` في ترويسة `gRPC-Web` ذات 5 بايت، أو `u64::to_be_bytes()` للإطارات 64 بت)؛ القاعدة المشتركة واحدة: **الطول الثابت يسبق الحمولة دائمًا** لمنع التباس الحدود.

```rust
fn pae_encode_le(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    out
}

fn frame_be(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn main() {
    // اللصق الساذج يتصادم: "ab"+"c" == "a"+"bc"
    assert_eq!(format!("{}{}", "ab", "c"), format!("{}{}", "a", "bc"));
    // بينما تأطير PAE مسبوق الطول يفرّق بينهما حتميًا
    assert_ne!(pae_encode_le(&[b"ab", b"c"]), pae_encode_le(&[b"a", b"bc"]));
    assert_eq!(&frame_be(b"hi")[..8], &2u64.to_be_bytes());
}
```

- لا تلصق الحقول بفاصل نصي قبل حساب `HMAC` أو التوقيع؛ سبّق كل حقل بطوله بعرض ثابت (`to_le_bytes` في `PAE` أو `to_be_bytes` في الإطارات الشبكية).
- تحقّق دائمًا من حدود الطول المعلن قبل تخصيص الذاكرة عند فك الإطارات لمنع هجمات استنزاف الذاكرة (`OOM DoS`).

### 2. تدوير `JWKS` غير المتماثل بلقطات `watch` وتحصين التحديث (`Anti-DoS Cooldown`)

يوضح المخطط التالي بوابات التحقق المتسلسلة قبل منح المعالج كائن `Token<Verified>` المختوم:

```text
Authorization: Bearer <jwt>  (مطابقة Bearer دون حساسية لحالة الأحرف - RFC 9110)
  ├─► 1. Pre-Lookup Gate: alg ∈ {EdDSA} (لا none/HS256) + typ == at+jwt + safe kid
  │      (يرفض الهجمات قبل لمس الكاش حتى لا تُحرَق نافذة التبريد!)
  ├─► 2. Fast Path (Lock-Free): Arc<HashMap<kid, JwkEntry>> عبر tokio::sync::watch
  │      └─► عند غياب kid -> Slow Path (Single-Flight Mutex + Instant Cooldown)
  ├─► 3. Crypto & Claims: تثبيت entry.alg + iss/aud/azp + nbf<exp + iat + max_age
  ├─► 4. Fail-Closed jti Check: retention_leeway >= val.leeway ثم is_revoked_at(now-leeway)
  └─► 5. Affine Typestate: Token<Unverified> ──verify()──► Token<Verified> (للمعالج فقط)
```

- **تدوير `JWKS` غير المتماثل (`Ed25519`/`EdDSA`) بلقطات حرة من القفل وتحصين التحديث (`Anti-DoS Cooldown`):** تخزّن مجموعة `JWKS` **المفاتيح العامة غير المتماثلة فقط** (مثل `Ed25519` مع `alg = EdDSA` — لا تُخزّن مفاتيح `HS256` متماثلة داخل `JWKS` أبدًا) داخل لقطة `Arc<HashMap<String, JwkEntry>>` منشورة عبر **`tokio::sync::watch`**، ويرفض الباني أي `kid` مبدئي فارغ أو غير آمن أو مكرر بفشل مغلق عند الإقلاع. عند ورود طلب:
  1. **قائمة سماح الخوارزميات وفحص `kid` الآمن قبل الكاش (`Pre-Lookup Gate`):** قبل أي قراءة من `watch` أو دخول إلى `refresh_gate`، ارفض فورًا `alg: none` وأي خوارزمية غير مدرجة في قائمة السماح الصريحة (`EdDSA` فقط) وروابط `jku`/`x5u`، وارفض أي `kid` فارغ أو غير آمن (`"."` أو `".."` أو محارف خارج `[A-Za-z0-9._-]` أو أطول من 128 بايت). هذا الحارس يمنع إرسال رموز `HS256` بـ `kid` عشوائي لإطلاق `fetch_jwks` أو حرق نافذة التبريد.
  2. **المسار السريع (بلا انتظار):** يقرأ الطلب أحدث لقطة `Arc` من `watch`، ويثبّت `header.alg == entry.alg` ضد المفتاح الموثوق، ويتحقق من توقيع `Ed25519` مباشرةً حتى لو كان هناك تحديث `JWKS` شبكي بطيء قيد التنفيذ في مهمة أخرى.
  3. **المسار البطيء (أحادي الرحلة + تبريد رتيب وآمن ضد الإلغاء):** عند غياب `kid`، تنتظر المهام المتنافسة خلف **`tokio::sync::Mutex<Option<Instant>>`**، فتعيد فحص اللقطة بعد أخذ القفل (**Single-Flight Deduplication**)، ثم تفحص مدة التبريد بساعة رتيبة (**`Instant`**) لتجنّب قفزات **NTP** ومنع **تضخيم الحرمان من الخدمة (`DoS Amplification`)**. ميّز بوضوح بين حالتين عند **`fetch_jwks().await`**:
     - **إلغاء المستقبل قبل اكتمال `.await` (`Cancel-Safety`):** لا تختم `last_refresh` قبل `.await`؛ فإذا أُسقط المستقبل تحت `TimeoutLayer` يظل `last_refresh` دون تغيير ويستطيع الطلب التالي إعادة المحاولة فورًا دون حظر.
     - **اكتمال `.await` بفشل شبكي أو حمولة مشوَّهة:** اختم `last_refresh = Some(clock.now())` **فور عودة `.await`** قبل معالجة الخطأ (`?`) وقبل فحص الحمولة — فترك التبريد مفتوحًا عند تعطل مزوّد الهوية أو عودة `JWKS` فارغًا/مكررًا يتيح لطلبات `kid` مجهولة إغراق المزوّد المعطَّل. وبعد ختم التبريد، **ارفض القوائم الفارغة (`[]`) أو أي `kid` فارغ أو غير آمن أو مكرر قبل `send_replace`** حتى تبقى اللقطة الصالحة المخزَّنة فعّالة دون انقطاع.

### 3. `JWT` (`RFC 7519`) مقابل `PASETO` (`v4.local` / `v4.public`) وتدوير `Refresh Token`

| البُعد الهندسي | `JWT` (`RFC 7519` / `RFC 8725`) | `PASETO` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية (Algorithm Agility)** | يضع `alg` داخل رأس غير موثوق -> يفتح ثغرات **`alg: none`** و **خلط `RS256 → HS256`** إن لم تُثبِّت الخوارزمية صراحةً | **ممنوعة تصميميًا:** الإصدار `v4` يثبّت الخوارزمية حتميًا (`XChaCha20` للتشفير التدفّقي + وسم `BLAKE2b-256` بمفتاح فوق `PAE` في `v4.local`، و`Ed25519` في `v4.public`) |
| **السرية مقابل التوقيع العام** | `JWS` موقَّع مكشوف (Base64URL قابل للقراءة)؛ التشفير يتطلب `JWE` معقّدًا | **`v4.local`:** تشفير مُصادَق (AEAD) بمفتاح متماثل للخدمات الداخلية؛ **`v4.public`:** توقيع عام (`Ed25519`) للخدمات الموزَّعة |
| **الربط السياقي (`Implicit Assertions`)** | غير مدمج؛ أي ربط بمستأجر أو مسار يتطلب كتابته داخل الـ Payload | **`ImplicitAssertion`:** بيانات إضافية تدخل في المصادقة التشفيرية (`AAD`/توقيع) **دون إرسالها داخل الرمز** (مثل `tenant_id` أو `service_id`) |
| **التوافق القياسي** | إلزامي للتكامل الخارجي مع **OIDC** و **OAuth 2.0 IdPs** | الخيار الأنظف والأكثر أمانًا للرموز التي **يصدرها ويتحقق منها نظامك أنت** |

- **تحصين `JWT` وفق `RFC 8725` وقائمة إلغاء `jti` المحدودة بـ `TTL`:** (قراءة تعمّقية اختيارية: جدول هجمات `JWT` في [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) والتفاصيل التشفيرية لـ `JWS`/`JWE`/`DPoP`/`mTLS` في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md))
  - **فحص `iss` و `aud`/`azp` والادعاءات الزمنية (`exp`/`nbf`/`iat`):** افحص دائمًا `iss` (المُصدِر) و `aud` (مع دعم **`aud` كمصفوفة** `["api-a", "api-b"]` وفق **RFC 7519 §4.1.3** والتحقق من **`azp`** في **OIDC** عند تعدد الجمهور)، و `exp` بهامش ساعة ضيق ≤ 30 ثانية (`DEFAULT_JWT_MAX_LEEWAY_SECS` في `token-primitives`)، و `nbf` مع فرض ثابت **`nbf < exp`** (مطابقًا لـ `token_primitives::validate_jwt_temporal_claims` لرفض النوافذ الفارغة أو المعكوسة تحت هامش `2 * leeway`).
  - **سقف العمر الأقصى الثلاثي ورفض `null` الصريح:** افرض سقف العمر (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600` افتراضيًا بحسابات `saturating_sub`: `exp - iat <= max_age` و `now - iat <= max_age` عند وجود `iat` لإغلاق فجوة هامش ما بعد الانتهاء، أو `exp - now <= max_age` عند غياب `iat`) لمنع قبول رموز طويلة العمر غير مقصودة؛ وارفض القيمة الصريحة **`null`** في المطالبات الاختيارية (**`"nbf": null`** عبر `deserialize_non_null_u64` و **`"azp": null`** عبر `deserialize_non_null_string` مع الإبقاء على غياب الحقل كـ `None` عبر `#[serde(default)]`).
  - تحقّق صراحةً من **`header.typ`** (بمقارنة غير حساسة لحالة الأحرف مثل `AT+JWT` مقابل `at+jwt` وفق RFC 7515 / RFC 9068) لمنع خلط أنواع الرموز بين **`at+jwt`** و **`id_token`** و **`logout+jwt`**، وارفض أي امتدادات **`header.crit`** (بما فيها `crit: null` و `crit: []`) وروابط `jku`/`x5u` غير الموثوقة عبر `token-primitives`.
  - **إلغاء `jti` الشامل لهامش الساعة (`claims.exp + leeway`) ومنع بعث الرموز الملغاة:** يظل رمز `JWT` مقبولًا لدى المحقّق طوال نافذة `[claims.exp, claims.exp + val.leeway)` (30 ثانية مع سقفنا القياسي، أو 60 ثانية إذا تُرك افتراضي `jsonwebtoken` دون ضبط `val.leeway = 30`). أي مخزن يُقلّم القيد عند `claims.exp` أو بهامش أصغر من `val.leeway` يبعث الرمز الملغى حيًّا خلال تلك النافذة دون أن تنقذه الإزاحة الخلفية؛ أغلق هذه الفجوة بثلاث خطوات متكاملة (مطابقة لـ `examples/level-05-web-db/src/auth.rs`):
    1. **الاحتفاظ والتقليم الشامل للهامش في المخزن:** احسب وقت الاحتفاظ بـ `claims.exp.saturating_add(max_leeway_secs)` (عبر `revocation_retain_until_unix` في `token-primitives` و`RevocationList` بسقف `DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) ولا تُقلّم القيد قبل `now_unix >= claims.exp + max_leeway_secs`، مع التصريح بهامش المخزن عبر `RevocationStore::retention_leeway_secs()`.
    2. **فحص تطابق الهامش بفشل مغلق قبل الاستعلام:** إذا كان `revocations.retention_leeway_secs() < val.leeway`، ارفض الطلب فورًا بـ **`RevocationLeewayMismatch`** (أو `500 Internal Server Error` في المستخرج) **قبل** استدعاء `is_revoked_at`؛ فكل مخزن خارجي يجب أن يضمن الاحتفاظ حتى `claims.exp + leeway` أو يفشل مغلقًا.
    3. **الإزاحة الخلفية في المحقّق (`Verifier Lookback`):** اضبط `val.leeway = 30` صراحةً، وارفض أي `jti` فارغ أو ملغًى بفشل مغلق عبر `is_revoked_at(&claims.jti, now_unix.saturating_sub(val.leeway))`.
    **تنبيه تعدّد النسخ (`Multi-Replica`):** قائمة `RevocationList` في الذاكرة المحلية لا تتشارك بين نسخ الخدمة المتعددة (Pods/Replicas)؛ في الإنتاج متعدد النسخ انقلها إلى مخزن مشترك سريع (مثل Redis بـ TTL لا يقل عن `claims.exp + max_leeway_secs`) أو زامنها عبر بث أحداث (`Pub/Sub`).
- **ملاحظات إنتاجية متقدمة (`DPoP`/`mTLS` و`Footer` في `pasetors`):** في الأنظمة الحساسة (المالية/الإدارية) لا تكفي رموز `Bearer` وحدها لأن سرقة الرمز تتيح إعادة استخدامه؛ قيّد الرمز بالمُرسِل عبر **`DPoP` (RFC 9449)** أو **`mTLS`**. وعند استخدام **`Footer`** في **`pasetors`** (مثل تمرير `kid` أو بيانات وصفية غير مشفّرة)، مرّر كائن **`Footer`** صراحةً للتحقق التشفيري منه لأن الـ `Footer` يدخل في مصادقة `PAE`.
- **تدوير `Refresh Token` وكشف إعادة الاستخدام (`Reuse Detection`):** اجعل `Access Token` قصير العمر (5–15 دقيقة) و`Refresh Token` أحادي الاستخدام يُدوَّر مع كل تجديد ضمن **عائلة رموز (`token_family_id`)** في قاعدة البيانات (مثل `sqlx`/`libsql` من الدرس 5.2). إذا أُعيد تقديم `Refresh Token` سبق استهلاكه، فهذا مؤشر سرقة مؤكد -> **أبطِل العائلة كلها فورًا** وأجبر المستخدم على إعادة الدخول.

### 4. متى تستخدم `FromRequestParts` مقابل `tower::Layer` في `Axum`؟

- **استخدم مستخرج `FromRequestParts<S>` (`VerifiedUser` / `AdminClaims`):** عندما تريد أن يصرّح توقيع المعالج نفسه بنوع الهوية المطلوبة؛ أي مسار يطلب `VerifiedUser` يُجبر وقت الترجمة على التحقق، والمسارات العامة ببساطة لا تطلب المستخرج.
- **استخدم طبقة `tower::Layer` (`middleware::from_fn_with_state`):** عندما تريد سياسة شاملة على مجموعة مسارات فرعية (`Router::nest("/api", ...).route_layer(...)`) مثل التحقق من المفتاح، حقن `VerifiedUser` في `req.extensions_mut()`، أو ربط تقييد المعدل بمعرّف المستأجر قبل وصول الطلب للمعالج.

> **الخطوة التالية:** لدراسة معمارية مفاتيح API الإنتاجية والتدوير بلا توقف (`src/api_keys.rs`) والمصفوفة المقارنة لأساليب الوصول الحديثة السبعة (`HMAC`، `DPoP`، `mTLS`، `WebAuthn`، و`Webhooks`)، انتقل إلى [الدرس 5.3ب: معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md).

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
        // مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
        let mut diff = 0u8;
        for (&a, &b) in hex_tag.as_bytes().iter().zip(expected.as_bytes()) {
            diff |= std::hint::black_box(a ^ b);
        }
        if std::hint::black_box(diff) == 0 { Ok(payload) } else { Err("auth tag or implicit assertion mismatch") }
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

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
