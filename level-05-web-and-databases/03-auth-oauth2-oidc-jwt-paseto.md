# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`

المصادقة (**Authentication — من أنت؟**) تثبت الهوية عبر **OpenID Connect (OIDC)** أو جلسة موقَّعة، بينما التفويض (**Authorization — ماذا يحق لك؟**) يفوّض الصلاحيات عبر **OAuth 2.0 Authorization Code + PKCE (`S256`)** ورموز وصول مقيَّدة (**JWT** مثبَّت الخوارزمية أو **PASETO v4**)، ويُفرض كلاهما معماريًا في **`Axum`** و**`Tower`** عبر مستخرجات **`FromRequestParts<S>`** وطبقات الوسيط مع علامات **`PhantomData` (Typestate)** بحيث يستحيل وصول رمز غير مُتحقَّق منه إلى أي معالج محمي وقت الترجمة.

> **حدود الملكية المعمارية في الدورة:** يركّز هذا الدرس على **هندسة وبناء** خط أنابيب المصادقة والتفويض داخل `Axum`/`Tower` (تدفقات `OAuth 2.0` و`OIDC` ومستخرجات `FromRequestParts` وقائمة إلغاء `jti`). أما البدائيات السلكية التشفيرية وتأطير `PAE` وبناء `PASETO v4.local` بـ `nonce` طوله 32 بايت فيغطّيها المرجع القياسي في [الدرس 9.2ب: أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)، بينما يغوص [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) في الاستغلال الهجومي المتقدم (`SAML XSW`، `Pre-Hijacking`، تجاوز `MFA`، و`ATO`).
>
> **الحزمة العملية المرافقة:** [`level-05-web-db`](../examples/level-05-web-db/) (`src/auth.rs` و`src/web.rs` — تفوّض البدائيات السلكية إلى [`token-primitives`](../examples/token-primitives/) المُعاد تصديرها من `level-09-crypto-pqc`) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`

## مثال عملي: خط أنابيب `PKCE` + `OIDC` + `JWT` مثبَّت الخوارزمية بـ `Typestate`

```rust
use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;

// علامات Typestate صفرية الحجم (ZST): فصل صارم بين الرمز الخام والرمز المُتحقَّق منه
struct Unverified;
struct Verified;

struct Token<State> {
    sub: String,
    scope: String,
    _state: PhantomData<State>,
}

impl Token<Unverified> {
    fn from_raw(raw: &RawJwt) -> Self {
        Self { sub: raw.sub.into(), scope: raw.scope.into(), _state: PhantomData }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Alg { EdDsa, Rs256, Hs256, None }

struct RawJwt {
    alg: Alg,
    kid: &'static str,
    iss: &'static str,
    aud: &'static str,
    sub: &'static str,
    nonce: &'static str,
    scope: &'static str,
    exp: u64,
    nbf: u64,
    jti: &'static str,
    sig_tag: u64,
}

// دالة تجزئة تعليمية حتمية لنمذجة PKCE S256 وتوقيع المفاتيح (في الإنتاج: SHA-256 و Ed25519/RSA)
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

fn verify_jwt(
    unverified: Token<Unverified>,
    raw: &RawJwt,
    jwks: &HashMap<&'static str, u64>,
    expected_nonce: &str,
    now: u64,
    revoked_jtis: &HashSet<&'static str>,
) -> Result<Token<Verified>, &'static str> {
    // 1) تثبيت الخوارزمية على الخادم: رفض alg:none وخلط RS256 -> HS256
    if raw.alg != Alg::EdDsa { return Err("disallowed algorithm"); }
    // 2) تثبيت kid ضد قائمة JWKS المحلية فقط (تجاهل jku/x5u)
    let key = jwks.get(raw.kid).ok_or("unknown kid")?;
    let expected_sig = demo_hash(format!("{}:{}:{}:{}", raw.iss, raw.sub, raw.jti, key).as_bytes());
    if raw.sig_tag != expected_sig { return Err("invalid signature"); }
    // 3) التحقق من المطالبات القياسية (RFC 7519) + nonce (OIDC) + الإلغاء (jti)
    if raw.iss != "https://idp.example.com" || raw.aud != "api.example.com" { return Err("bad iss/aud"); }
    if now < raw.nbf || now >= raw.exp { return Err("token not active or expired"); }
    if raw.nonce != expected_nonce { return Err("oidc nonce mismatch"); }
    if revoked_jtis.contains(raw.jti) { return Err("token revoked"); }

    Ok(Token { sub: unverified.sub, scope: unverified.scope, _state: PhantomData })
}

// المعالج المحمي يقبل Token<Verified> فقط — مستحيل تمرير Token<Unverified>!
fn protected_handler(tok: &Token<Verified>) -> String {
    format!("user={} scope={}", tok.sub, tok.scope)
}

fn main() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"; // 43 محرفًا حسب RFC 7636
    let challenge = demo_hash(verifier.as_bytes());
    verify_pkce_s256(verifier, challenge).unwrap();

    let jwks = HashMap::from([("key-2026-01", 9917u64)]);
    let revoked = HashSet::from(["jti-old-1"]);
    let sig = demo_hash(b"https://idp.example.com:usr_42:jti-900:9917");
    let jwt = RawJwt {
        alg: Alg::EdDsa, kid: "key-2026-01", iss: "https://idp.example.com",
        aud: "api.example.com", sub: "usr_42", nonce: "n-77", scope: "orders:read",
        exp: 2000, nbf: 1000, jti: "jti-900", sig_tag: sig,
    };

    let verified = verify_jwt(Token::from_raw(&jwt), &jwt, &jwks, "n-77", 1500, &revoked).unwrap();
    assert_eq!(protected_handler(&verified), "user=usr_42 scope=orders:read");
    for bad_alg in [Alg::None, Alg::Hs256, Alg::Rs256] {
        let bad = RawJwt { alg: bad_alg, ..jwt };
        assert_eq!(verify_jwt(Token::from_raw(&bad), &bad, &jwks, "n-77", 1500, &revoked).err(), Some("disallowed algorithm"));
    }
    println!("auth pipeline verified: {}", protected_handler(&verified));
}
```

### التكامل الإنتاجي في `Axum` + `Tower` مع `jsonwebtoken` و`pasetors` و`oauth2`/`openidconnect`

```rust
// [خارجي: يتطلب axum و axum_extra و tower و jsonwebtoken و pasetors و oauth2 و openidconnect]
use axum::{extract::FromRequestParts, http::{request::Parts, StatusCode}, routing::get, Router};
use axum_extra::{headers::{authorization::Bearer, Authorization}, TypedHeader};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use oauth2::{PkceCodeChallenge, CsrfToken};
use openidconnect::Nonce;
use pasetors::{claims::{Claims, ClaimsValidationRules}, keys::SymmetricKey, local, version4::V4, ImplicitAssertion};
use std::{collections::HashMap, sync::Arc};

struct AuthState {
    jwks_ed25519: HashMap<String, DecodingKey>, // خريطة kid -> مفتاح عام محلي مُدوَّر دوريًا
    paseto_key: SymmetricKey<V4>,
}

#[derive(serde::Deserialize)]
struct AccessClaims { sub: String, iss: String, aud: String, exp: usize, nbf: usize, jti: String }

struct VerifiedUser { sub: String }

impl FromRequestParts<Arc<AuthState>> for VerifiedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AuthState>) -> Result<Self, Self::Rejection> {
        let TypedHeader(Authorization(bearer)) =
            TypedHeader::<Authorization<Bearer>>::from_request_parts(parts, state)
                .await
                .map_err(|_| StatusCode::UNAUTHORIZED)?;

        let header = decode_header(bearer.token()).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let kid = header.kid.ok_or(StatusCode::UNAUTHORIZED)?;
        let key = state.jwks_ed25519.get(&kid).ok_or(StatusCode::UNAUTHORIZED)?;

        // تثبيت الخوارزمية (EdDSA فقط) والمطالبات الإلزامية لمنع alg:none وخلط المفاتيح
        let mut val = Validation::new(Algorithm::EdDSA);
        val.set_issuer(&["https://idp.example.com"]);
        val.set_audience(&["api.example.com"]);
        val.validate_nbf = true;
        val.set_required_spec_claims(&["exp", "nbf", "iss", "aud", "sub", "jti"]);

        let data = decode::<AccessClaims>(bearer.token(), key, &val).map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(VerifiedUser { sub: data.claims.sub })
    }
}

fn verify_paseto_v4_local(token: &str, key: &SymmetricKey<V4>, tenant_id: &str) -> Result<String, pasetors::errors::Error> {
    let untrusted = pasetors::token::UntrustedToken::<pasetors::Local, V4>::try_from(token)?;
    let rules = ClaimsValidationRules::new();
    // Implicit Assertion: يربط التشفير بـ tenant_id دون كتابته داخل الرمز!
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

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 6 (`validate_pkce_verifier` و`verify_pkce_challenge_ct` و`validate_oidc_callback` و`guard_jwt_header` و`RefreshTokenStore`) في [`ex-05-web-db`](../exercises/ex-05-web-db/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss): تمرير رمز غير مُتحقَّق منه (`Token<Unverified>`) إلى معالج محمي

```rust
use std::marker::PhantomData;

struct Unverified;
struct Verified;
struct Token<State> { _sub: String, _state: PhantomData<State> }

fn delete_account(_tok: &Token<Verified>) {}

fn main() {
    let raw = Token::<Unverified> { _sub: "attacker".into(), _state: PhantomData };
    // ❌ تمرير رمز خام مباشرة دون المرور بدالة التحقق من التوقيع والمطالبات
    delete_account(&raw); // E0308: expected `&Token<Verified>`, found `&Token<Unverified>`
}
```

**لماذا يفشل؟** علامة **`PhantomData<State>`** تجعل `Token<Unverified>` و`Token<Verified>` نوعين مختلفين تمامًا وقت الترجمة (`E0308`) بصفر كلفة في الذاكرة؛ وبإبقاء الحقول خاصة داخل وحدة `auth` يستحيل اصطناع `Token<Verified>` دون المرور بمستخرج التحقق.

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

---

## المعايير الأربعة للهوية والرموز (OAuth 2.0، OIDC، JWT، PASETO)

### 1. `OAuth 2.0 Authorization Code + PKCE (S256)` (`RFC 6749` / `RFC 7636` / `RFC 9700`)

- **لماذا Authorization Code + PKCE (`S256`) حصرًا؟** معيار **RFC 9700 (OAuth 2.0 Security BCP)** يُلغي تمامًا **Implicit Flow** (`response_type=token`) و**Resource Owner Password Credentials (ROPC)**، ويفرض **PKCE بـ `S256`** حتى على العملاء السريّين (**Confidential Clients**) لمنع سرقة `authorization_code` أو حقنه.
- **آلية PKCE (`S256`):**
  1. يولّد العميل سرًّا عشوائيًا `code_verifier` بطول **43–128 محرفًا** (`256-bit` إنتروبيا من `CSPRNG`) ويحفظه محليًا.
  2. يحسب `code_challenge = BASE64URL(SHA256(code_verifier))` ويرسله مع `code_challenge_method=S256` في طلب `/authorize`.
  3. عند استبدال `code` في `/token`، يرسل العميل `code_verifier` الأصلي؛ فيعيد خادم التفويض حساب `SHA256` ويطابقه بـ `code_challenge` قبل إصدار الرموز. (ارفض `plain` دائمًا).
- **التحقق من `redirect_uri`:** مطابقة حرفية تامة (`==`) ضد قائمة مسجّلة مسبقًا (لا `starts_with` ولا Wildcards) لمنع توجيه `code` نحو نطاق مهاجم.

### 2. `OpenID Connect Core` (التحقق من `ID Token`، تدوير `JWKS`، و`state`/`nonce`)

- **`ID Token` مقابل `Access Token`:** `ID Token` هو `JWT` موجَّه **لتطبيقك أنت** لإثبات هوية المستخدم (`sub`, `iss`, `aud`, `exp`, `iat`, `nonce`) ولا يُرسَل لـ APIs خارجية؛ أما `Access Token` فموجَّه لـ **Resource Server (API)** لتفويض الطلبات.
- **حماية `state` و`nonce`:**
  - **`state`:** قيمة عشوائية (256-bit) مربوطة بجلسة المتصفح (`HttpOnly` + `SameSite=Lax` Cookie) لمنع **Login CSRF** وربط استجابة `/callback` بنفس المتصفح الذي بدأ الدخول.
  - **`nonce`:** قيمة عشوائية يُرسلها التطبيق في طلب `/authorize` ويوقّعها المزوّد داخل `ID Token` لمنع **Replay Attack** واستبدال `ID Token`.
- **تدوير `JWKS` وتثبيت `kid`:** يجلب الخادم المفاتيح العامة من نقطة `jwks_uri` الموثوقة (المُكتشفة من `/.well-known/openid-configuration`) ويخزّنها مؤقتًا في الذاكرة (`Arc<RwLock<HashMap<String, DecodingKey>>>`)، وعند ورود `kid` جديد مجهول يعيد الجلب بمعدل مقيَّد (Rate-Limited Refresh) لدعم التدوير بلا توقف؛ **لا تثق أبدًا** بترويستي `jku` أو `x5u` داخل رأس الـ JWT.

### 3. `JWT` (`RFC 7519`) مقابل `PASETO` (`v4.local` / `v4.public`) وتدوير `Refresh Token`

| البُعد الهندسي | `JWT` (`RFC 7519` / `RFC 8725`) | `PASETO` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية (Algorithm Agility)** | يضع `alg` داخل رأس غير موثوق -> يفتح ثغرات **`alg: none`** و**خلط `RS256 → HS256`** إن لم تُثبِّت الخوارزمية صراحةً | **ممنوعة تصميميًا:** الإصدار `v4` يثبّت الخوارزمية حتميًا (`XChaCha20` للتشفير التدفّقي + وسم `BLAKE2b-256` بمفتاح فوق `PAE` في `v4.local`، و`Ed25519` في `v4.public`) |
| **السرية مقابل التوقيع العام** | `JWS` موقَّع مكشوف (Base64URL قابل للقراءة)؛ التشفير يتطلب `JWE` معقّدًا | **`v4.local`:** تشفير مُصادَق (AEAD) بمفتاح متماثل للخدمات الداخلية؛ **`v4.public`:** توقيع عام (`Ed25519`) للخدمات الموزَّعة |
| **الربط السياقي (`Implicit Assertions`)** | غير مدمج؛ أي ربط بمستأجر أو مسار يتطلب كتابته داخل الـ Payload | **`ImplicitAssertion`:** بيانات إضافية تدخل في المصادقة التشفيرية (`AAD`/توقيع) **دون إرسالها داخل الرمز** (مثل `tenant_id` أو `service_id`) |
| **التوافق القياسي** | إلزامي للتكامل الخارجي مع **OIDC** و**OAuth 2.0 IdPs** | الخيار الأنظف والأكثر أمانًا للرموز التي **يصدرها ويتحقق منها نظامك أنت** |

- **انضباط مطالبات `JWT` الإلزامية:** افحص دائمًا `iss` (المُصدِر)، `aud` (الجمهور المستهدَف)، `exp` (الانتهاء مع هامش ساعة ضيق ≤ 30 ثانية)، `nbf` (بداية الصلاحية)، و`jti` (معرّف فريد لقائمة الإلغاء عند الحاجة).
- **تدوير `Refresh Token` وكشف إعادة الاستخدام (`Reuse Detection`):** اجعل `Access Token` قصير العمر (5–15 دقيقة) و`Refresh Token` أحادي الاستخدام يُدوَّر مع كل تجديد ضمن **عائلة رموز (`token_family_id`)** في قاعدة البيانات (مثل `sqlx`/`libsql` من الدرس 5.2). إذا أُعيد تقديم `Refresh Token` سبق استهلاكه، فهذا مؤشر سرقة مؤكد -> **أبطِل العائلة كلها فورًا** وأجبر المستخدم على إعادة الدخول.

### 4. متى تستخدم `FromRequestParts` مقابل `tower::Layer` في `Axum`؟

- **استخدم مستخرج `FromRequestParts<S>` (`VerifiedUser` / `AdminClaims`):** عندما تريد أن يصرّح توقيع المعالج نفسه بنوع الهوية المطلوبة؛ أي مسار يطلب `VerifiedUser` يُجبر وقت الترجمة على التحقق، والمسارات العامة ببساطة لا تطلب المستخرج.
- **استخدم طبقة `tower::Layer` (`middleware::from_fn_with_state`):** عندما تريد سياسة شاملة على مجموعة مسارات فرعية (`Router::nest("/api", ...).route_layer(...)`) مثل التحقق من المفتاح، حقن `VerifiedUser` في `req.extensions_mut()`، أو ربط تقييد المعدل بمعرّف المستأجر قبل وصول الطلب للمعالج.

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

<details><summary>الحل المقترح</summary>

```rust
struct PasetoGuard { key: u64 }

impl PasetoGuard {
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

- اعتمد **OAuth 2.0 Authorization Code + PKCE (`S256`)** ومطابقة حرفية لـ `redirect_uri` مع **`state` + `nonce`** في **OIDC** وتدوير **JWKS** المثبَّت بـ `kid` دون الوثوق بـ `jku`/`x5u`.
- ثبّت خوارزمية **`JWT`** صراحةً على الخادم مع `iss`/`aud`/`exp`/`nbf`/`jti` وتدوير **`Refresh Token`** بكشف إعادة الاستخدام، وفضّل **`PASETO v4`** مع **`ImplicitAssertion`** للرموز الداخلية لإلغاء ثغرات مرونة الخوارزمية جذريًا.
- ادمج المصادقة في **`Axum`** و**`Tower`** عبر **`FromRequestParts<S>`** وعلامات **`PhantomData` (`Token<Verified>`)** مع احترام قيد **`Pin<Box<dyn Future + Send>>`** لضمان سلامة الخيوط ومنع وصول الرموز غير المُتحقَّق منها وقت الترجمة.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749), [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636), [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700), [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519), [PASETO Specification](https://paseto.io/), [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/), [`docs.rs/pasetors`](https://docs.rs/pasetors/), [`docs.rs/oauth2`](https://docs.rs/oauth2/), [`docs.rs/openidconnect`](https://docs.rs/openidconnect/), [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)
