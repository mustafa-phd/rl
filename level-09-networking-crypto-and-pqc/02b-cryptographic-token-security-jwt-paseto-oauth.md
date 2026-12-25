# 9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)

أمان رموز المصادقة لا يتحقّق بمجرّد توقيع حزمة JSON؛ بل يعتمد على **الصيغة السلكية الصارمة (`Wire Format`) وتثبيت الخوارزمية والمفتاح خارج الترويسة غير الموثوقة**، و**التأطير القياسي المسبوق بالطول (`PAE`) في `PASETO v4`** للقضاء على غموض اللصق، و**المقارنة ثابتة الزمن** لبصمات **`PKCE S256`** والتوقيعات، و**التحقق الإلزامي من المطالبات (`iss`/`aud`/`exp`/`nbf`) وتدوير مفاتيح `JWKS` بأمان**.

**خريطة الدرس:** نبدأ بالبنية السلكية لـ `JWS`/`JWE` وتأطير `PAE` وبناء `PASETO v4.local` وتحدي `PKCE S256`، ثم نفكّك تثبيت الخوارزمية و`kid`/`JWKS` وربط `DPoP`/`mTLS`، ونختم بمزالق التحقق وتحدٍ عملي.

**حدود الملكية المعمارية في الدورة:**

- **نطاق هذا الدرس (`9.2ب`):** البنية السلكية التشفيرية وبدائيات التحقق (`JOSE`/`JWS`/`JWE`، تأطير `PAE` القياسي، جدول المقارنة القياسي `JWT` مقابل `PASETO v4`، ثوابت `RFC 8725`، وربط `PKCE S256`/`DPoP`/`mTLS`).
- **قراءة تعمّقية اختيارية:** لربط هذه البدائيات داخل مستخرجات `Axum`/`Tower` ولقطات `tokio::sync::watch` وتبريد `JWKS` ثلاثي الطبقات وإلغاء `jti` راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، ولمفاتيح API راجع [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، وللمصفوفة الكاملة لهجمات `JWT`/`SAML`/`OAuth`/`ATO` راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).

**التطبيق والمختبر العملي المرافق:**

- **تنفيذ قابل للتشغيل:** استكشف التنفيذ المتوافق سلكيًا لـ `JWS HS256` وتأطير `PAE` و`PASETO v4.local` (`BLAKE2b` المفتاحي + `XChaCha20` + وسم `BLAKE2b-256`) و`PKCE S256` في [`src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) (المُعيد تصدير [`token-primitives`](../examples/token-primitives/) المشتركة مع المستويين 5 و6) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي:** طبّق التحقق الصارم من الرموز وتأطير `PAE` والمقارنة ثابتة الزمن لـ `PKCE S256` في [`src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs) ضمن [`ex-09-constant-time`](../exercises/ex-09-constant-time/) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

## البنية السلكية لـ `JOSE` (`JWT` / `JWS` / `JWE`) وهجماتها

ليست `JWT` (RFC 7519) خوارزمية تشفير؛ بل هي **مجموعة مطالبات JSON** تُغلَّف سلكيًا بإحدى صيغتَي `JOSE` المرمّزتين بـ **Base64URL بدون حشو (`=`)**:

| الصيغة | المواصفة | البنية السلكية (Compact Serialization) | ما الذي توفّره؟ |
| --- | --- | --- | --- |
| **JWS** | RFC 7515 | `BASE64URL(Header) . BASE64URL(Payload) . BASE64URL(Signature)` (3 أجزاء) | **السلامة والمصادقة فقط** — الحمولة مرئية لأي طرف يلتقط الرمز! |
| **JWE** | RFC 7516 | `Header . Encrypted_Key . IV . Ciphertext . Auth_Tag` (5 أجزاء) | **السرية + المصادقة (`AEAD`)** — تُخفي المطالبات الحساسة على السلك |

> **حقيقة سلكية حاسمة:** يُحسَب توقيع `JWS` فوق بايتات `ASCII(BASE64URL(Header) || "." || BASE64URL(Payload))` **قبل** فك JSON. لماذا؟ لأن JSON غير قياسي (`Non-Canonical`): المسافات وترتيب المفاتيح وتكرارها قد تتغيّر عند إعادة التسلسل، فتوقيع التمثيل السلكي الخام يمنع التلاعب بين المُحلِّلات.

**سلوك `serde_json` مع المفاتيح المكررة (`Duplicate JSON Keys`):**

- **الهياكل الصريحة مقابل الخرائط الديناميكية:** ترفض هياكل `#[derive(Deserialize)]` ذات الحقول الصريحة (`JwtHeader` و `JwtClaims` في `token-primitives`) المفاتيح المكررة افتراضيًا عبر `serde::de::Error::duplicate_field`؛ أما `serde_json::Value` والخرائط (`HashMap`/`BTreeMap`) و`#[serde(flatten)]` فتستبدلها بصمت وفق قاعدة **آخر مفتاح يغلب** (`Last-Wins` مثل `{"alg":"HS256","alg":"none"}`)، مما يفتح ثغرات **تباين المحلّلات** (`Parser Differentials`).
- **القاعدة العملية:** فكّ الترويسة والمطالبات دائمًا إلى هياكل `#[derive(Deserialize)]` بحقول صريحة، وطبّق `#[serde(deny_unknown_fields)]` على **ترويسات `JOSE` فقط** (`JwtHeader` في `token-primitives` كما في [الدرس 6.4](../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md)) دون `JwtClaims`/`Claims` لقبول امتدادات **RFC 7519**، وتجنّب `Value` و`#[serde(flatten)]` إلا مع `maps_duplicate_key_is_error` أو `Visitor` مخصّص.

### ثوابت أمان الترويسة السلكية (`RFC 8725` و `RFC 7515 §4.1.11`)

- **تثبيت الخوارزمية والمفتاح خارج الترويسة:** تجاهل `header.alg` في اختيار الخوارزمية وثبّت سياسة سماح صريحة (`Validation::new(Algorithm::EdDSA)` أو `AlgorithmPolicy::AllowList`) مع ربط كل `kid` بنوع مفتاحه قبل لمس `JWKS`، ورفض `alg: none` و`jku`/`x5u` غير المثبّتة بـ `https://` و`jwk` المضمَّنة.
- **رفض `null` الصريح و`crit` بفشل مغلق:** افرض `#[serde(deny_unknown_fields)]` على الترويسة، وارفض القيم الصريحة `null` (`typ`/`kid`/`crit`/`nbf`) وكذلك `crit: []` أو أي امتداد `crit` غير مدعوم وفق **RFC 7515 §4.1.11**، مع تطبيع `header.typ` (إزالة بادئة `application/` وفق **RFC 9068**).
- **الاتساق الزمني والمرجع القياسي للهجمات:** ألزم `iss`/`aud`/`exp`/`nbf`/`iat` بحدود `DEFAULT_JWT_MAX_LEEWAY_SECS = 30` و`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600` (عبر `saturating_add`/`saturating_sub`)؛ وللمصفوفة الكاملة لهجمات `JWT` وتفصيل واجهة [`token-primitives`](../examples/token-primitives/src/jwt/mod.rs) راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).

قبل الانتقال إلى مثال `jsonwebtoken` الكامل، تختصر الشيفرة الذرية التالية قاعدة **تثبيت الخوارزمية خارج الترويسة** بـ `std` فقط؛ إذ ترفض `alg: none` وأي خوارزمية تخالف السياسة المثبّتة مسبقًا:

```rust
fn verify_pinned_alg(header_alg: &str, expected: &str) -> bool {
    header_alg == expected && header_alg != "none"
}
assert!(verify_pinned_alg("EdDSA", "EdDSA") && !verify_pinned_alg("none", "EdDSA"));
```

الآن نطبّق الثوابت نفسها عمليًا عبر حزمة `jsonwebtoken` مع التحقق الزمني المشبّع؛ ووفق **RFC 7519 §4.1.3** قد يرد الحقل `"aud"` نصًا مفردًا (`"payments-api"`) أو مصفوفة نصوص (`["payments-api", "audit"]`)، لذا تُوجّه السمة **`#[serde(untagged)]`** على `enum Audience` مكتبة `serde` لتجربة مطابقة المتغيّرين بالترتيب دون غلاف JSON إضافي:

```rust
// [خارجي: يتطلب jsonwebtoken (v10+ مع ميزة rust_crypto أو aws_lc_rs) و serde (ميزة derive)]
use std::time::{SystemTime, UNIX_EPOCH};
use jsonwebtoken::{decode, errors::ErrorKind, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
const MAX_SESSION_TTL_SECS: u64 = 3_600;
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) }
#[derive(Debug, Deserialize)]
struct Claims { sub: String, iss: String, aud: Audience, iat: u64, exp: u64, nbf: u64 }
fn verify_eddsa_jwt(token: &str, ed25519_der_pub: &[u8]) -> Result<Claims, jsonwebtoken::errors::Error> {
    // تثبيت خوارزمية واحدة فقط (EdDSA): يرفض تلقائيًا alg: none و HS256 و RS256
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&["https://auth.example.internal"]);
    validation.set_audience(&["payments-api"]);
    validation.set_required_spec_claims(&["exp", "nbf", "iat", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = 30;
    // تنبيه: يطلق jsonwebtoken v10+ خطأ panic وقت التشغيل إن لم تُفعَّل ميزة خلفية التشفير (rust_crypto أو aws_lc_rs)
    let data = decode::<Claims>(token, &DecodingKey::from_ed_der(ed25519_der_pub), &validation)?;
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken))?.as_secs();
    if data.claims.nbf >= data.claims.exp || data.claims.iat >= data.claims.exp
        || data.claims.iat > now_unix.saturating_add(validation.leeway)
        || data.claims.exp.saturating_sub(data.claims.iat) > MAX_SESSION_TTL_SECS
        || now_unix.saturating_sub(data.claims.iat) > MAX_SESSION_TTL_SECS
    {
        return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
    }
    Ok(data.claims)
}
```

### تشريح `JWE` (RFC 7516): فصل إدارة المفاتيح عن تشفير المحتوى والـ `AAD` والتداخل

بخلاف `JWS` ذي الثلاثة أجزاء المكشوفة، يُشفّر **`JWE`** الحمولة بتصميم ثنائي الطبقات من 5 أجزاء (`Header.Encrypted_Key.IV.Ciphertext.Auth_Tag`):

1. **فصل خوارزمية إدارة المفتاح (`alg`) عن خوارزمية تشفير المحتوى (`enc`):**
   - **`alg`** تحدّد كيف يُنقَل أو يُشتَق **مفتاح تشفير المحتوى العشوائي (`CEK`)**: مثل `RSA-OAEP-256` (تغليف غير متماثل)، أو `ECDH-ES` / `ECDH-ES+A256KW` (تبادل مفاتيح)، أو `A256KW` (تغليف متماثل)، أو `dir` (مفتاح مشترك مباشر حيث يكون جزء `Encrypted_Key` فارغًا).
   - **`enc`** تحدّد خوارزمية **AEAD** التي تشفّر الحمولة فعليًا بـ `CEK`: مثل **`A256GCM`** أو **`A256CBC-HS512`**. (تجنّب `RSA1_5` لثغرة Bleichenbacher Padding Oracle!).
2. **ربط الترويسة المحمية كـ `AAD`:** يُمرَّر `ASCII(BASE64URL(UTF8(Protected Header)))` مباشرةً كبيانات مصادَقة مرتبطة (`AAD`) إلى خوارزمية `enc`؛ أي تعديل على `alg` أو `enc` أو `kid` في الترويسة يُبطل `Auth_Tag` فورًا قبل كشف أي بايت من النص الأصلي.
3. **التداخل الصحيح (`Nested JWT` — وقّع ثم شفّر `Sign-then-Encrypt`):** عندما تحتاج **السرية + عدم الإنكار** معًا، وقّع المطالبات أولًا كـ **JWS داخلي** ثم غلّفه داخل **JWE خارجي** مع ضبط **`"cty": "JWT"`** في ترويسة الـ JWE لإعلام المستلم بفك طبقة التشفير ثم التحقق من التوقيع. عكس الترتيب (Encrypt-then-Sign) يسمح لمهاجم بإزالة التوقيع الخارجي وإعادة توقيع النص المشفّر بمفتاحه الخاص لانتحال صفة المرسل!

---

## مثال عملي متدرّج: بدائيات التحقق التشفيري من الرموز بـ `std` فقط

نفكّك نواة التحقق من الرموز إلى ثلاث بدائيات مستقلة قابلة للتشغيل والتدقيق قبل دمجها مع حزم التشفير الكاملة في [`tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs):

### الخطوة 1أ: تغليف مادة المفتاح (`KeyMaterial` مع التصفير عند `Drop` وحجب `Debug`)

تمثيل المفاتيح كمصفوفة بايتات خام (`&[u8]`) هو الجذر البرمجي لهجمات الخلط (`RS256 -> HS256`)؛ أمّا التعداد `KeyMaterial` فيربط كل مفتاح بنوعه التشفيري صراحةً، ويصفّر `HmacSecret` عند `Drop` عبر `ptr::write_volatile` + `compiler_fence(Ordering::SeqCst)` ويحجبه في `Debug` كي لا يتسرب إلى السجلات:

```rust
use std::{fmt, ptr};
use std::sync::atomic::{compiler_fence, Ordering};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedAlg { EdDsa, Hs256 }
// منع Copy/Clone وPartialEq/Eq وحجب Debug وتصفير HmacSecret عند Drop يحمي السرّ من التسريب
enum KeyMaterial { Ed25519Public([u8; 32]), HmacSecret([u8; 32]) }
impl Drop for KeyMaterial {
    fn drop(&mut self) {
        if let Self::HmacSecret(secret) = self {
            // SAFETY: `secret` مرجع صالح وحصري؛ write_volatile يمنع LLVM من حذف التصفير كـ Dead Store.
            unsafe { ptr::write_volatile(secret, [0u8; 32]); }
            compiler_fence(Ordering::SeqCst);
        }
    }
}
impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519Public(pk) => f.debug_tuple("Ed25519Public").field(pk).finish(),
            Self::HmacSecret(_) => f.write_str("HmacSecret([REDACTED])"),
        }
    }
}
impl KeyMaterial {
    fn expected_alg(&self) -> PinnedAlg {
        match self { Self::Ed25519Public(_) => PinnedAlg::EdDsa, Self::HmacSecret(_) => PinnedAlg::Hs256 }
    }
}
let pub_key = KeyMaterial::Ed25519Public([0x11; 32]);
let hmac_key = KeyMaterial::HmacSecret([0x22; 32]);
assert_eq!((pub_key.expected_alg(), hmac_key.expected_alg()), (PinnedAlg::EdDsa, PinnedAlg::Hs256));
assert_eq!(format!("{hmac_key:?}"), "HmacSecret([REDACTED])");
println!("key material redaction & zeroize-on-drop verified");
// key material redaction & zeroize-on-drop verified
```

### الخطوة 1ب: تثبيت الخوارزمية عبر `KeyResolver` (`<'a, R: KeyResolver>`)

قبل قراءة دالة البحث `resolve_pinned_key`، لاحظ دور قيد السمة العام **`<'a, R: KeyResolver>`**: يسمح بحقن مخزن `JWKS` حقيقي في الإنتاج أو مخزن ذاكرة حتمي في الاختبارات عبر **التخصيص الساكن (`Monomorphization`)** بلا تكلفة `dyn Trait`.

كما يربط `'a` مرجع المفتاح المُرجَع بعمر المخزن `resolver: &'a R` لا بعمر الترويسة `header: &JwtHeaderView<'_>`؛ ونستخدم هنا سجلًّا وصفيًا خفيفًا (`PinnedKeyEntry`) يمثّل المفتاح المحمي من الخطوة 1أ دون تكرار شيفرة `Drop`/`Debug`:

```rust
use std::collections::HashMap;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedAlg { EdDsa, Hs256 }
#[derive(Debug)]
struct PinnedKeyEntry { alg: PinnedAlg, byte_len: usize }
struct JwtHeaderView<'a> { alg: &'a str, kid: &'a str }
#[derive(Debug, PartialEq, Eq)]
enum KeyError { AlgorithmMismatch, UnknownKeyId, KeyAlgorithmConflict }
trait KeyResolver { fn resolve(&self, kid: &str) -> Option<&PinnedKeyEntry>; }
struct JwksStore(HashMap<&'static str, PinnedKeyEntry>);
impl KeyResolver for JwksStore {
    fn resolve(&self, kid: &str) -> Option<&PinnedKeyEntry> { self.0.get(kid) }
}
fn parse_pinned_alg(alg: &str) -> Option<PinnedAlg> {
    match alg { "EdDSA" => Some(PinnedAlg::EdDsa), "HS256" => Some(PinnedAlg::Hs256), _ => None }
}
fn resolve_pinned_key<'a, R: KeyResolver>(
    header: &JwtHeaderView<'_>, pinned_alg: PinnedAlg, resolver: &'a R,
) -> Result<&'a PinnedKeyEntry, KeyError> {
    if parse_pinned_alg(header.alg) != Some(pinned_alg) {
        return Err(KeyError::AlgorithmMismatch);
    }
    let key = resolver.resolve(header.kid).ok_or(KeyError::UnknownKeyId)?;
    if key.alg != pinned_alg {
        return Err(KeyError::KeyAlgorithmConflict);
    }
    Ok(key)
}
let store = JwksStore(HashMap::from([
    ("ed-2026-01", PinnedKeyEntry { alg: PinnedAlg::EdDsa, byte_len: 32 }),
    ("hs-legacy", PinnedKeyEntry { alg: PinnedAlg::Hs256, byte_len: 32 }),
]));
let ok = JwtHeaderView { alg: "EdDSA", kid: "ed-2026-01" };
let key = resolve_pinned_key(&ok, PinnedAlg::EdDsa, &store).unwrap();
assert_eq!((key.alg, key.byte_len), (PinnedAlg::EdDsa, 32));
let none_h = JwtHeaderView { alg: "none", kid: "ed-2026-01" };
assert_eq!(resolve_pinned_key(&none_h, PinnedAlg::EdDsa, &store).unwrap_err(), KeyError::AlgorithmMismatch);
let conflict_h = JwtHeaderView { alg: "EdDSA", kid: "hs-legacy" };
assert_eq!(resolve_pinned_key(&conflict_h, PinnedAlg::EdDsa, &store).unwrap_err(), KeyError::KeyAlgorithmConflict);
println!("key pinning resolver verified");
// key pinning resolver verified
```

### الخطوة 2: التحقق الصفري النسخ من النوافذ الزمنية (`CapabilityLease<'a>`) ومطابقة بصمة 128-بت بزمن ثابت

**ثلاث قواعد تصميمية قبل قراءة شيفرة التحقق الزمني:**
- **فصل أعمار الاستعارة (`CapabilityLease<'a>` و`&LeasePolicy<'_>` → `Result<&'a str, LeaseError>`):** تربط `'a` شريحة الهوية `principal` المُرجَعة مباشرةً بذاكرة العقد الوارد دون أي تخصيص `String`، بينما تحمل السياسة عمرًا مجهولًا مستقلًا `'_` لأن النتيجة لا تستعير شيئًا منها.
- **لماذا نؤجّل الفحص الزمني إلى ما بعد التحقق التشفيري ونستخدم `saturating_add`/`saturating_sub`؟** رفض حمولات غير موقّعة يفتح تسريبات جانبية، وفحص `exp` و`nbf` منفصلَين بهامش `leeway` يفتح ثغرة `2 * leeway` تقبل نافذة معكوسة `[nbf, exp)`، بينما يمنع الحساب المشبع الفيضان عند `exp = u64::MAX` (توحّدها `token_primitives::validate_jwt_temporal_claims` عبر المستويات 5 و6 و9 بحدود `DEFAULT_JWT_MAX_LEEWAY_SECS = 30` و`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`).

#### 2أ) تمثيل النطاق والجهة الموثوقة صفرية النسخ (`ServiceScope<'a>` و`check_authority_and_scope`)

أول بوابة بعد التحقق التشفيري هي التحقق من **سقف هامش الانحراف (`skew <= 15s`)** و**الجهة المصدرة (`authority`)** و**النطاق المستهدف (`ServiceScope<'a>`)** عبر `Exact` أو `AllowList` بالاستعارة المباشرة دون أي تخصيص على الكومة:

```rust
#![forbid(unsafe_code)]
#[derive(Clone, Copy)]
enum ServiceScope<'a> { Exact(&'a str), AllowList(&'a [&'a str]) }
#[derive(Clone, Copy)]
struct CapabilityLease<'a> { principal: &'a str, authority: &'a str, scope: ServiceScope<'a> }
struct ScopePolicy<'a> { trusted_authority: &'a str, service: &'a str, skew_budget_secs: u64 }
#[derive(Debug, PartialEq, Eq)]
enum ScopeError { SkewBudgetExceeded, UntrustedAuthority, ScopeDenied }
fn check_authority_and_scope<'a>(
    lease: &CapabilityLease<'a>, p: &ScopePolicy<'_>,
) -> Result<&'a str, ScopeError> {
    if p.skew_budget_secs > 15 {
        return Err(ScopeError::SkewBudgetExceeded);
    }
    if lease.authority != p.trusted_authority {
        return Err(ScopeError::UntrustedAuthority);
    }
    let ok = match lease.scope {
        ServiceScope::Exact(s) => s == p.service,
        ServiceScope::AllowList(xs) => xs.contains(&p.service),
    };
    if !ok {
        return Err(ScopeError::ScopeDenied);
    }
    Ok(lease.principal)
}
let pol = ScopePolicy { trusted_authority: "spiffe://ca", service: "ledger", skew_budget_secs: 15 };
let ok = CapabilityLease { principal: "spiffe://w", authority: "spiffe://ca", scope: ServiceScope::AllowList(&["auth", "ledger"]) };
assert_eq!(check_authority_and_scope(&ok, &pol), Ok(ok.principal));
let bad = CapabilityLease { scope: ServiceScope::Exact("bill"), ..ok };
assert_eq!(check_authority_and_scope(&bad, &pol), Err(ScopeError::ScopeDenied));
```

#### 2ب) بوابات النافذة الزمنية المشبَعة (`verify_lease_window`)

بعد التحقّق من الجهة المصدرة والنطاق، تُنفّذ البوابة الثانية (`verify_lease_window`) الفحوص الزمنية الخمسة بالحساب المشبَع (`saturating_add` و`saturating_sub`) حتى لا يقع أي فيضان عند القيم الحدّية مثل `u64::MAX`.

ترفض هذه البوابة النوافذ المعكوسة (`activates_at >= expires_at`)، وتواريخ الإصدار المستقبلية (`FutureGrant`)، والعقود المنتهية (`LeaseExpired`) أو غير المفعّلة بعد (`LeaseInactive`).

وأخيرًا تتحقق من سقف العمر الكلي (`TtlCapExceeded`) وتعيد شريحة الهوية `&'a str` مباشرةً بصفر تخصيص:

```rust
#![forbid(unsafe_code)]
#[derive(Clone, Copy)]
struct LeaseWindow<'a> {
    principal: &'a str, granted_at: u64, activates_at: Option<u64>, expires_at: u64,
}
struct TimePolicy { current_epoch: u64, skew_budget_secs: u64, ttl_cap_secs: u64 }
#[derive(Debug, PartialEq, Eq)]
enum TimeError { InvertedWindow, FutureGrant, LeaseExpired, LeaseInactive, TtlCapExceeded }
fn verify_lease_window<'a>(lease: &LeaseWindow<'a>, p: &TimePolicy) -> Result<&'a str, TimeError> {
    if lease.activates_at.is_some_and(|s| s >= lease.expires_at) {
        return Err(TimeError::InvertedWindow);
    }
    let cutoff = p.current_epoch.saturating_add(p.skew_budget_secs);
    if lease.granted_at >= lease.expires_at || lease.granted_at > cutoff {
        return Err(TimeError::FutureGrant);
    }
    if p.current_epoch >= lease.expires_at.saturating_add(p.skew_budget_secs) {
        return Err(TimeError::LeaseExpired);
    }
    if lease.activates_at.is_some_and(|s| cutoff < s) {
        return Err(TimeError::LeaseInactive);
    }
    if lease.expires_at.saturating_sub(lease.granted_at) > p.ttl_cap_secs
        || p.current_epoch.saturating_sub(lease.granted_at) > p.ttl_cap_secs
    {
        return Err(TimeError::TtlCapExceeded);
    }
    Ok(lease.principal)
}
let pol = TimePolicy { current_epoch: 200, skew_budget_secs: 15, ttl_cap_secs: 900 };
let ok = LeaseWindow { principal: "spiffe://w", granted_at: 100, activates_at: Some(100), expires_at: 700 };
assert_eq!(verify_lease_window(&ok, &pol), Ok(ok.principal));
assert_eq!(verify_lease_window(&LeaseWindow { expires_at: 185, ..ok }, &pol), Err(TimeError::LeaseExpired));
assert_eq!(verify_lease_window(&LeaseWindow { activates_at: Some(700), ..ok }, &pol), Err(TimeError::InvertedWindow));
println!("mTLS capability lease validation passed");
// mTLS capability lease validation passed
```

ولمطابقة بصمة 16 بايت (مثل النصف الأيسر 128-بت لـ `at_hash`/`nonce` في OIDC) دون خروج مبكر، نراكم الفروق عبر `fold` مع `black_box` (وفي الإنتاج نعتمد `subtle::ConstantTimeEq`):

```rust
fn ct_nonce16_diff(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    expected
        .iter()
        .zip(actual.iter())
        .fold(0u8, |acc, (&x, &y)| acc | std::hint::black_box(x ^ y))
}

assert_eq!(ct_nonce16_diff(&[0x5A; 16], &[0x5A; 16]), 0);
assert_ne!(ct_nonce16_diff(&[0x5A; 16], &[0x5B; 16]), 0);
println!("128-bit digest constant-time check passed");
// 128-bit digest constant-time check passed
```

### خطأ قريب (Near-Miss): منع خلط مفاتيح `RS256 -> HS256` وقت الترجمة

لتصوير كيف يمنع تغليف المفاتيح بـ `Newtype` هجوم تبديل الخوارزمية، نحاول في المقتطف التالي تمرير مفتاح `RSA` عام إلى دالة تحقق تتوقع مفتاح `HMAC` سريًا:

```rust
// ❌ محاولة تمرير مفتاح RSA عام إلى مُحقِّق HMAC-SHA256 تفشل وقت الترجمة بفضل Newtype!
struct RsaPublicKey([u8; 32]);
struct HmacSecretKey([u8; 32]);
fn verify_hs256(_key: &HmacSecretKey, _msg: &[u8], _mac: &[u8; 32]) -> bool { true }
let rsa_pub = RsaPublicKey([0xAA; 32]);
let _ok = verify_hs256(&rsa_pub, b"hdr.payload", &[0u8; 32]); // خطأ ترجمة E0308: expected &HmacSecretKey, found &RsaPublicKey
```

**لماذا يفشل (وهي ميزة معمارية)?** في المكتبات التي تقبل `&[u8]` عامًا لكل الخوارزميات، يستطيع مهاجم تغيير `"alg": "RS256"` إلى `"alg": "HS256"` في الترويسة وتوقيع الرمز باستخدام المفتاح العام للخادم كمفتاح HMAC سري! فصل أنواع المفاتيح بـ `Newtype` يجعل هذا الخلط **مستحيلًا وقت الترجمة**.

---

## `PASETO v4` وتأطير `PAE` القياسي مقابل `JWT`

وُلد **`PASETO` (`Platform-Agnostic Security Tokens`)** لإلغاء فئة **مرونة التفاوض الخوارزمي (`Algorithm Agility`)** من جذورها: لا يوجد حقل `"alg"` يختاره المهاجم؛ بل تحدّد الترويسة الثابتة (`v4.local.` أو `v4.public.`) مجموعة خوارزمية واحدة غير قابلة للتفاوض.

### 1. تشريح وضعي `PASETO v4`

- **`v4.local` (تشفير متماثل مصادَق — للخدمات الداخلية التي تتشارك مفتاحًا سريًا `k` بطول 32 بايت):**
  1. يولّد **`nonce` عشوائيًا `n`** بطول `32B` من `OsRng`.
  2. يشتق عبر **`BLAKE2b` المفتاحي باستخدام المفتاح `k`** مفتاح التشفير `Ek` (`32B`) و **`nonce` خوارزمية `XChaCha20` المسمّى `n2` (`24B`)** عبر `BLAKE2b-448(key=k, msg="paseto-encryption-key" || n)`، ومفتاح المصادقة `Ak` (`32B`) عبر `BLAKE2b-256(key=k, msg="paseto-auth-key-for-aead" || n)`.
  3. يشفّر الحمولة بـ **`XChaCha20(Ek, n2)`** ثم يحسب وسم مصادقة **`BLAKE2b-256` المفتاحي بـ `Ak`** (بطول `32B`) فوق `PAE([h, n, c, f, i])` ويتحقّق منه بزمن ثابت قبل فك التشفير (وهو البناء المتوافق سلكيًا المنفَّذ في المختبر المرافق `token-primitives`).
- **`v4.public` (توقيع غير متماثل — للتوزيع العام عبر مفتاح عام `Ed25519`):**
  - يحسب توقيع **`Ed25519`** بطول `64B` مباشرةً فوق `m2 = PAE(["v4.public.", payload, footer, implicit_assertion])`.
  - يوفّر حقلين قويين: **`footer`** (غير مشفّر لكنه **مصادَق عليه**؛ مثالي لتخزين `kid` بأمان) و **`implicit_assertion`** (يُدخل في التوقيع/الوسم **دون إرساله على السلك** لربط الرمز بسياق مثل `tenant_id` أو بصمة شهادة العميل!).

### 2. لماذا تأطير `PAE` (`Pre-Authentication Encoding`) إلزامي؟

اللصق المباشر للمدخلات قبل التوقيع أو MAC (`H(a || b)`) مكسور لأن تقسيم الحدود يضيع: `"ab" || "c"` ينتج نفس البايتات تمامًا مثل `"a" || "bc"`. يحلّ `PAE` ذلك بكتابة **عدد القطع (`u64` Little-Endian)** ثم **طول كل قطعة (`u64` Little-Endian)** متبوعًا ببايتاتها، مما يجعل الدالة **متباينة (`Injective`)** يستحيل فيها تصادم تقسيمين مختلفين.

```text
Naive Concatenation (AMBIGUOUS!):
  ["ab", "c"]  -->  "abc"  ==  "abc"  <--  ["a", "bc"]

PAE (Injective, LE64 length-prefixed):
  +--------------+--------------+-------+--------------+-------+
  | count = 2u64 | len(p0)=2u64 | "ab"  | len(p1)=1u64 |  "c"  |
  |   (8B LE)    |   (8B LE)    | (2B)  |   (8B LE)    | (1B)  |
  +--------------+--------------+-------+--------------+-------+
     !=
  +--------------+--------------+-------+--------------+-------+
  | count = 2u64 | len(p0)=1u64 |  "a"  | len(p1)=2u64 | "bc"  |
  +--------------+--------------+-------+--------------+-------+
```

لتثبيت فكرة **التباين (`Injectivity`)** عمليًا دون خلطها ببنية `PAE` القياسية، قارن تمثيل الزوجين `("ab", "c")` و`("a", "bc")` عند تأطير كل مفتاح وقيمة ببادئة طول `u16` (`Big-Endian`):

- `[("ab", "c")]` ← `00 02 61 62 | 00 01 63` (الطول الأول `0x0002` يفصل `"ab"` عن `"c"`).
- `[("a", "bc")]` ← `00 01 61 | 00 02 62 63` (الطول الأول `0x0001` يفصل `"a"` عن `"bc"`).

```rust
/// مثال تعليمي متعامد لتأطير أزواج `(key, value)` ببادئة طول `u16` (Big-Endian) يثبت التباين (Injectivity).
/// ملاحظة حدود القياس: هذا التنسيق للتوضيح فقط، بينما `PAE` القياسي يكتب عدد القطع ثم طول كل قطعة
/// بصيغة `u64` Little-Endian مع فحص الفيضان العددي.
fn encode_kv_transcript(entries: &[(&[u8], &[u8])]) -> Option<Vec<u8>> {
    let mut total = 0usize;
    for &(key, val) in entries {
        u16::try_from(key.len()).ok()?;
        u16::try_from(val.len()).ok()?;
        total = total.checked_add(2)?.checked_add(key.len())?.checked_add(2)?.checked_add(val.len())?;
    }
    let mut wire = Vec::with_capacity(total);
    for &(key, val) in entries {
        wire.extend_from_slice(&u16::try_from(key.len()).ok()?.to_be_bytes());
        wire.extend_from_slice(key);
        wire.extend_from_slice(&u16::try_from(val.len()).ok()?.to_be_bytes());
        wire.extend_from_slice(val);
    }
    Some(wire)
}
let left = encode_kv_transcript(&[(b"ab", b"c")]).expect("valid u16 framing");
let right = encode_kv_transcript(&[(b"a", b"bc")]).expect("valid u16 framing");
assert_eq!(left, [0x00, 0x02, b'a', b'b', 0x00, 0x01, b'c']);
assert_eq!(right, [0x00, 0x01, b'a', 0x00, 0x02, b'b', b'c']);
assert_ne!(left, right);
assert_ne!(encode_kv_transcript(&[(b"v4.public.", b"admin")]), encode_kv_transcript(&[(b"v4.public.a", b"dmin")]));
println!("Injective length-prefixed framing verified");
// Injective length-prefixed framing verified
```

> **حدود القياس:** يبرهن `encode_kv_transcript` مبدأ التباين بأزواج `(key, value)` وبادئة `u16` (`Big-Endian`) للإيجاز؛ أما `PAE` القياسي (`token_primitives::pae_encode` في [`examples/token-primitives/src/lib.rs`](../examples/token-primitives/src/lib.rs)) فيرمّز عدد القطع وطول كل قطعة بـ `u64` (`Little-Endian`) مع فحص فيضان الطول قبل التخصيص.

### خطأ قريب: تصادم اللصق الساذج مقابل تأطير `PAE` القياسي

عندما تُلصَق حقول الرمز مباشرةً دون بادئات طول، تتطابق تقسيمات مختلفة تمامًا في نفس تسلسل البايتات؛ يثبت المقتطف التالي وقوع التصادم فورًا:

```rust
// ❌ [runtime] اللصق الساذج بدون أطوال يسبّب تصادمًا فوريًا بين تقسيمين مختلفين للحقول!
fn naive_concat(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    out
}
// حقل header="v4.public." و payload="admin" مقابل header="v4.public.a" و payload="dmin"
let msg_a = naive_concat(&[b"v4.public.", b"admin"]);
let msg_b = naive_concat(&[b"v4.public.a", b"dmin"]);
assert_ne!(msg_a, msg_b, "فشل العزل: اللصق الساذج أنتج نفس البايتات ({msg_a:?}) لمدخلين مختلفين!");
```

**لماذا يفشل؟** لأن اللصق المباشر لا يشفّر حدود القطع؛ إذا وقّع الخادم على `naive_concat(&[header, payload, footer])` فبإمكان المهاجم إزاحة البايتات بين `payload` و`footer` مع بقاء التوقيع صالحًا رياضيًا! أما `PAE` فيُدرج طول كل قطعة بـ `u64::to_le_bytes()`.

### 3. مقارنة معمارية وتشفيرية: `JWT`/`JOSE` مقابل `PASETO v4`

| البُعد التشفيري والمعماري | `JWT` / `JOSE` (`RFC 7515–7519`, `RFC 8725`) | `PASETO v4` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية (`Algorithm Agility`)** | يعلن `alg` داخل ترويسة غير موثوقة؛ يفتح ثغرات `alg: none` وخلط `RS256 → HS256` ما لم تُثبِّت الخوارزمية خارجيًا | **مُلغاة تصميميًا:** الإصدار `v4` يثبّت البدائيات حتميًا (`XChaCha20` + `BLAKE2b-256` في `v4.local`، و`Ed25519` في `v4.public`) |
| **السرية مقابل التوقيع العام** | `JWS` مكشوف (Base64URL قابل للقراءة)؛ إخفاء المطالبات يتطلب `JWE` منفصلًا أكثر تعقيدًا | **`v4.local`** للتشفير المصادَق (`AEAD`) داخليًا، و **`v4.public`** للتوقيع غير المتماثل للخدمات الموزَّعة |
| **التأطير السلكي وربط السياق** | لصق بنقطة `.`؛ أي ربط بمستأجر أو مسار يتطلب كتابته داخل الحمولة المكشوفة | تأطير **`PAE`** المسبوق بالطول (`LE64`) + **`Implicit Assertion`** لربط السياق تشفيريًا دون إرساله على السلك |
| **سطح هجوم الترويسة (`Header`)** | معلمات خطرة مثل `jku`، `x5u`، `jwk`، `crit`، و`kid` تتطلب رفضًا وتدقيقًا صريحين | لا توجد ترويسة JSON متفاوَض عليها؛ `Footer` اختياري ويُصادَق ضمن `PAE` |
| **التوافق القياسي ومتى تختاره؟** | إلزامي للتكامل الخارجي مع **OIDC** ومزوّدي الهوية (`Federation` / `OAuth 2.0 IdPs`) | الخيار الأنظف والأكثر أمانًا للرموز الداخلية (`First-Party`) التي يصدرها نظامك ويتحقق منها |

*(قراءة تعمّقية اختيارية لدمج `JWT`/`PASETO` في مستخرجات `Axum` في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) ولمفاتيح API في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)).*

**نمط الحالة الوهمية (`Phantom Typestate`) في `UntrustedToken::<Public, V4>`:** في مثال `pasetors` التالي، نحدّد الغرض والإصدار بصيغة **Turbofish (`::<Public, V4>`)**؛ النوعان `Public` و`V4` هما **أنواع علامات بحجم صفر (`Zero-Sized Marker Types`)** تُحمَل داخليًا عبر `PhantomData<(Purpose, Version)>` بلا أي بايت إضافي في الذاكرة.

بذلك يفصل المترجم وقت الترجمة بين `UntrustedToken` (رمز خام لم يُتحقّق منه بعد) و`TrustedToken` (لا يُبنى إلا عبر `public::verify`)، ويمنع تمرير رمز `Local` أو `V2` إلى مسار يتوقّع `Public` و`V4`:

```rust
// [خارجي: يتطلب حزمة pasetors = "0.7" (الميزات الافتراضية)]
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::keys::{AsymmetricKeyPair, Generate};
use pasetors::{public, token::UntrustedToken, version4::V4, Public};
fn roundtrip_paseto_v4_public() -> Result<(), pasetors::errors::Error> {
    let kp = AsymmetricKeyPair::<V4>::generate()?;
    let mut claims = Claims::new()?;
    claims.subject("user-42")?;
    claims.issuer("https://auth.example.internal")?;
    claims.audience("payments-api")?;
    // ربط Implicit Assertion (مثل معرّف المستأجر) لا يظهر أبدًا في نص الرمز على السلك
    let token = public::sign(&kp.secret, &claims, None, Some(b"tenant:acme".as_slice()))?;
    let untrusted = UntrustedToken::<Public, V4>::try_from(&token)?;
    let mut rules = ClaimsValidationRules::new();
    rules.validate_issuer_with("https://auth.example.internal");
    rules.validate_audience_with("payments-api");
    let _trusted = public::verify(&kp.public, &untrusted, &rules, None, Some(b"tenant:acme".as_slice()))?;
    Ok(())
}
```

### 4. كيف تجمع `token-primitives` هذه الثوابت في الإنتاج؟

تحوّل حزمة `token-primitives` (المُعاد تصديرها في [`examples/level-09-crypto-pqc/src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs)) هذه الضوابط إلى **أنواع مختومة وبوابات بناء فاشلة** تحت `#![forbid(unsafe_code)]` دون تخصيصات زائدة في المسار الساخن:

- **بناء وتوقيع `JWS HS256` بلا تجاوز صامت (`SafeJwtHeader` و `SecretString`):** ترفض **`SafeJwtHeader::with_typ`** و **`SafeJwtHeader::with_kid`** أي `typ` أو `kid` مشوّه فورًا بإرجاع `Result<Self, JwtError>` (وتُطبَّق القاعدة نفسها داخل `sign_jwt_hs256`). وتعتمد `sign_jws_compact` على **`checked_add`** لحساب الأطوال وتغلّف مخازن JSON والوسم والإخراج في **`Zeroizing`** قبل إرجاع **`SecretString`**.
- **قوائم سماح `jku`/`x5u` محقَّقة مسبقًا وتفادي تصفير 15 KiB على المكدّس:** تقبل `JwtValidationPolicy` و `JwtHeaderPolicy` شريحة سلطات محقَّقة مرة واحدة عند التشغيل (`&[ValidatedAuthority<'_, HttpsUrl>]`) فتقارنها `is_allowed_https_url` مباشرةً بلا إعادة تحليل أو تخصيص؛ كما تفك `verify_jwt_hs256` الترويسة (`JwtHeaderRef`) والمطالبات داخل `StackScratch` المعزول في `stack-buf-primitives` لتهيئة الطول الفعلي فقط بدل تصفير 15 KiB في كل طلب.
- **عزل المفاتيح بالنطاق (`Hs256Key` و `PasetoLocalKey`) والتحقق القياسي (`CanonicalEd25519Key`):** تفصل [`keys.rs`](../examples/token-primitives/src/keys.rs) مفاتيح 256-بت عبر `SecretKey32<Domain>` مع سمة `HmacKey` المختومة التي تقبل `Hs256Key` وتُقصي `PasetoLocalKey` و `SecretBuffer` صراحةً؛ بينما يتحقّق **`CanonicalEd25519Key`** في [`ed25519.rs`](../examples/token-primitives/src/ed25519.rs) عند البناء من التمثيل القياسي (`y < p`) ورفض نقاط الرتبة الضعيفة (`!is_weak()`).

**تحقق `PASETO v4.local` بصفر تخصيص قبل المصادقة:** فك الرمز على الكومة قبل الوسم يفتح هجوم استنزاف ذاكرة (حتى 51 KiB لكل رمز مزوّر). تفحص `open_paseto_v4_local` في [`paseto.rs`](../examples/token-primitives/src/paseto.rs) سقفي 64 KiB و 4 KiB وطول `base64url_decoded_len_exact` بزمن `O(1)` (برفض `< 64B` فورًا)، ثم تفك داخل `StackScratch` وتطابق `BLAKE2b-256` بـ `ct_eq` بصفر تخصيص، ولا تخصّص `SecretBuffer` أو تذييل `Vec<u8>` إلا بعد المصادقة.

**تغليف بتخصيص واحد وموازنة إطار المكدّس:** تستبدل `seal_paseto_v4_local` المخزن المؤقت على الكومة بـ `StackScratch` فينخفض التخصيص من 2 إلى 1 (`SecretString` بلا `realloc`)، ويصفّر `StackScratch` البادئة المهيّأة عند `Drop`. **الموازنة:** يحجز المسار إطار مكدّس غير مهيّأ (`MaybeUninit<u8>`) حتى 52 KiB، وهو ملائم لمكدّسات الخيوط القياسية لا لمكدّسات مخصّصة دون 64 KiB.

---

## التحقق التشفيري لـ `PKCE S256` و`OIDC` وربط المرسل (`DPoP`/`mTLS`/`at+jwt`)

### 1. مطابقة البصمات بزمن ثابت (`PKCE S256` و`at_hash`/`c_hash`) ومرساة `JWKS`

- **`PKCE S256` (RFC 7636):** يتحقق خادم التفويض من `code_verifier` بحساب `SHA256(ASCII(code_verifier))` وترميزه `BASE64URL-UNPADDED` داخل مخازن مكدّس مغلَّفة بـ **`Zeroizing`** (`digest` و `encoded`) ثم مقارنة البصمة (32 بايت) **بزمن ثابت (`subtle::ConstantTimeEq`)** مع **رفض `plain`** نهائيًا، فلا تبقى أي بايتات سرّية على المكدّس بعد العودة:

  $$\mathrm{code\_challenge} = \mathrm{BASE64URL\text{-}UNPADDED}\bigl(\mathrm{SHA256}(\mathrm{ASCII}(\mathrm{code\_verifier}))\bigr)$$

- **بصمات `OIDC` (`at_hash` و`c_hash` — OIDC Core §3.1.3.6 / §3.3.2.11):** احسب تجزئة `alg` (`SHA-256` لـ `RS256`/`ES256` أو `SHA-512` لـ `EdDSA`/`RS512`) على `ASCII(access_token)` أو `authorization_code`، وخذ **النصف الأيسر فقط** (`128-bit` أو `256-bit`) بترميز `Base64URL` بلا حشو وقارنه **بزمن ثابت (`subtle::ConstantTimeEq`)**؛ وعند تعدد الجمهور في `aud` تحقق من `azp == client_id`.
- **مرساة `JWKS` وتدفق `OAuth 2.0`/`OIDC`:** تصفّي بوابة ما قبل الكاش أي `alg` غير مسموح أو `kid` غير آمن قبل لمس مفاتيح `JWKS` العامة المنشورة كلقطات قراءة معزولة بنافذة تداخل؛ للتدفق التشغيلي الكامل (`state`/`nonce`، ربط `(iss, sub)`، تدوير `JWKS` رباعي المراحل، ومواصفة `watch`/`Single-Flight`/`Cancel-Safety`) راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md).

### 2. الرموز المقيَّدة بالمرسل (`Sender-Constrained Tokens`: `DPoP` و `mTLS` و `at+jwt`)

الرمز الحامل التقليدي (`Bearer Token`) يعاني من نقطة ضعف بنيوية: **أي طرف يسرقه (عبر XSS أو تسريب سجلات) يستطيع استخدامه بحرية**. تغلق معايير OAuth الحديثة هذه الثغرة بربط الرمز بمفتاح خاص لا يغادر العميل:

| المعيار | آلية ربط المرسل التشفيرية | ما الذي يتحقق منه الخادم (`Resource Server`)؟ |
| --- | --- | --- |
| **`DPoP` (RFC 9449)** | يولّد العميل زوج مفاتيح عابر ويرسل مع كل طلب ترويسة `DPoP: <JWT>` موقَّعة تثبت حيازة المفتاح؛ ويضمّن خادم التفويض بصمة المفتاح العام داخل مطالبة **`cnf.jkt`** (JWK Thumbprint) في رمز الوصول | مطابقة `cnf.jkt` مع المفتاح العام في إثبات `DPoP`، ومطابقة **`htm`** (HTTP Method) و **`htu`** (الرابط بلا query/fragment) و **`ath`** (`SHA-256` لرمز الوصول) ومنع إعادة التشغيل بـ `iat`/`jti` |
| **`mTLS` Token Binding (RFC 8705)** | يُربَط رمز الوصول ببصمة شهادة X.509 الخاصة بالعميل داخل مطالبة **`cnf.x5t#S256`** (`BASE64URL(SHA-256(DER(cert)))`) | حساب بصمة الشهادة المقدَّمة في طبقة النقل ومقارنتها بـ `cnf.x5t#S256` **بزمن ثابت** (قراءة اختيارية لإعداد `mTLS` مع `HSM` في [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md)) |
| **ملف `at+jwt` (RFC 9068)** | يفرض ضبط ترويسة **`"typ": "at+jwt"`** (أو `"application/at+jwt"`) في رموز الوصول مع إلزام `iss`/`exp`/`aud`/`sub`/`client_id`/`iat`/`jti` | رفض أي JWT يحمل `typ` مختلفًا (مثل `ID Token` أو `Logout Token`) لمنع هجمات **خلط أنواع الرموز (`Token Type Confusion`)** |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي توقيع `JWS` لحماية البيانات الحساسة؟** لأن `JWS` يرمّز الحمولة بـ Base64URL فقط دون تشفير؛ أي وسيط أو سجل وكيل (`Proxy Log`) يقرأ كل المطالبات. عند وجود بيانات حساسة استخدم `JWE` أو `PASETO v4.local`.
- **متى تتوقف فعالية الرموز عديمة الحالة (`Stateless Tokens`)؟** الرمز الموقَّع يظل صالحًا حتى انتهاء `exp`؛ لذا لا يمكن سحبه لحظيًا دون حالة خادم (مثل قائمة إبطال قصيرة العمر لـ `jti` أو تقصير عمر رمز الوصول إلى 5–15 دقيقة مع تدوير `Refresh Token`).
- **حدود `PKCE`:** يحمي `PKCE S256` من اعتراض رمز التفويض (`Code Interception`) لكنه لا يحلّ محل `TLS` ولا يمنع سرقة `access_token` إذا كان التطبيق نفسه مصابًا بثغرة XSS.

## خطأ شائع

> **الخطأ:** قراءة حقل `alg` من ترويسة `JWT` غير الموثوقة لتحديد خوارزمية التحقق، أو استخدام `==` العادي لمقارنة بصمة `PKCE S256` / وسم HMAC، أو جلب مفتاح التحقق من رابط `jku` داخل الترويسة.
> **التصحيح:** ثبّت الخوارزمية المسموحة في كود الخادم (`Validation::new(Algorithm::EdDSA)` أو `PASETO v4`)، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق ومثبّت مسبقًا، وقارن البصمات والوسوم دائمًا عبر `subtle::ConstantTimeEq`.

## توقّع النتيجة

ما ناتج التحقق في البرنامج التالي، ولماذا يُعدّ استخدام `saturating_add` ضروريًا مع `exp = u64::MAX`؟

```rust
fn is_expired(now: u64, exp: u64, leeway: u64) -> bool { now >= exp.saturating_add(leeway) }
println!("{} {} {}", is_expired(1_050, 1_000, 30), is_expired(1_030, 1_000, 30), is_expired(1_000, u64::MAX, 30));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`true true false`**:
- عند `now = 1050` و `exp + leeway = 1030`: انتهت الصلاحية (`true`).
- عند `now = 1030`: وصلنا إلى الحد الدقيق `now >= exp + leeway`، ووفق **RFC 7519 القسم 4.1.4** يجب رفض الرمز عند لحظة الانتهاء أو بعدها (`true`).
- عند `exp = u64::MAX`: يمنع `saturating_add(30)` فيضان الجمع (`panic!` في Debug أو التفاف إلى `29` في Release)، فيبقى `exp.saturating_add(30) == u64::MAX` وتكون النتيجة `false` بلا انهيار.

</details>

## تحدي

اكتب دالة `frame_aad_envelope(version: u16, kid: &[u8], body: &[u8], ctx: &[u8]) -> Option<Vec<u8>>` تبني غلاف بيانات مصادَقة (`AAD`) مسبوقًا بالطول بصيغة **`BE16(version) || BE32(len(kid)) || kid || BE32(len(body)) || body || BE32(len(ctx)) || ctx`** مع حساب طول محمي من الفيضان (`checked_add`)، وتحقّق من أن:
1. البايتين الأولين يساويان `version.to_be_bytes()`.
2. تغيير تقسيم البايتات بين `kid` و`body` (`("ab", "c")` مقابل `("a", "bc")`) يُنتج مصفوفتين مختلفتين تمامًا.
3. تغيير `ctx` وحده يغيّر الناتج التشفيري رغم ثبات `kid` و`body`.

> **ملاحظة صياغية (`try_fold` مع `?`):** الدالة `iter.try_fold(init, |acc, item| ...)` تشبه `fold` في تجميع قيمة متراكمة خطوة بخطوة، لكنها تعيد `Option` أو `Result` وتخرج فورًا (`Short-Circuit`) عند أول `None` أو `Err`؛ لذا يسمح المشغّل `?` داخل الإغلاق بإيقاف الجمع تلقائيًا عند أول فيضان في `checked_add`.

<details><summary>الحل المقترح</summary>

```rust
fn frame_aad_envelope(version: u16, kid: &[u8], body: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let fields = [kid, body, ctx];
    let total = fields.iter().try_fold(2usize, |acc, f| acc.checked_add(4)?.checked_add(f.len()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&version.to_be_bytes());
    for field in fields {
        out.extend_from_slice(&u32::try_from(field.len()).ok()?.to_be_bytes());
        out.extend_from_slice(field);
    }
    Some(out)
}
let m1 = frame_aad_envelope(4, b"ab", b"c", b"tenant:1").unwrap();
let m2 = frame_aad_envelope(4, b"a", b"bc", b"tenant:1").unwrap();
let m3 = frame_aad_envelope(4, b"ab", b"c", b"tenant:2").unwrap();
assert_eq!(&m1[..2], &4u16.to_be_bytes());
assert_ne!(m1, m2, "Length-prefixed AAD must prevent field boundary ambiguity");
assert_ne!(m1, m3, "Context bytes must bind envelope to tenant");
println!("frame_aad_envelope len = {}", m1.len());
// frame_aad_envelope len = 25
```

</details>

---

- لا تثق أبدًا في `alg` أو `jku`/`x5u`/`jwk` داخل ترويسة `JWT`: ثبّت الخوارزمية في السياسة، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وافرض `iss`/`aud`/`exp`/`nbf` بحساب آمن ضد الفيضان.
- يزيل **`PASETO v4`** مرونة التفاوض الخوارزمي جذريًا (`v4.local` و`v4.public`) ويعتمد تأطير **`PAE` المسبوق بالطول (`LE64`)** و **`Implicit Assertion`** لمنع التباس الحدود وربط السياق الخفي.
- احمِ تبادل رموز `OAuth 2.0`/`OIDC` بـ **`PKCE S256`** و`at_hash`/`c_hash` بمقارنة ثابتة الزمن مع رفض `plain`، وقيّد الرموز الحساسة بالمرسل (`DPoP`/`mTLS`/`at+jwt`).

**المصادر:** [IETF RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)، [RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)، [RFC 7517 (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)، [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)، [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 9449 (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 (OAuth mTLS)](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9068 (JWT Access Token Profile `at+jwt`)](https://datatracker.ietf.org/doc/html/rfc9068)، [مواصفة PASETO v4 (`PAE`/`v4.local`/`v4.public`)](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md)، [RFC 6749 (OAuth 2.0)](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | **السابق:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **التالي:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (PQC)](03-quantum-threats-and-post-quantum-crypto.md) | **الدليل:** [دليل المستوى](./README.md)
