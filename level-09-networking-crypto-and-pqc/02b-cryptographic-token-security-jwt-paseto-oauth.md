# 9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)

أمان رموز المصادقة لا يتحقّق بمجرّد توقيع حزمة JSON؛ بل يعتمد على **الصيغة السلكية الصارمة (`Wire Format`) وتثبيت الخوارزمية والمفتاح خارج الترويسة غير الموثوقة**، و**التأطير القياسي المسبوق بالطول (`PAE`) في `PASETO v4`** للقضاء على غموض اللصق، و**المقارنة ثابتة الزمن** لبصمات **`PKCE S256`** والتوقيعات، و**التحقق الإلزامي من المطالبات (`iss`/`aud`/`exp`/`nbf`) وتدوير مفاتيح `JWKS` بأمان**.

> **حدود الملكية المعمارية في الدورة:** يركّز هذا الدرس على **البنية السلكية التشفيرية وبدائيات التحقق** (صيغ `JOSE`/`JWS`/`JWE`، تأطير `PAE`، `PASETO v4.local`/`v4.public`، ربط `PKCE S256` التشفيري، وتدوير `JWKS`). أما دمجها في وسطاء ومستخرجات `Axum`/`Tower` فيغطّيه [الدرس 5.3: المصادقة والتفويض في الويب](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، بينما يغطّي الاستغلال الهجومي للويب والاستيلاء على الحسابات (`OWASP`/`ATO`) [الدرس 6.1: ثغرات المصادقة والهوية](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).

> **تطبيق ومختبر عملي مرافق:** استكشف التنفيذ القابل للتشغيل والمتوافق سلكيًا لـ `JWS HS256` الصارم وتأطير `PAE` و`PASETO v4.local` (اشتقاق `BLAKE2b` المفتاحي + `XChaCha20` + وسم `BLAKE2b-256`) وتحدي `PKCE S256` في [`src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) (التي تُعيد تصدير البدائيات السلكية المشتركة من [`token-primitives`](../examples/token-primitives/) المستخدمة أيضًا في المستويين 5 و6) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`
>
> وطبّق تمارين التحقق الصارم من الرموز وتأطير `PAE` والمقارنة ثابتة الزمن لـ `PKCE S256` في [`src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs) ضمن [`ex-09-constant-time`](../exercises/ex-09-constant-time/) عبر:
> `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`

## مثال عملي

يُظهر المثال التالي بـ `std` فقط ثلاث بدائيات جوهرية في نواة التحقق من الرموز: (1) تحقق صفري النسخ من ترويسة ومطالبات `JWT` مع **تثبيت الخوارزمية ومعرّف المفتاح `kid`** وربطه بنوع مفتاح صريح (`KeyMaterial`)، و(2) ترميز **`PAE` (`Pre-Authentication Encoding`)** القياسي لـ `PASETO`، و(3) مقارنة بصمة **`PKCE S256`** بزمن ثابت دون خروج مبكر:

```rust
use std::collections::HashMap;
use std::fmt;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedAlg {
    EdDsa,
    Hs256,
}

// ربط مادة المفتاح بنوعه التشفيري صراحةً يمنع تمرير مفتاح عام لـ HMAC،
// ومنع `Copy`/`Clone` و`PartialEq`/`Eq` وحجب `Debug` وتصفير `HmacSecret` عند `Drop`
// يحمي سرّ HMAC من النسخ الصامت والمقارنة العرضية بـ `==` والتسريب في السجلات أو الذاكرة المحرَّرة!
enum KeyMaterial {
    Ed25519Public([u8; 32]),
    HmacSecret([u8; 32]),
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        if let KeyMaterial::HmacSecret(secret) = self {
            for byte in secret {
                // SAFETY: `byte` مرجع صالح وحصري لبايت داخل المصفوفة؛
                // write_volatile يمنع LLVM من حذف التصفير كـ Dead Store قبل تحرير الذاكرة.
                unsafe { ptr::write_volatile(byte, 0); }
            }
            compiler_fence(Ordering::SeqCst);
        }
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyMaterial::Ed25519Public(pk) => f.debug_tuple("Ed25519Public").field(pk).finish(),
            KeyMaterial::HmacSecret(_) => f.write_str("HmacSecret([REDACTED])"),
        }
    }
}

impl KeyMaterial {
    fn expected_alg(&self) -> PinnedAlg {
        match self {
            KeyMaterial::Ed25519Public(_) => PinnedAlg::EdDsa,
            KeyMaterial::HmacSecret(_) => PinnedAlg::Hs256,
        }
    }

    fn key_bytes(&self) -> &[u8; 32] {
        match self {
            KeyMaterial::Ed25519Public(pk) => pk,
            KeyMaterial::HmacSecret(sk) => sk,
        }
    }
}

// عرض صفري النسخ (Zero-Copy View) مرتبط بمدة صلاحية الإدخال `'a`
struct JwtHeaderView<'a> {
    alg: &'a str,
    kid: &'a str,
}

struct JwtClaimsView<'a> {
    iss: &'a str,
    aud: &'a str,
    sub: &'a str,
    exp: u64,
    nbf: Option<u64>,
}

struct ValidationPolicy<'a> {
    pinned_alg: PinnedAlg,
    expected_iss: &'a str,
    expected_aud: &'a str,
    now_unix: u64,
    leeway_secs: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum TokenError {
    AlgorithmMismatch,
    UnknownKeyId,
    KeyAlgorithmConflict,
    InvalidIssuer,
    InvalidAudience,
    Expired,
    NotYetValid,
}

trait KeyResolver {
    fn resolve(&self, kid: &str) -> Option<&KeyMaterial>;
}

struct JwksStore {
    keys: HashMap<String, KeyMaterial>,
}

impl KeyResolver for JwksStore {
    fn resolve(&self, kid: &str) -> Option<&KeyMaterial> {
        self.keys.get(kid)
    }
}

fn parse_pinned_alg(alg: &str) -> Option<PinnedAlg> {
    match alg {
        "EdDSA" => Some(PinnedAlg::EdDsa),
        "HS256" => Some(PinnedAlg::Hs256),
        _ => None, // يرفض "none" و "None" و "RS256" وأي خوارزمية غير مثبّتة
    }
}

// 1) قبل التحقق من التوقيع: تثبيت الخوارزمية وجلب المفتاح المربوط بنوعه التشفيري فقط
fn resolve_pinned_key<'a, R: KeyResolver>(
    header: &JwtHeaderView<'_>,
    policy: &ValidationPolicy<'_>,
    resolver: &'a R,
) -> Result<&'a KeyMaterial, TokenError> {
    let parsed_alg = parse_pinned_alg(header.alg).ok_or(TokenError::AlgorithmMismatch)?;
    if parsed_alg != policy.pinned_alg {
        return Err(TokenError::AlgorithmMismatch);
    }

    let key = resolver.resolve(header.kid).ok_or(TokenError::UnknownKeyId)?;
    if key.expected_alg() != policy.pinned_alg {
        return Err(TokenError::KeyAlgorithmConflict);
    }
    Ok(key)
}

// 2) بعد نجاح التحقق التشفيري من التوقيع باستخدام المفتاح المُسترجَع: فحص المطالبات
fn validate_verified_claims<'a>(
    claims: &JwtClaimsView<'a>,
    policy: &ValidationPolicy<'_>,
) -> Result<&'a str, TokenError> {
    if claims.iss != policy.expected_iss {
        return Err(TokenError::InvalidIssuer);
    }
    if claims.aud != policy.expected_aud {
        return Err(TokenError::InvalidAudience);
    }
    // حساب آمن ضد الفيضان (saturating_add) مع رفض الحد الدقيق (RFC 7519 §4.1.4: now >= exp)
    if policy.now_unix >= claims.exp.saturating_add(policy.leeway_secs) {
        return Err(TokenError::Expired);
    }
    if let Some(nbf) = claims.nbf {
        if policy.now_unix.saturating_add(policy.leeway_secs) < nbf {
            return Err(TokenError::NotYetValid);
        }
    }
    Ok(claims.sub)
}

// ترميز ما قبل المصادقة القياسي (PAE) وفق مواصفة PASETO بحساب طول محمي من الفيضان:
// LE64(count) || LE64(len(p0)) || p0 || LE64(len(p1)) || p1 ...
fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let header_len = pieces.len().checked_mul(8)?.checked_add(8)?;
    let total_len = pieces
        .iter()
        .try_fold(header_len, |acc, p| acc.checked_add(p.len()))?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    Some(out)
}

// مقارنة ثابتة الزمن لبصمتي SHA-256 (32 بايت) في PKCE S256 (للتعليم؛ في الإنتاج: subtle::ConstantTimeEq)
fn ct_eq_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn main() {
    let mut keys = HashMap::new();
    keys.insert("ed-2026-01".to_string(), KeyMaterial::Ed25519Public([0x11; 32]));
    keys.insert("hs-legacy".to_string(), KeyMaterial::HmacSecret([0x22; 32]));
    let store = JwksStore { keys };

    let policy = ValidationPolicy {
        pinned_alg: PinnedAlg::EdDsa,
        expected_iss: "https://auth.example.internal",
        expected_aud: "payments-api",
        now_unix: 1_700_000_100,
        leeway_secs: 30,
    };

    let header = JwtHeaderView { alg: "EdDSA", kid: "ed-2026-01" };
    let claims = JwtClaimsView {
        iss: "https://auth.example.internal",
        aud: "payments-api",
        sub: "user-42",
        exp: 1_700_000_600,
        nbf: Some(1_700_000_000),
    };
    // 1) تثبيت الترويسة واسترجاع المفتاح قبل فحص التوقيع (في الإنتاج نتحقق من التوقيع بهذا المفتاح أولًا)
    let key = resolve_pinned_key(&header, &policy, &store).unwrap();
    assert_eq!(key.expected_alg(), PinnedAlg::EdDsa);
    // 2) بعد نجاح التحقق التشفيري من التوقيع فقط نتحقق من المطالبات
    assert_eq!(validate_verified_claims(&claims, &policy), Ok("user-42"));

    // رفض alg: none ورفض استخدام مفتاح HMAC تحت سياسة EdDSA قبل لمس المطالبات
    let alg_none = JwtHeaderView { alg: "none", kid: "ed-2026-01" };
    assert_eq!(resolve_pinned_key(&alg_none, &policy, &store).unwrap_err(), TokenError::AlgorithmMismatch);
    let wrong_key = JwtHeaderView { alg: "EdDSA", kid: "hs-legacy" };
    assert_eq!(resolve_pinned_key(&wrong_key, &policy, &store).unwrap_err(), TokenError::KeyAlgorithmConflict);

    // التحقق من حجب بايتات مفتاح HMAC السري (0x22 = 34) عند طباعة Debug
    let hmac_key = store.resolve("hs-legacy").unwrap();
    assert_eq!(hmac_key.key_bytes().len(), 32);
    let redacted = format!("{hmac_key:?}");
    assert_eq!(redacted, "HmacSecret([REDACTED])");
    assert!(!redacted.contains("34"));
    assert!(format!("{key:?}").starts_with("Ed25519Public("));

    // PAE يفرّق حتميًا بين ["ab", "c"] و ["a", "bc"]
    assert_ne!(
        pae_encode(&[b"ab", b"c"]).unwrap(),
        pae_encode(&[b"a", b"bc"]).unwrap()
    );

    // تحقق PKCE S256 ثابت الزمن
    assert!(ct_eq_digest(&[0x5A; 32], &[0x5A; 32]));
    assert!(!ct_eq_digest(&[0x5A; 32], &[0x5B; 32]));
    println!("token verification primitives passed");
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`'a`، `R: KeyResolver`، `KeyMaterial`، و`subtle::Choice`)

- **مدة الصلاحية الصريحة `JwtClaimsView<'a>` و `Result<&'a str, TokenError>`:** تربط `'a` شريحة `sub` المُرجَعة مباشرةً بذاكرة المخزن المؤقت للرمز الوارد دون أي تخصيص `String`؛ بينما تحمل `policy: &ValidationPolicy<'_>` مدة صلاحية مجهولة مستقلة (`'_`) لأن النتيجة لا تستعير شيئًا من السياسة.
- **قيد السمة العام `<'a, R: KeyResolver>`:** يسمح بحقن مخزن `JWKS` حقيقي في الإنتاج أو مخزن ذاكرة حتمي في الاختبارات عبر **التخصيص الساكن (`Monomorphization`)** بلا تكلفة `dyn Trait` أو `vtable`.
- **تعداد `KeyMaterial` بدل `&[u8]` الخام وتصفير `HmacSecret` عند `Drop`:** تمثيل المفاتيح كمصفوفة بايتات خام (`&[u8]`) هو الجذر البرمجي لهجمات الخلط بين المفاتيح (`RS256 -> HS256`)؛ بينما يجبرك التعداد (`Ed25519Public` مقابل `HmacSecret`) أو أنواع `Newtype` المستقلة على مطابقة الخوارزمية نوعيًا قبل لمس أي بدائية تشفير. ولأن التعداد يحمل متغيرًا سريًا (`HmacSecret`)، يجب تنفيذ `Drop` لتصفير بايتات السرّ عند التحرير عبر `ptr::write_volatile` و`compiler_fence(Ordering::SeqCst)` (أو `#[derive(Zeroize, ZeroizeOnDrop)]` في الإنتاج) كي لا تبقى مادة المفتاح السري عالقة في الذاكرة المحرَّرة (`Heap`/`Stack`) أو ملفات تفريغ النواة (`Core Dumps`) بعد انتهاء عمر القيمة.
- **`exp.saturating_add(policy.leeway_secs)`:** إذا أرسل مهاجم `exp = u64::MAX`، فإن الجمع العادي `exp + leeway` يسبّب `panic!` في وضع التصحيح أو التفافًا إلى رقم صغير في وضع الإطلاق؛ أما `saturating_add` فيتشبّع عند `u64::MAX` بأمان.
- **`subtle::Choice` مقابل `bool` في الإنتاج:** `Choice` يغلّف `u8` (`0` أو `1`) خلف حاجز تحسين يمنع محسّن LLVM من استبدال الأقنعة البتّية بتفرّعات شرطية (`jmp`)، كما أن تغليف المفاتيح السرية في `#[derive(Zeroize, ZeroizeOnDrop)]` يمسحها عند `Drop` ويحجبها في `Debug`.
- **نمط الحالة الوهمية (`Phantom Typestate`) في `UntrustedToken::<Public, V4>`:** يظهر هذا التعبير بصيغة **Turbofish (`::<Purpose, Version>`)** في مثال `pasetors` أدناه؛ النوعان `Public` و `V4` هما **أنواع علامات بحجم صفر (`Zero-Sized Marker Types`)** تُحمَل داخليًا عبر `PhantomData<(Purpose, Version)>` بلا أي بايت إضافي في الذاكرة. النتيجة الهندسية: يفصل المترجم وقت الترجمة بين `UntrustedToken` (رمز خام لم يُتحقق منه بعد) و `TrustedToken` (لا يُبنى إلا عبر `public::verify`)، ويمنع تمرير رمز `Local` أو `V2` إلى دالة تتوقع `Public` و `V4`!

### خطأ قريب (Near-Miss): منع خلط مفاتيح `RS256 -> HS256` وقت الترجمة

```rust
// ❌ محاولة تمرير مفتاح RSA عام إلى مُحقِّق HMAC-SHA256 تفشل وقت الترجمة بفضل Newtype!
struct RsaPublicKey([u8; 32]);
struct HmacSecretKey([u8; 32]);

fn verify_hs256(_key: &HmacSecretKey, _msg: &[u8], _mac: &[u8; 32]) -> bool {
    true
}

fn main() {
    let rsa_pub = RsaPublicKey([0xAA; 32]);
    let _ok = verify_hs256(&rsa_pub, b"hdr.payload", &[0u8; 32]); // خطأ ترجمة E0308: expected &HmacSecretKey, found &RsaPublicKey
}
```

**لماذا يفشل (وهي ميزة معمارية)?** في المكتبات التي تقبل `&[u8]` عامًا لكل الخوارزميات، يستطيع مهاجم تغيير `"alg": "RS256"` إلى `"alg": "HS256"` في الترويسة وتوقيع الرمز باستخدام المفتاح العام للخادم كمفتاح HMAC سري! فصل أنواع المفاتيح بـ `Newtype` يجعل هذا الخلط **مستحيلًا وقت الترجمة**.

---

## البنية السلكية لـ `JOSE` (`JWT` / `JWS` / `JWE`) وهجماتها

ليست `JWT` (RFC 7519) خوارزمية تشفير؛ بل هي **مجموعة مطالبات JSON** تُغلَّف سلكيًا بإحدى صيغتَي `JOSE` المرمّزتين بـ **Base64URL بدون حشو (`=`)**:

| الصيغة | المواصفة | البنية السلكية (Compact Serialization) | ما الذي توفّره؟ |
| --- | --- | --- | --- |
| **JWS** | RFC 7515 | `BASE64URL(Header) . BASE64URL(Payload) . BASE64URL(Signature)` (3 أجزاء) | **السلامة والمصادقة فقط** — الحمولة مرئية لأي طرف يلتقط الرمز! |
| **JWE** | RFC 7516 | `Header . Encrypted_Key . IV . Ciphertext . Auth_Tag` (5 أجزاء) | **السرية + المصادقة (`AEAD`)** — تُخفي المطالبات الحساسة على السلك |

> **حقيقة سلكية حاسمة:** يُحسَب توقيع `JWS` فوق بايتات `ASCII(BASE64URL(Header) || "." || BASE64URL(Payload))` **قبل** فك JSON. لماذا؟ لأن JSON غير قياسي (`Non-Canonical`): المسافات وترتيب المفاتيح وتكرارها قد تتغيّر عند إعادة التسلسل، فتوقيع التمثيل السلكي الخام يمنع التلاعب بين المُحلِّلات.
>
> **تحذير `serde_json` (المفاتيح المكررة — `Duplicate JSON Keys`):** يقبل `serde_json` افتراضيًا تكرار المفاتيح داخل كائن JSON (بسياسة آخر مفتاح يغلب عند فكّه إلى `Value`، مثل `{"alg":"HS256","alg":"none"}` أو تكرار `sub`/`aud`/`exp`)، مما يفتح ثغرات **تباين المحلّلات (`Parser Differentials`)** بين بوابة API وخدمة التحقق الخلفية. **التخفيف:** ارفض المفاتيح المكررة في الترويسة والمطالبات عبر `serde::de::Visitor` مخصّص يتتبع المفاتيح المقروءة (أو مهيّئ `maps_duplicate_key_is_error` في `serde_with`)، واستخدم هياكل محدَّدة الحقول مع `#[serde(deny_unknown_fields)]` حيثما أمكن.

### مصفوفة هجمات `JOSE` والدفاعات التشفيرية الإلزامية (RFC 8725)

| الهجوم | الميكانيكا | الدفاع التشفيري الحتمي في Rust |
| --- | --- | --- |
| **`alg: none`** | يبدّل المهاجم الترويسة إلى `{"alg":"none"}` ويحذف جزء التوقيع، فتقبله مكتبة ساذجة | **قائمة بيضاء صارمة لخوارزمية واحدة مثبّتة (`Validation::new(Algorithm::EdDSA)`)** — تجاهل `header.alg` تمامًا في قرار اختيار الخوارزمية |
| **خلط المفاتيح (`RS256 -> HS256`)** | يغيّر المهاجم `alg` إلى `HS256` ويوقّع الرمز بالمفتاح العام للخادم (المعروف علنًا) | ربط كل مفتاح بنوعه (`KeyMaterial::Ed25519Public` مقابل `HmacSecret`) وعدم السماح أبدًا بالتحقق المتماثل بمفتاح غير متماثل |
| **تزوير وحقن `kid`** | حقن مسار (`../../dev/null`) أو SQLi في `kid` لانتزاع مفتاح معروف (مثل ملف فارغ) | معاملة `kid` كمفتاح بحث في `HashMap` مغلق لـ `JWKS` الموثوق فقط — لا مسارات ملفات ولا استعلامات نصية |
| **حقن مفاتيح الترويسة (`jku`/`x5u`/`jwk`)** | يدرج المهاجم مفتاحه العام داخل الترويسة أو رابط خادم يتحكم فيه | **تجاهل ورفض** `jku` و`x5u` و`jwk` المضمّنة؛ جلب `JWKS` حصريًا من نقطة نهاية مثبّتة مسبقًا عبر HTTPS |
| **غياب المطالبات الإلزامية** | إعادة استخدام رمز من خدمة أخرى أو بعد انتهاء صلاحيته | إلزام `iss` و`aud` و`exp` و`nbf` مع هامش انحراف ساعة ضيّق (`leeway <= 60s`) و`saturating_add` |
| **تجاهل `crit` أو خلط `typ`** | حقن امتداد حرج `crit` غير مدعوم (أو مصفوفة فارغة `crit: []`) لتجاوز قيد أمني، أو تمرير `ID Token` مكان رمز وصول | رفض **أي** ترويسة تحتوي حقل `crit` (بما فيها المصفوفة الفارغة `crit: []` المحظورة وفق **RFC 7515 §4.1.11**)، ودعم التحقق الاختياري من **`header.typ`** (مثل `at+jwt` عبر `verify_jws_hs256_with_typ` وتعيينه عبر `sign_jws_hs256_with_typ`) |

```rust
// [خارجي: يتطلب حزم jsonwebtoken و serde و serde_json]
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    aud: String,
    exp: usize,
    nbf: usize,
}

fn verify_eddsa_jwt(token: &str, ed25519_der_pub: &[u8]) -> Result<Claims, jsonwebtoken::errors::Error> {
    // تثبيت خوارزمية واحدة فقط (EdDSA): يرفض تلقائيًا alg: none و HS256 و RS256
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&["https://auth.example.internal"]);
    validation.set_audience(&["payments-api"]);
    validation.set_required_spec_claims(&["exp", "nbf", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = 30;

    let key = DecodingKey::from_ed_der(ed25519_der_pub);
    let data = decode::<Claims>(token, &key, &validation)?;
    Ok(data.claims)
}
```

> **تتمة التحقق الصارم لـ `EdDSA` و`verify_jws_hs256`:**
> - **استخدام `verify_strict` في `Ed25519` (استكمالًا للدرس 9.2):** عند بناء مُحقِّق `verify_eddsa_jwt` فوق `ed25519-dalek` مباشرة (أو عند تدقيق الواجهة الخلفية لـ `jsonwebtoken`)، استخدم **`VerifyingKey::verify_strict`** دائمًا لرفض نقاط الرتبة الصغيرة (`Small-Order Points`) والتوقيعات القابلة للتشكيل (`Malleability`).
> - **تشديد `verify_jws_hs256` و`verify_jws_hs256_with_typ` (`crit` و`header.typ`):** يرفض `verify_jws_hs256` (و`verify_jws_hs256_with_typ`) **أي** ترويسة تحتوي حقل **`crit`** — بما في ذلك المصفوفة الفارغة **`crit: []`** التي يحظرها **RFC 7515 §4.1.11** صراحةً — لعدم دعم امتدادات حرجة، بينما يوفّر `verify_jws_hs256_with_typ` (مع `sign_jws_hs256_with_typ` عند التوقيع) التحقق الاختياري من **`header.typ`** (مثل اشتراط `"at+jwt"` وفق RFC 9068) لمنع خلط أنواع الرموز.

### تشريح `JWE` (RFC 7516): فصل إدارة المفاتيح عن تشفير المحتوى والـ `AAD` والتداخل

بخلاف `JWS` ذي الثلاثة أجزاء المكشوفة، يُشفّر **`JWE`** الحمولة بتصميم ثنائي الطبقات من 5 أجزاء (`Header.Encrypted_Key.IV.Ciphertext.Auth_Tag`):

1. **فصل خوارزمية إدارة المفتاح (`alg`) عن خوارزمية تشفير المحتوى (`enc`):**
   - **`alg`** تحدّد كيف يُنقَل أو يُشتَق **مفتاح تشفير المحتوى العشوائي (`CEK`)**: مثل `RSA-OAEP-256` (تغليف غير متماثل)، أو `ECDH-ES` / `ECDH-ES+A256KW` (تبادل مفاتيح)، أو `A256KW` (تغليف متماثل)، أو `dir` (مفتاح مشترك مباشر حيث يكون جزء `Encrypted_Key` فارغًا).
   - **`enc`** تحدّد خوارزمية **AEAD** التي تشفّر الحمولة فعليًا بـ `CEK`: مثل **`A256GCM`** أو **`A256CBC-HS512`**. (تجنّب `RSA1_5` لثغرة Bleichenbacher Padding Oracle!).
2. **ربط الترويسة المحمية كـ `AAD`:** يُمرَّر `ASCII(BASE64URL(UTF8(Protected Header)))` مباشرةً كبيانات مصادَقة مرتبطة (`AAD`) إلى خوارزمية `enc`؛ أي تعديل على `alg` أو `enc` أو `kid` في الترويسة يُبطل `Auth_Tag` فورًا قبل كشف أي بايت من النص الأصلي.
3. **التداخل الصحيح (`Nested JWT` — وقّع ثم شفّر `Sign-then-Encrypt`):** عندما تحتاج **السرية + عدم الإنكار** معًا، وقّع المطالبات أولًا كـ **JWS داخلي** ثم غلّفه داخل **JWE خارجي** مع ضبط **`"cty": "JWT"`** في ترويسة الـ JWE لإعلام المستلم بفك طبقة التشفير ثم التحقق من التوقيع. عكس الترتيب (Encrypt-then-Sign) يسمح لمهاجم بإزالة التوقيع الخارجي وإعادة توقيع النص المشفّر بمفتاحه الخاص لانتحال صفة المرسل!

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

### خطأ قريب: تصادم اللصق الساذج مقابل تأطير `PAE` القياسي

```rust
// ❌ [runtime] اللصق الساذج بدون أطوال يسبّب تصادمًا فوريًا بين تقسيمين مختلفين للحقول!
fn naive_concat(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in pieces {
        out.extend_from_slice(p);
    }
    out
}

fn main() {
    // حقل header="v4.public." و payload="admin" مقابل header="v4.public.a" و payload="dmin"
    let msg_a = naive_concat(&[b"v4.public.", b"admin"]);
    let msg_b = naive_concat(&[b"v4.public.a", b"dmin"]);
    assert_ne!(
        msg_a, msg_b,
        "فشل العزل: اللصق الساذج أنتج نفس البايتات ({msg_a:?}) لمدخلين مختلفين!"
    );
}
```

**لماذا يفشل؟** لأن اللصق المباشر لا يشفّر حدود القطع؛ إذا وقّع الخادم على `naive_concat(&[header, payload, footer])` فبإمكان المهاجم إزاحة البايتات بين `payload` و`footer` مع بقاء التوقيع صالحًا رياضيًا! أما `PAE` فيُدرج طول كل قطعة بـ `u64::to_le_bytes()`.

### 3. مقارنة معمارية: `JWT` / `JOSE` مقابل `PASETO v4`

| المعيار الهندسي | `JWT` / `JOSE` (`RFC 7515–7519`) | `PASETO v4` |
| --- | --- | --- |
| **اختيار الخوارزمية** | مرن عبر ترويسة `"alg"` (سطح هجوم لـ `alg: none` وخلط المفاتيح) | **مثبَّت بالإصدار** (`v4.local` أو `v4.public` فقط — صفر تفاوض) |
| **التأطير قبل المصادقة** | لصق نصي بفاصل `.` فوق Base64URL | **`PAE` القياسي المسبوق بالطول (`LE64`)** — متباين ومحصّن ضد التباس الحدود |
| **السرية الافتراضية** | `JWS` مكشوف؛ السرية تتطلب `JWE` (5 أجزاء وتعقيد إضافي) | **`v4.local`** مشفّر ومصادَق افتراضيًا؛ **`v4.public`** موقَّع بـ Ed25519 |
| **ربط السياق الخفي** | غير موجود معياريًا | **`Implicit Assertion`** (مصادَق دون إرساله على السلك) |
| **التوافقية البيئية** | معيار عالمي إلزامي لـ **OIDC** و**Federation** وواجهات الطرف الثالث | مثالي لـ **الرموز الداخلية (`First-Party`)** والجلسات بين الخدمات المصغّرة |

```rust
// [خارجي: يتطلب حزمة pasetors]
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::keys::{AsymmetricKeyPair, Generate};
use pasetors::public;
use pasetors::token::UntrustedToken;
use pasetors::version4::V4;
use pasetors::{ImplicitAssertion, Public};

fn roundtrip_paseto_v4_public() -> Result<(), pasetors::errors::Error> {
    let kp = AsymmetricKeyPair::<V4>::generate()?;
    let mut claims = Claims::new()?;
    claims.subject("user-42")?;
    claims.issuer("https://auth.example.internal")?;
    claims.audience("payments-api")?;

    // ربط Implicit Assertion (مثل معرّف المستأجر) لا يظهر أبدًا في نص الرمز على السلك
    let implicit = ImplicitAssertion::from("tenant:acme");
    let token = public::sign(&kp.secret, &claims, None, Some(&implicit))?;
    let untrusted = UntrustedToken::<Public, V4>::try_from(&token)?;

    let mut rules = ClaimsValidationRules::new();
    rules.validate_issuer_with("https://auth.example.internal");
    rules.validate_audience_with("payments-api");
    let _trusted = public::verify(&kp.public, &untrusted, &rules, None, Some(&implicit))?;
    Ok(())
}
```

---

## الأسس التشفيرية لـ `OAuth 2.0` / `OIDC` و`PKCE S256` وتدوير `JWKS`

### 1. ربط التدفق التشفيري: `PKCE S256` و`state` و`nonce`

- **`PKCE S256` (RFC 7636):** يحمي رمز التفويض (`authorization_code`) من السرقة والاعتراض. يولّد العميل سرًّا عشوائيًا `code_verifier` (طوله **43–128 محرفًا** من الأبجدية `[A-Za-z0-9\-._~]` بـ 256-bit إنتروبيا من `OsRng`)، ويرسل في طلب التفويض التحدي:

  $$
  \mathrm{code\_challenge} = \mathrm{BASE64URL\text{-}UNPADDED}\bigl(\mathrm{SHA256}(\mathrm{ASCII}(\mathrm{code\_verifier}))\bigr)
  $$

  عند استبدال الكود في خادم التفويض، يُعيد الخادم حساب `SHA256(code_verifier)` ويقارن البصمة الناتجة (32 بايت) بالبصمة المخزّنة **بزمن ثابت (`subtle::ConstantTimeEq`)** مع **رفض طريقة `plain`** نهائيًا.
- **`state` مقابل `nonce`:** يربط `state` (عشوائي ≥ 128-bit مرتبط بجلسة المتصفح) استجابة التفويض ضد هجمات CSRF وLogin Mixing، بينما يُدمَج `nonce` داخل **OIDC `ID Token`** الموقَّع لمنع إعادة تشغيل (`Replay`) رموز هوية مسروقة.

### 2. دورة حياة تدوير مفاتيح `JWKS` بلا انقطاع (`Zero-Downtime Key Rotation`)

تدوير المفاتيح في أنظمة الرموز الموزَّعة يتطلب **نافذة تداخل منظَّمة** من أربع مراحل لمنع رفض الرموز الصالحة أثناء التبديل:

1. **النشر المسبق (`Publish`):** أضف المفتاح الجديد (`kid = "ed-2026-02"`) إلى وثيقة `JWKS` (RFC 7517) دون البدء بالتوقيع به بعد.
2. **انتظار انتهاء الكاش (`Wait Cache TTL`):** انتظر مدة أطول من أقصى عمر تخزين مؤقت لـ `JWKS` لدى المستهلكين (مثل 10–15 دقيقة)، مع دعم **إعادة جلب مقيَّدة المعدّل (`Rate-Limited Refresh`)** عند رؤية `kid` غير معروف لمنع هجمات حجب الخدمة على نقطة `JWKS`.
3. **التبديل (`Switch Signing`):** ابدأ بتوقيع الرموز الجديدة بـ `"ed-2026-02"` مع إبقاء `"ed-2026-01"` في `JWKS` للتحقق فقط.
4. **السحب (`Retire`):** احذف `"ed-2026-01"` من `JWKS` بعد انقضاء **أقصى عمر صلاحية للرمز (`max_token_ttl + leeway`)**، أو فورًا في حالة الاختراق الطارئ (`Emergency Revocation`).

### 3. الرموز المقيَّدة بالمرسل (`Sender-Constrained Tokens`: `DPoP` و `mTLS` و `at+jwt`)

الرمز الحامل التقليدي (`Bearer Token`) يعاني من نقطة ضعف بنيوية: **أي طرف يسرقه (عبر XSS أو تسريب سجلات) يستطيع استخدامه بحرية**. تغلق معايير OAuth الحديثة هذه الثغرة بربط الرمز بمفتاح خاص لا يغادر العميل:

| المعيار | آلية ربط المرسل التشفيرية | ما الذي يتحقق منه الخادم (`Resource Server`)؟ |
| --- | --- | --- |
| **`DPoP` (RFC 9449)** | يولّد العميل زوج مفاتيح عابر ويرسل مع كل طلب ترويسة `DPoP: <JWT>` موقَّعة تثبت حيازة المفتاح؛ ويضمّن خادم التفويض بصمة المفتاح العام داخل مطالبة **`cnf.jkt`** (JWK Thumbprint) في رمز الوصول | مطابقة `cnf.jkt` مع المفتاح العام في إثبات `DPoP`، ومطابقة **`htm`** (HTTP Method) و **`htu`** (الرابط بلا query/fragment) و **`ath`** (`SHA-256` لرمز الوصول) ومنع إعادة التشغيل بـ `iat`/`jti` |
| **`mTLS` Token Binding (RFC 8705)** | يُربَط رمز الوصول ببصمة شهادة X.509 الخاصة بالعميل داخل مطالبة **`cnf.x5t#S256`** (`BASE64URL(SHA-256(DER(cert)))`) | حساب بصمة الشهادة المقدَّمة في طبقة النقل ومقارنتها بـ `cnf.x5t#S256` **بزمن ثابت** (إعداد طبقة نقل mTLS في `rustls` يغطيه [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md)) |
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
fn is_expired(now: u64, exp: u64, leeway: u64) -> bool {
    now >= exp.saturating_add(leeway)
}

fn main() {
    let a = is_expired(1_050, 1_000, 30);
    let b = is_expired(1_030, 1_000, 30);
    let c = is_expired(1_000, u64::MAX, 30);
    println!("{a} {b} {c}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`true true false`**:
- عند `now = 1050` و `exp + leeway = 1030`: انتهت الصلاحية (`true`).
- عند `now = 1030`: وصلنا إلى الحد الدقيق `now >= exp + leeway`، ووفق **RFC 7519 القسم 4.1.4** يجب رفض الرمز عند لحظة الانتهاء أو بعدها (`true`).
- عند `exp = u64::MAX`: يمنع `saturating_add(30)` فيضان الجمع (`panic!` في Debug أو التفاف إلى `29` في Release)، فيبقى `exp.saturating_add(30) == u64::MAX` وتكون النتيجة `false` بلا انهيار.

</details>

## تحدي

اكتب دالة `pae_v4_public(payload: &[u8], footer: &[u8], implicit: &[u8]) -> Option<Vec<u8>>` تبني مخزن ما قبل التوقيع القياسي لـ **`PASETO v4.public`** (`PAE(["v4.public.", payload, footer, implicit])`) باستخدام `u64::to_le_bytes()` وحساب طول محمي من الفيضان (`checked_mul`/`checked_add`/`try_fold`)، وتحقّق في `main` من أن:
1. البايتات الثمانية الأولى تساوي `4u64.to_le_bytes()`.
2. تغيير تقسيم البايتات بين `payload` و`footer` (`("ab", "c")` مقابل `("a", "bc")`) يُنتج مصفوفتين مختلفتين تمامًا.
3. تغيير `implicit` وحده يغيّر الناتج التشفيري رغم ثبات `payload` و`footer`.

<details>
<summary>الحل المقترح</summary>

```rust
fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let header_len = pieces.len().checked_mul(8)?.checked_add(8)?;
    let total = pieces
        .iter()
        .try_fold(header_len, |acc, p| acc.checked_add(p.len()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    Some(out)
}

fn pae_v4_public(payload: &[u8], footer: &[u8], implicit: &[u8]) -> Option<Vec<u8>> {
    pae_encode(&[b"v4.public.", payload, footer, implicit])
}

fn main() {
    let m1 = pae_v4_public(b"ab", b"c", b"tenant:1").unwrap();
    let m2 = pae_v4_public(b"a", b"bc", b"tenant:1").unwrap();
    let m3 = pae_v4_public(b"ab", b"c", b"tenant:2").unwrap();

    assert_eq!(&m1[..8], &4u64.to_le_bytes());
    assert_ne!(m1, m2, "PAE must prevent payload/footer boundary ambiguity");
    assert_ne!(m1, m3, "Implicit assertion must bind token to context");
    println!("pae_v4_public len = {}", m1.len());
}
```

</details>

---

- لا تثق أبدًا في `alg` أو `jku`/`x5u`/`jwk` داخل ترويسة `JWT`: ثبّت الخوارزمية في السياسة، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وافرض `iss`/`aud`/`exp`/`nbf` بحساب آمن ضد الفيضان.
- يزيل **`PASETO v4`** مرونة التفاوض الخوارزمي جذريًا (`v4.local` و`v4.public`) ويعتمد تأطير **`PAE` المسبوق بالطول (`LE64`)** و **`Implicit Assertion`** لمنع التباس الحدود وربط السياق الخفي.
- احمِ تبادل رموز `OAuth 2.0`/`OIDC` بـ **`PKCE S256`** مع مقارنة ثابتة الزمن لبصمة `SHA-256` ورفض `plain`، ونفّذ تدوير مفاتيح `JWKS` بنافذة تداخل (`Publish -> Wait TTL -> Switch -> Retire`).

**المصادر:** [IETF RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)، [RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)، [RFC 7517 (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)، [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)، [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 9449 (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 (OAuth mTLS)](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9068 (JWT Access Token Profile `at+jwt`)](https://datatracker.ietf.org/doc/html/rfc9068)، [مواصفة PASETO v4 (`PAE`/`v4.local`/`v4.public`)](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md)، [RFC 6749 (OAuth 2.0)](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | **السابق:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **التالي:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (PQC)](03-quantum-threats-and-post-quantum-crypto.md)
