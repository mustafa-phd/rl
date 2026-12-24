# 9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)

أمان رموز المصادقة لا يتحقّق بمجرّد توقيع حزمة JSON؛ بل يعتمد على **الصيغة السلكية الصارمة (`Wire Format`) وتثبيت الخوارزمية والمفتاح خارج الترويسة غير الموثوقة**، و**التأطير القياسي المسبوق بالطول (`PAE`) في `PASETO v4`** للقضاء على غموض اللصق، و**المقارنة ثابتة الزمن** لبصمات **`PKCE S256`** والتوقيعات، و**التحقق الإلزامي من المطالبات (`iss`/`aud`/`exp`/`nbf`) وتدوير مفاتيح `JWKS` بأمان**.

**خريطة الدرس:** نبدأ بالبنية السلكية لـ `JWS`/`JWE` وتأطير `PAE` وبناء `PASETO v4.local` وتحدي `PKCE S256`، ثم نفكّك تثبيت الخوارزمية و`kid`/`JWKS` وربط `DPoP`/`mTLS`، ونختم بمزالق التحقق وتحدٍ عملي.

**حدود الملكية المعمارية في الدورة:**

- **نطاق هذا الدرس (`9.2ب`):** البنية السلكية التشفيرية وبدائيات التحقق (`JOSE`/`JWS`/`JWE`، تأطير `PAE` القياسي، جدول المقارنة القياسي `JWT` مقابل `PASETO v4`، ثوابت `RFC 8725`، وربط `PKCE S256`/`DPoP`/`mTLS`).
- **قراءة تعمّقية اختيارية:** لربط هذه البدائيات داخل مستخرجات `Axum`/`Tower` ولقطات `tokio::sync::watch` وتبريد `JWKS` ثلاثي الطبقات وإلغاء `jti` راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، ولمفاتيح API راجع [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، وللمصفوفة الكاملة لهجمات `JWT`/`SAML`/`OAuth`/`ATO` راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).

**التطبيق والمختبر العملي المرافق:**

- **تنفيذ قابل للتشغيل:** استكشف التنفيذ المتوافق سلكيًا لـ `JWS HS256` وتأطير `PAE` و`PASETO v4.local` (`BLAKE2b` المفتاحي + `XChaCha20` + وسم `BLAKE2b-256`) و`PKCE S256` في [`src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) (المُعيد تصدير [`token-primitives`](../examples/token-primitives/) المشتركة مع المستويين 5 و6) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي:** طبّق التحقق الصارم من الرموز وتأطير `PAE` والمقارنة ثابتة الزمن لـ `PKCE S256` في [`src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs) ضمن [`ex-09-constant-time`](../exercises/ex-09-constant-time/) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

## مثال عملي متدرّج: بدائيات التحقق التشفيري من الرموز بـ `std` فقط

نفكّك نواة التحقق من الرموز إلى ثلاث بدائيات مستقلة قابلة للتشغيل والتدقيق قبل دمجها مع حزم التشفير الكاملة في [`tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs):

### الخطوة 1: تغليف مادة المفتاح (`KeyMaterial` مع التصفير عند `Drop` وحجب `Debug`) وتثبيت الخوارزمية

ربط كل مفتاح بنوعه التشفيري صراحةً يمنع تمرير مفتاح عام لـ `HMAC`، وتصفير `HmacSecret` عند `Drop` وحجبه في `Debug` يمنع تسريب السرّ إلى السجلات أو الذاكرة المحرَّرة:

```rust
use std::fmt;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedAlg { EdDsa, Hs256 }

// منع Copy/Clone وPartialEq/Eq وحجب Debug وتصفير HmacSecret عند Drop يحمي السرّ من التسريب
enum KeyMaterial {
    Ed25519Public([u8; 32]),
    HmacSecret([u8; 32]),
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        if let KeyMaterial::HmacSecret(secret) = self {
            // SAFETY: `secret` مرجع صالح وحصري للمصفوفة؛
            // write_volatile يمنع LLVM من حذف التصفير كـ Dead Store قبل تحرير الذاكرة.
            unsafe { ptr::write_volatile(secret, [0u8; 32]); }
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
        match self { KeyMaterial::Ed25519Public(_) => PinnedAlg::EdDsa, KeyMaterial::HmacSecret(_) => PinnedAlg::Hs256 }
    }
    fn key_bytes(&self) -> &[u8; 32] {
        match self { KeyMaterial::Ed25519Public(pk) => pk, KeyMaterial::HmacSecret(sk) => sk }
    }
}

fn main() {
    let pub_key = KeyMaterial::Ed25519Public([0x11; 32]);
    let hmac_key = KeyMaterial::HmacSecret([0x22; 32]);
    assert_eq!((pub_key.expected_alg(), hmac_key.key_bytes().len()), (PinnedAlg::EdDsa, 32));
    assert_eq!(format!("{hmac_key:?}"), "HmacSecret([REDACTED])");
    assert!(format!("{pub_key:?}").starts_with("Ed25519Public("));
    println!("key material redaction & zeroize-on-drop verified");
}
```

### تفكيك صياغة Rust في تثبيت المفتاح (`R: KeyResolver` و `KeyMaterial`)

- **منع خلط المفاتيح نوعيًا:** تمثيل المفاتيح كمصفوفة بايتات خام (`&[u8]`) هو الجذر البرمجي لهجمات الخلط (`RS256 -> HS256`)؛ بينما يجبرك التعداد (`Ed25519Public` مقابل `HmacSecret`) أو أنواع `Newtype` المستقلة على مطابقة الخوارزمية نوعيًا قبل لمس أي بدائية تشفير.
- **تصفير السرّ عند `Drop`:** لأن التعداد يحمل متغيرًا سريًا (`HmacSecret`)، يجب تنفيذ `Drop` لتصفير بايتات السرّ عند التحرير عبر `ptr::write_volatile` و`compiler_fence(Ordering::SeqCst)` (أو `#[derive(Zeroize, ZeroizeOnDrop)]` في الإنتاج) كي لا تبقى مادة المفتاح عالقة في `Heap`/`Stack` أو `Core Dumps`.
- **قيد السمة العام `<'a, R: KeyResolver>`:** يسمح بحقن مخزن `JWKS` حقيقي في الإنتاج أو مخزن ذاكرة حتمي في الاختبارات عبر **التخصيص الساكن (`Monomorphization`)** بلا تكلفة `dyn Trait` كما في `resolve_pinned_key` أدناه:

```rust
use std::collections::HashMap;
use std::sync::atomic::{compiler_fence, Ordering};
use std::{fmt, ptr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedAlg { EdDsa, Hs256 }

enum KeyKind { Ed25519Public([u8; 32]), HmacSecret([u8; 32]) }
impl Drop for KeyKind {
    fn drop(&mut self) {
        if let Self::HmacSecret(secret) = self {
            // SAFETY: `secret` مرجع صالح وحصري؛ write_volatile يمنع حذف التصفير كـ Dead Store.
            unsafe { ptr::write_volatile(secret, [0u8; 32]); }
            compiler_fence(Ordering::SeqCst);
        }
    }
}
impl fmt::Debug for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519Public(pk) => f.debug_tuple("Ed25519Public").field(pk).finish(),
            Self::HmacSecret(_) => f.write_str("HmacSecret([REDACTED])"),
        }
    }
}
impl KeyKind {
    fn expected_alg(&self) -> PinnedAlg {
        match self { Self::Ed25519Public(_) => PinnedAlg::EdDsa, Self::HmacSecret(_) => PinnedAlg::Hs256 }
    }
    fn len(&self) -> usize {
        match self { Self::Ed25519Public(b) | Self::HmacSecret(b) => b.len() }
    }
}

struct JwtHeaderView<'a> { alg: &'a str, kid: &'a str }
#[derive(Debug, PartialEq, Eq)]
enum KeyError { AlgorithmMismatch, UnknownKeyId, KeyAlgorithmConflict }
trait KeyResolver { fn resolve(&self, kid: &str) -> Option<&KeyKind>; }
struct JwksStore { keys: HashMap<String, KeyKind> }
impl KeyResolver for JwksStore {
    fn resolve(&self, kid: &str) -> Option<&KeyKind> { self.keys.get(kid) }
}
fn parse_pinned_alg(alg: &str) -> Option<PinnedAlg> {
    match alg { "EdDSA" => Some(PinnedAlg::EdDsa), "HS256" => Some(PinnedAlg::Hs256), _ => None }
}

fn resolve_pinned_key<'a, R: KeyResolver>(
    header: &JwtHeaderView<'_>, pinned_alg: PinnedAlg, resolver: &'a R,
) -> Result<&'a KeyKind, KeyError> {
    let parsed = parse_pinned_alg(header.alg).ok_or(KeyError::AlgorithmMismatch)?;
    if parsed != pinned_alg { return Err(KeyError::AlgorithmMismatch); }
    let key = resolver.resolve(header.kid).ok_or(KeyError::UnknownKeyId)?;
    if key.expected_alg() != pinned_alg { return Err(KeyError::KeyAlgorithmConflict); }
    Ok(key)
}

fn main() {
    let mut keys = HashMap::new();
    keys.insert("ed-2026-01".to_string(), KeyKind::Ed25519Public([0x11; 32]));
    keys.insert("hs-legacy".to_string(), KeyKind::HmacSecret([0x22; 32]));
    let store = JwksStore { keys };
    let key = resolve_pinned_key(&JwtHeaderView { alg: "EdDSA", kid: "ed-2026-01" }, PinnedAlg::EdDsa, &store).unwrap();
    assert_eq!((key.expected_alg(), key.len()), (PinnedAlg::EdDsa, 32));
    assert_eq!(format!("{:?}", store.resolve("hs-legacy").unwrap()), "HmacSecret([REDACTED])");
    assert_eq!(resolve_pinned_key(&JwtHeaderView { alg: "none", kid: "ed-2026-01" }, PinnedAlg::EdDsa, &store).unwrap_err(), KeyError::AlgorithmMismatch);
    assert_eq!(resolve_pinned_key(&JwtHeaderView { alg: "EdDSA", kid: "hs-legacy" }, PinnedAlg::EdDsa, &store).unwrap_err(), KeyError::KeyAlgorithmConflict);
    println!("key pinning resolver verified");
}
```

### الخطوة 2: التحقق الصفري النسخ من النوافذ الزمنية (`CapabilityLease` / `LeasePolicy`) ومطابقة بصمة 128-بت (`at_hash` / `nonce`) بزمن ثابت

**نقطة فحص ذهنية قبل الانتقال من المفتاح إلى النافذة الزمنية:**
- **لماذا نؤجّل فحص الحقول الزمنية إلى ما بعد التحقق التشفيري؟** قبول أو رفض مطالبات حمولة غير موقَّعة يفتح تسريبات جانبية ويستهلك موارد التحقق على حمولات مزوّرة.
- **كيف نطبّق ثوابت النافذة الزمنية وسقف العمر دون فيضان عددي؟** نوضّح المبدأ على **عقد تفويض خدمة `mTLS` (`CapabilityLease<'a>` و `LeasePolicy<'a>`)** بسقف انحراف ساعة `15` ثانية وسقف عمر `900` ثانية عبر `saturating_add` و`saturating_sub`، ثم تنقل القواعد نفسها بحدودها القياسية إلى مطالبات `JWT` في المختبر:

```rust
#![forbid(unsafe_code)]

const MAX_CLOCK_SKEW_SECS: u64 = 15;
const MAX_LEASE_TTL_SECS: u64 = 900;

#[derive(Clone, Copy)]
enum ServiceScope<'a> { Exact(&'a str), AllowList(&'a [&'a str]) }
impl ServiceScope<'_> {
    fn permits(&self, target: &str) -> bool {
        match self { Self::Exact(s) => *s == target, Self::AllowList(xs) => xs.contains(&target) }
    }
}

#[derive(Clone, Copy)]
struct CapabilityLease<'a> {
    principal: &'a str, authority: &'a str, scope: ServiceScope<'a>,
    granted_at: u64, activates_at: Option<u64>, expires_at: u64,
}
struct LeasePolicy<'a> {
    trusted_authority: &'a str, service_name: &'a str,
    current_epoch: u64, skew_budget_secs: u64, ttl_cap_secs: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum LeaseError {
    SkewBudgetExceeded, UntrustedAuthority, ScopeDenied,
    InvertedWindow, FutureGrant, LeaseExpired, LeaseInactive, TtlCapExceeded,
}

fn verify_capability_lease<'a>(
    lease: &CapabilityLease<'a>, policy: &LeasePolicy<'_>,
) -> Result<&'a str, LeaseError> {
    if policy.skew_budget_secs > MAX_CLOCK_SKEW_SECS { return Err(LeaseError::SkewBudgetExceeded); }
    if lease.authority != policy.trusted_authority { return Err(LeaseError::UntrustedAuthority); }
    if !lease.scope.permits(policy.service_name) { return Err(LeaseError::ScopeDenied); }
    if lease.activates_at.is_some_and(|s| s >= lease.expires_at) { return Err(LeaseError::InvertedWindow); }
    let future_cutoff = policy.current_epoch.saturating_add(policy.skew_budget_secs);
    if lease.granted_at >= lease.expires_at || lease.granted_at > future_cutoff { return Err(LeaseError::FutureGrant); }
    if policy.current_epoch >= lease.expires_at.saturating_add(policy.skew_budget_secs) { return Err(LeaseError::LeaseExpired); }
    if lease.activates_at.is_some_and(|s| future_cutoff < s) { return Err(LeaseError::LeaseInactive); }
    if lease.expires_at.saturating_sub(lease.granted_at) > policy.ttl_cap_secs
        || policy.current_epoch.saturating_sub(lease.granted_at) > policy.ttl_cap_secs
    {
        return Err(LeaseError::TtlCapExceeded);
    }
    Ok(lease.principal)
}

fn main() {
    let policy = LeasePolicy {
        trusted_authority: "spiffe://mesh.internal/ca", service_name: "ledger-rpc",
        current_epoch: 1_750_000_200, skew_budget_secs: 15, ttl_cap_secs: MAX_LEASE_TTL_SECS,
    };
    let valid = CapabilityLease {
        principal: "spiffe://mesh.internal/ns/pay/sa/worker", authority: "spiffe://mesh.internal/ca",
        scope: ServiceScope::Exact("ledger-rpc"), granted_at: 1_750_000_100,
        activates_at: Some(1_750_000_100), expires_at: 1_750_000_700,
    };
    assert_eq!(verify_capability_lease(&valid, &policy), Ok(valid.principal));
    assert_eq!(verify_capability_lease(&CapabilityLease { scope: ServiceScope::AllowList(&["metrics", "ledger-rpc"]), ..valid }, &policy), Ok(valid.principal));
    assert_eq!(verify_capability_lease(&valid, &LeasePolicy { skew_budget_secs: 16, ..policy }), Err(LeaseError::SkewBudgetExceeded));
    assert_eq!(verify_capability_lease(&CapabilityLease { authority: "spiffe://rogue/ca", ..valid }, &policy), Err(LeaseError::UntrustedAuthority));
    assert_eq!(verify_capability_lease(&CapabilityLease { scope: ServiceScope::Exact("admin-rpc"), ..valid }, &policy), Err(LeaseError::ScopeDenied));
    assert_eq!(verify_capability_lease(&CapabilityLease { expires_at: 1_750_000_185, ..valid }, &policy), Err(LeaseError::LeaseExpired));
    assert_eq!(verify_capability_lease(&CapabilityLease { activates_at: Some(1_750_000_216), ..valid }, &policy), Err(LeaseError::LeaseInactive));
    assert_eq!(verify_capability_lease(&CapabilityLease { expires_at: 1_750_000_150, activates_at: Some(1_750_000_160), ..valid }, &policy), Err(LeaseError::InvertedWindow));
    assert_eq!(verify_capability_lease(&CapabilityLease { granted_at: 1_750_000_216, ..valid }, &policy), Err(LeaseError::FutureGrant));
    assert_eq!(verify_capability_lease(&CapabilityLease { expires_at: 1_750_001_001, ..valid }, &policy), Err(LeaseError::TtlCapExceeded));
    println!("mTLS capability lease validation passed");
}
```

- **مدة الصلاحية الصريحة `CapabilityLease<'a>` و `Result<&'a str, LeaseError>`:** تربط `'a` شريحة الهوية `principal` المُرجَعة مباشرةً بذاكرة العقد الوارد دون أي تخصيص `String`؛ بينما تحمل `policy: &LeasePolicy<'_>` مدة صلاحية مجهولة مستقلة (`'_`) لأن النتيجة لا تستعير شيئًا من السياسة.
- **لماذا هذه الثوابت إلزامية أيضًا في `JWT`؟** فحص `exp` و`nbf` منفصلَين بهامش `DEFAULT_JWT_MAX_LEEWAY_SECS = 30` يفتح ثغرة `2 * leeway` تقبل نافذة معكوسة `[nbf, exp)`، وإهمال `iat < exp` و`iat <= now + leeway` يقبل رموزًا مستقبلية، وغياب `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600` يسمح برموز خالدة؛ لذا توحّدها `token_primitives::validate_jwt_temporal_claims` عبر المستويات 5 و6 و9.
- **`saturating_add` و `saturating_sub` و `subtle::Choice`:** يمنع الجمع والطرح المشبعان الفيضان عند `exp = u64::MAX`، بينما يغلّف `subtle::Choice` نتيجة المقارنة خلف حاجز تحسين يمنع LLVM من إدخال تفرّعات شرطية؛ يوضح النموذج أدناه تراكم فروق بصمة 16 بايت (`at_hash`/`nonce`) دون خروج مبكر:

```rust
// تراكم فروق ثابت الزمن لبصمة 16 بايت (مثل النصف الأيسر 128-بت لـ `at_hash`/nonce في OIDC):
// يعيد `0` فقط عند التطابق التام؛ في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
fn ct_nonce16_diff(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    expected
        .iter()
        .zip(actual.iter())
        .fold(0u8, |acc, (&x, &y)| acc | std::hint::black_box(x ^ y))
}

fn main() {
    assert_eq!(ct_nonce16_diff(&[0x5A; 16], &[0x5A; 16]), 0);
    assert_ne!(ct_nonce16_diff(&[0x5A; 16], &[0x5B; 16]), 0);
    println!("128-bit digest constant-time check passed");
}
```

- **نمط الحالة الوهمية (`Phantom Typestate`) في `UntrustedToken::<Public, V4>`:**
  - يظهر هذا التعبير بصيغة **Turbofish (`::<Purpose, Version>`)** في مثال `pasetors` أدناه؛ النوعان `Public` و `V4` هما **أنواع علامات بحجم صفر (`Zero-Sized Marker Types`)** تُحمَل داخليًا عبر `PhantomData<(Purpose, Version)>` بلا أي بايت إضافي في الذاكرة.
  - **النتيجة الهندسية:** يفصل المترجم وقت الترجمة بين `UntrustedToken` (رمز خام لم يُتحقق منه بعد) و `TrustedToken` (لا يُبنى إلا عبر `public::verify`)، ويمنع تمرير رمز `Local` أو `V2` إلى دالة تتوقع `Public` و `V4`!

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

**سلوك `serde_json` مع المفاتيح المكررة (`Duplicate JSON Keys`):**

- **الهياكل الصريحة مقابل الخرائط الديناميكية:** ترفض هياكل `#[derive(Deserialize)]` ذات الحقول الصريحة (`JwtHeader` و `JwtClaims` في `token-primitives`) المفاتيح المكررة افتراضيًا عبر `serde::de::Error::duplicate_field`؛ أما `serde_json::Value` والخرائط (`HashMap`/`BTreeMap`) و`#[serde(flatten)]` فتستبدلها بصمت وفق قاعدة **آخر مفتاح يغلب** (`Last-Wins` مثل `{"alg":"HS256","alg":"none"}`)، مما يفتح ثغرات **تباين المحلّلات** (`Parser Differentials`).
- **القاعدة العملية:** فكّ الترويسة والمطالبات دائمًا إلى هياكل `#[derive(Deserialize)]` بحقول صريحة، وطبّق `#[serde(deny_unknown_fields)]` على **ترويسات `JOSE` فقط** (`JwtHeader` في `token-primitives` كما في [الدرس 6.4](../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md)) دون `JwtClaims`/`Claims` لقبول امتدادات **RFC 7519**، وتجنّب `Value` و`#[serde(flatten)]` إلا مع `maps_duplicate_key_is_error` أو `Visitor` مخصّص.

### مصفوفة هجمات `JWT` الخمس القاتلة وثوابت التحقق (`RFC 8725` و `RFC 7515 §4.1.11`)

قبل تفكيك سياسة التحقق، يلخّص الجدول التالي الهجمات الخمس الأساسية التي تستغل الثقة في ترويسة `JOSE` غير الموثوقة، مع السبب الجذري والدفاع التشفيري الإلزامي:

| الهجوم | الآلية الاستغلالية في الترويسة | الدفاع التشفيري الإلزامي |
| --- | --- | --- |
| **`alg: none`** | تعديل الترويسة إلى `"alg":"none"` وحذف مقطع التوقيع لتمرير رمز غير موقَّع | حظر `none` مطلقًا وتثبيت خوارزمية واحدة متوقَّعة خارج الرمز |
| **خلط `RS256/EdDSA → HS256`** | تبديل `alg` إلى `HS256` والتوقيع بالمفتاح العام للخادم كسرّ `HMAC` مشترك | فصل أنواع المفاتيح (`Asymmetric` مقابل `HMAC`) ومنع خلطها في نقطة التحقق |
| **حقن `kid` واجتياز المسار** | تمرير `../../dev/null` أو حمولة SQL داخل `kid` لتوجيه الخادم إلى مفتاح خاضع للمهاجم | حصر `kid` في `[A-Za-z0-9._-]` بطول مضبوط والبحث حصريًا داخل خريطة ذاكرة موثوقة |
| **`jku` / `x5u` (`SSRF`)** | توجيه الخادم لجلب مفاتيح أو شهادات من خادم المهاجم أو عنوان داخلي | رفض `jku`/`x5u` افتراضيًا، أو تقييدها بـ `https://` وقائمة مضيفين ومنافذ مثبّتة |
| **تضمين `jwk` في الترويسة** | إرفاق مفتاح المهاجم العام مباشرةً داخل حقل `jwk` والتوقيع بمفتاحه الخاص المقابل | تجاهل وحظر `jwk` المضمَّن كليًا (`deny_unknown_fields`) والاعتماد على مخزن مفاتيح خارجي |

*(توحّد [`token-primitives`](../examples/token-primitives/src/jwt.rs) تطبيق هذه الثوابت عبر المستويات 5 و6 و9؛ ولقراءة تعمّقية اختيارية في سياق تدقيق الويب واستغلال الهوية راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).)*

#### أ. تثبيت الخوارزمية والمفتاح ورفض `null` الصريح و`crit`

- **تثبيت الخوارزمية والمفتاح بفشل مغلق (`AlgorithmPolicy`):**
  - **قائمة السماح قبل `JWKS`:** تجاهل `header.alg` في قرار اختيار الخوارزمية؛ عند التحقق عبر `JWKS` افرض **`AlgorithmPolicy::AllowList`** بقائمة الخوارزميات غير المتماثلة المدعومة (مثل `JwkAlgorithm::SUPPORTED_ALGORITHMS` في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) أو `Validation::new(Algorithm::EdDSA)`) **قبل** أي بحث في كاش `JWKS` أو إعادة جلب عن بُعد.
  - **رفض القيم الشاذة وربط `kid`:** يرفض `AllowList` القائمة الفارغة بفشل مغلق، وتُرفض القيمة `" none "` بعد إزالة الفراغات أولًا كـ `AlgNoneForbidden` وتُرفض قيم `alg` الفارغة أو الحاوية على مسافات أو محارف تحكّم كـ `DisallowedAlgorithm`، مع ربط كل `kid` بنوع مفتاحه ورفض `kid == "."` لمنع `alg: none` وخلط `RS256/EdDSA -> HS256` واجتياز المسار.
- **رفض `null` الصريح و`crit` بفشل مغلق:** افرض `#[serde(deny_unknown_fields)]`، وارفض القيمة الصريحة `null` في الحقول الاختيارية عبر محلّلات مخصّصة (`deserialize_non_null_string` لـ `typ`/`kid`/`jku`/`x5u`، و`deserialize_non_null_crit` لـ `crit: null` بجانب رفض `crit: []` وأي امتداد `crit` غير مدعوم وفق **RFC 7515 §4.1.11**، و`deserialize_non_null_u64` لحقل `JwtClaims.nbf` بحيث يُفكّ غياب `nbf` إلى `None` بينما يفشل `"nbf": null` الصريح بفشل مغلق).

#### ب. تثبيت `jku`/`x5u` وتطبيع `typ` والادعاءات الزمنية

- **تثبيت المضيف والمنفذ في روابط `jku`/`x5u` (`is_allowed_https_url`):** حصّر الروابط في `https://` فقط، وقارن قيود المضيف بالمنفذ `443` افتراضيًا (أو `host:port` صريحًا)، مع دعم عناوين **IPv6** المحصورة بأقواس مربعة قياسيًا وفق **RFC 3986** (`[2001:db8::1]` و`[2001:db8::1]:8443`) ورفض الأقواس المشوَّهة ومعرّفات النطاق (`Zone IDs`) والمنافذ ذات الأصفار البادئة مثل `:000443`.
- **تطبيع `typ` والساعة الضيّقة والاتساق الزمني وسقف العمر (`validate_jwt_temporal_claims`):**
  - **تطبيع `header.typ`:** أزل بادئة `application/` غير الحساسة لحالة الأحرف عندما لا يحوي النوع الفرعي `/` (فتتطابق `at+jwt` و`application/at+jwt` وتُرفض `text/at+jwt` و`application/a/b` وفق **RFC 7515 §4.1.9** و**RFC 9068**).
  - **الادعاءات الزمنية وسقف العمر:** ألزم `iss`/`aud`/`exp`/`nbf`/`iat` مع **`nbf < exp`** و **`iat < exp`** و **`iat <= now + leeway`** وهامش انحراف ضيّق **`leeway <= 30s`** (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) وسقف أقصى لعمر الرمز **`max_token_age_secs`** (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600` بحسابات `saturating_sub` على `exp - iat` و`now - iat` أو `exp - now` عند غياب `iat`) و`saturating_add` لمنع النوافذ المعكوسة أو الرموز المستقبلية أو طويلة الأمد.

```rust
// [خارجي: يتطلب jsonwebtoken (v10+ مع ميزة rust_crypto أو aws_lc_rs) و serde (ميزة derive)]
use std::time::{SystemTime, UNIX_EPOCH};
use jsonwebtoken::{decode, errors::ErrorKind, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

const MAX_SESSION_TTL_SECS: u64 = 3_600;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    aud: Audience,
    iat: u64,
    exp: u64,
    nbf: u64,
}

fn verify_eddsa_jwt(token: &str, ed25519_der_pub: &[u8]) -> Result<Claims, jsonwebtoken::errors::Error> {
    // تثبيت خوارزمية واحدة فقط (EdDSA): يرفض تلقائيًا alg: none و HS256 و RS256
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&["https://auth.example.internal"]);
    validation.set_audience(&["payments-api"]);
    validation.set_required_spec_claims(&["exp", "nbf", "iat", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = 30;

    let key = DecodingKey::from_ed_der(ed25519_der_pub);
    // تنبيه: يطلق jsonwebtoken v10+ خطأ panic وقت التشغيل إن لم تُفعَّل ميزة خلفية التشفير (rust_crypto أو aws_lc_rs)
    let data = decode::<Claims>(token, &key, &validation)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken))?
        .as_secs();
    if data.claims.nbf >= data.claims.exp
        || data.claims.iat >= data.claims.exp
        || data.claims.iat > now_unix.saturating_add(validation.leeway)
        || data.claims.exp.saturating_sub(data.claims.iat) > MAX_SESSION_TTL_SECS
        || now_unix.saturating_sub(data.claims.iat) > MAX_SESSION_TTL_SECS
    {
        return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
    }
    Ok(data.claims)
}
```

**تتمة التحقق الصارم لـ `EdDSA` و`verify_jws_hs256`:**

- **استخدام `verify_strict` في `Ed25519` (استكمالًا للدرس 9.2):** عند بناء `verify_eddsa_jwt` فوق `ed25519-dalek` مباشرة (أو عند تدقيق الواجهة الخلفية لـ `jsonwebtoken`)، استخدم **`VerifyingKey::verify_strict`** دائمًا لرفض نقاط الرتبة الصغيرة (`Small-Order Points`) والتوقيعات القابلة للتشكيل (`Malleability`).
- **نظافة المفاتيح والتشفير المصادَق:** طبّق حجب `Debug` والتصفير التلقائي (`ZeroizeOnDrop`) لأسرار التوقيع والتشفير كما في [`examples/level-09-crypto-pqc/src/aead.rs`](../examples/level-09-crypto-pqc/src/aead.rs) (`SecretKey` و`SecretBuffer`).
- **تشديد `sign_jws_hs256` و`verify_jws_hs256` في [`examples/level-09-crypto-pqc/src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs):**
  - **فحص `kid` ورفض `crit`:** يفرض `sign_jws_hs256` و`sign_jws_hs256_with_typ` التحقق عبر **`validate_safe_kid`** قبل التوقيع، ويرفض `verify_jws_hs256` و`verify_jws_hs256_with_typ` **أي** ترويسة تحتوي حقل **`crit`** بما في ذلك **`crit: []`** (RFC 7515 §4.1.11).
  - **تقييد `header.typ`:** يوفّر `verify_jws_hs256_with_typ` التحقق الاختياري من **`header.typ`** (مثل `"at+jwt"` وفق RFC 9068) لمنع خلط أنواع الرموز.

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
/// ملاحظة حدود القياس: هذا التنسيق للتوضيح فقط، بينما `PAE` القياسي يكتب عدد القطع ثم طول كل قطعة كـ `u64` Little-Endian مع فحص الفيضان العددي.
fn encode_kv_transcript(entries: &[(&[u8], &[u8])]) -> Option<Vec<u8>> {
    let mut total = 0usize;
    for &(key, val) in entries {
        u16::try_from(key.len()).ok()?;
        u16::try_from(val.len()).ok()?;
        total = total
            .checked_add(2)?
            .checked_add(key.len())?
            .checked_add(2)?
            .checked_add(val.len())?;
    }
    let mut wire = Vec::with_capacity(total);
    for &(key, val) in entries {
        let klen = u16::try_from(key.len()).ok()?;
        let vlen = u16::try_from(val.len()).ok()?;
        wire.extend_from_slice(&klen.to_be_bytes());
        wire.extend_from_slice(key);
        wire.extend_from_slice(&vlen.to_be_bytes());
        wire.extend_from_slice(val);
    }
    Some(wire)
}

fn main() {
    let left = encode_kv_transcript(&[(b"ab", b"c")]).expect("valid u16 framing");
    let right = encode_kv_transcript(&[(b"a", b"bc")]).expect("valid u16 framing");
    assert_eq!(left, [0x00, 0x02, b'a', b'b', 0x00, 0x01, b'c']);
    assert_eq!(right, [0x00, 0x01, b'a', 0x00, 0x02, b'b', b'c']);
    assert_ne!(left, right);
    assert_ne!(
        encode_kv_transcript(&[(b"v4.public.", b"admin")]),
        encode_kv_transcript(&[(b"v4.public.a", b"dmin")])
    );
    println!("Injective length-prefixed framing verified");
}
```

> **حدود القياس:** يبرهن `encode_kv_transcript` مبدأ التباين بأزواج `(key, value)` وبادئة `u16` (`Big-Endian`) للإيجاز؛ أما `PAE` القياسي (`token_primitives::pae_encode` في [`examples/token-primitives/src/lib.rs`](../examples/token-primitives/src/lib.rs)) فيرمّز عدد القطع وطول كل قطعة بـ `u64` (`Little-Endian`) مع فحص فيضان الطول قبل التخصيص.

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

### 3. مقارنة معمارية وتشفيرية: `JWT`/`JOSE` مقابل `PASETO v4`

| البُعد التشفيري والمعماري | `JWT` / `JOSE` (`RFC 7515–7519`, `RFC 8725`) | `PASETO v4` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية (`Algorithm Agility`)** | يعلن `alg` داخل ترويسة غير موثوقة؛ يفتح ثغرات `alg: none` وخلط `RS256 → HS256` ما لم تُثبِّت الخوارزمية خارجيًا | **مُلغاة تصميميًا:** الإصدار `v4` يثبّت البدائيات حتميًا (`XChaCha20` + `BLAKE2b-256` في `v4.local`، و`Ed25519` في `v4.public`) |
| **السرية مقابل التوقيع العام** | `JWS` مكشوف (Base64URL قابل للقراءة)؛ إخفاء المطالبات يتطلب `JWE` منفصلًا أكثر تعقيدًا | **`v4.local`** للتشفير المصادَق (`AEAD`) داخليًا، و **`v4.public`** للتوقيع غير المتماثل للخدمات الموزَّعة |
| **التأطير السلكي وربط السياق** | لصق بنقطة `.`؛ أي ربط بمستأجر أو مسار يتطلب كتابته داخل الحمولة المكشوفة | تأطير **`PAE`** المسبوق بالطول (`LE64`) + **`Implicit Assertion`** لربط السياق تشفيريًا دون إرساله على السلك |
| **سطح هجوم الترويسة (`Header`)** | معلمات خطرة مثل `jku`، `x5u`، `jwk`، `crit`، و`kid` تتطلب رفضًا وتدقيقًا صريحين | لا توجد ترويسة JSON متفاوَض عليها؛ `Footer` اختياري ويُصادَق ضمن `PAE` |
| **التوافق القياسي ومتى تختاره؟** | إلزامي للتكامل الخارجي مع **OIDC** ومزوّدي الهوية (`Federation` / `OAuth 2.0 IdPs`) | الخيار الأنظف والأكثر أمانًا للرموز الداخلية (`First-Party`) التي يصدرها نظامك ويتحقق منها |

*(قراءة تعمّقية اختيارية لدمج `JWT`/`PASETO` في مستخرجات `Axum` في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) ولمفاتيح API في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)).*

```rust
// [خارجي: يتطلب حزمة pasetors = "0.7" (الميزات الافتراضية)]
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::keys::{AsymmetricKeyPair, Generate};
use pasetors::public;
use pasetors::token::UntrustedToken;
use pasetors::version4::V4;
use pasetors::Public;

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
    let _trusted = public::verify(
        &kp.public,
        &untrusted,
        &rules,
        None,
        Some(b"tenant:acme".as_slice()),
    )?;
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
- **`state` مقابل `nonce`:** يربط `state` (عشوائي **`256-bit`** ومرتبط بجلسة المتصفح) استجابة التفويض ضد CSRF وLogin Mixing، بينما يُدمَج `nonce` داخل **OIDC `ID Token`** الموقَّع لمنع إعادة تشغيل (`Replay`) رموز هوية مسروقة.
- **قواعد الربط التشفيري في `OIDC` (`at_hash`، `c_hash`، `azp`، و`(iss, sub)`):**
  - **`at_hash` (OIDC Core §3.1.3.6 / §3.3.2.11):** عند استلام `access_token` بجانب `ID Token`، احسب تجزئة التوقيع المطابقة لـ `alg` (مثل `SHA-256` لـ `RS256`/`ES256` أو `SHA-512` لـ `EdDSA`/`RS512`) على `ASCII(access_token)`، ثم خذ **النصف الأيسر فقط** (128 بت لـ SHA-256 أو 256 بت لـ SHA-512) ورمّزه `Base64URL` بلا حشو وقارنه بـ `at_hash` **بزمن ثابت (`subtle::ConstantTimeEq`)** لمنع استبدال رمز الوصول.
  - **`c_hash` (OIDC Core §3.3.2.11):** تُطبَّق نفس معادلة النصف الأيسر للتجزئة على `authorization_code` في التدفقات الهجينة (`code id_token`) لمنع هجمات حقن أو استبدال رمز التفويض.
  - **`azp` (Authorized Party — OIDC Core §3.1.3.7) ومفتاح `(iss, sub)`:** إذا حوت مطالبة `aud` أكثر من جمهور واحد، **يجب** وجود `azp` ومطابقته حرفيًا لـ `client_id` الخاص بتطبيقك (مع رفض `"azp": null` الصريح) لمنع إساءة استخدام رمز صادر لعميل آخر؛ واربط الهوية في قاعدة البيانات بالزوج **`(iss, sub)` معًا** لا بـ `sub` وحده.

### 2. تدوير مفاتيح `JWKS` وحماية الكاش من التدافع (`Cache-Stampede Defense`)

تدوير المفاتيح في أنظمة الرموز الموزَّعة يتطلب **نافذة تداخل منظَّمة** من أربع مراحل لمنع رفض الرموز الصالحة أثناء التبديل:

1. **النشر المسبق (`Publish`):** أضف المفتاح الجديد (`kid = "ed-2026-02"`) إلى وثيقة `JWKS` (RFC 7517) دون البدء بالتوقيع به بعد.
2. **انتظار انتهاء الكاش (`Wait Cache TTL`):** انتظر مدة أطول من أقصى عمر تخزين مؤقت لـ `JWKS` لدى المستهلكين (مثل 10–15 دقيقة) قبل التوقيع بالمفتاح الجديد.
3. **التبديل (`Switch Signing`):** ابدأ بتوقيع الرموز الجديدة بـ `"ed-2026-02"` مع إبقاء `"ed-2026-01"` في `JWKS` للتحقق فقط.
4. **السحب (`Retire`):** احذف `"ed-2026-01"` من `JWKS` بعد انقضاء **أقصى عمر صلاحية للرمز (`max_token_ttl + leeway`)**، أو فورًا في حالة الاختراق الطارئ (`Emergency Revocation`).

- **ملخّص الدفاع ضد تدافع كاش `JWKS` (`Cache-Stampede Defense`):**
  - **تصفية قبل الكاش:** ارفض أي خوارزمية غير مسموحة (`alg: none` أو `HS256`) وأي `kid` غير آمن أو روابط `jku`/`x5u` قبل لمس الكاش حتى لا يحرق المهاجم نافذة التحديث.
  - **تحديث مقيّد بالتبريد:** انشر المفاتيح العامة كلقطات قراءة معزولة مع بوابة تبريد رتيبة (`Instant`) ترفض الوثائق الفارغة أو المكرّرة؛ وللمواصفة التشغيلية الكاملة (`tokio::sync::watch` و `Single-Flight` و `Cancel-Safety`) راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md).

### 3. الرموز المقيَّدة بالمرسل (`Sender-Constrained Tokens`: `DPoP` و `mTLS` و `at+jwt`)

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

اكتب دالة `frame_aad_envelope(version: u16, kid: &[u8], body: &[u8], ctx: &[u8]) -> Option<Vec<u8>>` تبني غلاف بيانات مصادَقة (`AAD`) مسبوقًا بالطول بصيغة **`BE16(version) || BE32(len(kid)) || kid || BE32(len(body)) || body || BE32(len(ctx)) || ctx`** مع حساب طول محمي من الفيضان (`checked_add`)، وتحقّق في `main` من أن:
1. البايتين الأولين يساويان `version.to_be_bytes()`.
2. تغيير تقسيم البايتات بين `kid` و`body` (`("ab", "c")` مقابل `("a", "bc")`) يُنتج مصفوفتين مختلفتين تمامًا.
3. تغيير `ctx` وحده يغيّر الناتج التشفيري رغم ثبات `kid` و`body`.

<details>
<summary>الحل المقترح</summary>

```rust
fn frame_aad_envelope(version: u16, kid: &[u8], body: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let fields = [kid, body, ctx];
    let total = fields
        .iter()
        .try_fold(2usize, |acc, f| acc.checked_add(4)?.checked_add(f.len()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&version.to_be_bytes());
    for field in fields {
        let len = u32::try_from(field.len()).ok()?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    Some(out)
}

fn main() {
    let m1 = frame_aad_envelope(4, b"ab", b"c", b"tenant:1").unwrap();
    let m2 = frame_aad_envelope(4, b"a", b"bc", b"tenant:1").unwrap();
    let m3 = frame_aad_envelope(4, b"ab", b"c", b"tenant:2").unwrap();

    assert_eq!(&m1[..2], &4u16.to_be_bytes());
    assert_ne!(m1, m2, "Length-prefixed AAD must prevent field boundary ambiguity");
    assert_ne!(m1, m3, "Context bytes must bind envelope to tenant");
    println!("frame_aad_envelope len = {}", m1.len());
}
```

</details>

---

- لا تثق أبدًا في `alg` أو `jku`/`x5u`/`jwk` داخل ترويسة `JWT`: ثبّت الخوارزمية في السياسة، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وافرض `iss`/`aud`/`exp`/`nbf` بحساب آمن ضد الفيضان.
- يزيل **`PASETO v4`** مرونة التفاوض الخوارزمي جذريًا (`v4.local` و`v4.public`) ويعتمد تأطير **`PAE` المسبوق بالطول (`LE64`)** و **`Implicit Assertion`** لمنع التباس الحدود وربط السياق الخفي.
- احمِ تبادل رموز `OAuth 2.0`/`OIDC` بـ **`PKCE S256`** مع مقارنة ثابتة الزمن لبصمة `SHA-256` ورفض `plain`، ونفّذ تدوير مفاتيح `JWKS` بنافذة تداخل (`Publish -> Wait TTL -> Switch -> Retire`).

**المصادر:** [IETF RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)، [RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)، [RFC 7517 (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)، [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)، [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 9449 (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 (OAuth mTLS)](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9068 (JWT Access Token Profile `at+jwt`)](https://datatracker.ietf.org/doc/html/rfc9068)، [مواصفة PASETO v4 (`PAE`/`v4.local`/`v4.public`)](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md)، [RFC 6749 (OAuth 2.0)](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | **السابق:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **التالي:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (PQC)](03-quantum-threats-and-post-quantum-crypto.md) | **الدليل:** [دليل المستوى](./README.md)
