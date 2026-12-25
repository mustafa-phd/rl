# 9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و `PKCE S256`)

أمان رموز المصادقة لا يتحقّق بمجرّد توقيع حزمة `JSON`؛ بل يرتكز على **الصيغة السلكية الصارمة وتثبيت الخوارزمية خارج الترويسة**، و**التأطير المسبوق بالطول (`PAE`)** للقضاء على غموض اللصق، و**المقارنة ثابتة الزمن** لبصمات **مفتاح إثبات لتبادل الشيفرة (`PKCE S256` — Proof Key for Code Exchange)** والتوقيعات، والتحقق الإلزامي من المطالبات الزمنية (`exp`/`nbf`/`iat`).

**خريطة الدرس:** ختم وفتح رمز `PASETO v4.local` في 14 سطرًا ← البنية السلكية لـ `JOSE` (`JWS`/`JWE`) ← تثبيت الخوارزمية بـ `jsonwebtoken` ← مثال عملي لـ `KeyMaterial` و `KeyResolver` ← `PASETO v4` وتأطير `PAE` ومقارنته بـ `JWT` ← `PKCE S256` وبصمات `OIDC` ← الرموز المقيَّدة بالمرسل (**إثبات الحيازة على مستوى التطبيق `DPoP`** و `mTLS` و `at+jwt`) ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: ختم رمز `PASETO v4.local` وفتحه ورفض التلاعب

قبل تشريح الصيغ السلكية، لنشاهد جولة كاملة لختم وفتح **رمز مصادقة مشفَّر ومصادَق (`PASETO v4.local`)** عبر حزمة مساحة العمل **`token_primitives`**. يحمل الرمز هوية المستخدم (`"user-42"`) وتذييلًا مصادَقًا (`"k1"`) ويرتبط بسياق مستأجر خفي (**`Implicit Assertion`** لا يُرسَل على السلك لكنه يدخل في المصادقة). لاحظ كيف يُستهلك الـ `nonce` أفينيًا بالنقل (`move`) وكيف يُرفَض الرمز فورًا عند تغيير السياق:

```rust
// [خارجي: يتطلب حزمة token-primitives في مساحة العمل]
use token_primitives as tp;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = tp::PasetoLocalKey::new([0x42u8; 32]); // في الإنتاج: OsRng
    let nonce = tp::PasetoLocalOutboundNonce::generate()?;
    let tok = tp::seal_paseto_v4_local(&key, nonce, b"user-42", b"k1", b"acme")?;
    let (pt, ftr) = tp::open_paseto_v4_local(&key, tok.as_str(), b"acme")?;
    let (sub, kid) = (str::from_utf8(pt.as_slice())?, str::from_utf8(&ftr)?);
    println!("sub={sub} kid={kid}");
    // sub=user-42 kid=k1
    let bad = tp::open_paseto_v4_local(&key, tok.as_str(), b"evil");
    println!("tampered_rejected={}", bad.is_err());
    // tampered_rejected=true
    Ok(())
}
```

**حدود الملكية والمختبر العملي المرافق:**
- **نطاق `9.2ب` (المرجع الأساسي للتشفير السلكي):** يمتلك **التشفير السلكي للرموز وتأطير `PAE`** (`JOSE`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`/`DPoP`/`mTLS`).
- **الدروس المكملة:** يمتلك [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) تدفقات الويب ودورة حياة الرموز (`OAuth2`/`OIDC`/تدوير `JWKS` في `Axum`) و[5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) مفاتيح `API`، بينما يمتلك [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) هجمات `ATO` ومصفوفة هجمات `JWT`/`OAuth`.
- **التنفيذ والمختبر:** استكشف التنفيذ الكامل في [`src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs) (المُعيد تصدير [`token-primitives`](../examples/token-primitives/))، وطبّق تمارين البداية في [`ex-09-constant-time/src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs).

---

## 1. البنية السلكية لـ `JOSE` (`JWT` / `JWS` / `JWE`)

ليست **`JWT`** (*JSON Web Token* — `RFC 7519`) خوارزمية تشفير، بل مجموعة مطالبات `JSON` تُغلَّف سلكيًا بإحدى صيغتَي **`JOSE`** المرمّزتين بـ `Base64URL` بلا حشو (`=`):

| الصيغة | المواصفة | البنية السلكية (`Compact Serialization`) | ما الذي توفّره؟ |
| --- | --- | --- | --- |
| **`JWS`** | `RFC 7515` | `BASE64URL(Header).BASE64URL(Payload).BASE64URL(Signature)` (3 أجزاء) | **السلامة والمصادقة فقط** — الحمولة مكشوفة لأي وسيط! |
| **`JWE`** | `RFC 7516` | `Header.Encrypted_Key.IV.Ciphertext.Auth_Tag` (5 أجزاء) | **السرية + المصادقة (`AEAD`)** — تُخفي المطالبات الحساسة |

> **حقيقة سلكية حاسمة:** يُحسَب توقيع `JWS` فوق بايتات `ASCII(BASE64URL(Header) || "." || BASE64URL(Payload))` **قبل** فك `JSON` لأن `JSON` غير قياسي (`Non-Canonical`) وقد تتغيّر المسافات أو ترتيب المفاتيح عند إعادة التسلسل.

في **`JWE`** (`RFC 7516`) تُفصَل خوارزمية إدارة المفتاح **`alg`** (كيف يُنقَل مفتاح المحتوى `CEK` مثل `RSA-OAEP-256` أو `ECDH-ES+A256KW`، وتجنّب `RSA1_5` لثغرة `Bleichenbacher`) عن خوارزمية التشفير **`enc`** (مثل `A256GCM`)، وتُمرَّر الترويسة المحمية كـ **`AAD`**. وعند الحاجة للسرية وعدم الإنكار معًا نطبّق **التوقيع ثم التشفير (`Sign-then-Encrypt`)** عبر `JWS` داخلي مغلَّف بـ `JWE` خارجي مع `"cty": "JWT"`.

---

## 2. تثبيت الخوارزمية والتحقق بـ `jsonwebtoken`

أخطر خطأ في التحقق من `JWT` هو الوثوق بحقل `alg` القادم داخل الترويسة غير الموثوقة. القاعدة الذرية الأولى: ثبّت خوارزمية واحدة متوقعة في الخادم وارفض `alg: none` فورًا:

```rust
fn verify_pinned_alg(header_alg: &str, expected: &str) -> bool {
    header_alg == expected && header_alg != "none"
}
assert!(verify_pinned_alg("EdDSA", "EdDSA") && !verify_pinned_alg("none", "EdDSA"));
```

في حزمة `jsonwebtoken` (`v10+`)، نثبّت `Algorithm::EdDSA` مع إلزام `exp`/`nbf`/`iat`/`iss`/`aud`/`sub` (حيث `#[serde(untagged)]` على `Audience` يقبل نصًا مفردًا أو مصفوفة وفق `RFC 7519 §4.1.3`) ونطبّق فحوصات الزمن المشبّعة:

```rust
// [خارجي: يتطلب jsonwebtoken (v10+ مع rust_crypto أو aws_lc_rs) و serde (derive)]
use std::time::{SystemTime, UNIX_EPOCH};
use jsonwebtoken::{decode, errors::ErrorKind, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
const MAX_SESSION_TTL_SECS: u64 = 3_600;
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) }
#[derive(Debug, Deserialize)]
struct Claims { sub: String, iss: String, aud: Audience, iat: u64, exp: u64, nbf: u64 }

fn verify_eddsa_jwt(
    token: &str, ed25519_der_pub: &[u8],
) -> Result<Claims, jsonwebtoken::errors::Error> {
    let mut val = Validation::new(Algorithm::EdDSA); // يرفض alg: none و HS256 و RS256
    val.set_issuer(&["https://auth.example.internal"]);
    val.set_audience(&["payments-api"]);
    val.set_required_spec_claims(&["exp", "nbf", "iat", "iss", "aud", "sub"]);
    val.validate_nbf = true;
    val.leeway = 30;
    let key = DecodingKey::from_ed_der(ed25519_der_pub);
    let data = decode::<Claims>(token, &key, &val)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken))?.as_secs();
    if data.claims.nbf >= data.claims.exp || data.claims.iat >= data.claims.exp
        || data.claims.iat > now.saturating_add(val.leeway)
        || data.claims.exp.saturating_sub(data.claims.iat) > MAX_SESSION_TTL_SECS
        || now.saturating_sub(data.claims.iat) > MAX_SESSION_TTL_SECS
    {
        return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
    }
    Ok(data.claims)
}
```

---

## مثال عملي: تغليف المفتاح (`KeyMaterial`) وحلّ `KeyResolver`

### الخطوة 1أ: تغليف مادة المفتاح (`KeyMaterial` مع التصفير وحجب `Debug`)

تمثيل المفاتيح كشرائح `&[u8]` خام هو جذر هجمات الخلط (`RS256 -> HS256`).
يعزل التعداد `KeyMaterial` كل مفتاح داخل نوعه التشفيري الصريح، فلا يلتبس مفتاح `Ed25519` العام بمفتاح `HMAC` السري.
كما يصفّر `HmacSecret` عند `Drop` عبر `ptr::write_volatile` + `compiler_fence` ويحجب بايتاته في `Debug`:

```rust
use std::{fmt, ptr};
use std::sync::atomic::{compiler_fence, Ordering};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedAlg { EdDsa, Hs256 }
enum KeyMaterial { Ed25519Public([u8; 32]), HmacSecret([u8; 32]) }
impl Drop for KeyMaterial {
    fn drop(&mut self) {
        if let Self::HmacSecret(secret) = self {
            // SAFETY: `secret` مرجع صالح وحصري؛ write_volatile يمنع حذف التصفير.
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
        match self {
            Self::Ed25519Public(_) => PinnedAlg::EdDsa,
            Self::HmacSecret(_) => PinnedAlg::Hs256,
        }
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

بعد عزل مادة المفتاح داخل `KeyMaterial`، يربط القيد العام `<'a, R: KeyResolver>` مرجع المفتاح بعمر المخزن `resolver: &'a R` لا بعمر الترويسة.
تفحص الدالة أولًا تطابق `header.alg` مع السياسة المثبّتة (`pinned_alg`) وترفض `none` فورًا.
ثم تبحث عن `kid` في المخزن الموثوق وترفض أي تعارض بين نوع المفتاح المخزَّن والخوارزمية المثبّتة قبل لمس أي توقيع:

```rust
use std::collections::HashMap;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedAlg { EdDsa, Hs256 }
#[derive(Debug, PartialEq, Eq)]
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
assert_eq!(resolve_pinned_key(&ok, PinnedAlg::EdDsa, &store).unwrap().byte_len, 32);
let none_h = JwtHeaderView { alg: "none", kid: "ed-2026-01" };
assert_eq!(resolve_pinned_key(&none_h, PinnedAlg::EdDsa, &store), Err(KeyError::AlgorithmMismatch));
let bad = JwtHeaderView { alg: "EdDSA", kid: "hs-legacy" };
assert_eq!(resolve_pinned_key(&bad, PinnedAlg::EdDsa, &store), Err(KeyError::KeyAlgorithmConflict));
println!("key pinning resolver verified");
// key pinning resolver verified
```

### خطأ قريب (Near-Miss): منع خلط مفاتيح `RS256 -> HS256` وقت الترجمة

تغليف المفاتيح بـ `Newtype` يجعل تمرير مفتاح `RSA` عام إلى مُحقِّق `HMAC` خطأ ترجمة مستحيل الوقوع:

```rust
// ❌ تمرير مفتاح RSA عام إلى مُحقِّق HMAC-SHA256 يفشل وقت الترجمة بفضل Newtype!
struct RsaPublicKey([u8; 32]);
struct HmacSecretKey([u8; 32]);
fn verify_hs256(_key: &HmacSecretKey, _msg: &[u8], _mac: &[u8; 32]) -> bool { true }
let rsa_pub = RsaPublicKey([0xAA; 32]);
// خطأ ترجمة E0308: expected &HmacSecretKey, found &RsaPublicKey
let _ok = verify_hs256(&rsa_pub, b"hdr.payload", &[0u8; 32]);
```

---

## 3. `PASETO v4` وتأطير `PAE` القياسي مقابل `JWT`

وُلد **`PASETO`** (*Platform-Agnostic Security Tokens*) لإلغاء **مرونة التفاوض الخوارزمي** من جذورها؛ إذ تحدّد البادئة الثابتة بدائية واحدة غير قابلة للتفاوض:
- **`v4.local` (تشفير متماثل مصادَق):** يولّد `nonce` بطول `32B` من `OsRng`، ويشتق عبر `BLAKE2b` المفتاحي مفتاح `XChaCha20` (`Ek`, `n2`) ومفتاح المصادقة `Ak`، ثم يشفّر ويحسب وسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
- **`v4.public` (توقيع `Ed25519`):** يحسب توقيع `Ed25519` (`64B`) فوق `PAE(["v4.public.", payload, footer, implicit_assertion])` مع دعم **`footer`** (مصادَق لحفظ `kid`) و **`implicit_assertion`** (سياق خفي لا يُرسَل على السلك).

### لماذا تأطير `PAE` (`Pre-Authentication Encoding`) إلزامي؟

اللصق المباشر (`H(a || b)`) مكسور لأن `"ab" || "c"` يطابق `"a" || "bc"`. يكتب **`PAE`** عدد القطع (`u64` Little-Endian) ثم طول كل قطعة متبوعًا ببايتاتها لجعل الدالة **متباينة (`Injective`)**:

```text
Naive Concatenation (AMBIGUOUS!):
  ["ab", "c"]  -->  "abc"  ==  "abc"  <--  ["a", "bc"]

PAE (Injective, LE64 length-prefixed):
  +--------------+--------------+-------+--------------+-------+
  | count = 2u64 | len(p0)=2u64 | "ab"  | len(p1)=1u64 |  "c"  |
  +--------------+--------------+-------+--------------+-------+
```

يبرهن المثال التالي مبدأ التباين بأزواج `(key, value)` وبادئة طول `u16` (بينما يرمّز `token_primitives::pae_encode` في [`examples/token-primitives/src/lib.rs`](../examples/token-primitives/src/lib.rs) عدد القطع وأطوالها بـ `u64` Little-Endian):

```rust
fn encode_kv_transcript(entries: &[(&[u8], &[u8])]) -> Option<Vec<u8>> {
    let mut total = 0usize;
    for &(key, val) in entries {
        u16::try_from(key.len()).ok()?;
        u16::try_from(val.len()).ok()?;
        total = total.checked_add(2)?.checked_add(key.len())?
            .checked_add(2)?.checked_add(val.len())?;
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
println!("Injective length-prefixed framing verified");
// Injective length-prefixed framing verified
```

### خطأ قريب: تصادم اللصق الساذج مقابل تأطير `PAE`

بدون بادئات الطول، يُنتج تقسيمان مختلفان للبادئة والحمولة السلسلة البايتية نفسها تمامًا، مما يفتح ثغرة تزوير فورية عند التشغيل:

```rust
// ❌ [runtime] اللصق الساذج بدون أطوال يسبّب تصادمًا فوريًا بين تقسيمين مختلفين!
fn naive_concat(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    out
}
let msg_a = naive_concat(&[b"v4.public.", b"admin"]);
let msg_b = naive_concat(&[b"v4.public.a", b"dmin"]);
assert_ne!(msg_a, msg_b, "تصادم اللصق الساذج: الناتج متطابق ({msg_a:?})!");
```

### مقارنة معمارية وتشفيرية: `JWT`/`JOSE` مقابل `PASETO v4`

| البُعد التشفيري والمعماري | `JWT` / `JOSE` (`RFC 7515–7519`, `RFC 8725`) | `PASETO v4` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية** | يعلن `alg` داخل ترويسة غير موثوقة؛ يفتح `alg: none` و `RS256 → HS256` ما لم تثبّتها خارجيًا | **مُلغاة تصميميًا:** `v4.local` (`XChaCha20` + `BLAKE2b-256`) و `v4.public` (`Ed25519`) |
| **السرية مقابل التوقيع العام** | `JWS` مكشوف؛ إخفاء المطالبات يتطلب `JWE` منفصلًا أكثر تعقيدًا | `v4.local` للتشفير المصادَق (`AEAD`) و `v4.public` للتوقيع العام |
| **التأطير وربط السياق** | لصق بنقطة `.`؛ أي ربط بمستأجر يتطلب وضعه داخل الحمولة المكشوفة | تأطير **`PAE`** (`LE64`) + **`Implicit Assertion`** لربط السياق دون إرساله على السلك |
| **سطح هجوم الترويسة** | معلمات خطرة (`jku`، `x5u`، `jwk`، `crit`، `kid`) تتطلب رفضًا وتدقيقًا صريحين | لا توجد ترويسة `JSON` متفاوَض عليها؛ `Footer` اختياري ويُصادَق ضمن `PAE` |
| **متى تختاره؟** | إلزامي للتكامل الخارجي مع `OIDC` ومزوّدي الهوية (`OAuth 2.0 IdPs`) | الخيار الأنظف والأكثر أمانًا للرموز الداخلية (`First-Party`) |

---

## 4. `PKCE S256` وبصمات `OIDC` (`at_hash` / `c_hash`)

لربط تبادل شيفرة التفويض (`authorization_code`) بالعميل الذي بدأه ومنع اعتراضها، نتحقّق من بصمات التجزئة بزمن ثابت:
- **`PKCE S256` (`RFC 7636`):** يحسب الخادم `BASE64URL-UNPADDED(SHA256(ASCII(code_verifier)))` داخل مخازن `Zeroizing` ويقارنها **بزمن ثابت (`subtle::ConstantTimeEq`)** مع **رفض `plain`** نهائيًا.
- **بصمات `OIDC` (`at_hash`/`c_hash`):** خذ النصف الأيسر (`128-bit` لـ `SHA-256` أو `256-bit` لـ `SHA-512`) بترميز `Base64URL` وقارنه بزمن ثابت؛ وعند تعدد الجمهور في `aud` تحقق من `azp == client_id`.
- **مرساة `JWKS`:** تصفّي بوابة ما قبل الكاش أي `alg` غير مسموح أو `kid` غير آمن قبل لمس مفاتيح `JWKS` العامة؛ للتدفق التشغيلي الكامل وتدوير `JWKS` راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md).

لمطابقة بصمة 16 بايتًا (مثل النصف الأيسر 128-بت لـ `at_hash`) دون خروج مبكر (وفي الإنتاج `subtle::ConstantTimeEq`):

```rust
fn ct_nonce16_diff(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    expected.iter().zip(actual.iter())
        .fold(0u8, |acc, (&x, &y)| acc | std::hint::black_box(x ^ y))
}
assert_eq!(ct_nonce16_diff(&[0x5A; 16], &[0x5A; 16]), 0);
assert_ne!(ct_nonce16_diff(&[0x5A; 16], &[0x5B; 16]), 0);
println!("128-bit digest constant-time check passed");
// 128-bit digest constant-time check passed
```

---

## 5. الرموز المقيَّدة بالمرسل (`DPoP` / `mTLS` / `at+jwt`)

لأن رمز `Bearer` المسروق يعمل من أي جهاز، تربطه المعايير الحديثة بمفتاح خاص لا يغادر العميل:

| المعيار | آلية ربط المرسل التشفيرية | ما الذي يتحقق منه الخادم؟ |
| --- | --- | --- |
| **إثبات الحيازة على مستوى التطبيق (`DPoP` — `RFC 9449`)** | ترويسة `DPoP: <JWT>` موقَّعة بمفتاح العميل العابر مع بصمته في **`cnf.jkt`** | مطابقة `cnf.jkt` و `htm` و `htu` و `ath` ومنع الإعادة بـ `iat`/`jti` |
| **`mTLS` (`RFC 8705`)** | ربط الرمز ببصمة شهادة `X.509` للعميل في **`cnf.x5t#S256`** | مقارنة بصمة شهادة النقل بـ `cnf.x5t#S256` بزمن ثابت (راجع [11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md)) |
| **ملف `at+jwt` (`RFC 9068`)** | ضبط `"typ": "at+jwt"` مع إلزام `iss`/`exp`/`aud`/`sub`/`client_id`/`iat`/`jti` | رفض أي `JWT` يحمل `typ` مختلفًا لمنع **خلط أنواع الرموز** |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي `JWS` لحماية البيانات الحساسة؟** لأن `JWS` يرمّز الحمولة بـ `Base64URL` فقط دون تشفير؛ للبيانات الحساسة استخدم `JWE` أو `PASETO v4.local`.
- **متى تتوقف الرموز عديمة الحالة؟** الرمز الموقَّع يظل صالحًا حتى `exp`؛ لذا قَصِّر عمر رمز الوصول إلى 5–15 دقيقة مع تدوير `Refresh Token` أو قائمة إلغاء `jti`.
- **حدود `PKCE`:** يحمي من اعتراض `authorization_code` لكنه لا يحلّ محل `TLS` ولا يمنع سرقة `access_token` عند وجود `XSS`.

## خطأ شائع

> **الخطأ:** قراءة `alg` من ترويسة `JWT` لتحديد خوارزمية التحقق، أو استخدام `==` لمقارنة `PKCE S256`/وسم `HMAC`، أو جلب مفاتيح من `jku` في الترويسة.
> **التصحيح:** ثبّت الخوارزمية على الخادم، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وقارن البصمات دائمًا بـ `subtle::ConstantTimeEq`.

## توقّع النتيجة

ما ناتج التحقق في البرنامج التالي، ولماذا نحتاج `saturating_add` مع `exp = u64::MAX`؟

```rust
fn is_expired(now: u64, exp: u64, leeway: u64) -> bool { now >= exp.saturating_add(leeway) }
let (a, b, c) = (
    is_expired(1_050, 1_000, 30),
    is_expired(1_030, 1_000, 30),
    is_expired(1_000, u64::MAX, 30),
);
println!("{a} {b} {c}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`true true false`**: عند `1050` و `1030` نبلغ حدّ `now >= exp + leeway` (`RFC 7519 §4.1.4`) فيُرفض الرمز؛ وعند `u64::MAX` يمنع `saturating_add(30)` فيضان الجمع (`panic!` أو الالتفاف إلى `29`).

</details>

## تحدي

اكتب دالة `frame_aad_envelope(version: u16, kid: &[u8], body: &[u8], ctx: &[u8]) -> Option<Vec<u8>>` تبني غلاف `AAD` مسبوقًا بالطول بصيغة `BE16(version) || BE32(len(kid)) || kid || BE32(len(body)) || body || BE32(len(ctx)) || ctx` مع `checked_add` (عبر `try_fold`)، وتحقّق من منع تصادم `("ab","c")` مع `("a","bc")` وربط `ctx`.

<details><summary>الحل المقترح</summary>

```rust
fn frame_aad_envelope(version: u16, kid: &[u8], body: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let fields = [kid, body, ctx];
    let total = fields.iter()
        .try_fold(2usize, |acc, f| acc.checked_add(4)?.checked_add(f.len()))?;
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
assert_ne!(m1, m2);
assert_ne!(m1, m3);
println!("frame_aad_envelope len = {}", m1.len());
// frame_aad_envelope len = 25
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

يجمع هذا الملحق داخليات `serde_json`، وفشل `crit` المغلق، وبوابات العقود الزمنية الخمس، وسقوف `PASETO` ضد هجمات حجب الخدمة (DoS) المطبَّقة في `token-primitives`.

### 1. داخليات `serde_json` مع المفاتيح المكررة و `crit` المغلق (`RFC 7515 §4.1.11`)

- **المفاتيح المكررة (`Duplicate JSON Keys`):** ترفض هياكل `#[derive(Deserialize)]` ذات الحقول الصريحة (`JwtHeader`/`JwtClaims`) التكرار تلقائيًا (`duplicate_field`)، بينما تقبل `serde_json::Value` والخرائط (`HashMap`/`BTreeMap`) و `#[serde(flatten)]` آخر مفتاح بصمت (`Last-Wins` مثل `{"alg":"HS256","alg":"none"}`) مسبّبةً `Parser Differentials`. طبّق `#[serde(deny_unknown_fields)]` على **ترويسات `JOSE` فقط** دون `JwtClaims` (لقبول امتدادات `RFC 7519`).
- **فشل `crit` المغلق وتطبيع `typ`:** ارفض القيم الصريحة `null` (`typ`/`kid`/`crit`/`nbf`)، وارفض `crit: []` أو أي امتداد `crit` غير مدعوم بفشل مغلق وفق **`RFC 7515 §4.1.11`**، وطبّع `header.typ` بإزالة بادئة `application/` وفق `RFC 9068`.

### 2. بوابات النطاق والنافذة الزمنية الخمس (`LeaseWindow<'a>`)

بعد التحقق التشفيري، تفرض البوابات الخمس في `verify_lease_window` (`LeaseWindow<'a>` بصفر تخصيص) سقف الانحراف (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) وسقف العمر (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`) بالحساب المشبَع لمنع ثغرة `2 * leeway` وفيضان `u64::MAX`:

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
let ok = LeaseWindow {
    principal: "spiffe://w", granted_at: 100, activates_at: Some(100), expires_at: 700,
};
assert_eq!(verify_lease_window(&ok, &pol), Ok(ok.principal));
assert_eq!(
    verify_lease_window(&LeaseWindow { expires_at: 185, ..ok }, &pol),
    Err(TimeError::LeaseExpired),
);
assert_eq!(
    verify_lease_window(&LeaseWindow { activates_at: Some(700), ..ok }, &pol),
    Err(TimeError::InvertedWindow),
);
println!("5-gate temporal lease validation passed");
// 5-gate temporal lease validation passed
```

### 3. سقوف `PASETO` ضد هجمات حجب الخدمة وبناء `token-primitives` بصفر تخصيص قبل المصادقة

- **سقوف الحجم قبل المصادقة (`open_paseto_v4_local`):** تفحص [`paseto.rs`](../examples/token-primitives/src/paseto.rs) سقفي **`DEFAULT_MAX_PASETO_BODY_BYTES`** (`64 KiB` لجسم الرمز المرمَّز بـ `Base64url`) و **`DEFAULT_MAX_PASETO_FOOTER_BYTES`** (`4 KiB` للتذييل المرمَّز) وطول `base64url_decoded_len_exact` بزمن `O(1)` (برفض `< 64B`).
- **فكّ الترميز والمصادقة على المكدس (`StackScratch`):** تفك الدالة داخل **`StackScratch`** بسعة **`51 KiB`** إجمالًا (`48 KiB` للجسم بعد فك الترميز + `3 KiB` للتذييل = `52,224` بايتًا) وتطابق `BLAKE2b-256` بـ `ct_eq` بصفر تخصيص كومة؛ ولا تخصّص `SecretBuffer` إلا بعد نجاح المصادقة.
- **أخطاء الرفض الصفرية التخصيص (`JwtError` و `InlineLabel`):** في [`jwt/mod.rs`](../examples/token-primitives/src/jwt/mod.rs) يحمل `JwtError` (من نوع `Copy`) تسميات الرفض داخل `InlineLabel` من `stack-buf-primitives` (مخزن مكدس بسعة 48 بايتًا وبتر `UTF-8` آمن دون `String`/`Vec`)، فلا يستنزف إغراق الترويسات المرفوضة الكومة (مُثبَت عبر `rl-alloc-counter::assert_zero_allocs`).
- **عزل المفاتيح وتحقّق المنحنى:** تفصل [`keys.rs`](../examples/token-primitives/src/keys.rs) `Hs256Key` عن `PasetoLocalKey` بسمة `HmacKey` المختومة، ويتحقّق `CanonicalEd25519Key` في [`ed25519.rs`](../examples/token-primitives/src/ed25519.rs) من `y < p` و `!is_weak()`، مع تغليف `sign_jws_compact` بـ `Zeroizing` و `SecretString`.
- **ترويسات وجمهور بلا نسخ زائد:** تستهلك `SafeJwtHeader::try_from_header` قيمة `JwtHeader` مملوكة (`TryFrom<JwtHeader>`) لنقل الحقول دون `.clone()`، وتُعيد `JwtAudience::as_display_string` قيمة `Cow<'_, str>` تستعير الجمهور المفرد بصفر تخصيص.

---

- لا تثق أبدًا في `alg` أو `jku`/`x5u`/`jwk` داخل ترويسة `JWT`: ثبّت الخوارزمية في السياسة، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وافرض المطالبات الزمنية بحساب مشبَع.
- يزيل **`PASETO v4`** مرونة الخوارزميات جذريًا ويعتمد تأطير **`PAE`** (`LE64`) و **`Implicit Assertion`** لمنع التباس الحدود وربط السياق الخفي.
- احمِ `OAuth 2.0`/`OIDC` بـ **`PKCE S256`** و `at_hash`/`c_hash` بزمن ثابت مع رفض `plain`، وقيّد الرموز الحساسة بالمرسل (`DPoP`/`mTLS`/`at+jwt`).

**المصادر:** [IETF RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)، [RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)، [RFC 7517 (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)، [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)، [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 9449 (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 (OAuth mTLS)](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9068 (JWT Access Token Profile `at+jwt`)](https://datatracker.ietf.org/doc/html/rfc9068)، [مواصفة PASETO v4 (`PAE`/`v4.local`/`v4.public`)](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md)، [RFC 6749 (OAuth 2.0)](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | **السابق:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **التالي:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (PQC)](03-quantum-threats-and-post-quantum-crypto.md) | **الدليل:** [دليل المستوى](./README.md)
