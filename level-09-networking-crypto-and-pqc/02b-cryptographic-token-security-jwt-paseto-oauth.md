# 9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و `PKCE S256`)

أمان رموز المصادقة لا يتحقّق بمجرّد توقيع حزمة `JSON`؛ بل يرتكز على **صيغة النقل الشبكية (`Wire Format`) الصارمة وتثبيت الخوارزمية خارج الترويسة**، و**التأطير المسبوق بالطول (`PAE` — Pre-Authentication Encoding)** للقضاء على غموض اللصق، مع **المقارنة ثابتة الزمن** لبصمات **مفتاح إثبات لتبادل الشيفرة (`PKCE S256` — Proof Key for Code Exchange)** والتحقق الإلزامي من المطالبات الزمنية (`exp`، `nbf`، و`iat`).

**خريطة الدرس:** تشغيل مثال `PASETO v4.local` (رموز أمنية مستقلة عن المنصة) ← صيغة النقل لـ **توقيع وتشفير كائنات JSON (`JOSE` — JSON Object Signing and Encryption)** وتثبيت الخوارزمية ← عزل المفاتيح وصدّ حقن `kid` ← تأطير `PAE` ومقارنة `PASETO` برموز الويب `JWT` ← `PKCE S256` وبصمات الهوية المفتوحة `OIDC` ← الرموز المقيَّدة بالمرسل عبر إثبات الحيازة (`DPoP`) والتوثيق المتبادل (`mTLS`) وملف `at+jwt` ← ملحق التحصين الإنتاجي.

## برنامجك الأول: ختم رمز `PASETO v4.local` وفتحه ورفض التلاعب

**المشكلة:** كيف تصدر رمز جلسة مشفَّرًا ومصادَقًا يربط هوية المستخدم بسياق مستأجر خفي ويرفض أي تعديل أو إعادة استخدام في سياق آخر؟

**التشبيه:** رمز **`PASETO v4.local`** (*Platform-Agnostic Security Tokens*) يشبه **تصريح دخول مشفَّر داخل ظرف مختوم** لا يُقرأ إلا بمفتاح الخادم، ويحمل تذييلًا مقروءًا (`footer`) لمعرّف المفتاح مع سياق سري متّفق عليه لا يُكتب على الظرف (**`Implicit Assertion`**)؛ ويتوقف التشبيه إذا احتاجت جهات خارجية للتحقق من الرمز دون المفتاح السري فهناك نستخدم التوقيع العام `v4.public`.

```rust
// [خارجي: يتطلب حزمة token-primitives في مساحة العمل]
use token_primitives::{
    PasetoLocalKey, PasetoLocalOutboundNonce, open_paseto_v4_local, seal_paseto_v4_local,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let local_key = PasetoLocalKey::new([0x42u8; 32]); // في الإنتاج: OsRng
    let outbound_nonce = PasetoLocalOutboundNonce::generate()?;
    let token = seal_paseto_v4_local(&local_key, outbound_nonce, b"user-42", b"k1", b"acme")?;
    let (plaintext, footer) = open_paseto_v4_local(&local_key, token.as_str(), b"acme")?;
    let subject = std::str::from_utf8(plaintext.as_slice())?;
    let key_id = std::str::from_utf8(&footer)?;
    assert_eq!(subject, "user-42");
    assert_eq!(key_id, "k1");
    println!("sub={subject} kid={key_id}");
    // sub=user-42 kid=k1
    let wrong_context = open_paseto_v4_local(&local_key, token.as_str(), b"evil");
    assert!(wrong_context.is_err());
    println!("wrong_context_rejected={}", wrong_context.is_err());
    // wrong_context_rejected=true
    Ok(())
}
```

**كيف يمنع هذا التصميم إعادة الاستخدام وتبديل السياق؟** يُستهلك `outbound_nonce` بالنقل (`move`) داخل `seal_paseto_v4_local` لمنع تكراره تحت المفتاح نفسه، ويُربط `b"acme"` كسياق خفي (`Implicit Assertion`) فينهار الفتح فورًا عند تمرير `b"evil"`.

**حدود الملكية والمختبر العملي المرافق:**
- **نطاق `9.2ب`:** يمتلك صيغة النقل الشبكية للرموز التشفيرية وتأطير `PAE` (رموز JSON الموقّعة `JWS` والمشفّرة `JWE` ضمن `JOSE`، و`PASETO v4`، و`PKCE S256`/`DPoP`/`mTLS`).
- **الدروس المكملة:** يمتلك [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) تدفقات الويب وتدوير **مجموعة مفاتيح ويب JSON (`JWKS` — JSON Web Key Set)** و[5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) مفاتيح `API`، ويمتلك [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) مصفوفة هجمات `JWT` وبروتوكول التفويض `OAuth`.
- **التنفيذ والمختبر:** استكشف التنفيذ الكامل في [`src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs) (المُعيد تصدير [`token-primitives`](../examples/token-primitives/))، وطبّق تمارين البداية في [`ex-09-constant-time/src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs).

## 1. صيغة النقل الشبكية لـ `JOSE` (`JWT` / `JWS` / `JWE`) وتثبيت الخوارزمية

**المشكلة:** يخلط كثيرون ضمن **`JOSE`** بين **رمز ويب JSON (`JWT` — JSON Web Token)** الموقَّع (`JWS`) والمشفَّر (`JWE`)، ويثقون بحقل `alg` غير الموثوق فتُفتح هجمات `alg: none` وخلط المفاتيح.

**التشبيه:** الثقة بحقل `alg` القادم من المهاجم تشبه **سؤال زائر مجهول عن نوع الفحص الأمني الذي يفضّل الخضوع له**: إن اختار «بلا فحص» (`none`) يدخل فورًا؛ القاعدة الصحيحة هي أن يثبّت الخادم الخوارزمية مسبقًا ويربط كل مفتاح بنوعه، ويتوقف التشبيه عند تدوير المفاتيح حيث نسمح فقط بقائمة بيضاء من مفاتيح الخوارزمية المثبّتة نفسها.

| الصيغة | المواصفة | صيغة النقل (`Compact Serialization`) | ما الذي توفّره؟ |
| --- | --- | --- | --- |
| **توقيع ويب JSON (`JWS`)** | `RFC 7515` | `BASE64URL(Header).BASE64URL(Payload).BASE64URL(Signature)` (3 أجزاء) | **السلامة والمصادقة فقط** — الحمولة مكشوفة لأي وسيط! |
| **تشفير ويب JSON (`JWE`)** | `RFC 7516` | `Header.Encrypted_Key.IV.Ciphertext.Auth_Tag` (5 أجزاء) | **السرية + المصادقة (`AEAD` — Authenticated Encryption with Associated Data)** — تُخفي المطالبات الحساسة |

> **قاعدة جوهرية في صيغة النقل:** يُحسَب توقيع `JWS` فوق بايتات `ASCII(BASE64URL(Header) || "." || BASE64URL(Payload))` **قبل** فك `JSON` لأن `JSON` غير قياسي (`Non-Canonical`). وفي `JWE` تُفصَل إدارة المفتاح `alg` عن التشفير `enc` (`A256GCM`) مع تمرير الترويسة كـ **بيانات مرتبطة إضافية مصادَقة (`AAD` — Additional Authenticated Data)**.

```rust
fn verify_pinned_alg(header_alg: &str, expected: &str) -> bool {
    header_alg == expected && header_alg != "none"
}
assert!(verify_pinned_alg("EdDSA", "EdDSA"));
assert!(!verify_pinned_alg("none", "EdDSA"));
assert!(!verify_pinned_alg("HS256", "EdDSA"));
println!("pinned algorithm guard verified");
// pinned algorithm guard verified
```

**لماذا لا نختار الخوارزمية من الترويسة أبدًا؟** تقارن الدالة `header_alg` بالخوارزمية المثبّتة على الخادم (`expected`) وترفض `"none"` صراحةً؛ ولصدّ خلط المفاتيح وقت الترجمة نغلّف كل نوع مفتاح في `Newtype` مستقل كما في الخطأ القريب أدناه:

### خطأ قريب (Near-Miss): منع خلط مفاتيح `RS256 -> HS256` وقت الترجمة

تغليف المفاتيح بـ `Newtype` يجعل تمرير مفتاح `RSA` عام إلى مُحقِّق التوقيع المتماثل `HMAC` خطأ ترجمة مستحيل الوقوع:

```rust
// ❌ تمرير مفتاح RSA عام إلى مُحقِّق HMAC-SHA256 يفشل وقت الترجمة بفضل Newtype!
struct RsaPublicKey([u8; 32]);
struct HmacSecretKey([u8; 32]);
fn verify_hs256(_key: &HmacSecretKey, _msg: &[u8], _mac: &[u8; 32]) -> bool {
    true
}
let rsa_pub = RsaPublicKey([0xAA; 32]);
// خطأ ترجمة E0308: expected &HmacSecretKey, found &RsaPublicKey
let _ok = verify_hs256(&rsa_pub, b"hdr.payload", &[0u8; 32]);
```

**لماذا يفشل وقت الترجمة؟** لأن `RsaPublicKey` و `HmacSecretKey` نوعان مستقلان رغم أن كلاهما يغلّف `[u8; 32]`؛ فيُصدر المترجم `E0308` ويمنع هجوم خلط الخوارزمية (`RS256 -> HS256`) قبل تشغيل الخادم.

## مثال عملي: عزل المفاتيح وحلّ `KeyResolver` المثبّت

**المشكلة:** حتى لو رفضت `alg: none`، ماذا لو أشار `kid` (معرّف المفتاح) في ترويسة `EdDSA` إلى مفتاح `HS256` قديم داخل مخزن المفاتيح؟

**التشبيه:** `KeyResolver` يشبه **أمين مخزن يطابق رقم الخانة (`kid`) مع نوع الأداة المطلوبة قبل تسليمها**: إذا طلبت مفتاحًا عامًا (`EdDSA`) فوجدت في الخانة مفتاحًا سريًا (`HS256`)، يرفض التسليم فورًا؛ ويتوقف التشبيه عند تجديد المخزن من الشبكة، حيث يتولى [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) بوابة تحديث `JWKS`.

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedAlg {
    EdDsa,
    Hs256,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyResolveError {
    AlgorithmMismatch,
    UnknownKeyId,
    KeyAlgorithmConflict,
}
pub fn resolve_key(
    header_alg: PinnedAlg, pinned_alg: PinnedAlg, key_alg: Option<PinnedAlg>,
) -> Result<(), KeyResolveError> {
    if header_alg != pinned_alg {
        return Err(KeyResolveError::AlgorithmMismatch);
    }
    let Some(resolved_alg) = key_alg else {
        return Err(KeyResolveError::UnknownKeyId);
    };
    if resolved_alg != pinned_alg {
        return Err(KeyResolveError::KeyAlgorithmConflict);
    }
    Ok(())
}
```

**لماذا نطابق نوع المفتاح مع السياسة قبل التحقق؟** تفحص الدالة تطابق `header_alg` مع `pinned_alg` أولًا، ثم تتحقّق من وجود `kid` ومطابقة `resolved_alg` للخوارزمية المثبّتة عبر تعداد `KeyResolveError` المهيكل قبل لمس أي توقيع لمنع خلط المفاتيح.

## 2. صدّ تزوير معرّف المفتاح (`kid`) وحقن المسارات بقائمة بيضاء صارمة

**المشكلة:** تمرير حقل `kid` غير الموثوق مباشرةً إلى مسار ملف أو استعلام يتيح للمهاجم حقن مسارات مثل `../dev/null` (**`Path Traversal`**) وقراءة ملف متوقَّع كمفتاح `HMAC`.

**التشبيه:** فحص القائمة البيضاء لـ `kid` يشبه **موظّف أرشيف لا يقبل إلا أرقام خزائن قياسية من حروف وأرقام إنجليزية (`1..=128` بايتًا)**: إذا سلّمته بطاقة مكتوب عليها `../vault` أو `.` أو مسافات أو محارف تحكّم، يرفضها فورًا قبل أن يخطو نحو الخزائن؛ ويتوقف التشبيه لأن القائمة البيضاء تفحص سلامة الصيغة فقط، بينما يضمن تثبيت `pinned_kid` أن المفتاح مصرح به للسياسة.

```rust
fn is_safe_kid(kid: &str) -> bool {
    let ok_len = (1..=128).contains(&kid.len());
    let no_dots = kid != "." && !kid.contains("..");
    let ok_chars = kid
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    ok_len && no_dots && ok_chars
}

assert!(is_safe_kid("Key-2026_01.v1"));
for bad in ["", ".", "..", "../x", "key/1", "key\\1", "a b", "k\0id"] {
    assert!(!is_safe_kid(bad));
}
println!("safe kid allowlist verified");
// safe kid allowlist verified
```

**كيف تغلق القائمة البيضاء ثغرات حقن `kid`؟** تقيّد الدالة الطول بـ `1..=128` وترفض `"."`/`".."` وتقصر الأحرف على `ASCII [A-Za-z0-9._-]` فترفض `/` و`\` و`\0` تلقائيًا. وفي التحقق المتكامل ([`ex-09-constant-time/src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs)) يُفحص `alg` ثم `pinned_kid` ثم `is_safe_kid` حتميًا.

## 3. `PASETO v4` وتأطير `PAE` القياسي مقابل `JWT`

**المشكلة:** اللصق المباشر لحقول الرسالة (`H(a || b)`) مكسور تشفيريًا لأن `"ab" || "c"` يطابق `"a" || "bc"`، مما يسمح للمهاجم بتزوير الحدود بين البادئة والحمولة والسياق.

**التشبيه:** تأطير **`PAE` (`Pre-Authentication Encoding`)** يشبه **كتابة عدد الفقرات وطول كل فقرة قبل نصها في محضر رسمي**: يصبح مستحيلًا نقل حرف واحد من نهاية فقرة إلى بداية التالية دون تغيير الأطوال الموقّعة؛ ويتوقف التشبيه إذا استُخدم طول غير موحّد الترتيب، لذا يثبّت معيار `PASETO v4` الطول بـ `u64 Little-Endian`.

```text
Naive Concatenation (AMBIGUOUS!):
  ["ab", "c"]  -->  "abc"  ==  "abc"  <--  ["a", "bc"]

PAE (Injective, LE64 length-prefixed):
  +--------------+--------------+-------+--------------+-------+
  | count = 2u64 | len(p0)=2u64 | "ab"  | len(p1)=1u64 |  "c"  |
  +--------------+--------------+-------+--------------+-------+
```

في **`PASETO`** (*Platform-Agnostic Security Tokens*) تُلغى مرونة التفاوض الخوارزمي جذريًا: `v4.local` للتشفير المتماثل (`XChaCha20` + `BLAKE2b-256` بمفتاحَي التشفير والمصادقة فوق `PAE`)، و `v4.public` لتوقيع Ed25519 فوق `PAE`.

يبرهن المثال التالي ترميز `encode_pae` القياسي بـ `u64` (`Little-Endian`) مع فحص الفيضان (`checked_mul`/`checked_add`)، مطابقًا للمخطط أعلاه ولتنفيذ `pae_encode` في الحزمة المرافقة [`examples/token-primitives/src/hmac.rs`](../examples/token-primitives/src/hmac.rs):

```rust
fn encode_pae(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let header_len = pieces.len().checked_mul(8)?.checked_add(8)?;
    let total = pieces.iter().try_fold(header_len, |acc, piece| acc.checked_add(piece.len()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    Some(out)
}
let Some(encoded_first) = encode_pae(&[b"ab", b"c"]) else { return };
assert_ne!(Some(encoded_first.as_slice()), encode_pae(&[b"a", b"bc"]).as_deref());
println!("injective LE64 PAE framing verified: len={}", encoded_first.len());
// injective LE64 PAE framing verified: len=27
```

**لماذا يقضي `PAE` على غموض اللصق؟** كتابة عدد القطع ثم تسبيق كل قطعة بطولها `u64` (`Little-Endian`) مع حماية `checked_mul`/`checked_add` تجعل `(&[b"ab", b"c"])` و`(&[b"a", b"bc"])` مختلفين تمامًا، بخلاف اللصق الساذج في الخطأ القريب أدناه:

```rust
// ❌ [runtime] اللصق الساذج بدون أطوال يسبّب تصادمًا فوريًا بين تقسيمين مختلفين!
fn naive_concat(pieces: &[&[u8]]) -> Vec<u8> {
    pieces.iter().flat_map(|piece| piece.iter().copied()).collect()
}
let msg_a = naive_concat(&[b"v4.public.", b"admin"]);
let msg_b = naive_concat(&[b"v4.public.a", b"dmin"]);
assert_ne!(msg_a, msg_b, "تصادم اللصق الساذج: الناتج متطابق ({msg_a:?})!");
```

**لماذا يفشل عند التشغيل؟** لأن اللصق المباشر يُنتج البايتات نفسها (`b"v4.public.admin"`) لتقسيمين مختلفين تمامًا، فيطلق `assert_ne!` خطأً ويثبت ضرورة التأطير المسبوق بالطول (`PAE` بترميز `LE64` أي `u64 Little-Endian`).

وعند الحاجة إلى تحقق عام غير متماثل عبر Ed25519 (`sign_paseto_v4_public` و`verify_paseto_v4_public` في [`paseto/public.rs`](../examples/token-primitives/src/paseto/public.rs))، تتحقّق صيغة النقل من بادئة `"v4.public."` وتفصل آخر 64 بايتًا كتوقيع قبل التحقق من `PAE([header, msg, footer, implicit])`:

```rust
fn split_paseto_v4_public<'a>(header: &str, body: &'a [u8]) -> Option<(&'a [u8], &'a [u8; 64])> {
    if header != "v4.public." || body.len() < 64 {
        return None;
    }
    let (msg, sig_bytes) = body.split_at(body.len() - 64);
    Some((msg, sig_bytes.try_into().ok()?))
}
let mut raw = b"user-42".to_vec();
raw.extend_from_slice(&[0xABu8; 64]);
let Some((msg, sig)) = split_paseto_v4_public("v4.public.", &raw) else { return };
assert_eq!(msg, b"user-42");
assert_eq!(sig.len(), 64);
assert!(split_paseto_v4_public("v4.local.", &raw).is_none());
println!("v4.public split ok: msg_len={} sig_len={}", msg.len(), sig.len());
// v4.public split ok: msg_len=7 sig_len=64
```

**لماذا نتحقّق من البادئة وفصل البايتات الأربعة والستين (`64` بايتًا) مبكرًا؟** يرفض الفحص أي بادئة غير `"v4.public."` أو جسم أقصر من `64` بايتًا قبل التحقق التشفيري، وتتحقّق `verify_paseto_v4_public` صارمًا (`verify_strict`) قبل إرجاع أي بايت من الحمولة.

### مقارنة معمارية وتشفيرية: `JWT`/`JOSE` مقابل `PASETO v4`

يُلخّص الجدول التالي الفروق الجوهرية بين `JWT`/`JOSE` و `PASETO v4` من حيث مرونة الخوارزمية والسرية وربط السياق لمساعدتك على اختيار الصيغة الأنسب لكل خدمة:

| البُعد التشفيري والمعماري | `JWT` / `JOSE` (`RFC 7515–7519`, `RFC 8725`) | `PASETO v4` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية** | يعلن `alg` داخل ترويسة غير موثوقة؛ يفتح `alg: none` و `RS256 → HS256` ما لم تثبّتها خارجيًا | **مُلغاة تصميميًا:** `v4.local` (`XChaCha20` + `BLAKE2b-256`) و `v4.public` (`Ed25519`) |
| **السرية مقابل التوقيع العام** | `JWS` مكشوف؛ إخفاء المطالبات يتطلب `JWE` منفصلًا أكثر تعقيدًا | `v4.local` للتشفير المصادَق (`AEAD`) و `v4.public` للتوقيع العام |
| **التأطير وربط السياق** | لصق بنقطة `.`؛ أي ربط بمستأجر يتطلب وضعه داخل الحمولة المكشوفة | تأطير **`PAE`** (`LE64`) + **`Implicit Assertion`** لربط السياق دون إرساله عبر الشبكة |
| **سطح هجوم الترويسة** | معلمات خطرة (`jku` رابط مجموعة المفاتيح، `x5u` رابط سلسلة الشهادات، `jwk` مفتاح مضمَّن، `crit` امتدادات حرجة، `kid`) تتطلب رفضًا وتدقيقًا صريحين | لا توجد ترويسة `JSON` متفاوَض عليها؛ `Footer` اختياري ويُصادَق ضمن `PAE` |
| **متى تختاره؟** | إلزامي للتكامل الخارجي مع **OpenID Connect (`OIDC`)** ومزوّدي الهوية (`IdPs` — Identity Providers) | الخيار الأنظف والأكثر أمانًا للرموز الداخلية (`First-Party`) |

## 4. حماية تبادل الشيفرة عبر `PKCE S256` وبصمات `OIDC`

**المشكلة:** شيفرة التفويض (`authorization_code`) يمكن اعتراضها واستبدالها برمز وصول من جهاز آخر ما لم يربط العميل الشيفرة ببصمة **`PKCE S256`** ويتحقّق الخادم من البصمات بزمن ثابت.

**التشبيه:** **`PKCE S256`** يشبه **إيصال أمانات مشفَّر**: يُسلّم العميل بصمة `SHA-256` لكلمة سرّ عابرة (`code_verifier`) عند بدء الطلب، ولا يُصرف له الرمز إلا إذا قدّم الكلمة الأصلية التي تطابق البصمة بزمن ثابت؛ ويتوقف التشبيه لأن `PKCE` يحمي تبادل الشيفرة فقط ولا يمنع سرقة `access_token` بعد صرفه عند وجود **حقن شيفرة عبر المواقع (`XSS` — Cross-Site Scripting)**.

```rust
// [خارجي: يتطلب sha2 و subtle و zeroize و token-primitives في مساحة العمل]
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use token_primitives::base64url_encode_into;
use zeroize::Zeroizing;

fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    let valid = (43..=128).contains(&verifier.len())
        && verifier.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(verifier.as_bytes()).into());
    let mut enc = Zeroizing::new([0u8; 43]);
    valid && base64url_encode_into(digest.as_slice(), &mut *enc)
        .is_ok_and(|got| bool::from(got.as_bytes().ct_eq(challenge.as_bytes())))
}
```

**لماذا نفرض قيود `RFC 7636 §4.1` والمقارنة ثابتة الزمن؟** تقبل `verify_pkce_s256` طول `43..=128` وأحرف `ASCII` غير محجوزة فقط وترفض `plain`، ثم تحسب `SHA-256` وBase64URL داخل `Zeroizing` وتقارن عبر `ConstantTimeEq`.

طابق التنفيذ المرجعي الكامل في [`examples/token-primitives/src/pkce.rs`](../examples/token-primitives/src/pkce.rs).

وبالمثل في `OIDC` (*OpenID Connect Core 1.0* §§3.1.3.6 و3.3.2.11)، يُشتق النصف الأيسر لبصمتَي **`at_hash`** و **`c_hash`** من تجزئة `alg` (`128-bit` لـ `*256`، و`192-bit` لـ `*384`، و`256-bit` لـ `*512`/`EdDSA`) ويُقارن بزمن ثابت عبر `ConstantTimeEq`.

## 5. الرموز المقيَّدة بالمرسل (`DPoP` و `mTLS`) وملف `at+jwt`

**المشكلة:** حتى بعد حماية تبادل الشيفرة بـ `PKCE`، يظل رمز `Bearer` المسروق قابلًا لإعادة الاستخدام من أي جهاز، كما يتيح قبول رموز غير محدّدة النوع خلط رمز هوية (`ID Token`) برمز وصول (`Access Token`).

**التشبيه:** تقييد الرمز بالمرسل يشبه **بطاقة صعود طائرة مربوطة بصورة جواز السفر ومختومة بوضوح «بطاقة صعود»**: يربط **إثبات الحيازة على مستوى التطبيق (`DPoP` — Demonstrating Proof-of-Possession، `RFC 9449`)** الرمز ببصمة مفتاح (`cnf.jkt`)، وتربطه **المصادقة المتبادلة بأمان طبقة النقل TLS (`mTLS` — Mutual TLS، `RFC 8705`)** ببصمة شهادة (`cnf.x5t#S256`)، بينما يمنع ملف **`at+jwt`** (`RFC 9068`) خلط أنواع الرموز.

ويتوقف التشبيه لأن التقييد يضيف تكلفة تحقق في كل طلب ولا يغني عن `TLS` أو حفظ المفتاح داخل بيئة آمنة (راجع [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md) لتفاصيل `mTLS` و[الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) لتدوير `JWKS`).

```rust
fn normalize_typ(raw: &str) -> &str {
    let Some((pfx, rest)) = raw.split_once('/') else { return raw };
    if pfx.eq_ignore_ascii_case("application") { rest } else { raw }
}
fn verify_sender_bound(typ: &str, cnf_jkt: &[u8], proof_jkt: &[u8]) -> bool {
    let valid_typ = normalize_typ(typ).eq_ignore_ascii_case("at+jwt");
    let same_len = cnf_jkt.len() == proof_jkt.len() && !cnf_jkt.is_empty();
    let mut diff = 0u8;
    for (&expected_byte, &actual_byte) in cnf_jkt.iter().zip(proof_jkt) {
        diff |= core::hint::black_box(expected_byte ^ actual_byte);
    }
    valid_typ && same_len && core::hint::black_box(diff) == 0
}
assert!(verify_sender_bound("APPLICATION/at+jwt", b"jkt-abc", b"jkt-abc"));
assert!(!verify_sender_bound("JWT", b"jkt-abc", b"jkt-abc"));
assert!(!verify_sender_bound("at+jwt", b"jkt-abc", b"jkt-xyz"));
println!("sender-constrained at+jwt check ok");
// sender-constrained at+jwt check ok
```

**لماذا نطبّع `typ` ونربط البصمة `cnf_jkt`؟** تزيل `normalize_typ` بادئة `application/` بلا حساسية لحالة أحرف `ASCII` وفق RFC 9068 §2.1 وترفض `"JWT"` العام لمنع تبديل `ID Token` بـ `Access Token`، ثم تطابق بصمة الإثبات `proof_jkt` مع `cnf_jkt`.

وتذكّر أن `core::hint::black_box` هنا توضيحي غير تشفيري فقط، وفي الإنتاج نعتمد `subtle::ConstantTimeEq`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي `JWS` لحماية البيانات الحساسة؟** لأن `JWS` يرمّز الحمولة بـ `Base64URL` فقط دون تشفير؛ للبيانات الحساسة استخدم `JWE` أو `PASETO v4.local`.
- **متى تتوقف الرموز عديمة الحالة؟** الرمز الموقَّع يظل صالحًا حتى `exp`؛ لذا قَصِّر عمر رمز الوصول إلى 5–15 دقيقة مع تدوير `Refresh Token` أو قائمة إلغاء عبر معرّف الرمز الفريد (**`jti`** — *JWT ID*).
- **حدود `PKCE`:** يحمي من اعتراض `authorization_code` لكنه لا يحلّ محل `TLS` ولا يمنع سرقة `access_token` عند وجود `XSS`.

## خطأ شائع

> **الخطأ:** قراءة `alg` من ترويسة `JWT` لتحديد خوارزمية التحقق، أو استخدام `==` لمقارنة `PKCE S256`/وسم `HMAC`، أو جلب مفاتيح من `jku` في الترويسة.
> **التصحيح:** ثبّت الخوارزمية على الخادم، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وقارن البصمات دائمًا بـ `subtle::ConstantTimeEq`.

## توقّع النتيجة

ما ناتج التحقق في البرنامج التالي، ولماذا نحتاج `saturating_add` مع `exp = u64::MAX`؟

```rust
fn is_expired(now: u64, exp: u64, leeway: u64) -> bool {
    now >= exp.saturating_add(leeway)
}
let past_leeway = is_expired(1_050, 1_000, 30);
let at_boundary = is_expired(1_030, 1_000, 30);
let max_expiry = is_expired(1_000, u64::MAX, 30);
println!("{past_leeway} {at_boundary} {max_expiry}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`true true false`**: عند `1050` و `1030` نبلغ حدّ `now >= exp + leeway` (`RFC 7519 §4.1.4`) فيُرفض الرمز؛ وعند `u64::MAX` يمنع `saturating_add(30)` فيضان الجمع (`panic!` أو الالتفاف إلى `29`).

</details>

## تحدي

اكتب دالة `frame_aad_envelope(ver: u16, kid: &[u8], body: &[u8]) -> Option<Vec<u8>>` تبني غلاف `AAD` مسبوقًا بالطول بصيغة `BE16(ver) || BE32(len(kid)) || kid || BE32(len(body)) || body` مع `checked_add`، وتحقّق من منع تصادم `("ab","c")` مع `("a","bc")`.

<details><summary>الحل المقترح</summary>

```rust
fn frame_aad_envelope(ver: u16, kid: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let total = 2usize.checked_add(4)?.checked_add(kid.len())?
        .checked_add(4)?.checked_add(body.len())?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&ver.to_be_bytes());
    for field in [kid, body] {
        out.extend_from_slice(&u32::try_from(field.len()).ok()?.to_be_bytes());
        out.extend_from_slice(field);
    }
    Some(out)
}
let Some(m1) = frame_aad_envelope(4, b"ab", b"c") else { return };
assert_ne!(Some(m1.as_slice()), frame_aad_envelope(4, b"a", b"bc").as_deref());
println!("frame_aad_envelope len={}", m1.len());
// frame_aad_envelope len=13
```

**كيف يحمي `frame_aad_envelope` حدود الحقول؟** يفحص الجمع المفحوص `checked_add` عدم فيضان الطول ثم يسبق كل حقل (`kid` و`body`) بطوله `BE32`، فتثبت `assert_ne!` اختلاف `("ab", "c")` عن `("a", "bc")` تمامًا.

</details>

## ملحق التحصين الإنتاجي: `jsonwebtoken`، `serde_json`، وبوابات الزمن الخمس (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يغطي التحقق الصارم بـ `jsonwebtoken`، وفصل الترويسة المثبّتة `SafeJwtHeader` عن إثبات `ValidatedJwtHeader` أحادي التحليل، وداخليات `serde_json` وبوابات الزمن الخمس.

### 1. التحقق الصارم بـ `jsonwebtoken` (`v10+`) مع `Audience` وفحوصات الزمن

نثبّت هنا `Algorithm::EdDSA` مع فحص `token_data.header` لرفض `jku`/`jwk`/`x5u` و**سلسلة شهادات `X.509` المضمّنة (`x5c` — *X.509 Certificate Chain*)**، وتطبيع `typ` إلى `at+jwt` (`RFC 9068`)، وفحص أمان `kid` وبوابات الزمن الحتمية مقابل الساعة المحقونة `now_unix`.

وتوحّد [`jwt/policy.rs`](../examples/token-primitives/src/jwt/policy.rs) فحص `crit` وسقف `MAX_VALIDATED_TYP_LEN` (`64`) وتثبيت `validate_pinned_kid` لـ HS256 وEdDSA عبر `validate_jwt_header_for_policy`، وتستدعيها [`jwt/eddsa.rs`](../examples/token-primitives/src/jwt/eddsa.rs) داخل `ValidatedJwtHeader::validate_eddsa`:

```rust
// [خارجي: يتطلب jsonwebtoken (v10+) و serde (derive)]
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, errors::{Error, ErrorKind}};
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Claims {
    pub sub: String,
    pub iat: u64,
    pub exp: u64,
    pub nbf: u64,
}
pub fn validate_eddsa_header(header: &Header) -> Result<(), Error> {
    if header.jku.is_some() || header.x5u.is_some() {
        return Err(Error::from(ErrorKind::InvalidToken));
    }
    if header.jwk.is_some() || header.x5c.is_some() {
        return Err(Error::from(ErrorKind::InvalidToken));
    }
    let typ_ok = header.typ.as_deref().map(|typ| {
        typ.split_once('/')
            .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("application"))
            .map_or(typ, |(_, subtype)| subtype)
    }).is_some_and(|typ| typ.eq_ignore_ascii_case("at+jwt"));
    let kid_ok = header.kid.as_deref().is_none_or(|kid| {
        (1..=128).contains(&kid.len()) && kid != "." && !kid.contains("..")
            && kid.bytes().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.'))
    });
    if !typ_ok || !kid_ok {
        return Err(Error::from(ErrorKind::InvalidToken));
    }
    Ok(())
}
pub fn verify_eddsa_jwt(token: &str, ed_der_key: &[u8], now_unix: u64) -> Result<Claims, Error> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.leeway = 15;
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.set_issuer(&["https://auth.example.internal"]);
    validation.set_audience(&["payments-api"]);
    validation.set_required_spec_claims(&["exp", "nbf", "iat", "iss", "aud", "sub"]);
    let token_data =
        jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_ed_der(ed_der_key), &validation)?;
    validate_eddsa_header(&token_data.header)?;
    let claims = token_data.claims;
    let leeway = validation.leeway;
    if now_unix >= claims.exp.saturating_add(leeway) {
        return Err(Error::from(ErrorKind::ExpiredSignature));
    }
    if claims.nbf > now_unix.saturating_add(leeway) {
        return Err(Error::from(ErrorKind::ImmatureSignature));
    }
    if claims.sub.trim().is_empty() || claims.iat > now_unix.saturating_add(leeway) {
        return Err(Error::from(ErrorKind::InvalidToken));
    }
    if claims.iat >= claims.exp
        || claims.nbf >= claims.exp
        || claims.exp.saturating_sub(claims.iat) > 900
    {
        return Err(Error::from(ErrorKind::InvalidToken));
    }
    Ok(claims)
}
```

**لماذا نُعطّل فحص ساعة النظام داخل `Validation` ونوحّد بوابات الزمن حول `now_unix`؟** لأن `jsonwebtoken::decode` يفحص `exp` و`nbf` بساعة النظام الحية إن بقيا مفعَّلين، فنعطّل `validate_exp` و`validate_nbf` مع إبقائهما في `required_spec_claims` لتقيّم `verify_eddsa_jwt` جميع حدود `exp` و`nbf` و`iat` وهامش `15` ثانية وسقف `900` ثانية مقابل `now_unix`.

أما رفض ترويسات `crit` غير المدعومة وتقييد طول `typ` بـ `MAX_VALIDATED_TYP_LEN` (`64` بايتًا) وتثبيت معرّف المفتاح عبر `validate_pinned_kid` فيُفرض بفشل مغلق في مسارَي HS256 وEdDSA عبر `validate_jwt_header_for_policy` داخل [`jwt/policy.rs`](../examples/token-primitives/src/jwt/policy.rs).

### 2. الترويسة الآمنة `SafeJwtHeader::eddsa()` والسياسة الموحّدة في `jwt/policy.rs`

ينشئ **`SafeJwtHeader::eddsa()`** في [`jwt/header.rs`](../examples/token-primitives/src/jwt/header.rs) ترويسةً مثبّتة وتُضبط `kid` عبر `.with_kid(...)`، بينما يمرّ `verify_jwt_hs256` و`ValidatedJwtHeader::validate_eddsa` عبر **`validate_jwt_header_for_policy`** في [`jwt/policy.rs`](../examples/token-primitives/src/jwt/policy.rs):

```rust
struct SafeJwtHeader {
    alg: &'static str,
    kid: Option<&'static str>,
}
impl SafeJwtHeader {
    const fn eddsa() -> Self {
        Self { alg: "EdDSA", kid: None }
    }
    fn with_kid(mut self, kid: &'static str) -> Option<Self> {
        if !(1..=128).contains(&kid.len()) || kid == "." || kid.contains("..") {
            return None;
        }
        let ok_chars = kid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if !ok_chars {
            return None;
        }
        self.kid = Some(kid);
        Some(self)
    }
}
struct HeaderPolicy<'a> {
    expected_b64: &'a str,
    pinned_kid: Option<&'a str>,
}
struct ValidatedJwtHeader<'a> {
    header_b64: &'a str,
    kid: Option<&'a str>,
}
impl<'a> ValidatedJwtHeader<'a> {
    fn validate_eddsa(header_b64: &'a str, policy: &HeaderPolicy<'a>) -> Option<Self> {
        (header_b64 == policy.expected_b64)
            .then_some(Self { header_b64, kid: policy.pinned_kid })
    }
}
let Some(hdr) = SafeJwtHeader::eddsa().with_kid("ed-2026") else { return };
assert_eq!(hdr.alg, "EdDSA");
assert!(SafeJwtHeader::eddsa().with_kid("../evil").is_none());
let pol = HeaderPolicy { expected_b64: "hdr.eddsa", pinned_kid: hdr.kid };
assert!(ValidatedJwtHeader::validate_eddsa("hdr.hs256", &pol).is_none());
let Some(proof) = ValidatedJwtHeader::validate_eddsa("hdr.eddsa", &pol) else { return };
assert_eq!(proof.header_b64, "hdr.eddsa");
assert_eq!(proof.kid, Some("ed-2026"));
```

**لماذا نفصل `SafeJwtHeader::eddsa()` عن إثبات `ValidatedJwtHeader` والسياسة الموحّدة؟** يثبّت المنشئ الخوارزمية وقت البناء بصفر وسائط، وتوحّد `validate_jwt_header_for_policy` قواعد `HS256` و`EdDSA` (`MAX_VALIDATED_TYP_LEN` و`validate_pinned_kid`)، بينما تربط `validate_eddsa` نص الترويسة (`header_b64`) ومعرّف المفتاح المثبّت (`kid`) في إثبات وحيد يمنع إعادة تحليل `JSON`.

### 3. داخليات `serde_json`، فشل `crit` المغلق، وبوابات الزمن الخمس (`LeaseWindow<'a>`)

- **المفاتيح المكررة (`Duplicate JSON Keys`):** ترفض هياكل `#[derive(Deserialize)]` التكرار تلقائيًا، بينما تقبل `serde_json::Value` والخرائط و`#[serde(flatten)]` آخر مفتاح بصمت؛ طبّق `#[serde(deny_unknown_fields)]` على ترويسات `JOSE` فقط دون `JwtClaims`.
- **فشل `crit` المغلق وتطبيع `typ`:** ارفض `null` الصريحة و`crit: []` وأي امتداد غير مدعوم بفشل مغلق (`RFC 7515 §4.1.11`)، وطبّع `header.typ` بإزالة `application/` (`RFC 9068`).
- **سقوف `PASETO` والمخزن الهجين (*PasetoScratchBuf*):** تفحص [`paseto/mod.rs`](../examples/token-primitives/src/paseto/mod.rs) (مع [`local.rs`](../examples/token-primitives/src/paseto/local.rs) و[`public.rs`](../examples/token-primitives/src/paseto/public.rs)) سقفي `DEFAULT_MAX_PASETO_BODY_BYTES` (`64 KiB`) و`DEFAULT_MAX_PASETO_FOOTER_BYTES` (`4 KiB`) عبر مسار مكدس (`StackScratch`) وتراجع محدود إلى `Zeroizing<Vec<u8>>`.
- **عزل المفاتيح والترميز:** يحمل `JwtError` تسميات `InlineLabel` في [`jwt/mod.rs`](../examples/token-primitives/src/jwt/mod.rs)، وتعزل [`keys.rs`](../examples/token-primitives/src/keys.rs) `Hs256Key` عن `PasetoLocalKey`، ويتحقّق `CanonicalEd25519Key` في [`ed25519.rs`](../examples/token-primitives/src/ed25519.rs) من `y < p` و`!is_weak()`، مع [`error.rs`](../examples/token-primitives/src/error.rs) و[`encoding.rs`](../examples/token-primitives/src/encoding.rs).
- **التحقق والسياسة الموحّدة (`jwt/`):** تفصل [`jwt/header.rs`](../examples/token-primitives/src/jwt/header.rs) و[`jwt/policy.rs`](../examples/token-primitives/src/jwt/policy.rs) (`MAX_VALIDATED_TYP_LEN` و`validate_pinned_kid` و`validate_jwt_header_for_policy`) و[`jwt/verify.rs`](../examples/token-primitives/src/jwt/verify.rs) و[`jwt/claims.rs`](../examples/token-primitives/src/jwt/claims.rs) و[`jwt/claims_ref.rs`](../examples/token-primitives/src/jwt/claims_ref.rs) الترويسة والسياسة والمطالبات.

نجمع تمثيل نافذة العقد الزمني `LeaseWindow<'a>` (بدالة `is_inverted`) مع دالة `validate_lease` لفحص البوابات الخمس الكاملة بحساب مشبَع بصفر تخصيص:

```rust,lib
pub struct LeaseWindow<'a> {
    pub principal: &'a str,
    pub iat: u64,
    pub nbf: Option<u64>,
    pub exp: u64,
}
impl LeaseWindow<'_> {
    pub fn is_inverted(&self) -> bool {
        self.iat >= self.exp || self.nbf.is_some_and(|not_before| not_before >= self.exp)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseErr {
    Inverted,
    Future,
    Expired,
    Inactive,
    TtlCap,
}
const CLOCK_SKEW_SECS: u64 = 15;
const MAX_LEASE_TTL_SECS: u64 = 900;
pub fn validate_lease(lease: &LeaseWindow<'_>, now_epoch: u64) -> Result<(), LeaseErr> {
    if lease.is_inverted() {
        return Err(LeaseErr::Inverted);
    }
    if lease.iat > now_epoch.saturating_add(CLOCK_SKEW_SECS) {
        return Err(LeaseErr::Future);
    }
    if now_epoch >= lease.exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(LeaseErr::Expired);
    }
    if lease.nbf.is_some_and(|not_before| now_epoch.saturating_add(CLOCK_SKEW_SECS) < not_before) {
        return Err(LeaseErr::Inactive);
    }
    if lease.exp.saturating_sub(lease.iat) > MAX_LEASE_TTL_SECS
        || now_epoch.saturating_sub(lease.iat) > MAX_LEASE_TTL_SECS.saturating_add(CLOCK_SKEW_SECS)
    {
        return Err(LeaseErr::TtlCap);
    }
    Ok(())
}
```

**لماذا تستدعي `validate_lease` دالة `lease.is_inverted()` وتفحص البوابات الخمس بحساب مشبَع؟** يوحّد تفويض `lease.is_inverted()` كشف النوافذ المقلوبة (`iat >= exp` أو `nbf >= exp`) في مصدر حقيقة واحد، ثم تتحقّق البوابات الأربع التالية (`Future`، `Expired`، `Inactive`، `TtlCap`) عبر `saturating_add` و`saturating_sub` لمنع التفاف `u64` بصفر تخصيص.

---

- لا تثق أبدًا في `alg` أو `jku`/`x5u`/`jwk` داخل ترويسة `JWT`: ثبّت الخوارزمية في السياسة، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وافرض المطالبات الزمنية بحساب مشبَع.
- يزيل **`PASETO v4`** مرونة الخوارزميات جذريًا ويعتمد تأطير **`PAE`** (`LE64`) و **`Implicit Assertion`** لمنع التباس الحدود وربط السياق الخفي.
- احمِ `OAuth 2.0`/`OIDC` بـ **`PKCE S256`** و `at_hash`/`c_hash` بزمن ثابت مع رفض `plain`، وقيّد الرموز الحساسة بالمرسل (`DPoP`/`mTLS`/`at+jwt`).

**المصادر:** [IETF RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)، [RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)، [RFC 7517 (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)، [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)، [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 9449 (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 (OAuth mTLS)](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9068 (JWT Access Token Profile `at+jwt`)](https://datatracker.ietf.org/doc/html/rfc9068)، [مواصفة PASETO v4 (`PAE`/`v4.local`/`v4.public`)](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md)، [RFC 6749 (OAuth 2.0)](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | **السابق:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **التالي:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (PQC)](03-quantum-threats-and-post-quantum-crypto.md) | **الدليل:** [دليل المستوى](./README.md)
