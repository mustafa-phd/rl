# 9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و `PKCE S256`)

أمان رموز المصادقة لا يتحقّق بمجرّد توقيع حزمة `JSON`؛ بل يرتكز على **صيغة النقل الشبكية (`Wire Format`) الصارمة وتثبيت الخوارزمية خارج الترويسة**، و**التأطير المسبوق بالطول (`PAE` — Pre-Authentication Encoding)** للقضاء على غموض اللصق.

كما يعتمد على **المقارنة ثابتة الزمن** لبصمات **مفتاح إثبات لتبادل الشيفرة (`PKCE S256` — Proof Key for Code Exchange)** والتوقيعات، والتحقق الإلزامي من المطالبات الزمنية (`exp` للانتهاء، `nbf` لبداية الصلاحية، و `iat` لوقت الإصدار).

**خريطة الدرس:** تشغيل مثال `PASETO v4.local` (رموز أمنية مستقلة عن المنصة) ← صيغة النقل لـ `JOSE` وتثبيت الخوارزمية ← عزل المفاتيح وصدّ حقن `kid` ← تأطير `PAE` ومقارنة `PASETO` برموز الويب `JWT` ← `PKCE S256` وبصمات `OIDC` ← الرموز المقيَّدة بالمرسل عبر إثبات الحيازة (`DPoP`) والتوثيق المتبادل (`mTLS`) وملف `at+jwt` ← ملحق التحصين الإنتاجي.

## برنامجك الأول: ختم رمز `PASETO v4.local` وفتحه ورفض التلاعب

**المشكلة:** كيف تصدر رمز جلسة مشفَّرًا ومصادَقًا يربط هوية المستخدم بسياق مستأجر خفي ويرفض أي تعديل أو إعادة استخدام في سياق آخر؟

**التشبيه:** رمز **`PASETO v4.local`** (*Platform-Agnostic Security Tokens*) يشبه **تصريح دخول مشفَّر داخل ظرف مختوم** لا يُقرأ إلا بمفتاح الخادم، ويحمل تذييلًا مقروءًا (`footer`) لمعرّف المفتاح مع سياق سري متّفق عليه لا يُكتب على الظرف (**`Implicit Assertion`**).

ويتوقف التشبيه إذا احتاجت جهات خارجية للتحقق من الرمز دون امتلاك المفتاح السري، فهناك نستخدم التوقيع العام `v4.public`.

```rust
// [خارجي: يتطلب حزمة token-primitives في مساحة العمل]
use token_primitives as tp;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = tp::PasetoLocalKey::new([0x42u8; 32]); // في الإنتاج: OsRng
    let nonce = tp::PasetoLocalOutboundNonce::generate()?;
    let tok = tp::seal_paseto_v4_local(&key, nonce, b"user-42", b"k1", b"acme")?;
    let (pt, ftr) = tp::open_paseto_v4_local(&key, tok.as_str(), b"acme")?;
    println!("sub={} kid={}", str::from_utf8(pt.as_slice())?, str::from_utf8(&ftr)?);
    // sub=user-42 kid=k1
    let bad = tp::open_paseto_v4_local(&key, tok.as_str(), b"evil").is_err();
    println!("tampered_rejected={bad}");
    // tampered_rejected=true
    Ok(())
}
```

**شرح خطوةً بخطوة:**
1. يُستهلك `nonce` كقيمة أحادية الاستخدام بالنقل (`move`) داخل `seal_paseto_v4_local` لمنع إعادة استخدامه تحت المفتاح نفسه.
2. يُربَط المستأجر `b"acme"` كسياق خفي (`Implicit Assertion`) لا يُرسَل عبر الشبكة لكنه يدخل في حساب وسم المصادقة.
3. فور محاولة الفتح بسياق مختلف (`b"evil"`)، يُرفَض الرمز فورًا وتُطبع `tampered_rejected=true`.

**حدود الملكية والمختبر العملي المرافق:**
- **نطاق `9.2ب`:** يمتلك صيغة النقل الشبكية للرموز التشفيرية وتأطير `PAE` (رموز JSON الموقّعة `JWS` والمشفّرة `JWE` ضمن `JOSE`، و`PASETO v4`، و`PKCE S256`/`DPoP`/`mTLS`).
- **الدروس المكملة:** يمتلك [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) تدفقات الويب وتدوير **مجموعة مفاتيح ويب JSON (`JWKS` — JSON Web Key Set)** و[5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) مفاتيح `API`، ويمتلك [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) مصفوفة هجمات `JWT` وبروتوكول التفويض `OAuth`.
- **التنفيذ والمختبر:** استكشف التنفيذ الكامل في [`src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs) (المُعيد تصدير [`token-primitives`](../examples/token-primitives/))، وطبّق تمارين البداية في [`ex-09-constant-time/src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs).

---

## 1. صيغة النقل الشبكية لـ `JOSE` (`JWT` / `JWS` / `JWE`) وتثبيت الخوارزمية

**المشكلة:** يخلط كثيرون ضمن عائلة **`JOSE` (*JSON Object Signing and Encryption*)** بين **رمز ويب JSON (`JWT` — JSON Web Token)** الموقَّع (`JWS`) والمشفَّر (`JWE`)، ويثقون بحقل `alg` القادم داخل ترويسة غير موثوقة، مما يفتح هجمات `alg: none` وخلط المفاتيح (`RS256 -> HS256`).

**التشبيه:** الثقة بحقل `alg` القادم من المهاجم تشبه **سؤال زائر مجهول عن نوع الفحص الأمني الذي يفضّل الخضوع له**: إن اختار «بلا فحص» (`none`) يدخل فورًا؛ القاعدة الصحيحة هي أن يثبّت الخادم الخوارزمية مسبقًا ويربط كل مفتاح بنوعه.

ويتوقف التشبيه عند تدوير المفاتيح، حيث نسمح فقط بقائمة بيضاء من مفاتيح الخوارزمية المثبّتة نفسها.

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

**شرح خطوةً بخطوة:**
1. نقارن `header_alg` بالخوارزمية المثبّتة على الخادم (`expected`) ونرفض `"none"` صراحةً.
2. لا نقبل الترويسة كمصدر قرار لاختيار الخوارزمية أبدًا؛ بل نستخدمها فقط للتحقق من المطابقة.
3. لصدّ خلط المفاتيح وقت الترجمة، نغلّف كل نوع مفتاح في `Newtype` مستقل كما في الخطأ القريب أدناه:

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

---

## مثال عملي: عزل المفاتيح وحلّ `KeyResolver` المثبّت

**المشكلة:** حتى لو رفضت `alg: none`، ماذا لو أشار `kid` (معرّف المفتاح) في ترويسة `EdDSA` إلى مفتاح `HS256` قديم داخل مخزن المفاتيح؟

**التشبيه:** `KeyResolver` يشبه **أمين مخزن يطابق رقم الخانة (`kid`) مع نوع الأداة المطلوبة قبل تسليمها**: إذا طلبت مفتاحًا عامًا (`EdDSA`) فوجدت في الخانة مفتاحًا سريًا (`HS256`)، يرفض التسليم فورًا؛ ويتوقف التشبيه عند تجديد المخزن من الشبكة، حيث يتولى [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) بوابة تحديث `JWKS`.

```rust
#[derive(Debug, PartialEq, Eq)]
enum PinnedAlg { EdDsa, Hs256 }
#[derive(Debug, PartialEq, Eq)]
enum KeyError { AlgMismatch, UnknownKid, KeyConflict }
fn resolve_key(hdr_alg: PinnedAlg, pinned: PinnedAlg, key_alg: Option<PinnedAlg>)
    -> Result<(), KeyError> {
    if hdr_alg != pinned {
        return Err(KeyError::AlgMismatch);
    }
    (key_alg.ok_or(KeyError::UnknownKid)? == pinned)
        .then_some(())
        .ok_or(KeyError::KeyConflict)
}
let r = resolve_key(PinnedAlg::EdDsa, PinnedAlg::EdDsa, Some(PinnedAlg::Hs256));
assert_eq!(r, Err(KeyError::KeyConflict));
```

**شرح خطوةً بخطوة:**
1. نتحقّق أولًا من تطابق خوارزمية الترويسة (`hdr_alg`) مع سياسة الخادم المثبّتة (`pinned`).
2. نبحث عن المفتاح المخزَّن بـ `kid` ونعيد `UnknownKid` إذا لم يوجد.
3. نطابق نوع المفتاح المخزَّن (`key_alg`) مع `pinned` قبل لمس أي توقيع لمنع الخلط.

---

## 2. صدّ تزوير معرّف المفتاح (`kid`) وحقن المسارات بقائمة بيضاء صارمة

**المشكلة:** يمرّر كثير من الخوادم حقل `kid` القادم في ترويسة `JWT` غير الموثوقة مباشرةً إلى مسار ملف على القرص أو استعلام قاعدة بيانات؛ فإذا أرسل مهاجم `kid: "../../../dev/null"` أو `key/1` أو بايتًا صفريًا، يصبح قادرًا على قراءة ملف متوقَّع المحتوى كمفتاح `HMAC` أو تنفيذ حقن مسار (`Path Traversal`).

**التشبيه:** فحص القائمة البيضاء لـ `kid` يشبه **موظّف أرشيف لا يقبل إلا أرقام خزائن قياسية من حروف وأرقام إنجليزية (`1..=128` بايتًا)**: إذا سلّمته بطاقة مكتوب عليها `../vault` أو `.` أو مسافات أو محارف تحكّم، يرفضها فورًا قبل أن يخطو نحو الخزائن؛ ويتوقف التشبيه لأن القائمة البيضاء تفحص سلامة الصيغة فقط، بينما يضمن تثبيت `pinned_kid` أن المفتاح مصرح به للسياسة.

```rust
fn is_safe_kid(kid: &str) -> bool {
    let ok_len = (1..=128).contains(&kid.len());
    let no_dots = kid != "." && !kid.contains("..");
    let ok_chars = kid.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
    });
    ok_len && no_dots && ok_chars
}

assert!(is_safe_kid("Key-2026_01.v1"));
for bad in ["", ".", "..", "../x", "key/1", "key\\1", "a b", "k\0id"] {
    assert!(!is_safe_kid(bad));
}
println!("safe kid allowlist verified");
// safe kid allowlist verified
```

**شرح خطوةً بخطوة:**
1. نفرض طولًا بين `1..=128` بايتًا ونرفض `"."` وأي تسلسل `".."` لمنع اجتياز المسارات (`Path Traversal`).
2. نقصر الأحرف على القائمة البيضاء `ASCII [A-Za-z0-9._-]`، مما يرفض تلقائيًا `/` و `\` والمسافات وأحرف التحكّم (`\0` و `\n`) وأي بايت خارج `ASCII`.
3. في التحقق المتكامل (كما في `validate_jwt_header` داخل [`ex-09-constant-time/src/tokens.rs`](../exercises/ex-09-constant-time/src/tokens.rs)) نطبّق ترتيبًا حتميًا: فحص `alg` أولًا، ثم مطابقة `pinned_kid` ثانيًا، ثم فحص `is_safe_kid` ثالثًا حتى لو طابق `pinned_kid` لضمان عدم تمرير معرّف غير آمن أبدًا.

---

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
    let total = pieces.iter().try_fold(header_len, |acc, p| acc.checked_add(p.len()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for p in pieces {
        out.extend_from_slice(&(p.len() as u64).to_le_bytes());
        out.extend_from_slice(p);
    }
    Some(out)
}
let Some(a) = encode_pae(&[b"ab", b"c"]) else { return };
assert_ne!(Some(a.as_slice()), encode_pae(&[b"a", b"bc"]).as_deref());
println!("injective LE64 PAE framing verified: len={}", a.len());
// injective LE64 PAE framing verified: len=27
```

**شرح خطوةً بخطوة:**
1. تكتب الدالة أولًا عدد القطع `pieces.len()` بصيغة `u64` (`Little-Endian` — `8` بايتات)، ثم تسبق كل قطعة بطولها كـ `u64` (`LE64`) قبل بايتاتها مباشرةً.
2. يُنتج `encode_pae(&[b"ab", b"c"])` طولًا قدره `8 + (8+2) + (8+1) = 27` بايتًا مختلفًا تمامًا عن `encode_pae(&[b"a", b"bc"])`، مع حماية ضد فيضان الطول عبر `checked_mul` و `checked_add`.
3. بالمقابل، يسبّب اللصق الساذج تصادمًا فوريًا كما في الخطأ القريب أدناه:

```rust
// ❌ [runtime] اللصق الساذج بدون أطوال يسبّب تصادمًا فوريًا بين تقسيمين مختلفين!
fn naive_concat(pieces: &[&[u8]]) -> Vec<u8> {
    pieces.iter().flat_map(|p| p.iter().copied()).collect()
}
let msg_a = naive_concat(&[b"v4.public.", b"admin"]);
let msg_b = naive_concat(&[b"v4.public.a", b"dmin"]);
assert_ne!(msg_a, msg_b, "تصادم اللصق الساذج: الناتج متطابق ({msg_a:?})!");
```

**لماذا يفشل عند التشغيل؟** لأن اللصق المباشر يُنتج البايتات نفسها (`b"v4.public.admin"`) لتقسيمين مختلفين تمامًا، فيطلق `assert_ne!` خطأً ويثبت ضرورة التأطير المسبوق بالطول (`PAE` بترميز `LE64` أي `u64 Little-Endian`).

### مقارنة معمارية وتشفيرية: `JWT`/`JOSE` مقابل `PASETO v4`

يُلخّص الجدول التالي الفروق الجوهرية بين `JWT`/`JOSE` و `PASETO v4` من حيث مرونة الخوارزمية والسرية وربط السياق لمساعدتك على اختيار الصيغة الأنسب لكل خدمة:

| البُعد التشفيري والمعماري | `JWT` / `JOSE` (`RFC 7515–7519`, `RFC 8725`) | `PASETO v4` (`v4.local` / `v4.public`) |
| --- | --- | --- |
| **مرونة الخوارزمية** | يعلن `alg` داخل ترويسة غير موثوقة؛ يفتح `alg: none` و `RS256 → HS256` ما لم تثبّتها خارجيًا | **مُلغاة تصميميًا:** `v4.local` (`XChaCha20` + `BLAKE2b-256`) و `v4.public` (`Ed25519`) |
| **السرية مقابل التوقيع العام** | `JWS` مكشوف؛ إخفاء المطالبات يتطلب `JWE` منفصلًا أكثر تعقيدًا | `v4.local` للتشفير المصادَق (`AEAD`) و `v4.public` للتوقيع العام |
| **التأطير وربط السياق** | لصق بنقطة `.`؛ أي ربط بمستأجر يتطلب وضعه داخل الحمولة المكشوفة | تأطير **`PAE`** (`LE64`) + **`Implicit Assertion`** لربط السياق دون إرساله عبر الشبكة |
| **سطح هجوم الترويسة** | معلمات خطرة (`jku` رابط مجموعة المفاتيح، `x5u` رابط سلسلة الشهادات، `jwk` مفتاح مضمَّن، `crit` امتدادات حرجة، `kid`) تتطلب رفضًا وتدقيقًا صريحين | لا توجد ترويسة `JSON` متفاوَض عليها؛ `Footer` اختياري ويُصادَق ضمن `PAE` |
| **متى تختاره؟** | إلزامي للتكامل الخارجي مع **OpenID Connect (`OIDC`)** ومزوّدي الهوية (`IdPs` — Identity Providers) | الخيار الأنظف والأكثر أمانًا للرموز الداخلية (`First-Party`) |

---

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
        && verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b));
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(verifier.as_bytes()).into());
    let mut enc = Zeroizing::new([0u8; 43]);
    valid && base64url_encode_into(digest.as_slice(), &mut *enc)
        .is_ok_and(|got| bool::from(got.as_bytes().ct_eq(challenge.as_bytes())))
}
```

**شرح خطوةً بخطوة:**
1. تفرض `verify_pkce_s256` قيود `RFC 7636 §4.1` على `code_verifier`: طولًا بين `43..=128` بايتًا وأحرف `ASCII` غير محجوزة فقط (`[A-Za-z0-9._~-]`)، وترفض طريقة `plain` نهائيًا.
2. تحسب الدالة بصمة `SHA-256` وترميز Base64URL غير المبطَّن على المكدس داخل `Zeroizing` لمسحهما تلقائيًا، ثم تقارن النتيجة بـ `challenge` بزمن ثابت عبر `subtle::ConstantTimeEq` (طابق `verify_pkce_s256` في [`examples/token-primitives/src/pkce.rs`](../examples/token-primitives/src/pkce.rs)).
3. وبالمثل في `OIDC` (وفق *OpenID Connect Core 1.0* القسمين `3.1.3.6` و `3.3.2.11`)، تعتمد خوارزمية التجزئة وطول النصف الأيسر لبصمتَي **`at_hash`** (بصمة رمز الوصول — *Access Token Hash*) و **`c_hash`** (بصمة شيفرة التفويض — *Code Hash*) على ترويسة `alg` في `ID Token`: النصف الأيسر `128-bit` من `SHA-256` لخوارزميات `*256`، و `192-bit` من `SHA-384` لـ `*384`، و `256-bit` من `SHA-512` لـ `*512` و `EdDSA`/`Ed25519`، مع مقارنتهما بزمن ثابت دائمًا عبر `subtle::ConstantTimeEq`.

---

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
    let diff = cnf_jkt.iter().zip(proof_jkt).fold(0u8, |a, (&x, &y)| a | (x ^ y));
    valid_typ && same_len && diff == 0
}
assert!(verify_sender_bound("APPLICATION/at+jwt", b"jkt-abc", b"jkt-abc"));
assert!(!verify_sender_bound("JWT", b"jkt-abc", b"jkt-abc"));
assert!(!verify_sender_bound("at+jwt", b"jkt-abc", b"jkt-xyz"));
println!("sender-constrained at+jwt check ok");
// sender-constrained at+jwt check ok
```

**شرح خطوةً بخطوة:**
1. تطبّع `normalize_typ` ترويسة `typ` بإزالة البادئة الاختيارية `application/` بمطابقة غير حساسة لحالة أحرف `ASCII` (`eq_ignore_ascii_case`) وفق `RFC 9068 §2.1`، فتقبل `"APPLICATION/at+jwt"` وتطابق النوع الفرعي `at+jwt`.
2. ترفض الدالة أي رمز وصول يحمل نوعًا عامًا مثل `"JWT"` لمنع تمرير `ID Token` بدل `Access Token`.
3. تُطابق بصمة مفتاح الإثبات `proof_jkt` مع بصمة الربط `cnf_jkt` (وبالمثل مع `cnf.x5t#S256` في `mTLS`، مع استخدام `subtle::ConstantTimeEq` في الإنتاج).

---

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

اكتب دالة `frame_aad_envelope(ver: u16, kid: &[u8], body: &[u8]) -> Option<Vec<u8>>` تبني غلاف `AAD` مسبوقًا بالطول بصيغة `BE16(ver) || BE32(len(kid)) || kid || BE32(len(body)) || body` مع `checked_add`، وتحقّق من منع تصادم `("ab","c")` مع `("a","bc")`.

<details><summary>الحل المقترح</summary>

```rust
fn frame_aad_envelope(ver: u16, kid: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let total = 2usize.checked_add(4)?.checked_add(kid.len())?
        .checked_add(4)?.checked_add(body.len())?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&ver.to_be_bytes());
    for f in [kid, body] {
        out.extend_from_slice(&u32::try_from(f.len()).ok()?.to_be_bytes());
        out.extend_from_slice(f);
    }
    Some(out)
}
let Some(m1) = frame_aad_envelope(4, b"ab", b"c") else { return };
assert_ne!(Some(m1.as_slice()), frame_aad_envelope(4, b"a", b"bc").as_deref());
println!("frame_aad_envelope len={}", m1.len());
// frame_aad_envelope len=13
```

**شرح مختصر:** تسبق `frame_aad_envelope` كل حقل بطوله (`BE32`) بعد التحقّق من عدم فيضان المجموع عبر `checked_add`، فتمنع تصادم الحدود بين `("ab","c")` و`("a","bc")`.

</details>

---

## ملحق التحصين الإنتاجي: `jsonwebtoken`، `serde_json`، وبوابات الزمن الخمس (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يجمع مثال التحقق الصارم لـ `JWT`، وداخليات `serde_json`، وفشل `crit` المغلق، وبوابات العقود الزمنية الخمس، وسقوف `PASETO` المطبَّقة في الحزمة المرافقة.

### 1. التحقق الصارم بـ `jsonwebtoken` (`v10+`) مع `Audience` المتعدد وفحوصات الزمن

نثبّت هنا `Algorithm::EdDSA` مع فحص `data.header` صراحةً لرفض معلمات `jku` و `jwk` و `x5u` و `x5c`، وفرض نوع الرمز المطبَّع `at+jwt` (`RFC 9068`)، والتحقّق من أمان محارف `kid` عند وجوده، إلى جانب فحوصات الزمن المشبّعة ضد فيضان `u64`.

ولأن بنية الترويسة في المكتبة لا تعرض حقل `crit`، تفكّ الحزمة المرافقة في [`examples/token-primitives/src/jwt/eddsa.rs`](../examples/token-primitives/src/jwt/eddsa.rs) الترويسة مرةً واحدةً فقط على المكدس عبر `ValidatedJwtHeader::validate_eddsa` وترفض أي `crit` بفشل مغلق، ثم تتحقّق `verify_eddsa_signature_and_claims` من التوقيع والمطالبات بالاعتماد على ذلك الإثبات المختوم مباشرةً دون إعادة تحليل الترويسة في المرحلة الثانية:

نبدأ بفحص الترويسة الصارم (`validate_eddsa_header`) الذي يطبّع `typ` إلى `at+jwt` ويرفض `jku`/`jwk`/`x5u`/`x5c` ومعرّفات `kid` غير الآمنة:

```rust
// [خارجي: يتطلب jsonwebtoken (v10+ مع rust_crypto أو aws_lc_rs)]
use jsonwebtoken::{errors::{Error, ErrorKind}, Header};
fn is_safe_kid(kid: &str) -> bool {
    (1..=128).contains(&kid.len()) && kid != "." && !kid.contains("..")
        && kid.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn validate_eddsa_header(hdr: &Header) -> Result<(), Error> {
    let typ_ok = hdr.typ.as_deref()
        .map(|t| t.split_once('/').filter(|(p, _)| p.eq_ignore_ascii_case("application"))
            .map_or(t, |(_, r)| r))
        .is_some_and(|t| t.eq_ignore_ascii_case("at+jwt"));
    let ok = hdr.jku.is_none() && hdr.jwk.is_none() && hdr.x5u.is_none()
        && hdr.x5c.is_none() && typ_ok && hdr.kid.as_deref().is_none_or(is_safe_kid);
    ok.then_some(()).ok_or_else(|| Error::from(ErrorKind::InvalidToken))
}
```

**شرح خطوةً بخطوة:**
1. تطبّع `validate_eddsa_header` حقل `typ` بإزالة بادئة `application/` بلا حساسية لحالة أحرف `ASCII` (`eq_ignore_ascii_case`) فتقبل `"APPLICATION/at+jwt"` وتفرض مطابقة `at+jwt` وفق `RFC 9068 §2.1`.
2. ترفض الدالة وجود `jku`/`jwk`/`x5u`/`x5c` وتتحقّق من سلامة `kid` عبر القائمة البيضاء `is_safe_kid`.

ثم نثبّت الخوارزمية والمُصدِر والجمهور وبوابات الزمن الصارمة (`leeway <= 30s` و`iat < exp` و`nbf < exp` وسقف عمر الرمز الأقصى `900s`) بتمرير `validate_eddsa_header` مباشرةً:

```rust
// [خارجي: يتطلب jsonwebtoken (v10+ مع rust_crypto أو aws_lc_rs) و serde (derive)]
#[derive(Clone, Copy, serde::Deserialize)]
pub struct Claims {
    iat: u64,
    exp: u64,
    nbf: u64,
}
```

**شرح خطوةً بخطوة:**
1. يصرّح `Claims` بالحقول الزمنية الثلاثة (`iat`، `exp`، `nbf`) بأعداد `u64` ثابتة الحجم لتمثيل الطوابع الزمنية بالثواني دون سلاسل نصية.
2. يشتق الهيكل `Clone` و`Copy` مع `serde::Deserialize` حتى يُنسخ بعد التحقق بصفر تخصيص كومة.

ثم نضبط `Validation::new(Algorithm::EdDSA)` بمطالبات إلزامية صارمة ونتحقّق من نافذة صلاحية `Claims` قبل القبول:

```rust
// [خارجي: يتطلب jsonwebtoken (v10+) و serde]
use {jsonwebtoken::errors::{Error, ErrorKind::InvalidToken as E}, serde::de::DeserializeOwned};
pub fn verify_eddsa_jwt<C: DeserializeOwned>(tok: &str, der: &[u8], t: fn(&C) -> (u64, u64, u64),
    validate_eddsa_header: fn(&jsonwebtoken::Header) -> Result<(), Error>) -> Result<C, Error> {
    let mut val = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
    val.leeway = 15;
    val.validate_nbf = true;
    val.set_issuer(&["https://auth.example.internal"]);
    val.set_audience(&["payments-api"]);
    val.set_required_spec_claims(&["exp", "nbf", "iat", "iss", "aud", "sub"]);
    let d = jsonwebtoken::decode::<C>(tok, &jsonwebtoken::DecodingKey::from_ed_der(der), &val)?;
    validate_eddsa_header(&d.header)?;
    let (iat, nbf, exp) = t(&d.claims);
    (iat < exp && !(nbf >= exp) && exp - iat <= 900).then_some(d.claims).ok_or(E.into())
}
```

**شرح خطوةً بخطوة:**
1. يثبّت `Validation::new(Algorithm::EdDSA)` الخوارزمية و`leeway = 15` و`validate_nbf = true` والمُصدِر والجمهور والمطالبات الإلزامية قبل فكّ التوقيع بـ `decode::<C>` وتمرير الترويسة إلى `validate_eddsa_header`.
2. تستخرج الدالة `(iat, nbf, exp)` ثم تفرض `iat < exp` و`!(nbf >= exp)` لرفض أي نافذة مقلوبة وضمان عدم حدوث نقصان سفلي قبل طرح `exp - iat <= 900` للتحقّق من عدم تجاوز عمر الرمز `900` ثانية (راجع التنفيذ الكامل في [`examples/token-primitives/src/jwt/eddsa.rs`](../examples/token-primitives/src/jwt/eddsa.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p token-primitives`).

### 2. الترويسة الآمنة `SafeJwtHeader::eddsa()` وإثبات `ValidatedJwtHeader` أحادي التحليل

عند إصدار رموز `EdDSA`، يثبّت المنشئ **`SafeJwtHeader::eddsa()`** الخوارزمية وقت الإنشاء ويمنع تمرير `alg: "none"` أو `jku`/`x5u`/`crit`. وفي التحقق ثنائي المراحل، يفكّ **`ValidatedJwtHeader`** الترويسة مرةً واحدةً فقط في المرحلة الأولى ويُمرَّر إثباته المختوم إلى المرحلة الثانية بصفر إعادة تحليل `Base64url`/`JSON`:

```rust
struct SafeJwtHeader {
    alg: &'static str,
    kid: Option<&'static str>,
}
impl SafeJwtHeader {
    const fn eddsa(kid: &'static str) -> Self {
        Self { alg: "EdDSA", kid: Some(kid) }
    }
}
let hdr = SafeJwtHeader::eddsa("ed-2026");
assert_eq!((hdr.alg, hdr.kid), ("EdDSA", Some("ed-2026")));
```

**شرح خطوةً بخطوة:**
1. يُقيّد المنشئ الثابت `SafeJwtHeader::eddsa` حقل `alg` على `"EdDSA"` وقت الإنشاء، فيستحيل تمرير `"none"` أو حقول خطرة مثل `jku`/`x5u`.
2. يثبّت `assert_eq!` أن الترويسة `hdr` تحمل الخوارزمية ومعرّف المفتاح `"ed-2026"` مباشرةً دون تخصيص ذاكرة.

وعند التحقّق نربط الترويسة المستلمة بإثباتٍ مكتوب **`ValidatedJwtHeader`** يثبت أن الخوارزمية هي `EdDSA` حصرًا:

```rust
struct ValidatedJwtHeader<'a> {
    header_b64: &'a str,
    alg: &'static str,
    kid: Option<&'a str>,
}
impl<'a> ValidatedJwtHeader<'a> {
    fn validate_eddsa(header_b64: &'a str, alg: &str, kid: Option<&'a str>) -> Option<Self> {
        (alg == "EdDSA").then_some(Self { header_b64, alg: "EdDSA", kid })
    }
}
let b64 = "eyJhbGciOiJFZERTQSJ9";
assert!(ValidatedJwtHeader::validate_eddsa(b64, "HS256", Some("ed-2026")).is_none());
let Some(proof) = ValidatedJwtHeader::validate_eddsa(b64, "EdDSA", Some("ed-2026")) else { return };
assert!(proof.header_b64 == b64 && proof.alg == "EdDSA" && proof.kid == Some("ed-2026"));
```

**شرح خطوةً بخطوة:**
1. يثبّت `SafeJwtHeader::eddsa` الخوارزمية `"EdDSA"` في نوع مغلق خالٍ من `jku`/`x5u`/`crit`، وينشئ `ValidatedJwtHeader::validate_eddsa` إثباتًا مختومًا يربط `header_b64` بالخوارزمية و`kid` بعد تحليل وحيد.
2. تتحقّق المرحلة الثانية مباشرةً من تطابق `proof.header_b64` و`alg` و`kid` فترفض أي تبديل لمقطع الترويسة المزوّر دون إعادة تحليل `JSON`.

### 3. داخليات `serde_json`، فشل `crit` المغلق، وبوابات الزمن الخمس (`LeaseWindow<'a>`)

- **المفاتيح المكررة (`Duplicate JSON Keys`):** ترفض هياكل `#[derive(Deserialize)]` الصريحة التكرار تلقائيًا، بينما تقبل `serde_json::Value` والخرائط و `#[serde(flatten)]` آخر مفتاح بصمت (`Last-Wins`). طبّق `#[serde(deny_unknown_fields)]` على **ترويسات `JOSE` فقط** دون `JwtClaims`.
- **فشل `crit` المغلق وتطبيع `typ`:** ارفض القيم الصريحة `null` (`typ`/`kid`/`crit`/`nbf`)، وارفض `crit: []` أو أي امتداد `crit` غير مدعوم بفشل مغلق وفق `RFC 7515 §4.1.11`، وطبّع `header.typ` بإزالة بادئة `application/` وفق `RFC 9068`.
- **سقوف `PASETO` والمخزن الهجين (*PasetoScratchBuf*):** تفحص [`paseto.rs`](../examples/token-primitives/src/paseto.rs) سقفي `DEFAULT_MAX_PASETO_BODY_BYTES` (`64 KiB`) و `DEFAULT_MAX_PASETO_FOOTER_BYTES` (`4 KiB`) وطول `base64url_decoded_len_exact`، ثم تستخدم مسارًا سريعًا على المكدس (`StackScratch`) بسعة `2 KiB` للجسم و `512 B` للتذييل مع تراجع محدود إلى `Zeroizing<Vec<u8>>` على الكومة (`try_reserve_exact`) قبل التحقق ثابت الزمن من وسم المصادقة (MAC).
- **عزل المفاتيح وأخطاء المكدس:** يحمل `JwtError` (`Copy`) تسميات الرفض داخل `InlineLabel` في [`jwt/mod.rs`](../examples/token-primitives/src/jwt/mod.rs)، وتعزل [`keys.rs`](../examples/token-primitives/src/keys.rs) `Hs256Key` عن `PasetoLocalKey`، ويتحقّق `CanonicalEd25519Key` في [`ed25519.rs`](../examples/token-primitives/src/ed25519.rs) من `y < p` و `!is_weak()`.

ولفصل الترميز وتحليل الترويسة عن التحقق من التوقيع وفحص المطالبات الزمنية دون إعادة تحليل JSON، تقسّم `token-primitives` بقية خط التحقّق كما يلي:

- **الترميز والأخطاء الصفرية التخصيص:** تعزل [`error.rs`](../examples/token-primitives/src/error.rs) (`PrimitiveError`) أخطاء البدائيات وتنفّذ [`encoding.rs`](../examples/token-primitives/src/encoding.rs) ترميز Base64URL/Hex على المكدّس.
- **الترويسة والسياسة والتوقيع (`jwt/`):** تفحص [`jwt/header.rs`](../examples/token-primitives/src/jwt/header.rs) (`SafeJwtHeader`) الترويسة مرةً واحدة، وتضبط [`jwt/policy.rs`](../examples/token-primitives/src/jwt/policy.rs) (`JwtHeaderPolicy`) سياسات الخوارزميات، وتتحقّق [`jwt/verify.rs`](../examples/token-primitives/src/jwt/verify.rs) (`verify_jwt_hs256`) من التوقيع.
- **المطالبات المملوكة والمستعارة:** تفصل [`jwt/claims.rs`](../examples/token-primitives/src/jwt/claims.rs) (`JwtClaims`) و[`jwt/claims_ref.rs`](../examples/token-primitives/src/jwt/claims_ref.rs) (`JwtClaimsRef`) فحص النوافذ الزمنية والجمهور عن تحليل الترويسة.

تبدأ البوابات الثلاث الأولى في `check_bounds` برفض النافذة المنقلبة (`Inverted`) والإصدار المستقبلي (`Future`) وانتهاء الصلاحية (`Expired`) بحساب مشبَع على `LeaseWindow<'a>`:

```rust
struct LeaseWindow<'a> {
    principal: &'a str,
    iat: u64,
    nbf: Option<u64>,
    exp: u64,
}
#[derive(Debug, PartialEq, Eq)] enum LeaseErr { Inverted, Future, Expired }
fn check_bounds<'a>(w: &LeaseWindow<'a>, t: u64, s: u64) -> Result<&'a str, LeaseErr> {
    let cut = t.saturating_add(s);
    (w.nbf.is_none_or(|n| n < w.exp) && w.iat < w.exp).then_some(()).ok_or(LeaseErr::Inverted)?;
    (w.iat <= cut).then_some(()).ok_or(LeaseErr::Future)?;
    (t < w.exp.saturating_add(s)).then_some(w.principal).ok_or(LeaseErr::Expired)
}
let f = |i, e| check_bounds(&LeaseWindow { principal: "w", iat: i, nbf: None, exp: e }, 200, 15);
assert!([f(200, 200), f(300, 500), f(100, 150)].iter().all(Result::is_err) && f(100, 700).is_ok());
```

**شرح خطوةً بخطوة:**
1. تحسب `check_bounds` سقف الانحراف الزمني `cut = t.saturating_add(s)` بحساب مشبَع يمنع الفيضان، وترفض أولًا أي نافذة مقلوبة (`w.iat >= w.exp` أو `nbf >= exp`) بخطأ `LeaseErr::Inverted`.
2. ترفض الدالة بعدها الإصدار المستقبلي (`LeaseErr::Future`) وانتهاء الصلاحية (`LeaseErr::Expired`) قبل إرجاع `w.principal` بصفر تخصيص إضافي.

وتجمع `validate_lease` البوابات الخمس الكاملة (النافذة المنقلبة، الإصدار المستقبلي، الانتهاء، بداية التفعيل `nbf`، وسقف العمر الأقصى `TTL`) في مسار تحقق واحد قابل للتشغيل:

```rust
#[derive(Debug, PartialEq, Eq)] enum LeaseErr { Inverted, Future, Expired, Inactive, TtlCap }
fn validate_lease(p: &str, iat: u64, nbf: Option<u64>, exp: u64, t: u64) -> Result<&str, LeaseErr> {
    let cut = t.saturating_add(15);
    (iat < exp && nbf.is_none_or(|n| n < exp)).then_some(()).ok_or(LeaseErr::Inverted)?;
    (iat <= cut).then_some(()).ok_or(LeaseErr::Future)?;
    (t < exp.saturating_add(15)).then_some(()).ok_or(LeaseErr::Expired)?;
    (nbf.is_none_or(|n| cut >= n)).then_some(()).ok_or(LeaseErr::Inactive)?;
    let ok = exp.saturating_sub(iat) <= 900 && t.saturating_sub(iat) <= 900;
    ok.then_some(p).ok_or(LeaseErr::TtlCap)
}
use LeaseErr::*;
let f = |i, n, e| validate_lease("spiffe://w", i, n, e, 200);
assert_eq!((f(200, None, 200), f(300, None, 500)), (Err(Inverted), Err(Future)));
assert_eq!((f(100, None, 150), f(100, Some(250), 700)), (Err(Expired), Err(Inactive)));
assert_eq!((f(100, None, 1200), f(100, Some(100), 700)), (Err(TtlCap), Ok("spiffe://w")));
```

**شرح خطوةً بخطوة:**
1. تفرض `validate_lease` البوابات الخمس جميعها بالترتيب: النافذة المنقلبة (`Inverted`)، والإصدار المستقبلي (`Future`)، وانتهاء الصلاحية (`Expired`)، وعدم التفعيل (`Inactive`)، وسقف العمر الأقصى (`TtlCap`) بحساب مشبَع (`saturating_add`/`saturating_sub`).
2. تختبر التأكيدات أسفل الدالة رفض كل حالة خطأ من الحالات الخمس وقبول العقد الصالح بإرجاع `"spiffe://w"` بصفر تخصيص إضافي.

---

- لا تثق أبدًا في `alg` أو `jku`/`x5u`/`jwk` داخل ترويسة `JWT`: ثبّت الخوارزمية في السياسة، اربط كل `kid` بنوع مفتاح صريح في `JWKS` موثوق، وافرض المطالبات الزمنية بحساب مشبَع.
- يزيل **`PASETO v4`** مرونة الخوارزميات جذريًا ويعتمد تأطير **`PAE`** (`LE64`) و **`Implicit Assertion`** لمنع التباس الحدود وربط السياق الخفي.
- احمِ `OAuth 2.0`/`OIDC` بـ **`PKCE S256`** و `at_hash`/`c_hash` بزمن ثابت مع رفض `plain`، وقيّد الرموز الحساسة بالمرسل (`DPoP`/`mTLS`/`at+jwt`).

**المصادر:** [IETF RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)، [RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)، [RFC 7517 (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)، [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)، [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 9449 (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 (OAuth mTLS)](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9068 (JWT Access Token Profile `at+jwt`)](https://datatracker.ietf.org/doc/html/rfc9068)، [مواصفة PASETO v4 (`PAE`/`v4.local`/`v4.public`)](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md)، [RFC 6749 (OAuth 2.0)](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | **السابق:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **التالي:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (PQC)](03-quantum-threats-and-post-quantum-crypto.md) | **الدليل:** [دليل المستوى](./README.md)
