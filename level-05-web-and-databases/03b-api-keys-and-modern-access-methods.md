# 5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة

مفتاح API العشوائي المخزَّن كنص خام في قاعدة البيانات قنبلة أمنية؛ التصميم الإنتاجي الحديث (بمعيار Stripe و GitHub) يعتمد بنية ثلاثية (`sk_live_<key_id>_<secret>`)، إنتروبيا `256-bit`، وتخزين بصمة مفتاحية `HMAC-SHA256(pepper, PAE(...))` بدل `Argon2`.

يرتكز هذا التصميم على تحقق **`MAC-First` ثابت الزمن** يمنع كواشف الحالة (`State Oracle`)، وتدوير بلا توقف عبر نافذة ازدواج نشطة (`Dual-Active Window`) — مع اختيار أسلوب الوصول الأنسب من بين الأساليب السبعة الحديثة حسب نموذج التهديد.

**خريطة الدرس:** نبدأ بتفكيك الركائز الست لمفاتيح API الإنتاجية (البنية الثلاثية، بصمة `HMAC`، `MAC-First`، والتدوير بلا توقف)، ثم نبني نموذج `MiniApiKeyStore` القابل للتشغيل، ثم نعرض المصفوفة المقارنة لأساليب الوصول السبعة الحديثة، ونختم بحدود التصميم وتحدٍ عملي.

> **حدود الملكية المعمارية في الدورة:** يُكمِّل هذا الدرس [الدرس 5.3: المصادقة والتفويض في الويب (`OAuth 2.0`/`PKCE`/`OIDC`/`JWT`/`PASETO`)](03-auth-oauth2-oidc-jwt-paseto.md) بتغطية **معمارية مفاتيح API الإنتاجية والتدوير بلا توقف ومصفوفة أساليب الوصول السبعة**.

- **استغلال هويات `M2M`/المؤسسات ومزالق الاسترداد (`SCIM`، `RFC 9207`، و`ScopedToken`):** راجع [الدرس 6.1ج](../level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md) بجانب [الدرس 6.1ب](../level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md) (`WebAuthn`/`MFA`).
- **تأطير `PAE` مسبوق الطول (شرح ذاتي داخل المستوى):** راجع التمهيد الذاتي للتأطير مسبوق الطول في [الدرس 5.3](03-auth-oauth2-oidc-jwt-paseto.md) (وقراءة تعمّقية اختيارية للبدائيات التشفيرية في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)).
- **الحزمة العملية والمختبر المرافق:** افحص التنفيذ الإنتاجي في [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`، وطبّق التمرين 10 في [`exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db api_keys`.

## الركائز الست لمعمارية مفاتيح API الإنتاجية (`MAC-First` + تدوير بلا توقف)

مفتاح API الإنتاجي يلتزم بست ركائز مترابطة:

### أ) التوليد، البنية الثلاثية، وتخزين البصمة (1–3)

1. **بادئة غير سرّية مميّزة وهيكلة ثلاثية (`sk_live_<key_id>_<secret>`):**
   - البادئة **`sk_live_`** / **`sk_test_`** تمنع خلط مفاتيح الاختبار بالإنتاج وتمكّن أدوات المسح السري (`GitHub Secret Scanning` و`gitleaks`) من كشف التسريب وإلغائه آليًا خلال ثوانٍ.
   - المعرّف العلني **`<key_id>`** يتيح البحث بـ `O(1)` عبر فهرس قاعدة البيانات والتسجيل الآمن في سجلات التدقيق (`audit logs`) دون كشف السرّ.
2. **إنتروبيا `CSPRNG` لا تقل عن `256 bit` (32 بايت):** يُولَّد `<secret>` من مولّد عشوائي تشفيري (`OsRng` / `getrandom`) ويُرمَّز بـ Base64url/Base62، ويُعرض للعميل **مرة واحدة فقط عند الإنشاء**.
3. **تخزين البصمة المفتاحية فقط (`HMAC-SHA256` مع `Pepper` وربط `PAE`) — ولماذا لا نحتاج `Argon2`/`bcrypt` هنا؟**
   - لا تخزّن السرّ الخام أبدًا! خزّن البصمة المقطوعة `CtDigest32` الناتجة من `compute_hs256_mac_pae` بمفتاح `ApiKeyPepper` فوق `PAE([env_prefix, key_id, secret])` (مع نوع البيئة `ApiKeyEnv`/`EnvPrefix` بحجم بايت واحد) حتى يرتبط الوسم بالبيئة وبمعرّف المفتاح بلا غموض لصق وبلا تخصيص كومة.
   - **لماذا `HMAC-SHA256` السريع وليس `Argon2id`؟** لأن `Argon2id` صُمّم لإبطاء تخمين **كلمات مرور بشرية منخفضة الإنتروبيا** (`~40 bit`)؛ أما مفتاح عشوائي بـ **`256 bit`** ففضاء البحث فيه $2^{256}$ يستحيل تخمينه بالقوة الغاشمة حتى مع أسرع هاش، بينما تشغيل `Argon2id` على كل طلب API سيحرق المعالج ويفتح ثغرة `CPU DoS`.

### ب) التحقق `MAC-First`، النطاقات، والتدوير بلا توقف (4–6)

4. **التحقق من البصمة أولًا وبزمن ثابت (`MAC-First` + `subtle::ConstantTimeEq`):** تحقّق من بصمة `HMAC` **قبل** فحص `revoked` أو `expires_at` أو `scopes`، ونفّذ مقارنة وهمية ثابتة الزمن عند غياب `key_id` مع إرجاع خطأ واحد معتم (`InvalidKey`) لأي فشل مصادقة.
   - **لماذا تُنشئ الفحوصات السابقة للـ MAC كاشفًا (`State Oracle`)؟** لأن `key_id` قيمة غير سرّية تظهر في السجلات؛ فإذا أعاد الخادم `unknown` أو `revoked` أو `expired` قبل إثبات ملكية `<secret>` عبر الـ `MAC`، يستطيع مهاجم غير مصادَق فحص قائمة `key_id` مسرَّبة لمعرفة المفاتيح الحية والملغاة والمنتهية مجانًا. أرجِع `Revoked`/`Expired`/`MissingScope` **فقط بعد نجاح التحقق من الـ `MAC`**.
5. **أقل صلاحية وانتهاء وإلغاء (`Least-Privilege Scopes`, `ApiKeyStatus`):** اربط كل مفتاح بقائمة نطاقات ضيقة (`invoices:read`) وحالة مغلقة `ApiKeyStatus::{Active { expires_at_unix }, Revoked}` تمنع الحالات المتناقضة، وأعِد بعد التحقق معرّف المفتاح المستعار (`Ok(stored_id)` في `MiniApiKeyStore::verify` أدناه) بلا نسخ في المسار الساخن.
6. **التدوير بلا توقف (`Zero-Downtime Key Rotation`):** أصدر مفتاحًا جديدًا بـ `key_id` جديد مع تحديد **نافذة سماح زمنية (Dual-Active Window)** يُقبل خلالها المفتاحان القديم والجديد معًا، ثم ينتهي القديم تلقائيًا بعد تحديث العملاء دون لحظة انقطاع (مع منع تدوير أي مفتاح مُلغًى أو منتهٍ حتى لا يُبعَث إلى الحياة).

```text
API Key Verification (MAC-First, No State Oracle):
  raw: "sk_live_<key_id>_<secret>"
    ├─► 1. Parse prefix (sk_live_/sk_test_), key_id charset, secret >= 43 chars
    ├─► 2. candidate = HMAC-SHA256(pepper, PAE([env_prefix, key_id, secret]))
    ├─► 3. Lookup key_id: غائب -> dummy ct_eq + Err(InvalidKey)
    ├─► 4. Constant-Time MAC + env_prefix check: خطأ -> Err(InvalidKey)
    └─► 5. Post-MAC State Checks ONLY: revoked? -> expired? -> scope? -> Ok(stored_id)

Zero-Downtime Rotation Timeline:
  t0 (issue k01) ────► t1 (rotate -> k02) ════ Dual-Active Grace ════► t1+grace (k01 expires) ──► k02 only
```

تبدأ الخطوة الأولى بتفكيك البنية الثلاثية دون تخصيص كومة، ورفض أي بادئة غير متوقعة فورًا:

```rust
fn parse_live_key(raw: &str) -> Result<(&str, &str), &'static str> {
    let rest = raw.strip_prefix("sk_live_").ok_or("bad prefix")?;
    rest.split_once('_').ok_or("missing secret separator")
}

assert_eq!(parse_live_key("sk_live_k01_sec99"), Ok(("k01", "sec99")));
assert!(parse_live_key("sk_test_k01_sec99").is_err());
```

## مثال عملي: دورة حياة `MiniApiKeyStore` (`MAC-First` + تدوير بلا توقف)

يُوضّح المثال القابل للتشغيل أدناه دورة حياة المفتاح الكاملة بصفر تبعيات خارجية (`std` فقط):

- يربط `keyed_digest` البيئة ومعرّف المفتاح والسرّ ببصمة مفتاحية واحدة، وتقارنها `ct_eq_u64` بزمن ثابت.
- يتنفّذ فحص البصمة أولًا مع مقارنة وهمية عند غياب `key_id`، ولا تُكشف حالات `revoked`/`expired`/`missing scope` إلا بعد إثبات ملكية السرّ.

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

// مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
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
// API key rotation & MAC-first constant-time verify ok
```

### خطأ قريب (Near-Miss): فحص `revoked`/`expired` قبل التحقق من `MAC` (كاشف حالة `State Oracle`)

```rust
// ❌ [runtime] فحص الحالة قبل التحقق من البصمة يكشف للمهاجم حالة key_id دون معرفة السرّ!
struct KeyMeta { digest: u64, revoked: bool }

fn bad_verify(rec: &KeyMeta, candidate_digest: u64) -> Result<(), &'static str> {
    if rec.revoked { return Err("revoked"); } // تسريب حالة قبل إثبات ملكية السرّ!
    if candidate_digest != rec.digest { return Err("invalid key"); }
    Ok(())
}

let rec = KeyMeta { digest: 0xDEAD_BEEF, revoked: true };
let err = bad_verify(&rec, 0x0000_0000).unwrap_err();
assert_eq!(err, "invalid key", "State Oracle leaked 'revoked' to unauthenticated attacker!");
```

**لماذا يفشل؟** لأن `bad_verify` تفحص `rec.revoked` قبل مطابقة `candidate_digest`، فأعادت `"revoked"` لمهاجم مرّر سرًّا عشوائيًا (`0x0000_0000`) يملك فقط `key_id` العلني؛ التحقق **`MAC-First`** يرفض فورًا بـ `"invalid key"` قبل أي فحص حالة.

---

## المصفوفة المقارنة الشاملة لجميع أساليب الوصول والمصادقة الحديثة

| أسلوب الوصول / المصادقة | الآلية الجوهرية | الحالة (`Stateful`/`Stateless`) | مقاومة السرقة وإعادة التشغيل (`Replay`) | الأنسب لـ | حزمة / نمط Rust | أخطر مطب شائع |
| --- | --- | --- | --- | --- | --- | --- |
| **1. API Keys** (بادئة + بصمة) | `sk_live_<id>_<secret>` + `HMAC-SHA256(pepper)` | Stateful (فحص `key_id`/إلغاء) | ضعيفة عند تسريب السرّ (رمز حامل بلا توقيع طلب) | تكاملات M2M بسيطة ومطوّرين | `ApiKeyPepper`/`compute_hs256_mac_pae` + `CtDigest32` + `ApiKeyEnv`/`ApiKeyStatus`/`VerifiedApiKey<'a>` (`examples/level-05-web-db/src/api_keys.rs`) | تخزين السرّ نصًا خامًا أو استخدام `Argon2` لكل طلب |
| **2. HMAC Request Signing** | توقيع الطلب المعياري `(method, path, body_hash, timestamp, nonce)` | هجين (كاش `nonce` قصير) | **عالية جدًا** (يربط التوقيع بالحمولة ونافذة زمنية) | APIs عالية الحساسية (مثل AWS SigV4) | `hmac` + `sha2` + `subtle` | نسيان توقيع الـ Query/Body أو غياب نافذة زمنية |
| **3. Bearer: `JWT` vs `PASETO v4`** | رمز موقَّع/مشفّر يحمل المطالبات (`exp`/`aud`/`jti`) | Stateless (مع قائمة إلغاء `jti` اختيارية) | متوسطة (قابل لإعادة الاستخدام إن سُرق حتى `exp`) | APIs موزّعة وOIDC (`JWT`) أو داخلية (`PASETO`) | `jsonwebtoken` / `pasetors` / `token-primitives` | قبول `alg: none` أو خلط `RS256/EdDSA → HS256` |
| **4. `OAuth 2.0` / `OIDC` + `PKCE` + `DPoP`** | تفويض `Auth Code + S256` + ربط الرمز بمفتاح العميل (`DPoP` RFC 9449) | هجين (`Refresh` خادمي + `Access` قصير) | **عالية جدًا مع `DPoP`** (الرمز المسروق لا يعمل بلا المفتاح الخاص) | تطبيقات الويب (SPA/SSR) والجوال وتكامل الهوية | `oauth2` + `openidconnect` + `FromRequestParts` | تعطيل `PKCE` أو حفظ `Refresh Token` في `localStorage` |
| **5. Mutual TLS (`mTLS` / `SPIFFE`)** | مصادقة متبادلة بشهادات X.509 للعميل والخادم (RFC 8705) | Stateless في طبقة النقل (مع تدوير شهادات قصيرة) | **قصوى** (المفتاح الخاص لا يغادر العميل ولا يُرسَل كـ Bearer) | اتصال داخلي بين خدمات مصغّرة (`gRPC`/Mesh) | `rustls` + `tonic` TLS + `SPIFFE/SPIRE` | شهادات طويلة العمر بلا تدوير آلي أو فحص SAN |
| **6. Passkeys / `WebAuthn` (`FIDO2`)** | توقيع تحدّي عشوائي بمفتاح عام/خاص مربوط بنطاق `RP ID` | Stateful (تحدّي `challenge` + عدّاد) | **مقاومة للتصيّد (`Phishing-Resistant`)** بحكم الربط التشفيري بـ Origin | تسجيل دخول البشر في المتصفح والتطبيقات | `webauthn-rs` | عدم فحص `origin`/`rpId` أو قبول إعادة استخدام `challenge` |
| **7. Webhook Signature Verification** | ترويسة `HMAC-SHA256` مع تأطير طول `(timestamp, nonce, raw_body)` | Stateless (مع فحص نافذة زمنية ±5 د وكاش `nonce`) | عالية ضد التزوير وReplay ضمن النافذة | استقبال أحداث غير متزامنة (Stripe/GitHub) | مستخرج `Bytes` واحد + `hmac` + `subtle` | نسيان ربط `nonce` في التوقيع أو تحليل JSON قبل التحقق |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `HMAC-SHA256(pepper, PAE(...))` على `SHA-256(secret)` المجرد؟** لأن `Pepper` الخادم المخزَّن خارج قاعدة البيانات (في KMS/Secret Manager) يمنع هجمات القاموس والجداول المسبقة حتى لو تسرّب جدول البصمات، بينما يمنع تأطير الطول (`PAE`) أي تصادم حدود بين `(env_prefix, key_id, secret)`.
- **متى لا تكفي مفاتيح API وحدها؟** مفتاح API يظل **رمز حامل (`Bearer`)**؛ إذا تسرّب عبر سجل وسيط أو بيئة عميل مخترقة، يستطيع المهاجم استخدامه حتى يُلغى. للتعاملات المالية أو الاتصال الداخلي بين الخدمات المصغّرة، انتقل إلى **توقيع الطلبات (`HMAC Request Signing`)** أو **`mTLS`/`SPIFFE`** أو **`DPoP` (RFC 9449)**.

## خطأ شائع

> **الخطأ:** تجزئة مفاتيح API العشوائية (`256-bit`) باستخدام `Argon2id`/`bcrypt` على كل طلب وارد، أو تدوير مفتاح ملغًى وإعادة إحيائه بنافذة سماح، أو التحقق من توقيع Webhook بعد إعادة تسلسل `serde_json`.
> **التصحيح:** استخدم **`HMAC-SHA256` مع `Pepper` و`subtle::ConstantTimeEq`** لمفاتيح API عالية الإنتروبيا، ارفض تدوير أي مفتاح منتهٍ أو ملغًى، واحسب توقيع الـ Webhook دائمًا على **بايتات الجسم الخام (`Bytes`)** قبل تحليل JSON.

## توقّع النتيجة

ماذا يُرجع `rotate_with_grace` إذا حاولنا تدوير مفتاح قديم سبق إلغاؤه (`revoked = true`)؟

```rust
fn rotate_with_grace(revoked: bool, expires_at: Option<u64>, now: u64, grace: u64) -> Result<u64, &'static str> {
    if revoked { return Err("cannot rotate revoked key"); }
    if expires_at.is_some_and(|e| now >= e) { return Err("cannot rotate expired key"); }
    Ok(now.saturating_add(grace))
}

println!("{:?} | {:?}", rotate_with_grace(false, None, 1000, 300), rotate_with_grace(true, None, 1000, 300));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1300) | Err("cannot rotate revoked key")`**؛ تدوير مفتاح ملغًى أو منتهٍ كان سيعيده إلى الحياة أثناء نافذة السماح (`Dual-Active Window`)، ولذلك يجب حظره صراحةً.
</details>

## تحدي

اكتب محلّل ترويسة `parse_signature_header` ودالة `verify_webhook` للتحقق من وصول Webhook عبر ترويسة موقَّعة بصيغة `t=<unix>,id=<nonce>,v1=<hex>` على البايتات الخام، مع ربط `nonce` و`raw_body` مسبوقَين بطولهما داخل مدخل `MAC`:

- **الشروط الأمنية:** ارفض الترويسات الناقصة أو المكررة، وارفض `nonce` الفارغ (`if nonce.is_empty()`), وارفض أي طابع زمني خارج نافذة `±300s`، وقارن التوقيع بزمن ثابت (`std::hint::black_box` تعليميًا و`subtle::ConstantTimeEq` إنتاجيًا)، ثم تتبّع `seen_nonces: &mut HashSet<String>` لمنع إعادة التشغيل.
- **الاختبار والمرجعية:** أثبت في `main` قبول الطلب الصالح، ورفض الترويسة المشوّهة و`nonce` الفارغ، ورفض إعادة تشغيل `nonce`، وتزوير `nonce`، وتعديل بايت واحد، والطابع الزمني المنتهي؛ وللتشريح الهجومي العميق لنموذج التهديد راجع [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

<details><summary>الحل المقترح</summary>

```rust
use std::collections::HashSet;

struct ParsedHeader<'a> {
    ts: i64,
    nonce: &'a str,
    sig_hex: &'a str,
}

fn parse_signature_header(header: &str) -> Result<ParsedHeader<'_>, &'static str> {
    let (mut ts, mut nonce, mut sig_hex) = (None, None, None);
    for pair in header.split(',') {
        let (k, v) = pair.trim().split_once('=').ok_or("malformed webhook header")?;
        match k {
            "t" if ts.is_none() => ts = Some(v.parse::<i64>().map_err(|_| "invalid timestamp")?),
            "id" if nonce.is_none() => nonce = Some(v),
            "v1" if sig_hex.is_none() => sig_hex = Some(v),
            _ => return Err("unexpected or duplicate header field"),
        }
    }
    let (Some(ts), Some(nonce), Some(sig_hex)) = (ts, nonce, sig_hex) else {
        return Err("missing required webhook header field");
    };
    if nonce.is_empty() {
        return Err("empty webhook nonce rejected");
    }
    Ok(ParsedHeader { ts, nonce, sig_hex })
}

// تحذير: دالة `FNV-1a` هنا تعليمية فقط بصفر تبعيات خارجية — في الإنتاج يجب استخدام
// `HMAC-SHA256` الحقيقي عبر حزمتَي `hmac` و`sha2` (لا دالة تجزئة غير تشفيرية أبدًا).
fn sign_access_envelope(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> String {
    let ts_bytes = ts.to_be_bytes();
    let nonce_len = (nonce.len() as u64).to_be_bytes();
    let body_len = (raw_body.len() as u64).to_be_bytes();
    let mut h = 0xcbf29ce484222325u64;
    for part in [secret, &ts_bytes, &nonce_len, nonce.as_bytes(), &body_len, raw_body] {
        for &b in part {
            h = (h ^ u64::from(b)).wrapping_mul(0x100000001b3);
        }
    }
    format!("{h:016x}")
}

fn verify_webhook(
    secret: &[u8],
    now_unix: i64,
    sig_header: &str,
    raw_body: &[u8],
    seen_nonces: &mut HashSet<String>,
) -> Result<(), &'static str> {
    let hdr = parse_signature_header(sig_header)?;
    if now_unix.abs_diff(hdr.ts) > 300 {
        return Err("timestamp outside replay window");
    }
    let expected = sign_access_envelope(secret, hdr.ts, hdr.nonce, raw_body);
    // مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
    let diff = expected
        .bytes()
        .zip(hdr.sig_hex.bytes())
        .fold(0u8, |d, (a, b)| d | std::hint::black_box(a ^ b));
    if expected.len() != hdr.sig_hex.len() || std::hint::black_box(diff) != 0 {
        return Err("invalid webhook signature");
    }
    if !seen_nonces.insert(hdr.nonce.to_string()) {
        return Err("webhook nonce replay rejected");
    }
    Ok(())
}

fn main() {
    let secret = b"whsec_prod_key";
    let body = br#"{"event":"invoice.paid","amount":4900}"#;
    let sig = sign_access_envelope(secret, 2000, "evt_1", body);
    let hdr = format!("t=2000,id=evt_1,v1={sig}");
    let mut seen = HashSet::new();

    assert_eq!(verify_webhook(secret, 2120, "t=2000,id=,v1=00", body, &mut seen), Err("empty webhook nonce rejected"));
    assert_eq!(verify_webhook(secret, 2120, "t=2000,t=2001,id=evt_1,v1=00", body, &mut seen), Err("unexpected or duplicate header field"));
    assert_eq!(verify_webhook(secret, 2120, &hdr, body, &mut seen), Ok(()));
    assert_eq!(verify_webhook(secret, 2125, &hdr, body, &mut seen), Err("webhook nonce replay rejected"));
    assert_eq!(verify_webhook(secret, 2125, &format!("t=2000,id=evt_forged,v1={sig}"), body, &mut seen), Err("invalid webhook signature"));
    assert_eq!(verify_webhook(secret, 2120, &hdr, br#"{"event":"invoice.paid","amount":9900}"#, &mut seen), Err("invalid webhook signature"));
    assert_eq!(verify_webhook(secret, 2500, &hdr, body, &mut seen), Err("timestamp outside replay window"));
    println!("Webhook header parsing, raw-body verification & nonce replay guard verified");
}
// Webhook header parsing, raw-body verification & nonce replay guard verified
```

</details>

---

- اعتمد هيكلة مفاتيح API ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit` وبصمة مفتاحية **`HMAC-SHA256(pepper, PAE(...))`** بدل تخزين السرّ خامًا أو إهدار المعالج بـ `Argon2`.
- نفّذ التحقق دائمًا بترتيب **`MAC-First`** وبمقارنة ثابتة الزمن مع خطأ معتم (`InvalidKey`) لمنع كواشف الحالة (`State Oracle`)، ودوّر المفاتيح بلا توقف عبر **نافذة ازدواج نشطة** مع حظر تدوير المفاتيح الملغاة أو المنتهية.
- اختر أسلوب الوصول وفق نموذج التهديد: **`mTLS`/`SPIFFE`** للخدمات الداخلية، **`OAuth 2.0 + PKCE + DPoP`** للتطبيقات الحساسة، **`WebAuthn`/`Passkeys`** لتسجيل دخول البشر، وتوقيع **`HMAC` على البايتات الخام** لـ Webhooks.

**المصادر:** [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [W3C WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [`docs.rs/hmac`](https://docs.rs/hmac/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/) | **السابق:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) | **الدليل:** [دليل المستوى](./README.md)
