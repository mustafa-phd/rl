# 5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة

مفتاح API العشوائي المخزَّن كنص خام داخل خريطة غير محدودة قنبلة أمنية وذاكرية؛ التصميم الإنتاجي الحديث (بمعيار Stripe و GitHub) يعتمد بنية ثلاثية (`sk_live_<key_id>_<secret>`)، إنتروبيا `256-bit`، وتخزين بصمة مفتاحية `HMAC-SHA256(pepper, PAE(...))` داخل مخزن `KeyedTtlStore` محدود السعة ومُعمّى المفاتيح (`BlindedKey`) بدل `Argon2` أو `HashMap` مفتوح.

يرتكز هذا التصميم على تغليف صارم لحقول السجل والهوية مع `ZeroizeOnDrop`، وأنواع جديدة محقَّقة (`EnvPrefix` و`ApiKeyId` و`OwnerId`)، وتحقق **`MAC-First` ثابت الزمن** بصفر تخصيص كومة حتى عند رفض النطاق (`ApiKeyError::MissingScope`)، وتدوير بلا توقف عبر نافذة ازدواج نشطة (`Dual-Active Window`) — مع اختيار أسلوب الوصول الأنسب من بين الأساليب السبعة الحديثة حسب نموذج التهديد.

**خريطة الدرس:** نبدأ بتفكيك الركائز الست لمفاتيح API الإنتاجية مفهومًا تلو الآخر مع شيفرات مركّزة من سطرين إلى أربعة أسطر، ثم نجمعها في نموذج `MiniApiKeyStore` المغلَّف ومحدود السعة، ثم نفحص الأخطاء القريبة (Near-Miss)، ثم نعرض المصفوفة المقارنة لأساليب الوصول السبعة الحديثة، ونختم بحدود التصميم وتحدٍ عملي.

> **حدود الملكية المعمارية في الدورة:** يُكمِّل هذا الدرس [الدرس 5.3: المصادقة والتفويض في الويب (`OAuth 2.0`/`PKCE`/`OIDC`/`JWT`/`PASETO`)](03-auth-oauth2-oidc-jwt-paseto.md) بتغطية **معمارية مفاتيح API الإنتاجية والتدوير بلا توقف ومصفوفة أساليب الوصول السبعة**.

- **استغلال هويات `M2M`/المؤسسات ومزالق الاسترداد (`SCIM`، `RFC 9207`، و`ScopedToken`):** راجع [الدرس 6.1ج](../level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md) بجانب [الدرس 6.1ب](../level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md) (`WebAuthn`/`MFA`).
- **تأطير `PAE` مسبوق الطول (شرح ذاتي داخل المستوى):** راجع التمهيد الذاتي للتأطير مسبوق الطول في [الدرس 5.3](03-auth-oauth2-oidc-jwt-paseto.md) (وقراءة تعمّقية اختيارية للبدائيات التشفيرية في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)).
- **التنفيذ الإنتاجي المرافق:** افحص [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) (`ApiKeyStore`، `ParsedApiKey`، `ApiKeyRecord`، `VerifiedApiKey`، `ApiKeyId`، `OwnerId`) عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`.
- **التمرين العملي (التمرين 10):** طبّق [`exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs) وتحقق عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db api_keys`.

## الركائز الست لمعمارية مفاتيح API الإنتاجية (`MAC-First` + سعة محدودة + تغليف صارم)

لفهم مفتاح API الإنتاجي بوضوح، تخيّل **خزنة فندقية برقم باب علني (`key_id`) ومفتاح عشوائي لا يُنسخ (`secret`)**: رقم الباب يتيح لك الوصول إلى الخزنة فورًا بزمن `O(1)` وتسجيله بأمان في السجلات، لكن الخادم لا يحتفظ بنسخة من المفتاح أبدًا بل بصمته فقط.

تنتهي حدود هذا التشبيه عند نقطة حاسمة: في الخزنة المادية قد تعرف إن كان الباب مقفلًا قبل تجربة المفتاح، أما في الخادم فيجب إثبات ملكية السرّ عبر البصمة أولًا حتى لا نكشف للمهاجم حالة المفتاح.

### 1) البنية الثلاثية وبادئة البيئة المغلقة (`EnvPrefix` + `ApiKeyId` + `OwnerId`)

يمرّر كثير من المطوّرين بادئة البيئة ومعرّف المفتاح ومعرّف المالك كسلاسل خام (`&str`)، فتتسرّب مفاتيح الاختبار إلى الإنتاج أو يتسلّل معرّف فارغ إلى دالة الإصدار.

الحل الجذري هو **نقل التحقق إلى بوابة الأنواع**: نختصر البيئة في تعداد مغلق `EnvPrefix` بحجم بايت واحد (`sk_live` أو `sk_test`)، ونغلّف المعرّفات في نوعَين محقَّقَين (`ApiKeyId` و`OwnerId`) بحيث تُرفض القيم غير الصالحة قبل بلوغ المخزن.

بمجرد فصل البادئة الثابتة، نفكّك النص الوارد دون أي تخصيص كومة ونربط البيئة بنوعها الصريح:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvPrefix { Live, Test }
let (env, rest) = "sk_live_k01_sec99".strip_prefix("sk_live_").map(|r| (EnvPrefix::Live, r)).unwrap();
assert_eq!((env, rest.split_once('_')), (EnvPrefix::Live, Some(("k01", "sec99"))));
assert_ne!(env, EnvPrefix::Test);
```

### 2) إنتروبيا `256-bit` وتخزين البصمة المفتاحية (`HMAC-SHA256` + `PAE`) بدل `Argon2`

يُولَّد الجزء السري `<secret>` من مولّد عشوائي تشفيري (`OsRng` / `getrandom`) بطول لا يقل عن 32 بايت (`256 bit`) ويُعرَض للعميل **مرة واحدة فقط** داخل `IssuedApiKey` (`ZeroizeOnDrop`) ولا يُحفَظ في قاعدة البيانات أبدًا.

بدلًا من ذلك نخزّن البصمة المقطوعة `CtDigest32` المحسوبة عبر `compute_hs256_mac_pae` بمفتاح فلفل خادمي (`ApiKeyPepper`) فوق `PAE([env_prefix, key_id, secret])` حتى يستحيل تبديل البادئة أو تصادم الحدود.

- **لماذا `HMAC-SHA256` السريع وليس `Argon2id`؟** لأن `Argon2id` صُمّم لإبطاء تخمين كلمات مرور بشرية منخفضة الإنتروبيا (`~40 bit`)؛ أما سرّ عشوائي بـ `256 bit` ففضاء البحث فيه $2^{256}$ يستحيل تخمينه بالقوة الغاشمة، بينما تشغيل `Argon2id` على كل طلب API يحرق المعالج ويفتح ثغرة `CPU DoS`.

### 3) تغليف صارم للسجلات وتصفير الذاكرة (`Private Fields` + `compile_fail,E0451` + `ZeroizeOnDrop`)

إذا كانت حقول هيكل المفتاح المحلَّل أو السجل المخزَّن عامّة (`pub`)، يستطيع أي كود خارجي تزوير سجل جاهز دون المرور ببوابة التحليل أو تعديل `digest` و`status` مباشرة، مما يكسر ثوابت الأمان الصامتة.

لذلك نجعل **جميع الحقول خاصة** مع دوال قراءة فقط (`getters`)، ونثبت استحالة البناء المباشر باختبار `compile_fail,E0451`، مع تطبيق `ZeroizeOnDrop` على `ApiKeyRecord` ومخزن المفاتيح لتصفير البصمة والفلفل حتميًا عند الإسقاط.

كما نمنع الحالات المتناقضة (مفتاح نشط وملغًى في آنٍ واحد) بتمثيل دورة الحياة كتعداد مغلق `ApiKeyStatus`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiKeyStatus { Active { expires_at_unix: Option<u64> }, Revoked }
let active = ApiKeyStatus::Active { expires_at_unix: Some(2_000) };
assert_ne!(active, ApiKeyStatus::Revoked);
```

### 4) مخزن محدود السعة ومُعمّى المفاتيح (`KeyedTtlStore` + `BlindedKey` + `prune_expired`)

تخزين السجلات في `HashMap` مفتوح السعة يفتح ثغرة استنزاف ذاكرة (`Memory DoS`) تحت تدوير المفاتيح الكثيف، كما يُبقي معرّفات المفاتيح الخام مكشوفة داخل جدول التجزئة.

في التنفيذ الإنتاجي (`examples/level-05-web-db/src/api_keys.rs`) نعتمد `KeyedTtlStore<ApiKeyDomain, ApiKeyRecord>` مع سياسة `OverflowPolicy::RejectOnFull` وسقف `DEFAULT_MAX_API_KEYS`، وننشئ المخزن بمنشئات قابلة للفشل (`try_new` و`try_with_capacity`) تعيد `CapacityExceeded` أو `RngUnavailable` دون `panic!`.

يُعمّي `KeyedTtlStore` كل `key_id` على المكدس عبر `BlindedKey<ApiKeyDomain>` بصفر تخصيص، ويقلّم المفاتيح المنتهية عبر `prune_expired(now_unix)` بزمن `O(k log n)` باستخدام كومة انتهاء صغرى.

وفي التمرين الخالي من التبعيات (`exercises/ex-05-web-db/src/api_keys.rs`) نُحاكي الثابت نفسه عبر حقل `max_entries` ودالة `prune_expired`:

```rust
let (len, max_entries) = (2usize, 2usize);
let admit = if len >= max_entries { Err("CapacityExceeded") } else { Ok(()) };
assert_eq!(admit, Err("CapacityExceeded"));
```

### 5) التحقق `MAC-First` ثابت الزمن ورفض النطاق بصفر تخصيص (`ApiKeyError::MissingScope`)

معرّف المفتاح `key_id` قيمة علنية تظهر في السجلات؛ فإذا فحص الخادم `revoked` أو `expires_at` قبل إثبات ملكية `<secret>` عبر البصمة، يصبح لديه **كاشف حالة (`State Oracle`)** يتيح لمهاجم غير مصادَق فحص قائمة `key_id` مسرَّبة لمعرفة المفاتيح الحية والملغاة والمنتهية.

الحل الصارم: احسب `HMAC` أولًا، ونفّذ مقارنة وهمية ثابتة الزمن عند غياب `key_id`، وأعد خطأً واحدًا معتمًا (`InvalidKey`) لأي فشل مصادقة، ثم افحص `Revoked` و`Expired` و`MissingScope` **بعد نجاح البصمة فقط**.

ولمنع تضخيم تخصيص الكومة تحت هجمات فحص الصلاحيات، نستبدل `MissingScope(String)` بالوحدة عديمة التخصيص `ApiKeyError::MissingScope`؛ هكذا يصبح مسار التحقق صفريّ التخصيص بالكامل في القبول والرفض:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiKeyError { InvalidKey, Revoked, Expired, MissingScope, CapacityExceeded }
let errs = [ApiKeyError::InvalidKey, ApiKeyError::Revoked, ApiKeyError::Expired, ApiKeyError::MissingScope, ApiKeyError::CapacityExceeded];
assert_eq!(std::mem::size_of_val(&errs[3]), 1);
```

### 6) التدوير بلا توقف (`Zero-Downtime Key Rotation`) ومزامنة كومة الانتهاء

لتدوير مفتاح دون لحظة انقطاع، نُصدر مفتاحًا جديدًا بـ `key_id` جديد عبر `rotate_with_grace` ونُبقي القديم نشطًا خلال **نافذة سماح زمنية (`Dual-Active Window`)** بتقليص انتهائه إلى `min(old_exp, now + grace)` وتحديث كومة الانتهاء في `KeyedTtlStore` عبر `update_expiry`.

ولا يُسمح أبدًا بتدوير مفتاح ملغًى أو منتهٍ حتى لا يُبعَث إلى الحياة، كما يُفحَص توفر السعة وفرادة `new_key_id` قبل تعديل المفتاح القديم لضمان الذرّية.

```text
API Key Verification (MAC-First, Bounded KeyedTtlStore, Zero-Alloc Deny):
  raw: "sk_live_<key_id>_<secret>"
    ├─► 1. Parse prefix (sk_live_/sk_test_), key_id charset, secret >= 32B
    ├─► 2. candidate = HMAC-SHA256(pepper, PAE([env_prefix, key_id, secret]))
    ├─► 3. KeyedTtlStore::get(BlindedKey(key_id)): غائب -> dummy ct_eq + Err(InvalidKey)
    ├─► 4. Constant-Time MAC + env_prefix check: خطأ -> Err(InvalidKey)
    └─► 5. Post-MAC State Checks ONLY: Revoked? -> Expired? -> MissingScope (0 alloc) -> Ok(stored_id)

Zero-Downtime Rotation Timeline:
  t0 (issue k01) ────► t1 (rotate -> k02 + update_expiry) ════ Dual-Active Grace ════► t1+grace (prune_expired) ──► k02 only
```

## مثال عملي: دورة حياة `MiniApiKeyStore` المغلَّف ومحدود السعة

بعد أن أصبحت الركائز الست واضحة، نقسّم النموذج التعليمي الخالي من التبعيات (`std` فقط) إلى خطوتين مركّزتين (بينما تجد التنفيذ الإنتاجي الكامل بـ `HMAC-SHA256` فوق `PAE` و`ZeroizeOnDrop` في [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db api_keys`):

### 1) التغليف وسقف السعة والتقليم (`mod vault`)

نضع السجلات داخل `mod vault` بحقول خاصة، ونرفض أي إصدار جديد عند بلوغ `max_entries` بخطأ `CapacityExceeded` بدل الطرد الصامت:

```rust
mod vault {
    use std::collections::HashMap;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyErr { CapacityExceeded }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum KeyStatus { Active { exp: Option<u64> }, Revoked }

    struct KeyRecord { status: KeyStatus }
    pub struct MiniVault { max_entries: usize, records: HashMap<&'static str, KeyRecord> }

    impl MiniVault {
        pub fn with_capacity(max_entries: usize) -> Self { Self { max_entries, records: HashMap::new() } }
        pub fn issue(&mut self, id: &'static str, exp: Option<u64>) -> Result<(), KeyErr> {
            if self.records.len() >= self.max_entries { return Err(KeyErr::CapacityExceeded); }
            self.records.insert(id, KeyRecord { status: KeyStatus::Active { exp } });
            Ok(())
        }
        pub fn revoke(&mut self, id: &str) {
            if let Some(rec) = self.records.get_mut(id) { rec.status = KeyStatus::Revoked; }
        }
        pub fn prune_expired(&mut self, now: u64) -> usize {
            let before = self.records.len();
            self.records.retain(|_, r| !matches!(r.status, KeyStatus::Active { exp: Some(e) } if now >= e));
            before - self.records.len()
        }
        pub fn len(&self) -> usize { self.records.len() }
    }
}

use vault::{KeyErr, MiniVault};
let mut store = MiniVault::with_capacity(2);
assert_eq!(store.issue("k01", Some(1300)), Ok(()));
assert_eq!(store.issue("k02", None), Ok(()));
assert_eq!(store.issue("k03", None), Err(KeyErr::CapacityExceeded));
assert_eq!(store.prune_expired(1300), 1);
store.revoke("k02");
assert_eq!(store.len(), 1);
```

### 2) مسار التحقق `MAC-First` صفريّ التخصيص بتأطير `PAE` وواجهة `ApiKeyMacVerifier`

في مسار التحقق، نفصل العملية إلى لبنتين متكاملتين حتى يسهل تدقيقها واختبارها. أولًا نُؤطّر الحقول `(env_prefix, key_id, secret)` بترميز **`PAE`** المسبوق بالطول (`u64::to_le_bytes`) لمنع غموض الحدود.

ثم نعرّف سمة **`ApiKeyMacVerifier`** التي تفوّض حساب ومقارنة البصمة بزمن ثابت (وفي الإنتاج تُنفّذ عبر `compute_api_key_mac` بـ `HMAC-SHA256` و`subtle::ConstantTimeEq` داخل [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs)):

```rust
use std::hint::black_box;

fn pae_api_key(env: &str, id: &str, secret: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&3u64.to_le_bytes());
    for part in [env.as_bytes(), id.as_bytes(), secret.as_bytes()] {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

trait ApiKeyMacVerifier {
    fn verify_pae_mac(&self, pae: &[u8], stored: &[u8]) -> bool;
}

struct CanonicalPaeVerifier; // في الإنتاج: HMAC-SHA256 فوق PAE (api_keys.rs) + subtle::ConstantTimeEq

impl ApiKeyMacVerifier for CanonicalPaeVerifier {
    fn verify_pae_mac(&self, pae: &[u8], stored: &[u8]) -> bool {
        pae.len() == stored.len()
            && black_box(pae.iter().zip(stored).fold(0u8, |d, (&x, &y)| d | black_box(x ^ y))) == 0
    }
}

let a = pae_api_key("sk_live", "k01", "sec_v1");
let b = pae_api_key("sk_live", "k0", "1sec_v1");
assert!(CanonicalPaeVerifier.verify_pae_mac(&a, &a));
assert!(!CanonicalPaeVerifier.verify_pae_mac(&a, &b));
```

بعد تأمين التأطير والمقارنة ثابتة الزمن، نركّب بوابة **`MAC-First`** الصارمة التي تفحص صحة البصمة قبل لمس أي حقل حالة أو صلاحية:

- **منع `State Oracle`:** أي سرّ مزوّر يعيد `KeyErr::InvalidKey` فقط حتى لو كان المفتاح منتهيًا أو ملغًى.
- **ترتيب حتمي للحالات:** لا ننتقل إلى فحص `Revoked` ثم `Expired` ثم `MissingScope` إلا بعد نجاح مطابقة الـ `MAC`.
- **صفر تخصيص في الخطأ:** `KeyErr` نوع `Copy` بلا تخصيص كومة في مسار الرفض.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyErr { BadFormat, InvalidKey, Revoked, Expired, MissingScope }

struct Record {
    id: &'static str,
    stored_mac: Vec<u8>,
    scope: &'static str,
    exp: u64,
    revoked: bool,
}

fn frame_key(env: &str, id: &str, secret: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&3u64.to_le_bytes());
    for part in [env.as_bytes(), id.as_bytes(), secret.as_bytes()] {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn verify(rec: &Record, raw: &str, req_scope: &str, now: u64) -> Result<&'static str, KeyErr> {
    let (id, secret) = raw.strip_prefix("sk_live_").and_then(|r| r.split_once('_')).ok_or(KeyErr::BadFormat)?;
    let pae = frame_key("sk_live", id, secret);
    if id != rec.id || pae != rec.stored_mac { return Err(KeyErr::InvalidKey); }
    if rec.revoked { return Err(KeyErr::Revoked); }
    if now >= rec.exp { return Err(KeyErr::Expired); }
    if rec.scope != req_scope { return Err(KeyErr::MissingScope); }
    Ok(rec.id)
}

let rec = Record {
    id: "k01", stored_mac: frame_key("sk_live", "k01", "sec_v1"),
    scope: "orders:read", exp: 1300, revoked: false,
};
assert_eq!(verify(&rec, "sk_live_k01_sec_v1", "orders:read", 1200), Ok("k01"));
assert_eq!(verify(&rec, "sk_live_k01_sec_v1", "admin:write", 1200), Err(KeyErr::MissingScope));
assert_eq!(verify(&rec, "sk_live_k01_forged", "orders:read", 1300), Err(KeyErr::InvalidKey));
assert_eq!(verify(&rec, "sk_live_k01_sec_v1", "orders:read", 1300), Err(KeyErr::Expired));
println!("Hardened MAC-first API key verification ok");
// Hardened MAC-first API key verification ok
```

### خطأ قريب (Near-Miss): فحص `Revoked`/`Expired` قبل التحقق من `MAC` (كاشف حالة `State Oracle`)

لترسيخ الفرق بين التنفيذ المحصَّن والثغرة الصامتة، لاحظ ما يحدث عندما تفحص الدالة حالة الإلغاء قبل مقارنة البصمة: يحصل مهاجم لا يملك سوى `key_id` العلني على جواب مجاني يكشف له حالة المفتاح:

- في الشيفرة التالية يمرّر المهاجم بصمة مزوّرة (`0x0000_0000`) لكنه يحصل على `"revoked"` بدل الخطأ المعتم `"invalid key"`.
- الحل الوحيد هو تنفيذ مقارنة البصمة ثابتة الزمن أولًا قبل قراءة أي حقل حالة أو نطاق.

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

**لماذا يفشل؟** لأن `bad_verify` تفحص `rec.revoked` قبل مطابقة `candidate_digest`، فأعادت `"revoked"` لسرّ مزوّر (`0x0000_0000`)؛ التحقق **`MAC-First`** يرفض فورًا بـ `"invalid key"` قبل أي فحص حالة.

### خطأ قريب (Near-Miss): محاولة بناء سجل مفتاح مغلَّف من خارج وحدته (`E0451`)

لأن حقول السجل المخزَّن خاصة داخل وحدتها، يرفض المترجم أي محاولة لتجاوز بوابة التحليل أو الإصدار وتزوير سجل ببصمة أو حالة ملفّقة وقت الترجمة.

- محاولة تهيئة حقول خاصة من خارج الوحدة تُنتج خطأ الترجمة `E0451` قبل تشغيل أي اختبار.
- هذا الضمان نفسه مثبّت في اختبارات `compile_fail,E0451` داخل `examples/level-05-web-db/src/api_keys.rs` و`exercises/ex-05-web-db/src/api_keys.rs`.

```rust,compile_fail,E0451
mod keys {
    pub struct ApiKeyRecord { digest: [u8; 32], active: bool }
}

// ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع تزوير ApiKeyRecord خارج وحدته
let _forged = keys::ApiKeyRecord { digest: [0u8; 32], active: true };
```

**لماذا يفشل وقت الترجمة؟** لأن المترجم يُصدر `E0451` فورًا عند محاولة الوصول إلى حقول خاصة من خارج `mod keys`، فيحمي ثوابت السجل بالأنواع لا بالانضباط اليدوي.

---

## المصفوفة المقارنة الشاملة لجميع أساليب الوصول والمصادقة الحديثة

| أسلوب الوصول / المصادقة | الآلية الجوهرية | الحالة (`Stateful`/`Stateless`) | مقاومة السرقة وإعادة التشغيل (`Replay`) | الأنسب لـ | حزمة / نمط Rust | أخطر مطب شائع |
| --- | --- | --- | --- | --- | --- | --- |
| **1. API Keys** (بادئة + بصمة) | `sk_live_<id>_<secret>` + `HMAC-SHA256(pepper)` | Stateful (`KeyedTtlStore` + `BlindedKey`) | ضعيفة عند تسريب السرّ (رمز حامل بلا توقيع طلب) | تكاملات M2M بسيطة ومطوّرين | `KeyedTtlStore<ApiKeyDomain, ApiKeyRecord>` + `ApiKeyId`/`OwnerId`/`EnvPrefix`/`ApiKeyStatus`/`VerifiedApiKey<'a>` (`examples/level-05-web-db/src/api_keys.rs`) | تخزين السرّ خامًا أو `HashMap` بلا سقف أو حقول `pub` |
| **2. HMAC Request Signing** | توقيع الطلب المعياري `(method, path, body_hash, timestamp, nonce)` | هجين (كاش `nonce` قصير) | **عالية جدًا** (يربط التوقيع بالحمولة ونافذة زمنية) | APIs عالية الحساسية (مثل AWS SigV4) | `hmac` + `sha2` + `subtle` | نسيان توقيع الـ Query/Body أو غياب نافذة زمنية |
| **3. Bearer: `JWT` vs `PASETO v4`** | رمز موقَّع/مشفّر يحمل المطالبات (`exp`/`aud`/`jti`) | Stateless (مع قائمة إلغاء `jti` اختيارية) | متوسطة (قابل لإعادة الاستخدام إن سُرق حتى `exp`) | APIs موزّعة وOIDC (`JWT`) أو داخلية (`PASETO`) | `jsonwebtoken` / `pasetors` / `token-primitives` | قبول `alg: none` أو خلط `RS256/EdDSA → HS256` |
| **4. `OAuth 2.0` / `OIDC` + `PKCE` + `DPoP`** | تفويض `Auth Code + S256` + ربط الرمز بمفتاح العميل (`DPoP` RFC 9449) | هجين (`Refresh` خادمي + `Access` قصير) | **عالية جدًا مع `DPoP`** (الرمز المسروق لا يعمل بلا المفتاح الخاص) | تطبيقات الويب (SPA/SSR) والجوال وتكامل الهوية | `oauth2` + `openidconnect` + `FromRequestParts` | تعطيل `PKCE` أو حفظ `Refresh Token` في `localStorage` |
| **5. Mutual TLS (`mTLS` / `SPIFFE`)** | مصادقة متبادلة بشهادات X.509 للعميل والخادم (RFC 8705) | Stateless في طبقة النقل (مع تدوير شهادات قصيرة) | **قصوى** (المفتاح الخاص لا يغادر العميل ولا يُرسَل كـ Bearer) | اتصال داخلي بين خدمات مصغّرة (`gRPC`/Mesh) | `rustls` + `tonic` TLS + `SPIFFE/SPIRE` | شهادات طويلة العمر بلا تدوير آلي أو فحص SAN |
| **6. Passkeys / `WebAuthn` (`FIDO2`)** | توقيع تحدّي عشوائي بمفتاح عام/خاص مربوط بنطاق `RP ID` | Stateful (تحدّي `challenge` + عدّاد) | **مقاومة للتصيّد (`Phishing-Resistant`)** بحكم الربط التشفيري بـ Origin | تسجيل دخول البشر في المتصفح والتطبيقات | `webauthn-rs` | عدم فحص `origin`/`rpId` أو قبول إعادة استخدام `challenge` |
| **7. Webhook Signature Verification** | ترويسة `HMAC-SHA256` مع تأطير طول `(timestamp, nonce, raw_body)` | Stateless (مع فحص نافذة زمنية ±5 د وكاش `nonce`) | عالية ضد التزوير وReplay ضمن النافذة | استقبال أحداث غير متزامنة (Stripe/GitHub) | مستخرج `Bytes` واحد + `hmac` + `subtle` | نسيان ربط `nonce` في التوقيع أو تحليل JSON قبل التحقق |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `HMAC-SHA256(pepper, PAE(...))` داخل `KeyedTtlStore` على `SHA-256(secret)` في `HashMap`؟** لأن `Pepper` الخادم المخزَّن في KMS يمنع هجمات القاموس حتى لو تسرّب جدول البصمات، بينما يمنع `PAE` تصادم الحدود بين `(env_prefix, key_id, secret)`، ويمنع `KeyedTtlStore` + `BlindedKey` استنزاف الذاكرة وكشف `key_id` الخام.
- **متى لا تكفي مفاتيح API وحدها؟** مفتاح API يظل **رمز حامل (`Bearer`)**؛ إذا تسرّب عبر سجل وسيط أو بيئة عميل مخترقة، يستطيع المهاجم استخدامه حتى يُلغى. للتعاملات المالية أو الاتصال الداخلي بين الخدمات المصغّرة، انتقل إلى **توقيع الطلبات (`HMAC Request Signing`)** أو **`mTLS`/`SPIFFE`** أو **`DPoP` (RFC 9449)**.

## خطأ شائع

> **الخطأ:** تخزين سجلات مفاتيح API في `HashMap` غير محدود السعة بحقول `pub` وتخصيص `String` عند كل رفض نطاق، أو تجزئة مفاتيح `256-bit` بـ `Argon2id` على كل طلب، أو تدوير مفتاح ملغًى وإعادة إحيائه بنافذة سماح.
> **التصحيح:** استخدم **`KeyedTtlStore` محدود السعة مع حقول خاصة (`compile_fail,E0451`) و`ZeroizeOnDrop`**، و`HMAC-SHA256` مع `Pepper` و`subtle::ConstantTimeEq`، و`ApiKeyError::MissingScope` بصفر تخصيص، وارفض تدوير أي مفتاح منتهٍ أو ملغًى.

## توقّع النتيجة

ماذا يُرجع `rotate_status` إذا حاولنا تدوير مفتاح حالته `ApiKeyStatus::Revoked`؟

```rust
#[derive(Clone, Copy)]
enum ApiKeyStatus { Active { expires_at_unix: Option<u64> }, Revoked }

fn rotate_status(status: ApiKeyStatus, now: u64, grace: u64) -> Result<u64, &'static str> {
    match status {
        ApiKeyStatus::Revoked => Err("cannot rotate revoked key"),
        ApiKeyStatus::Active { expires_at_unix: Some(e) } if now >= e => Err("cannot rotate expired key"),
        ApiKeyStatus::Active { .. } => Ok(now.saturating_add(grace)),
    }
}

let active = rotate_status(ApiKeyStatus::Active { expires_at_unix: None }, 1000, 300);
let revoked = rotate_status(ApiKeyStatus::Revoked, 1000, 300);
println!("{active:?} | {revoked:?}");
// Ok(1300) | Err("cannot rotate revoked key")
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1300) | Err("cannot rotate revoked key")`**؛ تدوير مفتاح ملغًى أو منتهٍ كان سيعيده إلى الحياة أثناء نافذة السماح (`Dual-Active Window`)، ولذلك يحظره التعداد المغلق `ApiKeyStatus` صراحةً.
</details>

## تحدي

قبل تمرير مفتاح API القادم عبر ترويسة `Authorization` إلى مخزن المفاتيح، تحتاج بوابة `HTTP` في المستوى 5 إلى استخراج المفتاح بدقة ومنع اختلاط بيئة الاختبار بالإنتاج وتنقيح الجزء السري قبل كتابة أي سجل.

اكتب دالة `extract_and_redact_bearer(header: &str, expected_env: &str) -> Result<String, &'static str>` تحقق الشروط التالية:

- **تحليل الترويسة والبنية الثلاثية:** تقبل فقط الصيغة `Bearer <env_prefix>_<key_id>_<secret>` وتطابق `env_prefix` مع `expected_env` (`sk_live` أو `sk_test`)، وترفض الفراغات أو الحقول الفارغة.
- **التنقيح الآمن للسجلات:** تعيد نصًا منقّحًا بصيغة `<env_prefix>_<key_id>_***` دون كشف `<secret>` أبدًا.
- **حدود الملكية (دفاع إعادة تشغيل Webhooks):** لبناء مدقّق Webhooks هجومي كامل (`HMAC-SHA256` المسبوق بالطول، نافذة الطابع الزمني، ومخزن `nonce` المحدود)، راجع المرجع الموحّد في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) والتنفيذ الإنتاجي `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs).

<details><summary>الحل المقترح</summary>

```rust
fn extract_and_redact_bearer(header: &str, expected_env: &str) -> Result<String, &'static str> {
    let token = header.strip_prefix("Bearer ").ok_or("missing Bearer scheme")?;
    let expected_prefix = format!("{expected_env}_");
    let rest = token.strip_prefix(&expected_prefix).ok_or("environment prefix mismatch")?;
    let (key_id, secret) = rest.split_once('_').ok_or("malformed API key structure")?;
    if key_id.is_empty() || secret.len() < 16 {
        return Err("invalid key_id or short secret");
    }
    Ok(format!("{expected_env}_{key_id}_***"))
}

let ok = extract_and_redact_bearer("Bearer sk_live_k01_entropy256bit_secret", "sk_live");
assert_eq!(ok, Ok(String::from("sk_live_k01_***")));
assert_eq!(
    extract_and_redact_bearer("Bearer sk_test_k01_entropy256bit_secret", "sk_live"),
    Err("environment prefix mismatch")
);
assert_eq!(
    extract_and_redact_bearer("Basic abc", "sk_live"),
    Err("missing Bearer scheme")
);
println!("API key header extractor & redactor verified");
// API key header extractor & redactor verified
```

</details>

---

- اعتمد هيكلة مفاتيح API ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit`، وأنواعًا محقَّقة (`EnvPrefix`/`ApiKeyId`/`OwnerId`)، وتخزينًا محدود السعة عبر **`KeyedTtlStore`** مع حقول خاصة (`compile_fail,E0451`) و`ZeroizeOnDrop`.
- نفّذ التحقق دائمًا بترتيب **`MAC-First`** وبمقارنة ثابتة الزمن مع خطأ معتم (`InvalidKey`) ورفض نطاق صفريّ التخصيص (`ApiKeyError::MissingScope`)، ودوّر المفاتيح بلا توقف عبر **نافذة ازدواج نشطة** متزامنة مع `prune_expired`.
- اختر أسلوب الوصول وفق نموذج التهديد: **`mTLS`/`SPIFFE`** للخدمات الداخلية، **`OAuth 2.0 + PKCE + DPoP`** للتطبيقات الحساسة، **`WebAuthn`/`Passkeys`** لتسجيل دخول البشر، وتوقيع **`HMAC` على البايتات الخام** لـ Webhooks.

**المصادر:** [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [W3C WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [`docs.rs/hmac`](https://docs.rs/hmac/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/) | **السابق:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) | **الدليل:** [دليل المستوى](./README.md)
