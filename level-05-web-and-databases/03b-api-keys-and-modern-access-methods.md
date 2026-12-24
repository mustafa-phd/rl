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

بعد أن أصبحت الركائز الست واضحة، لنجمعها في نموذج صغير خالٍ من التبعيات (`std` فقط) يحافظ على الثوابت الإنتاجية الأربعة في بنية واحدة متماسكة:

- **تغليف السجل:** توضع البنية `KeyRecord` داخل وحدة `mod vault` بحقول خاصة لا يمكن تعديلها أو تزويرها من الخارج.
- **سقف السعة والتقليم:** يرفض `issue` أي مفتاح إضافي عند بلوغ `max_entries` بخطأ `CapacityExceeded`، وتزيل `prune_expired` السجلات المنتهية فقط.
- **تحقق `MAC-First` صفريّ التخصيص:** تُقارَن البصمة بزمن ثابت أولًا، ثم تُفحَص الحالة المغلقة `KeyStatus` والنطاقات بإرجاع `KeyErr::MissingScope` دون أي تخصيص كومة.

```rust
mod vault {
    use std::collections::{HashMap, HashSet};
    use std::hint::black_box;

    // بصمة تعليمية بـ std فقط (في الإنتاج: HMAC-SHA256 فوق PAE كما في examples/level-05-web-db/src/api_keys.rs)
    fn keyed_digest(pepper: u64, env: &str, key_id: &str, secret: &str) -> u64 {
        let mut h = 0xcbf29ce484222325u64 ^ pepper;
        for part in [env.as_bytes(), key_id.as_bytes(), secret.as_bytes()] {
            for b in (part.len() as u64).to_le_bytes().into_iter().chain(part.iter().copied()) {
                h = h.wrapping_mul(0x100000001b3) ^ u64::from(b);
            }
        }
        h
    }

    // مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq`
    fn ct_eq_u64(a: u64, b: u64) -> bool {
        let diff = a.to_le_bytes().iter().zip(b.to_le_bytes()).fold(0u8, |d, (&x, y)| d | black_box(x ^ y));
        black_box(diff) == 0
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyErr { BadFormat, InvalidKey, Revoked, Expired, MissingScope, CapacityExceeded }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum KeyStatus { Active { exp: Option<u64> }, Revoked }

    struct KeyRecord { digest: u64, scopes: HashSet<&'static str>, status: KeyStatus }
    pub struct MiniApiKeyStore { pepper: u64, max_entries: usize, records: HashMap<&'static str, KeyRecord> }

    impl MiniApiKeyStore {
        pub fn with_capacity(pepper: u64, max_entries: usize) -> Self {
            Self { pepper, max_entries, records: HashMap::new() }
        }

        pub fn issue(&mut self, id: &'static str, secret: &str, scopes: &[&'static str], exp: Option<u64>) -> Result<String, KeyErr> {
            if self.records.len() >= self.max_entries { return Err(KeyErr::CapacityExceeded); }
            let digest = keyed_digest(self.pepper, "sk_live", id, secret);
            self.records.insert(id, KeyRecord { digest, scopes: scopes.iter().copied().collect(), status: KeyStatus::Active { exp } });
            Ok(format!("sk_live_{id}_{secret}"))
        }

        pub fn revoke(&mut self, id: &str) {
            if let Some(rec) = self.records.get_mut(id) { rec.status = KeyStatus::Revoked; }
        }

        pub fn prune_expired(&mut self, now: u64) -> usize {
            let before = self.records.len();
            self.records.retain(|_, r| !matches!(r.status, KeyStatus::Active { exp: Some(e) } if now >= e));
            before - self.records.len()
        }

        pub fn verify(&self, raw: &str, req_scope: &str, now: u64) -> Result<&'static str, KeyErr> {
            let (id, secret) = raw.strip_prefix("sk_live_").and_then(|r| r.split_once('_')).ok_or(KeyErr::BadFormat)?;
            let cand = keyed_digest(self.pepper, "sk_live", id, secret);
            let Some((&stored_id, rec)) = self.records.get_key_value(id) else {
                black_box(ct_eq_u64(cand, 0));
                return Err(KeyErr::InvalidKey);
            };
            if !ct_eq_u64(cand, rec.digest) { return Err(KeyErr::InvalidKey); }
            match rec.status {
                KeyStatus::Revoked => return Err(KeyErr::Revoked),
                KeyStatus::Active { exp: Some(e) } if now >= e => return Err(KeyErr::Expired),
                KeyStatus::Active { .. } => {}
            }
            if !rec.scopes.contains(req_scope) { return Err(KeyErr::MissingScope); }
            Ok(stored_id)
        }
    }
}

use vault::{KeyErr, MiniApiKeyStore};
let mut store = MiniApiKeyStore::with_capacity(0x9e37_79b9_7f4a_7c15, 2);
let k1 = store.issue("k01", "entropy256bit_secret_v1_00000000000000000000", &["orders:read"], Some(1300)).unwrap();
let k2 = store.issue("k02", "entropy256bit_secret_v2_00000000000000000000", &["orders:read"], None).unwrap();
assert_eq!(store.issue("k03", "entropy256bit_secret_v3_00000000000000000000", &["orders:read"], None), Err(KeyErr::CapacityExceeded));
assert_eq!(store.verify(&k1, "orders:read", 1200), Ok("k01"));
assert_eq!(store.verify(&k1, "admin:write", 1200), Err(KeyErr::MissingScope));
assert_eq!(store.verify("sk_live_k01_forged_secret", "orders:read", 1300), Err(KeyErr::InvalidKey));
assert_eq!(store.verify(&k1, "orders:read", 1300), Err(KeyErr::Expired));
assert_eq!(store.prune_expired(1300), 1);
store.revoke("k02");
assert_eq!(store.verify(&k2, "orders:read", 1300), Err(KeyErr::Revoked));
println!("Hardened MiniApiKeyStore verified");
// Hardened MiniApiKeyStore verified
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

println!("{:?} | {:?}", rotate_status(ApiKeyStatus::Active { expires_at_unix: None }, 1000, 300), rotate_status(ApiKeyStatus::Revoked, 1000, 300));
// Ok(1300) | Err("cannot rotate revoked key")
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1300) | Err("cannot rotate revoked key")`**؛ تدوير مفتاح ملغًى أو منتهٍ كان سيعيده إلى الحياة أثناء نافذة السماح (`Dual-Active Window`)، ولذلك يحظره التعداد المغلق `ApiKeyStatus` صراحةً.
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

- اعتمد هيكلة مفاتيح API ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit`، وأنواعًا محقَّقة (`EnvPrefix`/`ApiKeyId`/`OwnerId`)، وتخزينًا محدود السعة عبر **`KeyedTtlStore`** مع حقول خاصة (`compile_fail,E0451`) و`ZeroizeOnDrop`.
- نفّذ التحقق دائمًا بترتيب **`MAC-First`** وبمقارنة ثابتة الزمن مع خطأ معتم (`InvalidKey`) ورفض نطاق صفريّ التخصيص (`ApiKeyError::MissingScope`)، ودوّر المفاتيح بلا توقف عبر **نافذة ازدواج نشطة** متزامنة مع `prune_expired`.
- اختر أسلوب الوصول وفق نموذج التهديد: **`mTLS`/`SPIFFE`** للخدمات الداخلية، **`OAuth 2.0 + PKCE + DPoP`** للتطبيقات الحساسة، **`WebAuthn`/`Passkeys`** لتسجيل دخول البشر، وتوقيع **`HMAC` على البايتات الخام** لـ Webhooks.

**المصادر:** [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [W3C WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [`docs.rs/hmac`](https://docs.rs/hmac/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/) | **السابق:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) | **الدليل:** [دليل المستوى](./README.md)
