# 6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)

المصادقة المقاومة للتصيّد (`WebAuthn`/`Passkeys`) وتجزئة كلمات المرور المقاومة لـ GPU (`Argon2id` + `Pepper`) تفقدان قيمتهما الأمنية فورًا إذا أغفل الخادم استهلاك التحدّي ذرّيًا أو سمح بإعادة استخدام رموز `TOTP` أو كشف وجود الحساب عبر فروق التوقيت (`User Enumeration`) أو أبقى مسار `Fallback` ضعيفًا كـ `SMS` و`Device Code`.

**خريطة الدرس:** نبدأ بقاعدة حرق التحدّي ذرّيًا (`Burn-First`) قبل فحص `origin` و`UP`/`UV`، ثم نبني محقّق `WebAuthn` (الأصل، التحدّي، و`signCount`) وحارس منع إعادة استخدام `TOTP`، ثم نعرض `Argon2id + Pepper + Dummy Hash`، ثم نفصّل `Passkeys` وتخزين كلمات المرور و`HIBP` ورشّ الكلمات ومزالق `MFA`/`RFC 8628`.

> **حدود الملكية المعمارية في الدورة:** يُكمِّل هذا الدرس [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](01-authentication-identity-and-ato.md) بالتركيز على **`WebAuthn`/`Passkeys`، تجزئة كلمات المرور (`Argon2id` + `Pepper` + `HIBP`)، منع `User Enumeration` و`Password Spraying`، ومزالق `MFA` التشغيلية (`TOTP`/`Push`/`RFC 8628`)**.

- **استرداد الحسابات والروابط السحرية وهوية `M2M`/المؤسسات:** راجع [الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **الحزمة المرجعية:** راجع `WebAuthnVerifier` و`StoredPasskey` ([`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)) و`TotpReplayGuard` ([`totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs)) و`AuthSession` (`NonEmptySecret`، `SessionId`) في [`session.rs`](../examples/level-06-web-security/src/auth/session.rs) و`KeyedTtlStore<D, V>` في [`keyed.rs`](../examples/ttl-store/src/keyed.rs).
- **مختبر البداية (`Starter Lab`):** طبّق تمارين `WebAuthnVerifier` و`TotpReplayGuard` في [`src/modern_auth/webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security modern_auth`.

## لماذا يُحرق تحدّي `WebAuthn` ذرّيًا قبل فحص `origin` و`UP`/`UV`؟

لو قرأ الخادم التحدّي ثم فحص `origin` ثم حذفه لاحقًا، لتمكّن طلبان متزامنان من تمرير التحدّي نفسه (`Concurrent Replay`)، ولتمكّن المهاجم من إعادة تجربة التحدّي بعد فشل الأصل. لذلك نستهلك التحدّي **أولًا** بعملية حذف ذرّية (`HashSet::remove` هنا، و`GETDEL` أو `DELETE ... RETURNING` في الإنتاج):

```rust
use std::collections::HashSet;

fn burn_challenge(pending: &mut HashSet<&'static str>, ch: &str) -> Result<(), &'static str> {
    if !pending.remove(ch) { return Err("unknown or replayed challenge"); }
    Ok(())
}

let mut pending = HashSet::from(["ch-1"]);
assert_eq!(burn_challenge(&mut pending, "ch-1"), Ok(()));
assert!(burn_challenge(&mut pending, "ch-1").is_err());
println!("challenge burned on first use");
// challenge burned on first use
```

## مثال عملي

بعد حرق التحدّي ذرّيًا، يمرّ تأكيد `WebAuthn` بثلاث بوابات متتابعة قبل فتح الجلسة: مطابقة الأصل و`rpIdHash` بزمن ثابت، فرض أعلام حضور وتحقق المستخدم (`UP`/`UV`) من سياسة الخادم، وكشف استنساخ المفتاح عبر `signCount`.

### 1) مطابقة `origin` و`rpIdHash` بزمن ثابت (`ct_eq_32`)

لماذا نتحقق من `origin` و`rpIdHash` معًا؟ لأن `origin` يثبت النطاق الحقيقي في المتصفح ضد التصيّد (`Evilginx`)، و`rpIdHash` (`SHA-256(rpId)`) يثبت أن المفتاح وقّع لنطاقنا بالذات. ونقارن `rpIdHash` بزمن ثابت لمنع تسريب البايتات المطابقة بالتوقيت (وفي الإنتاج نستخدم `subtle::ConstantTimeEq`):

```rust
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }
    std::hint::black_box(diff) == 0
}

fn check_origin_and_rp(origin: &str, expected: &str, rp: &[u8; 32], exp_rp: &[u8; 32]) -> Result<(), &'static str> {
    if origin != expected { return Err("origin mismatch"); }
    if !ct_eq_32(rp, exp_rp) { return Err("rpIdHash mismatch"); }
    Ok(())
}

let rp = [0xAB; 32];
assert_eq!(check_origin_and_rp("https://auth.example.com", "https://auth.example.com", &rp, &rp), Ok(()));
assert!(check_origin_and_rp("https://evil.example", "https://auth.example.com", &rp, &rp).is_err());
println!("origin and rpIdHash verified");
// origin and rpIdHash verified
```

### 2) فرض أعلام `UP`/`UV` وربط المالك من سياسة الخادم لا من العميل

يُبقي الخادم `expected_user_id` وسياسة `require_uv` مخزَّنتين بجانب التحدّي المحترق (`PendingChallenge`) ولا يثق أبدًا بما يرسله العميل؛ وعندما تطلب العملية مصادقة قوية (`require_uv = true`) نرفض أي تأكيد يحمل لمسة زر فقط (`FLAG_UP = 0x01`) دون بصمة أو `PIN` (`FLAG_UV = 0x04`):

```rust
const FLAG_UP: u8 = 0x01; // User Presence (Bit 0)
const FLAG_UV: u8 = 0x04; // User Verification (Bit 2)

fn verify_flags_and_owner(flags: u8, require_uv: bool, claimed_uid: u64, expected_uid: u64) -> Result<(), &'static str> {
    if (flags & FLAG_UP) == 0 { return Err("UP missing"); }
    if require_uv && (flags & FLAG_UV) == 0 { return Err("UV required"); }
    if claimed_uid != expected_uid { return Err("owner mismatch"); }
    Ok(())
}

assert_eq!(verify_flags_and_owner(FLAG_UP | FLAG_UV, true, 7, 7), Ok(()));
assert_eq!(verify_flags_and_owner(FLAG_UP, true, 7, 7), Err("UV required"));
println!("UP/UV and owner gate verified");
// UP/UV and owner gate verified
```

> **حدود المثال المدمج (`std` فقط):** يعزل المقطعان أعلاه بوابات التحدّي والأصل والأعلام؛ أما التحقق التشفيري الكامل من توقيع Ed25519 على بيانات المصادقة فيعمل في [`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs) ويُنفَّذ دائمًا **قبل** تعديل عدّاد التوقيع أو تجميد المفتاح.

### 3) التحصين عند البناء (`StoredPasskey::try_new`) وكشف الاستنساخ عبر `signCount`

قبل تخزين أي مفتاح عام للمستخدم، نحتاج إلى ضمان ثابتٍ واحد: **يستحيل وجود `StoredPasskey` بمفتاح `Ed25519` ضعيف الرتبة أو غير قياسي (`y >= 2^255 - 19`)**.

لو كانت حقول `StoredPasskey` عامة (`pub`)، لاستطاع أي مطوّر بناؤه مباشرةً بقيمة خام وتجاوز فحص المفتاح العام؛ لذلك تبقى الحقول خاصة (بخطأ ترجمة `E0451`)، ويُصبح الباني القابل للفشل **`StoredPasskey::try_new`** البوابة الوحيدة للتحقق مرة واحدة عبر `CanonicalEd25519Key`.

وبذلك يتفادى الخادم إعادة فك ضغط نقطة المنحنى في كل تسجيل دخول، ويضمن أن كل مفتاح مخزَّن صالح تشفيريًا منذ لحظة تسجيله الأولى:

```rust,ignore
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::modern_auth::{StoredPasskey, WebAuthnError, WebAuthnVerifier};

fn register_hw_passkey(v: &mut WebAuthnVerifier, pub_key: [u8; 32]) -> Result<(), WebAuthnError> {
    let passkey = StoredPasskey::try_new(7, pub_key, 10, false)?;
    v.register_credential("cred-hw-1", passkey)
}
```

بعد التحقق من المفتاح عند البناء واجتياز بوابات التحدّي والأصل والأعلام والتوقيع، تحمي الطبقة التالية المفتاح نفسه من **الاستنساخ العتادي**.

إذا استنسخ مهاجم مفتاحًا عتاديًا (`YubiKey`) واستخدمه بتحدٍّ جديد، يكشفه عدّاد التوقيع **`signCount`** لأنه لا يتقدّم عن آخر قيمة مخزَّنة فنجمّد المفتاح نهائيًا (`frozen = true`).

في المقابل، تُبقي مفاتيح **`Passkeys` المتزامنة سحابيًا** (iCloud/Google) العدّاد عند `0` دائمًا، لذا نستثني حالة `0 -> 0` للمفاتيح المتزامنة وحدها:

```rust
mod passkey {
    pub struct CounterGuard { last_count: u32, is_synced: bool, frozen: bool }

    impl CounterGuard {
        pub fn try_new(last_count: u32, is_synced: bool) -> Result<Self, &'static str> {
            if is_synced && last_count != 0 { return Err("synced passkey starts at 0"); }
            Ok(Self { last_count, is_synced, frozen: false })
        }

        pub fn check_counter(&mut self, incoming: u32) -> Result<(), &'static str> {
            if self.frozen { return Err("frozen"); }
            if self.is_synced && self.last_count == 0 && incoming == 0 { return Ok(()); }
            if incoming <= self.last_count {
                self.frozen = true;
                return Err("cloned suspected");
            }
            self.last_count = incoming;
            Ok(())
        }
    }
}

let mut hw = passkey::CounterGuard::try_new(10, false).unwrap();
assert_eq!(hw.check_counter(11), Ok(()));
assert_eq!(hw.check_counter(11), Err("cloned suspected"));
assert_eq!(hw.check_counter(12), Err("frozen")); // يبقى مجمَّدًا حتى لو وصل عدّاد أعلى
println!("signCount clone-freeze verified");
// signCount clone-freeze verified
```

### 4) حارس منع إعادة استخدام `TOTP` وتقييد انحراف الساعة

في عامل `TOTP` الاحتياطي، يبقى الرمز صالحًا 30 ثانية (وأكثر مع انحراف الساعة `skew`). لمنع إعادة استخدامه دون تمكين مهاجم من قفل الضحية بتمرير خطوة مستقبلية بعيدة، نحصر `slot` أولًا داخل النطاق المشبَع `[now_slot - skew, now_slot + skew]` ثم نشترط `slot > prev`:

```rust
use std::collections::HashMap;

fn record_totp_slot(
    high_water: &mut HashMap<&'static str, u64>, dev: &'static str, slot: u64, now: u64, skew: u64,
) -> Result<(), &'static str> {
    if slot < now.saturating_sub(skew) || slot > now.saturating_add(skew) {
        return Err("slot outside clock skew");
    }
    if high_water.get(dev).is_some_and(|&prev| slot <= prev) {
        return Err("TOTP replay");
    }
    high_water.insert(dev, slot);
    Ok(())
}

let mut hw = HashMap::new();
assert_eq!(record_totp_slot(&mut hw, "dev-a", 100, 100, 1), Ok(()));
assert_eq!(record_totp_slot(&mut hw, "dev-a", 100, 100, 1), Err("TOTP replay"));
assert_eq!(record_totp_slot(&mut hw, "dev-a", 110, 100, 1), Err("slot outside clock skew"));
println!("TOTP high-water guard verified");
// TOTP high-water guard verified
```

### 5) تجزئة `Argon2id` مع `Pepper` وتحييد التوقيت (`Dummy Hash`)

لحماية كلمات المرور حتى عند تسريب نسخة كاملة من قاعدة البيانات، نطبّق سرًّا خارج القاعدة (**`Pepper`** محفوظًا في `KMS/HSM`) عبر `HMAC-SHA256` قبل تمرير الناتج إلى **`Argon2id`** بمعاملات OWASP الدنيا (`m = 19_456 KiB`، `t = 2`، `p = 1`، `Version::V0x13`):

```rust,ignore
// [خارجي: يتطلب argon2 و hmac و sha2]
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version, password_hash::SaltString};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn apply_pepper(password: &[u8], pepper_key: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(pepper_key).expect("valid key");
    mac.update(password);
    mac.finalize().into_bytes().into()
}

fn hash_password_argon2id(password: &str, pepper_key: &[u8], salt: &SaltString) -> String {
    let params = Params::new(19_456, 2, 1, Some(32)).expect("valid argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let peppered = apply_pepper(password.as_bytes(), pepper_key);
    argon2.hash_password(&peppered, salt).expect("hash").to_string()
}
```

عند تسجيل الدخول، إذا غاب الحساب وعاد الخادم فورًا خلال `2 ms` بينما يستغرق الحساب الموجود `120 ms`، يكشف المهاجم قائمة الحسابات الصحيحة (**`User Enumeration`**). لذلك نُشغّل `verify_password` دائمًا على `dummy_phc` عند غياب الحساب ونُقيّم `stored_phc.is_some() && ok` بعد انتهاء التحقق.

> **ثابت تطابق المعاملات الإلزامي لـ `dummy_phc`:** يجب توليد `dummy_phc` مسبقًا بـ **نفس معاملات `Argon2id` بالضبط `(m, t, p, version)`** المستخدمة في تجزئات المستخدمين الحقيقيين (مثل `m=19456, t=2, p=1, v=19`)؛ لأن `Argon2::default().verify_password` يقرأ المعاملات من سلسلة `PHC` نفسها، وأي اختلاف في `(m, t, p, version)` بين `dummy_phc` والتجزئات الحقيقية يُعيد فتح قناة التوقيت الجانبية فورًا!

```rust,ignore
// [خارجي: يتطلب argon2]
use argon2::{Argon2, PasswordHash, PasswordVerifier};

fn verify_login_equalized(
    stored_phc: Option<&str>,
    dummy_phc: &str, // يجب توليده بنفس معاملات Argon2id (m, t, p, version) للمستخدمين الحقيقيين تمامًا
    candidate_password: &str,
    pepper_key: &[u8],
) -> bool {
    let target_phc = stored_phc.unwrap_or(dummy_phc);
    let parsed = PasswordHash::new(target_phc).expect("valid phc");
    let peppered = apply_pepper(candidate_password.as_bytes(), pepper_key);
    let ok = Argon2::default().verify_password(&peppered, &parsed).is_ok();
    stored_phc.is_some() && ok
}
```

**توقّع الخطأ القريب:** إذا فحصت الدالة علم حضور المستخدم (`FLAG_UP`) فقط وتجاهلت `require_uv`، ما الأثر الأمني الفوري عند سرقة مفتاح عتادي أو جهاز غير مقفل؟

### خطأ قريب (Near-Miss): الاكتفاء بعلم `UP` وإغفال `UV` عند طلب مصادقة قوية

الاكتفاء بفحص حضور المستخدم (`FLAG_UP`) وتجاهل التحقق البيومتري أو `PIN` (`FLAG_UV`) يسمح لأي شخص يحمل المفتاح العتادي المسروق بتمرير عملية حساسة:

```rust
// ❌ [runtime] قبول تأكيد WebAuthn يحمل UP فقط (لمسة زر) في عملية تتطلب UV (بصمة/PIN)!
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

fn accept_sensitive_webauthn_naive(flags: u8, require_uv: bool) -> bool {
    let _ = require_uv;
    (flags & FLAG_UP) != 0 // خطأ: تجاهل require_uv يخفض Passkey إلى عامل حيازة فقط!
}

let touch_only_flags = FLAG_UP;
assert!(!accept_sensitive_webauthn_naive(touch_only_flags, true), "Accepted UP-only assertion!");
let _ = FLAG_UV;
```

**لماذا يفشل؟** عند إلزام `require_uv = true` (مثل تحويل مالي أو تعديل إعدادات الأمان)، فإن الاكتفاء بعلم `UP` (`0x01`) يعني أن أي شخص سرق المفتاح العتادي أو الجهاز المفتوح يكفيه لمسة زر دون بصمة أو `PIN` (`FLAG_UV = 0x04`)؛ يجب فرض `(flags & FLAG_UV) != 0` صراحةً كلما كانت السياسة تتطلب تحقق المستخدم.

---

## تشريح `WebAuthn` وتجزئة كلمات المرور ومزالق `MFA` (الهجوم، الكشف، والدفاع)

### 1. `WebAuthn` / `FIDO2` / `Passkeys` (المصادقة المقاومة للتصيّد وحدودها)

تعتمد `WebAuthn` على توقيع غير متماثل مربوط تشفيريًا بأصل الموقع (`origin`) داخل المتصفح، مما يُفشل مواقع التصيّد (`Evilginx` / Reverse Proxy Phishing)؛ لكن أخطاء التحقق الخادمي تُسقط هذه الحماية بالكامل:

| ثغرة `WebAuthn` | آلية الاستغلال | الدفاع الصارم على الخادم |
| --- | --- | --- |
| **تجاوز `origin` و`rpIdHash`** | إغفال التحقق من `clientDataJSON.origin` أو تجزئة `SHA-256(rpId)` في `authenticatorData` يسمح بإعادة توجيه تأكيد موقع آخر | مقارنة حرفية لـ `origin` ضد قائمة بيضاء ثابتة + مقارنة `rpIdHash == SHA-256(expected_rp_id)` بزمن ثابت |
| **إغفال التحقق من التوقيع التشفيري** | قبول تأكيد `WebAuthn` بناءً على مطابقة `challenge`/`origin`/`rpIdHash` دون فحص توقيع المفتاح العام يتيح لأي مهاجم تزوير الدخول بمجرد معرفة المعرّفات | التحقق الصارم من توقيع `Ed25519` (`verify_strict`) على `authenticatorData || SHA-256(clientDataJSON)` بالمفتاح العام المسجَّل للمستخدم (ورفض المفاتيح الضعيفة/غير القانونية عند التسجيل) قبل تعديل `signCount` |
| **إعادة استخدام `challenge`** | عدم ربط التحدّي بجلسة وحذفه فور أول تحقق يتيح إعادة إرسال التأكيد (`Assertion Replay`) | توليد تحدّي `CSPRNG` (32 بايت)، TTL قصير (60–120 ثانية)، واستهلاك ذرّي لمرة واحدة (`GETDEL`) |
| **خلط `UP` مقابل `UV`** | الاكتفاء بعلم `UP` (`0x01`: لمسة زر فقط) بدل `UV` (`0x04`: بصمة/FaceID/PIN) يحوّل الـ Passkey من مصادقة ثنائية (`MFA`) إلى عامل حيازة فقط | إلزام `UV=1` (`userVerification: "required"`) في العمليات الحساسة وتصنيف المصادقة الخالية من `UV` كعامل واحد فقط |
| **كشف الاستنساخ بـ `signCount` ومفاتيح Passkeys المتزامنة** | تجاهل تراجع أو ثبات `signCount` يُخفي استنساخ مفتاح عتادي (`YubiKey`)؛ بالمقابل، اشتراط التزايد الصارم يكسر **مفاتيح Passkeys المتزامنة سحابيًا** (iCloud/Google Password Manager) التي تُرسل `signCount == 0` دائمًا | للمفاتيح غير المتزامنة (`last_sign_count > 0` أو `sign_count > 0`): افرض `new_count > stored_count` وجمّد المفتاح عند الفشل. لمفاتيح Passkeys المتزامنة (`stored == 0 && new == 0`): اسمح بها مع تتبّع علم `BE`/`BS` (Backup Eligibility/State) |
| **ربط المفتاح عبر الحسابات (`Cross-Account Binding`)** | قبول `credential_id` صالح دون التحقق من ملكيته لـ `user_id` المستهدَف يسمح لمهاجم بتسجيل مفتاحه ثم تزوير الدخول لحساب آخر | فهرسة `credential_id` بشكل فريد مع `owner_user_id` والتحقق من تطابق المالك قبل قبول التوقيع |
| **هجوم التخفيض (`Fallback Downgrade`)** | إبقاء `SMS OTP` أو أسئلة الأمان أو استرداد البريد الضعيف كبديل متاح دائمًا لحسابات Passkeys يجعل المهاجم يتصيّد الضحية على المسار الأضعف | سياسة **Phishing-Resistant Enforcement**: الحسابات المفعّلة بـ Passkeys/FIDO2 تُعطِّل `SMS` كبديل دخول، وتُلزم مفتاحًا احتياطيًا ثانيًا أو رمز استرداد مشفّرًا عالي الإنتروبيا |

### 2. تجزئة كلمات المرور (`Argon2id` + `Pepper` + `HIBP k-Anonymity`)

| الخوارزمية | المقاومة لـ GPU/ASIC | المزالق الأمنية | الحكم الإنتاجي |
| --- | --- | --- | --- |
| **`MD5` / `SHA-256`** | معدومة (مليارات المحاولات/ثانية على GPU) | غير مصممة لكلمات المرور؛ سريعة جدًا وبلا كلفة ذاكرة | **ممنوع قطعيًا** لتخزين كلمات المرور |
| **`bcrypt`** | متوسطة (ذاكرة ثابتة 4 KiB فقط) | **مأزق اقتطاع 72 بايت (`72-byte truncation`)**: أي كلمة مرور أطول من 72 بايت يُهمَل ما بعدها صمتًا، وبعض التطبيقات تقتطع عند بايت `NUL` (`\0`)! | مقبول للأنظمة القديمة فقط مع `cost >= 12`؛ تجنّبه للأنظمة الجديدة |
| **`Argon2id`** | **عالية جدًا** (Memory-Hard + مقاومة لقنوات التوقيت الجانبية `Argon2i` وGPU `Argon2d`) | يحتاج ضبط الذاكرة (`m`) والتكرارات (`t`) والتوازي (`p`) وحدود التزامن لمنع استنزاف الذاكرة (`DoS`) | **المعيار الذهبي (OWASP / RFC 9106)**: `m>=19 MiB, t>=2, p=1` (أو `46 MiB, t=1`) |

- **`Salt` مقابل `Pepper`:**
  - **`Salt`:** قيمة عشوائية فريدة (`>= 16` بايت) لكل مستخدم تُخزَّن بجانب التجزئة في قاعدة البيانات (`PHC string`)؛ تمنع جداول قوس قزح (`Rainbow Tables`) وتضمن اختلاف تجزئة كلمتي مرور متطابقتين.
  - **`Pepper`:** سرّ عام مشترك لا يُخزَّن أبدًا في قاعدة البيانات بل في `KMS`/`HSM` أو مدير أسرار التطبيق، يُطبَّق عبر `HMAC-SHA256(pepper_key, password)` قبل `Argon2id`. حتى لو سُرقت نسخة احتياطية كاملة من قاعدة البيانات (SQLi / Backup Leak)، يستحيل كسر كلمات المرور دون اختراق `KMS`/`HSM`. يدعم التدوير بتخزين `pepper_version` بجانب التجزئة وإعادة التجزئة عند أول دخول ناجح.
- **فحص الكلمات المسرَّبة عبر `HIBP k-Anonymity`:** عند التسجيل أو تغيير كلمة المرور، نحسب `SHA-1(password)` محليًا بصيغة Hex كبيرة، ونرسل **أول 5 أحرف فقط** إلى `https://api.pwnedpasswords.com/range/{prefix5}`؛ يعيد الخادم قائمة بكل اللواحق (`35` حرفًا) المطابقة لتلك البادئة، ونقارن اللاحقة المتبقية **محليًا** دون أن تغادر كلمة المرور أو تجزئتها الكاملة خادمنا أبدًا (مع ترويسة `Add-Padding: true` لإخفاء حجم الاستجابة).

### 3. تعداد المستخدمين ورشّ كلمات المرور (`User Enumeration` & `Password Spraying`)

- **منع `User Enumeration` عبر التوقيت والرسائل:** إذا استغرق فشل الدخول لحساب غير موجود `2 ms` بينما استغرق فشل كلمة المرور لحساب موجود `120 ms` (زمن `Argon2id`)، يكشف المهاجم قائمة الحسابات الصحيحة إحصائيًا بدقة تقارب 100% حتى لو كانت رسالة الخطأ موحّدة! **الدفاع:** توحيد الرسالة (`Invalid credentials`)، وتنفيذ **حساب `Argon2id` وهمي (`Dummy Hash`)** بنفس المعاملات تمامًا عندما لا يوجد الحساب (كما في دالة `verify_login_equalized` أعلاه).
- **الفرق الجوهري بين `Password Spraying` و`Credential Stuffing`:**
  - **`Password Spraying`:** تجربة **عدد قليل جدًا من كلمات المرور الشائعة** (مثل `Winter2026!`) ضد **آلاف الحسابات** (محاولة واحدة لكل حساب كل ساعة)؛ يتجاوز قفل الحساب (`Account Lockout`) بسهولة!
  - **`Credential Stuffing`:** أتمتة تجربة **أزواج `(email, password)` مسرَّبة** من اختراقات سابقة عبر شبكة بوتات بآلاف عناوين IP؛ يتجاوز التقييد المعتمد على IP وحده (`IP-only Rate Limiting`)!
- **لماذا يفشل القفل على IP فقط أو الحساب فقط؟**
  - قفل IP فقط يفشل ضد شبكات البوتات الموزّعة ويحجب مستخدمي شبكات `NAT`/المؤسسات المشتركة.
  - قفل الحساب الدائم يمكّن المهاجم من شنّ هجوم **حجب دخول (`Login Denial`)** على الضحايا، ولا يوقف `Password Spraying` الذي يبقى تحت عتبة القفل لكل حساب.
- **الدفاع متعدد الأبعاد:** جمع إشارات متعددة: تقييد معدل لكل `(IP, ASN/Subnet)` + لكل حساب مستهدَف + كشف تشتّت `Password Spraying` (عدّاد محاولات فاشلة لنفس تجزئة كلمة المرور المرشَّحة أو نفس البصمة عبر حسابات متعددة)، مع منع كلمات المرور المسرّبة عبر `HIBP`، وتفعيل `Passkeys`/`MFA`، وتدرّج تأخير أسي بدل القفل الدائم.

### 4. مزالق `MFA` الحديثة والدفاعات (`TOTP`, `Backup Codes`, `Push Bombing`, `SMS`, `RFC 8628`)

#### أ. `TOTP` ورموز النسخ الاحتياطي (`Backup Codes`)

- **إعادة استخدام `TOTP` وتسميم الخطوة المستقبلية (`RFC 6238`):**
  - **آلية الخطر:** رمز `TOTP` مشتق من خطوة زمنية `floor(unix_time / 30)` ويبقى صالحًا طوال 30 ثانية (وأكثر عند السماح بانحراف `±1 step`). التقاطه يتيح فتح جلسة ثانية، كما أن قبول خطوة مستقبلية غير مقيَّدة يسمح بتسميم `high_water_slot` وقفل حساب الضحية.
  - **الدفاع (`record_totp_slot` و`TotpReplayGuard::accept_step`):** احصر `slot` أولًا داخل نافذة مشبَعة `[now_slot - skew, now_slot + skew]` عبر `saturating_sub`/`saturating_add`، ثم خزّن آخر خطوة مقبولة لكل جهاز وارفض أي رمز بخطوة `<= prev` كما في `record_totp_slot` أعلاه وفي `TotpReplayGuard::accept_step` ضمن [`src/modern_auth/totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs).
- **رموز النسخ الاحتياطي (`Backup Codes`):** تُولَّد بإنتروبيا عالية (`>= 80` بت، مثل 10 رموز من 8–10 أحرف أبجدية رقمية غير ملتبسة)، **تُخزَّن مجزّأةً (`SHA-256`/`Argon2id`) لا نصًا خامًا**، يُستهلك كل رمز **لمرة واحدة فقط**، وإعادة توليد مجموعة جديدة تُبطل كل الرموز السابقة فورًا.

#### ب. إرهاق المصادقة (`Push Bombing`)، `SMS`، وتصيّد رمز الجهاز (`RFC 8628`)

- **إرهاق المصادقة (`MFA Fatigue / Push Bombing`):** إرسال عشرات إشعارات الموافقة (`Approve / Deny`) إلى هاتف الضحية ليلًا حتى يضغط «موافقة» بالخطأ أو للتخلص من الإزعاج. **الدفاع:** استبدال زر الموافقة البسيط بـ **مطابقة الرقم (`Number Matching`)** (يعرض المتصفح رقمًا من خانتين ويجب إدخاله في تطبيق الهاتف) + عرض **اسم التطبيق، الموقع الجغرافي، ونوع الجهاز** + سقف معدل لإرسال إشعارات Push.
- **ضعف `SMS` و`SIM Swapping`:** رسائل `SMS` غير مشفرة ومعرّضة لهندسة اجتماعية لدى شركات الاتصالات (`SIM Swapping`) وهجمات `SS7`/`Diameter` وتصيّد الوكيل العكسي؛ لا تُعدّ مصادقة قوية للحسابات الحساسة ويجب استبدالها بـ `Passkeys`/`WebAuthn` أو على الأقل `TOTP`/تطبيق مصادقة مع `Number Matching`.
- **تصيّد رمز الجهاز (`OAuth 2.0 Device Authorization Grant — RFC 8628`):**
  - **آلية الهجوم:** يبدأ المهاجم تدفق `Device Code` على عميل شرعي (مثل `Azure CLI` أو `GitHub CLI`)، فيحصل على `user_code` ورابط تحقق رسمي (`https://login.microsoftonline.com/devicelogin`). يُقنع الضحية بإدخال الرمز في الرابط **الرسمي الحقيقي** (فلا تكتشفه فلاتر التصيّد، بل وتتجاوزه حتى مفاتيح `Passkeys`/`FIDO2` لأن الضحية يوقّع على الأصل الحقيقي!). فور موافقة الضحية، يستلم جهاز المهاجم `access_token` و`refresh_token`.
  - **الدفاع:** تعطيل `Device Code Flow` كليًا عبر سياسات `Conditional Access` للمستخدمين الذين لا يحتاجون أجهزة محدودة الإدخال، وحصره بنطاقات/أجهزة مسجّلة ومُدارة فقط، مع تقليص عمر `device_code` وعرض تحذير واضح باسم التطبيق وموقع الطالب.

#### ج. تدوير معرّف الجلسة عند كل انتقال مصادقة وحظر الأسرار الفارغة (`OWASP ASVS V3.2.1`)

حتى لو اجتاز المستخدم `Argon2id` ثم `WebAuthn` أو `TOTP` بنجاح، تبقى فجوة خفية بين الخطوتين: إذا أبقى الخادم معرّف الجلسة الأولي كما هو بعد نجاح كلمة المرور وأجّل التدوير حتى نهاية `MFA`، فإن أي مهاجم زرع معرّف الجلسة قبل الدخول يكتسب فورًا جلسة مصادَقة جزئيًا يستطيع منها استغلال مسارات التحدّي أو شنّ إرهاق `MFA`.

لذلك نفرض قاعدتين متكاملتين على آلة حالة الجلسة في [`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs):

- **التدوير المزدوج بـ `256-bit OS CSPRNG`:** كل انتقال امتياز — التحقق من كلمة المرور **ثم** التحقق من `MFA` — يستهلك الجلسة السابقة بالقيمة ويولّد معرّفًا جديدًا مستقلًا عبر `getrandom::fill` داخل مخزن `Zeroizing<[u8; 32]>` (`64` محرفًا سداسيًا صغيرًا) بحيث يكون `initial_id != pwd_id != mfa_id`.
- **رفض الأسرار والمعرّفات الفارغة عند البناء:** نُغلّف أسرار المدقّقات ومعرّف الجلسة داخل `NonEmptySecret` و`SessionId` (فوق `SecretString` مع `ZeroizeOnDrop` وحجب `Debug`)؛ أي متغيّر بيئة فارغ أو سلسلة مسافات فقط يفشل فورًا بخطأ صريح (`SessionError::EmptySecret` أو `SessionError::EmptySessionId`) قبل وجود أي مدقّق أو جلسة في الذاكرة.

```rust
fn require_non_empty(val: &str) -> Result<&str, &'static str> {
    if val.trim().is_empty() { return Err("empty secret or session id"); }
    Ok(val)
}

assert!(require_non_empty("").is_err());
assert!(require_non_empty("   ").is_err());
let pre_id = require_non_empty("pre-auth-01").unwrap();
let (pwd_id, mfa_id) = ("c0ffee01-after-pwd", "deadbeef-after-mfa");
assert!(pre_id != pwd_id && pwd_id != mfa_id && pre_id != mfa_id);
println!("ASVS V3.2.1 transition ids: distinct=true");
// ASVS V3.2.1 transition ids: distinct=true
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك `Fallback` ضعيف مع `Passkeys`؟** لأن أمان المصادقة يتبع قاعدة **الحلقة الأضعف (Weakest-Link Principle)**؛ وجود `Passkeys` بأعلى معايير `FIDO2` لا يمنع الاستيلاء على الحساب إذا كان `SMS` أو `Device Code` (`RFC 8628`) مفعّلًا كبديل غير مقيَّد.
- **أين تتوقف ضمانات `Dummy Argon2id` و`HIBP`؟**
  - معادلة التوقيت بـ `Dummy Argon2id` تُغلق قناة التوقيت في مسار تسجيل الدخول، لكنها لا تغلق `User Enumeration` في مسار التسجيل أو «نسيت كلمة المرور» ما لم تُوحَّد الاستجابات والتوقيت فيهما أيضًا (مع إرسال البريد بشكل غير متزامن عبر طابور مهام).
  - **`HIBP k-Anonymity`** يحمي الخصوصية بإرسال 5 أحرف فقط، لكنه يتطلب سياسة فشل مدروسة عند تعذّر الوصول لخدمة HIBP (`Fail-Open` مع تسجيل تنبيه أو قائمة محلية مخبّأة لأكثر الكلمات شيوعًا بدل تعطيل التسجيل كليًا).

## خطأ شائع

> **الخطأ:** الاكتفاء بفحص `signCount > stored_count` بشكل أعمى لكل مفاتيح `WebAuthn` (مما يعطّل جميع مستخدمي Passkeys المتزامنة عبر iCloud/Google)، أو قبول خطوات `TOTP` مستقبلية غير مقيَّدة بنافذة انحراف ساعة.
> **التصحيح:** فرّق في `WebAuthn` بين المفاتيح المتزامنة (`stored == 0 && incoming == 0`) والمفاتيح العتادية غير المتزامنة (`incoming > stored` مع تجميد فوري عند الفشل)، وقيّد `TOTP` بنافذة مشبَعة `now_slot ± skew` قبل فحص `slot > high_water_slot`.

## توقّع النتيجة

ما ناتج التحقق من `signCount` في الحالات الثلاث التالية (مفتاح Passkey متزامن بعدّاد `0`، ثم مفتاح عتادي تقدّم عدّاده من `5` إلى `6`، ثم محاولة استنساخ بعدّاد `6` مرة أخرى)؟

```rust
fn check_sign_count(last: u32, incoming: u32, is_synced: bool) -> &'static str {
    if is_synced && last == 0 && incoming == 0 {
        "allow_synced"
    } else if incoming > last {
        "allow_advance"
    } else {
        "freeze_cloned"
    }
}

println!(
    "{} | {} | {}",
    check_sign_count(0, 0, true),
    check_sign_count(5, 6, false),
    check_sign_count(6, 6, false),
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`allow_synced | allow_advance | freeze_cloned`**؛ لأن مفاتيح Passkeys المتزامنة سحابيًا تُبقي `signCount == 0` شرعيًا، بينما أي مفتاح عتادي لا يتقدّم عدّاده (`incoming <= last`) يُعدّ مؤشر استنساخ يستدعي تجميد المفتاح فورًا.
</details>

## تحدي

اكتب هيكل `SprayDetector` في Rust يكتشف هجوم **`Password Spraying`** عندما تتكرر محاولة دخول فاشلة بنفس بصمة كلمة المرور (`password_fp`) عبر `max_distinct_accounts` حسابات مختلفة أو أكثر، وأثبت أن محاولتين فاشلتين على نفس الحساب لا تُطلقان إنذار الرشّ بينما 3 حسابات مختلفة بنفس البصمة تُطلقه فورًا.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::{HashMap, HashSet};

struct SprayDetector { max_accounts: usize, by_fp: HashMap<u64, HashSet<u64>> }

impl SprayDetector {
    fn new(max_accounts: usize) -> Self { Self { max_accounts, by_fp: HashMap::new() } }
    fn record_failed(&mut self, user_id: u64, password_fp: u64) -> bool {
        let targets = self.by_fp.entry(password_fp).or_default();
        targets.insert(user_id);
        targets.len() >= self.max_accounts
    }
}

let mut det = SprayDetector::new(3);
assert!(!det.record_failed(101, 0xDEAD_BEEF));
assert!(!det.record_failed(101, 0xDEAD_BEEF)); // نفس الحساب ليس رشًّا
assert!(!det.record_failed(102, 0xDEAD_BEEF));
assert!(det.record_failed(103, 0xDEAD_BEEF));  // 3 حسابات مختلفة -> إنذار رشّ
println!("Password spraying detector verified");
// Password spraying detector verified
```

</details>

---

- احمِ `WebAuthn`/`Passkeys` بتحقق خادمي شامل (استهلاك `challenge` ذرّيًا أولًا، مطابقة `origin`/`rpIdHash` و`UP`/`UV`، التحقق الصارم من توقيع `Ed25519` على `authenticatorData || SHA-256(clientDataJSON)` قبل تحديث/تجميد `signCount`، وربط المالك) بلا بدائل `SMS` أو `Device Code`.
- خزّن كلمات المرور بـ `Argon2id + Pepper (KMS/HSM)` مع فحص `HIBP k-Anonymity` وتحييد توقيت الدخول بـ `Dummy Hash`، وكافح `Password Spraying` بإشارات متعددة الأبعاد بدل القفل على الحساب أو IP فقط.
- قيّد `TOTP` بنافذة انحراف مشبَعة `now_slot ± skew` فوق `high_water_slot`، واستبدل أزرار موافقة Push البسيطة بـ `Number Matching`، ودوّر معرّف الجلسة بـ `256-bit CSPRNG` عند **كل** انتقال (`verify_password` و`verify_mfa`) مع رفض الأسرار الفارغة عند البناء (`OWASP ASVS V3.2.1`).

**المصادر:** [W3C WebAuthn Specification](https://www.w3.org/TR/webauthn-2/)، [FIDO2 Specifications](https://fidoalliance.org/specifications/)، [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [HIBP Pwned Passwords k-Anonymity API](https://haveibeenpwned.com/API/v3#PwnedPasswords)، [RFC 6238 — TOTP](https://datatracker.ietf.org/doc/html/rfc6238)، [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)، [RFC 9106 — Argon2](https://datatracker.ietf.org/doc/html/rfc9106) | **السابق:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](01-authentication-identity-and-ato.md) | **التالي:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **الدليل:** [دليل المستوى](./README.md)
