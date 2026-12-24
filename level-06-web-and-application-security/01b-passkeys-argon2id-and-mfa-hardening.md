# 6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)

المصادقة المقاومة للتصيّد (`WebAuthn`/`Passkeys`) وتجزئة كلمات المرور المقاومة لـ GPU (`Argon2id` + `Pepper`) تفقدان قيمتهما الأمنية فورًا إذا أغفل الخادم استهلاك التحدّي ذرّيًا أو سمح بإعادة استخدام رموز `TOTP` أو كشف وجود الحساب عبر فروق التوقيت (`User Enumeration`) أو أبقى مسار `Fallback` ضعيفًا كـ `SMS` و`Device Code`.

**خريطة الدرس:** نبدأ بقاعدة حرق التحدّي ذرّيًا (`Burn-First`) قبل فحص `origin` و`UP`/`UV`، ثم نبني محقّق `WebAuthn` (الأصل، التحدّي، و`signCount`) وحارس منع إعادة استخدام `TOTP`، ثم نعرض `Argon2id + Pepper + Dummy Hash`، ثم نفصّل `Passkeys` وتخزين كلمات المرور و`HIBP` ورشّ الكلمات ومزالق `MFA`/`RFC 8628`.

> **حدود الملكية المعمارية في الدورة:** يُكمِّل هذا الدرس [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](01-authentication-identity-and-ato.md) بالتركيز على **`WebAuthn`/`Passkeys`، تجزئة كلمات المرور (`Argon2id` + `Pepper` + `HIBP`)، منع `User Enumeration` و`Password Spraying`، ومزالق `MFA` التشغيلية (`TOTP`/`Push`/`RFC 8628`)**.

- **استرداد الحسابات والروابط السحرية وهوية `M2M`/المؤسسات:** راجع [الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **الحزمة المرجعية:** راجع `WebAuthnVerifier` (`StoredPasskey` وتوقيع Ed25519 والأصل عبر `OwnedAuthority` و`ValidatedAuthority` في [`authority-primitives`](../examples/authority-primitives/)) داخل [`src/modern_auth/webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs) و`TotpReplayGuard` في [`src/modern_auth/totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs) و`KeyedTtlStore<D, V>` في [`examples/ttl-store/src/keyed.rs`](../examples/ttl-store/src/keyed.rs).
- **مختبر البداية (`Starter Lab`):** طبّق التمارين في [`src/modern_auth.rs`](../exercises/ex-06-web-security/src/modern_auth.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security modern_auth`.

## لماذا يُحرق تحدّي `WebAuthn` ذرّيًا قبل فحص `origin` و`UP`/`UV`؟

لو قرأ الخادم التحدّي ثم فحص `origin` ثم حذفه لاحقًا، لتمكّن طلبان متزامنان من تمرير التحدّي نفسه (`Concurrent Replay`)، ولتمكّن المهاجم من إعادة تجربة التحدّي بعد فشل الأصل. لذلك نستهلك التحدّي **أولًا** بعملية حذف ذرّية (`HashMap::remove` هنا، و`GETDEL` أو `DELETE ... RETURNING` في الإنتاج):

```rust
use std::collections::HashSet;

fn burn_challenge(pending: &mut HashSet<&'static str>, ch: &str) -> Result<(), &'static str> {
    if !pending.remove(ch) { return Err("unknown or replayed challenge"); }
    Ok(())
}

let mut pending = HashSet::from(["ch-1"]);
assert_eq!(burn_challenge(&mut pending, "ch-1"), Ok(()));
assert!(burn_challenge(&mut pending, "ch-1").is_err()); // محترق فور أول استخدام
```

## مثال عملي: محقّق `WebAuthn`/`Passkeys` وحارس منع إعادة استخدام `TOTP`

نقسّم منظومة المصادقة الحديثة إلى خطوتين متدرجتين لـ `WebAuthn` (استهلاك التحدّي وفحص الأصل/الأعلام، ثم كشف استنساخ `signCount` وتجميد المفتاح)، يليهما حارس `TOTP` وتجزئة `Argon2id + Pepper`:

### 1) استهلاك التحدّي ذرّيًا وفحص الأصل و`rpIdHash` و`UP`/`UV` في `WebAuthn`

```rust
use std::collections::HashMap;

const FLAG_UP: u8 = 0x01; // User Presence (Bit 0)
const FLAG_UV: u8 = 0x04; // User Verification (Bit 2)

// مقارنة تعليمية ثابتة الزمن لـ rpIdHash بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }
    std::hint::black_box(diff) == 0
}

struct PendingChallenge {
    expected_user_id: u64,
    require_uv: bool,
}

// مدخلات العميل فقط؛ سياسة الخادم (require_uv و expected_user_id) لا تُقرأ من العميل أبدًا
struct AssertionHeader<'a> {
    claimed_user_id: u64,
    origin: &'a str,
    rp_id_hash: [u8; 32],
    challenge: &'a str,
    flags: u8,
}

struct ChallengeGate {
    expected_origin: String,
    expected_rp_id_hash: [u8; 32],
    pending: HashMap<String, PendingChallenge>,
}

impl ChallengeGate {
    fn issue(&mut self, challenge: &str, expected_user_id: u64, require_uv: bool) {
        self.pending.insert(challenge.into(), PendingChallenge { expected_user_id, require_uv });
    }

    fn verify_and_burn(&mut self, input: &AssertionHeader<'_>) -> Result<u64, &'static str> {
        // استهلاك التحدّي ذرّيًا أولًا (قبل origin/rpIdHash) لمنع Replay وإحراقه عند أي فشل
        let pending = self.pending.remove(input.challenge).ok_or("unknown or replayed challenge")?;
        if input.origin != self.expected_origin { return Err("origin mismatch"); }
        if !ct_eq_32(&input.rp_id_hash, &self.expected_rp_id_hash) { return Err("rpIdHash mismatch"); }
        if (input.flags & FLAG_UP) == 0 { return Err("user presence (UP) flag missing"); }
        if pending.require_uv && (input.flags & FLAG_UV) == 0 {
            return Err("user verification (UV) required");
        }
        if input.claimed_user_id != pending.expected_user_id {
            return Err("credential does not belong to claimed account");
        }
        Ok(pending.expected_user_id)
    }
}

fn main() {
    let rp_hash = [0xAB; 32];
    let mut gate = ChallengeGate {
        expected_origin: "https://auth.example.com".into(),
        expected_rp_id_hash: rp_hash,
        pending: HashMap::new(),
    };
    gate.issue("ch-1", 7, true);
    let ok = AssertionHeader {
        claimed_user_id: 7, origin: "https://auth.example.com",
        rp_id_hash: rp_hash, challenge: "ch-1", flags: FLAG_UP | FLAG_UV,
    };
    assert_eq!(gate.verify_and_burn(&ok), Ok(7));
    assert_eq!(gate.verify_and_burn(&ok), Err("unknown or replayed challenge"));

    // فشل origin يُحرق التحدّي فورًا فلا يُعاد استخدامه لاحقًا
    gate.issue("ch-2", 7, true);
    let bad_origin = AssertionHeader { origin: "https://evil.example", challenge: "ch-2", ..ok };
    assert_eq!(gate.verify_and_burn(&bad_origin), Err("origin mismatch"));
    assert_eq!(gate.verify_and_burn(&AssertionHeader { challenge: "ch-2", ..ok }), Err("unknown or replayed challenge"));
    println!("WebAuthn challenge burn & origin/UV gate passed");
    // WebAuthn challenge burn & origin/UV gate passed
}
```

- **تفكيك الصياغة (`pending.remove` أولًا + `PendingChallenge`):** حذف التحدّي ذرّيًا **قبل** فحص `origin` و`rpIdHash` (في الإنتاج عبر `GETDEL` في Redis أو `DELETE ... RETURNING` في قاعدة البيانات) يحرقه فور أول محاولة ويمنع سباقات إعادة الإرسال المتوازية (`Concurrent Replay`)، كما يُبقي `expected_user_id` وسياسة `require_uv` على الخادم بدل الثقة بمدخلات العميل.
- **مقارنة `rpIdHash` بثبات الزمن (`ct_eq_32`):** تمنع تسريب بايتات مطابقة تجزئة النطاق عبر فروق التوقيت (وتُستبدل بـ `subtle::ConstantTimeEq` في الإنتاج).
- **حدود المثال المدمج (`std` فقط) مقابل الحزمة المرجعية:** يعزل المقطع أعلاه بوابات التحدّي والأصل وتجزئة النطاق وأعلام `FLAG_UP`/`FLAG_UV` دون تبعيات خارجية؛ أما التحقق التشفيري الكامل من توقيع Ed25519 على `authenticator_data || SHA-256(client_data_json)` وتخزين `public_key` المُحقَّق في `StoredPasskey` فيعمل في [`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs).
- **لماذا لا يكفي التحقق من التحدّي وحده؟** إذا استنسخ مهاجم مفتاحًا عتاديًا واستخدمه بتحدٍّ جديد شرعي، فلن يكشفه `ChallengeGate`؛ هنا يأتي دور تتبّع `signCount` في الخطوة التالية.

### 2) كشف استنساخ المفتاح عبر `signCount` وتجميده مع استثناء `Passkeys` المتزامنة

```rust
use std::collections::HashMap;

struct StoredPasskey {
    owner_user_id: u64,
    last_sign_count: u32,
    is_synced_passkey: bool,
    frozen: bool,
}

fn verify_credential_state(
    creds: &mut HashMap<&'static str, StoredPasskey>,
    cred_id: &str,
    expected_user_id: u64,
    sign_count: u32,
) -> Result<(), &'static str> {
    let stored = creds.get_mut(cred_id).ok_or("unknown credential")?;
    if stored.frozen { return Err("credential is frozen due to suspected cloning"); }
    if stored.owner_user_id != expected_user_id {
        return Err("credential does not belong to claimed account");
    }
    // استثناء مفاتيح Passkeys المتزامنة التي تُبقي signCount == 0 دائمًا
    if stored.is_synced_passkey && stored.last_sign_count == 0 && sign_count == 0 {
        return Ok(());
    }
    if sign_count <= stored.last_sign_count {
        stored.frozen = true; // تجميد المفتاح فورًا عند اشتباه الاستنساخ
        return Err("cloned authenticator suspected (signCount did not advance)");
    }
    stored.last_sign_count = sign_count;
    Ok(())
}

fn main() {
    let mut creds = HashMap::from([
        ("cred-hw-1", StoredPasskey { owner_user_id: 7, last_sign_count: 10, is_synced_passkey: false, frozen: false }),
        ("cred-sync", StoredPasskey { owner_user_id: 7, last_sign_count: 0, is_synced_passkey: true, frozen: false }),
    ]);

    assert_eq!(verify_credential_state(&mut creds, "cred-sync", 7, 0), Ok(()));
    assert_eq!(verify_credential_state(&mut creds, "cred-hw-1", 7, 11), Ok(()));
    // عدم تقدّم signCount يجمّد المفتاح نهائيًا حتى لو جاء تأكيد لاحق بعدّاد أعلى
    assert_eq!(
        verify_credential_state(&mut creds, "cred-hw-1", 7, 11),
        Err("cloned authenticator suspected (signCount did not advance)")
    );
    assert_eq!(
        verify_credential_state(&mut creds, "cred-hw-1", 7, 12),
        Err("credential is frozen due to suspected cloning")
    );
    println!("WebAuthn signCount freeze & synced passkey check passed");
    // WebAuthn signCount freeze & synced passkey check passed
}
```

### 3) حارس منع إعادة استخدام `TOTP` وتقييد نافذة انحراف الساعة

**نقطة فحص بين `WebAuthn` و`TOTP`:**
- **التوقيع قبل تعديل `signCount` والتجميد:** في التنفيذ الإنتاجي (`webauthn.rs`) يتحقق الخادم من توقيع `Ed25519` على `authenticatorData || SHA-256(clientDataJSON)` **قبل** تحديث `last_sign_count` أو ضبط `frozen = true`؛ هكذا يُحرق التحدّي عند التوقيع المزوّر دون تمكين مهاجم من تجميد مفتاح الضحية.
- **ثبات التجميد (`stored.frozen = true`):** بمجرد فشل تقدّم `signCount` لمفتاح عتادي، يبقى المفتاح مجمَّدًا نهائيًا حتى لو وصل تأكيد لاحق بعدّاد أعلى (`12`) إلى أن يتدخل المستخدم لإلغائه وإعادة التسجيل.
- **استثناء `Passkeys` المتزامنة:** المفاتيح المتزامنة سحابيًا (iCloud/Google Password Manager) تُبقي `signCount == 0` دائمًا ولا تُجمَّد عند `0 -> 0`.
- **ماذا عن عامل `TOTP` الاحتياطي؟** يحتاج كل جهاز تتبّع آخر خطوة زمنية مقبولة (`slot > prev` في `OtpWindowTracker::record_slot` عبر `high_water_slot`) لمنع إعادة استخدام رمز واحد خلال نافذة الـ 30 ثانية، مع تقييد `skew` لمنع تسميم الحالة.

```rust
use std::collections::HashMap;

struct OtpWindowTracker {
    high_water_slot: HashMap<&'static str, u64>,
}

impl OtpWindowTracker {
    fn new() -> Self { Self { high_water_slot: HashMap::new() } }

    fn record_slot(
        &mut self,
        device_id: &'static str,
        slot: u64,
        now_slot: u64,
        skew: u64,
    ) -> Result<(), &'static str> {
        let min_slot = now_slot.saturating_sub(skew);
        let max_slot = now_slot.saturating_add(skew);
        if slot < min_slot || slot > max_slot {
            return Err("OTP slot outside allowed clock skew");
        }
        if let Some(&prev) = self.high_water_slot.get(device_id) {
            if slot <= prev {
                return Err("OTP replay within same or older window");
            }
        }
        self.high_water_slot.insert(device_id, slot);
        Ok(())
    }
}

fn main() {
    let mut tracker = OtpWindowTracker::new();
    assert_eq!(tracker.record_slot("dev-a", 58_000_100, 58_000_100, 1), Ok(()));
    assert_eq!(
        tracker.record_slot("dev-a", 58_000_100, 58_000_100, 1),
        Err("OTP replay within same or older window")
    );
    // رفض نافذة مستقبلية بعيدة يمنع تسميم high_water_slot وقفل الجهاز
    assert_eq!(
        tracker.record_slot("dev-a", 58_000_110, 58_000_100, 1),
        Err("OTP slot outside allowed clock skew")
    );
    assert_eq!(tracker.record_slot("dev-a", 58_000_101, 58_000_100, 1), Ok(()));
    println!("OTP window tracker verified");
    // OTP window tracker verified
}
```

### 4) تجزئة `Argon2id` مع `Pepper` وتحييد التوقيت (`User Enumeration`)

**ثوابت الانتقال من `TOTP` إلى تخزين كلمات المرور (`Argon2id`):**
- **منع قفل الضحية بتسميم `high_water_slot`:** رفض `slot` خارج `[now_slot - skew, now_slot + skew]` في `OtpWindowTracker::record_slot` يمنع مهاجمًا من تمرير خطوة مستقبلية تقفل تسجيل دخول المستخدم لاحقًا (راجع الاختبارات الكاملة في [`tests/modern_auth_integration.rs`](../examples/level-06-web-security/tests/modern_auth_integration.rs)).
- **دور `Pepper` قبل `Argon2id`:** حساب `HMAC-SHA256(pepper_key, password)` بمفتاح محفوظ في `KMS/HSM` يفصل سرّ التطبيق عن نسخة قاعدة البيانات المسرَّبة.
- **معادلة التوقيت (`Dummy Hash`):** تشغيل `Argon2id` دائمًا حتى عند غياب الحساب (`stored_phc.unwrap_or(dummy_phc)`) يسدّ ثغرة `User Enumeration` الزمنية؛ وفي الإنتاج تُفحص أول 5 أحرف فقط من `SHA-1` أمام واجهة `HIBP` دون إرسال كلمة المرور.

```rust,ignore
// [خارجي: يتطلب argon2 و hmac و sha2]
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use argon2::password_hash::SaltString;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn apply_pepper(password: &[u8], pepper_key: &[u8]) -> [u8; 32] {
    // ✅ تطبيق Pepper عبر HMAC-SHA256 بمفتاح مخزَّن في KMS/HSM قبل Argon2id
    let mut mac = HmacSha256::new_from_slice(pepper_key).expect("valid key");
    mac.update(password);
    mac.finalize().into_bytes().into()
}

fn hash_password_argon2id(password: &str, pepper_key: &[u8], salt: &SaltString) -> String {
    // توصية OWASP الدنيا: m=19 MiB (19456 KiB), t=2, p=1 (أو m=46 MiB, t=1, p=1)
    let params = Params::new(19_456, 2, 1, Some(32)).expect("valid argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let peppered = apply_pepper(password.as_bytes(), pepper_key);
    argon2.hash_password(&peppered, salt).expect("hash").to_string()
}

fn verify_login_equalized(
    stored_phc: Option<&str>,
    dummy_phc: &str,
    candidate_password: &str,
    pepper_key: &[u8],
) -> bool {
    // ✅ حساب Argon2id دائمًا (حتى لو لم يوجد المستخدم) لمعادلة زمن الاستجابة ومنع User Enumeration
    let target_phc = stored_phc.unwrap_or(dummy_phc);
    let parsed = PasswordHash::new(target_phc).expect("valid phc");
    let peppered = apply_pepper(candidate_password.as_bytes(), pepper_key);
    let ok = Argon2::default().verify_password(&peppered, &parsed).is_ok();
    stored_phc.is_some() && ok
}
```

**نقطة فحص قبل الخطأ القريب:**
- **معاملات `OWASP` الدنيا لـ `Argon2id`:** ضبط `m = 19 MiB` و`t = 2` و`p = 1` (مع `Version::V0x13`) يرفع كلفة الهجوم بـ `GPU`/`ASIC` مع زمن تحقق مقبول للخادم.
- **ترتيب التقييم بلا قصر دائرة:** إرجاع `stored_phc.is_some() && ok` بعد انتهاء `verify_password` يضمن أن المسار غير الموجود يدفع نفس تكلفة `Argon2id` تمامًا.
- **توقّع الخطأ القريب:** إذا فحصت الدالة علم حضور المستخدم (`FLAG_UP`) فقط وتجاهلت `require_uv`، ما الأثر الأمني الفوري عند سرقة مفتاح عتادي أو جهاز غير مقفل؟

### خطأ قريب (Near-Miss): الاكتفاء بعلم `UP` وإغفال `UV` عند طلب مصادقة قوية

```rust
// ❌ [runtime] قبول تأكيد WebAuthn يحمل UP فقط (لمسة زر) في عملية تتطلب UV (بصمة/PIN)!
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

fn accept_sensitive_webauthn_naive(flags: u8, require_uv: bool) -> bool {
    let _ = require_uv;
    (flags & FLAG_UP) != 0 // خطأ: تجاهل require_uv يخفض Passkey إلى عامل حيازة فقط!
}

let touch_only_flags = FLAG_UP;
assert!(
    !accept_sensitive_webauthn_naive(touch_only_flags, true),
    "Accepted UP-only assertion when UV was required!"
);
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
| **إغفال التحقق من التوقيع التشفيري** | قبول تأكيد `WebAuthn` بناءً على مطابقة `challenge`/`origin`/`rpIdHash` دون فحص توقيع المفتاح العام يتيح لأي مهاجم تزوير الدخول بمجرد معرفة المعرّفات | التحقق الصارم من توقيع `Ed25519` (`verify_strict`) على `authenticatorData || SHA-256(clientDataJSON)` بمفتاح `StoredPasskey` المسجَّل (ورفض المفاتيح الضعيفة/غير القانونية عند التسجيل) قبل تعديل `signCount` |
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
  - **الدفاع (`OtpWindowTracker`):** احصر `slot` أولًا داخل نافذة مشبَعة `[now_slot - skew, now_slot + skew]` عبر `saturating_sub`/`saturating_add`، ثم خزّن `high_water_slot` لكل جهاز وارفض في `record_slot` أي رمز بخطوة `<= high_water_slot`.
- **رموز النسخ الاحتياطي (`Backup Codes`):** تُولَّد بإنتروبيا عالية (`>= 80` بت، مثل 10 رموز من 8–10 أحرف أبجدية رقمية غير ملتبسة)، **تُخزَّن مجزّأةً (`SHA-256`/`Argon2id`) لا نصًا خامًا**، يُستهلك كل رمز **لمرة واحدة فقط**، وإعادة توليد مجموعة جديدة تُبطل كل الرموز السابقة فورًا.

#### ب. إرهاق المصادقة (`Push Bombing`)، `SMS`، وتصيّد رمز الجهاز (`RFC 8628`)

- **إرهاق المصادقة (`MFA Fatigue / Push Bombing`):** إرسال عشرات إشعارات الموافقة (`Approve / Deny`) إلى هاتف الضحية ليلًا حتى يضغط «موافقة» بالخطأ أو للتخلص من الإزعاج. **الدفاع:** استبدال زر الموافقة البسيط بـ **مطابقة الرقم (`Number Matching`)** (يعرض المتصفح رقمًا من خانتين ويجب إدخاله في تطبيق الهاتف) + عرض **اسم التطبيق، الموقع الجغرافي، ونوع الجهاز** + سقف معدل لإرسال إشعارات Push.
- **ضعف `SMS` و`SIM Swapping`:** رسائل `SMS` غير مشفرة ومعرّضة لهندسة اجتماعية لدى شركات الاتصالات (`SIM Swapping`) وهجمات `SS7`/`Diameter` وتصيّد الوكيل العكسي؛ لا تُعدّ مصادقة قوية للحسابات الحساسة ويجب استبدالها بـ `Passkeys`/`WebAuthn` أو على الأقل `TOTP`/تطبيق مصادقة مع `Number Matching`.
- **تصيّد رمز الجهاز (`OAuth 2.0 Device Authorization Grant — RFC 8628`):**
  - **آلية الهجوم:** يبدأ المهاجم تدفق `Device Code` على عميل شرعي (مثل `Azure CLI` أو `GitHub CLI`)، فيحصل على `user_code` ورابط تحقق رسمي (`https://login.microsoftonline.com/devicelogin`). يُقنع الضحية بإدخال الرمز في الرابط **الرسمي الحقيقي** (فلا تكتشفه فلاتر التصيّد، بل وتتجاوزه حتى مفاتيح `Passkeys`/`FIDO2` لأن الضحية يوقّع على الأصل الحقيقي!). فور موافقة الضحية، يستلم جهاز المهاجم `access_token` و`refresh_token`.
  - **الدفاع:** تعطيل `Device Code Flow` كليًا عبر سياسات `Conditional Access` للمستخدمين الذين لا يحتاجون أجهزة محدودة الإدخال، وحصره بنطاقات/أجهزة مسجّلة ومُدارة فقط، مع تقليص عمر `device_code` وعرض تحذير واضح باسم التطبيق وموقع الطالب.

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

اكتب هيكل `SprayDetector` في Rust يكتشف هجوم **`Password Spraying`** عندما تتكرر محاولة دخول فاشلة بنفس بصمة كلمة المرور (`password_fp`) عبر `max_distinct_accounts` حسابات مختلفة أو أكثر، واختبره في `main` بإثبات أن محاولتين فاشلتين على نفس الحساب لا تُطلقان إنذار الرشّ بينما 3 حسابات مختلفة بنفس البصمة تُطلقه فورًا.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::{HashMap, HashSet};

struct SprayDetector {
    max_distinct_accounts: usize,
    accounts_per_password: HashMap<u64, HashSet<u64>>,
}

impl SprayDetector {
    fn new(max_distinct_accounts: usize) -> Self {
        Self { max_distinct_accounts, accounts_per_password: HashMap::new() }
    }

    fn record_failed_login(&mut self, user_id: u64, password_fp: u64) -> bool {
        let targets = self.accounts_per_password.entry(password_fp).or_default();
        targets.insert(user_id);
        targets.len() >= self.max_distinct_accounts
    }
}

fn main() {
    let mut detector = SprayDetector::new(3);
    // محاولتان فاشلتان على نفس الحساب ليستا Password Spraying
    assert!(!detector.record_failed_login(101, 0xDEAD_BEEF));
    assert!(!detector.record_failed_login(101, 0xDEAD_BEEF));
    // تجربة نفس كلمة المرور على 3 حسابات مختلفة تُطلق كشف الرشّ فورًا
    assert!(!detector.record_failed_login(102, 0xDEAD_BEEF));
    assert!(detector.record_failed_login(103, 0xDEAD_BEEF));
    println!("Password spraying detector verified");
    // Password spraying detector verified
}
```

</details>

---

- احمِ `WebAuthn`/`Passkeys` بتحقق خادمي شامل (استهلاك `challenge` ذرّيًا أولًا، مطابقة `origin`/`rpIdHash` و`UP`/`UV`، التحقق الصارم من توقيع `Ed25519` على `authenticatorData || SHA-256(clientDataJSON)` قبل تحديث/تجميد `signCount`، وربط المالك) بلا بدائل `SMS` أو `Device Code`.
- خزّن كلمات المرور بـ `Argon2id + Pepper (KMS/HSM)` مع فحص `HIBP k-Anonymity` وتحييد توقيت الدخول بـ `Dummy Hash`، وكافح `Password Spraying` بإشارات متعددة الأبعاد بدل القفل على الحساب أو IP فقط.
- قيّد `TOTP` بنافذة انحراف مشبَعة `now_slot ± skew` فوق `high_water_slot`، واستبدل أزرار موافقة Push البسيطة بـ `Number Matching`.

**المصادر:** [W3C WebAuthn Specification](https://www.w3.org/TR/webauthn-2/)، [FIDO2 Specifications](https://fidoalliance.org/specifications/)، [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [HIBP Pwned Passwords k-Anonymity API](https://haveibeenpwned.com/API/v3#PwnedPasswords)، [RFC 6238 — TOTP](https://datatracker.ietf.org/doc/html/rfc6238)، [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)، [RFC 9106 — Argon2](https://datatracker.ietf.org/doc/html/rfc9106) | **السابق:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](01-authentication-identity-and-ato.md) | **التالي:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **الدليل:** [دليل المستوى](./README.md)
