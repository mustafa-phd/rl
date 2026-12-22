# 6.1ب المصادقة الحديثة، استرداد الحسابات، والهوية المؤسسية (`WebAuthn`, `Recovery`, `MFA` & `Enterprise Identity`)

المصادقة المقاومة للتصيّد (`WebAuthn`/`Passkeys`) تفقد قيمتها الأمنية بالكامل إذا تركت بابًا خلفيًا ضعيفًا في **استرداد الحساب (`Account Recovery`)** أو **الروابط السحرية (`Magic Links`)** أو **إعادة استخدام رموز `TOTP`** أو **ربط الهويات المؤسسية (`SCIM`/`OAuth`/`Remember-Me`)**؛ فالمهاجم لا يكسر أقوى طبقة تشفير في النظام، بل يستغل أضعف مسار بديل يصل إلى الجلسة الصالحة.

**خريطة الدرس:** نبدأ بنموذج عملي موحّد في Rust يطبّق التحقق الصارم من تأكيدات `WebAuthn`، وفصل نطاق رموز الاسترداد بالأنواع المختومة (`Typestate`)، وحارس منع إعادة استخدام `TOTP`؛ ثم نفكّك صياغة Rust الأمنية من المبادئ الأولى مع نموذج `Argon2id + Pepper + HIBP k-Anonymity`؛ ثم نشرح بعمق الهجوم والكشف والدفاع عبر المجالات السبعة: `WebAuthn`/`FIDO2`/`Passkeys`، استرداد الحساب، الروابط السحرية والدعوات والتحقق من البريد، تجزئة كلمات المرور و`HIBP`، تعداد المستخدمين ورشّ كلمات المرور، مزالق `MFA` الحديثة وهجوم `Device Code Phishing`، وأنماط الهوية المؤسسية و`M2M` (`API Keys`، `mTLS`/`DPoP`، `OAuth Mix-Up`، `Remember-Me`، `SCIM`، انتحال المدير `Login-As`، و`Kerberos`/`LDAP`/`NTLM`).

> **حدود الملكية المعمارية في الدورة:** يُكمِّل هذا الدرس [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](01-authentication-identity-and-ato.md) (الذي غطّى `JWT` و`SAML` و`Pre-Hijacking` وتثبيت الجلسة وتجاوز خطوة `MFA`) عبر التوسّع في **المصادقة الحديثة بلا كلمة مرور (`WebAuthn`/`Passkeys`)، ومسارات الاسترداد والدعوات، وتخزين كلمات المرور (`Argon2id` + `HIBP`)، ومزالق `MFA` التشغيلية، وأمن الهوية المؤسسية و`M2M`**. أما بناء مستخرجات `Axum`/`Tower` وتدفقات `OIDC` الأساسية فيغطّيه [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، بينما يغطّي البنية السلكية التشفيرية لـ `JOSE`/`PASETO`/`PKCE` [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
>
> **الحزمة العملية والمختبر المرافق:** راجع التنفيذ المرجعي في [`src/modern_auth.rs`](../examples/level-06-web-security/src/modern_auth.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/) (`ScopedToken<S>` + `RecoveryService`، `WebAuthnVerifier`، `TotpReplayGuard`، `RememberMeStore`، و`OAuthMixUpGuard` وفق `RFC 9207`) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security modern_auth`
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق التمارين الخمسة (`ScopedToken<S>`، `WebAuthnVerifier`، `TotpReplayGuard`، `RememberMeStore`، و`OAuthMixUpGuard`) في [`src/modern_auth.rs`](../exercises/ex-06-web-security/src/modern_auth.rs) ضمن `ex-06-web-security` عبر:
> `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security modern_auth`

## مثال عملي: التحقق من `WebAuthn`، رموز استرداد مفصولة النطاق بـ `Typestate`، وحارس `TOTP`

```rust
mod modern_auth {
    use std::collections::{HashMap, HashSet};
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait TokenScope: sealed::Sealed {}

    pub struct EmailVerifyScope;
    pub struct PasswordResetScope;

    impl sealed::Sealed for EmailVerifyScope {}
    impl sealed::Sealed for PasswordResetScope {}
    impl TokenScope for EmailVerifyScope {}
    impl TokenScope for PasswordResetScope {}

    // رمز استرداد مقترن بغرضه وقت الترجمة لمنع Token Purpose Confusion
    pub struct ScopedToken<S: TokenScope> {
        user_id: u64,
        token_id: String,
        _scope: PhantomData<fn() -> S>,
    }

    impl<S: TokenScope> ScopedToken<S> {
        pub fn user_id(&self) -> u64 {
            self.user_id
        }
        pub fn token_id(&self) -> &str {
            &self.token_id
        }
    }

    pub struct RecoveryService {
        used_tokens: HashSet<String>,
        session_versions: HashMap<u64, u64>,
    }

    impl RecoveryService {
        pub fn new() -> Self {
            Self {
                used_tokens: HashSet::new(),
                session_versions: HashMap::new(),
            }
        }

        pub fn issue_email_verify(&self, user_id: u64, id: &str) -> ScopedToken<EmailVerifyScope> {
            ScopedToken {
                user_id,
                token_id: format!("ev:{user_id}:{id}"),
                _scope: PhantomData,
            }
        }

        pub fn issue_password_reset(
            &self,
            user_id: u64,
            id: &str,
        ) -> ScopedToken<PasswordResetScope> {
            ScopedToken {
                user_id,
                token_id: format!("pr:{user_id}:{id}"),
                _scope: PhantomData,
            }
        }

        // يستهلك رمز PasswordResetScope فقط، ويبطل الرمز فورًا، ويرفع session_version لإبطال كل الجلسات النشطة
        pub fn complete_password_reset(
            &mut self,
            token: ScopedToken<PasswordResetScope>,
        ) -> Result<u64, &'static str> {
            if !self.used_tokens.insert(token.token_id) {
                return Err("reset token already consumed");
            }
            let ver = self.session_versions.entry(token.user_id).or_insert(1);
            *ver += 1;
            Ok(*ver)
        }
    }

    // أعلام WebAuthn (Bit 0 = UP, Bit 2 = UV)
    pub const FLAG_UP: u8 = 0x01;
    pub const FLAG_UV: u8 = 0x04;

    pub struct StoredPasskey {
        pub owner_user_id: u64,
        pub last_sign_count: u32,
        pub is_synced_passkey: bool,
    }

    pub struct AssertionInput<'a> {
        pub claimed_user_id: u64,
        pub credential_id: &'a str,
        pub origin: &'a str,
        pub rp_id_hash: [u8; 32],
        pub challenge: &'a str,
        pub flags: u8,
        pub sign_count: u32,
        pub require_uv: bool,
    }

    pub struct WebAuthnVerifier {
        expected_origin: String,
        expected_rp_id_hash: [u8; 32],
        pending_challenges: HashSet<String>,
        credentials: HashMap<String, StoredPasskey>,
    }

    impl WebAuthnVerifier {
        pub fn new(expected_origin: &str, expected_rp_id_hash: [u8; 32]) -> Self {
            Self {
                expected_origin: expected_origin.to_string(),
                expected_rp_id_hash,
                pending_challenges: HashSet::new(),
                credentials: HashMap::new(),
            }
        }

        pub fn register_credential(&mut self, cred_id: &str, key: StoredPasskey) {
            self.credentials.insert(cred_id.to_string(), key);
        }

        pub fn issue_challenge(&mut self, challenge: &str) {
            self.pending_challenges.insert(challenge.to_string());
        }

        pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), &'static str> {
            // 1. التحقق الصارم من الأصل (Origin) وتجزئة معرّف الطرف المعتمِد (rpIdHash)
            if input.origin != self.expected_origin {
                return Err("origin mismatch");
            }
            if input.rp_id_hash != self.expected_rp_id_hash {
                return Err("rpIdHash mismatch");
            }
            // 2. استهلاك التحدّي لمرة واحدة فقط لمنع Replay
            if !self.pending_challenges.remove(input.challenge) {
                return Err("unknown or replayed challenge");
            }
            // 3. فحص أعلام UP (وجود المستخدم) و UV (التحقق البيومتري/PIN عند اللزوم)
            if (input.flags & FLAG_UP) == 0 {
                return Err("user presence (UP) flag missing");
            }
            if input.require_uv && (input.flags & FLAG_UV) == 0 {
                return Err("user verification (UV) required");
            }
            // 4. منع ربط مفتاح عبر الحسابات (Cross-Account Credential Binding)
            let stored = self
                .credentials
                .get_mut(input.credential_id)
                .ok_or("unknown credential")?;
            if stored.owner_user_id != input.claimed_user_id {
                return Err("credential does not belong to claimed account");
            }
            // 5. كشف الاستنساخ عبر signCount (مع استثناء مفاتيح Passkeys المتزامنة التي تُبقي العداد 0)
            if stored.is_synced_passkey && stored.last_sign_count == 0 && input.sign_count == 0 {
                return Ok(());
            }
            if input.sign_count <= stored.last_sign_count {
                return Err("cloned authenticator suspected (signCount did not advance)");
            }
            stored.last_sign_count = input.sign_count;
            Ok(())
        }
    }

    // حارس منع إعادة استخدام TOTP داخل نافذة الـ 30 ثانية نفسها
    pub struct TotpReplayGuard {
        last_accepted_step: HashMap<u64, u64>,
    }

    impl TotpReplayGuard {
        pub fn new() -> Self {
            Self {
                last_accepted_step: HashMap::new(),
            }
        }

        pub fn accept_step(&mut self, user_id: u64, time_step: u64) -> Result<(), &'static str> {
            if let Some(&prev) = self.last_accepted_step.get(&user_id) {
                if time_step <= prev {
                    return Err("TOTP replay within same or older 30s window");
                }
            }
            self.last_accepted_step.insert(user_id, time_step);
            Ok(())
        }
    }
}

use modern_auth::{
    AssertionInput, RecoveryService, StoredPasskey, TotpReplayGuard, WebAuthnVerifier, FLAG_UP,
    FLAG_UV,
};

fn main() {
    // 1. التحقق من WebAuthn (حماية الأصل، التحدّي لمرة واحدة، UV، ربط الحساب، وكشف الاستنساخ)
    let rp_hash = [0xAB; 32];
    let mut verifier = WebAuthnVerifier::new("https://auth.example.com", rp_hash);
    verifier.register_credential(
        "cred-hw-1",
        StoredPasskey {
            owner_user_id: 7,
            last_sign_count: 10,
            is_synced_passkey: false,
        },
    );
    verifier.issue_challenge("ch-991");

    let valid = AssertionInput {
        claimed_user_id: 7,
        credential_id: "cred-hw-1",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: "ch-991",
        flags: FLAG_UP | FLAG_UV,
        sign_count: 11,
        require_uv: true,
    };
    assert_eq!(verifier.verify_assertion(&valid), Ok(()));
    // إعادة إرسال التحدي نفسه تُرفض فورًا
    assert_eq!(
        verifier.verify_assertion(&valid),
        Err("unknown or replayed challenge")
    );

    // 2. فصل نطاق رموز الاسترداد وإبطال الجلسات عند إعادة تعيين كلمة المرور
    let mut recovery = RecoveryService::new();
    let _email_tok = recovery.issue_email_verify(7, "abc");
    assert_eq!(_email_tok.user_id(), 7);
    assert!(_email_tok.token_id().starts_with("ev:"));

    let reset_tok = recovery.issue_password_reset(7, "xyz");
    let new_ver = recovery.complete_password_reset(reset_tok).unwrap();
    assert_eq!(new_ver, 2);

    // 3. منع إعادة استخدام TOTP في نفس خطوة الـ 30 ثانية
    let mut totp = TotpReplayGuard::new();
    assert_eq!(totp.accept_step(7, 58_000_100), Ok(()));
    assert_eq!(
        totp.accept_step(7, 58_000_100),
        Err("TOTP replay within same or older 30s window")
    );
    assert_eq!(totp.accept_step(7, 58_000_101), Ok(()));
    println!("modern_auth checks passed (session_version={new_ver})");
}
```

### تفكيك صياغة Rust الأمنية من المبادئ الأولى

- **`ScopedToken<S: TokenScope>` مع `mod sealed` و`PhantomData<fn() -> S>`:** يُلزم المترجم بالفصل الصارم بين غرض الرمز (`EmailVerifyScope` مقابل `PasswordResetScope`)؛ يستحيل تمرير رمز تفعيل بريد إلكتروني إلى دالة إعادة تعيين كلمة المرور، مع استهلاك الرمز بالقيمة (`token`) بحيث لا يمكن إعادة استخدامه في الشيفرة، إلى جانب `used_tokens` على الخادم ورفع `session_version` لإبطال كل الجلسات النشطة فورًا.
- **حذف التحدّي قبل متابعة التحقق (`pending_challenges.remove`):** استهلاك التحدّي ذرّيًا من المخزن (في الإنتاج عبر `GETDEL` في Redis أو معاملة `DELETE ... RETURNING` في قاعدة البيانات) يمنع سباقات إعادة الإرسال المتوازية (`Concurrent Replay`).
- **تجزئة `Argon2id` مع `Pepper` وفحص `HIBP k-Anonymity` وتحييد التوقيت:** في الإنتاج نستخدم حزم `argon2` و`hmac`/`sha2` لحساب تجزئة وهمية (`Dummy Hash`) عند عدم وجود الحساب، وإرسال أول 5 أحرف فقط من `SHA-1` لكلمة المرور إلى واجهة `HIBP` دون كشف كلمة المرور أبدًا:

```rust,ignore
// [خارجي: يتطلب argon2 و hmac و sha2 و reqwest]
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use argon2::password_hash::SaltString;
use hmac::{Hmac, Mac};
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

### خطأ قريب (Near-Miss): خلط نطاق رموز الاسترداد (`Token Purpose Confusion`)

```rust
mod recovery {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }
    pub trait TokenScope: sealed::Sealed {}

    pub struct EmailVerifyScope;
    pub struct PasswordResetScope;
    impl sealed::Sealed for EmailVerifyScope {}
    impl sealed::Sealed for PasswordResetScope {}
    impl TokenScope for EmailVerifyScope {}
    impl TokenScope for PasswordResetScope {}

    pub struct ScopedToken<S: TokenScope> {
        _user_id: u64,
        _scope: PhantomData<fn() -> S>,
    }

    pub fn issue_email_verify(user_id: u64) -> ScopedToken<EmailVerifyScope> {
        ScopedToken { _user_id: user_id, _scope: PhantomData }
    }

    pub fn complete_password_reset(_token: ScopedToken<PasswordResetScope>) {}
}

fn main() {
    let email_token = recovery::issue_email_verify(42);
    // ❌ محاولة استغلال رمز تفعيل البريد الإلكتروني لتنفيذ إعادة تعيين كلمة المرور!
    recovery::complete_password_reset(email_token); // E0308: expected `ScopedToken<PasswordResetScope>`, found `ScopedToken<EmailVerifyScope>`
}
```

**لماذا يفشل؟** المترجم يرفض الكود بـ `E0308`؛ في الأنظمة التي تولّد رموزًا عشوائية أو `JWT` موحّدة وتخزّنها في جدول واحد دون حقل `purpose` مقيَّد صراحةً (أو دون فصل مفاتيح التوقيع لكل غرض)، يستطيع المهاجم أخذ رمز `Email Verification` أو `Magic Link` وتمريره إلى نقطة `/reset-password` لتغيير كلمة مرور الضحية.

---

## تشريح المصادقة الحديثة، الاسترداد، والهوية المؤسسية (الهجوم، الكشف، والدفاع)

### 1. `WebAuthn` / `FIDO2` / `Passkeys` (المصادقة المقاومة للتصيّد وحدودها)

تعتمد `WebAuthn` على توقيع غير متماثل مربوط تشفيريًا بأصل الموقع (`origin`) داخل المتصفح، مما يُفشل مواقع التصيّد (`Evilginx` / Reverse Proxy Phishing)؛ لكن أخطاء التحقق الخادمي تُسقط هذه الحماية بالكامل:

| ثغرة `WebAuthn` | آلية الاستغلال | الدفاع الصارم على الخادم |
| --- | --- | --- |
| **تجاوز `origin` و`rpIdHash`** | إغفال التحقق من `clientDataJSON.origin` أو تجزئة `SHA-256(rpId)` في `authenticatorData` يسمح بإعادة توجيه تأكيد موقع آخر | مقارنة حرفية لـ `origin` ضد قائمة بيضاء ثابتة + مقارنة `rpIdHash == SHA-256(expected_rp_id)` بزمن ثابت |
| **إعادة استخدام `challenge`** | عدم ربط التحدّي بجلسة وحذفه فور أول تحقق يتيح إعادة إرسال التأكيد (`Assertion Replay`) | توليد تحدّي `CSPRNG` (32 بايت)، TTL قصير (60–120 ثانية)، واستهلاك ذرّي لمرة واحدة (`GETDEL`) |
| **خلط `UP` مقابل `UV`** | الاكتفاء بعلم `UP` (`0x01`: لمسة زر فقط) بدل `UV` (`0x04`: بصمة/FaceID/PIN) يحوّل الـ Passkey من مصادقة ثنائية (`MFA`) إلى عامل حيازة فقط | إلزام `UV=1` (`userVerification: "required"`) في العمليات الحساسة وتصنيف المصادقة الخالية من `UV` كعامل واحد فقط |
| **كشف الاستنساخ بـ `signCount` ومفاتيح Passkeys المتزامنة** | تجاهل تراجع أو ثبات `signCount` يُخفي استنساخ مفتاح عتادي (`YubiKey`)؛ بالمقابل، اشتراط التزايد الصارم يكسر **مفاتيح Passkeys المتزامنة سحابيًا** (iCloud/Google Password Manager) التي تُرسل `signCount == 0` دائمًا | للمفاتيح غير المتزامنة (`last_sign_count > 0` أو `sign_count > 0`): افرض `new_count > stored_count` وجمّد المفتاح عند الفشل. لمفاتيح Passkeys المتزامنة (`stored == 0 && new == 0`): اسمح بها مع تتبّع علم `BE`/`BS` (Backup Eligibility/State) |
| **ربط المفتاح عبر الحسابات (`Cross-Account Binding`)** | قبول `credential_id` صالح دون التحقق من ملكيته لـ `user_id` المستهدَف يسمح لمهاجم بتسجيل مفتاحه ثم تزوير الدخول لحساب آخر | فهرسة `credential_id` بشكل فريد مع `owner_user_id` والتحقق من تطابق المالك قبل قبول التوقيع |
| **هجوم التخفيض (`Fallback Downgrade`)** | إبقاء `SMS OTP` أو أسئلة الأمان أو استرداد البريد الضعيف كبديل متاح دائمًا لحسابات Passkeys يجعل المهاجم يتصيّد الضحية على المسار الأضعف | سياسة **Phishing-Resistant Enforcement**: الحسابات المفعّلة بـ Passkeys/FIDO2 تُعطِّل `SMS` كبديل دخول، وتُلزم مفتاحًا احتياطيًا ثانيًا أو رمز استرداد مشفّرًا عالي الإنتروبيا |

### 2. استرداد الحساب وإعادة تعيين كلمة المرور (`Account Recovery`)

- **تسميم ترويسة `Host` / `X-Forwarded-Host` (`Host Header Poisoning`):** عند توليد رابط الاسترداد ديناميكيًا من ترويسة الطلب (`format!("https://{host}/reset?token={tok}")`)، يرسل المهاجم `Host: attacker.example` لبريد الضحية؛ فور نقر الضحية، يُرسل الرمز السري مباشرة إلى خادم المهاجم. **الدفاع:** بناء الروابط حصرًا من ثابت إعدادات (`CANONICAL_PUBLIC_ORIGIN`) وتجاهل `Host`/`X-Forwarded-Host` تمامًا.
- **رموز غير أحادية الاستخدام أو طويلة العمر:** رمز استرداد يبقى صالحًا 24 ساعة أو لا يُبطل بعد الاستخدام يوسّع نافذة الاستيلاء. **الدفاع:** إنتروبيا `256-bit` (`CSPRNG`)، تخزين تجزئة `SHA-256` للرمز في القاعدة لا النص الخام، TTL قصير (10–15 دقيقة)، إبطال فوري عند أول استخدام أو عند طلب رمز جديد.
- **إغفال إبطال الجلسات ورموز التحديث (`Session & Refresh Token Invalidation`):** إذا غيّر الضحية كلمة مروره بعد اختراق، وبقيت جلسات المهاجم و`Refresh Tokens` صالحة، يظل المهاجم داخل الحساب! **الدفاع:** رفع `session_version` للمستخدم وإبطال كافة `Refresh Tokens` وجلسات الأجهزة النشطة ذرّيًا داخل نفس معاملة تحديث كلمة المرور.
- **خلط غرض الرمز (`Token Purpose / Domain Confusion`):** استخدام نفس مولّد الرموز أو نفس مفتاح توقيع `JWT` لـ `email_verify` و`magic_link` و`password_reset`. **الدفاع:** فصل نطاق صريح (`purpose` / `aud` + بادئة نوعية ومفاتيح مشتقة منفصلة بـ `HKDF` + فرض `Typestate` كما في المثال العملي).

### 3. الروابط السحرية، التحقق من البريد، والدعوات (`Magic Links`, `Email Verification` & `Invites`)

- **استهلاك الماسحات الأمنية لروابط `GET` (`Email Scanner Pre-fetching`):** بوابات أمن البريد (Microsoft Defender Safe Links، Proofpoint، Mimecast) تزور الروابط داخل الرسائل تلقائيًا بطلب `GET` لفحصها؛ إذا كان الرابط السحري أو رابط التفعيل يُنفّذ تسجيل الدخول أو يستهلك الرمز على `GET`، يُبطل الماسح الرابط قبل أن يفتحه المستخدم (أو يفتح جلسة داخل صندوق فحص). **الدفاع:** صفحة `GET` تعرض زر تأكيد فقط ولا تغيّر الحالة، وتنفيذ الاستهلاك وإنشاء الجلسة يحدث حصرًا عبر طلب **`POST`** محمي برمز `CSRF` (نموذج التفعيل ثنائي الخطوات).
- **خطأ تفسير `email_verified` كسلسلة نصية صادقة (`CVE-2026-55075`):** عند استقبال حقل `email_verified` من مزوّد هوية خارجي أو مدخل JSON ضعيف التنميط كسلسلة `"false"` بدل `bool`، فإن التحويل المتساهل (`truthy` في لغات ديناميكية أو محلّل مخصّص) يُقيّم أي سلسلة غير فارغة — بما فيها `"false"` — على أنها `true`! **الدفاع في Rust:** تنميط صارم (`email_verified: bool` مع `serde` بدون محوّل string-to-bool، ورفض أي نوع غير `bool` صريحًا).
- **سباق تبديل البريد الإلكتروني (`Email Swap / Race Condition`):** يبدأ المهاجم تغيير البريد إلى بريد الضحية أو يرسل طلبين متزامنين لتبديل البريد والتحقق منه فيرتبط رمز التحقق بالبريد الجديد غير المُثبت. **الدفاع:** تخزين `(pending_email, token_hash, expires_at)` مقترنًا بالبريد المستهدَف بالذات داخل معاملة `SERIALIZABLE` أو قفل صف `SELECT ... FOR UPDATE`، وإلغاء أي رمز معلّق عند بدء طلب تغيير جديد.
- **اختطاف الدعوات (`Invite Hijacking`):**
  1. تسجيل مسبق لبريد غير موثّق (`victim@corp.com`) قبل وصول دعوة المنظمة، ثم قبول الدعوة تلقائيًا للحساب الذي يتحكم به المهاجم.
  2. تسريب رمز دعوة قابل للتخمين أو غير مقترن ببريد المدعو، مما يسمح لأي حساب آخر بقبولها والانضمام للمنظمة.
  - **الدفاع:** ربط رمز الدعوة تشفيريًا بـ `CanonicalEmail` المدعو و`tenant_id` والدور، واشتراط إثبات ملكية البريد (أو مصادقة `OIDC/SAML` موثّقة) قبل تفعيل العضوية.

### 4. تجزئة كلمات المرور (`Argon2id` + `Pepper` + `HIBP k-Anonymity`)

| الخوارزمية | المقاومة لـ GPU/ASIC | المزالق الأمنية | الحكم الإنتاجي |
| --- | --- | --- | --- |
| **`MD5` / `SHA-256`** | معدومة (مليارات المحاولات/ثانية على GPU) | غير مصممة لكلمات المرور؛ سريعة جدًا وبلا كلفة ذاكرة | **ممنوع قطعيًا** لتخزين كلمات المرور |
| **`bcrypt`** | متوسطة (ذاكرة ثابتة 4 KiB فقط) | **مأزق اقتطاع 72 بايت (`72-byte truncation`)**: أي كلمة مرور أطول من 72 بايت يُهمَل ما بعدها صمتًا، وبعض التطبيقات تقتطع عند بايت `NUL` (`\0`)! | مقبول للأنظمة القديمة فقط مع `cost >= 12`؛ تجنّبه للأنظمة الجديدة |
| **`Argon2id`** | **عالية جدًا** (Memory-Hard + مقاومة لقنوات التوقيت الجانبية `Argon2i` وGPU `Argon2d`) | يحتاج ضبط الذاكرة (`m`) والتكرارات (`t`) والتوازي (`p`) وحدود التزامن لمنع استنزاف الذاكرة (`DoS`) | **المعيار الذهبي (OWASP / RFC 9106)**: `m>=19 MiB, t>=2, p=1` (أو `46 MiB, t=1`) |

- **`Salt` مقابل `Pepper`:**
  - **`Salt`:** قيمة عشوائية فريدة (`>= 16` بايت) لكل مستخدم تُخزَّن بجانب التجزئة في قاعدة البيانات (`PHC string`)؛ تمنع جداول قوس قزح (`Rainbow Tables`) وتضمن اختلاف تجزئة كلمتي مرور متطابقتين.
  - **`Pepper`:** سرّ عام مشترك لا يُخزَّن أبدًا في قاعدة البيانات بل في `KMS`/`HSM` أو مدير أسرار التطبيق، يُطبَّق عبر `HMAC-SHA256(pepper_key, password)` قبل `Argon2id`. حتى لو سُرقت نسخة احتياطية كاملة من قاعدة البيانات (SQLi / Backup Leak)، يستحيل كسر كلمات المرور دون اختراق `KMS`/`HSM`. يدعم التدوير بتخزين `pepper_version` بجانب التجزئة وإعادة التجزئة عند أول دخول ناجح.
- **فحص الكلمات المسرَّبة عبر `HIBP k-Anonymity`:** عند التسجيل أو تغيير كلمة المرور، نحسب `SHA-1(password)` محليًا بصيغة Hex كبيرة، ونرسل **أول 5 أحرف فقط** إلى `https://api.pwnedpasswords.com/range/{prefix5}`؛ يعيد الخادم قائمة بكل اللواحق (`35` حرفًا) المطابقة لتلك البادئة، ونقارن اللاحقة المتبقية **محليًا** دون أن تغادر كلمة المرور أو تجزئتها الكاملة خادمنا أبدًا (مع ترويسة `Add-Padding: true` لإخفاء حجم الاستجابة).

### 5. تعداد المستخدمين ورشّ كلمات المرور (`User Enumeration` & `Password Spraying`)

- **منع `User Enumeration` عبر التوقيت والرسائل:** إذا استغرق فشل الدخول لحساب غير موجود `2 ms` بينما استغرق فشل كلمة المرور لحساب موجود `120 ms` (زمن `Argon2id`)، يكشف المهاجم قائمة الحسابات الصحيحة إحصائيًا بدقة تقارب 100% حتى لو كانت رسالة الخطأ موحّدة! **الدفاع:** توحيد الرسالة (`Invalid credentials`)، وتنفيذ **حساب `Argon2id` وهمي (`Dummy Hash`)** بنفس المعاملات تمامًا عندما لا يوجد الحساب (كما في دالة `verify_login_equalized` أعلاه).
- **الفرق الجوهري بين `Password Spraying` و`Credential Stuffing`:**
  - **`Password Spraying`:** تجربة **عدد قليل جدًا من كلمات المرور الشائعة** (مثل `Winter2026!`) ضد **آلاف الحسابات** (محاولة واحدة لكل حساب كل ساعة)؛ يتجاوز قفل الحساب (`Account Lockout`) بسهولة!
  - **`Credential Stuffing`:** أتمتة تجربة **أزواج `(email, password)` مسرَّبة** من اختراقات سابقة عبر شبكة بوتات بآلاف عناوين IP؛ يتجاوز التقييد المعتمد على IP وحده (`IP-only Rate Limiting`)!
- **لماذا يفشل القفل على IP فقط أو الحساب فقط؟**
  - قفل IP فقط يفشل ضد شبكات البوتات الموزّعة ويحجب مستخدمي شبكات `NAT`/المؤسسات المشتركة.
  - قفل الحساب الدائم يمكّن المهاجم من شنّ هجوم **حجب دخول (`Login Denial`)** على الضحايا، ولا يوقف `Password Spraying` الذي يبقى تحت عتبة القفل لكل حساب.
- **الدفاع متعدد الأبعاد:** جمع إشارات متعددة: تقييد معدل لكل `(IP, ASN/Subnet)` + لكل حساب مستهدَف + كشف تشتّت `Password Spraying` (عدّاد محاولات فاشلة لنفس تجزئة كلمة المرور المرشَّحة أو نفس البصمة عبر حسابات متعددة)، مع منع كلمات المرور المسرّبة عبر `HIBP`، وتفعيل `Passkeys`/`MFA`، وتدرّج تأخير أسي بدل القفل الدائم.

### 6. مزالق `MFA` الحديثة والدفاعات (`TOTP`, `Backup Codes`, `Push Bombing`, `SMS`, `RFC 8628`)

- **إعادة استخدام `TOTP` داخل نافذة الـ 30 ثانية:** رمز `TOTP` (`RFC 6238`) مشتق من خطوة زمنية `floor(unix_time / 30)` ويبقى صالحًا رياضيًا طوال 30 ثانية (وأكثر عند السماح بانحراف ساعة `±1 step`). إذا التقط مهاجم الرمز، يمكنه استخدامه فورًا لفتح جلسة ثانية! **الدفاع:** تخزين `last_accepted_step` لكل مستخدم ورفض أي رمز بخطوة `<= last_accepted_step` (كما في `TotpReplayGuard`).
- **رموز النسخ الاحتياطي (`Backup Codes`):** تُولَّد بإنتروبيا عالية (`>= 80` بت، مثل 10 رموز من 8–10 أحرف أبجدية رقمية غير ملتبسة)، **تُخزَّن مجزّأةً (`SHA-256`/`Argon2id`) لا نصًا خامًا**، يُستهلك كل رمز **لمرة واحدة فقط**، وإعادة توليد مجموعة جديدة تُبطل كل الرموز السابقة فورًا.
- **إرهاق المصادقة (`MFA Fatigue / Push Bombing`):** إرسال عشرات إشعارات الموافقة (`Approve / Deny`) إلى هاتف الضحية ليلًا حتى يضغط «موافقة» بالخطأ أو للتخلص من الإزعاج. **الدفاع:** استبدال زر الموافقة البسيط بـ **مطابقة الرقم (`Number Matching`)** (يعرض المتصفح رقمًا من خانتين ويجب إدخاله في تطبيق الهاتف) + عرض **اسم التطبيق، الموقع الجغرافي، ونوع الجهاز** + سقف معدل لإرسال إشعارات Push.
- **ضعف `SMS` و`SIM Swapping`:** رسائل `SMS` غير مشفرة ومعرّضة لهندسة اجتماعية لدى شركات الاتصالات (`SIM Swapping`) وهجمات `SS7`/`Diameter` وتصيّد الوكيل العكسي؛ لا تُعدّ مصادقة قوية للحسابات الحساسة ويجب استبدالها بـ `Passkeys`/`WebAuthn` أو على الأقل `TOTP`/تطبيق مصادقة مع `Number Matching`.
- **تصيّد رمز الجهاز (`OAuth 2.0 Device Authorization Grant — RFC 8628`):**
  - **آلية الهجوم:** يبدأ المهاجم تدفق `Device Code` على عميل شرعي (مثل `Azure CLI` أو `GitHub CLI`)، فيحصل على `user_code` ورابط تحقق رسمي (`https://login.microsoftonline.com/devicelogin`). يُقنع الضحية بإدخال الرمز في الرابط **الرسمي الحقيقي** (فلا تكتشفه فلاتر التصيّد، بل وتتجاوزه حتى مفاتيح `Passkeys`/`FIDO2` لأن الضحية يوقّع على الأصل الحقيقي!). فور موافقة الضحية، يستلم جهاز المهاجم `access_token` و`refresh_token`.
  - **الدفاع:** تعطيل `Device Code Flow` كليًا عبر سياسات `Conditional Access` للمستخدمين الذين لا يحتاجون أجهزة محدودة الإدخال، وحصره بنطاقات/أجهزة مسجّلة ومُدارة فقط، مع تقليص عمر `device_code` وعرض تحذير واضح باسم التطبيق وموقع الطالب.

### 7. أنماط الهوية المؤسسية و`M2M` (`Enterprise & Machine-to-Machine Identity`)

- **تصميم مفاتيح `API Keys` الاحترافي** (المعمارية الكاملة بست ركائز وتنفيذها في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)):
  1. **بادئة وهيكلة ثلاثية (`sk_live_<key_id>_<secret>`):** تمكّن الماسحات الآلية (`GitHub Secret Scanning` / `gitleaks`) من كشف التسريب وإبطاله تلقائيًا، وتتيح البحث المفهرس بـ `key_id` دون كشف السرّ.
  2. **إنتروبيا عالية:** `>= 256` بت من `CSPRNG`؛ يُعرض المفتاح الخام للمستخدم **مرة واحدة فقط عند الإنشاء**.
  3. **تخزين مفتاحي مؤطَّر والتحقق `MAC-First`:** لا تخزّن السرّ الخام ولا تكتفِ بـ `SHA-256` عارٍ؛ خزّن **`HMAC-SHA256(server_pepper, PAE([env_prefix, key_id, secret]))`** داخل `Zeroizing<Vec<u8>>` لمنع غموض اللصق، وتحقّق من الـ **`MAC` أولًا بزمن ثابت (`subtle::ConstantTimeEq`) قبل** فحص `revoked` أو `expires_at` أو `scopes` لمنع كاشف الحالة (`State Oracle`).
  4. **أقل صلاحية والتدوير:** ربط كل مفتاح بـ **Scopes** دقيقة وتاريخ انتهاء (`expires_at`) مع نافذة تداخل (`Dual-Active Rotation`) للتدوير بلا توقّف.
- **رموز مقترنة بالمرسِل (`Sender-Constrained Tokens`: `mTLS` و`DPoP — RFC 9449`)** (راجع تشريح البنية السلكية والتحقق الكامل في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) والتكامل في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)):
  - **`mTLS` (`RFC 8705`):** ربط الرمز ببصمة شهادة العميل `cnf.x5t#S256` على مستوى TLS لاتصالات خدمة-لخدمة (`M2M`).
  - **`DPoP` (`RFC 9449`):** إثبات حيازة مفتاح خاص غير قابل للتصدير (`WebCrypto`/`TPM`) عبر ترويسة `DPoP` الموقَّعة وربطها ببصمة `cnf.jkt` داخل رمز الوصول، فلا يعمل الرمز المسروق دون المفتاح الخاص.
- **هجوم خلط مزوّدي `OAuth` (`OAuth Mix-Up` و`RFC 9207`):** في تطبيق يدعم عدة مزوّدي هوية (`IdP A` موثوق و`IdP B` مخترَق أو خبيث)، يخدع المهاجم العميل ليبدأ التدفق عند `IdP B` لكنه يغيّر وجهة البدء إلى `IdP A`؛ يعود الضحية بـ `authorization code` من `IdP A`، فيرسله العميل بالخطأ إلى `token endpoint` الخاص بـ `IdP B` فيسرق المهاجم الرمز! **الدفاع:** تفعيل **معرّف المصدِر `iss` (`RFC 9207`)** في استجابة `redirect_uri` والتحقق من تطابقه الحرفي مع `issuer` المحفوظ في جلسة التدفق، أو تخصيص `redirect_uri` مستقل لكل `IdP`.
- **آلية «تذكّرني» (`Remember-Me`: `Selector + Hashed Validator`):**
  - تخزين كوكي بالشكل `selector:validator` (حيث `selector` عشوائي 128-bit للبحث المفهرس في القاعدة، و`validator` عشوائي 256-bit يُخزَّن في القاعدة كتجزئة `SHA-256` فقط).
  - عند الدخول، نبحث بـ `selector` ثم نقارن `SHA-256(provided_validator)` بالمخزَّن بـ **مقارنة ثابتة الزمن (`Constant-Time`)**؛ عند النجاح نُدوّر `validator` فورًا.
  - **كشف السرقة (`Theft Detection`):** إذا تطابق `selector` لكن `validator` لم يطابق (لأن المهاجم أو الضحية دوّره مسبقًا)، نعتبر السلسلة مخترَقة فنُبطل **كافة** جلسات «تذكّرني» لهذا المستخدم وننبهه فورًا.
- **أمن التزويد المؤسسي (`SCIM 2.0`):**
  - **تأخّر إلغاء التزويد (`Deprovisioning Lag`):** بقاء جلسات الموظف المقال أو مفاتيح API الخاصة به نشطة ساعات أو أيامًا بعد تعطيله في `Okta`/`Entra ID`. **الدفاع:** معالجة `PATCH /Users/{id} {active: false}` بإبطال فوري للجلسات و`Refresh Tokens` و`API Keys` الشخصية.
  - **تصعيد الصلاحيات عبر `SCIM`:** ثقة عمياء بحقول `roles`/`groups` أو السماح لمفتاح `SCIM` لمستأجر بتعديل مستخدمي مستأجر آخر. **الدفاع:** عزل `tenant_id` صارم لكل رمز `SCIM` ومنع `SCIM` من منح صلاحية `Platform Super-Admin`.
- **انتحال المدير (`Admin Impersonation / Login-As`):** لدعم العملاء بأمان دون كسر المساءلة:
  1. **سجل تدقيق ثنائي الفاعل (`Dual-Principal Audit Trail`):** تسجيل `(actor_admin_id, subject_user_id, ticket_id, reason)` في كل عملية (تُقابل `act` claim في `RFC 8693`).
  2. **عمر قصير جدًا (`Short TTL`):** 15–30 دقيقة بلا تجديد تلقائي.
  3. **منع تصعيد الصلاحيات (`No Privilege Escalation`):** لا يُسمح لموظف دعم بانتحال `Super-Admin` أو تعديل إعدادات `MFA`/كلمة المرور/مفاتيح API الخاصة بالضحية.
  4. **إعادة مصادقة `MFA` حديثة (`Step-Up Auth`):** إلزام المدير بإثبات `WebAuthn/UV` حديث قبل بدء الانتحال، مع شريط مرئي واضح وزر خروج فوري.
- **مخاطر أدلّة الهوية المؤسسية (`Kerberos`, `LDAP`, `NTLM`):**
  - **`NTLM` (`Pass-the-Hash` و`NTLM Relay`):** `NTLM` يعتمد على تحدّي-استجابة بتجزئة `NT Hash` غير المملَّحة؛ سرقة التجزئة تكفي للمصادقة مباشرة (`Pass-the-Hash`)، وغياب توقيع القناة يسمح بإعادة توجيه المصادقة إلى خوادم أخرى (`NTLM Relay` نحو `LDAP`/`SMB`/`ADCS`). **الدفاع:** تعطيل `NTLM` لصالح `Kerberos`، وفرض `SMB Signing` و`LDAP Signing + Channel Binding (EPA)`.
  - **`Kerberos` (`Kerberoasting` و`Golden/Silver Ticket`):** استخراج تذاكر `TGS` لحسابات خدمات ذات كلمات مرور ضعيفة وكسرها دون اتصال (`Kerberoasting`). **الدفاع:** استخدام `gMSA` (حسابات خدمات مدارة بكلمات مرور 240 بايت تدور تلقائيًا)، وتفعيل `AES-256` فقط وتعطيل `RC4`، وحماية حساب `krbtgt` وتدويره دوريًا.
  - **`LDAP`:** فرض `LDAPS` (`TLS 1.3`) أو `StartTLS` مع التحقق من الشهادة، ورفض `Anonymous Bind` و`Unauthenticated Bind` (كلمة مرور فارغة)، وتمرير معاملات البحث عبر تهريب `RFC 4515` لمنع `LDAP Injection`.
- **ربط الحسابات (`Account Linking`) عبر `(iss, sub)` فقط** (كما فصّلناه في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)): معرّف الهوية الوحيد الثابت في `OIDC` هو الثنائية **`(iss, sub)`** (لأن `sub` فريد داخل `iss` واحد فقط). لا تربط حسابات المستخدمين أبدًا بناءً على `email` غير موثّق أو قابل لإعادة التخصيص في المؤسسات (عند استقالة موظف وإعادة منح بريده لموظف جديد، يرث الجديد حساب القديم إذا كان الربط بالبريد!).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك مسار استرداد أو `Fallback` ضعيف؟** لأن أمان المصادقة يتبع قاعدة **الحلقة الأضعف (Weakest-Link Principle)**؛ وجود `Passkeys` بأعلى معايير `FIDO2` لا يمنع الاستيلاء على الحساب إذا كان رابط إعادة تعيين كلمة المرور يسمح بـ `Host Header Poisoning` أو كان `SMS`/`Device Code` مفعّلًا كبديل غير مقيَّد.
- **أين تتوقف ضمانات `Typestate` والبرمجة الآمنة في Rust؟**
  - تضمن Rust استحالة خلط `ScopedToken<EmailVerifyScope>` مع `ScopedToken<PasswordResetScope>` داخل الذاكرة، لكنها **لا تمنع** تسريب الرمز إذا سُجّل في `tracing`/Access Logs عبر معامل استعلام `GET ?token=...` أو أُرسل عبر قناة غير مشفّرة.
  - معادلة التوقيت بـ `Dummy Argon2id` تُغلق قناة التوقيت في مسار تسجيل الدخول، لكنها لا تغلق `User Enumeration` في مسار التسجيل أو «نسيت كلمة المرور» ما لم تُوحَّد الاستجابات والتوقيت فيهما أيضًا (مع إرسال البريد بشكل غير متزامن عبر طابور مهام).
  - **`HIBP k-Anonymity`** يحمي الخصوصية بإرسال 5 أحرف فقط، لكنه يتطلب سياسة فشل مدروسة عند تعذّر الوصول لخدمة HIBP (`Fail-Open` مع تسجيل تنبيه أو قائمة محلية مخبّأة لأكثر الكلمات شيوعًا بدل تعطيل التسجيل كليًا).

## خطأ شائع

> **الخطأ:** الاكتفاء بفحص `signCount > stored_count` بشكل أعمى لكل مفاتيح `WebAuthn` (مما يعطّل جميع مستخدمي Passkeys المتزامنة عبر iCloud/Google)، أو تخزين رمز `Remember-Me` و`API Key` كنص خام في قاعدة البيانات والبحث عنه مباشرة بالمساواة النصية في SQL.
> **التصحيح:** فرّق في `WebAuthn` بين المفاتيح المتزامنة (`stored == 0 && incoming == 0`) والمفاتيح العتادية غير المتزامنة (`incoming > stored`)، واستخدم نمط **`Selector + Hashed Validator`** مع مقارنة ثابتة الزمن وتدوير فوري وكشف سرقة لـ `Remember-Me`، وخزّن مفاتيح API ببصمة **`HMAC-SHA256(pepper, PAE(...))`** مع تحقق **`MAC-First`** ثابت الزمن وبادئة تعريفية واضحة.

## توقّع النتيجة

ماذا سيحدث عند تمرير حقل `email_verified` بقيمة `"false"` (سلسلة نصية كما في `CVE-2026-55075`) إلى محلّل متساهل (`truthy`) مقابل محلّل صارم يقبل القيم المنطقية `bool` فقط؟

```rust
enum JsonVal<'a> {
    Bool(bool),
    Str(&'a str),
}

fn is_verified_naive(val: &JsonVal<'_>) -> bool {
    match val {
        JsonVal::Bool(b) => *b,
        // سلوك شبيه بالتقييم المتساهل (truthy): أي سلسلة غير فارغة تُعامل كـ true!
        JsonVal::Str(s) => !s.is_empty(),
    }
}

fn is_verified_strict(val: &JsonVal<'_>) -> bool {
    matches!(val, JsonVal::Bool(true))
}

fn main() {
    let str_false = JsonVal::Str("false");
    let bool_true = JsonVal::Bool(true);
    println!(
        "str_false: naive={} strict={} | bool_true: strict={}",
        is_verified_naive(&str_false),
        is_verified_strict(&str_false),
        is_verified_strict(&bool_true),
    );
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`str_false: naive=true strict=false | bool_true: strict=true`**؛ لأن السلسلة `"false"` غير فارغة، فتُعامل كقيمة صادقة (`truthy`) في التحليل المتساهل، مما يسمح بربط حساب أو تجاوز التحقق من البريد لبريد غير موثّق (`CVE-2026-55075`). التحليل الصارم بـ `matches!(val, JsonVal::Bool(true))` (أو حقل `email_verified: bool` في `serde`) يرفض أي تمثيل نصي ويغلق الثغرة جذريًا.
</details>

## تحدي

ابنِ هيكل `RememberMeStore` في Rust يطبّق نمط **`Selector + Hashed Validator`** مع **كشف السرقة (`Theft Detection`)**:
1. يقبل `issue(user_id, selector, validator)` ويخزّن بصمة (`hash_validator`) للـ `validator` فقط لا النص الخام.
2. عند استدعاء `authenticate(selector, validator, next_validator)`:
   - إن لم يوجد `selector`: يُعيد `AuthOutcome::Invalid`.
   - إن تطابق `selector` وتطابقت بصمة `validator` بمقارنة ثابتة الزمن: يُدوّر البصمة فورًا إلى `hash_validator(next_validator)` ويُعيد `AuthOutcome::Authenticated(user_id)`.
   - إن تطابق `selector` **وفشلت** مطابقة `validator`: يكتشف سرقة الكوكي، **يُبطل جميع جلسات هذا المستخدم**، ويُعيد `AuthOutcome::TheftDetected(user_id)`.
3. أثبت السيناريوهات الثلاثة (الدخول + التدوير، وكشف السرقة + إبطال كل جلسات المستخدم، ورفض الجلسة الأخرى بعد الإبطال) في `main` باستخدام `assert_eq!`.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
enum AuthOutcome {
    Authenticated(u64),
    TheftDetected(u64),
    Invalid,
}

// دالة تجزئة تعليمية حتمية (في الإنتاج: استعمل SHA-256 أو HMAC-SHA256 من RustCrypto)
fn toy_hash(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in input {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(0x0100_0000_01b3);
    }
    for (i, slot) in out.iter_mut().enumerate() {
        acc ^= (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        acc = acc.wrapping_mul(0x0100_0000_01b3).rotate_left(13);
        *slot = (acc ^ (acc >> 32)) as u8;
    }
    out
}

// تحذير: دالة تعليمية فقط — في الإنتاج استخدم `subtle::ConstantTimeEq`
// لأن المحسِّن (LLVM) قد يحوّل الحلقة اليدوية (XOR/OR) إلى تفرّع مبكر عبر الأهداف.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct RememberEntry {
    user_id: u64,
    validator_hash: [u8; 32],
}

struct RememberMeStore {
    entries: HashMap<String, RememberEntry>,
}

impl RememberMeStore {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn issue(&mut self, user_id: u64, selector: &str, validator: &[u8]) {
        self.entries.insert(
            selector.to_string(),
            RememberEntry {
                user_id,
                validator_hash: toy_hash(validator),
            },
        );
    }

    fn authenticate(
        &mut self,
        selector: &str,
        validator: &[u8],
        next_validator: &[u8],
    ) -> AuthOutcome {
        let candidate_hash = toy_hash(validator);
        let Some(entry) = self.entries.get_mut(selector) else {
            return AuthOutcome::Invalid;
        };

        if ct_eq(&entry.validator_hash, &candidate_hash) {
            let uid = entry.user_id;
            entry.validator_hash = toy_hash(next_validator); // تدوير فوري للـ validator
            AuthOutcome::Authenticated(uid)
        } else {
            let victim_uid = entry.user_id;
            // كشف سرقة: إبطال كافة جلسات Remember-Me لهذا المستخدم فورًا
            self.entries.retain(|_, e| e.user_id != victim_uid);
            AuthOutcome::TheftDetected(victim_uid)
        }
    }
}

fn main() {
    let mut store = RememberMeStore::new();
    store.issue(42, "sel-laptop", b"val-1");
    store.issue(42, "sel-phone", b"val-phone-1");

    // 1. دخول شرعي يُدوّر validator من val-1 إلى val-2
    assert_eq!(
        store.authenticate("sel-laptop", b"val-1", b"val-2"),
        AuthOutcome::Authenticated(42)
    );

    // 2. إعادة استخدام الكوكي المسروق القديم val-1 تكشف السرقة وتبطل كل جلسات المستخدم 42
    assert_eq!(
        store.authenticate("sel-laptop", b"val-1", b"val-evil"),
        AuthOutcome::TheftDetected(42)
    );

    // 3. حتى جلسة الهاتف أُبطلت احترازيًا
    assert_eq!(
        store.authenticate("sel-phone", b"val-phone-1", b"val-phone-2"),
        AuthOutcome::Invalid
    );
    println!("RememberMeStore theft detection verified");
}
```

</details>

---

- احمِ `WebAuthn`/`Passkeys` بتحقق خادمي شامل (`origin`، `rpIdHash`، استهلاك `challenge` لمرة واحدة، التمييز بين `UP`/`UV`، كشف استنساخ `signCount` مع استثناء Passkeys المتزامنة، وربط المفتاح بالمالك)، ولا تترك مسار `Fallback` أو `Device Code` يُضعفها.
- افصل نطاق رموز الاسترداد بالأنواع (`ScopedToken<S>`)، وابنِ الروابط من أصل ثابت (`CANONICAL_PUBLIC_ORIGIN`)، وأبطل كل الجلسات و`Refresh Tokens` عند تغيير كلمة المرور، واستخدم تأكيدًا ثنائي الخطوات بـ `POST` للروابط السحرية، وتنميطًا صارمًا لـ `email_verified: bool`.
- خزّن كلمات المرور بـ `Argon2id + Pepper (KMS/HSM)` مع فحص `HIBP k-Anonymity` وتحييد توقيت الدخول بـ `Dummy Hash`، واربط الهويات المؤسسية بثنائية `(iss, sub)` مع `DPoP`/`mTLS` و`RFC 9207` و`Selector + Hashed Validator` وتدقيق ثنائي الفاعل لانتحال المدير.

**المصادر:** [W3C WebAuthn Specification](https://www.w3.org/TR/webauthn-2/), [FIDO2 Specifications](https://fidoalliance.org/specifications/), [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/), [HIBP Pwned Passwords k-Anonymity API](https://haveibeenpwned.com/API/v3#PwnedPasswords), [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628), [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207), [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449), [CWE Top 25](https://cwe.mitre.org/top25/) | **السابق:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](01-authentication-identity-and-ato.md) | **التالي:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](02-authorization-idor-and-data-exposure.md)
