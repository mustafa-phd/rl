//! دفاعات المصادقة الحديثة، استرداد الحسابات، والهوية المؤسسية (الدرس 6.1ب).
//!
//! تجمع هذه الوحدة خمس بدائيات دفاعية حتمية تحت `#![forbid(unsafe_code)]`
//! وبلا أي `unwrap()` أو `panic!` على المدخلات غير الموثوقة:
//!
//! 1. **[`ScopedToken<S>`] و [`RecoveryService`]**: فصل نطاق رموز الاسترداد وقت الترجمة
//!    عبر سمة مغلقة (`Sealed`) لمنع خلط غرض الرمز (`Token Purpose Confusion`)،
//!    مع استهلاك أحادي للرمز ورفع `session_version` لإبطال كل الجلسات النشطة فورًا.
//! 2. **[`WebAuthnVerifier`]**: التحقق الصارم من الأصل (`origin`)، وتجزئة `rpIdHash`
//!    بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`)، واستهلاك التحدّي لمرة واحدة،
//!    وفحص أعلام `UP`/`UV`، وربط ملكية المفتاح بالحساب، وكشف الاستنساخ عبر `signCount`
//!    مع دعم مفاتيح Passkeys المتزامنة (`0 -> 0`).
//! 3. **[`TotpReplayGuard`]**: منع إعادة استخدام رمز `TOTP` داخل نفس نافذة الـ 30 ثانية
//!    أو أي نافذة أقدم لكل مستخدم.
//! 4. **[`RememberMeStore`]**: نمط `selector:validator` بتخزين تجزئة `SHA-256` فقط
//!    ومقارنة ثابتة الزمن (`subtle::ConstantTimeEq`)، وتدوير فوري عند النجاح، وإبطال
//!    كافة جلسات «تذكّرني» للمستخدم عند كشف السرقة (`Theft Detection`).
//! 5. **[`OAuthMixUpGuard`]**: تطبيق `RFC 9207` عبر التحقق الحرفي الصارم من معرّف المصدِر
//!    (`iss`) في استجابة `OAuth` مقابل المصدِر المتوقَّع المحفوظ في الجلسة.
//!
//! # منع خلط غرض الرموز وقت الترجمة (`compile_fail`)
//!
//! ```
//! use level_06_web_security::modern_auth::RecoveryService;
//!
//! let mut recovery = RecoveryService::new();
//! let reset_token = recovery.issue_password_reset(7, "tok-1").unwrap();
//! let new_ver = recovery.complete_password_reset(reset_token).unwrap();
//! assert_eq!(new_ver, 2);
//! ```
//!
//! محاولة تمرير رمز تفعيل البريد إلى دالة إعادة تعيين كلمة المرور تفشل وقت الترجمة:
//!
//! ```compile_fail
//! use level_06_web_security::modern_auth::RecoveryService;
//!
//! let mut recovery = RecoveryService::new();
//! let email_token = recovery.issue_email_verify(7, "ev-1").unwrap();
//! // ❌ لا يُترجم: الدالة تقبل ScopedToken<PasswordResetScope> فقط
//! let _ = recovery.complete_password_reset(email_token);
//! ```
//!
//! ومحاولة اختراع نطاق رمز خارجي تفشل أيضًا بسبب السمة المغلقة (`Sealed`):
//!
//! ```compile_fail
//! use level_06_web_security::modern_auth::TokenScope;
//!
//! struct ForgedScope;
//! // ❌ لا يُترجم: السمة TokenScope تتطلب السمة الخاصة Sealed
//! impl TokenScope for ForgedScope {}
//! ```

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// أخطاء المصادقة الحديثة واسترداد الحسابات والهوية المؤسسية.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModernAuthError {
    /// معرّف الرمز أو التحدّي أو المعامل فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// تم استهلاك رمز الاسترداد أو التفعيل مسبقًا (منع إعادة الاستخدام).
    #[error("scoped token has already been consumed")]
    TokenAlreadyConsumed,
    /// الأصل (`origin`) في تأكيد WebAuthn لا يطابق الأصل المتوقَّع حرفيًا.
    #[error("WebAuthn origin mismatch")]
    OriginMismatch,
    /// تجزئة معرّف الطرف المعتمِد (`rpIdHash`) لا تطابق القيمة المتوقَّعة.
    #[error("WebAuthn rpIdHash mismatch")]
    RpIdHashMismatch,
    /// التحدّي (`challenge`) غير معروف أو تم استهلاكه سابقًا (`Assertion Replay`).
    #[error("WebAuthn challenge is unknown or already consumed")]
    UnknownOrReplayedChallenge,
    /// علم وجود المستخدم (`UP = 0x01`) غير مفعَّل في التأكيد.
    #[error("WebAuthn user presence (UP) flag missing")]
    UserPresenceMissing,
    /// علم التحقق من المستخدم (`UV = 0x04`) مطلوب ولكنه غير مفعَّل.
    #[error("WebAuthn user verification (UV) flag required")]
    UserVerificationRequired,
    /// معرّف المفتاح (`credential_id`) غير مسجّل لدى الطرف المعتمِد.
    #[error("unknown WebAuthn credential")]
    UnknownCredential,
    /// المفتاح لا ينتمي إلى الحساب المطالَب به (`Cross-Account Credential Binding`).
    #[error("WebAuthn credential does not belong to claimed user")]
    CredentialOwnerMismatch,
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    #[error("cloned authenticator suspected (stored signCount={stored_count}, received={received_count})")]
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// محاولة إعادة استخدام رمز TOTP ضمن نفس خطوة الـ 30 ثانية أو خطوة أقدم.
    #[error(
        "TOTP replay detected (last_accepted_step={last_accepted_step}, received={received_step})"
    )]
    TotpReplayDetected {
        last_accepted_step: u64,
        received_step: u64,
    },
    /// صيغة كوكي «تذكّرني» غير صالحة (المتوقَّع `selector:validator` غير فارغين).
    #[error("malformed remember-me cookie format")]
    MalformedRememberMeCookie,
    /// معرّف `selector` غير موجود في مخزن جلسات «تذكّرني».
    #[error("unknown remember-me selector")]
    UnknownRememberMeSelector,
    /// تطابق `selector` مع فشل `validator`: يُشتبه في سرقة الكوكي وتم إبطال كل جلسات المستخدم.
    #[error("remember-me token theft detected for user {user_id}; all sessions revoked")]
    RememberMeTheftDetected { user_id: u64 },
    /// حالة تدفق `OAuth` (`state`) غير معروفة أو تم استهلاكها سابقًا.
    #[error("OAuth state is unknown or already consumed")]
    UnknownOAuthState,
    /// معرّف المصدِر `iss` (`RFC 9207`) مفقود أو فارغ في استجابة التفويض.
    #[error("missing RFC 9207 issuer (iss) parameter in OAuth callback")]
    MissingIssuer,
    /// عدم تطابق معرّف المصدِر `iss` مع المصدِر المتوقَّع (`OAuth Mix-Up Attack`).
    #[error("OAuth issuer mismatch (expected '{expected}', received '{received}')")]
    IssuerMismatch { expected: String, received: String },
}

// ============================================================================
// 1. رموز الاسترداد المفصولة بالنطاق (ScopedToken<S> + Sealed + RecoveryService)
// ============================================================================

mod sealed {
    pub trait Sealed {}
}

/// سمة مغلقة تحصر نطاقات الرموز المسموح بها داخل هذه الوحدة فقط لمنع تزوير نطاق جديد.
pub trait TokenScope: sealed::Sealed {}

/// نطاق رمز التحقق من ملكية البريد الإلكتروني.
#[derive(Debug)]
pub struct EmailVerifyScope;

/// نطاق رمز إعادة تعيين كلمة المرور.
#[derive(Debug)]
pub struct PasswordResetScope;

impl sealed::Sealed for EmailVerifyScope {}
impl sealed::Sealed for PasswordResetScope {}
impl TokenScope for EmailVerifyScope {}
impl TokenScope for PasswordResetScope {}

/// رمز استرداد مقترن بغرضه وقت الترجمة لمنع `Token Purpose Confusion`.
///
/// غير قابل للاستنساخ (`!Clone` / `!Copy`) ليُستهلك بالقيمة مرة واحدة فقط عند التنفيذ.
#[derive(Debug)]
pub struct ScopedToken<S: TokenScope> {
    user_id: u64,
    token_id: String,
    _scope: PhantomData<fn() -> S>,
}

impl<S: TokenScope> ScopedToken<S> {
    /// يعيد معرّف المستخدم المرتبط بالرمز.
    pub fn user_id(&self) -> u64 {
        self.user_id
    }

    /// يعيد المعرّف النصي الفريد المقترن بالنطاق للرمز.
    pub fn token_id(&self) -> &str {
        &self.token_id
    }
}

/// خدمة استرداد الحسابات التي تفرض الاستهلاك الأحادي وإبطال كل الجلسات برفع `session_version`.
#[derive(Debug, Default)]
pub struct RecoveryService {
    used_tokens: HashSet<String>,
    session_versions: HashMap<u64, u64>,
}

impl RecoveryService {
    /// ينشئ خدمة استرداد فارغة.
    pub fn new() -> Self {
        Self::default()
    }

    /// يعيد إصدار الجلسة الحالي للمستخدم (الافتراضي `1`).
    pub fn session_version(&self, user_id: u64) -> u64 {
        self.session_versions.get(&user_id).copied().unwrap_or(1)
    }

    /// يُصدر رمزًا مقصورًا على التحقق من البريد الإلكتروني (`EmailVerifyScope`).
    pub fn issue_email_verify(
        &self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<EmailVerifyScope>, ModernAuthError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        Ok(ScopedToken {
            user_id,
            token_id: format!("ev:{user_id}:{trimmed}"),
            _scope: PhantomData,
        })
    }

    /// يُصدر رمزًا مقصورًا على إعادة تعيين كلمة المرور (`PasswordResetScope`).
    pub fn issue_password_reset(
        &self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<PasswordResetScope>, ModernAuthError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        Ok(ScopedToken {
            user_id,
            token_id: format!("pr:{user_id}:{trimmed}"),
            _scope: PhantomData,
        })
    }

    /// يستهلك رمز [`EmailVerifyScope`] لمرة واحدة فقط ويعيد معرّف المستخدم الموثَّق.
    pub fn complete_email_verify(
        &mut self,
        token: ScopedToken<EmailVerifyScope>,
    ) -> Result<u64, ModernAuthError> {
        if !self.used_tokens.insert(token.token_id) {
            return Err(ModernAuthError::TokenAlreadyConsumed);
        }
        Ok(token.user_id)
    }

    /// يستهلك رمز [`PasswordResetScope`] لمرة واحدة فقط ويرفع `session_version`
    /// لإبطال جميع الجلسات النشطة ورموز التحديث فور تغيير كلمة المرور.
    pub fn complete_password_reset(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
    ) -> Result<u64, ModernAuthError> {
        if !self.used_tokens.insert(token.token_id) {
            return Err(ModernAuthError::TokenAlreadyConsumed);
        }
        let version = self.session_versions.entry(token.user_id).or_insert(1);
        *version = version.saturating_add(1);
        Ok(*version)
    }
}

// ============================================================================
// 2. التحقق الصارم من WebAuthn / Passkeys (WebAuthnVerifier)
// ============================================================================

/// علم وجود المستخدم (`User Presence`, Bit 0) في `authenticatorData.flags`.
pub const FLAG_UP: u8 = 0x01;

/// علم التحقق البيومتري أو PIN من المستخدم (`User Verification`, Bit 2) في `authenticatorData.flags`.
pub const FLAG_UV: u8 = 0x04;

/// يحسب تجزئة `SHA-256` لمعرّف الطرف المعتمِد (`rpId`) وفق مواصفة W3C WebAuthn.
pub fn compute_rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// سجل مفتاح `WebAuthn` / `Passkey` المخزَّن لدى الخادم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    /// معرّف المستخدم المالك للمفتاح لمنع الربط العابر للحسابات.
    pub owner_user_id: u64,
    /// آخر قيمة مقبولة لعدّاد التوقيعات (`signCount`).
    pub last_sign_count: u32,
    /// يميّز مفاتيح Passkeys المتزامنة سحابيًا (التي تُبقي `signCount == 0`) عن المفاتيح العتادية.
    pub is_synced_passkey: bool,
}

/// مدخلات التحقق من تأكيد `WebAuthn` الواردة من العميل.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// مدقّق تأكيدات `WebAuthn` / `FIDO2` / `Passkeys` على الخادم.
///
/// يتحقق بالترتيب من:
/// 1. تطابق `origin` الحرفي ضد الأصل المتوقَّع.
/// 2. تطابق `rpIdHash` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`).
/// 3. استهلاك التحدّي (`challenge`) ذرّيًا لمرة واحدة لمنع `Assertion Replay`.
/// 4. أعلام `UP` (إلزامي دائمًا) و `UV` (عند `require_uv == true`).
/// 5. ملكية `credential_id` للحساب المطالَب به.
/// 6. كشف الاستنساخ عبر `signCount` مع دعم مفاتيح Passkeys المتزامنة (`0 -> 0`).
#[derive(Debug)]
pub struct WebAuthnVerifier {
    expected_origin: String,
    expected_rp_id_hash: [u8; 32],
    pending_challenges: HashSet<String>,
    credentials: HashMap<String, StoredPasskey>,
}

impl WebAuthnVerifier {
    /// ينشئ مدقّق `WebAuthn` لأصل وتجزئة `rpIdHash` محددين.
    pub fn new(expected_origin: impl Into<String>, expected_rp_id_hash: [u8; 32]) -> Self {
        Self {
            expected_origin: expected_origin.into(),
            expected_rp_id_hash,
            pending_challenges: HashSet::new(),
            credentials: HashMap::new(),
        }
    }

    /// يسجّل مفتاح `Passkey` أو مفتاح عتادي مربوطًا بصاحبه.
    pub fn register_credential(&mut self, cred_id: impl Into<String>, key: StoredPasskey) {
        self.credentials.insert(cred_id.into(), key);
    }

    /// يُصدر تحدّيًا أحادي الاستخدام للمصادقة القادمة.
    pub fn issue_challenge(&mut self, challenge: impl Into<String>) {
        self.pending_challenges.insert(challenge.into());
    }

    /// يعيد عدّاد التوقيعات المخزَّن حاليًا لمفتاح معيّن.
    pub fn stored_sign_count(&self, cred_id: &str) -> Option<u32> {
        self.credentials.get(cred_id).map(|k| k.last_sign_count)
    }

    /// يتحقق من تأكيد `WebAuthn` ويحدّث `last_sign_count` عند النجاح.
    pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
        // 1. التحقق الحرفي من الأصل (Origin) وتجزئة rpIdHash بزمن ثابت
        if input.origin != self.expected_origin {
            return Err(ModernAuthError::OriginMismatch);
        }
        if !bool::from(input.rp_id_hash.ct_eq(&self.expected_rp_id_hash)) {
            return Err(ModernAuthError::RpIdHashMismatch);
        }

        // 2. استهلاك التحدّي لمرة واحدة فقط لمنع Replay
        if !self.pending_challenges.remove(input.challenge) {
            return Err(ModernAuthError::UnknownOrReplayedChallenge);
        }

        // 3. التحقق من أعلام UP (إلزامي) و UV (عند طلب التحقق البيومتري/PIN)
        if (input.flags & FLAG_UP) == 0 {
            return Err(ModernAuthError::UserPresenceMissing);
        }
        if input.require_uv && (input.flags & FLAG_UV) == 0 {
            return Err(ModernAuthError::UserVerificationRequired);
        }

        // 4. منع ربط المفتاح عبر الحسابات (Cross-Account Credential Binding)
        let stored = self
            .credentials
            .get_mut(input.credential_id)
            .ok_or(ModernAuthError::UnknownCredential)?;
        if stored.owner_user_id != input.claimed_user_id {
            return Err(ModernAuthError::CredentialOwnerMismatch);
        }

        // 5. كشف الاستنساخ عبر signCount مع دعم Passkeys المتزامنة (0 -> 0)
        if stored.is_synced_passkey && stored.last_sign_count == 0 && input.sign_count == 0 {
            return Ok(());
        }
        if input.sign_count <= stored.last_sign_count {
            return Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: stored.last_sign_count,
                received_count: input.sign_count,
            });
        }

        stored.last_sign_count = input.sign_count;
        Ok(())
    }
}

// ============================================================================
// 3. حارس منع إعادة استخدام TOTP (TotpReplayGuard)
// ============================================================================

/// حارس يمنع إعادة استخدام رمز `TOTP` (`RFC 6238`) داخل نفس خطوة الـ 30 ثانية أو أي خطوة أقدم.
#[derive(Debug, Default)]
pub struct TotpReplayGuard {
    last_accepted_step: HashMap<u64, u64>,
}

impl TotpReplayGuard {
    /// ينشئ حارسًا جديدًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يقبل الخطوة الزمنية فقط إذا كانت أكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم.
    pub fn accept_step(&mut self, user_id: u64, time_step: u64) -> Result<(), ModernAuthError> {
        if let Some(&prev) = self.last_accepted_step.get(&user_id) {
            if time_step <= prev {
                return Err(ModernAuthError::TotpReplayDetected {
                    last_accepted_step: prev,
                    received_step: time_step,
                });
            }
        }
        self.last_accepted_step.insert(user_id, time_step);
        Ok(())
    }

    /// يعيد آخر خطوة زمنية مقبولة للمستخدم إن وجدت.
    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {
        self.last_accepted_step.get(&user_id).copied()
    }
}

// ============================================================================
// 4. مخزن «تذكّرني» بنمط Selector + Hashed Validator وكشف السرقة (RememberMeStore)
// ============================================================================

#[derive(Debug, Clone)]
struct RememberMeRecord {
    user_id: u64,
    validator_hash: Zeroizing<[u8; 32]>,
}

/// مخزن جلسات «تذكّرني» (`Remember-Me`) بنمط `selector:validator`.
///
/// - يُخزَّن `validator` كتجزئة `SHA-256` فقط داخل [`Zeroizing`].
/// - تُقارن التجزئة بزمن ثابت عبر [`subtle::ConstantTimeEq`].
/// - عند النجاح يُدوَّر `validator` فورًا.
/// - عند تطابق `selector` مع خطأ `validator` يُكتشَف اختراق السلسلة فتُبطَل **جميع**
///   جلسات «تذكّرني» لهذا المستخدم فورًا.
#[derive(Debug, Default)]
pub struct RememberMeStore {
    records: HashMap<String, RememberMeRecord>,
}

impl RememberMeStore {
    /// ينشئ مخزنًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_validator(validator: &str) -> Zeroizing<[u8; 32]> {
        let digest: [u8; 32] = Sha256::digest(validator.as_bytes()).into();
        Zeroizing::new(digest)
    }

    fn parse_cookie(cookie: &str) -> Result<(&str, &str), ModernAuthError> {
        let (selector, validator) = cookie
            .split_once(':')
            .ok_or(ModernAuthError::MalformedRememberMeCookie)?;
        if selector.is_empty() || validator.is_empty() || validator.contains(':') {
            return Err(ModernAuthError::MalformedRememberMeCookie);
        }
        Ok((selector, validator))
    }

    /// يُصدر كوكي `selector:validator` ويخزّن تجزئة `SHA-256(validator)` فقط.
    pub fn issue(
        &mut self,
        user_id: u64,
        selector: impl Into<String>,
        validator: &str,
    ) -> Result<String, ModernAuthError> {
        let selector = selector.into();
        if selector.is_empty()
            || selector.contains(':')
            || validator.is_empty()
            || validator.contains(':')
        {
            return Err(ModernAuthError::MalformedRememberMeCookie);
        }
        let validator_hash = Self::hash_validator(validator);
        self.records.insert(
            selector.clone(),
            RememberMeRecord {
                user_id,
                validator_hash,
            },
        );
        Ok(format!("{selector}:{validator}"))
    }

    /// يتحقق من كوكي `selector:validator`، ويدوّره عند النجاح، ويُبطل كل جلسات المستخدم عند كشف السرقة.
    pub fn verify_and_rotate(
        &mut self,
        cookie: &str,
        new_validator: &str,
    ) -> Result<(u64, String), ModernAuthError> {
        let (selector, provided_validator) = Self::parse_cookie(cookie)?;
        if new_validator.is_empty() || new_validator.contains(':') {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }

        let (user_id, matches) = {
            let record = self
                .records
                .get(selector)
                .ok_or(ModernAuthError::UnknownRememberMeSelector)?;
            let provided_hash = Self::hash_validator(provided_validator);
            let is_match = bool::from(
                provided_hash
                    .as_slice()
                    .ct_eq(record.validator_hash.as_slice()),
            );
            (record.user_id, is_match)
        };

        if !matches {
            // كشف السرقة: إبطال كل جلسات Remember-Me لهذا المستخدم فورًا
            self.revoke_all_for_user(user_id);
            return Err(ModernAuthError::RememberMeTheftDetected { user_id });
        }

        // تدوير validator فورًا لمنع إعادة استخدام الكوكي القديم
        if let Some(record) = self.records.get_mut(selector) {
            record.validator_hash = Self::hash_validator(new_validator);
        }
        Ok((user_id, format!("{selector}:{new_validator}")))
    }

    /// يُبطل كافة جلسات «تذكّرني» النشطة لمستخدم معيّن.
    pub fn revoke_all_for_user(&mut self, user_id: u64) {
        self.records.retain(|_, record| record.user_id != user_id);
    }

    /// يعيد عدد جلسات «تذكّرني» النشطة للمستخدم.
    pub fn active_sessions_for_user(&self, user_id: u64) -> usize {
        self.records
            .values()
            .filter(|record| record.user_id == user_id)
            .count()
    }
}

// ============================================================================
// 5. حارس هجوم خلط مزوّدي OAuth وفق RFC 9207 (OAuthMixUpGuard)
// ============================================================================

/// حارس ضد هجوم `OAuth Mix-Up` عبر التحقق الحرفي من معرّف المصدِر `iss` وفق `RFC 9207`.
#[derive(Debug, Default)]
pub struct OAuthMixUpGuard {
    pending_states: HashMap<String, String>,
}

impl OAuthMixUpGuard {
    /// ينشئ حارسًا جديدًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// دالة نقية للتحقق الحرفي الصارم من `iss` (`RFC 9207`) مقابل المصدِر المتوقَّع.
    pub fn verify_issuer(
        expected_issuer: &str,
        received_iss: Option<&str>,
    ) -> Result<(), ModernAuthError> {
        if expected_issuer.is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        let received = received_iss
            .filter(|s| !s.is_empty())
            .ok_or(ModernAuthError::MissingIssuer)?;
        if received != expected_issuer {
            return Err(ModernAuthError::IssuerMismatch {
                expected: expected_issuer.to_string(),
                received: received.to_string(),
            });
        }
        Ok(())
    }

    /// يسجّل بداية تدفق `OAuth` بربط `state` الفريد بالمصدِر المتوقَّع (`expected_issuer`).
    pub fn start_flow(
        &mut self,
        state: impl Into<String>,
        expected_issuer: impl Into<String>,
    ) -> Result<(), ModernAuthError> {
        let state = state.into();
        let expected_issuer = expected_issuer.into();
        if state.trim().is_empty() || expected_issuer.trim().is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        self.pending_states.insert(state, expected_issuer);
        Ok(())
    }

    /// يستهلك `state` لمرة واحدة ويتحقق حرفيًا من معرّف المصدِر `iss` (`RFC 9207`).
    pub fn verify_callback(
        &mut self,
        state: &str,
        received_iss: Option<&str>,
    ) -> Result<String, ModernAuthError> {
        let expected_issuer = self
            .pending_states
            .remove(state)
            .ok_or(ModernAuthError::UnknownOAuthState)?;
        Self::verify_issuer(&expected_issuer, received_iss)?;
        Ok(expected_issuer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- 1. ScopedToken<S> & RecoveryService ----

    #[test]
    fn recovery_service_consumes_password_reset_once_and_bumps_session_version() {
        let mut recovery = RecoveryService::new();
        assert_eq!(recovery.session_version(7), 1);

        let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
        assert_eq!(email_tok.user_id(), 7);
        assert_eq!(email_tok.token_id(), "ev:7:ev-1");
        assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));
        // تفعيل البريد لا يرفع session_version
        assert_eq!(recovery.session_version(7), 1);

        let reset_tok = recovery.issue_password_reset(7, "pr-1").unwrap();
        assert_eq!(recovery.complete_password_reset(reset_tok), Ok(2));
        assert_eq!(recovery.session_version(7), 2);

        // إعادة إصدار نفس معرّف الرمز المستهلَك تُرفض (Single-Use)
        let replay_tok = recovery.issue_password_reset(7, "pr-1").unwrap();
        assert_eq!(
            recovery.complete_password_reset(replay_tok),
            Err(ModernAuthError::TokenAlreadyConsumed)
        );
        assert_eq!(recovery.session_version(7), 2);
    }

    #[test]
    fn recovery_service_rejects_empty_token_id() {
        let recovery = RecoveryService::new();
        assert_eq!(
            recovery.issue_email_verify(7, "   ").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );
        assert_eq!(
            recovery.issue_password_reset(7, "").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );
    }

    // ---- 2. WebAuthnVerifier ----

    fn make_verifier() -> (WebAuthnVerifier, [u8; 32]) {
        let rp_hash = compute_rp_id_hash("auth.example.com");
        let mut verifier = WebAuthnVerifier::new("https://auth.example.com", rp_hash);
        verifier.register_credential(
            "cred-hw-1",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 10,
                is_synced_passkey: false,
            },
        );
        verifier.register_credential(
            "cred-synced-1",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 0,
                is_synced_passkey: true,
            },
        );
        (verifier, rp_hash)
    }

    #[test]
    fn webauthn_accepts_valid_assertion_and_rejects_challenge_replay() {
        let (mut verifier, rp_hash) = make_verifier();
        verifier.issue_challenge("ch-100");

        let input = AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-100",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
            require_uv: true,
        };
        assert_eq!(verifier.verify_assertion(&input), Ok(()));
        assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

        // إعادة استخدام نفس التحدّي تُرفض فورًا
        assert_eq!(
            verifier.verify_assertion(&input),
            Err(ModernAuthError::UnknownOrReplayedChallenge)
        );
    }

    #[test]
    fn webauthn_rejects_origin_rpid_flags_owner_and_clone_attacks() {
        let (mut verifier, rp_hash) = make_verifier();

        // أصل مختلف (موقع تصيّد)
        verifier.issue_challenge("ch-origin");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com.evil.test",
                rp_id_hash: rp_hash,
                challenge: "ch-origin",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
                require_uv: true,
            }),
            Err(ModernAuthError::OriginMismatch)
        );

        // تجزئة rpIdHash غير مطابقة
        verifier.issue_challenge("ch-rpid");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: compute_rp_id_hash("evil.example.com"),
                challenge: "ch-rpid",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
                require_uv: true,
            }),
            Err(ModernAuthError::RpIdHashMismatch)
        );

        // غياب UP
        verifier.issue_challenge("ch-up");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-up",
                flags: FLAG_UV,
                sign_count: 11,
                require_uv: true,
            }),
            Err(ModernAuthError::UserPresenceMissing)
        );

        // غياب UV عند اشتراطه
        verifier.issue_challenge("ch-uv");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-uv",
                flags: FLAG_UP,
                sign_count: 11,
                require_uv: true,
            }),
            Err(ModernAuthError::UserVerificationRequired)
        );

        // ربط مفتاح بحساب مختلف (Cross-Account Binding)
        verifier.issue_challenge("ch-owner");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 99,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-owner",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
                require_uv: true,
            }),
            Err(ModernAuthError::CredentialOwnerMismatch)
        );

        // كشف استنساخ المفتاح العتادي (signCount ثابت أو متراجع)
        verifier.issue_challenge("ch-clone");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-clone",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 10,
                require_uv: true,
            }),
            Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: 10,
                received_count: 10,
            })
        );
    }

    #[test]
    fn webauthn_supports_synced_passkey_zero_sign_count() {
        let (mut verifier, rp_hash) = make_verifier();
        verifier.issue_challenge("ch-sync-1");
        verifier.issue_challenge("ch-sync-2");

        let first = AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-synced-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-sync-1",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 0,
            require_uv: true,
        };
        assert_eq!(verifier.verify_assertion(&first), Ok(()));

        let second = AssertionInput {
            challenge: "ch-sync-2",
            ..first
        };
        assert_eq!(verifier.verify_assertion(&second), Ok(()));
        assert_eq!(verifier.stored_sign_count("cred-synced-1"), Some(0));
    }

    // ---- 3. TotpReplayGuard ----

    #[test]
    fn totp_replay_guard_rejects_same_or_older_step_per_user() {
        let mut guard = TotpReplayGuard::new();
        assert_eq!(guard.accept_step(7, 58_000_100), Ok(()));
        assert_eq!(guard.last_accepted_step(7), Some(58_000_100));

        // نفس النافذة تُرفض
        assert_eq!(
            guard.accept_step(7, 58_000_100),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_100,
            })
        );
        // نافذة أقدم تُرفض
        assert_eq!(
            guard.accept_step(7, 58_000_099),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_099,
            })
        );
        // مستخدم آخر مستقل تمامًا
        assert_eq!(guard.accept_step(8, 58_000_100), Ok(()));
        // خطوة لاحقة للمستخدم الأول تُقبل
        assert_eq!(guard.accept_step(7, 58_000_101), Ok(()));
    }

    // ---- 4. RememberMeStore ----

    #[test]
    fn remember_me_rotates_on_success_and_revokes_all_user_sessions_on_theft() {
        let mut store = RememberMeStore::new();
        let cookie_laptop = store
            .issue(42, "sel-laptop", "val-initial-laptop-256bit")
            .unwrap();
        let _cookie_phone = store
            .issue(42, "sel-phone", "val-initial-phone-256bit")
            .unwrap();
        let cookie_other_user = store
            .issue(99, "sel-other", "val-other-user-256bit")
            .unwrap();
        assert_eq!(store.active_sessions_for_user(42), 2);
        assert_eq!(store.active_sessions_for_user(99), 1);

        // استخدام شرعي: تدوير validator
        let (uid, rotated_laptop) = store
            .verify_and_rotate(&cookie_laptop, "val-rotated-laptop-256bit")
            .unwrap();
        assert_eq!(uid, 42);
        assert_eq!(rotated_laptop, "sel-laptop:val-rotated-laptop-256bit");

        // إعادة استخدام الكوكي القديم بعد التدوير = كشف سرقة وإبطال كافة جلسات المستخدم 42
        assert_eq!(
            store.verify_and_rotate(&cookie_laptop, "val-attacker-next"),
            Err(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
        );
        assert_eq!(store.active_sessions_for_user(42), 0);
        // جلسات المستخدمين الآخرين لا تتأثر
        assert_eq!(store.active_sessions_for_user(99), 1);
        assert!(store
            .verify_and_rotate(&cookie_other_user, "val-other-rotated")
            .is_ok());
    }

    #[test]
    fn remember_me_rejects_malformed_and_unknown_cookies() {
        let mut store = RememberMeStore::new();
        assert_eq!(
            store.verify_and_rotate("no-colon", "next"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        assert_eq!(
            store.verify_and_rotate(":missing-selector", "next"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        assert_eq!(
            store.verify_and_rotate("unknown:validator", "next"),
            Err(ModernAuthError::UnknownRememberMeSelector)
        );
    }

    // ---- 5. OAuthMixUpGuard (RFC 9207) ----

    #[test]
    fn oauth_mixup_guard_enforces_rfc9207_exact_issuer_and_single_use_state() {
        let mut guard = OAuthMixUpGuard::new();
        guard
            .start_flow("state-1", "https://idp-a.example.com")
            .unwrap();

        assert_eq!(
            guard.verify_callback("state-1", Some("https://idp-a.example.com")),
            Ok("https://idp-a.example.com".to_string())
        );
        // إعادة استخدام نفس state تُرفض
        assert_eq!(
            guard.verify_callback("state-1", Some("https://idp-a.example.com")),
            Err(ModernAuthError::UnknownOAuthState)
        );

        // هجوم Mix-Up: استجابة من مزوّد مختلف أو بدون iss
        guard
            .start_flow("state-2", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("state-2", Some("https://idp-evil.example.com")),
            Err(ModernAuthError::IssuerMismatch {
                expected: "https://idp-a.example.com".to_string(),
                received: "https://idp-evil.example.com".to_string(),
            })
        );

        guard
            .start_flow("state-3", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("state-3", None),
            Err(ModernAuthError::MissingIssuer)
        );

        // المطابقة حرفية: حتى الشرطة المائلة اللاحقة تُرفض
        assert_eq!(
            OAuthMixUpGuard::verify_issuer(
                "https://idp-a.example.com",
                Some("https://idp-a.example.com/")
            ),
            Err(ModernAuthError::IssuerMismatch {
                expected: "https://idp-a.example.com".to_string(),
                received: "https://idp-a.example.com/".to_string(),
            })
        );
    }
}
