//! دفاعات المصادقة الحديثة، استرداد الحسابات، والهوية المؤسسية (الدرسان 6.1ب و 6.1ج).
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
//! ```compile_fail,E0308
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
//! ```compile_fail,E0277
//! use level_06_web_security::modern_auth::TokenScope;
//!
//! struct ForgedScope;
//! // ❌ لا يُترجم: السمة TokenScope تتطلب السمة الخاصة Sealed
//! impl TokenScope for ForgedScope {}
//! ```

pub use secret_primitives::{CtDigest32, SecretString};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// أخطاء المصادقة الحديثة واسترداد الحسابات والهوية المؤسسية.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModernAuthError {
    /// معرّف الرمز أو التحدّي أو المعامل فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// تم استهلاك رمز الاسترداد أو التفعيل مسبقًا (منع إعادة الاستخدام).
    #[error("scoped token has already been consumed")]
    TokenAlreadyConsumed,
    /// رمز الاسترداد أو التفعيل غير نشط في هذه الخدمة (تم إبطاله برمز أحدث أو صادر من نسخة أخرى).
    #[error("scoped token is revoked, superseded, or unknown to this service")]
    TokenRevokedOrUnknown,
    /// محاولة إصدار رمز استرداد أو تفعيل بمعرّف نشط مسبقًا.
    #[error("recovery token id is already active")]
    DuplicateRecoveryToken,
    /// الأصل (`origin`) في تأكيد WebAuthn لا يطابق الأصل المتوقَّع حرفيًا.
    #[error("WebAuthn origin mismatch")]
    OriginMismatch,
    /// تجزئة معرّف الطرف المعتمِد (`rpIdHash`) لا تطابق القيمة المتوقَّعة.
    #[error("WebAuthn rpIdHash mismatch")]
    RpIdHashMismatch,
    /// التحدّي (`challenge`) غير معروف أو تم استهلاكه سابقًا (`Assertion Replay`).
    #[error("WebAuthn challenge is unknown or already consumed")]
    UnknownOrReplayedChallenge,
    /// محاولة تسجيل معرّف مفتاح `WebAuthn` مسجَّل مسبقًا.
    #[error("WebAuthn credential id is already registered")]
    DuplicateCredential,
    /// محاولة إصدار تحدّي `WebAuthn` نشط مسبقًا.
    #[error("WebAuthn challenge is already pending")]
    DuplicateChallenge,
    /// علم وجود المستخدم (`UP = 0x01`) غير مفعَّل في التأكيد.
    #[error("WebAuthn user presence (UP) flag missing")]
    UserPresenceMissing,
    /// علم التحقق من المستخدم (`UV = 0x04`) مطلوب ولكنه غير مفعَّل.
    #[error("WebAuthn user verification (UV) flag required")]
    UserVerificationRequired,
    /// معرّف المفتاح (`credential_id`) غير مسجّل لدى الطرف المعتمِد.
    #[error("unknown WebAuthn credential")]
    UnknownCredential,
    /// تم تجميد المفتاح مسبقًا بسبب اشتباه في استنساخه (`signCount` anomaly).
    #[error("WebAuthn credential is frozen due to suspected cloning")]
    CredentialFrozen,
    /// المفتاح لا ينتمي إلى الحساب المطالَب به (`Cross-Account Credential Binding`).
    #[error("WebAuthn credential does not belong to claimed user")]
    CredentialOwnerMismatch,
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    #[error(
        "cloned authenticator suspected (stored signCount={stored_count}, received={received_count})"
    )]
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// الخطوة الزمنية لرمز `TOTP` خارج نافذة الانحراف المسموحة حول الوقت الحالي.
    #[error(
        "TOTP time step {received_step} is outside allowed skew window around {current_step} (+/- {max_skew})"
    )]
    TotpStepOutOfWindow {
        current_step: u64,
        max_skew: u64,
        received_step: u64,
    },
    /// محاولة إعادة استخدام رمز TOTP ضمن نفس خطوة الـ 30 ثانية أو خطوة أقدم.
    #[error(
        "TOTP replay detected (last_accepted_step={last_accepted_step}, received={received_step})"
    )]
    TotpReplayDetected {
        last_accepted_step: u64,
        received_step: u64,
    },
    /// صيغة كوكي «تذكّرني» غير صالحة (المتوقَّع `selector:validator` غير فارغين وضمن بايتات `cookie-octet` وفق RFC 6265 §4.1.1 باستثناء `:`).
    #[error("malformed remember-me cookie format")]
    MalformedRememberMeCookie,
    /// محاولة إصدار معرّف `selector` مستخدم مسبقًا في مخزن جلسات «تذكّرني».
    #[error("remember-me selector is already registered")]
    DuplicateRememberMeSelector,
    /// معرّف `selector` غير موجود في مخزن جلسات «تذكّرني».
    #[error("unknown remember-me selector")]
    UnknownRememberMeSelector,
    /// محاولة تدوير كوكي «تذكّرني» بنفس `validator` الحالي (رفض التدوير الذاتي).
    #[error("remember-me rotation must use a fresh validator distinct from the current one")]
    RememberMeValidatorReused,
    /// تطابق `selector` مع فشل `validator`: يُشتبه في سرقة الكوكي وتم إبطال كل جلسات المستخدم.
    #[error("remember-me token theft detected for user {user_id}; all sessions revoked")]
    RememberMeTheftDetected { user_id: u64 },
    /// حالة تدفق `OAuth` (`state`) غير معروفة أو تم استهلاكها سابقًا.
    #[error("OAuth state is unknown or already consumed")]
    UnknownOAuthState,
    /// محاولة بدء تدفق `OAuth` بحالة `state` نشطة مسبقًا.
    #[error("OAuth state is already pending")]
    DuplicateOAuthState,
    /// الجلسة المرسلة في استدعاء `OAuth` لا تطابق الجلسة التي بدأت التدفق (`Login CSRF`).
    #[error("OAuth callback session does not match the session that initiated the flow")]
    OAuthSessionMismatch,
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

/// نطاق رمز التحقق من ملكية البريد الإلكتروني (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug)]
pub struct EmailVerifyScope(());

/// نطاق رمز إعادة تعيين كلمة المرور (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_06_web_security::modern_auth::PasswordResetScope;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = PasswordResetScope(());
/// ```
#[derive(Debug)]
pub struct PasswordResetScope(());

impl sealed::Sealed for EmailVerifyScope {}
impl sealed::Sealed for PasswordResetScope {}
impl TokenScope for EmailVerifyScope {}
impl TokenScope for PasswordResetScope {}

/// رمز استرداد مقترن بغرضه وقت الترجمة لمنع `Token Purpose Confusion`.
///
/// غير قابل للاستنساخ (`!Clone` / `!Copy`) ليُستهلك بالقيمة مرة واحدة فقط عند التنفيذ،
/// ويغلّف معرّف الرمز داخل [`SecretString`] لضمان التصفير التلقائي (`ZeroizeOnDrop`) وحجب `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ScopedToken<S: TokenScope> {
    #[zeroize(skip)]
    user_id: u64,
    token_id: SecretString,
    #[zeroize(skip)]
    _scope: PhantomData<fn() -> S>,
}

impl<S: TokenScope> fmt::Debug for ScopedToken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedToken")
            .field("user_id", &self.user_id)
            .field("token_id", &self.token_id)
            .finish()
    }
}

impl<S: TokenScope> ScopedToken<S> {
    /// يعيد معرّف المستخدم المرتبط بالرمز.
    pub fn user_id(&self) -> u64 {
        self.user_id
    }

    /// يعيد المعرّف النصي الفريد المقترن بالنطاق للرمز.
    pub fn token_id(&self) -> &str {
        self.token_id.as_str()
    }
}

/// خدمة استرداد الحسابات التي تفرض الاستهلاك الأحادي، وإبطال الرمز النشط السابق عند إعادة الإصدار،
/// والتحقق من مصدر الرمز عبر تجزئات `SHA-256` ثابتة الزمن ([`CtDigest32`])، ورفع `session_version`
/// عند إعادة تعيين كلمة المرور.
#[derive(Default)]
pub struct RecoveryService {
    used_tokens: HashSet<CtDigest32>,
    active_email_verifies: HashMap<u64, CtDigest32>,
    active_password_resets: HashMap<u64, CtDigest32>,
    session_versions: HashMap<u64, u64>,
}

impl Drop for RecoveryService {
    fn drop(&mut self) {
        self.used_tokens.clear();
        self.active_email_verifies.clear();
        self.active_password_resets.clear();
    }
}

impl ZeroizeOnDrop for RecoveryService {}

impl fmt::Debug for RecoveryService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryService")
            .field("used_tokens", &"[REDACTED]")
            .field("used_tokens_count", &self.used_tokens.len())
            .field("active_email_verifies", &"[REDACTED]")
            .field(
                "active_email_verifies_count",
                &self.active_email_verifies.len(),
            )
            .field("active_password_resets", &"[REDACTED]")
            .field(
                "active_password_resets_count",
                &self.active_password_resets.len(),
            )
            .field("session_versions_count", &self.session_versions.len())
            .finish()
    }
}

impl RecoveryService {
    /// ينشئ خدمة استرداد فارغة.
    pub fn new() -> Self {
        Self::default()
    }

    fn digest_token(token_id: &str) -> CtDigest32 {
        CtDigest32::new(Sha256::digest(token_id.as_bytes()).into())
    }

    /// يعيد إصدار الجلسة الحالي للمستخدم (الافتراضي `1`).
    pub fn session_version(&self, user_id: u64) -> u64 {
        self.session_versions.get(&user_id).copied().unwrap_or(1)
    }

    /// يُصدر رمزًا مقصورًا على التحقق من البريد الإلكتروني (`EmailVerifyScope`)
    /// ويُبطل أي رمز تفعيل بريد نشط سابق لنفس المستخدم.
    pub fn issue_email_verify(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<EmailVerifyScope>, ModernAuthError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        let token_id = SecretString::new(format!("ev:{user_id}:{trimmed}"));
        let token_digest = Self::digest_token(token_id.as_str());
        if self.used_tokens.contains(&token_digest) {
            return Err(ModernAuthError::TokenAlreadyConsumed);
        }
        if self
            .active_email_verifies
            .get(&user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)))
        {
            return Err(ModernAuthError::DuplicateRecoveryToken);
        }
        if let Some(prev) = self.active_email_verifies.insert(user_id, token_digest) {
            self.used_tokens.insert(prev);
        }
        Ok(ScopedToken {
            user_id,
            token_id,
            _scope: PhantomData,
        })
    }

    /// يُصدر رمزًا مقصورًا على إعادة تعيين كلمة المرور (`PasswordResetScope`)
    /// ويُبطل أي رمز إعادة تعيين نشط سابق لنفس المستخدم.
    pub fn issue_password_reset(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<PasswordResetScope>, ModernAuthError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        let token_id = SecretString::new(format!("pr:{user_id}:{trimmed}"));
        let token_digest = Self::digest_token(token_id.as_str());
        if self.used_tokens.contains(&token_digest) {
            return Err(ModernAuthError::TokenAlreadyConsumed);
        }
        if self
            .active_password_resets
            .get(&user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)))
        {
            return Err(ModernAuthError::DuplicateRecoveryToken);
        }
        if let Some(prev) = self.active_password_resets.insert(user_id, token_digest) {
            self.used_tokens.insert(prev);
        }
        Ok(ScopedToken {
            user_id,
            token_id,
            _scope: PhantomData,
        })
    }

    /// يستهلك رمز [`EmailVerifyScope`] النشط لمرة واحدة فقط ويعيد معرّف المستخدم الموثَّق.
    pub fn complete_email_verify(
        &mut self,
        token: ScopedToken<EmailVerifyScope>,
    ) -> Result<u64, ModernAuthError> {
        let token_digest = Self::digest_token(token.token_id());
        let is_active = self
            .active_email_verifies
            .get(&token.user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)));
        if !is_active {
            return Err(ModernAuthError::TokenRevokedOrUnknown);
        }
        self.active_email_verifies.remove(&token.user_id);
        if !self.used_tokens.insert(token_digest) {
            return Err(ModernAuthError::TokenAlreadyConsumed);
        }
        Ok(token.user_id)
    }

    /// يستهلك رمز [`PasswordResetScope`] النشط لمرة واحدة فقط ويرفع `session_version`
    /// لإبطال جميع الجلسات النشطة ورموز التحديث فور تغيير كلمة المرور.
    pub fn complete_password_reset(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
    ) -> Result<u64, ModernAuthError> {
        let token_digest = Self::digest_token(token.token_id());
        let is_active = self
            .active_password_resets
            .get(&token.user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)));
        if !is_active {
            return Err(ModernAuthError::TokenRevokedOrUnknown);
        }
        self.active_password_resets.remove(&token.user_id);
        if !self.used_tokens.insert(token_digest) {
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
    /// يجمّد المفتاح نهائيًا عند كشف شذوذ `signCount` (اشتباه استنساخ) لمنع أي مصادقة لاحقة به.
    pub frozen: bool,
}

/// مدخلات التحقق من تأكيد `WebAuthn` الواردة من العميل (لا تحتوي سياسة الخادم مثل `require_uv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionInput<'a> {
    pub claimed_user_id: u64,
    pub credential_id: &'a str,
    pub origin: &'a str,
    pub rp_id_hash: [u8; 32],
    pub challenge: &'a str,
    pub flags: u8,
    pub sign_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingChallenge {
    expected_user_id: u64,
    require_uv: bool,
}

/// مدقّق تأكيدات `WebAuthn` / `FIDO2` / `Passkeys` على الخادم.
///
/// يتحقق بالترتيب من:
/// 1. استهلاك التحدّي (`challenge`) ذرّيًا لمرة واحدة أولًا (حتى عند فشل الفحوص اللاحقة)
///    مع استرجاع `expected_user_id` وسياسة `require_uv` المحفوظة على الخادم.
/// 2. تطابق `origin` الحرفي ضد الأصل المتوقَّع.
/// 3. تطابق `rpIdHash` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`).
/// 4. أعلام `UP` (إلزامي دائمًا) و `UV` (عند `pending.require_uv == true`).
/// 5. ملكية `credential_id` للحساب المرتبط بالتحدّي وحالة عدم التجميد (`!frozen`).
/// 6. كشف الاستنساخ عبر `signCount` وتجميد المفتاح فورًا قبل رفض الطلب،
///    مع دعم مفاتيح Passkeys المتزامنة (`0 -> 0`).
pub struct WebAuthnVerifier {
    expected_origin: String,
    expected_rp_id_hash: [u8; 32],
    pending_challenges: HashMap<String, PendingChallenge>,
    credentials: HashMap<String, StoredPasskey>,
}

impl Drop for WebAuthnVerifier {
    fn drop(&mut self) {
        self.expected_rp_id_hash.zeroize();
        for (mut challenge, _) in self.pending_challenges.drain() {
            challenge.zeroize();
        }
        for (mut cred_id, _) in self.credentials.drain() {
            cred_id.zeroize();
        }
    }
}

impl ZeroizeOnDrop for WebAuthnVerifier {}

impl fmt::Debug for WebAuthnVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnVerifier")
            .field("expected_origin", &self.expected_origin)
            .field("expected_rp_id_hash", &"[REDACTED]")
            .field("pending_challenges", &"[REDACTED]")
            .field("pending_challenges_count", &self.pending_challenges.len())
            .field("credentials_count", &self.credentials.len())
            .finish()
    }
}

impl WebAuthnVerifier {
    /// ينشئ مدقّق `WebAuthn` لأصل وتجزئة `rpIdHash` محددين.
    pub fn new(expected_origin: impl Into<String>, expected_rp_id_hash: [u8; 32]) -> Self {
        Self {
            expected_origin: expected_origin.into(),
            expected_rp_id_hash,
            pending_challenges: HashMap::new(),
            credentials: HashMap::new(),
        }
    }

    /// يسجّل مفتاح `Passkey` أو مفتاح عتادي مربوطًا بصاحبه، ويرفض المعرّف الفارغ أو المكرَّر.
    pub fn register_credential(
        &mut self,
        cred_id: impl Into<String>,
        key: StoredPasskey,
    ) -> Result<(), ModernAuthError> {
        let cred_id = cred_id.into();
        if cred_id.trim().is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        if self.credentials.contains_key(&cred_id) {
            return Err(ModernAuthError::DuplicateCredential);
        }
        self.credentials.insert(cred_id, key);
        Ok(())
    }

    /// يُصدر تحدّيًا أحادي الاستخدام مربوطًا على الخادم بمعرّف المستخدم المتوقَّع وسياسة `require_uv`.
    pub fn issue_challenge(
        &mut self,
        challenge: impl Into<String>,
        expected_user_id: u64,
        require_uv: bool,
    ) -> Result<(), ModernAuthError> {
        let challenge = challenge.into();
        if challenge.trim().is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        if self.pending_challenges.contains_key(&challenge) {
            return Err(ModernAuthError::DuplicateChallenge);
        }
        self.pending_challenges.insert(
            challenge,
            PendingChallenge {
                expected_user_id,
                require_uv,
            },
        );
        Ok(())
    }

    /// يعيد عدّاد التوقيعات المخزَّن حاليًا لمفتاح معيّن.
    pub fn stored_sign_count(&self, cred_id: &str) -> Option<u32> {
        self.credentials.get(cred_id).map(|k| k.last_sign_count)
    }

    /// يعيد ما إذا كان المفتاح مجمَّدًا بسبب اشتباه استنساخ.
    pub fn is_credential_frozen(&self, cred_id: &str) -> Option<bool> {
        self.credentials.get(cred_id).map(|k| k.frozen)
    }

    /// يتحقق من تأكيد `WebAuthn` ويحدّث `last_sign_count` عند النجاح، أو يجمّد المفتاح عند اشتباه الاستنساخ.
    pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
        // 1. استهلاك التحدّي ذرّيًا أولًا لمنع Replay ومنع إعادة المحاولة عند فشل أي فحص لاحق
        let pending = self
            .pending_challenges
            .remove(input.challenge)
            .ok_or(ModernAuthError::UnknownOrReplayedChallenge)?;

        // 2. التحقق الحرفي من الأصل (Origin) وتجزئة rpIdHash بزمن ثابت
        if input.origin != self.expected_origin {
            return Err(ModernAuthError::OriginMismatch);
        }
        if !bool::from(input.rp_id_hash.ct_eq(&self.expected_rp_id_hash)) {
            return Err(ModernAuthError::RpIdHashMismatch);
        }

        // 3. التحقق من أعلام UP (إلزامي) و UV (وفق سياسة الخادم المرتبطة بالتحدّي)
        if (input.flags & FLAG_UP) == 0 {
            return Err(ModernAuthError::UserPresenceMissing);
        }
        if pending.require_uv && (input.flags & FLAG_UV) == 0 {
            return Err(ModernAuthError::UserVerificationRequired);
        }

        // 4. منع ربط المفتاح عبر الحسابات ورفض المفاتيح المجمَّدة فورًا
        if input.claimed_user_id != pending.expected_user_id {
            return Err(ModernAuthError::CredentialOwnerMismatch);
        }
        let stored = self
            .credentials
            .get_mut(input.credential_id)
            .ok_or(ModernAuthError::UnknownCredential)?;
        if stored.frozen {
            return Err(ModernAuthError::CredentialFrozen);
        }
        if stored.owner_user_id != pending.expected_user_id {
            return Err(ModernAuthError::CredentialOwnerMismatch);
        }

        // 5. كشف الاستنساخ عبر signCount وتجميد المفتاح فورًا مع دعم Passkeys المتزامنة (0 -> 0)
        if stored.is_synced_passkey && stored.last_sign_count == 0 && input.sign_count == 0 {
            return Ok(());
        }
        if input.sign_count <= stored.last_sign_count {
            stored.frozen = true;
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

/// حارس يمنع إعادة استخدام رمز `TOTP` (`RFC 6238`) داخل نفس خطوة الـ 30 ثانية أو أي خطوة أقدم،
/// ويحصر الخطوة الزمنية ضمن نافذة انحراف محدودة (`current_step ± max_skew`) لمنع قفل الحساب بقيم مستقبلية.
#[derive(Debug, Default)]
pub struct TotpReplayGuard {
    last_accepted_step: HashMap<u64, u64>,
}

impl TotpReplayGuard {
    /// ينشئ حارسًا جديدًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يقبل الخطوة الزمنية فقط إذا كانت ضمن `[current_step - max_skew, current_step + max_skew]`
    /// (بحساب مُشبَع يمنع الفيضان) وأكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم.
    pub fn accept_step(
        &mut self,
        user_id: u64,
        time_step: u64,
        current_step: u64,
        max_skew: u64,
    ) -> Result<(), ModernAuthError> {
        let min_step = current_step.saturating_sub(max_skew);
        let max_step = current_step.saturating_add(max_skew);
        if time_step < min_step || time_step > max_step {
            return Err(ModernAuthError::TotpStepOutOfWindow {
                current_step,
                max_skew,
                received_step: time_step,
            });
        }
        if let Some(&prev) = self.last_accepted_step.get(&user_id)
            && time_step <= prev
        {
            return Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: prev,
                received_step: time_step,
            });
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

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct RememberMeRecord {
    #[zeroize(skip)]
    user_id: u64,
    validator_hash: CtDigest32,
}

impl fmt::Debug for RememberMeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberMeRecord")
            .field("user_id", &self.user_id)
            .field("validator_hash", &self.validator_hash)
            .finish()
    }
}

/// مخزن جلسات «تذكّرني» (`Remember-Me`) بنمط `selector:validator`.
///
/// - يُخزَّن `validator` كتجزئة `SHA-256` فقط داخل [`CtDigest32`].
/// - تُقارن التجزئة بزمن ثابت عبر [`subtle::ConstantTimeEq`].
/// - يرفض تكرار `selector`، ويفرض قائمة سماح `cookie-octet` وفق RFC 6265 §4.1.1 (باستثناء `:`)، ويرفض التدوير الذاتي.
/// - عند النجاح يُدوَّر `validator` فورًا.
/// - عند تطابق `selector` مع خطأ `validator` يُكتشَف اختراق السلسلة فتُبطَل **جميع**
///   جلسات «تذكّرني» لهذا المستخدم فورًا.
#[derive(Default)]
pub struct RememberMeStore {
    records: HashMap<String, RememberMeRecord>,
}

impl Drop for RememberMeStore {
    fn drop(&mut self) {
        for (mut selector, _record) in self.records.drain() {
            selector.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RememberMeStore {}

impl fmt::Debug for RememberMeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberMeStore")
            .field("records", &"[REDACTED]")
            .field("records_count", &self.records.len())
            .finish()
    }
}

impl RememberMeStore {
    /// ينشئ مخزنًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_validator(validator: &str) -> CtDigest32 {
        CtDigest32::new(Sha256::digest(validator.as_bytes()).into())
    }

    fn is_valid_cookie_component(part: &str) -> bool {
        // RFC 6265 §4.1.1 `cookie-octet` minus `:` (0x3A, used as selector:validator delimiter):
        // %x21 / %x23-2B / %x2D-39 / %x3C-5B / %x5D-7E
        !part.is_empty()
            && part
                .bytes()
                .all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E))
    }

    fn parse_cookie(cookie: &str) -> Result<(&str, &str), ModernAuthError> {
        let (selector, validator) = cookie
            .split_once(':')
            .ok_or(ModernAuthError::MalformedRememberMeCookie)?;
        if !Self::is_valid_cookie_component(selector) || !Self::is_valid_cookie_component(validator)
        {
            return Err(ModernAuthError::MalformedRememberMeCookie);
        }
        Ok((selector, validator))
    }

    /// يُصدر كوكي `selector:validator` ويخزّن تجزئة `SHA-256(validator)` فقط،
    /// مع رفض `selector` المكرّر وفرض قائمة سماح `cookie-octet` وفق RFC 6265 §4.1.1 (باستثناء `:`).
    pub fn issue(
        &mut self,
        user_id: u64,
        selector: impl Into<String>,
        validator: &str,
    ) -> Result<String, ModernAuthError> {
        let selector = selector.into();
        if !Self::is_valid_cookie_component(&selector)
            || !Self::is_valid_cookie_component(validator)
        {
            return Err(ModernAuthError::MalformedRememberMeCookie);
        }
        if self.records.contains_key(&selector) {
            return Err(ModernAuthError::DuplicateRememberMeSelector);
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

    /// يتحقق من كوكي `selector:validator`، ويرفض التدوير الذاتي، ويدوّره عند النجاح،
    /// ويُبطل كل جلسات المستخدم عند كشف السرقة.
    pub fn verify_and_rotate(
        &mut self,
        cookie: &str,
        new_validator: &str,
    ) -> Result<(u64, String), ModernAuthError> {
        let (selector, provided_validator) = Self::parse_cookie(cookie)?;
        if !Self::is_valid_cookie_component(new_validator) {
            return Err(ModernAuthError::MalformedRememberMeCookie);
        }

        let (user_id, matches) = {
            let record = self
                .records
                .get(selector)
                .ok_or(ModernAuthError::UnknownRememberMeSelector)?;
            let provided_hash = Self::hash_validator(provided_validator);
            let is_match = bool::from(provided_hash.ct_eq(&record.validator_hash));
            (record.user_id, is_match)
        };

        if !matches {
            // كشف السرقة: إبطال كل جلسات Remember-Me لهذا المستخدم فورًا
            self.revoke_all_for_user(user_id);
            return Err(ModernAuthError::RememberMeTheftDetected { user_id });
        }

        let new_hash = Self::hash_validator(new_validator);
        if let Some(record) = self.records.get_mut(selector) {
            if bool::from(new_hash.ct_eq(&record.validator_hash)) {
                return Err(ModernAuthError::RememberMeValidatorReused);
            }
            // تدوير validator فورًا لمنع إعادة استخدام الكوكي القديم
            record.validator_hash = new_hash;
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

struct PendingOAuthState {
    session_id: SecretString,
    expected_issuer: String,
}

impl ZeroizeOnDrop for PendingOAuthState {}

impl fmt::Debug for PendingOAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOAuthState")
            .field("session_id", &self.session_id)
            .field("expected_issuer", &self.expected_issuer)
            .finish()
    }
}

/// حارس ضد هجوم `OAuth Mix-Up` و`Login CSRF` عبر ربط `state` بمعرّف الجلسة
/// والتحقق الحرفي من معرّف المصدِر `iss` وفق `RFC 9207`.
#[derive(Default)]
pub struct OAuthMixUpGuard {
    pending_states: HashMap<String, PendingOAuthState>,
}

impl Drop for OAuthMixUpGuard {
    fn drop(&mut self) {
        for (mut state, _pending) in self.pending_states.drain() {
            state.zeroize();
        }
    }
}

impl ZeroizeOnDrop for OAuthMixUpGuard {}

impl fmt::Debug for OAuthMixUpGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthMixUpGuard")
            .field("pending_states", &"[REDACTED]")
            .field("pending_states_count", &self.pending_states.len())
            .finish()
    }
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
        if expected_issuer.trim().is_empty() {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        let received = received_iss
            .filter(|s| !s.trim().is_empty())
            .ok_or(ModernAuthError::MissingIssuer)?;
        if received != expected_issuer {
            return Err(ModernAuthError::IssuerMismatch {
                expected: expected_issuer.to_string(),
                received: received.to_string(),
            });
        }
        Ok(())
    }

    /// يسجّل بداية تدفق `OAuth` بربط `state` الفريد بمعرّف الجلسة `session_id`
    /// وبالمصدِر المتوقَّع (`expected_issuer`).
    pub fn start_flow(
        &mut self,
        state: impl Into<String>,
        session_id: impl Into<String>,
        expected_issuer: impl Into<String>,
    ) -> Result<(), ModernAuthError> {
        let state = state.into();
        let session_id = SecretString::new(session_id);
        let expected_issuer = expected_issuer.into();
        if state.trim().is_empty()
            || session_id.as_str().trim().is_empty()
            || expected_issuer.trim().is_empty()
        {
            return Err(ModernAuthError::EmptyTokenOrParameter);
        }
        if self.pending_states.contains_key(&state) {
            return Err(ModernAuthError::DuplicateOAuthState);
        }
        self.pending_states.insert(
            state,
            PendingOAuthState {
                session_id,
                expected_issuer,
            },
        );
        Ok(())
    }

    /// يستهلك `state` لمرة واحدة (حتى عند الفشل)، ويتحقق من تطابق `session_id` بزمن ثابت (`Login CSRF`)،
    /// ثم يتحقق حرفيًا من معرّف المصدِر `iss` (`RFC 9207`).
    pub fn verify_callback(
        &mut self,
        state: &str,
        session_id: &str,
        received_iss: Option<&str>,
    ) -> Result<String, ModernAuthError> {
        let pending = self
            .pending_states
            .remove(state)
            .ok_or(ModernAuthError::UnknownOAuthState)?;
        if !bool::from(pending.session_id.as_bytes().ct_eq(session_id.as_bytes())) {
            return Err(ModernAuthError::OAuthSessionMismatch);
        }
        Self::verify_issuer(&pending.expected_issuer, received_iss)?;
        Ok(pending.expected_issuer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- 1. ScopedToken<S> & RecoveryService ----

    #[test]
    fn recovery_service_consumes_password_reset_once_and_bumps_session_version() {
        assert_eq!(std::mem::size_of::<EmailVerifyScope>(), 0);
        assert_eq!(std::mem::size_of::<PasswordResetScope>(), 0);
        let mut recovery = RecoveryService::new();
        assert_eq!(recovery.session_version(7), 1);

        let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
        assert_eq!(email_tok.user_id(), 7);
        assert_eq!(email_tok.token_id(), "ev:7:ev-1");
        assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));
        // تفعيل البريد لا يرفع session_version
        assert_eq!(recovery.session_version(7), 1);

        // إعادة استخدام نفس معرّف رمز تفعيل البريد المستهلَك تُرفض وقت الإصدار
        assert_eq!(
            recovery.issue_email_verify(7, "ev-1").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );

        let reset_tok = recovery.issue_password_reset(7, "pr-1").unwrap();
        assert_eq!(recovery.complete_password_reset(reset_tok), Ok(2));
        assert_eq!(recovery.session_version(7), 2);

        // إعادة إصدار نفس معرّف الرمز المستهلَك تُرفض وقت الإصدار (Single-Use)
        assert_eq!(
            recovery.issue_password_reset(7, "pr-1").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );
        assert_eq!(recovery.session_version(7), 2);
    }

    #[test]
    fn recovery_service_rejects_duplicate_and_consumed_ids_without_corrupting_live_tokens() {
        let mut recovery = RecoveryService::new();

        // إصدار رمز تفعيل بريد نشط ثم محاولة إعادة إصدار نفس المعرّف تُرفض ولا تُفسد الرمز النشط
        let live_ev = recovery.issue_email_verify(7, "ev-live").unwrap();
        assert_eq!(
            recovery.issue_email_verify(7, "ev-live").unwrap_err(),
            ModernAuthError::DuplicateRecoveryToken
        );
        // الرمز النشط ما زال صالحًا للاستهلاك
        assert_eq!(recovery.complete_email_verify(live_ev), Ok(7));

        // وجود رمز نشط جديد ثم محاولة إعادة إصدار معرّف مستهلَك سابقًا لا تُبطل الرمز النشط
        let live_ev2 = recovery.issue_email_verify(7, "ev-live-2").unwrap();
        assert_eq!(
            recovery.issue_email_verify(7, "ev-live").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );
        assert_eq!(recovery.complete_email_verify(live_ev2), Ok(7));

        // نفس الضمانات لرموز إعادة تعيين كلمة المرور
        let live_pr = recovery.issue_password_reset(7, "pr-live").unwrap();
        assert_eq!(
            recovery.issue_password_reset(7, "pr-live").unwrap_err(),
            ModernAuthError::DuplicateRecoveryToken
        );
        assert_eq!(recovery.complete_password_reset(live_pr), Ok(2));

        let live_pr2 = recovery.issue_password_reset(7, "pr-live-2").unwrap();
        assert_eq!(
            recovery.issue_password_reset(7, "pr-live").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );
        assert_eq!(recovery.complete_password_reset(live_pr2), Ok(3));
        assert_eq!(recovery.session_version(7), 3);
    }

    #[test]
    fn recovery_service_supersedes_prior_active_token_and_rejects_cross_instance() {
        let mut recovery = RecoveryService::new();
        let mut other = RecoveryService::new();

        // إصدار رمز أحدث لنفس المستخدم ونفس الغرض يُبطل الرمز السابق فورًا
        let old_reset = recovery.issue_password_reset(7, "pr-old").unwrap();
        let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
        let new_reset = recovery.issue_password_reset(7, "pr-new").unwrap();

        assert_eq!(
            recovery.complete_password_reset(old_reset),
            Err(ModernAuthError::TokenRevokedOrUnknown)
        );
        assert_eq!(recovery.session_version(7), 1);

        // الرمز الأحدث ما زال صالحًا، ورمز الغرض الآخر لم يتأثر
        assert_eq!(recovery.complete_password_reset(new_reset), Ok(2));
        assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));

        // إبطال رمز تفعيل البريد عند إصدار رمز أحدث
        let old_ev = recovery.issue_email_verify(7, "ev-old").unwrap();
        let new_ev = recovery.issue_email_verify(7, "ev-new").unwrap();
        assert_eq!(
            recovery.complete_email_verify(old_ev),
            Err(ModernAuthError::TokenRevokedOrUnknown)
        );
        assert_eq!(recovery.complete_email_verify(new_ev), Ok(7));

        // رمز صادر من نسخة RecoveryService أخرى يُرفض
        let foreign_reset = other.issue_password_reset(7, "pr-foreign").unwrap();
        assert_eq!(
            recovery.complete_password_reset(foreign_reset),
            Err(ModernAuthError::TokenRevokedOrUnknown)
        );
        let foreign_ev = other.issue_email_verify(7, "ev-foreign").unwrap();
        assert_eq!(
            recovery.complete_email_verify(foreign_ev),
            Err(ModernAuthError::TokenRevokedOrUnknown)
        );
    }

    #[test]
    fn recovery_service_rejects_empty_token_id() {
        let mut recovery = RecoveryService::new();
        assert_eq!(
            recovery.issue_email_verify(7, "   ").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );
        assert_eq!(
            recovery.issue_password_reset(7, "").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );
    }

    #[test]
    fn scoped_tokens_and_recovery_service_implement_zeroize_on_drop_and_redact_debug() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<SecretString>();
        assert_zeroize_on_drop::<CtDigest32>();
        assert_zeroize_on_drop::<ScopedToken<EmailVerifyScope>>();
        assert_zeroize_on_drop::<ScopedToken<PasswordResetScope>>();
        assert_zeroize_on_drop::<RecoveryService>();

        let mut recovery = RecoveryService::new();
        let email_tok = recovery
            .issue_email_verify(42, "ultra-secret-email-token-999")
            .unwrap();
        let reset_tok = recovery
            .issue_password_reset(42, "ultra-secret-reset-token-888")
            .unwrap();

        let email_debug = format!("{email_tok:?}");
        assert!(email_debug.contains("[REDACTED]"));
        assert!(!email_debug.contains("ultra-secret-email-token-999"));
        assert!(!email_debug.contains("ev:42:"));

        let reset_debug = format!("{reset_tok:?}");
        assert!(reset_debug.contains("[REDACTED]"));
        assert!(!reset_debug.contains("ultra-secret-reset-token-888"));
        assert!(!reset_debug.contains("pr:42:"));

        let service_debug = format!("{recovery:?}");
        assert!(service_debug.contains("[REDACTED]"));
        assert!(!service_debug.contains("ultra-secret-email-token-999"));
        assert!(!service_debug.contains("ultra-secret-reset-token-888"));
    }

    // ---- 2. WebAuthnVerifier ----

    fn make_verifier() -> (WebAuthnVerifier, [u8; 32]) {
        let rp_hash = compute_rp_id_hash("auth.example.com");
        let mut verifier = WebAuthnVerifier::new("https://auth.example.com", rp_hash);
        verifier
            .register_credential(
                "cred-hw-1",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 10,
                    is_synced_passkey: false,
                    frozen: false,
                },
            )
            .unwrap();
        verifier
            .register_credential(
                "cred-synced-1",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 0,
                    is_synced_passkey: true,
                    frozen: false,
                },
            )
            .unwrap();
        verifier
            .register_credential(
                "cred-hw-zero",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 0,
                    is_synced_passkey: false,
                    frozen: false,
                },
            )
            .unwrap();
        (verifier, rp_hash)
    }

    #[test]
    fn webauthn_accepts_valid_assertion_and_rejects_challenge_replay() {
        let (mut verifier, rp_hash) = make_verifier();
        verifier.issue_challenge("ch-100", 7, true).unwrap();

        let input = AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-100",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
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
    fn webauthn_rejects_empty_and_duplicate_credentials_and_challenges() {
        let (mut verifier, _) = make_verifier();
        let key = StoredPasskey {
            owner_user_id: 7,
            last_sign_count: 0,
            is_synced_passkey: false,
            frozen: false,
        };
        assert_eq!(
            verifier.register_credential("   ", key.clone()),
            Err(ModernAuthError::EmptyTokenOrParameter)
        );
        assert_eq!(
            verifier.register_credential("cred-hw-1", key),
            Err(ModernAuthError::DuplicateCredential)
        );

        assert_eq!(
            verifier.issue_challenge("", 7, true),
            Err(ModernAuthError::EmptyTokenOrParameter)
        );
        verifier.issue_challenge("ch-dup", 7, true).unwrap();
        assert_eq!(
            verifier.issue_challenge("ch-dup", 7, true),
            Err(ModernAuthError::DuplicateChallenge)
        );
    }

    #[test]
    fn webauthn_rejects_origin_rpid_flags_owner_unknown_and_consumes_failed_challenges() {
        let (mut verifier, rp_hash) = make_verifier();

        // أصل مختلف (موقع تصيّد) + استهلاك التحدّي رغم الفشل
        verifier.issue_challenge("ch-origin", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com.evil.test",
                rp_id_hash: rp_hash,
                challenge: "ch-origin",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
            }),
            Err(ModernAuthError::OriginMismatch)
        );
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-origin",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
            }),
            Err(ModernAuthError::UnknownOrReplayedChallenge)
        );

        // تجزئة rpIdHash غير مطابقة + استهلاك التحدّي رغم الفشل
        verifier.issue_challenge("ch-rpid", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: compute_rp_id_hash("evil.example.com"),
                challenge: "ch-rpid",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
            }),
            Err(ModernAuthError::RpIdHashMismatch)
        );
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-rpid",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
            }),
            Err(ModernAuthError::UnknownOrReplayedChallenge)
        );

        // غياب UP
        verifier.issue_challenge("ch-up", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-up",
                flags: FLAG_UV,
                sign_count: 11,
            }),
            Err(ModernAuthError::UserPresenceMissing)
        );

        // غياب UV عند اشتراطه على الخادم
        verifier.issue_challenge("ch-uv", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-uv",
                flags: FLAG_UP,
                sign_count: 11,
            }),
            Err(ModernAuthError::UserVerificationRequired)
        );

        // السماح بغياب UV فقط عندما تحدّد سياسة الخادم require_uv = false
        verifier.issue_challenge("ch-no-uv", 7, false).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-no-uv",
                flags: FLAG_UP,
                sign_count: 11,
            }),
            Ok(())
        );
        assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

        // مفتاح غير مسجّل
        verifier.issue_challenge("ch-unknown", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-does-not-exist",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-unknown",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 12,
            }),
            Err(ModernAuthError::UnknownCredential)
        );

        // ربط مفتاح بحساب مختلف (Cross-Account Binding)
        verifier.issue_challenge("ch-owner", 99, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 99,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-owner",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 12,
            }),
            Err(ModernAuthError::CredentialOwnerMismatch)
        );

        // عدم تطابق claimed_user_id مع expected_user_id المرتبط بالتحدّي
        verifier.issue_challenge("ch-user-bind", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 99,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-user-bind",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 12,
            }),
            Err(ModernAuthError::CredentialOwnerMismatch)
        );
    }

    #[test]
    fn webauthn_freezes_cloned_credential_and_rejects_nonsynced_zero_counter() {
        let (mut verifier, rp_hash) = make_verifier();

        // كشف استنساخ المفتاح العتادي (signCount ثابت أو متراجع) يجمّد المفتاح فورًا
        verifier.issue_challenge("ch-clone", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-clone",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 10,
            }),
            Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: 10,
                received_count: 10,
            })
        );
        assert_eq!(verifier.is_credential_frozen("cred-hw-1"), Some(true));

        // أي محاولة لاحقة بالمفتاح المجمَّد تُرفض فورًا حتى مع sign_count أعلى
        verifier
            .issue_challenge("ch-after-freeze", 7, true)
            .unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-after-freeze",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 25,
            }),
            Err(ModernAuthError::CredentialFrozen)
        );
        assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(10));

        // مفتاح غير متزامن مع 0 -> 0 يُرفض كاشتباه استنساخ ويُجمَّد
        verifier.issue_challenge("ch-hw-zero", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-zero",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-hw-zero",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 0,
            }),
            Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: 0,
                received_count: 0,
            })
        );
        assert_eq!(verifier.is_credential_frozen("cred-hw-zero"), Some(true));
    }

    #[test]
    fn webauthn_supports_synced_passkey_zero_sign_count() {
        let (mut verifier, rp_hash) = make_verifier();
        verifier.issue_challenge("ch-sync-1", 7, true).unwrap();
        verifier.issue_challenge("ch-sync-2", 7, true).unwrap();

        let first = AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-synced-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-sync-1",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 0,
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
    fn totp_replay_guard_rejects_same_or_older_step_and_out_of_window_lockout() {
        let mut guard = TotpReplayGuard::new();
        assert_eq!(guard.accept_step(7, 58_000_100, 58_000_100, 1), Ok(()));
        assert_eq!(guard.last_accepted_step(7), Some(58_000_100));

        // خطوة مستقبلية متطرفة (u64::MAX) تُرفض دون تعديل last_accepted_step (منع Lockout DoS)
        assert_eq!(
            guard.accept_step(7, u64::MAX, 58_000_100, 1),
            Err(ModernAuthError::TotpStepOutOfWindow {
                current_step: 58_000_100,
                max_skew: 1,
                received_step: u64::MAX,
            })
        );
        assert_eq!(guard.last_accepted_step(7), Some(58_000_100));

        // خطوة قديمة خارج نافذة الانحراف تُرفض
        assert_eq!(
            guard.accept_step(7, 58_000_098, 58_000_100, 1),
            Err(ModernAuthError::TotpStepOutOfWindow {
                current_step: 58_000_100,
                max_skew: 1,
                received_step: 58_000_098,
            })
        );

        // نفس النافذة تُرفض
        assert_eq!(
            guard.accept_step(7, 58_000_100, 58_000_100, 1),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_100,
            })
        );
        // نافذة أقدم ضمن الانحراف المسموح تُرفض كإعادة استخدام
        assert_eq!(
            guard.accept_step(7, 58_000_099, 58_000_100, 1),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_099,
            })
        );
        // مستخدم آخر مستقل تمامًا
        assert_eq!(guard.accept_step(8, 58_000_100, 58_000_100, 1), Ok(()));
        // خطوة لاحقة ضمن النافذة للمستخدم الأول تُقبل
        assert_eq!(guard.accept_step(7, 58_000_101, 58_000_100, 1), Ok(()));

        // حدود الإشباع عند 0 و u64::MAX بلا فيضان أو panic
        assert_eq!(guard.accept_step(9, 0, 0, 1), Ok(()));
        assert_eq!(guard.accept_step(10, u64::MAX, u64::MAX, 1), Ok(()));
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

        // التحقق من الكوكي المدوَّر نفسه ينجح ويدوّر مجددًا
        let (uid2, rotated_twice) = store
            .verify_and_rotate(&rotated_laptop, "val-rotated-twice-256bit")
            .unwrap();
        assert_eq!(uid2, 42);
        assert_eq!(rotated_twice, "sel-laptop:val-rotated-twice-256bit");

        // إعادة استخدام الكوكي القديم بعد التدوير = كشف سرقة وإبطال كافة جلسات المستخدم 42
        assert_eq!(
            store.verify_and_rotate(&cookie_laptop, "val-attacker-next"),
            Err(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
        );
        assert_eq!(store.active_sessions_for_user(42), 0);
        // جلسات المستخدمين الآخرين لا تتأثر
        assert_eq!(store.active_sessions_for_user(99), 1);
        assert!(
            store
                .verify_and_rotate(&cookie_other_user, "val-other-rotated")
                .is_ok()
        );
    }

    #[test]
    fn remember_me_rejects_duplicates_delimiters_crlf_self_rotation_and_unknown_cookies() {
        let mut store = RememberMeStore::new();
        let cookie = store.issue(42, "sel-1", "val-1").unwrap();

        // رفض تكرار selector
        assert_eq!(
            store.issue(42, "sel-1", "val-other"),
            Err(ModernAuthError::DuplicateRememberMeSelector)
        );
        // رفض المسافات والفواصل المنقوطة و CRLF
        assert_eq!(
            store.issue(42, "sel;evil", "val-ok"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        assert_eq!(
            store.issue(42, "sel-ok", "val\r\nSet-Cookie: x=1"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        assert_eq!(
            store.issue(42, "sel ok", "val-ok"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        assert_eq!(
            store.verify_and_rotate(&cookie, "val;bad"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        assert_eq!(
            store.verify_and_rotate(&cookie, "val\nnext"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );

        // رفض التدوير الذاتي (new_validator == current) دون إبطال الجلسة
        assert_eq!(
            store.verify_and_rotate(&cookie, "val-1"),
            Err(ModernAuthError::RememberMeValidatorReused)
        );
        assert_eq!(store.active_sessions_for_user(42), 1);
        assert!(store.verify_and_rotate(&cookie, "val-2").is_ok());

        // كوكيات مشوّهة أو غير معروفة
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

    #[test]
    fn remember_me_enforces_rfc6265_cookie_octet_allowlist() {
        let mut store = RememberMeStore::new();
        let valid_cookie = store
            .issue(42, "sel!#+-9<[ ]~".replace(' ', ""), "val_AZ09.~")
            .unwrap();

        for bad in [
            "bad\0null",
            "bad\x01ctrl",
            "bad\x1fctrl",
            "bad\x7fdel",
            "bad space",
            "bad\ttab",
            "bad\rcr",
            "bad\nlf",
            "bad\"quote",
            "bad,comma",
            "bad;semi",
            "bad\\slash",
            "bad:colon",
            "badéutf8",
            "قيمة",
        ] {
            assert_eq!(
                store.issue(42, bad, "val-ok"),
                Err(ModernAuthError::MalformedRememberMeCookie),
                "expected selector {bad:?} to be rejected"
            );
            assert_eq!(
                store.issue(42, "sel-ok", bad),
                Err(ModernAuthError::MalformedRememberMeCookie),
                "expected validator {bad:?} to be rejected"
            );
            assert_eq!(
                store.verify_and_rotate(&valid_cookie, bad),
                Err(ModernAuthError::MalformedRememberMeCookie),
                "expected rotated validator {bad:?} to be rejected"
            );
        }

        // الجلسة الأصلية لم تتأثر بالمحاولات المشوّهة ويمكن تدويرها بقيمة RFC 6265 صالحة
        assert!(
            store
                .verify_and_rotate(&valid_cookie, "val!#+-9<[]~")
                .is_ok()
        );
    }

    // ---- 5. OAuthMixUpGuard (RFC 9207) ----

    #[test]
    fn oauth_mixup_guard_enforces_rfc9207_session_binding_and_single_use_state() {
        let mut guard = OAuthMixUpGuard::new();
        guard
            .start_flow("state-1", "sess-victim", "https://idp-a.example.com")
            .unwrap();

        // رفض تكرار state النشط
        assert_eq!(
            guard.start_flow("state-1", "sess-victim", "https://idp-a.example.com"),
            Err(ModernAuthError::DuplicateOAuthState)
        );

        assert_eq!(
            guard.verify_callback("state-1", "sess-victim", Some("https://idp-a.example.com")),
            Ok("https://idp-a.example.com".to_string())
        );
        // إعادة استخدام نفس state تُرفض
        assert_eq!(
            guard.verify_callback("state-1", "sess-victim", Some("https://idp-a.example.com")),
            Err(ModernAuthError::UnknownOAuthState)
        );

        // هجوم Login CSRF: جلسة مختلفة تُرفض وتُستهلك state
        guard
            .start_flow("state-csrf", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback(
                "state-csrf",
                "sess-attacker",
                Some("https://idp-a.example.com")
            ),
            Err(ModernAuthError::OAuthSessionMismatch)
        );
        assert_eq!(
            guard.verify_callback(
                "state-csrf",
                "sess-victim",
                Some("https://idp-a.example.com")
            ),
            Err(ModernAuthError::UnknownOAuthState)
        );

        // هجوم Mix-Up: استجابة من مزوّد مختلف تُرفض وتستهلك state
        guard
            .start_flow("state-2", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback(
                "state-2",
                "sess-victim",
                Some("https://idp-evil.example.com")
            ),
            Err(ModernAuthError::IssuerMismatch {
                expected: "https://idp-a.example.com".to_string(),
                received: "https://idp-evil.example.com".to_string(),
            })
        );
        assert_eq!(
            guard.verify_callback("state-2", "sess-victim", Some("https://idp-a.example.com")),
            Err(ModernAuthError::UnknownOAuthState)
        );

        // غياب iss أو كونه مسافات فقط يُرفض كـ MissingIssuer
        guard
            .start_flow("state-3", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("state-3", "sess-victim", None),
            Err(ModernAuthError::MissingIssuer)
        );
        guard
            .start_flow("state-ws", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("state-ws", "sess-victim", Some("   \t ")),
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
        assert_eq!(
            OAuthMixUpGuard::verify_issuer("https://idp-a.example.com", Some("   ")),
            Err(ModernAuthError::MissingIssuer)
        );
    }

    #[test]
    fn auth_stores_implement_zeroize_on_drop_and_redact_debug() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<WebAuthnVerifier>();
        assert_zeroize_on_drop::<RememberMeRecord>();
        assert_zeroize_on_drop::<RememberMeStore>();
        assert_zeroize_on_drop::<PendingOAuthState>();
        assert_zeroize_on_drop::<OAuthMixUpGuard>();

        let (mut webauthn, _rp_hash) = make_verifier();
        webauthn
            .issue_challenge("secret-webauthn-challenge-xyz", 7, true)
            .unwrap();
        let webauthn_debug = format!("{webauthn:?}");
        assert!(webauthn_debug.contains("[REDACTED]"));
        assert!(!webauthn_debug.contains("secret-webauthn-challenge-xyz"));

        let mut remember_me = RememberMeStore::new();
        remember_me
            .issue(7, "sel-secret-999", "val-secret-888")
            .unwrap();
        let remember_debug = format!("{remember_me:?}");
        assert!(remember_debug.contains("[REDACTED]"));
        assert!(!remember_debug.contains("sel-secret-999"));
        assert!(!remember_debug.contains("val-secret-888"));

        let mut oauth = OAuthMixUpGuard::new();
        oauth
            .start_flow(
                "oauth-state-secret-111",
                "oauth-session-secret-222",
                "https://idp-a.example.com",
            )
            .unwrap();
        let oauth_debug = format!("{oauth:?}");
        assert!(oauth_debug.contains("[REDACTED]"));
        assert!(!oauth_debug.contains("oauth-state-secret-111"));
        assert!(!oauth_debug.contains("oauth-session-secret-222"));
    }
}
