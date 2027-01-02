//! # وحدة المصادقة الحديثة واسترداد الحسابات والهوية المؤسسية (الدرسان 6.1ب و 6.1ج)
//!
//! تغطي هذه الوحدة 5 ثوابت أمنية حديثة باستخدام بدائيات الأمان المشتركة (`secret-primitives`، `ttl-store`، `sha2`، `subtle`، `zeroize`) تحت `#![forbid(unsafe_code)]`:
//! 1. **فصل نطاق رموز الاسترداد (`ScopedToken<S>` + `Sealed` + `RecoveryService`):**
//!    منع خلط غرض الرموز (`Token Purpose Confusion`) وقت الترجمة مع استهلاك أحادي ورفع `session_version`.
//! 2. **مدقّق تأكيدات `WebAuthn` / `Passkeys` (`WebAuthnVerifier`):**
//!    التحقق الحرفي من `origin`، مقارنة `rpIdHash` بزمن ثابت، استهلاك التحدّي لمرة واحدة،
//!    أعلام `UP`/`UV`، ربط المالك بالحساب، وكشف الاستنساخ عبر `signCount` مع دعم Passkeys المتزامنة (`0 -> 0`).
//! 3. **حارس منع إعادة استخدام `TOTP` (`TotpReplayGuard`):**
//!    رفض أي خطوة زمنية `<= last_accepted_step` لكل مستخدم.
//! 4. **مخزن «تذكّرني» (`RememberMeStore`):**
//!    نمط `selector:validator` مع تخزين تجزئة `validator` ومقارنة ثابتة الزمن وتدوير فوري عند النجاح
//!    وإبطال كافة جلسات المستخدم عند كشف السرقة (`Theft Detection`).
//! 5. **حارس هجوم خلط مزوّدي `OAuth` (`OAuthMixUpGuard` — `RFC 9207`):**
//!    التحقق الحرفي من معرّف المصدِر `iss` مقابل المصدِر المتوقَّع المحفوظ في الجلسة.

use secret_primitives::CtDigest32;
use sha2::{Digest, Sha256};
use std::fmt;

ttl_store::define_key_domains! {
    /// نطاق معرّفات `selector` لجلسات «تذكّرني» في `ex-06-web-security::modern_auth::session_oauth`.
    pub(crate) RememberMeSelectorDomain => b"ex06.modern_auth.remember_me_selector",
    /// نطاق حالات تدفق `OAuth` المعلّقة (`state`) في `ex-06-web-security::modern_auth::session_oauth`.
    pub(crate) OAuthStateDomain => b"ex06.modern_auth.oauth_state",
    /// نطاق الرموز المستهلَكة في خدمة استرداد الحسابات `ex-06-web-security::modern_auth::scoped_token`.
    pub(crate) RecoveryUsedTokenDomain => b"ex06.modern_auth.recovery_used_token",
    /// نطاق رموز تفعيل البريد النشطة في `ex-06-web-security::modern_auth::scoped_token`.
    pub(crate) RecoveryEmailVerifyDomain => b"ex06.modern_auth.recovery_email_verify",
    /// نطاق رموز إعادة تعيين كلمة المرور النشطة في `ex-06-web-security::modern_auth::scoped_token`.
    pub(crate) RecoveryPasswordResetDomain => b"ex06.modern_auth.recovery_password_reset",
    /// نطاق إصدارات الجلسة (`session_version`) في `ex-06-web-security::modern_auth::scoped_token`.
    pub(crate) RecoverySessionVersionDomain => b"ex06.modern_auth.recovery_session_version",
}

/// السعة المضمَّنة على المكدس لوسم خطأ مصادقة (`60` بايتًا) دون أي تخصيص كومة
/// مع إبقاء حجم [`OAuthMixUpError`] ضمن سقف `128` بايت.
pub const INLINE_LABEL_CAP: usize = 60;

/// وسم نصي قصير مضمَّن على المكدس (`Copy`, `std` فقط) يحفظ شريحة UTF-8 صالحة حتى `60` بايتًا
/// مع قصّ آمن على حدود المحارف، ليمنع تضخيم الذاكرة (`DoS`) عبر أخطاء المصادقة غير الموثوقة.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InlineLabel {
    buf: [u8; INLINE_LABEL_CAP],
    len: u8,
    truncated: bool,
}

impl InlineLabel {
    /// ينشئ وسمًا مضمَّنًا من شريحة نصية مع قصّ آمن على حد محرف UTF-8 إذا تجاوزت `60` بايتًا.
    pub fn from_str_trunc(input: &str) -> Self {
        let mut buf = [0u8; INLINE_LABEL_CAP];
        let mut end = input.len().min(INLINE_LABEL_CAP);
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        if let (Some(dst), Some(src)) = (buf.get_mut(..end), input.as_bytes().get(..end)) {
            dst.copy_from_slice(src);
        }
        Self {
            buf,
            len: end as u8,
            truncated: end < input.len(),
        }
    }

    /// يعيد النص المخزَّن كشريحة `&str` دون تخصيص.
    #[inline]
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..usize::from(self.len))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("")
    }

    /// يعيد `true` إذا تم قصّ الإدخال الأصلي لاحتوائه داخل `INLINE_LABEL_CAP`.
    #[inline]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl From<&str> for InlineLabel {
    #[inline]
    fn from(value: &str) -> Self {
        Self::from_str_trunc(value)
    }
}

impl From<String> for InlineLabel {
    #[inline]
    fn from(value: String) -> Self {
        Self::from_str_trunc(&value)
    }
}

impl From<&String> for InlineLabel {
    #[inline]
    fn from(value: &String) -> Self {
        Self::from_str_trunc(value)
    }
}

impl PartialEq<&str> for InlineLabel {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        !self.truncated && self.as_str() == *other
    }
}

impl PartialEq<str> for InlineLabel {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        !self.truncated && self.as_str() == other
    }
}

impl fmt::Display for InlineLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())?;
        if self.truncated {
            f.write_str("...")?;
        }
        Ok(())
    }
}

impl fmt::Debug for InlineLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.truncated {
            write!(f, "{:?}...", self.as_str())
        } else {
            fmt::Debug::fmt(self.as_str(), f)
        }
    }
}

/// أخطاء خدمة استرداد الحسابات ورموز النطاق ([`RecoveryService`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    /// معرّف الرمز أو المعامل فارغ أو غير صالح.
    EmptyTokenOrParameter,
    /// تم استهلاك الرمز مسبقًا.
    TokenAlreadyConsumed,
    /// الرمز غير نشط في هذه الخدمة (تم إبطاله برمز أحدث أو صادر من نسخة أخرى).
    TokenRevokedOrUnknown,
    /// محاولة إصدار رمز استرداد أو تفعيل بمعرّف نشط مسبقًا.
    DuplicateRecoveryToken,
    /// امتلاء سعة المخزن المحدود (فشل مغلق).
    CapacityExceeded,
    /// مهلة الصلاحية (`ttl_secs`) صفرية أو غير صالحة (فشل مغلق).
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    RngUnavailable,
    /// بلغ إصدار الجلسة `u64::MAX` ولا يمكن رفعه لإبطال الجلسات السابقة (فشل مغلق).
    SessionVersionExhausted,
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTokenOrParameter => f.write_str("token or parameter must not be empty"),
            Self::TokenAlreadyConsumed => f.write_str("scoped token has already been consumed"),
            Self::TokenRevokedOrUnknown => {
                f.write_str("scoped token is revoked, superseded, or unknown to this service")
            }
            Self::DuplicateRecoveryToken => f.write_str("recovery token id is already active"),
            Self::CapacityExceeded => f.write_str("recovery store capacity exceeded"),
            Self::InvalidTtl => f.write_str("TTL must be greater than zero"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable while initializing store"),
            Self::SessionVersionExhausted => {
                f.write_str("session version counter reached u64::MAX and cannot be incremented")
            }
        }
    }
}

impl std::error::Error for RecoveryError {}

/// أخطاء مخزن «تذكّرني» ([`RememberMeStore`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RememberMeError {
    /// صيغة ملف تعريف ارتباط «تذكّرني» غير صالحة (المتوقَّع `selector:validator` ضمن بايتات `cookie-octet` وفق RFC 6265 §4.1.1 باستثناء `:`).
    MalformedCookie,
    /// معرّف `selector` مسجَّل مسبقًا.
    DuplicateSelector,
    /// معرّف `selector` غير معروف.
    UnknownSelector,
    /// محاولة تدوير ملف تعريف ارتباط «تذكّرني» بنفس `validator` الحالي (التدوير الذاتي مرفوض).
    ValidatorReused,
    /// امتلاء سعة المخزن المحدود (فشل مغلق).
    CapacityExceeded,
    /// كشف سرقة ملف تعريف ارتباط «تذكّرني» مع إبطال كل جلسات المستخدم.
    TheftDetected { user_id: u64 },
    /// مهلة الصلاحية (`ttl_secs`) صفرية أو غير صالحة (فشل مغلق).
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    RngUnavailable,
}

impl fmt::Display for RememberMeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedCookie => f.write_str("malformed remember-me cookie"),
            Self::DuplicateSelector => f.write_str("remember-me selector is already registered"),
            Self::UnknownSelector => f.write_str("unknown remember-me selector"),
            Self::ValidatorReused => f.write_str("remember-me rotation must use a fresh validator"),
            Self::CapacityExceeded => f.write_str("remember-me store capacity exceeded"),
            Self::TheftDetected { user_id } => {
                write!(f, "remember-me theft detected for user {user_id}")
            }
            Self::InvalidTtl => f.write_str("TTL must be greater than zero"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable while initializing store"),
        }
    }
}

impl std::error::Error for RememberMeError {}

/// أخطاء حارس هجوم خلط مزوّدي `OAuth` ([`OAuthMixUpGuard`]) بصفر تخصيص كومة عبر [`InlineLabel`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthMixUpError {
    /// معرّف الحالة أو المعامل فارغ أو غير صالح.
    EmptyTokenOrParameter,
    /// حالة تدفق `OAuth` غير معروفة أو مستهلَكة.
    UnknownState,
    /// حالة تدفق `OAuth` نشطة مسبقًا.
    DuplicateState,
    /// جلسة استدعاء `OAuth` لا تطابق الجلسة التي بدأت التدفق (`Login CSRF`).
    SessionMismatch,
    /// معرّف المصدِر `iss` (`RFC 9207`) مفقود أو فارغ.
    MissingIssuer,
    /// معرّف المصدِر `iss` غير صالح صيغيًا.
    InvalidIssuer,
    /// امتلاء سعة المخزن المحدود (فشل مغلق).
    CapacityExceeded,
    /// عدم تطابق معرّف المصدِر `iss` (`OAuth Mix-Up`) بوسم مضمَّن على المكدس دون تخصيص كومة.
    IssuerMismatch {
        expected: InlineLabel,
        received: InlineLabel,
    },
    /// مهلة الصلاحية (`ttl_secs`) صفرية أو غير صالحة (فشل مغلق).
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    RngUnavailable,
}

impl fmt::Display for OAuthMixUpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTokenOrParameter => f.write_str("token or parameter must not be empty"),
            Self::UnknownState => f.write_str("OAuth state is unknown or already consumed"),
            Self::DuplicateState => f.write_str("OAuth state is already pending"),
            Self::SessionMismatch => {
                f.write_str("OAuth callback session does not match initiating session")
            }
            Self::MissingIssuer => f.write_str("missing RFC 9207 issuer (iss) parameter"),
            Self::InvalidIssuer => f.write_str("invalid RFC 9207 issuer (iss) parameter"),
            Self::CapacityExceeded => f.write_str("OAuth state store capacity exceeded"),
            Self::IssuerMismatch { expected, received } => write!(
                f,
                "OAuth issuer mismatch (expected '{expected}', received '{received}')"
            ),
            Self::InvalidTtl => f.write_str("TTL must be greater than zero"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable while initializing store"),
        }
    }
}

impl std::error::Error for OAuthMixUpError {}

/// السقف الأقصى المسموح به لانحراف خطوات `TOTP` (`RFC 6238` §5.2: حتى `10` خطوات = `5` دقائق).
pub const MAX_TOTP_SKEW_STEPS: u64 = 10;

/// أخطاء حارس منع إعادة استخدام `TOTP` ([`TotpReplayGuard`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpError {
    /// قيمة الانحراف الزمني `max_skew` تتجاوز السقف المسموح به (`MAX_TOTP_SKEW_STEPS`).
    SkewOutOfBounds {
        received_skew: u64,
        max_allowed_skew: u64,
    },
    /// الخطوة الزمنية لرمز `TOTP` خارج نافذة الانحراف المسموحة حول الوقت الحالي.
    StepOutOfWindow {
        current_step: u64,
        max_skew: u64,
        received_step: u64,
    },
    /// إعادة استخدام رمز `TOTP` في نفس نافذة الـ 30 ثانية أو أقدم.
    ReplayDetected {
        last_accepted_step: u64,
        received_step: u64,
    },
    /// امتلاء سعة مخزن منع الإعادة (فشل مغلق).
    CapacityExceeded,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    RngUnavailable,
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SkewOutOfBounds {
                received_skew,
                max_allowed_skew,
            } => write!(
                f,
                "TOTP max_skew {received_skew} exceeds maximum allowed skew of {max_allowed_skew} steps"
            ),
            Self::StepOutOfWindow {
                current_step,
                max_skew,
                received_step,
            } => write!(
                f,
                "TOTP time step {received_step} is outside allowed skew window around {current_step} (+/- {max_skew})"
            ),
            Self::ReplayDetected {
                last_accepted_step,
                received_step,
            } => write!(
                f,
                "TOTP replay detected (last={last_accepted_step}, received={received_step})"
            ),
            Self::CapacityExceeded => f.write_str("TOTP replay guard capacity exceeded"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable while initializing store"),
        }
    }
}

impl std::error::Error for TotpError {}

/// نافذة انحراف خطوات `TOTP` المحقَّقة عند الإنشاء (`0..=MAX_TOTP_SKEW_STEPS`) وفق `RFC 6238`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TotpMaxSkew(u64);

impl TotpMaxSkew {
    /// الانحراف القياسي الموصى به في `RFC 6238` (§5.2): خطوة واحدة (`±30` ثانية).
    pub const DEFAULT: Self = Self(1);

    /// ينشئ [`TotpMaxSkew`] محقَّقًا أو يفشل مغلقًا بـ [`TotpError::SkewOutOfBounds`]
    /// إذا تجاوزت `steps` الحد الأقصى [`MAX_TOTP_SKEW_STEPS`].
    #[inline]
    pub const fn try_new(steps: u64) -> Result<Self, TotpError> {
        if steps > MAX_TOTP_SKEW_STEPS {
            return Err(TotpError::SkewOutOfBounds {
                received_skew: steps,
                max_allowed_skew: MAX_TOTP_SKEW_STEPS,
            });
        }
        Ok(Self(steps))
    }

    /// يعيد عدد خطوات الانحراف المحقَّق.
    #[inline]
    pub const fn steps(self) -> u64 {
        self.0
    }
}

impl Default for TotpMaxSkew {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// أخطاء مدقّق `WebAuthn` / `Passkeys` ([`WebAuthnVerifier`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebAuthnError {
    /// معرّف المفتاح أو التحدّي فارغ أو غير صالح.
    EmptyTokenOrParameter,
    /// صيغة الأصل (`origin`) غير صالحة.
    InvalidOrigin,
    /// الأصل (`origin`) غير مطابق حرفيًا.
    OriginMismatch,
    /// لا يُسمح بتأكيد عابر للأصول (`crossOrigin`).
    CrossOriginNotAllowed,
    /// تجزئة `rpIdHash` غير مطابقة.
    RpIdHashMismatch,
    /// التحدّي غير معروف أو أُعيد استخدامه.
    UnknownOrReplayedChallenge,
    /// معرّف المفتاح مسجَّل مسبقًا.
    DuplicateCredential,
    /// التحدّي نشط مسبقًا.
    DuplicateChallenge,
    /// علم وجود المستخدم (`UP = 0x01`) غير مفعَّل.
    UserPresenceMissing,
    /// علم التحقق من المستخدم (`UV = 0x04`) مطلوب ولكنه غير مفعَّل.
    UserVerificationRequired,
    /// معرّف المفتاح غير معروف.
    UnknownCredential,
    /// تم تجميد المفتاح مسبقًا بسبب اشتباه في استنساخه.
    CredentialFrozen,
    /// المفتاح لا ينتمي إلى الحساب المطالَب به.
    CredentialOwnerMismatch,
    /// امتلاء سعة مخزن التحدّيات أو المفاتيح (فشل مغلق).
    CapacityExceeded,
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// مهلة الصلاحية (`ttl_secs`) صفرية أو غير صالحة (فشل مغلق).
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    RngUnavailable,
    /// المفتاح العام المسجّل غير صالح.
    InvalidPublicKey,
    /// بيانات المصادِق (`authenticatorData`) غير صالحة.
    MalformedAuthenticatorData,
    /// بيانات العميل (`clientDataJSON`) غير صالحة.
    MalformedClientData,
    /// التوقيع الرقمي غير صالح.
    InvalidSignature,
}

impl fmt::Display for WebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTokenOrParameter => f.write_str("token or parameter must not be empty"),
            Self::InvalidOrigin => f.write_str("invalid WebAuthn origin"),
            Self::OriginMismatch => f.write_str("WebAuthn origin mismatch"),
            Self::CrossOriginNotAllowed => f.write_str("WebAuthn cross-origin assertion rejected"),
            Self::RpIdHashMismatch => f.write_str("WebAuthn rpIdHash mismatch"),
            Self::UnknownOrReplayedChallenge => {
                f.write_str("WebAuthn challenge is unknown or already consumed")
            }
            Self::DuplicateCredential => {
                f.write_str("WebAuthn credential id is already registered")
            }
            Self::DuplicateChallenge => f.write_str("WebAuthn challenge is already pending"),
            Self::UserPresenceMissing => f.write_str("WebAuthn user presence (UP) flag missing"),
            Self::UserVerificationRequired => {
                f.write_str("WebAuthn user verification (UV) flag required")
            }
            Self::UnknownCredential => f.write_str("unknown WebAuthn credential"),
            Self::CredentialFrozen => {
                f.write_str("WebAuthn credential is frozen due to suspected cloning")
            }
            Self::CredentialOwnerMismatch => {
                f.write_str("WebAuthn credential does not belong to claimed user")
            }
            Self::CapacityExceeded => f.write_str("WebAuthn store capacity exceeded"),
            Self::ClonedAuthenticatorSuspected {
                stored_count,
                received_count,
            } => write!(
                f,
                "cloned authenticator suspected (stored={stored_count}, received={received_count})"
            ),
            Self::InvalidTtl => f.write_str("TTL must be greater than zero"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable while initializing store"),
            Self::InvalidPublicKey => f.write_str("invalid WebAuthn public key"),
            Self::MalformedAuthenticatorData => f.write_str("malformed WebAuthn authenticatorData"),
            Self::MalformedClientData => f.write_str("malformed WebAuthn clientDataJSON"),
            Self::InvalidSignature => f.write_str("invalid WebAuthn assertion signature"),
        }
    }
}

impl std::error::Error for WebAuthnError {}

/// يحسب بصمة `SHA-256` بطول `256` بت داخل [`CtDigest32`] لتخزين مدقّقات المصادقة ورموز الاسترداد
/// ومقارنتها بزمن ثابت عبر `subtle::ConstantTimeEq` مع التصفير التلقائي عند الإسقاط.
#[allow(dead_code)]
pub(super) fn hash_sha256_digest(input: &str) -> CtDigest32 {
    CtDigest32::new(Sha256::digest(input.as_bytes()).into())
}

/// مقارنة ثابتة الزمن تعليمية لشريحتَي بايتات (`std` فقط) للاستخدام داخل هذه الوحدة
/// دون اعتماد على إكمال وحدة `auth_access`.
///
/// تحذير: `std::hint::black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا؛
/// هذه الدالة اليدوية تعليمية فقط (بصفر تبعيات) — في الإنتاج استخدم
/// `subtle::ConstantTimeEq` لأن المحسِّن (`LLVM`) قد يحوّل حلقة المقارنة
/// اليدوية إلى تفرّع مبكر عبر الأهداف.
#[allow(dead_code)]
pub(super) fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

// ============================================================================

mod scoped_token;
mod session_oauth;
mod webauthn_totp;

#[cfg(test)]
mod tests_ast_guards;
#[cfg(test)]
mod tests_ast_guards_webauthn;
#[cfg(test)]
mod tests_session;
#[cfg(test)]
mod tests_tokens;
#[cfg(test)]
mod tests_webauthn;

pub use scoped_token::{
    DEFAULT_MAX_RECOVERY_ENTRIES, DEFAULT_RECOVERY_TOKEN_TTL_SECS, DEFAULT_USED_TOKEN_TTL_SECS,
    EmailVerifyScope, PasswordResetScope, RecoveryService, ScopedToken, TokenScope,
};
pub use session_oauth::{
    DEFAULT_MAX_PENDING_OAUTH_STATES, DEFAULT_MAX_REMEMBER_ME_RECORDS,
    DEFAULT_OAUTH_STATE_TTL_SECS, DEFAULT_REMEMBER_ME_TTL_SECS, OAuthMixUpGuard, RememberMeStore,
};
pub use webauthn_totp::{
    AssertionInput, DEFAULT_CHALLENGE_TTL_SECS, DEFAULT_MAX_CREDENTIALS,
    DEFAULT_MAX_PENDING_CHALLENGES, DEFAULT_MAX_TOTP_REPLAY_ENTRIES, FLAG_UP, FLAG_UV,
    PasskeyStatus, PasskeySyncState, StoredPasskey, TotpReplayGuard, UserVerificationRequirement,
    WebAuthnVerifier,
};
