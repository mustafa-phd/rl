//! # وحدة المصادقة الحديثة واسترداد الحسابات والهوية المؤسسية (الدرسان 6.1ب و 6.1ج)
//!
//! تغطي هذه الوحدة 5 ثوابت أمنية حديثة بصفر تبعيات خارجية (`std` فقط) وتحت `#![forbid(unsafe_code)]`:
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

use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};

/// أخطاء وحدة المصادقة الحديثة واسترداد الحسابات.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModernAuthError {
    /// معرّف الرمز أو المعامل فارغ أو غير صالح.
    EmptyTokenOrParameter,
    /// تم استهلاك الرمز مسبقًا.
    TokenAlreadyConsumed,
    /// الرمز غير نشط في هذه الخدمة (تم إبطاله برمز أحدث أو صادر من نسخة أخرى).
    TokenRevokedOrUnknown,
    /// محاولة إصدار رمز استرداد أو تفعيل بمعرّف نشط مسبقًا.
    DuplicateRecoveryToken,
    /// الأصل (`origin`) غير مطابق حرفيًا.
    OriginMismatch,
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
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// الخطوة الزمنية لرمز `TOTP` خارج نافذة الانحراف المسموحة حول الوقت الحالي.
    TotpStepOutOfWindow {
        current_step: u64,
        max_skew: u64,
        received_step: u64,
    },
    /// إعادة استخدام رمز `TOTP` في نفس نافذة الـ 30 ثانية أو أقدم.
    TotpReplayDetected {
        last_accepted_step: u64,
        received_step: u64,
    },
    /// صيغة كوكي «تذكّرني» غير صالحة (المتوقَّع `selector:validator` غير فارغين وضمن بايتات `cookie-octet` وفق RFC 6265 §4.1.1 باستثناء `:`: `0x21`, `0x23..=0x2B`, `0x2D..=0x39`, `0x3C..=0x5B`, `0x5D..=0x7E`).
    MalformedRememberMeCookie,
    /// معرّف `selector` مسجَّل مسبقًا.
    DuplicateRememberMeSelector,
    /// معرّف `selector` غير معروف.
    UnknownRememberMeSelector,
    /// محاولة تدوير كوكي «تذكّرني» بنفس `validator` الحالي (التدوير الذاتي مرفوض).
    RememberMeValidatorReused,
    /// كشف سرقة كوكي «تذكّرني» مع إبطال كل جلسات المستخدم.
    RememberMeTheftDetected { user_id: u64 },
    /// حالة تدفق `OAuth` غير معروفة أو مستهلَكة.
    UnknownOAuthState,
    /// حالة تدفق `OAuth` نشطة مسبقًا.
    DuplicateOAuthState,
    /// جلسة استدعاء `OAuth` لا تطابق الجلسة التي بدأت التدفق (`Login CSRF`).
    OAuthSessionMismatch,
    /// معرّف المصدِر `iss` (`RFC 9207`) مفقود أو فارغ.
    MissingIssuer,
    /// عدم تطابق معرّف المصدِر `iss` (`OAuth Mix-Up`).
    IssuerMismatch { expected: String, received: String },
}

impl fmt::Display for ModernAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTokenOrParameter => f.write_str("token or parameter must not be empty"),
            Self::TokenAlreadyConsumed => f.write_str("scoped token has already been consumed"),
            Self::TokenRevokedOrUnknown => {
                f.write_str("scoped token is revoked, superseded, or unknown to this service")
            }
            Self::DuplicateRecoveryToken => f.write_str("recovery token id is already active"),
            Self::OriginMismatch => f.write_str("WebAuthn origin mismatch"),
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
            Self::ClonedAuthenticatorSuspected {
                stored_count,
                received_count,
            } => write!(
                f,
                "cloned authenticator suspected (stored={stored_count}, received={received_count})"
            ),
            Self::TotpStepOutOfWindow {
                current_step,
                max_skew,
                received_step,
            } => write!(
                f,
                "TOTP time step {received_step} is outside allowed skew window around {current_step} (+/- {max_skew})"
            ),
            Self::TotpReplayDetected {
                last_accepted_step,
                received_step,
            } => write!(
                f,
                "TOTP replay detected (last={last_accepted_step}, received={received_step})"
            ),
            Self::MalformedRememberMeCookie => f.write_str("malformed remember-me cookie"),
            Self::DuplicateRememberMeSelector => {
                f.write_str("remember-me selector is already registered")
            }
            Self::UnknownRememberMeSelector => f.write_str("unknown remember-me selector"),
            Self::RememberMeValidatorReused => {
                f.write_str("remember-me rotation must use a fresh validator")
            }
            Self::RememberMeTheftDetected { user_id } => {
                write!(f, "remember-me theft detected for user {user_id}")
            }
            Self::UnknownOAuthState => f.write_str("OAuth state is unknown or already consumed"),
            Self::DuplicateOAuthState => f.write_str("OAuth state is already pending"),
            Self::OAuthSessionMismatch => {
                f.write_str("OAuth callback session does not match initiating session")
            }
            Self::MissingIssuer => f.write_str("missing RFC 9207 issuer (iss) parameter"),
            Self::IssuerMismatch { expected, received } => {
                write!(
                    f,
                    "OAuth issuer mismatch (expected '{expected}', received '{received}')"
                )
            }
        }
    }
}

impl std::error::Error for ModernAuthError {}

/// دالة تجزئة حتمية تعليمية (`std` فقط) لمختبر البداية.
///
/// تحذير: في الإنتاج استخدم تجزئة تشفيرية مثل `sha2::Sha256` كما في
/// `examples/level-06-web-security/src/modern_auth.rs`.
#[allow(dead_code)]
pub(super) fn lab_hash_validator(validator: &str) -> [u8; 8] {
    let mut hasher = DefaultHasher::new();
    "ex-06-remember-me:".hash(&mut hasher);
    validator.hash(&mut hasher);
    hasher.finish().to_le_bytes()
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
mod tests_session;
#[cfg(test)]
mod tests_tokens;

pub use scoped_token::{
    EmailVerifyScope, PasswordResetScope, RecoveryService, ScopedToken, TokenScope,
};
pub use session_oauth::{OAuthMixUpGuard, RememberMeStore};
pub use webauthn_totp::{
    AssertionInput, FLAG_UP, FLAG_UV, PasskeySyncMode, StoredPasskey, TotpReplayGuard,
    UserVerificationPolicy, WebAuthnVerifier,
};
