//! دفاعات المصادقة الحديثة، استرداد الحسابات، والهوية المؤسسية (الدرسان 6.1ب و 6.1ج).
//!
//! تجمع هذه الوحدة خمس بدائيات دفاعية حتمية تحت `#![forbid(unsafe_code)]`
//! وبلا أي `unwrap()` أو `panic!` على المدخلات غير الموثوقة، مع حماية رتيبة ضد تراجع الساعة
//! (`NTP Clock Rollback`) عبر [`MonotonicKeyedTtlStore`]:
//!
//! 1. **[`ScopedToken<S>`] و [`RecoveryService`]**: فصل نطاق رموز الاسترداد وقت الترجمة
//!    عبر سمة مغلقة (`Sealed`) لمنع خلط غرض الرمز (`Token Purpose Confusion`)،
//!    مع استهلاك أحادي للرمز ورفع `session_version` لإبطال كل الجلسات النشطة فورًا.
//! 2. **[`WebAuthnVerifier`]**: التحقق الصارم من الأصل (`origin`)، وتجزئة `rpIdHash`
//!    بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`)، واستهلاك التحدّي لمرة واحدة،
//!    وفحص أعلام `UP`/`UV`، وربط ملكية المفتاح بالحساب، وكشف الاستنساخ عبر `signCount`
//!    مع دعم مفاتيح Passkeys المتزامنة (`0 -> 0`).
//! 3. **[`TotpReplayGuard`]**: منع إعادة استخدام رمز `TOTP` داخل نافذة الثلاثين ثانية نفسها (`30` ثانية)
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
//! let mut recovery = RecoveryService::try_new().unwrap();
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
//! let mut recovery = RecoveryService::try_new().unwrap();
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

pub mod oauth_mixup;
pub mod recovery;
pub mod remember_me;
pub mod totp;
pub mod webauthn;

use thiserror::Error;

/// يعيد الطابع الزمني الحالي بتوقيت Unix بالثواني أو `None` عند خطأ ساعة النظام (ما قبل 1970)
/// لفرض الفشل المغلق في الدوال المختصرة غير المزوَّدة بـ `now_unix`.
#[inline]
pub(crate) fn current_unix_secs() -> Option<u64> {
    ttl_store::current_unix_secs().ok()
}

pub use oauth_mixup::{
    DEFAULT_MAX_PENDING_OAUTH_STATES, DEFAULT_OAUTH_STATE_TTL_SECS, OAuthMixUpError,
    OAuthMixUpGuard,
};
pub use recovery::{
    DEFAULT_MAX_RECOVERY_ENTRIES, DEFAULT_RECOVERY_TOKEN_TTL_SECS, DEFAULT_USED_TOKEN_TTL_SECS,
    EmailVerifyScope, PasswordResetScope, RecoveryError, RecoveryService, ScopedToken, TokenScope,
};
pub use remember_me::{
    DEFAULT_MAX_REMEMBER_ME_RECORDS, DEFAULT_REMEMBER_ME_TTL_SECS, RememberMeError, RememberMeStore,
};
pub use secret_primitives::{CtDigest32, SecretString};
pub use totp::{
    DEFAULT_MAX_TOTP_REPLAY_ENTRIES, MAX_TOTP_SKEW_STEPS, TotpError, TotpMaxSkew, TotpReplayGuard,
};
pub use ttl_store::keyed::{KeyDomain, KeyedTtlStore, MonotonicKeyedTtlStore};
pub use webauthn::{
    AssertionInput, DEFAULT_CHALLENGE_TTL_SECS, DEFAULT_MAX_CREDENTIALS,
    DEFAULT_MAX_PENDING_CHALLENGES, FLAG_UP, FLAG_UV, MAX_AUTHENTICATOR_DATA_BYTES,
    MAX_CLIENT_DATA_JSON_BYTES, PasskeyStatus, PasskeySyncState, StoredPasskey,
    UserVerificationRequirement, WebAuthnError, WebAuthnVerifier, build_authenticator_data,
    compute_rp_id_hash,
};

/// أخطاء المصادقة الحديثة المجمَّعة من أخطاء الوحدات الفرعية عبر `#[from]`.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModernAuthError {
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
    #[error(transparent)]
    WebAuthn(#[from] WebAuthnError),
    #[error(transparent)]
    Totp(#[from] TotpError),
    #[error(transparent)]
    RememberMe(#[from] RememberMeError),
    #[error(transparent)]
    OAuthMixUp(#[from] OAuthMixUpError),
}
