//! دفاعات المصادقة والهوية ومنع الاستيلاء على الحسابات (الدرس 6.1).
//!
//! يضمّ هذا النموذج الوحدات الفرعية التالية:
//! - [`email`]: تطبيع البريد [`CanonicalEmail`] (`EmailError`) لمنع هجمات Pre-Hijacking وإعادة التسجيل الملتبسة.
//! - التحقق الصارم من `JWT HS256` ([`validate_jwt_hs256`] و [`JwtValidationPolicy`]) ضد `alg: none`،
//!   الخلط بين الخوارزميات، اجتياز المسار عبر `kid`، وروابط `jku`/`x5u` غير الموثوقة عبر `token-primitives`.
//! - [`session`]: [`AuthSession`] آلة حالة `Typestate` باستخدام `PhantomData` وسمة مختومة (`SessionError`) تمنع تنفيذ العمليات الحساسة قبل `MFA`.
//! - [`otp`]: [`verify_otp_constant_time`] و [`dummy_credential_work`] للمقارنة ثابتة الزمن ومنع تعداد المستخدمين.
//! - [`rate_limit`]: [`LoginRateLimiter`] (`RateLimitError`) لمقاومة التخمين بالقوة الغاشمة و`Global Login DoS`.

pub mod email;
pub mod otp;
pub mod rate_limit;
pub mod session;

use thiserror::Error;

pub use email::{CanonicalEmail, EmailError};
pub use otp::{dummy_credential_work, verify_otp_constant_time};
pub use rate_limit::{AccountPresence, LoginRateLimiter, RateLimitError};
pub use session::{
    AuthSession, AuthState, ConstantTimeOtpVerifier, ConstantTimePasswordVerifier, MfaVerified,
    MfaVerifier, NonEmptySecret, PasswordVerified, PasswordVerifier, SessionError, SessionId,
    Unauthenticated,
};
pub use token_primitives::{
    AlgorithmPolicy, DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, Hs256Key, JwtAudience, JwtClaims,
    JwtError, JwtHeader, JwtHeaderPolicy, JwtValidationPolicy, KidValidationMode,
    MIN_OAUTH_STATE_ENTROPY_BITS, PrimitiveError, SafeJwtHeader, SecretString,
    SignatureRequirement, constant_time_eq, is_allowed_https_url, is_allowed_https_url_with_ports,
    sign_jwt_hs256_with_header as sign_jwt_hs256, validate_jwt_header,
    verify_jwt_hs256 as validate_jwt_hs256,
};

/// أخطاء المصادقة والهوية المجمَّعة من أخطاء الوحدات الفرعية عبر `#[from]`.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error(transparent)]
    Jwt(#[from] JwtError),
    #[error(transparent)]
    Primitive(#[from] PrimitiveError),
    #[error(transparent)]
    Email(#[from] EmailError),
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error(transparent)]
    RateLimit(#[from] RateLimitError),
}
