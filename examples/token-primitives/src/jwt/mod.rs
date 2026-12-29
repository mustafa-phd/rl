//! التحقق الموحّد من ترويسات `JWT`/`JWS` وسياساتها (RFC 7515 / RFC 8725 / RFC 9068).
//!
//! تملك هذه الوحدة المحلّل والمدقّق القياسي الوحيد لترويسات `JWT` عبر المستويات 5 و 6 و 9:
//! - رفض `crit: null` و `crit: []` وأي قائمة `crit` غير مدعومة بفشل مغلق (`RFC 7515 §4.1.11`)،
//!   ورفض القيمة الصريحة `null` في الحقول النصية الاختيارية (`typ`، `kid`، `jku`، `x5u`).
//! - تثبيت الخوارزمية عبر [`AlgorithmPolicy::AllowList`] بفشل مغلق (ترفض القائمة الفارغة)
//!   مع رفض `alg: none` أولًا دائمًا.
//! - تمثيل مطالبة الجمهور [`JwtAudience`] وفق RFC 7519 §4.1.3 (نص مفرد أو مصفوفة نصوص).
//! - رفض الحقول المجهولة عبر `#[serde(deny_unknown_fields)]` وتثبيت منافذ روابط `jku`/`x5u`
//!   (المنفذ `443` افتراضيًا للمضيفين فقط، ورفض الأصفار البادئة مثل `:000443`).
//! - تطبيع ومقارنة `typ` دون حساسية لحالة الأحرف مع إزالة بادئة `application/` الاختيارية
//!   وفق `RFC 7515 §4.1.9` و `RFC 9068 §§2.1/4`.
//! - فحص أمان محارف `kid` (بما في ذلك رفض `"."`) لمنع اجتياز المسار وحقن الأحرف الخاصة.
//! - توحيد السقف الأقصى لهامش الساعة (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`)، والسقف الأقصى
//!   الافتراضي لعمر الرمز (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`)، وإنتروبيا `state`
//!   (`MIN_OAUTH_STATE_ENTROPY_BITS = 256`).
//! - التحقق الزمني الموحّد بفشل مغلق عبر [`validate_jwt_temporal_claims`] (`nbf < exp`، `iat < exp`،
//!   `iat <= now + iat_leeway`، `exp`، `nbf`، وسقف عمر الرمز `max_token_age_secs` بحسابات مشبعة وهامش `<= 30s`).

mod claims;
mod claims_ref;
mod eddsa;
mod header;
mod policy;
mod verify;

pub use claims::{
    JwtAudience, JwtClaims, JwtTemporalClaims, JwtTemporalPolicy, JwtValidationPolicy,
    decode_and_validate_jwt_claims, revocation_retain_until_unix, validate_jwt_leeway,
    validate_jwt_temporal_claims,
};
pub use claims_ref::{JwtAudienceRef, JwtClaimsRef, decode_and_validate_jwt_claims_with_hook};
pub use eddsa::{
    DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES, DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES, ValidatedJwtHeader,
    sign_jwt_eddsa, sign_jwt_eddsa_with_header, sign_jwt_eddsa_with_kid,
    verify_eddsa_signature_and_claims, verify_eddsa_signature_and_claims_with_hook,
    verify_jwt_eddsa,
};
pub use header::{
    JwtHeader, JwtHeaderRef, SafeJwtHeader, decode_jwt_header, decode_jwt_header_into,
    deserialize_non_null_crit, deserialize_non_null_string, deserialize_non_null_u64,
};
pub use policy::{
    AlgorithmPolicy, JwtHeaderPolicy, KidValidationMode, is_allowed_https_url,
    is_allowed_https_url_with_ports, normalize_jwt_typ, parse_strict_port, validate_jwt_header,
    validate_jwt_header_ref, validate_safe_kid,
};
#[cfg(any(test, feature = "test-forged-headers"))]
pub use verify::sign_jwt_hs256_with_unvalidated_header;
pub use verify::{
    SignatureRequirement, SplitJwtParts, sign_jws_compact, sign_jwt_hs256,
    sign_jwt_hs256_with_header, split_jwt_parts, verify_jwt_hs256,
    verify_jwt_hs256_with_claims_hook,
};

use crate::encoding::base64url_encoded_len;
pub use stack_buf_primitives::InlineLabel;

/// السقف الأقصى الافتراضي الموحّد لهامش انحراف الساعة في التحقق من `JWT`/`OIDC` (30 ثانية).
pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;

/// السقف الأقصى الافتراضي الموحّد لعمر رمز `JWT` بالثواني (3600 ثانية = ساعة واحدة).
pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;

/// السقف الأعلى المطلق المسموح به لعمر رمز `JWT` بالثواني (86,400 ثانية = 24 ساعة).
pub const MAX_ALLOWED_JWT_TOKEN_AGE_SECS: u64 = 86_400;

/// الحد الأدنى الموحّد لإنتروبيا معامل `state` في `OAuth 2.0`/`OIDC` (256 بت = 32 بايت).
pub const MIN_OAUTH_STATE_ENTROPY_BITS: usize = 256;

/// السقف الأقصى الافتراضي لطول ترويسة `JWT` المرمَّزة بـ `Base64url` قبل فك الترميز (4 KiB).
pub const DEFAULT_MAX_JWT_HEADER_BYTES: usize = 4 * 1024;

/// السقف الأقصى بالبايتات لترويسة `JWT` بعد فك ترميز `Base64url` (مخزن مكدسي ثابت بطول 3 KiB).
pub const MAX_DECODED_JWT_HEADER_BYTES: usize = (DEFAULT_MAX_JWT_HEADER_BYTES / 4) * 3;

/// السقف الأقصى الافتراضي لطول مطالبات `JWT` المرمَّزة بـ `Base64url` قبل فك الترميز (16 KiB).
pub const DEFAULT_MAX_JWT_CLAIMS_BYTES: usize = 16 * 1024;

/// السقف الأقصى بالبايتات لمطالبات `JWT` بعد فك ترميز `Base64url` (مخزن مكدسي ثابت بطول 12 KiB).
pub(crate) const MAX_DECODED_JWT_CLAIMS_BYTES: usize = (DEFAULT_MAX_JWT_CLAIMS_BYTES / 4) * 3;

/// السقف الأقصى الافتراضي لطول توقيع `JWT HS256` المرمَّز بـ `Base64url` (32 بايت = 43 حرفًا).
pub const DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES: usize = match base64url_encoded_len(32) {
    Some(len) => len,
    None => panic!("32-byte HS256 signature Base64url length fits in usize"),
};

/// السقف الأقصى الافتراضي لطول رمز `JWT HS256` كاملًا قبل التقسيم (`header.claims.sig`).
pub const DEFAULT_MAX_JWT_HS256_TOKEN_BYTES: usize = DEFAULT_MAX_JWT_HEADER_BYTES
    + 1
    + DEFAULT_MAX_JWT_CLAIMS_BYTES
    + 1
    + DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES;

/// السقف الأقصى العام الافتراضي لطول مقطع التوقيع المرمَّز بـ `Base64url` عبر خوارزميات `JWS`
/// (يستوعب `HS256` و`EdDSA` و`ES512` و`RS/PS4096` مع منع مسح `rsplit_once('.')` غير المحدود).
pub const DEFAULT_MAX_JWT_SIGNATURE_BYTES: usize = 1024;

/// السقف الأقصى العام الافتراضي لطول رمز `JWT` كاملًا قبل التقسيم في [`split_jwt_parts`].
pub const DEFAULT_MAX_JWT_TOKEN_BYTES: usize = DEFAULT_MAX_JWT_HEADER_BYTES
    + 1
    + DEFAULT_MAX_JWT_CLAIMS_BYTES
    + 1
    + DEFAULT_MAX_JWT_SIGNATURE_BYTES;

/// أخطاء التحقق الموحّد من ترويسة `JWT` وسياستها بصفر تخصيصات كومة (`Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JwtError {
    #[error("malformed JWT structure")]
    MalformedToken,
    #[error("encoded JWT segment length {actual} exceeds maximum allowed {max} bytes")]
    TokenTooLarge { actual: usize, max: usize },
    #[error("invalid unpadded base64url encoding")]
    InvalidBase64Url,
    #[error("invalid JSON in JWT header")]
    InvalidJson,
    #[error("JWT algorithm '{0}' is explicitly forbidden")]
    AlgNoneForbidden(InlineLabel),
    #[error("JWT algorithm '{0}' is not in the expected allowlist")]
    DisallowedAlgorithm(InlineLabel),
    #[error("unsupported JWT critical header(s): {0}")]
    UnsupportedCriticalHeader(InlineLabel),
    #[error("unsafe JWT kid header value")]
    UnsafeKid,
    #[error("untrusted JWT jku/x5u URL")]
    UntrustedKeyUrl,
    #[error("JWT header is missing required 'kid'")]
    MissingKeyId,
    #[error("unpinned JWT kid '{actual}' (expected '{expected}')")]
    UnpinnedKeyId {
        expected: InlineLabel,
        actual: InlineLabel,
    },
    #[error("JWT signature verification failed")]
    InvalidSignature,
    #[error("JWT issuer mismatch: expected '{expected}', got '{actual}'")]
    InvalidIssuer {
        expected: InlineLabel,
        actual: InlineLabel,
    },
    #[error("JWT audience mismatch: expected '{expected}', got '{actual}'")]
    InvalidAudience {
        expected: InlineLabel,
        actual: InlineLabel,
    },
    #[error("invalid JWT typ header: expected '{expected}', got {actual:?}")]
    InvalidTokenType {
        expected: InlineLabel,
        actual: Option<InlineLabel>,
    },
    #[error("JWT clock leeway {leeway_secs}s exceeds maximum allowed {max_leeway_secs}s")]
    ExcessiveLeeway {
        leeway_secs: u64,
        max_leeway_secs: u64,
    },
    #[error("invalid JWT temporal window: nbf ({nbf}) must be strictly less than exp ({exp})")]
    InvalidTimeWindow { nbf: u64, exp: u64 },
    #[error("invalid JWT iat ({iat}) for exp ({exp}) at now ({now})")]
    InvalidIssuedAt { iat: u64, exp: u64, now: u64 },
    #[error("JWT expired at {exp} (now={now})")]
    TokenExpired { exp: u64, now: u64 },
    #[error("JWT not valid before {nbf} (now={now})")]
    TokenNotYetValid { nbf: u64, now: u64 },
    #[error("JWT max_token_age_secs must be within 1..={MAX_ALLOWED_JWT_TOKEN_AGE_SECS}s")]
    InvalidMaxTokenAge,
    #[error("JWT lifetime {lifetime_secs}s exceeds maximum allowed {max_token_age_secs}s")]
    TokenLifetimeExceeded {
        lifetime_secs: u64,
        max_token_age_secs: u64,
    },
}
