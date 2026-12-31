#![forbid(unsafe_code)]

//! البدائيات السلكية التشفيرية الموحّدة لرموز المصادقة عبر مستويات الدورة (المستويات 5 و 6 و 9).
//!
//! تُجمّع هذه الحزمة الخفيفة التنفيذ المرجعي الوحيد لبدائيات السلك التشفيرية دون سحب أي
//! اعتماديات ما بعد كمّية (`ml-kem`/`ml-dsa`) أو اعتماديات اختبار عشوائي (`arbitrary`):
//! - ترميز وفك ترميز `Base64url` غير المبطَّن (RFC 4648 §5) عبر `base64ct`.
//! - حساب وسم `HMAC-SHA256` (`compute_hs256_mac`) للتحقق الصارم من `JWS`/`JWT HS256`.
//! - ترميز ما قبل المصادقة القياسي `PAE` (`pae_encode`).
//! - التشفير المصادَق المتوافق سلكيًا مع مواصفة `PASETO v4.local` (`seal_paseto_v4_local` /
//!   `open_paseto_v4_local`) بـ `nonce` طوله 32 بايت مع اشتقاق `BLAKE2b` المفتاحي (`Ek`, `n2`, `Ak`)
//!   وتشفير `XChaCha20` ووسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
//! - التحقق من `PKCE S256` وفق RFC 7636 (`validate_pkce_verifier`، `derive_pkce_s256_challenge`،
//!   `verify_pkce_s256`) بمقارنة ثابتة الزمن عبر `subtle`.
//! - وحدة [`jwt`]: التحقق الصارم من ترويسات وادعاءات `JWT` (`validate_jwt_header`،
//!   `validate_jwt_temporal_claims`، `JwtAudience`، و `validate_safe_kid`).
//!
//! يُعاد تصدير هذه البدائيات علنًا من `level_09_crypto_pqc::tokens` بوصفه المرجع التعليمي
//! القياسي في المنهج، وتفوّض إليها `level_05_web_db::auth` و `level_06_web_security::auth`.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > في الأنظمة الإنتاجية استخدم مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.

pub mod ed25519;
mod encoding;
mod error;
mod hmac;
pub mod jwt;
mod keys;
mod paseto;
mod pkce;

pub use authority_primitives::{HttpsUrl, ValidatedAuthority};
pub use ed25519::{CanonicalEd25519Key, Ed25519KeyError};
pub use encoding::{
    base64_decode_into, base64_encode, base64url_decode, base64url_decode_fixed,
    base64url_decode_into, base64url_decoded_len_validated, base64url_encode,
    base64url_encode_into, base64url_encoded_len, hex_decode_fixed, hex_digit_value, hex_encode,
    hex_encode_into, is_lower_hex_len, is_non_zero_lower_hex, sha256_hex, sha256_hex_bytes,
    try_hex_encode,
};
pub use error::PrimitiveError;
pub use hmac::{
    compute_hs256_mac, compute_hs256_mac_framed, compute_hs256_mac_length_prefixed,
    compute_hs256_mac_pae, constant_time_dummy_digest_eq, constant_time_dummy_work, pae_encode,
    pae_update,
};
#[cfg(any(test, feature = "test-forged-headers"))]
pub use jwt::sign_jwt_hs256_with_unvalidated_header;
pub use jwt::{
    AlgorithmPolicy, DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
    DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES,
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
    DEFAULT_MAX_JWT_SIGNATURE_BYTES, DEFAULT_MAX_JWT_TOKEN_BYTES, InlineLabel, JwtAudience,
    JwtAudienceRef, JwtClaims, JwtClaimsRef, JwtError, JwtHeader, JwtHeaderPolicy, JwtHeaderRef,
    JwtTemporalClaims, JwtTemporalPolicy, JwtValidationPolicy, KidValidationMode,
    MAX_ALLOWED_JWT_TOKEN_AGE_SECS, MAX_DECODED_JWT_HEADER_BYTES, MIN_OAUTH_STATE_ENTROPY_BITS,
    SafeJwtHeader, SignatureRequirement, SplitJwtParts, ValidatedJwtHeader,
    decode_and_validate_jwt_claims, decode_and_validate_jwt_claims_with_hook, decode_jwt_header,
    decode_jwt_header_into, deserialize_non_null_crit, deserialize_non_null_string,
    deserialize_non_null_u64, is_allowed_https_url, is_allowed_https_url_with_ports,
    normalize_jwt_typ, parse_strict_port, revocation_retain_until_unix, sign_jws_compact,
    sign_jwt_eddsa, sign_jwt_eddsa_with_header, sign_jwt_eddsa_with_kid, sign_jwt_hs256,
    sign_jwt_hs256_with_header, split_jwt_parts, validate_jwt_header, validate_jwt_header_ref,
    validate_jwt_leeway, validate_jwt_temporal_claims, validate_safe_kid,
    verify_eddsa_signature_and_claims, verify_eddsa_signature_and_claims_with_hook,
    verify_jwt_eddsa, verify_jwt_hs256, verify_jwt_hs256_with_claims_hook,
};
pub use keys::{
    ApiKeyPepper, HmacKey, Hs256Domain, Hs256Key, KeyDomain, PasetoLocalKey, SecretKey32,
};
pub use paseto::{
    DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES, DEFAULT_MAX_PASETO_TOKEN_BYTES, PASETO_V4_LOCAL_HEADER,
    PASETO_V4_LOCAL_NONCE_LEN, PASETO_V4_PUBLIC_HEADER, PASETO_V4_PUBLIC_SIGNATURE_LEN,
    open_paseto_v4_local, open_paseto_v4_local_into, seal_paseto_v4_local,
    seal_paseto_v4_local_into, sign_paseto_v4_public, sign_paseto_v4_public_into,
    verify_paseto_v4_public, verify_paseto_v4_public_into,
};
pub use pkce::{
    PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN, derive_pkce_s256_challenge,
    validate_pkce_verifier, verify_pkce_s256,
};
pub use secret_primitives::hmac_framing::HmacSha256;
pub use secret_primitives::{
    CtDigest32, InboundNonce, MinLenSecret, MinLenSecretError, NonceDomain, OutboundNonce,
    PasetoLocalInboundNonce, PasetoLocalNonceDomain, PasetoLocalOutboundNonce, SecretBuffer,
    SecretKeyBytes, SecretStr, SecretString, constant_time_eq, constant_time_eq_choice,
};
pub use stack_buf_primitives::StackScratch;
pub use stack_buf_primitives::{HEX_LOWER, HEX_UPPER};
pub use subtle::{Choice, ConstantTimeEq};
