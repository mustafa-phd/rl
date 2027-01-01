//! الدرس 5.3: مختبر المصادقة والرموز الأمنية للمستوى 5.
//!
//! يفوّض هذا المختبر البدائيات السلكية التشفيرية (`PAE`، `PASETO v4.local` القياسي بـ `nonce`
//! طوله 32 بايت، `PKCE S256`، `HMAC-SHA256`، و`Base64url`) إلى الحزمة المشتركة
//! `token-primitives` (التي يُعاد تصديرها قياسيًا عبر `level-09-crypto-pqc::tokens`)،
//! ويركّز هنا على دمج المصادقة مع `Axum` و`OIDC` وسياسة التحقق وقائمة إلغاء `jti`:
//! - **PKCE S256** (RFC 7636): التحقق من `code_verifier`، اشتقاق `code_challenge`، والمقارنة ثابتة الزمن.
//! - **OIDC**: التحقق من `state` و `nonce` بزمن ثابت، وفحص `iss` و `aud` و `exp` و `nbf`.
//! - **JWT HS256 الصارم**: تثبيت الخوارزمية `"HS256"` ورفض `alg: none` وأي خوارزمية مغايرة،
//!   والتحقق ثابت الزمن من توقيع `HMAC-SHA256` قبل الوثوق بالمطالبات (مستقل عن `JWKS`).
//! - **JWKS غير المتماثل (`Ed25519`/`EdDSA`) والتحديث غير الحاجب**: تخزين المفاتيح العامة فقط
//!   في لقطات قراءة حرة من القفل (`tokio::sync::watch<Arc<HashMap<...>>>`) مع تحديث غير متزامن
//!   أحادي الرحلة (`tokio::sync::Mutex`) وحارس تبريد (`cooldown_secs`) لمنع حجب خيوط `Tokio`.
//! - **PASETO v4 (`v4.local.`)**: التشفير المصادَق المتوافق سلكيًا بـ `nonce` طوله 32 بايت
//!   مع اشتقاق `BLAKE2b` المفتاحي و `XChaCha20` ووسم `BLAKE2b-256` فوق `PAE`.
//! - **إلغاء الرموز (`RevocationList`)**: قائمة رفض في الذاكرة مفهرسة بـ `jti` وآمنة للتزامن.
//!
//! > **تنبيه تعليمي:** هذا التنفيذ مخصّص للتعلّم وفهم الثوابت الأمنية محليًا؛ في الأنظمة الإنتاجية
//! > استخدم مكتبات معيارية مدقَّقة ومواكبة للمواصفات مع مولّد عشوائي تشفيري (`CSPRNG`) لقيمة `nonce`.

//!
//! الوحدات الفرعية:
//! - [`pkce`]: التحقق من `OAuth 2.0 PKCE S256` (`PkceError`).
//! - [`oidc`]: التحقق من مطالبات `OIDC` (`OidcError`).
//! - [`jwt`]: توقيع والتحقق من `JWT HS256` و`Ed25519`/`EdDSA`.
//! - التشفير المصادَق `PASETO v4.local` (`seal_paseto_v4_local` و`open_paseto_v4_local` عبر `token-primitives`).
//! - [`revocation`]: قائمة إلغاء `jti` محدودة السعة وواعية بمدة الصلاحية (`TTL`) (`RevocationError`).
//! - [`jwks`]: محقّق `JWKS` غير متماثل بلقطات `watch` وتحديث غير حاجب (`JwksError`).
//! - [`typestate`]: آلة الحالة المختومة `AuthToken<State>` (`Unverified` -> `Verified`).

pub mod jwks;
pub mod jwt;
pub mod oidc;
pub mod pkce;
pub mod revocation;
pub mod typestate;

use thiserror::Error;
use token_primitives::{JwtError, PrimitiveError};

/// يعيد الطابع الزمني الحالي بالثواني منذ `UNIX_EPOCH` اعتمادًا على بدائية الساعة المشتركة
/// ([`ttl_store::current_unix_secs`]) بفشل مغلق (`u64::MAX`) إذا كانت ساعة المضيف تسبق عام 1970.
pub fn current_unix_timestamp() -> u64 {
    ttl_store::current_unix_secs().unwrap_or(u64::MAX)
}

/// طول قيمة `nonce` القياسي لرموز `PASETO v4.local` (32 بايت = 256-bit، متوافق مع المستوى 9).
pub const PASETO_LOCAL_NONCE_LEN: usize = PASETO_V4_LOCAL_NONCE_LEN;

pub use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
pub use token_primitives::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, DEFAULT_MAX_JWT_CLAIMS_BYTES,
    DEFAULT_MAX_JWT_HEADER_BYTES, DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    Hs256Key, JwtAudience as Audience, JwtClaims, JwtHeader, JwtValidationPolicy,
    MIN_OAUTH_STATE_ENTROPY_BITS, PASETO_V4_LOCAL_HEADER, PASETO_V4_LOCAL_NONCE_LEN,
    PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN, PasetoLocalInboundNonce, PasetoLocalKey,
    PasetoLocalOutboundNonce, SafeJwtHeader, SecretBuffer, SecretStr, SecretString,
    open_paseto_v4_local, open_paseto_v4_local_into, pae_encode, revocation_retain_until_unix,
    seal_paseto_v4_local, seal_paseto_v4_local_into,
};

pub use jwks::{
    JwkAlgorithm, JwkEntry, JwksError, JwksProvider, JwksVerifier, MAX_JWKS_KEYS, MonotonicClock,
    SystemMonotonicClock,
};
pub use jwt::{
    DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES, DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES, sign_jwt_eddsa,
    sign_jwt_eddsa_with_header, sign_jwt_eddsa_with_kid, sign_jwt_hs256, sign_jwt_hs256_with_kid,
    verify_jwt_hs256, verify_jwt_hs256_with_revocation,
};
pub use oidc::{
    OidcError, OidcIdClaims, OidcValidationPolicy, validate_oidc_claims, verify_oidc_state,
};
pub use pkce::{PkceError, derive_pkce_s256_challenge, validate_pkce_verifier, verify_pkce_s256};
pub use revocation::{
    DEFAULT_MAX_REVOCATION_ENTRIES, RevocationError, RevocationList, RevocationStore,
};
pub use typestate::{
    AuthToken, TokenClaims, TokenState, Unverified, UnverifiedToken, Verified, VerifiedToken,
    sign_typestate_token,
};

/// أخطاء وحدة المصادقة والرموز الأمنية المجمَّعة من أخطاء الوحدات الفرعية عبر `#[from]`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuthError {
    #[error(transparent)]
    Jwt(#[from] JwtError),
    #[error(transparent)]
    Primitive(#[from] PrimitiveError),
    #[error(transparent)]
    Pkce(#[from] PkceError),
    #[error(transparent)]
    Oidc(#[from] OidcError),
    #[error(transparent)]
    Revocation(#[from] RevocationError),
    #[error(transparent)]
    Jwks(#[from] JwksError),
}
