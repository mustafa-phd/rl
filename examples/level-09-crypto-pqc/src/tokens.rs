//! مختبر أمن الرموز للمستوى 9: `JWS HS256` و`EdDSA` (`Ed25519` عبر `verify_strict`) الصارمين،
//! وترميز `PAE` مع `PASETO v4.local` و`PASETO v4.public`، وتحدي `PKCE S256` (RFC 7636)
//! باستخدام الحزم المثبّتة مسبقًا في مساحة العمل فقط.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > هذا المختبر يعرض البدائيات الأمنية الأساسية لفهم آليات التحقق الصارم من `JWS HS256` و`EdDSA`
//! > (بما في ذلك مسار التحقق ثنائي الخطوات عبر [`ValidatedJwtHeader`] و[`verify_eddsa_signature_and_claims`])
//! > وترميز `PAE` وبنية `PASETO v4.local` (باستخدام اشتقاق `BLAKE2b` المفتاحي و`XChaCha20` ووسم `BLAKE2b-256`)
//! > وبنية `PASETO v4.public` (`Ed25519` فوق `PAE([h, m, f, i])`) وتحدي `PKCE S256`.
//! > في الأنظمة الإنتاجية استخدم دائمًا مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.
//!
//! **تحذيرات أمنية مهمة للإنتاج:**
//! - **مفاتيح JSON المكررة (`Duplicate Keys`):** هياكل `#[derive(Deserialize)]` ذات الحقول الصريحة
//!   (مثل [`JwtHeader`] و[`JwtClaims`]) ترفض مفاتيح JSON المكررة افتراضيًا عبر
//!   `serde::de::Error::duplicate_field`؛ أما `serde_json::Value` والخرائط (`HashMap`/`BTreeMap`)
//!   وحقول `#[serde(flatten)]` فتستبدل المفتاح المكرر بصمت وفق قاعدة «آخر مفتاح يفوز» (مثل
//!   `{"alg":"HS256","alg":"none"}`)، مما قد يُحدث تباينًا خطيرًا بين بوابة API والمخدّم الخلفي.
//!   لذلك تجنّب `Value`/الخرائط/`#[serde(flatten)]` عند فك الترويسات والمطالبات، ولا تلجأ إلى
//!   `serde_with::rust::maps_duplicate_key_is_error` أو `Visitor` مخصّص إلا عند الاضطرار لخرائط ديناميكية.
//! - **توقيعات `Ed25519` (`EdDSA` و`PASETO v4.public`):** عند التحقق من رموز `JWT` أو `PASETO` الموقّعة بـ `Ed25519`
//!   (مثل `ed25519-dalek`) استخدم دائمًا `VerifyingKey::verify_strict` بدل `verify` مع مفاتيح قياسية
//!   عبر [`CanonicalEd25519Key`] لمنع قابلية تطويع التوقيع (malleability) وغموض الزمر الجزئية الصغيرة
//!   (small-subgroup / cofactor ambiguity).

/// إعادة تصدير البدائيات السلكية المشتركة من `token-primitives` بوصف المستوى 9 المرجع القياسي.
pub use token_primitives::jwt::normalize_jwt_typ;
pub use token_primitives::{
    AlgorithmPolicy, CanonicalEd25519Key, CtDigest32, DEFAULT_JWT_MAX_LEEWAY_SECS,
    DEFAULT_JWT_MAX_TOKEN_AGE_SECS, DEFAULT_MAX_JWT_CLAIMS_BYTES,
    DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES, DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
    DEFAULT_MAX_JWT_HEADER_BYTES, DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES,
    DEFAULT_MAX_JWT_HS256_TOKEN_BYTES, DEFAULT_MAX_JWT_SIGNATURE_BYTES,
    DEFAULT_MAX_JWT_TOKEN_BYTES, DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES, DEFAULT_MAX_PASETO_TOKEN_BYTES, Ed25519KeyError,
    HmacKey, Hs256Key, HttpsUrl, JwtAudience, JwtAudienceRef, JwtClaims, JwtClaimsRef, JwtError,
    JwtHeader, JwtHeaderPolicy, JwtHeaderRef, JwtTemporalClaims, JwtTemporalPolicy,
    JwtValidationPolicy, KidValidationMode, MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
    MIN_OAUTH_STATE_ENTROPY_BITS, MinLenSecret, MinLenSecretError, PASETO_V4_LOCAL_HEADER,
    PASETO_V4_LOCAL_NONCE_LEN, PASETO_V4_PUBLIC_HEADER, PASETO_V4_PUBLIC_SIGNATURE_LEN,
    PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN, PasetoLocalInboundNonce, PasetoLocalKey,
    PasetoLocalOutboundNonce, PrimitiveError, SafeJwtHeader, SecretBuffer, SecretKeyBytes,
    SecretStr, SecretString, SignatureRequirement, SplitJwtParts, ValidatedAuthority,
    ValidatedJwtHeader, base64url_decode, base64url_decode_fixed, base64url_decode_into,
    base64url_encode, base64url_encode_into, base64url_encoded_len, compute_hs256_mac,
    compute_hs256_mac_framed, compute_hs256_mac_length_prefixed, compute_hs256_mac_pae,
    constant_time_eq, decode_and_validate_jwt_claims, decode_and_validate_jwt_claims_with_hook,
    decode_jwt_header, decode_jwt_header_into, derive_pkce_s256_challenge,
    deserialize_non_null_crit, deserialize_non_null_string, deserialize_non_null_u64,
    hex_digit_value, is_allowed_https_url, is_allowed_https_url_with_ports, open_paseto_v4_local,
    open_paseto_v4_local_into, pae_encode, pae_update, parse_strict_port, seal_paseto_v4_local,
    seal_paseto_v4_local_into, sign_jwt_eddsa, sign_jwt_eddsa_with_header, sign_jwt_eddsa_with_kid,
    sign_jwt_hs256, sign_jwt_hs256_with_header, sign_paseto_v4_public, sign_paseto_v4_public_into,
    split_jwt_parts, validate_jwt_header, validate_jwt_header_ref, validate_jwt_temporal_claims,
    validate_pkce_verifier, validate_safe_kid, verify_eddsa_signature_and_claims,
    verify_eddsa_signature_and_claims_with_hook, verify_jwt_eddsa, verify_jwt_hs256,
    verify_jwt_hs256_with_claims_hook, verify_paseto_v4_public, verify_paseto_v4_public_into,
    verify_pkce_s256,
};
