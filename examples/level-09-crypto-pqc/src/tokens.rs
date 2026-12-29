//! مختبر أمن الرموز للمستوى 9: `JWS HS256` الصارم، وترميز `PAE` مع `PASETO v4.local`،
//! وتحدي `PKCE S256` (RFC 7636) باستخدام الحزم المثبّتة مسبقًا في مساحة العمل فقط.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > هذا المختبر يعرض البدائيات الأمنية الأساسية لفهم آليات التحقق الصارم من `JWS HS256`
//! > وترميز `PAE` وبنية `v4.local` المتوافقة سلكيًا (باستخدام اشتقاق `BLAKE2b` المفتاحي و`XChaCha20` ووسم `BLAKE2b-256`) وتحدي `PKCE S256`.
//! > في الأنظمة الإنتاجية استخدم دائمًا مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.

/// إعادة تصدير البدائيات السلكية المشتركة من `token-primitives` بوصف المستوى 9 المرجع القياسي.
pub use token_primitives::{
    AlgorithmPolicy, CanonicalEd25519Key, CtDigest32, DEFAULT_JWT_MAX_LEEWAY_SECS,
    DEFAULT_JWT_MAX_TOKEN_AGE_SECS, DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES,
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
    DEFAULT_MAX_JWT_SIGNATURE_BYTES, DEFAULT_MAX_JWT_TOKEN_BYTES, DEFAULT_MAX_PASETO_BODY_BYTES,
    DEFAULT_MAX_PASETO_FOOTER_BYTES, DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES,
    DEFAULT_MAX_PASETO_TOKEN_BYTES, Ed25519KeyError, HmacKey, Hs256Key, JwtAudience, JwtClaims,
    JwtError, JwtHeader, JwtHeaderPolicy, JwtTemporalClaims, JwtTemporalPolicy,
    JwtValidationPolicy, KidValidationMode, MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
    MIN_OAUTH_STATE_ENTROPY_BITS, MinLenSecret, MinLenSecretError, PASETO_V4_LOCAL_HEADER,
    PASETO_V4_LOCAL_NONCE_LEN, PASETO_V4_PUBLIC_HEADER, PASETO_V4_PUBLIC_SIGNATURE_LEN,
    PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN, PasetoLocalInboundNonce, PasetoLocalKey,
    PasetoLocalOutboundNonce, PrimitiveError, SafeJwtHeader, SecretBuffer, SecretKeyBytes,
    SecretStr, SecretString, SignatureRequirement, SplitJwtParts, base64url_decode,
    base64url_decode_fixed, base64url_encode, compute_hs256_mac, compute_hs256_mac_framed,
    compute_hs256_mac_length_prefixed, compute_hs256_mac_pae, constant_time_eq,
    derive_pkce_s256_challenge, deserialize_non_null_crit, deserialize_non_null_string,
    deserialize_non_null_u64, hex_digit_value, open_paseto_v4_local, open_paseto_v4_local_into,
    pae_encode, pae_update, seal_paseto_v4_local, seal_paseto_v4_local_into, sign_jwt_hs256,
    sign_jwt_hs256_with_header, sign_paseto_v4_public, sign_paseto_v4_public_into,
    validate_jwt_temporal_claims, validate_pkce_verifier, verify_jwt_hs256,
    verify_paseto_v4_public, verify_paseto_v4_public_into, verify_pkce_s256,
};

/// أخطاء توقيع وتحقق وتشفير الرموز الأمنية.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    #[error(transparent)]
    Jwt(#[from] JwtError),
    #[error(transparent)]
    Primitive(#[from] PrimitiveError),
}

/// يوقّع مطالبات `JWT` باستخدام `JWS HS256` مع تثبيت `alg = "HS256"` ومعرّف المفتاح `kid`
/// وترويسة `typ` الافتراضية `"JWT"` ويعيد الرمز داخل [`SecretString`].
pub fn sign_jws_hs256(
    key: &Hs256Key,
    kid: &str,
    claims: &JwtClaims,
) -> Result<SecretString, TokenError> {
    sign_jws_hs256_with_typ(key, kid, Some("JWT"), claims)
}

/// يوقّع مطالبات `JWT` باستخدام `JWS HS256` مع إمكانية تحديد نوع الرمز الصريح `typ`
/// (مثل `"at+jwt"` لرموز الوصول وفق RFC 9068 لمنع خلط أنواع الرموز) ويعيد الرمز داخل [`SecretString`].
pub fn sign_jws_hs256_with_typ(
    key: &Hs256Key,
    kid: &str,
    typ: Option<&str>,
    claims: &JwtClaims,
) -> Result<SecretString, TokenError> {
    Ok(token_primitives::sign_jwt_hs256(
        key,
        Some(kid),
        typ,
        claims,
    )?)
}

/// يتحقق بصرامة من رمز `JWS HS256` وفق [`JwtValidationPolicy`] بأولوية المصادقة (`MAC-First`)
/// (لتجاوز `policy.expected_typ` بقيمة محددة مثل `"at+jwt"` استدعِ [`verify_jws_hs256_with_typ`]):
/// 1. يفحص حدود هامش الساعة (`<= 30s`) وبنية الرمز (3 مقاطع بالضبط دون تخصيص `signing_input`)
///    وسقوف الطول الكلي والمقاطع (`header`/`claims`/`signature`) بزمن `O(1)`.
/// 2. يتحقق من وسم `HMAC-SHA256` عبر مقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) **قبل**
///    فك ترميز الترويسة أو تحليل JSON.
/// 3. يفك ترميز الترويسة المصادَق عليها ويتحقق منها: يرفض `alg: none` أو أي خوارزمية غير `"HS256"`،
///    ويرفض أي حقل `crit` غير مدعوم (RFC 7515 §4.1.11)، ويتحقق من `kid`/`pinned_kid` و`jku`/`x5u` و`typ`.
/// 4. يفك ترميز المطالبات ويتحقق من `iss` و `aud` و `exp` و `nbf` و `iat` والسقف الأقصى لعمر الرمز
///    `max_token_age_secs` وفق `policy`.
///
/// **تحذيرات أمنية مهمة للإنتاج:**
/// - **مفاتيح JSON المكررة (`Duplicate Keys`):** هياكل `#[derive(Deserialize)]` ذات الحقول الصريحة
///   (مثل [`JwtHeader`] و[`JwtClaims`]) ترفض مفاتيح JSON المكررة افتراضيًا عبر
///   `serde::de::Error::duplicate_field`؛ أما `serde_json::Value` والخرائط (`HashMap`/`BTreeMap`)
///   وحقول `#[serde(flatten)]` فتستبدل المفتاح المكرر بصمت وفق قاعدة «آخر مفتاح يفوز» (مثل
///   `{"alg":"HS256","alg":"none"}`)، مما قد يُحدث تباينًا خطيرًا بين بوابة API والمخدّم الخلفي.
///   لذلك تجنّب `Value`/الخرائط/`#[serde(flatten)]` عند فك الترويسات والمطالبات، ولا تلجأ إلى
///   `serde_with::rust::maps_duplicate_key_is_error` أو `Visitor` مخصّص إلا عند الاضطرار لخرائط ديناميكية.
/// - **توقيعات `Ed25519` (`EdDSA`):** عند التحقق من رموز `JWT` الموقّعة بـ `Ed25519` (مثل `ed25519-dalek`)
///   استخدم دائمًا `VerifyingKey::verify_strict` بدل `verify` لمنع قابلية تطويع التوقيع (malleability)
///   وغموض الزمر الجزئية الصغيرة (small-subgroup / cofactor ambiguity).
pub fn verify_jws_hs256(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, TokenError> {
    Ok(token_primitives::verify_jwt_hs256(token, key, policy)?)
}

/// يتحقق بصرامة من رمز `JWS HS256` مع دعم التحقق الاختياري من ترويسة `header.typ`
/// (مثل `Some("at+jwt")` وفق RFC 9068 لمنع الخلط بين `Access Token` و `ID Token`)،
/// مع رفض أي امتداد `crit` غير مدعوم (RFC 7515 §4.1.11).
///
/// **تحذيرات أمنية:** راجع ملاحظات [`verify_jws_hs256`] حول سلوك `serde_json` مع مفاتيح JSON المكررة
/// (رفضها في الهياكل المشتقة بحقول صريحة مقابل استبدالها في `Value`/الخرائط/`#[serde(flatten)]`)
/// ووجوب استخدام `verify_strict` عند التحقق من توقيعات `Ed25519`.
pub fn verify_jws_hs256_with_typ(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
    expected_typ: Option<&str>,
) -> Result<JwtClaims, TokenError> {
    let effective_policy = policy.try_with_expected_typ(expected_typ)?;
    Ok(token_primitives::verify_jwt_hs256(
        token,
        key,
        &effective_policy,
    )?)
}
