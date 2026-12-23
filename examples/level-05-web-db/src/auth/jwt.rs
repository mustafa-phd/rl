//! توقيع والتحقق الصارم من رموز `JWT HS256` (مفوَّض إلى `token-primitives`) و`Ed25519`/`EdDSA`.

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use token_primitives::{
    AlgorithmPolicy, Hs256Key, JwtClaims, JwtError, JwtHeader, JwtHeaderPolicy, JwtTemporalClaims,
    JwtTemporalPolicy, JwtValidationPolicy, SplitJwtParts,
};

use super::AuthError;
use super::revocation::{RevocationStore, enforce_jti_revocation};

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة عبر `token-primitives`.
pub fn sign_jwt_hs256(key: &Hs256Key, claims: &JwtClaims) -> Result<String, JwtError> {
    token_primitives::sign_jwt_hs256(key, None, Some("JWT"), claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة مع تضمين معرّف المفتاح `kid` في الترويسة عبر `token-primitives`.
pub fn sign_jwt_hs256_with_kid(
    key: &Hs256Key,
    kid: impl Into<String>,
    claims: &JwtClaims,
) -> Result<String, JwtError> {
    let kid = kid.into();
    token_primitives::sign_jwt_hs256(key, Some(&kid), Some("JWT"), claims)
}

pub(super) fn validate_jwt_header(
    header: &JwtHeader,
    allowed_algorithms: &[&str],
    policy: &JwtValidationPolicy<'_>,
) -> Result<(), JwtError> {
    token_primitives::validate_jwt_leeway(policy.exp_nbf_leeway_secs)?;
    token_primitives::validate_jwt_leeway(policy.iat_leeway_secs)?;
    let header_policy = JwtHeaderPolicy {
        algorithm_policy: AlgorithmPolicy::AllowList(allowed_algorithms),
        expected_typ: policy.expected_typ,
        allowed_jku_hosts: policy.allowed_jku_hosts,
        validate_kid_chars: policy.pinned_kid.is_none(),
    };
    token_primitives::validate_jwt_header(header, &header_policy)
}

pub(super) fn validate_temporal_and_max_ttl(
    iat: u64,
    nbf: Option<u64>,
    exp: u64,
    now_unix: u64,
    leeway_secs: u64,
    max_ttl_secs: u64,
) -> Result<(), JwtError> {
    token_primitives::validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: Some(iat),
            nbf,
            exp,
        },
        &JwtTemporalPolicy::with_uniform_leeway(now_unix, leeway_secs)
            .with_max_token_age(Some(max_ttl_secs)),
    )?;
    Ok(())
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) الحتمية غير المتماثلة.
pub fn sign_jwt_eddsa(key: &SigningKey, claims: &JwtClaims) -> Result<String, JwtError> {
    sign_jwt_eddsa_internal(key, None, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) مع تضمين معرّف المفتاح `kid` في الترويسة.
pub fn sign_jwt_eddsa_with_kid(
    key: &SigningKey,
    kid: impl Into<String>,
    claims: &JwtClaims,
) -> Result<String, JwtError> {
    sign_jwt_eddsa_internal(key, Some(kid.into()), claims)
}

fn sign_jwt_eddsa_internal(
    key: &SigningKey,
    kid: Option<String>,
    claims: &JwtClaims,
) -> Result<String, JwtError> {
    if let Some(ref kid) = kid {
        token_primitives::validate_safe_kid(kid)?;
    }

    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        kid,
        jku: None,
        x5u: None,
        crit: None,
    };

    let header_json = serde_json::to_vec(&header).map_err(|_| JwtError::InvalidJson)?;
    let claims_json = serde_json::to_vec(claims).map_err(|_| JwtError::InvalidJson)?;

    let header_b64 = token_primitives::base64url_encode(&header_json);
    let claims_b64 = token_primitives::base64url_encode(&claims_json);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let signature = key.sign(signing_input.as_bytes());
    let sig_b64 = token_primitives::base64url_encode(&signature.to_bytes());

    Ok(format!("{signing_input}.{sig_b64}"))
}

pub(super) fn verify_eddsa_signature_and_claims(
    parts: SplitJwtParts<'_>,
    verifying_key: &VerifyingKey,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    let sig_bytes = token_primitives::base64url_decode(parts.sig_b64)
        .map_err(|_| JwtError::InvalidBase64Url)?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| JwtError::InvalidSignature)?;
    let signature = Ed25519Signature::from_bytes(&sig_array);

    verifying_key
        .verify_strict(parts.signing_input.as_bytes(), &signature)
        .map_err(|_| JwtError::InvalidSignature)?;

    token_primitives::decode_and_validate_jwt_claims(parts.claims_b64, policy)
}

/// يتحقق بصرامة من رمز `JWT HS256` عبر التفويض المباشر إلى `token-primitives`.
pub fn verify_jwt_hs256(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    token_primitives::verify_jwt_hs256(token, key, policy)
}

/// يتحقق من رمز `JWT HS256` مع فرض فحص إلغاء `jti` بفشل مغلق (`Fail-Closed`):
/// يرفض أي `jti` فارغ أو ملغًى حتى لو كان التوقيع والمطالبات الزمنية صحيحة، مع إزاحة الفحص للخلف
/// بمقدار `policy.exp_nbf_leeway_secs` حتى لا يُبعَث رمز ملغًى أثناء نافذة هامش انحراف الساعة.
pub fn verify_jwt_hs256_with_revocation(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
    revocations: &dyn RevocationStore,
) -> Result<JwtClaims, AuthError> {
    let claims = verify_jwt_hs256(token, key, policy)?;
    enforce_jti_revocation(
        claims.jti.as_deref().unwrap_or(""),
        policy.now_unix,
        policy.exp_nbf_leeway_secs,
        revocations,
    )?;
    Ok(claims)
}
