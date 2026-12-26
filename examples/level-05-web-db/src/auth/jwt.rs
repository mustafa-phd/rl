//! توقيع والتحقق الصارم من رموز `JWT HS256` و`Ed25519`/`EdDSA` (مفوَّض إلى `token-primitives`).

use ed25519_dalek::SigningKey;
use token_primitives::{
    CanonicalEd25519Key, Hs256Key, JwtClaims, JwtClaimsRef, JwtError, JwtTemporalClaims,
    JwtTemporalPolicy, JwtValidationPolicy, SafeJwtHeader, SecretString, SplitJwtParts,
    ValidatedJwtHeader,
};

use super::AuthError;
use super::revocation::{RevocationStore, enforce_jti_revocation};

pub use token_primitives::{
    DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES, DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
};

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة عبر `token-primitives` ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_hs256(key: &Hs256Key, claims: &JwtClaims) -> Result<SecretString, JwtError> {
    token_primitives::sign_jwt_hs256(key, None, Some("JWT"), claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة مع تضمين معرّف المفتاح `kid` في الترويسة عبر `token-primitives`.
pub fn sign_jwt_hs256_with_kid(
    key: &Hs256Key,
    kid: impl AsRef<str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    token_primitives::sign_jwt_hs256(key, Some(kid.as_ref()), Some("JWT"), claims)
}

pub(super) fn validate_temporal_and_max_ttl(
    iat: u64,
    nbf: Option<u64>,
    exp: u64,
    now_unix: u64,
    leeway_secs: u64,
    max_ttl_secs: u64,
) -> Result<(), JwtError> {
    let policy = JwtTemporalPolicy::with_uniform_leeway(now_unix, leeway_secs)?
        .with_max_token_age(Some(max_ttl_secs))?;
    token_primitives::validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: Some(iat),
            nbf,
            exp,
        },
        &policy,
    )?;
    Ok(())
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) الحتمية غير المتماثلة عبر `token-primitives` ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_eddsa(key: &SigningKey, claims: &JwtClaims) -> Result<SecretString, JwtError> {
    token_primitives::sign_jwt_eddsa(key, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) مع تضمين معرّف المفتاح `kid` في الترويسة عبر `token-primitives`.
pub fn sign_jwt_eddsa_with_kid(
    key: &SigningKey,
    kid: impl AsRef<str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    token_primitives::sign_jwt_eddsa_with_kid(key, kid, claims)
}

/// يوقّع ترويسة [`SafeJwtHeader`] ومطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) مثبّتة عبر `token-primitives`.
pub fn sign_jwt_eddsa_with_header(
    key: &SigningKey,
    header: &SafeJwtHeader,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    token_primitives::sign_jwt_eddsa_with_header(key, header, claims)
}

pub(super) fn verify_eddsa_signature_and_claims_with_hook<E, F>(
    parts: SplitJwtParts<'_>,
    validated_header: ValidatedJwtHeader<'_>,
    verifying_key: &CanonicalEd25519Key,
    policy: &JwtValidationPolicy<'_>,
    on_validated_claims: F,
) -> Result<JwtClaims, E>
where
    E: From<JwtError>,
    F: FnOnce(&JwtClaimsRef<'_>) -> Result<(), E>,
{
    token_primitives::verify_eddsa_signature_and_claims_with_hook(
        parts,
        validated_header,
        verifying_key,
        policy,
        on_validated_claims,
    )
}

/// يتحقق بصرامة من رمز `JWT HS256` عبر التفويض المباشر إلى `token-primitives`.
pub fn verify_jwt_hs256(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    token_primitives::verify_jwt_hs256(token, key, policy)
}

/// يتحقق من رمز `JWT HS256` مع فرض فحص إلغاء `jti` بفشل مغلق (`Fail-Closed`) على المطالبات المستعارة
/// **قبل** تخصيص سلاسل [`JwtClaims`] المملوكة على الكومة:
/// يرفض أي `jti` فارغ أو ملغًى بصفر تخصيصات كومة حتى لو كان التوقيع والمطالبات الزمنية صحيحة، مع إزاحة
/// الفحص للخلف بمقدار `policy.exp_nbf_leeway_secs` حتى لا يُبعَث رمز ملغًى أثناء نافذة هامش انحراف الساعة.
pub fn verify_jwt_hs256_with_revocation(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
    revocations: &dyn RevocationStore,
) -> Result<JwtClaims, AuthError> {
    token_primitives::verify_jwt_hs256_with_claims_hook(token, key, policy, |claims| {
        enforce_jti_revocation(
            claims.jti().unwrap_or(""),
            policy.now_unix(),
            policy.exp_nbf_leeway_secs(),
            revocations,
        )?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_test_utils::assert_zeroize_on_drop;
    use token_primitives::JwtAudience;

    fn sample_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: JwtAudience::from("billing-api"),
            jti: Some("jti-eddsa-redaction".to_string()),
            iat: Some(1_750_000_000),
            exp: 1_750_000_600,
            nbf: Some(1_750_000_000),
        }
    }

    #[test]
    fn sign_jwt_eddsa_and_with_kid_return_redacted_zeroize_on_drop_secret_string() {
        let key = SigningKey::from_bytes(&[0x33u8; 32]);
        let claims = sample_claims();
        assert_zeroize_on_drop::<SecretString>();

        let token: SecretString = sign_jwt_eddsa(&key, &claims).unwrap();
        assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token:?}").contains(token.as_str()));

        let token_with_kid: SecretString =
            sign_jwt_eddsa_with_kid(&key, "kid-eddsa-1", &claims).unwrap();
        assert_eq!(format!("{token_with_kid:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token_with_kid:?}").contains(token_with_kid.as_str()));
    }
}
