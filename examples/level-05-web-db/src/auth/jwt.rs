//! توقيع والتحقق الصارم من رموز `JWT HS256` (مفوَّض إلى `token-primitives`) و`Ed25519`/`EdDSA`.

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::Serialize;
use token_primitives::{
    AlgorithmPolicy, DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, Hs256Key,
    JwtClaims, JwtError, JwtHeaderPolicy, JwtHeaderRef, JwtTemporalClaims, JwtTemporalPolicy,
    JwtValidationPolicy, KidValidationMode, PrimitiveError, SecretString, SplitJwtParts,
    base64url_decode_fixed, base64url_encoded_len,
};

use super::AuthError;
use super::revocation::{RevocationStore, enforce_jti_revocation};

/// السقف الأقصى الافتراضي لطول توقيع `JWT EdDSA` (`Ed25519`) المرمَّز بـ `Base64url` (64 بايت = 86 حرفًا).
pub const DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES: usize = match base64url_encoded_len(64) {
    Some(len) => len,
    None => panic!("64-byte Ed25519 signature Base64url length fits in usize"),
};

/// السقف الأقصى الافتراضي لطول رمز `JWT EdDSA` (`Ed25519`) كاملًا قبل التقسيم (`header.claims.sig`).
pub const DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES: usize = DEFAULT_MAX_JWT_HEADER_BYTES
    + 1
    + DEFAULT_MAX_JWT_CLAIMS_BYTES
    + 1
    + DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES;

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

pub(super) fn validate_jwt_header_ref(
    header: &JwtHeaderRef<'_>,
    allowed_algorithms: &[&str],
    policy: &JwtValidationPolicy<'_>,
) -> Result<(), JwtError> {
    token_primitives::validate_jwt_leeway(policy.exp_nbf_leeway_secs)?;
    token_primitives::validate_jwt_leeway(policy.iat_leeway_secs)?;
    let header_policy = JwtHeaderPolicy {
        algorithm_policy: AlgorithmPolicy::AllowList(allowed_algorithms),
        expected_typ: policy.expected_typ,
        allowed_jku_hosts: policy.allowed_jku_hosts,
        kid_validation: if policy.pinned_kid.is_some() {
            KidValidationMode::SkipWhenPinned
        } else {
            KidValidationMode::EnforceSafeChars
        },
    };
    token_primitives::validate_jwt_header_ref(header, &header_policy)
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

#[derive(Serialize)]
struct BorrowedEdDsaHeader<'a> {
    alg: &'a str,
    typ: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) الحتمية غير المتماثلة ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_eddsa(key: &SigningKey, claims: &JwtClaims) -> Result<SecretString, JwtError> {
    sign_jwt_eddsa_internal(key, None, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) مع تضمين معرّف المفتاح `kid` في الترويسة ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_eddsa_with_kid(
    key: &SigningKey,
    kid: impl AsRef<str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    sign_jwt_eddsa_internal(key, Some(kid.as_ref()), claims)
}

fn sign_jwt_eddsa_internal(
    key: &SigningKey,
    kid: Option<&str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    if let Some(kid) = kid {
        token_primitives::validate_safe_kid(kid)?;
    }

    let header = BorrowedEdDsaHeader {
        alg: "EdDSA",
        typ: "JWT",
        kid,
    };

    token_primitives::sign_jws_compact::<64, _, _>(&header, claims, |signing_input| {
        key.sign(signing_input).to_bytes()
    })
}

pub(super) fn verify_eddsa_signature_and_claims(
    parts: SplitJwtParts<'_>,
    verifying_key: &VerifyingKey,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    if parts.header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.header_b64.len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    if parts.claims_b64.len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.claims_b64.len(),
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        });
    }
    if parts.sig_b64.len() > DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.sig_b64.len(),
            max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
        });
    }

    let sig_array = match base64url_decode_fixed::<64>(parts.sig_b64) {
        Ok(bytes) => bytes,
        Err(PrimitiveError::InvalidBase64Url) => return Err(JwtError::InvalidBase64Url),
        Err(_) => return Err(JwtError::InvalidSignature),
    };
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
