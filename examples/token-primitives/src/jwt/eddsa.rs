//! توقيع والتحقق الصارم من رموز `JWT EdDSA` (`Ed25519`).

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::Serialize;

use super::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, JwtClaims, JwtError,
    JwtValidationPolicy, SplitJwtParts, decode_and_validate_jwt_claims, sign_jws_compact,
    validate_safe_kid,
};
use crate::encoding::{base64url_decode_fixed, base64url_encoded_len};
use crate::{PrimitiveError, SecretString};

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
        validate_safe_kid(kid)?;
    }

    let header = BorrowedEdDsaHeader {
        alg: "EdDSA",
        typ: "JWT",
        kid,
    };

    sign_jws_compact::<64, _, _>(&header, claims, |signing_input| {
        key.sign(signing_input).to_bytes()
    })
}

/// يتحقق بصرامة من حدود طول مقاطع `JWT EdDSA` وتوقيع `Ed25519` (`verify_strict`) ثم يفك ترميز
/// المطالبات ويتحقق منها وفق [`JwtValidationPolicy`].
pub fn verify_eddsa_signature_and_claims(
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

    decode_and_validate_jwt_claims(parts.claims_b64, policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::{
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience, SignatureRequirement, split_jwt_parts,
    };
    use rl_test_utils::assert_zeroize_on_drop;

    fn sample_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: JwtAudience::from("billing-api"),
            jti: Some("jti-eddsa-1".to_string()),
            iat: Some(1_750_000_000),
            exp: 1_750_000_600,
            nbf: Some(1_750_000_000),
        }
    }

    #[test]
    fn sign_and_verify_jwt_eddsa_roundtrip_and_redaction() {
        let key = SigningKey::from_bytes(&[0x33u8; 32]);
        let verifying_key = key.verifying_key();
        let claims = sample_claims();
        assert_zeroize_on_drop::<SecretString>();

        let token = sign_jwt_eddsa(&key, &claims).unwrap();
        assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token:?}").contains(token.as_str()));

        let policy = JwtValidationPolicy::strict(
            "https://auth.example.internal",
            "billing-api",
            Some("JWT"),
            1_750_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        );
        let parts = split_jwt_parts(token.as_str(), SignatureRequirement::Required).unwrap();
        let verified = verify_eddsa_signature_and_claims(parts, &verifying_key, &policy).unwrap();
        assert_eq!(verified, claims);

        let token_with_kid = sign_jwt_eddsa_with_kid(&key, "kid-eddsa-1", &claims).unwrap();
        let parts_kid =
            split_jwt_parts(token_with_kid.as_str(), SignatureRequirement::Required).unwrap();
        let verified_kid =
            verify_eddsa_signature_and_claims(parts_kid, &verifying_key, &policy).unwrap();
        assert_eq!(verified_kid, claims);
    }

    #[test]
    fn sign_jwt_eddsa_with_kid_rejects_unsafe_kid_and_verify_rejects_tampering() {
        let key = SigningKey::from_bytes(&[0x44u8; 32]);
        let wrong_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let claims = sample_claims();

        assert_eq!(
            sign_jwt_eddsa_with_kid(&key, "../etc/passwd", &claims).unwrap_err(),
            JwtError::UnsafeKid
        );

        let token = sign_jwt_eddsa(&key, &claims).unwrap();
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.internal",
            "billing-api",
            Some("JWT"),
            1_750_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        );
        let parts = split_jwt_parts(token.as_str(), SignatureRequirement::Required).unwrap();
        assert_eq!(
            verify_eddsa_signature_and_claims(parts, &wrong_key.verifying_key(), &policy),
            Err(JwtError::InvalidSignature)
        );

        let oversized_sig = "A".repeat(DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1);
        let oversized_parts = SplitJwtParts {
            sig_b64: &oversized_sig,
            ..parts
        };
        assert_eq!(
            verify_eddsa_signature_and_claims(oversized_parts, &key.verifying_key(), &policy),
            Err(JwtError::TokenTooLarge {
                actual: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1,
                max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
            })
        );
    }
}
