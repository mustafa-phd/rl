//! توقيع والتحقق الصارم من رموز `JWT EdDSA` (`Ed25519`).

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::Serialize;
use stack_buf_primitives::{INLINE_LABEL_CAP, StackScratch};

use super::policy::validate_expected_typ;
use super::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, InlineLabel, JwtClaims, JwtError,
    JwtHeaderPolicy, JwtValidationPolicy, MAX_DECODED_JWT_HEADER_BYTES, SignatureRequirement,
    SplitJwtParts, decode_and_validate_jwt_claims, decode_jwt_header_into, sign_jws_compact,
    split_jwt_parts, validate_jwt_header_ref, validate_jwt_leeway, validate_safe_kid,
};
use crate::encoding::{base64url_decode_fixed, base64url_decoded_len_exact, base64url_encoded_len};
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

/// السقف الأقصى بالبايتات لقيمة `typ` المخزَّنة على المكدس داخل [`ValidatedJwtHeader`].
const MAX_VALIDATED_TYP_LEN: usize = 64;

/// إثبات مختوم وقت الترجمة على اجتياز ترويسة `JWT` فحص الخوارزمية (`alg`) و`typ` و`kid`
/// و`crit` و`jku`/`x5u` وهوامش الساعة وفق [`JwtValidationPolicy`].
///
/// جميع الحقول خاصة لمنع تزوير الإثبات أو تجاوز فحص الترويسة وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use token_primitives::ValidatedJwtHeader;
///
/// let _forged = ValidatedJwtHeader {
///     header_b64: "eyJhbGciOiJub25lIn0",
///     alg: "EdDSA".into(),
///     typ_buf: [0u8; 64],
///     typ_len: 0,
///     kid_buf: [0u8; 128],
///     kid_len: 0,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedJwtHeader<'a> {
    header_b64: &'a str,
    alg: InlineLabel,
    typ_buf: [u8; MAX_VALIDATED_TYP_LEN],
    typ_len: u8,
    kid_buf: [u8; 128],
    kid_len: u8,
}

impl<'a> ValidatedJwtHeader<'a> {
    /// يفك ترميز مقطع ترويسة `JWT` على المكدس دون تخصيص كومة، ويتحقق من هوامش الساعة
    /// وقائمة سماح الخوارزميات `allowed_algorithms` و`typ` و`pinned_kid` و`crit` و`jku`/`x5u`،
    /// ثم يصدر إثباتًا مختومًا [`ValidatedJwtHeader`].
    pub fn validate(
        header_b64: &'a str,
        allowed_algorithms: &[&str],
        policy: &JwtValidationPolicy<'_>,
    ) -> Result<Self, JwtError> {
        validate_jwt_leeway(policy.exp_nbf_leeway_secs())?;
        validate_jwt_leeway(policy.iat_leeway_secs())?;

        if header_b64.is_empty() {
            return Err(JwtError::InvalidBase64Url);
        }
        if header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
            return Err(JwtError::TokenTooLarge {
                actual: header_b64.len(),
                max: DEFAULT_MAX_JWT_HEADER_BYTES,
            });
        }

        let decoded_len =
            base64url_decoded_len_exact(header_b64.len()).ok_or(JwtError::InvalidBase64Url)?;
        let mut header_scratch = StackScratch::<MAX_DECODED_JWT_HEADER_BYTES>::new();
        let header_buf = header_scratch
            .init_prefix_zeroed(decoded_len)
            .map_err(|_| JwtError::InvalidBase64Url)?;
        let header = decode_jwt_header_into(header_b64, header_buf)?;

        let header_policy = JwtHeaderPolicy::for_validation_policy(allowed_algorithms, policy);
        validate_jwt_header_ref(&header, &header_policy)?;

        if let Some(pinned_kid) = policy.pinned_kid() {
            let actual_kid = header
                .kid()
                .filter(|k| !k.is_empty())
                .ok_or(JwtError::MissingKeyId)?;
            if actual_kid != pinned_kid {
                return Err(JwtError::UnpinnedKeyId {
                    expected: InlineLabel::from_str_trunc(pinned_kid),
                    actual: InlineLabel::from_str_trunc(actual_kid),
                });
            }
            validate_safe_kid(actual_kid)?;
        }

        if header.alg().len() > INLINE_LABEL_CAP {
            return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
                header.alg(),
            )));
        }

        let mut typ_buf = [0u8; MAX_VALIDATED_TYP_LEN];
        let typ_len = if let Some(typ) = header.typ() {
            let bytes = typ.as_bytes();
            if bytes.is_empty() || bytes.len() > typ_buf.len() {
                return Err(JwtError::InvalidTokenType {
                    expected: InlineLabel::from_str_trunc(
                        policy.expected_typ().unwrap_or("valid RFC 7515/9068 typ"),
                    ),
                    actual: Some(InlineLabel::from_str_trunc(typ)),
                });
            }
            typ_buf[..bytes.len()].copy_from_slice(bytes);
            bytes.len() as u8
        } else {
            0
        };

        let mut kid_buf = [0u8; 128];
        let kid_len = if let Some(kid) = header.kid() {
            let bytes = kid.as_bytes();
            if bytes.len() > kid_buf.len() {
                return Err(JwtError::UnsafeKid);
            }
            kid_buf[..bytes.len()].copy_from_slice(bytes);
            bytes.len() as u8
        } else {
            0
        };

        Ok(Self {
            header_b64,
            alg: InlineLabel::from_str_trunc(header.alg()),
            typ_buf,
            typ_len,
            kid_buf,
            kid_len,
        })
    }

    /// يفك ترميز ترويسة `JWT EdDSA` ويتحقق من تثبيت `alg == "EdDSA"` وكافة حقول الترويسة في [`JwtValidationPolicy`].
    pub fn validate_eddsa(
        header_b64: &'a str,
        policy: &JwtValidationPolicy<'_>,
    ) -> Result<Self, JwtError> {
        Self::validate(header_b64, &["EdDSA"], policy)
    }

    /// يعيد مقطع الترويسة المرمَّز بـ `Base64url` الذي أُصدر له هذا الإثبات.
    pub const fn header_b64(&self) -> &'a str {
        self.header_b64
    }

    /// يعيد الخوارزمية المتحقَّق منها (`alg`).
    pub fn alg(&self) -> &str {
        self.alg.as_str()
    }

    /// يعيد نوع الرمز المتحقَّق منه (`typ`) إن وُجد.
    pub fn typ(&self) -> Option<&str> {
        if self.typ_len == 0 {
            None
        } else {
            std::str::from_utf8(&self.typ_buf[..usize::from(self.typ_len)]).ok()
        }
    }

    /// يعيد معرّف المفتاح المتحقَّق منه (`kid`) إن وُجد.
    pub fn kid(&self) -> Option<&str> {
        if self.kid_len == 0 {
            None
        } else {
            std::str::from_utf8(&self.kid_buf[..usize::from(self.kid_len)]).ok()
        }
    }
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

fn validate_eddsa_segment_lengths(parts: SplitJwtParts<'_>) -> Result<(), JwtError> {
    if parts.header_b64().len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.header_b64().len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    if parts.claims_b64().len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.claims_b64().len(),
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        });
    }
    if parts.sig_b64().len() > DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.sig_b64().len(),
            max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
        });
    }
    Ok(())
}

/// يتحقق بصرامة من رمز `JWT EdDSA` (`Ed25519`) كاملًا بخطوة واحدة:
/// 1. يفحص حدود هامش الساعة (`<= 30s`) وطول الرمز ومقاطعه.
/// 2. يفك ترميز الترويسة على المكدس ويتحقق من `alg == "EdDSA"` و`typ` و`pinned_kid` و`crit` و`jku`/`x5u`
///    لإصدار الإثبات المختوم [`ValidatedJwtHeader`].
/// 3. يتحقق من توقيع `Ed25519` (`verify_strict`) ثم يفك ترميز المطالبات ويتحقق منها وفق [`JwtValidationPolicy`].
pub fn verify_jwt_eddsa(
    token: &str,
    verifying_key: &VerifyingKey,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    validate_jwt_leeway(policy.exp_nbf_leeway_secs())?;
    validate_jwt_leeway(policy.iat_leeway_secs())?;

    if token.len() > DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
        });
    }

    let parts = split_jwt_parts(token, SignatureRequirement::Required)?;
    validate_eddsa_segment_lengths(parts)?;
    let _validated_header = ValidatedJwtHeader::validate_eddsa(parts.header_b64(), policy)?;
    verify_eddsa_signature_and_claims_checked(parts, verifying_key, policy)
}

/// يتحقق بصرامة من حدود طول مقاطع `JWT EdDSA` وتوقيع `Ed25519` (`verify_strict`) ثم يفك ترميز
/// المطالبات ويتحقق منها وفق [`JwtValidationPolicy`]، مع اشتراط إثبات [`ValidatedJwtHeader`] وقت الترجمة
/// لمنع تجاوز فحص الترويسة وإعادة فرض سياسة الترويسة الكاملة في المرحلة الثانية (`typ` و`jku`/`x5u` و`pinned_kid`).
pub fn verify_eddsa_signature_and_claims(
    parts: SplitJwtParts<'_>,
    validated_header: ValidatedJwtHeader<'_>,
    verifying_key: &VerifyingKey,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    if validated_header.header_b64() != parts.header_b64() {
        return Err(JwtError::MalformedToken);
    }
    if validated_header.alg() != "EdDSA" {
        return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
            validated_header.alg(),
        )));
    }
    validate_expected_typ(validated_header.typ(), policy.expected_typ())?;
    let _phase2_header = ValidatedJwtHeader::validate_eddsa(parts.header_b64(), policy)?;
    verify_eddsa_signature_and_claims_checked(parts, verifying_key, policy)
}

fn verify_eddsa_signature_and_claims_checked(
    parts: SplitJwtParts<'_>,
    verifying_key: &VerifyingKey,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    validate_eddsa_segment_lengths(parts)?;

    let sig_array = match base64url_decode_fixed::<64>(parts.sig_b64()) {
        Ok(bytes) => bytes,
        Err(PrimitiveError::InvalidBase64Url) => return Err(JwtError::InvalidBase64Url),
        Err(_) => return Err(JwtError::InvalidSignature),
    };
    let signature = Ed25519Signature::from_bytes(&sig_array);

    verifying_key
        .verify_strict(parts.signing_input().as_bytes(), &signature)
        .map_err(|_| JwtError::InvalidSignature)?;

    decode_and_validate_jwt_claims(parts.claims_b64(), policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::{
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience, JwtHeader, SignatureRequirement,
        split_jwt_parts,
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

    fn sign_custom_eddsa(key: &SigningKey, header: &JwtHeader, claims: &JwtClaims) -> SecretString {
        sign_jws_compact::<64, _, _>(header, claims, |signing_input| {
            key.sign(signing_input).to_bytes()
        })
        .unwrap()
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
        assert_eq!(
            verify_jwt_eddsa(token.as_str(), &verifying_key, &policy).unwrap(),
            claims
        );

        let parts = split_jwt_parts(token.as_str(), SignatureRequirement::Required).unwrap();
        let validated_hdr =
            ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &policy).unwrap();
        assert_eq!(validated_hdr.alg(), "EdDSA");
        assert_eq!(validated_hdr.kid(), None);
        let verified =
            verify_eddsa_signature_and_claims(parts, validated_hdr, &verifying_key, &policy)
                .unwrap();
        assert_eq!(verified, claims);

        let token_with_kid = sign_jwt_eddsa_with_kid(&key, "kid-eddsa-1", &claims).unwrap();
        let pinned_policy = policy.with_pinned_kid("kid-eddsa-1");
        assert_eq!(
            verify_jwt_eddsa(token_with_kid.as_str(), &verifying_key, &pinned_policy).unwrap(),
            claims
        );
        let parts_kid =
            split_jwt_parts(token_with_kid.as_str(), SignatureRequirement::Required).unwrap();
        let validated_kid_hdr =
            ValidatedJwtHeader::validate_eddsa(parts_kid.header_b64(), &pinned_policy).unwrap();
        assert_eq!(validated_kid_hdr.kid(), Some("kid-eddsa-1"));
        let verified_kid = verify_eddsa_signature_and_claims(
            parts_kid,
            validated_kid_hdr,
            &verifying_key,
            &pinned_policy,
        )
        .unwrap();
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
        assert_eq!(
            verify_jwt_eddsa(token.as_str(), &wrong_key.verifying_key(), &policy),
            Err(JwtError::InvalidSignature)
        );

        let parts = split_jwt_parts(token.as_str(), SignatureRequirement::Required).unwrap();
        let validated_hdr =
            ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &policy).unwrap();
        assert_eq!(
            verify_eddsa_signature_and_claims(
                parts,
                validated_hdr,
                &wrong_key.verifying_key(),
                &policy,
            ),
            Err(JwtError::InvalidSignature)
        );

        let oversized_sig = "A".repeat(DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1);
        let oversized_tok = format!("{}.{oversized_sig}", parts.signing_input());
        let oversized_parts =
            split_jwt_parts(&oversized_tok, SignatureRequirement::Required).unwrap();
        assert_eq!(
            verify_eddsa_signature_and_claims(
                oversized_parts,
                validated_hdr,
                &key.verifying_key(),
                &policy,
            ),
            Err(JwtError::TokenTooLarge {
                actual: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1,
                max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
            })
        );
    }

    #[test]
    fn verify_jwt_eddsa_rejects_forged_headers_and_mismatched_proof() {
        let key = SigningKey::from_bytes(&[0x66u8; 32]);
        let vk = key.verifying_key();
        let claims = sample_claims();
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.internal",
            "billing-api",
            Some("JWT"),
            1_750_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        );

        let alg_none = sign_custom_eddsa(
            &key,
            &JwtHeader {
                alg: "none".to_string(),
                typ: Some("JWT".to_string()),
                kid: None,
                jku: None,
                x5u: None,
                crit: None,
            },
            &claims,
        );
        assert_eq!(
            verify_jwt_eddsa(alg_none.as_str(), &vk, &policy),
            Err(JwtError::AlgNoneForbidden("none".into()))
        );

        let wrong_alg = sign_custom_eddsa(
            &key,
            &JwtHeader {
                alg: "HS256".to_string(),
                typ: Some("JWT".to_string()),
                kid: None,
                jku: None,
                x5u: None,
                crit: None,
            },
            &claims,
        );
        assert_eq!(
            verify_jwt_eddsa(wrong_alg.as_str(), &vk, &policy),
            Err(JwtError::DisallowedAlgorithm("HS256".into()))
        );

        let wrong_typ = sign_custom_eddsa(
            &key,
            &JwtHeader {
                alg: "EdDSA".to_string(),
                typ: Some("at+jwt".to_string()),
                kid: None,
                jku: None,
                x5u: None,
                crit: None,
            },
            &claims,
        );
        assert_eq!(
            verify_jwt_eddsa(wrong_typ.as_str(), &vk, &policy),
            Err(JwtError::InvalidTokenType {
                expected: "JWT".into(),
                actual: Some("at+jwt".into()),
            })
        );

        let with_crit = sign_custom_eddsa(
            &key,
            &JwtHeader {
                alg: "EdDSA".to_string(),
                typ: Some("JWT".to_string()),
                kid: None,
                jku: None,
                x5u: None,
                crit: Some(vec!["b64".to_string()]),
            },
            &claims,
        );
        assert_eq!(
            verify_jwt_eddsa(with_crit.as_str(), &vk, &policy),
            Err(JwtError::UnsupportedCriticalHeader("b64".into()))
        );

        let with_jku = sign_custom_eddsa(
            &key,
            &JwtHeader {
                alg: "EdDSA".to_string(),
                typ: Some("JWT".to_string()),
                kid: None,
                jku: Some("https://evil.example/jwks.json".to_string()),
                x5u: None,
                crit: None,
            },
            &claims,
        );
        assert_eq!(
            verify_jwt_eddsa(with_jku.as_str(), &vk, &policy),
            Err(JwtError::UntrustedKeyUrl)
        );

        let pinned_policy = policy.with_pinned_kid("k-1");
        let missing_kid_tok = sign_jwt_eddsa(&key, &claims).unwrap();
        assert_eq!(
            verify_jwt_eddsa(missing_kid_tok.as_str(), &vk, &pinned_policy),
            Err(JwtError::MissingKeyId)
        );
        let wrong_kid_tok = sign_jwt_eddsa_with_kid(&key, "k-2", &claims).unwrap();
        assert_eq!(
            verify_jwt_eddsa(wrong_kid_tok.as_str(), &vk, &pinned_policy),
            Err(JwtError::UnpinnedKeyId {
                expected: "k-1".into(),
                actual: "k-2".into(),
            })
        );

        // Passing a ValidatedJwtHeader from one token to another token's SplitJwtParts fails closed.
        let parts_a =
            split_jwt_parts(missing_kid_tok.as_str(), SignatureRequirement::Required).unwrap();
        let parts_b =
            split_jwt_parts(wrong_kid_tok.as_str(), SignatureRequirement::Required).unwrap();
        let proof_a = ValidatedJwtHeader::validate_eddsa(parts_a.header_b64(), &policy).unwrap();
        assert_eq!(proof_a.typ(), Some("JWT"));
        assert_eq!(
            verify_eddsa_signature_and_claims(parts_b, proof_a, &vk, &policy),
            Err(JwtError::MalformedToken)
        );
    }
}
