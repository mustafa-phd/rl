//! أهداف الاختبار العشوائي لخطافات المطالبات المستعارة (`JwtClaimsRef`)
//! و`ValidatedJwtHeader::validate`.

use super::jws_paseto::{PINNED_KID, assert_verified_jwt_claims};
use super::scratch::{TOKEN_FUZZ_SCRATCH, TokenFuzzScratch, set_str, take_bounded_str_into};
use crate::assert_ok;
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;

#[derive(Debug, PartialEq, Eq)]
enum HookFuzzError {
    Jwt(tokens::JwtError),
    Revoked,
}

impl From<tokens::JwtError> for HookFuzzError {
    fn from(err: tokens::JwtError) -> Self {
        Self::Jwt(err)
    }
}

/// تمرير صفري التخصيص على المدخلات الخام لـ `ValidatedJwtHeader::validate` وخطافات المطالبات المستعارة.
pub(super) fn fuzz_claims_hooks_and_header_validate_surface(
    text: &str,
    raw_b64: Option<&str>,
    first_part: Option<&str>,
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
) {
    for candidate in [Some(text), raw_b64, first_part].into_iter().flatten() {
        assert!(tokens::ValidatedJwtHeader::validate(candidate, &[], policy).is_err());
        if let Ok(hdr) =
            tokens::ValidatedJwtHeader::validate(candidate, &["HS256", "EdDSA"], policy)
        {
            assert!(matches!(hdr.alg(), "HS256" | "EdDSA"));
            assert_eq!(hdr.header_b64(), candidate);
        }
    }
    for claims_candidate in [Some(text), raw_b64].into_iter().flatten() {
        let mut saw = false;
        let ok: Result<tokens::JwtClaims, HookFuzzError> =
            tokens::decode_and_validate_jwt_claims_with_hook(
                claims_candidate,
                policy,
                |claims_ref| {
                    saw = true;
                    assert_eq!(claims_ref.iss(), policy.expected_iss());
                    Ok(())
                },
            );
        if let Ok(claims) = ok {
            assert!(saw);
            assert_verified_jwt_claims(&claims, policy);
            let rej: Result<tokens::JwtClaims, HookFuzzError> =
                tokens::decode_and_validate_jwt_claims_with_hook(claims_candidate, policy, |_| {
                    Err(HookFuzzError::Revoked)
                });
            assert_eq!(rej, Err(HookFuzzError::Revoked));
        }
    }
    let hs_ok: Result<tokens::JwtClaims, HookFuzzError> =
        token_primitives::verify_jwt_hs256_with_claims_hook(text, jws_key, policy, |_| Ok(()));
    if let Ok(claims) = hs_ok {
        assert_verified_jwt_claims(&claims, policy);
    }
    let surface_key = assert_ok(
        tokens::CanonicalEd25519Key::try_from_verifying_key(
            ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]).verifying_key(),
        ),
        "fixed Ed25519 test key is canonical",
    );
    if let Ok(parts) = tokens::split_jwt_parts(text, tokens::SignatureRequirement::Required)
        && let Ok(hdr) =
            tokens::ValidatedJwtHeader::validate(parts.header_b64(), &["EdDSA"], policy)
        && let Ok(claims) = tokens::verify_eddsa_signature_and_claims_with_hook::<HookFuzzError, _>(
            parts,
            hdr,
            &surface_key,
            policy,
            |_| Ok(()),
        )
    {
        assert_verified_jwt_claims(&claims, policy);
    }
}

fn fuzz_hs256_claims_hook_roundtrip(
    key_bytes: [u8; 32],
    expected_typ: Option<&str>,
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
    reject_jti: bool,
) {
    let hs256_key = tokens::Hs256Key::new(key_bytes);
    let tok = assert_ok(
        tokens::sign_jwt_hs256(&hs256_key, Some(PINNED_KID), expected_typ, claims),
        "valid HS256 token must sign",
    );
    let parts = assert_ok(
        tokens::split_jwt_parts(tok.as_str(), tokens::SignatureRequirement::Required),
        "signed HS256 token must split",
    );
    let hdr = assert_ok(
        tokens::ValidatedJwtHeader::validate(parts.header_b64(), &["HS256"], policy),
        "HS256 header must validate under HS256 allowlist",
    );
    assert_eq!(hdr.alg(), "HS256");
    assert_eq!(hdr.kid(), Some(PINNED_KID));
    assert!(matches!(
        tokens::ValidatedJwtHeader::validate(parts.header_b64(), &["EdDSA"], policy),
        Err(tokens::JwtError::DisallowedAlgorithm(_))
    ));
    let hook = |claims_ref: &token_primitives::JwtClaimsRef<'_>| {
        assert_eq!(claims_ref.sub(), claims.sub);
        assert_eq!(claims_ref.iss(), claims.iss);
        assert_eq!(claims_ref.jti(), claims.jti.as_deref());
        if reject_jti {
            Err(HookFuzzError::Revoked)
        } else {
            Ok(())
        }
    };
    let dec_res =
        tokens::decode_and_validate_jwt_claims_with_hook(parts.claims_b64(), policy, hook);
    let ver_res =
        token_primitives::verify_jwt_hs256_with_claims_hook(tok.as_str(), &hs256_key, policy, hook);
    if reject_jti {
        assert_eq!(dec_res, Err(HookFuzzError::Revoked));
        assert_eq!(ver_res, Err(HookFuzzError::Revoked));
    } else {
        assert_eq!(dec_res.as_ref(), Ok(claims));
        assert_eq!(ver_res.as_ref(), Ok(claims));
    }
    let mut wrong_bytes = key_bytes;
    wrong_bytes[0] ^= 0xFF;
    let mut called = false;
    let bad: Result<tokens::JwtClaims, HookFuzzError> =
        token_primitives::verify_jwt_hs256_with_claims_hook(
            tok.as_str(),
            &tokens::Hs256Key::new(wrong_bytes),
            policy,
            |_| {
                called = true;
                Ok(())
            },
        );
    assert_eq!(
        bad,
        Err(HookFuzzError::Jwt(tokens::JwtError::InvalidSignature))
    );
    assert!(!called, "hook must never run on MAC failure");
}

fn fuzz_eddsa_claims_hook_roundtrip(
    sk: &ed25519_dalek::SigningKey,
    vk: &tokens::CanonicalEd25519Key,
    wrong_vk: Option<&tokens::CanonicalEd25519Key>,
    expected_typ: Option<&str>,
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
    reject_jti: bool,
) {
    let mut safe_hdr = assert_ok(
        tokens::SafeJwtHeader::eddsa().with_kid(PINNED_KID),
        "pinned kid is valid",
    );
    if let Some(typ) = expected_typ {
        safe_hdr = assert_ok(safe_hdr.with_typ(typ), "expected typ is valid");
    }
    let tok = assert_ok(
        tokens::sign_jwt_eddsa_with_header(sk, &safe_hdr, claims),
        "valid EdDSA token must sign",
    );
    let parts = assert_ok(
        tokens::split_jwt_parts(tok.as_str(), tokens::SignatureRequirement::Required),
        "signed EdDSA token must split",
    );
    let proof = assert_ok(
        tokens::ValidatedJwtHeader::validate(parts.header_b64(), &["EdDSA"], policy),
        "EdDSA header must validate",
    );
    let res: Result<tokens::JwtClaims, HookFuzzError> =
        tokens::verify_eddsa_signature_and_claims_with_hook(
            parts,
            proof,
            vk,
            policy,
            |claims_ref| {
                assert_eq!(claims_ref.sub(), claims.sub);
                assert_eq!(claims_ref.jti(), claims.jti.as_deref());
                if reject_jti {
                    Err(HookFuzzError::Revoked)
                } else {
                    Ok(())
                }
            },
        );
    if reject_jti {
        assert_eq!(res, Err(HookFuzzError::Revoked));
    } else {
        assert_eq!(res.as_ref(), Ok(claims));
    }
    if let Some(wrong_vk) = wrong_vk {
        let mut called = false;
        let bad: Result<tokens::JwtClaims, HookFuzzError> =
            tokens::verify_eddsa_signature_and_claims_with_hook(
                parts,
                proof,
                wrong_vk,
                policy,
                |_| {
                    called = true;
                    Ok(())
                },
            );
        assert_eq!(
            bad,
            Err(HookFuzzError::Jwt(tokens::JwtError::InvalidSignature))
        );
        assert!(!called, "EdDSA hook must never run on signature failure");
    }
}

/// هدف اختبار عشوائي مخصَّص لخطافات المطالبات المستعارة (`JwtClaimsRef`) و`ValidatedJwtHeader::validate`.
pub fn fuzz_jwt_claims_hooks(data: &[u8]) {
    TOKEN_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_jwt_claims_hooks_with_scratch(data, &mut scratch);
    });
}

pub(super) fn fuzz_jwt_claims_hooks_with_scratch(data: &[u8], scratch: &mut TokenFuzzScratch) {
    let mut unstructured = Unstructured::new(data);
    let Ok(key_bytes) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(reject_jti) = unstructured.arbitrary::<bool>() else {
        return;
    };
    let Ok(use_multi_aud) = unstructured.arbitrary::<bool>() else {
        return;
    };
    let Ok(typ_sel) = unstructured.arbitrary::<u8>() else {
        return;
    };
    let now = 1_750_000_100u64;
    let expected_typ = match typ_sel % 3 {
        0 => None,
        1 => Some("JWT"),
        _ => Some("at+jwt"),
    };
    let base_policy = assert_ok(
        tokens::JwtValidationPolicy::try_strict(
            "https://auth.example.internal",
            "billing-api",
            expected_typ,
            now,
            30,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        ),
        "fixed fuzz policy must be valid",
    );
    let policy = assert_ok(
        base_policy.try_with_pinned_kid(PINNED_KID),
        "fixed pinned kid must be valid",
    );

    let claims = if use_multi_aud {
        let target_claims = &mut scratch.hook_claims_multi;
        take_bounded_str_into(&mut unstructured, 32, &mut target_claims.sub);
        set_str(&mut target_claims.iss, policy.expected_iss());
        let jti_buf = target_claims.jti.get_or_insert_with(String::new);
        take_bounded_str_into(&mut unstructured, 24, jti_buf);
        if let tokens::JwtAudience::Multiple(auds) = &mut target_claims.aud {
            if auds.len() < 2 {
                auds.resize_with(2, String::new);
            }
            if let [first, second, ..] = auds.as_mut_slice() {
                take_bounded_str_into(&mut unstructured, 16, first);
                set_str(second, policy.expected_aud());
            }
        }
        target_claims.iat = Some(now - 10);
        target_claims.exp = now + 300;
        target_claims.nbf = Some(now - 5);
        &*target_claims
    } else {
        let target_claims = &mut scratch.hook_claims_single;
        take_bounded_str_into(&mut unstructured, 32, &mut target_claims.sub);
        set_str(&mut target_claims.iss, policy.expected_iss());
        let jti_buf = target_claims.jti.get_or_insert_with(String::new);
        take_bounded_str_into(&mut unstructured, 24, jti_buf);
        // Consume the extra_aud bytes identically to keep Unstructured stream aligned.
        take_bounded_str_into(&mut unstructured, 16, &mut scratch.claims_aud_a);
        if let tokens::JwtAudience::Single(aud) = &mut target_claims.aud {
            set_str(aud, policy.expected_aud());
        }
        target_claims.iat = Some(now - 10);
        target_claims.exp = now + 300;
        target_claims.nbf = Some(now - 5);
        &*target_claims
    };

    fuzz_hs256_claims_hook_roundtrip(key_bytes, expected_typ, claims, &policy, reject_jti);
    let sk = ed25519_dalek::SigningKey::from_bytes(&key_bytes);
    if let Ok(vk) = tokens::CanonicalEd25519Key::try_from_verifying_key(sk.verifying_key()) {
        let mut wrong_bytes = key_bytes;
        wrong_bytes[0] ^= 0xFF;
        let wrong_vk = tokens::CanonicalEd25519Key::try_from_verifying_key(
            ed25519_dalek::SigningKey::from_bytes(&wrong_bytes).verifying_key(),
        )
        .ok();
        fuzz_eddsa_claims_hook_roundtrip(
            &sk,
            &vk,
            wrong_vk.as_ref(),
            expected_typ,
            claims,
            &policy,
            reject_jti,
        );
    }
}
