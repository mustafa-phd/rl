//! أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`، `PKCE S256`، و`PAE`).

use crate::take_bounded_string;
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;
use std::sync::OnceLock;

mod jws_paseto;
mod primitives_fuzz;
#[path = "tokens_scratch.rs"]
mod scratch;
mod signing_and_encoding;

use jws_paseto::{
    PINNED_KID, assert_verified_jwt_claims, fuzz_pae_and_revocation, fuzz_structured_jws,
    fuzz_structured_paseto,
};
use primitives_fuzz::{TokenFuzzInputs, fuzz_token_primitives_extended};
pub use scratch::fuzz_paseto_v4_public;
use scratch::{TOKEN_FUZZ_SCRATCH, TokenFuzzScratch, encode_base64url_into_buf, utf8_lossy_into};
use signing_and_encoding::{fuzz_encoding_and_safe_header, fuzz_jws_signing_roundtrip};

static ALLOWED_HOSTS: OnceLock<
    [token_primitives::ValidatedAuthority<'static, token_primitives::HttpsUrl>; 4],
> = OnceLock::new();

fn allowed_hosts()
-> &'static [token_primitives::ValidatedAuthority<'static, token_primitives::HttpsUrl>; 4] {
    ALLOWED_HOSTS.get_or_init(|| {
        [
            "auth.example.com",
            "auth.example.com:8443",
            "[2001:db8::1]",
            "[2001:db8::1]:8443",
        ]
        .map(|h| {
            token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(h)
                .unwrap()
        })
    })
}

fn take_str(u: &mut Unstructured<'_>, max_len: usize) -> String {
    take_bounded_string(u, max_len).unwrap_or_default()
}

fn assert_canonical_ed25519_invariant(candidate: &[u8; 32]) {
    let top = candidate[31] & 0x7F;
    let canonical_y =
        top < 0x7F || candidate[1..31].iter().any(|&b| b != 0xFF) || candidate[0] < 0xED;
    match token_primitives::CanonicalEd25519Key::try_from_bytes(candidate) {
        Ok(key) => {
            assert!(canonical_y);
            assert_eq!(key.as_bytes(), candidate);
            assert!(!key.verifying_key().is_weak());
            assert_eq!(
                token_primitives::CanonicalEd25519Key::try_from_verifying_key(*key.verifying_key()),
                Ok(key)
            );
        }
        Err(token_primitives::Ed25519KeyError::NonCanonicalEncoding) => {
            assert!(!canonical_y);
        }
        Err(
            token_primitives::Ed25519KeyError::InvalidCurvePoint
            | token_primitives::Ed25519KeyError::WeakKey,
        ) => {
            assert!(canonical_y);
        }
        Err(other) => {
            panic!("unexpected Ed25519KeyError variant: {other:?}");
        }
    }
}

fn fuzz_canonical_ed25519_key(data: &[u8]) {
    let mut u = Unstructured::new(data);
    if let Ok(raw_key) = u.arbitrary::<[u8; 32]>() {
        assert_canonical_ed25519_invariant(&raw_key);
    }

    // طفرات حدودية حتمية: y >= p غير قياسية ونقاط رتبة صغيرة/ضعيفة
    let mut k = [0xFFu8; 32];
    let expected_err = match data.first().copied().unwrap_or(0) % 5 {
        0 => {
            k[0] = 0xED;
            k[31] = 0x7F;
            token_primitives::Ed25519KeyError::NonCanonicalEncoding
        }
        1 => {
            k[0] = 0xED;
            token_primitives::Ed25519KeyError::NonCanonicalEncoding
        }
        2 => token_primitives::Ed25519KeyError::NonCanonicalEncoding,
        3 => {
            k = [0u8; 32];
            k[0] = 1;
            token_primitives::Ed25519KeyError::WeakKey
        }
        _ => {
            k = [0u8; 32];
            token_primitives::Ed25519KeyError::WeakKey
        }
    };
    assert_eq!(
        token_primitives::CanonicalEd25519Key::try_from_bytes(&k),
        Err(expected_err)
    );
}

/// دالة هدف Fuzzing لمحلّلات الرموز (`JWS HS256` و `PASETO v4.local` و `PKCE S256`
/// و `PAE` وبدائيات `token_primitives::jwt`) على مدخلات خام ومهيكَلة عبر `Unstructured` دون `panic!`.
pub fn fuzz_tokens(data: &[u8]) {
    let _ = fuzz_tokens_with_outcomes(data);
}

pub(crate) fn fuzz_tokens_with_outcomes(
    data: &[u8],
) -> Option<Result<tokens::JwtClaims, tokens::TokenError>> {
    TOKEN_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_tokens_with_scratch(data, &mut scratch)
    })
}

fn fuzz_tokens_with_scratch(
    data: &[u8],
    scratch: &mut TokenFuzzScratch,
) -> Option<Result<tokens::JwtClaims, tokens::TokenError>> {
    let jws_key = tokens::Hs256Key::new([0x5Au8; 32]);
    let policy = tokens::JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        None,
        1_750_000_100,
        30,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .expect("fixed fuzz policy must be valid")
    .try_with_pinned_kid(PINNED_KID)
    .expect("fixed pinned kid must be valid");
    let paseto_key = tokens::PasetoLocalKey::new([0x77u8; 32]);

    utf8_lossy_into(data, &mut scratch.text);
    let text = scratch.text.as_str();

    if let Ok(claims) = tokens::verify_jws_hs256_with_typ(text, &jws_key, &policy, None) {
        assert_verified_jwt_claims(&claims, &policy);
    }
    let _ = tokens::verify_jws_hs256_with_typ(text, &jws_key, &policy, Some("at+jwt"));
    let _ = tokens::open_paseto_v4_local(&paseto_key, text, b"");
    let _ = tokens::open_paseto_v4_local(&paseto_key, text, data);

    if let Ok(matched) = tokens::verify_pkce_s256(text, text) {
        assert!(
            (tokens::PKCE_MIN_VERIFIER_LEN..=tokens::PKCE_MAX_VERIFIER_LEN).contains(&text.len())
        );
        if matched {
            assert_eq!(
                tokens::derive_pkce_s256_challenge(text).ok().as_deref(),
                Some(text)
            );
        }
    }
    if let Some((verifier, challenge)) = text.split_once(':') {
        let _ = tokens::verify_pkce_s256(verifier, challenge);
    }

    // بدائيات token_primitives::jwt المشتركة (الروابط، المنافذ، typ، kid، مفاتيح Ed25519، وترويسات JWT)
    let allowed_hosts = allowed_hosts();
    let assert_https_clean = |s: &str| {
        assert!(
            s.get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        );
        assert!(!s.chars().any(|c| c.is_control() || c.is_whitespace()));
    };
    if token_primitives::is_allowed_https_url(text, allowed_hosts) {
        assert_https_clean(text);
    }

    const BARE_ALLOWED_HOSTS: &[&str] = &["auth.example.com", "[2001:db8::1]"];
    if token_primitives::is_allowed_https_url_with_ports(text, BARE_ALLOWED_HOSTS, &[443, 8443]) {
        assert_https_clean(text);
        for bad_ports in [&[0u16][..], &[]] {
            assert!(!token_primitives::is_allowed_https_url_with_ports(
                text,
                BARE_ALLOWED_HOSTS,
                bad_ports,
            ));
        }
    }

    fuzz_canonical_ed25519_key(data);

    if let Some(port) = token_primitives::parse_strict_port(text) {
        assert!(port > 0);
        assert_eq!(text.parse::<u16>().ok(), Some(port));
        assert!(!text.starts_with('0'));
    }
    if let Some(norm_typ) = token_primitives::jwt::normalize_jwt_typ(text) {
        assert!(!norm_typ.is_empty() && !norm_typ.contains('/'));
    }
    if token_primitives::validate_safe_kid(text).is_ok() {
        assert!(!text.is_empty());
        assert_ne!(text, ".");
        assert!(text.len() <= 128);
        assert!(!text.contains(".."));
    }

    let allowlist_policy =
        token_primitives::JwtHeaderPolicy::with_allowlist(&["HS256", "EdDSA"], Some("at+jwt"))
            .with_allowed_jku_hosts(allowed_hosts);
    let empty_allowlist_policy = token_primitives::JwtHeaderPolicy::with_allowlist(&[], None);

    let raw_b64 = encode_base64url_into_buf(data, &mut scratch.raw_b64);
    let first_part =
        token_primitives::split_jwt_parts(text, token_primitives::SignatureRequirement::AllowEmpty)
            .ok()
            .map(|parts| parts.header_b64());
    for candidate in [Some(text), Some(raw_b64), first_part]
        .into_iter()
        .flatten()
    {
        if let Ok(hdr) = token_primitives::decode_jwt_header(candidate) {
            assert!(token_primitives::validate_jwt_header(&hdr, &empty_allowlist_policy).is_err());
            if token_primitives::validate_jwt_header(&hdr, &allowlist_policy).is_ok() {
                assert!(!hdr.alg.trim().eq_ignore_ascii_case("none"));
                assert!(!hdr.alg.is_empty());
                assert!(!hdr.alg.chars().any(|c| c.is_whitespace() || c.is_control()));
                assert!(hdr.crit.is_none());
            }
            if let Ok(safe) = tokens::SafeJwtHeader::try_from_header(hdr) {
                assert!(matches!(safe.alg(), "HS256" | "EdDSA"));
            }
        }
    }

    fuzz_encoding_and_safe_header(data, text);
    fuzz_claims_hooks_and_header_validate_surface(
        text,
        (data.len() >= 36).then_some(raw_b64),
        first_part,
        &jws_key,
        &policy,
    );
    if data.len() >= 36 {
        fuzz_jwt_claims_hooks(data);
    }
    fuzz_token_primitives_extended(
        TokenFuzzInputs {
            data,
            text,
            raw_b64,
            first_part,
        },
        &jws_key,
        &policy,
        &allowlist_policy,
        &mut scratch.tampered_eddsa,
    );
    let structured_jws_outcome = fuzz_structured_jws(data, &jws_key, &policy, scratch);
    fuzz_structured_paseto(data, &paseto_key, scratch);
    crate::tokens_paseto_into::fuzz_paseto_into_stack_path(data, &paseto_key);
    fuzz_pae_and_revocation(data);
    fuzz_jws_signing_roundtrip(data, &policy);
    structured_jws_outcome
}

#[derive(Debug, PartialEq, Eq)]
enum HookFuzzError {
    Jwt(token_primitives::JwtError),
    Revoked,
}

impl From<token_primitives::JwtError> for HookFuzzError {
    fn from(err: token_primitives::JwtError) -> Self {
        Self::Jwt(err)
    }
}

/// تمرير صفري التخصيص على المدخلات الخام لـ `ValidatedJwtHeader::validate` وخطافات المطالبات المستعارة.
fn fuzz_claims_hooks_and_header_validate_surface(
    text: &str,
    raw_b64: Option<&str>,
    first_part: Option<&str>,
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
) {
    for candidate in [Some(text), raw_b64, first_part].into_iter().flatten() {
        assert!(token_primitives::ValidatedJwtHeader::validate(candidate, &[], policy).is_err());
        if let Ok(hdr) =
            token_primitives::ValidatedJwtHeader::validate(candidate, &["HS256", "EdDSA"], policy)
        {
            assert!(matches!(hdr.alg(), "HS256" | "EdDSA"));
            assert_eq!(hdr.header_b64(), candidate);
        }
    }
    for claims_candidate in [Some(text), raw_b64].into_iter().flatten() {
        let mut saw = false;
        let ok: Result<tokens::JwtClaims, HookFuzzError> =
            token_primitives::decode_and_validate_jwt_claims_with_hook(
                claims_candidate,
                policy,
                |c| {
                    saw = true;
                    assert_eq!(c.iss(), policy.expected_iss());
                    Ok(())
                },
            );
        if let Ok(claims) = ok {
            assert!(saw);
            assert_verified_jwt_claims(&claims, policy);
            let rej: Result<tokens::JwtClaims, HookFuzzError> =
                token_primitives::decode_and_validate_jwt_claims_with_hook(
                    claims_candidate,
                    policy,
                    |_| Err(HookFuzzError::Revoked),
                );
            assert_eq!(rej, Err(HookFuzzError::Revoked));
        }
    }
    let hs_ok: Result<tokens::JwtClaims, HookFuzzError> =
        token_primitives::verify_jwt_hs256_with_claims_hook(text, jws_key, policy, |_| Ok(()));
    if let Ok(claims) = hs_ok {
        assert_verified_jwt_claims(&claims, policy);
    }
    let surface_key = token_primitives::CanonicalEd25519Key::try_from_verifying_key(
        ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]).verifying_key(),
    )
    .expect("fixed Ed25519 test key is canonical");
    if let Ok(parts) =
        token_primitives::split_jwt_parts(text, token_primitives::SignatureRequirement::Required)
        && let Ok(hdr) =
            token_primitives::ValidatedJwtHeader::validate(parts.header_b64(), &["EdDSA"], policy)
        && let Ok(claims) = token_primitives::verify_eddsa_signature_and_claims_with_hook::<
            HookFuzzError,
            _,
        >(parts, hdr, &surface_key, policy, |_| Ok(()))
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
    let tok = tokens::sign_jws_hs256_with_typ(&hs256_key, PINNED_KID, expected_typ, claims)
        .expect("valid HS256 token must sign");
    let parts = token_primitives::split_jwt_parts(
        tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("signed HS256 token must split");
    let hdr =
        token_primitives::ValidatedJwtHeader::validate(parts.header_b64(), &["HS256"], policy)
            .expect("HS256 header must validate under HS256 allowlist");
    assert_eq!(hdr.alg(), "HS256");
    assert_eq!(hdr.kid(), Some(PINNED_KID));
    assert!(matches!(
        token_primitives::ValidatedJwtHeader::validate(parts.header_b64(), &["EdDSA"], policy),
        Err(token_primitives::JwtError::DisallowedAlgorithm(_))
    ));
    let hook = |c: &token_primitives::JwtClaimsRef<'_>| {
        assert_eq!(c.sub(), claims.sub);
        assert_eq!(c.iss(), claims.iss);
        assert_eq!(c.jti(), claims.jti.as_deref());
        if reject_jti {
            Err(HookFuzzError::Revoked)
        } else {
            Ok(())
        }
    };
    let dec_res = token_primitives::decode_and_validate_jwt_claims_with_hook(
        parts.claims_b64(),
        policy,
        hook,
    );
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
        Err(HookFuzzError::Jwt(
            token_primitives::JwtError::InvalidSignature
        ))
    );
    assert!(!called, "hook must never run on MAC failure");
}

fn fuzz_eddsa_claims_hook_roundtrip(
    sk: &ed25519_dalek::SigningKey,
    vk: &token_primitives::CanonicalEd25519Key,
    wrong_vk: Option<&token_primitives::CanonicalEd25519Key>,
    expected_typ: Option<&str>,
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
    reject_jti: bool,
) {
    let mut safe_hdr = tokens::SafeJwtHeader::eddsa()
        .with_kid(PINNED_KID)
        .expect("pinned kid is valid");
    if let Some(t) = expected_typ {
        safe_hdr = safe_hdr.with_typ(t).expect("expected typ is valid");
    }
    let tok = token_primitives::sign_jwt_eddsa_with_header(sk, &safe_hdr, claims)
        .expect("valid EdDSA token must sign");
    let parts = token_primitives::split_jwt_parts(
        tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("signed EdDSA token must split");
    let proof =
        token_primitives::ValidatedJwtHeader::validate(parts.header_b64(), &["EdDSA"], policy)
            .expect("EdDSA header must validate");
    let res: Result<tokens::JwtClaims, HookFuzzError> =
        token_primitives::verify_eddsa_signature_and_claims_with_hook(
            parts,
            proof,
            vk,
            policy,
            |c| {
                assert_eq!(c.sub(), claims.sub);
                assert_eq!(c.jti(), claims.jti.as_deref());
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
            token_primitives::verify_eddsa_signature_and_claims_with_hook(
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
            Err(HookFuzzError::Jwt(
                token_primitives::JwtError::InvalidSignature
            ))
        );
        assert!(!called, "EdDSA hook must never run on signature failure");
    }
}

/// هدف اختبار عشوائي مخصَّص لخطافات المطالبات المستعارة (`JwtClaimsRef`) و`ValidatedJwtHeader::validate`.
pub fn fuzz_jwt_claims_hooks(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(key_bytes) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(reject_jti) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(use_multi_aud) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(typ_sel) = u.arbitrary::<u8>() else {
        return;
    };
    let sub = take_str(&mut u, 32);
    let jti_str = take_str(&mut u, 24);
    let extra_aud = take_str(&mut u, 16);
    let now = 1_750_000_100u64;
    let expected_typ = match typ_sel % 3 {
        0 => None,
        1 => Some("JWT"),
        _ => Some("at+jwt"),
    };
    let policy = tokens::JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        expected_typ,
        now,
        30,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .expect("fixed fuzz policy must be valid")
    .try_with_pinned_kid(PINNED_KID)
    .expect("fixed pinned kid must be valid");
    let aud = if use_multi_aud {
        tokens::JwtAudience::Multiple(vec![extra_aud, policy.expected_aud().to_string()])
    } else {
        tokens::JwtAudience::Single(policy.expected_aud().to_string())
    };
    let claims = tokens::JwtClaims {
        sub,
        iss: policy.expected_iss().to_string(),
        aud,
        jti: Some(jti_str),
        iat: Some(now - 10),
        exp: now + 300,
        nbf: Some(now - 5),
    };
    fuzz_hs256_claims_hook_roundtrip(key_bytes, expected_typ, &claims, &policy, reject_jti);
    let sk = ed25519_dalek::SigningKey::from_bytes(&key_bytes);
    if let Ok(vk) =
        token_primitives::CanonicalEd25519Key::try_from_verifying_key(sk.verifying_key())
    {
        let mut wrong_bytes = key_bytes;
        wrong_bytes[0] ^= 0xFF;
        let wrong_vk = token_primitives::CanonicalEd25519Key::try_from_verifying_key(
            ed25519_dalek::SigningKey::from_bytes(&wrong_bytes).verifying_key(),
        )
        .ok();
        fuzz_eddsa_claims_hook_roundtrip(
            &sk,
            &vk,
            wrong_vk.as_ref(),
            expected_typ,
            &claims,
            &policy,
            reject_jti,
        );
    }
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
