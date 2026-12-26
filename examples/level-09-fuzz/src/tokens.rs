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
    let policy = tokens::JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        None,
        1_750_000_100,
        30,
        Some(tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    )
    .with_pinned_kid(PINNED_KID);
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
        assert!(!text.is_empty() && text != "." && text.len() <= 128 && !text.contains(".."));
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

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
