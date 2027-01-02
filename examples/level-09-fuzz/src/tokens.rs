//! أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`، `PKCE S256`، و`PAE`).

use crate::assert_ok;
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;
use std::sync::OnceLock;

mod claims_hooks;
mod jws_paseto;
mod paseto_public;
mod primitives_fuzz;
#[path = "tokens_scratch.rs"]
mod scratch;
mod signing_and_encoding;

pub use claims_hooks::fuzz_jwt_claims_hooks;
use claims_hooks::{
    fuzz_claims_hooks_and_header_validate_surface, fuzz_jwt_claims_hooks_with_scratch,
};
use jws_paseto::{
    PINNED_KID, assert_verified_jwt_claims, fuzz_pae_and_revocation, fuzz_structured_jws,
    fuzz_structured_paseto,
};
pub use paseto_public::fuzz_paseto_v4_public;
use primitives_fuzz::fuzz_token_primitives_extended;
use scratch::{TOKEN_FUZZ_SCRATCH, TokenFuzzScratch, encode_base64url_into_buf, utf8_lossy_into};
use signing_and_encoding::{fuzz_encoding_and_safe_header, fuzz_jws_signing_roundtrip};

/// مؤشرات تغطية المسارات الفرعية المقيَّدة بالطول داخل [`fuzz_tokens`].
///
/// تُعيد [`fuzz_tokens_with_coverage`] هذه البنية للتحقق الحتمي في اختبارات
/// ميزانية التخصيص من أن كل مسار فرعي مقيَّد بالطول (`>= 36` و `>= 40` بايت)
/// قد نُفِّذ فعليًا أثناء القياس.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TokenFuzzBranchCoverage {
    /// نُفِّذ المسار الفرعي لبناء وتحقّق `SafeJwtHeader` (`data.len() >= 36`).
    pub encoding_safe_header_ran: bool,
    /// نُفِّذ المسار الفرعي لخطافات المطالبات المستعارة (`data.len() >= 36`).
    pub claims_hooks_ran: bool,
    /// نُفِّذ المسار الفرعي لرحلات ذهاب وإياب بدائيات `token_primitives` (`data.len() >= 36`).
    pub primitives_roundtrips_ran: bool,
    /// نُفِّذ المسار الفرعي لرحلات ذهاب وإياب `EdDSA JWT` (`data.len() >= 36`).
    pub eddsa_roundtrips_ran: bool,
    /// نُفِّذ المسار الفرعي لتوقيع `JWS HS256` والترويسات المزوَّرة (`data.len() >= 40`).
    pub jws_signing_roundtrip_ran: bool,
}

impl TokenFuzzBranchCoverage {
    /// يعيد `true` إذا نُفِّذت جميع المسارات الفرعية الخمسة المقيَّدة بالطول.
    #[must_use]
    pub const fn all_gated_branches_ran(&self) -> bool {
        self.encoding_safe_header_ran
            && self.claims_hooks_ran
            && self.primitives_roundtrips_ran
            && self.eddsa_roundtrips_ran
            && self.jws_signing_roundtrip_ran
    }
}

static ALLOWED_HOSTS: OnceLock<[tokens::ValidatedAuthority<'static, tokens::HttpsUrl>; 4]> =
    OnceLock::new();

fn allowed_hosts() -> &'static [tokens::ValidatedAuthority<'static, tokens::HttpsUrl>; 4] {
    ALLOWED_HOSTS.get_or_init(|| {
        [
            "auth.example.com",
            "auth.example.com:8443",
            "[2001:db8::1]",
            "[2001:db8::1]:8443",
        ]
        .map(|host| {
            assert_ok(
                tokens::ValidatedAuthority::<tokens::HttpsUrl>::parse_authority(host),
                "static fuzz host must be a valid HTTPS authority",
            )
        })
    })
}

fn assert_canonical_ed25519_invariant(candidate: &[u8; 32]) {
    let top = candidate[31] & 0x7F;
    let canonical_y =
        top < 0x7F || candidate[1..31].iter().any(|&byte| byte != 0xFF) || candidate[0] < 0xED;
    match tokens::CanonicalEd25519Key::try_from_bytes(candidate) {
        Ok(key) => {
            assert!(canonical_y);
            assert_eq!(key.as_bytes(), candidate);
            assert!(!key.verifying_key().is_weak());
            assert_eq!(
                tokens::CanonicalEd25519Key::try_from_verifying_key(*key.verifying_key()),
                Ok(key)
            );
        }
        Err(tokens::Ed25519KeyError::NonCanonicalEncoding) => {
            assert!(!canonical_y);
        }
        Err(tokens::Ed25519KeyError::InvalidCurvePoint | tokens::Ed25519KeyError::WeakKey) => {
            assert!(canonical_y);
        }
        Err(other) => {
            let known_variant = false;
            assert!(
                known_variant,
                "unexpected Ed25519KeyError variant: {other:?}"
            );
        }
    }
}

fn fuzz_canonical_ed25519_key(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    if let Ok(raw_key) = unstructured.arbitrary::<[u8; 32]>() {
        assert_canonical_ed25519_invariant(&raw_key);
    }

    // طفرات حدودية حتمية: y >= p غير قياسية ونقاط رتبة صغيرة/ضعيفة
    let mut key_bytes = [0xFFu8; 32];
    let expected_err = match data.first().copied().unwrap_or(0) % 5 {
        0 => {
            key_bytes[0] = 0xED;
            key_bytes[31] = 0x7F;
            tokens::Ed25519KeyError::NonCanonicalEncoding
        }
        1 => {
            key_bytes[0] = 0xED;
            tokens::Ed25519KeyError::NonCanonicalEncoding
        }
        2 => tokens::Ed25519KeyError::NonCanonicalEncoding,
        3 => {
            key_bytes = [0u8; 32];
            key_bytes[0] = 1;
            tokens::Ed25519KeyError::WeakKey
        }
        _ => {
            key_bytes = [0u8; 32];
            tokens::Ed25519KeyError::WeakKey
        }
    };
    assert_eq!(
        tokens::CanonicalEd25519Key::try_from_bytes(&key_bytes),
        Err(expected_err)
    );
}

/// دالة هدف Fuzzing لمحلّلات الرموز (`JWS HS256` و `PASETO v4.local` و `PKCE S256`
/// و `PAE` وبدائيات `token_primitives::jwt`) على مدخلات خام ومهيكَلة عبر `Unstructured` دون `panic!`.
pub fn fuzz_tokens(data: &[u8]) {
    let _ = fuzz_tokens_with_outcomes(data);
}

/// يُنفِّذ [`fuzz_tokens`] ويعيد مؤشرات تغطية المسارات الفرعية المقيَّدة بالطول.
#[must_use]
pub fn fuzz_tokens_with_coverage(data: &[u8]) -> TokenFuzzBranchCoverage {
    TOKEN_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_tokens_with_scratch(data, &mut scratch).1
    })
}

pub(crate) fn fuzz_tokens_with_outcomes(
    data: &[u8],
) -> Option<Result<tokens::JwtClaims, tokens::JwtError>> {
    TOKEN_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_tokens_with_scratch(data, &mut scratch).0
    })
}

#[allow(clippy::too_many_arguments)]
fn fuzz_raw_token_surface(
    data: &[u8],
    text: &str,
    raw_b64: &str,
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    at_jwt_policy: &tokens::JwtValidationPolicy<'_>,
    paseto_key: &tokens::PasetoLocalKey,
    allowlist_policy: &tokens::JwtHeaderPolicy<'_>,
    empty_allowlist_policy: &tokens::JwtHeaderPolicy<'_>,
) {
    if let Ok(claims) = tokens::verify_jwt_hs256(text, jws_key, policy) {
        assert_verified_jwt_claims(&claims, policy);
    }
    let _ = tokens::verify_jwt_hs256(text, jws_key, at_jwt_policy);
    let _ = tokens::open_paseto_v4_local(paseto_key, text, b"");
    let _ = tokens::open_paseto_v4_local(paseto_key, text, data);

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
    let assert_https_clean = |url: &str| {
        assert!(
            url.get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        );
        assert!(!url.chars().any(|ch| ch.is_control() || ch.is_whitespace()));
    };
    if tokens::is_allowed_https_url(text, allowed_hosts) {
        assert_https_clean(text);
    }

    const BARE_ALLOWED_HOSTS: &[&str] = &["auth.example.com", "[2001:db8::1]"];
    if tokens::is_allowed_https_url_with_ports(text, BARE_ALLOWED_HOSTS, &[443, 8443]) {
        assert_https_clean(text);
        for bad_ports in [&[0u16][..], &[]] {
            assert!(!tokens::is_allowed_https_url_with_ports(
                text,
                BARE_ALLOWED_HOSTS,
                bad_ports,
            ));
        }
    }

    fuzz_canonical_ed25519_key(data);

    if let Some(port) = tokens::parse_strict_port(text) {
        assert!(port > 0);
        assert_eq!(text.parse::<u16>().ok(), Some(port));
        assert!(!text.starts_with('0'));
    }
    if let Some(norm_typ) = tokens::normalize_jwt_typ(text) {
        assert!(!norm_typ.is_empty() && !norm_typ.contains('/'));
    }
    if tokens::validate_safe_kid(text).is_ok() {
        assert!(!text.is_empty());
        assert_ne!(text, ".");
        assert!(text.len() <= 128);
        assert!(!text.contains(".."));
    }

    let first_part = tokens::split_jwt_parts(text, tokens::SignatureRequirement::AllowEmpty)
        .ok()
        .map(|parts| parts.header_b64());
    for candidate in [Some(text), Some(raw_b64), first_part]
        .into_iter()
        .flatten()
    {
        if let Ok(hdr) = tokens::decode_jwt_header(candidate) {
            assert!(tokens::validate_jwt_header(&hdr, empty_allowlist_policy).is_err());
            if tokens::validate_jwt_header(&hdr, allowlist_policy).is_ok() {
                assert!(!hdr.alg.trim().eq_ignore_ascii_case("none"));
                assert!(!hdr.alg.is_empty());
                assert!(
                    !hdr.alg
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
                );
                assert!(hdr.crit.is_none());
            }
            if let Ok(safe) = tokens::SafeJwtHeader::try_from_header(hdr) {
                assert!(matches!(safe.alg(), "HS256" | "EdDSA"));
            }
        }
    }

    fuzz_claims_hooks_and_header_validate_surface(
        text,
        (data.len() >= 36).then_some(raw_b64),
        first_part,
        jws_key,
        policy,
    );
}

fn fuzz_tokens_with_scratch(
    data: &[u8],
    scratch: &mut TokenFuzzScratch,
) -> (
    Option<Result<tokens::JwtClaims, tokens::JwtError>>,
    TokenFuzzBranchCoverage,
) {
    let mut coverage = TokenFuzzBranchCoverage::default();
    let jws_key = tokens::Hs256Key::new([0x5Au8; 32]);
    let base_policy = assert_ok(
        tokens::JwtValidationPolicy::try_strict(
            "https://auth.example.internal",
            "billing-api",
            None,
            1_750_000_100,
            30,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        ),
        "fixed fuzz policy must be valid",
    );
    let policy = assert_ok(
        base_policy.try_with_pinned_kid(PINNED_KID),
        "fixed pinned kid must be valid",
    );
    let at_jwt_policy = assert_ok(
        policy.try_with_expected_typ(Some("at+jwt")),
        "fixed at+jwt policy must be valid",
    );
    let paseto_key = tokens::PasetoLocalKey::new([0x77u8; 32]);

    utf8_lossy_into(data, &mut scratch.text);
    let allowlist_policy =
        tokens::JwtHeaderPolicy::with_allowlist(&["HS256", "EdDSA"], Some("at+jwt"))
            .with_allowed_jku_hosts(allowed_hosts());
    let empty_allowlist_policy = tokens::JwtHeaderPolicy::with_allowlist(&[], None);
    let _ = encode_base64url_into_buf(data, &mut scratch.raw_b64);

    {
        let text = scratch.text.as_str();
        let raw_b64 = assert_ok(
            std::str::from_utf8(&scratch.raw_b64),
            "base64url-encoded scratch buffer is valid UTF-8",
        );
        fuzz_raw_token_surface(
            data,
            text,
            raw_b64,
            &jws_key,
            &policy,
            &at_jwt_policy,
            &paseto_key,
            &allowlist_policy,
            &empty_allowlist_policy,
        );
    }

    fuzz_encoding_and_safe_header(data, scratch, &mut coverage);
    if data.len() >= 36 {
        coverage.claims_hooks_ran = true;
        fuzz_jwt_claims_hooks_with_scratch(data, scratch);
    }
    fuzz_token_primitives_extended(
        data,
        &jws_key,
        &policy,
        &allowlist_policy,
        scratch,
        &mut coverage,
    );
    let structured_jws_outcome = fuzz_structured_jws(data, &jws_key, &policy, scratch);
    fuzz_structured_paseto(data, &paseto_key, scratch);
    crate::tokens_paseto_into::fuzz_paseto_into_stack_path(data, &paseto_key);
    fuzz_pae_and_revocation(data);
    fuzz_jws_signing_roundtrip(data, &policy, scratch, &mut coverage);
    (structured_jws_outcome, coverage)
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
