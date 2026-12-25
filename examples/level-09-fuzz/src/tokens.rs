//! أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`، `PKCE S256`، و`PAE`).

use crate::{take_bounded_bytes, take_bounded_string};
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;
use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::OnceLock;

static ALLOWED_HOSTS: OnceLock<
    [token_primitives::ValidatedAuthority<'static, token_primitives::HttpsUrl>; 4],
> = OnceLock::new();

fn allowed_hosts()
-> &'static [token_primitives::ValidatedAuthority<'static, token_primitives::HttpsUrl>; 4] {
    ALLOWED_HOSTS.get_or_init(|| {
        [
            token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
                "auth.example.com",
            )
            .unwrap(),
            token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
                "auth.example.com:8443",
            )
            .unwrap(),
            token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
                "[2001:db8::1]",
            )
            .unwrap(),
            token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
                "[2001:db8::1]:8443",
            )
            .unwrap(),
        ]
    })
}

struct TokenFuzzScratch {
    text: String,
    raw_b64: String,
    header_json: Vec<u8>,
    claims_bytes: Vec<u8>,
    header_b64: String,
    claims_b64: String,
    signing_input: String,
    sig_b64: String,
    signed_token: String,
    tampered_assertion: Vec<u8>,
    paseto_body: Vec<u8>,
    paseto_body_b64: String,
    paseto_footer: Vec<u8>,
    paseto_footer_b64: String,
    paseto_mutated_token: String,
}

impl TokenFuzzScratch {
    const fn new() -> Self {
        Self {
            text: String::new(),
            raw_b64: String::new(),
            header_json: Vec::new(),
            claims_bytes: Vec::new(),
            header_b64: String::new(),
            claims_b64: String::new(),
            signing_input: String::new(),
            sig_b64: String::new(),
            signed_token: String::new(),
            tampered_assertion: Vec::new(),
            paseto_body: Vec::new(),
            paseto_body_b64: String::new(),
            paseto_footer: Vec::new(),
            paseto_footer_b64: String::new(),
            paseto_mutated_token: String::new(),
        }
    }
}

thread_local! {
    static TOKEN_FUZZ_SCRATCH: RefCell<TokenFuzzScratch> =
        const { RefCell::new(TokenFuzzScratch::new()) };
}

fn utf8_lossy_into(data: &[u8], out: &mut String) {
    out.clear();
    out.reserve(data.len());
    for chunk in data.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push('\u{FFFD}');
        }
    }
}

fn base64url_encode_into(input: &[u8], out: &mut String) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    out.clear();
    let encoded_len = (input.len() / 3) * 4
        + match input.len() % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    out.reserve(encoded_len);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(ALPHABET[(n & 0x3F) as usize] as char);
    }
    match rem {
        [b0] => {
            let n = u32::from(*b0) << 16;
            out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
}

fn write_jws_header_json(
    out: &mut Vec<u8>,
    alg: &str,
    kid: Option<&str>,
    typ: Option<&str>,
    jku: Option<&str>,
    x5u: Option<&str>,
    crit: Option<&str>,
) -> serde_json::Result<()> {
    out.clear();
    out.extend_from_slice(br#"{"alg":"#);
    serde_json::to_writer(&mut *out, alg)?;
    if let Some(v) = kid {
        out.extend_from_slice(br#","kid":"#);
        serde_json::to_writer(&mut *out, v)?;
    }
    if let Some(v) = typ {
        out.extend_from_slice(br#","typ":"#);
        serde_json::to_writer(&mut *out, v)?;
    }
    if let Some(v) = jku {
        out.extend_from_slice(br#","jku":"#);
        serde_json::to_writer(&mut *out, v)?;
    }
    if let Some(v) = x5u {
        out.extend_from_slice(br#","x5u":"#);
        serde_json::to_writer(&mut *out, v)?;
    }
    if let Some(item) = crit {
        out.extend_from_slice(br#","crit":["#);
        serde_json::to_writer(&mut *out, item)?;
        out.push(b']');
    }
    out.push(b'}');
    Ok(())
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
    let selector = data.first().copied().unwrap_or(0) % 5;
    match selector {
        0 => {
            let mut prime = [0xFFu8; 32];
            prime[0] = 0xED;
            prime[31] = 0x7F;
            assert_eq!(
                token_primitives::CanonicalEd25519Key::try_from_bytes(&prime),
                Err(token_primitives::Ed25519KeyError::NonCanonicalEncoding)
            );
        }
        1 => {
            let mut prime_signed = [0xFFu8; 32];
            prime_signed[0] = 0xED;
            assert_eq!(
                token_primitives::CanonicalEd25519Key::try_from_bytes(&prime_signed),
                Err(token_primitives::Ed25519KeyError::NonCanonicalEncoding)
            );
        }
        2 => {
            assert_eq!(
                token_primitives::CanonicalEd25519Key::try_from_bytes(&[0xFFu8; 32]),
                Err(token_primitives::Ed25519KeyError::NonCanonicalEncoding)
            );
        }
        3 => {
            let mut identity = [0u8; 32];
            identity[0] = 1;
            assert_eq!(
                token_primitives::CanonicalEd25519Key::try_from_bytes(&identity),
                Err(token_primitives::Ed25519KeyError::WeakKey)
            );
        }
        _ => {
            assert_eq!(
                token_primitives::CanonicalEd25519Key::try_from_bytes(&[0u8; 32]),
                Err(token_primitives::Ed25519KeyError::WeakKey)
            );
        }
    }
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
    const PINNED_KID: &str = "hs256-key-2026-q1";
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
        assert_eq!(claims.iss, policy.expected_iss);
        assert!(claims.aud.contains(policy.expected_aud));
        if let Some(iat) = claims.iat {
            assert!(iat < claims.exp);
            assert!(iat <= policy.now_unix.saturating_add(policy.iat_leeway_secs));
            if let Some(max_age) = policy.max_token_age_secs {
                assert!(claims.exp.saturating_sub(iat) <= max_age);
                assert!(policy.now_unix.saturating_sub(iat) <= max_age);
            }
        }
        assert!(policy.now_unix < claims.exp.saturating_add(policy.exp_nbf_leeway_secs));
        if let Some(nbf) = claims.nbf {
            assert!(nbf < claims.exp);
            assert!(policy.now_unix.saturating_add(policy.exp_nbf_leeway_secs) >= nbf);
        }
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
    if token_primitives::is_allowed_https_url(text, allowed_hosts) {
        assert!(
            text.get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        );
        assert!(!text.chars().any(|c| c.is_control() || c.is_whitespace()));
    }

    const BARE_ALLOWED_HOSTS: &[&str] = &["auth.example.com", "[2001:db8::1]"];
    const ALLOWED_PORTS: &[u16] = &[443, 8443];
    if token_primitives::is_allowed_https_url_with_ports(text, BARE_ALLOWED_HOSTS, ALLOWED_PORTS) {
        assert!(
            text.get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        );
        assert!(!text.chars().any(|c| c.is_control() || c.is_whitespace()));
        assert!(!token_primitives::is_allowed_https_url_with_ports(
            text,
            BARE_ALLOWED_HOSTS,
            &[0],
        ));
        assert!(!token_primitives::is_allowed_https_url_with_ports(
            text,
            BARE_ALLOWED_HOSTS,
            &[],
        ));
    }

    fuzz_canonical_ed25519_key(data);

    if let Some(port) = token_primitives::parse_strict_port(text) {
        assert!(port > 0);
        assert_eq!(text.parse::<u16>().ok(), Some(port));
        assert!(!text.starts_with('0'));
    }

    if let Some(norm_typ) = token_primitives::jwt::normalize_jwt_typ(text) {
        assert!(!norm_typ.is_empty());
        assert!(!norm_typ.contains('/'));
    }

    if token_primitives::validate_safe_kid(text).is_ok() {
        assert!(!text.is_empty() && text != "." && text.len() <= 128);
        assert!(!text.contains(".."));
    }

    let allowlist_policy = token_primitives::JwtHeaderPolicy {
        algorithm_policy: token_primitives::AlgorithmPolicy::AllowList(&["HS256", "EdDSA"]),
        expected_typ: Some("at+jwt"),
        allowed_jku_hosts: allowed_hosts,
        kid_validation: token_primitives::KidValidationMode::EnforceSafeChars,
    };
    let empty_allowlist_policy = token_primitives::JwtHeaderPolicy::with_allowlist(&[], None);

    base64url_encode_into(data, &mut scratch.raw_b64);
    let first_part =
        token_primitives::split_jwt_parts(text, token_primitives::SignatureRequirement::AllowEmpty)
            .ok()
            .map(|parts| parts.header_b64);
    for candidate in [Some(text), Some(scratch.raw_b64.as_str()), first_part]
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
        }
    }

    // 1) مسار JWS HS256 الواعي بالبنية عبر Unstructured: يوقّع بمفتاح الاختبار لتجاوز جدار MAC
    // والوصول مباشرةً إلى تحليل JwtClaims و deserialize_non_null_u64 وفحوصات jku/x5u و kid
    // والسياسة الزمنية (بما في ذلك iat: None و max_token_age_secs: None و with_separate_leeways).
    let mut structured_jws_outcome = None;
    let mut u_jws = Unstructured::new(data);
    if let (
        Ok(alg_sel),
        Ok(kid_sel),
        Ok(typ_sel),
        Ok(jku_sel),
        Ok(x5u_sel),
        Ok(crit_sel),
        Ok(expected_typ_sel),
        Ok(pin_kid),
        Ok(allow_jku_hosts),
        Ok(now_unix),
        Ok(leeway_in_bounds),
        Ok(raw_leeway),
        Ok(use_separate_leeways),
        Ok(iat_leeway_in_bounds),
        Ok(raw_iat_leeway),
        Ok(has_max_age),
        Ok(max_age_in_bounds),
        Ok(raw_max_age),
        Ok(use_structured_claims),
    ) = (
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
    ) {
        let alg: Cow<'static, str> = match alg_sel % 4 {
            0 | 1 => Cow::Borrowed("HS256"),
            2 => Cow::Borrowed("none"),
            _ => Cow::Owned(take_bounded_string(&mut u_jws, 16).unwrap_or_default()),
        };
        let kid: Option<Cow<'static, str>> = match kid_sel % 5 {
            0 => None,
            1 | 2 => Some(Cow::Borrowed(PINNED_KID)),
            3 => Some(Cow::Borrowed("../../etc/passwd")),
            _ => Some(Cow::Owned(
                take_bounded_string(&mut u_jws, 32).unwrap_or_default(),
            )),
        };
        let typ: Option<Cow<'static, str>> = match typ_sel % 4 {
            0 => None,
            1 => Some(Cow::Borrowed("at+jwt")),
            2 => Some(Cow::Borrowed("JWT")),
            _ => Some(Cow::Owned(
                take_bounded_string(&mut u_jws, 24).unwrap_or_default(),
            )),
        };
        let jku: Option<Cow<'static, str>> = match jku_sel % 8 {
            0..=2 => None,
            3 => Some(Cow::Borrowed("https://auth.example.com/jwks.json")),
            4 => Some(Cow::Borrowed("https://[2001:db8::1]:8443/jwks.json")),
            5 => Some(Cow::Borrowed("https://169.254.169.254/latest/meta-data/")),
            6 => Some(Cow::Borrowed("http://auth.example.com/jwks.json")),
            _ => Some(Cow::Owned(
                take_bounded_string(&mut u_jws, 64).unwrap_or_default(),
            )),
        };
        let x5u: Option<Cow<'static, str>> = match x5u_sel % 7 {
            0..=2 => None,
            3 => Some(Cow::Borrowed("https://auth.example.com:8443/cert.pem")),
            4 => Some(Cow::Borrowed("https://[2001:db8::1]/cert.pem")),
            5 => Some(Cow::Borrowed("https://evil.example/cert.pem")),
            _ => Some(Cow::Owned(
                take_bounded_string(&mut u_jws, 64).unwrap_or_default(),
            )),
        };
        let crit: Option<String> = match crit_sel % 4 {
            0..=2 => None,
            _ => Some(take_bounded_string(&mut u_jws, 16).unwrap_or_default()),
        };
        let expected_typ = match expected_typ_sel % 3 {
            0 => None,
            1 => Some("at+jwt"),
            _ => Some("JWT"),
        };
        let leeway_secs = if leeway_in_bounds {
            raw_leeway % (tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1)
        } else {
            raw_leeway
        };
        let iat_leeway_secs = if iat_leeway_in_bounds {
            raw_iat_leeway % (tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1)
        } else {
            raw_iat_leeway
        };
        let max_token_age_secs = if has_max_age {
            Some(if max_age_in_bounds {
                raw_max_age % (tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1)
            } else {
                raw_max_age
            })
        } else {
            None
        };
        let mut fuzzed_policy = tokens::JwtValidationPolicy::strict(
            policy.expected_iss,
            policy.expected_aud,
            expected_typ,
            now_unix,
            leeway_secs,
            max_token_age_secs,
        );
        if pin_kid {
            fuzzed_policy = fuzzed_policy.with_pinned_kid(PINNED_KID);
        }
        if allow_jku_hosts {
            fuzzed_policy = fuzzed_policy.with_allowed_jku_hosts(allowed_hosts);
        }
        if use_separate_leeways {
            fuzzed_policy = fuzzed_policy.with_separate_leeways(leeway_secs, iat_leeway_secs);
        }

        scratch.claims_bytes.clear();
        if use_structured_claims {
            let iss = if u_jws.arbitrary::<bool>().unwrap_or(true) {
                fuzzed_policy.expected_iss.to_string()
            } else {
                take_bounded_string(&mut u_jws, 32).unwrap_or_default()
            };
            let aud = match u_jws.arbitrary::<u8>().unwrap_or(0) % 4 {
                0 => tokens::JwtAudience::Single(fuzzed_policy.expected_aud.to_string()),
                1 => tokens::JwtAudience::Multiple(vec![
                    take_bounded_string(&mut u_jws, 16).unwrap_or_default(),
                    fuzzed_policy.expected_aud.to_string(),
                ]),
                2 => tokens::JwtAudience::Multiple(Vec::new()),
                _ => tokens::JwtAudience::Single(
                    take_bounded_string(&mut u_jws, 32).unwrap_or_default(),
                ),
            };
            let sub = take_bounded_string(&mut u_jws, 32).unwrap_or_default();
            let iat = if u_jws.arbitrary::<bool>().unwrap_or(true) {
                Some(u_jws.arbitrary::<u64>().unwrap_or(0))
            } else {
                None
            };
            let exp = u_jws.arbitrary::<u64>().unwrap_or(0);
            let nbf = if u_jws.arbitrary::<bool>().unwrap_or(false) {
                Some(u_jws.arbitrary::<u64>().unwrap_or(0))
            } else {
                None
            };
            let jti = if u_jws.arbitrary::<bool>().unwrap_or(false) {
                Some(take_bounded_string(&mut u_jws, 32).unwrap_or_default())
            } else {
                None
            };
            let claims = tokens::JwtClaims {
                sub,
                iss,
                aud,
                iat,
                exp,
                nbf,
                jti,
            };
            let _ = serde_json::to_writer(&mut scratch.claims_bytes, &claims);
        } else {
            let raw_claims = take_bounded_bytes(&mut u_jws, 512).unwrap_or(&[]);
            scratch.claims_bytes.extend_from_slice(raw_claims);
        }

        if write_jws_header_json(
            &mut scratch.header_json,
            alg.as_ref(),
            kid.as_deref(),
            typ.as_deref(),
            jku.as_deref(),
            x5u.as_deref(),
            crit.as_deref(),
        )
        .is_ok()
        {
            base64url_encode_into(&scratch.header_json, &mut scratch.header_b64);
            base64url_encode_into(&scratch.claims_bytes, &mut scratch.claims_b64);
            scratch.signing_input.clear();
            scratch.signing_input.push_str(&scratch.header_b64);
            scratch.signing_input.push('.');
            scratch.signing_input.push_str(&scratch.claims_b64);
            let mac = tokens::compute_hs256_mac(&jws_key, scratch.signing_input.as_bytes());
            base64url_encode_into(mac.as_slice(), &mut scratch.sig_b64);
            scratch.signed_token.clear();
            scratch.signed_token.push_str(&scratch.signing_input);
            scratch.signed_token.push('.');
            scratch.signed_token.push_str(&scratch.sig_b64);

            let outcome = tokens::verify_jws_hs256_with_typ(
                &scratch.signed_token,
                &jws_key,
                &fuzzed_policy,
                expected_typ,
            );
            if let Ok(claims) = &outcome {
                assert!(fuzzed_policy.exp_nbf_leeway_secs <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
                assert!(fuzzed_policy.iat_leeway_secs <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
                if let Some(pinned) = fuzzed_policy.pinned_kid {
                    assert_eq!(kid.as_deref(), Some(pinned));
                }
                if let Some(url) = jku.as_deref() {
                    assert!(token_primitives::is_allowed_https_url(
                        url,
                        fuzzed_policy.allowed_jku_hosts
                    ));
                }
                if let Some(url) = x5u.as_deref() {
                    assert!(token_primitives::is_allowed_https_url(
                        url,
                        fuzzed_policy.allowed_jku_hosts
                    ));
                }
                assert_eq!(claims.iss, fuzzed_policy.expected_iss);
                assert!(claims.aud.contains(fuzzed_policy.expected_aud));
                if let Some(iat) = claims.iat {
                    assert!(iat < claims.exp);
                    assert!(
                        iat <= fuzzed_policy
                            .now_unix
                            .saturating_add(fuzzed_policy.iat_leeway_secs)
                    );
                    if let Some(max_age) = fuzzed_policy.max_token_age_secs {
                        assert!(claims.exp.saturating_sub(iat) <= max_age);
                        assert!(fuzzed_policy.now_unix.saturating_sub(iat) <= max_age);
                    }
                } else if let Some(max_age) = fuzzed_policy.max_token_age_secs {
                    assert!(claims.exp.saturating_sub(fuzzed_policy.now_unix) <= max_age);
                }
                assert!(
                    fuzzed_policy.now_unix
                        < claims.exp.saturating_add(fuzzed_policy.exp_nbf_leeway_secs)
                );
                if let Some(nbf) = claims.nbf {
                    assert!(nbf < claims.exp);
                    assert!(
                        fuzzed_policy
                            .now_unix
                            .saturating_add(fuzzed_policy.exp_nbf_leeway_secs)
                            >= nbf
                    );
                }
            }
            structured_jws_outcome = Some(outcome);
        }
    }

    // 2) مسار PASETO v4.local الواعي بالبنية عبر Unstructured: يختم ويفتح ثم يتحقق من رفض العبث.
    let mut u_paseto = Unstructured::new(data);
    if let Ok(nonce) = u_paseto.arbitrary::<[u8; tokens::PASETO_V4_LOCAL_NONCE_LEN]>()
        && let (Ok(plaintext), Ok(footer), Ok(implicit_assertion)) = (
            take_bounded_bytes(&mut u_paseto, 256),
            take_bounded_bytes(&mut u_paseto, 128),
            take_bounded_bytes(&mut u_paseto, 128),
        )
        && let Ok(sealed) = tokens::seal_paseto_v4_local(
            &paseto_key,
            tokens::PasetoLocalOutboundNonce::from_bytes(nonce),
            plaintext,
            footer,
            implicit_assertion,
        )
    {
        let (opened_pt, opened_footer) =
            tokens::open_paseto_v4_local(&paseto_key, sealed.as_str(), implicit_assertion)
                .expect("sealed PASETO v4.local token must open with matching assertion");
        assert_eq!(opened_pt.as_slice(), plaintext);
        assert_eq!(opened_footer.as_slice(), footer);

        scratch.tampered_assertion.clear();
        scratch
            .tampered_assertion
            .extend_from_slice(implicit_assertion);
        scratch.tampered_assertion.push(0xFF);
        assert_eq!(
            tokens::open_paseto_v4_local(&paseto_key, sealed.as_str(), &scratch.tampered_assertion)
                .unwrap_err(),
            tokens::PrimitiveError::PasetoDecryptionFailed
        );

        // العبث ببايتات الـ nonce والنص المشفّر ووسم المصادقة والتذييل داخل رمز PASETO v4.local
        // مع إعادة استخدام مخازن TokenFuzzScratch لتحقيق صفر تخصيص إضافي في الحالة المستقرة.
        const PASETO_V4_LOCAL_TAG_LEN: usize = 32;
        let payload_and_footer = sealed
            .as_str()
            .strip_prefix(tokens::PASETO_V4_LOCAL_HEADER)
            .expect("sealed PASETO v4.local token must start with v4.local.");
        let (body_b64, footer_b64) = match payload_and_footer.split_once('.') {
            Some((b, f)) => (b, Some(f)),
            None => (payload_and_footer, None),
        };
        let expected_body_len =
            tokens::PASETO_V4_LOCAL_NONCE_LEN + plaintext.len() + PASETO_V4_LOCAL_TAG_LEN;
        let decoded_len = token_primitives::base64url_decoded_len_validated(body_b64)
            .expect("sealed PASETO v4.local body must have valid base64url length");
        assert_eq!(decoded_len, expected_body_len);
        scratch.paseto_body.resize(decoded_len, 0);
        let decoded_body =
            token_primitives::base64url_decode_into(body_b64, &mut scratch.paseto_body)
                .expect("sealed PASETO v4.local body must decode as base64url");
        assert_eq!(decoded_body.len(), expected_body_len);

        let mut_sel = u_paseto.arbitrary::<u8>().unwrap_or(0) % 4;
        let mut_idx = usize::from(u_paseto.arbitrary::<u8>().unwrap_or(0));

        match mut_sel {
            // أ) طفرة في بايت الـ nonce (0..32)
            0 => {
                let nonce_pos = mut_idx % tokens::PASETO_V4_LOCAL_NONCE_LEN;
                scratch.paseto_body[nonce_pos] ^= 0x01;
                base64url_encode_into(&scratch.paseto_body, &mut scratch.paseto_body_b64);
                scratch.paseto_mutated_token.clear();
                scratch
                    .paseto_mutated_token
                    .push_str(tokens::PASETO_V4_LOCAL_HEADER);
                scratch
                    .paseto_mutated_token
                    .push_str(&scratch.paseto_body_b64);
                if let Some(fb64) = footer_b64 {
                    scratch.paseto_mutated_token.push('.');
                    scratch.paseto_mutated_token.push_str(fb64);
                }
                assert_eq!(
                    tokens::open_paseto_v4_local(
                        &paseto_key,
                        &scratch.paseto_mutated_token,
                        implicit_assertion,
                    )
                    .unwrap_err(),
                    tokens::PrimitiveError::PasetoDecryptionFailed
                );
                scratch.paseto_body[nonce_pos] ^= 0x01;
            }
            // ب) طفرة في بايت النص المشفّر (أو وسم المصادقة عند فراغ النص الواضح)
            1 => {
                let pos = if !plaintext.is_empty() {
                    tokens::PASETO_V4_LOCAL_NONCE_LEN + (mut_idx % plaintext.len())
                } else {
                    tokens::PASETO_V4_LOCAL_NONCE_LEN + (mut_idx % PASETO_V4_LOCAL_TAG_LEN)
                };
                scratch.paseto_body[pos] ^= 0x01;
                base64url_encode_into(&scratch.paseto_body, &mut scratch.paseto_body_b64);
                scratch.paseto_mutated_token.clear();
                scratch
                    .paseto_mutated_token
                    .push_str(tokens::PASETO_V4_LOCAL_HEADER);
                scratch
                    .paseto_mutated_token
                    .push_str(&scratch.paseto_body_b64);
                if let Some(fb64) = footer_b64 {
                    scratch.paseto_mutated_token.push('.');
                    scratch.paseto_mutated_token.push_str(fb64);
                }
                assert_eq!(
                    tokens::open_paseto_v4_local(
                        &paseto_key,
                        &scratch.paseto_mutated_token,
                        implicit_assertion,
                    )
                    .unwrap_err(),
                    tokens::PrimitiveError::PasetoDecryptionFailed
                );
                scratch.paseto_body[pos] ^= 0x01;
            }
            // ج) طفرة في بايت وسم المصادقة BLAKE2b-256 (آخر 32 بايت)
            2 => {
                let tag_pos = tokens::PASETO_V4_LOCAL_NONCE_LEN
                    + plaintext.len()
                    + (mut_idx % PASETO_V4_LOCAL_TAG_LEN);
                scratch.paseto_body[tag_pos] ^= 0x80;
                base64url_encode_into(&scratch.paseto_body, &mut scratch.paseto_body_b64);
                scratch.paseto_mutated_token.clear();
                scratch
                    .paseto_mutated_token
                    .push_str(tokens::PASETO_V4_LOCAL_HEADER);
                scratch
                    .paseto_mutated_token
                    .push_str(&scratch.paseto_body_b64);
                if let Some(fb64) = footer_b64 {
                    scratch.paseto_mutated_token.push('.');
                    scratch.paseto_mutated_token.push_str(fb64);
                }
                assert_eq!(
                    tokens::open_paseto_v4_local(
                        &paseto_key,
                        &scratch.paseto_mutated_token,
                        implicit_assertion,
                    )
                    .unwrap_err(),
                    tokens::PrimitiveError::PasetoDecryptionFailed
                );
                scratch.paseto_body[tag_pos] ^= 0x80;
            }
            // د) طفرة في بايتات التذييل (أو حقن تذييل غير فارغ عندما يكون الأصلي فارغًا)
            _ => {
                scratch.paseto_footer.clear();
                if !footer.is_empty() {
                    scratch.paseto_footer.extend_from_slice(footer);
                    let fpos = mut_idx % scratch.paseto_footer.len();
                    scratch.paseto_footer[fpos] ^= 0x01;
                } else {
                    scratch.paseto_footer.extend_from_slice(b"injected-footer");
                }
                base64url_encode_into(&scratch.paseto_footer, &mut scratch.paseto_footer_b64);
                scratch.paseto_mutated_token.clear();
                scratch
                    .paseto_mutated_token
                    .push_str(tokens::PASETO_V4_LOCAL_HEADER);
                scratch.paseto_mutated_token.push_str(body_b64);
                scratch.paseto_mutated_token.push('.');
                scratch
                    .paseto_mutated_token
                    .push_str(&scratch.paseto_footer_b64);
                assert_eq!(
                    tokens::open_paseto_v4_local(
                        &paseto_key,
                        &scratch.paseto_mutated_token,
                        implicit_assertion,
                    )
                    .unwrap_err(),
                    tokens::PrimitiveError::PasetoDecryptionFailed
                );
            }
        }
    }

    // 3) اختبار ترميز PAE القياسي والتحقق من صيغة الطول الدقيقة: 8 + sum(8 + piece.len()).
    let mut u_pae = Unstructured::new(data);
    if let Ok(piece_count) = u_pae.int_in_range(0..=8usize) {
        let mut pieces: [&[u8]; 8] = [&[]; 8];
        let mut actual_count = 0usize;
        for slot in pieces.iter_mut().take(piece_count) {
            let Ok(piece) = take_bounded_bytes(&mut u_pae, 128) else {
                break;
            };
            *slot = piece;
            actual_count += 1;
        }
        let pieces = &pieces[..actual_count];
        let encoded =
            tokens::pae_encode(pieces).expect("bounded PAE pieces cannot overflow encoded length");
        let expected_len: usize = 8 + pieces.iter().map(|p| 8 + p.len()).sum::<usize>();
        assert_eq!(encoded.len(), expected_len);
        assert_eq!(&encoded[..8], &(pieces.len() as u64).to_le_bytes());
    }

    // 4) اختبار حساب لحظة الاحتفاظ بإلغاء JWT وحدود هامش الساعة المشبع.
    let mut u_rev = Unstructured::new(data);
    if let (Ok(exp), Ok(raw_leeway), Ok(in_bounds)) = (
        u_rev.arbitrary::<u64>(),
        u_rev.arbitrary::<u64>(),
        u_rev.arbitrary::<bool>(),
    ) {
        let leeway_secs = if in_bounds {
            raw_leeway % (tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1)
        } else {
            raw_leeway
        };
        let res = token_primitives::jwt::revocation_retain_until_unix(exp, leeway_secs);
        if leeway_secs > tokens::DEFAULT_JWT_MAX_LEEWAY_SECS {
            assert_eq!(
                res,
                Err(tokens::JwtError::ExcessiveLeeway {
                    leeway_secs,
                    max_leeway_secs: tokens::DEFAULT_JWT_MAX_LEEWAY_SECS,
                })
            );
        } else {
            assert_eq!(res, Ok(exp.saturating_add(leeway_secs)));
        }
    }

    // 5) تمرين واجهات التوقيع sign_jws_hs256 و sign_jwt_hs256 و sign_jws_compact
    // مع دورة تحقق كاملة عبر verify_jws_hs256 / verify_jws_hs256_with_typ وفحص رفض kid و typ غير الصالحين.
    let mut u_sign = Unstructured::new(data);
    if u_sign.len() >= 40
        && let (
            Ok(sign_key_bytes),
            Ok(kid_sel),
            Ok(typ_sel),
            Ok(has_nbf),
            Ok(has_jti),
            Ok(iat_offset),
            Ok(raw_lifetime),
        ) = (
            u_sign.arbitrary::<[u8; 32]>(),
            u_sign.arbitrary::<u8>(),
            u_sign.arbitrary::<u8>(),
            u_sign.arbitrary::<bool>(),
            u_sign.arbitrary::<bool>(),
            u_sign.arbitrary::<u8>(),
            u_sign.arbitrary::<u16>(),
        )
    {
        let sign_key = tokens::Hs256Key::new(sign_key_bytes);
        let sub = take_bounded_string(&mut u_sign, 32).unwrap_or_default();
        let jti = if has_jti {
            Some(take_bounded_string(&mut u_sign, 24).unwrap_or_default())
        } else {
            None
        };
        let fuzzed_kid = take_bounded_string(&mut u_sign, 32).unwrap_or_default();
        let fuzzed_typ = take_bounded_string(&mut u_sign, 24).unwrap_or_default();

        let kid_str: &str = match kid_sel % 5 {
            0 => PINNED_KID,
            1 => "key-v2_01",
            2 => "../../etc/passwd",
            3 => "",
            _ => &fuzzed_kid,
        };
        let opt_kid: Option<&str> = match kid_sel % 6 {
            0 => None,
            _ => Some(kid_str),
        };
        let opt_typ: Option<&str> = match typ_sel % 6 {
            0 => None,
            1 => Some("JWT"),
            2 => Some("at+jwt"),
            3 => Some("application/at+jwt"),
            4 => Some("bad/typ/extra"),
            _ => Some(&fuzzed_typ),
        };

        let base_now = 1_750_000_100u64;
        let iat = base_now.saturating_sub(u64::from(iat_offset % 60));
        let exp = base_now.saturating_add(u64::from(raw_lifetime % 3_500) + 1);
        let nbf = has_nbf.then_some(base_now.saturating_sub(u64::from(iat_offset % 30)));
        let claims = tokens::JwtClaims {
            sub,
            iss: policy.expected_iss.to_string(),
            aud: tokens::JwtAudience::Single(policy.expected_aud.to_string()),
            iat: Some(iat),
            exp,
            nbf,
            jti,
        };

        // 5a) tokens::sign_jws_hs256 (يثبّت typ = "JWT" ويتطلب kid آمنًا)
        let kid_str_valid = token_primitives::validate_safe_kid(kid_str).is_ok();
        let sign_jws_res = tokens::sign_jws_hs256(&sign_key, kid_str, &claims);
        if kid_str_valid {
            let signed = sign_jws_res.expect("sign_jws_hs256 must succeed for valid kid");
            let jwt_policy = tokens::JwtValidationPolicy::strict(
                policy.expected_iss,
                policy.expected_aud,
                Some("JWT"),
                base_now,
                30,
                Some(tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
            )
            .with_pinned_kid(kid_str);
            let verified_default =
                tokens::verify_jws_hs256(signed.as_str(), &sign_key, &jwt_policy)
                    .expect("verify_jws_hs256 must accept sign_jws_hs256 token");
            assert_eq!(verified_default, claims);
            let verified_with_typ = tokens::verify_jws_hs256_with_typ(
                signed.as_str(),
                &sign_key,
                &jwt_policy,
                Some("JWT"),
            )
            .expect("verify_jws_hs256_with_typ must accept sign_jws_hs256 token");
            assert_eq!(verified_with_typ, claims);
        } else {
            assert_eq!(
                sign_jws_res.unwrap_err(),
                tokens::TokenError::Jwt(tokens::JwtError::UnsafeKid)
            );
        }

        // 5b) tokens::sign_jwt_hs256 + token_primitives::sign_jws_compact
        let opt_kid_valid = opt_kid.is_none_or(|k| token_primitives::validate_safe_kid(k).is_ok());
        let opt_typ_valid =
            opt_typ.is_none_or(|t| token_primitives::jwt::normalize_jwt_typ(t).is_some());
        let sign_jwt_res = tokens::sign_jwt_hs256(&sign_key, opt_kid, opt_typ, &claims);
        if !opt_kid_valid {
            assert_eq!(sign_jwt_res.unwrap_err(), tokens::JwtError::UnsafeKid);
        } else if !opt_typ_valid {
            assert!(matches!(
                sign_jwt_res.unwrap_err(),
                tokens::JwtError::InvalidTokenType { .. }
            ));
        } else {
            let signed_jwt =
                sign_jwt_res.expect("sign_jwt_hs256 must succeed for valid kid and typ");
            let mut roundtrip_policy = tokens::JwtValidationPolicy::strict(
                policy.expected_iss,
                policy.expected_aud,
                opt_typ,
                base_now,
                30,
                Some(tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
            );
            if let Some(k) = opt_kid {
                roundtrip_policy = roundtrip_policy.with_pinned_kid(k);
            }
            let verified_jwt =
                tokens::verify_jws_hs256(signed_jwt.as_str(), &sign_key, &roundtrip_policy)
                    .expect("verify_jws_hs256 must accept sign_jwt_hs256 token");
            assert_eq!(verified_jwt, claims);
            let verified_jwt_typ = tokens::verify_jws_hs256_with_typ(
                signed_jwt.as_str(),
                &sign_key,
                &roundtrip_policy,
                opt_typ,
            )
            .expect("verify_jws_hs256_with_typ must accept sign_jwt_hs256 token");
            assert_eq!(verified_jwt_typ, claims);

            let mut safe_header = tokens::SafeJwtHeader::hs256();
            if let Some(k) = opt_kid {
                safe_header = safe_header
                    .with_kid(k)
                    .expect("validated kid must be accepted by SafeJwtHeader::with_kid");
            }
            if let Some(t) = opt_typ {
                safe_header = safe_header
                    .with_typ(t)
                    .expect("validated typ must be accepted by SafeJwtHeader::with_typ");
            }
            let compact =
                token_primitives::sign_jws_compact::<32, _, _>(&safe_header, &claims, |input| {
                    let mut tag = [0u8; 32];
                    tag.copy_from_slice(tokens::compute_hs256_mac(&sign_key, input).as_slice());
                    tag
                })
                .expect("sign_jws_compact must succeed for SafeJwtHeader");
            assert_eq!(compact.as_str(), signed_jwt.as_str());
            let verified_compact =
                tokens::verify_jws_hs256(compact.as_str(), &sign_key, &roundtrip_policy)
                    .expect("verify_jws_hs256 must accept sign_jws_compact token");
            assert_eq!(verified_compact, claims);
        }
    }

    structured_jws_outcome
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
