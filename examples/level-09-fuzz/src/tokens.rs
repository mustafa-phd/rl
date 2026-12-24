//! أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`، `PKCE S256`، و`PAE`).

use crate::{take_bounded_bytes, take_bounded_string};
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;
use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::OnceLock;

static ALLOWED_HOSTS: OnceLock<[String; 4]> = OnceLock::new();

fn allowed_hosts() -> &'static [String; 4] {
    ALLOWED_HOSTS.get_or_init(|| {
        [
            "auth.example.com".to_string(),
            "auth.example.com:8443".to_string(),
            "[2001:db8::1]".to_string(),
            "[2001:db8::1]:8443".to_string(),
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

    // بدائيات token_primitives::jwt المشتركة (الروابط، المنافذ، typ، kid، وترويسات JWT)
    let allowed_hosts = allowed_hosts();
    if token_primitives::is_allowed_https_url(text, allowed_hosts) {
        assert!(text.starts_with("https://"));
        assert!(!text.chars().any(|c| c.is_control() || c.is_whitespace()));
    }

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

    structured_jws_outcome
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
