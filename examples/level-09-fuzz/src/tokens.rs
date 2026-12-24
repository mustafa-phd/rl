//! أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`، `PKCE S256`، و`PAE`).

use crate::{take_bounded_bytes, take_bounded_string};
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;

/// دالة هدف Fuzzing لمحلّلات الرموز (`JWS HS256` و `PASETO v4.local` و `PKCE S256`
/// و `PAE` وبدائيات `token_primitives::jwt`) على مدخلات خام ومهيكَلة عبر `Unstructured` دون `panic!`.
pub fn fuzz_tokens(data: &[u8]) {
    let _ = fuzz_tokens_with_outcomes(data);
}

pub(crate) fn fuzz_tokens_with_outcomes(
    data: &[u8],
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

    let text = String::from_utf8_lossy(data);

    if let Ok(claims) = tokens::verify_jws_hs256_with_typ(&text, &jws_key, &policy, None) {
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
    let _ = tokens::verify_jws_hs256_with_typ(&text, &jws_key, &policy, Some("at+jwt"));

    let _ = tokens::open_paseto_v4_local(&paseto_key, &text, b"");
    let _ = tokens::open_paseto_v4_local(&paseto_key, &text, data);

    if let Ok(matched) = tokens::verify_pkce_s256(&text, &text) {
        assert!(
            (tokens::PKCE_MIN_VERIFIER_LEN..=tokens::PKCE_MAX_VERIFIER_LEN).contains(&text.len())
        );
        if matched {
            assert_eq!(
                tokens::derive_pkce_s256_challenge(&text).ok().as_deref(),
                Some(text.as_ref())
            );
        }
    }
    if let Some((verifier, challenge)) = text.split_once(':') {
        let _ = tokens::verify_pkce_s256(verifier, challenge);
    }

    // بدائيات token_primitives::jwt المشتركة (الروابط، المنافذ، typ، kid، وترويسات JWT)
    let allowed_hosts = [
        "auth.example.com".to_string(),
        "auth.example.com:8443".to_string(),
        "[2001:db8::1]".to_string(),
        "[2001:db8::1]:8443".to_string(),
    ];
    if token_primitives::is_allowed_https_url(&text, &allowed_hosts) {
        assert!(text.starts_with("https://"));
        assert!(!text.chars().any(|c| c.is_control() || c.is_whitespace()));
    }

    if let Some(port) = token_primitives::parse_strict_port(&text) {
        assert!(port > 0);
        assert_eq!(text.as_ref(), port.to_string());
    }

    if let Some(norm_typ) = token_primitives::jwt::normalize_jwt_typ(&text) {
        assert!(!norm_typ.is_empty());
        assert!(!norm_typ.contains('/'));
    }

    if token_primitives::validate_safe_kid(&text).is_ok() {
        assert!(!text.is_empty() && text.as_ref() != "." && text.len() <= 128);
        assert!(!text.contains(".."));
    }

    let allowlist_policy = token_primitives::JwtHeaderPolicy {
        algorithm_policy: token_primitives::AlgorithmPolicy::AllowList(&["HS256", "EdDSA"]),
        expected_typ: Some("at+jwt"),
        allowed_jku_hosts: &allowed_hosts,
        validate_kid_chars: true,
    };
    let empty_allowlist_policy = token_primitives::JwtHeaderPolicy::with_allowlist(&[], None);

    let raw_b64 = tokens::base64url_encode(data);
    let first_part = token_primitives::split_jwt_parts(&text, false)
        .ok()
        .map(|parts| parts.header_b64);
    for candidate in [Some(text.as_ref()), Some(raw_b64.as_str()), first_part]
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
        let alg = match alg_sel % 4 {
            0 | 1 => "HS256".to_string(),
            2 => "none".to_string(),
            _ => take_bounded_string(&mut u_jws, 16).unwrap_or_default(),
        };
        let kid = match kid_sel % 5 {
            0 => None,
            1 | 2 => Some(PINNED_KID.to_string()),
            3 => Some("../../etc/passwd".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 32).unwrap_or_default()),
        };
        let typ = match typ_sel % 4 {
            0 => None,
            1 => Some("at+jwt".to_string()),
            2 => Some("JWT".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 24).unwrap_or_default()),
        };
        let jku = match jku_sel % 8 {
            0..=2 => None,
            3 => Some("https://auth.example.com/jwks.json".to_string()),
            4 => Some("https://[2001:db8::1]:8443/jwks.json".to_string()),
            5 => Some("https://169.254.169.254/latest/meta-data/".to_string()),
            6 => Some("http://auth.example.com/jwks.json".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 64).unwrap_or_default()),
        };
        let x5u = match x5u_sel % 7 {
            0..=2 => None,
            3 => Some("https://auth.example.com:8443/cert.pem".to_string()),
            4 => Some("https://[2001:db8::1]/cert.pem".to_string()),
            5 => Some("https://evil.example/cert.pem".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 64).unwrap_or_default()),
        };
        let crit = match crit_sel % 4 {
            0..=2 => None,
            _ => Some(vec![
                take_bounded_string(&mut u_jws, 16).unwrap_or_default(),
            ]),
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
            fuzzed_policy = fuzzed_policy.with_allowed_jku_hosts(&allowed_hosts);
        }
        if use_separate_leeways {
            fuzzed_policy = fuzzed_policy.with_separate_leeways(leeway_secs, iat_leeway_secs);
        }

        let header = tokens::JwtHeader {
            alg,
            kid,
            typ,
            jku,
            x5u,
            crit,
        };
        let claims_bytes: Vec<u8> = if use_structured_claims {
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
            serde_json::to_vec(&claims).unwrap_or_default()
        } else {
            take_bounded_bytes(&mut u_jws, 512).unwrap_or(&[]).to_vec()
        };

        if let Ok(header_json) = serde_json::to_vec(&header) {
            let header_b64 = tokens::base64url_encode(&header_json);
            let claims_b64 = tokens::base64url_encode(&claims_bytes);
            let signing_input = format!("{header_b64}.{claims_b64}");
            let mac = tokens::compute_hs256_mac(&jws_key, signing_input.as_bytes());
            let sig_b64 = tokens::base64url_encode(mac.as_slice());
            let signed_token = format!("{signing_input}.{sig_b64}");

            let outcome = tokens::verify_jws_hs256_with_typ(
                &signed_token,
                &jws_key,
                &fuzzed_policy,
                expected_typ,
            );
            if let Ok(claims) = &outcome {
                assert!(fuzzed_policy.exp_nbf_leeway_secs <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
                assert!(fuzzed_policy.iat_leeway_secs <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
                if let Some(pinned) = fuzzed_policy.pinned_kid {
                    assert_eq!(header.kid.as_deref(), Some(pinned));
                }
                if let Some(ref url) = header.jku {
                    assert!(token_primitives::is_allowed_https_url(
                        url,
                        fuzzed_policy.allowed_jku_hosts
                    ));
                }
                if let Some(ref url) = header.x5u {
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

        let mut tampered_assertion = implicit_assertion.to_vec();
        tampered_assertion.push(0xFF);
        assert_eq!(
            tokens::open_paseto_v4_local(&paseto_key, sealed.as_str(), &tampered_assertion)
                .unwrap_err(),
            tokens::PrimitiveError::PasetoDecryptionFailed
        );
    }

    // 3) اختبار ترميز PAE القياسي والتحقق من صيغة الطول الدقيقة: 8 + sum(8 + piece.len()).
    let mut u_pae = Unstructured::new(data);
    if let Ok(piece_count) = u_pae.int_in_range(0..=8usize) {
        let mut pieces = Vec::with_capacity(piece_count);
        for _ in 0..piece_count {
            let Ok(piece) = take_bounded_bytes(&mut u_pae, 128) else {
                break;
            };
            pieces.push(piece);
        }
        let encoded =
            tokens::pae_encode(&pieces).expect("bounded PAE pieces cannot overflow encoded length");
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
pub(crate) mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_structured_jws_fuzz_input(
        alg_sel: u8,
        kid_sel: u8,
        typ_sel: u8,
        jku_sel: u8,
        x5u_sel: u8,
        crit_sel: u8,
        expected_typ_sel: u8,
        pin_kid: bool,
        allow_jku_hosts: bool,
        now_unix: u64,
        leeway_in_bounds: bool,
        raw_leeway: u64,
        use_separate_leeways: bool,
        iat_leeway_in_bounds: bool,
        raw_iat_leeway: u64,
        has_max_age: bool,
        max_age_in_bounds: bool,
        raw_max_age: u64,
        use_structured_claims: bool,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[
            alg_sel,
            kid_sel,
            typ_sel,
            jku_sel,
            x5u_sel,
            crit_sel,
            expected_typ_sel,
            u8::from(pin_kid),
            u8::from(allow_jku_hosts),
        ]);
        buf.extend_from_slice(&now_unix.to_le_bytes());
        buf.push(u8::from(leeway_in_bounds));
        buf.extend_from_slice(&raw_leeway.to_le_bytes());
        buf.push(u8::from(use_separate_leeways));
        buf.push(u8::from(iat_leeway_in_bounds));
        buf.extend_from_slice(&raw_iat_leeway.to_le_bytes());
        buf.push(u8::from(has_max_age));
        buf.push(u8::from(max_age_in_bounds));
        buf.extend_from_slice(&raw_max_age.to_le_bytes());
        buf.push(u8::from(use_structured_claims));
        buf
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn append_structured_claims(
        buf: &mut Vec<u8>,
        match_iss: bool,
        aud_mode: u8,
        extra_aud: Option<&[u8]>,
        sub: &[u8],
        iat: Option<u64>,
        exp: u64,
        nbf: Option<u64>,
    ) {
        buf.push(u8::from(match_iss));
        buf.push(aud_mode);
        if let Some(extra) = extra_aud {
            buf.push(extra.len() as u8);
            buf.extend_from_slice(extra);
        }
        buf.push(sub.len() as u8);
        buf.extend_from_slice(sub);
        if let Some(iat_val) = iat {
            buf.push(1);
            buf.extend_from_slice(&iat_val.to_le_bytes());
        } else {
            buf.push(0);
        }
        buf.extend_from_slice(&exp.to_le_bytes());
        if let Some(nbf_val) = nbf {
            buf.push(1);
            buf.extend_from_slice(&nbf_val.to_le_bytes());
        } else {
            buf.push(0);
        }
    }

    #[test]
    fn fuzz_tokens_structured_branches_cover_jws_paseto_pae_and_revocation() {
        // مدخلات حتمية تضمن تغطية مسار JWS المهيكَل (ترويسة صالحة ومشوَّهة، مطالبات خام JSON
        // تشمل nbf: null، ومطالبات مهيكَلة صالحة مع nbf و exp، و jku/x5u، و iat: None،
        // و kid غير مثبّت/غائب، و max_token_age_secs: None، و with_separate_leeways)،
        // ومسار PASETO مع وبدون footer، ومسار pae_encode، ومسار revocation_retain_until_unix.
        let nbf_null_json = br#"{"sub":"u","iss":"https://auth.example.internal","aud":"billing-api","iat":1,"exp":9999999,"nbf":null}"#;
        let mut raw_jws_case = build_structured_jws_fuzz_input(
            0, // HS256
            1, // pinned kid
            1, // at+jwt
            0, // jku = None
            0, // x5u = None
            0, // crit = None
            1, // expected = at+jwt
            true,
            false,
            0,
            true,
            10,
            false,
            true,
            10,
            true,
            true,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            false,
        );
        raw_jws_case.push(nbf_null_json.len() as u8);
        raw_jws_case.extend_from_slice(nbf_null_json);
        assert_eq!(
            fuzz_tokens_with_outcomes(&raw_jws_case),
            Some(Err(tokens::TokenError::Jwt(tokens::JwtError::InvalidJson)))
        );

        // عينة مهيكَلة صالحة مع nbf: Some(...) و exp صالح
        let mut valid_structured_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut valid_structured_case,
            true,
            0,
            None,
            b"u-42",
            Some(1_750_000_000),
            1_750_000_600,
            Some(1_750_000_050),
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&valid_structured_case),
            Some(Ok(tokens::JwtClaims {
                sub: "u-42".to_string(),
                iss: "https://auth.example.internal".to_string(),
                aud: tokens::JwtAudience::Single("billing-api".to_string()),
                iat: Some(1_750_000_000),
                exp: 1_750_000_600,
                nbf: Some(1_750_000_050),
                jti: None,
            }))
        );

        // عينة مهيكَلة بـ aud = 1 لتغطية JwtAudience::Multiple
        let mut valid_multi_aud_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut valid_multi_aud_case,
            true,
            1,
            Some(b"other"),
            b"u-42",
            Some(1_750_000_000),
            1_750_000_600,
            Some(1_750_000_050),
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&valid_multi_aud_case),
            Some(Ok(tokens::JwtClaims {
                sub: "u-42".to_string(),
                iss: "https://auth.example.internal".to_string(),
                aud: tokens::JwtAudience::Multiple(vec![
                    "other".to_string(),
                    "billing-api".to_string(),
                ]),
                iat: Some(1_750_000_000),
                exp: 1_750_000_600,
                nbf: Some(1_750_000_050),
                jti: None,
            }))
        );

        // عينة مهيكَلة تتجاوز max_token_age_secs (مع raw_max_age = 0)
        let mut over_age_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            0,
            true,
        );
        append_structured_claims(
            &mut over_age_case,
            true,
            0,
            None,
            b"u-42",
            Some(1_750_000_000),
            1_750_000_600,
            Some(1_750_000_050),
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&over_age_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::TokenLifetimeExceeded {
                    lifetime_secs: 600,
                    max_token_age_secs: 0,
                }
            )))
        ));

        // 1) jku و x5u مع with_allowed_jku_hosts (روابط IPv6 + منفذ مثبّت مسموحة) ورفض SSRF
        let mut allowed_jku_x5u_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            4, // jku = https://[2001:db8::1]:8443/jwks.json
            4, // x5u = https://[2001:db8::1]/cert.pem
            0,
            1,
            true,
            true, // allow_jku_hosts = true
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut allowed_jku_x5u_case,
            true,
            0,
            None,
            b"u-ipv6",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&allowed_jku_x5u_case),
            Some(Ok(claims)) if claims.sub == "u-ipv6"
        ));

        let mut ssrf_jku_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            5, // jku = https://169.254.169.254/latest/meta-data/
            0,
            0,
            1,
            true,
            true,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut ssrf_jku_case,
            true,
            0,
            None,
            b"u-ssrf",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&ssrf_jku_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::UntrustedKeyUrl
            )))
        );

        let mut untrusted_x5u_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            5, // x5u = https://evil.example/cert.pem
            0,
            1,
            true,
            true,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut untrusted_x5u_case,
            true,
            0,
            None,
            b"u-x5u",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&untrusted_x5u_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::UntrustedKeyUrl
            )))
        );

        // 2) iat: None داخل السقف وخارجه
        let mut no_iat_ok_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut no_iat_ok_case,
            true,
            0,
            None,
            b"u-noiat",
            None,
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&no_iat_ok_case),
            Some(Ok(claims)) if claims.iat.is_none()
        ));

        let mut no_iat_over_age_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            300,
            true,
        );
        append_structured_claims(
            &mut no_iat_over_age_case,
            true,
            0,
            None,
            b"u-noiat2",
            None,
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&no_iat_over_age_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::TokenLifetimeExceeded {
                    lifetime_secs: 500,
                    max_token_age_secs: 300,
                }
            )))
        ));

        // 3) kid غير مثبّت (pin_kid = false)، و header.kid = None، و kid غير آمن
        let mut unpinned_no_kid_case = build_structured_jws_fuzz_input(
            0,
            0, // header.kid = None
            1,
            0,
            0,
            0,
            1,
            false, // pin_kid = false
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut unpinned_no_kid_case,
            true,
            0,
            None,
            b"u-nokid",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&unpinned_no_kid_case),
            Some(Ok(claims)) if claims.sub == "u-nokid"
        ));

        let mut pinned_missing_kid_case = build_structured_jws_fuzz_input(
            0,
            0, // header.kid = None
            1,
            0,
            0,
            0,
            1,
            true, // pin_kid = true
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut pinned_missing_kid_case,
            true,
            0,
            None,
            b"u-misskid",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&pinned_missing_kid_case),
            Some(Err(tokens::TokenError::Jwt(tokens::JwtError::MissingKeyId)))
        );

        let mut unpinned_unsafe_kid_case = build_structured_jws_fuzz_input(
            0,
            3, // header.kid = Some("../../etc/passwd")
            1,
            0,
            0,
            0,
            1,
            false, // pin_kid = false
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut unpinned_unsafe_kid_case,
            true,
            0,
            None,
            b"u-badkid",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&unpinned_unsafe_kid_case),
            Some(Err(tokens::TokenError::Jwt(tokens::JwtError::UnsafeKid)))
        );

        // 4) max_token_age_secs = None مع عمر طويل للرمز
        let mut no_max_age_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            false, // has_max_age = false
            true,
            0,
            true,
        );
        append_structured_claims(
            &mut no_max_age_case,
            true,
            0,
            None,
            b"u-long",
            Some(1_750_000_000),
            1_750_100_000,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&no_max_age_case),
            Some(Ok(claims)) if claims.sub == "u-long"
        ));

        // 5) with_separate_leeways: exp_nbf_leeway=5 و iat_leeway=25 (يقبل iat=now+20)
        // وحالة iat_leeway=31 تتجاوز السقف (ExcessiveLeeway)
        let mut sep_leeway_ok = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            5,
            true, // separate leeways
            true,
            25,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut sep_leeway_ok,
            true,
            0,
            None,
            b"u-sep",
            Some(1_750_000_120),
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&sep_leeway_ok),
            Some(Ok(claims)) if claims.sub == "u-sep"
        ));

        let mut sep_leeway_excessive = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            5,
            true,  // separate leeways
            false, // iat_leeway out of bounds
            tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut sep_leeway_excessive,
            true,
            0,
            None,
            b"u-sep2",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&sep_leeway_excessive),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::ExcessiveLeeway {
                    leeway_secs: tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
                    max_leeway_secs: tokens::DEFAULT_JWT_MAX_LEEWAY_SECS,
                }
            )))
        );

        // مدخل قصير لا يُسبّب panic! (Unstructured يملأ القراءات البدائية بأصفار وينتج رمزًا مشوَّهًا)
        assert_eq!(
            fuzz_tokens_with_outcomes(&[0u8; 10]),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::MalformedToken
            )))
        );

        // عينة تغطي PASETO v4.local بحمولة و footer و implicit_assertion غير فارغة + pae_encode
        let mut paseto_and_pae_case = vec![0x33u8; tokens::PASETO_V4_LOCAL_NONCE_LEN];
        paseto_and_pae_case.extend_from_slice(&[
            5, b'h', b'e', b'l', b'l', b'o', // plaintext
            3, b'k', b'i', b'd', // footer
            4, b'b', b'i', b'n', b'd', // implicit_assertion
        ]);
        fuzz_tokens(&paseto_and_pae_case);

        // عينات تراجع لرفض رموز PASETO الضخمة بوقت O(1) قبل المسح (جسم بلا نقاط وتذييل ضخم)
        let oversized_paseto_dotless = format!(
            "{}{}",
            tokens::PASETO_V4_LOCAL_HEADER,
            "A".repeat(tokens::DEFAULT_MAX_PASETO_TOKEN_BYTES + 1)
        );
        fuzz_tokens(oversized_paseto_dotless.as_bytes());

        let oversized_paseto_footer = format!(
            "{}AAAA.{}",
            tokens::PASETO_V4_LOCAL_HEADER,
            "A".repeat(tokens::DEFAULT_MAX_PASETO_TOKEN_BYTES + 1)
        );
        fuzz_tokens(oversized_paseto_footer.as_bytes());

        // عينات تراجع مباشرة لحالات revocation_retain_until_unix الحدودية (u64::MAX و ExcessiveLeeway)
        let mut rev_saturating = Vec::new();
        rev_saturating.extend_from_slice(&u64::MAX.to_le_bytes()); // exp = u64::MAX
        rev_saturating.extend_from_slice(&30u64.to_le_bytes()); // leeway = 30
        rev_saturating.push(1); // in_bounds = true
        fuzz_tokens(&rev_saturating);

        let mut rev_excessive = Vec::new();
        rev_excessive.extend_from_slice(&1_750_000_000u64.to_le_bytes());
        rev_excessive.extend_from_slice(&(tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1).to_le_bytes());
        rev_excessive.push(0); // in_bounds = false -> 31 > 30
        fuzz_tokens(&rev_excessive);
    }
}
