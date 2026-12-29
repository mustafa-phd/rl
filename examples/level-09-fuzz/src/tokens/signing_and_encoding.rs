//! أهداف الاختبار العشوائي لتوقيع `JWS HS256` وتشفير `Base64URL` وترويسات `JWT` الآمنة.

use super::jws_paseto::{PINNED_KID, assert_jws_roundtrip};
use super::take_str;
use crate::take_bounded_bytes;
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;

fn assert_sign_jws_hs256_variants(
    sign_key: &tokens::Hs256Key,
    kid_str: &str,
    opt_typ: Option<&str>,
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
    base_now: u64,
) {
    fn make_policy<'a>(
        policy: &tokens::JwtValidationPolicy<'a>,
        expected_typ: Option<&'a str>,
        pinned_kid: Option<&'a str>,
        base_now: u64,
    ) -> tokens::JwtValidationPolicy<'a> {
        let p = tokens::JwtValidationPolicy::try_strict(
            policy.expected_iss(),
            policy.expected_aud(),
            expected_typ,
            base_now,
            30,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        )
        .expect("validated policy inputs must succeed");
        match pinned_kid {
            Some(k) => p
                .try_with_pinned_kid(k)
                .expect("validated kid must succeed"),
            None => p,
        }
    }

    let sign_jws_res = tokens::sign_jws_hs256(sign_key, kid_str, claims);
    if token_primitives::validate_safe_kid(kid_str).is_ok() {
        let signed = sign_jws_res.expect("sign_jws_hs256 must succeed for valid kid");
        let jwt_policy = make_policy(policy, Some("JWT"), Some(kid_str), base_now);
        assert_jws_roundtrip(signed.as_str(), sign_key, &jwt_policy, Some("JWT"), claims);
    } else {
        assert_eq!(
            sign_jws_res.unwrap_err(),
            tokens::TokenError::Jwt(tokens::JwtError::UnsafeKid)
        );
    }

    let opt_typ_valid =
        opt_typ.is_none_or(|t| token_primitives::jwt::normalize_jwt_typ(t).is_some());
    let sign_with_typ_res = tokens::sign_jws_hs256_with_typ(sign_key, kid_str, opt_typ, claims);
    if token_primitives::validate_safe_kid(kid_str).is_err() {
        assert_eq!(
            sign_with_typ_res.unwrap_err(),
            tokens::TokenError::Jwt(tokens::JwtError::UnsafeKid)
        );
    } else if !opt_typ_valid {
        assert!(matches!(
            sign_with_typ_res.unwrap_err(),
            tokens::TokenError::Jwt(tokens::JwtError::InvalidTokenType { .. })
        ));
    } else {
        let signed =
            sign_with_typ_res.expect("sign_jws_hs256_with_typ must succeed for valid kid and typ");
        let typ_policy = make_policy(policy, opt_typ, Some(kid_str), base_now);
        assert_jws_roundtrip(signed.as_str(), sign_key, &typ_policy, opt_typ, claims);
    }
}

pub(super) fn fuzz_jws_signing_roundtrip(data: &[u8], policy: &tokens::JwtValidationPolicy<'_>) {
    // 5) تمرين واجهات التوقيع sign_jws_hs256 و sign_jwt_hs256 و sign_jws_compact
    // مع دورة تحقق كاملة عبر verify_jws_hs256 / verify_jws_hs256_with_typ وفحص رفض kid و typ غير الصالحين.
    let mut u = Unstructured::new(data);
    if u.len() < 40 {
        return;
    }
    let Ok(sign_key_bytes) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(kid_sel) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(typ_sel) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(has_nbf) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(has_jti) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(iat_offset) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(raw_lifetime) = u.arbitrary::<u16>() else {
        return;
    };

    let sign_key = tokens::Hs256Key::new(sign_key_bytes);
    let sub = take_str(&mut u, 32);
    let jti = has_jti.then(|| take_str(&mut u, 24));
    let fuzzed_kid = take_str(&mut u, 32);
    let fuzzed_typ = take_str(&mut u, 24);

    let kid_str: &str = match kid_sel % 5 {
        0 => PINNED_KID,
        1 => "key-v2_01",
        2 => "../../etc/passwd",
        3 => "",
        _ => &fuzzed_kid,
    };
    let opt_kid = (kid_sel % 6 != 0).then_some(kid_str);
    let opt_typ: Option<&str> = match typ_sel % 6 {
        0 => None,
        1 => Some("JWT"),
        2 => Some("at+jwt"),
        3 => Some("application/at+jwt"),
        4 => Some("bad/typ/extra"),
        _ => Some(&fuzzed_typ),
    };

    let base_now = 1_750_000_100u64;
    let claims = tokens::JwtClaims {
        sub,
        iss: policy.expected_iss().to_string(),
        aud: tokens::JwtAudience::Single(policy.expected_aud().to_string()),
        iat: Some(base_now.saturating_sub(u64::from(iat_offset % 60))),
        exp: base_now.saturating_add(u64::from(raw_lifetime % 3_500) + 1),
        nbf: has_nbf.then_some(base_now.saturating_sub(u64::from(iat_offset % 30))),
        jti,
    };

    let make_policy = |expected_typ, pinned_kid| {
        let p = tokens::JwtValidationPolicy::try_strict(
            policy.expected_iss(),
            policy.expected_aud(),
            expected_typ,
            base_now,
            30,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        )
        .expect("validated policy inputs must succeed");
        match pinned_kid {
            Some(k) => p
                .try_with_pinned_kid(k)
                .expect("validated kid must succeed"),
            None => p,
        }
    };

    // 5a) tokens::sign_jws_hs256 و tokens::sign_jws_hs256_with_typ
    assert_sign_jws_hs256_variants(&sign_key, kid_str, opt_typ, &claims, policy, base_now);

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
        let signed_jwt = sign_jwt_res.expect("sign_jwt_hs256 must succeed for valid kid and typ");
        let roundtrip_policy = make_policy(opt_typ, opt_kid);
        assert_jws_roundtrip(
            signed_jwt.as_str(),
            &sign_key,
            &roundtrip_policy,
            opt_typ,
            &claims,
        );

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
        assert_eq!(
            tokens::verify_jws_hs256(compact.as_str(), &sign_key, &roundtrip_policy)
                .expect("verify_jws_hs256 must accept sign_jws_compact token"),
            claims
        );
    }

    // 5c) تمرين sign_jwt_hs256_with_unvalidated_header على ترويسات مزوَّرة (خوارزمية غير مسموحة،
    // حقول jku/x5u/crit المحظورة، kid غير آمن، أو typ غير صالح) والتحقق من عدم حدوث panic ورفض التحقق الصارم.
    fuzz_forged_jwt_header(&mut u, &sign_key, &claims, policy, base_now);
}

fn fuzz_forged_jwt_header(
    u: &mut Unstructured<'_>,
    sign_key: &tokens::Hs256Key,
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
    base_now: u64,
) {
    let variant = u.arbitrary::<u8>().unwrap_or(0) % 6;
    let extra = take_str(u, 32);
    let forged_header = match variant {
        0 => {
            let alg = if extra.is_empty() || extra == "HS256" {
                "none".to_string()
            } else {
                extra
            };
            token_primitives::JwtHeader {
                alg,
                kid: Some(PINNED_KID.to_string()),
                typ: Some("JWT".to_string()),
                jku: None,
                x5u: None,
                crit: None,
            }
        }
        1 => token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some(PINNED_KID.to_string()),
            typ: Some("JWT".to_string()),
            jku: Some(if extra.is_empty() {
                "https://attacker.example/jwks.json".to_string()
            } else {
                extra
            }),
            x5u: None,
            crit: None,
        },
        2 => token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some(PINNED_KID.to_string()),
            typ: Some("JWT".to_string()),
            jku: None,
            x5u: Some(if extra.is_empty() {
                "https://attacker.example/cert.pem".to_string()
            } else {
                extra
            }),
            crit: None,
        },
        3 => token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some(PINNED_KID.to_string()),
            typ: Some("JWT".to_string()),
            jku: None,
            x5u: None,
            crit: Some(vec![if extra.is_empty() {
                "exp".to_string()
            } else {
                extra
            }]),
        },
        4 => token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some("../../etc/passwd".to_string()),
            typ: Some("JWT".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        _ => token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some(PINNED_KID.to_string()),
            typ: Some("bad/typ/extra".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
    };

    let strict_policy = tokens::JwtValidationPolicy::try_strict(
        policy.expected_iss(),
        policy.expected_aud(),
        Some("JWT"),
        base_now,
        30,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .expect("fixed strict policy must be valid")
    .try_with_pinned_kid(PINNED_KID)
    .expect("fixed pinned kid must be valid");

    if let Ok(forged_token) =
        token_primitives::sign_jwt_hs256_with_unvalidated_header(sign_key, &forged_header, claims)
    {
        assert!(
            tokens::verify_jws_hs256(forged_token.as_str(), sign_key, &strict_policy).is_err(),
            "forged header variant {variant} must fail strict JWT verification"
        );
    }
}

pub(super) fn fuzz_encoding_and_safe_header(data: &[u8], text: &str) {
    // 1) hex_digit_value على البايتات الخام (مقيد بـ 64 بايت وبصفر تخصيصات)
    for &b in data.iter().take(64) {
        match token_primitives::hex_digit_value(b) {
            Some(v) => {
                assert!(v < 16);
                assert!(b.is_ascii_hexdigit());
            }
            None => assert!(!b.is_ascii_hexdigit()),
        }
    }

    // 2) hex_decode_fixed على النص الخام (بصفر تخصيصات)
    if let Some(decoded16) = token_primitives::hex_decode_fixed::<16>(text) {
        let mut buf = [0u8; 32];
        let reencoded = token_primitives::hex_encode_into(&decoded16, &mut buf)
            .expect("32-byte buffer must fit 16-byte lowercase hex");
        assert!(reencoded.eq_ignore_ascii_case(text));
    }
    if let Some(decoded32) = token_primitives::hex_decode_fixed::<32>(text) {
        let mut buf = [0u8; 64];
        let reencoded = token_primitives::hex_encode_into(&decoded32, &mut buf)
            .expect("64-byte buffer must fit 32-byte lowercase hex");
        assert!(reencoded.eq_ignore_ascii_case(text));
    }

    // 3) hex_encode_into و hex_decode_fixed على بايتات مقيدة عبر Unstructured
    let mut u = Unstructured::new(data);
    if let Ok(raw_bytes) = take_bounded_bytes(&mut u, 64) {
        let mut hex_dst = [0u8; 128];
        let encoded = token_primitives::hex_encode_into(raw_bytes, &mut hex_dst)
            .expect("128-byte stack buffer must fit up to 64 encoded bytes");
        assert_eq!(encoded.len(), raw_bytes.len() * 2);
        if !raw_bytes.is_empty() {
            let mut short_dst = [0u8; 127];
            assert_eq!(
                token_primitives::hex_encode_into(raw_bytes, &mut short_dst[..encoded.len() - 1]),
                Err(tokens::PrimitiveError::MalformedToken)
            );
        }
        if raw_bytes.len() == 16 {
            assert_eq!(
                token_primitives::hex_decode_fixed::<16>(encoded)
                    .as_ref()
                    .map(<[u8; 16]>::as_slice),
                Some(raw_bytes)
            );
        } else if raw_bytes.len() == 32 {
            assert_eq!(
                token_primitives::hex_decode_fixed::<32>(encoded)
                    .as_ref()
                    .map(<[u8; 32]>::as_slice),
                Some(raw_bytes)
            );
        }
    }

    // 4) base64url_decode على النص الخام والتحقق من دورة الذهاب والإياب
    if let Ok(decoded_b64) = token_primitives::base64url_decode(text) {
        assert_eq!(token_primitives::base64url_encode(&decoded_b64), text);
    }

    // 5) SafeJwtHeader::{with_typ, with_kid, try_from_header} على مدخلات مهيكَلة مقيدة
    if data.len() < 36 {
        return;
    }
    let mut u_hdr = Unstructured::new(data);
    let Ok(alg_sel) = u_hdr.arbitrary::<u8>() else {
        return;
    };
    let Ok(flags) = u_hdr.arbitrary::<u8>() else {
        return;
    };
    let fuzzed_typ = take_str(&mut u_hdr, 32);
    let fuzzed_kid = take_str(&mut u_hdr, 64);

    let typ_res = tokens::SafeJwtHeader::hs256().with_typ(fuzzed_typ.as_str());
    let eddsa_typ_res = tokens::SafeJwtHeader::eddsa().with_typ(fuzzed_typ.as_str());
    if token_primitives::jwt::normalize_jwt_typ(&fuzzed_typ).is_some() {
        assert_eq!(typ_res.unwrap().typ(), Some(fuzzed_typ.as_str()));
        assert_eq!(eddsa_typ_res.unwrap().typ(), Some(fuzzed_typ.as_str()));
    } else {
        assert!(matches!(
            typ_res.unwrap_err(),
            tokens::JwtError::InvalidTokenType { .. }
        ));
        assert!(matches!(
            eddsa_typ_res.unwrap_err(),
            tokens::JwtError::InvalidTokenType { .. }
        ));
    }

    let kid_res = tokens::SafeJwtHeader::hs256().with_kid(fuzzed_kid.as_str());
    let eddsa_kid_res = tokens::SafeJwtHeader::eddsa().with_kid(fuzzed_kid.as_str());
    if token_primitives::validate_safe_kid(&fuzzed_kid).is_ok() {
        assert_eq!(kid_res.unwrap().kid(), Some(fuzzed_kid.as_str()));
        assert_eq!(eddsa_kid_res.unwrap().kid(), Some(fuzzed_kid.as_str()));
    } else {
        assert_eq!(kid_res.unwrap_err(), tokens::JwtError::UnsafeKid);
        assert_eq!(eddsa_kid_res.unwrap_err(), tokens::JwtError::UnsafeKid);
    }

    let alg = match alg_sel % 5 {
        0 => "HS256".to_string(),
        1 => "EdDSA".to_string(),
        2 => "none".to_string(),
        _ => take_str(&mut u_hdr, 16),
    };
    let hdr = token_primitives::JwtHeader {
        alg,
        kid: (flags & 0x01 != 0).then_some(fuzzed_kid),
        typ: (flags & 0x02 != 0).then_some(fuzzed_typ),
        jku: (flags & 0x04 != 0).then(|| take_str(&mut u_hdr, 48)),
        x5u: (flags & 0x08 != 0).then(|| take_str(&mut u_hdr, 48)),
        crit: (flags & 0x10 != 0).then(|| vec![take_str(&mut u_hdr, 16)]),
    };
    let no_forbidden_fields = hdr.jku.is_none() && hdr.x5u.is_none() && hdr.crit.is_none();
    if let Ok(safe) = tokens::SafeJwtHeader::try_from_header(hdr) {
        assert!(matches!(safe.alg(), "HS256" | "EdDSA"));
        assert!(no_forbidden_fields);
        if let Some(k) = safe.kid() {
            assert!(token_primitives::validate_safe_kid(k).is_ok());
        }
        if let Some(t) = safe.typ() {
            assert!(token_primitives::jwt::normalize_jwt_typ(t).is_some());
        }
    }
}
