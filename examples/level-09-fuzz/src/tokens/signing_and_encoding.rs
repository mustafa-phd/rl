//! أهداف الاختبار العشوائي لتوقيع `JWS HS256` وتشفير `Base64URL` وترويسات `JWT` الآمنة.

use super::TokenFuzzBranchCoverage;
use super::jws_paseto::{PINNED_KID, assert_jws_roundtrip};
use super::scratch::{TokenFuzzScratch, encode_base64url_into_buf, set_str, take_bounded_str_into};
use crate::{assert_ok, take_bounded_bytes};
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;
use std::borrow::Cow;

fn assert_sign_jwt_hs256_variants(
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
        let built_policy = assert_ok(
            tokens::JwtValidationPolicy::try_strict(
                policy.expected_iss(),
                policy.expected_aud(),
                expected_typ,
                base_now,
                30,
                tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            ),
            "validated policy inputs must succeed",
        );
        match pinned_kid {
            Some(kid) => assert_ok(
                built_policy.try_with_pinned_kid(kid),
                "validated kid must succeed",
            ),
            None => built_policy,
        }
    }

    let sign_jws_res = tokens::sign_jwt_hs256(sign_key, Some(kid_str), Some("JWT"), claims);
    if token_primitives::validate_safe_kid(kid_str).is_ok() {
        let signed = assert_ok(sign_jws_res, "sign_jwt_hs256 must succeed for valid kid");
        let jwt_policy = make_policy(policy, Some("JWT"), Some(kid_str), base_now);
        assert_jws_roundtrip(signed.as_str(), sign_key, &jwt_policy, Some("JWT"), claims);
    } else {
        assert_eq!(sign_jws_res.err(), Some(tokens::JwtError::UnsafeKid));
    }

    let opt_typ_valid =
        opt_typ.is_none_or(|typ| token_primitives::jwt::normalize_jwt_typ(typ).is_some());
    let sign_with_typ_res = tokens::sign_jwt_hs256(sign_key, Some(kid_str), opt_typ, claims);
    if token_primitives::validate_safe_kid(kid_str).is_err() {
        assert_eq!(sign_with_typ_res.err(), Some(tokens::JwtError::UnsafeKid));
    } else if !opt_typ_valid {
        assert!(matches!(
            sign_with_typ_res,
            Err(tokens::JwtError::InvalidTokenType { .. })
        ));
    } else {
        let signed = assert_ok(
            sign_with_typ_res,
            "sign_jwt_hs256 must succeed for valid kid and typ",
        );
        let typ_policy = make_policy(policy, opt_typ, Some(kid_str), base_now);
        assert_jws_roundtrip(signed.as_str(), sign_key, &typ_policy, opt_typ, claims);
    }
}

fn populate_signing_claims(
    unstructured: &mut Unstructured<'_>,
    policy: &tokens::JwtValidationPolicy<'_>,
    scratch: &mut TokenFuzzScratch,
    base_now: u64,
) -> Option<bool> {
    let has_nbf = unstructured.arbitrary::<bool>().ok()?;
    let has_jti = unstructured.arbitrary::<bool>().ok()?;
    let iat_offset = unstructured.arbitrary::<u8>().ok()?;
    let raw_lifetime = unstructured.arbitrary::<u16>().ok()?;
    let target_claims = if has_jti {
        let target_claims = &mut scratch.signing_claims_with_jti;
        take_bounded_str_into(unstructured, 32, &mut target_claims.sub);
        let jti_buf = target_claims.jti.get_or_insert_with(String::new);
        take_bounded_str_into(unstructured, 24, jti_buf);
        target_claims
    } else {
        let target_claims = &mut scratch.signing_claims_no_jti;
        take_bounded_str_into(unstructured, 32, &mut target_claims.sub);
        target_claims.jti = None;
        target_claims
    };
    set_str(&mut target_claims.iss, policy.expected_iss());
    if let tokens::JwtAudience::Single(aud) = &mut target_claims.aud {
        set_str(aud, policy.expected_aud());
    }
    target_claims.iat = Some(base_now.saturating_sub(u64::from(iat_offset % 60)));
    target_claims.exp = base_now.saturating_add(u64::from(raw_lifetime % 3_500) + 1);
    target_claims.nbf = has_nbf.then_some(base_now.saturating_sub(u64::from(iat_offset % 30)));
    Some(has_jti)
}

pub(super) fn fuzz_jws_signing_roundtrip(
    data: &[u8],
    policy: &tokens::JwtValidationPolicy<'_>,
    scratch: &mut TokenFuzzScratch,
    coverage: &mut TokenFuzzBranchCoverage,
) {
    // 5) تمرين واجهات التوقيع sign_jwt_hs256 و sign_jws_compact
    // مع دورة تحقق كاملة عبر verify_jwt_hs256 وفحص رفض kid و typ غير الصالحين.
    let mut unstructured = Unstructured::new(data);
    if unstructured.len() < 40 {
        return;
    }
    coverage.jws_signing_roundtrip_ran = true;
    let Ok(sign_key_bytes) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(kid_sel) = unstructured.arbitrary::<u8>() else {
        return;
    };
    let Ok(typ_sel) = unstructured.arbitrary::<u8>() else {
        return;
    };

    let sign_key = tokens::Hs256Key::new(sign_key_bytes);
    let base_now = 1_750_000_100u64;
    let Some(has_jti) = populate_signing_claims(&mut unstructured, policy, scratch, base_now)
    else {
        return;
    };
    take_bounded_str_into(&mut unstructured, 32, &mut scratch.signing_fuzzed_kid);
    take_bounded_str_into(&mut unstructured, 24, &mut scratch.signing_fuzzed_typ);

    let claims = if has_jti {
        &scratch.signing_claims_with_jti
    } else {
        &scratch.signing_claims_no_jti
    };

    let kid_str: &str = match kid_sel % 5 {
        0 => PINNED_KID,
        1 => "key-v2_01",
        2 => "../../etc/passwd",
        3 => "",
        _ => scratch.signing_fuzzed_kid.as_str(),
    };
    let opt_kid = (kid_sel % 6 != 0).then_some(kid_str);
    let opt_typ: Option<&str> = match typ_sel % 6 {
        0 => None,
        1 => Some("JWT"),
        2 => Some("at+jwt"),
        3 => Some("application/at+jwt"),
        4 => Some("bad/typ/extra"),
        _ => Some(scratch.signing_fuzzed_typ.as_str()),
    };

    let make_policy = |expected_typ, pinned_kid| {
        let built_policy = assert_ok(
            tokens::JwtValidationPolicy::try_strict(
                policy.expected_iss(),
                policy.expected_aud(),
                expected_typ,
                base_now,
                30,
                tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            ),
            "validated policy inputs must succeed",
        );
        match pinned_kid {
            Some(kid) => assert_ok(
                built_policy.try_with_pinned_kid(kid),
                "validated kid must succeed",
            ),
            None => built_policy,
        }
    };

    // 5a) tokens::sign_jwt_hs256 مع kid مثبّت و typ افتراضي أو مخصّص
    assert_sign_jwt_hs256_variants(&sign_key, kid_str, opt_typ, claims, policy, base_now);

    // 5b) tokens::sign_jwt_hs256 + tokens::sign_jws_compact
    let opt_kid_valid = opt_kid.is_none_or(|kid| token_primitives::validate_safe_kid(kid).is_ok());
    let opt_typ_valid =
        opt_typ.is_none_or(|typ| token_primitives::jwt::normalize_jwt_typ(typ).is_some());
    let sign_jwt_res = tokens::sign_jwt_hs256(&sign_key, opt_kid, opt_typ, claims);
    if !opt_kid_valid {
        assert_eq!(sign_jwt_res.err(), Some(tokens::JwtError::UnsafeKid));
    } else if !opt_typ_valid {
        assert!(matches!(
            sign_jwt_res,
            Err(tokens::JwtError::InvalidTokenType { .. })
        ));
    } else {
        let signed_jwt = assert_ok(
            sign_jwt_res,
            "sign_jwt_hs256 must succeed for valid kid and typ",
        );
        let roundtrip_policy = make_policy(opt_typ, opt_kid);
        assert_jws_roundtrip(
            signed_jwt.as_str(),
            &sign_key,
            &roundtrip_policy,
            opt_typ,
            claims,
        );

        let mut safe_header = tokens::SafeJwtHeader::hs256();
        if let Some(kid) = opt_kid {
            safe_header = assert_ok(
                safe_header.with_kid(kid),
                "validated kid must be accepted by SafeJwtHeader::with_kid",
            );
        }
        if let Some(typ) = opt_typ {
            safe_header = assert_ok(
                safe_header.with_typ(typ),
                "validated typ must be accepted by SafeJwtHeader::with_typ",
            );
        }
        let compact = assert_ok(
            token_primitives::sign_jws_compact::<32, _, _>(&safe_header, claims, |input| {
                let mut tag = [0u8; 32];
                tag.copy_from_slice(tokens::compute_hs256_mac(&sign_key, input).as_slice());
                tag
            }),
            "sign_jws_compact must succeed for SafeJwtHeader",
        );
        assert_eq!(compact.as_str(), signed_jwt.as_str());
        assert_eq!(
            assert_ok(
                tokens::verify_jwt_hs256(compact.as_str(), &sign_key, &roundtrip_policy),
                "verify_jwt_hs256 must accept sign_jws_compact token"
            ),
            *claims
        );
    }

    // 5c) تمرين sign_jwt_hs256_with_unvalidated_header على ترويسات مزوَّرة (خوارزمية غير مسموحة،
    // حقول jku/x5u/crit المحظورة، kid غير آمن، أو typ غير صالح) والتحقق من عدم حدوث panic ورفض التحقق الصارم.
    fuzz_forged_jwt_header(
        &mut unstructured,
        &sign_key,
        claims,
        policy,
        base_now,
        &mut scratch.forged_extra,
        &mut scratch.forged_headers,
    );
}

fn fuzz_forged_jwt_header(
    unstructured: &mut Unstructured<'_>,
    sign_key: &tokens::Hs256Key,
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
    base_now: u64,
    extra: &mut String,
    headers: &mut super::scratch::ForgedHeaderScratch,
) {
    let variant = unstructured.arbitrary::<u8>().unwrap_or(0) % 6;
    take_bounded_str_into(unstructured, 32, extra);
    let forged_header: &tokens::JwtHeader = match variant {
        0 => {
            let hdr = &mut headers.alg_hdr;
            set_str(
                &mut hdr.alg,
                if extra.is_empty() || extra == "HS256" {
                    "none"
                } else {
                    extra.as_str()
                },
            );
            set_str(hdr.kid.get_or_insert_with(String::new), PINNED_KID);
            set_str(hdr.typ.get_or_insert_with(String::new), "JWT");
            &*hdr
        }
        1 => {
            let hdr = &mut headers.jku_hdr;
            set_str(&mut hdr.alg, "HS256");
            set_str(hdr.kid.get_or_insert_with(String::new), PINNED_KID);
            set_str(hdr.typ.get_or_insert_with(String::new), "JWT");
            set_str(
                hdr.jku.get_or_insert_with(String::new),
                if extra.is_empty() {
                    "https://attacker.example/jwks.json"
                } else {
                    extra.as_str()
                },
            );
            &*hdr
        }
        2 => {
            let hdr = &mut headers.x5u_hdr;
            set_str(&mut hdr.alg, "HS256");
            set_str(hdr.kid.get_or_insert_with(String::new), PINNED_KID);
            set_str(hdr.typ.get_or_insert_with(String::new), "JWT");
            set_str(
                hdr.x5u.get_or_insert_with(String::new),
                if extra.is_empty() {
                    "https://attacker.example/cert.pem"
                } else {
                    extra.as_str()
                },
            );
            &*hdr
        }
        3 => {
            let hdr = &mut headers.crit_hdr;
            set_str(&mut hdr.alg, "HS256");
            set_str(hdr.kid.get_or_insert_with(String::new), PINNED_KID);
            set_str(hdr.typ.get_or_insert_with(String::new), "JWT");
            let crit_vec = hdr.crit.get_or_insert_with(Vec::new);
            if crit_vec.is_empty() {
                crit_vec.push(String::new());
            }
            if let Some(first) = crit_vec.first_mut() {
                set_str(
                    first,
                    if extra.is_empty() {
                        "exp"
                    } else {
                        extra.as_str()
                    },
                );
            }
            &*hdr
        }
        4 => {
            let hdr = &mut headers.kid_hdr;
            set_str(&mut hdr.alg, "HS256");
            set_str(hdr.kid.get_or_insert_with(String::new), "../../etc/passwd");
            set_str(hdr.typ.get_or_insert_with(String::new), "JWT");
            &*hdr
        }
        _ => {
            let hdr = &mut headers.typ_hdr;
            set_str(&mut hdr.alg, "HS256");
            set_str(hdr.kid.get_or_insert_with(String::new), PINNED_KID);
            set_str(hdr.typ.get_or_insert_with(String::new), "bad/typ/extra");
            &*hdr
        }
    };

    let base_strict = assert_ok(
        tokens::JwtValidationPolicy::try_strict(
            policy.expected_iss(),
            policy.expected_aud(),
            Some("JWT"),
            base_now,
            30,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        ),
        "fixed strict policy must be valid",
    );
    let strict_policy = assert_ok(
        base_strict.try_with_pinned_kid(PINNED_KID),
        "fixed pinned kid must be valid",
    );

    if let Ok(forged_token) =
        token_primitives::sign_jwt_hs256_with_unvalidated_header(sign_key, forged_header, claims)
    {
        assert!(
            tokens::verify_jwt_hs256(forged_token.as_str(), sign_key, &strict_policy).is_err(),
            "forged header variant {variant} must fail strict JWT verification"
        );
    }
}

pub(super) fn fuzz_encoding_and_safe_header(
    data: &[u8],
    scratch: &mut TokenFuzzScratch,
    coverage: &mut TokenFuzzBranchCoverage,
) {
    let text = scratch.text.as_str();
    // 1) hex_digit_value على البايتات الخام (مقيد بـ 64 بايت وبصفر تخصيصات)
    for &byte in data.iter().take(64) {
        match token_primitives::hex_digit_value(byte) {
            Some(nibble) => {
                assert!(nibble < 16);
                assert!(byte.is_ascii_hexdigit());
            }
            None => assert!(!byte.is_ascii_hexdigit()),
        }
    }

    // 2) hex_decode_fixed على النص الخام (بصفر تخصيصات)
    if let Some(decoded16) = token_primitives::hex_decode_fixed::<16>(text) {
        let mut buf = [0u8; 32];
        let reencoded = assert_ok(
            token_primitives::hex_encode_into(&decoded16, &mut buf),
            "32-byte buffer must fit 16-byte lowercase hex",
        );
        assert!(reencoded.eq_ignore_ascii_case(text));
    }
    if let Some(decoded32) = token_primitives::hex_decode_fixed::<32>(text) {
        let mut buf = [0u8; 64];
        let reencoded = assert_ok(
            token_primitives::hex_encode_into(&decoded32, &mut buf),
            "64-byte buffer must fit 32-byte lowercase hex",
        );
        assert!(reencoded.eq_ignore_ascii_case(text));
    }

    // 3) hex_encode_into و hex_decode_fixed على بايتات مقيدة عبر Unstructured
    let mut unstructured = Unstructured::new(data);
    if let Ok(raw_bytes) = take_bounded_bytes(&mut unstructured, 64) {
        let mut hex_dst = [0u8; 128];
        let encoded = assert_ok(
            token_primitives::hex_encode_into(raw_bytes, &mut hex_dst),
            "128-byte stack buffer must fit up to 64 encoded bytes",
        );
        assert_eq!(encoded.len(), raw_bytes.len() * 2);
        if !raw_bytes.is_empty() {
            let mut short_dst = [0u8; 127];
            if let Some(short) = short_dst.get_mut(..encoded.len() - 1) {
                assert_eq!(
                    token_primitives::hex_encode_into(raw_bytes, short),
                    Err(tokens::PrimitiveError::MalformedToken)
                );
            }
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

    // 4) base64url_decode_into و base64url_encode_into على النص الخام عبر مخازن المسودة دون تخصيص
    scratch.enc_b64_decoded.resize(text.len(), 0);
    if let Ok(decoded_b64) =
        token_primitives::base64url_decode_into(text, &mut scratch.enc_b64_decoded)
    {
        let reencoded = encode_base64url_into_buf(decoded_b64, &mut scratch.enc_b64_reencoded);
        assert_eq!(reencoded, text);
    }

    // 5) SafeJwtHeader::{validate_ref, validate_fields} على مدخلات مهيكَلة مقيدة بصفر استنساخ
    fuzz_safe_header_borrowed_validation(data, scratch, coverage);
}

fn fuzz_safe_header_borrowed_validation(
    data: &[u8],
    scratch: &mut TokenFuzzScratch,
    coverage: &mut TokenFuzzBranchCoverage,
) {
    if data.len() < 36 {
        return;
    }
    coverage.encoding_safe_header_ran = true;
    let mut u_hdr = Unstructured::new(data);
    let Ok(alg_sel) = u_hdr.arbitrary::<u8>() else {
        return;
    };
    let Ok(flags) = u_hdr.arbitrary::<u8>() else {
        return;
    };
    take_bounded_str_into(&mut u_hdr, 32, &mut scratch.enc_typ);
    take_bounded_str_into(&mut u_hdr, 64, &mut scratch.enc_kid);

    let hs256_typ_hdr = assert_ok(
        tokens::JwtHeaderRef::try_new(
            Cow::Borrowed("HS256"),
            Some(Cow::Borrowed(scratch.enc_typ.as_str())),
            None,
            None,
            None,
            None,
        ),
        "non-empty HS256 header",
    );
    let eddsa_typ_hdr = assert_ok(
        tokens::JwtHeaderRef::try_new(
            Cow::Borrowed("EdDSA"),
            Some(Cow::Borrowed(scratch.enc_typ.as_str())),
            None,
            None,
            None,
            None,
        ),
        "non-empty EdDSA header",
    );
    let typ_res = tokens::SafeJwtHeader::validate_ref(&hs256_typ_hdr);
    let eddsa_typ_res = tokens::SafeJwtHeader::validate_ref(&eddsa_typ_hdr);
    if token_primitives::jwt::normalize_jwt_typ(&scratch.enc_typ).is_some() {
        assert_eq!(typ_res, Ok("HS256"));
        assert_eq!(eddsa_typ_res, Ok("EdDSA"));
    } else {
        assert!(matches!(
            typ_res,
            Err(tokens::JwtError::InvalidTokenType { .. })
        ));
        assert!(matches!(
            eddsa_typ_res,
            Err(tokens::JwtError::InvalidTokenType { .. })
        ));
    }

    let hs256_kid_hdr = assert_ok(
        tokens::JwtHeaderRef::try_new(
            Cow::Borrowed("HS256"),
            None,
            Some(Cow::Borrowed(scratch.enc_kid.as_str())),
            None,
            None,
            None,
        ),
        "non-empty HS256 header",
    );
    let eddsa_kid_hdr = assert_ok(
        tokens::JwtHeaderRef::try_new(
            Cow::Borrowed("EdDSA"),
            None,
            Some(Cow::Borrowed(scratch.enc_kid.as_str())),
            None,
            None,
            None,
        ),
        "non-empty EdDSA header",
    );
    let kid_res = tokens::SafeJwtHeader::validate_ref(&hs256_kid_hdr);
    let eddsa_kid_res = tokens::SafeJwtHeader::validate_ref(&eddsa_kid_hdr);
    if token_primitives::validate_safe_kid(&scratch.enc_kid).is_ok() {
        assert_eq!(kid_res, Ok("HS256"));
        assert_eq!(eddsa_kid_res, Ok("EdDSA"));
    } else {
        assert_eq!(kid_res, Err(tokens::JwtError::UnsafeKid));
        assert_eq!(eddsa_kid_res, Err(tokens::JwtError::UnsafeKid));
    }

    match alg_sel % 5 {
        0 => set_str(&mut scratch.enc_alg, "HS256"),
        1 => set_str(&mut scratch.enc_alg, "EdDSA"),
        2 => set_str(&mut scratch.enc_alg, "none"),
        _ => take_bounded_str_into(&mut u_hdr, 16, &mut scratch.enc_alg),
    }
    let has_jku = flags & 0x04 != 0;
    if has_jku {
        take_bounded_str_into(&mut u_hdr, 48, &mut scratch.enc_jku);
    }
    let has_x5u = flags & 0x08 != 0;
    if has_x5u {
        take_bounded_str_into(&mut u_hdr, 48, &mut scratch.enc_x5u);
    }
    let has_crit = flags & 0x10 != 0;
    if has_crit {
        take_bounded_str_into(&mut u_hdr, 16, &mut scratch.enc_crit);
    }
    let opt_kid = (flags & 0x01 != 0).then_some(scratch.enc_kid.as_str());
    let opt_typ = (flags & 0x02 != 0).then_some(scratch.enc_typ.as_str());
    let opt_jku = has_jku.then_some(scratch.enc_jku.as_str());
    let opt_x5u = has_x5u.then_some(scratch.enc_x5u.as_str());
    let no_forbidden_fields = !has_jku && !has_x5u && !has_crit;
    let validation = if has_crit {
        let crit_slice = [scratch.enc_crit.as_str()];
        tokens::SafeJwtHeader::validate_fields(
            scratch.enc_alg.as_str(),
            opt_typ,
            opt_kid,
            opt_jku,
            opt_x5u,
            Some(&crit_slice),
        )
    } else {
        tokens::JwtHeaderRef::try_new(
            Cow::Borrowed(scratch.enc_alg.as_str()),
            opt_typ.map(Cow::Borrowed),
            opt_kid.map(Cow::Borrowed),
            opt_jku.map(Cow::Borrowed),
            opt_x5u.map(Cow::Borrowed),
            None,
        )
        .and_then(|hdr_ref| tokens::SafeJwtHeader::validate_ref(&hdr_ref))
    };
    if let Ok(alg) = validation {
        assert!(matches!(alg, "HS256" | "EdDSA"));
        assert!(no_forbidden_fields);
        if let Some(kid) = opt_kid {
            assert!(token_primitives::validate_safe_kid(kid).is_ok());
        }
        if let Some(typ) = opt_typ {
            assert!(token_primitives::jwt::normalize_jwt_typ(typ).is_some());
        }
    }
}
