use super::*;

#[test]
fn fuzz_tokens_structured_jws_kid_pinning() {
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
}

#[test]
fn fuzz_tokens_structured_jws_max_age_none_and_separate_leeways() {
    // 4) max_token_age_secs عند السقف الأعلى (86_400 ثانية = 24 ساعة) يقبل الرمز ضمن السقف ويرفض ما يتجاوزه
    let mut max_ceiling_age_case = build_structured_jws_fuzz_input(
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
        false, // use_custom_max_age = false -> MAX_ALLOWED_JWT_TOKEN_AGE_SECS (86_400)
        true,
        0,
        true,
    );
    append_structured_claims(
        &mut max_ceiling_age_case,
        true,
        0,
        None,
        b"u-long",
        Some(1_750_000_000),
        1_750_086_400,
        None,
    );
    assert!(matches!(
        fuzz_tokens_with_outcomes(&max_ceiling_age_case),
        Some(Ok(claims)) if claims.sub == "u-long"
    ));

    let mut over_ceiling_policy_case = build_structured_jws_fuzz_input(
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
        false, // raw_max_age not clamped
        tokens::MAX_ALLOWED_JWT_TOKEN_AGE_SECS + 1,
        true,
    );
    append_structured_claims(
        &mut over_ceiling_policy_case,
        true,
        0,
        None,
        b"u-over-cap",
        Some(1_750_000_000),
        1_750_000_600,
        None,
    );
    assert_eq!(
        fuzz_tokens_with_outcomes(&over_ceiling_policy_case),
        Some(Err(tokens::TokenError::Jwt(
            tokens::JwtError::TokenLifetimeExceeded {
                lifetime_secs: tokens::MAX_ALLOWED_JWT_TOKEN_AGE_SECS + 1,
                max_token_age_secs: tokens::MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
            }
        )))
    );
}

#[test]
fn fuzz_tokens_structured_jws_separate_leeways() {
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
}

#[test]
fn fuzz_tokens_structured_paseto_pae_and_revocation() {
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

#[test]
fn fuzz_tokens_accepts_mixed_case_https_urls_and_covers_ed25519_and_paseto_edges() {
    // اختبارات تراجع RFC 3986 §3.1: مخطط HTTPS بحروف كبيرة أو مختلطة لا يسبب panic
    for url in [
        "HTTPS://auth.example.com/jwks.json",
        "HtTpS://auth.example.com:8443/jwks.json",
        "HTTPS://[2001:db8::1]/jwks.json",
        "hTtPs://[2001:db8::1]:8443/certs",
        "HTTPS://auth.example.com:0/jwks.json",
    ] {
        fuzz_tokens(url.as_bytes());
    }

    // تغطية جميع المسارات الحدودية لـ CanonicalEd25519Key (y >= p ونقاط الرتبة الضعيفة)
    for selector in 0u8..5u8 {
        let mut seed = vec![selector];
        seed.extend_from_slice(&[0x42u8; 31]);
        fuzz_tokens(&seed);
    }

    // تغطية جميع طفرات PASETO v4.local (nonce/ciphertext/tag/footer) على نص وتذييل فارغين وغير فارغين
    for mut_sel in 0u8..4u8 {
        let mut empty_pt_empty_footer = vec![0x55u8; tokens::PASETO_V4_LOCAL_NONCE_LEN];
        empty_pt_empty_footer.extend_from_slice(&[0, 0, 0, mut_sel, 7]);
        fuzz_tokens(&empty_pt_empty_footer);

        let mut non_empty = vec![0x66u8; tokens::PASETO_V4_LOCAL_NONCE_LEN];
        non_empty.extend_from_slice(&[
            5, b'h', b'e', b'l', b'l', b'o', // plaintext
            3, b'k', b'i', b'd', // footer
            4, b'b', b'i', b'n', b'd', // implicit_assertion
            mut_sel, 2,
        ]);
        fuzz_tokens(&non_empty);
    }
}

#[test]
fn fuzz_tokens_covers_jws_signing_apis_roundtrip_and_invalid_kid_typ_errors() {
    // تغطية sign_jws_hs256 و sign_jwt_hs256 و sign_jws_compact عبر كل توليفات
    // kid (غائب، صالح، ومخالف) و typ (غائب، JWT، at+jwt، application/at+jwt، ومخالف).
    for kid_sel in 0u8..6u8 {
        for typ_sel in 0u8..6u8 {
            let mut seed = vec![0x42u8; 32]; // sign_key_bytes
            seed.push(kid_sel);
            seed.push(typ_sel);
            seed.push(u8::from(kid_sel % 2 == 0)); // has_nbf
            seed.push(u8::from(typ_sel % 2 == 0)); // has_jti
            seed.push(15); // iat_offset
            seed.extend_from_slice(&600u16.to_le_bytes()); // raw_lifetime
            seed.push(6); // sub len
            seed.extend_from_slice(b"sub-01");
            if typ_sel % 2 == 0 {
                seed.push(6); // jti len
                seed.extend_from_slice(b"jti-01");
            }
            seed.push(7); // fuzzed_kid len
            seed.extend_from_slice(b"kid_ok1");
            seed.push(6); // fuzzed_typ len
            seed.extend_from_slice(b"at+jwt");
            fuzz_tokens(&seed);
        }
    }
}

#[test]
fn fuzz_tokens_covers_extended_token_primitives_apis() {
    // 1) Base64url 32-byte fixed decode, hex_encode, base64_encode/decode_into, PAE/HMAC helpers
    let valid_32b_b64url = token_primitives::base64url_encode(&[0xABu8; 32]);
    fuzz_tokens(valid_32b_b64url.as_bytes());

    // 2) Valid standard Base64 input for raw base64_decode_into roundtrip branch
    let valid_std_b64 = token_primitives::base64_encode(b"standard-base64-roundtrip-input");
    fuzz_tokens(valid_std_b64.as_bytes());

    // 3) Valid PKCE verifier (43 chars) for validate_pkce_verifier parity branch
    fuzz_tokens(b"abcdefghijklmnopqrstuvwxyz0123456789-._~abc");

    // 4) Valid base64url-encoded JWT header JSON for decode_jwt_header_into / validate_jwt_header_ref
    let hdr_b64 =
        token_primitives::base64url_encode(br#"{"alg":"HS256","typ":"at+jwt","kid":"k1"}"#);
    fuzz_tokens(hdr_b64.as_bytes());

    // 5) Structured temporal claims input with in-bounds leeway (now=100, exp=200, leeway=10)
    let mut temporal_seed = Vec::new();
    temporal_seed.extend_from_slice(&100u64.to_le_bytes()); // now
    temporal_seed.extend_from_slice(&200u64.to_le_bytes()); // exp
    temporal_seed.extend_from_slice(&10u64.to_le_bytes()); // exp_nbf_leeway
    temporal_seed.extend_from_slice(&10u64.to_le_bytes()); // iat_leeway
    temporal_seed.extend_from_slice(&[0u8; 16]); // None for iat/nbf/max_age
    fuzz_tokens(&temporal_seed);
}

#[test]
fn fuzz_tokens_covers_eddsa_roundtrips_tampering_and_bounded_temporal_policies() {
    // 1) >= 36-byte seeds exercise fuzz_eddsa_jwt_roundtrips (sign_jwt_eddsa, sign_jwt_eddsa_with_kid,
    //    verify_jwt_eddsa, split-step ValidatedJwtHeader, tampering, and fuzzed kid validation)
    //    as well as bounded 0..=35 leeways and fallible JwtTemporalPolicy / JwtValidationPolicy builders.
    for byte in [0u8, 1u8, 30u8, 31u8, 35u8, 0x7Fu8, 0xFFu8] {
        let mut seed = vec![byte; 48];
        seed[32..36].copy_from_slice(&[4, b'u', b's', b'e']);
        seed[36..44].copy_from_slice(&[7, b'.', b'.', b'/', b'e', b't', b'c', b'0']);
        fuzz_tokens(&seed);
    }

    // 2) Signed EdDSA token fed directly into the raw text surface fuzzer
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let claims = tokens::JwtClaims {
        sub: "eddsa-surface".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: tokens::JwtAudience::Single("billing-api".to_string()),
        jti: Some("jti-surface".to_string()),
        iat: Some(1_750_000_050),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };
    let signed = token_primitives::sign_jwt_eddsa_with_kid(&key, PINNED_KID, &claims).unwrap();
    fuzz_tokens(signed.as_str().as_bytes());
}

#[test]
fn fuzz_paseto_v4_public_handles_empty_raw_and_structured_inputs() {
    super::fuzz_paseto_v4_public(&[]);
    super::fuzz_paseto_v4_public(b"v4.public.not-valid");
    let mut structured = vec![0x2Au8; 32];
    structured.extend_from_slice(&[
        5, b'h', b'e', b'l', b'l', b'o', 3, b'f', b't', b'r', 0, 7, 0,
    ]);
    super::fuzz_paseto_v4_public(&structured);
}
