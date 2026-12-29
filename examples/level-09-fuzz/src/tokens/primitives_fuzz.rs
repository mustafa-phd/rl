//! أهداف الاختبار العشوائي الموسَّعة لبدائيات `token_primitives` و`EdDSA JWT`.

use super::jws_paseto::{PINNED_KID, assert_verified_jwt_claims};
use super::take_str;
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;

pub(super) struct TokenFuzzInputs<'a> {
    pub(super) data: &'a [u8],
    pub(super) text: &'a str,
    pub(super) raw_b64: &'a str,
    pub(super) first_part: Option<&'a str>,
}

pub(super) fn fuzz_token_primitives_extended(
    inputs: TokenFuzzInputs<'_>,
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    allowlist_policy: &token_primitives::JwtHeaderPolicy<'_>,
    tampered_eddsa: &mut Vec<u8>,
) {
    let bounded = &inputs.data[..inputs.data.len().min(64)];
    let (pae_mac, pae_sha, pieces) =
        fuzz_token_primitives_zero_alloc(inputs.data, inputs.text, bounded, jws_key);
    fuzz_token_primitives_jwt_and_temporal(
        inputs.data,
        inputs.text,
        inputs.raw_b64,
        inputs.first_part,
        jws_key,
        policy,
        allowlist_policy,
    );
    if inputs.data.len() >= 36 {
        fuzz_token_primitives_roundtrips(bounded, &pieces, pae_mac, pae_sha, jws_key, policy);
        fuzz_eddsa_jwt_roundtrips(inputs.data, policy, tampered_eddsa);
    }
}

fn fuzz_token_primitives_zero_alloc<'a>(
    data: &[u8],
    text: &str,
    bounded: &'a [u8],
    jws_key: &tokens::Hs256Key,
) -> (token_primitives::CtDigest32, [u8; 32], [&'a [u8]; 2]) {
    use sha2::Digest;

    // 1) Zero-allocation base64_decode_into & base64url_decode_fixed on raw input
    let mut raw_b64_dec_buf = [0u8; 128];
    if let Ok(decoded_raw) = token_primitives::base64_decode_into(data, &mut raw_b64_dec_buf) {
        assert_eq!(
            token_primitives::base64_encode(decoded_raw).as_bytes(),
            data
        );
    }

    if let Ok(fixed32) = token_primitives::base64url_decode_fixed::<32>(text) {
        assert_eq!(
            token_primitives::base64url_decode(text).as_deref(),
            Ok(fixed32.as_slice())
        );
        assert_eq!(token_primitives::base64url_encode(&fixed32), text);
    }
    if data.len() >= 32 {
        let mut b64_32_buf = [0u8; 43];
        let enc32 = token_primitives::base64url_encode_into(&data[..32], &mut b64_32_buf)
            .expect("43-byte buffer fits 32-byte base64url");
        assert_eq!(
            token_primitives::base64url_decode_fixed::<32>(enc32),
            Ok(data[..32].try_into().unwrap())
        );
    }

    // 2) Zero-allocation compute_hs256_mac_{length_prefixed,framed,pae} & pae_update
    let split1 = bounded.len() / 3;
    let split2 = (bounded.len() * 2) / 3;
    let prefix = &bounded[..split1];
    let part_a = &bounded[split1..split2];
    let part_b = &bounded[split2..];
    let pieces: [&[u8]; 2] = [part_a, part_b];

    let lp_mac_1 = token_primitives::compute_hs256_mac_length_prefixed(jws_key, &pieces);
    let lp_mac_2 = token_primitives::compute_hs256_mac_length_prefixed(jws_key, &pieces);
    assert_eq!(lp_mac_1, lp_mac_2);

    let framed_mac_1 = token_primitives::compute_hs256_mac_framed(jws_key, prefix, &pieces);
    let framed_mac_2 = token_primitives::compute_hs256_mac_framed(jws_key, prefix, &pieces);
    assert_eq!(framed_mac_1, framed_mac_2);

    let pae_mac = token_primitives::compute_hs256_mac_pae(jws_key, &pieces);
    let mut sha = sha2::Sha256::new();
    token_primitives::pae_update(&mut sha, &pieces);
    let pae_sha: [u8; 32] = sha.finalize().into();

    // 3) constant_time_dummy_work & constant_time_dummy_digest_eq
    assert!(!token_primitives::constant_time_dummy_work(part_a));
    let mut digest_bytes = [0u8; 32];
    let copy_len = bounded.len().min(32);
    digest_bytes[..copy_len].copy_from_slice(&bounded[..copy_len]);
    assert!(!token_primitives::constant_time_dummy_digest_eq(
        &token_primitives::CtDigest32::new(digest_bytes)
    ));
    assert!(!token_primitives::constant_time_dummy_digest_eq(
        &token_primitives::CtDigest32::new([0u8; 32])
    ));

    // 4) validate_pkce_verifier parity with derive_pkce_s256_challenge
    assert_eq!(
        token_primitives::validate_pkce_verifier(text).is_ok(),
        token_primitives::derive_pkce_s256_challenge(text).is_ok()
    );

    (pae_mac, pae_sha, pieces)
}

fn fuzz_token_primitives_jwt_and_temporal(
    data: &[u8],
    text: &str,
    raw_b64: &str,
    first_part: Option<&str>,
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    allowlist_policy: &token_primitives::JwtHeaderPolicy<'_>,
) {
    // 5) decode_jwt_header_into & validate_jwt_header_ref parity with owned decode/validate
    for candidate in [Some(text), Some(raw_b64), first_part]
        .into_iter()
        .flatten()
    {
        let mut hdr_buf = [0u8; token_primitives::MAX_DECODED_JWT_HEADER_BYTES];
        let borrowed = token_primitives::decode_jwt_header_into(candidate, &mut hdr_buf);
        let owned = token_primitives::decode_jwt_header(candidate);
        assert_eq!(borrowed.is_ok(), owned.is_ok());
        if let (Ok(hdr_ref), Ok(hdr_owned)) = (borrowed, owned) {
            assert_eq!(
                token_primitives::validate_jwt_header_ref(&hdr_ref, allowlist_policy).is_ok(),
                token_primitives::validate_jwt_header(&hdr_owned, allowlist_policy).is_ok()
            );
        }
    }

    // 6) decode_and_validate_jwt_claims, validate_jwt_leeway, validate_jwt_temporal_claims, verify_jwt_hs256
    assert!(matches!(
        policy.try_with_expected_iss(""),
        Err(token_primitives::JwtError::InvalidIssuer { .. })
    ));
    assert!(matches!(
        policy.try_with_expected_aud(""),
        Err(token_primitives::JwtError::InvalidAudience { .. })
    ));
    for claims_candidate in [text, raw_b64] {
        if let Ok(claims) =
            token_primitives::decode_and_validate_jwt_claims(claims_candidate, policy)
        {
            assert_verified_jwt_claims(&claims, policy);
        }
    }
    let mut u = Unstructured::new(data);
    if let (Ok(now), Ok(exp), Ok(exp_nbf_leeway), Ok(iat_leeway)) = (
        u.arbitrary::<u64>(),
        u.arbitrary::<u64>(),
        u.int_in_range(0..=35u64),
        u.int_in_range(0..=35u64),
    ) {
        let leeway_ok = token_primitives::validate_jwt_leeway(exp_nbf_leeway).is_ok();
        assert_eq!(
            leeway_ok,
            exp_nbf_leeway <= token_primitives::DEFAULT_JWT_MAX_LEEWAY_SECS
        );
        let iat = u.arbitrary::<Option<u64>>().ok().flatten();
        let nbf = u.arbitrary::<Option<u64>>().ok().flatten();
        let max_age = u
            .int_in_range(0..=token_primitives::MAX_ALLOWED_JWT_TOKEN_AGE_SECS + 5)
            .unwrap_or(token_primitives::DEFAULT_JWT_MAX_TOKEN_AGE_SECS);
        let temporal_claims = token_primitives::JwtTemporalClaims { iat, nbf, exp };
        if let Ok(temporal_policy) =
            token_primitives::JwtTemporalPolicy::new(now, exp_nbf_leeway, iat_leeway, max_age)
        {
            assert!(exp_nbf_leeway <= token_primitives::DEFAULT_JWT_MAX_LEEWAY_SECS);
            assert!(iat_leeway <= token_primitives::DEFAULT_JWT_MAX_LEEWAY_SECS);
            assert!((1..=token_primitives::MAX_ALLOWED_JWT_TOKEN_AGE_SECS).contains(&max_age));
            if token_primitives::validate_jwt_temporal_claims(&temporal_claims, &temporal_policy)
                .is_ok()
            {
                assert!(now < exp.saturating_add(exp_nbf_leeway));
            }
            let _ = temporal_policy.with_max_token_age(max_age);
        }
        let _ = token_primitives::JwtTemporalPolicy::with_uniform_leeway(now, exp_nbf_leeway);
        let _ = token_primitives::JwtTemporalPolicy::strict_exp_nbf(now, iat_leeway);
        if let Ok(val_policy) = token_primitives::JwtValidationPolicy::try_strict(
            policy.expected_iss(),
            policy.expected_aud(),
            Some("JWT"),
            now,
            exp_nbf_leeway,
            max_age,
        ) {
            let _ = val_policy.try_with_separate_leeways(exp_nbf_leeway, iat_leeway);
            let _ = val_policy.try_with_max_token_age(max_age);
            let _ = val_policy.try_with_pinned_kid(PINNED_KID);
        }
    }
    if let Ok(claims) = token_primitives::verify_jwt_hs256(text, jws_key, policy) {
        assert_verified_jwt_claims(&claims, policy);
    }

    // 7) Zero-allocation EdDSA surface fuzzing on raw text (one-shot and split-step proof paths)
    let surface_key = token_primitives::CanonicalEd25519Key::try_from_verifying_key(
        ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]).verifying_key(),
    )
    .expect("fixed Ed25519 test key is canonical");
    if let Ok(claims) = token_primitives::verify_jwt_eddsa(text, &surface_key, policy) {
        assert_verified_jwt_claims(&claims, policy);
    }
    if let Ok(parts) =
        token_primitives::split_jwt_parts(text, token_primitives::SignatureRequirement::Required)
        && let Ok(hdr) =
            token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), policy)
        && let Ok(claims) =
            token_primitives::verify_eddsa_signature_and_claims(parts, hdr, &surface_key, policy)
    {
        assert_verified_jwt_claims(&claims, policy);
    }
}

fn fuzz_eddsa_jwt_roundtrips(
    data: &[u8],
    policy: &tokens::JwtValidationPolicy<'_>,
    tampered_buf: &mut Vec<u8>,
) {
    let mut u = Unstructured::new(data);
    let Ok(sk_bytes) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    let Ok(verifying_key) =
        token_primitives::CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key())
    else {
        return;
    };
    let mut wrong_sk_bytes = sk_bytes;
    wrong_sk_bytes[0] ^= 0x01;
    let Ok(wrong_verifying_key) = token_primitives::CanonicalEd25519Key::try_from_verifying_key(
        ed25519_dalek::SigningKey::from_bytes(&wrong_sk_bytes).verifying_key(),
    ) else {
        return;
    };

    let sub = take_str(&mut u, 32);
    let fuzzed_kid = take_str(&mut u, 24);
    let flip_idx = u.arbitrary::<u8>().unwrap_or(0) as usize;

    let rt_claims = tokens::JwtClaims {
        sub,
        iss: policy.expected_iss().to_string(),
        aud: tokens::JwtAudience::Single(policy.expected_aud().to_string()),
        jti: Some("jti-eddsa-fuzz".to_string()),
        iat: Some(policy.now_unix().saturating_sub(10)),
        exp: policy.now_unix().saturating_add(300),
        nbf: Some(policy.now_unix().saturating_sub(5)),
    };
    let eddsa_policy = tokens::JwtValidationPolicy::try_strict(
        policy.expected_iss(),
        policy.expected_aud(),
        Some("JWT"),
        policy.now_unix(),
        30,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .expect("fixed EdDSA policy must be valid");

    // 1) sign_jwt_eddsa roundtrip (one-shot + split-step ValidatedJwtHeader)
    let tok = token_primitives::sign_jwt_eddsa(&signing_key, &rt_claims)
        .expect("sign_jwt_eddsa must succeed for valid claims");
    assert_eq!(
        token_primitives::verify_jwt_eddsa(tok.as_str(), &verifying_key, &eddsa_policy)
            .expect("verify_jwt_eddsa must accept valid token"),
        rt_claims
    );
    let parts = token_primitives::split_jwt_parts(
        tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("signed EdDSA token must split cleanly");
    let proof =
        token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &eddsa_policy)
            .expect("signed EdDSA header must validate");
    assert_eq!(
        token_primitives::verify_eddsa_signature_and_claims(
            parts,
            proof,
            &verifying_key,
            &eddsa_policy,
        )
        .expect("split-step EdDSA verification must succeed"),
        rt_claims
    );

    // 2) Wrong key, wrong typ, and tampered signature must fail closed
    assert_eq!(
        token_primitives::verify_jwt_eddsa(tok.as_str(), &wrong_verifying_key, &eddsa_policy),
        Err(token_primitives::JwtError::InvalidSignature)
    );
    let wrong_typ_policy = eddsa_policy
        .try_with_expected_typ(Some("at+jwt"))
        .expect("fixed at+jwt typ must be valid");
    assert!(matches!(
        token_primitives::verify_jwt_eddsa(tok.as_str(), &verifying_key, &wrong_typ_policy),
        Err(token_primitives::JwtError::InvalidTokenType { .. })
    ));
    fuzz_eddsa_split_step_cross_policy(
        &signing_key,
        &verifying_key,
        &rt_claims,
        &eddsa_policy,
        parts,
    );
    tampered_buf.clear();
    tampered_buf.extend_from_slice(tok.as_str().as_bytes());
    let sig_start = tok.as_str().rfind('.').map_or(0, |i| i + 1);
    if sig_start < tampered_buf.len() {
        let pos = sig_start + (flip_idx % (tampered_buf.len() - sig_start));
        tampered_buf[pos] = if tampered_buf[pos] == b'A' {
            b'B'
        } else {
            b'A'
        };
        if let Ok(tampered_str) = std::str::from_utf8(tampered_buf) {
            assert!(
                token_primitives::verify_jwt_eddsa(tampered_str, &verifying_key, &eddsa_policy)
                    .is_err()
            );
        }
    }

    fuzz_eddsa_kid_and_header_roundtrips(
        &signing_key,
        &verifying_key,
        &rt_claims,
        &eddsa_policy,
        tok.as_str(),
        &fuzzed_kid,
    );
}

fn fuzz_eddsa_kid_and_header_roundtrips(
    signing_key: &ed25519_dalek::SigningKey,
    verifying_key: &token_primitives::CanonicalEd25519Key,
    rt_claims: &tokens::JwtClaims,
    eddsa_policy: &tokens::JwtValidationPolicy<'_>,
    tok: &str,
    fuzzed_kid: &str,
) {
    // 3) sign_jwt_eddsa_with_kid + sign_jwt_eddsa_with_header(SafeJwtHeader::eddsa()) + cross-alg rejection
    let kid_tok = token_primitives::sign_jwt_eddsa_with_kid(signing_key, PINNED_KID, rt_claims)
        .expect("sign_jwt_eddsa_with_kid must succeed for safe kid");
    let pinned_policy = eddsa_policy
        .try_with_pinned_kid(PINNED_KID)
        .expect("fixed pinned kid must be valid");
    assert_eq!(
        token_primitives::verify_jwt_eddsa(kid_tok.as_str(), verifying_key, &pinned_policy)
            .expect("verify_jwt_eddsa must accept pinned kid"),
        *rt_claims
    );
    let safe_eddsa_hdr = tokens::SafeJwtHeader::eddsa()
        .with_kid(PINNED_KID)
        .expect("pinned kid is valid")
        .with_typ("at+jwt")
        .expect("at+jwt is valid typ");
    let hdr_tok =
        token_primitives::sign_jwt_eddsa_with_header(signing_key, &safe_eddsa_hdr, rt_claims)
            .expect("sign_jwt_eddsa_with_header must succeed for SafeJwtHeader::eddsa()");
    assert_eq!(
        token_primitives::verify_jwt_eddsa(
            hdr_tok.as_str(),
            verifying_key,
            &pinned_policy
                .try_with_expected_typ(Some("at+jwt"))
                .expect("fixed at+jwt typ must be valid"),
        )
        .expect("verify_jwt_eddsa must accept SafeJwtHeader::eddsa() token"),
        *rt_claims
    );
    assert!(matches!(
        token_primitives::sign_jwt_eddsa_with_header(
            signing_key,
            &tokens::SafeJwtHeader::hs256(),
            rt_claims,
        ),
        Err(token_primitives::JwtError::DisallowedAlgorithm(_))
    ));
    assert_eq!(
        token_primitives::verify_jwt_eddsa(tok, verifying_key, &pinned_policy),
        Err(token_primitives::JwtError::MissingKeyId)
    );
    let other_pin = eddsa_policy
        .try_with_pinned_kid("other-kid")
        .expect("fixed other-kid must be valid");
    assert!(matches!(
        token_primitives::verify_jwt_eddsa(kid_tok.as_str(), verifying_key, &other_pin),
        Err(token_primitives::JwtError::UnpinnedKeyId { .. })
    ));

    let fuzzed_kid_res =
        token_primitives::sign_jwt_eddsa_with_kid(signing_key, fuzzed_kid, rt_claims);
    assert_eq!(
        fuzzed_kid_res.is_ok(),
        token_primitives::validate_safe_kid(fuzzed_kid).is_ok()
    );
}

fn fuzz_eddsa_split_step_cross_policy(
    signing_key: &ed25519_dalek::SigningKey,
    verifying_key: &token_primitives::CanonicalEd25519Key,
    rt_claims: &tokens::JwtClaims,
    eddsa_policy: &tokens::JwtValidationPolicy<'_>,
    parts: token_primitives::SplitJwtParts<'_>,
) {
    let wrong_typ_policy = eddsa_policy
        .try_with_expected_typ(Some("at+jwt"))
        .expect("fixed at+jwt typ must be valid");
    let bootstrap_policy = eddsa_policy
        .try_with_expected_typ(None)
        .expect("clearing expected_typ must succeed");
    let bootstrap_proof =
        token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &bootstrap_policy)
            .expect("bootstrap header validation must succeed");
    assert_eq!(bootstrap_proof.typ(), Some("JWT"));
    assert!(matches!(
        token_primitives::verify_eddsa_signature_and_claims(
            parts,
            bootstrap_proof,
            verifying_key,
            &wrong_typ_policy,
        ),
        Err(token_primitives::JwtError::InvalidTokenType { .. })
    ));

    let allowed_jku = [
        token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
            "auth.example.internal",
        )
        .expect("static authority parses"),
    ];
    let jku_header = token_primitives::JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        kid: None,
        jku: Some("https://auth.example.internal/jwks.json".to_string()),
        x5u: None,
        crit: None,
    };
    let jku_tok = token_primitives::sign_jws_compact::<64, _, _>(&jku_header, rt_claims, |inp| {
        ed25519_dalek::Signer::sign(signing_key, inp).to_bytes()
    })
    .expect("sign_jws_compact with jku header must succeed");
    let jku_parts = token_primitives::split_jwt_parts(
        jku_tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("jku token must split cleanly");
    let jku_phase1_policy = eddsa_policy.with_allowed_jku_hosts(&allowed_jku);
    let jku_proof = token_primitives::ValidatedJwtHeader::validate_eddsa(
        jku_parts.header_b64(),
        &jku_phase1_policy,
    )
    .expect("phase-1 jku header must validate");
    assert_eq!(
        token_primitives::verify_eddsa_signature_and_claims(
            jku_parts,
            jku_proof,
            verifying_key,
            eddsa_policy,
        ),
        Err(token_primitives::JwtError::UntrustedKeyUrl)
    );
}

fn fuzz_token_primitives_roundtrips(
    bounded: &[u8],
    pieces: &[&[u8]; 2],
    pae_mac: token_primitives::CtDigest32,
    pae_sha: [u8; 32],
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
) {
    use sha2::Digest;

    let b64_std = token_primitives::base64_encode(bounded);
    let mut b64_dec_buf = [0u8; 64];
    let b64_dec = token_primitives::base64_decode_into(b64_std.as_bytes(), &mut b64_dec_buf)
        .expect("base64_decode_into must roundtrip base64_encode");
    assert_eq!(b64_dec, bounded);

    let hex_str = token_primitives::try_hex_encode(bounded)
        .expect("bounded slice must hex-encode within memory limits");
    assert_eq!(hex_str.len(), bounded.len() * 2);
    assert!(
        hex_str
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    let pae_bytes = token_primitives::pae_encode(pieces).expect("bounded PAE fits in usize");
    assert_eq!(
        pae_mac,
        token_primitives::compute_hs256_mac(jws_key, &pae_bytes)
    );
    assert_eq!(
        pae_sha.as_slice(),
        sha2::Sha256::digest(&pae_bytes).as_slice()
    );

    let safe_hdr = tokens::SafeJwtHeader::hs256()
        .with_kid(PINNED_KID)
        .expect("pinned kid is valid");
    let rt_claims = tokens::JwtClaims {
        sub: "fuzz-sub".to_string(),
        iss: policy.expected_iss().to_string(),
        aud: tokens::JwtAudience::Single(policy.expected_aud().to_string()),
        jti: None,
        iat: Some(policy.now_unix().saturating_sub(10)),
        exp: policy.now_unix().saturating_add(300),
        nbf: Some(policy.now_unix().saturating_sub(5)),
    };
    let signed = token_primitives::sign_jwt_hs256_with_header(jws_key, &safe_hdr, &rt_claims)
        .expect("sign_jwt_hs256_with_header must succeed for valid SafeJwtHeader");
    assert_eq!(
        token_primitives::verify_jwt_hs256(signed.as_str(), jws_key, policy)
            .expect("verify_jwt_hs256 must accept token signed by sign_jwt_hs256_with_header"),
        rt_claims
    );
}
