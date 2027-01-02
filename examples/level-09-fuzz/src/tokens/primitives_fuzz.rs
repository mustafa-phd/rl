//! أهداف الاختبار العشوائي الموسَّعة لبدائيات `token_primitives` و`EdDSA JWT`.

use super::TokenFuzzBranchCoverage;
use super::jws_paseto::{PINNED_KID, assert_verified_jwt_claims};
use super::scratch::{TokenFuzzScratch, set_str, take_bounded_str_into};
use crate::assert_ok;
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;

pub(super) fn fuzz_token_primitives_extended(
    data: &[u8],
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    allowlist_policy: &token_primitives::JwtHeaderPolicy<'_>,
    scratch: &mut TokenFuzzScratch,
    coverage: &mut TokenFuzzBranchCoverage,
) {
    let bounded = data.get(..data.len().min(64)).unwrap_or(data);
    let (pae_mac, pae_sha, pieces) = {
        let text = scratch.text.as_str();
        let raw_b64 = assert_ok(
            std::str::from_utf8(&scratch.raw_b64),
            "base64url-encoded scratch buffer is valid UTF-8",
        );
        let first_part = tokens::split_jwt_parts(text, tokens::SignatureRequirement::AllowEmpty)
            .ok()
            .map(|parts| parts.header_b64());
        let zero_alloc = fuzz_token_primitives_zero_alloc(data, text, bounded, jws_key);
        fuzz_token_primitives_jwt_and_temporal(
            data,
            text,
            raw_b64,
            first_part,
            jws_key,
            policy,
            allowlist_policy,
        );
        zero_alloc
    };
    if data.len() >= 36 {
        coverage.primitives_roundtrips_ran = true;
        coverage.eddsa_roundtrips_ran = true;
        fuzz_token_primitives_roundtrips(
            bounded,
            &pieces,
            pae_mac,
            pae_sha,
            jws_key,
            policy,
            &mut scratch.primitives_rt_claims,
        );
        fuzz_eddsa_jwt_roundtrips(data, policy, scratch);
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
    if let Some(first32) = data.get(..32) {
        let mut b64_32_buf = [0u8; 43];
        let enc32 = assert_ok(
            token_primitives::base64url_encode_into(first32, &mut b64_32_buf),
            "43-byte buffer fits 32-byte base64url",
        );
        let expected: [u8; 32] = assert_ok(first32.try_into(), "32-byte slice");
        assert_eq!(
            token_primitives::base64url_decode_fixed::<32>(enc32),
            Ok(expected)
        );
    }

    // 2) Zero-allocation compute_hs256_mac_{length_prefixed,framed,pae} & pae_update
    let split1 = bounded.len() / 3;
    let split2 = (bounded.len() * 2) / 3;
    let prefix = bounded.get(..split1).unwrap_or(&[]);
    let part_a = bounded.get(split1..split2).unwrap_or(&[]);
    let part_b = bounded.get(split2..).unwrap_or(&[]);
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
    if let (Some(dst), Some(src)) = (digest_bytes.get_mut(..copy_len), bounded.get(..copy_len)) {
        dst.copy_from_slice(src);
    }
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
    let mut unstructured = Unstructured::new(data);
    if let (Ok(now), Ok(exp), Ok(exp_nbf_leeway), Ok(iat_leeway)) = (
        unstructured.arbitrary::<u64>(),
        unstructured.arbitrary::<u64>(),
        unstructured.int_in_range(0..=35u64),
        unstructured.int_in_range(0..=35u64),
    ) {
        let leeway_ok = token_primitives::validate_jwt_leeway(exp_nbf_leeway).is_ok();
        assert_eq!(
            leeway_ok,
            exp_nbf_leeway <= token_primitives::DEFAULT_JWT_MAX_LEEWAY_SECS
        );
        let iat = unstructured.arbitrary::<Option<u64>>().ok().flatten();
        let nbf = unstructured.arbitrary::<Option<u64>>().ok().flatten();
        let max_age = unstructured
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
    if let Ok(claims) = tokens::verify_jwt_hs256(text, jws_key, policy) {
        assert_verified_jwt_claims(&claims, policy);
    }

    // 7) Zero-allocation EdDSA surface fuzzing on raw text (one-shot and split-step proof paths)
    let surface_key = assert_ok(
        tokens::CanonicalEd25519Key::try_from_verifying_key(
            ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]).verifying_key(),
        ),
        "fixed Ed25519 test key is canonical",
    );
    if let Ok(claims) = tokens::verify_jwt_eddsa(text, &surface_key, policy) {
        assert_verified_jwt_claims(&claims, policy);
    }
    if let Ok(parts) = tokens::split_jwt_parts(text, tokens::SignatureRequirement::Required)
        && let Ok(hdr) = tokens::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), policy)
        && let Ok(claims) =
            tokens::verify_eddsa_signature_and_claims(parts, hdr, &surface_key, policy)
    {
        assert_verified_jwt_claims(&claims, policy);
    }
}

fn fuzz_eddsa_jwt_roundtrips(
    data: &[u8],
    policy: &tokens::JwtValidationPolicy<'_>,
    scratch: &mut TokenFuzzScratch,
) {
    let mut unstructured = Unstructured::new(data);
    let Ok(sk_bytes) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    let Ok(verifying_key) =
        tokens::CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key())
    else {
        return;
    };
    let mut wrong_sk_bytes = sk_bytes;
    wrong_sk_bytes[0] ^= 0x01;
    let Ok(wrong_verifying_key) = tokens::CanonicalEd25519Key::try_from_verifying_key(
        ed25519_dalek::SigningKey::from_bytes(&wrong_sk_bytes).verifying_key(),
    ) else {
        return;
    };

    take_bounded_str_into(&mut unstructured, 32, &mut scratch.eddsa_claims.sub);
    take_bounded_str_into(&mut unstructured, 24, &mut scratch.eddsa_fuzzed_kid);
    let flip_idx = unstructured.arbitrary::<u8>().unwrap_or(0) as usize;

    set_str(&mut scratch.eddsa_claims.iss, policy.expected_iss());
    if let tokens::JwtAudience::Single(aud) = &mut scratch.eddsa_claims.aud {
        set_str(aud, policy.expected_aud());
    }
    set_str(
        scratch.eddsa_claims.jti.get_or_insert_with(String::new),
        "jti-eddsa-fuzz",
    );
    scratch.eddsa_claims.iat = Some(policy.now_unix().saturating_sub(10));
    scratch.eddsa_claims.exp = policy.now_unix().saturating_add(300);
    scratch.eddsa_claims.nbf = Some(policy.now_unix().saturating_sub(5));

    let rt_claims = &scratch.eddsa_claims;
    let eddsa_policy = assert_ok(
        tokens::JwtValidationPolicy::try_strict(
            policy.expected_iss(),
            policy.expected_aud(),
            Some("JWT"),
            policy.now_unix(),
            30,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        ),
        "fixed EdDSA policy must be valid",
    );

    // 1) sign_jwt_eddsa roundtrip (one-shot + split-step ValidatedJwtHeader)
    let tok = assert_ok(
        tokens::sign_jwt_eddsa(&signing_key, rt_claims),
        "sign_jwt_eddsa must succeed for valid claims",
    );
    assert_eq!(
        assert_ok(
            tokens::verify_jwt_eddsa(tok.as_str(), &verifying_key, &eddsa_policy),
            "verify_jwt_eddsa must accept valid token"
        ),
        *rt_claims
    );
    let parts = assert_ok(
        tokens::split_jwt_parts(tok.as_str(), tokens::SignatureRequirement::Required),
        "signed EdDSA token must split cleanly",
    );
    let proof = assert_ok(
        tokens::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &eddsa_policy),
        "signed EdDSA header must validate",
    );
    assert_eq!(
        assert_ok(
            tokens::verify_eddsa_signature_and_claims(parts, proof, &verifying_key, &eddsa_policy),
            "split-step EdDSA verification must succeed"
        ),
        *rt_claims
    );

    // 2) Wrong key, wrong typ, and tampered signature must fail closed
    assert_eq!(
        tokens::verify_jwt_eddsa(tok.as_str(), &wrong_verifying_key, &eddsa_policy),
        Err(tokens::JwtError::InvalidSignature)
    );
    let wrong_typ_policy = assert_ok(
        eddsa_policy.try_with_expected_typ(Some("at+jwt")),
        "fixed at+jwt typ must be valid",
    );
    assert!(matches!(
        tokens::verify_jwt_eddsa(tok.as_str(), &verifying_key, &wrong_typ_policy),
        Err(tokens::JwtError::InvalidTokenType { .. })
    ));
    fuzz_eddsa_split_step_cross_policy(
        &signing_key,
        &verifying_key,
        rt_claims,
        &eddsa_policy,
        parts,
        &mut scratch.eddsa_jku_header,
    );
    scratch.tampered_eddsa.clear();
    scratch
        .tampered_eddsa
        .extend_from_slice(tok.as_str().as_bytes());
    let sig_start = tok.as_str().rfind('.').map_or(0, |dot_idx| dot_idx + 1);
    if sig_start < scratch.tampered_eddsa.len() {
        let pos = sig_start + (flip_idx % (scratch.tampered_eddsa.len() - sig_start));
        if let Some(slot) = scratch.tampered_eddsa.get_mut(pos) {
            *slot = if *slot == b'A' { b'B' } else { b'A' };
        }
        if let Ok(tampered_str) = std::str::from_utf8(&scratch.tampered_eddsa) {
            assert!(tokens::verify_jwt_eddsa(tampered_str, &verifying_key, &eddsa_policy).is_err());
        }
    }

    fuzz_eddsa_kid_and_header_roundtrips(
        &signing_key,
        &verifying_key,
        rt_claims,
        &eddsa_policy,
        tok.as_str(),
        scratch.eddsa_fuzzed_kid.as_str(),
    );
}

fn fuzz_eddsa_kid_and_header_roundtrips(
    signing_key: &ed25519_dalek::SigningKey,
    verifying_key: &tokens::CanonicalEd25519Key,
    rt_claims: &tokens::JwtClaims,
    eddsa_policy: &tokens::JwtValidationPolicy<'_>,
    tok: &str,
    fuzzed_kid: &str,
) {
    // 3) sign_jwt_eddsa_with_kid + sign_jwt_eddsa_with_header(SafeJwtHeader::eddsa()) + cross-alg rejection
    let kid_tok = assert_ok(
        tokens::sign_jwt_eddsa_with_kid(signing_key, PINNED_KID, rt_claims),
        "sign_jwt_eddsa_with_kid must succeed for safe kid",
    );
    let pinned_policy = assert_ok(
        eddsa_policy.try_with_pinned_kid(PINNED_KID),
        "fixed pinned kid must be valid",
    );
    assert_eq!(
        assert_ok(
            tokens::verify_jwt_eddsa(kid_tok.as_str(), verifying_key, &pinned_policy),
            "verify_jwt_eddsa must accept pinned kid"
        ),
        *rt_claims
    );
    let safe_eddsa_with_kid = assert_ok(
        tokens::SafeJwtHeader::eddsa().with_kid(PINNED_KID),
        "pinned kid is valid",
    );
    let safe_eddsa_hdr = assert_ok(
        safe_eddsa_with_kid.with_typ("at+jwt"),
        "at+jwt is valid typ",
    );
    let hdr_tok = assert_ok(
        tokens::sign_jwt_eddsa_with_header(signing_key, &safe_eddsa_hdr, rt_claims),
        "sign_jwt_eddsa_with_header must succeed for SafeJwtHeader::eddsa()",
    );
    let at_jwt_pinned_policy = assert_ok(
        pinned_policy.try_with_expected_typ(Some("at+jwt")),
        "fixed at+jwt typ must be valid",
    );
    assert_eq!(
        assert_ok(
            tokens::verify_jwt_eddsa(hdr_tok.as_str(), verifying_key, &at_jwt_pinned_policy),
            "verify_jwt_eddsa must accept SafeJwtHeader::eddsa() token"
        ),
        *rt_claims
    );
    assert!(matches!(
        tokens::sign_jwt_eddsa_with_header(signing_key, &tokens::SafeJwtHeader::hs256(), rt_claims),
        Err(tokens::JwtError::DisallowedAlgorithm(_))
    ));
    assert_eq!(
        tokens::verify_jwt_eddsa(tok, verifying_key, &pinned_policy),
        Err(tokens::JwtError::MissingKeyId)
    );
    let other_pin = assert_ok(
        eddsa_policy.try_with_pinned_kid("other-kid"),
        "fixed other-kid must be valid",
    );
    assert!(matches!(
        tokens::verify_jwt_eddsa(kid_tok.as_str(), verifying_key, &other_pin),
        Err(tokens::JwtError::UnpinnedKeyId { .. })
    ));

    let fuzzed_kid_res = tokens::sign_jwt_eddsa_with_kid(signing_key, fuzzed_kid, rt_claims);
    assert_eq!(
        fuzzed_kid_res.is_ok(),
        token_primitives::validate_safe_kid(fuzzed_kid).is_ok()
    );
}

fn fuzz_eddsa_split_step_cross_policy(
    signing_key: &ed25519_dalek::SigningKey,
    verifying_key: &tokens::CanonicalEd25519Key,
    rt_claims: &tokens::JwtClaims,
    eddsa_policy: &tokens::JwtValidationPolicy<'_>,
    parts: tokens::SplitJwtParts<'_>,
    jku_header: &mut tokens::JwtHeader,
) {
    let wrong_typ_policy = assert_ok(
        eddsa_policy.try_with_expected_typ(Some("at+jwt")),
        "fixed at+jwt typ must be valid",
    );
    let bootstrap_policy = assert_ok(
        eddsa_policy.try_with_expected_typ(None),
        "clearing expected_typ must succeed",
    );
    let bootstrap_proof = assert_ok(
        tokens::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &bootstrap_policy),
        "bootstrap header validation must succeed",
    );
    assert_eq!(bootstrap_proof.typ(), Some("JWT"));
    assert!(matches!(
        tokens::verify_eddsa_signature_and_claims(
            parts,
            bootstrap_proof,
            verifying_key,
            &wrong_typ_policy,
        ),
        Err(tokens::JwtError::InvalidTokenType { .. })
    ));

    let allowed_jku = [assert_ok(
        token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
            "auth.example.internal",
        ),
        "static authority parses",
    )];
    set_str(&mut jku_header.alg, "EdDSA");
    set_str(jku_header.typ.get_or_insert_with(String::new), "JWT");
    jku_header.kid = None;
    set_str(
        jku_header.jku.get_or_insert_with(String::new),
        "https://auth.example.internal/jwks.json",
    );
    jku_header.x5u = None;
    jku_header.crit = None;
    let jku_tok = assert_ok(
        token_primitives::sign_jws_compact::<64, _, _>(jku_header, rt_claims, |inp| {
            ed25519_dalek::Signer::sign(signing_key, inp).to_bytes()
        }),
        "sign_jws_compact with jku header must succeed",
    );
    let jku_parts = assert_ok(
        tokens::split_jwt_parts(jku_tok.as_str(), tokens::SignatureRequirement::Required),
        "jku token must split cleanly",
    );
    let jku_phase1_policy = eddsa_policy.with_allowed_jku_hosts(&allowed_jku);
    let jku_proof = assert_ok(
        tokens::ValidatedJwtHeader::validate_eddsa(jku_parts.header_b64(), &jku_phase1_policy),
        "phase-1 jku header must validate",
    );
    assert_eq!(
        tokens::verify_eddsa_signature_and_claims(
            jku_parts,
            jku_proof,
            verifying_key,
            eddsa_policy,
        ),
        Err(tokens::JwtError::UntrustedKeyUrl)
    );
}

fn fuzz_token_primitives_roundtrips(
    bounded: &[u8],
    pieces: &[&[u8]; 2],
    pae_mac: token_primitives::CtDigest32,
    pae_sha: [u8; 32],
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    rt_claims: &mut tokens::JwtClaims,
) {
    use sha2::Digest;

    let b64_std = token_primitives::base64_encode(bounded);
    let mut b64_dec_buf = [0u8; 64];
    let b64_dec = assert_ok(
        token_primitives::base64_decode_into(b64_std.as_bytes(), &mut b64_dec_buf),
        "base64_decode_into must roundtrip base64_encode",
    );
    assert_eq!(b64_dec, bounded);

    let hex_str = assert_ok(
        token_primitives::try_hex_encode(bounded),
        "bounded slice must hex-encode within memory limits",
    );
    assert_eq!(hex_str.len(), bounded.len() * 2);
    assert!(
        hex_str
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );

    let pae_bytes = assert_ok(
        token_primitives::pae_encode(pieces),
        "bounded PAE fits in usize",
    );
    assert_eq!(
        pae_mac,
        token_primitives::compute_hs256_mac(jws_key, &pae_bytes)
    );
    assert_eq!(
        pae_sha.as_slice(),
        sha2::Sha256::digest(&pae_bytes).as_slice()
    );

    let safe_hdr = assert_ok(
        tokens::SafeJwtHeader::hs256().with_kid(PINNED_KID),
        "pinned kid is valid",
    );
    set_str(&mut rt_claims.sub, "fuzz-sub");
    set_str(&mut rt_claims.iss, policy.expected_iss());
    if let tokens::JwtAudience::Single(aud) = &mut rt_claims.aud {
        set_str(aud, policy.expected_aud());
    }
    rt_claims.jti = None;
    rt_claims.iat = Some(policy.now_unix().saturating_sub(10));
    rt_claims.exp = policy.now_unix().saturating_add(300);
    rt_claims.nbf = Some(policy.now_unix().saturating_sub(5));
    let signed = assert_ok(
        tokens::sign_jwt_hs256_with_header(jws_key, &safe_hdr, rt_claims),
        "sign_jwt_hs256_with_header must succeed for valid SafeJwtHeader",
    );
    assert_eq!(
        assert_ok(
            tokens::verify_jwt_hs256(signed.as_str(), jws_key, policy),
            "verify_jwt_hs256 must accept token signed by sign_jwt_hs256_with_header"
        ),
        *rt_claims
    );
}
