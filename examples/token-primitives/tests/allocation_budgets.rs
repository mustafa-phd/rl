use std::borrow::Cow;

use rl_alloc_counter::{AllocDelta, CountingAllocator, assert_zero_allocs};
use token_primitives::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES,
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
    DEFAULT_MAX_JWT_TOKEN_BYTES, DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    Hs256Key, HttpsUrl, InlineLabel, JwtAudience, JwtClaims, JwtError, JwtHeader, JwtHeaderPolicy,
    JwtValidationPolicy, MAX_DECODED_JWT_HEADER_BYTES, MinLenSecret, PASETO_V4_LOCAL_HEADER,
    PasetoLocalKey, PrimitiveError, SafeJwtHeader, SignatureRequirement, ValidatedAuthority,
    base64url_decode_fixed, base64url_decoded_len_validated, base64url_encode, compute_hs256_mac,
    compute_hs256_mac_framed, compute_hs256_mac_length_prefixed, compute_hs256_mac_pae,
    decode_and_validate_jwt_claims, decode_jwt_header, decode_jwt_header_into,
    derive_pkce_s256_challenge, hex_encode_into, is_allowed_https_url,
    is_allowed_https_url_with_ports, open_paseto_v4_local, open_paseto_v4_local_into,
    seal_paseto_v4_local, seal_paseto_v4_local_into, sign_jws_compact, sign_jwt_hs256,
    split_jwt_parts, validate_jwt_header, validate_jwt_header_ref, verify_jwt_hs256,
    verify_pkce_s256,
};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

fn assert_streaming_macs_zero_allocs() {
    let key_32 = Hs256Key::new([0x42u8; 32]);
    let key_131 = MinLenSecret::<32>::try_new(vec![0xAAu8; 131]).unwrap();
    let pieces: [&[u8]; 4] = [b"v4.local.", b"nonce-bytes", b"ciphertext", b"footer"];
    let prefix = 1_760_000_000i64.to_be_bytes();

    let (mac1, delta1) = measure_allocs(|| compute_hs256_mac(&key_32, b"header.payload"));
    assert_eq!(
        delta1,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );

    let (mac2, delta2) = measure_allocs(|| compute_hs256_mac(&key_131, b"header.payload"));
    assert_eq!(
        delta2,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );
    assert_ne!(mac1, mac2);

    let (_lp_mac, delta_lp) =
        measure_allocs(|| compute_hs256_mac_length_prefixed(&key_32, &pieces));
    assert_eq!(
        delta_lp,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );

    let (_pae_mac, delta_pae) = measure_allocs(|| compute_hs256_mac_pae(&key_32, &pieces));
    assert_eq!(
        delta_pae,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );

    let (_framed_mac, delta_framed) =
        measure_allocs(|| compute_hs256_mac_framed(&key_32, &prefix, &pieces));
    assert_eq!(
        delta_framed,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );
}

fn assert_base64url_decode_fixed_zero_allocs() {
    let raw = [0x5Au8; 32];
    let encoded = base64url_encode(&raw);

    let (ok_res, ok_delta) = measure_allocs(|| base64url_decode_fixed::<32>(&encoded));
    assert_eq!(ok_res, Ok(raw));
    assert_eq!(
        ok_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );

    let (wrong_len_res, wrong_len_delta) = measure_allocs(|| base64url_decode_fixed::<32>("AAAA"));
    assert_eq!(
        wrong_len_res,
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: 3,
        })
    );
    assert_eq!(
        wrong_len_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );

    let (bad_res, bad_delta) = measure_allocs(|| base64url_decode_fixed::<32>("not!base64url"));
    assert_eq!(bad_res, Err(PrimitiveError::InvalidBase64Url));
    assert_eq!(
        bad_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );

    let one_mib = "A".repeat(1024 * 1024);
    let (huge_res, huge_delta) = measure_allocs(|| base64url_decode_fixed::<32>(&one_mib));
    assert_eq!(
        huge_res,
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: (1024 * 1024 / 4) * 3,
        })
    );
    assert_eq!(huge_delta, AllocDelta::ZERO);
}

fn assert_paseto_v4_local_constant_allocs() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    let nonce = [0x12u8; 32];
    let payload = br#"{"sub":"user-42","scope":"read:orders"}"#;
    let footer = br#"{"kid":"k4.lid.1"}"#;
    let implicit = b"tenant=acme";

    let (tok_no_footer, seal_no_footer_delta) = measure_allocs(|| {
        seal_paseto_v4_local(
            &key,
            token_primitives::PasetoLocalOutboundNonce::from_bytes(nonce),
            payload,
            b"",
            implicit,
        )
    });
    let tok_no_footer = tok_no_footer.expect("seal without footer should succeed");
    assert_eq!(
        seal_no_footer_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "seal_paseto_v4_local without footer should use 1 allocation: {seal_no_footer_delta:?}"
    );

    let (tok_with_footer, seal_with_footer_delta) = measure_allocs(|| {
        seal_paseto_v4_local(
            &key,
            token_primitives::PasetoLocalOutboundNonce::from_bytes(nonce),
            payload,
            footer,
            implicit,
        )
    });
    let tok_with_footer = tok_with_footer.expect("seal with footer should succeed");
    assert_eq!(
        seal_with_footer_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "seal_paseto_v4_local with footer should use 1 allocation: {seal_with_footer_delta:?}"
    );

    let (opened_no_footer, open_no_footer_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, tok_no_footer.as_str(), implicit));
    let (pt_no_footer, f_no_footer) = opened_no_footer.expect("open without footer should succeed");
    assert_eq!(pt_no_footer.as_bytes(), payload);
    assert!(f_no_footer.is_empty());
    assert_eq!(
        open_no_footer_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "open_paseto_v4_local without footer should use 1 allocation: {open_no_footer_delta:?}"
    );

    let (opened_with_footer, open_with_footer_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, tok_with_footer.as_str(), implicit));
    let (pt_with_footer, f_with_footer) =
        opened_with_footer.expect("open with footer should succeed");
    assert_eq!(pt_with_footer.as_bytes(), payload);
    assert_eq!(f_with_footer, footer);
    assert_eq!(
        open_with_footer_delta,
        AllocDelta {
            allocs: 2,
            reallocs: 0
        },
        "open_paseto_v4_local with footer should use 2 allocations: {open_with_footer_delta:?}"
    );

    // Caller-buffered `_into` APIs must achieve AllocDelta::ZERO for session tokens with & without footer.
    let mut tok_buf_no_footer = [0u8; 512];
    let (sealed_no_footer_len, seal_into_no_footer_delta) = measure_allocs(|| {
        seal_paseto_v4_local_into(
            &key,
            token_primitives::PasetoLocalOutboundNonce::from_bytes(nonce),
            payload,
            b"",
            implicit,
            &mut tok_buf_no_footer,
        )
        .map(str::len)
    });
    let sealed_no_footer_len =
        sealed_no_footer_len.expect("seal_paseto_v4_local_into without footer should succeed");
    assert_eq!(
        seal_into_no_footer_delta,
        AllocDelta::ZERO,
        "seal_paseto_v4_local_into without footer must allocate 0 bytes: {seal_into_no_footer_delta:?}"
    );
    let sealed_no_footer_str =
        std::str::from_utf8(&tok_buf_no_footer[..sealed_no_footer_len]).unwrap();
    assert_eq!(sealed_no_footer_str, tok_no_footer.as_str());

    let mut tok_buf_with_footer = [0u8; 512];
    let (sealed_with_footer_len, seal_into_with_footer_delta) = measure_allocs(|| {
        seal_paseto_v4_local_into(
            &key,
            token_primitives::PasetoLocalOutboundNonce::from_bytes(nonce),
            payload,
            footer,
            implicit,
            &mut tok_buf_with_footer,
        )
        .map(str::len)
    });
    let sealed_with_footer_len =
        sealed_with_footer_len.expect("seal_paseto_v4_local_into with footer should succeed");
    assert_eq!(
        seal_into_with_footer_delta,
        AllocDelta::ZERO,
        "seal_paseto_v4_local_into with footer must allocate 0 bytes: {seal_into_with_footer_delta:?}"
    );
    let sealed_with_footer_str =
        std::str::from_utf8(&tok_buf_with_footer[..sealed_with_footer_len]).unwrap();
    assert_eq!(sealed_with_footer_str, tok_with_footer.as_str());

    let mut pt_out = [0u8; 256];
    let mut ft_out = [0u8; 128];
    let (open_into_no_footer_lens, open_into_no_footer_delta) = measure_allocs(|| {
        open_paseto_v4_local_into(
            &key,
            sealed_no_footer_str,
            implicit,
            &mut pt_out,
            &mut ft_out,
        )
        .map(|(pt, ft)| (pt.len(), ft.len()))
    });
    let (pt_len, ft_len) =
        open_into_no_footer_lens.expect("open_paseto_v4_local_into without footer should succeed");
    assert_eq!(&pt_out[..pt_len], payload);
    assert_eq!(ft_len, 0);
    assert_eq!(
        open_into_no_footer_delta,
        AllocDelta::ZERO,
        "open_paseto_v4_local_into without footer must allocate 0 bytes: {open_into_no_footer_delta:?}"
    );

    let (open_into_with_footer_lens, open_into_with_footer_delta) = measure_allocs(|| {
        open_paseto_v4_local_into(
            &key,
            sealed_with_footer_str,
            implicit,
            &mut pt_out,
            &mut ft_out,
        )
        .map(|(pt, ft)| (pt.len(), ft.len()))
    });
    let (pt_len, ft_len) =
        open_into_with_footer_lens.expect("open_paseto_v4_local_into with footer should succeed");
    assert_eq!(&pt_out[..pt_len], payload);
    assert_eq!(&ft_out[..ft_len], footer);
    assert_eq!(
        open_into_with_footer_delta,
        AllocDelta::ZERO,
        "open_paseto_v4_local_into with footer must allocate 0 bytes: {open_into_with_footer_delta:?}"
    );

    // Pre-auth rejection on open_paseto_v4_local_into must also allocate 0 bytes.
    let wrong_key = PasetoLocalKey::new([0x88u8; 32]);
    let (bad_into_res, bad_into_delta) = measure_allocs(|| {
        open_paseto_v4_local_into(
            &wrong_key,
            sealed_with_footer_str,
            implicit,
            &mut pt_out,
            &mut ft_out,
        )
        .map(|(pt, ft)| (pt.len(), ft.len()))
    });
    assert_eq!(bad_into_res, Err(PrimitiveError::PasetoDecryptionFailed));
    assert_eq!(bad_into_delta, AllocDelta::ZERO);
}

fn assert_open_paseto_v4_local_pre_auth_zero_allocs() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    let wrong_key = PasetoLocalKey::new([0x88u8; 32]);
    let nonce = [0x34u8; 32];
    let payload = br#"{"sub":"user-42","scope":"read:orders"}"#;
    let footer = br#"{"kid":"k4.lid.1"}"#;
    let implicit = b"tenant=acme";

    let valid_token = seal_paseto_v4_local(
        &key,
        token_primitives::PasetoLocalOutboundNonce::from_bytes(nonce),
        payload,
        footer,
        implicit,
    )
    .expect("seal_paseto_v4_local should succeed");

    // 1. Forged token (valid 96-byte body with random tag) must reject with 0 allocations.
    let forged_body = base64url_encode(&[0xEEu8; 96]);
    let forged_token = format!("{PASETO_V4_LOCAL_HEADER}{forged_body}");
    let (forged_res, forged_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, &forged_token, implicit));
    assert_eq!(
        forged_res.unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );
    assert_eq!(
        forged_delta,
        AllocDelta::ZERO,
        "forged PASETO token must reject with 0 allocations: {forged_delta:?}"
    );

    // 2. Wrong key must reject with 0 allocations.
    let (wrong_key_res, wrong_key_delta) =
        measure_allocs(|| open_paseto_v4_local(&wrong_key, valid_token.as_str(), implicit));
    assert_eq!(
        wrong_key_res.unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );
    assert_eq!(
        wrong_key_delta,
        AllocDelta::ZERO,
        "wrong-key PASETO token must reject with 0 allocations: {wrong_key_delta:?}"
    );

    // 3. Short body (< 64 decoded bytes) must reject in O(1) with 0 allocations.
    let short_63 = format!(
        "{PASETO_V4_LOCAL_HEADER}{}",
        base64url_encode(&[0x11u8; 63])
    );
    let (short_res, short_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, &short_63, implicit));
    assert_eq!(
        short_res.unwrap_err(),
        PrimitiveError::PasetoPayloadTooShort
    );
    assert_eq!(
        short_delta,
        AllocDelta::ZERO,
        "short-body PASETO token must reject with 0 allocations: {short_delta:?}"
    );

    // 4. Tampered body must reject with 0 allocations.
    let rest = valid_token
        .as_str()
        .strip_prefix(PASETO_V4_LOCAL_HEADER)
        .unwrap();
    let (body_b64, footer_b64) = rest.split_once('.').unwrap();
    let mut tampered_body_bytes = body_b64.as_bytes().to_vec();
    tampered_body_bytes[45] = if tampered_body_bytes[45] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered_body_token = format!(
        "{PASETO_V4_LOCAL_HEADER}{}.{footer_b64}",
        std::str::from_utf8(&tampered_body_bytes).unwrap()
    );
    let (tampered_body_res, tampered_body_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, &tampered_body_token, implicit));
    assert_eq!(
        tampered_body_res.unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );
    assert_eq!(
        tampered_body_delta,
        AllocDelta::ZERO,
        "tampered-body PASETO token must reject with 0 allocations: {tampered_body_delta:?}"
    );

    // 5. Tampered footer must reject with 0 allocations.
    let tampered_footer_b64 = base64url_encode(br#"{"kid":"k4.lid.2"}"#);
    let tampered_footer_token = format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.{tampered_footer_b64}");
    let (tampered_footer_res, tampered_footer_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, &tampered_footer_token, implicit));
    assert_eq!(
        tampered_footer_res.unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );
    assert_eq!(
        tampered_footer_delta,
        AllocDelta::ZERO,
        "tampered-footer PASETO token must reject with 0 allocations: {tampered_footer_delta:?}"
    );

    // 6. Invalid base64url (mod 4 == 1 length and invalid chars in body/footer) => 0 allocs.
    let bad_len_body = format!("{PASETO_V4_LOCAL_HEADER}{}", "A".repeat(89));
    let (bad_len_res, bad_len_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, &bad_len_body, implicit));
    assert_eq!(bad_len_res.unwrap_err(), PrimitiveError::InvalidBase64Url);
    assert_eq!(bad_len_delta, AllocDelta::ZERO);

    let bad_chars_body = format!("{PASETO_V4_LOCAL_HEADER}{}!!!!", "A".repeat(84));
    let (bad_chars_res, bad_chars_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, &bad_chars_body, implicit));
    assert_eq!(bad_chars_res.unwrap_err(), PrimitiveError::InvalidBase64Url);
    assert_eq!(bad_chars_delta, AllocDelta::ZERO);

    let bad_footer = format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.not!b64");
    let (bad_footer_res, bad_footer_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, &bad_footer, implicit));
    assert_eq!(
        bad_footer_res.unwrap_err(),
        PrimitiveError::InvalidBase64Url
    );
    assert_eq!(bad_footer_delta, AllocDelta::ZERO);

    // 7. Malformed header/structure must reject with 0 allocations.
    let (bad_hdr_res, bad_hdr_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, "v2.local.AAAA", implicit));
    assert_eq!(
        bad_hdr_res.unwrap_err(),
        PrimitiveError::InvalidPasetoHeader
    );
    assert_eq!(bad_hdr_delta, AllocDelta::ZERO);

    let (extra_dot_res, extra_dot_delta) =
        measure_allocs(|| open_paseto_v4_local(&key, "v4.local.AAAA.BBBB.CCCC", implicit));
    assert_eq!(extra_dot_res.unwrap_err(), PrimitiveError::MalformedToken);
    assert_eq!(extra_dot_delta, AllocDelta::ZERO);
}

fn assert_sign_jwt_hs256_constant_allocs() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: Some("jti-001".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };

    let (token, delta) =
        measure_allocs(|| sign_jwt_hs256(&key, Some("hs256-k1"), Some("JWT"), &claims));
    let token = token.expect("sign_jwt_hs256 should succeed");
    assert_eq!(token.as_str().matches('.').count(), 2);
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "sign_jwt_hs256 should allocate only the final SecretString output (1 alloc, 0 reallocs): {delta:?}"
    );
}

fn assert_sign_jws_compact_single_output_alloc() {
    let header = SafeJwtHeader::hs256()
        .with_kid("hs256-k1")
        .unwrap()
        .with_typ("JWT")
        .unwrap();
    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: Some("jti-001".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };

    let (token, delta) =
        measure_allocs(|| sign_jws_compact::<64, _, _>(&header, &claims, |_| [0xABu8; 64]));
    let token = token.expect("sign_jws_compact should succeed");
    assert_eq!(token.as_str().matches('.').count(), 2);
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "sign_jws_compact should allocate only the final SecretString output (1 alloc, 0 reallocs): {delta:?}"
    );
}

fn assert_oversized_tokens_reject_with_zero_allocs() {
    let jwt_key = Hs256Key::new([0x5Au8; 32]);
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    );
    let paseto_key = PasetoLocalKey::new([0x77u8; 32]);

    let oversized_jwt_hdr = "A".repeat(DEFAULT_MAX_JWT_HEADER_BYTES + 1);
    let oversized_jwt_hdr_tok = format!("{oversized_jwt_hdr}.AAAA.BBBB");
    let (hdr_res, hdr_delta) = measure_allocs(|| decode_jwt_header(&oversized_jwt_hdr));
    assert_eq!(
        hdr_res,
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        })
    );
    assert_eq!(hdr_delta, AllocDelta::ZERO);

    let (verify_hdr_res, verify_hdr_delta) =
        measure_allocs(|| verify_jwt_hs256(&oversized_jwt_hdr_tok, &jwt_key, &policy));
    assert_eq!(
        verify_hdr_res,
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        })
    );
    assert_eq!(verify_hdr_delta, AllocDelta::ZERO);

    let oversized_jwt_claims = "A".repeat(DEFAULT_MAX_JWT_CLAIMS_BYTES + 1);
    let oversized_jwt_claims_tok = format!("AAAA.{oversized_jwt_claims}.BBBB");
    let (claims_res, claims_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims(&oversized_jwt_claims, &policy));
    assert_eq!(
        claims_res,
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        })
    );
    assert_eq!(claims_delta, AllocDelta::ZERO);

    let (verify_claims_res, verify_claims_delta) =
        measure_allocs(|| verify_jwt_hs256(&oversized_jwt_claims_tok, &jwt_key, &policy));
    assert_eq!(
        verify_claims_res,
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        })
    );
    assert_eq!(verify_claims_delta, AllocDelta::ZERO);

    let oversized_sig_tok = format!(
        "AAAA.BBBB.{}",
        "C".repeat(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1)
    );
    let (verify_sig_res, verify_sig_delta) =
        measure_allocs(|| verify_jwt_hs256(&oversized_sig_tok, &jwt_key, &policy));
    assert_eq!(
        verify_sig_res,
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1,
            max: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES,
        })
    );
    assert_eq!(verify_sig_delta, AllocDelta::ZERO);

    let one_mib_sig_tok = format!("AAAA.BBBB.{}", "C".repeat(1024 * 1024));
    let (verify_huge_res, verify_huge_delta) =
        measure_allocs(|| verify_jwt_hs256(&one_mib_sig_tok, &jwt_key, &policy));
    assert_eq!(
        verify_huge_res,
        Err(JwtError::TokenTooLarge {
            actual: one_mib_sig_tok.len(),
            max: DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
        })
    );
    assert_eq!(verify_huge_delta, AllocDelta::ZERO);

    let (split_huge_res, split_huge_delta) =
        measure_allocs(|| split_jwt_parts(&one_mib_sig_tok, SignatureRequirement::Required));
    assert_eq!(
        split_huge_res,
        Err(JwtError::TokenTooLarge {
            actual: one_mib_sig_tok.len(),
            max: DEFAULT_MAX_JWT_TOKEN_BYTES,
        })
    );
    assert_eq!(split_huge_delta, AllocDelta::ZERO);

    let oversized_paseto_body = format!(
        "{PASETO_V4_LOCAL_HEADER}{}",
        "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES + 1)
    );
    let (paseto_body_res, paseto_body_delta) =
        measure_allocs(|| open_paseto_v4_local(&paseto_key, &oversized_paseto_body, b""));
    assert_eq!(
        paseto_body_res.unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_BODY_BYTES + 1,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        }
    );
    assert_eq!(paseto_body_delta, AllocDelta::ZERO);

    let oversized_paseto_footer = format!(
        "{PASETO_V4_LOCAL_HEADER}AAAA.{}",
        "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES + 1)
    );
    let (paseto_footer_res, paseto_footer_delta) =
        measure_allocs(|| open_paseto_v4_local(&paseto_key, &oversized_paseto_footer, b""));
    assert_eq!(
        paseto_footer_res.unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_FOOTER_BYTES + 1,
            max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
        }
    );
    assert_eq!(paseto_footer_delta, AllocDelta::ZERO);
}

fn assert_verify_jwt_hs256_mac_first_and_valid_budgets() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let wrong_key = Hs256Key::new([0x5Bu8; 32]);
    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: Some("jti-001".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    )
    .with_pinned_kid("hs256-k1");

    let valid_token = sign_jwt_hs256(&key, Some("hs256-k1"), Some("JWT"), &claims)
        .expect("sign_jwt_hs256 should succeed");
    let parts = split_jwt_parts(valid_token.as_str(), SignatureRequirement::Required).unwrap();

    // 1. Forged/unsigned HS256 tokens must reject with ZERO heap allocations (MAC-first).
    let alg_none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT","kid":"hs256-k1"}"#);
    let unsigned_none = format!("{alg_none_hdr}.{}.", parts.claims_b64());
    let (unsigned_res, unsigned_delta) =
        measure_allocs(|| verify_jwt_hs256(&unsigned_none, &key, &policy));
    assert_eq!(unsigned_res, Err(JwtError::MalformedToken));
    assert_eq!(
        unsigned_delta,
        AllocDelta::ZERO,
        "unsigned alg:none must reject with 0 allocations: {unsigned_delta:?}"
    );

    let forged_sig = base64url_encode(&[0xEEu8; 32]);
    let forged_none = format!("{alg_none_hdr}.{}.{forged_sig}", parts.claims_b64());
    let (forged_none_res, forged_none_delta) =
        measure_allocs(|| verify_jwt_hs256(&forged_none, &key, &policy));
    assert_eq!(forged_none_res, Err(JwtError::InvalidSignature));
    assert_eq!(
        forged_none_delta,
        AllocDelta::ZERO,
        "forged alg:none must reject with 0 allocations: {forged_none_delta:?}"
    );

    let (wrong_key_res, wrong_key_delta) =
        measure_allocs(|| verify_jwt_hs256(valid_token.as_str(), &wrong_key, &policy));
    assert_eq!(wrong_key_res, Err(JwtError::InvalidSignature));
    assert_eq!(
        wrong_key_delta,
        AllocDelta::ZERO,
        "wrong-key HS256 token must reject with 0 allocations: {wrong_key_delta:?}"
    );

    let bad_sig_b64 = format!("{}.not!base64url", parts.signing_input());
    let (bad_b64_res, bad_b64_delta) =
        measure_allocs(|| verify_jwt_hs256(&bad_sig_b64, &key, &policy));
    assert_eq!(bad_b64_res, Err(JwtError::InvalidBase64Url));
    assert_eq!(
        bad_b64_delta,
        AllocDelta::ZERO,
        "invalid base64url signature must reject with 0 allocations: {bad_b64_delta:?}"
    );

    // 2. Stack-buffered borrowed header decode + validation uses ZERO heap allocations.
    let header_policy = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT"));
    let (hdr_val_res, hdr_val_delta) = measure_allocs(|| {
        let mut buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];
        let hdr = decode_jwt_header_into(parts.header_b64(), &mut buf)?;
        validate_jwt_header_ref(&hdr, &header_policy)
    });
    assert_eq!(hdr_val_res, Ok(()));
    assert_eq!(
        hdr_val_delta,
        AllocDelta::ZERO,
        "stack-buffered decode_jwt_header_into + validate_jwt_header_ref must allocate 0 times: {hdr_val_delta:?}"
    );

    // 3. Valid verify_jwt_hs256 avoids both header and claims Vec<u8> decode allocations;
    //    only the 4 owned String fields in JwtClaims (sub, iss, aud, jti) allocate.
    let (valid_res, valid_delta) =
        measure_allocs(|| verify_jwt_hs256(valid_token.as_str(), &key, &policy));
    assert_eq!(valid_res, Ok(claims));
    assert!(
        valid_delta.allocs <= 4 && valid_delta.reallocs == 0,
        "valid verify_jwt_hs256 should only allocate for JwtClaims fields (<= 4 allocs, 0 reallocs): {valid_delta:?}"
    );
}

fn assert_https_url_allowlist_zero_allocs() {
    let hosts = ["auth.example.com", "[2001:db8::1]"];
    let ports = [443u16, 8443];

    let (ok_host, delta1) = measure_allocs(|| {
        is_allowed_https_url_with_ports("https://auth.example.com:8443/jwks.json", &hosts, &ports)
    });
    assert!(ok_host);
    assert_eq!(delta1, AllocDelta::ZERO);

    let (ok_ipv6, delta2) = measure_allocs(|| {
        is_allowed_https_url_with_ports("https://[2001:0db8::1]:443/jwks.json", &hosts, &ports)
    });
    assert!(ok_ipv6);
    assert_eq!(delta2, AllocDelta::ZERO);

    let (rejected_port, delta3) = measure_allocs(|| {
        is_allowed_https_url_with_ports("https://auth.example.com:9443/jwks.json", &hosts, &ports)
    });
    assert!(!rejected_port);
    assert_eq!(delta3, AllocDelta::ZERO);

    let prevalidated = [
        ValidatedAuthority::<HttpsUrl>::parse_authority("auth.example.com").unwrap(),
        ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]").unwrap(),
    ];
    let (ok_direct, delta4) = measure_allocs(|| {
        is_allowed_https_url("https://auth.example.com/jwks.json", &prevalidated)
    });
    assert!(ok_direct);
    assert_eq!(delta4, AllocDelta::ZERO);
}

fn assert_pkce_hex_and_base64url_len_zero_allocs() {
    assert_eq!(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, 43);

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = derive_pkce_s256_challenge(verifier).unwrap();

    let (ok, pkce_delta) = measure_allocs(|| verify_pkce_s256(verifier, &challenge));
    assert_eq!(ok, Ok(true));
    assert_eq!(
        pkce_delta,
        AllocDelta::ZERO,
        "verify_pkce_s256 must perform zero heap allocations: {pkce_delta:?}"
    );

    let raw = [0xABu8; 80];
    let b64 = base64url_encode(&raw);
    let (decoded_len, len_delta) = measure_allocs(|| base64url_decoded_len_validated(&b64));
    assert_eq!(decoded_len, Ok(80));
    assert_eq!(
        len_delta,
        AllocDelta::ZERO,
        "base64url_decoded_len_validated must perform zero heap allocations: {len_delta:?}"
    );

    // Non-canonical trailing bits and padding must be rejected with zero allocations.
    let (non_canon, non_canon_delta) = measure_allocs(|| base64url_decoded_len_validated("AB"));
    assert_eq!(non_canon, Err(PrimitiveError::InvalidBase64Url));
    assert_eq!(non_canon_delta, AllocDelta::ZERO);

    let (padded, padded_delta) = measure_allocs(|| base64url_decoded_len_validated("AAAA="));
    assert_eq!(padded, Err(PrimitiveError::InvalidBase64Url));
    assert_eq!(padded_delta, AllocDelta::ZERO);

    let mut hex_buf = [0u8; 32];
    let (hex_res, hex_delta) = measure_allocs(|| {
        hex_encode_into(
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &mut hex_buf,
        )
        .map(|s| s.len())
    });
    assert_eq!(hex_res, Ok(16));
    assert_eq!(&hex_buf[..16], b"0123456789abcdef");
    assert_eq!(
        hex_delta,
        AllocDelta::ZERO,
        "hex_encode_into must perform zero heap allocations: {hex_delta:?}"
    );
}

fn assert_decode_and_validate_jwt_claims_stack_decode_budget() {
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    );

    // 1. Invalid base64url, empty expected_iss/aud, and invalid JSON must reject on the stack with ZERO heap allocations.
    let empty_iss_policy = policy.with_expected_iss("");
    let (empty_iss_res, empty_iss_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims("not!valid!b64", &empty_iss_policy));
    assert_eq!(
        empty_iss_res,
        Err(JwtError::InvalidIssuer {
            expected: "non-empty issuer".into(),
            actual: "".into(),
        })
    );
    assert_eq!(empty_iss_delta, AllocDelta::ZERO);

    let empty_aud_policy = policy.with_expected_aud("");
    let (empty_aud_res, empty_aud_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims("not!valid!b64", &empty_aud_policy));
    assert_eq!(
        empty_aud_res,
        Err(JwtError::InvalidAudience {
            expected: "non-empty audience".into(),
            actual: "".into(),
        })
    );
    assert_eq!(empty_aud_delta, AllocDelta::ZERO);

    let (bad_b64_res, bad_b64_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims("not!valid!b64", &policy));
    assert_eq!(bad_b64_res, Err(JwtError::InvalidBase64Url));
    assert_eq!(
        bad_b64_delta,
        AllocDelta::ZERO,
        "invalid base64url claims must reject with 0 allocations: {bad_b64_delta:?}"
    );

    let bad_json_b64 = base64url_encode(b"{not-json");
    let (bad_json_res, bad_json_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims(&bad_json_b64, &policy));
    assert_eq!(bad_json_res, Err(JwtError::InvalidJson));
    assert!(
        bad_json_delta.allocs <= 2 && bad_json_delta.reallocs == 0,
        "invalid JSON claims should only allocate for serde_json::Error (<= 2 allocs, 0 decode Vec): {bad_json_delta:?}"
    );

    // 2. Valid claims without jti allocate ONLY the 3 owned String fields (sub, iss, aud);
    //    zero heap allocations for the base64url decode buffer.
    let claims_no_jti = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: None,
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };
    let no_jti_b64 = base64url_encode(&serde_json::to_vec(&claims_no_jti).unwrap());
    let (decoded_no_jti, no_jti_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims(&no_jti_b64, &policy));
    assert_eq!(decoded_no_jti, Ok(claims_no_jti));
    assert_eq!(
        no_jti_delta,
        AllocDelta {
            allocs: 3,
            reallocs: 0,
        },
        "stack-decoded claims (no jti) should allocate only 3 String fields, 0 decode Vec: {no_jti_delta:?}"
    );

    // 3. Large valid claims near the 12 KiB stack buffer limit still allocate 0 decode Vecs.
    let large_sub = "u".repeat(10 * 1024);
    let large_claims = JwtClaims {
        sub: large_sub,
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: Some("jti-large".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: None,
    };
    let large_b64 = base64url_encode(&serde_json::to_vec(&large_claims).unwrap());
    assert!(large_b64.len() <= DEFAULT_MAX_JWT_CLAIMS_BYTES);
    let (decoded_large, large_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims(&large_b64, &policy));
    assert_eq!(decoded_large, Ok(large_claims));
    assert_eq!(
        large_delta,
        AllocDelta {
            allocs: 4,
            reallocs: 0,
        },
        "large stack-decoded claims should allocate only 4 String fields, 0 decode Vec: {large_delta:?}"
    );
}

fn assert_safe_jwt_header_try_from_owned_zero_allocs() {
    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: Some("JWT".to_string()),
        kid: Some("hs256-k1".to_string()),
        jku: None,
        x5u: None,
        crit: None,
    };
    let safe = assert_zero_allocs(&ALLOC, "SafeJwtHeader::try_from_header owned move", || {
        SafeJwtHeader::try_from_header(header)
    })
    .expect("valid owned JwtHeader should convert to SafeJwtHeader");
    assert_eq!(safe.alg(), "HS256");
    assert_eq!(safe.typ(), Some("JWT"));
    assert_eq!(safe.kid(), Some("hs256-k1"));

    let single_aud = JwtAudience::from("billing-api");
    let display = assert_zero_allocs(&ALLOC, "JwtAudience::Single as_display_string", || {
        single_aud.as_display_string()
    });
    assert!(matches!(display, Cow::Borrowed("billing-api")));
}

fn assert_jwt_preauth_error_rejections_zero_allocs() {
    rl_test_utils::assert_copy_error::<JwtError>();

    let header_policy = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT"));
    let mut stack_buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];

    // 1. alg:none rejection
    let alg_none_b64 = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let err = assert_zero_allocs(&ALLOC, "jwt preauth AlgNoneForbidden", || {
        let hdr = decode_jwt_header_into(&alg_none_b64, &mut stack_buf)?;
        validate_jwt_header_ref(&hdr, &header_policy)
    });
    assert_eq!(err, Err(JwtError::AlgNoneForbidden("none".into())));

    // 2. DisallowedAlgorithm with >48-byte attacker label truncates on the stack with 0 allocs
    let long_alg = "A".repeat(80);
    let long_alg_json = format!(r#"{{"alg":"{long_alg}","typ":"JWT"}}"#);
    let long_alg_b64 = base64url_encode(long_alg_json.as_bytes());
    let err = assert_zero_allocs(&ALLOC, "jwt preauth DisallowedAlgorithm long", || {
        let hdr = decode_jwt_header_into(&long_alg_b64, &mut stack_buf)?;
        validate_jwt_header_ref(&hdr, &header_policy)
    });
    assert_eq!(
        err,
        Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
            &long_alg
        )))
    );

    // 3. InvalidTokenType rejection
    let bad_typ_b64 = base64url_encode(br#"{"alg":"HS256","typ":"id_token"}"#);
    let err = assert_zero_allocs(&ALLOC, "jwt preauth InvalidTokenType", || {
        let hdr = decode_jwt_header_into(&bad_typ_b64, &mut stack_buf)?;
        validate_jwt_header_ref(&hdr, &header_policy)
    });
    assert_eq!(
        err,
        Err(JwtError::InvalidTokenType {
            expected: "JWT".into(),
            actual: Some("id_token".into()),
        })
    );

    // 4. UnsupportedCriticalHeader rejection (no Vec<String> allocation)
    let crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":["b64","exp"]}"#);
    let crit_hdr = decode_jwt_header(&crit_b64).unwrap();
    let err = assert_zero_allocs(&ALLOC, "jwt preauth UnsupportedCriticalHeader", || {
        validate_jwt_header(&crit_hdr, &header_policy)
    });
    assert_eq!(
        err,
        Err(JwtError::UnsupportedCriticalHeader("b64, exp".into()))
    );

    // 5. UnpinnedKeyId via verify_jwt_hs256 rejects with 0 allocs (stack header decode + InlineLabel)
    let key = Hs256Key::new([0x5Au8; 32]);
    let base_claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: Some("jti-1".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };
    let pinned_policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    )
    .with_pinned_kid("hs256-k1");
    let unpinned_tok = sign_jwt_hs256(&key, Some("hs256-other"), Some("JWT"), &base_claims)
        .expect("sign should succeed");
    let err = assert_zero_allocs(&ALLOC, "jwt preauth UnpinnedKeyId", || {
        verify_jwt_hs256(unpinned_tok.as_str(), &key, &pinned_policy)
    });
    assert_eq!(
        err,
        Err(JwtError::UnpinnedKeyId {
            expected: "hs256-k1".into(),
            actual: "hs256-other".into(),
        })
    );

    // 6. Multi-audience InlineLabel formatting performs 0 allocs, and InvalidIssuer /
    //    InvalidAudience rejections allocate 0 bytes for the error payloads themselves.
    let multi_aud = JwtAudience::Multiple(vec!["svc-a".to_string(), "svc-b".to_string()]);
    let label = assert_zero_allocs(&ALLOC, "JwtAudience::Multiple to_inline_label", || {
        multi_aud.to_inline_label()
    });
    assert_eq!(label.as_str(), "svc-a,svc-b");

    let claims_policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    );
    let bad_iss_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://attacker.example","aud":"billing-api","iat":1750000000,"exp":1750000600}"#,
    );
    let (iss_err, iss_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims(&bad_iss_b64, &claims_policy));
    assert_eq!(
        iss_err,
        Err(JwtError::InvalidIssuer {
            expected: "https://auth.example.internal".into(),
            actual: "https://attacker.example".into(),
        })
    );
    assert_eq!(
        iss_delta,
        AllocDelta::new(3, 0),
        "InvalidIssuer must not allocate beyond the 3 JwtClaims strings: {iss_delta:?}"
    );

    let ok_multi_aud_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://auth.example.internal","aud":["svc-a","billing-api"],"iat":1750000000,"exp":1750000600}"#,
    );
    let (ok_aud, ok_aud_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims(&ok_multi_aud_b64, &claims_policy));
    assert!(ok_aud.is_ok());

    let bad_aud_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://auth.example.internal","aud":["svc-a","svc-b"],"iat":1750000000,"exp":1750000600}"#,
    );
    let (aud_err, aud_delta) =
        measure_allocs(|| decode_and_validate_jwt_claims(&bad_aud_b64, &claims_policy));
    assert_eq!(
        aud_err,
        Err(JwtError::InvalidAudience {
            expected: "billing-api".into(),
            actual: "svc-a,svc-b".into(),
        })
    );
    assert_eq!(
        aud_delta, ok_aud_delta,
        "InvalidAudience must allocate 0 bytes beyond deserialized claims: err={aud_delta:?}, ok={ok_aud_delta:?}"
    );
}

fn assert_sign_jwt_eddsa_constant_allocs() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key =
        token_primitives::CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key())
            .unwrap();
    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: Some("jti-eddsa-budget".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };

    let (token, delta) = measure_allocs(|| token_primitives::sign_jwt_eddsa(&signing_key, &claims));
    let token = token.expect("sign_jwt_eddsa should succeed");
    assert!(!token.as_str().is_empty());
    assert_eq!(
        delta,
        AllocDelta::new(1, 0),
        "sign_jwt_eddsa should allocate only the final SecretString output (1 alloc, 0 reallocs): {delta:?}"
    );

    let safe_hdr = SafeJwtHeader::eddsa()
        .with_typ("JWT")
        .unwrap()
        .with_kid("ed-k1")
        .unwrap();
    let (hdr_tok, hdr_delta) = measure_allocs(|| {
        token_primitives::sign_jwt_eddsa_with_header(&signing_key, &safe_hdr, &claims)
    });
    let hdr_tok = hdr_tok.expect("sign_jwt_eddsa_with_header should succeed");
    assert_eq!(
        hdr_delta,
        AllocDelta::new(1, 0),
        "sign_jwt_eddsa_with_header should allocate only the final SecretString output: {hdr_delta:?}"
    );

    // Phase-2 verify_eddsa_signature_and_claims rejections must perform 0 heap allocations (no re-parse).
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        Some(3_600),
    );
    let parts = split_jwt_parts(hdr_tok.as_str(), SignatureRequirement::Required).unwrap();
    let proof =
        token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &policy).unwrap();
    let wrong_pin = policy.with_pinned_kid("ed-other");
    let pin_err = assert_zero_allocs(&ALLOC, "phase2 eddsa UnpinnedKeyId", || {
        token_primitives::verify_eddsa_signature_and_claims(
            parts,
            proof,
            &verifying_key,
            &wrong_pin,
        )
    });
    assert_eq!(
        pin_err,
        Err(JwtError::UnpinnedKeyId {
            expected: "ed-other".into(),
            actual: "ed-k1".into(),
        })
    );
    let wrong_typ = policy.with_expected_typ(Some("at+jwt"));
    let typ_err = assert_zero_allocs(&ALLOC, "phase2 eddsa InvalidTokenType", || {
        token_primitives::verify_eddsa_signature_and_claims(
            parts,
            proof,
            &verifying_key,
            &wrong_typ,
        )
    });
    assert_eq!(
        typ_err,
        Err(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: Some("JWT".into()),
        })
    );
}

/// Runs all token-primitives allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn token_primitives_allocation_budgets() {
    assert_streaming_macs_zero_allocs();
    assert_base64url_decode_fixed_zero_allocs();
    assert_paseto_v4_local_constant_allocs();
    assert_open_paseto_v4_local_pre_auth_zero_allocs();
    assert_sign_jwt_hs256_constant_allocs();
    assert_sign_jwt_eddsa_constant_allocs();
    assert_sign_jws_compact_single_output_alloc();
    assert_oversized_tokens_reject_with_zero_allocs();
    assert_verify_jwt_hs256_mac_first_and_valid_budgets();
    assert_decode_and_validate_jwt_claims_stack_decode_budget();
    assert_safe_jwt_header_try_from_owned_zero_allocs();
    assert_jwt_preauth_error_rejections_zero_allocs();
    assert_https_url_allowlist_zero_allocs();
    assert_pkce_hex_and_base64url_len_zero_allocs();
}
