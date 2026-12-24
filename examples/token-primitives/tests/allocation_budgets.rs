use rl_alloc_counter::{AllocDelta, CountingAllocator};
use token_primitives::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, DEFAULT_MAX_PASETO_BODY_BYTES,
    DEFAULT_MAX_PASETO_FOOTER_BYTES, Hs256Key, JwtAudience, JwtClaims, JwtError,
    JwtValidationPolicy, MinLenSecret, PASETO_V4_LOCAL_HEADER, PasetoLocalKey, PrimitiveError,
    base64url_decode_fixed, base64url_encode, compute_hs256_mac, compute_hs256_mac_framed,
    compute_hs256_mac_length_prefixed, compute_hs256_mac_pae, decode_and_validate_jwt_claims,
    decode_jwt_header, open_paseto_v4_local, seal_paseto_v4_local, sign_jwt_hs256,
    verify_jwt_hs256,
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
            allocs: 2,
            reallocs: 0
        },
        "seal_paseto_v4_local without footer should use <= 2 allocations: {seal_no_footer_delta:?}"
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
            allocs: 2,
            reallocs: 0
        },
        "seal_paseto_v4_local with footer should use <= 2 allocations: {seal_with_footer_delta:?}"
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
            allocs: 2,
            reallocs: 0
        },
        "sign_jwt_hs256 should use <= 2 allocations: {delta:?}"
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

/// Runs all token-primitives allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn token_primitives_allocation_budgets() {
    assert_streaming_macs_zero_allocs();
    assert_base64url_decode_fixed_zero_allocs();
    assert_paseto_v4_local_constant_allocs();
    assert_sign_jwt_hs256_constant_allocs();
    assert_oversized_tokens_reject_with_zero_allocs();
}
