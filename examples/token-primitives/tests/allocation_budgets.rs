use rl_alloc_counter::{AllocDelta, CountingAllocator};
use token_primitives::{
    Hs256Key, JwtAudience, JwtClaims, PasetoLocalKey, PrimitiveError, SecretBuffer,
    base64url_decode_fixed, base64url_encode, compute_hs256_mac, compute_hs256_mac_framed,
    compute_hs256_mac_length_prefixed, compute_hs256_mac_pae, open_paseto_v4_local,
    seal_paseto_v4_local, sign_jwt_hs256,
};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

fn assert_streaming_macs_zero_allocs() {
    let key_32 = Hs256Key::new([0x42u8; 32]);
    let key_131 = SecretBuffer::from_bytes(vec![0xAAu8; 131]);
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
            token_primitives::PasetoLocalNonce::from_bytes(nonce),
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
            token_primitives::PasetoLocalNonce::from_bytes(nonce),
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
        measure_allocs(|| open_paseto_v4_local(&key, &tok_no_footer, implicit));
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
        measure_allocs(|| open_paseto_v4_local(&key, &tok_with_footer, implicit));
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
    assert_eq!(token.matches('.').count(), 2);
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 2,
            reallocs: 0
        },
        "sign_jwt_hs256 should use <= 2 allocations: {delta:?}"
    );
}

/// Runs all token-primitives allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn token_primitives_allocation_budgets() {
    assert_streaming_macs_zero_allocs();
    assert_base64url_decode_fixed_zero_allocs();
    assert_paseto_v4_local_constant_allocs();
    assert_sign_jwt_hs256_constant_allocs();
}
