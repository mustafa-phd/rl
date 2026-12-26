use super::*;

#[test]
fn hs256_mac_matches_rfc2104_and_rfc4231_for_exact_and_oversized_keys() {
    // RFC 4231 Test Case 6: 131-byte key (0xaa * 131), exceeds 64-byte SHA-256 block size
    let key_131 = MinLenSecret::<32>::try_new(vec![0xAAu8; 131]).unwrap();
    let msg_6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let expected_6 = CtDigest32::new(
        hex_decode_fixed::<32>("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
            .unwrap(),
    );
    assert_eq!(compute_hs256_mac(&key_131, msg_6), expected_6);

    // Short keys (< 32 bytes) are rejected by MinLenSecret::<32>::try_new
    for short_len in [0usize, 1, 31] {
        assert_eq!(
            MinLenSecret::<32>::try_new(vec![0xAAu8; short_len]).unwrap_err(),
            MinLenSecretError {
                min: 32,
                actual: short_len
            }
        );
    }

    // Verify parity with HmacSha256::new_from_slice across 32, 63, 64, 65, 131-byte keys
    for key_len in [32usize, 63, 64, 65, 131] {
        let key_raw: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(7)).collect();
        let mut reference = HmacSha256::new_from_slice(&key_raw).unwrap();
        reference.update(b"payload-for-parity");
        let expected = reference.finalize().into_bytes();
        let key = MinLenSecret::<32>::try_new(key_raw).unwrap();
        assert_eq!(
            compute_hs256_mac(&key, b"payload-for-parity").as_slice(),
            expected.as_slice(),
            "mismatch for key length {key_len}"
        );
    }
}

#[test]
fn hs256_mac_matches_rfc4231_tc7_and_all_four_helpers_agree_for_oversized_key() {
    // RFC 4231 Test Case 7: 131-byte key (0xaa * 131) and 152-byte message
    let key_bytes = vec![0xAAu8; 131];
    let key_131 = MinLenSecret::<32>::try_new(key_bytes.clone()).unwrap();
    let msg_7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let expected_7 = CtDigest32::new(
        hex_decode_fixed::<32>("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")
            .unwrap(),
    );
    assert_eq!(compute_hs256_mac(&key_131, msg_7), expected_7);

    // Parity across all four public HMAC helpers with the 131-byte oversized key
    let parts: &[&[u8]] = &[b"header-part", msg_7, b"trailer-part"];
    let prefix = 0x0102_0304_0506_0708u64.to_be_bytes();

    let mut lp_wire = Vec::new();
    for part in parts {
        lp_wire.extend_from_slice(&(part.len() as u64).to_be_bytes());
        lp_wire.extend_from_slice(part);
    }
    let mut ref_lp = HmacSha256::new_from_slice(&key_bytes).unwrap();
    ref_lp.update(&lp_wire);
    assert_eq!(
        compute_hs256_mac_length_prefixed(&key_131, parts).as_slice(),
        ref_lp.finalize().into_bytes().as_slice()
    );

    let mut framed_wire = Vec::from(prefix);
    framed_wire.extend_from_slice(&lp_wire);
    let mut ref_framed = HmacSha256::new_from_slice(&key_bytes).unwrap();
    ref_framed.update(&framed_wire);
    assert_eq!(
        compute_hs256_mac_framed(&key_131, &prefix, parts).as_slice(),
        ref_framed.finalize().into_bytes().as_slice()
    );

    let mut ref_pae = HmacSha256::new_from_slice(&key_bytes).unwrap();
    pae_update(&mut ref_pae, parts);
    assert_eq!(
        compute_hs256_mac_pae(&key_131, parts).as_slice(),
        ref_pae.finalize().into_bytes().as_slice()
    );
}

#[test]
fn open_paseto_v4_local_rejects_oversized_body_and_footer_before_decode() {
    let key = PasetoLocalKey::new([0x77u8; 32]);

    let oversized_body = "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES + 1);
    let body_tok = format!("{PASETO_V4_LOCAL_HEADER}{oversized_body}");
    assert_eq!(
        open_paseto_v4_local(&key, &body_tok, b"").unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_BODY_BYTES + 1,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        }
    );

    let oversized_footer = "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES + 1);
    let footer_tok = format!("{PASETO_V4_LOCAL_HEADER}AAAA.{oversized_footer}");
    assert_eq!(
        open_paseto_v4_local(&key, &footer_tok, b"").unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_FOOTER_BYTES + 1,
            max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
        }
    );
}

#[test]
fn open_paseto_v4_local_enforces_o1_total_token_cap_and_exact_boundary() {
    let key = PasetoLocalKey::new([0x77u8; 32]);

    // 1. Oversized dotless body exceeding DEFAULT_MAX_PASETO_TOKEN_BYTES
    let dotless_body_len = DEFAULT_MAX_PASETO_TOKEN_BYTES - PASETO_V4_LOCAL_HEADER.len() + 1;
    let giant_dotless = format!("{PASETO_V4_LOCAL_HEADER}{}", "A".repeat(dotless_body_len));
    assert_eq!(giant_dotless.len(), DEFAULT_MAX_PASETO_TOKEN_BYTES + 1);
    assert_eq!(
        open_paseto_v4_local(&key, &giant_dotless, b"").unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_TOKEN_BYTES + 1,
            max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
        }
    );

    // 2. Oversized footer pushing total token length above DEFAULT_MAX_PASETO_TOKEN_BYTES
    let giant_footer_len = DEFAULT_MAX_PASETO_TOKEN_BYTES - PASETO_V4_LOCAL_HEADER.len() - 4;
    let giant_footer_tok = format!(
        "{PASETO_V4_LOCAL_HEADER}AAAA.{}",
        "A".repeat(giant_footer_len)
    );
    assert_eq!(giant_footer_tok.len(), DEFAULT_MAX_PASETO_TOKEN_BYTES + 1);
    assert_eq!(
        open_paseto_v4_local(&key, &giant_footer_tok, b"").unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_TOKEN_BYTES + 1,
            max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
        }
    );

    // 3. Oversized invalid-header input returns TokenTooLarge before InvalidPasetoHeader
    let giant_invalid_header = format!(
        "v2.public.{}",
        "B".repeat(DEFAULT_MAX_PASETO_TOKEN_BYTES - "v2.public.".len() + 1)
    );
    assert_eq!(
        giant_invalid_header.len(),
        DEFAULT_MAX_PASETO_TOKEN_BYTES + 1
    );
    assert_eq!(
        open_paseto_v4_local(&key, &giant_invalid_header, b"").unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_TOKEN_BYTES + 1,
            max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
        }
    );

    // 4. Exact-boundary valid PASETO v4.local token of length DEFAULT_MAX_PASETO_TOKEN_BYTES
    // Base64url(49_152 bytes) == 65_536 == DEFAULT_MAX_PASETO_BODY_BYTES (64 bytes nonce+tag + 49_088 plaintext)
    // Base64url(3_072 bytes)  == 4_096  == DEFAULT_MAX_PASETO_FOOTER_BYTES
    let max_plaintext = vec![
        0x42u8;
        (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3
            - PASETO_V4_LOCAL_NONCE_LEN
            - PASETO_V4_LOCAL_TAG_LEN
    ];
    let max_footer = vec![0x24u8; (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3];
    let boundary_tok = seal_paseto_v4_local(
        &key,
        PasetoLocalOutboundNonce::from_bytes([0x11u8; PASETO_V4_LOCAL_NONCE_LEN]),
        &max_plaintext,
        &max_footer,
        b"boundary-aad",
    )
    .unwrap();
    assert_eq!(boundary_tok.as_str().len(), DEFAULT_MAX_PASETO_TOKEN_BYTES);
    let (opened_pt, opened_footer) =
        open_paseto_v4_local(&key, boundary_tok.as_str(), b"boundary-aad").unwrap();
    assert_eq!(opened_pt.as_bytes(), max_plaintext.as_slice());
    assert_eq!(opened_footer, max_footer);

    // 5. Exact-boundary total length still enforces per-segment body and footer caps
    let exact_total_oversized_body = format!(
        "{PASETO_V4_LOCAL_HEADER}{}.{}",
        "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES + 1),
        "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES - 1)
    );
    assert_eq!(
        exact_total_oversized_body.len(),
        DEFAULT_MAX_PASETO_TOKEN_BYTES
    );
    assert_eq!(
        open_paseto_v4_local(&key, &exact_total_oversized_body, b"").unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_BODY_BYTES + 1,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        }
    );

    let exact_total_oversized_footer = format!(
        "{PASETO_V4_LOCAL_HEADER}{}.{}",
        "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES - 1),
        "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES + 1)
    );
    assert_eq!(
        exact_total_oversized_footer.len(),
        DEFAULT_MAX_PASETO_TOKEN_BYTES
    );
    assert_eq!(
        open_paseto_v4_local(&key, &exact_total_oversized_footer, b"").unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_FOOTER_BYTES + 1,
            max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
        }
    );
}

#[test]
fn compute_hs256_mac_pae_matches_pae_encode_and_prevents_ambiguity() {
    let key = ApiKeyPepper::new([0x3Cu8; 32]);
    let pieces: [&[u8]; 3] = [b"sk_live", b"k01", b"secret-token-value"];
    let encoded = pae_encode(&pieces).unwrap();
    assert_eq!(
        compute_hs256_mac_pae(&key, &pieces),
        compute_hs256_mac(&key, &encoded)
    );
    assert_eq!(
        compute_hs256_mac_pae(&key, &[]),
        compute_hs256_mac(&key, &pae_encode(&[]).unwrap())
    );
    assert_ne!(
        compute_hs256_mac_pae(&key, &[b"ab", b"c"]),
        compute_hs256_mac_pae(&key, &[b"a", b"bc"])
    );
}

#[test]
fn base64url_decode_fixed_distinguishes_invalid_encoding_from_wrong_length() {
    let raw_32 = [0x5Au8; 32];
    let encoded_32 = base64url_encode(&raw_32);
    assert_eq!(base64url_decode_fixed::<32>(&encoded_32), Ok(raw_32));
    assert_eq!(base64url_decode_fixed::<0>(""), Ok([]));

    // Valid unpadded base64url with wrong decoded length -> InvalidBase64UrlLength
    assert_eq!(
        base64url_decode_fixed::<32>("AAAA"),
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: 3
        })
    );
    assert_eq!(
        base64url_decode_fixed::<32>(""),
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: 0
        })
    );
    let encoded_64 = base64url_encode(&[0x11u8; 64]);
    assert_eq!(
        base64url_decode_fixed::<32>(&encoded_64),
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: 64
        })
    );

    // Invalid base64url (len % 4 == 1) -> InvalidBase64Url in O(1);
    // mismatched lengths with len % 4 != 1 -> InvalidBase64UrlLength in O(1) without scanning.
    assert_eq!(
        base64url_decode_fixed::<32>("not!valid"),
        Err(PrimitiveError::InvalidBase64Url)
    );
    assert_eq!(
        base64url_decode_fixed::<32>("AAAA="),
        Err(PrimitiveError::InvalidBase64Url)
    );
    assert_eq!(
        base64url_decode_fixed::<32>("A"),
        Err(PrimitiveError::InvalidBase64Url)
    );
    assert_eq!(
        base64url_decode_fixed::<32>("AB"),
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: 1
        })
    );
    assert_eq!(
        base64url_decode_fixed::<1>("AB"),
        Err(PrimitiveError::InvalidBase64Url)
    );

    // 1 MiB oversized string rejects in O(1) via algebraic length check
    let one_mib = "A".repeat(1024 * 1024);
    assert_eq!(
        base64url_decode_fixed::<32>(&one_mib),
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: (1024 * 1024 / 4) * 3,
        })
    );
}
