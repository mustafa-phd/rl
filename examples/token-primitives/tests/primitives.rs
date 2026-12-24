#![forbid(unsafe_code)]

use hmac::digest::{KeyInit, Mac};
use rl_test_utils::assert_zeroize_on_drop;
use subtle::ConstantTimeEq;
use token_primitives::{
    ApiKeyPepper, CtDigest32, DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    DEFAULT_MAX_PASETO_TOKEN_BYTES, HmacSha256, Hs256Key, MinLenSecret, MinLenSecretError,
    PASETO_V4_LOCAL_HEADER, PASETO_V4_LOCAL_NONCE_LEN, PasetoLocalKey, PasetoLocalOutboundNonce,
    PrimitiveError, SecretBuffer, SecretKeyBytes, SecretString, base64_decode_into, base64_encode,
    base64url_decode, base64url_decode_fixed, base64url_decode_into, base64url_encode,
    compute_hs256_mac, compute_hs256_mac_framed, compute_hs256_mac_length_prefixed,
    compute_hs256_mac_pae, constant_time_dummy_digest_eq, constant_time_dummy_work,
    constant_time_eq, derive_pkce_s256_challenge, hex_decode_fixed, hex_encode,
    open_paseto_v4_local, pae_encode, pae_update, seal_paseto_v4_local, verify_pkce_s256,
};
use zeroize::Zeroize;

const PASETO_V4_LOCAL_TAG_LEN: usize = 32;

#[test]
fn base64url_roundtrip_and_canonical_rejection() {
    let raw = b"\x00\x10\x83\x10\x51\x87\x20\x92\x8b\x30\xd3\x8f\x41\x14\x93";
    let encoded = base64url_encode(raw);
    assert!(!encoded.contains('='));
    assert_eq!(base64url_decode(&encoded).unwrap(), raw);

    // Non-zero trailing bits must be rejected
    assert_eq!(base64url_decode("AA").unwrap(), vec![0]);
    assert_eq!(base64url_decode("AAA").unwrap(), vec![0, 0]);
    assert_eq!(
        base64url_decode("AB"),
        Err(PrimitiveError::InvalidBase64Url)
    );
    assert_eq!(
        base64url_decode("AAB"),
        Err(PrimitiveError::InvalidBase64Url)
    );
}

#[test]
fn hs256_mac_is_deterministic_and_key_sensitive() {
    let key_a = Hs256Key::new([0x11u8; 32]);
    let key_b = Hs256Key::new([0x12u8; 32]);
    let msg = b"header.payload";
    let mac_a1 = compute_hs256_mac(&key_a, msg);
    let mac_a2 = compute_hs256_mac(&key_a, msg);
    let mac_b = compute_hs256_mac(&key_b, msg);
    assert_eq!(mac_a1, mac_a2);
    assert_ne!(mac_a1, mac_b);
}

#[test]
fn hs256_mac_length_prefixed_matches_concatenated_and_prevents_ambiguity() {
    let key = SecretKeyBytes::new([0x5Au8; 32]);
    let parts: [&[u8]; 4] = [b"tenant-a", b"POST", b"/payments", br#"{"amount":500}"#];

    let mut expected_msg = Vec::new();
    for part in parts {
        expected_msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
        expected_msg.extend_from_slice(part);
    }
    let expected = compute_hs256_mac(&key, &expected_msg);
    let streaming = compute_hs256_mac_length_prefixed(&key, &parts);
    assert_eq!(streaming, expected);

    assert_ne!(
        compute_hs256_mac_length_prefixed(&key, &[b"ab", b"c"]),
        compute_hs256_mac_length_prefixed(&key, &[b"a", b"bc"])
    );
    assert_eq!(
        compute_hs256_mac_length_prefixed(&key, &[]),
        compute_hs256_mac(&key, b"")
    );
    assert_ne!(
        compute_hs256_mac_length_prefixed(&key, &[b""]),
        compute_hs256_mac_length_prefixed(&key, &[])
    );

    let prefix = 1_760_000_000i64.to_be_bytes();
    let mut framed_msg = prefix.to_vec();
    for part in [b"nonce-1".as_slice(), b"raw-body".as_slice()] {
        framed_msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
        framed_msg.extend_from_slice(part);
    }
    assert_eq!(
        compute_hs256_mac_framed(&key, &prefix, &[b"nonce-1", b"raw-body"]),
        compute_hs256_mac(&key, &framed_msg)
    );
}

#[test]
fn pae_encode_prevents_concatenation_ambiguity() {
    assert_eq!(pae_encode(&[]).unwrap(), 0u64.to_le_bytes());
    assert_ne!(
        pae_encode(&[b"ab", b"c"]).unwrap(),
        pae_encode(&[b"a", b"bc"]).unwrap()
    );
}

#[test]
fn paseto_v4_local_uses_32_byte_nonce_and_rejects_tampering() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    let nonce = PasetoLocalOutboundNonce::from_bytes([0x12u8; PASETO_V4_LOCAL_NONCE_LEN]);
    let payload = br#"{"sub":"user-42"}"#;
    let footer = br#"{"kid":"k4.lid.1"}"#;
    let implicit = b"tenant=acme";

    let token = seal_paseto_v4_local(&key, nonce, payload, footer, implicit).unwrap();
    assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
    assert!(!format!("{token:?}").contains(PASETO_V4_LOCAL_HEADER));
    assert!(token.as_str().starts_with(PASETO_V4_LOCAL_HEADER));

    let (pt, decoded_footer) = open_paseto_v4_local(&key, token.as_str(), implicit).unwrap();
    assert_eq!(pt.as_bytes(), payload);
    assert_eq!(format!("{pt:?}"), "SecretBuffer([REDACTED])");
    assert!(!format!("{pt:?}").contains("user-42"));
    assert_eq!(decoded_footer, footer);

    // العبث بوسم BLAKE2b-256
    let rest = token.as_str().strip_prefix(PASETO_V4_LOCAL_HEADER).unwrap();
    let (body_b64, footer_b64) = rest.split_once('.').unwrap();
    let mut body = base64url_decode(body_b64).unwrap();
    let last = body.len() - 1;
    body[last] ^= 0x01;
    let tampered_tag = format!(
        "{PASETO_V4_LOCAL_HEADER}{}.{footer_b64}",
        base64url_encode(&body)
    );
    assert_eq!(
        open_paseto_v4_local(&key, &tampered_tag, implicit).unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    assert_eq!(
        open_paseto_v4_local(&key, token.as_str(), b"tenant=other").unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );
    assert_eq!(
        open_paseto_v4_local(&key, "v2.local.abc", implicit).unwrap_err(),
        PrimitiveError::InvalidPasetoHeader
    );
}

#[test]
fn paseto_v4_local_matches_official_spec_test_vectors() {
    // متجهات اختبار مواصفة PASETO Version 4 الرسمية (4-E-1، 4-E-5، 4-E-6)
    let key_bytes: [u8; 32] = core::array::from_fn(|idx| 0x70u8 + idx as u8);
    let key = PasetoLocalKey::new(key_bytes);

    // 4-E-1: حمولة فارغة بلا تذييل ولا ادعاء ضمني
    let nonce_zero = PasetoLocalOutboundNonce::from_bytes([0u8; PASETO_V4_LOCAL_NONCE_LEN]);
    let expected_4e1 = "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACJ9-FQi28Bj60m8wi4FU0K5kNSrzOWAn0jlvUK52fM_A";
    let tok_4e1 = seal_paseto_v4_local(&key, nonce_zero, b"", b"", b"").unwrap();
    assert_eq!(tok_4e1.as_str(), expected_4e1);
    let (pt_4e1, footer_4e1) = open_paseto_v4_local(&key, expected_4e1, b"").unwrap();
    assert!(pt_4e1.is_empty());
    assert!(footer_4e1.is_empty());

    // 4-E-5: حمولة مع تذييل وبدون ادعاء ضمني
    let nonce_5: [u8; 32] = [
        0x45, 0x74, 0x2c, 0x97, 0x6d, 0x68, 0x4f, 0xf8, 0x4e, 0xbd, 0xc0, 0xde, 0x59, 0x80, 0x9a,
        0x97, 0xcd, 0xa2, 0xf6, 0x4c, 0x84, 0xfd, 0xa1, 0x9b, 0x0e, 0xde, 0x7a, 0x4c, 0x28, 0x31,
        0x23, 0x1c,
    ];
    let payload_5 = br#"{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}"#;
    let footer_5 = br#"{"kid":"zVhMiPBP9fQp2RzvjOrientohQCrpa16vcnAeroGJwRt"}"#;
    let expected_4e5 = "v4.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbDt56TCgxIxxEwglrNPoNKK5hze3aGsXm9duFHfVDd7tvb5QCXS4wcqDv3HwJey7I29wr7p4HOB2Sk4qXR7_16--D1scu6kL7g7QaHRu_9mIa3n2WCDjtd8E7sEcVvmsICLMtqUHKCsq75f7heg.eyJraWQiOiJ6VmhNaVBCUDlmUXAyUnp2ak9yaWVudG9oUUNycGExNnZjbkFlcm9HSndSdCJ9";
    let tok_4e5 = seal_paseto_v4_local(
        &key,
        PasetoLocalOutboundNonce::from_bytes(nonce_5),
        payload_5,
        footer_5,
        b"",
    )
    .unwrap();
    assert_eq!(tok_4e5.as_str(), expected_4e5);
    let (pt_4e5, footer_4e5) = open_paseto_v4_local(&key, expected_4e5, b"").unwrap();
    assert_eq!(pt_4e5.as_bytes(), payload_5);
    assert_eq!(footer_4e5, footer_5);

    // 4-E-6: حمولة مع تذييل وادعاء ضمني
    let implicit_6 = br#"{"test-vector":"4-E-6"}"#;
    let expected_4e6 = "v4.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbDt56TCgxIxxEwglrNPoNKK5hze3aGsXm9duFHfVDd7tvb5QCXS4wcqDv3HwJey7I29wr7p4HOB2Sk4qXR7_16--D1scu6kL7g7QaHRvfcYGeRBqGKdqkh0SB3FnL8J641sUxsW5QqZ026TzDnA.eyJraWQiOiJ6VmhNaVBCUDlmUXAyUnp2ak9yaWVudG9oUUNycGExNnZjbkFlcm9HSndSdCJ9";
    let tok_4e6 = seal_paseto_v4_local(
        &key,
        PasetoLocalOutboundNonce::from_bytes(nonce_5),
        payload_5,
        footer_5,
        implicit_6,
    )
    .unwrap();
    assert_eq!(tok_4e6.as_str(), expected_4e6);
    let (pt_4e6, footer_4e6) = open_paseto_v4_local(&key, expected_4e6, implicit_6).unwrap();
    assert_eq!(pt_4e6.as_bytes(), payload_5);
    assert_eq!(footer_4e6, footer_5);
}

#[test]
fn paseto_v4_local_rejects_body_shorter_than_64_bytes() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    for len in [1usize, 32, 48, 63] {
        let short_body = vec![0xAAu8; len];
        let token = format!("{PASETO_V4_LOCAL_HEADER}{}", base64url_encode(&short_body));
        assert_eq!(
            open_paseto_v4_local(&key, &token, b"").unwrap_err(),
            PrimitiveError::PasetoPayloadTooShort
        );
    }
}

#[test]
fn pkce_s256_matches_rfc7636_appendix_b() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(derive_pkce_s256_challenge(verifier).unwrap(), expected);
    assert!(verify_pkce_s256(verifier, expected).unwrap());
    assert!(!verify_pkce_s256(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN").unwrap());
}

#[test]
fn secret_key32_aliases_redact_debug_zeroize_and_support_ct_eq_and_writers() {
    assert_zeroize_on_drop::<PasetoLocalKey>();
    assert_zeroize_on_drop::<Hs256Key>();
    assert_zeroize_on_drop::<ApiKeyPepper>();
    assert_zeroize_on_drop::<SecretBuffer>();
    assert_zeroize_on_drop::<MinLenSecret<32>>();
    assert_zeroize_on_drop::<SecretString>();
    assert_zeroize_on_drop::<SecretKeyBytes<32>>();

    let mut paseto_key = PasetoLocalKey::new([0xCDu8; 32]);
    let paseto_same = PasetoLocalKey::from_writer(|out| out.fill(0xCD));
    let paseto_diff = PasetoLocalKey::try_from_writer::<&str>(|out| {
        out.fill(0xCE);
        Ok(())
    })
    .unwrap();
    assert_eq!(format!("{paseto_key:?}"), "PasetoLocalKey([REDACTED])");
    assert!(bool::from(paseto_key.ct_eq(&paseto_same)));
    assert!(!bool::from(paseto_key.ct_eq(&paseto_diff)));
    let paseto_err: Result<PasetoLocalKey, &str> = PasetoLocalKey::try_from_writer(|out| {
        out[0] = 0xFF;
        Err("kdf failure")
    });
    assert_eq!(paseto_err.unwrap_err(), "kdf failure");
    paseto_key.zeroize();
    assert_eq!(paseto_key.as_bytes(), &[0u8; 32]);

    let mut hs_key = Hs256Key::new([0xABu8; 32]);
    let hs_same = Hs256Key::from_writer(|out| out.fill(0xAB));
    let hs_diff = Hs256Key::try_from_writer::<&str>(|out| {
        out.fill(0xAC);
        Ok(())
    })
    .unwrap();
    assert_eq!(format!("{hs_key:?}"), "Hs256Key([REDACTED])");
    assert!(bool::from(hs_key.ct_eq(&hs_same)));
    assert!(!bool::from(hs_key.ct_eq(&hs_diff)));
    hs_key.zeroize();
    assert_eq!(hs_key.as_bytes(), &[0u8; 32]);

    let mut pepper = ApiKeyPepper::new([0xEFu8; 32]);
    let pepper_same = ApiKeyPepper::from_writer(|out| out.fill(0xEF));
    let pepper_diff = ApiKeyPepper::try_from_writer::<&str>(|out| {
        out.fill(0xEE);
        Ok(())
    })
    .unwrap();
    assert_eq!(format!("{pepper:?}"), "ApiKeyPepper([REDACTED])");
    assert!(bool::from(pepper.ct_eq(&pepper_same)));
    assert!(!bool::from(pepper.ct_eq(&pepper_diff)));
    pepper.zeroize();
    assert_eq!(pepper.as_bytes(), &[0u8; 32]);
}

#[test]
fn constant_time_eq_compares_slices_accurately() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"secret-tag-123", b"secret-tag-123"));
    assert!(!constant_time_eq(b"secret-tag-123", b"secret-tag-124"));
    assert!(!constant_time_eq(b"short", b"longer"));
}

#[test]
fn constant_time_dummy_helpers_always_return_false() {
    assert!(!constant_time_dummy_work(b""));
    assert!(!constant_time_dummy_work(b"wrong-password-attempt"));
    assert!(!constant_time_dummy_work(
        b"dummy-user-enum-timing-pad-32b!!"
    ));

    let non_zero = CtDigest32::new([0xA5; 32]);
    let all_zero = CtDigest32::new([0u8; 32]);
    assert!(!constant_time_dummy_digest_eq(&non_zero));
    assert!(!constant_time_dummy_digest_eq(&all_zero));
}

#[test]
fn hex_and_base64_helpers_roundtrip_and_reject_malformed_inputs() {
    assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    assert_eq!(
        hex_decode_fixed::<4>("000fa5ff"),
        Some([0x00, 0x0f, 0xa5, 0xff])
    );
    assert_eq!(hex_decode_fixed::<4>("000fa5"), None);
    assert_eq!(hex_decode_fixed::<4>("000fa5ff00"), None);

    let encoded = base64_encode(b"hello");
    assert_eq!(encoded, "aGVsbG8=");
    let mut buf = [0u8; 5];
    assert_eq!(
        base64_decode_into(encoded.as_bytes(), &mut buf),
        Ok(b"hello".as_slice())
    );

    let url_encoded = base64url_encode(b"hello-url");
    let mut url_buf = [0u8; 16];
    assert_eq!(
        base64url_decode_into(&url_encoded, &mut url_buf),
        Ok(b"hello-url".as_slice())
    );
    let mut tiny_buf = [0u8; 2];
    assert_eq!(
        base64url_decode_into(&url_encoded, &mut tiny_buf),
        Err(PrimitiveError::InvalidBase64Url)
    );
}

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
