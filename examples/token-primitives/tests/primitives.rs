#![cfg(test)]
#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use hmac::digest::{KeyInit, Mac};
use rl_test_utils::assert_zeroize_on_drop;
use subtle::ConstantTimeEq;
use token_primitives::{
    ApiKeyPepper, CanonicalEd25519Key, CtDigest32, DEFAULT_MAX_PASETO_BODY_BYTES,
    DEFAULT_MAX_PASETO_FOOTER_BYTES, DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES,
    DEFAULT_MAX_PASETO_TOKEN_BYTES, HmacSha256, Hs256Key, MinLenSecret, MinLenSecretError,
    PASETO_V4_LOCAL_HEADER, PASETO_V4_LOCAL_NONCE_LEN, PASETO_V4_PUBLIC_HEADER,
    PASETO_V4_PUBLIC_SIGNATURE_LEN, PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError,
    SecretBuffer, SecretKeyBytes, SecretString, base64_decode_into, base64_encode,
    base64url_decode, base64url_decode_fixed, base64url_decode_into, base64url_encode,
    compute_hs256_mac, compute_hs256_mac_framed, compute_hs256_mac_length_prefixed,
    compute_hs256_mac_pae, constant_time_dummy_digest_eq, constant_time_dummy_work,
    constant_time_eq, derive_pkce_s256_challenge, hex_decode_fixed, hex_encode,
    open_paseto_v4_local, pae_encode, pae_update, seal_paseto_v4_local, sign_paseto_v4_public,
    sign_paseto_v4_public_into, verify_paseto_v4_public, verify_paseto_v4_public_into,
    verify_pkce_s256,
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
    assert!(bool::from(
        paseto_key.ct_eq(&PasetoLocalKey::new([0u8; 32]))
    ));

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
    assert!(bool::from(hs_key.ct_eq(&Hs256Key::new([0u8; 32]))));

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
    assert!(bool::from(pepper.ct_eq(&ApiKeyPepper::new([0u8; 32]))));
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
    assert_eq!(
        hex_encode(&[0x00, 0x0f, 0xa5, 0xff]),
        Ok(String::from("000fa5ff"))
    );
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
fn paseto_v4_public_matches_official_spec_test_vectors() {
    // متجهات اختبار مواصفة PASETO Version 4 الرسمية (4-S-1، 4-S-2، 4-S-5، 4-S-6)
    let seed =
        hex_decode_fixed::<32>("b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774")
            .expect("valid official Ed25519 seed");
    let expected_pk =
        hex_decode_fixed::<32>("1eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2")
            .expect("valid official Ed25519 public key");

    let signing_key = SigningKey::from_bytes(&seed);
    assert_eq!(signing_key.verifying_key().to_bytes(), expected_pk);
    let verifying_key =
        CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key()).unwrap();

    // 4-S-1: رسالة فارغة بلا تذييل ولا ادعاء ضمني
    let expected_4s1 = "v4.public.bdBfv2AnJ9PBhCa0qKew-fWIcpZ61c3NobCVvNVrWi1ZY7oRJPzeqH3VU4pYjrwbqdPDxOS97oTdRlFX3DKgAw";
    let tok_4s1 = sign_paseto_v4_public(&signing_key, b"", b"", b"").unwrap();
    assert_eq!(tok_4s1.as_str(), expected_4s1);
    let (msg_4s1, footer_4s1) = verify_paseto_v4_public(&verifying_key, expected_4s1, b"").unwrap();
    assert!(msg_4s1.is_empty());
    assert!(footer_4s1.is_empty());

    // 4-S-2: رسالة فارغة مع تذييل وبدون ادعاء ضمني
    let footer_2 = b"Cuon Alpinus";
    let expected_4s2 = "v4.public.QgY3HuGJRnCr-I96pkEc2L2YyiZnxX0W3i671hOH7sqt2yqT9SMtLFgUHaLcbKkFjotj5xDNKrg7m9es1ASiAg.Q3VvbiBBbHBpbnVz";
    let tok_4s2 = sign_paseto_v4_public(&signing_key, b"", footer_2, b"").unwrap();
    assert_eq!(tok_4s2.as_str(), expected_4s2);
    let (msg_4s2, footer_4s2) = verify_paseto_v4_public(&verifying_key, expected_4s2, b"").unwrap();
    assert!(msg_4s2.is_empty());
    assert_eq!(footer_4s2, footer_2);

    // 4-S-5: رسالة JSON مع تذييل وبدون ادعاء ضمني
    let payload_5 = br#"{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}"#;
    let footer_5 = br#"{"kid":"zVhMiPBP9fQp2RzvjOrientohQCrpa16vcnAeroGJwRt"}"#;
    let expected_4s5 = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ94skLjAXSZoErdgLSFcn3PTgZcbFND32RosohzncLoe0cK1s1IXHeyXBegd6Og71hZECOfPv_FBSxFC_gf9O6CQ.eyJraWQiOiJ6VmhNaVBCUDlmUXAyUnp2ak9yaWVudG9oUUNycGExNnZjbkFlcm9HSndSdCJ9";
    let tok_4s5 = sign_paseto_v4_public(&signing_key, payload_5, footer_5, b"").unwrap();
    assert_eq!(tok_4s5.as_str(), expected_4s5);
    let (msg_4s5, footer_4s5) = verify_paseto_v4_public(&verifying_key, expected_4s5, b"").unwrap();
    assert_eq!(msg_4s5, payload_5);
    assert_eq!(footer_4s5, footer_5);

    // 4-S-6: رسالة JSON مع تذييل وادعاء ضمني
    let implicit_6 = br#"{"test-vector":"4-S-6"}"#;
    let expected_4s6 = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9htjg78pSBEoaU663lRjVoMspnj6WL4mo5PAzZys6FQWgd32BlMEDxT0jauc1pUxsubBf6FG_5GdzP4HFwTIzAQ.eyJraWQiOiJ6VmhNaVBCUDlmUXAyUnp2ak9yaWVudG9oUUNycGExNnZjbkFlcm9HSndSdCJ9";
    let tok_4s6 = sign_paseto_v4_public(&signing_key, payload_5, footer_5, implicit_6).unwrap();
    assert_eq!(tok_4s6.as_str(), expected_4s6);
    let (msg_4s6, footer_4s6) =
        verify_paseto_v4_public(&verifying_key, expected_4s6, implicit_6).unwrap();
    assert_eq!(msg_4s6, payload_5);
    assert_eq!(footer_4s6, footer_5);
}

#[test]
fn paseto_v4_public_rejects_tamper_wrong_key_short_body_and_preserves_output_on_failure() {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key =
        CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key()).unwrap();
    let wrong_key = CanonicalEd25519Key::try_from_verifying_key(
        SigningKey::from_bytes(&[0x43u8; 32]).verifying_key(),
    )
    .unwrap();

    let message = br#"{"sub":"user-99","role":"auditor"}"#;
    let footer = br#"{"kid":"k4.pid.1"}"#;
    let implicit = b"tenant=acme";

    let token = sign_paseto_v4_public(&signing_key, message, footer, implicit).unwrap();
    assert!(token.as_str().starts_with(PASETO_V4_PUBLIC_HEADER));
    assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");

    // 1. Wrong verifying key
    assert_eq!(
        verify_paseto_v4_public(&wrong_key, token.as_str(), implicit),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    // 2. Wrong implicit assertion
    assert_eq!(
        verify_paseto_v4_public(&verifying_key, token.as_str(), b"tenant=other"),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    // 3. Wrong header
    assert_eq!(
        verify_paseto_v4_public(&verifying_key, "v4.local.aaaa", implicit),
        Err(PrimitiveError::InvalidPasetoHeader)
    );

    // 4. Short body (< 64-byte Ed25519 signature)
    for len in [1usize, 32, PASETO_V4_PUBLIC_SIGNATURE_LEN - 1] {
        let short_body = vec![0xAAu8; len];
        let short_tok = format!("{PASETO_V4_PUBLIC_HEADER}{}", base64url_encode(&short_body));
        assert_eq!(
            verify_paseto_v4_public(&verifying_key, &short_tok, b""),
            Err(PrimitiveError::PasetoPayloadTooShort)
        );
    }

    // 5. Tampered payload byte & tampered signature byte & tampered footer byte
    let rest = token
        .as_str()
        .strip_prefix(PASETO_V4_PUBLIC_HEADER)
        .unwrap();
    let (body_b64, footer_b64) = rest.split_once('.').unwrap();
    let mut body = base64url_decode(body_b64).unwrap();
    body[0] ^= 0x01;
    let tampered_msg = format!(
        "{PASETO_V4_PUBLIC_HEADER}{}.{footer_b64}",
        base64url_encode(&body)
    );
    assert_eq!(
        verify_paseto_v4_public(&verifying_key, &tampered_msg, implicit),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    body[0] ^= 0x01;
    let last = body.len() - 1;
    body[last] ^= 0x01;
    let tampered_sig = format!(
        "{PASETO_V4_PUBLIC_HEADER}{}.{footer_b64}",
        base64url_encode(&body)
    );
    assert_eq!(
        verify_paseto_v4_public(&verifying_key, &tampered_sig, implicit),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    let mut bad_footer = base64url_decode(footer_b64).unwrap();
    bad_footer[0] ^= 0x01;
    let tampered_footer = format!(
        "{PASETO_V4_PUBLIC_HEADER}{body_b64}.{}",
        base64url_encode(&bad_footer)
    );
    assert_eq!(
        verify_paseto_v4_public(&verifying_key, &tampered_footer, implicit),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    // 6. _into zero-write-before-verify & OutputBufferTooSmall & exact-cap boundary
    let mut msg_sentinel = [0xA5u8; 64];
    let mut ftr_sentinel = [0x5Au8; 32];
    assert_eq!(
        verify_paseto_v4_public_into(
            &verifying_key,
            &tampered_sig,
            implicit,
            &mut msg_sentinel,
            &mut ftr_sentinel,
        ),
        Err(PrimitiveError::PasetoVerificationFailed)
    );
    assert_eq!(msg_sentinel, [0xA5u8; 64]);
    assert_eq!(ftr_sentinel, [0x5Au8; 32]);

    let mut sign_out = [0u8; 256];
    let signed_into =
        sign_paseto_v4_public_into(&signing_key, message, footer, implicit, &mut sign_out).unwrap();
    assert_eq!(signed_into.expose_secret(), token.as_str());
    let (v_msg, v_ftr) = verify_paseto_v4_public_into(
        &verifying_key,
        signed_into.expose_secret(),
        implicit,
        &mut msg_sentinel,
        &mut ftr_sentinel,
    )
    .unwrap();
    assert_eq!(v_msg, message);
    assert_eq!(v_ftr, footer);

    let mut tiny = [0u8; 4];
    assert!(matches!(
        sign_paseto_v4_public_into(&signing_key, message, footer, implicit, &mut tiny),
        Err(PrimitiveError::OutputBufferTooSmall { .. })
    ));
    assert!(matches!(
        verify_paseto_v4_public_into(
            &verifying_key,
            token.as_str(),
            implicit,
            &mut tiny,
            &mut ftr_sentinel
        ),
        Err(PrimitiveError::OutputBufferTooSmall { .. })
    ));

    // 7. Oversized token cap check
    let oversized_token = format!(
        "{PASETO_V4_PUBLIC_HEADER}{}",
        "A".repeat(DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES)
    );
    assert_eq!(
        verify_paseto_v4_public(&verifying_key, &oversized_token, b""),
        Err(PrimitiveError::TokenTooLarge {
            actual: oversized_token.len(),
            max: DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES,
        })
    );
}

#[path = "primitives/rfc_and_caps.rs"]
mod rfc_and_caps;
