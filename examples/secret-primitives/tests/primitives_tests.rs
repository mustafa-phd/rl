//! اختبارات تكامل للواجهة العامة لحزمة `secret-primitives`.

#![cfg(test)]
use rl_test_utils::assert_zeroize_on_drop;
use secret_primitives::{
    AesGcmInboundNonce, AesGcmNonceCounter, AesGcmNonceDomain, AesGcmOutboundNonce,
    CsrfInboundNonce, CsrfNonceDomain, CsrfOutboundNonce, CtDigest32, MinLenSecret,
    MinLenSecretError, NonEmptySecretDomain, NonEmptySecretString, NonceDomain,
    PasetoLocalInboundNonce, PasetoLocalNonceDomain, PasetoLocalOutboundNonce, Secret,
    SecretBuffer, SecretKeyBytes, SecretStr, SecretString, constant_time_eq,
    constant_time_eq_choice,
};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[test]
fn all_secret_primitives_implement_zeroize_on_drop() {
    assert_zeroize_on_drop::<SecretKeyBytes<16>>();
    assert_zeroize_on_drop::<SecretKeyBytes<32>>();
    assert_zeroize_on_drop::<SecretBuffer>();
    assert_zeroize_on_drop::<MinLenSecret<32>>();
    assert_zeroize_on_drop::<SecretString>();
    assert_zeroize_on_drop::<Secret<String>>();
    assert_zeroize_on_drop::<CtDigest32>();
    assert_zeroize_on_drop::<AesGcmOutboundNonce>();
    assert_zeroize_on_drop::<AesGcmInboundNonce>();
    assert_zeroize_on_drop::<PasetoLocalOutboundNonce>();
    assert_zeroize_on_drop::<PasetoLocalInboundNonce>();
    assert_zeroize_on_drop::<CsrfOutboundNonce>();
    assert_zeroize_on_drop::<CsrfInboundNonce>();
    assert_zeroize_on_drop::<AesGcmNonceCounter>();
}

#[test]
fn constant_time_eq_compares_slices_accurately() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"secret-tag-123", b"secret-tag-123"));
    assert!(!constant_time_eq(b"secret-tag-123", b"secret-tag-124"));
    assert!(!constant_time_eq(b"short", b"longer"));

    assert!(bool::from(constant_time_eq_choice(b"", b"")));
    assert!(bool::from(constant_time_eq_choice(
        b"secret-tag-123",
        b"secret-tag-123"
    )));
    assert!(!bool::from(constant_time_eq_choice(
        b"secret-tag-123",
        b"secret-tag-124"
    )));
    assert!(!bool::from(constant_time_eq_choice(b"short", b"longer")));

    let combined_ok =
        constant_time_eq_choice(b"alice", b"alice") & constant_time_eq_choice(b"tok-1", b"tok-1");
    let combined_bad =
        constant_time_eq_choice(b"alice", b"alice") & constant_time_eq_choice(b"tok-1", b"tok-2");
    assert!(bool::from(combined_ok));
    assert!(!bool::from(combined_bad));
}

#[test]
fn generic_secret_redacts_debug_display_and_zeroizes() {
    let mut secret = Secret::new("sk_live_very_secret_token".to_string());
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(secret.expose_secret(), "sk_live_very_secret_token");
    secret.zeroize();
    assert!(secret.expose_secret().is_empty());
}

#[test]
fn secret_key_bytes_redacts_debug_zeroizes_and_compares_constant_time() {
    let mut key_a = SecretKeyBytes::new([0xABu8; 32]);
    let key_b = SecretKeyBytes::from([0xABu8; 32]);
    let mut diff_bytes = [0xABu8; 32];
    diff_bytes[31] ^= 0x01;
    let key_c = SecretKeyBytes::from_writer(|out| out.copy_from_slice(&diff_bytes));

    assert_eq!(key_a.len(), 32);
    assert!(!key_a.is_empty());
    assert!(bool::from(key_a.ct_eq(&key_b)));
    assert!(!bool::from(key_a.ct_eq(&key_c)));

    let rendered = format!("{key_a:?}");
    assert_eq!(rendered, "SecretKeyBytes<32>([REDACTED])");
    assert!(!rendered.contains("171"));
    assert!(!rendered.contains("AB"));

    key_a.zeroize();
    assert_eq!(key_a.as_bytes(), &[0u8; 32]);

    let err_res: Result<SecretKeyBytes<32>, &str> = SecretKeyBytes::try_from_writer(|out| {
        out[0] = 0xFF;
        Err("kdf failure")
    });
    assert_eq!(err_res.unwrap_err(), "kdf failure");
}

#[test]
fn secret_buffer_redacts_debug_zeroizes_and_compares_constant_time() {
    let mut buf_a = SecretBuffer::from_bytes(b"super-secret-plaintext".to_vec());
    let buf_b = SecretBuffer::from(b"super-secret-plaintext".to_vec());
    let buf_c = SecretBuffer::new(b"other-plaintext-buffer".to_vec());

    assert_eq!(buf_a.len(), 22);
    assert!(!buf_a.is_empty());
    assert_eq!(buf_a.as_ref(), b"super-secret-plaintext");
    assert!(bool::from(buf_a.ct_eq(&buf_b)));
    assert!(!bool::from(buf_a.ct_eq(&buf_c)));

    let rendered = format!("{buf_a:?}");
    assert_eq!(rendered, "SecretBuffer([REDACTED])");
    assert!(!rendered.contains("super-secret"));

    buf_a.zeroize();
    assert!(buf_a.is_empty());
    assert_eq!(buf_a.len(), 0);
}

#[test]
fn secret_string_redacts_debug_zeroizes_and_compares_constant_time() {
    let mut s_a = SecretString::new("pr:42:top-secret-token");
    let s_b = SecretString::from("pr:42:top-secret-token");
    let s_c = SecretString::from("pr:42:different-token!".to_string());

    assert_eq!(s_a.as_str(), "pr:42:top-secret-token");
    assert_eq!(s_a.len(), 22);
    assert!(!s_a.is_empty());
    assert!(bool::from(s_a.ct_eq(&s_b)));
    assert!(!bool::from(s_a.ct_eq(&s_c)));

    let rendered = format!("{s_a:?}");
    assert_eq!(rendered, "SecretString([REDACTED])");
    assert!(!rendered.contains("top-secret-token"));

    s_a.zeroize();
    assert!(s_a.is_empty());
    assert_eq!(s_a.as_str(), "");
}

#[test]
fn secret_str_redacts_debug_display_exposes_and_compares_constant_time() {
    let raw = "v4.local.super-secret-paseto-token";
    let s_a = SecretStr::new(raw);
    let s_copy = s_a;
    let s_other = SecretStr::new("v4.local.different-paseto-token!!!");
    let empty = SecretStr::new("");

    assert_eq!(s_a.expose_secret(), raw);
    assert_eq!(s_copy.expose_secret(), raw);
    assert_eq!(s_a.len(), raw.len());
    assert!(!s_a.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.expose_secret(), "");

    assert!(bool::from(s_a.ct_eq(&s_copy)));
    assert!(!bool::from(s_a.ct_eq(&s_other)));

    let dbg = format!("{s_a:?}");
    let disp = format!("{s_a}");
    assert_eq!(dbg, "[REDACTED]");
    assert_eq!(disp, "[REDACTED]");
    assert!(!dbg.contains("super-secret"));
    assert!(!disp.contains("super-secret"));
    assert_eq!(format!("{empty:?}"), "[REDACTED]");
    assert_eq!(format!("{empty}"), "[REDACTED]");
}

#[test]
fn ct_digest32_redacts_debug_zeroizes_and_uses_constant_time_equality() {
    let mut d_a = CtDigest32::new([0x5Cu8; 32]);
    let d_b = CtDigest32::from([0x5Cu8; 32]);
    let d_writer = CtDigest32::from_writer(|out| out.fill(0x5C));
    assert_eq!(d_a, d_writer);
    let mut diff = [0x5Cu8; 32];
    diff[0] ^= 0x01;
    let d_c = CtDigest32::new(diff);

    assert!(bool::from(d_a.ct_eq(&d_b)));
    assert!(!bool::from(d_a.ct_eq(&d_c)));
    assert_eq!(d_a, d_b);
    assert_ne!(d_a, d_c);

    let mut set = HashSet::new();
    assert!(set.insert(d_writer));
    assert!(!set.insert(d_b));
    assert!(set.contains(&d_a));
    assert!(!set.contains(&d_c));

    let rendered = format!("{d_a:?}");
    assert_eq!(rendered, "CtDigest32([REDACTED])");
    assert!(!rendered.contains("92"));
    assert!(!rendered.contains("5C"));

    d_a.zeroize();
    assert_eq!(d_a.as_bytes(), &[0u8; 32]);
}

#[test]
fn outbound_and_inbound_nonces_redact_debug_zeroize_and_enforce_domain_lengths() {
    assert_eq!(AesGcmNonceDomain::LEN, 12);
    assert_eq!(PasetoLocalNonceDomain::LEN, 32);
    assert_eq!(CsrfNonceDomain::LEN, 16);
    assert_eq!(core::mem::size_of::<AesGcmNonceDomain>(), 0);
    assert_eq!(core::mem::size_of::<PasetoLocalNonceDomain>(), 0);
    assert_eq!(core::mem::size_of::<CsrfNonceDomain>(), 0);

    assert_zeroize_on_drop::<AesGcmOutboundNonce>();
    assert_zeroize_on_drop::<PasetoLocalOutboundNonce>();
    assert_zeroize_on_drop::<CsrfOutboundNonce>();
    assert_zeroize_on_drop::<AesGcmNonceCounter>();

    // التحقق من التوليد العشوائي الإنتاجي ومن مولّد العدّاد الرتيب المختوم
    let rand_a = AesGcmOutboundNonce::generate().unwrap();
    let rand_b = AesGcmOutboundNonce::generate().unwrap();
    assert_ne!(rand_a.consume_with(|b| *b), rand_b.consume_with(|b| *b));

    let iv = [0x10u8; 12];
    let mut counter = AesGcmNonceCounter::new(iv);
    let (c0, s0) = counter.next_nonce().unwrap();
    let (c1, s1) = counter.next_nonce().unwrap();
    assert_eq!((s0, s1), (0, 1));
    assert_eq!(c0.consume_with(|b| *b), iv);
    let mut expected_1 = iv;
    expected_1[11] ^= 1;
    assert_eq!(c1.consume_with(|b| *b), expected_1);
    assert_eq!(counter.next_seq(), Some(2));
    assert!(format!("{counter:?}").contains("[REDACTED]"));

    let mut inbound = AesGcmInboundNonce::try_from_slice(&[0x7Au8; 12]).unwrap();
    assert_eq!(inbound.len(), 12);
    assert!(!inbound.is_empty());
    assert_eq!(inbound.as_bytes(), &[0x7Au8; 12]);
    assert_eq!(inbound.as_slice(), &[0x7Au8; 12]);
    assert_eq!(
        format!("{inbound:?}"),
        "InboundNonce<AesGcmNonce>([REDACTED])"
    );
    assert!(AesGcmInboundNonce::try_from_slice(&[0x7Au8; 11]).is_none());
    assert!(AesGcmInboundNonce::try_from_slice(&[0x7Au8; 16]).is_none());
    let inbound_same = AesGcmInboundNonce::from_bytes([0x7Au8; 12]);
    assert!(bool::from(inbound.ct_eq(&inbound_same)));
    inbound.zeroize();
    assert_eq!(inbound.as_bytes(), &[0u8; 12]);
}

#[test]
fn min_len_secret_enforces_lower_bound_redacts_debug_and_zeroizes() {
    assert_eq!(
        MinLenSecret::<32>::try_new(b"".as_slice()).unwrap_err(),
        MinLenSecretError { min: 32, actual: 0 }
    );
    assert_eq!(
        MinLenSecret::<32>::try_new(vec![0xAAu8; 31]).unwrap_err(),
        MinLenSecretError {
            min: 32,
            actual: 31
        }
    );

    let key_32 = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
    let key_32_same = MinLenSecret::<32>::try_new(vec![0x11u8; 32]).unwrap();
    let key_131 = MinLenSecret::<32>::try_new(vec![0xAAu8; 131]).unwrap();

    assert_eq!(key_32.len(), 32);
    assert!(!key_32.is_empty());
    assert_eq!(key_32.as_bytes(), &[0x11u8; 32]);
    assert_eq!(key_32.as_ref(), &[0x11u8; 32]);
    assert_eq!(key_131.len(), 131);
    assert!(bool::from(key_32.ct_eq(&key_32_same)));
    assert!(!bool::from(key_32.ct_eq(&key_131)));

    let rendered = format!("{key_32:?}");
    assert_eq!(rendered, "MinLenSecret<32>([REDACTED])");
    assert!(!rendered.contains("17"));

    // يظل ثابت len() >= MIN محفوظًا طوال عمر القيمة، ويُصفَّر المخزن عند الإسقاط (ZeroizeOnDrop)
    assert!(key_32.len() >= 32);
    assert_zeroize_on_drop::<MinLenSecret<32>>();
    drop(key_32);
}

#[test]
fn non_empty_secret_string_rejects_blank_redacts_debug_and_implements_zeroize_on_drop() {
    #[derive(Debug, PartialEq, Eq)]
    struct EmptyToken;

    struct TokenDomain;
    impl NonEmptySecretDomain for TokenDomain {
        type Error = EmptyToken;

        fn empty_error() -> Self::Error {
            EmptyToken
        }
    }

    struct CustomDebugDomain;
    impl NonEmptySecretDomain for CustomDebugDomain {
        type Error = &'static str;
        const DEBUG_REDACTED: &'static str = "CustomSecret([REDACTED])";

        fn empty_error() -> Self::Error {
            "blank custom secret"
        }
    }

    type TokenSecret = NonEmptySecretString<TokenDomain>;
    type CustomSecret = NonEmptySecretString<CustomDebugDomain>;

    for blank in ["", " ", "   ", "\t\r\n"] {
        assert_eq!(TokenSecret::new(blank).unwrap_err(), EmptyToken);
        assert_eq!(CustomSecret::new(blank).unwrap_err(), "blank custom secret");
    }

    let a = TokenSecret::new("tok_live_secret_value").unwrap();
    let b = TokenSecret::new("tok_live_secret_value").unwrap();
    let c = TokenSecret::new("tok_live_other_secret").unwrap();

    assert_eq!(a.as_str(), "tok_live_secret_value");
    assert_eq!(a.as_bytes(), b"tok_live_secret_value");
    assert!(bool::from(a.ct_eq(&b)));
    assert!(!bool::from(a.ct_eq(&c)));

    let rendered = format!("{a:?}");
    assert_eq!(rendered, "[REDACTED]");
    assert!(!rendered.contains("tok_live_secret_value"));

    let custom = CustomSecret::new("custom-secret").unwrap();
    assert_eq!(format!("{custom:?}"), "CustomSecret([REDACTED])");
    assert!(!format!("{custom:?}").contains("custom-secret"));

    assert_zeroize_on_drop::<TokenSecret>();
    assert_zeroize_on_drop::<CustomSecret>();
}
