#![cfg(test)]
#![forbid(unsafe_code)]

use level_09_fuzz::tokens_paseto_into::{
    PASETO_STACK_MAX_FOOTER_LEN, PASETO_STACK_MAX_PLAINTEXT_LEN,
    fuzz_paseto_v4_local_into_and_min_len_secret,
};
use secret_primitives::{MinLenSecret, MinLenSecretError};
use token_primitives::{
    PASETO_V4_LOCAL_NONCE_LEN, PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError,
    open_paseto_v4_local_into, seal_paseto_v4_local_into,
};

#[test]
fn paseto_into_fuzz_target_covers_stack_spillover_and_min_len_secret() {
    let mut seed = vec![0x33u8; PASETO_V4_LOCAL_NONCE_LEN];
    seed.extend_from_slice(&[
        5, b'h', b'e', b'l', b'l', b'o', // plaintext
        4, b'm', b'e', b't', b'a', // footer
        3, b'c', b't', b'x', // implicit assertion
    ]);
    fuzz_paseto_v4_local_into_and_min_len_secret(&seed);

    // حزمة فارغة الصدر والتذييل والادعاء الضمني
    let mut empty_seed = vec![0x11u8; PASETO_V4_LOCAL_NONCE_LEN];
    empty_seed.extend_from_slice(&[0, 0, 0]);
    fuzz_paseto_v4_local_into_and_min_len_secret(&empty_seed);

    // مدخل قصير لا يسبب panic
    fuzz_paseto_v4_local_into_and_min_len_secret(&[0x7Fu8; 7]);
}

#[test]
fn paseto_into_rejects_undersized_buffers_and_never_writes_before_mac() {
    let key = PasetoLocalKey::new([0x5Au8; 32]);
    let nonce = [0x12u8; PASETO_V4_LOCAL_NONCE_LEN];
    let pt = b"confidential-session-payload";
    let footer = b"{\"kid\":\"k1\"}";
    let assertion = b"tenant=acme";

    let mut tok_buf = [0u8; 512];
    let tok_len = seal_paseto_v4_local_into(
        &key,
        PasetoLocalOutboundNonce::from_bytes(nonce),
        pt,
        footer,
        assertion,
        &mut tok_buf,
    )
    .expect("oversized stack buffer must seal")
    .len();

    // مخزن ختم ناقص ببايت واحد يرفض بـ OutputBufferTooSmall
    assert_eq!(
        seal_paseto_v4_local_into(
            &key,
            PasetoLocalOutboundNonce::from_bytes(nonce),
            pt,
            footer,
            assertion,
            &mut tok_buf[..tok_len - 1],
        )
        .unwrap_err(),
        PrimitiveError::OutputBufferTooSmall {
            required: tok_len,
            actual: tok_len - 1,
        }
    );

    // إعادة الختم ثم التحقق من أن فشل MAC لا يكتب أي بايت في plaintext_out أو footer_out
    let tok = seal_paseto_v4_local_into(
        &key,
        PasetoLocalOutboundNonce::from_bytes(nonce),
        pt,
        footer,
        assertion,
        &mut tok_buf[..tok_len],
    )
    .expect("exact buffer must seal");

    let mut pt_out = [0xA5u8; 64];
    let mut footer_out = [0x5Au8; 32];
    assert_eq!(
        open_paseto_v4_local_into(
            &key,
            tok.expose_secret(),
            b"tenant=evil",
            &mut pt_out,
            &mut footer_out,
        ),
        Err(PrimitiveError::PasetoDecryptionFailed)
    );
    assert!(pt_out.iter().all(|&b| b == 0xA5));
    assert!(footer_out.iter().all(|&b| b == 0x5A));
}

#[test]
fn paseto_into_exercises_exact_stack_boundaries_and_heap_spillover() {
    let key = PasetoLocalKey::new([0x99u8; 32]);
    let nonce = [0x44u8; PASETO_V4_LOCAL_NONCE_LEN];

    // الحد الدقيق للمكدس (2048 B للجسم المفكوك و 512 B للتذييل) مقابل التجاوز ببايت واحد (Heap spillover)
    for (pt_len, footer_len) in [
        (PASETO_STACK_MAX_PLAINTEXT_LEN, PASETO_STACK_MAX_FOOTER_LEN),
        (
            PASETO_STACK_MAX_PLAINTEXT_LEN + 1,
            PASETO_STACK_MAX_FOOTER_LEN + 1,
        ),
        (PASETO_STACK_MAX_PLAINTEXT_LEN + 512, 0),
        (0, PASETO_STACK_MAX_FOOTER_LEN + 256),
    ] {
        let pt = vec![0x3Au8; pt_len];
        let footer = vec![0x7Bu8; footer_len];
        let mut tok_buf = vec![0u8; 8192];
        let mut pt_out = vec![0u8; pt_len + 8];
        let mut footer_out = vec![0u8; footer_len + 8];

        let tok = seal_paseto_v4_local_into(
            &key,
            PasetoLocalOutboundNonce::from_bytes(nonce),
            &pt,
            &footer,
            b"boundary-check",
            &mut tok_buf,
        )
        .expect("seal_paseto_v4_local_into must succeed across stack/heap boundary");

        let (opened_pt, opened_footer) = open_paseto_v4_local_into(
            &key,
            tok.expose_secret(),
            b"boundary-check",
            &mut pt_out,
            &mut footer_out,
        )
        .expect("open_paseto_v4_local_into must roundtrip across stack/heap boundary");
        assert_eq!(opened_pt, pt.as_slice());
        assert_eq!(opened_footer, footer.as_slice());
    }
}

#[test]
fn min_len_secret_try_new_checks_below_equal_and_above_min() {
    assert_eq!(
        MinLenSecret::<32>::try_new([0x11u8; 31].as_slice()).unwrap_err(),
        MinLenSecretError {
            min: 32,
            actual: 31,
        }
    );
    let exact = MinLenSecret::<32>::try_new([0x22u8; 32].as_slice()).unwrap();
    assert_eq!(exact.len(), 32);
    assert_eq!(exact.as_bytes(), &[0x22u8; 32]);
    assert_eq!(format!("{exact:?}"), "MinLenSecret<32>([REDACTED])");

    let above = MinLenSecret::<32>::try_new([0x33u8; 48].as_slice()).unwrap();
    assert_eq!(above.len(), 48);
    assert_eq!(above.as_slice(), &[0x33u8; 48]);
}

#[test]
fn secret_str_redacts_debug_display_and_checks_constant_time_eq() {
    use secret_primitives::SecretStr;
    use subtle::ConstantTimeEq;

    let empty = SecretStr::new("");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(format!("{empty:?}"), "[REDACTED]");
    assert_eq!(format!("{empty}"), "[REDACTED]");

    let tok_a = SecretStr::new("v4.local.sensitive-token-value");
    let tok_same = SecretStr::new("v4.local.sensitive-token-value");
    let tok_diff = SecretStr::new("v4.local.sensitive-token-valuX");
    assert!(!tok_a.is_empty());
    assert_eq!(tok_a.len(), "v4.local.sensitive-token-value".len());
    assert_eq!(tok_a.expose_secret(), "v4.local.sensitive-token-value");
    assert_eq!(format!("{tok_a:?}"), "[REDACTED]");
    assert_eq!(format!("{tok_a}"), "[REDACTED]");
    assert!(bool::from(tok_a.ct_eq(&tok_same)));
    assert!(!bool::from(tok_a.ct_eq(&tok_diff)));
}
