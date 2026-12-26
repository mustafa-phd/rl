use super::*;
use crate::aead::session::{Active, AeadOpener, AeadSealer, RekeyNeeded, SealerStep};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[test]
fn constant_time_equality_behaves_correctly() {
    let tag_a = [0xABu8; 32];
    let tag_b = [0xABu8; 32];
    let mut tag_c = [0xABu8; 32];
    tag_c[31] ^= 0x01;

    assert!(constant_time_eq(&tag_a, &tag_b));
    assert!(!constant_time_eq(&tag_a, &tag_c));
    assert!(!constant_time_eq(&tag_a, &tag_a[..16]));
}

#[test]
fn secret_key_debug_redacts_material_and_zeroizes_explicitly() {
    let mut key = SecretKey::new([0xDEu8; 32]);
    let same_key = SecretKey::new([0xDEu8; 32]);
    let diff_key = SecretKey::new([0xDFu8; 32]);
    assert!(bool::from(key.ct_eq(&same_key)));
    assert!(!bool::from(key.ct_eq(&diff_key)));

    let rendered = format!("{key:?}");
    assert_eq!(rendered, "SecretKey([REDACTED])");
    assert!(!rendered.contains("222"));
    assert!(!rendered.contains("DE"));

    key.zeroize();
    assert_eq!(key.as_bytes(), &[0u8; 32]);
}

#[test]
fn secret_buffer_and_secret_key_implement_zeroize_on_drop_and_redact_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<SecretKey>();
    assert_zeroize_on_drop::<SecretKeyBytes<32>>();
    assert_zeroize_on_drop::<SecretKeyBytes<12>>();
    assert_zeroize_on_drop::<SecretBuffer>();
    assert_zeroize_on_drop::<NonceSequence>();
    assert_zeroize_on_drop::<AeadSealer<Active>>();
    assert_zeroize_on_drop::<AeadSealer<RekeyNeeded>>();
    assert_zeroize_on_drop::<SealerStep>();
    assert_eq!(std::mem::size_of::<Active>(), 0);
    assert_eq!(std::mem::size_of::<RekeyNeeded>(), 0);
    assert_zeroize_on_drop::<AeadOpener>();
    assert_zeroize_on_drop::<AesGcmOutboundNonce>();
    assert_zeroize_on_drop::<AesGcmInboundNonce>();

    let buf = SecretBuffer::new(b"sensitive-aead-plaintext".to_vec());
    let rendered = format!("{buf:?}");
    assert_eq!(rendered, "SecretBuffer([REDACTED])");
    assert!(!rendered.contains("sensitive-aead-plaintext"));
}

#[test]
fn nonce_sequence_implements_zeroize_on_drop_and_redacts_static_iv_in_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<NonceSequence>();

    let iv = [
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
    ];
    let mut seq = NonceSequence::with_limit(SecretKeyBytes::new(iv), 16);
    let _ = seq.next_nonce().unwrap();

    let rendered = format!("{seq:?}");
    assert!(rendered.contains("NonceSequence"));
    assert!(rendered.contains("[REDACTED]"));
    assert!(rendered.contains("emitted: 1"));
    assert!(rendered.contains("max_messages: 16"));
    for byte in iv {
        assert!(
            !rendered.contains(&byte.to_string()),
            "Debug output leaked static_iv byte {byte}: {rendered}"
        );
    }
}

#[test]
fn secret_key_in_place_constructors_populate_and_propagate_errors() {
    let key = SecretKey::from_writer(|out| out.copy_from_slice(&[0x5Au8; 32]));
    assert_eq!(key.as_bytes(), &[0x5Au8; 32]);

    let ok_key: Result<SecretKey, &str> = SecretKey::try_from_writer(|out| {
        out.fill(0xA5);
        Ok(())
    });
    assert_eq!(ok_key.unwrap().as_bytes(), &[0xA5u8; 32]);

    let err_key: Result<SecretKey, &str> = SecretKey::try_from_writer(|out| {
        out[0] = 0xFF;
        Err("kdf failed")
    });
    assert_eq!(err_key.unwrap_err(), "kdf failed");
}

#[test]
fn deterministic_nonce_sequence_xors_counter_and_rejects_u64_overflow() {
    let iv = [
        0x10, 0x20, 0x30, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0F,
    ];
    let mut seq_gen = NonceSequence::new(SecretKeyBytes::new(iv));

    let (n0, s0) = seq_gen.next_nonce().unwrap();
    let (n1, s1) = seq_gen.next_nonce().unwrap();
    let n0_bytes = n0.consume_with(|b| *b);
    let n1_bytes = n1.consume_with(|b| *b);
    assert_eq!(s0, 0);
    assert_eq!(s1, 1);
    assert_eq!(&n0_bytes, &iv);
    assert_eq!(&n1_bytes[0..4], &iv[0..4]);
    assert_eq!(n1_bytes[11], 0x0F ^ 0x01);
    assert_ne!(n0_bytes, n1_bytes);
    assert_eq!(derive_nonce(&iv, 1), n1_bytes);

    // عند الوصول إلى u64::MAX يُسمح باستخدامه مرة واحدة ثم يُرفض الالتفاف بـ NonceOverflow
    let mut near_limit = NonceSequence::starting_at(SecretKeyBytes::new(iv), u64::MAX);
    let (n_max, s_max) = near_limit.next_nonce().unwrap();
    assert_eq!(s_max, u64::MAX);
    assert_eq!(n_max.consume_with(|b| *b), derive_nonce(&iv, u64::MAX));
    assert_eq!(
        near_limit.next_nonce().unwrap_err(),
        AeadError::NonceOverflow
    );
}

#[test]
fn nonce_sequence_enforces_rekeying_limit() {
    let iv = [0xAAu8; 12];

    // السقف الافتراضي مطابق لـ RFC 9001 §6.6 (2^23 رسالة)
    let default_seq = NonceSequence::new(SecretKeyBytes::new(iv));
    assert_eq!(default_seq.max_messages(), DEFAULT_MAX_MESSAGES);
    assert_eq!(default_seq.max_messages(), 1 << 23);
    assert_eq!(default_seq.emitted(), 0);

    // فرض سقف مخصّص عبر with_limit
    let mut limited = NonceSequence::with_limit(SecretKeyBytes::new(iv), 3);
    assert_eq!(limited.next_nonce().unwrap().1, 0);
    assert_eq!(limited.next_nonce().unwrap().1, 1);
    assert_eq!(limited.next_nonce().unwrap().1, 2);
    assert_eq!(limited.emitted(), 3);
    assert_eq!(limited.next_nonce().unwrap_err(), AeadError::RekeyRequired);
    assert_eq!(limited.next_nonce().unwrap_err(), AeadError::RekeyRequired);

    // سقف صفري يرفض التشفير فورًا ويطلب إعادة توليد المفتاح
    let mut zero_limit = NonceSequence::with_limit(SecretKeyBytes::new(iv), 0);
    assert_eq!(
        zero_limit.next_nonce().unwrap_err(),
        AeadError::RekeyRequired
    );
}
