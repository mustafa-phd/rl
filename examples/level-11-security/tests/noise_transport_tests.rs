#![cfg(test)]

use level_11_security::noise_transport::{
    MAX_NOISE_MESSAGE_LEN, NoiseError, NoiseSession, Pinned, Unpinned, establish_xx_session_pair,
};
use rl_test_utils::assert_send_sync;

const AEAD_TAG_LEN: usize = 16;

fn pin_pair(
    initiator: NoiseSession<Unpinned>,
    responder: NoiseSession<Unpinned>,
) -> (NoiseSession<Pinned>, NoiseSession<Pinned>) {
    let responder_pub: [u8; 32] = initiator
        .remote_static_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    let initiator_pub: [u8; 32] = responder
        .remote_static_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    (
        initiator.pin_remote_static(&responder_pub).unwrap(),
        responder.pin_remote_static(&initiator_pub).unwrap(),
    )
}

#[test]
fn noise_xx_handshake_and_bidirectional_roundtrip() {
    let (initiator, responder) = establish_xx_session_pair().unwrap();

    // كلا الطرفين تعرّف على المفتاح العام الثابت للطرف المقابل (32 بايت X25519)
    assert_eq!(
        initiator.remote_static_public_key().map(<[u8]>::len),
        Some(32)
    );
    assert_eq!(
        responder.remote_static_public_key().map(<[u8]>::len),
        Some(32)
    );
    assert_ne!(
        initiator.remote_static_public_key(),
        responder.remote_static_public_key()
    );

    let (mut initiator, mut responder) = pin_pair(initiator, responder);

    // إرسال من المبادر إلى المستجيب
    let ct1 = initiator.encrypt(b"ping over Noise_XX").unwrap();
    assert_ne!(ct1, b"ping over Noise_XX");
    let pt1 = responder.decrypt(&ct1).unwrap();
    assert_eq!(pt1.as_slice(), b"ping over Noise_XX");
    assert_eq!(format!("{pt1:?}"), "SecretBuffer([REDACTED])");

    // رد من المستجيب إلى المبادر
    let ct2 = responder.encrypt(b"pong authenticated").unwrap();
    let pt2 = initiator.decrypt(&ct2).unwrap();
    assert_eq!(pt2.as_slice(), b"pong authenticated");
}

#[test]
fn noise_pin_remote_static_rejects_mismatched_key() {
    let (initiator, _responder) = establish_xx_session_pair().unwrap();
    let mut wrong_key: [u8; 32] = initiator
        .remote_static_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    wrong_key[31] ^= 0x01;

    let err = initiator.pin_remote_static(&wrong_key).err().unwrap();
    assert!(matches!(err, NoiseError::RemoteKeyMismatch));
}

#[test]
fn noise_rejects_tampered_ciphertext() {
    let (initiator, responder) = establish_xx_session_pair().unwrap();
    let (mut initiator, mut responder) = pin_pair(initiator, responder);
    let mut ct = initiator.encrypt(b"integrity-protected").unwrap();
    ct[0] ^= 0xFF;

    assert!(responder.decrypt(&ct).is_err());
}

#[test]
fn noise_rejects_oversized_plaintext_with_payload_too_large() {
    let (initiator, responder) = establish_xx_session_pair().unwrap();
    let (mut initiator, _responder) = pin_pair(initiator, responder);
    let oversized_plaintext = vec![0xAB; MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN + 1];

    let err = initiator.encrypt(&oversized_plaintext).unwrap_err();
    assert!(matches!(err, NoiseError::PayloadTooLarge { max: 65_519 }));
    assert_eq!(
        err.to_string(),
        "payload exceeds Noise maximum plaintext length (65519 bytes)"
    );
}

#[test]
fn noise_rejects_oversized_ciphertext_with_message_too_large() {
    let (initiator, responder) = establish_xx_session_pair().unwrap();
    let (_initiator, mut responder) = pin_pair(initiator, responder);
    let oversized_ciphertext = vec![0xCD; MAX_NOISE_MESSAGE_LEN + 1];

    let err = responder.decrypt(&oversized_ciphertext).unwrap_err();
    assert!(matches!(err, NoiseError::MessageTooLarge { max: 65_535 }));
    assert_eq!(
        err.to_string(),
        "ciphertext exceeds Noise maximum wire message length (65535 bytes)"
    );
}

#[test]
fn noise_accepts_exact_maximum_plaintext_and_wire_message_lengths() {
    let (initiator, responder) = establish_xx_session_pair().unwrap();
    let (mut initiator, mut responder) = pin_pair(initiator, responder);
    let max_plaintext = vec![0x42; MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN];

    let ct = initiator.encrypt(&max_plaintext).unwrap();
    assert_eq!(ct.len(), MAX_NOISE_MESSAGE_LEN);
    let pt = responder.decrypt(&ct).unwrap();
    assert_eq!(pt.as_slice(), max_plaintext.as_slice());
}

#[test]
fn noise_encrypt_into_and_decrypt_into_roundtrip_capacity_and_zeroize_on_error() {
    assert_send_sync::<NoiseSession<Unpinned>>();
    assert_send_sync::<NoiseSession<Pinned>>();

    let (initiator, responder) = establish_xx_session_pair().unwrap();
    let (mut initiator, mut responder) = pin_pair(initiator, responder);

    let plaintext = b"zero-alloc-noise-frame";
    let mut ct_buf = [0u8; 64];
    let mut pt_buf = [0u8; 64];

    // رفض مخزن خرج أصغر من المطلوب عند التشفير
    let mut tiny_ct = [0u8; 8];
    let err = initiator.encrypt_into(plaintext, &mut tiny_ct).unwrap_err();
    assert!(matches!(
        err,
        NoiseError::OutputBufferTooSmall {
            required,
            provided: 8
        } if required == plaintext.len() + AEAD_TAG_LEN
    ));

    // تشفير وفك تشفير ناجحان عبر شرائح المكدّس
    let ct_len = initiator.encrypt_into(plaintext, &mut ct_buf).unwrap();
    assert_eq!(ct_len, plaintext.len() + AEAD_TAG_LEN);

    // رفض مخزن خرج أصغر من المطلوب عند فك التشفير
    let mut tiny_pt = [0u8; 4];
    let err = responder
        .decrypt_into(&ct_buf[..ct_len], &mut tiny_pt)
        .unwrap_err();
    assert!(matches!(
        err,
        NoiseError::OutputBufferTooSmall {
            required,
            provided: 4
        } if required == plaintext.len()
    ));

    let pt_len = responder
        .decrypt_into(&ct_buf[..ct_len], &mut pt_buf)
        .unwrap();
    assert_eq!(&pt_buf[..pt_len], plaintext);

    // عند التلاعب بالنص المشفّر يجب فشل decrypt_into وتصفير مخزن الخرج بالكامل
    let ct2_len = initiator
        .encrypt_into(b"tamper-check", &mut ct_buf)
        .unwrap();
    ct_buf[0] ^= 0xFF;
    let mut dirty_out = [0xAAu8; 32];
    assert!(
        responder
            .decrypt_into(&ct_buf[..ct2_len], &mut dirty_out)
            .is_err()
    );
    assert!(
        dirty_out.iter().all(|&b| b == 0),
        "decrypt_into must zeroize output buffer on failure"
    );

    // رفض الحمولات والرسائل التي تتجاوز الحد الأقصى
    let oversized_plaintext = vec![0xAB; MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN + 1];
    assert!(matches!(
        initiator.encrypt_into(&oversized_plaintext, &mut ct_buf),
        Err(NoiseError::PayloadTooLarge { max: 65_519 })
    ));

    let oversized_ciphertext = vec![0xCD; MAX_NOISE_MESSAGE_LEN + 1];
    assert!(matches!(
        responder.decrypt_into(&oversized_ciphertext, &mut pt_buf),
        Err(NoiseError::MessageTooLarge { max: 65_535 })
    ));
}
