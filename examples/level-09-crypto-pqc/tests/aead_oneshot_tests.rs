#![cfg(test)]

use level_09_crypto_pqc::aead::*;

#[test]
fn aes_256_gcm_roundtrip_succeeds() {
    let key = SecretKey::new([0x42u8; 32]);
    let nonce_bytes = [0x01u8; 12];
    let inbound_nonce = AesGcmInboundNonce::from_bytes(nonce_bytes);
    let aad = b"frame-hdr-v1";
    let plaintext = b"confidential telemetry payload";

    let ciphertext = seal_aes_256_gcm(
        &key,
        AesGcmOutboundNonce::from_bytes(nonce_bytes),
        aad,
        plaintext,
    )
    .unwrap();
    assert_ne!(ciphertext.as_slice(), plaintext);
    assert_eq!(ciphertext.len(), plaintext.len() + 16); // + 16-byte GCM tag

    let decrypted =
        open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, plaintext.len()).unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);
    assert_eq!(format!("{decrypted:?}"), "SecretBuffer([REDACTED])");
}

#[test]
fn aes_256_gcm_rejects_tampered_ciphertext_aad_and_wrong_key() {
    let key = SecretKey::new([0x42u8; 32]);
    let wrong_key = SecretKey::new([0x43u8; 32]);
    let nonce_bytes = [0x09u8; 12];
    let inbound_nonce = AesGcmInboundNonce::from_bytes(nonce_bytes);
    let aad = b"session-42";

    let mut ciphertext = seal_aes_256_gcm(
        &key,
        AesGcmOutboundNonce::from_bytes(nonce_bytes),
        aad,
        b"transfer=100",
    )
    .unwrap();

    // 1) تغيير بت واحد في النص المشفّر يبطل المصادقة فورًا
    ciphertext[0] ^= 0x01;
    assert_eq!(
        open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, 64).unwrap_err(),
        AeadError::AuthenticationFailed
    );
    ciphertext[0] ^= 0x01;

    // 2) تغيير البيانات المرتبطة (AAD) يبطل المصادقة
    assert_eq!(
        open_aes_256_gcm(&key, &inbound_nonce, b"session-99", &ciphertext, 64).unwrap_err(),
        AeadError::AuthenticationFailed
    );

    // 3) مفتاح خاطئ يبطل المصادقة
    assert_eq!(
        open_aes_256_gcm(&wrong_key, &inbound_nonce, aad, &ciphertext, 64).unwrap_err(),
        AeadError::AuthenticationFailed
    );
}

#[test]
fn aes_256_gcm_rejects_truncated_and_oversized_ciphertext_before_decrypt() {
    let key = SecretKey::new([0x42u8; 32]);
    let nonce_bytes = [0x0Au8; 12];
    let inbound_nonce = AesGcmInboundNonce::from_bytes(nonce_bytes);
    let aad = b"bounds-check";
    let plaintext = [0xABu8; 32];

    let ciphertext = seal_aes_256_gcm(
        &key,
        AesGcmOutboundNonce::from_bytes(nonce_bytes),
        aad,
        &plaintext,
    )
    .unwrap();
    assert_eq!(ciphertext.len(), 48);

    for bad_len in [0usize, 15] {
        assert_eq!(
            open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext[..bad_len], 64).unwrap_err(),
            AeadError::CiphertextTooShort {
                ciphertext_len: bad_len,
                min_ciphertext_len: AES_GCM_TAG_LEN,
            }
        );
    }

    assert_eq!(
        open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, 31).unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: 48,
            max_ciphertext_len: 47,
        }
    );

    // max_plaintext = usize::MAX يتشبع بأمان دون فيضان
    let opened = open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, usize::MAX).unwrap();
    assert_eq!(opened.as_slice(), &plaintext);
}
