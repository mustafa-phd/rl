#![forbid(unsafe_code)]

//! مثال عملي متكامل يجمع مهارات المستوى 8:
//! ML-KEM-768 + HKDF-SHA256 الهجين + AES-256-GCM + ML-DSA-65 + التأطير الثنائي صفري النسخ.

use level_08_crypto_pqc::{aead, framing, pqc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1) تبادل مفتاح ما بعد كمّي (ML-KEM-768) + دمج هجين مربوط بـ SuiteId والنص المغلّف عبر HKDF-SHA256
    let (pqc_shared, kem_ct) = pqc::ml_kem_768_roundtrip()?;
    let classical_shared = [0x11u8; 32];
    let session_key = pqc::derive_hybrid_session_key(
        pqc::SuiteId::X25519MlKem768,
        &classical_shared,
        pqc_shared.as_bytes(),
        &kem_ct,
        b"X25519-MLKEM768-v1",
        b"level-08-session-key",
    )?;
    println!(
        "1) ML-KEM-768 ciphertext = {} bytes; session key = {session_key:?}",
        kem_ct.len()
    );

    // 2) تشفير مصادَق بـ AES-256-GCM مع Nonce حتمي (IV ^ seq_u64) و AAD ثم تأطير ثنائي صفري النسخ
    let static_iv = [0x07u8; 12];
    let mut nonces = aead::NonceSequence::new(static_iv);
    let (nonce, seq) = nonces.next_nonce()?;
    let aad = format!("v1|flags=0x01|seq={seq}");
    let ciphertext = aead::seal_aes_256_gcm(
        &session_key,
        &nonce,
        aad.as_bytes(),
        b"quantum-safe payload",
    )?;
    let wire_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0x01, &ciphertext)?;

    let (parsed, tail) = framing::parse_frame(&wire_frame)?;
    assert!(tail.is_empty());
    let recv_nonce = aead::derive_nonce(&static_iv, seq);
    let decrypted =
        aead::open_aes_256_gcm(&session_key, &recv_nonce, aad.as_bytes(), parsed.payload)?;
    assert_eq!(decrypted, b"quantum-safe payload");
    println!(
        "2) Framed + AES-256-GCM verified ({} wire bytes, seq={seq})",
        wire_frame.len()
    );

    // 3) توقيع الإطار والتحقق منه بـ ML-DSA-65 مع ربط السياق
    let signer = pqc::MlDsa65Signer::generate();
    let vk = signer.verifying_key();
    let ctx = b"level-08-frame-sign";
    let sig = signer.sign_with_context(&wire_frame, ctx)?;
    assert!(pqc::verify_ml_dsa_65(&vk, &wire_frame, ctx, &sig));
    assert!(!pqc::verify_ml_dsa_65(&vk, &wire_frame, b"wrong-ctx", &sig));
    println!("3) ML-DSA-65 context-bound signature verified");

    Ok(())
}
