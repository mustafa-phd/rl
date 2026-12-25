#![forbid(unsafe_code)]

//! مثال عملي متكامل يجمع مهارات المستوى 9:
//! ML-KEM-768 + HKDF-SHA256 الهجين + AES-256-GCM + ML-DSA-65 + التأطير الثنائي صفري النسخ.

use level_09_crypto_pqc::{
    HybridKeyBinding, MlKem768Ciphertext, SecretKeyBytes, X25519PublicKey, aead,
    derive_hybrid_session_key_with_roles, framing, pqc,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1) تبادل مفتاح ما بعد كمّي (ML-KEM-768) + دمج هجين مثبّت الأدوار (ct_X || pk_X) عبر HKDF-SHA256
    let (pqc_shared, kem_ct) = pqc::ml_kem_768_roundtrip()?;
    let classical_shared = SecretKeyBytes::new([0x11u8; 32]);
    let initiator_x25519_pub = [0xA1u8; 32];
    let responder_x25519_pub = [0xB2u8; 32];
    let session_key = derive_hybrid_session_key_with_roles(
        &classical_shared,
        pqc_shared.as_secret_bytes(),
        b"X25519-MLKEM768-v1",
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: X25519PublicKey::try_from_array(&initiator_x25519_pub)?,
            responder_public: X25519PublicKey::try_from_array(&responder_x25519_pub)?,
            kem_ciphertext: MlKem768Ciphertext::try_from_bytes(&kem_ct)?,
            transcript_context: b"level-09-session-key",
        },
    )?;
    println!(
        "1) ML-KEM-768 ciphertext = {} bytes; session key = {session_key:?}",
        kem_ct.len()
    );

    // 2) اشتقاق قنوات AEAD اتجاهية مستقلة (AeadSealer و AeadOpener) عبر HKDF-SHA256 لكل طرف ثم التأطير الثنائي
    let responder_key = aead::SecretKey::new(*session_key.as_bytes());
    let (init_sealer, _init_opener) =
        aead::derive_directional_channels(session_key, aead::PeerRole::Initiator)?;
    let (_resp_sealer, mut resp_opener) =
        aead::derive_directional_channels(responder_key, aead::PeerRole::Responder)?;
    let expected_seq = init_sealer
        .next_seq()
        .expect("fresh sealer starts at seq 0");
    let aad = format!("v1|flags=0x01|seq={expected_seq}");
    let (ciphertext, seq, _step) = init_sealer.seal(aad.as_bytes(), b"quantum-safe payload")?;
    assert_eq!(seq, expected_seq);
    let wire_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0x01, &ciphertext)?;

    let (parsed, tail) = framing::parse_frame(&wire_frame)?;
    assert!(tail.is_empty());
    let decrypted = resp_opener.open(seq, aad.as_bytes(), parsed.payload)?;
    assert_eq!(decrypted.as_slice(), b"quantum-safe payload");
    println!(
        "2) Framed + directional AES-256-GCM verified ({} wire bytes, seq={seq})",
        wire_frame.len()
    );

    // 3) توقيع الإطار والتحقق منه بـ ML-DSA-65 مع ربط السياق
    let signer = pqc::MlDsa65Signer::generate();
    let vk = signer.verifying_key();
    let ctx = b"level-09-frame-sign";
    let sig = signer.sign_with_context(&wire_frame, ctx)?;
    assert!(pqc::verify_ml_dsa_65(vk, &wire_frame, ctx, &sig));
    assert!(!pqc::verify_ml_dsa_65(vk, &wire_frame, b"wrong-ctx", &sig));
    println!("3) ML-DSA-65 context-bound signature verified");

    Ok(())
}
