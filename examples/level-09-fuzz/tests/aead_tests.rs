use level_09_fuzz::aead::*;

#[test]
fn fuzz_nonce_sequence_covers_monotonic_rekey_and_overflow() {
    // 1) mode=0 (with_limit): limit=0 و limit=3 مع 10 خطوات لتغطية RekeyRequired
    for limit in [0u8, 3u8] {
        let mut input = vec![0x11u8; 12]; // static_iv
        input.push(0); // mode = 0 (with_limit)
        input.push(10); // steps = 10
        input.push(limit); // limit
        fuzz_nonce_sequence(&input);
    }

    // 2) mode=1 (starting_at near u64::MAX): يبلغ u64::MAX ثم يطلق NonceOverflow
    let mut overflow_input = vec![0x22u8; 12];
    overflow_input.push(1); // mode = 1 (near u64::MAX)
    overflow_input.push(10); // steps = 10
    overflow_input.push(2); // start = u64::MAX - 2
    fuzz_nonce_sequence(&overflow_input);

    // 3) mode=2 (starting_at arbitrary) ومدخل قصير فارغ
    let mut arbitrary_start = vec![0x33u8; 12];
    arbitrary_start.push(2);
    arbitrary_start.push(6);
    arbitrary_start.extend_from_slice(&42u64.to_le_bytes());
    fuzz_nonce_sequence(&arbitrary_start);
    fuzz_nonce_sequence(&[]);
}

#[test]
fn fuzz_envelope_encryption_covers_flip_key_commitment_and_all_mutations() {
    for mut_variant in 0u8..=11u8 {
        let mut input = vec![0x42u8; 32]; // master_secret
        input.extend_from_slice(&7u32.to_le_bytes()); // slot_id
        input.extend_from_slice(&3u32.to_le_bytes()); // key_version
        input.push(mut_variant); // EnvelopeMutation variant (includes FlipKeyCommitment)
        input.push(19); // idx byte for tuple variants
        input.push(6); // record_id len
        input.extend_from_slice(b"rec-01");
        input.push(11); // plaintext len
        input.extend_from_slice(b"secret-body");
        fuzz_envelope_encryption(&input);
    }
}

#[test]
fn fuzz_aead_roundtrip_mutation_covers_nonzero_sealer_limit_and_exhausted_seal() {
    for (limit_seed, mut_variant) in [(0u8, 0u8), (1, 1), (2, 2), (3, 3), (0, 4), (1, 5)] {
        let mut input = vec![limit_seed; 32]; // key_bytes (key_bytes[0] % 4 + 1 -> 1..=4)
        input.extend_from_slice(&[0x24u8; 12]); // static_iv
        input.push(mut_variant); // AeadMutation variant
        input.extend_from_slice(&[0x03, 0x00, 0x05]); // mutation payload bytes
        input.push(5); // aad len
        input.extend_from_slice(b"hdr-1");
        input.push(9); // plaintext len
        input.extend_from_slice(b"plaintext");
        fuzz_aead_roundtrip_mutation(&input);
    }
}

#[test]
fn fuzz_kms_wraps_same_dek_distinctly_and_rejects_any_tampering() {
    use level_09_crypto_pqc::aead::{self, KekProvider};

    const FUZZ_KMS_WRAPPED_LEN: usize = 12 + 32 + aead::AES_GCM_TAG_LEN;
    let kms = FuzzKms::new([0x5Au8; 32], false, false);
    let kek = aead::KekHandle::new(7, 3).unwrap();
    let dek = aead::SecretKey::new([0xC3u8; 32]);

    let mut wrapped = [
        aead::FixedBuf::<{ aead::DEFAULT_MAX_WRAPPED_DEK_LEN }>::new(),
        aead::FixedBuf::<{ aead::DEFAULT_MAX_WRAPPED_DEK_LEN }>::new(),
    ];
    for buf in &mut wrapped {
        kms.wrap_dek_into(&kek, &dek, buf)
            .expect("wrap must succeed");
        assert_eq!(buf.len(), FUZZ_KMS_WRAPPED_LEN);
        let unwrapped = kms
            .unwrap_dek(&kek, buf.as_bytes())
            .expect("wrapped DEK must unwrap cleanly");
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());
    }
    let [wrapped_a, wrapped_b] = &wrapped;
    assert_ne!(
        wrapped_a.as_bytes(),
        wrapped_b.as_bytes(),
        "repeated wraps of the same DEK must use unique nonces and yield distinct ciphertexts"
    );
    assert_ne!(
        &wrapped_a.as_bytes()[..12],
        &wrapped_b.as_bytes()[..12],
        "per-wrap nonces must differ"
    );

    // العبث بالـ nonce (0..12) أو النص المشفّر (12..44) أو الوسم (44..60) يفشل
    for flip_pos in [0usize, 11, 12, 43, 44, 59] {
        let mut tampered = wrapped_a.as_bytes().to_vec();
        tampered[flip_pos] ^= 0x01;
        assert_eq!(
            kms.unwrap_dek(&kek, &tampered).unwrap_err(),
            aead::KmsError::InvalidWrappedDek,
            "tampering byte {flip_pos} must fail AES-256-GCM authentication"
        );
    }

    // العبث بـ slot_id أو key_version المرتبطين عبر AAD يفشل
    for wrong_kek in [
        aead::KekHandle::new(8, 3).unwrap(),
        aead::KekHandle::new(7, 4).unwrap(),
    ] {
        assert_eq!(
            kms.unwrap_dek(&wrong_kek, wrapped_a.as_bytes())
                .unwrap_err(),
            aead::KmsError::InvalidWrappedDek
        );
    }
}

#[test]
fn fuzz_directional_and_in_place_aead_covers_channels_reuse_and_capacity_edges() {
    fuzz_directional_and_in_place_aead(&[]);
    let mut input = vec![0x42u8; 32]; // master_key
    input.extend_from_slice(&[0x19u8; 12]); // static_iv
    input.push(5); // aad len
    input.extend_from_slice(b"hdr-1");
    input.push(16); // msg_a len
    input.extend_from_slice(b"first-reused-msg");
    input.push(17); // msg_b len
    input.extend_from_slice(b"second-reused-msg");
    fuzz_directional_and_in_place_aead(&input);
}

#[test]
fn fuzz_aead_roundtrip_mutation_covers_rekey_and_rekey_with_limit_across_limits() {
    // تمرين جميع حدود NonZeroU64 (1..=4 عبر key_bytes[0] % 4) لتغطية
    // AeadSealer::rekey و AeadSealer::rekey_with_limit و AeadOpener::rekey ورفض الحقبة السابقة.
    for first_key_byte in 0u8..4u8 {
        let mut key = [0x33u8; 32];
        key[0] = first_key_byte;
        let mut input = key.to_vec();
        input.extend_from_slice(&[0x22u8; 12]); // static_iv
        input.push(0); // AeadMutation::FlipCiphertextByte
        input.extend_from_slice(&[0x01, 0x00, 0x04]); // idx + mask
        input.push(4); // aad len
        input.extend_from_slice(b"hdr!");
        input.push(12); // plaintext len
        input.extend_from_slice(b"rekey-sample");
        fuzz_aead_roundtrip_mutation(&input);
    }
}
