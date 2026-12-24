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
