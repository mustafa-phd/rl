use super::*;

#[test]
fn l92_extracted_ct_tag_match_mask_returns_full_mask_only_on_exact_match() {
    l92_ct_tag_match_mask::run();
    let base = [0x5Au8; 16];
    assert_eq!(l92_ct_tag_match_mask::ct_tag_match_mask(&base, &base), 0xFF);
    for index in 0..16 {
        let mut flipped = base;
        flipped[index] ^= 0x01;
        assert_eq!(
            l92_ct_tag_match_mask::ct_tag_match_mask(&base, &flipped),
            0x00
        );
    }
}

#[test]
fn l92_extracted_build_record_aad_is_injective_across_fields() {
    l92_build_record_aad::run();
    let v1 = l92_build_record_aad::build_record_aad(1, 0, 42, b"tenant-a").expect("valid AAD");
    let v2 = l92_build_record_aad::build_record_aad(2, 0, 42, b"tenant-a").expect("valid AAD");
    let seq_diff =
        l92_build_record_aad::build_record_aad(1, 0, 43, b"tenant-a").expect("valid AAD");
    let empty_tenant =
        l92_build_record_aad::build_record_aad(1, 0, 42, b"").expect("empty tenant valid");
    assert_eq!(v1.len(), 14 + b"tenant-a".len());
    assert_eq!(empty_tenant.len(), 14);
    assert_ne!(v1, v2);
    assert_ne!(v1, seq_diff);
}

#[test]
fn l92_extracted_derive_counter_nonce_enforces_limit_and_monotonic_uniqueness() {
    l92_derive_counter_nonce::run();
    let static_iv = [0xA5u8; 12];
    let n0 = l92_derive_counter_nonce::derive_counter_nonce(static_iv, 0, 3)
        .expect("seq 0 within limit");
    let n1 = l92_derive_counter_nonce::derive_counter_nonce(static_iv, 1, 3)
        .expect("seq 1 within limit");
    let n2 = l92_derive_counter_nonce::derive_counter_nonce(static_iv, 2, 3)
        .expect("seq 2 within limit");
    assert_eq!(n0, static_iv);
    assert_ne!(n0, n1);
    assert_ne!(n1, n2);
    assert_eq!(
        l92_derive_counter_nonce::derive_counter_nonce(static_iv, 3, 3),
        None
    );
    assert_eq!(
        l92_derive_counter_nonce::derive_counter_nonce(static_iv, u64::MAX, 3),
        None
    );
}

#[test]
fn l92_ext_demo_kek_handle_rejects_zero_slot_and_version() {
    assert_eq!(l92_ext_demo_kek_handle::demo_kek_handle(), Ok((2, 5)));
}

#[test]
fn l92_extracted_replay_window_blocks_duplicates_and_out_of_window_packets() {
    use l92_replay_window::ReplayWindow;

    l92_replay_window::run();
    let mut win = ReplayWindow::default();
    assert!(win.check(0).is_ok());
    win.accept(0);
    assert!(win.check(0).is_err());
    win.accept(64);
    assert!(win.check(0).is_err());
    assert!(win.check(1).is_ok());
    win.accept(1);
    assert!(win.check(1).is_err());
    assert!(win.check(65).is_ok());
}

#[test]
fn l92_ext_open_in_place_authenticates_and_updates_replay_window_only_on_success() {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{AeadInOut, KeyInit},
    };
    use level_09_crypto_pqc::aead::{
        AeadError, ReplayWindow, SecretKeyBytes, derive_inbound_nonce,
    };

    let key = [0x42u8; 32];
    let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte AES-256 key");
    let static_iv = SecretKeyBytes::new([0x19u8; 12]);
    let mut window = ReplayWindow::default();

    let mut short = vec![0u8; 15];
    assert!(matches!(
        l92_ext_open_in_place::open_in_place(
            &cipher,
            &static_iv,
            &mut window,
            1,
            b"aad",
            &mut short
        ),
        Err(AeadError::CiphertextTooShort { .. })
    ));

    let nonce = derive_inbound_nonce(static_iv.as_bytes(), 7);
    let mut ct = b"secret-msg".to_vec();
    cipher
        .encrypt_in_place(&Nonce::from(*nonce.as_bytes()), b"aad", &mut ct)
        .expect("encrypt succeeds");

    // Wrong AAD must fail without poisoning replay window for seq 7.
    let mut bad_ct = ct.clone();
    assert_eq!(
        l92_ext_open_in_place::open_in_place(
            &cipher,
            &static_iv,
            &mut window,
            7,
            b"wrong",
            &mut bad_ct
        ),
        Err(AeadError::AuthenticationFailed)
    );

    // Valid open succeeds and marks seq 7 as seen.
    l92_ext_open_in_place::open_in_place(&cipher, &static_iv, &mut window, 7, b"aad", &mut ct)
        .expect("valid open_in_place must succeed");
    assert_eq!(ct, b"secret-msg");

    // Replay of seq 7 must now be rejected.
    assert!(matches!(
        l92_ext_open_in_place::open_in_place(
            &cipher,
            &static_iv,
            &mut window,
            7,
            b"aad",
            &mut bad_ct
        ),
        Err(AeadError::ReplayDetected)
    ));
}
