use std::num::NonZeroU64;

use level_09_crypto_pqc::aead::{
    AES_GCM_TAG_LEN, AeadError, AeadOpener, AeadSealer, DEFAULT_MAX_PLAINTEXT_LEN,
    DEFAULT_MAX_WRAPPED_DEK_LEN, FixedBuf, KekHandle, KekHandleError, KekProvider, KmsError,
    NonceSequence, PeerRole, SecretKey, SecretKeyBytes, SecretStackBuf,
    derive_directional_channels_with_limit, derive_inbound_nonce, open_aes_256_gcm_in_place,
    open_record, seal_aes_256_gcm_in_place, seal_record,
};
use rl_alloc_counter::AllocDelta;

use super::ALLOC;

struct BudgetKms;

impl BudgetKms {
    fn mask(kek: &KekHandle, idx: usize) -> u8 {
        ((kek.slot_id() as u8).wrapping_mul(29))
            ^ ((kek.key_version() as u8).wrapping_mul(13))
            ^ (idx as u8)
    }
}

impl KekProvider for BudgetKms {
    fn wrap_dek_into(
        &self,
        kek: &KekHandle,
        dek: &SecretKey,
        out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError> {
        out.clear();
        for (i, &b) in dek.as_bytes().iter().enumerate() {
            out.push_byte(b ^ Self::mask(kek, i))
                .map_err(|_| KmsError::BufferTooSmall {
                    capacity: out.capacity(),
                })?;
        }
        Ok(())
    }

    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError> {
        if wrapped.len() != 32 {
            return Err(KmsError::InvalidWrappedDek);
        }
        Ok(SecretKey::from_writer(|dek| {
            for (i, dst) in dek.iter_mut().enumerate() {
                *dst = wrapped[i] ^ Self::mask(kek, i);
            }
        }))
    }
}

pub(crate) fn assert_envelope_aad_zero_allocs() {
    ALLOC.assert_zero_allocs("KekHandle::new rejections", || {
        assert_eq!(KekHandle::new(0, 1), Err(KekHandleError::ZeroSlotId));
        assert_eq!(KekHandle::new(1, 0), Err(KekHandleError::ZeroKeyVersion));
        assert_eq!(KekHandle::new(0, 0), Err(KekHandleError::ZeroSlotId));
    });
    let kms = BudgetKms;
    let kek = KekHandle::new(7, 3).unwrap();
    assert_eq!((kek.slot_id(), kek.key_version()), (7, 3));
    let plaintext = b"envelope-zero-aad-alloc-budget-payload";

    let dek = SecretKey::new([0x33u8; 32]);
    let mut wrapped_buf = FixedBuf::<DEFAULT_MAX_WRAPPED_DEK_LEN>::new();
    ALLOC
        .assert_zero_allocs("KekProvider::wrap_dek_into", || {
            kms.wrap_dek_into(&kek, &dek, &mut wrapped_buf)
        })
        .expect("BudgetKms::wrap_dek_into must succeed");
    assert_eq!(wrapped_buf.len(), 32);

    let unwrapped = ALLOC
        .assert_zero_allocs("KekProvider::unwrap_dek", || {
            kms.unwrap_dek(&kek, wrapped_buf.as_bytes())
        })
        .expect("BudgetKms::unwrap_dek must succeed");
    assert_eq!(unwrapped.as_bytes(), dek.as_bytes());

    // Stack fast-path cases: total AAD <= 256 (0 HKDF/AAD allocs).
    let typical_ids: [Vec<u8>; 2] = [b"tenant-9/invoice-42".to_vec(), vec![0xABu8; 149]];
    for record_id in &typical_ids {
        let env = ALLOC
            .assert_exact_allocs(
                "seal_record stack AAD fast-path (wrapped_dek + ciphertext)",
                AllocDelta::new(2, 0),
                || seal_record(&kms, &kek, record_id, plaintext),
            )
            .expect("typical envelope seal must succeed");

        let opened = ALLOC
            .assert_exact_allocs(
                "open_record stack AAD fast-path (plaintext)",
                AllocDelta::new(1, 0),
                || open_record(&kms, &kek, record_id, &env, plaintext.len()),
            )
            .expect("typical envelope open must succeed");
        assert_eq!(opened.as_slice(), plaintext);
    }

    // Heap fallback cases: total AAD > 256 (+1 AAD Vec allocation).
    let oversized_ids: [Vec<u8>; 2] = [vec![0xCDu8; 150], vec![0xEFu8; 512]];
    for record_id in &oversized_ids {
        let env = ALLOC
            .assert_exact_allocs(
                "seal_record oversized AAD fallback (3 total)",
                AllocDelta::new(3, 0),
                || seal_record(&kms, &kek, record_id, plaintext),
            )
            .expect("oversized envelope seal must succeed");

        let opened = ALLOC
            .assert_exact_allocs(
                "open_record oversized AAD fallback (2 total)",
                AllocDelta::new(2, 0),
                || open_record(&kms, &kek, record_id, &env, plaintext.len()),
            )
            .expect("oversized envelope open must succeed");
        assert_eq!(opened.as_slice(), plaintext);
    }
}

fn assert_aead_opener_rejections_zero_allocs(
    opener: &mut AeadOpener,
    aad: &[u8],
    buf: &mut Vec<u8>,
) {
    let short_empty: &[u8] = &[];
    let short_15 = [0xAAu8; AES_GCM_TAG_LEN - 1];
    let oversized_default = vec![0xBBu8; DEFAULT_MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN + 1];
    let oversized_custom = [0xCCu8; 32];

    for short in [short_empty, short_15.as_slice()] {
        let expected = AeadError::CiphertextTooShort {
            ciphertext_len: short.len(),
            min_ciphertext_len: AES_GCM_TAG_LEN,
        };
        assert_eq!(
            ALLOC
                .assert_zero_allocs("AeadOpener::open(short)", || opener.open(32, aad, short))
                .unwrap_err(),
            expected
        );
        assert_eq!(
            ALLOC
                .assert_zero_allocs("AeadOpener::open_bounded(short)", || {
                    opener.open_bounded(32, aad, short, 64)
                })
                .unwrap_err(),
            expected
        );

        buf.clear();
        buf.extend_from_slice(short);
        assert_eq!(
            ALLOC
                .assert_zero_allocs("AeadOpener::open_in_place(short)", || {
                    opener.open_in_place(32, aad, buf)
                })
                .unwrap_err(),
            expected
        );
    }

    assert_eq!(
        ALLOC
            .assert_zero_allocs("AeadOpener::open(oversized)", || {
                opener.open(32, aad, &oversized_default)
            })
            .unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: oversized_default.len(),
            max_ciphertext_len: DEFAULT_MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN,
        }
    );

    assert_eq!(
        ALLOC
            .assert_zero_allocs("AeadOpener::open_bounded(oversized)", || {
                opener.open_bounded(32, aad, &oversized_custom, 8)
            })
            .unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: oversized_custom.len(),
            max_ciphertext_len: 8 + AES_GCM_TAG_LEN,
        }
    );

    assert_eq!(
        ALLOC
            .assert_zero_allocs("AeadOpener::open(replay)", || {
                opener.open(0, aad, &oversized_custom)
            })
            .unwrap_err(),
        AeadError::ReplayDetected
    );

    assert_eq!(
        ALLOC
            .assert_zero_allocs("AeadOpener::open_bounded(replay)", || {
                opener.open_bounded(0, aad, &oversized_custom, 64)
            })
            .unwrap_err(),
        AeadError::ReplayDetected
    );
}

fn assert_aead_sealer_exhaustion_budgets(aad: &[u8], plaintext: &[u8]) {
    let exhausted_sealer = AeadSealer::with_limit(
        SecretKey::new([0x51u8; 32]),
        SecretKeyBytes::new([0x19u8; 12]),
        NonZeroU64::new(1).unwrap(),
    );
    let (_ct, seq0, step0) = ALLOC
        .assert_exact_allocs(
            "AeadSealer::seal reaching max_messages",
            AllocDelta::new(1, 0),
            || exhausted_sealer.seal(aad, plaintext),
        )
        .expect("first seal within NonZeroU64(1) must succeed");
    assert_eq!(seq0, 0);
    assert!(step0.is_rekey_needed());

    let locked = ALLOC.assert_zero_allocs("SealerStep::into_rekey_needed", || {
        step0
            .into_rekey_needed()
            .expect("must transition to RekeyNeeded")
    });
    assert!(locked.needs_rekey());

    #[cfg(feature = "test-vectors")]
    {
        let at_max = AeadSealer::starting_at(
            SecretKey::new([0x61u8; 32]),
            SecretKeyBytes::new([0x29u8; 12]),
            u64::MAX,
        );
        let (_ct_max, seq_max, step_max) = ALLOC
            .assert_exact_allocs(
                "AeadSealer::seal at u64::MAX",
                AllocDelta::new(1, 0),
                || at_max.seal(aad, plaintext),
            )
            .expect("seal at u64::MAX must succeed");
        assert_eq!(seq_max, u64::MAX);
        assert!(step_max.is_rekey_needed());
        let locked_max = step_max
            .into_rekey_needed()
            .expect("u64::MAX exhaustion must transition to RekeyNeeded");
        assert_eq!(locked_max.next_seq(), None);
    }
}

pub(crate) fn assert_aead_in_place_zero_allocs() {
    let master = [0x42u8; 32];
    let limit = NonZeroU64::new(32).unwrap();
    let (mut sealer, _init_opener) =
        derive_directional_channels_with_limit(SecretKey::new(master), PeerRole::Initiator, limit)
            .expect("directional initiator channels must derive");
    let (_resp_sealer, mut opener) =
        derive_directional_channels_with_limit(SecretKey::new(master), PeerRole::Responder, limit)
            .expect("directional responder channels must derive");

    let plaintext = b"zero-alloc-aead-in-place-hot-path-payload";
    let aad = b"v1|flags=0x01|stream=7";
    let mut buf = Vec::with_capacity(plaintext.len() + AES_GCM_TAG_LEN);

    for expected_seq in 0..32u64 {
        buf.clear();
        buf.extend_from_slice(plaintext);

        let (seq, step) = ALLOC
            .assert_zero_allocs("AeadSealer::seal_in_place", || {
                sealer.seal_in_place(aad, &mut buf)
            })
            .expect("seal_in_place must succeed within max_messages");
        assert_eq!(seq, expected_seq);

        ALLOC
            .assert_zero_allocs("AeadOpener::open_in_place", || {
                opener.open_in_place(seq, aad, &mut buf)
            })
            .expect("open_in_place must authenticate and decrypt");
        assert_eq!(buf.as_slice(), plaintext);

        if expected_seq + 1 == 32 {
            assert!(step.is_rekey_needed());
            let _locked = step
                .into_rekey_needed()
                .expect("must transition to RekeyNeeded");
            break;
        }
        sealer = step.into_active().expect("must remain Active before limit");
    }

    assert_aead_opener_rejections_zero_allocs(&mut opener, aad, &mut buf);
    assert_aead_sealer_exhaustion_budgets(aad, plaintext);
}

pub(crate) fn assert_oneshot_in_place_zero_allocs() {
    let key = SecretKey::new([0x5Au8; 32]);
    let iv = [0x17u8; 12];
    let aad = b"oneshot-in-place-zero-alloc-aad";
    let plaintext = [0xC3u8; 32];
    let mut seq = NonceSequence::new(SecretKeyBytes::new(iv));
    let mut buf = SecretStackBuf::<{ 32 + AES_GCM_TAG_LEN }>::new();

    for expected_seq in 0..32u64 {
        let (out_nonce, s) = seq.next_nonce().expect("nonce sequence must succeed");
        assert_eq!(s, expected_seq);
        buf.clear();
        buf.try_extend_from_slice(&plaintext).unwrap();

        ALLOC
            .assert_zero_allocs("seal_aes_256_gcm_in_place", || {
                seal_aes_256_gcm_in_place(&key, out_nonce, aad, &mut buf)
            })
            .expect("seal_aes_256_gcm_in_place must succeed");
        assert_eq!(buf.len(), 32 + AES_GCM_TAG_LEN);

        let inbound = derive_inbound_nonce(&iv, s);
        ALLOC
            .assert_zero_allocs("open_aes_256_gcm_in_place", || {
                open_aes_256_gcm_in_place(&key, &inbound, aad, &mut buf)
            })
            .expect("open_aes_256_gcm_in_place must succeed");
        assert_eq!(buf.as_bytes(), plaintext.as_slice());
    }

    let inbound = derive_inbound_nonce(&iv, 0);
    buf.clear();
    buf.try_extend_from_slice(&[0xEEu8; AES_GCM_TAG_LEN - 1])
        .unwrap();
    let short_res = ALLOC.assert_zero_allocs("open_aes_256_gcm_in_place(short)", || {
        open_aes_256_gcm_in_place(&key, &inbound, aad, &mut buf)
    });
    assert_eq!(
        short_res,
        Err(AeadError::CiphertextTooShort {
            ciphertext_len: AES_GCM_TAG_LEN - 1,
            min_ciphertext_len: AES_GCM_TAG_LEN,
        })
    );

    buf.clear();
    buf.try_extend_from_slice(&[0xFFu8; AES_GCM_TAG_LEN])
        .unwrap();
    let auth_res = ALLOC.assert_zero_allocs("open_aes_256_gcm_in_place(tampered)", || {
        open_aes_256_gcm_in_place(&key, &inbound, aad, &mut buf)
    });
    assert_eq!(auth_res, Err(AeadError::AuthenticationFailed));
}
