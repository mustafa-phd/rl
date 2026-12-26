//! أهداف الاختبار العشوائي للتشفير المصادَق (`AES-256-GCM`) ومولّد الـ `Nonce` والتشفير المغلَّف.

use crate::take_bounded_bytes;
use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::aead::{self, KekHandle};
use std::num::NonZeroU64;

#[path = "aead_scratch.rs"]
mod scratch;
pub use scratch::FuzzKms;
use scratch::{AEAD_FUZZ_SCRATCH, AeadFuzzScratch};

fn assert_reseals_identically(
    key: aead::SecretKey,
    nonce_bytes: [u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    plaintext: &[u8],
    buf: &mut Vec<u8>,
) {
    let sealer = aead::AeadSealer::new(key, aead::SecretKeyBytes::new(nonce_bytes));
    buf.clear();
    buf.extend_from_slice(plaintext);
    let (seq, _step) = sealer
        .seal_in_place(aad, buf)
        .expect("decrypted AES-256-GCM plaintext must re-seal");
    assert_eq!(seq, 0);
    assert_eq!(buf.as_slice(), ciphertext);
}

/// دالة هدف Fuzzing لفك التشفير المصادَق `AES-256-GCM` ([`aead::open_aes_256_gcm`] و[`aead::AeadSealer`])
/// على مدخلات خام ومهيكَلة عبر `Unstructured` مع التحقق من ثبات جولة التشفير عند أي فك ناجح.
pub fn fuzz_aead_open(data: &[u8]) {
    AEAD_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        let fixed_key = aead::SecretKey::new([0x42u8; 32]);
        let fixed_nonce_bytes = [0x01u8; 12];
        let fixed_inbound = aead::AesGcmInboundNonce::from_bytes(fixed_nonce_bytes);

        scratch.opened_buf.clear();
        scratch.opened_buf.extend_from_slice(data);
        if aead::open_aes_256_gcm_in_place(&fixed_key, &fixed_inbound, b"", &mut scratch.opened_buf)
            .is_ok()
        {
            let AeadFuzzScratch {
                opened_buf,
                reseal_buf,
                ..
            } = &mut *scratch;
            assert_reseals_identically(
                aead::SecretKey::new([0x42u8; 32]),
                fixed_nonce_bytes,
                b"",
                data,
                opened_buf.as_slice(),
                reseal_buf,
            );
        }
        scratch.opened_buf.clear();
        scratch.opened_buf.extend_from_slice(data);
        let _ = aead::open_aes_256_gcm_in_place(
            &fixed_key,
            &fixed_inbound,
            data,
            &mut scratch.opened_buf,
        );

        let mut u = Unstructured::new(data);
        if let (Ok(key_bytes), Ok(nonce_bytes)) =
            (u.arbitrary::<[u8; 32]>(), u.arbitrary::<[u8; 12]>())
            && let Ok(aad_len) = u.int_in_range(0..=u.len())
            && let Ok(aad) = u.bytes(aad_len)
            && let Ok(ciphertext) = u.bytes(u.len())
        {
            let key = aead::SecretKey::new(key_bytes);
            let inbound = aead::AesGcmInboundNonce::from_bytes(nonce_bytes);
            scratch.opened_buf.clear();
            scratch.opened_buf.extend_from_slice(ciphertext);
            if aead::open_aes_256_gcm_in_place(&key, &inbound, aad, &mut scratch.opened_buf).is_ok()
            {
                let AeadFuzzScratch {
                    opened_buf,
                    reseal_buf,
                    ..
                } = &mut *scratch;
                assert_reseals_identically(
                    key,
                    nonce_bytes,
                    aad,
                    ciphertext,
                    opened_buf.as_slice(),
                    reseal_buf,
                );
            }
        }
    });
}

/// دالة هدف Fuzzing لمولّد الـ `Nonce` الحتمي الرتيب ([`aead::NonceSequence`]):
/// تتحقق من رتابة أرقام التسلسل وتفرّد كل `Nonce` ومطابقة [`aead::derive_nonce`]
/// وسقف إعادة توليد المفتاح ([`aead::AeadError::RekeyRequired`]) ورفض فيضان العداد
/// ([`aead::AeadError::NonceOverflow`]).
pub fn fuzz_nonce_sequence(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(static_iv) = u.arbitrary::<[u8; 12]>() else {
        return;
    };
    let Ok(mode) = u.arbitrary::<u8>() else {
        return;
    };
    let steps = usize::from(u.arbitrary::<u8>().unwrap_or(8) % 48);

    let (mut seq_gen, mut expected_next_seq) = match mode % 3 {
        0 => {
            let limit = u64::from(u.arbitrary::<u8>().unwrap_or(4) % 32);
            (
                aead::NonceSequence::with_limit(aead::SecretKeyBytes::new(static_iv), limit),
                Some(0),
            )
        }
        1 => {
            let back = u64::from(u.arbitrary::<u8>().unwrap_or(2) % 16);
            let start = u64::MAX.saturating_sub(back);
            (
                aead::NonceSequence::starting_at(aead::SecretKeyBytes::new(static_iv), start),
                Some(start),
            )
        }
        _ => {
            let start = u.arbitrary::<u64>().unwrap_or(0);
            (
                aead::NonceSequence::starting_at(aead::SecretKeyBytes::new(static_iv), start),
                Some(start),
            )
        }
    };

    let mut seen_nonces = [[0u8; 12]; 48];
    let mut seen_len = 0usize;
    let mut prev_seq: Option<u64> = None;
    let mut expected_emitted = 0u64;

    for _ in 0..steps {
        let res = seq_gen.next_nonce();
        if expected_emitted >= seq_gen.max_messages() {
            assert_eq!(res.unwrap_err(), aead::AeadError::RekeyRequired);
            assert_eq!(seq_gen.emitted(), expected_emitted);
        } else if let Some(exp_seq) = expected_next_seq {
            let (nonce, seq) = res.expect("NonceSequence below limit and u64::MAX must succeed");
            assert_eq!(seq, exp_seq);
            if let Some(prev) = prev_seq {
                assert!(seq > prev);
            }
            let nonce_bytes = nonce.consume_with(|b| *b);
            assert_eq!(nonce_bytes, aead::derive_nonce(&static_iv, seq));
            assert!(
                !seen_nonces[..seen_len].contains(&nonce_bytes),
                "NonceSequence must never emit duplicate nonces"
            );
            seen_nonces[seen_len] = nonce_bytes;
            seen_len += 1;
            prev_seq = Some(seq);
            expected_next_seq = seq.checked_add(1);
            expected_emitted += 1;
            assert_eq!(seq_gen.emitted(), expected_emitted);
        } else {
            assert_eq!(res.unwrap_err(), aead::AeadError::NonceOverflow);
            assert_eq!(seq_gen.emitted(), expected_emitted);
        }
    }
}

/// طفرة مهيكَلة لتمرين التشفير المغلَّف ([`aead::seal_record`] و[`aead::open_record`])
/// وكسر جدار وسم GCM بطول 128 بت لاختبار الالتزام الكامل `key_commitment` (CMT-4 حقيقي
/// فوق `(DEK, nonce, slot_id, key_version, record_id, wrapped_dek)` عبر `Hmac<Sha256>`)
/// وربط `wrapped_dek` و`slot_id` و`key_version` و`record_id`.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeMutation {
    None,
    FlipCiphertext(u16),
    FlipTag(u8),
    FlipNonce(u8),
    FlipKeyCommitment(u8),
    FlipWrappedDek(u8),
    WrongRecordId,
    WrongSlotId,
    WrongKeyVersion,
    TruncateMaxPlaintext,
    KmsWrapFailure,
    KmsUnwrapFailure,
}

fn apply_envelope_mutation_and_assert(
    kms: &FuzzKms,
    kek: &aead::KekHandle,
    record_id: &[u8],
    plaintext: &[u8],
    env: aead::SealedEnvelope,
    mutation: EnvelopeMutation,
    alt_record_id: &mut Vec<u8>,
) {
    let assert_auth_failed = |mutated: &aead::SealedEnvelope, rec_id: &[u8]| {
        assert_eq!(
            aead::open_record(kms, kek, rec_id, mutated, plaintext.len()).unwrap_err(),
            aead::EnvelopeError::AuthenticationFailed
        );
    };
    match mutation {
        EnvelopeMutation::None | EnvelopeMutation::KmsWrapFailure => {}
        EnvelopeMutation::FlipCiphertext(idx) => {
            let mut mutated = env;
            let pos = if plaintext.is_empty() {
                0
            } else {
                usize::from(idx) % plaintext.len()
            };
            mutated.ciphertext[pos] ^= 0x01;
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipTag(idx) => {
            let mut mutated = env;
            mutated.ciphertext[plaintext.len() + (usize::from(idx) % 16)] ^= 0x80;
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipNonce(idx) => {
            let mut mutated = env;
            mutated.nonce[usize::from(idx) % 12] ^= 0x01;
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipKeyCommitment(idx) => {
            let mut mutated = env;
            mutated.key_commitment[usize::from(idx) % 32] ^= 0x01;
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipWrappedDek(idx) => {
            let mut mutated = env;
            let pos = usize::from(idx) % mutated.wrapped_dek.len();
            mutated.wrapped_dek[pos] ^= 0x01;
            assert!(matches!(
                aead::open_record(kms, kek, record_id, &mutated, plaintext.len()),
                Err(aead::EnvelopeError::KmsFailed(_) | aead::EnvelopeError::AuthenticationFailed)
            ));
        }
        EnvelopeMutation::WrongRecordId => {
            alt_record_id.clear();
            alt_record_id.extend_from_slice(record_id);
            alt_record_id.push(0xFF);
            assert_auth_failed(&env, alt_record_id);
        }
        EnvelopeMutation::WrongSlotId => {
            let kek = KekHandle::new(env.slot_id.wrapping_add(1).max(1), env.key_version).unwrap();
            assert_eq!(
                aead::open_record(kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::SlotIdMismatch {
                    kek_slot: kek.slot_id(),
                    envelope_slot: env.slot_id,
                }
            );
        }
        EnvelopeMutation::WrongKeyVersion => {
            let kek = KekHandle::new(env.slot_id, env.key_version.wrapping_add(1).max(1)).unwrap();
            assert_eq!(
                aead::open_record(kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::KeyVersionMismatch {
                    kek_version: kek.key_version(),
                    envelope_version: env.key_version,
                }
            );
        }
        EnvelopeMutation::TruncateMaxPlaintext => {
            if let Some(smaller) = plaintext.len().checked_sub(1) {
                assert_eq!(
                    aead::open_record(kms, kek, record_id, &env, smaller).unwrap_err(),
                    aead::EnvelopeError::CiphertextTooLarge {
                        ciphertext_len: env.ciphertext.len(),
                        max_ciphertext_len: smaller.saturating_add(16),
                    }
                );
            }
        }
        EnvelopeMutation::KmsUnwrapFailure => {
            let failing_kms = FuzzKms::new(kms.master_secret, false, true);
            assert!(matches!(
                aead::open_record(&failing_kms, kek, record_id, &env, plaintext.len()),
                Err(aead::EnvelopeError::KmsFailed(_))
            ));
        }
    }
}

fn fuzz_raw_untrusted_envelope(kms: &FuzzKms, data: &[u8], scratch: &mut AeadFuzzScratch) {
    // تمرير مظروف SealedEnvelope خام غير موثوق مبني مباشرةً من Unstructured للتحقق من
    // رفض الأطوال والبيانات الوصفية التالفة مغلقًا على الفشل دون أي panic!
    let mut u_raw = Unstructured::new(data);
    let (
        Ok([raw_slot, raw_ver, kek_slot, kek_ver]),
        Ok(raw_nonce),
        Ok(raw_commit),
        Ok(wrapped_mode),
        Ok(raw_max_pt),
    ) = (
        u_raw.arbitrary::<[u32; 4]>(),
        u_raw.arbitrary::<[u8; 12]>(),
        u_raw.arbitrary::<[u8; 32]>(),
        u_raw.arbitrary::<u8>(),
        u_raw.arbitrary::<u16>(),
    )
    else {
        return;
    };

    let mut raw_wrapped_dek = std::mem::take(&mut scratch.raw_wrapped_dek);
    raw_wrapped_dek.clear();
    match wrapped_mode % 4 {
        0 => {}
        1 => raw_wrapped_dek.resize(aead::DEFAULT_MAX_WRAPPED_DEK_LEN + 1, 0xAAu8),
        _ => raw_wrapped_dek.extend_from_slice(take_bounded_bytes(&mut u_raw, 128).unwrap_or(&[])),
    }
    let mut raw_ct = std::mem::take(&mut scratch.raw_ct);
    raw_ct.clear();
    raw_ct.extend_from_slice(take_bounded_bytes(&mut u_raw, 256).unwrap_or(&[]));
    let raw_rec_id = take_bounded_bytes(&mut u_raw, 64).unwrap_or(&[]);
    let raw_env = aead::SealedEnvelope {
        slot_id: raw_slot,
        key_version: raw_ver,
        nonce: raw_nonce,
        key_commitment: raw_commit,
        wrapped_dek: raw_wrapped_dek,
        ciphertext: raw_ct,
    };
    let raw_kek = aead::KekHandle::new(kek_slot.max(1), kek_ver.max(1)).unwrap();
    let max_pt = usize::from(raw_max_pt);
    let res = aead::open_record(kms, &raw_kek, raw_rec_id, &raw_env, max_pt);
    let expected_err = if raw_kek.slot_id() != raw_slot {
        Some(aead::EnvelopeError::SlotIdMismatch {
            kek_slot: raw_kek.slot_id(),
            envelope_slot: raw_slot,
        })
    } else if raw_kek.key_version() != raw_ver {
        Some(aead::EnvelopeError::KeyVersionMismatch {
            kek_version: raw_kek.key_version(),
            envelope_version: raw_ver,
        })
    } else if raw_env.wrapped_dek.is_empty() {
        Some(aead::EnvelopeError::EmptyWrappedDek)
    } else if raw_env.wrapped_dek.len() > aead::DEFAULT_MAX_WRAPPED_DEK_LEN {
        Some(aead::EnvelopeError::WrappedDekTooLarge {
            wrapped_dek_len: raw_env.wrapped_dek.len(),
            max_wrapped_dek_len: aead::DEFAULT_MAX_WRAPPED_DEK_LEN,
        })
    } else if raw_env.ciphertext.len() < aead::AES_GCM_TAG_LEN {
        Some(aead::EnvelopeError::CiphertextTooShort {
            ciphertext_len: raw_env.ciphertext.len(),
            min_ciphertext_len: aead::AES_GCM_TAG_LEN,
        })
    } else if raw_env.ciphertext.len() > max_pt.saturating_add(aead::AES_GCM_TAG_LEN) {
        Some(aead::EnvelopeError::CiphertextTooLarge {
            ciphertext_len: raw_env.ciphertext.len(),
            max_ciphertext_len: max_pt.saturating_add(aead::AES_GCM_TAG_LEN),
        })
    } else {
        None
    };
    if let Some(expected) = expected_err {
        assert_eq!(res.unwrap_err(), expected);
    }
    scratch.raw_wrapped_dek = raw_env.wrapped_dek;
    scratch.raw_ct = raw_env.ciphertext;
}

/// هدف اختبار عشوائي واعي بالبنية للتشفير المغلَّف ([`aead::seal_record`] و[`aead::open_record`])
/// يتحقق من دورة الختم والفتح (Wrap-Before-Encrypt) ومن رفض كل طفرات العبث بالمظروف أو `KMS`.
pub fn fuzz_envelope_encryption(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let (
        Ok(master_secret),
        Ok(slot_id),
        Ok(key_version),
        Ok(mutation),
        Ok(record_id),
        Ok(plaintext),
    ) = (
        u.arbitrary::<[u8; 32]>(),
        u.arbitrary::<u32>(),
        u.arbitrary::<u32>(),
        u.arbitrary::<EnvelopeMutation>(),
        take_bounded_bytes(&mut u, 128),
        take_bounded_bytes(&mut u, 512),
    )
    else {
        return;
    };

    let kek = aead::KekHandle::new(slot_id.max(1), key_version.max(1)).unwrap();
    if mutation == EnvelopeMutation::KmsWrapFailure {
        let failing_kms = FuzzKms::new(master_secret, true, false);
        assert!(matches!(
            aead::seal_record(&failing_kms, &kek, record_id, plaintext),
            Err(aead::EnvelopeError::KmsFailed(_))
        ));
        return;
    }

    let kms = FuzzKms::new(master_secret, false, false);
    let env = aead::seal_record(&kms, &kek, record_id, plaintext)
        .expect("valid seal_record must succeed");
    assert_eq!(env.slot_id, kek.slot_id());
    assert_eq!(env.key_version, kek.key_version());
    assert_eq!(env.ciphertext.len(), plaintext.len() + 16);

    // الفتح السليم يعيد النص الواضح مطابقًا تمامًا
    let opened = aead::open_record(&kms, &kek, record_id, &env, plaintext.len())
        .expect("unmutated sealed envelope must open");
    assert_eq!(opened.as_slice(), plaintext);

    AEAD_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        apply_envelope_mutation_and_assert(
            &kms,
            &kek,
            record_id,
            plaintext,
            env,
            mutation,
            &mut scratch.alt_record_id,
        );
        fuzz_raw_untrusted_envelope(&kms, data, &mut scratch);
    });
}

/// طفرة مهيكَلة لتجاوز جدار وسم `AES-256-GCM` بطول 128 بت وتمرين مسار الختم والفتح والرفض.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadMutation {
    FlipCiphertextByte(u16, u8),
    FlipTagByte(u8, u8),
    FlipNonceByte(u8, u8),
    FlipAadByte(u16, u8),
    AppendAadByte(u8),
    WrongKeyByte(u8, u8),
}

enum EpochSaveSlot {
    None,
    PreRekey,
    Epoch2,
}

struct EpochConfig<'a> {
    aad: &'a [u8],
    plaintext: &'a [u8],
    limit: NonZeroU64,
    check_replay: bool,
    save_slot: EpochSaveSlot,
}

fn run_limited_epoch(
    mut sealer: aead::AeadSealer<aead::Active>,
    opener: &mut aead::AeadOpener,
    cfg: EpochConfig<'_>,
    scratch: &mut AeadFuzzScratch,
) -> (u64, aead::AeadSealer<aead::RekeyNeeded>) {
    let mut first_seq: Option<u64> = None;
    let mut locked_sealer = None;
    for expected_seq in 0..cfg.limit.get() {
        scratch.epoch_ct.clear();
        scratch.epoch_ct.extend_from_slice(cfg.plaintext);
        let (s, step) = sealer
            .seal_in_place(cfg.aad, &mut scratch.epoch_ct)
            .expect("AeadSealer::seal_in_place below NonZeroU64 limit must succeed");
        assert_eq!(s, expected_seq);
        scratch.epoch_open.clear();
        scratch.epoch_open.extend_from_slice(&scratch.epoch_ct);
        opener
            .open_in_place(s, cfg.aad, &mut scratch.epoch_open)
            .expect("sealed frame below NonZeroU64 limit must open");
        assert_eq!(scratch.epoch_open.as_slice(), cfg.plaintext);
        assert_eq!(opener.highest_seq(), Some(expected_seq));
        if cfg.check_replay {
            scratch.epoch_open.clear();
            scratch.epoch_open.extend_from_slice(&scratch.epoch_ct);
            assert_eq!(
                opener
                    .open_in_place(s, cfg.aad, &mut scratch.epoch_open)
                    .unwrap_err(),
                aead::AeadError::ReplayDetected
            );
        }
        if first_seq.is_none() {
            first_seq = Some(s);
            match cfg.save_slot {
                EpochSaveSlot::None => {}
                EpochSaveSlot::PreRekey => {
                    scratch.pre_rekey_ct.clear();
                    scratch.pre_rekey_ct.extend_from_slice(&scratch.epoch_ct);
                }
                EpochSaveSlot::Epoch2 => {
                    scratch.epoch2_ct.clear();
                    scratch.epoch2_ct.extend_from_slice(&scratch.epoch_ct);
                }
            }
        }
        if expected_seq + 1 == cfg.limit.get() {
            assert!(step.is_rekey_needed());
            let locked = step
                .into_rekey_needed()
                .expect("sealer reaching NonZeroU64 limit must transition to RekeyNeeded");
            assert!(locked.needs_rekey());
            locked_sealer = Some(locked);
            break;
        }
        sealer = step
            .into_active()
            .expect("sealer below NonZeroU64 limit must remain Active");
    }
    (
        first_seq.expect("NonZeroU64 limit always seals at least one frame"),
        locked_sealer.expect("loop always reaches NonZeroU64 limit"),
    )
}

fn new_sealer_opener(
    key: [u8; 32],
    iv: [u8; 12],
) -> (aead::AeadSealer<aead::Active>, aead::AeadOpener) {
    (
        aead::AeadSealer::new(aead::SecretKey::new(key), aead::SecretKeyBytes::new(iv)),
        aead::AeadOpener::new(aead::SecretKey::new(key), aead::SecretKeyBytes::new(iv)),
    )
}

fn rekey_opener_and_reject(
    opener: aead::AeadOpener,
    key: [u8; 32],
    iv: [u8; 12],
    aad: &[u8],
    old_frames: &[(u64, &[u8])],
    scratch_open: &mut Vec<u8>,
) -> aead::AeadOpener {
    let mut opener = opener.rekey(aead::SecretKey::new(key), aead::SecretKeyBytes::new(iv));
    assert_eq!(opener.highest_seq(), None);
    for &(old_seq, old_ct) in old_frames {
        scratch_open.clear();
        scratch_open.extend_from_slice(old_ct);
        assert_eq!(
            opener
                .open_in_place(old_seq, aad, scratch_open)
                .unwrap_err(),
            aead::AeadError::AuthenticationFailed
        );
    }
    assert_eq!(opener.highest_seq(), None);
    opener
}

fn fuzz_aead_rekey_epochs(
    key_bytes: [u8; 32],
    static_iv: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    scratch: &mut AeadFuzzScratch,
) {
    // تمرين AeadSealer::with_limit مع NonZeroU64 والانتقال الأفيني الإلزامي إلى SealerStep::RekeyNeeded
    let nonzero_limit =
        NonZeroU64::new(u64::from((key_bytes[0] % 4) + 1)).expect("1..=4 is always non-zero");
    let limited_sealer = aead::AeadSealer::with_limit(
        aead::SecretKey::new(key_bytes),
        aead::SecretKeyBytes::new(static_iv),
        nonzero_limit,
    );
    let mut limited_opener = aead::AeadOpener::new(
        aead::SecretKey::new(key_bytes),
        aead::SecretKeyBytes::new(static_iv),
    );
    let (pre_rekey_seq, locked_epoch1) = run_limited_epoch(
        limited_sealer,
        &mut limited_opener,
        EpochConfig {
            aad,
            plaintext,
            limit: nonzero_limit,
            check_replay: false,
            save_slot: EpochSaveSlot::PreRekey,
        },
        scratch,
    );

    // تدوير المفتاح عبر AeadSealer::rekey و AeadOpener::rekey بمفتاح وIV متميزين:
    // يتحقق من رفض نص الحقبة السابقة بـ AuthenticationFailed وإعادة ضبط رقم التسلسل ونافذة الإعادة.
    let (mut epoch2_key, mut epoch2_iv) = (key_bytes, static_iv);
    epoch2_key[0] ^= 0x5A;
    epoch2_key[31] ^= 0xA5;
    epoch2_iv[0] ^= 0x3C;
    epoch2_iv[11] ^= 0xC3;

    let rekeyed_sealer = locked_epoch1.rekey(
        aead::SecretKey::new(epoch2_key),
        aead::SecretKeyBytes::new(epoch2_iv),
    );
    limited_opener = rekey_opener_and_reject(
        limited_opener,
        epoch2_key,
        epoch2_iv,
        aad,
        &[(pre_rekey_seq, scratch.pre_rekey_ct.as_slice())],
        &mut scratch.epoch_open,
    );

    let (epoch2_seq, locked_epoch2) = run_limited_epoch(
        rekeyed_sealer,
        &mut limited_opener,
        EpochConfig {
            aad,
            plaintext,
            limit: nonzero_limit,
            check_replay: true,
            save_slot: EpochSaveSlot::Epoch2,
        },
        scratch,
    );

    // تدوير ثانٍ عبر AeadSealer::rekey_with_limit بسقف رسائل جديد ومفتاح/IV متميزين عن الحقبتين السابقتين
    let (mut epoch3_key, mut epoch3_iv) = (key_bytes, static_iv);
    epoch3_key[1] ^= 0x69;
    epoch3_key[30] ^= 0x96;
    epoch3_iv[1] ^= 0x55;
    epoch3_iv[10] ^= 0xAA;
    let epoch3_limit = NonZeroU64::new(if nonzero_limit.get() == 1 { 2 } else { 1 })
        .expect("epoch3 limit is non-zero");

    let rekeyed_limit_sealer = locked_epoch2.rekey_with_limit(
        aead::SecretKey::new(epoch3_key),
        aead::SecretKeyBytes::new(epoch3_iv),
        epoch3_limit,
    );
    limited_opener = rekey_opener_and_reject(
        limited_opener,
        epoch3_key,
        epoch3_iv,
        aad,
        &[
            (pre_rekey_seq, scratch.pre_rekey_ct.as_slice()),
            (epoch2_seq, scratch.epoch2_ct.as_slice()),
        ],
        &mut scratch.epoch_open,
    );
    let _ = run_limited_epoch(
        rekeyed_limit_sealer,
        &mut limited_opener,
        EpochConfig {
            aad,
            plaintext,
            limit: epoch3_limit,
            check_replay: false,
            save_slot: EpochSaveSlot::None,
        },
        scratch,
    );
}

fn fuzz_aead_open_bounded(
    key_bytes: [u8; 32],
    static_iv: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    bounded_ct: &mut Vec<u8>,
) {
    // تمرين AeadOpener::open_bounded (حدود CiphertextTooShort و CiphertextTooLarge وسقف usize::MAX المشبع)
    let (bounded_sealer, mut bounded_opener) = new_sealer_opener(key_bytes, static_iv);
    bounded_ct.clear();
    bounded_ct.extend_from_slice(plaintext);
    let (sample_seq, _step) = bounded_sealer
        .seal_in_place(aad, bounded_ct)
        .expect("fresh sealer must seal sample frame");
    assert_eq!(
        bounded_opener
            .open_bounded(
                sample_seq,
                aad,
                &[0u8; aead::AES_GCM_TAG_LEN - 1],
                plaintext.len()
            )
            .unwrap_err(),
        aead::AeadError::CiphertextTooShort {
            ciphertext_len: aead::AES_GCM_TAG_LEN - 1,
            min_ciphertext_len: aead::AES_GCM_TAG_LEN,
        }
    );
    if let Some(smaller) = plaintext.len().checked_sub(1) {
        assert_eq!(
            bounded_opener
                .open_bounded(sample_seq, aad, bounded_ct, smaller)
                .unwrap_err(),
            aead::AeadError::CiphertextTooLarge {
                ciphertext_len: bounded_ct.len(),
                max_ciphertext_len: smaller.saturating_add(aead::AES_GCM_TAG_LEN),
            }
        );
    }
    let opened_max = bounded_opener
        .open_bounded(sample_seq, aad, bounded_ct, usize::MAX)
        .expect("open_bounded with usize::MAX must saturate without overflow");
    assert_eq!(opened_max.as_slice(), plaintext);
}

fn fuzz_aead_replay_window(key_bytes: [u8; 32], static_iv: [u8; 12], aad: &[u8]) {
    // تمرين الاستلام غير المرتب وإزاحات ReplayWindow (>= 64 إطارًا بلا فيضان إزاحة u64 وبصفر تخصيصات)
    const FRAME_CT_LEN: usize = 8 + aead::AES_GCM_TAG_LEN;
    let (mut win_sealer, mut win_opener) = new_sealer_opener(key_bytes, static_iv);
    let mut sealed_frames = [[0u8; FRAME_CT_LEN]; 70];
    let mut frame_buf = aead::SecretStackBuf::<FRAME_CT_LEN>::new();
    for (idx, dst) in sealed_frames.iter_mut().enumerate() {
        frame_buf.clear();
        frame_buf
            .try_extend_from_slice(&(idx as u64).to_le_bytes())
            .expect("8-byte payload fits in 24-byte stack buffer");
        let (s, step) = win_sealer
            .seal_in_place(aad, &mut frame_buf)
            .expect("sealing 70 frames must succeed");
        win_sealer = step
            .into_active()
            .expect("sealing 70 frames under default limit must remain Active");
        assert_eq!(s, idx as u64);
        dst.copy_from_slice(frame_buf.as_bytes());
    }
    let assert_open_ok =
        |opener: &mut aead::AeadOpener, buf: &mut aead::SecretStackBuf<FRAME_CT_LEN>, i: usize| {
            buf.clear();
            buf.try_extend_from_slice(&sealed_frames[i])
                .expect("24-byte ciphertext fits in stack buffer");
            opener
                .open_in_place(i as u64, aad, buf)
                .expect("frame must open");
            assert_eq!(buf.as_bytes(), &(i as u64).to_le_bytes());
        };
    let assert_replay =
        |opener: &mut aead::AeadOpener, buf: &mut aead::SecretStackBuf<FRAME_CT_LEN>, i: usize| {
            buf.clear();
            buf.try_extend_from_slice(&sealed_frames[i])
                .expect("24-byte ciphertext fits in stack buffer");
            assert_eq!(
                opener.open_in_place(i as u64, aad, buf).unwrap_err(),
                aead::AeadError::ReplayDetected
            );
        };
    // استلام الإطار 0 ثم القفز إلى 5 ثم الاستلام المتأخر لـ 2 داخل النافذة ورفض إعادته
    assert_open_ok(&mut win_opener, &mut frame_buf, 0);
    assert_open_ok(&mut win_opener, &mut frame_buf, 5);
    assert_eq!(win_opener.highest_seq(), Some(5));
    assert_open_ok(&mut win_opener, &mut frame_buf, 2);
    assert_replay(&mut win_opener, &mut frame_buf, 2);
    // قفزة >= 64 إطارًا (من 5 إلى 69: shift = 64) تصفّر البتّات القديمة وتُخرج الإطار 5 من النافذة
    assert_open_ok(&mut win_opener, &mut frame_buf, 69);
    assert_eq!(win_opener.highest_seq(), Some(69));
    assert_replay(&mut win_opener, &mut frame_buf, 5);
    // الإطار 6 (delta = 63 < 64) لا يزال ضمن حافة النافذة فيُقبل مرة واحدة ثم يُرفض عند الإعادة
    assert_open_ok(&mut win_opener, &mut frame_buf, 6);
    assert_replay(&mut win_opener, &mut frame_buf, 6);
}

fn fuzz_aead_rekey_and_replay_window(
    key_bytes: [u8; 32],
    static_iv: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    scratch: &mut AeadFuzzScratch,
) {
    fuzz_aead_rekey_epochs(key_bytes, static_iv, aad, plaintext, scratch);
    fuzz_aead_open_bounded(
        key_bytes,
        static_iv,
        aad,
        plaintext,
        &mut scratch.bounded_ct,
    );
    fuzz_aead_replay_window(key_bytes, static_iv, aad);
}

/// هدف اختبار عشوائي واعي بالبنية لدورة `AeadSealer::seal` -> طفرة -> `AeadOpener::open`
/// يعبُر جدار وسم 128 بت ويختبر كل طفرات النص المشفّر والوسم والـ `Nonce` والـ `AAD` والمفتاح ومنع إعادة التشغيل.
pub fn fuzz_aead_roundtrip_mutation(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let (Ok(key_bytes), Ok(static_iv), Ok(mutation), Ok(aad), Ok(plaintext)) = (
        u.arbitrary::<[u8; 32]>(),
        u.arbitrary::<[u8; 12]>(),
        u.arbitrary::<AeadMutation>(),
        take_bounded_bytes(&mut u, 256),
        take_bounded_bytes(&mut u, 512),
    ) else {
        return;
    };

    AEAD_FUZZ_SCRATCH.with(|cell| {
        let mut scratch_guard = cell.borrow_mut();
        let scratch = &mut *scratch_guard;
        let (sealer, mut opener) = new_sealer_opener(key_bytes, static_iv);
        scratch.ciphertext.clear();
        scratch.ciphertext.extend_from_slice(plaintext);
        let (seq, step) = sealer
            .seal_in_place(aad, &mut scratch.ciphertext)
            .expect("AeadSealer::seal_in_place must succeed on fresh sealer");
        assert_eq!(seq, 0);
        assert!(!step.is_rekey_needed());
        assert_eq!(scratch.ciphertext.len(), plaintext.len() + 16);

        scratch.opened_buf.clear();
        scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
        opener
            .open_in_place(seq, aad, &mut scratch.opened_buf)
            .expect("unmutated AeadSealer ciphertext must open in place");
        assert_eq!(scratch.opened_buf.as_slice(), plaintext);
        // إعادة تشغيل نفس رقم التسلسل مرفوضة بـ ReplayDetected
        scratch.opened_buf.clear();
        scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
        assert_eq!(
            opener
                .open_in_place(seq, aad, &mut scratch.opened_buf)
                .unwrap_err(),
            aead::AeadError::ReplayDetected
        );

        // قناة فتح جديدة لاختبار رفض الطفرات بـ AuthenticationFailed قبل وصول ReplayDetected
        let mut fresh_opener = aead::AeadOpener::new(
            aead::SecretKey::new(key_bytes),
            aead::SecretKeyBytes::new(static_iv),
        );
        let inbound = aead::derive_inbound_nonce(&static_iv, seq);

        match mutation {
            AeadMutation::FlipCiphertextByte(idx, mask) => {
                let pos = if plaintext.is_empty() {
                    0
                } else {
                    usize::from(idx) % plaintext.len()
                };
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                scratch.opened_buf[pos] ^= mask | 1;
                assert_eq!(
                    fresh_opener
                        .open_in_place(seq, aad, &mut scratch.opened_buf)
                        .unwrap_err(),
                    aead::AeadError::AuthenticationFailed
                );
                assert_eq!(fresh_opener.highest_seq(), None);
            }
            AeadMutation::FlipTagByte(idx, mask) => {
                let pos = plaintext.len() + (usize::from(idx) % 16);
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                scratch.opened_buf[pos] ^= mask | 1;
                assert_eq!(
                    fresh_opener
                        .open_in_place(seq, aad, &mut scratch.opened_buf)
                        .unwrap_err(),
                    aead::AeadError::AuthenticationFailed
                );
                assert_eq!(fresh_opener.highest_seq(), None);
            }
            AeadMutation::FlipNonceByte(idx, mask) => {
                let mut mutated_nonce = *inbound.as_bytes();
                mutated_nonce[usize::from(idx) % 12] ^= mask | 1;
                let bad_inbound = aead::AesGcmInboundNonce::from_bytes(mutated_nonce);
                let key = aead::SecretKey::new(key_bytes);
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                assert_eq!(
                    aead::open_aes_256_gcm_in_place(
                        &key,
                        &bad_inbound,
                        aad,
                        &mut scratch.opened_buf
                    )
                    .unwrap_err(),
                    aead::AeadError::AuthenticationFailed
                );
            }
            AeadMutation::FlipAadByte(_, _) | AeadMutation::AppendAadByte(_) => {
                scratch.mutated_aad.clear();
                scratch.mutated_aad.extend_from_slice(aad);
                match mutation {
                    AeadMutation::FlipAadByte(i, m) if !scratch.mutated_aad.is_empty() => {
                        let pos = usize::from(i) % scratch.mutated_aad.len();
                        scratch.mutated_aad[pos] ^= m | 1;
                    }
                    AeadMutation::FlipAadByte(_, m) => scratch.mutated_aad.push(m | 1),
                    AeadMutation::AppendAadByte(b) => scratch.mutated_aad.push(b),
                    _ => unreachable!(),
                }
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                assert_eq!(
                    fresh_opener
                        .open_in_place(seq, &scratch.mutated_aad, &mut scratch.opened_buf)
                        .unwrap_err(),
                    aead::AeadError::AuthenticationFailed
                );
            }
            AeadMutation::WrongKeyByte(idx, mask) => {
                let mut wrong_key_bytes = key_bytes;
                wrong_key_bytes[usize::from(idx) % 32] ^= mask | 1;
                let wrong_key = aead::SecretKey::new(wrong_key_bytes);
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                assert_eq!(
                    aead::open_aes_256_gcm_in_place(
                        &wrong_key,
                        &inbound,
                        aad,
                        &mut scratch.opened_buf
                    )
                    .unwrap_err(),
                    aead::AeadError::AuthenticationFailed
                );
            }
        }
        fuzz_aead_rekey_and_replay_window(key_bytes, static_iv, aad, plaintext, scratch);
    });
}

/// هدف اختبار عشوائي للقنوات الاتجاهية ([`aead::derive_directional_channels`]
/// و[`aead::derive_directional_channels_with_limit`]) ومسارات إعادة استخدام المخازن الموضعية
/// (`SecretStackBuf` و`Vec<u8>`) وحواف سعة `SecretStackBuf` عند `seal_aes_256_gcm_in_place`
/// و`AeadSealer::seal_in_place` للتأكد من الإغلاق التام على الفشل دون تسرب نص مشفّر غير مصادَق.
pub fn fuzz_directional_and_in_place_aead(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let (Ok(master_key), Ok(static_iv), Ok(aad), Ok(msg_a), Ok(msg_b)) = (
        u.arbitrary::<[u8; 32]>(),
        u.arbitrary::<[u8; 12]>(),
        take_bounded_bytes(&mut u, 128),
        take_bounded_bytes(&mut u, 64),
        take_bounded_bytes(&mut u, 64),
    ) else {
        return;
    };

    // 1) اشتقاق قنوات اتجاهية عبر derive_directional_channels وتبادل ثنائي الاتجاه مع إعادة استخدام نفس SecretStackBuf
    let (mut init_sealer, mut init_opener) = aead::derive_directional_channels(
        aead::SecretKey::new(master_key),
        aead::PeerRole::Initiator,
    )
    .expect("derive_directional_channels(Initiator) must succeed");
    let (resp_sealer, mut resp_opener) = aead::derive_directional_channels(
        aead::SecretKey::new(master_key),
        aead::PeerRole::Responder,
    )
    .expect("derive_directional_channels(Responder) must succeed");

    let mut stack_buf = aead::SecretStackBuf::<{ 64 + aead::AES_GCM_TAG_LEN }>::new();
    for (expected_seq, payload) in [(0u64, msg_a), (1u64, msg_b)] {
        stack_buf.clear();
        stack_buf
            .try_extend_from_slice(payload)
            .expect("payload <= 64B fits with 16B tag");
        let (seq, step) = init_sealer
            .seal_in_place(aad, &mut stack_buf)
            .expect("directional Initiator seal_in_place must succeed");
        assert_eq!(seq, expected_seq);
        init_sealer = step
            .into_active()
            .expect("default limit stays Active for 2 frames");

        // انعكاس الإطار على init_opener يفشل ولا يحرّك نافذة منع إعادة التشغيل
        let mut reflected = aead::SecretStackBuf::<{ 64 + aead::AES_GCM_TAG_LEN }>::new();
        reflected
            .try_extend_from_slice(stack_buf.as_bytes())
            .expect("ciphertext <= 80B fits in stack buffer");
        assert_eq!(
            init_opener
                .open_in_place(seq, aad, &mut reflected)
                .unwrap_err(),
            aead::AeadError::AuthenticationFailed
        );
        assert_eq!(init_opener.highest_seq(), None);

        resp_opener
            .open_in_place(seq, aad, &mut stack_buf)
            .expect("Responder opener must open Initiator frame in place");
        assert_eq!(stack_buf.as_bytes(), payload);
    }

    // التحقق من الاتجاه العكسي (Responder -> Initiator) وإعادة استخدام Vec<u8> من scratch
    AEAD_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        scratch.reusable_vec.clear();
        scratch.reusable_vec.extend_from_slice(msg_b);
        let (resp_seq, _resp_step) = resp_sealer
            .seal_in_place(aad, &mut scratch.reusable_vec)
            .expect("Responder seal_in_place must succeed");
        assert_eq!(resp_seq, 0);
        init_opener
            .open_in_place(resp_seq, aad, &mut scratch.reusable_vec)
            .expect("Initiator opener must open Responder frame in place");
        assert_eq!(scratch.reusable_vec.as_slice(), msg_b);
    });

    // 2) حواف سعة SecretStackBuf المباشرة: سعة مطابقة تمامًا (32 + 16) مقابل ناقصة ببايت واحد (32 + 15) ومعدومة الاحتياطي (32)
    let mut exact_payload = [0u8; 32];
    for (i, dst) in exact_payload.iter_mut().enumerate() {
        *dst = msg_a.get(i).copied().unwrap_or(master_key[i]);
    }

    // 2a) oneshot: سعة مطابقة تمامًا تنجح وتُعاد للمخزن ذاته، وسعة ناقصة ترفض مغلقًا دون تعديل البايتات
    let oneshot_key = aead::SecretKey::new(master_key);
    let mut seq_gen = aead::NonceSequence::new(aead::SecretKeyBytes::new(static_iv));
    let (nonce_ok, s_ok) = seq_gen.next_nonce().expect("fresh nonce");
    let mut exact_buf = aead::SecretStackBuf::<{ 32 + aead::AES_GCM_TAG_LEN }>::new();
    exact_buf.try_extend_from_slice(&exact_payload).unwrap();
    aead::seal_aes_256_gcm_in_place(&oneshot_key, nonce_ok, aad, &mut exact_buf)
        .expect("exact-capacity SecretStackBuf must succeed");
    let mut alloc_seq_gen = aead::NonceSequence::new(aead::SecretKeyBytes::new(static_iv));
    let (nonce_alloc, s_alloc) = alloc_seq_gen.next_nonce().expect("fresh alloc nonce");
    assert_eq!(s_alloc, s_ok);
    let alloc_ct = aead::seal_aes_256_gcm(&oneshot_key, nonce_alloc, aad, &exact_payload)
        .expect("allocating seal_aes_256_gcm must succeed");
    assert_eq!(alloc_ct.as_slice(), exact_buf.as_bytes());
    let inbound_ok = aead::derive_inbound_nonce(&static_iv, s_ok);
    let opened_alloc = aead::open_aes_256_gcm(
        &oneshot_key,
        &inbound_ok,
        aad,
        &alloc_ct,
        exact_payload.len(),
    )
    .expect("open_aes_256_gcm must open seal_aes_256_gcm ciphertext");
    assert_eq!(opened_alloc.as_slice(), &exact_payload);
    aead::open_aes_256_gcm_in_place(&oneshot_key, &inbound_ok, aad, &mut exact_buf)
        .expect("exact-capacity SecretStackBuf must open in place");
    assert_eq!(exact_buf.as_bytes(), &exact_payload);

    fn assert_short_oneshot_rejected<const N: usize>(
        key: &aead::SecretKey,
        seq_gen: &mut aead::NonceSequence,
        aad: &[u8],
        payload: &[u8; 32],
    ) -> aead::SecretStackBuf<N> {
        let (nonce, _) = seq_gen.next_nonce().expect("next nonce");
        let mut buf = aead::SecretStackBuf::<N>::new();
        buf.try_extend_from_slice(payload).unwrap();
        assert_eq!(
            aead::seal_aes_256_gcm_in_place(key, nonce, aad, &mut buf),
            Err(aead::AeadError::EncryptionFailed)
        );
        assert_eq!(buf.as_bytes(), payload);
        buf
    }

    let mut short_by_one = assert_short_oneshot_rejected::<{ 32 + aead::AES_GCM_TAG_LEN - 1 }>(
        &oneshot_key,
        &mut seq_gen,
        aad,
        &exact_payload,
    );
    let _ = assert_short_oneshot_rejected::<32>(&oneshot_key, &mut seq_gen, aad, &exact_payload);

    // 2b) AeadSealer::seal_in_place على SecretStackBuf ناقص ببايت واحد ومعدوم الاحتياطي
    let (sealer_short, _opener_short) = aead::derive_directional_channels_with_limit(
        aead::SecretKey::new(master_key),
        aead::PeerRole::Initiator,
        NonZeroU64::new(1).expect("1 is non-zero"),
    )
    .expect("derive_directional_channels_with_limit must succeed");
    assert_eq!(
        sealer_short
            .seal_in_place(aad, &mut short_by_one)
            .unwrap_err(),
        aead::AeadError::EncryptionFailed
    );
    assert_eq!(short_by_one.as_bytes(), &exact_payload);
}
