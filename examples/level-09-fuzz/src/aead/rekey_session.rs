//! أهداف الاختبار العشوائي لتدوير مفاتيح الجلسة ونافذة منع الإعادة وطفرات `AES-256-GCM`.

use super::scratch::{AEAD_FUZZ_SCRATCH, AeadFuzzScratch};
use crate::take_bounded_bytes;
use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::aead;
use std::num::NonZeroU64;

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
