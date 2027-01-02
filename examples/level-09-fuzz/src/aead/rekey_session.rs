//! أهداف الاختبار العشوائي لتدوير مفاتيح الجلسة ونافذة منع الإعادة وطفرات `AES-256-GCM`.

use super::replay_and_bounds::{
    fuzz_aead_open_bounded, fuzz_aead_replay_window, new_sealer_opener,
};
use super::scratch::{AEAD_FUZZ_SCRATCH, AeadFuzzScratch};
use crate::{assert_ok, assert_some, take_bounded_bytes};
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
        let (seq, step) = assert_ok(
            sealer.seal_in_place(cfg.aad, &mut scratch.epoch_ct),
            "AeadSealer::seal_in_place below NonZeroU64 limit must succeed",
        );
        assert_eq!(seq, expected_seq);
        scratch.epoch_open.clear();
        scratch.epoch_open.extend_from_slice(&scratch.epoch_ct);
        assert_ok(
            opener.open_in_place(seq, cfg.aad, &mut scratch.epoch_open),
            "sealed frame below NonZeroU64 limit must open",
        );
        assert_eq!(scratch.epoch_open.as_slice(), cfg.plaintext);
        assert_eq!(opener.highest_seq(), Some(expected_seq));
        if cfg.check_replay {
            scratch.epoch_open.clear();
            scratch.epoch_open.extend_from_slice(&scratch.epoch_ct);
            assert_eq!(
                opener.open_in_place(seq, cfg.aad, &mut scratch.epoch_open),
                Err(aead::AeadError::ReplayDetected)
            );
        }
        if first_seq.is_none() {
            first_seq = Some(seq);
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
            let locked = assert_ok(
                step.into_rekey_needed(),
                "sealer reaching NonZeroU64 limit must transition to RekeyNeeded",
            );
            assert!(locked.needs_rekey());
            locked_sealer = Some(locked);
            break;
        }
        sealer = assert_ok(
            step.into_active(),
            "sealer below NonZeroU64 limit must remain Active",
        );
    }
    (
        assert_some(
            first_seq,
            "NonZeroU64 limit always seals at least one frame",
        ),
        assert_some(locked_sealer, "loop always reaches NonZeroU64 limit"),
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
            opener.open_in_place(old_seq, aad, scratch_open),
            Err(aead::AeadError::AuthenticationFailed)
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
    let nonzero_limit = assert_some(
        NonZeroU64::new(u64::from((key_bytes[0] % 4) + 1)),
        "1..=4 is always non-zero",
    );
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
    let mut epoch2_key = key_bytes;
    let mut epoch2_iv = static_iv;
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
    let mut epoch3_key = key_bytes;
    let mut epoch3_iv = static_iv;
    epoch3_key[1] ^= 0x69;
    epoch3_key[30] ^= 0x96;
    epoch3_iv[1] ^= 0x55;
    epoch3_iv[10] ^= 0xAA;
    let epoch3_limit = assert_some(
        NonZeroU64::new(if nonzero_limit.get() == 1 { 2 } else { 1 }),
        "epoch3 limit is non-zero",
    );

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
/// يعبُر جدار وسم 128 بت ويختبر كل طفرات النص المشفّر والوسم وقيمة `Nonce` والبيانات المرتبطة (`AAD`) والمفتاح ومنع إعادة التشغيل.
pub fn fuzz_aead_roundtrip_mutation(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(key_bytes) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(static_iv) = unstructured.arbitrary::<[u8; 12]>() else {
        return;
    };
    let Ok(mutation) = unstructured.arbitrary::<AeadMutation>() else {
        return;
    };
    let Ok(aad) = take_bounded_bytes(&mut unstructured, 256) else {
        return;
    };
    let Ok(plaintext) = take_bounded_bytes(&mut unstructured, 512) else {
        return;
    };

    AEAD_FUZZ_SCRATCH.with(|cell| {
        let mut scratch_guard = cell.borrow_mut();
        let scratch = &mut *scratch_guard;
        let (sealer, mut opener) = new_sealer_opener(key_bytes, static_iv);
        scratch.ciphertext.clear();
        scratch.ciphertext.extend_from_slice(plaintext);
        let (seq, step) = assert_ok(
            sealer.seal_in_place(aad, &mut scratch.ciphertext),
            "AeadSealer::seal_in_place must succeed on fresh sealer",
        );
        assert_eq!(seq, 0);
        assert!(!step.is_rekey_needed());
        assert_eq!(scratch.ciphertext.len(), plaintext.len() + 16);

        scratch.opened_buf.clear();
        scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
        assert_ok(
            opener.open_in_place(seq, aad, &mut scratch.opened_buf),
            "unmutated AeadSealer ciphertext must open in place",
        );
        assert_eq!(scratch.opened_buf.as_slice(), plaintext);
        // إعادة تشغيل نفس رقم التسلسل مرفوضة بـ ReplayDetected
        scratch.opened_buf.clear();
        scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
        assert_eq!(
            opener.open_in_place(seq, aad, &mut scratch.opened_buf),
            Err(aead::AeadError::ReplayDetected)
        );

        // قناة فتح جديدة لاختبار رفض الطفرات بـ AuthenticationFailed قبل وصول ReplayDetected
        let mut fresh_opener = aead::AeadOpener::new(
            aead::SecretKey::new(key_bytes),
            aead::SecretKeyBytes::new(static_iv),
        );
        let inbound = aead::derive_inbound_nonce(&static_iv, seq);

        match mutation {
            AeadMutation::FlipCiphertextByte(_, _) | AeadMutation::FlipTagByte(_, _) => {
                let (pos, mask) = match mutation {
                    AeadMutation::FlipTagByte(idx, mask) => {
                        (plaintext.len() + (usize::from(idx) % 16), mask)
                    }
                    AeadMutation::FlipCiphertextByte(idx, mask) => (
                        if plaintext.is_empty() {
                            0
                        } else {
                            usize::from(idx) % plaintext.len()
                        },
                        mask,
                    ),
                    _ => return,
                };
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                if let Some(byte) = scratch.opened_buf.get_mut(pos) {
                    *byte ^= mask | 1;
                }
                assert_eq!(
                    fresh_opener.open_in_place(seq, aad, &mut scratch.opened_buf),
                    Err(aead::AeadError::AuthenticationFailed)
                );
                assert_eq!(fresh_opener.highest_seq(), None);
            }
            AeadMutation::FlipNonceByte(idx, mask) => {
                let mut mutated_nonce = *inbound.as_bytes();
                if let Some(byte) = mutated_nonce.get_mut(usize::from(idx) % 12) {
                    *byte ^= mask | 1;
                }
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
                    ),
                    Err(aead::AeadError::AuthenticationFailed)
                );
            }
            AeadMutation::FlipAadByte(_, _) | AeadMutation::AppendAadByte(_) => {
                scratch.mutated_aad.clear();
                scratch.mutated_aad.extend_from_slice(aad);
                if let AeadMutation::FlipAadByte(idx, mask) = mutation {
                    if let Some(byte) = (!scratch.mutated_aad.is_empty())
                        .then(|| usize::from(idx) % scratch.mutated_aad.len())
                        .and_then(|pos| scratch.mutated_aad.get_mut(pos))
                    {
                        *byte ^= mask | 1;
                    } else {
                        scratch.mutated_aad.push(mask | 1);
                    }
                } else if let AeadMutation::AppendAadByte(byte) = mutation {
                    scratch.mutated_aad.push(byte);
                }
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                assert_eq!(
                    fresh_opener.open_in_place(seq, &scratch.mutated_aad, &mut scratch.opened_buf),
                    Err(aead::AeadError::AuthenticationFailed)
                );
            }
            AeadMutation::WrongKeyByte(idx, mask) => {
                let mut wrong_key_bytes = key_bytes;
                if let Some(byte) = wrong_key_bytes.get_mut(usize::from(idx) % 32) {
                    *byte ^= mask | 1;
                }
                let wrong_key = aead::SecretKey::new(wrong_key_bytes);
                scratch.opened_buf.clear();
                scratch.opened_buf.extend_from_slice(&scratch.ciphertext);
                assert_eq!(
                    aead::open_aes_256_gcm_in_place(
                        &wrong_key,
                        &inbound,
                        aad,
                        &mut scratch.opened_buf
                    ),
                    Err(aead::AeadError::AuthenticationFailed)
                );
            }
        }
        fuzz_aead_rekey_and_replay_window(key_bytes, static_iv, aad, plaintext, scratch);
    });
}

fn fuzz_allocating_vs_in_place_parity(
    key_bytes: [u8; 32],
    static_iv: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (aead::AeadOpener, u64) {
    let (alloc_sealer, mut alloc_opener) = new_sealer_opener(key_bytes, static_iv);
    let (ip_sealer, mut ip_opener) = new_sealer_opener(key_bytes, static_iv);
    let (mut ct, seq, step) = assert_ok(
        alloc_sealer.seal(aad, plaintext),
        "AeadSealer::seal must succeed on fresh sealer",
    );
    let mut ip_buf = plaintext.to_vec();
    let (ip_seq, ip_step) = assert_ok(
        ip_sealer.seal_in_place(aad, &mut ip_buf),
        "AeadSealer::seal_in_place must succeed",
    );
    assert_eq!(
        (seq, step.is_rekey_needed(), ct.as_slice()),
        (ip_seq, ip_step.is_rekey_needed(), ip_buf.as_slice())
    );

    let opened = assert_ok(
        alloc_opener.open(seq, aad, &ct),
        "AeadOpener::open must open ciphertext from AeadSealer::seal",
    );
    assert_ok(
        ip_opener.open_in_place(ip_seq, aad, &mut ip_buf),
        "AeadOpener::open_in_place must match AeadOpener::open",
    );
    assert_eq!(opened.as_slice(), plaintext);
    assert_eq!(opened.as_slice(), ip_buf.as_slice());
    assert_eq!(
        alloc_opener.open(seq, aad, &ct).err(),
        Some(aead::AeadError::ReplayDetected)
    );

    let mut fresh_opener = aead::AeadOpener::new(
        aead::SecretKey::new(key_bytes),
        aead::SecretKeyBytes::new(static_iv),
    );
    assert_eq!(
        fresh_opener
            .open(seq, aad, &[0u8; aead::AES_GCM_TAG_LEN - 1])
            .err(),
        Some(aead::AeadError::CiphertextTooShort {
            ciphertext_len: aead::AES_GCM_TAG_LEN - 1,
            min_ciphertext_len: aead::AES_GCM_TAG_LEN,
        })
    );
    if let Some(byte) = ct.first_mut() {
        *byte ^= 0x01;
    }
    assert_eq!(
        fresh_opener.open(seq, aad, &ct).err(),
        Some(aead::AeadError::AuthenticationFailed)
    );
    assert_eq!(fresh_opener.highest_seq(), None);
    (fresh_opener, seq)
}

fn fuzz_allocating_rekey_limit(
    key_bytes: [u8; 32],
    static_iv: [u8; 12],
    mode: u8,
    aad: &[u8],
    plaintext: &[u8],
) {
    let limit = assert_some(
        NonZeroU64::new(u64::from((mode % 4) + 1)),
        "1..=4 is non-zero",
    );
    let mut lim_sealer = aead::AeadSealer::with_limit(
        aead::SecretKey::new(key_bytes),
        aead::SecretKeyBytes::new(static_iv),
        limit,
    );
    let mut lim_opener = aead::AeadOpener::new(
        aead::SecretKey::new(key_bytes),
        aead::SecretKeyBytes::new(static_iv),
    );
    let mut locked = None;
    let mut epoch1_ct = Vec::new();
    for expected_seq in 0..limit.get() {
        let (frame_ct, seq, st) = assert_ok(lim_sealer.seal(aad, plaintext), "limited seal");
        assert_eq!(seq, expected_seq);
        assert_eq!(
            assert_ok(lim_opener.open(seq, aad, &frame_ct), "limited open").as_slice(),
            plaintext
        );
        if expected_seq == 0 {
            epoch1_ct = frame_ct;
        }
        if expected_seq + 1 == limit.get() {
            locked = Some(assert_ok(
                st.into_rekey_needed(),
                "limit must transition to RekeyNeeded",
            ));
            break;
        }
        lim_sealer = assert_ok(st.into_active(), "below limit must remain Active");
    }
    let mut next_key = key_bytes;
    let mut next_iv = static_iv;
    next_key[0] ^= 0x5A;
    next_iv[0] ^= 0x3C;
    let rekeyed_sealer = assert_some(locked, "locked sealer").rekey(
        aead::SecretKey::new(next_key),
        aead::SecretKeyBytes::new(next_iv),
    );
    let mut rekeyed_opener = lim_opener.rekey(
        aead::SecretKey::new(next_key),
        aead::SecretKeyBytes::new(next_iv),
    );
    assert_eq!(
        rekeyed_opener.open(0, aad, &epoch1_ct).err(),
        Some(aead::AeadError::AuthenticationFailed)
    );
    let (epoch2_ct, epoch2_seq, _) = assert_ok(rekeyed_sealer.seal(aad, plaintext), "rekeyed seal");
    assert_eq!(
        assert_ok(
            rekeyed_opener.open(epoch2_seq, aad, &epoch2_ct),
            "rekeyed open"
        )
        .as_slice(),
        plaintext
    );
}

fn fuzz_allocating_max_plaintext_edge(
    fresh_opener: &mut aead::AeadOpener,
    seq: u64,
    key_bytes: [u8; 32],
    static_iv: [u8; 12],
    mode: u8,
    aad: &[u8],
) {
    static OVERSIZED_CT: [u8; aead::DEFAULT_MAX_PLAINTEXT_LEN + aead::AES_GCM_TAG_LEN + 1] =
        [0u8; aead::DEFAULT_MAX_PLAINTEXT_LEN + aead::AES_GCM_TAG_LEN + 1];
    static MAX_PT: [u8; aead::DEFAULT_MAX_PLAINTEXT_LEN] =
        [0x5Au8; aead::DEFAULT_MAX_PLAINTEXT_LEN];

    assert_eq!(
        fresh_opener.open(seq, aad, &OVERSIZED_CT).err(),
        Some(aead::AeadError::CiphertextTooLarge {
            ciphertext_len: OVERSIZED_CT.len(),
            max_ciphertext_len: aead::DEFAULT_MAX_PLAINTEXT_LEN + aead::AES_GCM_TAG_LEN,
        })
    );
    if mode & 0x04 != 0 {
        let (max_sealer, mut max_opener) = new_sealer_opener(key_bytes, static_iv);
        let (max_ct, max_seq, _) =
            assert_ok(max_sealer.seal(aad, &MAX_PT), "64 KiB seal must succeed");
        let max_opened = assert_ok(
            max_opener.open(max_seq, aad, &max_ct),
            "64 KiB open must succeed",
        );
        assert_eq!(max_opened.as_slice(), &MAX_PT);
    }
}

/// هدف اختبار عشوائي للواجهتين المخصِّصتين [`aead::AeadSealer::seal`] و[`aead::AeadOpener::open`]:
/// يتحقق من جولات الختم والفتح الصالحة، والتطابق التفاضلي مع `seal_in_place` و`open_in_place`،
/// ورفض الإعادة والعبث والنص القصير، والانتقال الأفيني إلى `RekeyNeeded` وإعادة التوليد،
/// وحافة [`aead::DEFAULT_MAX_PLAINTEXT_LEN`] (`64 KiB`).
pub fn fuzz_aead_allocating_session_parity(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(key_bytes) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(static_iv) = unstructured.arbitrary::<[u8; 12]>() else {
        return;
    };
    let Ok(mode) = unstructured.arbitrary::<u8>() else {
        return;
    };
    let Ok(aad) = take_bounded_bytes(&mut unstructured, 128) else {
        return;
    };
    let Ok(plaintext) = take_bounded_bytes(&mut unstructured, 256) else {
        return;
    };

    let (mut fresh_opener, seq) =
        fuzz_allocating_vs_in_place_parity(key_bytes, static_iv, aad, plaintext);
    fuzz_allocating_rekey_limit(key_bytes, static_iv, mode, aad, plaintext);
    fuzz_allocating_max_plaintext_edge(&mut fresh_opener, seq, key_bytes, static_iv, mode, aad);
}
