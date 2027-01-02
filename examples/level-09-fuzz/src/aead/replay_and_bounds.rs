//! مساعدات اختبار حدود `AeadOpener::open_bounded` ونافذة منع الإعادة (`ReplayWindow`).

use crate::{assert_ok, assert_some};
use level_09_crypto_pqc::aead;

pub(super) fn new_sealer_opener(
    key: [u8; 32],
    iv: [u8; 12],
) -> (aead::AeadSealer<aead::Active>, aead::AeadOpener) {
    (
        aead::AeadSealer::new(aead::SecretKey::new(key), aead::SecretKeyBytes::new(iv)),
        aead::AeadOpener::new(aead::SecretKey::new(key), aead::SecretKeyBytes::new(iv)),
    )
}

pub(super) fn fuzz_aead_open_bounded(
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
    let (sample_seq, _step) = assert_ok(
        bounded_sealer.seal_in_place(aad, bounded_ct),
        "fresh sealer must seal sample frame",
    );
    assert_eq!(
        bounded_opener
            .open_bounded(
                sample_seq,
                aad,
                &[0u8; aead::AES_GCM_TAG_LEN - 1],
                plaintext.len()
            )
            .err(),
        Some(aead::AeadError::CiphertextTooShort {
            ciphertext_len: aead::AES_GCM_TAG_LEN - 1,
            min_ciphertext_len: aead::AES_GCM_TAG_LEN,
        })
    );
    if let Some(smaller) = plaintext.len().checked_sub(1) {
        assert_eq!(
            bounded_opener
                .open_bounded(sample_seq, aad, bounded_ct, smaller)
                .err(),
            Some(aead::AeadError::CiphertextTooLarge {
                ciphertext_len: bounded_ct.len(),
                max_ciphertext_len: smaller.saturating_add(aead::AES_GCM_TAG_LEN),
            })
        );
    }
    let opened_max = assert_ok(
        bounded_opener.open_bounded(sample_seq, aad, bounded_ct, usize::MAX),
        "open_bounded with usize::MAX must saturate without overflow",
    );
    assert_eq!(opened_max.as_slice(), plaintext);
}

pub(super) fn fuzz_aead_replay_window(key_bytes: [u8; 32], static_iv: [u8; 12], aad: &[u8]) {
    // تمرين الاستلام غير المرتب وإزاحات ReplayWindow (>= 64 إطارًا بلا فيضان إزاحة u64 وبصفر تخصيصات)
    const FRAME_CT_LEN: usize = 8 + aead::AES_GCM_TAG_LEN;
    let (mut win_sealer, mut win_opener) = new_sealer_opener(key_bytes, static_iv);
    let mut sealed_frames = [[0u8; FRAME_CT_LEN]; 70];
    let mut frame_buf = aead::SecretStackBuf::<FRAME_CT_LEN>::new();
    for (idx, dst) in sealed_frames.iter_mut().enumerate() {
        frame_buf.clear();
        assert_ok(
            frame_buf.try_extend_from_slice(&(idx as u64).to_le_bytes()),
            "8-byte payload fits in 24-byte stack buffer",
        );
        let (seq, step) = assert_ok(
            win_sealer.seal_in_place(aad, &mut frame_buf),
            "sealing 70 frames must succeed",
        );
        win_sealer = assert_ok(
            step.into_active(),
            "sealing 70 frames under default limit must remain Active",
        );
        assert_eq!(seq, idx as u64);
        dst.copy_from_slice(frame_buf.as_bytes());
    }
    let assert_open_ok =
        |opener: &mut aead::AeadOpener, buf: &mut aead::SecretStackBuf<FRAME_CT_LEN>, i: usize| {
            buf.clear();
            let frame = assert_some(sealed_frames.get(i), "frame index in bounds");
            assert_ok(
                buf.try_extend_from_slice(frame),
                "24-byte ciphertext fits in stack buffer",
            );
            assert_ok(opener.open_in_place(i as u64, aad, buf), "frame must open");
            assert_eq!(buf.as_bytes(), &(i as u64).to_le_bytes());
        };
    let assert_replay =
        |opener: &mut aead::AeadOpener, buf: &mut aead::SecretStackBuf<FRAME_CT_LEN>, i: usize| {
            buf.clear();
            let frame = assert_some(sealed_frames.get(i), "frame index in bounds");
            assert_ok(
                buf.try_extend_from_slice(frame),
                "24-byte ciphertext fits in stack buffer",
            );
            assert_eq!(
                opener.open_in_place(i as u64, aad, buf),
                Err(aead::AeadError::ReplayDetected)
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
