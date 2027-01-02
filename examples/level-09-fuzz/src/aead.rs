//! أهداف الاختبار العشوائي للتشفير المصادَق (`AES-256-GCM`) ومولّد قيم `Nonce` والتشفير المغلَّف.

use crate::{assert_ok, take_bounded_bytes};
use arbitrary::Unstructured;
use level_09_crypto_pqc::aead;
use std::num::NonZeroU64;

mod envelope;
mod rekey_session;
mod replay_and_bounds;
#[path = "aead_scratch.rs"]
mod scratch;

pub use envelope::{
    EnvelopeMutation, fuzz_envelope_encryption, fuzz_raw_untrusted_envelope_with_outcome,
};
pub use rekey_session::{
    AeadMutation, fuzz_aead_allocating_session_parity, fuzz_aead_roundtrip_mutation,
};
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
    let (seq, _step) = assert_ok(
        sealer.seal_in_place(aad, buf),
        "decrypted AES-256-GCM plaintext must re-seal",
    );
    assert_eq!(seq, 0);
    assert_eq!(buf.as_slice(), ciphertext);
}

/// دالة هدف Fuzzing لفك التشفير المصادَق `AES-256-GCM` ([`aead::open_aes_256_gcm`] و[`aead::AeadSealer`])
/// على مدخلات خام ومهيكَلة عبر `Unstructured` مع التحقق من ثبات جولة التشفير عند أي فك ناجح.
pub fn fuzz_aead_open(data: &[u8]) {
    fuzz_inbound_nonce_try_from_slice(data);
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

        let mut unstructured = Unstructured::new(data);
        if let (Ok(key_bytes), Ok(nonce_bytes)) = (
            unstructured.arbitrary::<[u8; 32]>(),
            unstructured.arbitrary::<[u8; 12]>(),
        ) && let Ok(aad_len) = unstructured.int_in_range(0..=unstructured.len())
            && let Ok(aad) = unstructured.bytes(aad_len)
            && let Ok(ciphertext) = unstructured.bytes(unstructured.len())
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

/// دالة هدف Fuzzing لمولّد قيم `Nonce` الحتمي الرتيب ([`aead::NonceSequence`]):
/// تتحقق من رتابة أرقام التسلسل وتفرّد كل `Nonce` ومطابقة [`aead::derive_nonce`]
/// وسقف إعادة توليد المفتاح ([`aead::AeadError::RekeyRequired`]) ورفض فيضان العداد
/// ([`aead::AeadError::NonceOverflow`]).
pub fn fuzz_nonce_sequence(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(static_iv) = unstructured.arbitrary::<[u8; 12]>() else {
        return;
    };
    let Ok(mode) = unstructured.arbitrary::<u8>() else {
        return;
    };
    let steps = usize::from(unstructured.arbitrary::<u8>().unwrap_or(8) % 48);

    let (mut seq_gen, mut expected_next_seq) = match mode % 3 {
        0 => {
            let limit = u64::from(unstructured.arbitrary::<u8>().unwrap_or(4) % 32);
            (
                aead::NonceSequence::with_limit(aead::SecretKeyBytes::new(static_iv), limit),
                Some(0),
            )
        }
        1 => {
            let back = u64::from(unstructured.arbitrary::<u8>().unwrap_or(2) % 16);
            let start = u64::MAX.saturating_sub(back);
            (
                aead::NonceSequence::starting_at(aead::SecretKeyBytes::new(static_iv), start),
                Some(start),
            )
        }
        _ => {
            let start = unstructured.arbitrary::<u64>().unwrap_or(0);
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
            assert_eq!(res.err(), Some(aead::AeadError::RekeyRequired));
            assert_eq!(seq_gen.emitted(), expected_emitted);
        } else if let Some(exp_seq) = expected_next_seq {
            let (nonce, seq) =
                assert_ok(res, "NonceSequence below limit and u64::MAX must succeed");
            assert_eq!(seq, exp_seq);
            if let Some(prev) = prev_seq {
                assert!(seq > prev);
            }
            let nonce_bytes = nonce.consume_with(|bytes| *bytes);
            assert_eq!(nonce_bytes, aead::derive_nonce(&static_iv, seq));
            assert!(
                !seen_nonces
                    .get(..seen_len)
                    .is_some_and(|seen| seen.contains(&nonce_bytes)),
                "NonceSequence must never emit duplicate nonces"
            );
            if let Some(slot) = seen_nonces.get_mut(seen_len) {
                *slot = nonce_bytes;
            }
            seen_len += 1;
            prev_seq = Some(seq);
            expected_next_seq = seq.checked_add(1);
            expected_emitted += 1;
            assert_eq!(seq_gen.emitted(), expected_emitted);
        } else {
            assert_eq!(res.err(), Some(aead::AeadError::NonceOverflow));
            assert_eq!(seq_gen.emitted(), expected_emitted);
        }
    }
}

fn fuzz_directional_channel_exchange(master_key: [u8; 32], aad: &[u8], msg_a: &[u8], msg_b: &[u8]) {
    let (mut init_sealer, mut init_opener) = assert_ok(
        aead::derive_directional_channels(
            aead::SecretKey::new(master_key),
            aead::PeerRole::Initiator,
        ),
        "derive_directional_channels(Initiator) must succeed",
    );
    let (resp_sealer, mut resp_opener) = assert_ok(
        aead::derive_directional_channels(
            aead::SecretKey::new(master_key),
            aead::PeerRole::Responder,
        ),
        "derive_directional_channels(Responder) must succeed",
    );

    let mut stack_buf = aead::SecretStackBuf::<{ 64 + aead::AES_GCM_TAG_LEN }>::new();
    for (expected_seq, payload) in [(0u64, msg_a), (1u64, msg_b)] {
        stack_buf.clear();
        assert_ok(
            stack_buf.try_extend_from_slice(payload),
            "payload <= 64B fits with 16B tag",
        );
        let (seq, step) = assert_ok(
            init_sealer.seal_in_place(aad, &mut stack_buf),
            "directional Initiator seal_in_place must succeed",
        );
        assert_eq!(seq, expected_seq);
        init_sealer = assert_ok(
            step.into_active(),
            "default limit stays Active for 2 frames",
        );

        // انعكاس الإطار على init_opener يفشل ولا يحرّك نافذة منع إعادة التشغيل
        let mut reflected = aead::SecretStackBuf::<{ 64 + aead::AES_GCM_TAG_LEN }>::new();
        assert_ok(
            reflected.try_extend_from_slice(stack_buf.as_bytes()),
            "ciphertext <= 80B fits in stack buffer",
        );
        assert_eq!(
            init_opener.open_in_place(seq, aad, &mut reflected),
            Err(aead::AeadError::AuthenticationFailed)
        );
        assert_eq!(init_opener.highest_seq(), None);

        assert_ok(
            resp_opener.open_in_place(seq, aad, &mut stack_buf),
            "Responder opener must open Initiator frame in place",
        );
        assert_eq!(stack_buf.as_bytes(), payload);
    }

    // التحقق من الاتجاه العكسي (Responder -> Initiator) وإعادة استخدام Vec<u8> من scratch
    AEAD_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        scratch.reusable_vec.clear();
        scratch.reusable_vec.extend_from_slice(msg_b);
        let (resp_seq, _resp_step) = assert_ok(
            resp_sealer.seal_in_place(aad, &mut scratch.reusable_vec),
            "Responder seal_in_place must succeed",
        );
        assert_eq!(resp_seq, 0);
        assert_ok(
            init_opener.open_in_place(resp_seq, aad, &mut scratch.reusable_vec),
            "Initiator opener must open Responder frame in place",
        );
        assert_eq!(scratch.reusable_vec.as_slice(), msg_b);
    });
}

fn assert_short_oneshot_rejected<const N: usize>(
    key: &aead::SecretKey,
    seq_gen: &mut aead::NonceSequence,
    aad: &[u8],
    payload: &[u8; 32],
) -> aead::SecretStackBuf<N> {
    let (nonce, _) = assert_ok(seq_gen.next_nonce(), "next nonce");
    let mut buf = aead::SecretStackBuf::<N>::new();
    assert_ok(
        buf.try_extend_from_slice(payload),
        "32-byte payload fits in stack buffer",
    );
    assert_eq!(
        aead::seal_aes_256_gcm_in_place(key, nonce, aad, &mut buf),
        Err(aead::AeadError::EncryptionFailed)
    );
    assert_eq!(buf.as_bytes(), payload);
    buf
}

fn fuzz_stack_buf_capacity_edges(
    master_key: [u8; 32],
    static_iv: [u8; 12],
    aad: &[u8],
    msg_a: &[u8],
) {
    let mut exact_payload = [0u8; 32];
    for ((i, dst), &fallback) in exact_payload.iter_mut().enumerate().zip(&master_key) {
        *dst = msg_a.get(i).copied().unwrap_or(fallback);
    }

    // oneshot: سعة مطابقة تمامًا تنجح وتُعاد للمخزن ذاته، وسعة ناقصة ترفض مغلقًا دون تعديل البايتات
    let oneshot_key = aead::SecretKey::new(master_key);
    let mut seq_gen = aead::NonceSequence::new(aead::SecretKeyBytes::new(static_iv));
    let (nonce_ok, s_ok) = assert_ok(seq_gen.next_nonce(), "fresh nonce");
    let mut exact_buf = aead::SecretStackBuf::<{ 32 + aead::AES_GCM_TAG_LEN }>::new();
    assert_ok(
        exact_buf.try_extend_from_slice(&exact_payload),
        "32-byte payload fits in exact buffer",
    );
    assert_ok(
        aead::seal_aes_256_gcm_in_place(&oneshot_key, nonce_ok, aad, &mut exact_buf),
        "exact-capacity SecretStackBuf must succeed",
    );
    let mut alloc_seq_gen = aead::NonceSequence::new(aead::SecretKeyBytes::new(static_iv));
    let (nonce_alloc, s_alloc) = assert_ok(alloc_seq_gen.next_nonce(), "fresh alloc nonce");
    assert_eq!(s_alloc, s_ok);
    let alloc_ct = assert_ok(
        aead::seal_aes_256_gcm(&oneshot_key, nonce_alloc, aad, &exact_payload),
        "allocating seal_aes_256_gcm must succeed",
    );
    assert_eq!(alloc_ct.as_slice(), exact_buf.as_bytes());
    let inbound_ok = aead::derive_inbound_nonce(&static_iv, s_ok);
    let opened_alloc = assert_ok(
        aead::open_aes_256_gcm(
            &oneshot_key,
            &inbound_ok,
            aad,
            &alloc_ct,
            exact_payload.len(),
        ),
        "open_aes_256_gcm must open seal_aes_256_gcm ciphertext",
    );
    assert_eq!(opened_alloc.as_slice(), &exact_payload);
    assert_ok(
        aead::open_aes_256_gcm_in_place(&oneshot_key, &inbound_ok, aad, &mut exact_buf),
        "exact-capacity SecretStackBuf must open in place",
    );
    assert_eq!(exact_buf.as_bytes(), &exact_payload);

    let mut short_by_one = assert_short_oneshot_rejected::<{ 32 + aead::AES_GCM_TAG_LEN - 1 }>(
        &oneshot_key,
        &mut seq_gen,
        aad,
        &exact_payload,
    );
    let _ = assert_short_oneshot_rejected::<32>(&oneshot_key, &mut seq_gen, aad, &exact_payload);

    // AeadSealer::seal_in_place على SecretStackBuf ناقص ببايت واحد ومعدوم الاحتياطي
    let (sealer_short, _opener_short) = assert_ok(
        aead::derive_directional_channels_with_limit(
            aead::SecretKey::new(master_key),
            aead::PeerRole::Initiator,
            NonZeroU64::MIN,
        ),
        "derive_directional_channels_with_limit must succeed",
    );
    assert_eq!(
        sealer_short.seal_in_place(aad, &mut short_by_one).err(),
        Some(aead::AeadError::EncryptionFailed)
    );
    assert_eq!(short_by_one.as_bytes(), &exact_payload);
}

/// هدف اختبار عشوائي للقنوات الاتجاهية ([`aead::derive_directional_channels`]
/// و[`aead::derive_directional_channels_with_limit`]) ومسارات إعادة استخدام المخازن الموضعية
/// (`SecretStackBuf` و`Vec<u8>`) وحواف سعة `SecretStackBuf` عند `seal_aes_256_gcm_in_place`
/// و`AeadSealer::seal_in_place` للتأكد من الإغلاق التام على الفشل دون تسرب نص مشفّر غير مصادَق.
pub fn fuzz_directional_and_in_place_aead(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(master_key) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(static_iv) = unstructured.arbitrary::<[u8; 12]>() else {
        return;
    };
    let Ok(aad) = take_bounded_bytes(&mut unstructured, 128) else {
        return;
    };
    let Ok(msg_a) = take_bounded_bytes(&mut unstructured, 64) else {
        return;
    };
    let Ok(msg_b) = take_bounded_bytes(&mut unstructured, 64) else {
        return;
    };

    fuzz_directional_channel_exchange(master_key, aad, msg_a, msg_b);
    fuzz_stack_buf_capacity_edges(master_key, static_iv, aad, msg_a);
}

/// هدف اختبار عشوائي لـ [`aead::InboundNonce::try_from_slice`] على نطاقَي
/// `AesGcmInboundNonce` (12 بايت) و`PasetoLocalInboundNonce` (32 بايت) بصفر تخصيصات.
pub fn fuzz_inbound_nonce_try_from_slice(data: &[u8]) {
    let aes_res = aead::AesGcmInboundNonce::try_from_slice(data);
    assert_eq!(aes_res.is_some(), data.len() == 12);
    if let Some(nonce) = aes_res {
        assert_eq!(nonce.as_slice(), data);
        assert_eq!(nonce.as_bytes().as_slice(), data);
        assert_eq!(nonce.len(), 12);
        assert!(!nonce.is_empty());
    }

    let paseto_res = token_primitives::PasetoLocalInboundNonce::try_from_slice(data);
    assert_eq!(paseto_res.is_some(), data.len() == 32);
    if let Some(nonce) = paseto_res {
        assert_eq!(nonce.as_slice(), data);
        assert_eq!(nonce.as_bytes().as_slice(), data);
        assert_eq!(nonce.len(), 32);
        assert!(!nonce.is_empty());
    }
}
