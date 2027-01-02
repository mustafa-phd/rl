//! أهداف الاختبار العشوائي للتشفير المغلَّف (`Envelope Encryption`) وطفرات المغلَّف.

use super::scratch::{AEAD_FUZZ_SCRATCH, AeadFuzzScratch, FuzzKms};
use crate::{assert_ok, take_bounded_bytes};
use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::aead::{self, KekHandle};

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
            aead::open_record(kms, kek, rec_id, mutated, plaintext.len()).err(),
            Some(aead::EnvelopeError::AuthenticationFailed)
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
            if let Some(slot) = mutated.ciphertext.get_mut(pos) {
                *slot ^= 0x01;
            }
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipTag(idx) => {
            let mut mutated = env;
            if let Some(slot) = mutated
                .ciphertext
                .get_mut(plaintext.len() + (usize::from(idx) % 16))
            {
                *slot ^= 0x80;
            }
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipNonce(idx) => {
            let mut mutated = env;
            if let Some(slot) = mutated.nonce.get_mut(usize::from(idx) % 12) {
                *slot ^= 0x01;
            }
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipKeyCommitment(idx) => {
            let mut mutated = env;
            if let Some(slot) = mutated.key_commitment.get_mut(usize::from(idx) % 32) {
                *slot ^= 0x01;
            }
            assert_auth_failed(&mutated, record_id);
        }
        EnvelopeMutation::FlipWrappedDek(idx) => {
            let mut mutated = env;
            let pos = usize::from(idx) % mutated.wrapped_dek.len();
            if let Some(slot) = mutated.wrapped_dek.get_mut(pos) {
                *slot ^= 0x01;
            }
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
            let kek = assert_ok(
                KekHandle::new(env.slot_id.wrapping_add(1).max(1), env.key_version),
                "non-zero slot and version",
            );
            assert_eq!(
                aead::open_record(kms, &kek, record_id, &env, plaintext.len()).err(),
                Some(aead::EnvelopeError::SlotIdMismatch {
                    kek_slot: kek.slot_id(),
                    envelope_slot: env.slot_id,
                })
            );
        }
        EnvelopeMutation::WrongKeyVersion => {
            let kek = assert_ok(
                KekHandle::new(env.slot_id, env.key_version.wrapping_add(1).max(1)),
                "non-zero slot and version",
            );
            assert_eq!(
                aead::open_record(kms, &kek, record_id, &env, plaintext.len()).err(),
                Some(aead::EnvelopeError::KeyVersionMismatch {
                    kek_version: kek.key_version(),
                    envelope_version: env.key_version,
                })
            );
        }
        EnvelopeMutation::TruncateMaxPlaintext => {
            if let Some(smaller) = plaintext.len().checked_sub(1) {
                assert_eq!(
                    aead::open_record(kms, kek, record_id, &env, smaller).err(),
                    Some(aead::EnvelopeError::CiphertextTooLarge {
                        ciphertext_len: env.ciphertext.len(),
                        max_ciphertext_len: smaller.saturating_add(16),
                    })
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

fn fuzz_raw_untrusted_envelope(
    kms: &FuzzKms,
    data: &[u8],
    scratch: &mut AeadFuzzScratch,
) -> Option<Result<(), aead::EnvelopeError>> {
    // تمرير مظروف SealedEnvelope خام غير موثوق مبني مباشرةً من Unstructured للتحقق من
    // رفض الأطوال والبيانات الوصفية التالفة مغلقًا على الفشل دون أي panic!
    let mut u_raw = Unstructured::new(data);
    let match_mode = u_raw.arbitrary::<u8>().ok()?;
    let [kek_slot_raw, kek_ver_raw] = u_raw.arbitrary::<[u32; 2]>().ok()?;
    let raw_nonce = u_raw.arbitrary::<[u8; 12]>().ok()?;
    let raw_commit = u_raw.arbitrary::<[u8; 32]>().ok()?;
    let wrapped_mode = u_raw.arbitrary::<u8>().ok()?;
    let raw_max_pt = u_raw.arbitrary::<u16>().ok()?;

    let kek_slot = kek_slot_raw.max(1);
    let kek_ver = kek_ver_raw.max(1);
    let raw_kek = assert_ok(
        aead::KekHandle::new(kek_slot, kek_ver),
        "non-zero slot and version",
    );
    let (raw_slot, raw_ver) = match match_mode % 4 {
        0 => (kek_slot.wrapping_add(1).max(1), kek_ver),
        1 => (kek_slot, kek_ver.wrapping_add(1).max(1)),
        _ => (kek_slot, kek_ver),
    };

    let mut raw_wrapped_dek = std::mem::take(&mut scratch.raw_wrapped_dek);
    raw_wrapped_dek.clear();
    match wrapped_mode % 4 {
        0 => {}
        1 => raw_wrapped_dek.resize(aead::DEFAULT_MAX_WRAPPED_DEK_LEN + 1, 0xAAu8),
        2 => {
            use aead::KekProvider;
            let dek = aead::SecretKey::new(raw_commit);
            let mut wrapped_buf = aead::FixedBuf::<{ aead::DEFAULT_MAX_WRAPPED_DEK_LEN }>::new();
            if kms.wrap_dek_into(&raw_kek, &dek, &mut wrapped_buf).is_ok() {
                raw_wrapped_dek.extend_from_slice(wrapped_buf.as_bytes());
            }
        }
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
        assert_eq!(res.as_ref().err(), Some(&expected));
    }
    scratch.raw_wrapped_dek = raw_env.wrapped_dek;
    scratch.raw_ct = raw_env.ciphertext;
    Some(res.map(|_| ()))
}

/// هدف اختبار عشوائي مباشر لمسار المظروف الخام غير الموثوق (`SealedEnvelope`) يعيد النتيجة
/// للتحقق الحتمي من بلوغ كل فروع التحقق (مطابقة/اختلاف KEK، طول DEK المغلَّف، طول النص المشفَّر،
/// فك تغليف KMS، والتحقق من التزام المفتاح CMT-4).
pub fn fuzz_raw_untrusted_envelope_with_outcome(
    data: &[u8],
) -> Option<Result<(), aead::EnvelopeError>> {
    let kms = FuzzKms::new([0x5Au8; 32], false, false);
    AEAD_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_raw_untrusted_envelope(&kms, data, &mut scratch)
    })
}

/// هدف اختبار عشوائي واعي بالبنية للتشفير المغلَّف ([`aead::seal_record`] و[`aead::open_record`])
/// يتحقق من دورة الختم والفتح (Wrap-Before-Encrypt) ومن رفض كل طفرات العبث بالمظروف أو `KMS`.
pub fn fuzz_envelope_encryption(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(master_secret) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(slot_id) = unstructured.arbitrary::<u32>() else {
        return;
    };
    let Ok(key_version) = unstructured.arbitrary::<u32>() else {
        return;
    };
    let Ok(mutation) = unstructured.arbitrary::<EnvelopeMutation>() else {
        return;
    };
    let Ok(record_id) = take_bounded_bytes(&mut unstructured, 128) else {
        return;
    };
    let Ok(plaintext) = take_bounded_bytes(&mut unstructured, 512) else {
        return;
    };

    let kek = assert_ok(
        aead::KekHandle::new(slot_id.max(1), key_version.max(1)),
        "non-zero slot and version",
    );
    if mutation == EnvelopeMutation::KmsWrapFailure {
        let failing_kms = FuzzKms::new(master_secret, true, false);
        assert!(matches!(
            aead::seal_record(&failing_kms, &kek, record_id, plaintext),
            Err(aead::EnvelopeError::KmsFailed(_))
        ));
        return;
    }

    let kms = FuzzKms::new(master_secret, false, false);
    let env = assert_ok(
        aead::seal_record(&kms, &kek, record_id, plaintext),
        "valid seal_record must succeed",
    );
    assert_eq!(env.slot_id, kek.slot_id());
    assert_eq!(env.key_version, kek.key_version());
    assert_eq!(env.ciphertext.len(), plaintext.len() + 16);

    // الفتح السليم يعيد النص الواضح مطابقًا تمامًا
    let opened = assert_ok(
        aead::open_record(&kms, &kek, record_id, &env, plaintext.len()),
        "unmutated sealed envelope must open",
    );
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
