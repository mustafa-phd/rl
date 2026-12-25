//! أهداف الاختبار العشوائي للتشفير المصادَق (`AES-256-GCM`) ومولّد الـ `Nonce` والتشفير المغلَّف.

use crate::take_bounded_bytes;
use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::aead;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

fn assert_reseals_identically(
    key: aead::SecretKey,
    nonce_bytes: [u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    plaintext: &[u8],
) {
    let sealer = aead::AeadSealer::new(key, aead::SecretKeyBytes::new(nonce_bytes));
    let mut buf = plaintext.to_vec();
    let (seq, _step) = sealer
        .seal_in_place(aad, &mut buf)
        .expect("decrypted AES-256-GCM plaintext must re-seal");
    assert_eq!(seq, 0);
    assert_eq!(buf.as_slice(), ciphertext);
}

/// دالة هدف Fuzzing لفك التشفير المصادَق `AES-256-GCM` ([`aead::open_aes_256_gcm`] و[`aead::AeadSealer`])
/// على مدخلات خام ومهيكَلة عبر `Unstructured` مع التحقق من ثبات جولة التشفير عند أي فك ناجح.
pub fn fuzz_aead_open(data: &[u8]) {
    let fixed_key = aead::SecretKey::new([0x42u8; 32]);
    let fixed_nonce_bytes = [0x01u8; 12];
    let fixed_inbound = aead::AesGcmInboundNonce::from_bytes(fixed_nonce_bytes);

    if let Ok(pt) = aead::open_aes_256_gcm(&fixed_key, &fixed_inbound, b"", data, data.len()) {
        assert_reseals_identically(
            aead::SecretKey::new([0x42u8; 32]),
            fixed_nonce_bytes,
            b"",
            data,
            pt.as_slice(),
        );
    }
    let _ = aead::open_aes_256_gcm(&fixed_key, &fixed_inbound, data, data, data.len());

    let mut u = Unstructured::new(data);
    if let (Ok(key_bytes), Ok(nonce_bytes)) = (u.arbitrary::<[u8; 32]>(), u.arbitrary::<[u8; 12]>())
        && let Ok(aad_len) = u.int_in_range(0..=u.len())
        && let Ok(aad) = u.bytes(aad_len)
        && let Ok(ciphertext) = u.bytes(u.len())
    {
        let key = aead::SecretKey::new(key_bytes);
        let inbound = aead::AesGcmInboundNonce::from_bytes(nonce_bytes);
        if let Ok(pt) = aead::open_aes_256_gcm(&key, &inbound, aad, ciphertext, ciphertext.len()) {
            assert_reseals_identically(key, nonce_bytes, aad, ciphertext, pt.as_slice());
        }
    }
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

    let mut seen_nonces = HashSet::with_capacity(steps);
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
                seen_nonces.insert(nonce_bytes),
                "NonceSequence must never emit duplicate nonces"
            );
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

/// طول `DEK` المغلَّف بصيغة `nonce (12B) || ciphertext (32B) || tag (16B)` في [`FuzzKms`].
const FUZZ_KMS_WRAPPED_LEN: usize = 12 + 32 + aead::AES_GCM_TAG_LEN;

/// مزوّد `KekProvider` حتمي داخل الذاكرة لأهداف الاختبار العشوائي لتشفير المظاريف.
///
/// يستخدم تغليف `AES-256-GCM` موضعيًا على المكدس عبر [`aead::SecretStackBuf`] و[`aead::seal_aes_256_gcm_in_place`]
/// و[`aead::open_aes_256_gcm_in_place`] بصفر تخصيص على الكومة (`AllocDelta::ZERO`)، مع `Nonce` فريد لكل تغليف
/// (`AtomicU64` ممزوج بـ `iv_seed` مشتق حتميًا من `master_secret` للحفاظ على قابلية إعادة إنتاج أعطال `libFuzzer`)
/// وربط `(slot_id, key_version)` داخل الـ `AAD`.
pub struct FuzzKms {
    master_secret: [u8; 32],
    iv_seed: [u8; 12],
    wrap_counter: AtomicU64,
    fail_wrap: bool,
    fail_unwrap: bool,
}

impl FuzzKms {
    pub fn new(master_secret: [u8; 32], fail_wrap: bool, fail_unwrap: bool) -> Self {
        let mut h = Sha256::new();
        h.update(b"fuzz-kms-iv-v2");
        h.update(master_secret);
        let digest = h.finalize();
        let mut iv_seed = [0u8; 12];
        iv_seed.copy_from_slice(&digest[..12]);
        Self {
            master_secret,
            iv_seed,
            wrap_counter: AtomicU64::new(0),
            fail_wrap,
            fail_unwrap,
        }
    }

    fn wrap_aad(kek: &aead::KekHandle) -> [u8; 24] {
        let mut aad = [0u8; 24];
        aad[..16].copy_from_slice(b"fuzz-kms-wrap-v2");
        aad[16..20].copy_from_slice(&kek.slot_id.to_be_bytes());
        aad[20..24].copy_from_slice(&kek.key_version.to_be_bytes());
        aad
    }
}

impl aead::KekProvider for FuzzKms {
    fn wrap_dek_into(
        &self,
        kek: &aead::KekHandle,
        dek: &aead::SecretKey,
        out: &mut aead::FixedBuf<{ aead::DEFAULT_MAX_WRAPPED_DEK_LEN }>,
    ) -> Result<(), aead::KmsError> {
        if self.fail_wrap {
            return Err(aead::KmsError::BackendUnavailable);
        }
        let seq = self
            .wrap_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| c.checked_add(1))
            .map_err(|_| aead::KmsError::BackendUnavailable)?;
        let nonce_bytes = aead::derive_nonce(&self.iv_seed, seq);
        let aad = Self::wrap_aad(kek);

        let key = aead::SecretKey::new(self.master_secret);
        let outbound = aead::AesGcmOutboundNonce::from_bytes(nonce_bytes);
        let mut ct_and_tag = aead::SecretStackBuf::<{ 32 + aead::AES_GCM_TAG_LEN }>::new();
        ct_and_tag
            .try_extend_from_slice(dek.as_bytes())
            .map_err(|_| aead::KmsError::BackendUnavailable)?;
        aead::seal_aes_256_gcm_in_place(&key, outbound, &aad, &mut ct_and_tag)
            .map_err(|_| aead::KmsError::BackendUnavailable)?;

        out.clear();
        for slice in [nonce_bytes.as_slice(), ct_and_tag.as_bytes()] {
            out.push_slice(slice)
                .map_err(|_| aead::KmsError::BufferTooSmall {
                    capacity: aead::DEFAULT_MAX_WRAPPED_DEK_LEN,
                })?;
        }
        Ok(())
    }

    fn unwrap_dek(
        &self,
        kek: &aead::KekHandle,
        wrapped: &[u8],
    ) -> Result<aead::SecretKey, aead::KmsError> {
        if self.fail_unwrap {
            return Err(aead::KmsError::BackendUnavailable);
        }
        if wrapped.len() != FUZZ_KMS_WRAPPED_LEN {
            return Err(aead::KmsError::InvalidWrappedDek);
        }
        let nonce_bytes: [u8; 12] = wrapped[..12]
            .try_into()
            .map_err(|_| aead::KmsError::InvalidWrappedDek)?;
        let ct_and_tag = &wrapped[12..];
        let aad = Self::wrap_aad(kek);
        let key = aead::SecretKey::new(self.master_secret);
        let inbound = aead::AesGcmInboundNonce::from_bytes(nonce_bytes);
        let mut pt_buf = aead::SecretStackBuf::<{ 32 + aead::AES_GCM_TAG_LEN }>::new();
        pt_buf
            .try_extend_from_slice(ct_and_tag)
            .map_err(|_| aead::KmsError::InvalidWrappedDek)?;
        aead::open_aes_256_gcm_in_place(&key, &inbound, &aad, &mut pt_buf)
            .map_err(|_| aead::KmsError::InvalidWrappedDek)?;
        if pt_buf.len() != 32 {
            return Err(aead::KmsError::InvalidWrappedDek);
        }
        Ok(aead::SecretKey::from_writer(|dek| {
            dek.copy_from_slice(pt_buf.as_bytes());
        }))
    }
}

fn apply_envelope_mutation_and_assert(
    kms: &FuzzKms,
    master_secret: [u8; 32],
    kek: &aead::KekHandle,
    record_id: &[u8],
    plaintext: &[u8],
    env: aead::SealedEnvelope,
    mutation: EnvelopeMutation,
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
            let mut alt_id = record_id.to_vec();
            alt_id.push(0xFF);
            assert_auth_failed(&env, &alt_id);
        }
        EnvelopeMutation::WrongSlotId => {
            let wrong_kek = aead::KekHandle::new(env.slot_id.wrapping_add(1), env.key_version);
            assert_eq!(
                aead::open_record(kms, &wrong_kek, record_id, &env, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::SlotIdMismatch {
                    kek_slot: env.slot_id.wrapping_add(1),
                    envelope_slot: env.slot_id,
                }
            );
        }
        EnvelopeMutation::WrongKeyVersion => {
            let wrong_kek = aead::KekHandle::new(env.slot_id, env.key_version.wrapping_add(1));
            assert_eq!(
                aead::open_record(kms, &wrong_kek, record_id, &env, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::KeyVersionMismatch {
                    kek_version: env.key_version.wrapping_add(1),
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
            let failing_kms = FuzzKms::new(master_secret, false, true);
            assert!(matches!(
                aead::open_record(&failing_kms, kek, record_id, &env, plaintext.len()),
                Err(aead::EnvelopeError::KmsFailed(_))
            ));
        }
    }
}

fn fuzz_raw_untrusted_envelope(kms: &FuzzKms, data: &[u8]) {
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

    let raw_wrapped_dek = match wrapped_mode % 4 {
        0 => Vec::new(),
        1 => vec![0xAAu8; aead::DEFAULT_MAX_WRAPPED_DEK_LEN + 1],
        _ => take_bounded_bytes(&mut u_raw, 128).unwrap_or(&[]).to_vec(),
    };
    let raw_ct = take_bounded_bytes(&mut u_raw, 256).unwrap_or(&[]).to_vec();
    let raw_rec_id = take_bounded_bytes(&mut u_raw, 64).unwrap_or(&[]);
    let raw_env = aead::SealedEnvelope {
        slot_id: raw_slot,
        key_version: raw_ver,
        nonce: raw_nonce,
        key_commitment: raw_commit,
        wrapped_dek: raw_wrapped_dek,
        ciphertext: raw_ct,
    };
    let raw_kek = aead::KekHandle::new(kek_slot, kek_ver);
    let max_pt = usize::from(raw_max_pt);
    let res = aead::open_record(kms, &raw_kek, raw_rec_id, &raw_env, max_pt);
    let expected_err = if kek_slot != raw_slot {
        Some(aead::EnvelopeError::SlotIdMismatch {
            kek_slot,
            envelope_slot: raw_slot,
        })
    } else if kek_ver != raw_ver {
        Some(aead::EnvelopeError::KeyVersionMismatch {
            kek_version: kek_ver,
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

    let kek = aead::KekHandle::new(slot_id, key_version);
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
    assert_eq!(env.slot_id, slot_id);
    assert_eq!(env.key_version, key_version);
    assert_eq!(env.ciphertext.len(), plaintext.len() + 16);

    // الفتح السليم يعيد النص الواضح مطابقًا تمامًا
    let opened = aead::open_record(&kms, &kek, record_id, &env, plaintext.len())
        .expect("unmutated sealed envelope must open");
    assert_eq!(opened.as_slice(), plaintext);

    apply_envelope_mutation_and_assert(
        &kms,
        master_secret,
        &kek,
        record_id,
        plaintext,
        env,
        mutation,
    );
    fuzz_raw_untrusted_envelope(&kms, data);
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

fn run_limited_epoch(
    mut sealer: aead::AeadSealer<aead::Active>,
    opener: &mut aead::AeadOpener,
    aad: &[u8],
    plaintext: &[u8],
    limit: NonZeroU64,
    check_replay: bool,
) -> ((u64, Vec<u8>), aead::AeadSealer<aead::RekeyNeeded>) {
    let mut first_frame: Option<(u64, Vec<u8>)> = None;
    let mut locked_sealer = None;
    for expected_seq in 0..limit.get() {
        let (ct, s, step) = sealer
            .seal(aad, plaintext)
            .expect("AeadSealer::seal below NonZeroU64 limit must succeed");
        assert_eq!(s, expected_seq);
        let pt = opener
            .open(s, aad, &ct)
            .expect("sealed frame below NonZeroU64 limit must open");
        assert_eq!(pt.as_slice(), plaintext);
        assert_eq!(opener.highest_seq(), Some(expected_seq));
        if check_replay {
            assert_eq!(
                opener.open(s, aad, &ct).unwrap_err(),
                aead::AeadError::ReplayDetected
            );
        }
        if first_frame.is_none() {
            first_frame = Some((s, ct));
        }
        if expected_seq + 1 == limit.get() {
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
        first_frame.expect("NonZeroU64 limit always seals at least one frame"),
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
) -> aead::AeadOpener {
    let mut opener = opener.rekey(aead::SecretKey::new(key), aead::SecretKeyBytes::new(iv));
    assert_eq!(opener.highest_seq(), None);
    for &(old_seq, old_ct) in old_frames {
        assert_eq!(
            opener.open(old_seq, aad, old_ct).unwrap_err(),
            aead::AeadError::AuthenticationFailed
        );
    }
    assert_eq!(opener.highest_seq(), None);
    opener
}

fn fuzz_aead_rekey_epochs(key_bytes: [u8; 32], static_iv: [u8; 12], aad: &[u8], plaintext: &[u8]) {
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
    let ((pre_rekey_seq, pre_rekey_ct), locked_epoch1) = run_limited_epoch(
        limited_sealer,
        &mut limited_opener,
        aad,
        plaintext,
        nonzero_limit,
        false,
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
        &[(pre_rekey_seq, &pre_rekey_ct)],
    );

    let ((epoch2_seq, epoch2_ct), locked_epoch2) = run_limited_epoch(
        rekeyed_sealer,
        &mut limited_opener,
        aad,
        plaintext,
        nonzero_limit,
        true,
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
        &[(pre_rekey_seq, &pre_rekey_ct), (epoch2_seq, &epoch2_ct)],
    );
    let _ = run_limited_epoch(
        rekeyed_limit_sealer,
        &mut limited_opener,
        aad,
        plaintext,
        epoch3_limit,
        false,
    );
}

fn fuzz_aead_open_bounded(key_bytes: [u8; 32], static_iv: [u8; 12], aad: &[u8], plaintext: &[u8]) {
    // تمرين AeadOpener::open_bounded (حدود CiphertextTooShort و CiphertextTooLarge وسقف usize::MAX المشبع)
    let (bounded_sealer, mut bounded_opener) = new_sealer_opener(key_bytes, static_iv);
    let (sample_ct, sample_seq, _step) = bounded_sealer
        .seal(aad, plaintext)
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
                .open_bounded(sample_seq, aad, &sample_ct, smaller)
                .unwrap_err(),
            aead::AeadError::CiphertextTooLarge {
                ciphertext_len: sample_ct.len(),
                max_ciphertext_len: smaller.saturating_add(aead::AES_GCM_TAG_LEN),
            }
        );
    }
    let opened_max = bounded_opener
        .open_bounded(sample_seq, aad, &sample_ct, usize::MAX)
        .expect("open_bounded with usize::MAX must saturate without overflow");
    assert_eq!(opened_max.as_slice(), plaintext);
}

fn fuzz_aead_replay_window(key_bytes: [u8; 32], static_iv: [u8; 12], aad: &[u8]) {
    // تمرين الاستلام غير المرتب وإزاحات ReplayWindow (>= 64 إطارًا بلا فيضان إزاحة u64)
    let (mut win_sealer, mut win_opener) = new_sealer_opener(key_bytes, static_iv);
    let mut sealed_frames: Vec<(u64, Vec<u8>)> = Vec::with_capacity(70);
    for idx in 0u64..70u64 {
        let (ct, s, step) = win_sealer
            .seal(aad, &idx.to_le_bytes())
            .expect("sealing 70 frames must succeed");
        win_sealer = step
            .into_active()
            .expect("sealing 70 frames under default limit must remain Active");
        assert_eq!(s, idx);
        sealed_frames.push((s, ct));
    }
    let assert_open_ok = |opener: &mut aead::AeadOpener, i: usize| {
        let (seq, ct) = &sealed_frames[i];
        let pt = opener.open(*seq, aad, ct).expect("frame must open");
        assert_eq!(pt.as_slice(), &(i as u64).to_le_bytes());
    };
    let assert_replay = |opener: &mut aead::AeadOpener, i: usize| {
        let (seq, ct) = &sealed_frames[i];
        assert_eq!(
            opener.open(*seq, aad, ct).unwrap_err(),
            aead::AeadError::ReplayDetected
        );
    };
    // استلام الإطار 0 ثم القفز إلى 5 ثم الاستلام المتأخر لـ 2 داخل النافذة ورفض إعادته
    assert_open_ok(&mut win_opener, 0);
    assert_open_ok(&mut win_opener, 5);
    assert_eq!(win_opener.highest_seq(), Some(5));
    assert_open_ok(&mut win_opener, 2);
    assert_replay(&mut win_opener, 2);
    // قفزة >= 64 إطارًا (من 5 إلى 69: shift = 64) تصفّر البتّات القديمة وتُخرج الإطار 5 من النافذة
    assert_open_ok(&mut win_opener, 69);
    assert_eq!(win_opener.highest_seq(), Some(69));
    assert_replay(&mut win_opener, 5);
    // الإطار 6 (delta = 63 < 64) لا يزال ضمن حافة النافذة فيُقبل مرة واحدة ثم يُرفض عند الإعادة
    assert_open_ok(&mut win_opener, 6);
    assert_replay(&mut win_opener, 6);
}

fn fuzz_aead_rekey_and_replay_window(
    key_bytes: [u8; 32],
    static_iv: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) {
    fuzz_aead_rekey_epochs(key_bytes, static_iv, aad, plaintext);
    fuzz_aead_open_bounded(key_bytes, static_iv, aad, plaintext);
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

    let (sealer, mut opener) = new_sealer_opener(key_bytes, static_iv);
    let mut ciphertext = Vec::with_capacity(plaintext.len() + aead::AES_GCM_TAG_LEN);
    ciphertext.extend_from_slice(plaintext);
    let (seq, step) = sealer
        .seal_in_place(aad, &mut ciphertext)
        .expect("AeadSealer::seal_in_place must succeed on fresh sealer");
    assert_eq!(seq, 0);
    assert!(!step.is_rekey_needed());
    assert_eq!(ciphertext.len(), plaintext.len() + 16);

    let mut opened_buf = Vec::with_capacity(ciphertext.len());
    opened_buf.extend_from_slice(&ciphertext);
    opener
        .open_in_place(seq, aad, &mut opened_buf)
        .expect("unmutated AeadSealer ciphertext must open in place");
    assert_eq!(opened_buf.as_slice(), plaintext);
    // إعادة تشغيل نفس رقم التسلسل مرفوضة بـ ReplayDetected
    assert_eq!(
        opener.open(seq, aad, &ciphertext).unwrap_err(),
        aead::AeadError::ReplayDetected
    );

    // قناة فتح جديدة لاختبار رفض الطفرات بـ AuthenticationFailed قبل وصول ReplayDetected
    let mut fresh_opener = aead::AeadOpener::new(
        aead::SecretKey::new(key_bytes),
        aead::SecretKeyBytes::new(static_iv),
    );
    let inbound = aead::derive_inbound_nonce(&static_iv, seq);

    let mut assert_ct_flip_rejected = |mut mutated_ct: Vec<u8>, pos: usize, mask: u8| {
        mutated_ct[pos] ^= mask | 1;
        assert_eq!(
            fresh_opener.open(seq, aad, &mutated_ct).unwrap_err(),
            aead::AeadError::AuthenticationFailed
        );
        assert_eq!(fresh_opener.highest_seq(), None);
    };

    match mutation {
        AeadMutation::FlipCiphertextByte(idx, mask) => {
            let pos = if plaintext.is_empty() {
                0
            } else {
                usize::from(idx) % plaintext.len()
            };
            assert_ct_flip_rejected(ciphertext, pos, mask);
        }
        AeadMutation::FlipTagByte(idx, mask) => {
            assert_ct_flip_rejected(ciphertext, plaintext.len() + (usize::from(idx) % 16), mask);
        }
        AeadMutation::FlipNonceByte(idx, mask) => {
            let mut mutated_nonce = *inbound.as_bytes();
            mutated_nonce[usize::from(idx) % 12] ^= mask | 1;
            let bad_inbound = aead::AesGcmInboundNonce::from_bytes(mutated_nonce);
            let key = aead::SecretKey::new(key_bytes);
            assert_eq!(
                aead::open_aes_256_gcm(&key, &bad_inbound, aad, &ciphertext, plaintext.len())
                    .unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
        AeadMutation::FlipAadByte(_, _) | AeadMutation::AppendAadByte(_) => {
            let mut mutated_aad = aad.to_vec();
            match mutation {
                AeadMutation::FlipAadByte(i, m) if !mutated_aad.is_empty() => {
                    let pos = usize::from(i) % mutated_aad.len();
                    mutated_aad[pos] ^= m | 1;
                }
                AeadMutation::FlipAadByte(_, m) => mutated_aad.push(m | 1),
                AeadMutation::AppendAadByte(b) => mutated_aad.push(b),
                _ => unreachable!(),
            }
            assert_eq!(
                fresh_opener
                    .open(seq, &mutated_aad, &ciphertext)
                    .unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
        AeadMutation::WrongKeyByte(idx, mask) => {
            let mut wrong_key_bytes = key_bytes;
            wrong_key_bytes[usize::from(idx) % 32] ^= mask | 1;
            let wrong_key = aead::SecretKey::new(wrong_key_bytes);
            assert_eq!(
                aead::open_aes_256_gcm(&wrong_key, &inbound, aad, &ciphertext, plaintext.len())
                    .unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
    }
    fuzz_aead_rekey_and_replay_window(key_bytes, static_iv, aad, plaintext);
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
        let mut reflected = stack_buf.as_bytes().to_vec();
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

    // التحقق من الاتجاه العكسي (Responder -> Initiator) وإعادة استخدام Vec<u8>
    let mut reusable_vec = Vec::with_capacity(64 + aead::AES_GCM_TAG_LEN);
    reusable_vec.extend_from_slice(msg_b);
    let (resp_seq, _resp_step) = resp_sealer
        .seal_in_place(aad, &mut reusable_vec)
        .expect("Responder seal_in_place must succeed");
    assert_eq!(resp_seq, 0);
    init_opener
        .open_in_place(resp_seq, aad, &mut reusable_vec)
        .expect("Initiator opener must open Responder frame in place");
    assert_eq!(reusable_vec.as_slice(), msg_b);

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

#[cfg(test)]
mod tests {
    use super::*;
    use level_09_crypto_pqc::aead::KekProvider;

    #[test]
    fn fuzz_kms_wraps_same_dek_distinctly_and_rejects_any_tampering() {
        let kms = FuzzKms::new([0x5Au8; 32], false, false);
        let kek = aead::KekHandle::new(7, 3);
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
        for wrong_kek in [aead::KekHandle::new(8, 3), aead::KekHandle::new(7, 4)] {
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
}
