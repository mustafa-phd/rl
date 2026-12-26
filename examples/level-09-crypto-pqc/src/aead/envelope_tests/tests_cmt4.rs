use super::*;

#[test]
fn envelope_cmt4_rejects_multi_key_swap_under_permissive_kms() {
    /// مزوّد KMS متساهل يسمح بتبديل الـ DEK المُعاد عند `unwrap_dek` إلى مفتاح مختلف
    /// (يحاكي محاولة فك نفس المظروف تحت مفتاح ثانٍ كما في هجمات Invisible Salamanders).
    struct SwappingKms {
        override_dek: std::sync::Mutex<Option<[u8; 32]>>,
    }

    impl KekProvider for SwappingKms {
        fn wrap_dek_into(
            &self,
            _kek: &KekHandle,
            dek: &SecretKey,
            out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
        ) -> Result<(), KmsError> {
            out.clear();
            out.push_slice(dek.as_bytes())
                .map_err(|_| KmsError::BufferTooSmall {
                    capacity: out.capacity(),
                })
        }

        fn unwrap_dek(&self, _kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError> {
            if let Some(other) = *self.override_dek.lock().unwrap() {
                return Ok(SecretKey::new(other));
            }
            if wrapped.len() != 32 {
                return Err(KmsError::InvalidWrappedDek);
            }
            Ok(SecretKey::from_writer(|dek| dek.copy_from_slice(wrapped)))
        }
    }

    let kms = SwappingKms {
        override_dek: std::sync::Mutex::new(None),
    };
    let kek = KekHandle::new(6, 1).unwrap();
    let record_id = b"tenant-multi-key/doc-7";
    let plaintext = b"must-commit-to-single-dek";

    let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
    assert_eq!(
        open_record(&kms, &kek, record_id, &env, plaintext.len())
            .unwrap()
            .as_slice(),
        plaintext
    );

    // تبديل DEK بمفتاح مختلف يُرفض فورًا عند مقارنة key_commitment بزمن ثابت قبل فك التشفير
    let mut alternate_dek: [u8; 32] = env.wrapped_dek.as_slice().try_into().unwrap();
    alternate_dek[0] ^= 0xFF;
    *kms.override_dek.lock().unwrap() = Some(alternate_dek);
    assert_eq!(
        open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
        EnvelopeError::AuthenticationFailed
    );
}

#[test]
fn envelope_hkdf_cmt4_domain_separates_encryption_key_and_commits_all_aad_fields() {
    let dek = SecretKey::new([0x3Au8; 32]);
    let nonce_a = [0x11u8; 12];
    let nonce_b = [0x12u8; 12];
    let dek_other = SecretKey::new([0x3Bu8; 32]);
    let record_id = b"tenant-a/rec-1";
    let wrapped_dek = [0x7Cu8; 32];

    let (enc_a, commit_a) =
        derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();
    let (enc_a_repeat, commit_a_repeat) =
        derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();
    let (enc_b, commit_b) =
        derive_envelope_keys(&dek, &nonce_b, 1, 1, record_id, &wrapped_dek).unwrap();
    let (enc_other, commit_other) =
        derive_envelope_keys(&dek_other, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();

    // الاشتقاق حتمي لنفس (dek, nonce, slot_id, key_version, record_id, wrapped_dek)
    assert!(bool::from(enc_a.ct_eq(&enc_a_repeat)));
    assert_eq!(commit_a, commit_a_repeat);

    // فصل النطاق: enc_key يختلف عن raw dek وعن key_commitment
    assert!(!bool::from(enc_a.ct_eq(&dek)));
    assert_ne!(enc_a.as_bytes(), commit_a.as_bytes());
    assert_ne!(dek.as_bytes(), commit_a.as_bytes());

    // تغيير الـ nonce أو الـ dek يغيّر كلا المشتقين (enc_key و key_commitment)
    assert!(!bool::from(enc_a.ct_eq(&enc_b)));
    assert_ne!(commit_a, commit_b);
    assert!(!bool::from(enc_a.ct_eq(&enc_other)));
    assert_ne!(commit_a, commit_other);

    // CMT-4: تغيير بت واحد في أي من slot_id أو key_version أو record_id أو wrapped_dek
    // يغيّر key_commitment حتميًا (بينما يبقى enc_key مشتقًا من (dek, nonce) فقط).
    let (enc_diff_slot, commit_diff_slot) =
        derive_envelope_keys(&dek, &nonce_a, 2, 1, record_id, &wrapped_dek).unwrap();
    let (enc_diff_ver, commit_diff_ver) =
        derive_envelope_keys(&dek, &nonce_a, 1, 2, record_id, &wrapped_dek).unwrap();
    let (enc_diff_rec, commit_diff_rec) =
        derive_envelope_keys(&dek, &nonce_a, 1, 1, b"tenant-a/rec-2", &wrapped_dek).unwrap();
    let mut alt_wrapped = wrapped_dek;
    alt_wrapped[31] ^= 0x01;
    let (enc_diff_wrapped, commit_diff_wrapped) =
        derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &alt_wrapped).unwrap();

    assert!(bool::from(enc_a.ct_eq(&enc_diff_slot)));
    assert!(bool::from(enc_a.ct_eq(&enc_diff_ver)));
    assert!(bool::from(enc_a.ct_eq(&enc_diff_rec)));
    assert!(bool::from(enc_a.ct_eq(&enc_diff_wrapped)));
    assert_ne!(commit_a, commit_diff_slot);
    assert_ne!(commit_a, commit_diff_ver);
    assert_ne!(commit_a, commit_diff_rec);
    assert_ne!(commit_a, commit_diff_wrapped);
}

/// ضرب في الحقل المنتهي `GF(2^128)` وفق خوارزمية NIST SP 800-38D Algorithm 1
/// (`x^128 + x^7 + x^2 + x + 1`، القيمة العكسية `R = 0xE1 << 120`).
fn gf128_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= R;
        }
    }
    z
}

/// اختبار تراجع حتمي لهجوم تصادم `GHASH` فوق `GF(2^128)` (CMT-1 مقابل CMT-4):
/// 1. يشتق `enc_key` ويحسب مفتاح `GHASH` الفرعي الحقيقي `H = AES-256(enc_key, 0^128)`.
/// 2. يبني معرّفَي سجل متساويَي الطول `record_id_1` و`record_id_2` يختلفان في كتلتَي `GHASH`
///    متتاليتين بمقدار `Delta_1` و`Delta_2 = Delta_1 * H` فوق `GF(2^128)`.
/// 3. يُثبت أن `Aes256Gcm` الخام (وكذلك أي التزام CMT-1 يقتصر على `(dek, nonce)`) يقبل
///    كلا المعرّفين تحت نفس وسم المصادقة تمامًا.
/// 4. يُثبت أن `open_record` يرفض `record_id_2` فورًا عند فحص `key_commitment` ثابت الزمن
///    بفضل التزام `CMT-4` الحقيقي الذي يبثّ البيانات الوصفية داخل `Hmac<Sha256>`.
#[test]
fn envelope_cmt4_rejects_gf128_ghash_record_id_collision_that_raw_aes_gcm_accepts() {
    use aes_gcm::aes::{Aes256, cipher::BlockCipherEncrypt};

    let kms = MockKms::new();
    let kek = KekHandle::new(9, 4).unwrap();
    let plaintext = b"cmt4-blocks-linear-ghash-aad-collision";

    // يبدأ حقل `record_id` في `with_envelope_aad` عند الإزاحة 67 بايت:
    // domain(19) + slot(4) + ver(4) + key_commitment(32) + record_id_len(8) = 67.
    // 67 + 13 = 80 (= 5 * 16)، لذا تشغل البايتات [13..29] و[29..45] كتلتَي GHASH متتاليتين تمامًا!
    let record_id_1 = [0x41u8; 45];
    let env = seal_record(&kms, &kek, &record_id_1, plaintext).unwrap();

    // استرجاع DEK واشتقاق enc_key لحساب مفتاح GHASH الحقيقي H = AES-256(enc_key, 0^128).
    let dek = kms.unwrap_dek(&kek, &env.wrapped_dek).unwrap();
    let (enc_key, commit_1) = derive_envelope_keys(
        &dek,
        &env.nonce,
        env.slot_id,
        env.key_version,
        &record_id_1,
        &env.wrapped_dek,
    )
    .unwrap();
    assert_eq!(commit_1.as_bytes(), &env.key_commitment);

    let aes = Aes256::new(enc_key.as_bytes().into());
    let mut h_block = [0u8; 16].into();
    aes.encrypt_block(&mut h_block);
    let h = u128::from_be_bytes(h_block.into());

    // بناء تصادم GHASH: (Delta_1 * H) XOR Delta_2 = 0 في GF(2^128) => نفس وسم GCM بالضبط!
    let delta_1: u128 = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210;
    let delta_2: u128 = gf128_mul(delta_1, h);
    let d1_bytes = delta_1.to_be_bytes();
    let d2_bytes = delta_2.to_be_bytes();

    let mut record_id_2 = record_id_1;
    for i in 0..16 {
        record_id_2[13 + i] ^= d1_bytes[i];
        record_id_2[29 + i] ^= d2_bytes[i];
    }
    assert_ne!(record_id_1, record_id_2);

    // 1) إثبات أن Aes256Gcm الخام يقبل record_id_2 المزوّر تحت نفس النص المشفّر والوسم تمامًا!
    let raw_cipher = Aes256Gcm::new(enc_key.as_bytes().into());
    let raw_pt_1 = with_envelope_aad(
        env.slot_id,
        env.key_version,
        &env.key_commitment,
        &record_id_1,
        &env.wrapped_dek,
        |aad| {
            raw_cipher
                .decrypt(
                    &Nonce::from(env.nonce),
                    Payload {
                        msg: &env.ciphertext,
                        aad,
                    },
                )
                .expect("raw Aes256Gcm must accept original record_id_1")
        },
    )
    .unwrap();
    let raw_pt_2 = with_envelope_aad(
        env.slot_id,
        env.key_version,
        &env.key_commitment,
        &record_id_2,
        &env.wrapped_dek,
        |aad| {
            raw_cipher
                .decrypt(
                    &Nonce::from(env.nonce),
                    Payload {
                        msg: &env.ciphertext,
                        aad,
                    },
                )
                .expect("raw Aes256Gcm MUST collide and accept forged GF(2^128) record_id_2")
        },
    )
    .unwrap();
    assert_eq!(raw_pt_1.as_slice(), plaintext);
    assert_eq!(raw_pt_2.as_slice(), plaintext);

    // 2) إثبات أن التزام CMT-4 الحقيقي يختلف لـ record_id_2 وأن open_record يرفضه فورًا
    //    عند مقارنة key_commitment ثابتة الزمن قبل الوصول إلى Aes256Gcm::decrypt.
    let (_enc_key_2, commit_2) = derive_envelope_keys(
        &dek,
        &env.nonce,
        env.slot_id,
        env.key_version,
        &record_id_2,
        &env.wrapped_dek,
    )
    .unwrap();
    assert_ne!(commit_1, commit_2);
    assert_eq!(
        open_record(&kms, &kek, &record_id_2, &env, plaintext.len()).unwrap_err(),
        EnvelopeError::AuthenticationFailed
    );
}

#[test]
fn envelope_aad_len_fails_closed_on_usize_overflow() {
    const FIXED_LEN: usize = ENVELOPE_AAD_DOMAIN_V2.len() + 4 + 4 + 32 + 8 + 8;
    assert_eq!(envelope_aad_len(0, 0), Ok(FIXED_LEN));
    assert_eq!(envelope_aad_len(usize::MAX - FIXED_LEN, 0), Ok(usize::MAX));
    assert_eq!(
        envelope_aad_len(usize::MAX - FIXED_LEN + 1, 0),
        Err(EnvelopeError::AadLengthOverflow)
    );
    assert_eq!(
        envelope_aad_len(usize::MAX - FIXED_LEN, 1),
        Err(EnvelopeError::AadLengthOverflow)
    );
    assert_eq!(
        envelope_aad_len(usize::MAX, 0),
        Err(EnvelopeError::AadLengthOverflow)
    );
    assert_eq!(
        envelope_aad_len(0, usize::MAX),
        Err(EnvelopeError::AadLengthOverflow)
    );
}

#[test]
fn envelope_propagates_structured_kms_errors_for_matching() {
    struct FailingKms;

    impl KekProvider for FailingKms {
        fn wrap_dek_into(
            &self,
            kek: &KekHandle,
            _dek: &SecretKey,
            _out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
        ) -> Result<(), KmsError> {
            Err(KmsError::KeyUnavailable {
                slot_id: kek.slot_id,
                key_version: kek.key_version,
            })
        }

        fn unwrap_dek(&self, _kek: &KekHandle, _wrapped: &[u8]) -> Result<SecretKey, KmsError> {
            Err(KmsError::BackendUnavailable)
        }
    }

    let kek = KekHandle::new(8, 2).unwrap();
    let seal_err = seal_record(&FailingKms, &kek, b"rec-kms", b"secret").unwrap_err();
    assert_eq!(
        seal_err,
        EnvelopeError::KmsFailed(KmsError::KeyUnavailable {
            slot_id: 8,
            key_version: 2,
        })
    );

    let mock = MockKms::new();
    let mut env = seal_record(&mock, &kek, b"rec-kms", b"secret").unwrap();
    let open_err = open_record(&FailingKms, &kek, b"rec-kms", &env, 64).unwrap_err();
    assert_eq!(
        open_err,
        EnvelopeError::KmsFailed(KmsError::BackendUnavailable)
    );

    // Truncated wrapped_dek triggers structured KmsError::InvalidWrappedDek from MockKms
    env.wrapped_dek.truncate(16);
    let invalid_err = open_record(&mock, &kek, b"rec-kms", &env, 64).unwrap_err();
    assert_eq!(
        invalid_err,
        EnvelopeError::KmsFailed(KmsError::InvalidWrappedDek)
    );
}

#[test]
fn envelope_record_id_boundary_and_oversize_rejected_without_calling_kms() {
    let kms = MockKms::new();
    let kek = KekHandle::new(9, 1).unwrap();
    let plaintext = b"bounded-record-id-payload";

    // الحد الأعلى المسموح تمامًا (DEFAULT_MAX_RECORD_ID_LEN) ينجح ذهابًا وإيابًا
    let max_record_id = vec![0x41u8; DEFAULT_MAX_RECORD_ID_LEN];
    let env = seal_record(&kms, &kek, &max_record_id, plaintext).unwrap();
    assert_eq!(kms.wrap_calls.get(), 1);
    let opened = open_record(&kms, &kek, &max_record_id, &env, plaintext.len()).unwrap();
    assert_eq!(opened.as_slice(), plaintext);
    assert_eq!(kms.unwrap_calls.get(), 1);

    // تجاوز DEFAULT_MAX_RECORD_ID_LEN ببايت واحد يُرفض قبل أي نداء KMS في seal_record و open_record
    let oversize_record_id = vec![0x42u8; DEFAULT_MAX_RECORD_ID_LEN + 1];
    assert_eq!(
        seal_record(&kms, &kek, &oversize_record_id, plaintext).unwrap_err(),
        EnvelopeError::RecordIdTooLarge {
            record_id_len: DEFAULT_MAX_RECORD_ID_LEN + 1,
            max_record_id_len: DEFAULT_MAX_RECORD_ID_LEN,
        }
    );
    assert_eq!(kms.wrap_calls.get(), 1);

    assert_eq!(
        open_record(&kms, &kek, &oversize_record_id, &env, plaintext.len()).unwrap_err(),
        EnvelopeError::RecordIdTooLarge {
            record_id_len: DEFAULT_MAX_RECORD_ID_LEN + 1,
            max_record_id_len: DEFAULT_MAX_RECORD_ID_LEN,
        }
    );
    assert_eq!(kms.unwrap_calls.get(), 1);
}

#[test]
fn kek_provider_trait_object_is_send_and_sync() {
    rl_test_utils::assert_send_sync::<std::sync::Arc<dyn KekProvider>>();
}
