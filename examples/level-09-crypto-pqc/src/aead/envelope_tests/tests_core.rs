use super::*;

#[test]
fn envelope_seal_and_open_roundtrip_succeeds() {
    let kms = MockKms::new();
    let kek = KekHandle::new(1, 7).unwrap();
    let record_id = b"tenant-9/invoice-42";
    let plaintext = b"envelope-protected billing secret";

    let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
    assert_eq!(env.slot_id, 1);
    assert_eq!(env.key_version, 7);
    assert_eq!(env.ciphertext.len(), plaintext.len() + 16);
    assert_ne!(env.ciphertext.as_slice(), plaintext);
    assert_eq!(kms.wrap_calls.get(), 1);
    assert_eq!(kms.unwrap_calls.get(), 0);

    let opened = open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap();
    assert_eq!(opened.as_slice(), plaintext);
    assert_eq!(format!("{opened:?}"), "SecretBuffer([REDACTED])");
    assert_eq!(kms.unwrap_calls.get(), 1);

    // ختم نفس السجل مرتين يولّد Nonce ونصًا مشفّرًا مختلفين
    let env2 = seal_record(&kms, &kek, record_id, plaintext).unwrap();
    assert_ne!(env.nonce, env2.nonce);
    assert_ne!(env.ciphertext, env2.ciphertext);
}

#[test]
fn envelope_open_rejects_key_version_mismatch_without_calling_kms() {
    let kms = MockKms::new();
    let kek_v1 = KekHandle::new(1, 1).unwrap();
    let kek_v2 = KekHandle::new(1, 2).unwrap();

    let env = seal_record(&kms, &kek_v1, b"rec-1", b"payload").unwrap();
    let err = open_record(&kms, &kek_v2, b"rec-1", &env, 64).unwrap_err();
    assert_eq!(
        err,
        EnvelopeError::KeyVersionMismatch {
            kek_version: 2,
            envelope_version: 1,
        }
    );
    assert_eq!(kms.unwrap_calls.get(), 0);
}

#[test]
fn envelope_open_rejects_ciphertext_over_max_plaintext_without_calling_kms() {
    let kms = MockKms::new();
    let kek = KekHandle::new(2, 3).unwrap();
    let plaintext = [0xABu8; 32];

    let env = seal_record(&kms, &kek, b"rec-size", &plaintext).unwrap();
    assert_eq!(env.ciphertext.len(), 48);

    let err = open_record(&kms, &kek, b"rec-size", &env, 31).unwrap_err();
    assert_eq!(
        err,
        EnvelopeError::CiphertextTooLarge {
            ciphertext_len: 48,
            max_ciphertext_len: 47,
        }
    );
    assert_eq!(kms.unwrap_calls.get(), 0);

    // max_plaintext = usize::MAX لا يسبب فيضانًا حسابيًا بفضل saturating_add(16)
    let opened = open_record(&kms, &kek, b"rec-size", &env, usize::MAX).unwrap();
    assert_eq!(opened.as_slice(), &plaintext);
    assert_eq!(kms.unwrap_calls.get(), 1);
}

#[test]
fn envelope_open_rejects_truncated_ciphertext_and_invalid_wrapped_dek_without_calling_kms() {
    let kms = MockKms::new();
    let kek = KekHandle::new(2, 4).unwrap();
    let check = |mutate: &dyn Fn(&mut SealedEnvelope), expected: EnvelopeError| {
        let mut env = seal_record(&kms, &kek, b"rec-bounds", b"hello").unwrap();
        mutate(&mut env);
        assert_eq!(
            open_record(&kms, &kek, b"rec-bounds", &env, 64).unwrap_err(),
            expected
        );
        assert_eq!(kms.unwrap_calls.get(), 0);
    };

    // 1) نص مشفّر مبتور أقصر من وسم GCM (0 و 15 بايت) -> 0 نداءات KMS
    for bad_len in [0usize, 15] {
        check(
            &|env| env.ciphertext.truncate(bad_len),
            EnvelopeError::CiphertextTooShort {
                ciphertext_len: bad_len,
                min_ciphertext_len: AES_GCM_TAG_LEN,
            },
        );
    }

    // 2) wrapped_dek فارغ -> 0 نداءات KMS
    check(
        &|env| env.wrapped_dek.clear(),
        EnvelopeError::EmptyWrappedDek,
    );

    // 3) wrapped_dek يتجاوز DEFAULT_MAX_WRAPPED_DEK_LEN -> 0 نداءات KMS
    check(
        &|env| env.wrapped_dek = vec![0xAAu8; DEFAULT_MAX_WRAPPED_DEK_LEN + 1],
        EnvelopeError::WrappedDekTooLarge {
            wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN + 1,
            max_wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN,
        },
    );
}

#[test]
fn envelope_open_rejects_tampered_aad_ciphertext_nonce_and_wrapped_dek() {
    let kms = MockKms::new();
    let kek = KekHandle::new(3, 5).unwrap();
    let record_id = b"acct-100";
    let plaintext = b"wire-transfer-order";

    // 1) تغيير record_id (AAD) يبطل المصادقة
    let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
    assert_eq!(
        open_record(&kms, &kek, b"acct-999", &env, 128).unwrap_err(),
        EnvelopeError::AuthenticationFailed
    );

    // 2-4) العبث بالنص المشفّر أو الـ Nonce أو الـ wrapped_dek يبطل المصادقة
    let mutators: [fn(&mut SealedEnvelope); 3] = [
        |e| e.ciphertext[0] ^= 0x01,
        |e| e.nonce[0] ^= 0x80,
        |e| e.wrapped_dek[0] ^= 0x01,
    ];
    for mutate in mutators {
        let mut tampered = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        mutate(&mut tampered);
        assert_eq!(
            open_record(&kms, &kek, record_id, &tampered, 128).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }
}

#[test]
fn envelope_open_rejects_cross_slot_swap_without_calling_kms() {
    let kms = MockKms::new();
    let kek_slot_1 = KekHandle::new(1, 7).unwrap();
    let kek_slot_2 = KekHandle::new(2, 7).unwrap();

    let env = seal_record(&kms, &kek_slot_1, b"rec-slot", b"tenant-secret").unwrap();
    let err = open_record(&kms, &kek_slot_2, b"rec-slot", &env, 64).unwrap_err();
    assert_eq!(
        err,
        EnvelopeError::SlotIdMismatch {
            kek_slot: 2,
            envelope_slot: 1,
        }
    );
    assert_eq!(kms.unwrap_calls.get(), 0);
}

#[test]
fn envelope_aad_authenticates_slot_id_key_version_and_wrapped_dek_even_with_permissive_kms() {
    /// مزوّد KMS متساهل يُعيد نفس DEK بغض النظر عن slot_id أو key_version أو البايتات الزائدة
    /// في wrapped_dek، لإثبات أن AAD (Wrap-Before-Encrypt) يرفض العبث مستقلًا عن KMS.
    struct PermissiveKms;

    impl KekProvider for PermissiveKms {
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
            if wrapped.len() < 32 {
                return Err(KmsError::InvalidWrappedDek);
            }
            Ok(SecretKey::from_writer(|dek| {
                dek.copy_from_slice(&wrapped[..32]);
            }))
        }
    }

    let kms = PermissiveKms;
    let kek_slot_1 = KekHandle::new(1, 5).unwrap();
    let kek_slot_2 = KekHandle::new(2, 5).unwrap();
    let kek_ver_6 = KekHandle::new(1, 6).unwrap();
    let record_id = b"tenant-a/doc-1";

    // 1-3) تزوير slot_id أو key_version أو إلحاق بايتات بـ wrapped_dek يفشل في مصادقة AAD
    type EnvelopeMutator = fn(&mut SealedEnvelope);
    let cases: [(&KekHandle, EnvelopeMutator); 3] = [
        (&kek_slot_2, |e| e.slot_id = 2),
        (&kek_ver_6, |e| e.key_version = 6),
        (&kek_slot_1, |e| e.wrapped_dek.push(0x99)),
    ];
    for (open_kek, mutate) in cases {
        let mut env = seal_record(&kms, &kek_slot_1, record_id, b"sensitive-doc").unwrap();
        mutate(&mut env);
        assert_eq!(
            open_record(&kms, open_kek, record_id, &env, 64).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }
}

#[test]
fn envelope_aad_stack_boundary_and_oversized_record_id_fallback_match_wire_format() {
    let kms = MockKms::new();
    let kek = KekHandle::new(4, 9).unwrap();
    let plaintext = b"oversized-aad-fallback-payload";

    // 75 ثابتة (domain 19 + slot 4 + ver 4 + key_commitment 32 + rec_len 8 + wrapped_len 8) + wrapped_dek 32 = 107
    // => record_id بطول 149 يملأ 256 بايت على المكدّس بالضبط، و150 و512 يعبران إلى مسار Vec<u8>.
    for record_len in [0usize, 32, 149, 150, 512] {
        let mut record_id: Vec<u8> = (0..record_len).map(|i| (i % 251) as u8).collect();
        let env = seal_record(&kms, &kek, &record_id, plaintext).unwrap();

        // التحقق من تطابق بايتات with_envelope_aad مع الصيغة السلكية القياسية v2 (CMT-4)
        let mut expected_aad = Vec::new();
        expected_aad.extend_from_slice(ENVELOPE_AAD_DOMAIN_V2);
        expected_aad.extend_from_slice(&env.slot_id.to_be_bytes());
        expected_aad.extend_from_slice(&env.key_version.to_be_bytes());
        expected_aad.extend_from_slice(&env.key_commitment);
        expected_aad.extend_from_slice(&(record_id.len() as u64).to_be_bytes());
        expected_aad.extend_from_slice(&record_id);
        expected_aad.extend_from_slice(&(env.wrapped_dek.len() as u64).to_be_bytes());
        expected_aad.extend_from_slice(&env.wrapped_dek);

        let actual_aad = with_envelope_aad(
            env.slot_id,
            env.key_version,
            &env.key_commitment,
            &record_id,
            &env.wrapped_dek,
            |aad| aad.to_vec(),
        )
        .unwrap();
        assert_eq!(actual_aad, expected_aad);

        let opened = open_record(&kms, &kek, &record_id, &env, plaintext.len()).unwrap();
        assert_eq!(opened.as_slice(), plaintext);

        // تعديل بايت واحد في record_id الطويل (بعد الحد 256) يجب أن يُفشل المصادقة
        if let Some(last) = record_id.last_mut() {
            *last ^= 0x01;
        } else {
            record_id.push(0x01);
        }
        assert_eq!(
            open_record(&kms, &kek, &record_id, &env, plaintext.len()).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }
}

#[test]
fn envelope_open_rejects_tampered_key_commitment() {
    let kms = MockKms::new();
    let kek = KekHandle::new(5, 2).unwrap();
    let record_id = b"tenant-cmt4/rec-1";
    let plaintext = b"cmt4-commitment-tamper-payload";

    let mut env = seal_record(&kms, &kek, record_id, plaintext).unwrap();

    for byte_idx in [0usize, 15, 31] {
        env.key_commitment[byte_idx] ^= 0x01;
        assert_eq!(
            open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
        env.key_commitment[byte_idx] ^= 0x01;
    }
}
