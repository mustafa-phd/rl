use super::*;

#[test]
fn build_hybrid_kdf_input_encodes_exact_domain_separated_layout() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("pqc.rs"))
        .expect("pqc.rs must parse cleanly");
    ast.assert_non_exhaustive(
        "src/pqc.rs",
        &[
            "HybridCombinerError",
            "HybridPolicyError",
            "MlDsaContextError",
        ],
    )
    .expect("حارس #[non_exhaustive] على أخطاء PQC");

    let label = b"X25519-MLKEM768-v1";
    let classical = [0x11u8; SHARED_SECRET_LEN];
    let pqc = [0x22u8; SHARED_SECRET_LEN];
    let ct = [0x33u8, 0x44, 0x55];

    let out = build_hybrid_kdf_input(label, &classical, &pqc, &ct)
        .expect("valid hybrid transcript should build");

    let mut expected = Vec::new();
    expected.extend_from_slice(&(label.len() as u16).to_be_bytes());
    expected.extend_from_slice(label);
    expected.extend_from_slice(&classical);
    expected.extend_from_slice(&pqc);
    expected.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    expected.extend_from_slice(&ct);

    assert_eq!(out, expected);
}

#[test]
fn build_hybrid_kdf_input_prevents_concatenation_ambiguity_and_validates_bounds() {
    let s1 = [0xAAu8; SHARED_SECRET_LEN];
    let s2 = [0xBBu8; SHARED_SECRET_LEN];

    // تغيير الحدود بين label و ciphertext يجب أن ينتج بايتات مختلفة دائمًا
    let t1 = build_hybrid_kdf_input(b"ab", &s1, &s2, b"c").unwrap();
    let t2 = build_hybrid_kdf_input(b"a", &s1, &s2, b"bc").unwrap();
    assert_ne!(t1, t2);

    // تبديل ترتيب السر الكلاسيكي والكمّي يغيّر المخرج
    let swapped = build_hybrid_kdf_input(b"ab", &s2, &s1, b"c").unwrap();
    assert_ne!(t1, swapped);

    // قبول الحدود العليا الدقيقة (u16::MAX للوسم و MAX_PQC_CT_LEN للنص المشفّر)
    let max_label = vec![b'L'; usize::from(u16::MAX)];
    let max_ct = vec![0xCCu8; MAX_PQC_CT_LEN];
    let max_out = build_hybrid_kdf_input(&max_label, &s1, &s2, &max_ct)
        .expect("exact u16::MAX label and MAX_PQC_CT_LEN ciphertext should succeed");
    let ct_len_offset = 2 + max_label.len() + 2 * SHARED_SECRET_LEN;
    assert_eq!(max_out.len(), ct_len_offset + 4 + max_ct.len());
    assert_eq!(&max_out[..2], &u16::MAX.to_be_bytes());
    assert_eq!(
        &max_out[ct_len_offset..ct_len_offset + 4],
        &(MAX_PQC_CT_LEN as u32).to_be_bytes()
    );
    assert_eq!(&max_out[ct_len_offset + 4..], max_ct.as_slice());

    // رفض الوسم الفارغ، والوسم الأطول من u16::MAX، والنص المشفّر الفارغ أو الذي يتجاوز السقف
    assert_eq!(
        build_hybrid_kdf_input(b"", &s1, &s2, b"ct"),
        Err(HybridCombinerError::EmptySuiteLabel)
    );
    let huge_label = vec![b'a'; usize::from(u16::MAX) + 1];
    assert_eq!(
        build_hybrid_kdf_input(&huge_label, &s1, &s2, b"ct"),
        Err(HybridCombinerError::LabelTooLong)
    );
    assert_eq!(
        build_hybrid_kdf_input(b"suite", &s1, &s2, b""),
        Err(HybridCombinerError::EmptyCiphertext)
    );
    let huge_ct = vec![0u8; MAX_PQC_CT_LEN + 1];
    assert_eq!(
        build_hybrid_kdf_input(b"suite", &s1, &s2, &huge_ct),
        Err(HybridCombinerError::CiphertextTooLarge)
    );

    // أولوية الأخطاء متعددة الأعطال: أخطاء suite_label تسبق أخطاء pqc_ciphertext
    assert_eq!(
        build_hybrid_kdf_input(b"", &s1, &s2, b""),
        Err(HybridCombinerError::EmptySuiteLabel)
    );
    assert_eq!(
        build_hybrid_kdf_input(b"", &s1, &s2, &huge_ct),
        Err(HybridCombinerError::EmptySuiteLabel)
    );
    assert_eq!(
        build_hybrid_kdf_input(&huge_label, &s1, &s2, b""),
        Err(HybridCombinerError::LabelTooLong)
    );
    assert_eq!(
        build_hybrid_kdf_input(&huge_label, &s1, &s2, &huge_ct),
        Err(HybridCombinerError::LabelTooLong)
    );

    // رفض الأسرار المشتركة الصفرية ([0u8; 32]) وفق RFC 7748 §6.1 وقبول أي بتّ غير صفري عند الأطراف
    let z = [0u8; SHARED_SECRET_LEN];
    for (c, p) in [(&z, &s2), (&s1, &z), (&z, &z)] {
        assert_eq!(
            build_hybrid_kdf_input(b"suite", c, p, b"ct"),
            Err(HybridCombinerError::ZeroSharedSecret)
        );
    }
    let (mut lo, mut hi) = ([0u8; SHARED_SECRET_LEN], [0u8; SHARED_SECRET_LEN]);
    (lo[0], hi[SHARED_SECRET_LEN - 1]) = (0x01, 0x80);
    assert!(build_hybrid_kdf_input(b"suite", &lo, &hi, b"ct").is_ok());
}

#[test]
fn fips_param_sizes_match_nist_203_204_205_tables() {
    assert_eq!(
        fips_param_sizes(PqcScheme::MlKem512),
        PqcParamSizes {
            public_key: 800,
            secret_key: 1632,
            ciphertext_or_sig: 768,
        }
    );
    assert_eq!(
        fips_param_sizes(PqcScheme::MlKem768),
        PqcParamSizes {
            public_key: 1184,
            secret_key: 2400,
            ciphertext_or_sig: 1088,
        }
    );
    assert_eq!(
        fips_param_sizes(PqcScheme::MlKem1024),
        PqcParamSizes {
            public_key: 1568,
            secret_key: 3168,
            ciphertext_or_sig: 1568,
        }
    );
    assert_eq!(
        fips_param_sizes(PqcScheme::MlDsa44),
        PqcParamSizes {
            public_key: 1312,
            secret_key: 2560,
            ciphertext_or_sig: 2420,
        }
    );
    assert_eq!(
        fips_param_sizes(PqcScheme::MlDsa65),
        PqcParamSizes {
            public_key: 1952,
            secret_key: 4032,
            ciphertext_or_sig: 3309,
        }
    );
    assert_eq!(
        fips_param_sizes(PqcScheme::MlDsa87),
        PqcParamSizes {
            public_key: 2592,
            secret_key: 4896,
            ciphertext_or_sig: 4627,
        }
    );
    assert_eq!(
        fips_param_sizes(PqcScheme::SlhDsa128s),
        PqcParamSizes {
            public_key: 32,
            secret_key: 64,
            ciphertext_or_sig: 7856,
        }
    );
    assert_eq!(
        fips_param_sizes(PqcScheme::SlhDsa128f),
        PqcParamSizes {
            public_key: 32,
            secret_key: 64,
            ciphertext_or_sig: 17088,
        }
    );
}

#[test]
fn hybrid_wire_budget_checks_mss_and_prevents_overflow() {
    // حصة العميل = 32 + 1184 = 1216 B؛ فحص mtu_bytes < 1216 يمنع underflow في (mtu_bytes - 1216)
    assert!(!hybrid_x25519_mlkem768_fits_mtu(0, 0));
    assert!(!hybrid_x25519_mlkem768_fits_mtu(10, 0));
    assert!(!hybrid_x25519_mlkem768_fits_mtu(0, 1215));
    // الحد الدقيق mtu_bytes == 1216: يتسع مع overhead_bytes == 0 ويفشل مع overhead_bytes == 1
    assert!(hybrid_x25519_mlkem768_fits_mtu(0, 1216));
    assert!(!hybrid_x25519_mlkem768_fits_mtu(1, 1216));
    // مع 200 B ترويسات = 1416 <= 1460 (MSS)
    assert!(hybrid_x25519_mlkem768_fits_mtu(200, 1460));
    // الحد الدقيق: 1216 + 244 = 1460 (يتسع بالضبط)، و 1216 + 245 = 1461 (يتجاوز ببايت واحد)
    assert!(hybrid_x25519_mlkem768_fits_mtu(244, 1460));
    assert!(!hybrid_x25519_mlkem768_fits_mtu(245, 1460));
    // مع 350 B ترويسات = 1566 > 1460 -> يتجزأ على حزمتين
    assert!(!hybrid_x25519_mlkem768_fits_mtu(350, 1460));
    // فيضان حسابي يجب أن يعيد false بأمان دون panic!
    assert!(!hybrid_x25519_mlkem768_fits_mtu(usize::MAX, 1500));
    // عند mtu_bytes == usize::MAX يكشف هذا الفحص الفرق بين checked_add (false) و saturating_add (true خطأً)
    assert!(!hybrid_x25519_mlkem768_fits_mtu(usize::MAX, usize::MAX));
    assert!(!hybrid_x25519_mlkem768_fits_mtu(
        usize::MAX - 1000,
        usize::MAX
    ));
}

#[test]
fn hybrid_policy_rejects_pqc_downgrade_and_incomplete_handshake() {
    let valid = HybridPolicy::new(SUITE_X25519_MLKEM768, true, true, true);
    assert_eq!(valid.evaluate(), Ok(()));

    // تخفيض إلى مجموعة كلاسيكية أو غياب mlkem_ok أثناء require_pqc == true
    let wrong_suite = HybridPolicy::new(0x001D, true, true, true);
    assert_eq!(
        wrong_suite.evaluate(),
        Err(HybridPolicyError::PqcDowngradeRejected)
    );
    let missing_mlkem = HybridPolicy::new(SUITE_X25519_MLKEM768, true, false, true);
    assert_eq!(
        missing_mlkem.evaluate(),
        Err(HybridPolicyError::PqcDowngradeRejected)
    );

    // غياب x25519_ok يُرفض دائمًا حتى عند require_pqc == false
    let missing_x25519 = HybridPolicy::new(SUITE_X25519_MLKEM768, false, true, false);
    assert_eq!(
        missing_x25519.evaluate(),
        Err(HybridPolicyError::IncompleteHybridHandshake)
    );

    // السماح بالكلاسيكي فقط عند require_pqc == false و x25519_ok == true
    let classical_allowed = HybridPolicy::new(0x001D, true, false, false);
    assert_eq!(classical_allowed.evaluate(), Ok(()));
}

#[test]
fn ml_dsa_context_prefix_encodes_fips204_pure_domain_and_caps_255() {
    let empty = encode_ml_dsa_context_prefix(b"").expect("empty context valid");
    assert_eq!(empty, vec![0x00, 0x00]);

    let ctx = b"firmware-sign-v1";
    let encoded = encode_ml_dsa_context_prefix(ctx).expect("short context valid");
    assert_eq!(encoded[0], 0x00);
    assert_eq!(encoded[1] as usize, ctx.len());
    assert_eq!(&encoded[2..], ctx);

    let max_ctx = [0x42u8; MAX_ML_DSA_CONTEXT_LEN];
    let max_encoded = encode_ml_dsa_context_prefix(&max_ctx).expect("255-byte context valid");
    assert_eq!(max_encoded.len(), 2 + MAX_ML_DSA_CONTEXT_LEN);
    assert_eq!(max_encoded[1], 255);

    let too_long = [0x42u8; MAX_ML_DSA_CONTEXT_LEN + 1];
    assert_eq!(
        encode_ml_dsa_context_prefix(&too_long),
        Err(MlDsaContextError::ContextTooLong(
            MAX_ML_DSA_CONTEXT_LEN + 1
        ))
    );
}
