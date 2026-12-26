//! # درس 9.3: التشفير ما بعد الكمّي (`PQC`) ومُجمِّع المفاتيح الهجين (`Hybrid Combiner`)
//!
//! الهدف: بناء مدخل حتمي مفصول النطاق (`Domain-Separated`) لمُجمِّع مفاتيح هجين
//! (`X25519 + ML-KEM`) دون غموض في اللصق (`Concatenation Ambiguity`)، مع فحوصات
//! أحجام معاملات معايير **NIST FIPS 203 / 204 / 205** وميزانية حزم الشبكة (`MTU`).
//!
//! ## شرح سريع لبنية Rust في هذا التمرين
//! - **`&[u8; SHARED_SECRET_LEN]`:** مرجع إلى مصفوفة ثابتة الطول (`32` بايت بالضبط)
//!   يفرض المترجم طولها وقت الترجمة، فلا يمكن تمرير مفتاح مقصوص (مثل 16 بايت) بالخطأ.
//! - **`checked_add`:** جمع آمن يعيد `Option<usize>` (`None` عند الفيضان) بدل الالتفاف
//!   الصامت في وضع `release` أو الانهيار في وضع `debug`.

/// معرّف مجموعة التشفير الهجينة القياسية `X25519MLKEM768` في TLS 1.3.
pub const SUITE_X25519_MLKEM768: u16 = 0x11EC;

/// طول المفتاح العام لـ `X25519` بالبايتات.
pub const X25519_KEY_LEN: usize = 32;

/// طول مفتاح التغليف العام (`ek`) لـ `ML-KEM-768` (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;

/// طول النص المشفّر (`ct`) لـ `ML-KEM-768` (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;

/// طول السر المشترك لكل من `X25519` و `ML-KEM` (`32` بايت = `256` بت).
pub const SHARED_SECRET_LEN: usize = 32;

/// سقف أمني لطول النص المشفّر المقبول في مُجمِّع الدخل (يغطي `ML-KEM-1024` البالغ 1568 بايت).
pub const MAX_PQC_CT_LEN: usize = 4096;

/// الخوارزميات المعيارية في NIST FIPS 203 / 204 / 205.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcScheme {
    MlKem512,
    MlKem768,
    MlKem1024,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsa128s,
    SlhDsa128f,
}

/// الأحجام المعيارية بالبايتات لمفاتيح ونصوص/توقيعات خوارزمية PQC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqcParamSizes {
    pub public_key: usize,
    pub secret_key: usize,
    pub ciphertext_or_sig: usize,
}

/// أخطاء بناء دخل اشتقاق المفتاح الهجين (`Hybrid KDF Transcript`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridCombinerError {
    /// وسم المجموعة (`suite_label`) فارغ ولا يحقق فصل النطاق.
    EmptySuiteLabel,
    /// وسم المجموعة يتجاوز الحد الأقصى لترميز `u16` (`65535` بايت).
    LabelTooLong,
    /// النص المشفّر (`pqc_ciphertext`) فارغ ولا يحقق ربط النص المشفّر (`Ciphertext Binding`).
    EmptyCiphertext,
    /// النص المشفّر يتجاوز السقف الأمني [`MAX_PQC_CT_LEN`].
    CiphertextTooLarge,
    /// أحد السرّين المشتركين (`classical_ss` أو `pqc_ss`) مكوَّن بالكامل من أصفار (`[0u8; 32]`)،
    /// مثل ناتج نقطة رتبة صغيرة في `X25519` وفق RFC 7748 §6.1.
    ZeroSharedSecret,
}

/// ابنِ دخل `KDF` حتميًا ومفصول النطاق لمُجمِّع مفاتيح هجين دون غموض لصق.
///
/// ## التخطيط الثنائي الإلزامي (جميع الأطوال بترتيب `Big-Endian`):
/// ```text
/// [label_len: u16 BE][suite_label][classical_ss: 32B][pqc_ss: 32B][ct_len: u32 BE][pqc_ciphertext]
/// ```
///
/// ## قواعد التحقق وأولوية الأخطاء:
/// 1. إذا كان `suite_label` فارغًا أعد `Err(HybridCombinerError::EmptySuiteLabel)`.
/// 2. إذا تجاوز طول `suite_label` الحد الأقصى لترميز `u16` أعد `Err(HybridCombinerError::LabelTooLong)`.
/// 3. إذا كان `pqc_ciphertext` فارغًا أعد `Err(HybridCombinerError::EmptyCiphertext)`.
/// 4. إذا تجاوز طول `pqc_ciphertext` السقف [`MAX_PQC_CT_LEN`] أعد `Err(HybridCombinerError::CiphertextTooLarge)`.
/// 5. افحص كلا السرّين المشتركين (`classical_ss` و `pqc_ss`) بفحص بتّي غير قصير الدائرة (تراكم `|=` عبر
///    جميع البايتات الـ 32 دون خروج مبكر، اتساقًا مع درس 9.3 و RFC 7748 §6.1): إذا كان أحدهما أو كلاهما
///    صفريًا بالكامل (`[0u8; 32]`) أعد `Err(HybridCombinerError::ZeroSharedSecret)`.
/// 6. ابنِ التخطيط الثنائي بالترتيب المحدد أعلاه (في الإنتاج يُمرَّر الناتج إلى `HKDF-SHA256` أو `KMAC256` مع تصفير الأسرار).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn build_hybrid_kdf_input(
    suite_label: &[u8],
    classical_ss: &[u8; SHARED_SECRET_LEN],
    pqc_ss: &[u8; SHARED_SECRET_LEN],
    pqc_ciphertext: &[u8],
) -> Result<Vec<u8>, HybridCombinerError> {
    todo!("نفّذ مُجمِّع دخل KDF الهجين مفصول النطاق وفق المواصفة")
}

/// أعد الأحجام المعيارية بالبايتات وفق **NIST FIPS 203 (`ML-KEM`) و 204 (`ML-DSA`) و 205 (`SLH-DSA`)**.
///
/// راجع جدول المعاملات الكامل في درس 9.3.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn fips_param_sizes(scheme: PqcScheme) -> PqcParamSizes {
    todo!("أعد الأحجام المعيارية لـ NIST FIPS 203/204/205 لكل خوارزمية")
}

/// تحقّق مما إذا كانت رسالة `ClientHello` حاملةً حصة `X25519MLKEM768`
/// (`X25519_KEY_LEN + MLKEM768_EK_LEN`) مع ترويسات إضافية (`overhead_bytes`)
/// تتسع داخل ميزانية حزمة واحدة (`mtu_bytes`) دون فيضان حسابي أو تشبّع خاطئ.
///
/// عند حدوث فيضان حسابي في مجموع الحجم الكلي يجب إعادة `false` دون `panic!`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn hybrid_x25519_mlkem768_fits_mtu(overhead_bytes: usize, mtu_bytes: usize) -> bool {
    todo!("تحقّق من اتساع حصة X25519MLKEM768 مع overhead_bytes داخل mtu_bytes دون فيضان")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_hybrid_kdf_input_encodes_exact_domain_separated_layout() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("pqc.rs"))
            .expect("pqc.rs must parse cleanly");
        ast.assert_non_exhaustive("src/pqc.rs", &["HybridCombinerError"])
            .expect("حارس #[non_exhaustive] على HybridCombinerError");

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
}
