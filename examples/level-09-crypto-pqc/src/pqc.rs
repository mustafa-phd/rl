//! الدرس 9.3: التشفير ما بعد الكمّي (PQC) وفق معايير NIST الرسمية:
//! - `ML-KEM-768` (FIPS 203) لتغليف المفاتيح.
//! - `HKDF-SHA256` لدمج السرّ الكلاسيكي وما بعد الكمّي مع فصل النطاق (`Domain Separation`).
//! - `ML-DSA-65` (FIPS 204) للتوقيع الرقمي ما بعد الكمّي مع ربط السياق.

use crate::aead::{SecretKey, constant_time_eq};
use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
pub use ml_dsa::{EncodedSignature, MlDsa65, Signature};
use ml_dsa::{ExpandedSigningKey, Generate, SigningKey, VerifyingKey, common::getrandom::SysRng};
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// الطول القياسي الثابت للنص المغلّف في `ML-KEM-768` (FIPS 203 — 1088 بايت).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

/// معرّف مجموعة التشفير الهجين (`Crypto-Agility`) يُربط داخل `HKDF` لمنع هجمات التخفيض والخلط.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum SuiteId {
    /// `X25519 + ML-KEM-768` (المعرّف القياسي `0x11EC` في TLS 1.3).
    X25519MlKem768 = 0x11EC,
    /// `SecP256r1 + ML-KEM-768` (المعرّف القياسي `0x11EB` في TLS 1.3).
    SecP256r1MlKem768 = 0x11EB,
}

/// أخطاء عمليات PQC واشتقاق المفاتيح الهجينة.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PqcError {
    #[error("HKDF domain separation label must not be empty")]
    EmptyDomainLabel,
    #[error("X25519 shared secret or public key must not be all-zero (RFC 7748 section 6.1)")]
    AllZeroX25519Input,
    #[error("ML-KEM-768 ciphertext must be exactly {expected} bytes (got {actual})")]
    InvalidCiphertextLength { expected: usize, actual: usize },
    #[error(
        "SecP256r1 public key must be a valid on-curve 33-byte (0x02/0x03) or 65-byte (0x04) SEC1 encoding"
    )]
    InvalidSecP256r1PublicKey,
    #[error("ML-DSA context must be at most 255 bytes")]
    InvalidContextLength,
    #[error("ML-KEM shared secret mismatch")]
    SharedSecretMismatch,
    #[error("HKDF-SHA256 expansion failed")]
    HkdfExpandFailed,
    #[error("ML-DSA-65 signing failed")]
    SigningFailed,
}

/// يُجري دورة تغليف وفك تغليف كاملة بـ `ML-KEM-768` (FIPS 203) ويتحقق بمقارنة ثابتة الزمن
/// من تطابق السرّ المشترك بين المُرسِل والمستقبِل، ويعيد `(shared_secret, ciphertext_bytes)`.
pub fn ml_kem_768_roundtrip() -> Result<(SecretKey, Vec<u8>), PqcError> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let sender_ss = Zeroizing::new(sender_ss);
    let receiver_ss = Zeroizing::new(dk.decapsulate(&ct));

    if !constant_time_eq(sender_ss.as_slice(), receiver_ss.as_slice()) {
        return Err(PqcError::SharedSecretMismatch);
    }

    let shared = SecretKey::from_writer(|out| out.copy_from_slice(sender_ss.as_slice()));
    Ok((shared, ct.as_slice().to_vec()))
}

/// ينفّذ خطوتي RFC 5869 HKDF-SHA256 (الاستخلاص والتوسعة لكتلة واحدة بطول 32 بايت) مباشرة فوق
/// `Hmac<Sha256>` مع تصفير `PRK` والكتابة المباشرة في `okm` دون نسخ وسطية غير مصفَّرة على المكدس.
fn hkdf_sha256_single_block(
    salt: &[u8],
    ikm: &[u8],
    info_chunks: &[&[u8]],
    okm: &mut [u8; 32],
) -> Result<(), PqcError> {
    let mut prk = Zeroizing::new([0u8; 32]);
    let mut extract =
        Hmac::<Sha256>::new_from_slice(salt).map_err(|_| PqcError::HkdfExpandFailed)?;
    extract.update(ikm);
    FixedOutput::finalize_into(extract, (&mut *prk).into());

    let mut expand =
        Hmac::<Sha256>::new_from_slice(prk.as_slice()).map_err(|_| PqcError::HkdfExpandFailed)?;
    for chunk in info_chunks {
        expand.update(chunk);
    }
    expand.update(&[0x01u8]);
    FixedOutput::finalize_into(expand, okm.into());
    Ok(())
}

/// معامِلات حقل ومنحنى `NIST P-256` (`secp256r1` — FIPS 186-4) بتمثيل 4 أطراف `u64` (Little-Endian).
mod p256_field {
    /// العدد الأولي لحقل `NIST P-256`: `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
    const P: [u64; 4] = [
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0001,
    ];

    /// معامل المنحنى `b` في المعادلة `y^2 ≡ x^3 - 3x + b (mod p)`.
    const B: [u64; 4] = [
        0x3BCE_3C3E_27D2_604B,
        0x651D_06B0_CC53_B0F6,
        0xB3EB_BD55_7698_86BC,
        0x5AC6_35D8_AA3A_93E7,
    ];

    /// الأس `(p + 1) / 4` لحساب الجذر التربيعي في `F_p` لأن `p ≡ 3 (mod 4)`.
    const SQRT_EXP: [u64; 4] = [
        0x0000_0000_0000_0000,
        0x0000_0000_4000_0000,
        0x4000_0000_0000_0000,
        0x3FFF_FFFF_C000_0000,
    ];

    const ONE: [u64; 4] = [1, 0, 0, 0];

    fn from_be_bytes(bytes: &[u8; 32]) -> Option<[u64; 4]> {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let offset = (3 - i) * 8;
            let chunk: [u8; 8] = bytes[offset..offset + 8].try_into().ok()?;
            *limb = u64::from_be_bytes(chunk);
        }
        if lt(&limbs, &P) { Some(limbs) } else { None }
    }

    fn lt(a: &[u64; 4], b: &[u64; 4]) -> bool {
        for i in (0..4).rev() {
            if a[i] != b[i] {
                return a[i] < b[i];
            }
        }
        false
    }

    fn add_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut sum = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let tmp = u128::from(a[i]) + u128::from(b[i]) + carry;
            sum[i] = tmp as u64;
            carry = tmp >> 64;
        }
        if carry != 0 || !lt(&sum, &P) {
            sub_raw(&sum, &P)
        } else {
            sum
        }
    }

    fn sub_raw(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut diff = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let ai = u128::from(a[i]);
            let bi = u128::from(b[i]) + borrow;
            if ai >= bi {
                diff[i] = (ai - bi) as u64;
                borrow = 0;
            } else {
                diff[i] = ((1u128 << 64) + ai - bi) as u64;
                borrow = 1;
            }
        }
        diff
    }

    fn sub_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        if lt(a, b) {
            let mut sum = [0u64; 4];
            let mut carry = 0u128;
            for i in 0..4 {
                let tmp = u128::from(a[i]) + u128::from(P[i]) + carry;
                sum[i] = tmp as u64;
                carry = tmp >> 64;
            }
            // carry can be 1 if a + P >= 2^256; subtracting b (< P) brings it back < 2^256
            let _ = carry;
            sub_raw(&sum, b)
        } else {
            sub_raw(a, b)
        }
    }

    fn mul_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut acc = [0u64; 4];
        for limb_idx in (0..4).rev() {
            let limb = b[limb_idx];
            for bit in (0..64).rev() {
                acc = add_mod(&acc, &acc);
                if ((limb >> bit) & 1) == 1 {
                    acc = add_mod(&acc, a);
                }
            }
        }
        acc
    }

    fn pow_mod(base: &[u64; 4], exp: &[u64; 4]) -> [u64; 4] {
        let mut result = ONE;
        let mut cur = *base;
        for &limb in exp {
            for bit in 0..64 {
                if ((limb >> bit) & 1) == 1 {
                    result = mul_mod(&result, &cur);
                }
                cur = mul_mod(&cur, &cur);
            }
        }
        result
    }

    fn curve_rhs(x: &[u64; 4]) -> [u64; 4] {
        let x2 = mul_mod(x, x);
        let x3 = mul_mod(&x2, x);
        let two_x = add_mod(x, x);
        let three_x = add_mod(&two_x, x);
        let x3_minus_3x = sub_mod(&x3, &three_x);
        add_mod(&x3_minus_3x, &B)
    }

    pub(super) fn is_valid_uncompressed(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> bool {
        let (Some(x), Some(y)) = (from_be_bytes(x_bytes), from_be_bytes(y_bytes)) else {
            return false;
        };
        let lhs = mul_mod(&y, &y);
        let rhs = curve_rhs(&x);
        lhs == rhs
    }

    pub(super) fn is_valid_compressed(x_bytes: &[u8; 32]) -> bool {
        let Some(x) = from_be_bytes(x_bytes) else {
            return false;
        };
        let rhs = curve_rhs(&x);
        let y = pow_mod(&rhs, &SQRT_EXP);
        mul_mod(&y, &y) == rhs
    }
}

/// مفتاح عام لـ `SecP256r1` (`P-256`) مُتحقَّق من تأطيره وفق ترميز `SEC1` القياسي ومن عضوية
/// النقطة رياضيًا على منحنى `NIST P-256` (`y^2 ≡ x^3 - 3x + b (mod p)` مع `x < p, y < p`):
/// - `33` بايت مضغوطة (`Compressed`) تبدأ بالبادئة `0x02` أو `0x03` مع وجود جذر تربيعي في `F_p`.
/// - `65` بايت غير مضغوطة (`Uncompressed`) تبدأ بالبادئة `0x04` مع تحقيق معادلة المنحنى.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecP256r1PublicKey<'a>(&'a [u8]);

impl<'a> SecP256r1PublicKey<'a> {
    /// يُنشئ [`SecP256r1PublicKey`] بعد التحقق من تأطير `SEC1` (`33` بايت ببادئة `0x02`/`0x03`
    /// أو `65` بايت ببادئة `0x04`) وعضوية النقطة على منحنى `NIST P-256` (`y^2 ≡ x^3 - 3x + b mod p`).
    ///
    /// يُعيد [`PqcError::InvalidSecP256r1PublicKey`] لأي طول أو بادئة خاطئة أو نقطة خارج المنحنى
    /// (مثل `[0x04; 65]` أو إحداثيات `>= p`).
    pub fn try_from_sec1_bytes(bytes: &'a [u8]) -> Result<Self, PqcError> {
        match bytes {
            [0x02 | 0x03, rest @ ..] if rest.len() == 32 => {
                let x: &[u8; 32] = rest
                    .try_into()
                    .map_err(|_| PqcError::InvalidSecP256r1PublicKey)?;
                if p256_field::is_valid_compressed(x) {
                    Ok(Self(bytes))
                } else {
                    Err(PqcError::InvalidSecP256r1PublicKey)
                }
            }
            [0x04, rest @ ..] if rest.len() == 64 => {
                let x: &[u8; 32] = rest[..32]
                    .try_into()
                    .map_err(|_| PqcError::InvalidSecP256r1PublicKey)?;
                let y: &[u8; 32] = rest[32..]
                    .try_into()
                    .map_err(|_| PqcError::InvalidSecP256r1PublicKey)?;
                if p256_field::is_valid_uncompressed(x, y) {
                    Ok(Self(bytes))
                } else {
                    Err(PqcError::InvalidSecP256r1PublicKey)
                }
            }
            _ => Err(PqcError::InvalidSecP256r1PublicKey),
        }
    }

    /// يُعيد الشريحة الخام لترميز `SEC1` المُتحقَّق من تأطيره وعضويته على المنحنى.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// نص مغلّف لـ `ML-KEM-768` (FIPS 203) مضمون الطول (`1088` بايت بالضبط) وقت الترجمة.
///
/// يمنع تمرير شرائح خام `&[u8]` ذات أطوال غير صالحة إلى [`HybridKeyBinding`]،
/// ويوفر بناءً صفري النسخ من مصفوفة ثابتة الحجم ([`Self::from_array`]) أو تحققًا
/// صريحًا عند حدود الشبكة ([`Self::try_from_bytes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlKem768Ciphertext<'a>(&'a [u8; ML_KEM_768_CIPHERTEXT_LEN]);

impl<'a> MlKem768Ciphertext<'a> {
    /// يُنشئ [`MlKem768Ciphertext`] صفري النسخ من مرجع مصفوفة بطول `1088` بايت بالضبط.
    #[must_use]
    pub const fn from_array(bytes: &'a [u8; ML_KEM_768_CIPHERTEXT_LEN]) -> Self {
        Self(bytes)
    }

    /// يُنشئ [`MlKem768Ciphertext`] بعد التحقق من أن طول الشريحة يساوي [`ML_KEM_768_CIPHERTEXT_LEN`] (`1088` بايت) بالضبط.
    ///
    /// يُعيد [`PqcError::InvalidCiphertextLength`] لأي طول آخر (بما في ذلك `0` أو `1087` أو `1089`).
    pub fn try_from_bytes(bytes: &'a [u8]) -> Result<Self, PqcError> {
        let array: &'a [u8; ML_KEM_768_CIPHERTEXT_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidCiphertextLength {
                    expected: ML_KEM_768_CIPHERTEXT_LEN,
                    actual: bytes.len(),
                })?;
        Ok(Self(array))
    }

    /// يُعيد مرجع المصفوفة الخام بطول `1088` بايت للنص المغلّف.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8; ML_KEM_768_CIPHERTEXT_LEN] {
        self.0
    }
}

/// ربط مفاتيح المصافحة الهجينة بترتيب أدوار ثابت (`ct_X || pk_X`) وموسوم بمعرّف المجموعة
/// (`Suite-Tagged`) على مستوى النوع لمنع خلط مفاتيح مجموعة مع معرّف مجموعة أخرى وقت الترجمة،
/// ولمنع تعارض اشتقاق المفاتيح بين الطرفين وهجمات الانعكاس واستبدال المفتاح العام،
/// مع فرض طول النص المغلّف لـ `ML-KEM-768` (`1088` بايت) عبر [`MlKem768Ciphertext`].
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::HybridKeyBinding;
///
/// let init_pk = [0xA1u8; 32];
/// let resp_pk = [0xB2u8; 32];
/// let raw_ct: &[u8] = b"not-1088-bytes";
/// // ❌ خطأ ترجمة E0308: `kem_ciphertext` يشترط `MlKem768Ciphertext` (1088 بايت) لا `&[u8]` خام
/// let _binding = HybridKeyBinding::X25519MlKem768 {
///     initiator_public: &init_pk,
///     responder_public: &resp_pk,
///     kem_ciphertext: raw_ct,
///     transcript_context: b"ctx",
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridKeyBinding<'a> {
    /// ربط مصافحة `X25519 + ML-KEM-768` (`SuiteId::X25519MlKem768` = `0x11EC`).
    X25519MlKem768 {
        /// المفتاح العام لـ `X25519` الخاص بالمبادر (`ct_X` — 32 بايت، الطرف الذي يُغلِّف سرّ `ML-KEM`).
        initiator_public: &'a [u8; 32],
        /// المفتاح العام لـ `X25519` الخاص بالمستجيب (`pk_X` — 32 بايت، صاحب مفتاح تغليف `ML-KEM`).
        responder_public: &'a [u8; 32],
        /// النص المغلّف لـ `ML-KEM-768` (`1088` بايت بالضبط وفق FIPS 203).
        kem_ciphertext: MlKem768Ciphertext<'a>,
        /// سياق نص المصافحة أو وسم الغرض (`transcript_context`) لربط الجلسة ومنع الخلط.
        transcript_context: &'a [u8],
    },
    /// ربط مصافحة `SecP256r1 + ML-KEM-768` (`SuiteId::SecP256r1MlKem768` = `0x11EB`).
    SecP256r1MlKem768 {
        /// المفتاح العام لـ `SecP256r1` الخاص بالمبادر (`ct_X` — ترميز `SEC1` بطول 33 أو 65 بايت).
        initiator_public: SecP256r1PublicKey<'a>,
        /// المفتاح العام لـ `SecP256r1` الخاص بالمستجيب (`pk_X` — ترميز `SEC1` بطول 33 أو 65 بايت).
        responder_public: SecP256r1PublicKey<'a>,
        /// النص المغلّف لـ `ML-KEM-768` (`1088` بايت بالضبط وفق FIPS 203).
        kem_ciphertext: MlKem768Ciphertext<'a>,
        /// سياق نص المصافحة أو وسم الغرض (`transcript_context`) لربط الجلسة ومنع الخلط.
        transcript_context: &'a [u8],
    },
}

impl<'a> HybridKeyBinding<'a> {
    /// يُعيد معرّف المجموعة ([`SuiteId`]) المقترن بهذا المتغيّر تلقائيًا.
    #[must_use]
    pub const fn suite_id(&self) -> SuiteId {
        match self {
            Self::X25519MlKem768 { .. } => SuiteId::X25519MlKem768,
            Self::SecP256r1MlKem768 { .. } => SuiteId::SecP256r1MlKem768,
        }
    }

    fn parts(&self) -> (&'a [u8], &'a [u8], &'a [u8], &'a [u8]) {
        match self {
            Self::X25519MlKem768 {
                initiator_public,
                responder_public,
                kem_ciphertext,
                transcript_context,
            } => (
                initiator_public.as_slice(),
                responder_public.as_slice(),
                kem_ciphertext.as_bytes().as_slice(),
                transcript_context,
            ),
            Self::SecP256r1MlKem768 {
                initiator_public,
                responder_public,
                kem_ciphertext,
                transcript_context,
            } => (
                initiator_public.as_bytes(),
                responder_public.as_bytes(),
                kem_ciphertext.as_bytes().as_slice(),
                transcript_context,
            ),
        }
    }
}

/// وسم فصل نطاق داخلي ثابت لتمييز مخرجات [`derive_hybrid_session_key_with_roles`]
/// عن مخرجات [`derive_hybrid_session_key`] الخام.
const ROLE_PINNED_EXPAND_TAG: &[u8] = b"hybrid-role-pinned-v1";

/// مدخلات مشتقّ المفتاح الهجين بعد التحقق الموحّد من وسم النطاق وفحص RFC 7748 الصفري
/// وطول النص المغلّف القياسي وتجميع `IKM` داخل [`Zeroizing`].
struct ValidatedHybridKdfInputs<'a> {
    ikm: Zeroizing<[u8; 64]>,
    kem_ciphertext: MlKem768Ciphertext<'a>,
}

/// مدقّق داخلي مشترك لجميع نقاط اشتقاق ودمج المفاتيح الهجينة:
/// 1) يرفض وسم فصل النطاق أو السياق الفارغ بـ [`PqcError::EmptyDomainLabel`]،
/// 2) يرفض السرّ المشترك أو أي مفتاح عام صفري لـ `X25519` بزمن ثابت وفق RFC 7748 القسم 6.1
///    بـ [`PqcError::AllZeroX25519Input`]،
/// 3) يتحقق من طول النص المغلّف القياسي لـ `ML-KEM-768` (`1088` بايت بالضبط)،
/// 4) يجمع `IKM = classical_shared || pqc_shared` داخل [`Zeroizing<[u8; 64]>`].
fn validate_hybrid_kdf_inputs<'a>(
    suite: SuiteId,
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    kem_ciphertext: &'a [u8],
    domain_label: &[u8],
    extra_x25519_keys: &[&[u8; 32]],
) -> Result<ValidatedHybridKdfInputs<'a>, PqcError> {
    if domain_label.is_empty() {
        return Err(PqcError::EmptyDomainLabel);
    }
    if suite == SuiteId::X25519MlKem768 {
        let zero = [0u8; 32];
        let mut any_zero = classical_shared.ct_eq(&zero);
        for key in extra_x25519_keys {
            any_zero |= key.ct_eq(&zero);
        }
        if bool::from(any_zero) {
            return Err(PqcError::AllZeroX25519Input);
        }
    }
    let kem_ciphertext = MlKem768Ciphertext::try_from_bytes(kem_ciphertext)?;

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_shared);
    ikm[32..].copy_from_slice(pqc_shared);

    Ok(ValidatedHybridKdfInputs {
        ikm,
        kem_ciphertext,
    })
}

/// يشتق مفتاح جلسة هجين (256-bit) عبر `HKDF-SHA256` بترتيب أدوار ثابت ومفروض بالنوع:
/// يقرأ معرّف المجموعة مباشرةً من [`HybridKeyBinding::suite_id`]، ويربط المفتاح العام للمبادر
/// (`ct_X`) قبل المفتاح العام للمستجيب (`pk_X`) مع `kem_ciphertext` و `transcript_context`
/// ببادئات طول صريحة (`u64` Big-Endian)، مع تصفير `IKM` و `PRK` و `OKM` تلقائيًا عبر
/// `Zeroizing` و [`SecretKey::try_from_writer`].
///
/// استخدم هذه الدالة في أي مصافحة هجينة مستقلة خارج طبقة TLS لضمان تطابق المفتاح المشتق بين
/// المبادر والمستجيب، ومنع هجمات الانعكاس واستبدال المفتاح العام، ومنع خلط المجموعات وقت الترجمة.
pub fn derive_hybrid_session_key_with_roles(
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    domain_label: &[u8],
    binding: HybridKeyBinding<'_>,
) -> Result<SecretKey, PqcError> {
    let (initiator_public, responder_public, kem_ciphertext, transcript_context) = binding.parts();
    let extra_x25519_keys: [&[u8; 32]; 2];
    let extra_slice: &[&[u8; 32]] = match binding {
        HybridKeyBinding::X25519MlKem768 {
            initiator_public,
            responder_public,
            ..
        } => {
            extra_x25519_keys = [initiator_public, responder_public];
            &extra_x25519_keys
        }
        HybridKeyBinding::SecP256r1MlKem768 { .. } => &[],
    };

    let validated = validate_hybrid_kdf_inputs(
        binding.suite_id(),
        classical_shared,
        pqc_shared,
        kem_ciphertext,
        domain_label,
        extra_slice,
    )?;
    let kem_ct_bytes = validated.kem_ciphertext.as_bytes().as_slice();

    let suite_be = (binding.suite_id() as u16).to_be_bytes();
    let ct_x_len_be = (initiator_public.len() as u64).to_be_bytes();
    let pk_x_len_be = (responder_public.len() as u64).to_be_bytes();
    let kem_ct_len_be = (kem_ct_bytes.len() as u64).to_be_bytes();
    let ctx_len_be = (transcript_context.len() as u64).to_be_bytes();

    // ترتيب الأدوار ثابت قياسيًا: ct_X (المبادر) أولًا ثم pk_X (المستجيب) ثانيًا.
    SecretKey::try_from_writer(|okm| {
        hkdf_sha256_single_block(
            domain_label,
            &validated.ikm[..],
            &[
                ROLE_PINNED_EXPAND_TAG,
                &suite_be,
                &ct_x_len_be,
                initiator_public,
                &pk_x_len_be,
                responder_public,
                &kem_ct_len_be,
                kem_ct_bytes,
                &ctx_len_be,
                transcript_context,
            ],
            okm,
        )
    })
}

/// يشتق مفتاح جلسة هجين (256-bit) عبر `HKDF-SHA256` بدمج السرّ الكلاسيكي وسرّ `ML-KEM-768`
/// مع ربط معرّف المجموعة (`SuiteId`) والنص المغلّف (`kem_ciphertext`) ووسم فصل النطاق (`domain_label`)
/// وسياق التوسعة (`info`)، مع تصفير `IKM` و `PRK` و `OKM` تلقائيًا عبر `Zeroizing` و `ZeroizeOnDrop`.
///
/// **مطلب أمني حرج (الترتيب القياسي `ct_X || pk_X` وفق `X-Wing`):**
/// يجب على المستدعي خارج طبقة TLS تضمين المفتاحين العامّين لـ `X25519` بترتيب أدوار ثابت
/// (`ct_X || pk_X` أي المفتاح العام للمبادر أولًا ثم المفتاح العام للمستجيب، وليس ترتيبًا نسبيًا
/// مثل `peer || our`) أو بصمة سجل المصافحة الكامل (`transcript_hash`) داخل `info` لمنع فشل
/// الاتفاق وهجمات الانعكاس واستبدال المفتاح العام. يُنصح للمستدعين خارج TLS باستخدام
/// [`derive_hybrid_session_key_with_roles`] التي تفرض هذا الترتيب عبر [`HybridKeyBinding`].
pub fn derive_hybrid_session_key(
    suite: SuiteId,
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    kem_ciphertext: &[u8],
    domain_label: &[u8],
    info: &[u8],
) -> Result<SecretKey, PqcError> {
    let validated = validate_hybrid_kdf_inputs(
        suite,
        classical_shared,
        pqc_shared,
        kem_ciphertext,
        domain_label,
        &[],
    )?;
    let kem_ct_bytes = validated.kem_ciphertext.as_bytes().as_slice();

    let suite_be = (suite as u16).to_be_bytes();
    let info_len_be = (info.len() as u64).to_be_bytes();
    let ct_len_be = (kem_ct_bytes.len() as u64).to_be_bytes();

    // كتابة مادة المفتاح المشتق مباشرة داخل `SecretKey` دون نسخة وسطية غير مصفَّرة على المكدس.
    // للتوافق مع X-Wing يجب أن يتضمن `info` كلا المفتاحين العامّين لـ X25519 (pk_X/ct_X) أو transcript_hash.
    SecretKey::try_from_writer(|okm| {
        hkdf_sha256_single_block(
            domain_label,
            &validated.ikm[..],
            &[&suite_be, &info_len_be, info, &ct_len_be, kem_ct_bytes],
            okm,
        )
    })
}

/// مُجمِّع هجين حتمي بـ `SHA-256` (FIPS 180-4) مطابق لمثال الدرس 9.3: يربط معرّف المجموعة
/// (`SuiteId`) والسياق (`context`) والنص المغلّف (`kem_ciphertext`) بالأطوال الصريحة
/// ويصفّر المخزن الوسيط تلقائيًا عبر `Zeroizing`. عند استخدامه خارج طبقة TLS يجب تضمين
/// المفتاحين العامّين لـ `X25519` بالترتيب القياسي المثبَّت بالدور (`ct_X || pk_X`) داخل `context`؛
/// ويُفضَّل في الإنتاج استخدام `HKDF-SHA256` عبر [`derive_hybrid_session_key_with_roles`]
/// (أو [`derive_hybrid_session_key`] مع `transcript_hash` كامل).
pub fn combine_hybrid_sha256(
    suite: SuiteId,
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    kem_ciphertext: &[u8],
    context: &[u8],
) -> Result<SecretKey, PqcError> {
    let validated = validate_hybrid_kdf_inputs(
        suite,
        classical_shared,
        pqc_shared,
        kem_ciphertext,
        context,
        &[],
    )?;
    let kem_ct_bytes = validated.kem_ciphertext.as_bytes().as_slice();

    let mut hasher = Sha256::new();
    hasher.update(b"hybrid-kdf-sha256-v1");
    hasher.update((suite as u16).to_be_bytes());
    hasher.update((context.len() as u64).to_be_bytes());
    hasher.update(context);
    hasher.update((kem_ct_bytes.len() as u64).to_be_bytes());
    hasher.update(kem_ct_bytes);
    hasher.update((classical_shared.len() as u64).to_be_bytes());
    hasher.update(&validated.ikm[..32]);
    hasher.update((pqc_shared.len() as u64).to_be_bytes());
    hasher.update(&validated.ikm[32..]);

    let digest = Zeroizing::new(hasher.finalize());
    Ok(SecretKey::from_writer(|out| {
        out.copy_from_slice(digest.as_slice());
    }))
}

/// حزمة توقيع رقمي ما بعد كمّي بـ `ML-DSA-65` (FIPS 204) تُصفّر مفتاح التوقيع الموسَّع
/// تلقائيًا عند الإسقاط (`ZeroizeOnDrop`) وتحجب المادة السرية في `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct MlDsa65Signer {
    expanded: ExpandedSigningKey<MlDsa65>,
    #[zeroize(skip)]
    verifying_key: VerifyingKey<MlDsa65>,
}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<MlDsa65Signer>();
};

impl fmt::Debug for MlDsa65Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa65Signer([REDACTED])")
    }
}

impl MlDsa65Signer {
    /// يولّد مفتاح توقيع `ML-DSA-65` جديدًا باستخدام عشوائية نظام التشغيل (`getrandom`).
    pub fn generate() -> Self {
        let sk = SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(sk.as_seed());
        let verifying_key = expanded.verifying_key();
        Self {
            expanded,
            verifying_key,
        }
    }

    /// يعيد مرجعًا صفري النسخ للمفتاح العام للتحقق من التوقيعات دون استنساخ.
    pub fn verifying_key(&self) -> &VerifyingKey<MlDsa65> {
        &self.verifying_key
    }

    /// يوقّع رسالة بالوضع المُحصَّن (`FIPS 204 Hedged Mode`) عبر `SysRng` مع سياق فصل نطاق
    /// (`FIPS 204 Context` بحد أقصى 255 بايت).
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<MlDsa65>, PqcError> {
        if context.len() > 255 {
            return Err(PqcError::InvalidContextLength);
        }
        self.expanded
            .sign_randomized(message, context, &mut SysRng)
            .map_err(|_| PqcError::SigningFailed)
    }

    /// يوقّع رسالة بالوضع الحتمي (`Deterministic Mode`) للاستخدام في متجهات الاختبار المتكررة (`KATs`)
    /// أو البيئات عديمة `RNG` مع سياق فصل نطاق بحد أقصى 255 بايت.
    pub fn sign_deterministic_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<MlDsa65>, PqcError> {
        if context.len() > 255 {
            return Err(PqcError::InvalidContextLength);
        }
        self.expanded
            .sign_deterministic(message, context)
            .map_err(|_| PqcError::SigningFailed)
    }
}

/// يتحقق من توقيع `ML-DSA-65` لنفس الرسالة وسياق فصل النطاق.
pub fn verify_ml_dsa_65(
    vk: &VerifyingKey<MlDsa65>,
    message: &[u8],
    context: &[u8],
    signature: &Signature<MlDsa65>,
) -> bool {
    vk.verify_with_context(message, context, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_768_encapsulation_roundtrip_matches_fips203_sizes() {
        let (shared, ct) = ml_kem_768_roundtrip().unwrap();
        assert_eq!(ct.len(), 1088); // حجم النص المغلّف القياسي في FIPS 203 لـ ML-KEM-768
        assert_eq!(shared.as_bytes().len(), 32);
    }

    #[test]
    fn ml_kem_768_tampered_ciphertext_triggers_deterministic_implicit_rejection() {
        let (dk, ek) = MlKem768::generate_keypair();
        let (mut ct, sender_ss) = ek.encapsulate();
        let sender_ss = Zeroizing::new(sender_ss);

        // تعديل بت واحد في النص المغلّف يفعّل الرفض الضمني (Fujisaki-Okamoto):
        // يعيد سرًّا زائفًا حتميًا بطول 32 بايت يختلف عن سرّ المُرسِل دون كشف أوراكل خطأ.
        ct[0] ^= 0x01;
        let rejected_1 = Zeroizing::new(dk.decapsulate(&ct));
        let rejected_2 = Zeroizing::new(dk.decapsulate(&ct));

        assert_eq!(rejected_1.as_slice().len(), 32);
        assert!(!constant_time_eq(
            sender_ss.as_slice(),
            rejected_1.as_slice()
        ));
        assert!(constant_time_eq(
            rejected_1.as_slice(),
            rejected_2.as_slice()
        ));
    }

    #[test]
    fn hybrid_hkdf_enforces_domain_suite_and_ciphertext_binding() {
        let classical = [0x11u8; 32];
        let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
        let mut altered_ct = kem_ct.clone();
        altered_ct[0] ^= 0xFF;

        let k1 = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k1_repeat = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k_other_suite = derive_hybrid_session_key(
            SuiteId::SecP256r1MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k_other_ct = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &altered_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k_other_domain = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v2",
            b"session-key",
        )
        .unwrap();
        let k_other_info = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"exporter-key",
        )
        .unwrap();

        assert!(constant_time_eq(k1.as_bytes(), k1_repeat.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_suite.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_ct.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_domain.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_info.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), &classical));
        assert!(!constant_time_eq(k1.as_bytes(), pqc_ss.as_bytes()));

        assert_eq!(
            derive_hybrid_session_key(
                SuiteId::X25519MlKem768,
                &classical,
                pqc_ss.as_bytes(),
                &kem_ct,
                b"",
                b"session-key"
            )
            .unwrap_err(),
            PqcError::EmptyDomainLabel
        );
        for invalid_len in [
            0usize,
            ML_KEM_768_CIPHERTEXT_LEN - 1,
            ML_KEM_768_CIPHERTEXT_LEN + 1,
        ] {
            let bad_ct = vec![0xAAu8; invalid_len];
            assert_eq!(
                derive_hybrid_session_key(
                    SuiteId::X25519MlKem768,
                    &classical,
                    pqc_ss.as_bytes(),
                    &bad_ct,
                    b"X25519-MLKEM768-v1",
                    b"session-key"
                )
                .unwrap_err(),
                PqcError::InvalidCiphertextLength {
                    expected: ML_KEM_768_CIPHERTEXT_LEN,
                    actual: invalid_len,
                }
            );
        }
    }

    #[test]
    fn ml_dsa_65_signs_and_verifies_with_context_isolation() {
        let signer = MlDsa65Signer::generate();
        let vk = signer.verifying_key();

        let msg = b"release-manifest-v1";
        let ctx = b"firmware-sign-v1";
        let sig1 = signer.sign_with_context(msg, ctx).unwrap();
        let sig2 = signer.sign_with_context(msg, ctx).unwrap();

        assert!(verify_ml_dsa_65(vk, msg, ctx, &sig1));
        assert!(verify_ml_dsa_65(vk, msg, ctx, &sig2));
        assert_ne!(sig1.encode(), sig2.encode());
        assert!(!verify_ml_dsa_65(vk, b"release-manifest-v2", ctx, &sig1));
        assert!(!verify_ml_dsa_65(vk, msg, b"other-context", &sig1));

        let det1 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
        let det2 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
        assert!(verify_ml_dsa_65(vk, msg, ctx, &det1));
        assert_eq!(det1.encode(), det2.encode());

        let too_long_ctx = [0xAAu8; 256];
        assert_eq!(
            signer.sign_with_context(msg, &too_long_ctx).unwrap_err(),
            PqcError::InvalidContextLength
        );
        assert_eq!(
            signer
                .sign_deterministic_with_context(msg, &too_long_ctx)
                .unwrap_err(),
            PqcError::InvalidContextLength
        );
    }

    #[test]
    fn hybrid_sha256_combiner_is_deterministic_and_binds_context_and_ciphertext() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct_a = [0xAAu8; ML_KEM_768_CIPHERTEXT_LEN];
        let ct_b = [0xBBu8; ML_KEM_768_CIPHERTEXT_LEN];

        let k1 = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            &ct_a,
            b"tls13-hybrid-v1",
        )
        .unwrap();
        let k1_repeat = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            &ct_a,
            b"tls13-hybrid-v1",
        )
        .unwrap();
        let k_other_ctx = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            &ct_a,
            b"tls13-hybrid-v2",
        )
        .unwrap();
        let k_other_ct = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            &ct_b,
            b"tls13-hybrid-v1",
        )
        .unwrap();

        assert!(constant_time_eq(k1.as_bytes(), k1_repeat.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_ctx.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_ct.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), &classical));
        assert!(!constant_time_eq(k1.as_bytes(), &pqc));
        for invalid_len in [
            0usize,
            ML_KEM_768_CIPHERTEXT_LEN - 1,
            ML_KEM_768_CIPHERTEXT_LEN + 1,
        ] {
            let bad_ct = vec![0xCCu8; invalid_len];
            assert_eq!(
                combine_hybrid_sha256(SuiteId::X25519MlKem768, &classical, &pqc, &bad_ct, b"ctx")
                    .unwrap_err(),
                PqcError::InvalidCiphertextLength {
                    expected: ML_KEM_768_CIPHERTEXT_LEN,
                    actual: invalid_len,
                }
            );
        }
        assert_eq!(
            combine_hybrid_sha256(SuiteId::X25519MlKem768, &classical, &pqc, &ct_a, b"")
                .unwrap_err(),
            PqcError::EmptyDomainLabel
        );
    }

    #[test]
    fn ml_kem_768_ciphertext_enforces_exact_fips203_length() {
        let valid_arr = [0x5Au8; ML_KEM_768_CIPHERTEXT_LEN];
        let from_arr = MlKem768Ciphertext::from_array(&valid_arr);
        let from_slice = MlKem768Ciphertext::try_from_bytes(&valid_arr).unwrap();
        assert_eq!(from_arr, from_slice);
        assert_eq!(from_slice.as_bytes(), &valid_arr);

        for invalid_len in [
            0usize,
            32,
            ML_KEM_768_CIPHERTEXT_LEN - 1,
            ML_KEM_768_CIPHERTEXT_LEN + 1,
        ] {
            let bad = vec![0x5Au8; invalid_len];
            assert_eq!(
                MlKem768Ciphertext::try_from_bytes(&bad).unwrap_err(),
                PqcError::InvalidCiphertextLength {
                    expected: ML_KEM_768_CIPHERTEXT_LEN,
                    actual: invalid_len,
                }
            );
        }
    }

    #[test]
    fn hybrid_hkdf_matches_rfc5869_sha256_test_vectors() {
        // RFC 5869 Appendix A.1 (Test Case 1): first 32 bytes of OKM (T(1)).
        let rfc_ikm = [0x0bu8; 22];
        let rfc_salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let rfc_info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let expected_rfc_okm: [u8; 32] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf,
        ];

        let mut rfc_okm = Zeroizing::new([0u8; 32]);
        hkdf_sha256_single_block(&rfc_salt, &rfc_ikm, &[&rfc_info[..]], &mut rfc_okm).unwrap();
        assert!(constant_time_eq(rfc_okm.as_slice(), &expected_rfc_okm));

        // التحقق من تطابق derive_hybrid_session_key بايتًا ببايت مع RFC 5869 HKDF-SHA256
        // لنص مغلّف قياسي بطول 1088 بايت (ML-KEM-768 / FIPS 203).
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let kem_ct = [0x33u8; ML_KEM_768_CIPHERTEXT_LEN];
        let derived = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let expected_hybrid_okm: [u8; 32] = [
            0xee, 0xc6, 0xe9, 0x79, 0x86, 0xd1, 0x5b, 0x9b, 0x74, 0x7a, 0xa0, 0xc9, 0xfa, 0x5f,
            0x18, 0x4c, 0x25, 0x15, 0x51, 0xb1, 0xfb, 0x91, 0x2f, 0x2b, 0xa1, 0x14, 0xff, 0xef,
            0x6b, 0xa9, 0xf1, 0xc6,
        ];
        assert!(constant_time_eq(derived.as_bytes(), &expected_hybrid_okm));
    }

    // إحداثيات نقطة المولّد القياسية G لمنحنى NIST P-256 (FIPS 186-4) ونقطة 2G للاختبارات.
    const P256_GX: [u8; 32] = [
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
        0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98,
        0xC2, 0x96,
    ];
    const P256_GY: [u8; 32] = [
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E,
        0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF,
        0x51, 0xF5,
    ];
    const P256_2GX: [u8; 32] = [
        0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A,
        0xC3, 0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66,
        0x99, 0x78,
    ];
    const P256_2GY: [u8; 32] = [
        0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40, 0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74, 0x30,
        0xDB, 0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29, 0x9E, 0x04, 0xB7, 0x9D, 0x22, 0x78,
        0x73, 0xD1,
    ];

    fn p256_compressed_point(prefix: u8, x: &[u8; 32]) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = prefix;
        out[1..].copy_from_slice(x);
        out
    }

    fn p256_uncompressed_point(x: &[u8; 32], y: &[u8; 32]) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(x);
        out[33..].copy_from_slice(y);
        out
    }

    #[test]
    fn secp256r1_public_key_validates_sec1_framing_and_curve_membership() {
        // نقاط قياسية صالحة على منحنى NIST P-256: المولّد G مضغوطًا (0x02/0x03) وغير مضغوط (0x04) و 2G.
        let compressed_even = p256_compressed_point(0x02, &P256_GX);
        let pk_even = SecP256r1PublicKey::try_from_sec1_bytes(&compressed_even).unwrap();
        assert_eq!(pk_even.as_bytes(), &compressed_even);

        let compressed_odd = p256_compressed_point(0x03, &P256_GX);
        let pk_odd = SecP256r1PublicKey::try_from_sec1_bytes(&compressed_odd).unwrap();
        assert_eq!(pk_odd.as_bytes(), &compressed_odd);

        let uncompressed_g = p256_uncompressed_point(&P256_GX, &P256_GY);
        let pk_uncompressed = SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed_g).unwrap();
        assert_eq!(pk_uncompressed.as_bytes(), &uncompressed_g);

        let uncompressed_2g = p256_uncompressed_point(&P256_2GX, &P256_2GY);
        let pk_2g = SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed_2g).unwrap();
        assert_eq!(pk_2g.as_bytes(), &uncompressed_2g);

        // حالات الرفض: نقاط خارج المنحنى ([0x04; 65]، تعديل بت في y، إحداثيات >= p، نقطة (0,0))
        // بالإضافة إلى الأطوال والبادئات غير الصالحة.
        let mut off_curve_y = uncompressed_g;
        off_curve_y[64] ^= 0x01;
        let mut x_ge_p = uncompressed_g;
        x_ge_p[1..33].fill(0xFF);
        let mut y_ge_p = uncompressed_g;
        y_ge_p[33..].fill(0xFF);
        let zero_point = p256_uncompressed_point(&[0u8; 32], &[0u8; 32]);
        // x = 1 ليس لـ (1^3 - 3 + b) جذر تربيعي في F_p
        let mut x_off_curve = [0u8; 32];
        x_off_curve[31] = 1;
        let compressed_off_curve = p256_compressed_point(0x02, &x_off_curve);

        let invalid_cases: [&[u8]; 15] = [
            b"",
            &[0x02u8; 32],
            &[0x04u8; 33],
            &[0x00u8; 33],
            &[0x01u8; 33],
            &[0x02u8; 34],
            &[0x04u8; 64],
            &[0x02u8; 65],
            &[0x04u8; 66],
            &[0x04u8; 65],
            &off_curve_y,
            &x_ge_p,
            &y_ge_p,
            &zero_point,
            &compressed_off_curve,
        ];
        for invalid in invalid_cases {
            assert_eq!(
                SecP256r1PublicKey::try_from_sec1_bytes(invalid).unwrap_err(),
                PqcError::InvalidSecP256r1PublicKey
            );
        }
    }

    #[test]
    fn x25519_rejects_all_zero_shared_secret_and_public_keys_per_rfc7748() {
        let zero = [0u8; 32];
        let nonzero_ss = [0x42u8; 32];
        let pqc_ss = [0x22u8; 32];
        let init_pk = [0xA1u8; 32];
        let resp_pk = [0xB2u8; 32];
        let kem_ct = [0x33u8; ML_KEM_768_CIPHERTEXT_LEN];
        let kem_ct_typed = MlKem768Ciphertext::from_array(&kem_ct);

        // 1) derive_hybrid_session_key يرفض السرّ المشترك الصفري لـ X25519
        assert_eq!(
            derive_hybrid_session_key(
                SuiteId::X25519MlKem768,
                &zero,
                &pqc_ss,
                &kem_ct,
                b"X25519-MLKEM768-v1",
                b"session-key",
            )
            .unwrap_err(),
            PqcError::AllZeroX25519Input
        );

        // 2) derive_hybrid_session_key_with_roles يرفض السرّ المشترك الصفري أو أي مفتاح عام صفري لـ X25519
        for (ss, init, resp) in [
            (&zero, &init_pk, &resp_pk),
            (&nonzero_ss, &zero, &resp_pk),
            (&nonzero_ss, &init_pk, &zero),
        ] {
            assert_eq!(
                derive_hybrid_session_key_with_roles(
                    ss,
                    &pqc_ss,
                    b"X25519-MLKEM768-v1",
                    HybridKeyBinding::X25519MlKem768 {
                        initiator_public: init,
                        responder_public: resp,
                        kem_ciphertext: kem_ct_typed,
                        transcript_context: b"ctx",
                    },
                )
                .unwrap_err(),
                PqcError::AllZeroX25519Input
            );
        }

        // 3) combine_hybrid_sha256 يرفض السرّ المشترك الصفري لـ X25519 (عبر المدقّق المشترك)
        assert_eq!(
            combine_hybrid_sha256(
                SuiteId::X25519MlKem768,
                &zero,
                &pqc_ss,
                &kem_ct,
                b"X25519-MLKEM768-v1",
            )
            .unwrap_err(),
            PqcError::AllZeroX25519Input
        );
        // مع SecP256r1MlKem768 يبقى فحص RFC 7748 خاصًا بـ X25519 فقط
        assert!(
            combine_hybrid_sha256(
                SuiteId::SecP256r1MlKem768,
                &zero,
                &pqc_ss,
                &kem_ct,
                b"SecP256r1-MLKEM768-v1",
            )
            .is_ok()
        );
    }

    #[test]
    fn hybrid_role_pinned_hkdf_agrees_between_initiator_and_responder() {
        let (responder_dk, responder_ek) = MlKem768::generate_keypair();
        let (kem_ct, initiator_pqc_ss) = responder_ek.encapsulate();
        let initiator_pqc_ss = Zeroizing::new(initiator_pqc_ss);
        let responder_pqc_ss = Zeroizing::new(responder_dk.decapsulate(&kem_ct));

        // سرّ X25519 المشترك تبديلي بين الطرفين، بينما المفتاحان العامّان مميَّزان بالدور (ct_X, pk_X).
        let x25519_shared = [0x42u8; 32];
        let initiator_x25519_pub = [0xA1u8; 32];
        let responder_x25519_pub = [0xB2u8; 32];
        let domain = b"X25519-MLKEM768-v1";
        let transcript = b"handshake-transcript-v1";

        let binding = HybridKeyBinding::X25519MlKem768 {
            initiator_public: &initiator_x25519_pub,
            responder_public: &responder_x25519_pub,
            kem_ciphertext: MlKem768Ciphertext::try_from_bytes(kem_ct.as_slice()).unwrap(),
            transcript_context: transcript,
        };
        assert_eq!(binding.suite_id(), SuiteId::X25519MlKem768);

        let initiator_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            initiator_pqc_ss.as_slice().try_into().unwrap(),
            domain,
            binding,
        )
        .unwrap();

        let responder_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            responder_pqc_ss.as_slice().try_into().unwrap(),
            domain,
            binding,
        )
        .unwrap();

        assert!(constant_time_eq(
            initiator_key.as_bytes(),
            responder_key.as_bytes()
        ));
        assert!(!constant_time_eq(initiator_key.as_bytes(), &x25519_shared));
        assert!(!constant_time_eq(
            initiator_key.as_bytes(),
            initiator_pqc_ss.as_slice()
        ));
    }

    #[test]
    fn hybrid_role_pinned_hkdf_supports_secp256r1_compressed_and_uncompressed() {
        let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
        let p256_shared = [0x55u8; 32];
        let init_compressed_raw = p256_compressed_point(0x02, &P256_GX);
        let resp_uncompressed_raw = p256_uncompressed_point(&P256_2GX, &P256_2GY);

        let init_pk = SecP256r1PublicKey::try_from_sec1_bytes(&init_compressed_raw).unwrap();
        let resp_pk = SecP256r1PublicKey::try_from_sec1_bytes(&resp_uncompressed_raw).unwrap();

        let kem_ct_typed = MlKem768Ciphertext::try_from_bytes(&kem_ct).unwrap();
        let canonical_binding = HybridKeyBinding::SecP256r1MlKem768 {
            initiator_public: init_pk,
            responder_public: resp_pk,
            kem_ciphertext: kem_ct_typed,
            transcript_context: b"p256-handshake-v1",
        };
        assert_eq!(canonical_binding.suite_id(), SuiteId::SecP256r1MlKem768);

        let key_init = derive_hybrid_session_key_with_roles(
            &p256_shared,
            pqc_ss.as_bytes(),
            b"SecP256r1-MLKEM768-v1",
            canonical_binding,
        )
        .unwrap();
        let key_resp = derive_hybrid_session_key_with_roles(
            &p256_shared,
            pqc_ss.as_bytes(),
            b"SecP256r1-MLKEM768-v1",
            canonical_binding,
        )
        .unwrap();
        let swapped_key = derive_hybrid_session_key_with_roles(
            &p256_shared,
            pqc_ss.as_bytes(),
            b"SecP256r1-MLKEM768-v1",
            HybridKeyBinding::SecP256r1MlKem768 {
                initiator_public: resp_pk,
                responder_public: init_pk,
                kem_ciphertext: kem_ct_typed,
                transcript_context: b"p256-handshake-v1",
            },
        )
        .unwrap();

        assert!(constant_time_eq(key_init.as_bytes(), key_resp.as_bytes()));
        assert!(!constant_time_eq(
            key_init.as_bytes(),
            swapped_key.as_bytes()
        ));
    }

    #[test]
    fn hybrid_role_pinned_hkdf_rejects_swapped_roles() {
        let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
        let x25519_shared = [0x42u8; 32];
        let initiator_x25519_pub = [0xA1u8; 32];
        let responder_x25519_pub = [0xB2u8; 32];
        let domain = b"X25519-MLKEM768-v1";
        let transcript = b"handshake-transcript-v1";

        let kem_ct_typed = MlKem768Ciphertext::try_from_bytes(&kem_ct).unwrap();
        let canonical_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            domain,
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: &initiator_x25519_pub,
                responder_public: &responder_x25519_pub,
                kem_ciphertext: kem_ct_typed,
                transcript_context: transcript,
            },
        )
        .unwrap();

        // محاكاة الخطأ النسبي (peer || our) بعكس دورَي المبادر والمستجيب.
        let swapped_roles_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            domain,
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: &responder_x25519_pub,
                responder_public: &initiator_x25519_pub,
                kem_ciphertext: kem_ct_typed,
                transcript_context: transcript,
            },
        )
        .unwrap();

        assert!(!constant_time_eq(
            canonical_key.as_bytes(),
            swapped_roles_key.as_bytes()
        ));
    }

    #[test]
    fn hybrid_role_pinned_hkdf_detects_key_substitution_and_context_changes() {
        let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
        let x25519_shared = [0x42u8; 32];
        let initiator_x25519_pub = [0xA1u8; 32];
        let responder_x25519_pub = [0xB2u8; 32];
        let mut substituted_initiator = initiator_x25519_pub;
        substituted_initiator[0] ^= 0x01;
        let mut substituted_responder = responder_x25519_pub;
        substituted_responder[31] ^= 0x80;
        let mut altered_ct = kem_ct.clone();
        altered_ct[0] ^= 0x01;

        let p256_init_raw = p256_compressed_point(0x02, &P256_GX);
        let p256_resp_raw = p256_compressed_point(0x03, &P256_2GX);
        let p256_init = SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_raw).unwrap();
        let p256_resp = SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_raw).unwrap();

        let kem_ct_typed = MlKem768Ciphertext::try_from_bytes(&kem_ct).unwrap();
        let altered_ct_typed = MlKem768Ciphertext::try_from_bytes(&altered_ct).unwrap();

        let base_binding = HybridKeyBinding::X25519MlKem768 {
            initiator_public: &initiator_x25519_pub,
            responder_public: &responder_x25519_pub,
            kem_ciphertext: kem_ct_typed,
            transcript_context: b"handshake-transcript-v1",
        };
        let base_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            base_binding,
        )
        .unwrap();

        let sub_init_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: &substituted_initiator,
                responder_public: &responder_x25519_pub,
                kem_ciphertext: kem_ct_typed,
                transcript_context: b"handshake-transcript-v1",
            },
        )
        .unwrap();
        let sub_resp_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: &initiator_x25519_pub,
                responder_public: &substituted_responder,
                kem_ciphertext: kem_ct_typed,
                transcript_context: b"handshake-transcript-v1",
            },
        )
        .unwrap();
        let other_suite_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            HybridKeyBinding::SecP256r1MlKem768 {
                initiator_public: p256_init,
                responder_public: p256_resp,
                kem_ciphertext: kem_ct_typed,
                transcript_context: b"handshake-transcript-v1",
            },
        )
        .unwrap();
        let other_ct_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: &initiator_x25519_pub,
                responder_public: &responder_x25519_pub,
                kem_ciphertext: altered_ct_typed,
                transcript_context: b"handshake-transcript-v1",
            },
        )
        .unwrap();
        let other_ctx_key = derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: &initiator_x25519_pub,
                responder_public: &responder_x25519_pub,
                kem_ciphertext: kem_ct_typed,
                transcript_context: b"handshake-transcript-v2",
            },
        )
        .unwrap();

        assert!(!constant_time_eq(
            base_key.as_bytes(),
            sub_init_key.as_bytes()
        ));
        assert!(!constant_time_eq(
            base_key.as_bytes(),
            sub_resp_key.as_bytes()
        ));
        assert!(!constant_time_eq(
            base_key.as_bytes(),
            other_suite_key.as_bytes()
        ));
        assert!(!constant_time_eq(
            base_key.as_bytes(),
            other_ct_key.as_bytes()
        ));
        assert!(!constant_time_eq(
            base_key.as_bytes(),
            other_ctx_key.as_bytes()
        ));

        assert_eq!(
            derive_hybrid_session_key_with_roles(
                &x25519_shared,
                pqc_ss.as_bytes(),
                b"",
                base_binding,
            )
            .unwrap_err(),
            PqcError::EmptyDomainLabel
        );
    }

    #[test]
    fn hybrid_role_pinned_hkdf_matches_lesson_9_3_expand_sequence() {
        let classical_shared = [0x11u8; 32];
        let pqc_shared = [0x22u8; 32];
        let initiator_x25519_public = [0xA1u8; 32];
        let responder_x25519_public = [0xB2u8; 32];
        let kem_ct = [0x44u8; ML_KEM_768_CIPHERTEXT_LEN];
        let domain_label = b"X25519-MLKEM768-v1";
        let transcript_context = b"level-09-session-key";

        // التسلسل المطابق حرفيًا لمقطع الدرس 9.3 (Extract + Expand بتأطير الطول u64 BE).
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(&classical_shared);
        ikm[32..].copy_from_slice(&pqc_shared);

        let mut prk = Zeroizing::new([0u8; 32]);
        let mut extract = Hmac::<Sha256>::new_from_slice(domain_label).expect("valid salt");
        extract.update(&ikm[..]);
        FixedOutput::finalize_into(extract, (&mut *prk).into());

        let mut lesson_key = Zeroizing::new([0u8; 32]);
        let mut expand = Hmac::<Sha256>::new_from_slice(prk.as_slice()).expect("valid prk");
        expand.update(b"hybrid-role-pinned-v1");
        expand.update(&(SuiteId::X25519MlKem768 as u16).to_be_bytes());
        for field in [
            initiator_x25519_public.as_slice(),
            responder_x25519_public.as_slice(),
            kem_ct.as_slice(),
            transcript_context.as_slice(),
        ] {
            expand.update(&(field.len() as u64).to_be_bytes());
            expand.update(field);
        }
        expand.update(&[0x01u8]);
        FixedOutput::finalize_into(expand, (&mut *lesson_key).into());

        let crate_key = derive_hybrid_session_key_with_roles(
            &classical_shared,
            &pqc_shared,
            domain_label,
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: &initiator_x25519_public,
                responder_public: &responder_x25519_public,
                kem_ciphertext: MlKem768Ciphertext::from_array(&kem_ct),
                transcript_context,
            },
        )
        .unwrap();

        assert!(constant_time_eq(
            crate_key.as_bytes(),
            lesson_key.as_slice()
        ));
    }

    #[test]
    fn hmac_and_sha256_zeroize_on_drop_components() {
        use hmac::digest::{
            CtOutput,
            block_api::{Buffer, CoreProxy},
        };
        use rl_test_utils::assert_zeroize_on_drop;

        // `sha2/zeroize` enables `ZeroizeOnDrop` on `Sha256` (and its inner `Sha256VarCore`
        // used by `Hmac<Sha256>` for `digest` and `opad_digest`).
        assert_zeroize_on_drop::<Sha256>();
        // `hmac 0.13` does not implement the `ZeroizeOnDrop` marker directly on `Hmac<D>`,
        // but `hmac/zeroize` forwards `digest/zeroize` and `block-buffer/zeroize`, ensuring
        // both `Hmac<Sha256>`'s internal block buffer and `CtOutput<Hmac<Sha256>>` zeroize on drop.
        assert_zeroize_on_drop::<CtOutput<Hmac<Sha256>>>();
        assert_zeroize_on_drop::<Buffer<<Hmac<Sha256> as CoreProxy>::Core>>();
    }

    #[test]
    fn ml_dsa_65_signer_redacts_debug_zeroizes_on_drop_and_borrows_verifying_key() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<MlDsa65Signer>();

        let signer = MlDsa65Signer::generate();
        assert_eq!(format!("{signer:?}"), "MlDsa65Signer([REDACTED])");

        let vk1 = signer.verifying_key();
        let vk2 = signer.verifying_key();
        assert!(std::ptr::eq(vk1, vk2));
    }
}
