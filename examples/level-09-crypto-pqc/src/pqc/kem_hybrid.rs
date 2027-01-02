//! الدرس 9.3: تغليف المفاتيح ما بعد الكمّي (`ML-KEM-768` — FIPS 203) واشتقاق مفتاح الجلسة الهجين
//! بـ `HKDF-SHA256` مع ربط الأدوار (`HybridKeyBinding`) والتحقق من نقاط `NIST P-256`.

use std::fmt;

use crate::aead::{SecretKey, SecretKeyBytes, constant_time_eq};
use crate::hkdf::Prk;
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::p256_field;

/// الطول القياسي الثابت للنص المغلّف في `ML-KEM-768` (FIPS 203 — 1088 بايت).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

/// جميع نقاط الرتبة المنخفضة لـ `X25519` (RFC 7748) بعد قناع البت الأعلى `u[31] &= 0x7F`:
/// تشمل النقطة الصفرية (`0`) و`1` ونقطتي الرتبة 8 على `Curve25519` و`p - 1` (رتبة 4 على المنحنى الملتوي)
/// والتمثيلين غير القانونيين `p` و`p + 1` (`p = 2^255 - 19`). قناع البت 255 يُغطّي تلقائيًا جميع التمثيلات الأربعة عشر (`14` تمثيلًا).
pub const X25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    // 0 (order 1/2)
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 1 (order 4 on Curve25519)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 = 2^255 - 20 (order 4 on twist)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p = 2^255 - 19 (non-canonical 0)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 = 2^255 - 18 (non-canonical 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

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
#[non_exhaustive]
pub enum PqcError {
    #[error("HKDF domain separation label must not be empty")]
    EmptyDomainLabel,
    #[error("transcript context must not be empty")]
    EmptyTranscriptContext,
    #[error("classical and PQC shared secrets must not be all-zero")]
    AllZeroSharedSecret,
    #[error("X25519 public key must be 32 bytes and not a low-order RFC 7748 point")]
    InvalidX25519PublicKey,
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

/// مفتاح فك التغليف السري لـ `ML-KEM-768` (FIPS 203) يُصفَّر تلقائيًا عند الإسقاط ([`ZeroizeOnDrop`])
/// ويحجب مادته السرية في [`fmt::Debug`]، ولا يطبّق `Clone` أو `Copy` لمنع نسخ الأسرار في الذاكرة:
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::pqc::ml_kem_768_generate_keypair;
///
/// let (dk, _ek) = ml_kem_768_generate_keypair();
/// // ❌ خطأ ترجمة E0599: MlKem768DecapsulationKey لا يطبّق Clone لمنع نسخ مفتاح فك التغليف السري
/// let _dup = dk.clone();
/// ```
#[derive(ZeroizeOnDrop)]
pub struct MlKem768DecapsulationKey {
    inner: ml_kem::ml_kem_768::DecapsulationKey,
}

impl fmt::Debug for MlKem768DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKem768DecapsulationKey([REDACTED])")
    }
}

impl MlKem768DecapsulationKey {
    /// يفك تغليف نص مغلّف لـ `ML-KEM-768` (`1088` بايت) ويعيد السرّ المشترك داخل [`SecretKey`].
    ///
    /// وفق مواصفة FIPS 203 (تحويل Fujisaki-Okamoto)، أي تعديل في النص المغلّف يُفعّل الرفض الضمني
    /// الحتمي (`Implicit Rejection`) فيعيد سرًّا زائفًا حتميًا بطول `32` بايت دون كشف أوراكل خطأ.
    #[must_use]
    pub fn decapsulate(&self, ciphertext: MlKem768Ciphertext<'_>) -> SecretKey {
        let ct: ml_kem::ml_kem_768::Ciphertext = (*ciphertext.as_bytes()).into();
        let shared_raw = Zeroizing::new(self.inner.decapsulate(&ct));
        SecretKey::from_writer(|out| out.copy_from_slice(shared_raw.as_slice()))
    }
}

/// مفتاح التغليف العام لـ `ML-KEM-768` (FIPS 203).
#[derive(Debug, PartialEq, Eq)]
pub struct MlKem768EncapsulationKey {
    inner: ml_kem::ml_kem_768::EncapsulationKey,
}

impl MlKem768EncapsulationKey {
    /// يغلّف سرًّا مشتركًا عشوائيًا (`32` بايت) ويعيد `(shared_secret, ciphertext_bytes)` بطول `1088` بايت.
    #[must_use]
    pub fn encapsulate(&self) -> (SecretKey, [u8; ML_KEM_768_CIPHERTEXT_LEN]) {
        let (ct, sender_ss) = self.inner.encapsulate();
        let sender_ss = Zeroizing::new(sender_ss);
        let shared = SecretKey::from_writer(|out| out.copy_from_slice(sender_ss.as_slice()));
        let ct_bytes: [u8; ML_KEM_768_CIPHERTEXT_LEN] = ct.into();
        (shared, ct_bytes)
    }
}

/// يولّد زوج مفاتيح `ML-KEM-768` (FIPS 203): `(decapsulation_key, encapsulation_key)`.
#[must_use]
pub fn ml_kem_768_generate_keypair() -> (MlKem768DecapsulationKey, MlKem768EncapsulationKey) {
    let (dk, ek) = MlKem768::generate_keypair();
    (
        MlKem768DecapsulationKey { inner: dk },
        MlKem768EncapsulationKey { inner: ek },
    )
}

/// يغلّف سرًّا مشتركًا باستخدام مفتاح التغليف العام [`MlKem768EncapsulationKey`]
/// ويعيد `(shared_secret, ciphertext_bytes)` (`1088` بايت).
#[must_use]
pub fn ml_kem_768_encapsulate(
    ek: &MlKem768EncapsulationKey,
) -> (SecretKey, [u8; ML_KEM_768_CIPHERTEXT_LEN]) {
    ek.encapsulate()
}

/// يفك تغليف نص مغلّف [`MlKem768Ciphertext`] (`1088` بايت) باستخدام [`MlKem768DecapsulationKey`]
/// مع الرفض الضمني الحتمي (`Implicit Rejection`) وفق FIPS 203 عند العبث بالنص المغلّف.
#[must_use]
pub fn ml_kem_768_decapsulate(
    dk: &MlKem768DecapsulationKey,
    ciphertext: MlKem768Ciphertext<'_>,
) -> SecretKey {
    dk.decapsulate(ciphertext)
}

/// يُجري دورة تغليف وفك تغليف كاملة بـ `ML-KEM-768` (FIPS 203) ويتحقق بمقارنة ثابتة الزمن
/// من تطابق السرّ المشترك بين المُرسِل والمستقبِل، ويعيد `(shared_secret, ciphertext_bytes)`.
pub fn ml_kem_768_roundtrip() -> Result<(SecretKey, [u8; ML_KEM_768_CIPHERTEXT_LEN]), PqcError> {
    let (dk, ek) = ml_kem_768_generate_keypair();
    let (sender_ss, ct_bytes) = ml_kem_768_encapsulate(&ek);
    let receiver_ss = ml_kem_768_decapsulate(&dk, MlKem768Ciphertext::from_array(&ct_bytes));

    if !constant_time_eq(sender_ss.as_bytes(), receiver_ss.as_bytes()) {
        return Err(PqcError::SharedSecretMismatch);
    }

    Ok((sender_ss, ct_bytes))
}

/// مفتاح عام لـ `X25519` (`32` بايت) مُتحقَّق منه في زمن ثابت ضد النقطة الصفرية وجميع نقاط
/// الرتبة المنخفضة وفق RFC 7748 (مع قناع البت الأعلى `u[31] &= 0x7F` وفق RFC 7748 §5).
///
/// يمنع تمرير مصفوفات `&[u8; 32]` خام إلى [`HybridKeyBinding::X25519MlKem768`] دون فحص نقاط
/// الرتبة المنخفضة وقت الإنشاء.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X25519PublicKey<'a>(&'a [u8; 32]);

impl<'a> X25519PublicKey<'a> {
    /// يُنشئ [`X25519PublicKey`] صفري النسخ بعد رفض النقطة الصفرية وجميع نقاط الرتبة المنخفضة
    /// في RFC 7748 في زمن ثابت (`subtle::ConstantTimeEq`).
    ///
    /// يُعيد [`PqcError::InvalidX25519PublicKey`] عند تطابق أي نقطة منخفضة الرتبة (سواء كان البت 255 صفرًا أم `1`).
    pub fn try_from_array(bytes: &'a [u8; 32]) -> Result<Self, PqcError> {
        let mut masked = *bytes;
        masked[31] &= 0x7F;
        let mut is_low_order = Choice::from(0u8);
        for point in &X25519_LOW_ORDER_POINTS {
            is_low_order |= masked.ct_eq(point);
        }
        if bool::from(is_low_order) {
            return Err(PqcError::InvalidX25519PublicKey);
        }
        Ok(Self(bytes))
    }

    /// يُنشئ [`X25519PublicKey`] من شريحة خام بعد التحقق من أن طولها `32` بايت بالضبط
    /// ومن عدم كونها نقطة منخفضة الرتبة وفق RFC 7748 في زمن ثابت.
    pub fn try_from_bytes(bytes: &'a [u8]) -> Result<Self, PqcError> {
        let array: &'a [u8; 32] = bytes
            .try_into()
            .map_err(|_| PqcError::InvalidX25519PublicKey)?;
        Self::try_from_array(array)
    }

    /// يُعيد مرجع المصفوفة الخام بطول `32` بايت للمفتاح العام المُتحقَّق منه.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8; 32] {
        self.0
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
                let Some((x, y_slice)) = rest.split_first_chunk::<32>() else {
                    return Err(PqcError::InvalidSecP256r1PublicKey);
                };
                let y: &[u8; 32] = y_slice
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
/// مع فرض التحقق من مفاتيح `X25519` ([`X25519PublicKey`]) ونقاط `P-256` ([`SecP256r1PublicKey`])
/// وطول النص المغلّف لـ `ML-KEM-768` (`1088` بايت عبر [`MlKem768Ciphertext`]).
///
/// # منع تمرير شريحة خام `&[u8]` لـ `kem_ciphertext` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::{HybridKeyBinding, X25519PublicKey};
///
/// let init_raw = [0xA1u8; 32];
/// let resp_raw = [0xB2u8; 32];
/// let init_pk = X25519PublicKey::try_from_array(&init_raw).unwrap();
/// let resp_pk = X25519PublicKey::try_from_array(&resp_raw).unwrap();
/// let raw_ct: &[u8] = b"not-1088-bytes";
/// // ❌ خطأ ترجمة E0308: `kem_ciphertext` يشترط `MlKem768Ciphertext` (1088 بايت) لا `&[u8]` خام
/// let _binding = HybridKeyBinding::X25519MlKem768 {
///     initiator_public: init_pk,
///     responder_public: resp_pk,
///     kem_ciphertext: raw_ct,
///     transcript_context: b"ctx",
/// };
/// ```
///
/// # منع تمرير مفتاح `X25519` خام `&[u8; 32]` بدلًا من `X25519PublicKey` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::{
///     HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlKem768Ciphertext,
/// };
///
/// let init_raw = [0xA1u8; 32];
/// let resp_raw = [0xB2u8; 32];
/// let kem_ct = [0x33u8; ML_KEM_768_CIPHERTEXT_LEN];
/// // ❌ خطأ ترجمة E0308: يجب التحقق من نقاط X25519 عبر `X25519PublicKey::try_from_array`
/// let _binding = HybridKeyBinding::X25519MlKem768 {
///     initiator_public: &init_raw,
///     responder_public: &resp_raw,
///     kem_ciphertext: MlKem768Ciphertext::from_array(&kem_ct),
///     transcript_context: b"ctx",
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridKeyBinding<'a> {
    /// ربط مصافحة `X25519 + ML-KEM-768` (`SuiteId::X25519MlKem768` = `0x11EC`).
    X25519MlKem768 {
        /// المفتاح العام لـ `X25519` الخاص بالمبادر (`ct_X` — مُتحقَّق منه ضد نقاط الرتبة المنخفضة).
        initiator_public: X25519PublicKey<'a>,
        /// المفتاح العام لـ `X25519` الخاص بالمستجيب (`pk_X` — مُتحقَّق منه ضد نقاط الرتبة المنخفضة).
        responder_public: X25519PublicKey<'a>,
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
                initiator_public.as_bytes().as_slice(),
                responder_public.as_bytes().as_slice(),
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

/// وسم فصل نطاق داخلي ثابت لربط مخرجات [`derive_hybrid_session_key_with_roles`]
/// بترتيب الأدوار القياسي (`ct_X || pk_X`).
const ROLE_PINNED_EXPAND_TAG: &[u8] = b"hybrid-role-pinned-v1";

/// نقطة الاشتقاق الوحيدة لمفتاح الجلسة الهجين (256-bit) عبر `HKDF-SHA256` بترتيب أدوار ثابت
/// ومفروض بالنوع عبر [`HybridKeyBinding`] وأسرار محميّة بـ [`SecretKeyBytes<32>`]:
/// - يقرأ معرّف المجموعة مباشرةً من [`HybridKeyBinding::suite_id`].
/// - يفرض طول النص المغلّف لـ `ML-KEM-768` (`1088` بايت) عبر [`MlKem768Ciphertext`]،
///   ومفاتيح `X25519` غير منخفضة الرتبة عبر [`X25519PublicKey`]، وعضوية نقاط `NIST P-256`
///   عبر [`SecP256r1PublicKey`]، ويرفض أي سرّ مشترك صفري (`classical_shared` أو `pqc_shared`)
///   في زمن ثابت لكلا المجموعتَين (`X25519MlKem768` و`SecP256r1MlKem768`).
/// - يربط المفتاح العام للمبادر (`ct_X`) قبل المفتاح العام للمستجيب (`pk_X`) مع `kem_ciphertext`
///   و`transcript_context` ببادئات طول صريحة (`u64` Big-Endian)، مع تصفير `PRK` و`OKM` تلقائيًا
///   عبر `Prk` (`ZeroizeOnDrop`) و[`SecretKey::try_from_writer`].
///
/// # منع تمرير أسرار خام `&[u8; 32]` بدلًا من `&SecretKeyBytes<32>` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::{
///     HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlKem768Ciphertext, X25519PublicKey,
///     derive_hybrid_session_key_with_roles,
/// };
///
/// let raw_classical = [0x11u8; 32];
/// let raw_pqc = [0x22u8; 32];
/// let init_raw = [0xA1u8; 32];
/// let resp_raw = [0xB2u8; 32];
/// let kem_ct = [0x33u8; ML_KEM_768_CIPHERTEXT_LEN];
/// // ❌ خطأ ترجمة E0308: الدالة لا تقبل `&[u8; 32]` خامًا للأسرار المشتركة بل تشترط `&SecretKeyBytes<32>`
/// let _ = derive_hybrid_session_key_with_roles(
///     &raw_classical,
///     &raw_pqc,
///     b"X25519-MLKEM768-v1",
///     HybridKeyBinding::X25519MlKem768 {
///         initiator_public: X25519PublicKey::try_from_array(&init_raw).unwrap(),
///         responder_public: X25519PublicKey::try_from_array(&resp_raw).unwrap(),
///         kem_ciphertext: MlKem768Ciphertext::from_array(&kem_ct),
///         transcript_context: b"ctx",
///     },
/// );
/// ```
///
/// # منع تمرير شريحة خام `&[u8]` بدلًا من `HybridKeyBinding` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::{SecretKeyBytes, pqc::derive_hybrid_session_key_with_roles};
///
/// let classical = SecretKeyBytes::new([0x11u8; 32]);
/// let pqc = SecretKeyBytes::new([0x22u8; 32]);
/// let raw_ct: &[u8] = &[0x33u8; 1088];
/// // ❌ خطأ ترجمة E0308: الدالة لا تقبل شرائح خام `&[u8]` بل تشترط `HybridKeyBinding`
/// let _ = derive_hybrid_session_key_with_roles(&classical, &pqc, b"X25519-MLKEM768-v1", raw_ct);
/// ```
///
/// # منع تمرير شريحة خام لـ `SecP256r1PublicKey` داخل `HybridKeyBinding` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::{
///     HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlKem768Ciphertext, SecretKeyBytes,
///     derive_hybrid_session_key_with_roles,
/// };
///
/// let classical = SecretKeyBytes::new([0x11u8; 32]);
/// let pqc = SecretKeyBytes::new([0x22u8; 32]);
/// let kem_ct = [0x33u8; ML_KEM_768_CIPHERTEXT_LEN];
/// let raw_p256: &[u8] = &[0x04u8; 65];
/// // ❌ خطأ ترجمة E0308: يجب التحقق من نقاط P-256 عبر `SecP256r1PublicKey::try_from_sec1_bytes`
/// let _ = derive_hybrid_session_key_with_roles(
///     &classical,
///     &pqc,
///     b"SecP256r1-MLKEM768-v1",
///     HybridKeyBinding::SecP256r1MlKem768 {
///         initiator_public: raw_p256,
///         responder_public: raw_p256,
///         kem_ciphertext: MlKem768Ciphertext::from_array(&kem_ct),
///         transcript_context: b"ctx",
///     },
/// );
/// ```
pub fn derive_hybrid_session_key_with_roles(
    classical_shared: &SecretKeyBytes<32>,
    pqc_shared: &SecretKeyBytes<32>,
    domain_label: &[u8],
    binding: HybridKeyBinding<'_>,
) -> Result<SecretKey, PqcError> {
    if domain_label.is_empty() {
        return Err(PqcError::EmptyDomainLabel);
    }

    let (initiator_public, responder_public, kem_ct_bytes, transcript_context) = binding.parts();
    if transcript_context.is_empty() {
        return Err(PqcError::EmptyTranscriptContext);
    }

    let zero = [0u8; 32];
    let any_zero_secret =
        classical_shared.as_bytes().ct_eq(&zero) | pqc_shared.as_bytes().ct_eq(&zero);
    if bool::from(any_zero_secret) {
        return Err(PqcError::AllZeroSharedSecret);
    }

    let prk = Prk::extract(
        domain_label,
        &[classical_shared.as_bytes(), pqc_shared.as_bytes()],
    )
    .map_err(|_| PqcError::HkdfExpandFailed)?;

    let suite_be = (binding.suite_id() as u16).to_be_bytes();
    let ct_x_len_be = (initiator_public.len() as u64).to_be_bytes();
    let pk_x_len_be = (responder_public.len() as u64).to_be_bytes();
    let kem_ct_len_be = (kem_ct_bytes.len() as u64).to_be_bytes();
    let ctx_len_be = (transcript_context.len() as u64).to_be_bytes();

    // ترتيب الأدوار ثابت قياسيًا: ct_X (المبادر) أولًا ثم pk_X (المستجيب) ثانيًا.
    SecretKey::try_from_writer(|okm| {
        prk.expand_into(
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
        .map_err(|_| PqcError::HkdfExpandFailed)
    })
}

#[cfg(test)]
#[path = "kem_hybrid_tests.rs"]
mod tests;
