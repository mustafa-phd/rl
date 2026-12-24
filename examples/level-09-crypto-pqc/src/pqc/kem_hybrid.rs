//! الدرس 9.3: تغليف المفاتيح ما بعد الكمّي (`ML-KEM-768` — FIPS 203) واشتقاق مفتاح الجلسة الهجين
//! بـ `HKDF-SHA256` مع ربط الأدوار (`HybridKeyBinding`) والتحقق من نقاط `NIST P-256`.

use crate::aead::{SecretKey, constant_time_eq};
use crate::hkdf::Prk;
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::p256_field;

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
pub fn ml_kem_768_roundtrip() -> Result<(SecretKey, [u8; ML_KEM_768_CIPHERTEXT_LEN]), PqcError> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let sender_ss = Zeroizing::new(sender_ss);
    let receiver_ss = Zeroizing::new(dk.decapsulate(&ct));

    if !constant_time_eq(sender_ss.as_slice(), receiver_ss.as_slice()) {
        return Err(PqcError::SharedSecretMismatch);
    }

    let ct_bytes: [u8; ML_KEM_768_CIPHERTEXT_LEN] =
        ct.as_slice()
            .try_into()
            .map_err(|_| PqcError::InvalidCiphertextLength {
                expected: ML_KEM_768_CIPHERTEXT_LEN,
                actual: ct.as_slice().len(),
            })?;
    let shared = SecretKey::from_writer(|out| out.copy_from_slice(sender_ss.as_slice()));
    Ok((shared, ct_bytes))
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

/// وسم فصل نطاق داخلي ثابت لربط مخرجات [`derive_hybrid_session_key_with_roles`]
/// بترتيب الأدوار القياسي (`ct_X || pk_X`).
const ROLE_PINNED_EXPAND_TAG: &[u8] = b"hybrid-role-pinned-v1";

/// نقطة الاشتقاق الوحيدة لمفتاح الجلسة الهجين (256-bit) عبر `HKDF-SHA256` بترتيب أدوار ثابت
/// ومفروض بالنوع عبر [`HybridKeyBinding`]:
/// - يقرأ معرّف المجموعة مباشرةً من [`HybridKeyBinding::suite_id`].
/// - يفرض طول النص المغلّف لـ `ML-KEM-768` (`1088` بايت) عبر [`MlKem768Ciphertext`]،
///   وعضوية نقاط `NIST P-256` عبر [`SecP256r1PublicKey`]، وفحص RFC 7748 الصفري ثابت الزمن
///   لـ `X25519` على السرّ المشترك وكلا المفتاحين العامّين.
/// - يربط المفتاح العام للمبادر (`ct_X`) قبل المفتاح العام للمستجيب (`pk_X`) مع `kem_ciphertext`
///   و`transcript_context` ببادئات طول صريحة (`u64` Big-Endian)، مع تصفير `PRK` و`OKM` تلقائيًا
///   عبر `Prk` (`ZeroizeOnDrop`) و[`SecretKey::try_from_writer`].
///
/// # منع تمرير شريحة خام `&[u8]` بدلًا من `HybridKeyBinding` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::pqc::derive_hybrid_session_key_with_roles;
///
/// let classical = [0x11u8; 32];
/// let pqc = [0x22u8; 32];
/// let raw_ct: &[u8] = &[0x33u8; 1088];
/// // ❌ خطأ ترجمة E0308: الدالة لا تقبل شرائح خام `&[u8]` بل تشترط `HybridKeyBinding`
/// let _ = derive_hybrid_session_key_with_roles(&classical, &pqc, b"X25519-MLKEM768-v1", raw_ct);
/// ```
///
/// # منع تمرير شريحة خام لـ `SecP256r1PublicKey` داخل `HybridKeyBinding` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::{
///     HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlKem768Ciphertext,
///     derive_hybrid_session_key_with_roles,
/// };
///
/// let classical = [0x11u8; 32];
/// let pqc = [0x22u8; 32];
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
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    domain_label: &[u8],
    binding: HybridKeyBinding<'_>,
) -> Result<SecretKey, PqcError> {
    if domain_label.is_empty() {
        return Err(PqcError::EmptyDomainLabel);
    }

    if let HybridKeyBinding::X25519MlKem768 {
        initiator_public,
        responder_public,
        ..
    } = binding
    {
        let zero = [0u8; 32];
        let any_zero = classical_shared.ct_eq(&zero)
            | initiator_public.ct_eq(&zero)
            | responder_public.ct_eq(&zero);
        if bool::from(any_zero) {
            return Err(PqcError::AllZeroX25519Input);
        }
    }

    let (initiator_public, responder_public, kem_ct_bytes, transcript_context) = binding.parts();
    let prk = Prk::extract(domain_label, &[classical_shared, pqc_shared])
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
