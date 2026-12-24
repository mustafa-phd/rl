//! الدرس 9.3: التشفير ما بعد الكمّي (PQC) وفق معايير NIST الرسمية:
//! - `ML-KEM-768` (FIPS 203) لتغليف المفاتيح.
//! - `HKDF-SHA256` لدمج السرّ الكلاسيكي وما بعد الكمّي مع فصل النطاق (`Domain Separation`).
//! - `ML-DSA-65` (FIPS 204) للتوقيع الرقمي ما بعد الكمّي مع ربط السياق.

use crate::aead::{SecretKey, constant_time_eq};
use crate::hkdf::Prk;
pub use ml_dsa::{EncodedSignature, MlDsa65, Signature};
use ml_dsa::{ExpandedSigningKey, Generate, SigningKey, VerifyingKey, common::getrandom::SysRng};
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};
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

/// معامِلات وحسابات حقل ومنحنى `NIST P-256` (`secp256r1` — FIPS 186-4) بتمثيل 4 أطراف `u64`
/// (Little-Endian) خالية من التفرّعات (`Branchless Constant-Time`):
/// - ضرب 64-bit موسَّع عبر `u128` (16 عملية ضرب).
/// - اختزال Solinas السريع للعدد الأولي `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (FIPS 186-4 §D.2.3).
/// - اختزال واختيار معياري ثابت الزمن عبر `subtle::ConditionallySelectable`.
/// - سلسلة جمع ثابتة (`Fixed Addition Chain`) للأس `(p + 1) / 4` بـ 253 تربيعًا و7 عمليات ضرب فقط.
mod p256_field {
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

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

    #[inline(always)]
    const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
        let ret = (a as u128) + (b as u128) + (carry as u128);
        (ret as u64, (ret >> 64) as u64)
    }

    #[inline(always)]
    const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
        let ret = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
        (ret as u64, (ret >> 127) as u64)
    }

    #[inline(always)]
    const fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
        let ret = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
        (ret as u64, (ret >> 64) as u64)
    }

    #[inline(always)]
    fn ct_select(a: &[u64; 4], b: &[u64; 4], choice: Choice) -> [u64; 4] {
        [
            u64::conditional_select(&a[0], &b[0], choice),
            u64::conditional_select(&a[1], &b[1], choice),
            u64::conditional_select(&a[2], &b[2], choice),
            u64::conditional_select(&a[3], &b[3], choice),
        ]
    }

    #[inline(always)]
    fn sub_raw_borrow(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
        let (d0, borrow) = sbb(a[0], b[0], 0);
        let (d1, borrow) = sbb(a[1], b[1], borrow);
        let (d2, borrow) = sbb(a[2], b[2], borrow);
        let (d3, borrow) = sbb(a[3], b[3], borrow);
        ([d0, d1, d2, d3], borrow)
    }

    /// يطرح `P` بزمن ثابت إذا كان `(carry, a) >= P`؛ يفترض `(carry, a) < 2*P`.
    #[inline(always)]
    fn sub_p_if_ge(a: &[u64; 4], carry: u64) -> [u64; 4] {
        let (diff, borrow) = sub_raw_borrow(a, &P);
        let (_, underflow) = sbb(carry, borrow, 0);
        ct_select(&diff, a, Choice::from(underflow as u8))
    }

    /// يحوّل 32 بايت Big-Endian إلى 4 أطراف `u64` مع [`Choice`] يساوي `1` إذا وفقط إذا كان `x < p`.
    fn from_be_bytes(bytes: &[u8; 32]) -> ([u64; 4], Choice) {
        let limbs = [
            u64::from_be_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            u64::from_be_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            u64::from_be_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
        ];
        let (_, borrow) = sub_raw_borrow(&limbs, &P);
        (limbs, Choice::from(borrow as u8))
    }

    #[inline(always)]
    fn add_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let (s0, carry) = adc(a[0], b[0], 0);
        let (s1, carry) = adc(a[1], b[1], carry);
        let (s2, carry) = adc(a[2], b[2], carry);
        let (s3, carry) = adc(a[3], b[3], carry);
        sub_p_if_ge(&[s0, s1, s2, s3], carry)
    }

    #[inline(always)]
    fn sub_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let (diff, borrow) = sub_raw_borrow(a, b);
        let (p0, carry) = adc(diff[0], P[0], 0);
        let (p1, carry) = adc(diff[1], P[1], carry);
        let (p2, carry) = adc(diff[2], P[2], carry);
        let (p3, _) = adc(diff[3], P[3], carry);
        ct_select(&diff, &[p0, p1, p2, p3], Choice::from(borrow as u8))
    }

    /// ضرب 256×256-bit موسَّع بـ 16 عملية ضرب `u64 -> u128` بلا أي تفرّع.
    fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
        let (r0, carry) = mac(0, a[0], b[0], 0);
        let (r1, carry) = mac(0, a[0], b[1], carry);
        let (r2, carry) = mac(0, a[0], b[2], carry);
        let (r3, r4) = mac(0, a[0], b[3], carry);

        let (r1, carry) = mac(r1, a[1], b[0], 0);
        let (r2, carry) = mac(r2, a[1], b[1], carry);
        let (r3, carry) = mac(r3, a[1], b[2], carry);
        let (r4, r5) = mac(r4, a[1], b[3], carry);

        let (r2, carry) = mac(r2, a[2], b[0], 0);
        let (r3, carry) = mac(r3, a[2], b[1], carry);
        let (r4, carry) = mac(r4, a[2], b[2], carry);
        let (r5, r6) = mac(r5, a[2], b[3], carry);

        let (r3, carry) = mac(r3, a[3], b[0], 0);
        let (r4, carry) = mac(r4, a[3], b[1], carry);
        let (r5, carry) = mac(r5, a[3], b[2], carry);
        let (r6, r7) = mac(r6, a[3], b[3], carry);

        [r0, r1, r2, r3, r4, r5, r6, r7]
    }

    #[inline(always)]
    const fn pack(lo: u32, hi: u32) -> u64 {
        (lo as u64) | ((hi as u64) << 32)
    }

    /// اختزال Solinas السريع وفق FIPS 186-4 §D.2.3 لناتج ضرب 512-bit معياريًا modulo `p`.
    fn solinas_reduce(t: &[u64; 8]) -> [u64; 4] {
        let c0 = t[0] as u32;
        let c1 = (t[0] >> 32) as u32;
        let c2 = t[1] as u32;
        let c3 = (t[1] >> 32) as u32;
        let c4 = t[2] as u32;
        let c5 = (t[2] >> 32) as u32;
        let c6 = t[3] as u32;
        let c7 = (t[3] >> 32) as u32;
        let c8 = t[4] as u32;
        let c9 = (t[4] >> 32) as u32;
        let c10 = t[5] as u32;
        let c11 = (t[5] >> 32) as u32;
        let c12 = t[6] as u32;
        let c13 = (t[6] >> 32) as u32;
        let c14 = t[7] as u32;
        let c15 = (t[7] >> 32) as u32;

        // كل حد أصغر من 2^256 < 2*p، لذا يكفي sub_p_if_ge(&term, 0) واحد لاختزاله إلى [0, p).
        let s1 = sub_p_if_ge(&[pack(c0, c1), pack(c2, c3), pack(c4, c5), pack(c6, c7)], 0);
        let s2 = sub_p_if_ge(&[0, pack(0, c11), pack(c12, c13), pack(c14, c15)], 0);
        let s3 = sub_p_if_ge(&[0, pack(0, c12), pack(c13, c14), pack(c15, 0)], 0);
        let s4 = sub_p_if_ge(&[pack(c8, c9), pack(c10, 0), 0, pack(c14, c15)], 0);
        let s5 = sub_p_if_ge(
            &[pack(c9, c10), pack(c11, c13), pack(c14, c15), pack(c13, c8)],
            0,
        );
        let d1 = sub_p_if_ge(&[pack(c11, c12), pack(c13, 0), 0, pack(c8, c10)], 0);
        let d2 = sub_p_if_ge(&[pack(c12, c13), pack(c14, c15), 0, pack(c9, c11)], 0);
        let d3 = sub_p_if_ge(
            &[pack(c13, c14), pack(c15, c8), pack(c9, c10), pack(0, c12)],
            0,
        );
        let d4 = sub_p_if_ge(
            &[pack(c14, c15), pack(0, c9), pack(c10, c11), pack(0, c13)],
            0,
        );

        let mut acc = s1;
        acc = add_mod(&acc, &s2);
        acc = add_mod(&acc, &s2);
        acc = add_mod(&acc, &s3);
        acc = add_mod(&acc, &s3);
        acc = add_mod(&acc, &s4);
        acc = add_mod(&acc, &s5);
        acc = sub_mod(&acc, &d1);
        acc = sub_mod(&acc, &d2);
        acc = sub_mod(&acc, &d3);
        acc = sub_mod(&acc, &d4);
        acc
    }

    pub(super) fn mul_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        solinas_reduce(&mul_wide(a, b))
    }

    #[inline(always)]
    fn sq_mod(a: &[u64; 4]) -> [u64; 4] {
        mul_mod(a, a)
    }

    #[inline(always)]
    fn sq_n(mut a: [u64; 4], n: usize) -> [u64; 4] {
        for _ in 0..n {
            a = sq_mod(&a);
        }
        a
    }

    /// سلسلة جمع ثابتة (`Fixed Addition Chain`) تحسب `x^((p + 1) / 4) mod p` بـ 253 تربيعًا و7 ضربات فقط:
    /// `(p + 1) / 4 = ((2^32 - 1) * 2^222) + 2^190 + 2^94`.
    pub(super) fn pow_sqrt_exp(x: &[u64; 4]) -> [u64; 4] {
        let t2 = mul_mod(&sq_mod(x), x); // x^(2^2 - 1)
        let t4 = mul_mod(&sq_n(t2, 2), &t2); // x^(2^4 - 1)
        let t8 = mul_mod(&sq_n(t4, 4), &t4); // x^(2^8 - 1)
        let t16 = mul_mod(&sq_n(t8, 8), &t8); // x^(2^16 - 1)
        let t32 = mul_mod(&sq_n(t16, 16), &t16); // x^(2^32 - 1)

        let r = mul_mod(&sq_n(t32, 32), x); // x^((2^32 - 1) * 2^32 + 1)
        let r = mul_mod(&sq_n(r, 96), x); // x^((2^32 - 1) * 2^128 + 2^96 + 1)
        sq_n(r, 94) // x^((2^32 - 1) * 2^222 + 2^190 + 2^94)
    }

    fn curve_rhs(x: &[u64; 4]) -> [u64; 4] {
        let x2 = sq_mod(x);
        let x3 = mul_mod(&x2, x);
        let two_x = add_mod(x, x);
        let three_x = add_mod(&two_x, x);
        let x3_minus_3x = sub_mod(&x3, &three_x);
        add_mod(&x3_minus_3x, &B)
    }

    pub(super) fn is_valid_uncompressed(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> bool {
        let (x, x_ok) = from_be_bytes(x_bytes);
        let (y, y_ok) = from_be_bytes(y_bytes);
        let lhs = sq_mod(&y);
        let rhs = curve_rhs(&x);
        bool::from(x_ok & y_ok & lhs.ct_eq(&rhs))
    }

    pub(super) fn is_valid_compressed(x_bytes: &[u8; 32]) -> bool {
        let (x, x_ok) = from_be_bytes(x_bytes);
        let rhs = curve_rhs(&x);
        let y = pow_sqrt_exp(&rhs);
        let y2 = sq_mod(&y);
        bool::from(x_ok & y2.ct_eq(&rhs))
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
///   عبر [`Prk`] (`ZeroizeOnDrop`) و[`SecretKey::try_from_writer`].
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

        let prk = Prk::extract(&rfc_salt, &[&rfc_ikm]).unwrap();
        let mut rfc_okm = Zeroizing::new([0u8; 32]);
        prk.expand_into(&[&rfc_info[..]], &mut rfc_okm).unwrap();
        assert!(constant_time_eq(rfc_okm.as_slice(), &expected_rfc_okm));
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
        // x = p (حدّ العدد الأولي بالضبط) مضغوطًا وغير مضغوط -> مرفوض
        let p_bytes: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
        ];
        let compressed_x_eq_p = p256_compressed_point(0x02, &p_bytes);
        let uncompressed_x_eq_p = p256_uncompressed_point(&p_bytes, &P256_GY);
        // x = 1 ليس لـ (1^3 - 3 + b) جذر تربيعي في F_p
        let mut x_off_curve = [0u8; 32];
        x_off_curve[31] = 1;
        let compressed_off_curve = p256_compressed_point(0x02, &x_off_curve);

        let invalid_cases: [&[u8]; 17] = [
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
            &compressed_x_eq_p,
            &uncompressed_x_eq_p,
        ];
        for invalid in invalid_cases {
            assert_eq!(
                SecP256r1PublicKey::try_from_sec1_bytes(invalid).unwrap_err(),
                PqcError::InvalidSecP256r1PublicKey
            );
        }

        // التحقق من Solinas reduction وسلسلة الجمع الثابتة عند (p - 1)^2 ≡ 1 (mod p)
        let p_minus_1: [u64; 4] = [
            0xFFFF_FFFF_FFFF_FFFE,
            0x0000_0000_FFFF_FFFF,
            0x0000_0000_0000_0000,
            0xFFFF_FFFF_0000_0001,
        ];
        assert_eq!(p256_field::mul_mod(&p_minus_1, &p_minus_1), [1, 0, 0, 0]);
        assert_eq!(p256_field::pow_sqrt_exp(&[1, 0, 0, 0]), [1, 0, 0, 0]);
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

        // derive_hybrid_session_key_with_roles يرفض السرّ المشترك الصفري أو أي مفتاح عام صفري لـ X25519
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

        // مع SecP256r1MlKem768 يبقى فحص RFC 7748 خاصًا بـ X25519 فقط
        let p256_init_raw = p256_compressed_point(0x02, &P256_GX);
        let p256_resp_raw = p256_compressed_point(0x03, &P256_2GX);
        let p256_init = SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_raw).unwrap();
        let p256_resp = SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_raw).unwrap();
        assert!(
            derive_hybrid_session_key_with_roles(
                &zero,
                &pqc_ss,
                b"SecP256r1-MLKEM768-v1",
                HybridKeyBinding::SecP256r1MlKem768 {
                    initiator_public: p256_init,
                    responder_public: p256_resp,
                    kem_ciphertext: kem_ct_typed,
                    transcript_context: b"ctx",
                },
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
        let mut altered_ct = kem_ct;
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
        use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
        use sha2::Sha256;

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
        use hmac::{
            Hmac,
            digest::{
                CtOutput,
                block_api::{Buffer, CoreProxy},
            },
        };
        use rl_test_utils::assert_zeroize_on_drop;
        use sha2::Sha256;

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
