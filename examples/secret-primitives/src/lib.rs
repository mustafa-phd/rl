#![forbid(unsafe_code)]

//! بدائيات نظافة الأسرار المشتركة عبر حزم الأمان في مساحة العمل (المستويات 5 و 6 و 9 و 11).
//!
//! توفّر هذه الحزمة الخفيفة أغلفة قياسية تحت `#![forbid(unsafe_code)]` بالاعتماد على `zeroize`
//! و `subtle` فقط (دون أي تبعيات شبكة أو تسلسل أو تشفير ما بعد كمّي)، بحيث تُفرض ثلاث ضمانات
//! على مستوى نظام الأنواع:
//! - التصفير التلقائي عند التحرير (`Zeroize` و `ZeroizeOnDrop`).
//! - حجب القيم الخام في `fmt::Debug` (`[REDACTED]`) لمنع التسريب في السجلات.
//! - المقارنة ثابتة الزمن عبر `subtle::ConstantTimeEq` مع حجب `PartialEq` القصير-الدائرة على أغلفة
//!   الأسرار الخام، وتنفيذ `PartialEq` على [`CtDigest32`] حصريًا عبر `subtle::ConstantTimeEq`.
//!
//! # منع المقارنة قصيرة الدائرة (`==`) وقت الترجمة على الأغلفة الخام
//!
//! ```compile_fail,E0369
//! use secret_primitives::SecretKeyBytes;
//!
//! let a = SecretKeyBytes::new([0x11u8; 32]);
//! let b = SecretKeyBytes::new([0x11u8; 32]);
//! // ❌ لا يُترجم: SecretKeyBytes لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::SecretBuffer;
//!
//! let a = SecretBuffer::new(b"secret".to_vec());
//! let b = SecretBuffer::new(b"secret".to_vec());
//! // ❌ لا يُترجم: SecretBuffer لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::SecretString;
//!
//! let a = SecretString::new("token-1");
//! let b = SecretString::new("token-1");
//! // ❌ لا يُترجم: SecretString لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::Secret;
//!
//! let a = Secret::new("token-1".to_string());
//! let b = Secret::new("token-1".to_string());
//! // ❌ لا يُترجم: Secret لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::MinLenSecret;
//!
//! let a = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
//! let b = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
//! // ❌ لا يُترجم: MinLenSecret لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```

use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// مقارنة ثابتة الزمن لشريحتَي بايت عبر `subtle::ConstantTimeEq`.
///
/// تمنع تسريب البايتات عبر قياس زمن الاستجابة (Timing Side-Channel).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// غلاف عام آمن للأسرار القابلة للتصفير (`T: Zeroize`) يمنع تسريبها في `Debug`/`Display`
/// ويصفّرها تلقائيًا عند الإسقاط (`ZeroizeOnDrop`)، مع منع المقارنة قصيرة الدائرة (`==`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// يغلّف قيمة سرية لحمايتها من التسريب العرضي في `Debug`/`Display`.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// وصول صريح ومقصود إلى القيمة السرية عند الحاجة فقط.
    pub fn expose_secret(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// مصفوفة بايتات سرية ثابتة الطول (`N` بايت) تُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`)،
/// وتحجب محتواها في `Debug`، وتُقارن فقط بزمن ثابت عبر [`ConstantTimeEq`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKeyBytes<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> SecretKeyBytes<N> {
    /// ينشئ مفتاحًا سريًا ثابت الطول محميًا بـ `ZeroizeOnDrop`.
    pub const fn new(bytes: [u8; N]) -> Self {
        Self { bytes }
    }

    /// يهيّئ `[0u8; N]` في الموضع ويملؤه دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; N])) -> Self {
        let mut key = Self { bytes: [0u8; N] };
        fill(&mut key.bytes);
        key
    }

    /// يهيّئ `[0u8; N]` في الموضع عبر دالة قد تفشل؛ وعند الفشل تُصفَّر البايتات الجزئية تلقائيًا.
    pub fn try_from_writer<E>(fill: impl FnOnce(&mut [u8; N]) -> Result<(), E>) -> Result<Self, E> {
        let mut key = Self { bytes: [0u8; N] };
        fill(&mut key.bytes)?;
        Ok(key)
    }

    /// يعير مصفوفة البايتات الخام للاستخدام المباشر في بدائيات التشفير دون نسخ.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }

    /// يعير شريحة البايتات الخام.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// يعيد الطول الثابت بالمقدار `N`.
    pub const fn len(&self) -> usize {
        N
    }

    /// يعيد `true` إذا كان الطول `N == 0`.
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

impl<const N: usize> From<[u8; N]> for SecretKeyBytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self::new(bytes)
    }
}

impl<const N: usize> ConstantTimeEq for SecretKeyBytes<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl<const N: usize> fmt::Debug for SecretKeyBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKeyBytes<{N}>([REDACTED])")
    }
}

/// مخزن بايتات سري متغير الطول (مثل النص الواضح بعد فك التشفير أو مواد الجلسة)
/// يصفّر ذاكرته وسعته الاحتياطية تلقائيًا عند التحرير (`ZeroizeOnDrop`)،
/// ويحجب محتواه في `Debug`، ويُقارن بزمن ثابت عبر [`ConstantTimeEq`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBuffer {
    bytes: Vec<u8>,
}

impl SecretBuffer {
    /// ينشئ مخزنًا سريًا بامتلاك `Vec<u8>` مباشرةً دون نسخ إضافي.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// ينشئ مخزنًا سريًا من أي قيمة قابلة للتحويل إلى `Vec<u8>`.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    /// يعير البايتات الخام للاستخدام المباشر دون نسخ.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// يعير البايتات الخام كشريحة `&[u8]`.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// طول المخزن بالبايتات.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl From<Vec<u8>> for SecretBuffer {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl AsRef<[u8]> for SecretBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl ConstantTimeEq for SecretBuffer {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.as_slice().ct_eq(other.bytes.as_slice())
    }
}

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBuffer([REDACTED])")
    }
}

/// خطأ إنشاء [`MinLenSecret`] عندما يكون طول المادة السرية أقل من الحد الأدنى المطلوب `MIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinLenSecretError {
    pub min: usize,
    pub actual: usize,
}

impl fmt::Display for MinLenSecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "secret length {} is shorter than required minimum {}",
            self.actual, self.min
        )
    }
}

impl std::error::Error for MinLenSecretError {}

/// مخزن بايتات سري متغير الطول بحد أدنى مضمون وقت الترجمة (`MIN` بايت، مثل `MinLenSecret<32>`
/// لمفاتيح `HMAC-SHA256`) يُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`)، ويحجب محتواه في `Debug`،
/// ويُقارن فقط بزمن ثابت عبر [`ConstantTimeEq`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MinLenSecret<const MIN: usize> {
    bytes: Vec<u8>,
}

impl<const MIN: usize> MinLenSecret<MIN> {
    /// ينشئ مخزنًا سريًا يضمن طولًا لا يقل عن `MIN` بايت؛ وعند الرفض تُصفَّر البايتات فورًا.
    pub fn try_new(bytes: impl Into<Vec<u8>>) -> Result<Self, MinLenSecretError> {
        let mut bytes = bytes.into();
        if bytes.len() < MIN {
            let actual = bytes.len();
            bytes.zeroize();
            return Err(MinLenSecretError { min: MIN, actual });
        }
        Ok(Self { bytes })
    }

    /// يعير البايتات الخام للاستخدام المباشر دون نسخ.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// يعير البايتات الخام كشريحة `&[u8]`.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// طول المخزن بالبايتات (دائمًا `>= MIN` عند الإنشاء عبر [`Self::try_new`]).
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl<const MIN: usize> AsRef<[u8]> for MinLenSecret<MIN> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const MIN: usize> ConstantTimeEq for MinLenSecret<MIN> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.as_slice().ct_eq(other.bytes.as_slice())
    }
}

impl<const MIN: usize> fmt::Debug for MinLenSecret<MIN> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MinLenSecret<{MIN}>([REDACTED])")
    }
}

/// سلسلة نصية سرية (مثل رموز الاسترداد أو التفعيل) تُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`)،
/// وتحجب محتواها في `Debug`، وتُقارن بزمن ثابت عبر [`ConstantTimeEq`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// ينشئ سلسلة سرية من نص مملوك أو قابل للتحويل إلى `String`.
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// يعير النص السري كشريحة `&str` دون استنساخ.
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// يعير بايتات النص السري.
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    /// طول النص بالبايتات.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// يعيد `true` إذا كانت السلسلة فارغة.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl ConstantTimeEq for SecretString {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.inner.as_bytes().ct_eq(other.inner.as_bytes())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// بصمة أو تجزئة بطول 32 بايت (`HMAC-SHA256` / `SHA-256`) تُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`)،
/// وتحجب محتواها في `Debug`، وتنفّذ `PartialEq` حصريًا عبر [`ConstantTimeEq`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CtDigest32 {
    bytes: [u8; 32],
}

impl CtDigest32 {
    /// ينشئ بصمة ثابتة الزمن بطول 32 بايت.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// يهيّئ `[0u8; 32]` في الموضع ويملؤه مباشرةً دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; 32])) -> Self {
        let mut digest = Self { bytes: [0u8; 32] };
        fill(&mut digest.bytes);
        digest
    }

    /// يعير مصفوفة البصمة بطول 32 بايت.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// يعير شريحة البصمة.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<[u8; 32]> for CtDigest32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self::new(bytes)
    }
}

impl ConstantTimeEq for CtDigest32 {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for CtDigest32 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CtDigest32 {}

impl Hash for CtDigest32 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl fmt::Debug for CtDigest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CtDigest32([REDACTED])")
    }
}

mod sealed {
    pub trait SealedNonceDomain {}
}

/// وسم نطاق مختوم لقيم الـ `Nonce` أحادية الاستخدام يمنع خلط قيم `Nonce` بين البروتوكولات
/// المختلفة وقت الترجمة، ويمنع الحزم الخارجية من اختلاق نطاقات غير مصادَق عليها.
///
/// ```compile_fail,E0277
/// use secret_primitives::NonceDomain;
///
/// struct ExternalNonceDomain;
/// // ❌ خطأ ترجمة E0277: NonceDomain سمة مختومة لا يمكن تنفيذها خارج secret-primitives
/// impl NonceDomain for ExternalNonceDomain {
///     const DEBUG_NAME: &'static str = "ExternalNonce";
/// }
/// ```
pub trait NonceDomain: sealed::SealedNonceDomain {
    /// الاسم المعروض في خرج `Debug` المحجوب.
    const DEBUG_NAME: &'static str;
}

/// نطاق قيم الـ `Nonce` بطول 96-bit (`12` بايت) لتشفير `AES-256-GCM`.
pub struct AesGcmNonceDomain;

impl sealed::SealedNonceDomain for AesGcmNonceDomain {}

impl NonceDomain for AesGcmNonceDomain {
    const DEBUG_NAME: &'static str = "AesGcmNonce";
}

/// نطاق قيم الـ `Nonce` بطول 256-bit (`32` بايت) لرموز `PASETO v4.local`.
pub struct PasetoLocalNonceDomain;

impl sealed::SealedNonceDomain for PasetoLocalNonceDomain {}

impl NonceDomain for PasetoLocalNonceDomain {
    const DEBUG_NAME: &'static str = "PasetoLocalNonce";
}

/// نطاق قيم الـ `Nonce` بطول 128-bit (`16` بايت) لرموز `CSRF` الموقَّعة.
pub struct CsrfNonceDomain;

impl sealed::SealedNonceDomain for CsrfNonceDomain {}

impl NonceDomain for CsrfNonceDomain {
    const DEBUG_NAME: &'static str = "CsrfNonce";
}

/// قيمة `Nonce` أفينية أحادية الاستخدام (غير قابلة للنسخ `Copy` ولا للاستنساخ `Clone`)
/// ومفصولة بالنطاق عبر `PhantomData<fn() -> Domain>`، تُصفَّر تلقائيًا عند الإسقاط (`ZeroizeOnDrop`)
/// وتحجب بايتاتها في `Debug`.
///
/// # منع إعادة استخدام الـ `Nonce` بعد النقل وقت الترجمة (`E0382`)
///
/// ```compile_fail,E0382
/// use secret_primitives::AesGcmNonce;
///
/// fn seal_once(_nonce: AesGcmNonce) {}
///
/// let nonce = AesGcmNonce::from_bytes([0x01u8; 12]);
/// seal_once(nonce);
/// // ❌ خطأ ترجمة E0382: تم استهلاك الـ Nonce بالنقل ولا يمكن إعادة استخدامه
/// seal_once(nonce);
/// ```
///
/// # منع خلط نطاقات الـ `Nonce` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use secret_primitives::{AesGcmNonceDomain, CsrfNonce, OneTimeNonce};
///
/// fn take_csrf(_nonce: CsrfNonce) {}
///
/// let wrong_domain: OneTimeNonce<16, AesGcmNonceDomain> = OneTimeNonce::from_bytes([0x02u8; 16]);
/// // ❌ خطأ ترجمة E0308: نفس الطول (16 بايت) لكن نطاق مختلف يمنع التمرير العابر للنطاقات
/// take_csrf(wrong_domain);
/// ```
///
/// # منع الاستنساخ (`Clone`) وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::PasetoLocalNonce;
///
/// let nonce = PasetoLocalNonce::from_bytes([0x03u8; 32]);
/// // ❌ خطأ ترجمة E0599: OneTimeNonce لا يطبّق Clone لمنع تكرار الـ Nonce
/// let _dup = nonce.clone();
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OneTimeNonce<const N: usize, Domain: NonceDomain> {
    bytes: [u8; N],
    #[zeroize(skip)]
    _domain: PhantomData<fn() -> Domain>,
}

impl<const N: usize, Domain: NonceDomain> OneTimeNonce<N, Domain> {
    /// ينشئ `Nonce` أحادي الاستخدام من مصفوفة بايتات محددة (مفيد للاختبارات الحتمية ومتجهات RFC).
    pub const fn from_bytes(bytes: [u8; N]) -> Self {
        Self {
            bytes,
            _domain: PhantomData,
        }
    }

    /// مرادف مختصر لـ [`Self::from_bytes`].
    pub const fn new(bytes: [u8; N]) -> Self {
        Self::from_bytes(bytes)
    }

    /// يهيّئ `[0u8; N]` في الموضع ويملؤه دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; N])) -> Self {
        let mut nonce = Self {
            bytes: [0u8; N],
            _domain: PhantomData,
        };
        fill(&mut nonce.bytes);
        nonce
    }

    /// يهيّئ `[0u8; N]` في الموضع عبر دالة قد تفشل (مثل `getrandom::fill`)؛
    /// وعند الفشل تُصفَّر البايتات الجزئية تلقائيًا عبر `ZeroizeOnDrop`.
    pub fn try_from_writer<E>(fill: impl FnOnce(&mut [u8; N]) -> Result<(), E>) -> Result<Self, E> {
        let mut nonce = Self {
            bytes: [0u8; N],
            _domain: PhantomData,
        };
        fill(&mut nonce.bytes)?;
        Ok(nonce)
    }

    /// يعير مصفوفة البايتات الخام للقراءة داخل دوال التشفير أو التحقق دون نسخ.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }

    /// يعير شريحة البايتات الخام.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// يعيد الطول الثابت بالمقدار `N`.
    pub const fn len(&self) -> usize {
        N
    }

    /// يعيد `true` إذا كان الطول `N == 0`.
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

impl<const N: usize, Domain: NonceDomain> ConstantTimeEq for OneTimeNonce<N, Domain> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl<const N: usize, Domain: NonceDomain> fmt::Debug for OneTimeNonce<N, Domain> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}([REDACTED])", Domain::DEBUG_NAME)
    }
}

/// قيمة `Nonce` أفينية بطول 12 بايت (96-bit) لتشفير `AES-256-GCM`.
pub type AesGcmNonce = OneTimeNonce<12, AesGcmNonceDomain>;

/// قيمة `Nonce` أفينية بطول 32 بايت (256-bit) لرموز `PASETO v4.local`.
pub type PasetoLocalNonce = OneTimeNonce<32, PasetoLocalNonceDomain>;

/// قيمة `Nonce` أفينية بطول 16 بايت (128-bit) لرموز `CSRF` الموقَّعة.
pub type CsrfNonce = OneTimeNonce<16, CsrfNonceDomain>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    use rl_test_utils::assert_zeroize_on_drop;

    #[test]
    fn all_secret_primitives_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<SecretKeyBytes<16>>();
        assert_zeroize_on_drop::<SecretKeyBytes<32>>();
        assert_zeroize_on_drop::<SecretBuffer>();
        assert_zeroize_on_drop::<MinLenSecret<32>>();
        assert_zeroize_on_drop::<SecretString>();
        assert_zeroize_on_drop::<Secret<String>>();
        assert_zeroize_on_drop::<CtDigest32>();
        assert_zeroize_on_drop::<AesGcmNonce>();
        assert_zeroize_on_drop::<PasetoLocalNonce>();
        assert_zeroize_on_drop::<CsrfNonce>();
    }

    #[test]
    fn constant_time_eq_compares_slices_accurately() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-tag-123", b"secret-tag-123"));
        assert!(!constant_time_eq(b"secret-tag-123", b"secret-tag-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn generic_secret_redacts_debug_display_and_zeroizes() {
        let mut secret = Secret::new("sk_live_very_secret_token".to_string());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose_secret(), "sk_live_very_secret_token");
        secret.zeroize();
        assert!(secret.expose_secret().is_empty());
    }

    #[test]
    fn secret_key_bytes_redacts_debug_zeroizes_and_compares_constant_time() {
        let mut key_a = SecretKeyBytes::new([0xABu8; 32]);
        let key_b = SecretKeyBytes::from([0xABu8; 32]);
        let mut diff_bytes = [0xABu8; 32];
        diff_bytes[31] ^= 0x01;
        let key_c = SecretKeyBytes::from_writer(|out| out.copy_from_slice(&diff_bytes));

        assert_eq!(key_a.len(), 32);
        assert!(!key_a.is_empty());
        assert!(bool::from(key_a.ct_eq(&key_b)));
        assert!(!bool::from(key_a.ct_eq(&key_c)));

        let rendered = format!("{key_a:?}");
        assert_eq!(rendered, "SecretKeyBytes<32>([REDACTED])");
        assert!(!rendered.contains("171"));
        assert!(!rendered.contains("AB"));

        key_a.zeroize();
        assert_eq!(key_a.as_bytes(), &[0u8; 32]);

        let err_res: Result<SecretKeyBytes<32>, &str> = SecretKeyBytes::try_from_writer(|out| {
            out[0] = 0xFF;
            Err("kdf failure")
        });
        assert_eq!(err_res.unwrap_err(), "kdf failure");
    }

    #[test]
    fn secret_buffer_redacts_debug_zeroizes_and_compares_constant_time() {
        let mut buf_a = SecretBuffer::from_bytes(b"super-secret-plaintext".to_vec());
        let buf_b = SecretBuffer::from(b"super-secret-plaintext".to_vec());
        let buf_c = SecretBuffer::new(b"other-plaintext-buffer".to_vec());

        assert_eq!(buf_a.len(), 22);
        assert!(!buf_a.is_empty());
        assert_eq!(buf_a.as_ref(), b"super-secret-plaintext");
        assert!(bool::from(buf_a.ct_eq(&buf_b)));
        assert!(!bool::from(buf_a.ct_eq(&buf_c)));

        let rendered = format!("{buf_a:?}");
        assert_eq!(rendered, "SecretBuffer([REDACTED])");
        assert!(!rendered.contains("super-secret"));

        buf_a.zeroize();
        assert!(buf_a.is_empty());
        assert_eq!(buf_a.len(), 0);
    }

    #[test]
    fn secret_string_redacts_debug_zeroizes_and_compares_constant_time() {
        let mut s_a = SecretString::new("pr:42:top-secret-token");
        let s_b = SecretString::from("pr:42:top-secret-token");
        let s_c = SecretString::from("pr:42:different-token!".to_string());

        assert_eq!(s_a.as_str(), "pr:42:top-secret-token");
        assert_eq!(s_a.len(), 22);
        assert!(!s_a.is_empty());
        assert!(bool::from(s_a.ct_eq(&s_b)));
        assert!(!bool::from(s_a.ct_eq(&s_c)));

        let rendered = format!("{s_a:?}");
        assert_eq!(rendered, "SecretString([REDACTED])");
        assert!(!rendered.contains("top-secret-token"));

        s_a.zeroize();
        assert!(s_a.is_empty());
        assert_eq!(s_a.as_str(), "");
    }

    #[test]
    fn ct_digest32_redacts_debug_zeroizes_and_uses_constant_time_equality() {
        let mut d_a = CtDigest32::new([0x5Cu8; 32]);
        let d_b = CtDigest32::from([0x5Cu8; 32]);
        let d_writer = CtDigest32::from_writer(|out| out.fill(0x5C));
        assert_eq!(d_a, d_writer);
        let mut diff = [0x5Cu8; 32];
        diff[0] ^= 0x01;
        let d_c = CtDigest32::new(diff);

        assert!(bool::from(d_a.ct_eq(&d_b)));
        assert!(!bool::from(d_a.ct_eq(&d_c)));
        assert_eq!(d_a, d_b);
        assert_ne!(d_a, d_c);

        let mut set = HashSet::new();
        assert!(set.insert(d_a.clone()));
        assert!(!set.insert(d_b));
        assert!(set.contains(&d_a));
        assert!(!set.contains(&d_c));

        let rendered = format!("{d_a:?}");
        assert_eq!(rendered, "CtDigest32([REDACTED])");
        assert!(!rendered.contains("92"));
        assert!(!rendered.contains("5C"));

        d_a.zeroize();
        assert_eq!(d_a.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn one_time_nonce_redacts_debug_zeroizes_and_supports_writers() {
        let mut aes_a = AesGcmNonce::from_bytes([0x42u8; 12]);
        let aes_b = AesGcmNonce::from_writer(|out| out.fill(0x42));
        let aes_c = AesGcmNonce::try_from_writer::<&str>(|out| {
            out.fill(0x43);
            Ok(())
        })
        .unwrap();

        assert_eq!(aes_a.len(), 12);
        assert!(!aes_a.is_empty());
        assert_eq!(aes_a.as_slice(), &[0x42u8; 12]);
        assert!(bool::from(aes_a.ct_eq(&aes_b)));
        assert!(!bool::from(aes_a.ct_eq(&aes_c)));

        let rendered = format!("{aes_a:?}");
        assert_eq!(rendered, "AesGcmNonce([REDACTED])");
        assert!(!rendered.contains("66"));
        assert!(!rendered.contains("42"));

        aes_a.zeroize();
        assert_eq!(aes_a.as_bytes(), &[0u8; 12]);

        let paseto = PasetoLocalNonce::new([0x11u8; 32]);
        assert_eq!(paseto.len(), 32);
        assert_eq!(format!("{paseto:?}"), "PasetoLocalNonce([REDACTED])");

        let csrf = CsrfNonce::new([0x22u8; 16]);
        assert_eq!(csrf.len(), 16);
        assert_eq!(format!("{csrf:?}"), "CsrfNonce([REDACTED])");

        let err_res: Result<CsrfNonce, &str> = CsrfNonce::try_from_writer(|out| {
            out[0] = 0xFF;
            Err("rng failure")
        });
        assert_eq!(err_res.unwrap_err(), "rng failure");
    }

    #[test]
    fn min_len_secret_enforces_lower_bound_redacts_debug_and_zeroizes() {
        assert_eq!(
            MinLenSecret::<32>::try_new(b"".as_slice()).unwrap_err(),
            MinLenSecretError { min: 32, actual: 0 }
        );
        assert_eq!(
            MinLenSecret::<32>::try_new(vec![0xAAu8; 31]).unwrap_err(),
            MinLenSecretError {
                min: 32,
                actual: 31
            }
        );

        let mut key_32 = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
        let key_32_same = MinLenSecret::<32>::try_new(vec![0x11u8; 32]).unwrap();
        let key_131 = MinLenSecret::<32>::try_new(vec![0xAAu8; 131]).unwrap();

        assert_eq!(key_32.len(), 32);
        assert!(!key_32.is_empty());
        assert_eq!(key_32.as_bytes(), &[0x11u8; 32]);
        assert_eq!(key_32.as_ref(), &[0x11u8; 32]);
        assert_eq!(key_131.len(), 131);
        assert!(bool::from(key_32.ct_eq(&key_32_same)));
        assert!(!bool::from(key_32.ct_eq(&key_131)));

        let rendered = format!("{key_32:?}");
        assert_eq!(rendered, "MinLenSecret<32>([REDACTED])");
        assert!(!rendered.contains("17"));

        key_32.zeroize();
        assert!(key_32.is_empty());
        assert_eq!(key_32.len(), 0);
    }
}
