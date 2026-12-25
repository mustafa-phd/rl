#![forbid(unsafe_code)]

//! بدائيات نظافة الأسرار المشتركة عبر حزم الأمان في مساحة العمل (المستويات 5 و 6 و 9 و 11).
//!
//! توفّر هذه الحزمة الخفيفة أغلفة قياسية تحت `#![forbid(unsafe_code)]` بالاعتماد على `zeroize`
//! و `subtle` و `getrandom` (مع `hmac` و `sha2` اختياريًا تحت ميزة `hmac-framing`، دون أي
//! تبعيات شبكة أو تسلسل أو تشفير ما بعد كمّي)، بحيث تُفرض ثلاث ضمانات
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

#[cfg(feature = "hmac-framing")]
pub mod hmac_framing;

use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
pub use subtle::Choice;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
pub use zeroize::ZeroizeOnDrop;

/// مقارنة ثابتة الزمن لشريحتَي بايت عبر `subtle::ConstantTimeEq` تُعيد [`Choice`] دون تفريع مبكر.
///
/// تتيح تركيب عدة شروط سرية بعمليات البت (`&` / `|`) قبل التحويل النهائي إلى `bool`
/// لمنع تسريب نتائج المقارنة الوسيطة عبر الدائرة القصيرة (`&&` / `||`).
pub fn constant_time_eq_choice(a: &[u8], b: &[u8]) -> Choice {
    a.ct_eq(b)
}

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
///
/// لا يطبّق `Zeroize` علنًا عمدًا حتى لا يتمكّن المستدعي من تفريغ البايتات إلى طول `0`
/// مع بقاء القيمة حيةً في النطاق (مما يكسر ثابت `len() >= MIN`)؛ بدلًا من ذلك يُصفَّر
/// المخزن حتميًا عند الإسقاط عبر `Drop` ووسم `ZeroizeOnDrop`.
///
/// # منع استدعاء `zeroize()` على `MinLenSecret` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::MinLenSecret;
/// use zeroize::Zeroize;
///
/// let mut key = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
/// // ❌ خطأ ترجمة E0599: MinLenSecret لا يطبّق Zeroize لمنع تفريغ المفتاح إلى 0 بايت وهو حي
/// key.zeroize();
/// ```
pub struct MinLenSecret<const MIN: usize> {
    bytes: Vec<u8>,
}

impl<const MIN: usize> Drop for MinLenSecret<MIN> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl<const MIN: usize> ZeroizeOnDrop for MinLenSecret<MIN> {}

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

/// وسم نطاق مختوم لقيم الـ `Nonce` يثبّت طول البايتات (`LEN` و`Bytes`) وقت الترجمة ويمنع
/// خلط قيم `Nonce` بين البروتوكولات المختلفة، كما يمنع الحزم الخارجية من اختلاق نطاقات غير مصادَق عليها.
///
/// ```compile_fail,E0277
/// use secret_primitives::NonceDomain;
///
/// struct ExternalNonceDomain;
/// // ❌ خطأ ترجمة E0277: NonceDomain سمة مختومة لا يمكن تنفيذها خارج secret-primitives
/// impl NonceDomain for ExternalNonceDomain {
///     const LEN: usize = 12;
///     type Bytes = [u8; 12];
///     const DEBUG_NAME: &'static str = "ExternalNonce";
/// }
/// ```
pub trait NonceDomain: sealed::SealedNonceDomain {
    /// الطول الثابت بالبايتات لقيم الـ `Nonce` في هذا النطاق.
    const LEN: usize;
    /// نوع مصفوفة البايتات الثابتة المرتبطة بهذا النطاق (تُحسم وقت الترجمة بلا `generic_const_exprs`).
    type Bytes: AsRef<[u8]> + AsMut<[u8]> + Default + Zeroize;
    /// الاسم المعروض في خرج `Debug` المحجوب.
    const DEBUG_NAME: &'static str;
}

/// نطاق قيم الـ `Nonce` بطول 96-bit (`12` بايت) لتشفير `AES-256-GCM` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use secret_primitives::AesGcmNonceDomain;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = AesGcmNonceDomain(());
/// ```
pub struct AesGcmNonceDomain(());

impl sealed::SealedNonceDomain for AesGcmNonceDomain {}

impl NonceDomain for AesGcmNonceDomain {
    const LEN: usize = 12;
    type Bytes = [u8; 12];
    const DEBUG_NAME: &'static str = "AesGcmNonce";
}

/// نطاق قيم الـ `Nonce` بطول 256-bit (`32` بايت) لرموز `PASETO v4.local` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use secret_primitives::PasetoLocalNonceDomain;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = PasetoLocalNonceDomain(());
/// ```
pub struct PasetoLocalNonceDomain(());

impl sealed::SealedNonceDomain for PasetoLocalNonceDomain {}

impl NonceDomain for PasetoLocalNonceDomain {
    const LEN: usize = 32;
    type Bytes = [u8; 32];
    const DEBUG_NAME: &'static str = "PasetoLocalNonce";
}

/// نطاق قيم الـ `Nonce` بطول 128-bit (`16` بايت) لرموز `CSRF` الموقَّعة (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use secret_primitives::CsrfNonceDomain;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = CsrfNonceDomain(());
/// ```
pub struct CsrfNonceDomain(());

impl sealed::SealedNonceDomain for CsrfNonceDomain {}

impl NonceDomain for CsrfNonceDomain {
    const LEN: usize = 16;
    type Bytes = [u8; 16];
    const DEBUG_NAME: &'static str = "CsrfNonce";
}

/// قيمة `Nonce` صادرة (`Outbound`) أفينية أحادية الاستخدام لعمليات الختم والتشفير فقط:
/// - غير قابلة للنسخ (`Copy`) ولا للاستنساخ (`Clone`).
/// - محدّدة الطول والنطاق وقت الترجمة عبر [`NonceDomain::Bytes`].
/// - لا تكشف أي قارئ مستعار (`as_bytes`/`as_slice`)؛ تُستهلك بايتاتها مرة واحدة فقط عبر
///   [`Self::consume_with`] بنطاق إعارة محدود وتُصفَّر فورًا بعد انتهاء الإغلاق.
/// - تُصفَّر تلقائيًا عند الإسقاط (`ZeroizeOnDrop`) وتحجب بايتاتها في `Debug`.
/// - لا تطبّق `Zeroize` علنًا عمدًا حتى لا يتمكّن المستدعي من تصفير `OutboundNonce` حيّ إلى
///   بايتات صفرية (`[0u8; N]`) قبل تمريره إلى واجهات الختم وتكرار nonce صفري؛ بدلًا من ذلك
///   تُصفَّر البايتات حتميًا عند الاستهلاك عبر [`Self::consume_with`] وعند الإسقاط عبر `Drop`
///   ووسم `ZeroizeOnDrop`.
/// - في بناء الإنتاج الافتراضي لا تُنشأ إلا من `CSPRNG` نظام التشغيل ([`Self::generate`])
///   أو من مولّد العدّاد الرتيب المختوم ([`AesGcmNonceCounter`])؛ أما منشئات البايتات
///   الحتمية (`from_bytes` و`new` و`try_from_writer`) فمحجوبة خلف `#[cfg(any(test, feature = "test-vectors"))]`.
///
/// # منع إعادة استخدام الـ `Nonce` بعد النقل وقت الترجمة (`E0382`)
///
/// ```compile_fail,E0382
/// use secret_primitives::{AesGcmNonceDomain, OutboundNonce};
///
/// fn seal_once(nonce: OutboundNonce<AesGcmNonceDomain>) {
///     nonce.consume_with(|bytes| assert_eq!(bytes.len(), 12));
/// }
///
/// let nonce = OutboundNonce::<AesGcmNonceDomain>::generate().unwrap();
/// seal_once(nonce);
/// // ❌ خطأ ترجمة E0382: تم استهلاك OutboundNonce بالنقل ولا يمكن إعادة استخدامه
/// seal_once(nonce);
/// ```
///
/// # منع الاستنساخ (`Clone`) وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::{OutboundNonce, PasetoLocalNonceDomain};
///
/// let nonce = OutboundNonce::<PasetoLocalNonceDomain>::generate().unwrap();
/// // ❌ خطأ ترجمة E0599: OutboundNonce لا يطبّق Clone لمنع تكرار الـ Nonce
/// let _dup = nonce.clone();
/// ```
///
/// # منع استدعاء `zeroize()` على `OutboundNonce` حيّ وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::{AesGcmNonceDomain, OutboundNonce};
/// use zeroize::Zeroize;
///
/// let mut nonce = OutboundNonce::<AesGcmNonceDomain>::generate().unwrap();
/// // ❌ خطأ ترجمة E0599: OutboundNonce لا يطبّق Zeroize لمنع تصفيره إلى [0u8; 12] وهو حي قبل الختم
/// nonce.zeroize();
/// ```
///
/// # منع استنساخ البايتات عبر قارئ مستعار `as_bytes()` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::{AesGcmNonceDomain, OutboundNonce};
///
/// let nonce = OutboundNonce::<AesGcmNonceDomain>::generate().unwrap();
/// // ❌ خطأ ترجمة E0599: OutboundNonce لا يكشف as_bytes() لمنع نسخ البايتات قبل الاستهلاك
/// let _copy = *nonce.as_bytes();
/// ```
///
/// # منع تمرير `InboundNonce` إلى واجهة ختم تتوقع `OutboundNonce` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use secret_primitives::{AesGcmNonceDomain, InboundNonce, OutboundNonce};
///
/// fn seal_once(_nonce: OutboundNonce<AesGcmNonceDomain>) {}
///
/// let inbound = InboundNonce::<AesGcmNonceDomain>::from_bytes([0x05u8; 12]);
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير InboundNonce (الوارد لفك التشفير) إلى دالة ختم
/// seal_once(inbound);
/// ```
///
/// # منع خلط نطاقات الـ `Nonce` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use secret_primitives::{AesGcmNonceDomain, CsrfNonceDomain, OutboundNonce};
///
/// fn take_csrf(_nonce: OutboundNonce<CsrfNonceDomain>) {}
///
/// let wrong_domain = OutboundNonce::<AesGcmNonceDomain>::generate().unwrap();
/// // ❌ خطأ ترجمة E0308: نطاق مختلف يمنع التمرير العابر للنطاقات
/// take_csrf(wrong_domain);
/// ```
#[cfg_attr(
    not(feature = "test-vectors"),
    doc = r#"
# حجب `from_bytes` و`try_from_writer` في بناء الإنتاج الافتراضي (`E0599`)

```compile_fail,E0599
use secret_primitives::{AesGcmNonceDomain, OutboundNonce};

// ❌ خطأ ترجمة E0599: from_bytes محجوب دون ميزة test-vectors
let _ = OutboundNonce::<AesGcmNonceDomain>::from_bytes([0x01u8; 12]);
```

```compile_fail,E0599
use secret_primitives::{AesGcmNonceDomain, OutboundNonce};

// ❌ خطأ ترجمة E0599: try_from_writer محجوب دون ميزة test-vectors
let _ = OutboundNonce::<AesGcmNonceDomain>::try_from_writer(|out| {
    out.fill(0x01);
    Ok::<(), ()>(())
});
```
"#
)]
pub struct OutboundNonce<D: NonceDomain> {
    bytes: D::Bytes,
    _domain: PhantomData<fn() -> D>,
}

impl<D: NonceDomain> OutboundNonce<D> {
    /// ينشئ `OutboundNonce` عشوائيًا من `CSPRNG` نظام التشغيل (`getrandom::fill`)؛
    /// وعند فشل مولّد العشوائية تُصفَّر أي بايتات جزئية تلقائيًا عبر `ZeroizeOnDrop`.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut nonce = Self {
            bytes: D::Bytes::default(),
            _domain: PhantomData,
        };
        getrandom::fill(nonce.bytes.as_mut())?;
        Ok(nonce)
    }

    /// ينشئ `OutboundNonce` من مصفوفة بايتات محددة (متاح فقط للاختبارات ومتجهات `RFC`
    /// تحت `#[cfg(any(test, feature = "test-vectors"))]`).
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn from_bytes(bytes: D::Bytes) -> Self {
        Self {
            bytes,
            _domain: PhantomData,
        }
    }

    /// مرادف مختصر لـ [`Self::from_bytes`] (متاح فقط تحت `#[cfg(any(test, feature = "test-vectors"))]`).
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn new(bytes: D::Bytes) -> Self {
        Self::from_bytes(bytes)
    }

    /// يهيّئ مصفوفة البايتات في الموضع عبر دالة قد تفشل (متاح فقط للاختبارات ومتجهات `RFC`
    /// تحت `#[cfg(any(test, feature = "test-vectors"))]`)؛ وعند الفشل تُصفَّر البايتات تلقائيًا.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn try_from_writer<E>(
        fill: impl FnOnce(&mut D::Bytes) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut nonce = Self {
            bytes: D::Bytes::default(),
            _domain: PhantomData,
        };
        fill(&mut nonce.bytes)?;
        Ok(nonce)
    }

    /// يستهلك الـ `OutboundNonce` بالملكية ويُعير بايتاته مرة واحدة داخل نطاق `f` فقط،
    /// ثم يصفّر المخزن فور انتهاء `f` (وعند أي التفاف مكدس عبر `Drop`).
    pub fn consume_with<R>(mut self, f: impl FnOnce(&D::Bytes) -> R) -> R {
        let result = f(&self.bytes);
        self.bytes.zeroize();
        result
    }

    /// يعيد الطول الثابت للنطاق [`NonceDomain::LEN`].
    pub const fn len(&self) -> usize {
        D::LEN
    }

    /// يعيد `true` إذا كان طول النطاق صفريًا.
    pub const fn is_empty(&self) -> bool {
        D::LEN == 0
    }
}

/// مولّد عدّاد رتيب مختوم لقيم [`AesGcmOutboundNonce`] بأسلوب TLS 1.3 (`static_iv XOR seq_u64`
/// بترتيب Big-Endian على البايتات الثمانية الأخيرة).
///
/// يوفّر المسار الإنتاجي الوحيد لبناء `AesGcmOutboundNonce` حتمي دون كشف `from_bytes`
/// أو `try_from_writer` أو بايتات `static_iv` الخام في بناء الإنتاج؛ لا يطبّق `Clone` ويرفض الالتفاف بعد `u64::MAX`.
///
/// # منع استخراج بايتات `static_iv` الخام وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::AesGcmNonceCounter;
///
/// let counter = AesGcmNonceCounter::new([0x42u8; 12]);
/// // ❌ خطأ ترجمة E0599: لا يكشف AesGcmNonceCounter بايتات static_iv الخام لمنع إعادة بناء العدّاد وتكرار Nonce
/// let _raw_iv = counter.static_iv();
/// ```
#[derive(ZeroizeOnDrop)]
pub struct AesGcmNonceCounter {
    static_iv: SecretKeyBytes<12>,
    #[zeroize(skip)]
    next_seq: Option<u64>,
}

impl fmt::Debug for AesGcmNonceCounter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmNonceCounter")
            .field("static_iv", &"[REDACTED]")
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

impl AesGcmNonceCounter {
    /// ينشئ مولّد عدّاد رتيب يبدأ من رقم التسلسل `0` فوق `static_iv` فريد للجلسة والاتجاه.
    pub fn new(static_iv: [u8; 12]) -> Self {
        Self {
            static_iv: SecretKeyBytes::new(static_iv),
            next_seq: Some(0),
        }
    }

    /// ينشئ مولّد عدّاد يبدأ من `start_seq` محدد (للاختبارات ومتجهات `u64::MAX` فقط تحت `test-vectors`).
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn starting_at(static_iv: [u8; 12], start_seq: u64) -> Self {
        Self {
            static_iv: SecretKeyBytes::new(static_iv),
            next_seq: Some(start_seq),
        }
    }

    /// يعيد رقم التسلسل القادم أو `None` عند استنفاد `u64::MAX`.
    pub fn next_seq(&self) -> Option<u64> {
        self.next_seq
    }

    /// يشتق قيمة [`AesGcmOutboundNonce`] التالية مع رقم تسلسلها `seq`،
    /// أو يعيد `None` إذا استُنفد عدّاد `u64::MAX`.
    pub fn next_nonce(&mut self) -> Option<(AesGcmOutboundNonce, u64)> {
        let seq = self.next_seq?;
        self.next_seq = seq.checked_add(1);
        let mut bytes = *self.static_iv.as_bytes();
        for (dst, src) in bytes[4..].iter_mut().zip(seq.to_be_bytes()) {
            *dst ^= src;
        }
        Some((
            OutboundNonce {
                bytes,
                _domain: PhantomData,
            },
            seq,
        ))
    }
}

impl<D: NonceDomain> Drop for OutboundNonce<D> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl<D: NonceDomain> ZeroizeOnDrop for OutboundNonce<D> {}

impl<D: NonceDomain> ConstantTimeEq for OutboundNonce<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.as_ref().ct_eq(other.bytes.as_ref())
    }
}

impl<D: NonceDomain> fmt::Debug for OutboundNonce<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OutboundNonce<{}>([REDACTED])", D::DEBUG_NAME)
    }
}

/// قيمة `Nonce` واردة (`Inbound`) من السلك أو التخزين لعمليات فك التشفير والتحقق فقط؛
/// لا تقبلها واجهات الختم أبدًا (`OutboundNonce` حصري للختم).
///
/// # منع تمرير طول خاطئ للنطاق وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use secret_primitives::{AesGcmNonceDomain, InboundNonce};
///
/// // ❌ خطأ ترجمة E0308: AesGcmNonceDomain يثبّت الطول عند [u8; 12] وليس [u8; 16]
/// let _bad = InboundNonce::<AesGcmNonceDomain>::from_bytes([0x01u8; 16]);
/// ```
pub struct InboundNonce<D: NonceDomain> {
    bytes: D::Bytes,
    _domain: PhantomData<fn() -> D>,
}

impl<D: NonceDomain> InboundNonce<D> {
    /// ينشئ `InboundNonce` من بايتات سلكية مستلمة بطول النطاق المضبوط وقت الترجمة.
    pub fn from_bytes(bytes: D::Bytes) -> Self {
        Self {
            bytes,
            _domain: PhantomData,
        }
    }

    /// ينشئ `InboundNonce` من شريحة بايتات واردة إذا طابق طولها [`NonceDomain::LEN`] بالضبط.
    pub fn try_from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != D::LEN {
            return None;
        }
        let mut bytes = D::Bytes::default();
        bytes.as_mut().copy_from_slice(slice);
        Some(Self {
            bytes,
            _domain: PhantomData,
        })
    }

    /// يعير مصفوفة البايتات الخام لعمليات فك التشفير والتحقق.
    pub fn as_bytes(&self) -> &D::Bytes {
        &self.bytes
    }

    /// يعير شريحة البايتات الخام لعمليات فك التشفير والتحقق.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    /// يعيد الطول الثابت للنطاق [`NonceDomain::LEN`].
    pub const fn len(&self) -> usize {
        D::LEN
    }

    /// يعيد `true` إذا كان طول النطاق صفريًا.
    pub const fn is_empty(&self) -> bool {
        D::LEN == 0
    }
}

impl<D: NonceDomain> Zeroize for InboundNonce<D> {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl<D: NonceDomain> Drop for InboundNonce<D> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<D: NonceDomain> ZeroizeOnDrop for InboundNonce<D> {}

impl<D: NonceDomain> ConstantTimeEq for InboundNonce<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.as_ref().ct_eq(other.bytes.as_ref())
    }
}

impl<D: NonceDomain> fmt::Debug for InboundNonce<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InboundNonce<{}>([REDACTED])", D::DEBUG_NAME)
    }
}

/// قيمة `Nonce` صادرة بطول 12 بايت (96-bit) لتشفير `AES-256-GCM`.
pub type AesGcmOutboundNonce = OutboundNonce<AesGcmNonceDomain>;

/// قيمة `Nonce` واردة بطول 12 بايت (96-bit) لفك تشفير `AES-256-GCM`.
pub type AesGcmInboundNonce = InboundNonce<AesGcmNonceDomain>;

/// قيمة `Nonce` صادرة بطول 32 بايت (256-bit) لختم رموز `PASETO v4.local`.
pub type PasetoLocalOutboundNonce = OutboundNonce<PasetoLocalNonceDomain>;

/// قيمة `Nonce` واردة بطول 32 بايت (256-bit) لفتح رموز `PASETO v4.local`.
pub type PasetoLocalInboundNonce = InboundNonce<PasetoLocalNonceDomain>;

/// قيمة `Nonce` صادرة بطول 16 بايت (128-bit) لإصدار رموز `CSRF` الموقَّعة.
pub type CsrfOutboundNonce = OutboundNonce<CsrfNonceDomain>;

/// قيمة `Nonce` واردة بطول 16 بايت (128-bit) للتحقق من رموز `CSRF` الموقَّعة.
pub type CsrfInboundNonce = InboundNonce<CsrfNonceDomain>;

/// مرادف توافقي مهمل لـ [`OutboundNonce`]؛ استخدم [`OutboundNonce`] أو [`InboundNonce`] مباشرةً.
#[deprecated(note = "use OutboundNonce<D> for sealing or InboundNonce<D> for opening")]
pub type OneTimeNonce<D> = OutboundNonce<D>;

/// مرادف توافقي مهمل لـ [`CsrfOutboundNonce`]؛ استخدم [`CsrfOutboundNonce`] أو [`CsrfInboundNonce`] مباشرةً.
#[deprecated(note = "use CsrfOutboundNonce for issuing or CsrfInboundNonce for verification")]
pub type CsrfNonce = CsrfOutboundNonce;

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
        assert_zeroize_on_drop::<AesGcmOutboundNonce>();
        assert_zeroize_on_drop::<AesGcmInboundNonce>();
        assert_zeroize_on_drop::<PasetoLocalOutboundNonce>();
        assert_zeroize_on_drop::<PasetoLocalInboundNonce>();
        assert_zeroize_on_drop::<CsrfOutboundNonce>();
        assert_zeroize_on_drop::<CsrfInboundNonce>();
        assert_zeroize_on_drop::<AesGcmNonceCounter>();
    }

    #[test]
    fn constant_time_eq_compares_slices_accurately() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-tag-123", b"secret-tag-123"));
        assert!(!constant_time_eq(b"secret-tag-123", b"secret-tag-124"));
        assert!(!constant_time_eq(b"short", b"longer"));

        assert!(bool::from(constant_time_eq_choice(b"", b"")));
        assert!(bool::from(constant_time_eq_choice(
            b"secret-tag-123",
            b"secret-tag-123"
        )));
        assert!(!bool::from(constant_time_eq_choice(
            b"secret-tag-123",
            b"secret-tag-124"
        )));
        assert!(!bool::from(constant_time_eq_choice(b"short", b"longer")));

        let combined_ok = constant_time_eq_choice(b"alice", b"alice")
            & constant_time_eq_choice(b"tok-1", b"tok-1");
        let combined_bad = constant_time_eq_choice(b"alice", b"alice")
            & constant_time_eq_choice(b"tok-1", b"tok-2");
        assert!(bool::from(combined_ok));
        assert!(!bool::from(combined_bad));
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
    fn outbound_and_inbound_nonces_redact_debug_zeroize_and_enforce_domain_lengths() {
        assert_eq!(AesGcmNonceDomain::LEN, 12);
        assert_eq!(PasetoLocalNonceDomain::LEN, 32);
        assert_eq!(CsrfNonceDomain::LEN, 16);
        assert_eq!(core::mem::size_of::<AesGcmNonceDomain>(), 0);
        assert_eq!(core::mem::size_of::<PasetoLocalNonceDomain>(), 0);
        assert_eq!(core::mem::size_of::<CsrfNonceDomain>(), 0);

        assert_zeroize_on_drop::<AesGcmOutboundNonce>();
        assert_zeroize_on_drop::<PasetoLocalOutboundNonce>();
        assert_zeroize_on_drop::<CsrfOutboundNonce>();
        assert_zeroize_on_drop::<AesGcmNonceCounter>();

        let aes_a = AesGcmOutboundNonce::from_bytes([0x42u8; 12]);
        let aes_b = AesGcmOutboundNonce::try_from_writer::<&str>(|out| {
            out.fill(0x42);
            Ok(())
        })
        .unwrap();
        let aes_c = AesGcmOutboundNonce::try_from_writer::<&str>(|out| {
            out.fill(0x43);
            Ok(())
        })
        .unwrap();

        assert_eq!(aes_a.len(), 12);
        assert!(!aes_a.is_empty());
        assert!(bool::from(aes_a.ct_eq(&aes_b)));
        assert!(!bool::from(aes_a.ct_eq(&aes_c)));

        let rendered = format!("{aes_a:?}");
        assert_eq!(rendered, "OutboundNonce<AesGcmNonce>([REDACTED])");
        assert!(!rendered.contains("66"));
        assert!(!rendered.contains("42"));

        // OutboundNonce لا يطبّق Zeroize على القيم الحية لمنع تزوير [0u8; 12]؛ يُستهلك ببايتاته
        // الأصلية عبر consume_with ويُصفَّر حتميًا عند الاستهلاك أو الإسقاط (Drop + ZeroizeOnDrop).
        assert_eq!(aes_a.consume_with(|b| *b), [0x42u8; 12]);
        assert_eq!(aes_b.consume_with(|b| *b), [0x42u8; 12]);

        let paseto = PasetoLocalOutboundNonce::new([0x11u8; 32]);
        assert_eq!(paseto.len(), 32);
        assert_eq!(
            format!("{paseto:?}"),
            "OutboundNonce<PasetoLocalNonce>([REDACTED])"
        );
        assert_eq!(paseto.consume_with(|b| *b), [0x11u8; 32]);

        let csrf = CsrfOutboundNonce::new([0x22u8; 16]);
        assert_eq!(csrf.len(), 16);
        assert_eq!(format!("{csrf:?}"), "OutboundNonce<CsrfNonce>([REDACTED])");
        assert_eq!(csrf.consume_with(|b| *b), [0x22u8; 16]);

        // التحقق من التوليد العشوائي الإنتاجي ومن مولّد العدّاد الرتيب المختوم
        let rand_a = AesGcmOutboundNonce::generate().unwrap();
        let rand_b = AesGcmOutboundNonce::generate().unwrap();
        assert_ne!(rand_a.consume_with(|b| *b), rand_b.consume_with(|b| *b));

        let iv = [0x10u8; 12];
        let mut counter = AesGcmNonceCounter::new(iv);
        let (c0, s0) = counter.next_nonce().unwrap();
        let (c1, s1) = counter.next_nonce().unwrap();
        assert_eq!((s0, s1), (0, 1));
        assert_eq!(c0.consume_with(|b| *b), iv);
        let mut expected_1 = iv;
        expected_1[11] ^= 1;
        assert_eq!(c1.consume_with(|b| *b), expected_1);
        assert_eq!(counter.next_seq(), Some(2));
        assert!(format!("{counter:?}").contains("[REDACTED]"));

        let mut at_max = AesGcmNonceCounter::starting_at(iv, u64::MAX);
        assert_eq!(at_max.next_nonce().unwrap().1, u64::MAX);
        assert!(at_max.next_nonce().is_none());

        let err_res: Result<CsrfOutboundNonce, &str> = CsrfOutboundNonce::try_from_writer(|out| {
            out[0] = 0xFF;
            Err("rng failure")
        });
        assert_eq!(err_res.unwrap_err(), "rng failure");

        let mut inbound = AesGcmInboundNonce::try_from_slice(&[0x7Au8; 12]).unwrap();
        assert_eq!(inbound.len(), 12);
        assert!(!inbound.is_empty());
        assert_eq!(inbound.as_bytes(), &[0x7Au8; 12]);
        assert_eq!(inbound.as_slice(), &[0x7Au8; 12]);
        assert_eq!(
            format!("{inbound:?}"),
            "InboundNonce<AesGcmNonce>([REDACTED])"
        );
        assert!(AesGcmInboundNonce::try_from_slice(&[0x7Au8; 11]).is_none());
        assert!(AesGcmInboundNonce::try_from_slice(&[0x7Au8; 16]).is_none());
        let inbound_same = AesGcmInboundNonce::from_bytes([0x7Au8; 12]);
        assert!(bool::from(inbound.ct_eq(&inbound_same)));
        inbound.zeroize();
        assert_eq!(inbound.as_bytes(), &[0u8; 12]);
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

        let key_32 = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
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

        // يظل ثابت len() >= MIN محفوظًا طوال عمر القيمة، ويُصفَّر المخزن عند الإسقاط (ZeroizeOnDrop)
        assert!(key_32.len() >= 32);
        assert_zeroize_on_drop::<MinLenSecret<32>>();
        drop(key_32);
    }
}
