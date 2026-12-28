//! أغلفة الأسرار المحصَّنة: `Secret`, `SecretKeyBytes`, `SecretBuffer`, `MinLenSecret`, `SecretString`, `SecretStr`.

use std::fmt;
use std::marker::PhantomData;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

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

/// وسم نطاق لمفاتيح سرية ثابتة الطول ([`DomainSecretKey`]) يحدّد اسم النوع المحجوب في خرج `Debug`.
pub trait SecretKeyDomain {
    /// الاسم المعروض في خرج `Debug` المحجوب (مثل `"SecretKey"` أو `"Hs256Key"`).
    const KEY_DEBUG_NAME: &'static str;
}

/// مفتاح سري ثابت الطول (`N` بايت) مفصول بالنطاق عبر `PhantomData<fn() -> Domain>` فوق
/// [`SecretKeyBytes<N>`]، يُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`)، ويحجب قيمته في `Debug`،
/// ويُقارن بزمن ثابت عبر [`ConstantTimeEq`] فقط (دون `PartialEq` قصير الدائرة).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DomainSecretKey<const N: usize, Domain: SecretKeyDomain> {
    inner: SecretKeyBytes<N>,
    #[zeroize(skip)] // typestate-lint: allow
    _domain: PhantomData<fn() -> Domain>, // typestate-lint: allow
}

impl<const N: usize, Domain: SecretKeyDomain> DomainSecretKey<N, Domain> {
    /// ينشئ مفتاحًا سريًا بطول `N` بايت محميًا بـ `ZeroizeOnDrop`.
    pub const fn new(bytes: [u8; N]) -> Self {
        Self {
            inner: SecretKeyBytes::new(bytes),
            _domain: PhantomData,
        }
    }

    /// يهيّئ `[0u8; N]` في الموضع ويملؤه دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; N])) -> Self {
        Self {
            inner: SecretKeyBytes::from_writer(fill),
            _domain: PhantomData,
        }
    }

    /// يهيّئ `[0u8; N]` في الموضع عبر دالة قد تفشل؛ وعند الفشل تُصفَّر البايتات الجزئية تلقائيًا.
    pub fn try_from_writer<E>(fill: impl FnOnce(&mut [u8; N]) -> Result<(), E>) -> Result<Self, E> {
        Ok(Self {
            inner: SecretKeyBytes::try_from_writer(fill)?,
            _domain: PhantomData,
        })
    }

    /// يعير مصفوفة البايتات الخام للاستخدام المباشر في بدائيات التشفير دون نسخ.
    pub fn as_bytes(&self) -> &[u8; N] {
        self.inner.as_bytes()
    }

    /// يعير شريحة البايتات الخام.
    pub fn as_slice(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// يعير الغلاف الداخلي [`SecretKeyBytes<N>`] لتمريره إلى واجهات اشتقاق المفاتيح المحصَّنة دون نسخ.
    pub const fn as_secret_bytes(&self) -> &SecretKeyBytes<N> {
        &self.inner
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

impl<const N: usize, Domain: SecretKeyDomain> ConstantTimeEq for DomainSecretKey<N, Domain> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.inner.ct_eq(&other.inner)
    }
}

impl<const N: usize, Domain: SecretKeyDomain> fmt::Debug for DomainSecretKey<N, Domain> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}([REDACTED])", Domain::KEY_DEBUG_NAME)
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

/// غلاف سري مستعار صفري التخصيص حول `&'a str` (مثل رموز `PASETO` المكتوبة مباشرةً في مخزن المستدعي)
/// يحجب القيمة الخام في `Debug`/`Display` (`"[REDACTED]"`)، ويمنع المقارنة قصيرة الدائرة (`==`)
/// والتسلسل العرضي (`Serialize`) أو التفكيك الضمني (`Deref<Target = str>`).
#[derive(Clone, Copy)]
pub struct SecretStr<'a>(&'a str);

impl<'a> SecretStr<'a> {
    /// يغلّف شريحة نصية سرية مستعارة دون أي تخصيص على الكومة.
    pub const fn new(value: &'a str) -> Self {
        Self(value)
    }

    /// وصول صريح ومقصود إلى الشريحة النصية السرية عند الحاجة فقط.
    pub const fn expose_secret(&self) -> &'a str {
        self.0
    }

    /// طول النص بالبايتات.
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// يعيد `true` إذا كانت الشريحة النصية فارغة.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl ConstantTimeEq for SecretStr<'_> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_bytes().ct_eq(other.0.as_bytes())
    }
}

impl fmt::Debug for SecretStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// وسم نطاق لسلسلة سرية نصية غير فارغة ([`NonEmptySecretString`]) يحدّد نوع الخطأ عند رفض
/// النص الفارغ أو المكوَّن من مسافات بيضاء فقط، مع نص `Debug` محجوب افتراضي (`"[REDACTED]"`).
pub trait NonEmptySecretDomain {
    /// نوع الخطأ المُعاد عند رفض سلسلة فارغة أو مكوَّنة من مسافات بيضاء فقط.
    type Error;

    /// النص المعروض في خرج `Debug` المحجوب.
    const DEBUG_REDACTED: &'static str = "[REDACTED]";

    /// ينشئ خطأ الرفض المناسب للنطاق عند تمرير قيمة فارغة أو مسافات بيضاء فقط.
    fn empty_error() -> Self::Error;
}

/// سلسلة نصية سرية غير فارغة مفصولة بالنطاق عبر `PhantomData<fn() -> D>` فوق [`SecretString`]،
/// تُصفَّر تلقائيًا عند الإسقاط (`ZeroizeOnDrop`)، وتحجب محتواها في `Debug`، وتُقارن فقط بزمن ثابت
/// عبر [`ConstantTimeEq`] (دون `PartialEq` قصير الدائرة).
///
/// لا يطبّق `Zeroize` علنًا عمدًا حتى لا يتمكّن المستدعي من تفريغ السلسلة إلى نص فارغ مع بقاء
/// القيمة حيةً في النطاق (مما يكسر ثابت عدم الفراغ)؛ بدلًا من ذلك تُصفَّر تلقائيًا عند الإسقاط
/// عبر `Drop` ووسم [`ZeroizeOnDrop`].
///
/// # منع استدعاء `zeroize()` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::{NonEmptySecretDomain, NonEmptySecretString};
/// use zeroize::Zeroize;
///
/// struct ApiTokenDomain;
/// impl NonEmptySecretDomain for ApiTokenDomain {
///     type Error = &'static str;
///     fn empty_error() -> Self::Error {
///         "empty"
///     }
/// }
///
/// let mut tok = NonEmptySecretString::<ApiTokenDomain>::new("secret-token").unwrap();
/// // ❌ خطأ ترجمة E0599: NonEmptySecretString لا يطبّق Zeroize لمنع كسر ثابت عدم الفراغ وهو حي
/// tok.zeroize();
/// ```
///
/// # منع المقارنة قصيرة الدائرة (`==`) وقت الترجمة (`E0369`)
///
/// ```compile_fail,E0369
/// use secret_primitives::{NonEmptySecretDomain, NonEmptySecretString};
///
/// struct ApiTokenDomain;
/// impl NonEmptySecretDomain for ApiTokenDomain {
///     type Error = &'static str;
///     fn empty_error() -> Self::Error {
///         "empty"
///     }
/// }
///
/// let a = NonEmptySecretString::<ApiTokenDomain>::new("secret-token").unwrap();
/// let b = NonEmptySecretString::<ApiTokenDomain>::new("secret-token").unwrap();
/// // ❌ خطأ ترجمة E0369: NonEmptySecretString لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
/// let _ = a == b;
/// ```
pub struct NonEmptySecretString<D: NonEmptySecretDomain> {
    inner: SecretString,
    _domain: PhantomData<fn() -> D>, // typestate-lint: allow
}

impl<D: NonEmptySecretDomain> Drop for NonEmptySecretString<D> {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl<D: NonEmptySecretDomain> ZeroizeOnDrop for NonEmptySecretString<D> {}

impl<D: NonEmptySecretDomain> NonEmptySecretString<D> {
    /// ينشئ سلسلة سرية غير فارغة، ويرفض النص الفارغ أو المكوَّن من مسافات بيضاء فقط بخطأ
    /// [`NonEmptySecretDomain::empty_error`] مع تصفير السلسلة المرفوضة تلقائيًا عند الإسقاط.
    pub fn new(value: impl Into<String>) -> Result<Self, D::Error> {
        let inner = SecretString::new(value);
        if inner.as_str().trim().is_empty() {
            return Err(D::empty_error());
        }
        Ok(Self {
            inner,
            _domain: PhantomData,
        })
    }

    /// يعير النص السري كشريحة `&str` دون استنساخ.
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// يعير بايتات النص السري للاستخدام المباشر في دوال التحقق ثابتة الزمن.
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl<D: NonEmptySecretDomain> ConstantTimeEq for NonEmptySecretString<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.inner.ct_eq(&other.inner)
    }
}

impl<D: NonEmptySecretDomain> fmt::Debug for NonEmptySecretString<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(D::DEBUG_REDACTED)
    }
}
