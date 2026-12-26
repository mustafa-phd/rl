//! نطاقات الـ `Nonce` المختومة (`NonceDomain`)، قيم `OutboundNonce` أحادية الاستخدام،
//! مولّد العدّاد الرتيب (`AesGcmNonceCounter`)، وقيم `InboundNonce` الواردة.

use crate::wrappers::SecretKeyBytes;
use std::fmt;
use std::marker::PhantomData;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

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
