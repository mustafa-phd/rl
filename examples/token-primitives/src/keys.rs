//! أنواع المفاتيح السرية المفصولة بالنطاق وسمات القدرات المختومة (`KeyDomain` و `HmacKey`).

use secret_primitives::{DomainSecretKey, MinLenSecret, SecretKeyBytes, SecretKeyDomain};
use std::fmt;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) mod sealed {
    pub trait SealedKeyDomain {}
    pub trait SealedHmacKey {
        fn hmac_key_bytes(&self) -> &[u8];
    }
}

/// وسم نطاق مختوم لمفاتيح 256-bit يمنع خلط مفاتيح بروتوكولات مختلفة وقت الترجمة
/// ويمنع الحزم الخارجية من اختلاق نطاقات غير مصادَق عليها.
///
/// ```compile_fail,E0277
/// use token_primitives::KeyDomain;
///
/// struct ExternalDomain;
/// // ❌ خطأ ترجمة: KeyDomain سمة مختومة لا يمكن تنفيذها خارج token-primitives
/// impl KeyDomain for ExternalDomain {
///     const DEBUG_NAME: &'static str = "ExternalKey";
/// }
/// ```
pub trait KeyDomain: sealed::SealedKeyDomain + SecretKeyDomain {
    /// الاسم المعروض في خرج `Debug` المحجوب.
    const DEBUG_NAME: &'static str;
}

/// نطاق مفاتيح توقيع `JWT HS256` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use token_primitives::Hs256Domain;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Hs256Domain(());
/// ```
pub struct Hs256Domain(());

impl sealed::SealedKeyDomain for Hs256Domain {}

impl SecretKeyDomain for Hs256Domain {
    const KEY_DEBUG_NAME: &'static str = Self::DEBUG_NAME;
}

impl KeyDomain for Hs256Domain {
    const DEBUG_NAME: &'static str = "Hs256Key";
}

mod sealed_domains {
    use super::{KeyDomain, SecretKeyDomain, sealed};

    /// نطاق مفاتيح تشفير `PASETO v4.local` (مختوم داخل وحدة خاصة غير قابلة للتسمية خارجيًا).
    pub struct PasetoLocalDomain(());

    impl sealed::SealedKeyDomain for PasetoLocalDomain {}

    impl SecretKeyDomain for PasetoLocalDomain {
        const KEY_DEBUG_NAME: &'static str = Self::DEBUG_NAME;
    }

    impl KeyDomain for PasetoLocalDomain {
        const DEBUG_NAME: &'static str = "PasetoLocalKey";
    }

    /// نطاق مفاتيح فلفل `HMAC-SHA256` لمفاتيح API (مختوم داخل وحدة خاصة غير قابلة للتسمية خارجيًا).
    pub struct ApiKeyPepperDomain(());

    impl sealed::SealedKeyDomain for ApiKeyPepperDomain {}

    impl SecretKeyDomain for ApiKeyPepperDomain {
        const KEY_DEBUG_NAME: &'static str = Self::DEBUG_NAME;
    }

    impl KeyDomain for ApiKeyPepperDomain {
        const DEBUG_NAME: &'static str = "ApiKeyPepper";
    }
}

/// مفتاح سري بطول 256-bit (32 بايت) مفصول بالنطاق عبر معامل نوع وهمي (`PhantomData<fn() -> Domain>`)
/// يُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`) ويحجب قيمته في `Debug`.
///
/// يمنع خلط مفاتيح النطاقات المختلفة وقت الترجمة:
///
/// ```compile_fail,E0308
/// use token_primitives::{Hs256Key, PasetoLocalKey};
///
/// fn take_paseto(_k: &PasetoLocalKey) {}
/// let hs_key = Hs256Key::new([0x11; 32]);
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير Hs256Key حيث يُتوقّع PasetoLocalKey
/// take_paseto(&hs_key);
/// ```
///
/// يمنع إنشاء `SecretKey32` بنوع نطاق غير مصادَق عليه حتى لو طبّق `SecretKeyDomain`:
///
/// ```compile_fail,E0277
/// use secret_primitives::SecretKeyDomain;
/// use token_primitives::SecretKey32;
///
/// struct UnsealedDomain;
/// impl SecretKeyDomain for UnsealedDomain {
///     const KEY_DEBUG_NAME: &'static str = "UnsealedKey";
/// }
/// // ❌ خطأ ترجمة E0277: SecretKey32 يتطلب Domain: KeyDomain المختومة حتى لو طُبّقت SecretKeyDomain
/// let _k: SecretKey32<UnsealedDomain> = SecretKey32::new([0x11; 32]);
/// ```
///
/// كما يمنع المقارنة قصيرة الدائرة (`==`) وقت الترجمة لصالح [`subtle::ConstantTimeEq`]:
///
/// ```compile_fail,E0369
/// use token_primitives::PasetoLocalKey;
///
/// let a = PasetoLocalKey::new([0x11; 32]);
/// let b = PasetoLocalKey::new([0x11; 32]);
/// // ❌ خطأ ترجمة E0369: SecretKey32 لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
/// let _ = a == b;
/// ```
///
/// ويمنع استخراج مصفوفة البايتات الخام عبر `.as_bytes()` من خارج الحزمة:
///
/// ```compile_fail,E0624
/// use token_primitives::Hs256Key;
///
/// let key = Hs256Key::new([0x11; 32]);
/// // ❌ خطأ ترجمة E0624: as_bytes محصورة داخل الحزمة (pub(crate)) لمنع استخراج البايتات الخام
/// let _ = key.as_bytes();
/// ```
#[repr(transparent)]
pub struct SecretKey32<Domain: KeyDomain>(DomainSecretKey<32, Domain>);

impl<Domain: KeyDomain> SecretKey32<Domain> {
    /// ينشئ مفتاحًا سريًا بطول 32 بايت محميًا بـ `ZeroizeOnDrop`.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(DomainSecretKey::new(bytes))
    }

    /// يهيّئ `[0u8; 32]` في الموضع ويملؤه دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; 32])) -> Self {
        Self(DomainSecretKey::from_writer(fill))
    }

    /// يهيّئ `[0u8; 32]` في الموضع عبر دالة قد تفشل؛ وعند الفشل تُصفَّر البايتات الجزئية تلقائيًا.
    pub fn try_from_writer<E>(
        fill: impl FnOnce(&mut [u8; 32]) -> Result<(), E>,
    ) -> Result<Self, E> {
        Ok(Self(DomainSecretKey::try_from_writer(fill)?))
    }

    /// يعير مصفوفة البايتات الخام للاستخدام المباشر في بدائيات التشفير داخل الحزمة فقط.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// يعير شريحة البايتات الخام للاستخدام الداخلي داخل الحزمة فقط.
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// يعير الغلاف الداخلي [`SecretKeyBytes<32>`] لواجهات اشتقاق المفاتيح الداخلية دون نسخ.
    pub(crate) const fn as_secret_bytes(&self) -> &SecretKeyBytes<32> {
        self.0.as_secret_bytes()
    }

    /// يعيد الطول الثابت بالمقدار `32`.
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// يعيد `false` دائمًا لأن طول المفتاح ثابت (`32` بايت).
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<Domain: KeyDomain> ConstantTimeEq for SecretKey32<Domain> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl<Domain: KeyDomain> fmt::Debug for SecretKey32<Domain> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<Domain: KeyDomain> Zeroize for SecretKey32<Domain> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<Domain: KeyDomain> Drop for SecretKey32<Domain> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<Domain: KeyDomain> ZeroizeOnDrop for SecretKey32<Domain> {}

/// مفتاح توقيع `HMAC-SHA256` بطول 256-bit يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
pub type Hs256Key = SecretKey32<Hs256Domain>;

/// مفتاح تشفير متماثل بطول 256-bit لرموز `PASETO v4.local` يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
///
/// ```compile_fail,E0308
/// use token_primitives::{ApiKeyPepper, PasetoLocalKey};
///
/// fn take_pepper(_k: &ApiKeyPepper) {}
/// let paseto = PasetoLocalKey::new([0x11; 32]);
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير PasetoLocalKey حيث يُتوقّع ApiKeyPepper
/// take_pepper(&paseto);
/// ```
pub type PasetoLocalKey = SecretKey32<sealed_domains::PasetoLocalDomain>;

/// مفتاح فلفل (`Pepper`) خادمي بطول 256-bit لمفاتيح API يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
///
/// ```compile_fail,E0308
/// use token_primitives::{ApiKeyPepper, Hs256Key};
///
/// fn take_hs256(_k: &Hs256Key) {}
/// let pepper = ApiKeyPepper::new([0x22; 32]);
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير ApiKeyPepper حيث يُتوقّع Hs256Key
/// take_hs256(&pepper);
/// ```
pub type ApiKeyPepper = SecretKey32<sealed_domains::ApiKeyPepperDomain>;

/// سمة قدرة مختومة (`Sealed Capability Trait`) للمفاتيح المصرَّح لها بحساب `HMAC-SHA256`.
///
/// تُنفَّذ حصريًا لأنواع [`Hs256Key`] و [`ApiKeyPepper`] و [`SecretKeyBytes<32>`] و [`MinLenSecret<32>`]
/// (بحد أدنى مضمون وقت الترجمة لا يقل عن 32 بايت وفق RFC 7518 §3.2)، وتُقصي [`PasetoLocalKey`]
/// و[`SecretBuffer`](crate::SecretBuffer) والشرائح الخام (`&[u8]`) صراحةً:
///
/// ```compile_fail,E0277
/// use token_primitives::compute_hs256_mac;
///
/// let raw = [0x11u8; 32];
/// // ❌ خطأ ترجمة: لا يمكن تمرير شريحة خام إلى compute_hs256_mac
/// let _ = compute_hs256_mac(&raw, b"header.payload");
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{SecretBuffer, compute_hs256_mac};
///
/// let arbitrary = SecretBuffer::from_bytes(b"too-short".to_vec());
/// // ❌ خطأ ترجمة E0277: SecretBuffer لا يطبّق HmacKey لمنع المفاتيح الأقصر من 32 بايت
/// let _ = compute_hs256_mac(&arbitrary, b"header.payload");
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey لمنع خلط مفاتيح النطاقات
/// let _ = compute_hs256_mac(&paseto_key, b"header.payload");
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac_length_prefixed};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey
/// let _ = compute_hs256_mac_length_prefixed(&paseto_key, &[b"a", b"b"]);
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac_pae};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey
/// let _ = compute_hs256_mac_pae(&paseto_key, &[b"a", b"b"]);
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac_framed};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey
/// let _ = compute_hs256_mac_framed(&paseto_key, &0i64.to_be_bytes(), &[b"nonce", b"body"]);
/// ```
///
/// كما يمنع استخراج البايتات الخام أو [`SecretKeyBytes<32>`] من [`PasetoLocalKey`] خارج الحزمة
/// لتفادي تجاوز فصل النطاقات وتوقيع `HS256` بمفتاح `PASETO`:
///
/// ```compile_fail,E0624
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة E0624: as_secret_bytes محصورة داخل الحزمة (pub(crate)) لمنع خلط النطاقات
/// let _ = compute_hs256_mac(paseto_key.as_secret_bytes(), b"header.payload");
/// ```
///
/// ```compile_fail,E0624
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة E0624: as_bytes محصورة داخل الحزمة (pub(crate)) لمنع تمرير بايتات PasetoLocalKey إلى HS256
/// let _ = compute_hs256_mac(paseto_key.as_bytes(), b"header.payload");
/// ```
///
/// ```compile_fail,E0624
/// use token_primitives::PasetoLocalKey;
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة E0624: as_slice محصورة داخل الحزمة (pub(crate)) لمنع استخراج البايتات الخام
/// let _ = paseto_key.as_slice();
/// ```
pub trait HmacKey: sealed::SealedHmacKey {}

impl sealed::SealedHmacKey for Hs256Key {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}
impl HmacKey for Hs256Key {}

impl sealed::SealedHmacKey for ApiKeyPepper {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}
impl HmacKey for ApiKeyPepper {}

impl sealed::SealedHmacKey for SecretKeyBytes<32> {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}
impl HmacKey for SecretKeyBytes<32> {}

impl sealed::SealedHmacKey for MinLenSecret<32> {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}
impl HmacKey for MinLenSecret<32> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_domain_markers_are_zero_sized() {
        assert_eq!(core::mem::size_of::<Hs256Domain>(), 0);
        assert_eq!(core::mem::size_of::<sealed_domains::PasetoLocalDomain>(), 0);
        assert_eq!(
            core::mem::size_of::<sealed_domains::ApiKeyPepperDomain>(),
            0
        );
    }
}
