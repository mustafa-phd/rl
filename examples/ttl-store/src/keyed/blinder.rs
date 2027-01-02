use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

use secret_primitives::hmac_framing::{
    compute_hs256_mac_framed, compute_hs256_mac_length_prefixed,
};
use secret_primitives::{CtDigest32, SecretKeyBytes};
use zeroize::{Zeroize, ZeroizeOnDrop};

mod sealed {
    pub trait KeyInputSealed {}
}

/// وسم نطاق مفحوص وقت الترجمة (غير فارغ وطوله `<= 120` بايت) لفصل مفاتيح [`KeyBlinder`] و[`crate::keyed::KeyedTtlStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainTag {
    bytes: &'static [u8],
}

impl DomainTag {
    /// ينشئ وسم نطاق محقَّقًا وقت الترجمة (يرفض الوسم الفارغ أو الأطول من 120 بايت).
    pub const fn new(bytes: &'static [u8]) -> Self {
        assert!(!bytes.is_empty(), "KeyDomain::DOMAIN must not be empty");
        assert!(
            bytes.len() <= 120,
            "KeyDomain::DOMAIN must fit in stack framing buffer"
        );
        Self { bytes }
    }

    /// يعيد شريحة البايتات الثابتة لوسم النطاق.
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.bytes
    }
}

/// شاهد خفي يُصدره ماكرو [`crate::define_key_domains!`] فقط لختم سمة [`KeyDomain`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyDomainSeal(());

impl KeyDomainSeal {
    #[doc(hidden)]
    pub const fn __private_macro_witness() -> Self {
        Self(())
    }
}

/// سمة مختومة تفصل نطاق مفاتيح [`KeyBlinder`] و[`crate::keyed::KeyedTtlStore`] وقت الترجمة
/// وداخل مدخل `HMAC-SHA256`.
///
/// لا يمكن تنفيذ هذه السمة يدويًا؛ يجب تعريف كل نطاق عبر الماكرو [`crate::define_key_domains!`]
/// الذي يتحقق وقت الترجمة من عدم فراغ الوسوم وملاءمتها للمكدس وفرادتها الثنائية:
///
/// ```compile_fail,E0046
/// use ttl_store::keyed::{DomainTag, KeyDomain};
///
/// struct ManualDomain;
///
/// // ❌ خطأ ترجمة E0046: KeyDomain مختومة بشاهد لا يُصدره إلا define_key_domains!
/// impl KeyDomain for ManualDomain {
///     const DOMAIN: DomainTag = DomainTag::new(b"manual.bypass");
/// }
/// ```
pub trait KeyDomain {
    /// وسم النطاق المحقَّق وقت الترجمة والمسبوق بالطول داخل حساب `HMAC-SHA256`.
    const DOMAIN: DomainTag;

    #[doc(hidden)]
    const __SEAL: KeyDomainSeal;
}

/// أداة مساعدة داخلية لمقارنة شرائح البايتات وقت الترجمة داخل [`crate::define_key_domains!`].
#[doc(hidden)]
pub const fn domain_bytes_eq(mut a: &[u8], mut b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    while let (Some((&x, a_tail)), Some((&y, b_tail))) = (a.split_first(), b.split_first()) {
        if x != y {
            return false;
        }
        a = a_tail;
        b = b_tail;
    }
    true
}

/// يعرّف علامات نطاق محلية تطبّق [`crate::keyed::KeyDomain`] مع التحقق وقت الترجمة من عدم فراغ كل وسم
/// وملاءمته لمخزن المكدس (`<= 120` بايت) وفرادته الثنائية (`pairwise unique`).
#[macro_export]
macro_rules! define_key_domains {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis $name:ident => $tag:literal
        ),+ $(,)?
    ) => {
        $(
            $(#[$meta])*
            $vis struct $name;

            impl $crate::keyed::KeyDomain for $name {
                const DOMAIN: $crate::keyed::DomainTag = $crate::keyed::DomainTag::new($tag);
                const __SEAL: $crate::keyed::KeyDomainSeal =
                    $crate::keyed::KeyDomainSeal::__private_macro_witness();
            }
        )+

        const _: () = {
            const ALL_DOMAINS: &[&[u8]] = &[$(<$name as $crate::keyed::KeyDomain>::DOMAIN.as_bytes()),+];
            let mut outer = ALL_DOMAINS;
            while let Some((&first, rest)) = outer.split_first() {
                let mut inner = rest;
                while let Some((&second, inner_rest)) = inner.split_first() {
                    assert!(
                        !$crate::keyed::domain_bytes_eq(first, second),
                        "KeyDomain::DOMAIN tags must be pairwise unique"
                    );
                    inner = inner_rest;
                }
                outer = rest;
            }
        };
    };
}

/// مقبض مفتاح مُعمّى بطول 32 بايت على المكدس ومفصول بالنطاق `D`، يُصفَّر تلقائيًا عند الإسقاط
/// ويحجب محتواه في `Debug`.
///
/// يُستخدم لتمرير مفاتيح محجوزة (مثل `IdempotencyLease`) أو لفصل حساب `HMAC-SHA256` خارج
/// أقفال `Mutex`/`RwLock` دون أي تخصيص كومة أو إعادة حساب `HMAC`.
pub struct BlindedKey<D: KeyDomain> {
    digest: CtDigest32,
    _domain: PhantomData<fn() -> D>, // typestate-lint: allow
}

impl<D: KeyDomain> BlindedKey<D> {
    /// يعير بصمة `HMAC-SHA256` الثابتة الزمن ([`CtDigest32`]) دون كشفها في `Debug`.
    #[inline]
    pub fn as_digest(&self) -> &CtDigest32 {
        &self.digest
    }
}

impl<D: KeyDomain> Clone for BlindedKey<D> {
    fn clone(&self) -> Self {
        Self {
            digest: CtDigest32::new(*self.digest.as_bytes()),
            _domain: PhantomData,
        }
    }
}

impl<D: KeyDomain> PartialEq for BlindedKey<D> {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl<D: KeyDomain> Eq for BlindedKey<D> {}

impl<D: KeyDomain> Hash for BlindedKey<D> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

impl<D: KeyDomain> Zeroize for BlindedKey<D> {
    fn zeroize(&mut self) {
        self.digest.zeroize();
    }
}

impl<D: KeyDomain> Drop for BlindedKey<D> {
    fn drop(&mut self) {
        self.digest.zeroize();
    }
}

impl<D: KeyDomain> ZeroizeOnDrop for BlindedKey<D> {}

impl<D: KeyDomain> fmt::Debug for BlindedKey<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindedKey")
            .field("digest", &self.digest)
            .finish()
    }
}

/// معمّي مفاتيح غير قابل للتعديل ومفصول بالنطاق (`KeyBlinder<D>`) يملك مفتاح `HMAC-SHA256`
/// بطول 256 بت (`SecretKeyBytes<32>`) ويشتق بصمات [`BlindedKey<D>`] على المكدس دون تخصيص كومة.
///
/// يتيح للمخازن المتزامنة (`Mutex` / `RwLock`) حساب `BlindedKey<D>` خارج القفل (`Lock-Free`)
/// مع الحفاظ على `Send + Sync` و`ZeroizeOnDrop` وحجب `Debug`.
///
/// لا يطبّق `Zeroize` علنًا عمدًا حتى لا يتمكّن المستدعي من تصفير مفتاح `HMAC-SHA256` العشوائي
/// إلى `[0u8; 32]` مع بقاء [`KeyBlinder`] حيًا؛ بدلًا من ذلك يُصفَّر المفتاح حتميًا عند الإسقاط
/// عبر `Drop` ووسم `ZeroizeOnDrop`.
///
/// # منع استدعاء `zeroize()` على `KeyBlinder` حيّ وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use ttl_store::keyed::KeyBlinder;
/// use zeroize::Zeroize;
///
/// ttl_store::define_key_domains! {
///     TestDomain => b"test.blinder.no_zeroize",
/// }
///
/// let mut blinder = KeyBlinder::<TestDomain>::try_new().unwrap();
/// // ❌ خطأ ترجمة E0599: KeyBlinder لا يطبّق Zeroize لمنع تصفير مفتاح HMAC-SHA256 وهو حي
/// blinder.zeroize();
/// ```
pub struct KeyBlinder<D: KeyDomain> {
    hmac_key: SecretKeyBytes<32>,
    _domain: PhantomData<fn() -> D>, // typestate-lint: allow
}

impl<D: KeyDomain> Drop for KeyBlinder<D> {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
    }
}

impl<D: KeyDomain> ZeroizeOnDrop for KeyBlinder<D> {}

impl<D: KeyDomain> fmt::Debug for KeyBlinder<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBlinder")
            .field("hmac_key", &"[REDACTED]")
            .finish()
    }
}

impl<D: KeyDomain> KeyBlinder<D> {
    /// ينشئ معمّي مفاتيح بمفتاح `HMAC-SHA256` عشوائي من مولّد النظام (`getrandom`) دون `panic!`.
    pub fn try_new() -> Result<Self, getrandom::Error> {
        let hmac_key = SecretKeyBytes::<32>::try_from_writer(|out| getrandom::fill(out))?;
        Ok(Self::from_key(hmac_key))
    }

    /// ينشئ معمّي مفاتيح بمفتاح `HMAC-SHA256` محدَّد أو مشتق صراحةً من المستدعي.
    pub fn from_key(hmac_key: SecretKeyBytes<32>) -> Self {
        Self {
            hmac_key,
            _domain: PhantomData,
        }
    }

    pub(super) fn zeroize_key(&mut self) {
        self.hmac_key.zeroize();
    }

    /// يحسب بصمة `HMAC-SHA256` المسبوقة بالطول لشرائح مفتاح مركّبة `&[&[u8]]` مباشرةً على المكدس
    /// دون أي تخصيص على الكومة (`["ab", "c"] != ["a", "bc"]`).
    fn derive_digest(&self, parts: &[&[u8]]) -> CtDigest32 {
        let domain = D::DOMAIN.as_bytes();
        const STACK_PARTS_CAP: usize = 8;
        if parts.len() < STACK_PARTS_CAP {
            let mut framed = [domain; STACK_PARTS_CAP];
            if let Some(dst) = framed.get_mut(1..=parts.len()) {
                dst.copy_from_slice(parts);
            }
            let slice = framed.get(..=parts.len()).unwrap_or(&framed);
            return compute_hs256_mac_length_prefixed(self.hmac_key.as_bytes(), slice);
        }

        // Zero-allocation fallback for composite keys with >= 8 parts:
        // length-prefix `D::DOMAIN` on the stack and stream `parts` identically to
        // `compute_hs256_mac_length_prefixed(self.hmac_key.as_bytes(), &[D::DOMAIN, ...parts])`.
        let mut domain_prefix = [0u8; 128];
        if let Some((len_slot, _)) = domain_prefix.split_first_chunk_mut::<8>() {
            *len_slot = (domain.len() as u64).to_be_bytes();
        }
        let domain_end = 8 + domain.len();
        if let Some(dst) = domain_prefix.get_mut(8..domain_end) {
            dst.copy_from_slice(domain);
        }
        let prefix_slice = domain_prefix.get(..domain_end).unwrap_or(&domain_prefix);
        compute_hs256_mac_framed(self.hmac_key.as_bytes(), prefix_slice, parts)
    }

    /// يشتق مقبض مفتاح مُعمّى [`BlindedKey<D>`] لمفتاح نصي دون تخصيص كومة.
    pub fn blind(&self, key: &str) -> BlindedKey<D> {
        self.blind_parts(&[key.as_bytes()])
    }

    /// يشتق مقبض مفتاح مُعمّى [`BlindedKey<D>`] لشريحة بايتات واحدة دون تخصيص كومة.
    pub fn blind_bytes(&self, key: &[u8]) -> BlindedKey<D> {
        self.blind_parts(&[key])
    }

    /// يشتق مقبض مفتاح مُعمّى [`BlindedKey<D>`] لمفتاح مركّب `&[&[u8]]` دون تخصيص كومة.
    pub fn blind_parts(&self, parts: &[&[u8]]) -> BlindedKey<D> {
        BlindedKey {
            digest: self.derive_digest(parts),
            _domain: PhantomData,
        }
    }
}

/// سمة مختومة توحّد مدخلات المفاتيح المقبولة في [`crate::keyed::KeyedTtlStore`]
/// (`&str`، `&[u8]`، `&[&[u8]]`، و`&BlindedKey<D>`).
pub trait KeyInput<D: KeyDomain>: sealed::KeyInputSealed {
    #[doc(hidden)]
    fn into_blinded_key(self, blinder: &KeyBlinder<D>) -> BlindedKey<D>;
}

impl sealed::KeyInputSealed for &str {}
impl<D: KeyDomain> KeyInput<D> for &str {
    #[inline]
    fn into_blinded_key(self, blinder: &KeyBlinder<D>) -> BlindedKey<D> {
        blinder.blind(self)
    }
}

impl sealed::KeyInputSealed for &[u8] {}
impl<D: KeyDomain> KeyInput<D> for &[u8] {
    #[inline]
    fn into_blinded_key(self, blinder: &KeyBlinder<D>) -> BlindedKey<D> {
        blinder.blind_bytes(self)
    }
}

impl<const N: usize> sealed::KeyInputSealed for &[u8; N] {}
impl<D: KeyDomain, const N: usize> KeyInput<D> for &[u8; N] {
    #[inline]
    fn into_blinded_key(self, blinder: &KeyBlinder<D>) -> BlindedKey<D> {
        blinder.blind_bytes(self.as_slice())
    }
}

impl sealed::KeyInputSealed for &[&[u8]] {}
impl<D: KeyDomain> KeyInput<D> for &[&[u8]] {
    #[inline]
    fn into_blinded_key(self, blinder: &KeyBlinder<D>) -> BlindedKey<D> {
        blinder.blind_parts(self)
    }
}

impl<const N: usize> sealed::KeyInputSealed for &[&[u8]; N] {}
impl<D: KeyDomain, const N: usize> KeyInput<D> for &[&[u8]; N] {
    #[inline]
    fn into_blinded_key(self, blinder: &KeyBlinder<D>) -> BlindedKey<D> {
        blinder.blind_parts(self.as_slice())
    }
}

impl<D: KeyDomain> sealed::KeyInputSealed for &BlindedKey<D> {}
impl<D: KeyDomain> KeyInput<D> for &BlindedKey<D> {
    #[inline]
    fn into_blinded_key(self, _blinder: &KeyBlinder<D>) -> BlindedKey<D> {
        self.clone()
    }
}
