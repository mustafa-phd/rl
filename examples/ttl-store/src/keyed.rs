//! مخزن `TTL` محدود السعة ومفصول بالنطاق (`KeyedTtlStore<D, V>`) ومعمّي مفاتيح غير قابل للتعديل
//! (`KeyBlinder<D>`) يحوّل المفاتيح الخام (الأحادية أو المركّبة `&[&[u8]]`) مباشرةً على المكدس إلى
//! بصمات [`BlindedKey<D>`] عبر `HMAC-SHA256` بمفتاح عشوائي خاص بكل مثيل (`SecretKeyBytes<32>`)
//! دون أي تخصيص على الكومة للمفاتيح.
//!
//! # ضمانات وقت الترجمة (`compile_fail`)
//!
//! 1. **وسم النطاق المحقَّق وقت الترجمة [`DomainTag`]:** لا يمكن إنشاء وسم نطاق فارغ أو أطول من
//!    120 بايت (يفشل التقييم الثابت `const` برمز `E0080`):
//!
//! ```compile_fail,E0080
//! use ttl_store::keyed::DomainTag;
//!
//! // ❌ خطأ ترجمة E0080: DomainTag::new يرفض وسم النطاق الفارغ وقت الترجمة
//! const EMPTY: DomainTag = DomainTag::new(b"");
//! ```
//!
//! ```compile_fail,E0080
//! use ttl_store::keyed::DomainTag;
//!
//! // ❌ خطأ ترجمة E0080: DomainTag::new يرفض وسم النطاق الأطول من 120 بايت وقت الترجمة
//! const OVERSIZED: DomainTag = DomainTag::new(&[b'x'; 121]);
//! ```
//!
//! 2. **السمة المختومة [`KeyInput`]:** لا يمكن تنفيذها خارج حزمة `ttl-store`:
//!
//! ```compile_fail,E0277
//! use ttl_store::keyed::{BlindedKey, KeyBlinder, KeyInput};
//!
//! ttl_store::define_key_domains! {
//!     TestDomain => b"test.key_input.sealed",
//! }
//!
//! struct CustomKey;
//! // ❌ خطأ ترجمة E0277: KeyInput سمة مختومة لا يمكن تنفيذها خارج ttl-store
//! impl KeyInput<TestDomain> for CustomKey {
//!     fn into_blinded_key(self, blinder: &KeyBlinder<TestDomain>) -> BlindedKey<TestDomain> {
//!         blinder.blind("custom")
//!     }
//! }
//! ```
//!
//! 3. **حراسة `ZeroizeOnDrop` بالقيد `V: ZeroizeOnDrop`:** لا يرث [`KeyedTtlStore`] سمة
//!    `ZeroizeOnDrop` إلا عندما يطبّق نوع القيمة `V` سمة `ZeroizeOnDrop`،
//!    مما يمنع اشتقاق `#[derive(ZeroizeOnDrop)]` على هيكل يغلّف قيمًا غير مُصفَّرة:
//!
//! ```compile_fail,E0277
//! use ttl_store::keyed::{KeyedTtlStore, ZeroizeOnDrop};
//!
//! ttl_store::define_key_domains! {
//!     TestDomain => b"test.zeroize_guard.string",
//! }
//!
//! fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
//!
//! // ❌ خطأ ترجمة E0277: String لا يطبّق ZeroizeOnDrop
//! assert_zeroize_on_drop::<KeyedTtlStore<TestDomain, String>>();
//! ```
//!
//! ```compile_fail,E0277
//! use ttl_store::keyed::{KeyedTtlStore, ZeroizeOnDrop};
//!
//! ttl_store::define_key_domains! {
//!     TestDomain => b"test.zeroize_guard.wrapper",
//! }
//!
//! struct NonZeroizingValue(#[allow(dead_code)] u64);
//!
//! struct BadWrapper {
//!     store: KeyedTtlStore<TestDomain, NonZeroizingValue>,
//! }
//!
//! fn require_zeroize_on_drop<T: ZeroizeOnDrop>(_value: &T) {}
//!
//! // ❌ خطأ ترجمة E0277: KeyedTtlStore لا يطبّق ZeroizeOnDrop عندما لا يطبّق V سمة ZeroizeOnDrop
//! fn reject(wrapper: &BadWrapper) {
//!     require_zeroize_on_drop(&wrapper.store);
//! }
//! ```
//!
//! 4. **عدم تسريب التباين (`PhantomData<fn() -> D>`):** علامات النطاق لا تورّث تباينًا
//!    مملوكًا ولا تسقط قيود `Send`/`Sync` غير المقصودة على [`KeyBlinder`] أو [`KeyedTtlStore`].

use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

use hmac::Mac as _;
use hmac::digest::KeyInit as _;
use secret_primitives::{CtDigest32, SecretKeyBytes};
pub use zeroize::ZeroizeOnDrop;
use zeroize::{Zeroize, Zeroizing};

use crate::{BoundedTtlStore, CapacityExceeded, OccupiedTtlEntry, OverflowPolicy, TtlEntry};

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

/// مهيّئ `HMAC-SHA256` غير قابل للانهيار وفق RFC 2104 مع تصفير كتلة المفتاح (64 بايت) على المكدس.
#[inline]
fn init_hmac_sha256(key: &SecretKeyBytes<32>) -> HmacSha256 {
    let mut key_block = Zeroizing::new([0u8; 64]);
    key_block[..32].copy_from_slice(key.as_bytes());
    HmacSha256::new((&*key_block).into())
}

#[inline]
fn finalize_hmac_digest(mac: HmacSha256) -> CtDigest32 {
    CtDigest32::from_writer(|out| {
        hmac::digest::FixedOutput::finalize_into(mac, out.into());
    })
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق شرائح مسبوقة بالطول (`u64` بترتيب `Big-Endian`)
/// دون أي تخصيص على الكومة (`["ab", "c"] != ["a", "bc"]`).
fn compute_hs256_mac_length_prefixed(key: &SecretKeyBytes<32>, parts: &[&[u8]]) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    finalize_hmac_digest(mac)
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق بادئة ثابتة الطول متبوعةً بشرائح
/// مسبوقة بالطول (`u64` بترتيب `Big-Endian`) دون أي تخصيص على الكومة.
fn compute_hs256_mac_framed(
    key: &SecretKeyBytes<32>,
    fixed_prefix: &[u8],
    parts: &[&[u8]],
) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key);
    mac.update(fixed_prefix);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    finalize_hmac_digest(mac)
}

mod sealed {
    pub trait KeyInputSealed {}
}

/// وسم نطاق مفحوص وقت الترجمة (غير فارغ وطوله `<= 120` بايت) لفصل مفاتيح [`KeyBlinder`] و[`KeyedTtlStore`].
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

/// سمة تفصل نطاق مفاتيح [`KeyBlinder`] و[`KeyedTtlStore`] وقت الترجمة وداخل مدخل `HMAC-SHA256`.
///
/// يمكن لأي حزمة مستهلكة تعريف نطاقاتها المحلية مع فحص الفرادة الثنائية وقت الترجمة عبر الماكرو
/// [`define_key_domains!`].
pub trait KeyDomain {
    /// وسم النطاق المحقَّق وقت الترجمة والمسبوق بالطول داخل حساب `HMAC-SHA256`.
    const DOMAIN: DomainTag;
}

/// أداة مساعدة داخلية لمقارنة شرائح البايتات وقت الترجمة داخل [`define_key_domains!`].
#[doc(hidden)]
pub const fn domain_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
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
            }
        )+

        const _: () = {
            const ALL_DOMAINS: &[&[u8]] = &[$(<$name as $crate::keyed::KeyDomain>::DOMAIN.as_bytes()),+];
            let mut i = 0;
            while i < ALL_DOMAINS.len() {
                let mut j = i + 1;
                while j < ALL_DOMAINS.len() {
                    assert!(
                        !$crate::keyed::domain_bytes_eq(ALL_DOMAINS[i], ALL_DOMAINS[j]),
                        "KeyDomain::DOMAIN tags must be pairwise unique"
                    );
                    j += 1;
                }
                i += 1;
            }
        };
    };
}

pub use crate::define_key_domains;

/// مقبض مفتاح مُعمّى بطول 32 بايت على المكدس ومفصول بالنطاق `D`، يُصفَّر تلقائيًا عند الإسقاط
/// ويحجب محتواه في `Debug`.
///
/// يُستخدم لتمرير مفاتيح محجوزة (مثل `IdempotencyLease`) أو لفصل حساب `HMAC-SHA256` خارج
/// أقفال `Mutex`/`RwLock` دون أي تخصيص كومة أو إعادة حساب `HMAC`.
pub struct BlindedKey<D: KeyDomain> {
    digest: CtDigest32,
    _domain: PhantomData<fn() -> D>, // typestate-lint: allow
}

impl<D: KeyDomain> Clone for BlindedKey<D> {
    fn clone(&self) -> Self {
        Self {
            digest: self.digest.clone(),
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

    /// يحسب بصمة `HMAC-SHA256` المسبوقة بالطول لشرائح مفتاح مركّبة `&[&[u8]]` مباشرةً على المكدس
    /// دون أي تخصيص على الكومة (`["ab", "c"] != ["a", "bc"]`).
    fn derive_digest(&self, parts: &[&[u8]]) -> CtDigest32 {
        let domain = D::DOMAIN.as_bytes();
        const STACK_PARTS_CAP: usize = 8;
        if parts.len() < STACK_PARTS_CAP {
            let mut framed = [domain; STACK_PARTS_CAP];
            framed[1..=parts.len()].copy_from_slice(parts);
            return compute_hs256_mac_length_prefixed(&self.hmac_key, &framed[..=parts.len()]);
        }

        // Zero-allocation fallback for composite keys with >= 8 parts:
        // length-prefix `D::DOMAIN` on the stack and stream `parts` identically to
        // `compute_hs256_mac_length_prefixed(&self.hmac_key, &[D::DOMAIN, ...parts])`.
        let mut domain_prefix = [0u8; 128];
        domain_prefix[..8].copy_from_slice(&(domain.len() as u64).to_be_bytes());
        let domain_end = 8 + domain.len();
        domain_prefix[8..domain_end].copy_from_slice(domain);
        compute_hs256_mac_framed(&self.hmac_key, &domain_prefix[..domain_end], parts)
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

/// سمة مختومة توحّد مدخلات المفاتيح المقبولة في [`KeyedTtlStore`] (`&str`، `&[u8]`، `&[&[u8]]`، و`&BlindedKey<D>`).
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

/// مخزن `TTL` محدود السعة يحوّل المفاتيح الخام (`&str`، `&[u8]`، `&[&[u8]]`) أو المفاتيح
/// المُعمّاة مسبقًا (`&BlindedKey<D>`) مباشرةً إلى [`BlindedKey<D>`] على المكدس عبر [`KeyBlinder<D>`].
///
/// - لا يوفّر منشئًا قابلًا للانهيار (`new`)؛ استخدم [`Self::try_new`] أو [`Self::from_key`].
/// - يصفّر مفتاح `HMAC-SHA256` ويُفرّغ مخزن `BoundedTtlStore` عند الإسقاط فقط (مما يصفّر كل بصمة
///   `BlindedKey<D>` في نسختها الوحيدة داخل مخزن الخانات `slots`)، ويطبّق `ZeroizeOnDrop` فقط
///   عندما يطبّق `V: ZeroizeOnDrop`.
/// - لا يطبّق `Zeroize` علنًا عمدًا حتى لا يتمكّن المستدعي من تصفير مفتاح `HMAC-SHA256` العشوائي
///   إلى `[0u8; 32]` مع بقاء [`KeyedTtlStore`] حيًا.
///
/// # منع استدعاء `zeroize()` على `KeyedTtlStore` حيّ وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::CtDigest32;
/// use ttl_store::OverflowPolicy;
/// use ttl_store::keyed::KeyedTtlStore;
/// use zeroize::Zeroize;
///
/// ttl_store::define_key_domains! {
///     TestDomain => b"test.store.no_zeroize",
/// }
///
/// let mut store =
///     KeyedTtlStore::<TestDomain, CtDigest32>::try_new(4, OverflowPolicy::RejectOnFull)
///         .unwrap();
/// // ❌ خطأ ترجمة E0599: KeyedTtlStore لا يطبّق Zeroize لمنع تصفير مفتاح HMAC-SHA256 وهو حي
/// store.zeroize();
/// ```
pub struct KeyedTtlStore<D: KeyDomain, V> {
    blinder: KeyBlinder<D>,
    store: BoundedTtlStore<BlindedKey<D>, V>,
}

impl<D: KeyDomain, V> Drop for KeyedTtlStore<D, V> {
    fn drop(&mut self) {
        self.blinder.hmac_key.zeroize();
        // `BoundedTtlStore::clear` drops every single-copy `BlindedKey<D>` key in-place inside
        // the dense slot buffer, triggering `CtDigest32`'s `ZeroizeOnDrop`.
        self.store.clear();
    }
}

impl<D: KeyDomain, V: ZeroizeOnDrop> ZeroizeOnDrop for KeyedTtlStore<D, V> {}

impl<D: KeyDomain, V> fmt::Debug for KeyedTtlStore<D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedTtlStore")
            .field("hmac_key", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .finish()
    }
}

impl<D: KeyDomain, V> KeyedTtlStore<D, V> {
    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` عشوائي من مولّد النظام (`getrandom`) دون `panic!`.
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Result<Self, getrandom::Error> {
        let blinder = KeyBlinder::try_new()?;
        Ok(Self {
            blinder,
            store: BoundedTtlStore::new(max_entries, overflow_policy),
        })
    }

    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` مُشتق أو محدَّد صراحةً من المستدعي.
    pub fn from_key(
        hmac_key: SecretKeyBytes<32>,
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Self {
        Self {
            blinder: KeyBlinder::from_key(hmac_key),
            store: BoundedTtlStore::new(max_entries, overflow_policy),
        }
    }

    /// يعيد مرجعًا لمعمّي المفاتيح الداخلي [`KeyBlinder<D>`] لاشتقاق [`BlindedKey<D>`] مرة واحدة.
    pub fn blinder(&self) -> &KeyBlinder<D> {
        &self.blinder
    }

    /// يعيد عدد السجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى للسجلات المسموح بتخزينها.
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يفرغ جميع السجلات ويصفّر بصمات المفاتيح في موضعها.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يعيد أقرب وقت انتهاء (`expires_at_unix`) لسجل مؤقت حيّ في المخزن بزمن `O(1)`.
    pub fn earliest_live_expiry(&self) -> Option<u64> {
        self.store.earliest_live_expiry()
    }

    /// يقلّم جميع السجلات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
    }

    /// يقلّم جميع السجلات المنتهية صلاحيتها عند اللحظة `now_unix` مع إشعار `on_remove` بكل مفتاح وقيمة مُزالَين.
    pub fn prune_expired_with<F>(&mut self, now_unix: u64, on_remove: F) -> usize
    where
        F: FnMut(&BlindedKey<D>, V),
    {
        self.store.prune_expired_with(now_unix, on_remove)
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً (لا يُخلي السجلات الدائمة أبدًا).
    pub fn evict_one_soonest(&mut self) -> bool {
        self.store.evict_one_soonest()
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً الذي يطابق `predicate` (لا يُخلي السجلات الدائمة أبدًا).
    pub fn evict_soonest_matching<F>(&mut self, predicate: F) -> bool
    where
        F: FnMut(&V) -> bool,
    {
        self.store.evict_soonest_matching(predicate)
    }

    /// يحتفظ فقط بالسجلات التي تحقق الشرط `f(&mut V) -> bool`.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&mut V) -> bool,
    {
        self.store.retain(|_, value| f(value));
    }

    /// يعيد مكرّرًا على جميع القيم المخزّنة حاليًا (بغض النظر عن الساعة).
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.store.values()
    }

    /// يعيد مكرّرًا على جميع القيم الحية عند اللحظة `now_unix`.
    pub fn values_live(&self, now_unix: u64) -> impl Iterator<Item = &V> {
        self.store.values_live(now_unix)
    }

    // ---- واجهة المفاتيح الموحّدة (`KeyInput<D>`) ----

    /// يعيد مدخلًا أحادي الفحص (`TtlEntry`) للمفتاح دون تقليم السجلات المنتهية.
    pub fn entry(&mut self, key: impl KeyInput<D>) -> TtlEntry<'_, BlindedKey<D>, V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.entry(blinded)
    }

    /// يعيد مقبض [`OccupiedTtlEntry`] للمفتاح إن وُجد بفحص تجزئة واحد `O(1)` دون تقليم السجلات المنتهية.
    pub fn occupied_entry(
        &mut self,
        key: impl KeyInput<D>,
    ) -> Option<OccupiedTtlEntry<'_, BlindedKey<D>, V>> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.occupied_entry(&blinded)
    }

    /// يقلّم المنتهي عند `now_unix` مرة واحدة ويعيد مدخلًا أحادي الفحص (`TtlEntry`).
    pub fn entry_live(
        &mut self,
        key: impl KeyInput<D>,
        now_unix: u64,
    ) -> TtlEntry<'_, BlindedKey<D>, V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.entry_live(blinded, now_unix)
    }

    /// يتحقق مما إذا كان المفتاح موجودًا (بغض النظر عن الساعة).
    pub fn contains_key(&self, key: impl KeyInput<D>) -> bool {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get(&blinded).is_some()
    }

    /// يتحقق مما إذا كان المفتاح موجودًا وحيًا عند اللحظة `now_unix`.
    pub fn contains_live(&self, key: impl KeyInput<D>, now_unix: u64) -> bool {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_live(&blinded, now_unix).is_some()
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get(&self, key: impl KeyInput<D>) -> Option<&V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get(&blinded)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live(&self, key: impl KeyInput<D>, now_unix: u64) -> Option<&V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_live(&blinded, now_unix)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get_mut(&mut self, key: impl KeyInput<D>) -> Option<&mut V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_mut(&blinded)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live_mut(&mut self, key: impl KeyInput<D>, now_unix: u64) -> Option<&mut V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_live_mut(&blinded, now_unix)
    }

    /// يعيد القيمة مع وقت الانتهاء الاختياري والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry(&self, key: impl KeyInput<D>) -> Option<(&V, Option<u64>, u64)> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_entry(&blinded)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة مع وقت الانتهاء والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry_mut(&mut self, key: impl KeyInput<D>) -> Option<(&mut V, Option<u64>, u64)> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_entry_mut(&blinded)
    }

    /// يحدّث وقت انتهاء سجل قائم في مكانه دون إعادة تخصيص، ويُرجع رقم الجيل الجديد.
    pub fn update_expiry(
        &mut self,
        key: impl KeyInput<D>,
        new_expires_at: Option<u64>,
    ) -> Option<u64> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.update_expiry(&blinded, new_expires_at)
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix` بعد تقليم المنتهي عند `now_unix`.
    ///
    /// يرث حارس [`BoundedTtlStore::insert`]: إذا كان `expires_at_unix <= now_unix` يُزال أي سجل قائم
    /// للمفتاح نفسه ويُعاد `Ok(0)` دون إخلاء سجلات حيّة أو استهلاك سعة.
    pub fn insert(
        &mut self,
        key: impl KeyInput<D>,
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.insert(blinded, value, expires_at_unix, now_unix)
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن.
    pub fn insert_permanent(
        &mut self,
        key: impl KeyInput<D>,
        value: V,
    ) -> Result<u64, CapacityExceeded> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.insert_permanent(blinded, value)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته (إن وُجدت).
    pub fn remove(&mut self, key: impl KeyInput<D>) -> Option<V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.remove(&blinded)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn remove_live(&mut self, key: impl KeyInput<D>, now_unix: u64) -> Option<V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.remove_live(&blinded, now_unix)
    }
}

/// أخطاء سجل الجلسات المُعمّى ([`BlindedSessionRegistry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRegistryError {
    /// رمز الجلسة فارغ أو يتكوّن من مسافات بيضاء فقط.
    EmptyToken,
    /// مهلة صلاحية الجلسة (`ttl_secs`) تساوي صفرًا.
    InvalidTtl,
    /// رمز الجلسة مسجَّل بالفعل وما زال حيًا في السجل.
    DuplicateToken,
    /// امتلأت سعة السجل تحت سياسة [`OverflowPolicy::RejectOnFull`].
    CapacityExceeded,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل (`getrandom`).
    RngUnavailable,
}

impl fmt::Display for SessionRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyToken => f.write_str("session token must not be empty or whitespace"),
            Self::InvalidTtl => f.write_str("session TTL must be greater than zero"),
            Self::DuplicateToken => f.write_str("session token is already registered and live"),
            Self::CapacityExceeded => f.write_str("session registry capacity exceeded"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable for session registry"),
        }
    }
}

impl Error for SessionRegistryError {}

/// سجل جلسات مُعمّى عام ومحدود السعة (`BlindedSessionRegistry<D, C>`) فوق [`KeyedTtlStore<D, C>`].
///
/// - لا يخزّن رموز الجلسات الخام في الذاكرة؛ كل رمز يُعمّى على المكدس عبر `HMAC-SHA256` إلى بصمة 32 بايت.
/// - يتحقق من الجلسات الحية بزمن `O(1)` وبصفر تخصيصات كومة ([`Self::verify`]).
/// - يفرض سقف السعة، ومهلة الصلاحية (`TTL`)، ورفض الرموز الفارغة أو المكرّرة، والإلغاء الصريح،
///   والتقليم، وتصفير المفاتيح عند الإسقاط (`ZeroizeOnDrop` عند `C: ZeroizeOnDrop`)، وحجب `Debug`.
pub struct BlindedSessionRegistry<D: KeyDomain, C> {
    store: KeyedTtlStore<D, C>,
    default_ttl_secs: u64,
}

impl<D: KeyDomain, C> Drop for BlindedSessionRegistry<D, C> {
    fn drop(&mut self) {
        self.store.clear();
    }
}

impl<D: KeyDomain, C: ZeroizeOnDrop> ZeroizeOnDrop for BlindedSessionRegistry<D, C> {}

impl<D: KeyDomain, C> fmt::Debug for BlindedSessionRegistry<D, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindedSessionRegistry")
            .field("store", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .field("default_ttl_secs", &self.default_ttl_secs)
            .finish()
    }
}

impl<D: KeyDomain, C> BlindedSessionRegistry<D, C> {
    /// ينشئ سجل جلسات مُعمّى بمفتاح `HMAC-SHA256` عشوائي من نظام التشغيل دون `panic!`.
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        let store = KeyedTtlStore::try_new(max_entries, overflow_policy)
            .map_err(|_| SessionRegistryError::RngUnavailable)?;
        Ok(Self {
            store,
            default_ttl_secs,
        })
    }

    /// ينشئ سجل جلسات مُعمّى بمفتاح `HMAC-SHA256` محدَّد صراحةً من المستدعي.
    pub fn from_key(
        hmac_key: SecretKeyBytes<32>,
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        Ok(Self {
            store: KeyedTtlStore::from_key(hmac_key, max_entries, overflow_policy),
            default_ttl_secs,
        })
    }

    /// يسجّل جلسة جديدة بمهلة الصلاحية الافتراضية عند اللحظة `now_unix` مع فشل مغلق ضد الرموز
    /// الفارغة أو المكرّرة أو امتلاء السعة.
    pub fn register(
        &mut self,
        token: &str,
        claims: C,
        now_unix: u64,
    ) -> Result<(), SessionRegistryError> {
        self.register_with_ttl(token, claims, now_unix, self.default_ttl_secs)
    }

    /// يسجّل جلسة جديدة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix`.
    pub fn register_with_ttl(
        &mut self,
        token: &str,
        claims: C,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), SessionRegistryError> {
        if ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        if token.trim().is_empty() {
            return Err(SessionRegistryError::EmptyToken);
        }
        match self.store.entry_live(token, now_unix) {
            TtlEntry::Occupied(_) => Err(SessionRegistryError::DuplicateToken),
            TtlEntry::Vacant(vac) => {
                vac.insert(claims, now_unix.saturating_add(ttl_secs))
                    .map_err(|_| SessionRegistryError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يتحقق من رمز الجلسة ويعيد مرجعًا للمطالبات `C` فقط إذا كانت الجلسة حية عند `now_unix`
    /// بزمن `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify(&self, token: &str, now_unix: u64) -> Option<&C> {
        if token.trim().is_empty() {
            return None;
        }
        self.store.get_live(token, now_unix)
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke(&mut self, token: &str) -> bool {
        if token.trim().is_empty() {
            return false;
        }
        self.store.remove(token).is_some()
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
    }

    /// يفرغ جميع الجلسات ويصفّر البصمات في موضعها.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يعيد عدد الجلسات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان السجل فارغًا.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى لعدد الجلسات.
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يعيد مهلة الصلاحية الافتراضية بالثواني.
    pub fn default_ttl_secs(&self) -> u64 {
        self.default_ttl_secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};

    define_key_domains! {
        TestPrimaryDomain => b"test.ttl_store.primary",
        TestSecondaryDomain => b"test.ttl_store.secondary",
        TestCompositeDomain => b"test.ttl_store.composite",
        TestReplayDomain => b"test.ttl_store.replay",
        TestSessionDomain => b"test.ttl_store.session",
    }

    #[test]
    fn key_blinder_is_send_sync_zeroize_on_drop_and_redacts_debug() {
        assert_send_sync::<KeyBlinder<TestPrimaryDomain>>();
        assert_zeroize_on_drop::<KeyBlinder<TestPrimaryDomain>>();
        assert_zeroize_on_drop::<BlindedKey<TestPrimaryDomain>>();

        let blinder = KeyBlinder::<TestPrimaryDomain>::from_key(SecretKeyBytes::new([0xAA; 32]));
        let rendered = format!("{blinder:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("170"));

        let k_str = blinder.blind("secret-key");
        let k_bytes = blinder.blind_bytes(b"secret-key");
        let k_parts = blinder.blind_parts(&[b"secret-key"]);
        assert_eq!(k_str, k_bytes);
        assert_eq!(k_str, k_parts);
    }

    #[test]
    fn keyed_ttl_store_enforces_capacity_ttl_zeroize_and_redacts_debug() {
        assert_zeroize_on_drop::<BlindedKey<TestPrimaryDomain>>();
        assert_zeroize_on_drop::<KeyedTtlStore<TestPrimaryDomain, CtDigest32>>();
        assert_zeroize_on_drop::<KeyedTtlStore<TestCompositeDomain, zeroize::Zeroizing<u64>>>();

        let mut store =
            KeyedTtlStore::<TestPrimaryDomain, u64>::try_new(2, OverflowPolicy::RejectOnFull)
                .expect("OS CSPRNG available");
        store.insert("raw-secret-key-1", 10, 1_100, 1_000).unwrap();
        store.insert("raw-secret-key-2", 20, 1_200, 1_000).unwrap();
        assert_eq!(
            store.insert("raw-secret-key-3", 30, 1_300, 1_050),
            Err(CapacityExceeded)
        );

        let rendered = format!("{store:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("raw-secret-key-1"));
        assert!(!rendered.contains("raw-secret-key-2"));

        // After expiry at 1_100, key-1 is pruned and key-3 fits.
        store.insert("raw-secret-key-3", 30, 1_300, 1_100).unwrap();
        assert_eq!(store.get_live("raw-secret-key-1", 1_100), None);
        assert_eq!(store.get_live("raw-secret-key-2", 1_100), Some(&20));
        assert_eq!(store.get_live("raw-secret-key-3", 1_100), Some(&30));
    }

    #[test]
    fn key_input_unifies_str_bytes_parts_and_blinded_keys_with_entry_api() {
        let mut store = KeyedTtlStore::<TestCompositeDomain, u64>::from_key(
            SecretKeyBytes::new([0x33; 32]),
            4,
            OverflowPolicy::RejectOnFull,
        );

        let blinded = store.blinder().blind("alpha");
        match store.entry_live("alpha", 1_000) {
            TtlEntry::Vacant(vac) => {
                vac.insert(1, 1_100).unwrap();
            }
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        }
        assert_eq!(store.get("alpha"), Some(&1));
        assert_eq!(store.get(b"alpha".as_slice()), Some(&1));
        assert_eq!(store.get([b"alpha".as_slice()].as_slice()), Some(&1));
        assert_eq!(store.get(&blinded), Some(&1));

        // Update via entry with &BlindedKey<D>
        match store.entry(&blinded) {
            TtlEntry::Occupied(mut occ) => {
                *occ.get_mut() = 42;
                occ.update_expiry(Some(1_500));
            }
            TtlEntry::Vacant(_) => panic!("expected occupied"),
        }
        assert_eq!(store.get_live(&blinded, 1_400), Some(&42));
        assert_eq!(store.get_live(&blinded, 1_500), None);

        // Composite parts key via &[&[u8]]
        let composite: &[&[u8]] = &[b"tenant-a", b"idem-1"];
        store.insert_permanent(composite, 77).unwrap();
        assert_eq!(store.get(composite), Some(&77));
    }

    #[test]
    fn keyed_ttl_store_separates_domains_and_instances() {
        let store_a =
            KeyedTtlStore::<TestPrimaryDomain, u32>::try_new(4, OverflowPolicy::RejectOnFull)
                .expect("OS CSPRNG available");
        let store_b =
            KeyedTtlStore::<TestSecondaryDomain, u32>::try_new(4, OverflowPolicy::RejectOnFull)
                .expect("OS CSPRNG available");
        assert_ne!(
            store_a.blinder().derive_digest(&[b"same-input"]),
            store_b.blinder().derive_digest(&[b"same-input"])
        );

        // Even with identical HMAC key, distinct domains produce distinct digests.
        let fixed_a = KeyedTtlStore::<TestPrimaryDomain, u32>::from_key(
            SecretKeyBytes::new([0x42u8; 32]),
            4,
            OverflowPolicy::RejectOnFull,
        );
        let fixed_b = KeyedTtlStore::<TestSecondaryDomain, u32>::from_key(
            SecretKeyBytes::new([0x42u8; 32]),
            4,
            OverflowPolicy::RejectOnFull,
        );
        assert_ne!(
            fixed_a.blinder().derive_digest(&[b"same-input"]),
            fixed_b.blinder().derive_digest(&[b"same-input"])
        );
    }

    #[test]
    fn composite_parts_prevent_concatenation_ambiguity_and_match_long_fallback() {
        let blinder =
            KeyBlinder::<TestCompositeDomain>::from_key(SecretKeyBytes::new([0x7Au8; 32]));
        assert_ne!(
            blinder.derive_digest(&[b"ab", b"c"]),
            blinder.derive_digest(&[b"a", b"bc"])
        );

        // Verify >= 8 parts stack-framed fallback matches `compute_hs256_mac_length_prefixed` byte-for-byte.
        let ten_parts: [&[u8]; 10] = [
            b"p0", b"p1", b"p2", b"p3", b"p4", b"p5", b"p6", b"p7", b"p8", b"p9",
        ];
        let actual = blinder.derive_digest(&ten_parts);
        let mut expected_parts = Vec::with_capacity(11);
        expected_parts.push(TestCompositeDomain::DOMAIN.as_bytes());
        expected_parts.extend_from_slice(&ten_parts);
        let expected =
            compute_hs256_mac_length_prefixed(&SecretKeyBytes::new([0x7Au8; 32]), &expected_parts);
        assert_eq!(actual, expected);
    }

    #[test]
    fn derived_zeroize_on_drop_works_on_wrapper_over_zeroizing_store() {
        #[derive(ZeroizeOnDrop)]
        struct ValidWrapper {
            store: KeyedTtlStore<TestPrimaryDomain, CtDigest32>,
        }

        assert_zeroize_on_drop::<ValidWrapper>();
        let wrapper = ValidWrapper {
            store: KeyedTtlStore::try_new(2, OverflowPolicy::RejectOnFull).unwrap(),
        };
        assert!(wrapper.store.is_empty());
    }

    #[test]
    fn keyed_store_inherits_expired_insert_guard_and_supports_replay_domain() {
        let mut store = KeyedTtlStore::<TestReplayDomain, u64>::from_key(
            SecretKeyBytes::new([0x55u8; 32]),
            1,
            OverflowPolicy::EvictSoonest,
        );
        let user_live = 7u64.to_be_bytes();
        let user_expired = 8u64.to_be_bytes();
        store.insert(&user_live[..], 100, 102, 100).unwrap();
        assert_eq!(store.insert(&user_expired[..], 99, 100, 100), Ok(0));
        assert_eq!(store.len(), 1);
        assert_eq!(store.get(&user_live[..]), Some(&100));
        assert_eq!(store.get(&user_expired[..]), None);

        // Overwriting an existing live key with an expired insert removes it cleanly.
        assert_eq!(store.insert(&user_live[..], 100, 100, 100), Ok(0));
        assert!(store.is_empty());
    }

    #[test]
    fn blinded_session_registry_enforces_bounds_ttl_duplicates_revocation_and_redaction() {
        assert_send_sync::<BlindedSessionRegistry<TestSessionDomain, Zeroizing<u64>>>();
        assert_zeroize_on_drop::<BlindedSessionRegistry<TestSessionDomain, Zeroizing<u64>>>();

        assert_eq!(
            BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_new(
                4,
                OverflowPolicy::RejectOnFull,
                0
            )
            .unwrap_err(),
            SessionRegistryError::InvalidTtl
        );
        assert_eq!(
            BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::from_key(
                SecretKeyBytes::new([0x11; 32]),
                4,
                OverflowPolicy::RejectOnFull,
                0
            )
            .unwrap_err(),
            SessionRegistryError::InvalidTtl
        );

        let mut reg = BlindedSessionRegistry::<TestSessionDomain, Zeroizing<u64>>::try_new(
            2,
            OverflowPolicy::RejectOnFull,
            60,
        )
        .expect("OS CSPRNG available");

        assert_eq!(
            reg.register("   ", Zeroizing::new(1), 1_000),
            Err(SessionRegistryError::EmptyToken)
        );
        assert_eq!(
            reg.register_with_ttl("tok-zero", Zeroizing::new(1), 1_000, 0),
            Err(SessionRegistryError::InvalidTtl)
        );

        reg.register("tok-a", Zeroizing::new(101), 1_000).unwrap();
        assert_eq!(
            reg.register("tok-a", Zeroizing::new(999), 1_010),
            Err(SessionRegistryError::DuplicateToken)
        );
        reg.register_with_ttl("tok-b", Zeroizing::new(202), 1_000, 120)
            .unwrap();
        assert_eq!(
            reg.register("tok-c", Zeroizing::new(303), 1_010),
            Err(SessionRegistryError::CapacityExceeded)
        );

        assert_eq!(reg.verify("tok-a", 1_059).map(|v| **v), Some(101));
        assert_eq!(reg.verify("tok-a", 1_060), None);
        assert_eq!(reg.verify("   ", 1_050), None);

        let rendered = format!("{reg:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("tok-a"));
        assert!(!rendered.contains("tok-b"));

        // After tok-a expires at 1_060, registering tok-c prunes tok-a and succeeds.
        reg.register("tok-c", Zeroizing::new(303), 1_060).unwrap();
        assert_eq!(reg.verify("tok-c", 1_060).map(|v| **v), Some(303));
        assert!(reg.revoke("tok-b"));
        assert!(!reg.revoke("tok-b"));
        assert_eq!(reg.verify("tok-b", 1_060), None);
        assert_eq!(reg.prune_expired(1_200), 1);
        assert!(reg.is_empty());
    }
}
