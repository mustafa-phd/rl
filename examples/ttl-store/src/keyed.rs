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

mod blinder;
mod idempotency;
mod session;
mod store;

#[doc(hidden)]
pub use self::blinder::KeyDomainSeal;
pub use self::blinder::{BlindedKey, DomainTag, KeyBlinder, KeyDomain, KeyInput, domain_bytes_eq};
pub use self::idempotency::{
    DEFAULT_COMPLETED_TTL_SECS, DEFAULT_INFLIGHT_TTL_SECS, DEFAULT_MAX_COMPLETED_IDEMPOTENCY,
    DEFAULT_MAX_INFLIGHT_IDEMPOTENCY, IdempotencyConfig, IdempotencyDecision, IdempotencyError,
    IdempotencyLease, IdempotencyStore,
};
pub use self::session::{
    AuthIssuer, BlindedSessionRegistry, DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS,
    SessionRegistryError, SessionVerifier, current_unix_timestamp,
};
pub use self::store::{KeyedTtlStore, MonotonicKeyedTtlStore};
pub use crate::define_key_domains;
pub use zeroize::ZeroizeOnDrop;
