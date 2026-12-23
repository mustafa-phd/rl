//! مخزن `TTL` محدود السعة ومفصول بالنطاق (`KeyedTtlStore<D, V>`) يحوّل المفاتيح السرّية الخام
//! إلى بصمات [`CtDigest32`] عبر `HMAC-SHA256` بمفتاح عشوائي لكل مثيل (`SecretKeyBytes<32>`).
//!
//! يضمن هذا التغليف أن الأسرار الخام (مثل تحدّيات `WebAuthn` أو `selector` أو `OAuth state`)
//! لا تُخزَّن أبدًا في سلال `HashMap` أو كومة الانتهاء `BinaryHeap`، كما يرث التصفير التلقائي
//! عند الإسقاط (`ZeroizeOnDrop`) وحجب التفاصيل في `Debug`.

use hmac::{KeyInit, Mac};
use secret_primitives::{CtDigest32, SecretKeyBytes};
use std::fmt;
use std::marker::PhantomData;
use token_primitives::HmacSha256;
use ttl_store::{BoundedTtlStore, CapacityExceeded, OverflowPolicy};
use zeroize::ZeroizeOnDrop;

/// سمة تفصل نطاق مفاتيح [`KeyedTtlStore`] وقت الترجمة وداخل مدخل `HMAC-SHA256`.
pub trait KeyDomain {
    /// وسم النطاق المسبوق بالطول داخل حساب `HMAC-SHA256`.
    const DOMAIN: &'static [u8];
}

/// مخزن `TTL` محدود السعة يحوّل المفاتيح النصية الخام إلى [`CtDigest32`] مفصول بالنطاق `D`
/// باستخدام مفتاح `HMAC-SHA256` عشوائي خاص بكل مثيل (`SecretKeyBytes<32>`).
pub struct KeyedTtlStore<D, V> {
    hmac_key: SecretKeyBytes<32>,
    store: BoundedTtlStore<CtDigest32, V>,
    _domain: PhantomData<D>,
}

impl<D, V> ZeroizeOnDrop for KeyedTtlStore<D, V> {}

impl<D, V> fmt::Debug for KeyedTtlStore<D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedTtlStore")
            .field("hmac_key", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .finish()
    }
}

impl<D: KeyDomain, V> KeyedTtlStore<D, V> {
    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` عشوائي من مولّد النظام (`getrandom`).
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Result<Self, getrandom::Error> {
        let hmac_key = SecretKeyBytes::<32>::try_from_writer(|out| getrandom::fill(out))?;
        Ok(Self {
            hmac_key,
            store: BoundedTtlStore::new(max_entries, overflow_policy),
            _domain: PhantomData,
        })
    }

    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` عشوائي من مولّد النظام.
    ///
    /// # Panics
    /// يتوقف فقط إذا تعذّر الوصول إلى مولّد العشوائية التشفيري لنظام التشغيل (`getrandom`).
    pub fn new(max_entries: usize, overflow_policy: OverflowPolicy) -> Self {
        Self::try_new(max_entries, overflow_policy)
            .expect("OS CSPRNG must be available to initialize KeyedTtlStore")
    }

    fn derive_key(&self, raw_key: &str) -> CtDigest32 {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(self.hmac_key.as_slice())
            .expect("32-byte HMAC-SHA256 key is always valid");
        mac.update(&(D::DOMAIN.len() as u64).to_be_bytes());
        mac.update(D::DOMAIN);
        mac.update(&(raw_key.len() as u64).to_be_bytes());
        mac.update(raw_key.as_bytes());
        let bytes = mac.finalize().into_bytes();
        CtDigest32::new(bytes.into())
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

    /// يفرغ جميع السجلات.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يتحقق مما إذا كان المفتاح موجودًا (بغض النظر عن الساعة).
    pub fn contains_key(&self, key: &str) -> bool {
        let digest = self.derive_key(key);
        self.store.get(&digest).is_some()
    }

    /// يتحقق مما إذا كان المفتاح موجودًا وحيًا عند اللحظة `now_unix`.
    pub fn contains_live(&self, key: &str, now_unix: u64) -> bool {
        let digest = self.derive_key(key);
        self.store.get_live(&digest, now_unix).is_some()
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get(&self, key: &str) -> Option<&V> {
        let digest = self.derive_key(key);
        self.store.get(&digest)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live(&self, key: &str, now_unix: u64) -> Option<&V> {
        let digest = self.derive_key(key);
        self.store.get_live(&digest, now_unix)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        let digest = self.derive_key(key);
        self.store.get_mut(&digest)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live_mut(&mut self, key: &str, now_unix: u64) -> Option<&mut V> {
        let digest = self.derive_key(key);
        self.store.get_live_mut(&digest, now_unix)
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix` بعد تقليم المنتهي عند `now_unix`.
    pub fn insert(
        &mut self,
        key: &str,
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        let digest = self.derive_key(key);
        self.store.insert(digest, value, expires_at_unix, now_unix)
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن.
    pub fn insert_permanent(&mut self, key: &str, value: V) -> Result<u64, CapacityExceeded> {
        let digest = self.derive_key(key);
        self.store.insert_permanent(digest, value)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته (إن وُجدت).
    pub fn remove(&mut self, key: &str) -> Option<V> {
        let digest = self.derive_key(key);
        self.store.remove(&digest)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn remove_live(&mut self, key: &str, now_unix: u64) -> Option<V> {
        let digest = self.derive_key(key);
        self.store.remove_live(&digest, now_unix)
    }

    /// يقلّم جميع السجلات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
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
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DomainA;
    impl KeyDomain for DomainA {
        const DOMAIN: &'static [u8] = b"test.domain.a";
    }

    struct DomainB;
    impl KeyDomain for DomainB {
        const DOMAIN: &'static [u8] = b"test.domain.b";
    }

    #[test]
    fn keyed_ttl_store_enforces_capacity_ttl_zeroize_and_redacts_debug() {
        rl_test_utils::assert_zeroize_on_drop::<KeyedTtlStore<DomainA, u64>>();

        let mut store = KeyedTtlStore::<DomainA, u64>::new(2, OverflowPolicy::RejectOnFull);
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
    fn keyed_ttl_store_separates_domains_and_instances() {
        let store_a = KeyedTtlStore::<DomainA, u32>::new(4, OverflowPolicy::RejectOnFull);
        let store_b = KeyedTtlStore::<DomainB, u32>::new(4, OverflowPolicy::RejectOnFull);
        assert_ne!(
            store_a.derive_key("same-input"),
            store_b.derive_key("same-input")
        );

        // Even with identical HMAC key, distinct domains produce distinct digests.
        let fixed_key_a = KeyedTtlStore::<DomainA, u32> {
            hmac_key: SecretKeyBytes::new([0x42u8; 32]),
            store: BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull),
            _domain: PhantomData,
        };
        let fixed_key_b = KeyedTtlStore::<DomainB, u32> {
            hmac_key: SecretKeyBytes::new([0x42u8; 32]),
            store: BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull),
            _domain: PhantomData,
        };
        assert_ne!(
            fixed_key_a.derive_key("same-input"),
            fixed_key_b.derive_key("same-input")
        );
    }
}
