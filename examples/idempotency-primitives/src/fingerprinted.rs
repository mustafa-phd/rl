//! مخزن تكافؤ مُبصَّم ([`FingerprintedIdempotencyStore`]) يجمع اشتقاق بصمة الطلب المسبوقة بالطول
//! (`HMAC-SHA256`) مع [`IdempotencyStore`] في بدائية واحدة محمية بـ `Drop` و`ZeroizeOnDrop`
//! وحجب `Debug`.

use std::fmt;

use secret_primitives::hmac_framing::compute_hs256_mac_length_prefixed;
use secret_primitives::{CtDigest32, SecretKeyBytes};
use ttl_store::Clock;
use ttl_store::keyed::{KeyBlinder, KeyDomain, KeyInput};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    IdempotencyConfig, IdempotencyDecision, IdempotencyError, IdempotencyLease, IdempotencyStore,
    LeaseSettlementError,
};

/// مخزن تكافؤ (`Idempotency-Key`) مزوّد ببصمة طلب مدمجة (`HMAC-SHA256` مسبوقة بالطول) فوق
/// [`IdempotencyStore<D, V>`]، مع تصفير مفتاح البصمة عند الإسقاط (`Drop`/`ZeroizeOnDrop`)
/// وحجب كامل لمفاتيح التعمية والبصمة في `Debug`.
///
/// لا يتحقق قيد [`ZeroizeOnDrop`] على المخزن إلا عندما يحقق نوع الاستجابة `V` نفسه [`ZeroizeOnDrop`]:
///
/// ```compile_fail,E0277
/// use idempotency_primitives::FingerprintedIdempotencyStore;
/// use zeroize::ZeroizeOnDrop;
///
/// ttl_store::define_key_domains! {
///     DocTestDomain => b"idempotency_primitives.doctest.non_zeroize.v1",
/// }
///
/// fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
///
/// // ❌ خطأ ترجمة E0277: النوع `u32` لا يطبّق `ZeroizeOnDrop`
/// assert_zeroize_on_drop::<FingerprintedIdempotencyStore<DocTestDomain, u32>>();
/// ```
pub struct FingerprintedIdempotencyStore<D: KeyDomain, V> {
    fingerprint_key: SecretKeyBytes<32>,
    inner: IdempotencyStore<D, V>,
}

impl<D: KeyDomain, V> Drop for FingerprintedIdempotencyStore<D, V> {
    fn drop(&mut self) {
        self.fingerprint_key.zeroize();
    }
}

impl<D: KeyDomain, V: ZeroizeOnDrop> ZeroizeOnDrop for FingerprintedIdempotencyStore<D, V> {}

impl<D: KeyDomain, V> fmt::Debug for FingerprintedIdempotencyStore<D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FingerprintedIdempotencyStore")
            .field("fingerprint_key", &self.fingerprint_key)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<D: KeyDomain, V> FingerprintedIdempotencyStore<D, V> {
    /// ينشئ مخزن تكافؤ مُبصَّم بمفتاح بصمة عشوائي من عشوائية النظام (`CSPRNG`).
    pub fn try_new(config: IdempotencyConfig) -> Result<Self, IdempotencyError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(IdempotencyError::RandomnessUnavailable)?;
        let fingerprint_key = SecretKeyBytes::new(raw);
        raw.zeroize();
        Ok(Self::from_fingerprint_key(fingerprint_key, config))
    }

    /// ينشئ مخزن تكافؤ مُبصَّم من مفتاح بصمة محدَّد (`SecretKeyBytes<32>`)، ويشتق منه مفتاح تعمية
    /// مستقل مفصول النطاق (`D::DOMAIN`) لمخزن المفاتيح الداخلي.
    pub fn from_fingerprint_key(
        fingerprint_key: impl Into<SecretKeyBytes<32>>,
        config: IdempotencyConfig,
    ) -> Self {
        let fingerprint_key = fingerprint_key.into();
        let derived = compute_hs256_mac_length_prefixed(
            fingerprint_key.as_slice(),
            &[
                b"idempotency_primitives.blinder_key.v1",
                D::DOMAIN.as_bytes(),
            ],
        );
        let blinder = KeyBlinder::from_key(SecretKeyBytes::new(*derived.as_bytes()));
        Self {
            fingerprint_key,
            inner: IdempotencyStore::from_blinder(blinder, config),
        }
    }

    /// يحسب بصمة `HMAC-SHA256` مسبوقة بالطول فوق شرائح الطلب بصفر تخصيصات كومة.
    #[inline]
    pub fn fingerprint_parts(&self, parts: &[&[u8]]) -> CtDigest32 {
        compute_hs256_mac_length_prefixed(self.fingerprint_key.as_slice(), parts)
    }

    /// يعيد إعدادات المخزن الحالية.
    pub const fn config(&self) -> IdempotencyConfig {
        self.inner.config()
    }

    /// يعيد مرجعًا إلى [`IdempotencyStore`] الداخلي.
    pub const fn store(&self) -> &IdempotencyStore<D, V> {
        &self.inner
    }

    /// يحسب بصمة `fingerprint_parts` خارج القفل ثم يحجز المفتاح ذرّيًا عند `now_unix`.
    pub fn reserve_fingerprinted_at<'a, K: KeyInput<D>>(
        &'a self,
        key: K,
        fingerprint_parts: &[&[u8]],
        now_unix: u64,
    ) -> Result<IdempotencyDecision<'a, D, V>, IdempotencyError>
    where
        V: Clone,
    {
        let fingerprint = self.fingerprint_parts(fingerprint_parts);
        self.inner.reserve_at(key, fingerprint, now_unix)
    }

    /// يحسب بصمة `fingerprint_parts` خارج القفل ثم يحجز المفتاح ذرّيًا باستخدام `clock`.
    pub fn reserve_fingerprinted<'a, K: KeyInput<D>>(
        &'a self,
        key: K,
        fingerprint_parts: &[&[u8]],
        clock: &dyn Clock,
    ) -> Result<IdempotencyDecision<'a, D, V>, IdempotencyError>
    where
        V: Clone,
    {
        let fingerprint = self.fingerprint_parts(fingerprint_parts);
        self.inner.reserve(key, fingerprint, clock)
    }

    /// يفحص المفتاح ذرّيًا ببصمة جاهزة [`CtDigest32`] عند `now_unix`.
    pub fn reserve_at<'a, K: KeyInput<D>>(
        &'a self,
        key: K,
        request_fingerprint: CtDigest32,
        now_unix: u64,
    ) -> Result<IdempotencyDecision<'a, D, V>, IdempotencyError>
    where
        V: Clone,
    {
        self.inner.reserve_at(key, request_fingerprint, now_unix)
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    pub fn watermark(&self) -> Result<Option<u64>, IdempotencyError> {
        self.inner.watermark()
    }

    /// يكمل حجزًا عند الطابع الزمني `now_unix`.
    pub fn complete_at<'a>(
        &self,
        lease: IdempotencyLease<'a, D, V>,
        response: V,
        now_unix: u64,
    ) -> Result<(), LeaseSettlementError<'a, D, V>> {
        self.inner.complete_at(lease, response, now_unix)
    }

    /// يكمل حجزًا باستخدام الساعة الجدارية `clock`.
    pub fn complete<'a>(
        &self,
        lease: IdempotencyLease<'a, D, V>,
        response: V,
        clock: &dyn Clock,
    ) -> Result<(), LeaseSettlementError<'a, D, V>> {
        self.inner.complete(lease, response, clock)
    }

    /// يُلغي حجزًا صراحةً.
    pub fn abort<'a>(
        &self,
        lease: IdempotencyLease<'a, D, V>,
    ) -> Result<(), LeaseSettlementError<'a, D, V>> {
        self.inner.abort(lease)
    }

    /// عدد السجلات الحالية في جدول `inflight`.
    pub fn inflight_len(&self) -> Result<usize, IdempotencyError> {
        self.inner.inflight_len()
    }

    /// عدد السجلات الحالية في جدول `completed`.
    pub fn completed_len(&self) -> Result<usize, IdempotencyError> {
        self.inner.completed_len()
    }

    /// إجمالي السجلات المخزّنة في كلا الجدولين (`inflight + completed`).
    pub fn len(&self) -> Result<usize, IdempotencyError> {
        self.inner.len()
    }

    /// يعيد `true` إذا كان كلا الجدولين فارغَين.
    pub fn is_empty(&self) -> Result<bool, IdempotencyError> {
        self.inner.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    ttl_store::define_key_domains! {
        TestFingerprintedDomain => b"idempotency_primitives.test.fingerprinted.v1",
    }

    #[test]
    fn fingerprinted_store_replays_rejects_mismatch_redacts_debug_and_zeroizes() {
        use zeroize::Zeroizing;

        rl_test_utils::assert_zeroize_on_drop::<
            FingerprintedIdempotencyStore<TestFingerprintedDomain, Zeroizing<u32>>,
        >();

        let cfg = IdempotencyConfig::try_new(4, 600).unwrap();
        let store = FingerprintedIdempotencyStore::<TestFingerprintedDomain, Zeroizing<u32>>::from_fingerprint_key(
            [0x42u8; 32],
            cfg,
        );
        let debug_out = format!("{store:?}");
        assert!(debug_out.contains("REDACTED"));
        assert!(!debug_out.contains("66, 66"));

        let key = [b"tenant-a".as_slice(), b"idem-1".as_slice()];
        let parts = [b"POST".as_slice(), b"/pay".as_slice(), b"{}"];
        let IdempotencyDecision::Proceed(lease) = store
            .reserve_fingerprinted_at(key.as_slice(), &parts, 1_000)
            .unwrap()
        else {
            panic!("expected Proceed");
        };
        assert_eq!(
            store.reserve_fingerprinted_at(key.as_slice(), &parts, 1_001),
            Err(IdempotencyError::InFlightConflict)
        );
        assert_eq!(
            store.reserve_fingerprinted_at(
                key.as_slice(),
                &[b"POST".as_slice(), b"/pay".as_slice(), b"{\"x\":1}"],
                1_001
            ),
            Err(IdempotencyError::PayloadMismatch)
        );
        store
            .complete_at(lease, Zeroizing::new(201), 1_002)
            .unwrap();
        assert_eq!(
            store.reserve_fingerprinted_at(key.as_slice(), &parts, 1_003),
            Ok(IdempotencyDecision::Replay(Zeroizing::new(201)))
        );
    }
}
