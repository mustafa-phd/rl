use super::RestPatternError;
use idempotency_primitives::{
    IdempotencyConfig, IdempotencyError, IdempotencyStore as SharedIdempotencyStore,
};
use secret_primitives::CtDigest32;
use secret_primitives::hmac_framing::compute_hs256_mac_length_prefixed;

ttl_store::define_key_domains! {
    /// نطاق مفاتيح التكافؤ المعزولة بالمستأجر `(tenant_id, key)` في `ex-05-web-db::rest_patterns`.
    pub IdempotencyKeyDomain => b"ex05.rest_patterns.idempotency_key",
}

const REQUEST_FINGERPRINT_DOMAIN: &[u8] = b"ex05.rest_patterns.request_fingerprint.v1";

/// استجابة HTTP مخزّنة لإعادتها عند تكرار نفس `Idempotency-Key` لنفس المستأجر والحمولة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// تذكرة ملكية `RAII` معتمة وأحادية النقل (`!Copy` و`!Clone`) مُعاد استخدامها من
/// [`idempotency_primitives::IdempotencyLease`] وتُستهلك عبر `complete_at` أو `abort`؛
/// وعند إسقاطها دون تسوية بسبب عودة مبكرة بـ `?` أو `panic` تحرّر حجز `InFlight` تلقائيًا.
///
/// ```compile_fail,E0382
/// use ex_05_web_db::rest_patterns::{CachedResponse, IdempotencyDecision, IdempotencyStore};
///
/// let store = IdempotencyStore::try_new(60, 16).unwrap();
/// let IdempotencyDecision::Proceed(lease) =
///     store.begin("t1", "k1", "POST", "/pay", b"{}", 100).unwrap()
/// else {
///     unreachable!();
/// };
/// let _ = lease.complete_at(CachedResponse { status: 200, body: Vec::new() }, 101);
/// // ❌ خطأ ترجمة E0382: تذكرة الملكية أحادية الاستهلاك (`!Copy`/`!Clone`) ولا يجوز إعادة استخدامها
/// let _ = lease.abort();
/// ```
pub type IdempotencyLease<'a> =
    idempotency_primitives::IdempotencyLease<'a, IdempotencyKeyDomain, CachedResponse>;

/// قرار فحص `Idempotency-Key` قبل تنفيذ عملية غير متكافئة، مُعاد استخدامه من
/// [`idempotency_primitives::IdempotencyDecision`].
pub type IdempotencyDecision<'a> =
    idempotency_primitives::IdempotencyDecision<'a, IdempotencyKeyDomain, CachedResponse>;

/// مخزن `Idempotency-Key` معزول بالمستأجر يركّب بدائية [`idempotency_primitives::IdempotencyStore`]
/// بمفاتيح مُعمّاة (`KeyBlinder`) وتذكرة ملكية `RAII` ([`IdempotencyLease`]) بمهلة انتهاء `TTL`
/// وعلامة مائية رتيبة وبصمة طلب ثابتة الزمن ([`CtDigest32`]).
#[derive(Debug)]
pub struct IdempotencyStore {
    inner: SharedIdempotencyStore<IdempotencyKeyDomain, CachedResponse>,
}

impl IdempotencyStore {
    /// ينشئ مخزن تكافؤ بمفاتيح مُعمّاة بمدة صلاحية `ttl_secs` وسقف أقصى `max_entries` دون `panic!`.
    pub fn try_new(ttl_secs: u64, max_entries: usize) -> Result<Self, RestPatternError> {
        let config = IdempotencyConfig::try_new(max_entries.max(1), ttl_secs.max(1))
            .map_err(|_| RestPatternError::CapacityExceeded)?;
        let inner = SharedIdempotencyStore::try_new(config).map_err(|err| match err {
            IdempotencyError::RandomnessUnavailable(_) => RestPatternError::RngUnavailable,
            _ => RestPatternError::CapacityExceeded,
        })?;
        Ok(Self { inner })
    }

    /// عدد السجلات المخزّنة حاليًا (الجارية + المكتملة).
    pub fn len(&self) -> usize {
        self.inner.len().unwrap_or(0)
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty().unwrap_or(true)
    }

    /// يعيد السقف الأقصى لعدد السجلات المسموح بتخزينها في جدول الطلبات الجارية.
    pub fn max_entries(&self) -> usize {
        self.inner.config().max_inflight()
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    pub fn watermark(&self) -> Option<u64> {
        self.inner.watermark().ok().flatten()
    }

    /// يحسب بصمة طلب متدفقة ثابتة الطول داخل [`CtDigest32`] عبر `HMAC-SHA256` مسبوق بالطول
    /// فوق `[method, path, body]` للمقارنة ثابتة الزمن والتصفير عند الإسقاط.
    pub fn request_fingerprint(method: &str, path: &str, body: &[u8]) -> CtDigest32 {
        compute_hs256_mac_length_prefixed(
            REQUEST_FINGERPRINT_DOMAIN,
            &[method.as_bytes(), path.as_bytes(), body],
        )
    }

    /// يحجز `Idempotency-Key` معزولًا بـ `tenant_id` عبر [`idempotency_primitives::IdempotencyStore::reserve_at`]
    /// أو يعيد الاستجابة المخزّنة.
    ///
    /// **العقد والثوابت:**
    /// - يرفض `tenant_id` أو `key` الفارغ/المسافات فقط (`EmptyTenantId` ثم `EmptyIdempotencyKey`).
    /// - يحسب بصمة الطلب عبر [`Self::request_fingerprint`] ويمرّر المفتاح المركّب `[tenant_id.as_bytes(), key.as_bytes()]`
    ///   إلى `self.inner.reserve_at(...)`.
    /// - يحوّل أخطاء [`IdempotencyError`] إلى [`RestPatternError`]:
    ///   `InFlightConflict`، `PayloadMismatch`، `CapacityExceeded`، `StaleLease`، `Clock(_)` -> `ClockOverflow`،
    ///   و`RandomnessUnavailable(_)` -> `RngUnavailable`.
    pub fn begin(
        &self,
        _tenant_id: &str,
        _key: &str,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _now_unix: u64,
    ) -> Result<IdempotencyDecision<'_>, RestPatternError> {
        let _ = (
            &self.inner,
            _tenant_id,
            _key,
            _method,
            _path,
            _body,
            _now_unix,
        );
        todo!(
            "نفّذ IdempotencyStore::begin بتفويض الحجز إلى idempotency_primitives::IdempotencyStore::reserve_at"
        )
    }
}
