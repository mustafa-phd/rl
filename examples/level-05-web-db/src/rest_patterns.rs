//! الدرس 5.1: أنماط REST الإنتاجية — مخزن `Idempotency-Key` ببصمة حمولة (`HMAC-SHA256`)،
//! والطلبات الشرطية (`ETag` / `If-None-Match` -> `304` و`If-Match` -> `412`)،
//! وترقيم الصفحات بالمؤشر المعتم (`Opaque Base64url Keyset Cursor`) الثابت تحت الكتابات المتزامنة.

use std::fmt;
use std::sync::Arc;

use crate::key_domains::IdempotencyKeyDomain;
use idempotency_primitives::{
    IdempotencyConfig, IdempotencyDecision as StoreDecision, IdempotencyError,
    IdempotencyLease as StoreLease, IdempotencyStore as CoreIdempotencyStore,
};
pub use secret_primitives::{CtDigest32, SecretKeyBytes};
use thiserror::Error;
use token_primitives::compute_hs256_mac_length_prefixed;
use ttl_store::keyed::KeyBlinder;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// أخطاء عمليات REST الإنتاجية (`Idempotency-Key`، `ETag`، والمؤشرات المعتمة).
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestPatternError {
    #[error("tenant id must not be empty")]
    EmptyTenantId,
    #[error("idempotency key must not be empty")]
    EmptyIdempotencyKey,
    #[error(
        "idempotency store capacity reached; retry after active keys expire (503 Service Unavailable)"
    )]
    StoreCapacityExceeded,
    #[error("idempotency key is currently locked by an in-flight request (409 Conflict)")]
    InFlightConflict,
    #[error("idempotency key reused with a different request payload (422/409 Conflict)")]
    PayloadMismatch,
    #[error("idempotency key not found for completion")]
    UnknownIdempotencyKey,
    #[error("idempotency lease is stale, already completed, or no longer in-flight")]
    StaleLease,
    #[error("precondition failed: ETag mismatch (412 Precondition Failed)")]
    PreconditionFailed,
    #[error("invalid ETag value: bytes must satisfy RFC 9110 etagc")]
    InvalidEntityTag,
    #[error("invalid opaque pagination cursor")]
    InvalidCursor,
}

impl From<IdempotencyError> for RestPatternError {
    fn from(err: IdempotencyError) -> Self {
        match err {
            IdempotencyError::InFlightConflict => Self::InFlightConflict,
            IdempotencyError::PayloadMismatch => Self::PayloadMismatch,
            IdempotencyError::CapacityExceeded => Self::StoreCapacityExceeded,
            IdempotencyError::StaleLease => Self::StaleLease,
            _ => Self::StaleLease,
        }
    }
}

/// تذكرة `RAII` معتمة وأحادية النقل (`Move-Only`) تُعاد عند حجز المفتاح وتُستهلك في `complete` أو `abort`
/// (أو تحرّر الحجز تلقائيًا عند الإسقاط `Drop` في حال العودة المبكرة) لمنع العامل المتعثر بعد انتهاء
/// `TTL` من الكتابة فوق سجل أحدث أو حذفه، بصفر تخصيص على الكومة.
#[derive(Debug, PartialEq, Eq)]
pub struct IdempotencyLease<'a> {
    inner: StoreLease<'a, IdempotencyKeyDomain, CachedResponse>,
    started_at_unix: u64,
}

impl IdempotencyLease<'_> {
    /// يعيد رقم الجيل المرتبط بهذا الحجز.
    pub const fn generation(&self) -> u64 {
        self.inner.generation()
    }

    /// يكمل الحجز ويحفظ الاستجابة في جدول `completed` عند الطابع الزمني `now_unix`.
    pub fn complete_at(
        self,
        response: CachedResponse,
        now_unix: u64,
    ) -> Result<(), RestPatternError> {
        self.inner
            .complete_at(response, now_unix)
            .map_err(RestPatternError::from)
    }

    /// يُلغي الحجز صراحةً ويحرّر المفتاح من جدول `inflight`.
    pub fn abort(self) -> Result<(), RestPatternError> {
        self.inner.abort().map_err(RestPatternError::from)
    }
}

/// نتيجة فحص `Idempotency-Key` قبل تنفيذ عملية غير متكافئة (مثل إنشاء دفعة).
#[derive(Debug, PartialEq, Eq)]
pub enum IdempotencyDecision<'a> {
    /// تم حجز المفتاح ذرّيًا — نفّذ العملية ثم استهلك التذكرة في `complete` (أو `abort` عند فشل عابر).
    Proceed(IdempotencyLease<'a>),
    /// تم العثور على استجابة مخزّنة لنفس المفتاح ونفس بصمة الحمولة — أعدها فورًا دون إعادة التنفيذ.
    Replay(CachedResponse),
}

/// استجابة HTTP مخزّنة لإعادتها عند تكرار نفس `Idempotency-Key` بمشاركة خالية من النسخ عبر `Arc<[u8]>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub body: Arc<[u8]>,
}

impl CachedResponse {
    /// ينشئ استجابة مخزّنة بمخزن بايتات مشترك غير قابل للتعديل (`Arc<[u8]>`).
    pub fn new(status: u16, body: impl Into<Arc<[u8]>>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }
}

fn validate_tenant_and_key<'a>(
    tenant_id: &'a str,
    key: &'a str,
) -> Result<(&'a str, &'a str), RestPatternError> {
    let tenant = tenant_id.trim();
    if tenant.is_empty() {
        return Err(RestPatternError::EmptyTenantId);
    }
    let trimmed_key = key.trim();
    if trimmed_key.is_empty() {
        return Err(RestPatternError::EmptyIdempotencyKey);
    }
    Ok((tenant, trimmed_key))
}

/// مخزن `Idempotency-Key` ذرّي معزول بالمستأجر `(tenant_id, key)` ومقيّد السعة بـ `max_entries`
/// ومُفوَّض إلى [`idempotency_primitives::IdempotencyStore`] بجدولين مفصولين (`inflight` بسياسة
/// `RejectOnFull` و`completed` بسياسة `EvictSoonest`) مع تذكرة `RAII` ([`IdempotencyLease`]).
pub struct IdempotencyStore {
    fingerprint_key: SecretKeyBytes<32>,
    inner: CoreIdempotencyStore<IdempotencyKeyDomain, CachedResponse>,
}

impl Drop for IdempotencyStore {
    fn drop(&mut self) {
        self.fingerprint_key.zeroize();
    }
}

impl ZeroizeOnDrop for IdempotencyStore {}

impl fmt::Debug for IdempotencyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyStore")
            .field("fingerprint_key", &self.fingerprint_key)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl IdempotencyStore {
    /// ينشئ مخزن تكافؤ بمفتاح بصمة (`HMAC-SHA256`) محمي بـ [`SecretKeyBytes<32>`]
    /// ومدة صلاحية (`TTL`) بالثواني وسقف سعة أقصى (`max_entries`).
    pub fn new(
        fingerprint_key: impl Into<SecretKeyBytes<32>>,
        ttl_secs: u64,
        max_entries: usize,
    ) -> Self {
        let fingerprint_key = fingerprint_key.into();
        let derived = compute_hs256_mac_length_prefixed(
            &fingerprint_key,
            &[b"level05.rest.idempotency_store_key"],
        );
        let store_key = SecretKeyBytes::new(*derived.as_bytes());
        let blinder = KeyBlinder::from_key(store_key);
        let config =
            IdempotencyConfig::try_new(max_entries.max(1), ttl_secs.max(1)).unwrap_or_default();
        Self {
            fingerprint_key,
            inner: CoreIdempotencyStore::from_blinder(blinder, config),
        }
    }

    fn fingerprint(&self, tenant_id: &str, method: &str, path: &str, body: &[u8]) -> CtDigest32 {
        compute_hs256_mac_length_prefixed(
            &self.fingerprint_key,
            &[
                tenant_id.as_bytes(),
                method.as_bytes(),
                path.as_bytes(),
                body,
            ],
        )
    }

    /// يحجز `(tenant_id, key)` ذرّيًا أو يعيد الاستجابة المخزّنة، ويرفض اختلاف الحمولة أو التزامن المكرر أو امتلاء السعة.
    pub fn begin(
        &self,
        tenant_id: &str,
        key: &str,
        method: &str,
        path: &str,
        body: &[u8],
        now_unix: u64,
    ) -> Result<IdempotencyDecision<'_>, RestPatternError> {
        let (tenant, trimmed_key) = validate_tenant_and_key(tenant_id, key)?;
        let fp = self.fingerprint(tenant, method, path, body);
        let parts = [tenant.as_bytes(), trimmed_key.as_bytes()];

        match self.inner.reserve_at(parts.as_slice(), fp, now_unix)? {
            StoreDecision::Proceed(inner) => Ok(IdempotencyDecision::Proceed(IdempotencyLease {
                inner,
                started_at_unix: now_unix,
            })),
            StoreDecision::Replay(resp) => Ok(IdempotencyDecision::Replay(resp)),
        }
    }

    /// يحفظ الاستجابة النهائية لمفتاح محجوز بعد التحقق من أن `lease` ما زالت تطابق جيل السجل وحالة `InFlight`،
    /// وإلا يعيد `Err(RestPatternError::StaleLease)` دون تعديل أي سجل أحدث.
    pub fn complete(
        &self,
        lease: IdempotencyLease<'_>,
        response: CachedResponse,
    ) -> Result<(), RestPatternError> {
        let started_at_unix = lease.started_at_unix;
        self.inner
            .complete_at(lease.inner, response, started_at_unix)
            .map_err(RestPatternError::from)
    }

    /// يُحرّر المفتاح عند فشل عابر قبل تنفيذ الأثر الجانبي فقط إذا كانت `lease` ما زالت تطابق جيل السجل وحالة `InFlight`،
    /// وإلا يعيد `Err(RestPatternError::StaleLease)` دون حذف سجل أحدث أو مكتمل.
    pub fn abort(&self, lease: IdempotencyLease<'_>) -> Result<(), RestPatternError> {
        self.inner
            .abort(lease.inner)
            .map_err(RestPatternError::from)
    }
}

/// قوة وسم الكيان (`ETag`) وفق RFC 9110 §8.8.3 لمنع التباس القيم المنطقية عند حدّ التزامن.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EntityTagStrength {
    /// وسم قوي (`"v1"`): يتطلب تطابقًا بايت-ببايت ويصلح لـ `If-Match`.
    Strong,
    /// وسم ضعيف (`W/"v1"`): يدل على تكافؤ دلالي ويصلح لـ `If-None-Match` فقط.
    Weak,
}

/// وسم كيان HTTP (`ETag`) وفق RFC 9110 §8.8.3 (قوي `"v1"` أو ضعيف `W/"v1"`).
///
/// الحقول خاصة لمنع تجاوز التحقق من بايتات `etagc` (مثل علامات الاقتباس الداخلية أو حقن CRLF):
///
/// ```compile_fail,E0451
/// use level_05_web_db::rest_patterns::{EntityTag, EntityTagStrength};
///
/// // ❌ خطأ ترجمة E0451: حقول EntityTag خاصة ولا يمكن بناؤها مباشرة دون المرور عبر الباني المفحوص
/// let _forged = EntityTag {
///     strength: EntityTagStrength::Strong,
///     tag: "v1\"\r\nX-Injected: 1".to_string(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTag {
    strength: EntityTagStrength,
    tag: String,
}

impl EntityTag {
    /// ينشئ `ETag` بقوة صريحة ([`EntityTagStrength`]) بعد التحقق من مطابقة كل بايت لقواعد `etagc` في RFC 9110 §8.8.3.
    pub fn try_new(
        strength: EntityTagStrength,
        tag: impl Into<String>,
    ) -> Result<Self, RestPatternError> {
        let tag = tag.into();
        if !tag.bytes().all(is_valid_etagc) {
            return Err(RestPatternError::InvalidEntityTag);
        }
        Ok(Self { strength, tag })
    }

    /// ينشئ `ETag` قويًا (مناسب لـ `If-Match` والتحكم بالتزامن التفاؤلي) بعد التحقق من `etagc`.
    pub fn try_strong(tag: impl Into<String>) -> Result<Self, RestPatternError> {
        Self::try_new(EntityTagStrength::Strong, tag)
    }

    /// ينشئ `ETag` ضعيفًا (مناسب للتكافؤ الدلالي في `If-None-Match` والتخزين المؤقت) بعد التحقق من `etagc`.
    pub fn try_weak(tag: impl Into<String>) -> Result<Self, RestPatternError> {
        Self::try_new(EntityTagStrength::Weak, tag)
    }

    /// يعيد قوة الوسم الصريحة ([`EntityTagStrength`]).
    pub const fn strength(&self) -> EntityTagStrength {
        self.strength
    }

    /// يعيد `true` إذا كان الوسم ضعيفًا (`W/"..."`).
    pub const fn is_weak(&self) -> bool {
        matches!(self.strength, EntityTagStrength::Weak)
    }

    /// يعيد قيمة الوسم المحقَّقة دون علامتَي الاقتباس.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// يطبع قيمة ترويسة `ETag` القياسية (`"..."` أو `W/"..."`).
    pub fn to_header_value(&self) -> String {
        match self.strength {
            EntityTagStrength::Weak => format!("W/\"{}\"", self.tag),
            EntityTagStrength::Strong => format!("\"{}\"", self.tag),
        }
    }

    /// يحلّل قيمة `ETag` قياسية (`"abc"` أو `W/"abc"`) مع التحقق من بايتات `etagc` وفق RFC 9110 §8.8.3.
    pub fn parse(raw: &str) -> Option<Self> {
        let parsed = EntityTagRef::parse(raw)?;
        Some(Self {
            strength: parsed.strength,
            tag: parsed.tag.to_string(),
        })
    }

    /// يعيد عرضًا مستعارًا ([`EntityTagRef`]) دون نسخ الكومة.
    pub fn as_tag_ref(&self) -> EntityTagRef<'_> {
        EntityTagRef {
            strength: self.strength,
            tag: &self.tag,
        }
    }

    /// المقارنة القوية وفق RFC 9110 §8.8.3.2: كلا الوسمين قويان ومتطابقان حرفيًا.
    pub fn strong_eq(&self, other: &Self) -> bool {
        self.strength == EntityTagStrength::Strong
            && other.strength == EntityTagStrength::Strong
            && self.tag == other.tag
    }

    /// المقارنة الضعيفة وفق RFC 9110 §8.8.3.2: تتطابق قيمة الوسم بغض النظر عن `W/`.
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.tag == other.tag
    }
}

/// عرض مستعار صفر التخصيص لوسم كيان HTTP (`ETag`) وفق RFC 9110 §8.8.3.
///
/// الحقول خاصة لمنع تجاوز التحقق من بايتات `etagc`:
///
/// ```compile_fail,E0451
/// use level_05_web_db::rest_patterns::{EntityTagRef, EntityTagStrength};
///
/// // ❌ خطأ ترجمة E0451: حقول EntityTagRef خاصة ولا يمكن بناؤها مباشرة
/// let _forged = EntityTagRef {
///     strength: EntityTagStrength::Strong,
///     tag: "bad\"tag",
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityTagRef<'a> {
    strength: EntityTagStrength,
    tag: &'a str,
}

impl<'a> EntityTagRef<'a> {
    /// ينشئ عرضًا مستعارًا لـ `ETag` بصفر تخصيص وبقوة صريحة ([`EntityTagStrength`]) بعد التحقق من `etagc`.
    pub fn try_new(strength: EntityTagStrength, tag: &'a str) -> Result<Self, RestPatternError> {
        if !tag.bytes().all(is_valid_etagc) {
            return Err(RestPatternError::InvalidEntityTag);
        }
        Ok(Self { strength, tag })
    }

    /// ينشئ عرضًا مستعارًا لـ `ETag` قوي بصفر تخصيص بعد التحقق من `etagc`.
    pub fn try_strong(tag: &'a str) -> Result<Self, RestPatternError> {
        Self::try_new(EntityTagStrength::Strong, tag)
    }

    /// ينشئ عرضًا مستعارًا لـ `ETag` ضعيف بصفر تخصيص بعد التحقق من `etagc`.
    pub fn try_weak(tag: &'a str) -> Result<Self, RestPatternError> {
        Self::try_new(EntityTagStrength::Weak, tag)
    }

    /// يعيد قوة الوسم الصريحة ([`EntityTagStrength`]).
    pub const fn strength(&self) -> EntityTagStrength {
        self.strength
    }

    /// يعيد `true` إذا كان الوسم ضعيفًا (`W/"..."`).
    pub const fn is_weak(&self) -> bool {
        matches!(self.strength, EntityTagStrength::Weak)
    }

    /// يعيد قيمة الوسم المحقَّقة دون علامتَي الاقتباس.
    pub const fn tag(&self) -> &'a str {
        self.tag
    }

    /// يحلّل قيمة `ETag` قياسية (`"abc"` أو `W/"abc"`) دون تخصيص كومة مع التحقق من بايتات `etagc`.
    pub fn parse(raw: &'a str) -> Option<Self> {
        let s = raw.trim();
        let (strength, rest) = if let Some(after) = s.strip_prefix("W/") {
            (EntityTagStrength::Weak, after)
        } else {
            (EntityTagStrength::Strong, s)
        };
        let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
        Self::try_new(strength, inner).ok()
    }

    /// المقارنة القوية وفق RFC 9110 §8.8.3.2: كلا الوسمين قويان ومتطابقان حرفيًا.
    pub fn strong_eq(&self, other: EntityTagRef<'_>) -> bool {
        self.strength == EntityTagStrength::Strong
            && other.strength == EntityTagStrength::Strong
            && self.tag == other.tag
    }

    /// المقارنة الضعيفة وفق RFC 9110 §8.8.3.2: تتطابق قيمة الوسم بغض النظر عن `W/`.
    pub fn weak_eq(&self, other: EntityTagRef<'_>) -> bool {
        self.tag == other.tag
    }
}

/// يتحقق من مطابقة البايت لقواعد `etagc` في RFC 9110 §8.8.3 (`0x21`, `0x23..=0x7E`, `0x80..=0xFF`).
fn is_valid_etagc(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}

/// مكرّر كسول صفر التخصيص لقوائم `ETag` في ترويسات `If-None-Match` و`If-Match`
/// يحترم علامات الاقتباس المزدوجة حتى لا تُفسَد الفواصل داخل وسم صالح مثل `"v1,a", W/"v2,b"`.
#[derive(Debug, Clone)]
pub struct EtagListIter<'a> {
    rest: &'a str,
    done: bool,
}

impl<'a> EtagListIter<'a> {
    /// ينشئ مكرّرًا كسولًا فوق نص قائمة `ETag`.
    pub const fn new(header: &'a str) -> Self {
        Self {
            rest: header,
            done: false,
        }
    }
}

impl<'a> Iterator for EtagListIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut in_quotes = false;
        for (idx, byte) in self.rest.bytes().enumerate() {
            match byte {
                b'"' => in_quotes = !in_quotes,
                b',' if !in_quotes => {
                    let item = &self.rest[..idx];
                    self.rest = &self.rest[idx + 1..];
                    return Some(item);
                }
                _ => {}
            }
        }
        self.done = true;
        let item = self.rest;
        self.rest = "";
        Some(item)
    }
}

/// يقيّم ترويسة `If-None-Match` (المقارنة الضعيفة) بصفر تخصيص كومة: يعيد `true` إذا وجب إرجاع `304 Not Modified`.
pub fn is_not_modified(if_none_match: &str, current: &EntityTag) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    let current_ref = current.as_tag_ref();
    EtagListIter::new(trimmed)
        .filter_map(EntityTagRef::parse)
        .any(|candidate| candidate.weak_eq(current_ref))
}

/// يقيّم ترويسة `If-Match` (المقارنة القوية) للتزامن التفاؤلي بصفر تخصيص كومة: يرفض بـ `412 Precondition Failed` عند التعارض.
pub fn enforce_if_match(if_match: &str, current: &EntityTag) -> Result<(), RestPatternError> {
    let trimmed = if_match.trim();
    if trimmed == "*" {
        return Ok(());
    }
    let current_ref = current.as_tag_ref();
    let matched = EtagListIter::new(trimmed)
        .filter_map(EntityTagRef::parse)
        .any(|candidate| candidate.strong_eq(current_ref));
    if matched {
        Ok(())
    } else {
        Err(RestPatternError::PreconditionFailed)
    }
}

mod pagination;
pub use pagination::{
    CursorPage, KeysetCursor, MAX_KEYSET_CURSOR_TOKEN_BYTES, TimelineEvent, paginate_keyset,
};

#[cfg(test)]
#[path = "rest_patterns_tests.rs"]
mod tests;
