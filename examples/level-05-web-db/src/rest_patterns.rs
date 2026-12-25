//! الدرس 5.1: أنماط REST الإنتاجية — مخزن `Idempotency-Key` ببصمة حمولة (`HMAC-SHA256`)،
//! والطلبات الشرطية (`ETag` / `If-None-Match` -> `304` و`If-Match` -> `412`)،
//! وترقيم الصفحات بالمؤشر المعتم (`Opaque Base64url Keyset Cursor`) الثابت تحت الكتابات المتزامنة.

use std::fmt;
use std::sync::{Arc, Mutex};

use crate::key_domains::IdempotencyKeyDomain;
pub use secret_primitives::{CtDigest32, SecretKeyBytes};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::{
    base64url_decode_into, base64url_encode, compute_hs256_mac_length_prefixed,
};
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{BoundedTtlStore, OverflowPolicy, TtlEntryRef};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// أخطاء عمليات REST الإنتاجية (`Idempotency-Key`، `ETag`، والمؤشرات المعتمة).
#[derive(Debug, Error, PartialEq, Eq)]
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

/// تذكرة ملكية معتمة وأحادية النقل (`Move-Only`) تُعاد عند حجز المفتاح وتُستهلك في `complete` أو `abort`
/// لمنع العامل المتعثر بعد انتهاء `TTL` من الكتابة فوق سجل أحدث أو حذفه، بصفر تخصيص على الكومة.
#[derive(Debug, PartialEq, Eq, ZeroizeOnDrop)]
pub struct IdempotencyLease {
    blinded_key: BlindedKey<IdempotencyKeyDomain>,
    #[zeroize(skip)]
    generation: u64,
}

/// نتيجة فحص `Idempotency-Key` قبل تنفيذ عملية غير متكافئة (مثل إنشاء دفعة).
#[derive(Debug, PartialEq, Eq)]
pub enum IdempotencyDecision {
    /// تم حجز المفتاح ذرّيًا — نفّذ العملية ثم استهلك التذكرة في `complete` (أو `abort` عند فشل عابر).
    Proceed(IdempotencyLease),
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

#[derive(Debug, Clone)]
enum EntryState {
    InFlight,
    Completed(CachedResponse),
}

#[derive(Debug, Clone)]
struct IdempotencyRecord {
    request_fingerprint: CtDigest32,
    state: EntryState,
}

struct IdempotencyState {
    store: BoundedTtlStore<BlindedKey<IdempotencyKeyDomain>, IdempotencyRecord>,
}

impl IdempotencyState {
    fn new(max_entries: usize) -> Self {
        Self {
            store: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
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
/// ومسيّج بتذكرة ملكية معتمة (`IdempotencyLease`) وكومة انتهاء صغرى (`BinaryHeap<Reverse<_>>`)
/// تربط كل مفتاح ببصمة الحمولة ومهلة انتهاء (`TTL`).
pub struct IdempotencyStore {
    fingerprint_key: SecretKeyBytes<32>,
    blinder: KeyBlinder<IdempotencyKeyDomain>,
    ttl_secs: u64,
    max_entries: usize,
    state: Mutex<IdempotencyState>,
}

impl Drop for IdempotencyStore {
    fn drop(&mut self) {
        self.fingerprint_key.zeroize();
        // `self.blinder` is scrubbed automatically by `KeyBlinder`'s `Drop` + `ZeroizeOnDrop`
        // immediately after `IdempotencyStore::drop` completes.
        if let Ok(state) = self.state.get_mut() {
            state.store.clear();
        }
    }
}

impl ZeroizeOnDrop for IdempotencyStore {}

impl fmt::Debug for IdempotencyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyStore")
            .field("fingerprint_key", &self.fingerprint_key)
            .field("blinder", &self.blinder)
            .field("ttl_secs", &self.ttl_secs)
            .field("max_entries", &self.max_entries)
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
        Self {
            fingerprint_key,
            blinder: KeyBlinder::from_key(store_key),
            ttl_secs,
            max_entries,
            state: Mutex::new(IdempotencyState::new(max_entries)),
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
    ) -> Result<IdempotencyDecision, RestPatternError> {
        let (tenant, trimmed_key) = validate_tenant_and_key(tenant_id, key)?;
        let fp = self.fingerprint(tenant, method, path, body);
        let blinded_key = self
            .blinder
            .blind_parts(&[tenant.as_bytes(), trimmed_key.as_bytes()]);

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let expires_at_unix = now_unix.saturating_add(self.ttl_secs);
        let generation = match guard.store.entry_live_ref(&blinded_key, now_unix) {
            TtlEntryRef::Occupied(occ) => {
                let existing = occ.get();
                if !bool::from(existing.request_fingerprint.ct_eq(&fp)) {
                    return Err(RestPatternError::PayloadMismatch);
                }
                return match &existing.state {
                    EntryState::InFlight => Err(RestPatternError::InFlightConflict),
                    EntryState::Completed(resp) => Ok(IdempotencyDecision::Replay(resp.clone())),
                };
            }
            TtlEntryRef::Vacant(vac) => vac
                .insert(
                    IdempotencyRecord {
                        request_fingerprint: fp,
                        state: EntryState::InFlight,
                    },
                    expires_at_unix,
                )
                .map_err(|_| RestPatternError::StoreCapacityExceeded)?,
        };

        Ok(IdempotencyDecision::Proceed(IdempotencyLease {
            blinded_key,
            generation,
        }))
    }

    /// يحفظ الاستجابة النهائية لمفتاح محجوز بعد التحقق من أن `lease` ما زالت تطابق جيل السجل وحالة `InFlight`،
    /// وإلا يعيد `Err(RestPatternError::StaleLease)` دون تعديل أي سجل أحدث.
    pub fn complete(
        &self,
        lease: IdempotencyLease,
        response: CachedResponse,
    ) -> Result<(), RestPatternError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(mut occ) = guard.store.occupied_entry(&lease.blinded_key) else {
            return Err(RestPatternError::StaleLease);
        };
        if occ.generation() != lease.generation || !matches!(occ.get().state, EntryState::InFlight)
        {
            return Err(RestPatternError::StaleLease);
        }
        occ.get_mut().state = EntryState::Completed(response);
        Ok(())
    }

    /// يُحرّر المفتاح عند فشل عابر قبل تنفيذ الأثر الجانبي فقط إذا كانت `lease` ما زالت تطابق جيل السجل وحالة `InFlight`،
    /// وإلا يعيد `Err(RestPatternError::StaleLease)` دون حذف سجل أحدث أو مكتمل.
    pub fn abort(&self, lease: IdempotencyLease) -> Result<(), RestPatternError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(occ) = guard.store.occupied_entry(&lease.blinded_key) else {
            return Err(RestPatternError::StaleLease);
        };
        if occ.generation() != lease.generation || !matches!(occ.get().state, EntryState::InFlight)
        {
            return Err(RestPatternError::StaleLease);
        }
        occ.remove();
        Ok(())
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

    /// ينشئ `ETag` ضعيفًا (مناسب للتكافؤ الدلالي في `If-None-Match` والكاش) بعد التحقق من `etagc`.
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

/// السقف الأقصى بالبايتات لمؤشر `KeysetCursor` المرمَّز بـ `Base64url` قبل فك الترميز على المكدس.
pub const MAX_KEYSET_CURSOR_TOKEN_BYTES: usize = 256;
const MAX_DECODED_KEYSET_CURSOR_BYTES: usize = (MAX_KEYSET_CURSOR_TOKEN_BYTES / 4) * 3;

/// مؤشر ترقيم صفحات بالمفتاح (`Keyset Cursor`) يُرمَّز كسلسلة `Base64url` معتمة للعميل.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysetCursor {
    pub created_at_unix: u64,
    pub id: u64,
}

impl KeysetCursor {
    /// يرمّز المؤشر إلى سلسلة `Base64url` غير مبطّنة ومعتمة (`opaque cursor`).
    pub fn encode(&self) -> Result<String, RestPatternError> {
        let json = serde_json::to_vec(self).map_err(|_| RestPatternError::InvalidCursor)?;
        Ok(base64url_encode(&json))
    }

    /// يفك ترميز المؤشر المعتم القادم من العميل على المكدس دون تخصيص كومة مع رفض أي صيغة فاسدة أو متضخمة.
    pub fn decode(token: &str) -> Result<Self, RestPatternError> {
        if token.is_empty() || token.len() > MAX_KEYSET_CURSOR_TOKEN_BYTES {
            return Err(RestPatternError::InvalidCursor);
        }
        let mut buf = [0u8; MAX_DECODED_KEYSET_CURSOR_BYTES];
        let bytes =
            base64url_decode_into(token, &mut buf).map_err(|_| RestPatternError::InvalidCursor)?;
        serde_json::from_slice(bytes).map_err(|_| RestPatternError::InvalidCursor)
    }
}

/// سجل مرتّب تنازليًا بـ `(created_at_unix, id)` لعرض استقرار ترقيم المؤشر أمام الإدراجات الجديدة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub id: u64,
    pub created_at_unix: u64,
    pub title: String,
}

/// صفحة نتائج مع مؤشر الصفحة التالية المعتم (`next_cursor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// ينفّذ ترقيم صفحات بالمؤشر (`Keyset Pagination`) فوق قائمة مرتّبة تنازليًا بـ `(created_at_unix, id)`
/// مع إرجاع مراجع مستعارة (`&'a TimelineEvent`) بصفر استنساخ لعناصر السجل.
pub fn paginate_keyset<'a>(
    sorted_desc: &'a [TimelineEvent],
    after_cursor: Option<&str>,
    limit: usize,
) -> Result<CursorPage<&'a TimelineEvent>, RestPatternError> {
    let page_size = limit.clamp(1, 100);
    let after = match after_cursor {
        Some(tok) => Some(KeysetCursor::decode(tok)?),
        None => None,
    };

    let mut filtered = sorted_desc
        .iter()
        .filter(|ev| match &after {
            None => true,
            Some(c) => (ev.created_at_unix, ev.id) < (c.created_at_unix, c.id),
        })
        .take(page_size + 1)
        .collect::<Vec<_>>();

    let has_more = filtered.len() > page_size;
    if has_more {
        filtered.truncate(page_size);
    }

    let next_cursor = if has_more {
        filtered
            .last()
            .map(|last| {
                KeysetCursor {
                    created_at_unix: last.created_at_unix,
                    id: last.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(CursorPage {
        items: filtered,
        next_cursor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect_proceed(decision: Result<IdempotencyDecision, RestPatternError>) -> IdempotencyLease {
        match decision {
            Ok(IdempotencyDecision::Proceed(lease)) => lease,
            other => panic!("expected Ok(IdempotencyDecision::Proceed(_)), got {other:?}"),
        }
    }

    fn complete_201(store: &IdempotencyStore, lease: IdempotencyLease, body: &[u8]) {
        assert_eq!(
            store.complete(lease, CachedResponse::new(201, body)),
            Ok(())
        );
    }

    fn assert_replay_201(decision: Result<IdempotencyDecision, RestPatternError>, body: &[u8]) {
        assert_eq!(
            decision,
            Ok(IdempotencyDecision::Replay(CachedResponse::new(201, body)))
        );
    }

    #[test]
    fn idempotency_store_replays_identical_payload_and_rejects_mismatch_or_inflight() {
        let store = IdempotencyStore::new([0x11; 32], 600, 16);
        let body = br#"{"amount":500,"currency":"USD"}"#;

        // 1) الطلب الأول يحجز المفتاح ذرّيًا ضمن نطاق المستأجر ويعيد تذكرة ملكية معتمة
        let lease1 =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1000));

        // 2) طلب متزامن بنفس المستأجر والمفتاح والحمولة قبل الاكتمال -> InFlightConflict
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1001),
            Err(RestPatternError::InFlightConflict)
        );

        // 3) إعادة استخدام المفتاح بحمولة مختلفة -> PayloadMismatch
        assert_eq!(
            store.begin(
                "tenant-a",
                "idem-1",
                "POST",
                "/payments",
                br#"{"amount":999,"currency":"USD"}"#,
                1001,
            ),
            Err(RestPatternError::PayloadMismatch)
        );

        // 4) بعد الاكتمال: تكرار نفس الطلب يعيد الاستجابة المخزّنة دون إعادة التنفيذ
        let resp_body = br#"{"payment_id":"pay_42"}"#;
        complete_201(&store, lease1, resp_body);
        assert_replay_201(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1005),
            resp_body,
        );

        // 5) بعد انتهاء TTL (1000 + 600 = 1600): يُقلم المفتاح ويُسمح باستخدامه مجددًا
        let lease2 =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1601));
        assert_eq!(store.abort(lease2), Ok(()));
    }

    #[test]
    fn idempotency_store_isolates_tenants_and_rejects_empty_tenant_id() {
        let store = IdempotencyStore::new([0x22; 32], 600, 16);
        let body_a = br#"{"amount":100,"currency":"USD"}"#;
        let body_b = br#"{"amount":999,"currency":"EUR"}"#;

        // رفض tenant_id الفارغ أو المكوّن من مسافات فقط
        for bad_tenant in ["", "   ", "\t\n"] {
            assert_eq!(
                store.begin(bad_tenant, "idem-1", "POST", "/payments", body_a, 1000),
                Err(RestPatternError::EmptyTenantId)
            );
        }

        // المستأجر A يحجز المفتاح ويكمله
        let lease_a =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1000));
        let resp_body_a = br#"{"payment_id":"pay_a"}"#;
        complete_201(&store, lease_a, resp_body_a);

        // المستأجر B يستخدم نفس المفتاح "idem-1" بحمولة مختلفة -> ينفّذ باستقلال تام بلا Replay ولا PayloadMismatch
        let lease_b =
            expect_proceed(store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1001));
        let resp_body_b = br#"{"payment_id":"pay_b"}"#;
        complete_201(&store, lease_b, resp_body_b);

        // كل مستأجر يستلم استجابته الخاصة فقط
        assert_replay_201(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1002),
            resp_body_a,
        );
        assert_replay_201(
            store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1002),
            resp_body_b,
        );

        // إلغاء حجز جديد عند المستأجر A لا يؤثر على سجل المستأجر B
        let lease_a2 =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1600));
        assert_eq!(store.abort(lease_a2), Ok(()));
        assert_replay_201(
            store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1600),
            resp_body_b,
        );
    }

    #[test]
    fn idempotency_store_enforces_max_entries_and_frees_capacity_after_expiry() {
        let store = IdempotencyStore::new([0x33; 32], 100, 2);
        let body = br#"{"amount":50}"#;

        // ملء السعة القصوى (max_entries = 2)
        let lease_k1 =
            expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 1000));
        complete_201(&store, lease_k1, b"ok-1");

        let _lease_k2 =
            expect_proceed(store.begin("tenant-a", "k2", "POST", "/payments", body, 1010));

        // إدراج مفتاح ثالث غير منتهٍ (max_entries + 1) يُرفض بخطأ السعة ولا يطرد k1 أو k2
        assert_eq!(
            store.begin("tenant-a", "k3", "POST", "/payments", body, 1020),
            Err(RestPatternError::StoreCapacityExceeded)
        );

        // السجلان النشطان لم يُطردا: k1 يعيد الاستجابة وk2 ما زال InFlight
        assert_replay_201(
            store.begin("tenant-a", "k1", "POST", "/payments", body, 1020),
            b"ok-1",
        );
        assert_eq!(
            store.begin("tenant-a", "k2", "POST", "/payments", body, 1020),
            Err(RestPatternError::InFlightConflict)
        );

        // بعد انتهاء k1 (1000 + 100 = 1100)، يُقلم من كومة الانتهاء وتُحرَّر خانة لـ k3
        let lease_k3_v1 =
            expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 1100));

        // التحقق من أمان رقم الجيل: abort ثم إعادة الإدراج لا تجعل الإدخال القديم يحذف الجديد
        assert_eq!(store.abort(lease_k3_v1), Ok(()));
        let _lease_k3_v2 =
            expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 1150));
        // عند t = 1200 ينتهي الإدخال الملغى القديم (1100 + 100) لكن الإدخال الجديد (1150 + 100 = 1250) يبقى حيًّا
        assert_eq!(
            store.begin("tenant-a", "k3", "POST", "/payments", body, 1200),
            Err(RestPatternError::InFlightConflict)
        );
    }

    #[test]
    fn idempotency_store_rejects_stale_complete_after_ttl_takeover() {
        let store = IdempotencyStore::new([0x44; 32], 600, 16);
        let body = br#"{"amount":250}"#;

        // العامل A يبدأ الطلب ويتعثر بعد انتهاء TTL
        let lease_a =
            expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1000));

        // العامل B يستولي على المفتاح بعد انتهاء TTL ويكمل الدفعة
        let lease_b =
            expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1601));
        let resp_body_b = br#"{"payment_id":"pay_worker_b"}"#;
        complete_201(&store, lease_b, resp_body_b);

        // محاولة العامل A المتأخر الكتابة فوق استجابة العامل B تُرفض بـ StaleLease دون أي تعديل
        let stale_resp_a = CachedResponse::new(500, br#"{"error":"stale_worker_a"}"#.as_slice());
        assert_eq!(
            store.complete(lease_a, stale_resp_a),
            Err(RestPatternError::StaleLease)
        );
        assert_replay_201(
            store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1602),
            resp_body_b,
        );
    }

    #[test]
    fn idempotency_store_rejects_stale_abort_after_ttl_takeover() {
        let store = IdempotencyStore::new([0x55; 32], 600, 16);
        let body = br#"{"amount":300}"#;

        // العامل A يبدأ الطلب ويتعثر بعد انتهاء TTL
        let lease_a =
            expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1000));

        // العامل B يستولي على المفتاح (ما زال InFlight)
        let lease_b =
            expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1601));

        // abort المتأخر من العامل A يُرفض بـ StaleLease ولا يحذف حجز العامل B
        assert_eq!(store.abort(lease_a), Err(RestPatternError::StaleLease));
        assert_eq!(
            store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1602),
            Err(RestPatternError::InFlightConflict)
        );

        // العامل B ما زال قادرًا على الإكمال بنجاح
        let resp_body_b = br#"{"payment_id":"pay_b_intact"}"#;
        complete_201(&store, lease_b, resp_body_b);
        assert_replay_201(
            store.begin("tenant-a", "pay-2", "POST", "/payments", body, 1603),
            resp_body_b,
        );
    }

    #[test]
    fn idempotency_store_rejects_double_complete_and_abort_after_complete() {
        let store = IdempotencyStore::new([0x66; 32], 600, 16);
        let body = br#"{"amount":400}"#;

        let lease =
            expect_proceed(store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1000));
        // محاكاة تذكرة مكررة بنفس الجيل داخل اختبارات الوحدة للتحقق من حارس EntryState::InFlight
        let forge_lease = || IdempotencyLease {
            blinded_key: store.blinder.blind_parts(&[b"tenant-a", b"pay-3"]),
            generation: lease.generation,
        };
        let replayed_complete_lease = forge_lease();
        let replayed_abort_lease = forge_lease();

        let first_body = br#"{"payment_id":"pay_first"}"#;
        complete_201(&store, lease, first_body);

        // الإكمال المكرر بنفس الجيل يُرفض بـ StaleLease ولا يبدّل الاستجابة الأولى
        let second_resp = CachedResponse::new(201, br#"{"payment_id":"pay_second"}"#.as_slice());
        assert_eq!(
            store.complete(replayed_complete_lease, second_resp),
            Err(RestPatternError::StaleLease)
        );
        // ومحاولة abort على سجل مكتمل تُرفض أيضًا دون حذفه
        assert_eq!(
            store.abort(replayed_abort_lease),
            Err(RestPatternError::StaleLease)
        );
        assert_replay_201(
            store.begin("tenant-a", "pay-3", "POST", "/payments", body, 1005),
            first_body,
        );
    }

    #[test]
    fn idempotency_store_evicts_earliest_expiring_key_after_backward_clock_step() {
        let store = IdempotencyStore::new([0x77; 32], 600, 2);
        let body = br#"{"amount":75}"#;

        // k1 أُدرج عند t=2000 (ينتهي عند 2600)
        let lease_k1 =
            expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 2000));
        complete_201(&store, lease_k1, b"resp-k1");

        // تراجع ساعة النظام (NTP) إلى t=1500: k2 ينتهي مبكرًا عند 2100 قبل k1 (2600)
        let _lease_k2 =
            expect_proceed(store.begin("tenant-a", "k2", "POST", "/payments", body, 1500));

        // عند t=2200 يجب أن تُخلي كومة الانتهاء الصغرى k2 (2100 <= 2200) وتقبل k3 مع بقاء k1 حيًّا
        let lease_k3 =
            expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 2200));
        assert_replay_201(
            store.begin("tenant-a", "k1", "POST", "/payments", body, 2200),
            b"resp-k1",
        );
        assert_eq!(store.abort(lease_k3), Ok(()));
    }

    #[test]
    fn idempotency_store_and_key_implement_zeroize_on_drop_and_redact_debug() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<SecretKeyBytes<32>>();
        assert_zeroize_on_drop::<CtDigest32>();
        assert_zeroize_on_drop::<IdempotencyStore>();

        let key = SecretKeyBytes::new([0xDEu8; 32]);
        let key_debug = format!("{key:?}");
        assert_eq!(key_debug, "SecretKeyBytes<32>([REDACTED])");
        assert!(!key_debug.contains("222"));
        assert!(!key_debug.contains("DE"));

        let store = IdempotencyStore::new(key, 600, 16);
        let store_debug = format!("{store:?}");
        assert!(store_debug.contains("[REDACTED]"));
        assert!(!store_debug.contains("222"));
        assert!(!store_debug.contains("DE"));
    }

    #[test]
    fn idempotency_store_streaming_fingerprint_matches_concatenated_and_blinds_composite_keys() {
        let key_bytes = [0x99u8; 32];
        let store = IdempotencyStore::new(key_bytes, 600, 16);
        let body = br#"{"amount":1234,"currency":"USD"}"#;

        // 1) البصمة المتدفقة مطابقة بايتًا ببايت للترميز السابق المسبوق بالطول
        let mut legacy_msg = Vec::new();
        for part in [
            "tenant-a".as_bytes(),
            "POST".as_bytes(),
            "/payments".as_bytes(),
            body.as_slice(),
        ] {
            legacy_msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
            legacy_msg.extend_from_slice(part);
        }
        let typed_key = SecretKeyBytes::new(key_bytes);
        let expected_tag = token_primitives::compute_hs256_mac(&typed_key, &legacy_msg);
        let actual_tag = store.fingerprint("tenant-a", "POST", "/payments", body);
        assert!(bool::from(actual_tag.ct_eq(&expected_tag)));

        // 2) عند Proceed يُعمّى المفتاح المركّب (tenant_id, key) في BlindedKey دون تسريب النص الخام
        let lease = expect_proceed(store.begin(
            "tenant-secret-a",
            "idem-secret-key",
            "POST",
            "/payments",
            body,
            1000,
        ));
        let lease_debug = format!("{lease:?}");
        assert!(lease_debug.contains("[REDACTED]"));
        assert!(!lease_debug.contains("tenant-secret-a"));
        assert!(!lease_debug.contains("idem-secret-key"));
        assert_eq!(store.abort(lease), Ok(()));
    }

    #[test]
    fn idempotency_replay_shares_cached_response_body_via_arc() {
        let store = IdempotencyStore::new([0xAA; 32], 600, 16);
        let req_body = br#"{"amount":4200}"#;

        let lease = expect_proceed(store.begin(
            "tenant-a",
            "idem-arc-body",
            "POST",
            "/payments",
            req_body,
            1000,
        ));
        let body_arc: Arc<[u8]> = vec![b'x'; 4096].into();
        let expected_ptr = Arc::as_ptr(&body_arc);
        store
            .complete(lease, CachedResponse::new(201, body_arc))
            .unwrap();

        let IdempotencyDecision::Replay(replay_1) = store
            .begin(
                "tenant-a",
                "idem-arc-body",
                "POST",
                "/payments",
                req_body,
                1001,
            )
            .unwrap()
        else {
            panic!("expected Replay on first duplicate request");
        };
        let IdempotencyDecision::Replay(replay_2) = store
            .begin(
                "tenant-a",
                "idem-arc-body",
                "POST",
                "/payments",
                req_body,
                1002,
            )
            .unwrap()
        else {
            panic!("expected Replay on second duplicate request");
        };

        assert_eq!(replay_1.status, 201);
        assert_eq!(replay_1.body.len(), 4096);
        assert!(std::ptr::eq(expected_ptr, Arc::as_ptr(&replay_1.body)));
        assert!(Arc::ptr_eq(&replay_1.body, &replay_2.body));
    }

    #[test]
    fn etag_if_none_match_and_if_match_follow_rfc_9110() {
        let strong = EntityTag::try_strong("v42").unwrap();
        let weak = EntityTag::try_weak("v42").unwrap();
        assert!(!strong.is_weak());
        assert_eq!(strong.tag(), "v42");
        assert!(weak.is_weak());
        assert_eq!(weak.tag(), "v42");

        // If-None-Match يستخدم المقارنة الضعيفة -> 304 حتى مع W/
        assert!(is_not_modified(&weak.to_header_value(), &strong));
        assert!(is_not_modified(r#""v1", "v42""#, &strong));
        assert!(!is_not_modified(r#""v41""#, &strong));

        // If-Match يستخدم المقارنة القوية -> يرفض W/"v42" بـ 412 Precondition Failed
        assert_eq!(enforce_if_match(&strong.to_header_value(), &strong), Ok(()));
        assert_eq!(
            enforce_if_match(&weak.to_header_value(), &strong),
            Err(RestPatternError::PreconditionFailed)
        );
        assert_eq!(
            enforce_if_match(r#""v41""#, &strong),
            Err(RestPatternError::PreconditionFailed)
        );
    }

    #[test]
    fn etag_list_parser_preserves_commas_in_quotes_and_validates_etagc_bytes() {
        let comma_tag = EntityTag::try_strong("v1,a").unwrap();
        let weak_comma_tag = EntityTag::try_weak("v2,b").unwrap();
        let header_list = r#""v1,a", W/"v2,b""#;

        // الفواصل داخل علامات الاقتباس محفوظة في If-None-Match وIf-Match
        assert!(is_not_modified(header_list, &comma_tag));
        assert!(is_not_modified(header_list, &weak_comma_tag));
        assert!(!is_not_modified(
            header_list,
            &EntityTag::try_strong("v1").unwrap()
        ));

        assert_eq!(enforce_if_match(header_list, &comma_tag), Ok(()));
        assert_eq!(
            enforce_if_match(header_list, &EntityTag::try_strong("v2,b").unwrap()),
            Err(RestPatternError::PreconditionFailed)
        );

        // قبول بايتات etagc الصالحة (0x21، 0x23..=0x7E، 0x80..=0xFF)
        assert_eq!(
            EntityTag::parse(r#""!v1,a~""#),
            Some(EntityTag::try_strong("!v1,a~").unwrap())
        );
        assert_eq!(
            EntityTag::parse("\"v1,\u{00E9}\""),
            Some(EntityTag::try_strong("v1,\u{00E9}").unwrap())
        );

        // رفض علامات الاقتباس الداخلية ومحارف التحكم والمسافات عند البناء المباشر أيضًا
        for bad_tag in [
            "v1\"a",
            "v1\r\nX-Injected: 1",
            "v1\ra",
            "v1\na",
            "v1\x00a",
            "v1\x7fa",
            "v1 a",
        ] {
            assert_eq!(
                EntityTag::try_strong(bad_tag),
                Err(RestPatternError::InvalidEntityTag),
                "EntityTag::try_strong must reject invalid etagc {bad_tag:?}"
            );
            assert_eq!(
                EntityTag::try_weak(bad_tag),
                Err(RestPatternError::InvalidEntityTag),
                "EntityTag::try_weak must reject invalid etagc {bad_tag:?}"
            );
            assert_eq!(
                EntityTagRef::try_strong(bad_tag),
                Err(RestPatternError::InvalidEntityTag),
                "EntityTagRef::try_strong must reject invalid etagc {bad_tag:?}"
            );
            assert_eq!(
                EntityTagRef::try_weak(bad_tag),
                Err(RestPatternError::InvalidEntityTag),
                "EntityTagRef::try_weak must reject invalid etagc {bad_tag:?}"
            );
        }

        // رفض علامات الاقتباس الداخلية ومحارف التحكم والمسافات والبادئة غير القياسية
        for malformed in [
            r#""v1"a""#,
            "\"v1\x00a\"",
            "\"v1\ra\"",
            "\"v1\na\"",
            "\"v1\x7fa\"",
            "\"v1 a\"",
            r#"w/"v1""#,
            r#""unterminated"#,
        ] {
            assert_eq!(
                EntityTag::parse(malformed),
                None,
                "malformed ETag {malformed:?} must be rejected"
            );
        }
    }

    #[test]
    fn keyset_cursor_pagination_remains_stable_when_new_rows_are_inserted() {
        let mut events = vec![
            TimelineEvent {
                id: 5,
                created_at_unix: 500,
                title: "e5".into(),
            },
            TimelineEvent {
                id: 4,
                created_at_unix: 400,
                title: "e4".into(),
            },
            TimelineEvent {
                id: 3,
                created_at_unix: 300,
                title: "e3".into(),
            },
            TimelineEvent {
                id: 2,
                created_at_unix: 200,
                title: "e2".into(),
            },
        ];

        // الصفحة الأولى (عنصران): e5, e4 — مراجع مستعارة مباشرة دون استنساخ
        let page1 = paginate_keyset(&events, None, 2).unwrap();
        assert_eq!(page1.items.iter().map(|e| e.id).collect::<Vec<_>>(), [5, 4]);
        assert!(std::ptr::eq(page1.items[0], &events[0]));
        assert!(std::ptr::eq(page1.items[1], &events[1]));
        let cursor = page1.next_cursor.unwrap();

        // إدراج عنصر جديد في المقدمة أثناء تصفح العميل (كان سيكرّر e4 في OFFSET!)
        events.insert(
            0,
            TimelineEvent {
                id: 6,
                created_at_unix: 600,
                title: "e6-new".into(),
            },
        );

        // الصفحة الثانية بالمؤشر المعتم تعيد e3, e2 بلا أي تكرار أو تخطّي وبصفر استنساخ
        let page2 = paginate_keyset(&events, Some(&cursor), 2).unwrap();
        assert_eq!(page2.items.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 2]);
        assert!(std::ptr::eq(page2.items[0], &events[3]));
        assert!(std::ptr::eq(page2.items[1], &events[4]));
        assert!(page2.next_cursor.is_none());

        // رفض المؤشر الفاسد
        assert_eq!(
            paginate_keyset(&events, Some("!!!bad-cursor!!!"), 2),
            Err(RestPatternError::InvalidCursor)
        );
    }
}
