//! الدرس 5.1: أنماط REST الإنتاجية — مخزن `Idempotency-Key` ببصمة حمولة (`HMAC-SHA256`)،
//! والطلبات الشرطية (`ETag` / `If-None-Match` -> `304` و`If-Match` -> `412`)،
//! وترقيم الصفحات بالمؤشر المعتم (`Opaque Base64url Keyset Cursor`) الثابت تحت الكتابات المتزامنة.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use token_primitives::{base64url_decode, base64url_encode, compute_hs256_mac};

/// أخطاء عمليات REST الإنتاجية (`Idempotency-Key`، `ETag`، والمؤشرات المعتمة).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RestPatternError {
    #[error("tenant id must not be empty")]
    EmptyTenantId,
    #[error("idempotency key must not be empty")]
    EmptyIdempotencyKey,
    #[error("idempotency store capacity reached; retry after active keys expire (503 Service Unavailable)")]
    StoreCapacityExceeded,
    #[error("idempotency key is currently locked by an in-flight request (409 Conflict)")]
    InFlightConflict,
    #[error("idempotency key reused with a different request payload (422/409 Conflict)")]
    PayloadMismatch,
    #[error("idempotency key not found for completion")]
    UnknownIdempotencyKey,
    #[error("precondition failed: ETag mismatch (412 Precondition Failed)")]
    PreconditionFailed,
    #[error("invalid opaque pagination cursor")]
    InvalidCursor,
}

/// نتيجة فحص `Idempotency-Key` قبل تنفيذ عملية غير متكافئة (مثل إنشاء دفعة).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyDecision {
    /// تم حجز المفتاح ذرّيًا — نفّذ العملية ثم استدعِ `complete`.
    Proceed,
    /// تم العثور على استجابة مخزّنة لنفس المفتاح ونفس بصمة الحمولة — أعدها فورًا دون إعادة التنفيذ.
    Replay(CachedResponse),
}

/// استجابة HTTP مخزّنة لإعادتها عند تكرار نفس `Idempotency-Key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
enum EntryState {
    InFlight,
    Completed(CachedResponse),
}

#[derive(Debug, Clone)]
struct IdempotencyRecord {
    request_fingerprint: [u8; 32],
    expires_at_unix: u64,
    generation: u64,
    state: EntryState,
}

#[derive(Debug, Clone)]
struct ExpiryEntry {
    expires_at_unix: u64,
    generation: u64,
    scoped_key: (String, String),
}

struct IdempotencyState {
    entries: HashMap<(String, String), IdempotencyRecord>,
    expiry_queue: VecDeque<ExpiryEntry>,
    next_generation: u64,
}

impl IdempotencyState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            expiry_queue: VecDeque::new(),
            next_generation: 0,
        }
    }

    /// يقلم السجلات المنتهية من مقدمة طابور الانتهاء بزمن مجمّع `O(1)` بدل مسح الخريطة كاملة.
    fn prune_expired(&mut self, now_unix: u64) {
        while let Some(front) = self.expiry_queue.front() {
            if front.expires_at_unix > now_unix {
                break;
            }
            let Some(expired) = self.expiry_queue.pop_front() else {
                break;
            };
            if let Some(rec) = self.entries.get(&expired.scoped_key) {
                if rec.generation == expired.generation && rec.expires_at_unix <= now_unix {
                    self.entries.remove(&expired.scoped_key);
                }
            }
        }
    }

    fn compact_expiry_queue_if_needed(&mut self, max_entries: usize) {
        let threshold = max_entries.saturating_mul(2).max(16);
        if self.expiry_queue.len() > threshold {
            let entries = &self.entries;
            self.expiry_queue.retain(|item| {
                entries
                    .get(&item.scoped_key)
                    .is_some_and(|rec| rec.generation == item.generation)
            });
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
/// وطابور انتهاء (`VecDeque`) يربط كل مفتاح ببصمة الحمولة ومهلة انتهاء (`TTL`).
pub struct IdempotencyStore {
    fingerprint_key: [u8; 32],
    ttl_secs: u64,
    max_entries: usize,
    state: Mutex<IdempotencyState>,
}

impl IdempotencyStore {
    /// ينشئ مخزن تكافؤ بمفتاح بصمة (`HMAC-SHA256`) ومدة صلاحية (`TTL`) بالثواني وسقف سعة أقصى (`max_entries`).
    pub fn new(fingerprint_key: [u8; 32], ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            fingerprint_key,
            ttl_secs,
            max_entries,
            state: Mutex::new(IdempotencyState::new()),
        }
    }

    fn fingerprint(&self, tenant_id: &str, method: &str, path: &str, body: &[u8]) -> [u8; 32] {
        let mut msg =
            Vec::with_capacity(tenant_id.len() + method.len() + path.len() + body.len() + 32);
        for part in [
            tenant_id.as_bytes(),
            method.as_bytes(),
            path.as_bytes(),
            body,
        ] {
            msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
            msg.extend_from_slice(part);
        }
        compute_hs256_mac(&self.fingerprint_key, &msg)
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
        let scoped_key = (tenant.to_string(), trimmed_key.to_string());

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.prune_expired(now_unix);

        if let Some(existing) = guard.entries.get(&scoped_key) {
            if existing.expires_at_unix <= now_unix {
                guard.entries.remove(&scoped_key);
            } else {
                if existing.request_fingerprint != fp {
                    return Err(RestPatternError::PayloadMismatch);
                }
                return match &existing.state {
                    EntryState::InFlight => Err(RestPatternError::InFlightConflict),
                    EntryState::Completed(resp) => Ok(IdempotencyDecision::Replay(resp.clone())),
                };
            }
        }

        if guard.entries.len() >= self.max_entries {
            return Err(RestPatternError::StoreCapacityExceeded);
        }

        guard.next_generation = guard.next_generation.wrapping_add(1);
        let generation = guard.next_generation;
        let expires_at_unix = now_unix.saturating_add(self.ttl_secs);

        guard.entries.insert(
            scoped_key.clone(),
            IdempotencyRecord {
                request_fingerprint: fp,
                expires_at_unix,
                generation,
                state: EntryState::InFlight,
            },
        );
        guard.expiry_queue.push_back(ExpiryEntry {
            expires_at_unix,
            generation,
            scoped_key,
        });
        guard.compact_expiry_queue_if_needed(self.max_entries);

        Ok(IdempotencyDecision::Proceed)
    }

    /// يحفظ الاستجابة النهائية لمفتاح محجوز ضمن نطاق المستأجر لإعادتها في المحاولات المكررة اللاحقة.
    pub fn complete(
        &self,
        tenant_id: &str,
        key: &str,
        response: CachedResponse,
    ) -> Result<(), RestPatternError> {
        let (tenant, trimmed_key) = validate_tenant_and_key(tenant_id, key)?;
        let scoped_key = (tenant.to_string(), trimmed_key.to_string());

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rec = guard
            .entries
            .get_mut(&scoped_key)
            .ok_or(RestPatternError::UnknownIdempotencyKey)?;
        rec.state = EntryState::Completed(response);
        Ok(())
    }

    /// يُحرّر المفتاح ضمن نطاق المستأجر عند فشل عابر قبل تنفيذ الأثر الجانبي للسماح بإعادة المحاولة.
    pub fn abort(&self, tenant_id: &str, key: &str) {
        let Ok((tenant, trimmed_key)) = validate_tenant_and_key(tenant_id, key) else {
            return;
        };
        let scoped_key = (tenant.to_string(), trimmed_key.to_string());

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.entries.remove(&scoped_key);
    }
}

/// وسم كيان HTTP (`ETag`) وفق RFC 9110 §8.8.3 (قوي `"v1"` أو ضعيف `W/"v1"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTag {
    pub weak: bool,
    pub tag: String,
}

impl EntityTag {
    /// ينشئ `ETag` قويًا (مناسب لـ `If-Match` والتحكم بالتزامن التفاؤلي).
    pub fn strong(tag: impl Into<String>) -> Self {
        Self {
            weak: false,
            tag: tag.into(),
        }
    }

    /// ينشئ `ETag` ضعيفًا (مناسب للتكافؤ الدلالي في `If-None-Match` والكاش).
    pub fn weak(tag: impl Into<String>) -> Self {
        Self {
            weak: true,
            tag: tag.into(),
        }
    }

    /// يطبع قيمة ترويسة `ETag` القياسية (`"..."` أو `W/"..."`).
    pub fn to_header_value(&self) -> String {
        if self.weak {
            format!("W/\"{}\"", self.tag)
        } else {
            format!("\"{}\"", self.tag)
        }
    }

    /// يحلّل قيمة `ETag` قياسية (`"abc"` أو `W/"abc"`) مع التحقق من بايتات `etagc` وفق RFC 9110 §8.8.3.
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let (weak, rest) = if let Some(after) = s.strip_prefix("W/") {
            (true, after)
        } else {
            (false, s)
        };
        let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
        if !inner.bytes().all(is_valid_etagc) {
            return None;
        }
        Some(Self {
            weak,
            tag: inner.to_string(),
        })
    }

    /// المقارنة القوية وفق RFC 9110 §8.8.3.2: كلا الوسمين قويان ومتطابقان حرفيًا.
    pub fn strong_eq(&self, other: &Self) -> bool {
        !self.weak && !other.weak && self.tag == other.tag
    }

    /// المقارنة الضعيفة وفق RFC 9110 §8.8.3.2: تتطابق قيمة الوسم بغض النظر عن `W/`.
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.tag == other.tag
    }
}

/// يتحقق من مطابقة البايت لقواعد `etagc` في RFC 9110 §8.8.3 (`0x21`, `0x23..=0x7E`, `0x80..=0xFF`).
fn is_valid_etagc(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}

/// يقسّم قائمة `ETag` في ترويسات `If-None-Match` و`If-Match` مع احترام علامات الاقتباس المزدوجة
/// حتى لا تُفسَد الفواصل الموجودة داخل وسم صالح مثل `"v1,a", W/"v2,b"`.
fn split_etag_list(header: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;

    for (idx, byte) in header.bytes().enumerate() {
        match byte {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                items.push(&header[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    items.push(&header[start..]);
    items
}

/// يقيّم ترويسة `If-None-Match` (المقارنة الضعيفة): يعيد `true` إذا وجب إرجاع `304 Not Modified`.
pub fn is_not_modified(if_none_match: &str, current: &EntityTag) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    split_etag_list(trimmed)
        .into_iter()
        .filter_map(EntityTag::parse)
        .any(|candidate| candidate.weak_eq(current))
}

/// يقيّم ترويسة `If-Match` (المقارنة القوية) للتزامن التفاؤلي: يرفض بـ `412 Precondition Failed` عند التعارض.
pub fn enforce_if_match(if_match: &str, current: &EntityTag) -> Result<(), RestPatternError> {
    let trimmed = if_match.trim();
    if trimmed == "*" {
        return Ok(());
    }
    let matched = split_etag_list(trimmed)
        .into_iter()
        .filter_map(EntityTag::parse)
        .any(|candidate| candidate.strong_eq(current));
    if matched {
        Ok(())
    } else {
        Err(RestPatternError::PreconditionFailed)
    }
}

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

    /// يفك ترميز المؤشر المعتم القادم من العميل مع رفض أي صيغة فاسدة.
    pub fn decode(token: &str) -> Result<Self, RestPatternError> {
        let bytes = base64url_decode(token).map_err(|_| RestPatternError::InvalidCursor)?;
        serde_json::from_slice(&bytes).map_err(|_| RestPatternError::InvalidCursor)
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

/// ينفّذ ترقيم صفحات بالمؤشر (`Keyset Pagination`) فوق قائمة مرتّبة تنازليًا بـ `(created_at_unix, id)`.
pub fn paginate_keyset(
    sorted_desc: &[TimelineEvent],
    after_cursor: Option<&str>,
    limit: usize,
) -> Result<CursorPage<TimelineEvent>, RestPatternError> {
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
        .cloned()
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

    #[test]
    fn idempotency_store_replays_identical_payload_and_rejects_mismatch_or_inflight() {
        let store = IdempotencyStore::new([0x11; 32], 600, 16);
        let body = br#"{"amount":500,"currency":"USD"}"#;

        // 1) الطلب الأول يحجز المفتاح ذرّيًا ضمن نطاق المستأجر
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1000),
            Ok(IdempotencyDecision::Proceed)
        );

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
        let cached = CachedResponse {
            status: 201,
            body: br#"{"payment_id":"pay_42"}"#.to_vec(),
        };
        store
            .complete("tenant-a", "idem-1", cached.clone())
            .unwrap();
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1005),
            Ok(IdempotencyDecision::Replay(cached))
        );

        // 5) بعد انتهاء TTL (1000 + 600 = 1600): يُقلم المفتاح ويُسمح باستخدامه مجددًا
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1601),
            Ok(IdempotencyDecision::Proceed)
        );
        store.abort("tenant-a", "idem-1");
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
            assert_eq!(
                store.complete(
                    bad_tenant,
                    "idem-1",
                    CachedResponse {
                        status: 201,
                        body: Vec::new(),
                    },
                ),
                Err(RestPatternError::EmptyTenantId)
            );
        }

        // المستأجر A يحجز المفتاح ويكمله
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1000),
            Ok(IdempotencyDecision::Proceed)
        );
        let resp_a = CachedResponse {
            status: 201,
            body: br#"{"payment_id":"pay_a"}"#.to_vec(),
        };
        store
            .complete("tenant-a", "idem-1", resp_a.clone())
            .unwrap();

        // المستأجر B يستخدم نفس المفتاح "idem-1" بحمولة مختلفة -> ينفّذ باستقلال تام بلا Replay ولا PayloadMismatch
        assert_eq!(
            store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1001),
            Ok(IdempotencyDecision::Proceed)
        );
        let resp_b = CachedResponse {
            status: 201,
            body: br#"{"payment_id":"pay_b"}"#.to_vec(),
        };
        store
            .complete("tenant-b", "idem-1", resp_b.clone())
            .unwrap();

        // كل مستأجر يستلم استجابته الخاصة فقط
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body_a, 1002),
            Ok(IdempotencyDecision::Replay(resp_a))
        );
        assert_eq!(
            store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1002),
            Ok(IdempotencyDecision::Replay(resp_b.clone()))
        );

        // إلغاء المفتاح عند المستأجر A لا يؤثر على سجل المستأجر B
        store.abort("tenant-a", "idem-1");
        assert_eq!(
            store.begin("tenant-b", "idem-1", "POST", "/payments", body_b, 1003),
            Ok(IdempotencyDecision::Replay(resp_b))
        );
    }

    #[test]
    fn idempotency_store_enforces_max_entries_and_frees_capacity_after_expiry() {
        let store = IdempotencyStore::new([0x33; 32], 100, 2);
        let body = br#"{"amount":50}"#;

        // ملء السعة القصوى (max_entries = 2)
        assert_eq!(
            store.begin("tenant-a", "k1", "POST", "/payments", body, 1000),
            Ok(IdempotencyDecision::Proceed)
        );
        let resp1 = CachedResponse {
            status: 201,
            body: b"ok-1".to_vec(),
        };
        store.complete("tenant-a", "k1", resp1.clone()).unwrap();

        assert_eq!(
            store.begin("tenant-a", "k2", "POST", "/payments", body, 1010),
            Ok(IdempotencyDecision::Proceed)
        );

        // إدراج مفتاح ثالث غير منتهٍ (max_entries + 1) يُرفض بخطأ السعة ولا يطرد k1 أو k2
        assert_eq!(
            store.begin("tenant-a", "k3", "POST", "/payments", body, 1020),
            Err(RestPatternError::StoreCapacityExceeded)
        );

        // السجلان النشطان لم يُطردا: k1 يعيد الاستجابة وk2 ما زال InFlight
        assert_eq!(
            store.begin("tenant-a", "k1", "POST", "/payments", body, 1020),
            Ok(IdempotencyDecision::Replay(resp1))
        );
        assert_eq!(
            store.begin("tenant-a", "k2", "POST", "/payments", body, 1020),
            Err(RestPatternError::InFlightConflict)
        );

        // بعد انتهاء k1 (1000 + 100 = 1100)، يُقلم من طابور الانتهاء وتُحرَّر خانة لـ k3
        assert_eq!(
            store.begin("tenant-a", "k3", "POST", "/payments", body, 1100),
            Ok(IdempotencyDecision::Proceed)
        );

        // التحقق من أمان رقم الجيل: abort ثم إعادة الإدراج لا تجعل الإدخال القديم يحذف الجديد
        store.abort("tenant-a", "k3");
        assert_eq!(
            store.begin("tenant-a", "k3", "POST", "/payments", body, 1150),
            Ok(IdempotencyDecision::Proceed)
        );
        // عند t = 1200 ينتهي الإدخال الملغى القديم (1100 + 100) لكن الإدخال الجديد (1150 + 100 = 1250) يبقى حيًّا
        assert_eq!(
            store.begin("tenant-a", "k3", "POST", "/payments", body, 1200),
            Err(RestPatternError::InFlightConflict)
        );
    }

    #[test]
    fn etag_if_none_match_and_if_match_follow_rfc_9110() {
        let strong = EntityTag::strong("v42");
        let weak = EntityTag::weak("v42");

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
        let comma_tag = EntityTag::strong("v1,a");
        let weak_comma_tag = EntityTag::weak("v2,b");
        let header_list = r#""v1,a", W/"v2,b""#;

        // الفواصل داخل علامات الاقتباس محفوظة في If-None-Match وIf-Match
        assert!(is_not_modified(header_list, &comma_tag));
        assert!(is_not_modified(header_list, &weak_comma_tag));
        assert!(!is_not_modified(header_list, &EntityTag::strong("v1")));

        assert_eq!(enforce_if_match(header_list, &comma_tag), Ok(()));
        assert_eq!(
            enforce_if_match(header_list, &EntityTag::strong("v2,b")),
            Err(RestPatternError::PreconditionFailed)
        );

        // قبول بايتات etagc الصالحة (0x21، 0x23..=0x7E، 0x80..=0xFF)
        assert_eq!(
            EntityTag::parse(r#""!v1,a~""#),
            Some(EntityTag::strong("!v1,a~"))
        );
        assert_eq!(
            EntityTag::parse("\"v1,\u{00E9}\""),
            Some(EntityTag::strong("v1,\u{00E9}"))
        );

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

        // الصفحة الأولى (عنصران): e5, e4
        let page1 = paginate_keyset(&events, None, 2).unwrap();
        assert_eq!(page1.items.iter().map(|e| e.id).collect::<Vec<_>>(), [5, 4]);
        let cursor = page1.next_cursor.as_deref().unwrap();

        // إدراج عنصر جديد في المقدمة أثناء تصفح العميل (كان سيكرّر e4 في OFFSET!)
        events.insert(
            0,
            TimelineEvent {
                id: 6,
                created_at_unix: 600,
                title: "e6-new".into(),
            },
        );

        // الصفحة الثانية بالمؤشر المعتم تعيد e3, e2 بلا أي تكرار أو تخطّي
        let page2 = paginate_keyset(&events, Some(cursor), 2).unwrap();
        assert_eq!(page2.items.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 2]);
        assert!(page2.next_cursor.is_none());

        // رفض المؤشر الفاسد
        assert_eq!(
            paginate_keyset(&events, Some("!!!bad-cursor!!!"), 2),
            Err(RestPatternError::InvalidCursor)
        );
    }
}
