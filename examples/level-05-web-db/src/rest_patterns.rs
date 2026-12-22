//! الدرس 5.1: أنماط REST الإنتاجية — مخزن `Idempotency-Key` ببصمة حمولة (`HMAC-SHA256`)،
//! والطلبات الشرطية (`ETag` / `If-None-Match` -> `304` و`If-Match` -> `412`)،
//! وترقيم الصفحات بالمؤشر المعتم (`Opaque Base64url Keyset Cursor`) الثابت تحت الكتابات المتزامنة.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use token_primitives::{base64url_decode, base64url_encode, compute_hs256_mac};

/// أخطاء عمليات REST الإنتاجية (`Idempotency-Key`، `ETag`، والمؤشرات المعتمة).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RestPatternError {
    #[error("idempotency key must not be empty")]
    EmptyIdempotencyKey,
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
    state: EntryState,
}

/// مخزن `Idempotency-Key` ذرّي يربط كل مفتاح ببصمة الحمولة ومهلة انتهاء (`TTL`).
pub struct IdempotencyStore {
    fingerprint_key: [u8; 32],
    ttl_secs: u64,
    entries: Mutex<HashMap<String, IdempotencyRecord>>,
}

impl IdempotencyStore {
    /// ينشئ مخزن تكافؤ بمفتاح بصمة (`HMAC-SHA256`) ومدة صلاحية (`TTL`) بالثواني.
    pub fn new(fingerprint_key: [u8; 32], ttl_secs: u64) -> Self {
        Self {
            fingerprint_key,
            ttl_secs,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn fingerprint(&self, method: &str, path: &str, body: &[u8]) -> [u8; 32] {
        let mut msg = Vec::with_capacity(method.len() + path.len() + body.len() + 2);
        msg.extend_from_slice(method.as_bytes());
        msg.push(0);
        msg.extend_from_slice(path.as_bytes());
        msg.push(0);
        msg.extend_from_slice(body);
        compute_hs256_mac(&self.fingerprint_key, &msg)
    }

    /// يحجز `Idempotency-Key` ذرّيًا أو يعيد الاستجابة المخزّنة، ويرفض اختلاف الحمولة أو التزامن المكرر.
    pub fn begin(
        &self,
        key: &str,
        method: &str,
        path: &str,
        body: &[u8],
        now_unix: u64,
    ) -> Result<IdempotencyDecision, RestPatternError> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(RestPatternError::EmptyIdempotencyKey);
        }

        let fp = self.fingerprint(method, path, body);
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, rec| rec.expires_at_unix > now_unix);

        if let Some(existing) = guard.get(trimmed) {
            if existing.request_fingerprint != fp {
                return Err(RestPatternError::PayloadMismatch);
            }
            return match &existing.state {
                EntryState::InFlight => Err(RestPatternError::InFlightConflict),
                EntryState::Completed(resp) => Ok(IdempotencyDecision::Replay(resp.clone())),
            };
        }

        guard.insert(
            trimmed.to_string(),
            IdempotencyRecord {
                request_fingerprint: fp,
                expires_at_unix: now_unix.saturating_add(self.ttl_secs),
                state: EntryState::InFlight,
            },
        );
        Ok(IdempotencyDecision::Proceed)
    }

    /// يحفظ الاستجابة النهائية لمفتاح محجوز لإعادتها في المحاولات المكررة اللاحقة.
    pub fn complete(&self, key: &str, response: CachedResponse) -> Result<(), RestPatternError> {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rec = guard
            .get_mut(key.trim())
            .ok_or(RestPatternError::UnknownIdempotencyKey)?;
        rec.state = EntryState::Completed(response);
        Ok(())
    }

    /// يُحرّر المفتاح عند فشل عابر قبل تنفيذ الأثر الجانبي للسماح للعميل بإعادة المحاولة.
    pub fn abort(&self, key: &str) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(key.trim());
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

    /// يحلّل قيمة `ETag` قياسية (`"abc"` أو `W/"abc"`).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let (weak, rest) = if let Some(after) = s.strip_prefix("W/") {
            (true, after)
        } else {
            (false, s)
        };
        let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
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

/// يقيّم ترويسة `If-None-Match` (المقارنة الضعيفة): يعيد `true` إذا وجب إرجاع `304 Not Modified`.
pub fn is_not_modified(if_none_match: &str, current: &EntityTag) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    trimmed
        .split(',')
        .filter_map(EntityTag::parse)
        .any(|candidate| candidate.weak_eq(current))
}

/// يقيّم ترويسة `If-Match` (المقارنة القوية) للتزامن التفاؤلي: يرفض بـ `412 Precondition Failed` عند التعارض.
pub fn enforce_if_match(if_match: &str, current: &EntityTag) -> Result<(), RestPatternError> {
    let trimmed = if_match.trim();
    if trimmed == "*" {
        return Ok(());
    }
    let matched = trimmed
        .split(',')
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
        let store = IdempotencyStore::new([0x11; 32], 600);
        let body = br#"{"amount":500,"currency":"USD"}"#;

        // 1) الطلب الأول يحجز المفتاح ذرّيًا
        assert_eq!(
            store.begin("idem-1", "POST", "/payments", body, 1000),
            Ok(IdempotencyDecision::Proceed)
        );

        // 2) طلب متزامن بنفس المفتاح والحمولة قبل الاكتمال -> InFlightConflict
        assert_eq!(
            store.begin("idem-1", "POST", "/payments", body, 1001),
            Err(RestPatternError::InFlightConflict)
        );

        // 3) إعادة استخدام المفتاح بحمولة مختلفة -> PayloadMismatch
        assert_eq!(
            store.begin(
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
        store.complete("idem-1", cached.clone()).unwrap();
        assert_eq!(
            store.begin("idem-1", "POST", "/payments", body, 1005),
            Ok(IdempotencyDecision::Replay(cached))
        );

        // 5) بعد انتهاء TTL (1000 + 600 = 1600): يُقلم المفتاح ويُسمح باستخدامه مجددًا
        assert_eq!(
            store.begin("idem-1", "POST", "/payments", body, 1601),
            Ok(IdempotencyDecision::Proceed)
        );
        store.abort("idem-1");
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
