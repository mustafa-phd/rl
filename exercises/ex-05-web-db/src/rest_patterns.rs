//! التمرين 7 (درس 5.1): أنماط REST الإنتاجية بصفر تبعيات خارجية:
//! - مخزن `Idempotency-Key` معزول بالمستأجر (`tenant_id`) مع كشف اختلاف الحمولة، تعارض الطلب الجاري،
//!   وتقليم `TTL` وسقف السعة (`max_entries`).
//! - الطلبات الشرطية بـ `ETag` وفق RFC 9110 (`If-None-Match` -> `304` و`If-Match` -> `412`).
//! - ترقيم الصفحات بالمؤشر (`Keyset Cursor`) الثابت تحت الإدراجات المتزامنة مع حدود حجم الصفحة.

#![forbid(unsafe_code)]

use std::collections::HashMap;

/// أخطاء عمليات REST الإنتاجية (`Idempotency-Key` و`ETag` وترقيم المؤشر).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestPatternError {
    /// معرّف المستأجر فارغ أو مسافات فقط.
    EmptyTenantId,
    /// مفتاح التكافؤ فارغ أو مسافات فقط.
    EmptyIdempotencyKey,
    /// نفس المفتاح ونفس الحمولة قيد التنفيذ حاليًا (`409 Conflict`).
    InFlightConflict,
    /// أُعيد استخدام المفتاح نفسه مع طريقة أو مسار أو حمولة مختلفة (`409`/`422`).
    PayloadMismatch,
    /// بلغ المخزن الحد الأقصى للسعة حتى بعد تقليم السجلات المنتهية (`503`/`429`).
    CapacityExceeded,
    /// محاولة إكمال مفتاح غير محجوز في المخزن.
    UnknownIdempotencyKey,
    /// تذكرة الملكية منتهية الجيل أو مكتملة مسبقًا أو لم تعد في حالة `InFlight`.
    StaleLease,
    /// فشل الشرط المسبق في `If-Match` (`412 Precondition Failed`).
    PreconditionFailed,
    /// صيغة مؤشر الترقيم غير صالحة.
    InvalidCursor,
}

/// تذكرة ملكية معتمة وأحادية النقل (`Move-Only`) تُعاد من `begin` وتُستهلك في `complete` أو `abort`
/// لمنع العامل المتعثر بعد انتهاء `TTL` من الكتابة فوق سجل أحدث أو حذفه.
#[derive(Debug, PartialEq, Eq)]
pub struct IdempotencyLease {
    scoped_key: (String, String),
    generation: u64,
}

/// استجابة HTTP مخزّنة لإعادتها عند تكرار نفس `Idempotency-Key` لنفس المستأجر والحمولة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// قرار فحص `Idempotency-Key` قبل تنفيذ عملية غير متكافئة.
#[derive(Debug, PartialEq, Eq)]
pub enum IdempotencyDecision {
    /// حُجز المفتاح ذرّيًا: نفّذ العملية ثم استهلك التذكرة في `complete` (أو `abort` عند فشل عابر).
    Proceed(IdempotencyLease),
    /// وُجدت استجابة مكتملة لنفس المستأجر والمفتاح والحمولة: أعدها فورًا دون إعادة التنفيذ.
    Replay(CachedResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryState {
    InFlight,
    Completed(CachedResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdempotencyRecord {
    canonical_request: Vec<u8>,
    expires_at_unix: u64,
    generation: u64,
    state: EntryState,
}

/// مخزن `Idempotency-Key` معزول بالمستأجر (`(tenant_id, key)`) ومسيّج بتذكرة ملكية (`IdempotencyLease`)
/// بمهلة انتهاء `TTL` وسقف سعة.
#[derive(Debug)]
pub struct IdempotencyStore {
    ttl_secs: u64,
    max_entries: usize,
    entries: HashMap<(String, String), IdempotencyRecord>,
    next_generation: u64,
}

impl IdempotencyStore {
    /// ينشئ مخزن تكافؤ بمدة صلاحية `ttl_secs` وسقف أقصى `max_entries`.
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            ttl_secs,
            max_entries,
            entries: HashMap::new(),
            next_generation: 0,
        }
    }

    /// عدد السجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// يبني تمثيلًا حتميًا للطلب `[method, 0, path, 0, body]` لمنع التباس الحدود بين الحقول.
    pub fn canonical_request(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(method.len() + path.len() + body.len() + 2);
        buf.extend_from_slice(method.as_bytes());
        buf.push(0);
        buf.extend_from_slice(path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(body);
        buf
    }

    /// يحجز `Idempotency-Key` معزولًا بـ `tenant_id` أو يعيد الاستجابة المخزّنة:
    ///
    /// 1. ارفض `tenant_id.trim().is_empty()` بـ `EmptyTenantId` و`key.trim().is_empty()` بـ `EmptyIdempotencyKey`.
    /// 2. قلّم جميع السجلات المنتهية (`expires_at_unix <= now_unix`) قبل الفحص أو فحص السعة.
    /// 3. ابحث بالمفتاح المركّب `(tenant, key)`:
    ///    - إن وُجد سجل واختلفت `canonical_request` -> `Err(RestPatternError::PayloadMismatch)`.
    ///    - إن كانت حالته `InFlight` -> `Err(RestPatternError::InFlightConflict)`.
    ///    - إن كانت حالته `Completed(resp)` -> `Ok(IdempotencyDecision::Replay(resp.clone()))`.
    /// 4. إن لم يوجد سجل وبلغ المخزن السقف (`entries.len() >= self.max_entries`) -> `Err(RestPatternError::CapacityExceeded)`.
    /// 5. زد `self.next_generation = self.next_generation.wrapping_add(1)`، أدرج سجلًا بحالة `InFlight`
    ///    وجيل `generation` وانتهاء `now_unix.saturating_add(self.ttl_secs)`، وأعد
    ///    `Ok(IdempotencyDecision::Proceed(IdempotencyLease { scoped_key, generation }))`.
    ///
    /// تلميح: استخدم `self.entries.retain(|_, rec| rec.expires_at_unix > now_unix);` للتقليم قبل فحص السعة
    /// حتى تُخلى السجلات المنتهية مبكرًا حتى بعد تراجع ساعة النظام.
    pub fn begin(
        &mut self,
        _tenant_id: &str,
        _key: &str,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _now_unix: u64,
    ) -> Result<IdempotencyDecision, RestPatternError> {
        let _ = (self.ttl_secs, self.max_entries, self.next_generation);
        let _ = self.entries.values().next().map(|rec| {
            (
                rec.canonical_request.len(),
                rec.expires_at_unix,
                rec.generation,
                &rec.state,
            )
        });
        let _ = (
            EntryState::InFlight,
            EntryState::Completed(CachedResponse {
                status: 200,
                body: Vec::new(),
            }),
        );
        todo!(
            "تحقق من tenant_id و key، قلّم السجلات المنتهية، افحص التطابق/التعارض/الإعادة، ثم احجز ضمن السعة وأعد Proceed(IdempotencyLease)"
        )
    }

    /// يحفظ الاستجابة النهائية لسجل محجوز فقط إذا وُجد السجل لـ `lease.scoped_key` وطابق `lease.generation`
    /// وكانت حالته `EntryState::InFlight`؛ وإلا يعيد `Err(RestPatternError::StaleLease)` دون تعديل أي سجل أحدث.
    pub fn complete(
        &mut self,
        _lease: IdempotencyLease,
        _response: CachedResponse,
    ) -> Result<(), RestPatternError> {
        let _ = (&_lease.scoped_key, _lease.generation);
        todo!(
            "تحقق من وجود السجل وتطابق generation وحالة EntryState::InFlight ثم حدّثه إلى Completed(response) وإلا أعد Err(RestPatternError::StaleLease)"
        )
    }

    /// يحرّر الحجز عند فشل عابر قبل تنفيذ الأثر الجانبي فقط إذا وُجد السجل لـ `lease.scoped_key`
    /// وطابق `lease.generation` وكانت حالته `EntryState::InFlight`؛ وإلا يعيد `Err(RestPatternError::StaleLease)`.
    pub fn abort(&mut self, _lease: IdempotencyLease) -> Result<(), RestPatternError> {
        let _ = (&_lease.scoped_key, _lease.generation);
        todo!(
            "تحقق من وجود السجل وتطابق generation وحالة EntryState::InFlight ثم احذفه وأعد Ok(()) وإلا أعد Err(RestPatternError::StaleLease)"
        )
    }
}

/// وسم كيان HTTP (`ETag`) وفق RFC 9110 §8.8.3: قوي (`"v1"`) أو ضعيف (`W/"v1"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTag {
    pub weak: bool,
    pub tag: String,
}

impl EntityTag {
    /// ينشئ `ETag` قويًا مناسبًا لـ `If-Match` والتحكم بالتزامن التفاؤلي.
    pub fn strong(tag: impl Into<String>) -> Self {
        Self {
            weak: false,
            tag: tag.into(),
        }
    }

    /// ينشئ `ETag` ضعيفًا مناسبًا لـ `If-None-Match` والتكافؤ الدلالي.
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

    /// يحلّل قيمة `ETag` قياسية (`"abc"` أو `W/"abc"`) بعد قصّ المسافات، وفق RFC 9110 §8.8.3:
    ///
    /// 1. البادئة الضعيفة حساسة لحالة الأحرف (`"W/"` فقط؛ تُرفض `"w/"`).
    /// 2. يجب أن يكون الوسم محاطًا بعلامتَي اقتباس مزدوجتَين (`"..."`).
    /// 3. تحقّق من كل بايت داخل الاقتباس وفق قواعد `etagc` (`0x21`، أو `0x23..=0x7E`، أو `0x80..=0xFF`)
    ///    لرفض علامات الاقتباس الداخلية (`0x22`) والمسافات (`0x20`) ومحارف التحكم (`0x00..=0x1F` و`0x7F`).
    ///
    /// تلميح: استخدم `strip_prefix("W/")` ثم `strip_prefix('"')?.strip_suffix('"')?` ثم افحص بايتات `etagc`.
    pub fn parse(_raw: &str) -> Option<Self> {
        todo!("حلّل وسم ETag قوي أو ضعيف وتحقّق من بايتات RFC 9110 etagc داخل الاقتباس")
    }

    /// المقارنة القوية وفق RFC 9110 §8.8.3.2: كلا الوسمين قويان (`!weak`) ومتطابقان حرفيًا.
    pub fn strong_eq(&self, _other: &Self) -> bool {
        todo!("أعد !self.weak && !other.weak && self.tag == other.tag")
    }

    /// المقارنة الضعيفة وفق RFC 9110 §8.8.3.2: تتطابق قيمة `tag` بغض النظر عن علم `weak`.
    pub fn weak_eq(&self, _other: &Self) -> bool {
        todo!("أعد self.tag == other.tag")
    }
}

/// يقيّم ترويسة `If-None-Match` (المقارنة الضعيفة): يعيد `true` لإرجاع `304 Not Modified`.
///
/// - القيمة `"*"` تطابق دائمًا.
/// - وإلا قسّم قائمة الوسوم بوعي علامات الاقتباس (قسّم على `','` **خارج** `"..."` فقط حتى لا تُفسَد
///   الوسوم المحتوية على فواصل مثل `"v1,a", W/"v2,b"` — لا تستخدم `split(',')` الخام)،
///   ثم حلّل كل عنصر عبر `EntityTag::parse` وتحقّق من وجود أي تطابق بـ `weak_eq`.
pub fn is_not_modified(_if_none_match: &str, _current: &EntityTag) -> bool {
    todo!("أعد true عند \"*\" أو تطابق أي ETag (بتقسيم واعٍ للاقتباس) بالمقارنة الضعيفة")
}

/// يقيّم ترويسة `If-Match` (المقارنة القوية) للتزامن التفاؤلي:
///
/// - القيمة `"*"` تنجح بـ `Ok(())`.
/// - وإلا قسّم القائمة بوعي علامات الاقتباس (على `','` خارج `"..."` فقط) وحلّل كل عنصر عبر `EntityTag::parse`،
///   ويجب تطابق أحد الوسوم بـ `strong_eq` (يرفض الوسوم الضعيفة `W/"..."`)؛ وإلا أعد `Err(RestPatternError::PreconditionFailed)` (`412`).
pub fn enforce_if_match(_if_match: &str, _current: &EntityTag) -> Result<(), RestPatternError> {
    todo!(
        "تحقق من \"*\" أو تطابق قوي مع current (بتقسيم واعٍ للاقتباس)، وإلا أعد Err(RestPatternError::PreconditionFailed)"
    )
}

/// مؤشر ترقيم صفحات بالمفتاح (`Keyset Cursor`) بصيغة نصية حتمية `"<created_at_unix>:<id>"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeysetCursor {
    pub created_at_unix: u64,
    pub id: u64,
}

impl KeysetCursor {
    /// يرمّز المؤشر إلى الصيغة `"<created_at_unix>:<id>"`.
    pub fn encode(&self) -> String {
        format!("{}:{}", self.created_at_unix, self.id)
    }

    /// يفك ترميز المؤشر من الصيغة `"<created_at_unix>:<id>"` ويرفض أي صيغة فاسدة بـ `InvalidCursor`.
    ///
    /// تلميح: استخدم `split_once(':')` وتحقق من نجاح `parse::<u64>()` لكلا الطرفين.
    pub fn decode(_token: &str) -> Result<Self, RestPatternError> {
        todo!("حلّل created_at_unix:id إلى KeysetCursor أو أعد Err(RestPatternError::InvalidCursor)")
    }
}

/// سجل زمني مرتّب تنازليًا بـ `(created_at_unix, id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub id: u64,
    pub created_at_unix: u64,
    pub title: String,
}

/// صفحة نتائج مع مؤشر الصفحة التالية الاختياري.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// ينفّذ ترقيم الصفحات بالمؤشر (`Keyset Pagination`) مع فرض حدود حجم الصفحة (`1..=max_limit.max(1)`):
///
/// - قصّ `limit` داخل النطاق `1..=max_limit.max(1)`.
/// - إذا وُجد `after_cursor` ففكّ ترميزه عبر `KeysetCursor::decode` وصفِّ العناصر الأصغر صرامةً
///   وفق `(ev.created_at_unix, ev.id) < (c.created_at_unix, c.id)`.
/// - خذ `page_size + 1` عنصرًا لمعرفة هل توجد صفحة تالية (`has_more`)، ثم اقتطع إلى `page_size`.
/// - اضبط `next_cursor` من آخر عنصر في الصفحة فقط عند `has_more == true`.
pub fn paginate_keyset(
    _sorted_desc: &[TimelineEvent],
    _after_cursor: Option<&str>,
    _limit: usize,
    _max_limit: usize,
) -> Result<CursorPage<TimelineEvent>, RestPatternError> {
    todo!(
        "نفّذ Keyset Pagination مع قصّ limit ضمن 1..=max_limit.max(1) وتوليد next_cursor عند وجود المزيد"
    )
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

    #[test]
    fn idempotency_store_scopes_by_tenant_replays_detects_conflicts_and_prunes_ttl_and_capacity() {
        let mut store = IdempotencyStore::new(600, 2);
        let body = br#"{"amount":500,"currency":"USD"}"#;

        // 1) رفض المستأجر أو المفتاح الفارغ
        assert_eq!(
            store.begin("   ", "idem-1", "POST", "/payments", body, 1_000),
            Err(RestPatternError::EmptyTenantId)
        );
        assert_eq!(
            store.begin("tenant-a", " ", "POST", "/payments", body, 1_000),
            Err(RestPatternError::EmptyIdempotencyKey)
        );

        // 2) الحجز الأول ينجح ويعيد تذكرة ملكية، والمتزامن يعيد InFlightConflict، واختلاف الحمولة يعيد PayloadMismatch
        let lease_a =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_000));
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_001),
            Err(RestPatternError::InFlightConflict)
        );
        assert_eq!(
            store.begin(
                "tenant-a",
                "idem-1",
                "POST",
                "/payments",
                br#"{"amount":999,"currency":"USD"}"#,
                1_001,
            ),
            Err(RestPatternError::PayloadMismatch)
        );

        // 3) عزل المستأجرين: نفس المفتاح لمستأجر آخر يُعامل كحجز مستقل تمامًا
        let lease_b =
            expect_proceed(store.begin("tenant-b", "idem-1", "POST", "/payments", body, 1_002));
        assert_eq!(store.len(), 2);

        // 4) بلوغ السعة القصوى (max_entries = 2) يرفض مفتاحًا جديدًا قبل انتهاء TTL
        assert_eq!(
            store.begin("tenant-c", "idem-2", "POST", "/payments", body, 1_003),
            Err(RestPatternError::CapacityExceeded)
        );

        // 5) بعد الاكتمال: الإعادة تعيد الاستجابة المخزّنة لنفس المستأجر فقط
        let cached = CachedResponse {
            status: 201,
            body: br#"{"payment_id":"pay_42"}"#.to_vec(),
        };
        store.complete(lease_a, cached.clone()).unwrap();
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_005),
            Ok(IdempotencyDecision::Replay(cached))
        );

        // 6) تحرير حجز عبر abort يفتح مكانًا في السعة
        assert_eq!(store.abort(lease_b), Ok(()));
        assert_eq!(store.len(), 1);

        // 7) بعد انتهاء TTL (1000 + 600 = 1600): يُقلَّم السجل القديم ويسمح بحجز جديد
        let _lease_a2 =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_600));
    }

    #[test]
    fn idempotency_store_rejects_stale_complete_and_stale_abort_after_takeover() {
        let mut store = IdempotencyStore::new(600, 4);
        let body = br#"{"amount":250}"#;

        // العامل A يحجز pay-1 ويتعثر إلى ما بعد انتهاء TTL
        let lease_a1 =
            expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_000));
        // العامل B يستولي على pay-1 ويكمله
        let lease_b1 =
            expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_601));
        let resp_b1 = CachedResponse {
            status: 201,
            body: br#"{"payment_id":"pay_b1"}"#.to_vec(),
        };
        assert_eq!(store.complete(lease_b1, resp_b1.clone()), Ok(()));

        // complete المتأخر من العامل A يُرفض بـ StaleLease ولا يبدّل استجابة B
        assert_eq!(
            store.complete(
                lease_a1,
                CachedResponse {
                    status: 500,
                    body: b"stale".to_vec(),
                },
            ),
            Err(RestPatternError::StaleLease)
        );
        assert_eq!(
            store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_602),
            Ok(IdempotencyDecision::Replay(resp_b1))
        );

        // العامل A يحجز pay-2 ويتعثر، ثم يستولي العامل B عليه؛ abort من A يُرفض دون حذف حجز B
        let lease_a2 =
            expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_000));
        let lease_b2 =
            expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_601));
        assert_eq!(store.abort(lease_a2), Err(RestPatternError::StaleLease));
        assert_eq!(
            store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_602),
            Err(RestPatternError::InFlightConflict)
        );
        let resp_b2 = CachedResponse {
            status: 201,
            body: br#"{"payment_id":"pay_b2"}"#.to_vec(),
        };
        assert_eq!(store.complete(lease_b2, resp_b2.clone()), Ok(()));
        assert_eq!(
            store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_603),
            Ok(IdempotencyDecision::Replay(resp_b2))
        );
    }

    #[test]
    fn idempotency_store_rejects_double_complete_and_evicts_after_backward_clock_step() {
        let mut store = IdempotencyStore::new(600, 2);
        let body = br#"{"amount":100}"#;

        // 1) الإكمال المكرر بنفس الجيل يُرفض بـ StaleLease ويُبقي الاستجابة الأولى
        let lease_k1 =
            expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 2_000));
        let duplicate_lease_k1 = IdempotencyLease {
            scoped_key: lease_k1.scoped_key.clone(),
            generation: lease_k1.generation,
        };
        let resp_k1 = CachedResponse {
            status: 201,
            body: b"resp-k1".to_vec(),
        };
        assert_eq!(store.complete(lease_k1, resp_k1.clone()), Ok(()));
        assert_eq!(
            store.complete(
                duplicate_lease_k1,
                CachedResponse {
                    status: 201,
                    body: b"overwrite".to_vec(),
                },
            ),
            Err(RestPatternError::StaleLease)
        );

        // 2) تراجع ساعة النظام إلى t=1500 (k2 ينتهي عند 2100 قبل k1 الذي ينتهي عند 2600)
        let _lease_k2 =
            expect_proceed(store.begin("tenant-a", "k2", "POST", "/payments", body, 1_500));

        // عند t=2200 يُقلم k2 المنتهي وتُفتح خانة لـ k3 مع بقاء k1 حيًّا
        let lease_k3 =
            expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 2_200));
        assert_eq!(
            store.begin("tenant-a", "k1", "POST", "/payments", body, 2_200),
            Ok(IdempotencyDecision::Replay(resp_k1))
        );
        assert_eq!(store.abort(lease_k3), Ok(()));
    }

    #[test]
    fn etag_if_none_match_304_and_if_match_412_follow_rfc_9110() {
        let strong = EntityTag::strong("v42");
        let weak = EntityTag::weak("v42");

        assert_eq!(EntityTag::parse(r#""v42""#), Some(strong.clone()));
        assert_eq!(EntityTag::parse(r#"W/"v42""#), Some(weak.clone()));
        assert_eq!(EntityTag::parse("v42"), None);

        // If-None-Match (304): مقارنة ضعيفة
        assert!(is_not_modified(&weak.to_header_value(), &strong));
        assert!(is_not_modified(r#""v1", "v42""#, &strong));
        assert!(is_not_modified("*", &strong));
        assert!(!is_not_modified(r#""v41""#, &strong));

        // If-Match (412): مقارنة قوية ترفض الوسوم الضعيفة W/
        assert_eq!(enforce_if_match(&strong.to_header_value(), &strong), Ok(()));
        assert_eq!(enforce_if_match("*", &strong), Ok(()));
        assert_eq!(
            enforce_if_match(&weak.to_header_value(), &strong),
            Err(RestPatternError::PreconditionFailed)
        );
        assert_eq!(
            enforce_if_match(r#""v41""#, &strong),
            Err(RestPatternError::PreconditionFailed)
        );

        // تقسيم واعٍ للاقتباس يحفظ الفواصل داخل الوسوم ("v1,a", W/"v2,b")
        let comma_tag = EntityTag::strong("v1,a");
        let weak_comma_tag = EntityTag::weak("v2,b");
        let header_list = r#""v1,a", W/"v2,b""#;
        assert!(is_not_modified(header_list, &comma_tag));
        assert!(is_not_modified(header_list, &weak_comma_tag));
        assert!(!is_not_modified(header_list, &EntityTag::strong("v1")));
        assert_eq!(enforce_if_match(header_list, &comma_tag), Ok(()));
        assert_eq!(
            enforce_if_match(header_list, &EntityTag::strong("v2,b")),
            Err(RestPatternError::PreconditionFailed)
        );

        // قبول بايتات RFC 9110 etagc الصالحة (0x21، 0x23..=0x7E، 0x80..=0xFF)
        assert_eq!(
            EntityTag::parse(r#""!v1,a~""#),
            Some(EntityTag::strong("!v1,a~"))
        );
        assert_eq!(
            EntityTag::parse("\"v1,\u{00E9}\""),
            Some(EntityTag::strong("v1,\u{00E9}"))
        );

        // رفض علامات الاقتباس الداخلية ومحارف التحكم والمسافات والبادئة غير القياسية w/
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
    fn keyset_cursor_pagination_enforces_bounds_and_stays_stable_under_inserts() {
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

        // قصّ limit: الصفر يُرفع إلى 1، وما يتجاوز max_limit يُقَصّ إلى max_limit
        let clamped_min = paginate_keyset(&events, None, 0, 2).unwrap();
        assert_eq!(clamped_min.items.len(), 1);
        let page1 = paginate_keyset(&events, None, 50, 2).unwrap();
        assert_eq!(page1.items.iter().map(|e| e.id).collect::<Vec<_>>(), [5, 4]);
        let cursor = page1.next_cursor.as_deref().unwrap();

        // إدراج صف جديد في المقدمة لا يسبّب تكرارًا أو تخطّيًا
        events.insert(
            0,
            TimelineEvent {
                id: 6,
                created_at_unix: 600,
                title: "e6-new".into(),
            },
        );

        let page2 = paginate_keyset(&events, Some(cursor), 2, 10).unwrap();
        assert_eq!(page2.items.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 2]);
        assert!(page2.next_cursor.is_none());

        // رفض المؤشرات الفاسدة
        assert_eq!(
            paginate_keyset(&events, Some("not-a-cursor"), 2, 10),
            Err(RestPatternError::InvalidCursor)
        );
        assert_eq!(
            paginate_keyset(&events, Some("100:2:extra"), 2, 10),
            Err(RestPatternError::InvalidCursor)
        );
    }
}
