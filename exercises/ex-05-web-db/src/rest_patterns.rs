//! التمرين 7 (درس 5.1): أنماط REST الإنتاجية بصفر تبعيات خارجية:
//! - مخزن `Idempotency-Key` معزول بالمستأجر (`tenant_id`) مع كشف اختلاف الحمولة، تعارض الطلب الجاري،
//!   وتقليم `TTL` وسقف السعة (`max_entries`).
//! - الطلبات الشرطية بـ `ETag` وفق RFC 9110 (`If-None-Match` -> `304` و`If-Match` -> `412`).
//! - ترقيم الصفحات بالمؤشر (`Keyset Cursor`) الثابت تحت الإدراجات المتزامنة مع حدود حجم الصفحة.

mod etag_cursor;
mod idempotency;

#[cfg(test)]
mod tests;

pub use etag_cursor::{
    CursorPage, EntityTag, KeysetCursor, TimelineEvent, enforce_if_match, is_not_modified,
    paginate_keyset,
};
#[allow(unused_imports)]
pub(crate) use idempotency::StreamingSha256;
pub use idempotency::{CachedResponse, IdempotencyDecision, IdempotencyLease, IdempotencyStore};

/// أخطاء عمليات REST الإنتاجية (`Idempotency-Key` و`ETag` وترقيم المؤشر).
#[non_exhaustive]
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
    /// قيمة `ETag` تحوي بايتات مخالفة لقواعد `etagc` في RFC 9110 §8.8.3.
    InvalidEntityTag,
    /// صيغة مؤشر الترقيم غير صالحة.
    InvalidCursor,
    /// تجاوز حساب موعد انتهاء الصلاحية حدود `u64::MAX` (فيضان زمني).
    ClockOverflow,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند تهيئة معمّي المفاتيح.
    RngUnavailable,
}
