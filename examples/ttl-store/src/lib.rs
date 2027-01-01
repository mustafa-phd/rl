#![forbid(unsafe_code)]

//! مخزن `TTL` محدود السعة أحادي النسخة للمفاتيح تحت `#![forbid(unsafe_code)]` مع إخلاء كسول
//! بزمن `O(k log n)` عبر كومة انتهاء صغرى (`BinaryHeap<Reverse<_>>`)، وعدّادات جيل
//! (`generation`) للأمان ضد تراجع الساعة (`Clock Rollback`) وضغط دوري للكومة،
//! وواجهة إدخال أحادية الفحص (`TtlEntry`).
//!
//! يُستخدم هذا المخزن المشترك عبر مستويات الدورة لتوحيد ثوابت الذاكرة والانتهاء في:
//! - `IdempotencyState` (`level-05-web-db::rest_patterns`)
//! - `RevocationList` (`level-05-web-db::auth`)
//! - `LoginRateLimiter` (`level-06-web-security::auth`)
//! - `WebhookNonceState` (`level-06-web-security::protocol`)
//! - ساعة جدارية مشتركة بفشل مغلق ([`Clock`]، [`ClockError`]، [`current_unix_secs`]) لعمليات
//!   المصادقة والجلسات عبر `ttl-store` و`level-05-web-db` و`level-06-web-security`.

mod clock;
mod entry;
mod eviction;
#[cfg(feature = "keyed")]
pub mod keyed;
#[cfg(feature = "keyed")]
pub mod rate_limit;
mod replay;
mod store;
mod store_ops;

pub use crate::clock::{
    AtomicMonotonicWatermark, CheckedMonotonicCounter, Clock, ClockError, FailingClock, FixedClock,
    MonotonicWatermark, PendingAtomicWatermarkGuard, PendingWatermarkGuard, SystemClock, TickClock,
    current_unix_secs, system_time_to_unix_secs,
};
pub use crate::entry::{
    CapacityError, FutureDeadline, OccupiedTtlEntry, TtlEntry, TtlEntryRef, VacantTtlEntry,
    VacantTtlEntryRef,
};
pub use crate::replay::{MonotonicReplayStore, ReplayError};
pub use crate::store::{BoundedTtlStore, CapacityExceeded, OverflowPolicy};
