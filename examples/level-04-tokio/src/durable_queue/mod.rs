//! آلة حالة لطابور مهام دائم (`Durable Job Queue`) + مجمّع عمّال محدود (`BoundedQueueWorker`).
//!
//! يمثّل هذا الوحدة المعمارية الإنتاجية لطوابير المهام المدعومة بقاعدة بيانات (مثل PostgreSQL
//! `FOR UPDATE SKIP LOCKED` أو SQLite/`libsql` مع `BEGIN IMMEDIATE`):
//! - **عدم التكرار (`Idempotency Keys`)**: فهرس فريد يمنع إدراج نفس المهمة مرتين.
//! - **التسليم مرة واحدة على الأقل + عقود الإيجار (`Leases` / `locked_until`)**: استرداد المهام
//!   إذا انهار العامل (`SIGKILL`/`OOMKill`)، مع **رمز تسييج (`lease_token`)** يرفض أي `ACK` متأخر
//!   من عامل قديم (Zombie Worker).
//! - **تمديد الإيجار الدوري (`Heartbeat Renewal`)**: يحمي المهام البطيئة المشروعة من الاسترداد المبكر.
//! - **تراجع أُسّي مع تشتيت كامل (`Exponential Backoff + Full Jitter`)** و**طابور الرسائل الميتة (`DLQ`)**
//!   بعد استنفاد `max_attempts`.
//! - **مجمّع عمّال محدود وإيقاف آمن (`Semaphore` + `JoinSet` + `CancellationToken`)**: إيقاف سحب
//!   عقود جديدة عند `SIGTERM` وتصريف المهام الجارية أو تحرير عقودها صراحةً دون فقدان صامت.
//!
//! ## التنظيم المعياري للوحدة (`durable_queue/`)
//! - `types`: أنواع المجال (`JobId`، `LeaseToken`، `NonZeroDuration`، `JobStatus`، `StoreError`، `WorkerRunReport`).
//! - `state`: آلة الحالة في الذاكرة (`StoreInner`، إعادة تشغيل WAL، وتخطيط السحب `plan_claim_locked`).
//! - `wal`: ترميز إطارات `WAL` بمخزن واحد مع `CRC32` (IEEE)، دُفعات `WalBatch` على المكدّس، ومزامنة المجلد الأب عند الإنشاء.
//! - `checkpoint`: نقاط التحقّق الذرّية (`DJOB0003`)، استرداد الانهيار، وفصل `PreRename` عن `PostRenameDirSync`.
//! - `store`: واجهة [`DurableJobStore`] غير المتزامنة عبر `spawn_blocking`.
//! - `worker`: [`full_jitter_backoff`] ومجمّع العمّال المحدود [`run_bounded_worker_pool`].

mod checkpoint;
mod state;
mod store;
mod types;
mod wal;
mod worker;

#[cfg(test)]
mod unit_tests;

pub use store::DurableJobStore;
pub use types::{
    CompactionHealth, CompactionPolicy, CompactionPolicyError, DeadLetterOutcome, EnqueueOutcome,
    FailOutcome, JobDelivery, JobError, JobId, JobRecord, JobStatus, LeaseToken, LeasedJob,
    MAX_COMPACTION_WAL_BYTES, MAX_COMPACTION_WAL_ENTRIES, MAX_RETAINED_TERMINAL_JOBS_LIMIT,
    NonZeroDuration, PoolTermination, StoreError, WorkerPoolConfig, WorkerPoolConfigError,
    WorkerRunReport,
};
pub use worker::{full_jitter_backoff, run_bounded_worker_pool};
