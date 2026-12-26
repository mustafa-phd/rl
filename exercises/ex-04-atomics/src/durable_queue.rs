//! # درس 4.5ب: مختبر طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Lease + WAL + Graceful Drain`)
//!
//! يغطّي هذا المختبر العملي ثلاثة ثوابت أساسية لطوابير المهام الدائمة:
//! 1. **عقد الإيجار المسيَّج (`FencedLeaseTracker`):** إصدار أرقام تسييج متزايدة (`lease_token`)
//!    للمهام ورفض تأكيد أي عامل متأخر يحمل رقمًا قديمًا أو يحاول التأكيد مرتين.
//! 2. **سجلّ الكتابة المسبقة وقطع الذيل الممزّق (`encode_wal_frame` و `replay_wal_and_truncate`):**
//!    تأطير سجلات `WAL` وإعادة تشغيل الإطارات الأحدث من نقطة التحقّق مع قصّ أي ذيل ناقص عند آخر
//!    حدّ إطار سليم.
//! 3. **تصريف العمّال المحدود عند الإغلاق (`drain_bounded_jobs`):** تقييد التزامن عبر
//!    `Arc<Semaphore>` و `JoinSet`، التوقف عن قبول مهام جديدة عند إشارة الإغلاق، وإكمال جميع
//!    المهام المقبولة قبل العودة.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics durable_queue::
//! ```

use std::collections::HashMap;
use std::future::Future;
use tokio::sync::{mpsc, watch};

/// أخطاء تأكيد عقد الإيجار المسيَّج (`Fenced Lease Acknowledgement`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseAckError {
    /// محاولة تأكيد مهمة لم يُسحب لها عقد إيجار بعد.
    UnknownJob(u64),
    /// محاولة تأكيد مهمة اكتملت بالفعل.
    AlreadyCompleted,
    /// رفض عامل متأخر يحمل رقم تسييج أقدم (أو مخالفًا) للرقم النشط حاليًا.
    StaleToken { expected: u64, got: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeaseSlot {
    active_token: u64,
    completed: bool,
}

/// متتبّع عقود الإيجار المسيَّجة للمهام برقم تسييج رتيب (`lease_token`).
#[derive(Debug, Default)]
pub struct FencedLeaseTracker {
    next_token: u64,
    slots: HashMap<u64, LeaseSlot>,
}

impl FencedLeaseTracker {
    /// أنشئ متتبّعًا فارغًا لعقود الإيجار.
    pub fn new() -> Self {
        Self::default()
    }

    /// يعيد `true` إذا كانت المهمة `job_id` قد أُكملت وثُبّتت بالفعل.
    pub fn is_completed(&self, job_id: u64) -> bool {
        self.slots.get(&job_id).is_some_and(|slot| slot.completed)
    }

    /// اسحب (أو جدّد) عقد إيجار للمهمة `job_id` برقم تسييج جديد متزايد بصرامة (`>= 1`).
    ///
    /// - إذا كانت المهمة مكتملة بالفعل، أعد `None` دون إصدار عقد إيجار جديد.
    /// - وإلا أصدر رقم تسييج جديدًا أعلى من كل الأرقام السابقة، حدّث `active_token` للمهمة،
    ///   وأعد `Some(token)`.
    pub fn claim_lease(&mut self, _job_id: u64) -> Option<u64> {
        let _ = (self.next_token, &self.slots);
        todo!("أصدر رقم تسييج متزايدًا للمهمة غير المكتملة أو أعد None إذا كانت مكتملة")
    }

    /// ثبّت إكمال المهمة `job_id` فقط إذا طابق `worker_token` أحدث رقم تسييج نشط للمهمة.
    ///
    /// - إذا لم تكن `job_id` معروفة أعد `Err(LeaseAckError::UnknownJob(job_id))`.
    /// - إذا كانت مكتملة مسبقًا أعد `Err(LeaseAckError::AlreadyCompleted)`.
    /// - إذا خالف `worker_token` الرقم النشط أعد `Err(LeaseAckError::StaleToken { expected, got })`.
    /// - وإلا ثبّت الإكمال وأعد `Ok(())`.
    pub fn ack_lease(&mut self, _job_id: u64, _worker_token: u64) -> Result<(), LeaseAckError> {
        let _ = (
            &self.slots,
            LeaseSlot {
                active_token: 0,
                completed: false,
            }
            .active_token,
        );
        todo!("تحقّق من وجود المهمة وعدم اكتمالها ومطابقة رقم التسييج ثم ثبّت الإكمال")
    }
}

/// رمّز إطار `WAL` واحدًا بالصيغة الثنائية:
/// `[frame_len: u32 LE][seq: u64 LE][payload: payload.len() بايت]`
/// حيث `frame_len = 8 + payload.len()`.
pub fn encode_wal_frame(_seq: u64, _payload: &[u8]) -> Vec<u8> {
    todo!("رمّز إطار WAL ببادئة الطول u32 LE ثم seq u64 LE ثم الحمولة")
}

/// أعد تشغيل إطارات `WAL` السليمة الأحدث من `checkpoint_seq` واقطع أي ذيل ممزّق من `wal`.
///
/// القواعد المطلوبة:
/// - اقرأ الإطارات بالتسلسل بدءًا من الإزاحة `0`.
/// - لكل إطار: اقرأ `frame_len` (4 بايت Little-Endian) وتحقّق من أن `frame_len >= 8`
///   وأن الإطار كامل داخل `wal` دون فيضان أو تجاوز.
/// - فور مصادفة إطار ناقص أو طول غير صالح (`< 8`)، توقّف فورًا واقطع `wal` عند آخر إزاحة سليمة.
/// - أدرج في الناتج فقط الإطارات التي تحقق `seq > checkpoint_seq` بنفس ترتيبها الأصلي.
pub fn replay_wal_and_truncate(_wal: &mut Vec<u8>, _checkpoint_seq: u64) -> Vec<(u64, Vec<u8>)> {
    todo!("فكّ إطارات WAL السليمة الأحدث من checkpoint_seq واقطع الذيل الممزّق")
}

/// شغّل مجمّع عمّال محدود السعة (`max_concurrency`) يصرّف جميع المهام المقبولة قبل الإغلاق.
///
/// - لا يتجاوز عدد المهام النشطة في آنٍ واحد `max_concurrency` (يجب استخدام `Arc<Semaphore>` و `JoinSet`).
/// - عند تحوّل `shutdown` إلى `true` أو إغلاق قناة `jobs`: توقّف عن سحب مهام جديدة،
///   وانتظر اكتمال جميع المهام الجارية داخل `JoinSet` قبل إرجاع نتائجها.
pub async fn drain_bounded_jobs<F, Fut>(
    _jobs: mpsc::Receiver<u64>,
    _max_concurrency: usize,
    _shutdown: watch::Receiver<bool>,
    _worker: F,
) -> Vec<u64>
where
    F: Fn(u64) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = u64> + Send + 'static,
{
    todo!(
        "قيّد التزامن بـ Arc<Semaphore> و JoinSet وأوقف القبول عند shutdown مع تصريف المهام الجارية"
    )
}

#[cfg(all(test, not(loom)))]
#[path = "durable_queue_tests.rs"]
mod tests;
