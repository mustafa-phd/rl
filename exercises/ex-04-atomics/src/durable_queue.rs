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
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn parsed_durable_queue() -> ex_guard_kit::ParsedSource {
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("durable_queue.rs"))
    }

    #[test]
    fn fenced_lease_rejects_stale_tokens_and_double_ack_across_jobs() {
        let ast = parsed_durable_queue();
        ast.assert_non_exhaustive("src/durable_queue.rs", &["LeaseAckError"])
            .expect("حارس #[non_exhaustive] على LeaseAckError");

        let mut tracker = FencedLeaseTracker::new();
        assert_eq!(
            tracker.ack_lease(404, 1),
            Err(LeaseAckError::UnknownJob(404))
        );
        assert!(!tracker.is_completed(10));

        let t1 = tracker
            .claim_lease(10)
            .expect("first lease for job 10 must succeed");
        let t2 = tracker
            .claim_lease(20)
            .expect("first lease for job 20 must succeed");
        assert!(t2 > t1, "يجب أن تتزايد أرقام التسييج بصرامة عبر المهام");

        // انتهت مهلة العامل الأول للمهمة 10 فاستلمها عامل أحدث برقم تسييج أعلى
        let t3 = tracker
            .claim_lease(10)
            .expect("reclaimed lease for job 10 must succeed");
        assert!(t3 > t2, "إعادة التأجير يجب أن تصدر رقم تسييج أعلى بصرامة");

        // رفض العامل المتأخر صاحب الرقم القديم t1
        assert_eq!(
            tracker.ack_lease(10, t1),
            Err(LeaseAckError::StaleToken {
                expected: t3,
                got: t1
            })
        );
        assert!(!tracker.is_completed(10));

        // نجاح العامل الأحدث صاحب الرقم t3 ورفض التأكيد المكرر وإعادة التأجير
        assert_eq!(tracker.ack_lease(10, t3), Ok(()));
        assert!(tracker.is_completed(10));
        assert_eq!(
            tracker.ack_lease(10, t3),
            Err(LeaseAckError::AlreadyCompleted)
        );
        assert_eq!(tracker.claim_lease(10), None);

        // المهمة المستقلة 20 ما زالت قابلة للتأكيد برقمها t2 فقط
        assert_eq!(
            tracker.ack_lease(20, t3),
            Err(LeaseAckError::StaleToken {
                expected: t2,
                got: t3
            })
        );
        assert_eq!(tracker.ack_lease(20, t2), Ok(()));
        assert!(tracker.is_completed(20));
    }

    #[test]
    fn wal_replay_filters_checkpoint_and_truncates_torn_tails() {
        let f1 = encode_wal_frame(1, b"charge-101");
        let f2 = encode_wal_frame(2, b"");
        let f3 = encode_wal_frame(3, b"invoice-303");
        let valid_prefix_len = f1.len() + f2.len() + f3.len();

        // سيناريو 1: ذيل ممزّق ببايتين ناقصين بعد 3 إطارات سليمة
        let mut wal = [f1.as_slice(), f2.as_slice(), f3.as_slice(), &[0x99, 0x00]].concat();
        let replayed = replay_wal_and_truncate(&mut wal, 1);
        assert_eq!(
            replayed,
            vec![(2, Vec::new()), (3, b"invoice-303".to_vec())]
        );
        assert_eq!(
            wal.len(),
            valid_prefix_len,
            "يجب قطع الذيل الممزّق عند آخر حد إطار سليم بالضبط"
        );

        // سيناريو 2: إطار يدّعي طولًا أكبر من المتبقي في المخزن (قطع منتصف الإطار)
        let mut torn_mid = [
            f1.as_slice(),
            &20u32.to_le_bytes(),
            &4u64.to_le_bytes(),
            b"half",
        ]
        .concat();
        let replayed_mid = replay_wal_and_truncate(&mut torn_mid, 0);
        assert_eq!(replayed_mid, vec![(1, b"charge-101".to_vec())]);
        assert_eq!(torn_mid.len(), f1.len());

        // سيناريو 3: طول إطار غير صالح (< 8) يوقف الإعادة ويقطع الذيل الفاسد
        let mut invalid_len_wal = [f2.as_slice(), &4u32.to_le_bytes(), &[1, 2, 3, 4]].concat();
        let replayed_bad = replay_wal_and_truncate(&mut invalid_len_wal, 0);
        assert_eq!(replayed_bad, vec![(2, Vec::new())]);
        assert_eq!(invalid_len_wal.len(), f2.len());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_bounded_jobs_caps_concurrency_and_finishes_in_flight_work() {
        let (job_tx, job_rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let cap_reached = Arc::new(tokio::sync::Notify::new());

        for job in 1..=12u64 {
            job_tx.send(job).await.unwrap();
        }

        let active_w = Arc::clone(&active);
        let peak_w = Arc::clone(&peak);
        let started_w = Arc::clone(&started);
        let notify_w = Arc::clone(&cap_reached);

        let runner = tokio::spawn(drain_bounded_jobs(job_rx, 3, shutdown_rx, move |job| {
            let active = Arc::clone(&active_w);
            let peak = Arc::clone(&peak_w);
            let started = Arc::clone(&started_w);
            let notify = Arc::clone(&notify_w);
            async move {
                let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                peak.fetch_max(cur, Ordering::AcqRel);
                if started.fetch_add(1, Ordering::AcqRel) + 1 == 3 {
                    notify.notify_one();
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
                active.fetch_sub(1, Ordering::AcqRel);
                job * 100
            }
        }));

        tokio::time::timeout(Duration::from_secs(2), cap_reached.notified())
            .await
            .expect("workers did not reach concurrency cap of 3");
        shutdown_tx.send(true).unwrap();

        let results = tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .expect("drain_bounded_jobs did not shut down cleanly in time")
            .expect("runner task panicked");

        assert!(
            peak.load(Ordering::Acquire) <= 3,
            "تجاوز التزامن الفعلي السقف 3: {}",
            peak.load(Ordering::Acquire)
        );
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "يجب تصريف كل المهام الجارية قبل العودة من الإغلاق"
        );
        assert!(
            results.len() >= 3 && results.len() < 12,
            "يجب إكمال المهام المقبولة ({}) والتوقف عن قبول بقية المهام بعد إشارة الإغلاق",
            results.len()
        );
        for val in results {
            assert_eq!(val % 100, 0);
        }

        // سيناريو إضافي: إغلاق القناة طبيعيًا دون shutdown يجب أن يُكمل جميع المهام
        let (tx2, rx2) = mpsc::channel(4);
        let (_sd_tx2, sd_rx2) = watch::channel(false);
        for job in [7u64, 11, 13] {
            tx2.send(job).await.unwrap();
        }
        drop(tx2);

        let mut all = drain_bounded_jobs(rx2, 2, sd_rx2, |job| async move { job + 1 }).await;
        all.sort_unstable();
        assert_eq!(all, vec![8, 12, 14]);
    }
}
