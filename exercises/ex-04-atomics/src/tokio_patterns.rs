//! # درسا 4.5 و 4.5ب (متقدم): أنماط `Tokio` الإنتاجية — سلامة الإلغاء، نقل تصريح `spawn_blocking`، والإغلاق الرشيق
//!
//! يغطّي هذا المختبر العملي ثلاثة أنماط أساسية في خدمات `Tokio` الحقيقية:
//! 1. **سلامة الإلغاء مع `tokio::select!` (`select_frame_or_interrupt`):**
//!    إبقاء البايتات الجزئية في مخزن خارجي (`&mut Vec<u8>`) حتى لا تضيع أي بيانات عند إلغاء
//!    فرع `recv()` أو إسقاط الـ `Future` في منتصف استقبال إطار.
//! 2. **نقل ملكية `OwnedSemaphorePermit` إلى داخل `tokio::task::spawn_blocking` (`BoundedBlockingExecutor`):**
//!    انقل التصريح المملوك إلى داخل إغلاق خيط الحجب (`let _permit = permit;`) بدل إبقائه في
//!    الـ `Future` الخارجي — مع التمييز الدقيق بين ثلاث صور:
//!    - `let _ = permit;` **لا** تُسقط `permit` فورًا بل تُبقيه حيًا حتى نهاية النطاق الخارجي.
//!    - `let _ = semaphore.acquire().await;` تُسقط التصريح المؤقت غير المسمّى فورًا عند الفاصلة المنقوطة.
//!    - `drop(permit);` تُحرّر `permit` صراحةً وفورًا قبل تشغيل `work`.
//!
//!    نقل الملكية إلى داخل الإغلاق يمنع تحرّر التصريح مبكرًا عند إلغاء الـ `Future` الخارجي
//!    (`timeout` / `select!` / `abort`) بينما ما زال خيط الحجب يعمل.
//! 3. **التزامن المحدود والإغلاق الرشيق (`run_bounded_workers`):**
//!    تقييد عدد المهام المتزامنة عبر `Arc<Semaphore>` و `JoinSet` مع التوقف عن قبول أعمال جديدة
//!    عند إشارة `watch::Receiver<bool>` وانتظار اكتمال جميع المهام الجارية بنظافة.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics tokio_patterns::
//! ```

use std::future::Future;
use std::sync::Arc;
use tokio::sync::{Semaphore, mpsc, watch};

/// اقرأ إطارًا كاملًا بطول `frame_len` من قناة الدفعات `chunks` داخل حلقة `tokio::select!`
/// مع احترام إشارة المقاطعة `interrupts` دون فقدان البايتات الجزئية المخزّنة في `partial_buf`.
///
/// - يجب استخدام `tokio::select!` للمنافسة بين `chunks.recv()` و `interrupts.recv()`.
/// - إذا احتوى `partial_buf` مسبقًا على `frame_len` بايت على الأقل، استخرج أول `frame_len` بايت
///   فورًا وأبقِ الباقي في `partial_buf` ثم أعد `Some(frame)`.
/// - عند وصول دفعة من `chunks`، ألحقها بـ `partial_buf` وتحقق من اكتمال الإطار.
/// - عند إغلاق `chunks` أو وصول إشارة من `interrupts` قبل اكتمال الإطار، أعد `None` مع إبقاء
///   البايتات الجزئية محفوظة في `partial_buf` لاستئنافها لاحقًا.
pub async fn select_frame_or_interrupt(
    _chunks: &mut mpsc::Receiver<Vec<u8>>,
    _interrupts: &mut mpsc::Receiver<()>,
    _partial_buf: &mut Vec<u8>,
    _frame_len: usize,
) -> Option<Vec<u8>> {
    todo!("استخدم tokio::select! لقراءة الإطار مع حفظ البايتات الجزئية في _partial_buf عند المقاطعة")
}

/// أخطاء تنفيذ المهام الحاجبة المقيّدة بتصاريح `Semaphore`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockingTaskError {
    /// أُغلق الـ `Semaphore` ولم يعد يقبل مهامًا جديدة.
    Closed,
    /// انهار التنفيذ داخل خيط الحجب (`panic!`) أو أُلغيت المهمة قبل إرجاع النتيجة.
    Panicked,
}

/// منفّذ مهام حاجبة محدود السعة ينقل `OwnedSemaphorePermit` إلى داخل إغلاق `spawn_blocking`.
#[derive(Clone, Debug)]
pub struct BoundedBlockingExecutor {
    semaphore: Arc<Semaphore>,
}

impl BoundedBlockingExecutor {
    /// أنشئ منفّذًا بسقف `max_concurrent` مهمة حاجبة متزامنة (يجب أن يكون `>= 1`).
    pub fn new(max_concurrent: usize) -> Self {
        assert!(max_concurrent >= 1, "max_concurrent must be at least 1");
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
        }
    }

    /// عدد التصاريح المتاحة حاليًا.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// أغلق الـ `Semaphore` لرفض أي مهام جديدة.
    pub fn close(&self) {
        self.semaphore.close();
    }

    /// احجز `OwnedSemaphorePermit` وانقله إلى داخل `tokio::task::spawn_blocking` بحيث يبقى التصريح
    /// محجوزًا طوال تنفيذ `work` حتى لو أُلغي أو أُسقط الـ `Future` الخارجي.
    ///
    /// - انتبه للتمييز الدقيق بين ثلاث صور:
    ///   1. `let _ = permit;` في النطاق الخارجي **لا** تُسقط `permit` فورًا (بل تُبقيه حيًا حتى خروج
    ///      النطاق الخارجي، فيتحرّر مبكرًا إذا أُلغي الـ `Future` الخارجي بينما لا يزال خيط الحجب يعمل).
    ///   2. `let _ = semaphore.acquire().await;` تُسقط القيمة المؤقتة غير المسمّاة فورًا عند الفاصلة المنقوطة.
    ///   3. `drop(permit);` قبل `spawn_blocking` تُحرّره صراحةً وفورًا قبل تشغيل `work`.
    ///
    ///   الحل الصحيح هو نقل `permit` بالملكية إلى داخل إغلاق `spawn_blocking`.
    pub async fn spawn_with_permit<F, R>(&self, _work: F) -> Result<R, BlockingTaskError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        todo!("احجز OwnedSemaphorePermit وانقله إلى داخل tokio::task::spawn_blocking")
    }
}

/// شغّل عمّالًا غير متزامنين بسقف تزامن `max_concurrency` مع إغلاق رشيق عبر `shutdown`:
///
/// - لا يتجاوز عدد المهام النشطة في آنٍ واحد `max_concurrency` (باستخدام `Arc<Semaphore>`).
/// - عند تحوّل قيمة `shutdown` إلى `true` (أو إغلاق قناة `jobs`): توقّف عن قبول مهام جديدة،
///   وانتظر اكتمال جميع المهام الجارية داخل `JoinSet` قبل إرجاع نتائجها.
pub async fn run_bounded_workers<F, Fut>(
    _jobs: mpsc::Receiver<u32>,
    _max_concurrency: usize,
    _shutdown: watch::Receiver<bool>,
    _worker: F,
) -> Vec<u32>
where
    F: Fn(u32) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = u32> + Send + 'static,
{
    todo!("قيّد التزامن بـ Arc<Semaphore> و JoinSet وأغلق برشاقة عند إشارة shutdown")
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn parsed_tokio_patterns() -> ex_guard_kit::ParsedSource {
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("tokio_patterns.rs"))
    }

    #[tokio::test]
    async fn select_frame_or_interrupt_preserves_partial_bytes_on_interrupt_and_drop() {
        let ast = parsed_tokio_patterns();
        ast.assert_non_exhaustive("src/tokio_patterns.rs", &["BlockingTaskError"])
            .expect("حارس #[non_exhaustive] على BlockingTaskError");

        let (chunk_tx, mut chunk_rx) = mpsc::channel(8);
        let (int_tx, mut int_rx) = mpsc::channel(4);
        let mut partial = Vec::new();

        // وصول بايتين فقط ثم مقاطعة عبر select!
        chunk_tx.send(b"AB".to_vec()).await.unwrap();
        {
            let fut = select_frame_or_interrupt(&mut chunk_rx, &mut int_rx, &mut partial, 4);
            tokio::pin!(fut);
            // ألغِ الـ Future الخارجي بـ timeout بعد استلام الدفعة الأولى الجزئية
            let timed = tokio::time::timeout(Duration::from_millis(30), &mut fut).await;
            assert!(
                timed.is_err(),
                "يجب أن ينتظر بقية الإطار دون إرجاع إطار ناقص"
            );
        }
        assert_eq!(
            partial, b"AB",
            "يجب حفظ البايتات الجزئية في المخزن الخارجي بعد إسقاط الـ Future في منتصف القراءة"
        );

        // إشارة مقاطعة مباشرة تُعيد None دون إتلاف المخزن الخارجي
        int_tx.send(()).await.unwrap();
        let interrupted =
            select_frame_or_interrupt(&mut chunk_rx, &mut int_rx, &mut partial, 4).await;
        assert_eq!(interrupted, None);
        assert_eq!(partial, b"AB");

        // وصول بقية الإطار الأول + بداية الإطار الثاني
        chunk_tx.send(b"CDEF".to_vec()).await.unwrap();
        let frame1 = select_frame_or_interrupt(&mut chunk_rx, &mut int_rx, &mut partial, 4).await;
        assert_eq!(frame1, Some(b"ABCD".to_vec()));
        assert_eq!(partial, b"EF");

        // اكتمال الإطار الثاني
        chunk_tx.send(b"GH".to_vec()).await.unwrap();
        let frame2 = select_frame_or_interrupt(&mut chunk_rx, &mut int_rx, &mut partial, 4).await;
        assert_eq!(frame2, Some(b"EFGH".to_vec()));
        assert!(partial.is_empty());

        let select_body = ast
            .unique_fn_body("src/tokio_patterns.rs", "select_frame_or_interrupt")
            .expect("select_frame_or_interrupt must exist");
        assert!(
            select_body.contains_macro_call("select"),
            "يجب استخدام الماكرو tokio::select! داخل select_frame_or_interrupt"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_blocking_keeps_permit_held_when_outer_future_is_cancelled() {
        let executor = BoundedBlockingExecutor::new(1);
        assert_eq!(executor.available_permits(), 1);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();

        let exec_clone = executor.clone();
        let handle = tokio::spawn(async move {
            exec_clone
                .spawn_with_permit(move || {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    let _ = finished_tx.send(());
                    42usize
                })
                .await
        });

        // انتظر حتى تبدأ المهمة الحاجبة فعليًا على خيط الحجب
        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .expect("blocking task did not start in time")
            .expect("started sender dropped");

        // ألغِ المهمة الخارجية بينما المهمة الحاجبة ما زالت عالقة!
        handle.abort();
        let _ = handle.await;

        // التصريح يجب أن يبقى محجوزًا (0) لأن OwnedSemaphorePermit نُقل إلى داخل spawn_blocking
        assert_eq!(
            executor.available_permits(),
            0,
            "انتهاك سلامة نقل التصريح: تحرّر التصريح عند إلغاء الـ Future الخارجي بينما المهمة الحاجبة ما زالت تعمل!"
        );

        // أطلق المهمة الحاجبة وانتظر انتهاءها ثم تحقق من تحرير التصريح
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), finished_rx)
            .await
            .expect("blocking task did not finish in time")
            .expect("finished sender dropped");

        // تحقّق عبر محاولة حجز لاحقة أن التصريح قد تحرّر بالكامل
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            executor.spawn_with_permit(|| 99usize),
        )
        .await
        .expect("permit was never released after blocking task exited");
        assert_eq!(res, Ok(99));
        assert_eq!(executor.available_permits(), 1);

        let ast = parsed_tokio_patterns();
        let spawn_body = ast
            .unique_fn_body("src/tokio_patterns.rs", "spawn_with_permit")
            .expect("spawn_with_permit must exist");
        assert!(
            spawn_body.contains_call("spawn_blocking"),
            "يجب استخدام tokio::task::spawn_blocking داخل spawn_with_permit"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_bounded_workers_enforces_concurrency_cap_and_graceful_shutdown() {
        let (job_tx, job_rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started_count = Arc::new(AtomicUsize::new(0));
        let two_started = Arc::new(tokio::sync::Notify::new());

        for job in 1..=10u32 {
            job_tx.send(job).await.unwrap();
        }

        let active_w = Arc::clone(&active);
        let peak_w = Arc::clone(&peak);
        let started_w = Arc::clone(&started_count);
        let notify_w = Arc::clone(&two_started);

        let runner = tokio::spawn(run_bounded_workers(job_rx, 2, shutdown_rx, move |job| {
            let active = Arc::clone(&active_w);
            let peak = Arc::clone(&peak_w);
            let started = Arc::clone(&started_w);
            let notify = Arc::clone(&notify_w);
            async move {
                let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                peak.fetch_max(cur, Ordering::AcqRel);
                if started.fetch_add(1, Ordering::AcqRel) + 1 == 2 {
                    notify.notify_one();
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
                active.fetch_sub(1, Ordering::AcqRel);
                job * 10
            }
        }));

        // انتظر حتى تبدأ مهمتان بالتزامن ثم أطلق إشارة الإغلاق الرشيق
        tokio::time::timeout(Duration::from_secs(2), two_started.notified())
            .await
            .expect("workers did not reach concurrency 2");
        shutdown_tx.send(true).unwrap();

        let results = tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .expect("run_bounded_workers did not shut down gracefully in time")
            .expect("runner task panicked");

        assert!(
            peak.load(Ordering::Acquire) <= 2,
            "تجاوز التزامن الفعلي السقف 2: {}",
            peak.load(Ordering::Acquire)
        );
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "يجب أن تكتمل جميع المهام الجارية قبل العودة من الإغلاق الرشيق"
        );
        assert!(
            results.len() >= 2 && results.len() < 10,
            "يجب إكمال المهام الجارية ({}) والتوقف عن قبول بقية المهام الـ 10 بعد إشارة الإغلاق",
            results.len()
        );
        for val in results {
            assert_eq!(val % 10, 0);
        }
    }
}
