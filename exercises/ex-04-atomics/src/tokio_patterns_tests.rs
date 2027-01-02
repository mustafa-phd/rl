use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn parsed_tokio_patterns() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("tokio_patterns.rs"))
}

#[tokio::test]
async fn select_frame_or_interrupt_preserves_partial_bytes_on_interrupt_and_drop() {
    let ast = parsed_tokio_patterns();
    ast.assert_non_exhaustive(
        "src/tokio_patterns.rs",
        &["BlockingTaskError", "ExecutorConfigError"],
    )
    .expect("حارس #[non_exhaustive] على BlockingTaskError و ExecutorConfigError");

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
    let interrupted = select_frame_or_interrupt(&mut chunk_rx, &mut int_rx, &mut partial, 4).await;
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

#[test]
fn bounded_blocking_executor_try_new_validates_bounds_without_panicking() {
    assert_eq!(
        BoundedBlockingExecutor::try_new(0).err(),
        Some(ExecutorConfigError::ZeroConcurrency)
    );
    assert_eq!(
        BoundedBlockingExecutor::try_new(MAX_CONCURRENT_TASKS + 1).err(),
        Some(ExecutorConfigError::ConcurrencyTooLarge {
            requested: MAX_CONCURRENT_TASKS + 1,
            max: MAX_CONCURRENT_TASKS,
        })
    );
    let exec = BoundedBlockingExecutor::try_new(4).expect("valid concurrency");
    assert_eq!(exec.available_permits(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_blocking_keeps_permit_held_when_outer_future_is_cancelled() {
    let executor = Arc::new(BoundedBlockingExecutor::try_new(1).expect("valid concurrency"));
    assert_eq!(executor.available_permits(), 1);

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();

    let exec_clone = Arc::clone(&executor);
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
