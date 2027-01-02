use super::*;
use std::sync::Barrier;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_spawn_blocking_respects_cap_and_releases_on_panic() {
    let cap = const { NonZeroUsize::new(2).unwrap() };
    let pool = Arc::new(BoundedBlockingPool::new(cap));
    let barrier = Arc::new(Barrier::new(cap.get()));

    // 1) تشغيل 4 مهام حاجبة مع حاجز ثنائي يثبت تزامن مهمتين فعليًا دون تجاوز السقف 2
    let mut handles = Vec::new();
    for idx in 0..4u64 {
        let pool = Arc::clone(&pool);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            pool.run_blocking(move || {
                barrier.wait();
                idx * 10
            })
            .await
        }));
    }

    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap().unwrap());
    }
    assert_eq!(results, vec![0, 10, 20, 30]);
    assert_eq!(pool.peak_active(), cap.get());
    assert_eq!(pool.active_count(), 0);
    assert_eq!(pool.available_permits(), cap.get());

    // 2) التحقق من تحرير التصريح عبر RAII حتى عند حدوث panic داخل الإغلاق الحاجب
    let panicked = pool
        .run_blocking(|| -> u64 { panic!("simulated blocking FFI panic") })
        .await;
    assert_eq!(panicked, Err(BlockingError::WorkerPanicked));
    assert_eq!(pool.active_count(), 0);
    assert_eq!(pool.available_permits(), cap.get());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_run_blocking_sheds_load_when_saturated() {
    let pool = Arc::new(BoundedBlockingPool::new(NonZeroUsize::MIN));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let p1 = Arc::clone(&pool);
    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);
    let first = tokio::spawn(async move {
        p1.try_run_blocking(move || {
            entered_clone.wait();
            release_clone.wait();
            77u32
        })
        .await
    });

    // انتظار دخول المهمة الأولى فعليًا إلى الخيط الحاجب
    entered.wait();
    assert_eq!(pool.available_permits(), 0);

    // الطلب الثاني يُرفض فورًا بـ Overloaded (HTTP 429/503) دون طابور غير محدود
    let shed = pool.try_run_blocking(|| 99u32).await;
    assert_eq!(shed, Err(BlockingError::Overloaded));

    // تحرير المهمة الأولى ثم التحقق من استعادة التصريح
    release.wait();
    assert_eq!(first.await.unwrap(), Ok(77));
    assert_eq!(pool.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dedicated_cpu_pool_isolates_compute_and_returns_via_oneshot() {
    let cpu_pool = DedicatedCpuPool::new(
        const { NonZeroUsize::new(2).unwrap() },
        const { NonZeroUsize::new(4).unwrap() },
    )
    .unwrap();

    let (thread_name, checksum) = cpu_pool
        .try_compute(|| {
            let name = thread::current().name().unwrap_or("unnamed").to_string();
            let sum: u64 = (1..=1_000).sum();
            (name, sum)
        })
        .await
        .unwrap();

    assert!(
        thread_name.starts_with("dedicated-cpu-"),
        "expected dedicated CPU thread, got: {thread_name}"
    );
    assert_eq!(checksum, 500_500);
    cpu_pool.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dedicated_cpu_pool_survives_more_panics_than_worker_threads() {
    let num_threads = const { NonZeroUsize::new(2).unwrap() };
    let cpu_pool =
        DedicatedCpuPool::new(num_threads, const { NonZeroUsize::new(4).unwrap() }).unwrap();

    for idx in 0..(num_threads.get() + 2) {
        let panicked: Result<u64, BlockingError> = cpu_pool
            .try_compute(move || panic!("simulated CPU worker panic #{idx}"))
            .await;
        assert_eq!(panicked, Err(BlockingError::WorkerPanicked));
    }

    let healthy = cpu_pool.try_compute(|| 21u64 * 2).await;
    assert_eq!(healthy, Ok(42));
    cpu_pool.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dedicated_cpu_pool_sheds_load_when_bounded_queue_is_full() {
    let cpu_pool = Arc::new(DedicatedCpuPool::new(NonZeroUsize::MIN, NonZeroUsize::MIN).unwrap());
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let release_barrier = Arc::new(Barrier::new(2));

    let pool_first = Arc::clone(&cpu_pool);
    let release_worker = Arc::clone(&release_barrier);
    let first = tokio::spawn(async move {
        pool_first
            .try_compute(move || {
                let _ = started_tx.send(());
                release_worker.wait();
                10u32
            })
            .await
    });

    // العامل الوحيد الآن مشغول بالمهمة الأولى
    started_rx.await.unwrap();

    // المهمة الثانية تشغل الخانة الوحيدة في الطابور المحدود (capacity = 1)
    let pool_second = Arc::clone(&cpu_pool);
    let second = tokio::spawn(async move { pool_second.try_compute(|| 20u32).await });

    // ننتظر حتى تُدرج المهمة الثانية في الطابور
    while cpu_pool
        .queue
        .state
        .lock()
        .expect("unpoisoned queue state")
        .queue
        .is_empty()
    {
        tokio::task::yield_now().await;
    }

    // المهمة الثالثة تُرفض فورًا بـ Overloaded دون حجب أو Deadlock
    assert_eq!(
        cpu_pool.try_compute(|| 30u32).await,
        Err(BlockingError::Overloaded)
    );

    wait_barrier_blocking(release_barrier).await;

    assert_eq!(first.await.unwrap(), Ok(10));
    assert_eq!(second.await.unwrap(), Ok(20));

    let owned = Arc::try_unwrap(cpu_pool)
        .ok()
        .expect("sole owner before shutdown");
    owned.shutdown().await;
}

async fn wait_barrier_blocking(barrier: Arc<Barrier>) {
    tokio::task::spawn_blocking(move || {
        barrier.wait();
    })
    .await
    .unwrap();
}

async fn spawn_gated_cpu_job(
    num_threads: NonZeroUsize,
    queue_capacity: NonZeroUsize,
) -> (DedicatedCpuPool, Arc<Barrier>, Arc<AtomicBool>) {
    let cpu_pool = Arc::new(DedicatedCpuPool::new(num_threads, queue_capacity).unwrap());
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let release_barrier = Arc::new(Barrier::new(2));
    let finished = Arc::new(AtomicBool::new(false));

    let pool_for_job = Arc::clone(&cpu_pool);
    let release_for_worker = Arc::clone(&release_barrier);
    let finished_for_worker = Arc::clone(&finished);
    let job_task = tokio::spawn(async move {
        pool_for_job
            .try_compute(move || {
                let _ = started_tx.send(());
                release_for_worker.wait();
                finished_for_worker.store(true, Ordering::Release);
            })
            .await
    });

    // ننتظر دخول المهمة فعليًا إلى خيط المعالج المخصّص وحجبها عند الحاجز
    started_rx.await.unwrap();
    job_task.abort();
    let _ = job_task.await;

    let owned_pool = Arc::try_unwrap(cpu_pool)
        .ok()
        .expect("test should be sole owner of DedicatedCpuPool after aborting caller task");
    (owned_pool, release_barrier, finished)
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_dedicated_cpu_pool_on_current_thread_does_not_block_sibling_tasks() {
    let (owned_pool, release_barrier, finished) =
        spawn_gated_cpu_job(NonZeroUsize::MIN, const { NonZeroUsize::new(2).unwrap() }).await;

    let sibling = tokio::spawn(async {
        tokio::task::yield_now().await;
        42usize
    });

    // إسقاط المجمّع على وقت تشغيل current_thread لا يجب أن يحجب `Reactor` أو يجمّد المهام الشقيقة
    drop(owned_pool);
    assert!(!finished.load(Ordering::Acquire));

    let sibling_value = tokio::time::timeout(Duration::from_secs(1), sibling)
        .await
        .expect("sibling async task must not be blocked by DedicatedCpuPool::drop")
        .unwrap();
    assert_eq!(sibling_value, 42);

    // تحرير الخيط المنفصل بنظافة حتى لا يبقى معلّقًا بعد انتهاء الاختبار
    wait_barrier_blocking(release_barrier).await;
}

#[tokio::test(flavor = "current_thread")]
async fn dedicated_cpu_pool_shutdown_joins_workers_off_reactor() {
    let (owned_pool, release_barrier, finished) = spawn_gated_cpu_job(
        const { NonZeroUsize::new(2).unwrap() },
        const { NonZeroUsize::new(4).unwrap() },
    )
    .await;

    let shutdown_task = tokio::spawn(async move {
        owned_pool.shutdown().await;
    });

    // إتاحة الفرصة لمهمة shutdown لتدخل spawn_blocking ثم إثبات أن `Reactor` ما يزال مستجيبًا
    tokio::task::yield_now().await;
    let sibling_value = tokio::time::timeout(Duration::from_secs(1), tokio::spawn(async { 99 }))
        .await
        .expect("reactor must stay responsive while shutdown().await joins workers")
        .unwrap();
    assert_eq!(sibling_value, 99);
    assert!(!shutdown_task.is_finished());
    assert!(!finished.load(Ordering::Acquire));

    // تحرير الحاجز لتنتهي المهمة الجارية ويكتمل shutdown().await بعد ضم كل الخيوط
    wait_barrier_blocking(release_barrier).await;

    tokio::time::timeout(Duration::from_secs(2), shutdown_task)
        .await
        .expect("shutdown().await should complete once in-flight CPU jobs finish")
        .unwrap();
    assert!(finished.load(Ordering::Acquire));
}

#[tokio::test(flavor = "current_thread")]
async fn let_underscore_does_not_drop_permit_immediately_unlike_drop() {
    let semaphore = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
    assert_eq!(semaphore.available_permits(), 0);

    // 1) النمط `_` في `let _ = permit;` لا ينقل ملكية `permit` ولا يُسقطه فورًا؛
    // بل يظل التصريح حيًا في النطاق الحالي حتى نهايته.
    #[allow(clippy::let_underscore_untyped)]
    let _ = permit;
    assert_eq!(
        semaphore.available_permits(),
        0,
        "`let _ = permit;` must NOT release the semaphore permit immediately"
    );

    // 2) للتحرير الفوري قبل نهاية النطاق يجب استدعاء `drop(permit)` صراحةً.
    drop(permit);
    assert_eq!(
        semaphore.available_permits(),
        1,
        "`drop(permit)` must release the semaphore permit immediately"
    );

    // 3) بخلاف المتغير المحلي، فإن القيمة المؤقتة غير المسمّاة في `let _ = semaphore.acquire().await;`
    // تُسقط فورًا عند نهاية العبارة (الفاصلة المنقوطة).
    let _ = semaphore.acquire().await.unwrap();
    assert_eq!(
        semaphore.available_permits(),
        1,
        "`let _ = semaphore.acquire().await;` must drop the unnamed temporary permit at the semicolon"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_outer_future_keeps_blocking_permit_until_closure_finishes() {
    let pool = Arc::new(BoundedBlockingPool::new(NonZeroUsize::MIN));
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let release_barrier = Arc::new(Barrier::new(2));
    let finished = Arc::new(AtomicBool::new(false));

    let pool_for_task = Arc::clone(&pool);
    let release_for_worker = Arc::clone(&release_barrier);
    let finished_for_worker = Arc::clone(&finished);
    let outer_task = tokio::spawn(async move {
        pool_for_task
            .run_blocking(move || {
                let _ = started_tx.send(());
                release_for_worker.wait();
                finished_for_worker.store(true, Ordering::Release);
                42u32
            })
            .await
    });

    // انتظار دخول الإغلاق الحاجب فعليًا إلى خيط spawn_blocking
    started_rx.await.unwrap();
    assert_eq!(pool.available_permits(), 0);
    assert_eq!(pool.active_count(), 1);

    // إلغاء المستقبل الخارجي أثناء استمرار الخيط الحاجب:
    // لأن OwnedSemaphorePermit نُقل إلى داخل spawn_blocking، يجب ألا يُحرَّر التصريح مبكرًا!
    outer_task.abort();
    assert!(outer_task.await.unwrap_err().is_cancelled());
    assert!(!finished.load(Ordering::Acquire));
    assert_eq!(
        pool.available_permits(),
        0,
        "cancelling outer future must NOT release permit while blocking closure is still running"
    );
    assert_eq!(pool.active_count(), 1);
    assert_eq!(
        pool.try_run_blocking(|| 7u32).await,
        Err(BlockingError::Overloaded)
    );

    // تحرير الخيط الحاجب والتحقق من عودة التصريح بعد انتهاء الإغلاق فعليًا
    wait_barrier_blocking(release_barrier).await;

    tokio::time::timeout(Duration::from_secs(2), async {
        while pool.available_permits() == 0 || pool.active_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("permit must be released once blocking closure finishes");
    assert!(finished.load(Ordering::Acquire));
    assert_eq!(pool.available_permits(), 1);
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn slot_reservation_drop_releases_reserved_capacity() {
    let queue = CpuQueue::new(1);
    let reservation = queue.reserve_slot().expect("first slot reserved");
    assert_eq!(
        queue.reserve_slot().err(),
        Some(BlockingError::Overloaded),
        "reserved slot must count against bounded capacity"
    );
    drop(reservation);

    let guard = queue.state.lock().unwrap();
    assert_eq!(guard.reserved, 0);
    drop(guard);
    assert!(
        queue.reserve_slot().is_ok(),
        "dropping SlotReservation must restore capacity"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dedicated_cpu_pool_high_contention_respects_capacity_and_drains_cleanly() {
    let cpu_pool = Arc::new(
        DedicatedCpuPool::new(
            const { NonZeroUsize::new(2).unwrap() },
            const { NonZeroUsize::new(4).unwrap() },
        )
        .unwrap(),
    );

    let mut handles = Vec::with_capacity(64);
    for idx in 0..64u64 {
        let pool = Arc::clone(&cpu_pool);
        handles.push(tokio::spawn(async move {
            pool.try_compute(move || {
                let mut acc = idx;
                for step in 0..2_000u64 {
                    acc = acc.wrapping_mul(31).wrapping_add(step);
                }
                (idx, acc)
            })
            .await
        }));
    }

    let mut succeeded = 0usize;
    let mut overloaded = 0usize;
    for (expected_idx, handle) in handles.into_iter().enumerate() {
        match handle.await.unwrap() {
            Ok((got_idx, _)) => {
                assert_eq!(got_idx, expected_idx as u64);
                succeeded += 1;
            }
            Err(BlockingError::Overloaded) => overloaded += 1,
            Err(other) => panic!("unexpected error under contention: {other:?}"),
        }
    }
    assert!(succeeded > 0, "at least some tasks must succeed");
    assert_eq!(succeeded + overloaded, 64);

    {
        let guard = cpu_pool.queue.state.lock().unwrap();
        assert_eq!(guard.reserved, 0, "no leaked reservations after contention");
        assert!(guard.queue.is_empty(), "queue must be empty after drain");
    }
    assert_eq!(cpu_pool.try_compute(|| 99u64).await, Ok(99));

    let owned = Arc::try_unwrap(cpu_pool)
        .ok()
        .expect("sole owner before shutdown");
    owned.shutdown().await;
}

#[tokio::test]
async fn poisoned_cpu_pool_fails_closed_on_try_compute_and_shutdown() {
    let cpu_pool =
        DedicatedCpuPool::new(NonZeroUsize::new(1).unwrap(), NonZeroUsize::new(4).unwrap())
            .unwrap();
    let queue = Arc::clone(&cpu_pool.queue);
    let _ = std::thread::spawn(move || {
        let _guard = queue.state.lock().unwrap();
        panic!("inject cpu pool lock poison");
    })
    .join();

    assert_eq!(
        cpu_pool.try_compute(|| 42u32).await,
        Err(BlockingError::StatePoisoned)
    );
    cpu_pool.shutdown().await;
}
