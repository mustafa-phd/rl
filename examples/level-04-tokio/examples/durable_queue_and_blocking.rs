//! مثال قابل للتشغيل: تقييد `spawn_blocking` بـ `Semaphore` + مجمّع CPU مخصّص + طابور مهام دائم
//! (عدم التكرار، عقود الإيجار، Heartbeat، DLQ، والإيقاف الآمن).
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example durable_queue_and_blocking`

#![forbid(unsafe_code)]

use level_04_tokio::blocking_isolation::{BoundedBlockingPool, DedicatedCpuPool};
use level_04_tokio::durable_queue::{
    DurableJobStore, EnqueueOutcome, JobError, JobStatus, PoolTermination, WorkerPoolConfig,
    run_bounded_worker_pool,
};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1) تقييد spawn_blocking بـ Semaphore (سقف 2) لمنع انفجار الخيوط الحاجبة
    let blocking_pool = BoundedBlockingPool::new(const { NonZeroUsize::new(2).unwrap() });
    let sum = blocking_pool
        .run_blocking(|| (1..=10_000u64).sum::<u64>())
        .await?;
    println!(
        "Bounded spawn_blocking: sum={sum}, peak_active={}",
        blocking_pool.peak_active()
    );

    // 2) مجمّع أنوية CPU مخصّص مع الرد عبر tokio::sync::oneshot
    let cpu_pool = DedicatedCpuPool::new(
        const { NonZeroUsize::new(2).unwrap() },
        const { NonZeroUsize::new(8).unwrap() },
    )?;
    let hash_like = cpu_pool
        .try_compute(|| (0..50_000u64).fold(0u64, |acc, x| acc.wrapping_mul(31).wrapping_add(x)))
        .await?;
    println!("Dedicated CPU pool (oneshot): digest={hash_like:#x}");
    cpu_pool.shutdown().await;

    // 3) طابور مهام دائم على القرص عبر spawn_blocking (DJOB0002 + CRC32 + Persist-Before-Commit)
    let tmp_dir =
        std::env::temp_dir().join(format!("level_04_tokio_example_{}", std::process::id()));
    let snapshot_path = tmp_dir.join("jobs.snapshot");
    let store = DurableJobStore::open(&snapshot_path).await?;
    let now = Instant::now();
    let three_attempts = const { NonZeroU32::new(3).unwrap() };
    let two_attempts = const { NonZeroU32::new(2).unwrap() };
    let EnqueueOutcome::Enqueued(first_id) = store
        .enqueue("order:101:email", "send-receipt", three_attempts, now)
        .await?
    else {
        unreachable!("first enqueue must succeed");
    };
    // إدراج مكرر بنفس مفتاح عدم التكرار يُتجاهل بأمان
    let dup = store
        .enqueue("order:101:email", "send-receipt", three_attempts, now)
        .await?;
    let EnqueueOutcome::Enqueued(second_id) = store
        .enqueue("order:102:poison", "poison-payload", two_attempts, now)
        .await?
    else {
        unreachable!("second enqueue must succeed");
    };
    println!("نتيجة الإدراج المكرر: {dup:?}");

    let cancel = CancellationToken::new();
    let done_notify = Arc::new(Notify::new());
    let done_notify_h = Arc::clone(&done_notify);
    let attempts_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_seen_h = Arc::clone(&attempts_seen);

    let config = WorkerPoolConfig::try_new(
        "worker-primary",
        const { NonZeroUsize::new(2).unwrap() },
        Duration::from_secs(2),
        Duration::from_millis(50),
        Duration::from_millis(10),
        Duration::from_millis(40),
        Duration::from_secs(1),
    )?;

    let worker = tokio::spawn(run_bounded_worker_pool(
        store.clone(),
        config,
        cancel.clone(),
        move |job, _stop| {
            let done_notify = Arc::clone(&done_notify_h);
            let attempts_seen = Arc::clone(&attempts_seen_h);
            async move {
                let count = attempts_seen.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
                let res = if job.payload.as_ref() == "poison-payload" {
                    Err(JobError::Permanent("malformed payload".to_string()))
                } else {
                    Ok(())
                };
                // 1 محاولة للناجحة + 1 محاولة للمهمة السامة تُنقل مباشرةً إلى DLQ عبر JobError::Permanent
                if count >= 2 {
                    done_notify.notify_one();
                }
                res
            }
        },
    ));

    done_notify.notified().await;
    // انتظار لحظة وجيزة لتسجيل حالة المهمة الأخيرة ثم تفعيل الإيقاف الآمن
    tokio::time::sleep(Duration::from_millis(20)).await;
    cancel.cancel();

    let report = worker.await?;
    println!("تقرير مجمّع العمّال: {report:?}");
    assert_eq!(report.termination, PoolTermination::GracefulShutdown);
    assert_eq!(report.store_errors, 0);
    drop(store);

    // محاكاة إعادة التشغيل: إعادة فتح المخزن من القرص والتحقق من استرداد الحالات
    let recovered = DurableJobStore::open(&snapshot_path).await?;
    println!(
        "بعد إعادة الفتح من القرص — المهمة 1: {:?} | المهمة 2: {:?}",
        recovered.get_job(first_id)?.map(|j| j.status),
        recovered.get_job(second_id)?.map(|j| j.status)
    );
    assert_eq!(
        recovered.get_job(first_id)?.map(|j| j.status),
        Some(JobStatus::Completed)
    );
    assert!(matches!(
        recovered.get_job(second_id)?.map(|j| j.status),
        Some(JobStatus::DeadLetter { .. })
    ));
    tokio::task::spawn_blocking(move || {
        let _ = std::fs::remove_dir_all(&tmp_dir);
    })
    .await?;
    Ok(())
}
