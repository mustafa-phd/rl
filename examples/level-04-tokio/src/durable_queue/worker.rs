//! مجمّع العمّال المحدود (`Semaphore` + `JoinSet` + `CancellationToken`) وحساب التراجع الأُسّي مع التشتيت الكامل.

use super::store::DurableJobStore;
use super::types::{
    DeadLetterOutcome, FailOutcome, JobError, JobId, LeaseToken, LeasedJob, PoolTermination,
    StoreError, WorkerPoolConfig, WorkerRunReport,
};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

/// حساب التراجع الأُسّي مع التشتيت الكامل (`Exponential Backoff + Full Jitter`):
/// `delay = jitter_fraction * min(cap, base * 2^(attempt - 1))`.
pub fn full_jitter_backoff(
    base: Duration,
    cap: Duration,
    attempt: u32,
    jitter_seed: u64,
) -> Duration {
    let shift = attempt.saturating_sub(1).min(20);
    let factor = 1u32 << shift;
    let max_delay = base.saturating_mul(factor).min(cap);
    let max_millis = u64::try_from(max_delay.as_millis()).unwrap_or(u64::MAX);
    if max_millis == 0 {
        return Duration::ZERO;
    }
    // خلط حتمي عبر SplitMix64 المشترك لتوزيع التشتيت في النطاق [0, max_millis]
    let mixed = crate::dst_primitives::SplitMix64::new(jitter_seed).next_u64();
    let jitter_ms =
        u64::try_from(u128::from(mixed) % (u128::from(max_millis) + 1)).unwrap_or(max_millis);
    Duration::from_millis(jitter_ms)
}

#[derive(Debug, Clone)]
enum TaskOutcome {
    Completed,
    Retried,
    DeadLettered,
    ReleasedOnShutdown,
    FencedStaleLease,
    StoreError(StoreError),
}

struct PoolContext<H> {
    store: DurableJobStore,
    handler: H,
    cancel: CancellationToken,
    config: WorkerPoolConfig,
}

enum NextJob {
    Leased {
        permit: tokio::sync::OwnedSemaphorePermit,
        job: LeasedJob,
    },
    Stop,
    StoreFailed(StoreError),
}

/// تشغيل مجمّع عمّال محدود (`Arc<Semaphore>` + `JoinSet` + `CancellationToken`) فوق `DurableJobStore`.
///
/// يضمن:
/// 1. عدم سحب أي عقد إيجار قبل حيازة تصريح `OwnedSemaphorePermit` (لا تراكم عقود بلا عمّال).
/// 2. تمديد إيجار المهمة دوريًا (`heartbeat_interval`) داخل نفس مهمة `JoinSet` عبر `tokio::select!`
///    المهيكل دون مهام خلفية منفصلة، فيتوقف تلقائيًا عند الاكتمال أو الإلغاء أو `panic`.
/// 3. فصلًا صارمًا بين أخطاء المعالج ([`JobError`]) وأخطاء المخزن ([`StoreError`]): تُسجَّل أخطاء
///    المخزن وسبب إنهاء المجمّع صراحةً في [`WorkerRunReport`] بدل إسقاطها أو نقل المهام السليمة إلى `DLQ`.
pub async fn run_bounded_worker_pool<H, Fut>(
    store: DurableJobStore,
    config: WorkerPoolConfig,
    cancel: CancellationToken,
    handler: H,
) -> WorkerRunReport
where
    H: Fn(LeasedJob, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(config.max_concurrency().get()));
    let ctx = Arc::new(PoolContext {
        store,
        handler,
        cancel,
        config,
    });
    let mut join_set: JoinSet<TaskOutcome> = JoinSet::new();
    let mut report = WorkerRunReport::default();

    // المرحلة 1: حلقة السحب المقيّدة بتصاريح Semaphore وإشارة الإيقاف
    loop {
        while let Some(joined) = join_set.try_join_next() {
            record_join_result(&mut report, joined);
        }

        match acquire_next_job_or_stop(&ctx, &semaphore).await {
            NextJob::Leased { permit, job } => {
                let task_ctx = Arc::clone(&ctx);
                join_set.spawn(async move {
                    let _permit = permit; // يتحرر تلقائيًا عند اكتمال المهمة أو إلغائها
                    run_job_with_heartbeat(task_ctx, job).await
                });
            }
            NextJob::Stop => break,
            NextJob::StoreFailed(err) => {
                report.store_errors += 1;
                report.last_task_store_error = None;
                report.termination = PoolTermination::StoreError(err);
                break;
            }
        }
    }

    // المرحلة 2: تصريف المهام الجارية ضمن مهلة الإيقاف الآمن (Shutdown Grace Window)
    drain_inflight_jobs(&mut join_set, ctx.config.shutdown_grace(), &mut report).await;
    report
}

async fn acquire_next_job_or_stop<H>(ctx: &PoolContext<H>, semaphore: &Arc<Semaphore>) -> NextJob {
    loop {
        let permit = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return NextJob::Stop,
            acquired = Arc::clone(semaphore).acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => return NextJob::Stop,
            },
        };

        // تسجيل الاهتمام بالإشعار قبل فحص المخزن لمنع أي فقدان للإيقاظ (Lost Wakeup)
        let notified = ctx.store.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        match ctx
            .store
            .claim_next(
                Arc::clone(ctx.config.worker_id()),
                ctx.config.lease_duration().get(),
                Instant::now(),
            )
            .await
        {
            Ok(Some(job)) => return NextJob::Leased { permit, job },
            Ok(None) => {
                // لا توجد مهام جاهزة الآن: نحرّر التصريح فورًا وننتظر Notify أو أقرب موعد استحقاق
                drop(permit);
                if wait_for_wakeup_or_cancel(ctx, notified).await {
                    return NextJob::Stop;
                }
            }
            Err(err) => {
                drop(permit);
                return NextJob::StoreFailed(err);
            }
        }
    }
}

async fn wait_for_wakeup_or_cancel<H>(
    ctx: &PoolContext<H>,
    mut notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> bool {
    match ctx.store.next_wake_deadline() {
        Some(deadline) => {
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => true,
                _ = &mut notified => false,
                _ = tokio::time::sleep_until(deadline) => false,
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => true,
                _ = &mut notified => false,
            }
        }
    }
}

async fn run_job_with_heartbeat<H, Fut>(ctx: Arc<PoolContext<H>>, job: LeasedJob) -> TaskOutcome
where
    H: Fn(LeasedJob, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    let job_id = job.id;
    let lease_token = job.lease_token;
    let attempt = job.attempt;
    let job_cancel = ctx.cancel.child_token();

    // تمديد الإيجار المضمّن (Structured Inline Heartbeat) داخل نفس مهمة JoinSet دون مهام منفصلة
    let handler_fut = (ctx.handler)(job, job_cancel.child_token());
    tokio::pin!(handler_fut);

    let hb_interval = ctx.config.heartbeat_interval().get();
    let mut heartbeat = tokio::time::interval_at(Instant::now() + hb_interval, hb_interval);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut lease_lost = false;
    let mut heartbeat_store_error: Option<StoreError> = None;
    let result = loop {
        tokio::select! {
            biased;
            res = &mut handler_fut => break res,
            _ = heartbeat.tick(), if !lease_lost && heartbeat_store_error.is_none() => {
                match ctx
                    .store
                    .renew_lease(
                        job_id,
                        lease_token,
                        ctx.config.lease_duration().get(),
                        Instant::now(),
                    )
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        // فقدان الإيجار يُلغي الرمز الفرعي لهذه المهمة فقط دون التأثير في المهام الشقيقة
                        lease_lost = true;
                        job_cancel.cancel();
                    }
                    Err(err) => {
                        heartbeat_store_error = Some(err);
                        job_cancel.cancel();
                    }
                }
            }
        }
    };

    finalize_job_outcome(
        &ctx,
        job_id,
        lease_token,
        attempt,
        result,
        lease_lost,
        heartbeat_store_error,
    )
    .await
}

async fn finalize_job_outcome<H>(
    ctx: &PoolContext<H>,
    job_id: JobId,
    lease_token: LeaseToken,
    attempt: u32,
    result: Result<(), JobError>,
    lease_lost: bool,
    heartbeat_store_error: Option<StoreError>,
) -> TaskOutcome {
    match result {
        Ok(()) => match ctx.store.ack_completed(job_id, lease_token).await {
            Ok(true) => TaskOutcome::Completed,
            Ok(false) => TaskOutcome::FencedStaleLease,
            Err(err) => TaskOutcome::StoreError(err),
        },
        Err(job_err) => {
            if let Some(store_err) = heartbeat_store_error {
                return TaskOutcome::StoreError(store_err);
            }
            if lease_lost {
                return TaskOutcome::FencedStaleLease;
            }
            match job_err {
                JobError::CancelledForShutdown if ctx.cancel.is_cancelled() => {
                    match ctx
                        .store
                        .release_lease(job_id, lease_token, Instant::now())
                        .await
                    {
                        Ok(true) => TaskOutcome::ReleasedOnShutdown,
                        Ok(false) => TaskOutcome::FencedStaleLease,
                        Err(err) => TaskOutcome::StoreError(err),
                    }
                }
                JobError::CancelledForShutdown => {
                    handle_transient_failure(
                        &ctx.store,
                        &ctx.config,
                        job_id,
                        lease_token,
                        attempt,
                        JobError::CancelledForShutdown.to_string(),
                    )
                    .await
                }
                JobError::Permanent(err) => {
                    match ctx.store.dead_letter(job_id, lease_token, err).await {
                        Ok(DeadLetterOutcome::MovedToDlq) => TaskOutcome::DeadLettered,
                        Ok(DeadLetterOutcome::StaleLeaseIgnored) => TaskOutcome::FencedStaleLease,
                        Err(store_err) => TaskOutcome::StoreError(store_err),
                    }
                }
                JobError::Transient(err) => {
                    handle_transient_failure(
                        &ctx.store,
                        &ctx.config,
                        job_id,
                        lease_token,
                        attempt,
                        err,
                    )
                    .await
                }
            }
        }
    }
}

async fn drain_inflight_jobs(
    join_set: &mut JoinSet<TaskOutcome>,
    shutdown_grace: Duration,
    report: &mut WorkerRunReport,
) {
    let _ = tokio::time::timeout(shutdown_grace, async {
        while let Some(joined) = join_set.join_next().await {
            record_join_result(report, joined);
        }
    })
    .await;

    // إذا تجاوزت مهمة مهلة الإيقاف نوقفها ونحصي كل النتائج (وعقد إيجارها سينتهي تلقائيًا بعد locked_until)
    join_set.abort_all();
    while let Some(joined) = join_set.join_next().await {
        record_join_result(report, joined);
    }
}

async fn handle_transient_failure(
    store: &DurableJobStore,
    config: &WorkerPoolConfig,
    job_id: JobId,
    lease_token: LeaseToken,
    attempt: u32,
    err: String,
) -> TaskOutcome {
    let delay = full_jitter_backoff(
        config.base_backoff(),
        config.max_backoff(),
        attempt,
        job_id.get().wrapping_mul(31) ^ u64::from(attempt),
    );
    match store
        .fail_or_dlq(job_id, lease_token, err, delay, Instant::now())
        .await
    {
        Ok(FailOutcome::MovedToDlq) => TaskOutcome::DeadLettered,
        Ok(FailOutcome::Rescheduled) => TaskOutcome::Retried,
        Ok(FailOutcome::StaleLeaseIgnored) => TaskOutcome::FencedStaleLease,
        Err(store_err) => TaskOutcome::StoreError(store_err),
    }
}

fn record_join_result(report: &mut WorkerRunReport, joined: Result<TaskOutcome, JoinError>) {
    match joined {
        Ok(TaskOutcome::Completed) => report.completed += 1,
        Ok(TaskOutcome::Retried) => report.retried += 1,
        Ok(TaskOutcome::DeadLettered) => report.dead_lettered += 1,
        Ok(TaskOutcome::ReleasedOnShutdown) => report.released_on_shutdown += 1,
        Ok(TaskOutcome::FencedStaleLease) => report.fenced_stale_lease += 1,
        Ok(TaskOutcome::StoreError(err)) => {
            report.store_errors += 1;
            report.last_task_store_error = Some(err);
        }
        Err(err) if err.is_panic() => report.panicked += 1,
        Err(err) if err.is_cancelled() => report.aborted += 1,
        Err(_) => report.aborted += 1,
    }
}
