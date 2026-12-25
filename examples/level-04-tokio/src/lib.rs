//! أمثلة واختبارات عملية للمستوى 4: داخليات `async`/`Future` ووقت تشغيل **Tokio** والإجماع الموزَّع (**Raft**/**BFT** + **DST**)
//! (المهام، القنوات `mpsc`/`oneshot`/`broadcast`/`watch`، الضغط العكسي بـ `Semaphore`، `select!`، الإيقاف الآمن).
//!
//! الوحدات المصدَّرة:
//! - [`async_internals`]: داخليات `Future`/`Pin` و`Waker` وسلامة الإلغاء (`Cancel Safety`).
//! - [`blocking_isolation`]: عزل الأعمال الحاجبة (`spawn_blocking`) وحماية خيوط المنفّذ.
//! - [`dst_primitives`]: أوليّات مشتركة للمحاكاة الحتمية (`SplitMix64` و`NodeSet`).
//! - [`durable_queue`]: طابور متين بضغط عكسي وإغلاق نظيف.
//! - [`raft_dst`]: محاكاة حتمية لبروتوكول الإجماع **Raft** (`DST`).
//! - [`bft_dst`]: محاكاة حتمية لبروتوكول الإجماع البيزنطي **BFT** (`HotStuff` و`QuorumCertificate`).

#![forbid(unsafe_code)]

pub mod async_internals;
pub mod bft_dst;
pub mod blocking_isolation;
pub mod dst_primitives;
pub mod durable_queue;
pub mod raft_dst;

pub use durable_queue::StoreError;

use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

/// أمر يُرسل إلى عامل خلفي عبر `mpsc` مع قناة `oneshot` لإرجاع الرد مباشرة.
pub struct JobRequest {
    pub payload: u32,
    pub reply: oneshot::Sender<u32>,
}

/// مثال لتحرير `std::sync::Mutex` داخل نطاق قصير قبل `.await` (تجنّب Deadlock والحفاظ على `Send`).
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// use std::sync::{Arc, Mutex};
/// let data = Arc::new(Mutex::new(vec![1, 2]));
/// let len = level_04_tokio::append_without_holding_lock_across_await(data, 99).await;
/// assert_eq!(len, 3);
/// # }
/// ```
pub async fn append_without_holding_lock_across_await(
    data: Arc<Mutex<Vec<u32>>>,
    value: u32,
) -> usize {
    let len = {
        let mut guard = data.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(value);
        guard.len()
    }; // سقوط MutexGuard هنا قبل أي نقطة .await
    tokio::task::yield_now().await;
    len
}

/// نقل عمل حسابي كثيف إلى `spawn_blocking` حتى لا يحجب خيوط منفّذ Tokio.
pub async fn compute_sum_blocking(n: u64) -> Result<u64, JoinError> {
    tokio::task::spawn_blocking(move || (1..=n).sum()).await
}

/// تشغيل عامل طلب/رد عبر قناة `mpsc` محدودة السعة (Backpressure) + `oneshot` لكل رد.
pub fn spawn_request_worker(capacity: usize) -> (mpsc::Sender<JobRequest>, JoinHandle<usize>) {
    let (tx, mut rx) = mpsc::channel::<JobRequest>(capacity);
    let handle = tokio::spawn(async move {
        let mut processed = 0usize;
        while let Some(job) = rx.recv().await {
            // معالجة بسيطة وإرجاع النتيجة عبر قناة oneshot
            let _ = job.reply.send(job.payload.saturating_mul(2));
            processed += 1;
        }
        processed
    });
    (tx, handle)
}

/// عامل إنتاجي يجمع بين `tokio::select!` و `CancellationToken` مع إغلاق الاستقبال
/// وتفريغ 100% من الرسائل المقبولة (المخزَّنة والمحجوزة بالتصاريح) بنظافة قبل الخروج.
pub fn spawn_cancellable_worker(
    mut rx: mpsc::Receiver<String>,
    cancel: CancellationToken,
) -> JoinHandle<Vec<String>> {
    tokio::spawn(async move {
        let mut processed = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    // إغلاق القناة يمنع قبول أي طلبات جديدة، بينما `recv().await` يفرّغ 100%
                    // من الرسائل المقبولة والمحجوزة مسبقًا حتى إغلاق القناة بالكامل.
                    rx.close();
                    while let Some(msg) = rx.recv().await {
                        processed.push(msg);
                    }
                    break;
                }
                maybe_msg = rx.recv() => {
                    match maybe_msg {
                        Some(msg) => processed.push(msg),
                        None => break, // إغلاق كل المرسلين ينهي العامل بنظافة
                    }
                }
            }
        }
        processed
    })
}

/// عامل بديل يستخدم قناة `watch` لبث إشارة الإيقاف الآمن (`Graceful Shutdown`)
/// مع إغلاق الاستقبال وتفريغ 100% من القيم المقبولة قبل الخروج.
pub fn spawn_watch_shutdown_worker(
    mut rx: mpsc::Receiver<u32>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<u32> {
    tokio::spawn(async move {
        let mut sum = 0u32;
        // فحص القيمة الحالية أولًا: لو كانت إشارة الإيقاف `true` مسبقًا نغلق الاستقبال ونفرّغ كل المقبول ونخرج
        if *shutdown.borrow_and_update() {
            rx.close();
            while let Some(v) = rx.recv().await {
                sum = sum.saturating_add(v);
            }
            return sum;
        }
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow_and_update() {
                        rx.close();
                        while let Some(v) = rx.recv().await {
                            sum = sum.saturating_add(v);
                        }
                        break;
                    }
                }
                maybe_v = rx.recv() => {
                    match maybe_v {
                        Some(v) => sum = sum.saturating_add(v),
                        None => break,
                    }
                }
            }
        }
        sum
    })
}

/// سباق بين استقبال رسالة من قناة `oneshot` ومهلة زمنية باستخدام `tokio::select!`.
pub async fn recv_with_timeout<T>(rx: oneshot::Receiver<T>, timeout: Duration) -> Option<T> {
    tokio::select! {
        res = rx => res.ok(),
        _ = tokio::time::sleep(timeout) => None,
    }
}

/// نتيجة قراءة مشترك من قناة `broadcast`: الرسائل المستلمة وعدد الرسائل الفائتة (`Lagged`).
#[derive(Debug, PartialEq, Eq)]
pub struct BroadcastReport<T> {
    pub received: Vec<T>,
    pub lagged: u64,
}

/// قراءة جميع رسائل قناة `broadcast` مع التعافي من `RecvError::Lagged`
/// بدل إنهاء الحلقة عند امتلاء المخزن الحلقي وتأخّر المستقبِل.
pub async fn collect_broadcast_with_lag_recovery<T: Clone>(
    mut rx: broadcast::Receiver<T>,
) -> BroadcastReport<T> {
    let mut received = Vec::new();
    let mut lagged = 0u64;

    loop {
        match rx.recv().await {
            Ok(msg) => received.push(msg),
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                // عند تجاوز سعة القناة تُسقط أقدم الرسائل؛ نسجّل الفائت ونواصل من أحدث رسالة متاحة
                lagged = lagged.saturating_add(skipped);
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }

    BroadcastReport { received, lagged }
}

/// إحصاءات تنفيذ مهام متزامنة محكومة بسقف تصاريح `tokio::sync::Semaphore`.
#[derive(Debug, PartialEq, Eq)]
pub struct BoundedRunStats<T> {
    pub results: Vec<T>,
    pub max_observed_concurrency: usize,
}

/// حارس RAII يضمن إنقاص عدّاد المهام النشطة `active` حتى عند الذعر (panic) أو إلغاء المستقبل.
pub(crate) struct ActiveCountGuard {
    active: Arc<AtomicUsize>,
}

impl ActiveCountGuard {
    pub(crate) fn enter(active: Arc<AtomicUsize>, peak: &AtomicUsize) -> Self {
        let current = active.fetch_add(1, Ordering::AcqRel) + 1;
        peak.fetch_max(current, Ordering::AcqRel);
        Self { active }
    }
}

impl Drop for ActiveCountGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// أخطاء تنفيذ المهام المتزامنة المقيّدة عبر [`run_with_semaphore_limit`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BoundedRunError {
    /// أُغلق الـ `Semaphore` قبل الحصول على تصريح تنفيذ جديد.
    #[error("semaphore closed while acquiring permit")]
    SemaphoreClosed,
    /// أطلقت إحدى المهام المتزامنة ذعرًا (`panic`)، فأُلغيت المهام الشقيقة تلقائيًا عبر `JoinSet`.
    #[error("bounded task panicked: {message}")]
    TaskPanicked { message: String },
    /// أُلغيت إحدى المهام المتزامنة قبل اكتمالها.
    #[error("bounded task was cancelled")]
    TaskCancelled,
}

fn map_bounded_join<T>(
    joined: Result<(usize, T), JoinError>,
) -> Result<(usize, T), BoundedRunError> {
    match joined {
        Ok(item) => Ok(item),
        Err(err) if err.is_panic() => {
            let message = match err.into_panic().downcast::<String>() {
                Ok(s) => *s,
                Err(payload) => payload.downcast_ref::<&str>().map_or_else(
                    || "non-string panic payload".to_string(),
                    |s| (*s).to_string(),
                ),
            };
            Err(BoundedRunError::TaskPanicked { message })
        }
        Err(_) => Err(BoundedRunError::TaskCancelled),
    }
}

/// تشغيل مهام Tokio متزامنة بسقف صارم عبر `Semaphore::acquire_owned` وتزامن مهيكل عبر `JoinSet`.
///
/// يُحرَّر التصريح (`OwnedSemaphorePermit`) ويُنقص عدّاد النشاط تلقائيًا عبر RAII عند انتهاء المهمة
/// أو إلغائها أو حدوث `panic` داخل `work(item).await`. وعند فشل أي مهمة أو إسقاط المستقبل من المستدعي،
/// يُلغي `JoinSet` جميع المهام الشقيقة تلقائيًا دون ترك مهام زومبي منفصلة.
pub async fn run_with_semaphore_limit<I, F, Fut, T>(
    items: I,
    max_concurrent: NonZeroUsize,
    work: F,
) -> Result<BoundedRunStats<T>, BoundedRunError>
where
    I: IntoIterator,
    I::Item: Send + 'static,
    F: Fn(I::Item) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(max_concurrent.get()));
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let work = Arc::new(work);

    let mut join_set = JoinSet::new();
    let mut indexed_results = Vec::new();

    for (idx, item) in items.into_iter().enumerate() {
        let permit = loop {
            tokio::select! {
                biased;
                Some(joined) = join_set.join_next(), if !join_set.is_empty() => {
                    match map_bounded_join(joined) {
                        Ok(res) => indexed_results.push(res),
                        Err(err) => {
                            join_set.shutdown().await;
                            return Err(err);
                        }
                    }
                }
                acquired = Arc::clone(&semaphore).acquire_owned() => {
                    match acquired {
                        Ok(permit) => break permit,
                        Err(_) => {
                            join_set.shutdown().await;
                            return Err(BoundedRunError::SemaphoreClosed);
                        }
                    }
                }
            }
        };

        let active = Arc::clone(&active);
        let peak = Arc::clone(&peak);
        let work = Arc::clone(&work);

        join_set.spawn(async move {
            let _permit = permit; // يُحرَّر تلقائيًا عند خروج النطاق بعد حارس العدّاد
            let _active_guard = ActiveCountGuard::enter(active, &peak);

            (idx, work(item).await)
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match map_bounded_join(joined) {
            Ok(res) => indexed_results.push(res),
            Err(err) => {
                join_set.shutdown().await;
                return Err(err);
            }
        }
    }

    indexed_results.sort_unstable_by_key(|(idx, _)| *idx);
    let results = indexed_results.into_iter().map(|(_, val)| val).collect();

    Ok(BoundedRunStats {
        results,
        max_observed_concurrency: peak.load(Ordering::Acquire),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::error::TrySendError;

    #[tokio::test]
    async fn spawn_and_spawn_blocking_work_concurrently() {
        // إطلاق مهمتين متزامنتين والتحقق من تحقّق Send + 'static
        let t1 = tokio::spawn(async { 20 + 22 });
        let t2 = tokio::spawn(compute_sum_blocking(100));

        let (a, b) = tokio::join!(t1, t2);
        assert_eq!(a.unwrap(), 42);
        assert_eq!(b.unwrap().unwrap(), 5_050);
    }

    #[tokio::test]
    async fn mutex_dropped_before_await_is_send() {
        fn assert_send<F: std::future::Future + Send>(f: F) -> F {
            f
        }

        let shared = Arc::new(Mutex::new(vec![10]));
        let fut = assert_send(append_without_holding_lock_across_await(
            Arc::clone(&shared),
            20,
        ));
        assert_eq!(fut.await, 2);
        assert_eq!(*shared.lock().unwrap(), vec![10, 20]);
    }

    #[tokio::test]
    async fn bounded_mpsc_enforces_backpressure() {
        // قناة بسعة 2 تمنع التخصيص غير المحدود وتفرض الضغط العكسي فور امتلائها
        let (tx, mut rx) = mpsc::channel::<&str>(2);
        tx.try_send("req-1").unwrap();
        tx.try_send("req-2").unwrap();
        assert!(matches!(
            tx.try_send("req-3"),
            Err(TrySendError::Full("req-3"))
        ));

        // بمجرد استهلاك عنصر واحد تُتاح خانة جديدة فورًا
        assert_eq!(rx.recv().await, Some("req-1"));
        tx.send("req-3").await.unwrap();
        drop(tx);

        let mut remaining = Vec::new();
        while let Some(msg) = rx.recv().await {
            remaining.push(msg);
        }
        assert_eq!(remaining, vec!["req-2", "req-3"]);
    }

    #[tokio::test]
    async fn mpsc_with_oneshot_request_response() {
        let (tx, handle) = spawn_request_worker(4);

        let mut answers = Vec::new();
        for payload in [3, 7, 21] {
            let (reply_tx, reply_rx) = oneshot::channel();
            tx.send(JobRequest {
                payload,
                reply: reply_tx,
            })
            .await
            .unwrap();
            answers.push(reply_rx.await.unwrap());
        }

        drop(tx); // إغلاق المرسل يُنهي العامل بنظافة
        assert_eq!(answers, vec![6, 14, 42]);
        assert_eq!(handle.await.unwrap(), 3);
    }

    #[tokio::test]
    async fn select_with_cancellation_token_drains_cleanly() {
        let (tx, rx) = mpsc::channel::<String>(8);
        let cancel = CancellationToken::new();
        let worker = spawn_cancellable_worker(rx, cancel.child_token());

        tx.send("job-1".into()).await.unwrap();
        tx.send("job-2".into()).await.unwrap();

        cancel.cancel(); // إشارة الإيقاف الآمن
        let processed = worker.await.unwrap();
        assert_eq!(processed, vec!["job-1".to_string(), "job-2".to_string()]);
    }

    #[tokio::test]
    async fn select_with_cancellation_token_exits_when_channel_closes() {
        let (tx, rx) = mpsc::channel::<String>(8);
        let cancel = CancellationToken::new();
        let worker = spawn_cancellable_worker(rx, cancel.child_token());

        tx.send("job-1".into()).await.unwrap();
        tx.send("job-2".into()).await.unwrap();
        drop(tx); // إغلاق المرسل دون استدعاء cancel.cancel() يجب أن يُفرّغ الرسائل ويُنهي العامل بنظافة

        let processed = tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("worker must exit cleanly when channel closes without cancellation")
            .unwrap();
        assert_eq!(processed, vec!["job-1".to_string(), "job-2".to_string()]);
        assert!(!cancel.is_cancelled());
    }

    #[tokio::test]
    async fn select_with_watch_channel_graceful_shutdown() {
        let (tx, rx) = mpsc::channel::<u32>(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker = spawn_watch_shutdown_worker(rx, shutdown_rx);

        tx.send(10).await.unwrap();
        tx.send(15).await.unwrap();
        shutdown_tx.send(true).unwrap();

        assert_eq!(worker.await.unwrap(), 25);
    }

    #[tokio::test]
    async fn select_with_watch_channel_pre_signaled_drains_and_exits() {
        let (tx, rx) = mpsc::channel::<u32>(8);
        // القناة مُشعَرة مسبقًا بـ `true` مع بقاء المرسل حيًا (لا يُسقَط)
        let (_shutdown_tx, shutdown_rx) = watch::channel(true);

        tx.send(7).await.unwrap();
        tx.send(13).await.unwrap();

        let worker = spawn_watch_shutdown_worker(rx, shutdown_rx);
        let sum = tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("worker must not hang when shutdown is pre-signaled")
            .unwrap();
        assert_eq!(sum, 20);
        drop(_shutdown_tx);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn graceful_shutdown_drains_all_5000_accepted_requests_and_rejects_new_ones() {
        const TOTAL_ACCEPTED: usize = 5_000;
        const RESERVED_IN_FLIGHT: usize = 32;

        let (tx, rx) = mpsc::channel::<String>(TOTAL_ACCEPTED);
        let cancel = CancellationToken::new();
        let worker = spawn_cancellable_worker(rx, cancel.clone());

        // 1) قبول (5,000 - 32) طلبًا مباشرةً في القناة
        for i in 0..(TOTAL_ACCEPTED - RESERVED_IN_FLIGHT) {
            tx.try_send(format!("req-{i}"))
                .expect("pre-shutdown request must be accepted");
        }

        // 2) حجز 32 تصريح إرسال قبل إشارة الإيقاف (طلبات مقبولة قيد الكتابة)
        let mut in_flight_permits = Vec::with_capacity(RESERVED_IN_FLIGHT);
        for _ in 0..RESERVED_IN_FLIGHT {
            in_flight_permits.push(
                tx.clone()
                    .reserve_owned()
                    .await
                    .expect("permit before shutdown must be granted"),
            );
        }

        // 3) تفعيل إشارة الإيقاف الآمن وإتاحة الفرصة للعامل لإغلاق الاستقبال
        cancel.cancel();
        tokio::task::yield_now().await;

        // أي طلب جديد بعد إغلاق الاستقبال يجب أن يُرفَض فورًا
        assert!(
            tx.try_send("post-shutdown-rejected".into()).is_err(),
            "new requests must be rejected once graceful shutdown closes the receiver"
        );

        // 4) إتمام إرسال التصاريح المحجوزة قبل الإيقاف: مع `rx.close()` + `recv().await`
        // لا يجوز إسقاط أي طلب مقبول (خلافًا لـ `try_recv()` التي كانت تخرج مبكرًا)
        for (offset, permit) in in_flight_permits.into_iter().enumerate() {
            let idx = (TOTAL_ACCEPTED - RESERVED_IN_FLIGHT) + offset;
            permit.send(format!("req-{idx}"));
        }

        let processed = tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("worker must finish draining cleanly")
            .unwrap();
        assert_eq!(
            processed.len(),
            TOTAL_ACCEPTED,
            "100% of accepted requests ({TOTAL_ACCEPTED}) must complete before shutdown returns"
        );
        assert_eq!(processed.first().map(String::as_str), Some("req-0"));
        assert_eq!(processed.last().map(String::as_str), Some("req-4999"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn watch_shutdown_drains_all_5000_accepted_requests_and_rejects_new_ones() {
        const TOTAL_ACCEPTED: u32 = 5_000;
        const RESERVED_IN_FLIGHT: u32 = 16;

        let (tx, rx) = mpsc::channel::<u32>(TOTAL_ACCEPTED as usize);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker = spawn_watch_shutdown_worker(rx, shutdown_rx);

        for _ in 0..(TOTAL_ACCEPTED - RESERVED_IN_FLIGHT) {
            tx.try_send(1).expect("pre-shutdown item must be accepted");
        }
        let mut in_flight_permits = Vec::with_capacity(RESERVED_IN_FLIGHT as usize);
        for _ in 0..RESERVED_IN_FLIGHT {
            in_flight_permits.push(
                tx.clone()
                    .reserve_owned()
                    .await
                    .expect("permit before watch shutdown must be granted"),
            );
        }

        shutdown_tx.send(true).unwrap();
        tokio::task::yield_now().await;

        assert!(
            tx.try_send(999).is_err(),
            "watch shutdown must close receiver and reject new requests"
        );

        for permit in in_flight_permits {
            permit.send(1);
        }

        let total = tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("watch worker must finish draining cleanly")
            .unwrap();
        assert_eq!(
            total, TOTAL_ACCEPTED,
            "100% of accepted items ({TOTAL_ACCEPTED}) must be summed before watch shutdown exits"
        );
    }

    #[tokio::test]
    async fn select_timeout_races_oneshot_cleanly() {
        let (_tx, rx) = oneshot::channel::<u32>();
        let timed_out = recv_with_timeout(rx, Duration::from_millis(15)).await;
        assert_eq!(timed_out, None);

        let (tx, rx) = oneshot::channel::<u32>();
        tx.send(99).unwrap();
        let received = recv_with_timeout(rx, Duration::from_secs(1)).await;
        assert_eq!(received, Some(99));
    }

    #[tokio::test]
    async fn broadcast_fanout_and_lagged_recovery() {
        // قناة بث بسعة 2: مستقبِلان سريعان يتسلّمان كل الرسائل ومستقبِل بطيء يتعافى من Lagged
        let (tx, mut fast_rx_a) = broadcast::channel::<u32>(2);
        let mut fast_rx_b = tx.subscribe();
        let slow_rx = tx.subscribe();

        let mut fast_a = Vec::new();
        let mut fast_b = Vec::new();
        for event in 1..=4 {
            tx.send(event).unwrap();
            fast_a.push(fast_rx_a.recv().await.unwrap());
            fast_b.push(fast_rx_b.recv().await.unwrap());
        }
        drop(tx); // إغلاق المرسل لإنهاء حلقة المستقبِل البطيء بنظافة

        assert_eq!(fast_a, vec![1, 2, 3, 4]);
        assert_eq!(fast_b, vec![1, 2, 3, 4]);
        assert!(matches!(
            fast_rx_a.recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));

        let slow_report = collect_broadcast_with_lag_recovery(slow_rx).await;
        assert_eq!(
            slow_report,
            BroadcastReport {
                received: vec![3, 4],
                lagged: 2,
            }
        );
    }

    #[tokio::test]
    async fn semaphore_acquire_owned_caps_active_concurrency() {
        // حاجز ثنائي حتمي (بلا sleep): يثبت تزامن مهمتين فعليًا دون تجاوز السقف (2) عبر 6 مهام
        let limit = const { NonZeroUsize::new(2).unwrap() };
        let barrier = Arc::new(tokio::sync::Barrier::new(limit.get()));

        let stats = run_with_semaphore_limit(0..6u32, limit, move |n| {
            let barrier = Arc::clone(&barrier);
            async move {
                barrier.wait().await;
                n * 2
            }
        })
        .await
        .expect("bounded run must succeed");

        assert_eq!(stats.results, vec![0, 2, 4, 6, 8, 10]);
        assert_eq!(stats.max_observed_concurrency, limit.get());
    }

    #[tokio::test]
    async fn run_with_semaphore_limit_aborts_siblings_on_task_panic() {
        struct DropTracker(Arc<AtomicUsize>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        let limit = const { NonZeroUsize::new(2).unwrap() };
        let sibling_entered = Arc::new(tokio::sync::Notify::new());
        let sibling_dropped = Arc::new(AtomicUsize::new(0));

        let err = run_with_semaphore_limit([0u32, 1u32], limit, {
            let sibling_entered = Arc::clone(&sibling_entered);
            let sibling_dropped = Arc::clone(&sibling_dropped);
            move |id| {
                let sibling_entered = Arc::clone(&sibling_entered);
                let sibling_dropped = Arc::clone(&sibling_dropped);
                async move {
                    if id == 0 {
                        let _tracker = DropTracker(sibling_dropped);
                        sibling_entered.notify_one();
                        std::future::pending::<u32>().await
                    } else {
                        sibling_entered.notified().await;
                        panic!("boom in sibling");
                    }
                }
            }
        })
        .await
        .unwrap_err();

        assert_eq!(
            err,
            BoundedRunError::TaskPanicked {
                message: "boom in sibling".to_string(),
            }
        );
        assert_eq!(sibling_dropped.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn run_with_semaphore_limit_aborts_siblings_on_early_drop() {
        let limit = const { NonZeroUsize::new(2).unwrap() };
        let (started_tx, mut started_rx) = mpsc::channel::<()>(2);
        let (drop_tx, mut drop_rx) = mpsc::channel::<()>(2);
        let started_tx = Arc::new(started_tx);
        let drop_tx = Arc::new(drop_tx);

        struct DropSignal(Option<Arc<mpsc::Sender<()>>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.try_send(());
                }
            }
        }

        {
            let fut = run_with_semaphore_limit([0u32, 1u32], limit, move |_| {
                let started_tx = Arc::clone(&started_tx);
                let drop_tx = Arc::clone(&drop_tx);
                async move {
                    let _signal = DropSignal(Some(drop_tx));
                    let _ = started_tx.send(()).await;
                    std::future::pending::<()>().await;
                }
            });
            tokio::pin!(fut);

            // استطلاع المستقبل حتى تبدأ المهمتان فعليًا، ثم إسقاطه مبكرًا
            tokio::select! {
                _ = &mut fut => panic!("pending tasks must not complete"),
                _ = async {
                    started_rx.recv().await.unwrap();
                    started_rx.recv().await.unwrap();
                } => {}
            }
        } // إسقاط fut هنا يُسقط JoinSet ويلغي المهمتين الشقيقتين تلقائيًا

        tokio::time::timeout(Duration::from_secs(1), async {
            drop_rx.recv().await.unwrap();
            drop_rx.recv().await.unwrap();
        })
        .await
        .expect("all sibling tasks must be aborted on early drop");
    }

    #[tokio::test]
    async fn active_count_guard_decrements_on_panic_and_cancellation() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        // 1) حالة الذعر (panic): يجب أن يعيد الحارس العدّاد إلى 0 عند التفاف المكدس
        let active_panic = Arc::clone(&active);
        let peak_panic = Arc::clone(&peak);
        let panic_handle = tokio::spawn(async move {
            let _guard = ActiveCountGuard::enter(active_panic, &peak_panic);
            panic!("simulated task panic");
        });
        assert!(panic_handle.await.unwrap_err().is_panic());
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert_eq!(peak.load(Ordering::Acquire), 1);

        // 2) حالة الإلغاء/الإسقاط (cancellation): إسقاط المستقبل قبل الاكتمال يجب أن ينقص العدّاد
        let active_cancel = Arc::clone(&active);
        let peak_cancel = Arc::clone(&peak);
        let (entered_tx, entered_rx) = oneshot::channel();
        let cancel_handle = tokio::spawn(async move {
            let _guard = ActiveCountGuard::enter(active_cancel, &peak_cancel);
            let _ = entered_tx.send(());
            std::future::pending::<()>().await;
        });
        entered_rx.await.unwrap();
        assert_eq!(active.load(Ordering::Acquire), 1);
        cancel_handle.abort();
        assert!(cancel_handle.await.unwrap_err().is_cancelled());
        assert_eq!(active.load(Ordering::Acquire), 0);
    }
}
