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
use std::sync::{Arc, Mutex};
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
/// let len = level_04_tokio::append_without_holding_lock_across_await(data, 99)
///     .await
///     .unwrap();
/// assert_eq!(len, 3);
/// # }
/// ```
pub async fn append_without_holding_lock_across_await(
    data: Arc<Mutex<Vec<u32>>>,
    value: u32,
) -> Result<usize, StoreError> {
    let len = {
        let mut guard = data.lock().map_err(|_| StoreError::StatePoisoned)?;
        guard.push(value);
        guard.len()
    }; // سقوط MutexGuard هنا قبل أي نقطة .await
    tokio::task::yield_now().await;
    Ok(len)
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
#[non_exhaustive]
pub enum BoundedRunError {
    /// أُغلق عدّاد التصاريح (`Semaphore`) قبل الحصول على تصريح تنفيذ جديد.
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
#[path = "lib_tests.rs"]
mod tests;
