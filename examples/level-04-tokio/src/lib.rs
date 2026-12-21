//! أمثلة واختبارات عملية للمستوى 4: وقت تشغيل **Tokio**
//! (المهام، القنوات المحدودة، `select!`، الضغط العكسي، والإيقاف الآمن).

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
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
/// let len = level_04_tokio::append_without_holding_lock_across_await(data.clone(), 99).await;
/// assert_eq!(len, 3);
/// # }
/// ```
pub async fn append_without_holding_lock_across_await(
    data: Arc<Mutex<Vec<u32>>>,
    value: u32,
) -> usize {
    let len = {
        let mut guard = data.lock().expect("mutex poisoned");
        guard.push(value);
        guard.len()
    }; // سقوط MutexGuard هنا قبل أي نقطة .await
    tokio::task::yield_now().await;
    len
}

/// نقل عمل حسابي كثيف إلى `spawn_blocking` حتى لا يحجب خيوط منفّذ Tokio.
pub async fn compute_sum_blocking(n: u64) -> u64 {
    tokio::task::spawn_blocking(move || (1..=n).sum())
        .await
        .expect("blocking task panicked")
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

/// عامل إنتاجي يجمع بين `tokio::select!` و `CancellationToken` مع تفريغ الرسائل المتبقية بنظافة.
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
                    // تفريغ أي رسائل وصلت بالفعل إلى القناة قبل الخروج النظيف (Graceful Drain)
                    while let Ok(msg) = rx.try_recv() {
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

/// عامل بديل يستخدم قناة `watch` لبث إشارة الإيقاف الآمن (`Graceful Shutdown`).
pub fn spawn_watch_shutdown_worker(
    mut rx: mpsc::Receiver<u32>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<u32> {
    tokio::spawn(async move {
        let mut sum = 0u32;
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        while let Ok(v) = rx.try_recv() {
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
        assert_eq!(b.unwrap(), 5_050);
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
        assert!(matches!(tx.try_send("req-3"), Err(TrySendError::Full("req-3"))));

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
        let worker = spawn_cancellable_worker(rx, cancel.clone());

        tx.send("job-1".into()).await.unwrap();
        tx.send("job-2".into()).await.unwrap();

        cancel.cancel(); // إشارة الإيقاف الآمن
        let processed = worker.await.unwrap();
        assert_eq!(processed, vec!["job-1".to_string(), "job-2".to_string()]);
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
    async fn select_timeout_races_oneshot_cleanly() {
        let (_tx, rx) = oneshot::channel::<u32>();
        let timed_out = recv_with_timeout(rx, Duration::from_millis(15)).await;
        assert_eq!(timed_out, None);

        let (tx, rx) = oneshot::channel::<u32>();
        tx.send(99).unwrap();
        let received = recv_with_timeout(rx, Duration::from_secs(1)).await;
        assert_eq!(received, Some(99));
    }
}
