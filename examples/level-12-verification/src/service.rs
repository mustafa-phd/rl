//! محرك خدمة `Tokio` غير متزامن يربط:
//! `raw bytes -> protocol::decode_exact -> RingQueue<Frame, N> -> async worker`
//! مع ضغط عكسي صريح (`Backpressure`) وإغلاق منظّم (`Graceful Shutdown`) دون فقدان صامت أو جمود (`Deadlock`).

use std::future::Future;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::protocol::{Frame, ProtocolError, decode_exact};
use crate::queue::RingQueue;

/// سياسة الضغط العكسي عند امتلاء الطابور الحلقي `RingQueue<Frame, N>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackpressurePolicy {
    /// رفض فوري صريح (`ServiceError::BackpressureFull`) دون انتظار.
    RejectWhenFull,
    /// انتظار توفر خانة حتى انقضاء المهلة، ثم إرجاع `ServiceError::BackpressureTimeout`.
    WaitWithTimeout(Duration),
}

/// إعدادات تشغيل الخدمة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceConfig {
    pub backpressure: BackpressurePolicy,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            backpressure: BackpressurePolicy::RejectWhenFull,
        }
    }
}

/// أخطاء مسار الاستقبال والإغلاق في الخدمة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ServiceError {
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("backpressure: bounded ring queue is full")]
    BackpressureFull,
    #[error("backpressure: timed out waiting for queue capacity")]
    BackpressureTimeout,
    #[error("service is shutting down")]
    ShuttingDown,
    #[error("background worker exited unexpectedly")]
    WorkerExited,
}

/// تقرير المقاييس النهائي للخدمة (يُعاد بعد الإغلاق المنظّم أو كـ Snapshot أثناء التشغيل).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServiceReport {
    pub frames_accepted: u64,
    pub frames_processed: u64,
    pub frames_rejected_backpressure: u64,
    pub frames_rejected_protocol: u64,
}

const LIFECYCLE_RUNNING: u8 = 0;
const LIFECYCLE_CLOSING: u8 = 1;
const LIFECYCLE_WORKER_FAILED: u8 = 2;

/// عدادات مقاييس الخدمة الذرّية الخالية من القفل (`Wait-Free`).
#[derive(Default)]
struct ServiceCounters {
    frames_accepted: AtomicU64,
    frames_processed: AtomicU64,
    frames_rejected_backpressure: AtomicU64,
    frames_rejected_protocol: AtomicU64,
    queued_len: AtomicUsize,
}

impl ServiceCounters {
    fn snapshot(&self) -> ServiceReport {
        ServiceReport {
            frames_accepted: self.frames_accepted.load(Ordering::Relaxed),
            frames_processed: self.frames_processed.load(Ordering::Relaxed),
            frames_rejected_backpressure: self.frames_rejected_backpressure.load(Ordering::Relaxed),
            frames_rejected_protocol: self.frames_rejected_protocol.load(Ordering::Relaxed),
        }
    }
}

/// حارس إسقاط (`Drop` Guard) داخل مهمة العامل يضمن عند حدوث `panic!` أو إلغاء مفاجئ
/// إغلاق الطابور وتسجيل فشل العامل وإيقاظ المنتِجين المنتظرين فورًا بدل التعليق حتى المهلة.
struct WorkerExitGuard<const N: usize> {
    shared: Arc<SharedState<N>>,
    completed_cleanly: bool,
}

impl<const N: usize> Drop for WorkerExitGuard<N> {
    fn drop(&mut self) {
        if !self.completed_cleanly {
            self.shared.mark_worker_failed();
            self.shared.space_available.notify_waiters();
            self.shared.item_available.notify_waiters();
        }
    }
}

struct SharedState<const N: usize> {
    lifecycle: AtomicU8,
    counters: ServiceCounters,
    queue: Mutex<RingQueue<Frame, N>>,
    item_available: Notify,
    space_available: Notify,
    config: ServiceConfig,
}

impl<const N: usize> SharedState<N> {
    /// التحقق الذرّي الموحّد من دورة حياة الخدمة: يقدّم `WorkerExited` على `ShuttingDown`.
    fn check_open(&self) -> Result<(), ServiceError> {
        match self.lifecycle.load(Ordering::Acquire) {
            LIFECYCLE_RUNNING => Ok(()),
            LIFECYCLE_CLOSING => Err(ServiceError::ShuttingDown),
            _ => Err(ServiceError::WorkerExited),
        }
    }

    fn is_closed(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) != LIFECYCLE_RUNNING
    }

    /// ينتقل من `RUNNING` إلى `CLOSING` دون أن يطمس حالة `WORKER_FAILED` الأعلى أولوية.
    fn mark_closing(&self) {
        self.lifecycle
            .fetch_max(LIFECYCLE_CLOSING, Ordering::Release);
    }

    /// يسجّل فشل العامل نهائيًا مع أولوية مطلقة على `CLOSING`.
    fn mark_worker_failed(&self) {
        self.lifecycle
            .store(LIFECYCLE_WORKER_FAILED, Ordering::Release);
    }

    fn snapshot(&self) -> ServiceReport {
        self.counters.snapshot()
    }

    fn lock_queue(&self) -> std::sync::MutexGuard<'_, RingQueue<Frame, N>> {
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// مقبض قابل للاستنساخ لإرسال الإطارات الثنائية إلى الخدمة من عدة مهام Tokio متزامنة.
#[derive(Clone)]
pub struct ServiceHandle<const N: usize> {
    shared: Arc<SharedState<N>>,
}

impl<const N: usize> ServiceHandle<N> {
    /// فك ترميز إطار ثنائي خام وإدراجه في الطابور الحلقي المحدود وفق سياسة الضغط العكسي.
    ///
    /// يبقى العرض `FrameRef` مستعارًا دون تخصيص حتى تثبت وجود سعة فعلية داخل `try_push_with`.
    pub async fn submit_raw(&self, raw: &[u8]) -> Result<(), ServiceError> {
        self.shared.check_open()?;

        let frame_ref = match decode_exact(raw) {
            Ok(frame_ref) => frame_ref,
            Err(err) => {
                self.shared.check_open()?;
                self.shared
                    .counters
                    .frames_rejected_protocol
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ServiceError::Protocol(err));
            }
        };

        self.enqueue_with(|| frame_ref.to_owned_frame()).await
    }

    /// قراءة لقطة من عدادات الخدمة الحالية دون حيازة قفل الطابور.
    pub fn snapshot(&self) -> ServiceReport {
        self.shared.snapshot()
    }

    /// عدد الإطارات الموجودة حاليًا داخل الطابور الحلقي بقراءة ذرّية خالية من القفل.
    pub fn queued_len(&self) -> usize {
        self.shared.counters.queued_len.load(Ordering::Acquire)
    }

    async fn enqueue_with<F>(&self, mut make: F) -> Result<(), ServiceError>
    where
        F: FnOnce() -> Frame,
    {
        match self.shared.config.backpressure {
            BackpressurePolicy::RejectWhenFull => {
                let pushed = {
                    let mut queue = self.shared.lock_queue();
                    self.shared.check_open()?;
                    match queue.try_push_with(make) {
                        Ok(()) => {
                            self.shared
                                .counters
                                .queued_len
                                .fetch_add(1, Ordering::Release);
                            self.shared
                                .counters
                                .frames_accepted
                                .fetch_add(1, Ordering::Relaxed);
                            true
                        }
                        Err(_returned) => false,
                    }
                };
                if pushed {
                    self.shared.item_available.notify_one();
                    Ok(())
                } else {
                    self.shared
                        .counters
                        .frames_rejected_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                    Err(ServiceError::BackpressureFull)
                }
            }
            BackpressurePolicy::WaitWithTimeout(timeout) => {
                let mut deadline: Option<Option<Instant>> = None;
                loop {
                    // تسجيل إشعار الانتظار قبل القفل لتفادي سباق فقدان الإيقاظ (Lost Wakeup).
                    let notified = self.shared.space_available.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    {
                        let mut queue = self.shared.lock_queue();
                        self.shared.check_open()?;
                        match queue.try_push_with(make) {
                            Ok(()) => {
                                self.shared
                                    .counters
                                    .queued_len
                                    .fetch_add(1, Ordering::Release);
                                self.shared
                                    .counters
                                    .frames_accepted
                                    .fetch_add(1, Ordering::Relaxed);
                                drop(queue);
                                self.shared.item_available.notify_one();
                                return Ok(());
                            }
                            Err(returned) => {
                                make = returned;
                            }
                        }
                    }

                    let resolved_deadline =
                        *deadline.get_or_insert_with(|| Instant::now().checked_add(timeout));

                    match resolved_deadline {
                        Some(target) => {
                            if tokio::time::timeout_at(target, notified).await.is_err() {
                                self.shared.check_open()?;
                                self.shared
                                    .counters
                                    .frames_rejected_backpressure
                                    .fetch_add(1, Ordering::Relaxed);
                                return Err(ServiceError::BackpressureTimeout);
                            }
                        }
                        None => {
                            notified.await;
                        }
                    }
                }
            }
        }
    }
}

/// الخدمة المتكاملة المالكة لمهمة العامل الخلفية وقناة الإغلاق المنظّم.
pub struct CapstoneService<const N: usize> {
    shared: Arc<SharedState<N>>,
    worker: Option<JoinHandle<ServiceReport>>,
}

impl<const N: usize> CapstoneService<N> {
    /// تشغيل الخدمة مع معالج إطارات غير متزامن `handler`.
    ///
    /// تفرض السعة `N > 0` وقت الترجمة عبر `const { assert!(N > 0, ...) }`
    /// لمنع إنشاء خدمة بطابور صفري يرفض أو يعلّق جميع الطلبات:
    ///
    /// ```compile_fail,E0080
    /// use level_12_verification::service::{CapstoneService, ServiceConfig};
    ///
    /// // ❌ خطأ ترجمة E0080: السعة N يجب أن تكون أكبر من الصفر
    /// let _svc = CapstoneService::<0>::spawn(ServiceConfig::default(), |_frame| async {});
    /// ```
    pub fn spawn<F, Fut>(config: ServiceConfig, mut handler: F) -> Self
    where
        F: FnMut(Frame) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        const {
            assert!(N > 0, "CapstoneService capacity N must be greater than 0");
        }

        let shared = Arc::new(SharedState {
            lifecycle: AtomicU8::new(LIFECYCLE_RUNNING),
            counters: ServiceCounters::default(),
            queue: Mutex::new(RingQueue::new()),
            item_available: Notify::new(),
            space_available: Notify::new(),
            config,
        });

        let worker_shared = Arc::clone(&shared);
        let worker = tokio::spawn(async move {
            let mut exit_guard = WorkerExitGuard {
                shared: Arc::clone(&worker_shared),
                completed_cleanly: false,
            };
            loop {
                let notified = worker_shared.item_available.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let next_frame = {
                    let mut queue = worker_shared.lock_queue();
                    if let Some(frame) = queue.try_pop() {
                        worker_shared
                            .counters
                            .queued_len
                            .fetch_sub(1, Ordering::Release);
                        Some(frame)
                    } else if worker_shared.is_closed() {
                        exit_guard.completed_cleanly = true;
                        return worker_shared.snapshot();
                    } else {
                        None
                    }
                };

                if let Some(frame) = next_frame {
                    // إيقاظ أي منتِج ينتظر فراغ خانة فور إخراج العنصر من الطابور.
                    worker_shared.space_available.notify_one();
                    handler(frame).await;
                    worker_shared
                        .counters
                        .frames_processed
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    notified.await;
                }
            }
        });

        Self {
            shared,
            worker: Some(worker),
        }
    }

    /// الحصول على مقبض قابل للاستنساخ لإرسال الإطارات للخدمة.
    pub fn handle(&self) -> ServiceHandle<N> {
        ServiceHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// إغلاق منظّم: يوقف قبول إطارات جديدة، يوقظ المنتِجين المنتظرين، ويفرّغ كل ما في الطابور قبل الخروج.
    pub async fn shutdown(mut self) -> Result<ServiceReport, ServiceError> {
        self.shared.mark_closing();
        self.shared.item_available.notify_waiters();
        self.shared.space_available.notify_waiters();

        let result = match self.worker.as_mut() {
            Some(worker) => worker.await.map_err(|_| ServiceError::WorkerExited),
            None => Err(ServiceError::WorkerExited),
        };
        self.worker = None;
        result
    }
}

impl<const N: usize> Drop for CapstoneService<N> {
    fn drop(&mut self) {
        self.shared.mark_closing();
        self.shared.item_available.notify_waiters();
        self.shared.space_available.notify_waiters();

        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::FrameKind;

    #[tokio::test]
    async fn end_to_end_fifo_processing_and_malformed_resilience() {
        let processed = Arc::new(Mutex::new(Vec::<u32>::new()));
        let sink = Arc::clone(&processed);

        let service = CapstoneService::<4>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(1)),
            },
            move |frame| {
                let sink = Arc::clone(&sink);
                async move {
                    sink.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(frame.seq());
                }
            },
        );
        let handle = service.handle();

        // رفض إطار تالف لا يعطّل الخدمة
        let err = handle.submit_raw(b"bad").await.unwrap_err();
        assert!(matches!(
            err,
            ServiceError::Protocol(ProtocolError::TruncatedHeader { .. })
        ));

        for seq in 1..=6u32 {
            let wire = Frame::new(FrameKind::Telemetry, seq, vec![seq as u8])
                .expect("valid")
                .encode();
            handle.submit_raw(&wire).await.expect("accepted");
        }

        let report = service.shutdown().await.expect("graceful shutdown");
        assert_eq!(report.frames_accepted, 6);
        assert_eq!(report.frames_processed, 6);
        assert_eq!(report.frames_rejected_protocol, 1);
        assert_eq!(report.frames_rejected_backpressure, 0);

        let order = processed.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(order, vec![1, 2, 3, 4, 5, 6]);
    }

    #[tokio::test]
    async fn backpressure_reject_when_full_enforces_bounded_capacity() {
        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service = CapstoneService::<2>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::RejectWhenFull,
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        release.notified().await;
                    }
                }
            },
        );
        let handle = service.handle();

        // الإطار 1 يسحبه العامل ويتوقف عند الحاجز
        let f1 = Frame::new(FrameKind::Command, 1, vec![1]).unwrap().encode();
        handle.submit_raw(&f1).await.unwrap();
        worker_started.notified().await;

        // الإطاران 2 و 3 يملآن الطابور ذي السعة 2
        for seq in 2..=3u32 {
            let wire = Frame::new(FrameKind::Command, seq, vec![seq as u8])
                .unwrap()
                .encode();
            handle.submit_raw(&wire).await.unwrap();
        }
        assert_eq!(handle.queued_len(), 2);

        // الإطار 4 يُرفض فورًا بضغط عكسي صريح
        let f4 = Frame::new(FrameKind::Command, 4, vec![4]).unwrap().encode();
        assert_eq!(
            handle.submit_raw(&f4).await,
            Err(ServiceError::BackpressureFull)
        );

        // إطلاق العامل ثم الإغلاق المنظّم لتفريغ كل الإطارات المقبولة
        worker_release.notify_one();
        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 3);
        assert_eq!(report.frames_processed, 3);
        assert_eq!(report.frames_rejected_backpressure, 1);
    }

    #[tokio::test]
    async fn backpressure_wait_with_timeout_handles_timeout_and_recovery() {
        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(25)),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        release.notified().await;
                    }
                }
            },
        );
        let handle = service.handle();

        let mk = |seq: u32| {
            Frame::new(FrameKind::Heartbeat, seq, vec![])
                .unwrap()
                .encode()
        };

        handle.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk(2)).await.unwrap();

        // العامل ما يزال متوقفًا والطابور ممتلئ -> تنتهي المهلة دون تعليق دائم
        assert_eq!(
            handle.submit_raw(&mk(3)).await,
            Err(ServiceError::BackpressureTimeout)
        );

        // إرسال متزامن مع إطلاق العامل -> ينجح بمجرد توفر خانة
        let h2 = handle.clone();
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            worker_release.notify_one();
        });
        h2.submit_raw(&mk(4)).await.unwrap();
        releaser.await.unwrap();

        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 3);
        assert_eq!(report.frames_processed, 3);
        assert_eq!(report.frames_rejected_backpressure, 1);
    }

    #[tokio::test]
    async fn graceful_shutdown_rejects_new_frames_and_drains_existing() {
        let service = CapstoneService::<4>::spawn(ServiceConfig::default(), |_frame| async {
            tokio::time::sleep(Duration::from_millis(2)).await;
        });
        let handle = service.handle();

        for seq in 0..4u32 {
            let wire = Frame::new(FrameKind::Telemetry, seq, vec![0x55])
                .unwrap()
                .encode();
            handle.submit_raw(&wire).await.unwrap();
        }

        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 4);
        assert_eq!(report.frames_processed, 4);

        // أي إرسال بعد الإغلاق يُرفض بوضوح دون جمود
        let late = Frame::new(FrameKind::Heartbeat, 99, vec![])
            .unwrap()
            .encode();
        assert_eq!(
            handle.submit_raw(&late).await,
            Err(ServiceError::ShuttingDown)
        );
    }

    #[tokio::test]
    async fn worker_panic_closes_queue_and_wakes_waiters_immediately() {
        let mk = |seq: u32| {
            Frame::new(FrameKind::Command, seq, vec![seq as u8])
                .unwrap()
                .encode()
        };

        // 1) سياسة RejectWhenFull: لا تقبل إطارات جديدة في طابور عامل منهار
        let service_reject = CapstoneService::<2>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::RejectWhenFull,
            },
            |frame| async move {
                if frame.seq() == 1 {
                    panic!("simulated worker panic under RejectWhenFull");
                }
            },
        );
        let handle_reject = service_reject.handle();
        handle_reject.submit_raw(&mk(1)).await.unwrap();

        // الانتظار الحتمي حتى انتهاء فكّ مكدس العامل وتنفيذ WorkerExitGuard::drop
        while !service_reject
            .worker
            .as_ref()
            .is_some_and(JoinHandle::is_finished)
        {
            tokio::task::yield_now().await;
        }

        assert_eq!(
            handle_reject.submit_raw(&mk(2)).await,
            Err(ServiceError::WorkerExited)
        );
        assert_eq!(
            service_reject.shutdown().await,
            Err(ServiceError::WorkerExited)
        );

        // 2) سياسة WaitWithTimeout: توقظ المنتِج المنتظر فورًا بدل التعليق حتى انقضاء المهلة الطويلة
        let worker_started = Arc::new(Notify::new());
        let trigger_panic = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let panic_clone = Arc::clone(&trigger_panic);

        let service_wait = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let trigger = Arc::clone(&panic_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        trigger.notified().await;
                        panic!("simulated worker panic under WaitWithTimeout");
                    }
                }
            },
        );
        let handle_wait = service_wait.handle();

        // الإطار 1 يتوقف داخل العامل، والإطار 2 يملأ الطابور ذي السعة 1
        handle_wait.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle_wait.submit_raw(&mk(2)).await.unwrap();

        // الإطار 3 يدخل في انتظار WaitWithTimeout (مهلة 5 ثوانٍ)
        let waiter_handle = handle_wait.clone();
        let blocked_submit = tokio::spawn(async move { waiter_handle.submit_raw(&mk(3)).await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        // إطلاق انهيار العامل -> يجب أن يستيقظ المنتظر فورًا بخطأ WorkerExited قبل انقضاء المهلة
        trigger_panic.notify_one();
        let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
            .await
            .expect("WaitWithTimeout waiter must wake immediately on worker panic")
            .expect("waiter task should not panic");
        assert_eq!(waiter_res, Err(ServiceError::WorkerExited));

        // أي إرسال لاحق يُرفض فورًا كذلك
        assert_eq!(
            handle_wait.submit_raw(&mk(4)).await,
            Err(ServiceError::WorkerExited)
        );
        assert_eq!(
            service_wait.shutdown().await,
            Err(ServiceError::WorkerExited)
        );
    }

    struct WorkerDropSignal {
        dropped: Arc<std::sync::atomic::AtomicBool>,
        notify: Arc<Notify>,
    }

    impl Drop for WorkerDropSignal {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::Release);
            self.notify.notify_one();
        }
    }

    #[tokio::test]
    async fn dropping_service_without_shutdown_aborts_worker_cleanly() {
        let worker_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_dropped_notify = Arc::new(Notify::new());
        let drop_signal = WorkerDropSignal {
            dropped: Arc::clone(&worker_dropped),
            notify: Arc::clone(&worker_dropped_notify),
        };

        let service = CapstoneService::<2>::spawn(ServiceConfig::default(), move |_frame| {
            let _keep_alive = &drop_signal;
            async {}
        });
        let handle = service.handle();

        // السماح للعامل بالدخول في حلقة الانتظار الخاملة قبل إسقاط الخدمة
        tokio::task::yield_now().await;
        assert!(!worker_dropped.load(std::sync::atomic::Ordering::Acquire));

        drop(service);

        tokio::time::timeout(Duration::from_millis(500), worker_dropped_notify.notified())
            .await
            .expect("worker task must be aborted when CapstoneService is dropped");
        assert!(worker_dropped.load(std::sync::atomic::Ordering::Acquire));

        let late = Frame::new(FrameKind::Heartbeat, 1, vec![])
            .unwrap()
            .encode();
        assert!(matches!(
            handle.submit_raw(&late).await,
            Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
        ));
    }

    #[tokio::test]
    async fn dropping_service_wakes_blocked_waiters_and_rejects_new_submissions() {
        let mk = |seq: u32| {
            Frame::new(FrameKind::Command, seq, vec![seq as u8])
                .unwrap()
                .encode()
        };

        let worker_started = Arc::new(Notify::new());
        let worker_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_dropped_notify = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let drop_signal = WorkerDropSignal {
            dropped: Arc::clone(&worker_dropped),
            notify: Arc::clone(&worker_dropped_notify),
        };

        let service = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let _keep_alive = &drop_signal;
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        std::future::pending::<()>().await;
                    }
                }
            },
        );
        let handle = service.handle();

        // الإطار 1 يشغل العامل والإطار 2 يملأ الطابور ذي السعة 1
        handle.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk(2)).await.unwrap();
        assert_eq!(handle.queued_len(), 1);

        // الإطار 3 يدخل في انتظار WaitWithTimeout (مهلة 5 ثوانٍ)
        let waiter_handle = handle.clone();
        let blocked_submit = tokio::spawn(async move { waiter_handle.submit_raw(&mk(3)).await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        // إسقاط الخدمة دون shutdown يجب أن يوقظ المنتِج فورًا ويُلغي العامل
        drop(service);

        let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
            .await
            .expect("WaitWithTimeout waiter must wake immediately on service drop")
            .expect("waiter task should not panic");
        assert!(matches!(
            waiter_res,
            Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
        ));

        tokio::time::timeout(Duration::from_millis(500), worker_dropped_notify.notified())
            .await
            .expect("blocked worker task must be aborted on drop");
        assert!(worker_dropped.load(std::sync::atomic::Ordering::Acquire));

        assert!(matches!(
            handle.submit_raw(&mk(4)).await,
            Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
        ));
    }

    #[tokio::test]
    async fn cancelled_shutdown_aborts_worker_on_drop() {
        let mk = |seq: u32| {
            Frame::new(FrameKind::Telemetry, seq, vec![seq as u8])
                .unwrap()
                .encode()
        };

        let worker_started = Arc::new(Notify::new());
        let worker_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_dropped_notify = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let drop_signal = WorkerDropSignal {
            dropped: Arc::clone(&worker_dropped),
            notify: Arc::clone(&worker_dropped_notify),
        };

        let service = CapstoneService::<1>::spawn(ServiceConfig::default(), move |frame| {
            let started = Arc::clone(&started_clone);
            let _keep_alive = &drop_signal;
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    std::future::pending::<()>().await;
                }
            }
        });
        let handle = service.handle();

        handle.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        assert!(!worker_dropped.load(std::sync::atomic::Ordering::Acquire));

        // إلغاء shutdown().await عبر timeout يُسقط المستقبل ومعه CapstoneService،
        // فيتولّى Drop إلغاء مهمة العامل العالقة فورًا.
        let shutdown_timed_out =
            tokio::time::timeout(Duration::from_millis(20), service.shutdown())
                .await
                .is_err();
        assert!(shutdown_timed_out);

        tokio::time::timeout(Duration::from_millis(500), worker_dropped_notify.notified())
            .await
            .expect("worker task must be aborted when shutdown().await is cancelled");
        assert!(worker_dropped.load(std::sync::atomic::Ordering::Acquire));

        assert!(matches!(
            handle.submit_raw(&mk(2)).await,
            Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
        ));
    }

    #[tokio::test]
    async fn backpressure_wait_with_max_timeout_empty_and_space_release() {
        let mk = |seq: u32| {
            Frame::new(FrameKind::Heartbeat, seq, vec![])
                .unwrap()
                .encode()
        };

        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::MAX),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        release.notified().await;
                    }
                }
            },
        );
        let handle = service.handle();

        // المسار السريع على طابور فارغ لا يجب أن ينهار بطفح Instant مع Duration::MAX
        handle.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk(2)).await.unwrap();
        assert_eq!(handle.queued_len(), 1);

        // المسار البطيء على طابور ممتلئ مع Duration::MAX ينتظر دون طفح ويستيقظ فور توفر خانة
        let waiter_handle = handle.clone();
        let blocked_submit = tokio::spawn(async move { waiter_handle.submit_raw(&mk(3)).await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        worker_release.notify_one();
        let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
            .await
            .expect("WaitWithTimeout(Duration::MAX) waiter must wake when space is released")
            .expect("waiter task should not panic");
        assert_eq!(waiter_res, Ok(()));

        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 3);
        assert_eq!(report.frames_processed, 3);
        assert_eq!(report.frames_rejected_backpressure, 0);
    }

    #[tokio::test]
    async fn backpressure_wait_with_max_timeout_wakes_on_shutdown_and_worker_exit() {
        let mk = |seq: u32| {
            Frame::new(FrameKind::Command, seq, vec![seq as u8])
                .unwrap()
                .encode()
        };

        // 1) الإيقاظ عند الإغلاق المنظّم (shutdown)
        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service_shutdown = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::MAX),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        release.notified().await;
                    }
                }
            },
        );
        let handle_shutdown = service_shutdown.handle();

        handle_shutdown.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle_shutdown.submit_raw(&mk(2)).await.unwrap();
        assert_eq!(handle_shutdown.queued_len(), 1);

        let waiter_handle = handle_shutdown.clone();
        let blocked_submit = tokio::spawn(async move { waiter_handle.submit_raw(&mk(3)).await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        let shutdown_task = tokio::spawn(service_shutdown.shutdown());
        let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
            .await
            .expect("WaitWithTimeout(Duration::MAX) waiter must wake immediately on shutdown")
            .expect("waiter task should not panic");
        assert_eq!(waiter_res, Err(ServiceError::ShuttingDown));

        worker_release.notify_one();
        let report = tokio::time::timeout(Duration::from_millis(500), shutdown_task)
            .await
            .expect("shutdown should drain queued frames after worker release")
            .expect("shutdown task should not panic")
            .expect("graceful shutdown should succeed");
        assert_eq!(report.frames_accepted, 2);
        assert_eq!(report.frames_processed, 2);
        assert_eq!(report.frames_rejected_backpressure, 0);

        // 2) الإيقاظ عند انهيار العامل (worker exit)
        let worker_started = Arc::new(Notify::new());
        let trigger_panic = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let panic_clone = Arc::clone(&trigger_panic);

        let service_panic = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::MAX),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let trigger = Arc::clone(&panic_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        trigger.notified().await;
                        panic!("simulated worker panic under WaitWithTimeout(Duration::MAX)");
                    }
                }
            },
        );
        let handle_panic = service_panic.handle();

        handle_panic.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle_panic.submit_raw(&mk(2)).await.unwrap();

        let waiter_handle = handle_panic.clone();
        let blocked_submit = tokio::spawn(async move { waiter_handle.submit_raw(&mk(3)).await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        trigger_panic.notify_one();
        let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
            .await
            .expect("WaitWithTimeout(Duration::MAX) waiter must wake immediately on worker panic")
            .expect("waiter task should not panic");
        assert_eq!(waiter_res, Err(ServiceError::WorkerExited));
        assert_eq!(
            service_panic.shutdown().await,
            Err(ServiceError::WorkerExited)
        );
    }

    #[tokio::test]
    async fn backpressure_wait_with_zero_timeout_empty_vs_full() {
        let mk = |seq: u32| {
            Frame::new(FrameKind::Telemetry, seq, vec![seq as u8])
                .unwrap()
                .encode()
        };

        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::ZERO),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        release.notified().await;
                    }
                }
            },
        );
        let handle = service.handle();

        // مع Duration::ZERO ينجح الإدراج على المسار السريع عند توفر خانة
        handle.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk(2)).await.unwrap();
        assert_eq!(handle.queued_len(), 1);

        // وعند امتلاء الطابور يعود فورًا بـ BackpressureTimeout
        let full_res = tokio::time::timeout(Duration::from_millis(500), handle.submit_raw(&mk(3)))
            .await
            .expect("WaitWithTimeout(Duration::ZERO) must not hang on full queue");
        assert_eq!(full_res, Err(ServiceError::BackpressureTimeout));

        worker_release.notify_one();
        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 2);
        assert_eq!(report.frames_processed, 2);
        assert_eq!(report.frames_rejected_backpressure, 1);
    }

    #[tokio::test]
    async fn malformed_submit_after_shutdown_returns_shutting_down_without_mutating_metrics() {
        let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |_frame| async {});
        let handle = service.handle();

        let valid = Frame::new(FrameKind::Heartbeat, 1, vec![])
            .unwrap()
            .encode();
        handle.submit_raw(&valid).await.unwrap();

        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 1);
        assert_eq!(report.frames_processed, 1);
        assert_eq!(report.frames_rejected_protocol, 0);

        // إرسال إطار تالف بعد الإغلاق يجب أن يعيد ShuttingDown دون تعديل عدادات البروتوكول
        assert_eq!(
            handle.submit_raw(b"bad").await,
            Err(ServiceError::ShuttingDown)
        );
        assert_eq!(handle.snapshot(), report);
        assert_eq!(handle.snapshot().frames_rejected_protocol, 0);
    }

    #[tokio::test]
    async fn malformed_submit_after_worker_panic_returns_worker_exited_without_mutating_metrics() {
        let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |frame| async move {
            if frame.seq() == 1 {
                panic!("simulated worker panic before malformed submit");
            }
        });
        let handle = service.handle();

        let trigger = Frame::new(FrameKind::Command, 1, vec![0xAA])
            .unwrap()
            .encode();
        handle.submit_raw(&trigger).await.unwrap();

        while !service.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            tokio::task::yield_now().await;
        }

        let before = handle.snapshot();
        assert_eq!(before.frames_rejected_protocol, 0);

        // إرسال إطار تالف بعد انهيار العامل يجب أن يعيد WorkerExited دون تعديل العدادات
        assert_eq!(
            handle.submit_raw(b"bad").await,
            Err(ServiceError::WorkerExited)
        );
        assert_eq!(handle.snapshot(), before);
        assert_eq!(service.shutdown().await, Err(ServiceError::WorkerExited));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn snapshot_and_malformed_rejection_are_lock_free_while_queue_mutex_is_held() {
        let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |_frame| async {});
        let handle = service.handle();

        // احتجاز قفل الطابور صراحةً لإثبات أن snapshot ورفض الإطارات التالفة لا تلمس Mutex الطابور
        {
            let _held_queue_guard = service.shared.lock_queue();
            let snap_before = handle.snapshot();
            assert_eq!(snap_before.frames_rejected_protocol, 0);

            let err = handle.submit_raw(b"bad").await.unwrap_err();
            assert!(matches!(
                err,
                ServiceError::Protocol(ProtocolError::TruncatedHeader { .. })
            ));

            let snap_after = handle.snapshot();
            assert_eq!(snap_after.frames_rejected_protocol, 1);
        }

        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_rejected_protocol, 1);
        assert_eq!(report.frames_accepted, 0);
        assert_eq!(report.frames_processed, 0);
    }

    #[tokio::test]
    async fn queued_len_is_lock_free_while_queue_mutex_is_held() {
        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service = CapstoneService::<2>::spawn(ServiceConfig::default(), move |frame| {
            let started = Arc::clone(&started_clone);
            let release = Arc::clone(&release_clone);
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    release.notified().await;
                }
            }
        });
        let handle = service.handle();

        let mk = |seq: u32| {
            Frame::new(FrameKind::Telemetry, seq, vec![seq as u8])
                .unwrap()
                .encode()
        };

        handle.submit_raw(&mk(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk(2)).await.unwrap();

        // احتجاز قفل الطابور صراحةً لإثبات أن queued_len ذرّية خالية من القفل ولا تسبب جمودًا
        {
            let guard = service.shared.lock_queue();
            assert_eq!(guard.len(), 1);
            assert_eq!(handle.queued_len(), 1);
        }

        worker_release.notify_one();
        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 2);
        assert_eq!(report.frames_processed, 2);
        assert_eq!(handle.queued_len(), 0);
    }

    #[tokio::test]
    async fn lazy_enqueue_skips_frame_allocation_on_reject_timeout_and_close() {
        let mk_wire = |seq: u32| {
            Frame::new(FrameKind::Command, seq, vec![seq as u8; 64])
                .unwrap()
                .encode()
        };

        // 1) RejectWhenFull: لا يُستدعى المُغلق عند الامتلاء
        {
            let worker_started = Arc::new(Notify::new());
            let worker_release = Arc::new(Notify::new());
            let started_clone = Arc::clone(&worker_started);
            let release_clone = Arc::clone(&worker_release);

            let service = CapstoneService::<1>::spawn(
                ServiceConfig {
                    backpressure: BackpressurePolicy::RejectWhenFull,
                },
                move |frame| {
                    let started = Arc::clone(&started_clone);
                    let release = Arc::clone(&release_clone);
                    async move {
                        if frame.seq() == 1 {
                            started.notify_one();
                            release.notified().await;
                        }
                    }
                },
            );
            let handle = service.handle();

            handle.submit_raw(&mk_wire(1)).await.unwrap();
            worker_started.notified().await;
            handle.submit_raw(&mk_wire(2)).await.unwrap();
            assert_eq!(handle.queued_len(), 1);

            let wire3 = mk_wire(3);
            let frame_ref3 = decode_exact(&wire3).unwrap();
            let allocations = Arc::new(AtomicUsize::new(0));
            let alloc_clone = Arc::clone(&allocations);
            let res = handle
                .enqueue_with(move || {
                    alloc_clone.fetch_add(1, Ordering::Relaxed);
                    frame_ref3.to_owned_frame()
                })
                .await;
            assert_eq!(res, Err(ServiceError::BackpressureFull));
            assert_eq!(allocations.load(Ordering::Relaxed), 0);

            worker_release.notify_one();
            let report = service.shutdown().await.unwrap();
            assert_eq!(report.frames_accepted, 2);
            assert_eq!(report.frames_processed, 2);
            assert_eq!(report.frames_rejected_backpressure, 1);
            assert_eq!(handle.queued_len(), 0);
        }

        // 2) WaitWithTimeout: لا يُستدعى المُغلق عند انتهاء المهلة أو الإغلاق، ويُستدعى مرة واحدة عند توفر خانة
        {
            let worker_started = Arc::new(Notify::new());
            let worker_release = Arc::new(Notify::new());
            let started_clone = Arc::clone(&worker_started);
            let release_clone = Arc::clone(&worker_release);

            let service = CapstoneService::<1>::spawn(
                ServiceConfig {
                    backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(20)),
                },
                move |frame| {
                    let started = Arc::clone(&started_clone);
                    let release = Arc::clone(&release_clone);
                    async move {
                        if frame.seq() == 1 {
                            started.notify_one();
                            release.notified().await;
                        }
                    }
                },
            );
            let handle = service.handle();

            handle.submit_raw(&mk_wire(1)).await.unwrap();
            worker_started.notified().await;
            handle.submit_raw(&mk_wire(2)).await.unwrap();

            // انتهاء المهلة -> صفر تخصيص
            let wire3 = mk_wire(3);
            let frame_ref3 = decode_exact(&wire3).unwrap();
            let timeout_allocs = Arc::new(AtomicUsize::new(0));
            let timeout_allocs_clone = Arc::clone(&timeout_allocs);
            let timeout_res = handle
                .enqueue_with(move || {
                    timeout_allocs_clone.fetch_add(1, Ordering::Relaxed);
                    frame_ref3.to_owned_frame()
                })
                .await;
            assert_eq!(timeout_res, Err(ServiceError::BackpressureTimeout));
            assert_eq!(timeout_allocs.load(Ordering::Relaxed), 0);

            // توفر خانة أثناء الانتظار -> تخصيص واحد فقط
            let wire4 = mk_wire(4);
            let frame_ref4 = decode_exact(&wire4).unwrap();
            let ok_allocs = Arc::new(AtomicUsize::new(0));
            let ok_allocs_clone = Arc::clone(&ok_allocs);
            let release_task = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                worker_release.notify_one();
            });
            let ok_res = handle
                .enqueue_with(move || {
                    ok_allocs_clone.fetch_add(1, Ordering::Relaxed);
                    frame_ref4.to_owned_frame()
                })
                .await;
            release_task.await.unwrap();
            assert_eq!(ok_res, Ok(()));
            assert_eq!(ok_allocs.load(Ordering::Relaxed), 1);

            let report = service.shutdown().await.unwrap();
            assert_eq!(report.frames_accepted, 3);
            assert_eq!(report.frames_processed, 3);
            assert_eq!(report.frames_rejected_backpressure, 1);

            // بعد الإغلاق -> صفر تخصيص
            let wire5 = mk_wire(5);
            let frame_ref5 = decode_exact(&wire5).unwrap();
            let closed_allocs = Arc::new(AtomicUsize::new(0));
            let closed_allocs_clone = Arc::clone(&closed_allocs);
            let closed_res = handle
                .enqueue_with(move || {
                    closed_allocs_clone.fetch_add(1, Ordering::Relaxed);
                    frame_ref5.to_owned_frame()
                })
                .await;
            assert_eq!(closed_res, Err(ServiceError::ShuttingDown));
            assert_eq!(closed_allocs.load(Ordering::Relaxed), 0);
        }

        // 3) WaitWithTimeout عند انهيار العامل -> يستيقظ فورًا بـ WorkerExited بصفر تخصيص
        {
            let worker_started = Arc::new(Notify::new());
            let trigger_panic = Arc::new(Notify::new());
            let started_clone = Arc::clone(&worker_started);
            let panic_clone = Arc::clone(&trigger_panic);

            let service = CapstoneService::<1>::spawn(
                ServiceConfig {
                    backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
                },
                move |frame| {
                    let started = Arc::clone(&started_clone);
                    let trigger = Arc::clone(&panic_clone);
                    async move {
                        if frame.seq() == 1 {
                            started.notify_one();
                            trigger.notified().await;
                            panic!("simulated worker panic for lazy enqueue test");
                        }
                    }
                },
            );
            let handle = service.handle();

            handle.submit_raw(&mk_wire(1)).await.unwrap();
            worker_started.notified().await;
            handle.submit_raw(&mk_wire(2)).await.unwrap();

            let wire3 = mk_wire(3);
            let panic_allocs = Arc::new(AtomicUsize::new(0));
            let panic_allocs_clone = Arc::clone(&panic_allocs);
            let waiter_handle = handle.clone();
            let blocked_enqueue = tokio::spawn(async move {
                let frame_ref3 = decode_exact(&wire3).unwrap();
                waiter_handle
                    .enqueue_with(move || {
                        panic_allocs_clone.fetch_add(1, Ordering::Relaxed);
                        frame_ref3.to_owned_frame()
                    })
                    .await
            });
            tokio::time::sleep(Duration::from_millis(10)).await;

            trigger_panic.notify_one();
            let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_enqueue)
                .await
                .expect("waiter must wake immediately on worker panic")
                .expect("waiter task should not panic");
            assert_eq!(waiter_res, Err(ServiceError::WorkerExited));
            assert_eq!(panic_allocs.load(Ordering::Relaxed), 0);
            assert_eq!(service.shutdown().await, Err(ServiceError::WorkerExited));
        }
    }
}
