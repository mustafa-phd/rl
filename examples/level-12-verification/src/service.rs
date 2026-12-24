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
    /// verify: uncoded-compile-fail
    /// ```compile_fail
    /// use level_12_verification::service::{CapstoneService, ServiceConfig};
    ///
    /// // ❌ خطأ ترجمة (E0080 عند التخصيص الأحادي في cargo test --doc): السعة N يجب أن تكون أكبر من الصفر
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
#[path = "service_tests.rs"]
mod tests;
