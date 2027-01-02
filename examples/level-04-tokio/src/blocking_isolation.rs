//! عزل المهام الحاجبة الثقيلة (`spawn_blocking`) ومجمّع أنوية المعالج المخصّص (`DedicatedCpuPool`).
//!
//! يوضح هذا الوحدة نمطَين إنتاجيَّين أساسيين في خوادم Tokio:
//! 1. **تقييد `spawn_blocking` بـ `Arc<Semaphore>`**: منع انفجار الخيوط (`max_blocking_threads = 512`)
//!    عبر `acquire_owned()` للضغط العكسي أو `try_acquire_owned()` لإسقاط الحمل الفوري (`Load Shedding` — HTTP 429/503)،
//!    مع تحرير تلقائي للتصريح عبر RAII حتى عند حدوث `panic!`.
//! 2. **مجمّع أنوية معالج ثابت (`DedicatedCpuPool`) مع `tokio::sync::oneshot`**: عزل الحسابات الكثيفة
//!    (التشفير/الضغط/المعالجة) عن خيوط Tokio لمنع مزاحمة `Reactor` واستنزاف خيوط الحجب.

use crate::ActiveCountGuard;
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use tokio::sync::{Semaphore, TryAcquireError, oneshot};

/// أخطاء تنفيذ المهام الحاجبة أو الحسابية المعزولة.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlockingError {
    /// جميع التصاريح أو خانات الطابور مشغولة — يُترجم في خوادم الويب إلى HTTP 429 أو 503.
    #[error("blocking/CPU pool is overloaded (load shed)")]
    Overloaded,
    /// تم إغلاق المجمّع أو عدّاد التصاريح (`Semaphore`) ولم يعد يقبل مهامًا جديدة.
    #[error("blocking/CPU pool is closed")]
    Closed,
    /// انهار التنفيذ داخل الخيط العامل (`panic!`) أو انقطع المرسِل قبل إرسال النتيجة.
    #[error("blocking/CPU worker panicked")]
    WorkerPanicked,
    /// فشل نظام التشغيل في إنشاء خيط عامل جديد.
    #[error("failed to spawn dedicated CPU worker thread: {0}")]
    ThreadSpawnFailed(String),
    /// تسمّم القفل الداخلي للمجمّع إثر `panic!` سابق ولم تعد حالة الطابور موثوقة.
    #[error("blocking/CPU pool internal lock poisoned")]
    StatePoisoned,
}

/// غلاف إنتاجي فوق `tokio::task::spawn_blocking` يفرض سقف تزامن صارم عبر `Arc<Semaphore>`.
#[derive(Clone)]
pub struct BoundedBlockingPool {
    semaphore: Arc<Semaphore>,
    active: Arc<AtomicUsize>,
    peak_active: Arc<AtomicUsize>,
}

impl BoundedBlockingPool {
    /// إنشاء مجمّع حاجب محدود بسقف `max_concurrent` مهمة متزامنة.
    pub fn new(max_concurrent: NonZeroUsize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.get())),
            active: Arc::new(AtomicUsize::new(0)),
            peak_active: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// تشغيل إغلاق حاجب مع انتظار تصريح (`Backpressure`)؛ يُنقل `OwnedSemaphorePermit` إلى داخل الخيط الحاجب.
    pub async fn run_blocking<F, R>(&self, f: F) -> Result<R, BlockingError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| BlockingError::Closed)?;
        self.execute_with_permit(permit, f).await
    }

    /// محاولة فورية دون انتظار (`Load Shedding`): تعيد `Err(BlockingError::Overloaded)` إذا كان المجمّع ممتلئًا.
    pub async fn try_run_blocking<F, R>(&self, f: F) -> Result<R, BlockingError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = match Arc::clone(&self.semaphore).try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => return Err(BlockingError::Overloaded),
            Err(TryAcquireError::Closed) => return Err(BlockingError::Closed),
        };
        self.execute_with_permit(permit, f).await
    }

    async fn execute_with_permit<F, R>(
        &self,
        permit: tokio::sync::OwnedSemaphorePermit,
        f: F,
    ) -> Result<R, BlockingError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let active = Arc::clone(&self.active);
        let peak = Arc::clone(&self.peak_active);

        tokio::task::spawn_blocking(move || {
            // نقل `OwnedSemaphorePermit` إلى داخل إغلاق `spawn_blocking` هو ما يحمي سلامة الإلغاء:
            // لو أُلغي المستقبل الخارجي أثناء عمل الخيط الحاجب، يبقى التصريح محجوزًا حتى ينتهي الإغلاق.
            // تمييز مهم بين ثلاث صور:
            // 1) `let _ = permit;` يُبقي المتغير المحلي `permit` حيًا حتى نهاية النطاق (لا يُسقطه فورًا).
            // 2) `let _ = semaphore.acquire().await;` يُسقط القيمة المؤقتة غير المسمّاة فورًا عند الفاصلة المنقوطة.
            // 3) `drop(permit);` يُسقط `permit` صراحةً وفورًا في موضعه.
            let _permit = permit;
            let _slot = ActiveCountGuard::enter(active, &peak);
            f()
        })
        .await
        .map_err(|_| BlockingError::WorkerPanicked)
    }

    /// عدد المهام الحاجبة النشطة حاليًا.
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// أعلى تزامن فعلي تم رصده عبر عمر المجمّع.
    pub fn peak_active(&self) -> usize {
        self.peak_active.load(Ordering::Acquire)
    }

    /// عدد التصاريح المتاحة حاليًا.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }
}

type CpuJob = Box<dyn FnOnce() + Send + 'static>;

struct CpuQueueState {
    queue: VecDeque<CpuJob>,
    reserved: usize,
    capacity: usize,
    closed: bool,
}

struct CpuQueue {
    state: Mutex<CpuQueueState>,
    available: Condvar,
}

struct SlotReservation<'a> {
    queue: &'a CpuQueue,
    active: bool,
}

impl<'a> SlotReservation<'a> {
    fn new(queue: &'a CpuQueue) -> Self {
        Self {
            queue,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for SlotReservation<'_> {
    fn drop(&mut self) {
        if self.active
            && let Ok(mut guard) = self.queue.state.lock()
        {
            guard.reserved = guard.reserved.saturating_sub(1);
        }
    }
}

impl CpuQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(CpuQueueState {
                queue: VecDeque::with_capacity(capacity),
                reserved: 0,
                capacity,
                closed: false,
            }),
            available: Condvar::new(),
        }
    }

    fn reserve_slot(&self) -> Result<SlotReservation<'_>, BlockingError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| BlockingError::StatePoisoned)?;
        if guard.closed {
            return Err(BlockingError::Closed);
        }
        if guard.queue.len().saturating_add(guard.reserved) >= guard.capacity {
            return Err(BlockingError::Overloaded);
        }
        guard.reserved += 1;
        Ok(SlotReservation::new(self))
    }

    fn close(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.closed = true;
        }
        self.available.notify_all();
    }
}

/// مجمّع خيوط CPU مخصّص ثابت الحجم (يمثّل معمارية `rayon::ThreadPool` + `tokio::sync::oneshot` بلا تبعيات إضافية).
///
/// يفصل الحسابات الكثيفة على المعالج عن خيوط Tokio وخيوط `spawn_blocking`، ويفرض ضغطًا عكسيًا عبر طابور محدود.
pub struct DedicatedCpuPool {
    queue: Arc<CpuQueue>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl DedicatedCpuPool {
    /// إنشاء مجمّع بعدد ثابت من خيوط المعالج `num_threads` وسعة طابور محدودة `queue_capacity`.
    pub fn new(
        num_threads: NonZeroUsize,
        queue_capacity: NonZeroUsize,
    ) -> Result<Self, BlockingError> {
        let num_threads = num_threads.get();
        let queue = Arc::new(CpuQueue::new(queue_capacity.get()));
        let mut workers = Vec::with_capacity(num_threads);

        for idx in 0..num_threads {
            let worker_queue = Arc::clone(&queue);
            let spawn_res = thread::Builder::new()
                .name(format!("dedicated-cpu-{idx}"))
                .spawn(move || {
                    loop {
                        let next_job = {
                            let Ok(mut guard) = worker_queue.state.lock() else {
                                break;
                            };
                            loop {
                                if let Some(job) = guard.queue.pop_front() {
                                    break Some(job);
                                }
                                if guard.closed {
                                    break None;
                                }
                                match worker_queue.available.wait(guard) {
                                    Ok(next_guard) => guard = next_guard,
                                    Err(_) => break None,
                                }
                            }
                        };
                        match next_job {
                            Some(job) => {
                                // عزل الانهيار لكل مهمة حتى يبقى الخيط حيًا في الحلقة؛ إسقاط reply_tx يُعيد WorkerPanicked
                                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                            }
                            None => break, // إغلاق الطابور وتفريغه ينهي خيط المعالج بنظافة
                        }
                    }
                });
            match spawn_res {
                Ok(handle) => workers.push(handle),
                Err(err) => {
                    queue.close();
                    for worker in workers {
                        let _ = worker.join();
                    }
                    return Err(BlockingError::ThreadSpawnFailed(err.to_string()));
                }
            }
        }

        Ok(Self { queue, workers })
    }

    /// إرسال مهمة حسابية إلى مجمّع المعالج المخصّص واستلام النتيجة عبر `tokio::sync::oneshot`.
    ///
    /// يحجز خانة سعة تحت قفل قصير بلا أي تخصيص كومة (`AllocDelta::ZERO` عند الرفض)،
    /// ثم يخصّص `oneshot::channel` و`Box::new` **خارج** القفل قبل الإدراج السريع في `VecDeque`.
    /// يعيد `Err(BlockingError::Overloaded)` فورًا عند امتلاء الطابور المحدود (سريع دون حجب عامل Tokio).
    pub async fn try_compute<F, R>(&self, f: F) -> Result<R, BlockingError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let mut reservation = self.queue.reserve_slot()?;

        let (reply_tx, reply_rx) = oneshot::channel::<R>();
        let job: CpuJob = Box::new(move || {
            let output = f();
            let _ = reply_tx.send(output);
        });

        let rejected_job = {
            let Ok(mut guard) = self.queue.state.lock() else {
                reservation.disarm();
                drop(job);
                return Err(BlockingError::StatePoisoned);
            };
            reservation.disarm();
            guard.reserved = guard.reserved.saturating_sub(1);
            if guard.closed {
                Some(job)
            } else {
                guard.queue.push_back(job);
                None
            }
        };
        if let Some(job) = rejected_job {
            drop(job);
            return Err(BlockingError::Closed);
        }
        self.queue.available.notify_one();

        reply_rx.await.map_err(|_| BlockingError::WorkerPanicked)
    }

    /// يغلق الطابور أمام المهام الجديدة (تعيد `try_compute` فورًا `Err(BlockingError::Closed)`)
    /// بينما تواصل الخيوط تصريف المهام المقبولة مسبقًا.
    pub fn close(&self) {
        self.queue.close();
    }

    /// إغلاق الطابور والانتظار النظيف لجميع خيوط المعالج داخل `tokio::task::spawn_blocking` دون حجب `Reactor` في Tokio.
    pub async fn shutdown(mut self) {
        self.queue.close();
        let workers = std::mem::take(&mut self.workers);
        if workers.is_empty() {
            return;
        }
        let _ = tokio::task::spawn_blocking(move || {
            for worker in workers {
                let _ = worker.join();
            }
        })
        .await;
    }
}

impl Drop for DedicatedCpuPool {
    fn drop(&mut self) {
        // إغلاق الطابور وفصل مقابض الخيوط دون `worker.join()` المتزامن لتجنب حجب خيوط Tokio عند الخروج المبكر.
        // للانتظار النظيف حتى انتهاء جميع خيوط المعالج استخدم `cpu_pool.shutdown().await`.
        self.queue.close();
        self.workers.clear();
    }
}

#[cfg(test)]
#[path = "blocking_isolation_tests.rs"]
mod tests;
