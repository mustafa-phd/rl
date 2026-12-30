//! Cancellation-safe bounded `spawn_blocking` executor — Stage 5 starter module.
//!
//! Stage 5: acquire an [`OwnedSemaphorePermit`](tokio::sync::OwnedSemaphorePermit) via
//! `Arc::clone(&self.semaphore).acquire_owned().await` and move `let _permit = permit;`
//! into `tokio::task::spawn_blocking` so cancelling or timing out the outer request future
//! cannot release the permit before the blocking closure finishes.

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::error::CmsError;

/// Bounded executor for CPU-intensive or blocking work offloaded to Tokio's blocking pool.
///
/// Wrapping [`Arc<Semaphore>`] privately guarantees callers cannot acquire a borrowed
/// `SemaphorePermit` across a `spawn_blocking` boundary.
#[derive(Clone, Debug)]
pub struct BoundedBlockingExecutor {
    semaphore: Arc<Semaphore>,
}

impl BoundedBlockingExecutor {
    /// Creates an executor allowing at most `max_concurrent` (clamped to `>= 1`) blocking
    /// closures to run concurrently.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    /// Returns the number of currently available concurrency permits.
    pub fn available_permits(&self) -> usize {
        let _ = &self.semaphore;
        todo!("Stage 5: return self.semaphore.available_permits()")
    }

    /// Closes the underlying semaphore so pending and future blocking tasks fail immediately.
    pub fn close(&self) {
        self.semaphore.close();
    }

    /// Runs `f` on Tokio's blocking thread pool while holding an owned semaphore permit for the
    /// full lifetime of the blocking closure, even if the outer future is cancelled.
    pub async fn run_blocking<F, R>(&self, label: &'static str, f: F) -> Result<R, CmsError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let _ = (&self.semaphore, label, f);
        todo!(
            "المرحلة 5: احصل على OwnedSemaphorePermit عبر Arc::clone(&self.semaphore).acquire_owned().await \
             ثم انقله (let _permit = permit;) إلى داخل tokio::task::spawn_blocking حتى لا يؤدّي إلغاء \
             المستقبل الخارجي عند انقطاع العميل أو انتهاء المهلة إلى تحرير التصريح مبكرًا واستنزاف مسبح الخيوط الحاجزة"
        )
    }
}
