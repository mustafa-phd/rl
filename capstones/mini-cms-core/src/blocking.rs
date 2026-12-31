//! Cancellation-safe bounded `spawn_blocking` executor.
//!
//! Acquires an [`OwnedSemaphorePermit`](tokio::sync::OwnedSemaphorePermit) via
//! [`Semaphore::acquire_owned`] and moves it into the `tokio::task::spawn_blocking` closure.
//! If the outer HTTP request future is dropped on timeout or client disconnect, the permit
//! stays held until the blocking closure actually finishes, preventing blocking-pool exhaustion.

use std::borrow::Cow;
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
        self.semaphore.available_permits()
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
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| CmsError::Internal(Cow::Owned(format!("{label} pool closed"))))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("{label} task failed: {err}"))))
    }
}
