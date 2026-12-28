//! Crate-internal shared helpers for `mini-cms-reference`:
//! - [`FileCleanupGuard`]: unified RAII file-cleanup guard with async Tokio runtime removal
//!   and synchronous fallback when no runtime is active.
//! - [`sha256_hex`]: canonical lowercase SHA-256 hex digest helper.
//! - [`current_unix_secs_u64`] / [`current_unix_secs_i64`]: canonical fail-closed Unix
//!   timestamp helpers backed by `ttl_store::SystemClock`.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use ttl_store::{Clock, SystemClock};

use crate::error::CmsError;

/// Schedules asynchronous file removal on the active Tokio runtime when called inside
/// an async context, falling back to synchronous removal only when no runtime is active.
fn remove_file_best_effort(path: PathBuf) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = tokio::fs::remove_file(path).await;
        });
    } else {
        let _ = std::fs::remove_file(path);
    }
}

/// Unified RAII cleanup guard that removes an uncommitted or rolled-back file on `Drop`
/// (including async task cancellation) unless explicitly disarmed via [`Self::disarm`].
pub(crate) struct FileCleanupGuard {
    path: Option<PathBuf>,
}

impl FileCleanupGuard {
    /// Arms a new cleanup guard for `path`.
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// Returns the guarded path while still armed, or `None` once disarmed.
    pub(crate) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Disarms the guard so dropping it leaves the file on disk intact.
    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            remove_file_best_effort(path);
        }
    }
}

/// Computes the canonical lowercase 64-character hex SHA-256 digest of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    token_primitives::hex_encode(&Sha256::digest(data))
}

/// Returns the current Unix timestamp in seconds (`u64`), failing closed on clock errors.
pub(crate) fn current_unix_secs_u64() -> Result<u64, CmsError> {
    unix_secs_u64_from_clock(&SystemClock)
}

/// Returns the current Unix timestamp in seconds (`i64`), failing closed on clock errors
/// or timestamps exceeding `i64::MAX`.
pub(crate) fn current_unix_secs_i64() -> Result<i64, CmsError> {
    unix_secs_i64_from_clock(&SystemClock)
}

pub(crate) fn unix_secs_u64_from_clock(clock: &impl Clock) -> Result<u64, CmsError> {
    clock
        .now_unix_secs()
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("system clock unavailable: {err}"))))
}

pub(crate) fn unix_secs_i64_from_clock(clock: &impl Clock) -> Result<i64, CmsError> {
    let secs = unix_secs_u64_from_clock(clock)?;
    i64::try_from(secs)
        .map_err(|_| CmsError::Internal(Cow::Borrowed("system clock timestamp exceeds i64::MAX")))
}

#[cfg(test)]
mod tests {
    use ttl_store::{ClockError, FailingClock, FixedClock};

    use super::{
        FileCleanupGuard, current_unix_secs_i64, current_unix_secs_u64, sha256_hex,
        unix_secs_i64_from_clock, unix_secs_u64_from_clock,
    };
    use crate::error::CmsError;

    #[test]
    fn sha256_hex_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn file_cleanup_guard_sync_drop_removes_file_unless_disarmed() {
        let dir = tempfile::tempdir().unwrap();
        let doomed = dir.path().join("doomed.tmp");
        std::fs::write(&doomed, b"temp").unwrap();
        {
            let guard = FileCleanupGuard::new(doomed.clone());
            assert_eq!(guard.path(), Some(doomed.as_path()));
        }
        assert!(
            !doomed.exists(),
            "armed FileCleanupGuard must remove file on sync drop"
        );

        let kept = dir.path().join("kept.tmp");
        std::fs::write(&kept, b"keep").unwrap();
        {
            let mut guard = FileCleanupGuard::new(kept.clone());
            guard.disarm();
            assert_eq!(guard.path(), None);
        }
        assert!(
            kept.exists(),
            "disarmed FileCleanupGuard must preserve file on drop"
        );
    }

    #[tokio::test]
    async fn file_cleanup_guard_async_drop_removes_file_on_tokio_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let doomed = dir.path().join("async-doomed.tmp");
        tokio::fs::write(&doomed, b"temp").await.unwrap();
        {
            let _guard = FileCleanupGuard::new(doomed.clone());
        }

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while doomed.exists() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            !doomed.exists(),
            "armed FileCleanupGuard must asynchronously remove file inside Tokio runtime"
        );
    }

    #[test]
    fn unix_secs_helpers_fail_closed_on_clock_errors_and_overflow() {
        let failing = FailingClock::new(ClockError::BeforeUnixEpoch);
        assert!(matches!(
            unix_secs_u64_from_clock(&failing),
            Err(CmsError::Internal(_))
        ));
        assert!(matches!(
            unix_secs_i64_from_clock(&failing),
            Err(CmsError::Internal(_))
        ));

        let overflow = FixedClock::new(u64::MAX);
        assert_eq!(unix_secs_u64_from_clock(&overflow).unwrap(), u64::MAX);
        assert!(matches!(
            unix_secs_i64_from_clock(&overflow),
            Err(CmsError::Internal(_))
        ));

        assert!(current_unix_secs_u64().unwrap() > 0);
        assert!(current_unix_secs_i64().unwrap() > 0);
    }
}
