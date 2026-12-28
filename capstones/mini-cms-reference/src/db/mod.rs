//! Stage 1: Async `libsql` (Turso/SQLite) storage, idempotent SQL migrations,
//! serialized writer + bounded WAL reader pool, append-only revisions, optimistic locking
//! (`version` / `ETag`), `slug_redirects`, users, media metadata, and append-only `audit_logs`.

mod content;
mod models;
mod users_media;

use std::borrow::Cow;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use libsql::{Builder, Connection, Database, TransactionBehavior, params};
use tokio::sync::{Mutex, MutexGuard};
use ttl_store::{Clock, SystemClock};

use crate::error::CmsError;

pub use self::models::{
    AuditLogRecord, ContentKind, ContentRecord, ContentStatus, MediaRecord, RevisionRecord, Slug,
    SlugLookup, UserRecord,
};

/// Default number of read-only WAL connections in the file-backed reader pool.
pub const DEFAULT_WAL_READER_POOL_SIZE: usize = 4;

/// Embedded SQL migrations executed in ascending version order.
const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "0001_initial_schema",
        include_str!("../../migrations/0001_initial_schema.sql"),
    ),
    (
        2,
        "0002_users_media_audit",
        include_str!("../../migrations/0002_users_media_audit.sql"),
    ),
];

enum ReaderPool {
    InMemory,
    WalPool {
        conns: Vec<Mutex<Connection>>,
        next: AtomicUsize,
    },
}

/// Async `libsql` store for Mini-CMS with a serialized writer connection and a bounded
/// WAL read-only connection pool for file-backed databases.
pub struct CmsStore {
    _db: Database,
    writer: Mutex<Connection>,
    readers: ReaderPool,
}

impl CmsStore {
    /// Opens an in-memory `libsql` database, enables `PRAGMA foreign_keys = ON`,
    /// and runs all pending SQL migrations.
    pub async fn open_in_memory() -> Result<Self, CmsError> {
        let db = Builder::new_local(":memory:").build().await?;
        let conn = db.connect()?;
        Self::apply_writer_pragmas(&conn, false).await?;
        let store = Self {
            _db: db,
            writer: Mutex::new(conn),
            readers: ReaderPool::InMemory,
        };
        store.run_migrations().await?;
        Ok(store)
    }

    /// Opens an on-disk `libsql` database with `WAL`, `foreign_keys = ON`,
    /// `synchronous = NORMAL`, `busy_timeout = 5000`, and a bounded pool of
    /// `PRAGMA query_only = ON` reader connections, then runs migrations.
    pub async fn open_file(path: impl AsRef<Path>) -> Result<Self, CmsError> {
        let db = Builder::new_local(path.as_ref()).build().await?;
        let writer = db.connect()?;
        Self::apply_writer_pragmas(&writer, true).await?;

        let mut reader_conns = Vec::with_capacity(DEFAULT_WAL_READER_POOL_SIZE);
        for _ in 0..DEFAULT_WAL_READER_POOL_SIZE {
            let reader = db.connect()?;
            Self::apply_reader_pragmas(&reader).await?;
            reader_conns.push(Mutex::new(reader));
        }

        let store = Self {
            _db: db,
            writer: Mutex::new(writer),
            readers: ReaderPool::WalPool {
                conns: reader_conns,
                next: AtomicUsize::new(0),
            },
        };
        store.run_migrations().await?;
        Ok(store)
    }

    async fn apply_writer_pragmas(conn: &Connection, enable_wal: bool) -> Result<(), CmsError> {
        let mut timeout_rows = conn.query("PRAGMA busy_timeout = 5000", ()).await?;
        let _ = timeout_rows.next().await?;
        conn.execute("PRAGMA foreign_keys = ON", ()).await?;
        conn.execute("PRAGMA synchronous = NORMAL", ()).await?;
        if enable_wal {
            let mut wal_rows = conn.query("PRAGMA journal_mode = WAL", ()).await?;
            let _ = wal_rows.next().await?;
        }
        Ok(())
    }

    async fn apply_reader_pragmas(conn: &Connection) -> Result<(), CmsError> {
        let mut timeout_rows = conn.query("PRAGMA busy_timeout = 5000", ()).await?;
        let _ = timeout_rows.next().await?;
        conn.execute("PRAGMA foreign_keys = ON", ()).await?;
        conn.execute("PRAGMA query_only = ON", ()).await?;
        Ok(())
    }

    pub(super) async fn lock_writer(&self) -> MutexGuard<'_, Connection> {
        self.writer.lock().await
    }

    pub(super) async fn lock_reader(&self) -> MutexGuard<'_, Connection> {
        match &self.readers {
            ReaderPool::InMemory => self.writer.lock().await,
            ReaderPool::WalPool { conns, next } => {
                let idx = next.fetch_add(1, Ordering::Relaxed) % conns.len();
                conns[idx].lock().await
            }
        }
    }

    /// Returns the number of concurrent reader connections (`1` for in-memory, pool size for WAL file).
    pub fn reader_pool_size(&self) -> usize {
        match &self.readers {
            ReaderPool::InMemory => 1,
            ReaderPool::WalPool { conns, .. } => conns.len(),
        }
    }

    /// Applies all unapplied SQL migrations idempotently, recording them in `schema_migrations`.
    pub async fn run_migrations(&self) -> Result<Vec<i64>, CmsError> {
        let conn = self.lock_writer().await;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY,
                name       TEXT NOT NULL,
                applied_at INTEGER NOT NULL
            )",
            (),
        )
        .await?;

        let mut newly_applied = Vec::new();
        for &(version, name, sql) in MIGRATIONS {
            let mut rows = conn
                .query(
                    "SELECT 1 FROM schema_migrations WHERE version = ?1",
                    params![version],
                )
                .await?;
            if rows.next().await?.is_some() {
                continue;
            }
            drop(rows);

            let now = current_unix_secs()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .await?;
            if let Err(err) = tx.execute_batch(sql).await {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
            if let Err(err) = tx
                .execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                    params![version, name, now],
                )
                .await
            {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
            tx.commit().await?;
            newly_applied.push(version);
        }
        Ok(newly_applied)
    }

    /// Returns the list of applied migration versions in ascending order.
    pub async fn applied_migrations(&self) -> Result<Vec<i64>, CmsError> {
        let conn = self.lock_reader().await;
        let mut rows = conn
            .query(
                "SELECT version FROM schema_migrations ORDER BY version ASC",
                (),
            )
            .await?;
        let mut versions = Vec::new();
        while let Some(row) = rows.next().await? {
            versions.push(row.get::<i64>(0)?);
        }
        Ok(versions)
    }

    /// Returns `true` if `PRAGMA foreign_keys` is enabled on the connection.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, CmsError> {
        let conn = self.lock_reader().await;
        let mut rows = conn.query("PRAGMA foreign_keys", ()).await?;
        match rows.next().await? {
            Some(row) => Ok(row.get::<i64>(0)? == 1),
            None => Ok(false),
        }
    }

    /// Lightweight readiness probe (`SELECT 1`).
    pub async fn ping(&self) -> Result<(), CmsError> {
        let conn = self.lock_reader().await;
        let mut rows = conn.query("SELECT 1", ()).await?;
        let _ = rows.next().await?;
        Ok(())
    }

    /// Validates a URL slug (lowercase ASCII letters, digits, single hyphens; non-empty; `<= 120` chars).
    pub fn validate_slug(slug: &str) -> Result<(), CmsError> {
        models::validate_slug_str(slug)
    }
}

pub(super) fn map_unique_error(err: libsql::Error, conflict_msg: &'static str) -> CmsError {
    let text = err.to_string();
    if text.contains("UNIQUE constraint failed") {
        CmsError::Conflict(Cow::Borrowed(conflict_msg))
    } else {
        CmsError::Database(err)
    }
}

/// Generates a prefixed CSPRNG hex identifier (128 bits of entropy).
pub fn generate_random_id(prefix: &str) -> Result<String, CmsError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}"))))?;
    let mut hex = String::with_capacity(prefix.len() + 1 + 32);
    hex.push_str(prefix);
    hex.push('_');
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Returns current Unix timestamp in seconds, failing closed on system clock errors.
pub fn current_unix_secs() -> Result<i64, CmsError> {
    unix_secs_from_clock(&SystemClock)
}

fn unix_secs_from_clock(clock: &impl Clock) -> Result<i64, CmsError> {
    let secs = clock.now_unix_secs().map_err(|err| {
        CmsError::Internal(Cow::Owned(format!("system clock unavailable: {err}")))
    })?;
    i64::try_from(secs)
        .map_err(|_| CmsError::Internal(Cow::Borrowed("system clock timestamp exceeds i64::MAX")))
}

#[cfg(test)]
mod tests {
    use ttl_store::{ClockError, FailingClock, FixedClock};

    use super::{current_unix_secs, unix_secs_from_clock};
    use crate::error::CmsError;

    #[test]
    fn current_unix_secs_propagates_clock_errors_as_internal() {
        let failing = FailingClock::new(ClockError::BeforeUnixEpoch);
        assert!(matches!(
            unix_secs_from_clock(&failing),
            Err(CmsError::Internal(_))
        ));

        let unavailable = FailingClock::new(ClockError::Unavailable);
        assert!(matches!(
            unix_secs_from_clock(&unavailable),
            Err(CmsError::Internal(_))
        ));

        let overflow = FixedClock::new(u64::MAX);
        assert!(matches!(
            unix_secs_from_clock(&overflow),
            Err(CmsError::Internal(_))
        ));

        let fixed = FixedClock::new(1_700_000_000);
        assert_eq!(unix_secs_from_clock(&fixed).unwrap(), 1_700_000_000);
        assert!(current_unix_secs().unwrap() > 0);
    }
}
