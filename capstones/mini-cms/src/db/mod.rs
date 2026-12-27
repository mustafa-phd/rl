//! Database layer (`libsql` / SQLite) for `mini-cms` — Stage 1 starter stubs.
//!
//! Implement WAL-backed serialized writer + bounded reader pool, idempotent migrations,
//! append-only revisions, optimistic locking, and slug redirects.

pub mod content;
pub mod models;
pub mod users_media;

use std::path::Path;

pub use self::models::{
    AuditLogRecord, ContentKind, ContentRecord, ContentStatus, MediaRecord, RevisionRecord, Slug,
    SlugLookup, UserRecord,
};
use crate::error::CmsError;

/// Async `libsql` store for the Mini CMS capstone.
///
/// Stage 1: wire a serialized writer connection (`Arc<tokio::sync::Mutex<Connection>>`)
/// and a bounded WAL reader pool (`PRAGMA query_only = ON`, `busy_timeout = 5000`,
/// `foreign_keys = ON`) for on-disk databases.
#[derive(Debug)]
pub struct CmsStore {
    _private: (),
}

impl CmsStore {
    /// Opens an in-memory SQLite database via `libsql` and runs all migrations.
    pub async fn open_in_memory() -> Result<Self, CmsError> {
        todo!("Stage 1: open in-memory libsql database, enable foreign_keys, and run migrations")
    }

    /// Opens an on-disk SQLite database in WAL mode with a serialized writer and bounded reader pool.
    pub async fn open_file(path: impl AsRef<Path>) -> Result<Self, CmsError> {
        let _ = path;
        todo!("Stage 1: open WAL-mode libsql database with bounded read-only reader pool")
    }

    /// Applies embedded SQL migrations idempotently inside `BEGIN IMMEDIATE` transactions.
    pub async fn run_migrations(&self) -> Result<Vec<i64>, CmsError> {
        todo!("Stage 1: apply embedded migrations idempotently and return newly applied versions")
    }

    /// Returns whether `PRAGMA foreign_keys` is enabled on the writer connection.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, CmsError> {
        todo!("Stage 1: query PRAGMA foreign_keys")
    }

    /// Returns the sorted list of applied migration version numbers.
    pub async fn applied_migrations(&self) -> Result<Vec<i64>, CmsError> {
        todo!("Stage 1: query schema_migrations versions")
    }

    /// Returns the number of pooled read-only WAL connections (`1` for in-memory stores).
    pub fn reader_pool_size(&self) -> usize {
        todo!("Stage 1: return WAL reader pool size")
    }
}
