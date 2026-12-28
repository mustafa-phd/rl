//! الدرس 5.2: تخزين KV/ACID مدمج بـ Rust نقي عبر `redb` (`TableDefinition` و B-Tree).

use std::path::Path;

use redb::{Database, ReadableTableMetadata, TableDefinition};
use thiserror::Error;

/// تعريف جدول تدقيق مقيّد بالأنواع (مفتاح `u64` -> قيمة `&str`).
pub const AUDIT_TABLE: TableDefinition<u64, &str> = TableDefinition::new("audit_log");

/// أخطاء طبقة تخزين `redb` (تُغلف داخل `Box` لتقليص حجم `Result` على المكدس).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum KvError {
    #[error("redb database error: {0}")]
    Database(Box<redb::DatabaseError>),
    #[error("redb transaction error: {0}")]
    Transaction(Box<redb::TransactionError>),
    #[error("redb table error: {0}")]
    Table(Box<redb::TableError>),
    #[error("redb storage error: {0}")]
    Storage(Box<redb::StorageError>),
    #[error("redb commit error: {0}")]
    Commit(Box<redb::CommitError>),
}

impl From<redb::DatabaseError> for KvError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Database(Box::new(err))
    }
}

impl From<redb::TransactionError> for KvError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Transaction(Box::new(err))
    }
}

impl From<redb::TableError> for KvError {
    fn from(err: redb::TableError) -> Self {
        Self::Table(Box::new(err))
    }
}

impl From<redb::StorageError> for KvError {
    fn from(err: redb::StorageError) -> Self {
        Self::Storage(Box::new(err))
    }
}

impl From<redb::CommitError> for KvError {
    fn from(err: redb::CommitError) -> Self {
        Self::Commit(Box::new(err))
    }
}

/// مخزن سجل تدقيق بـ `redb` يوفّر معاملات قراءة/كتابة ذرّية (ACID).
pub struct RedbAuditStore {
    db: Database,
}

impl RedbAuditStore {
    /// إنشاء أو فتح قاعدة بيانات `redb` في المسار المحدد وتهيئة جدول التدقيق.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, KvError> {
        let db = Database::create(path)?;
        let write_txn = db.begin_write()?;
        {
            let _table = write_txn.open_table(AUDIT_TABLE)?;
        }
        write_txn.commit()?;
        Ok(Self { db })
    }

    /// كتابة سجل تدقيق داخل معاملة ACID معتمدة (`begin_write` + `commit`).
    pub fn put(&self, seq: u64, event: &str) -> Result<(), KvError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(AUDIT_TABLE)?;
            table.insert(seq, event)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// قراءة سجل تدقيق عبر معاملة قراءة متسقة (`begin_read`).
    pub fn get(&self, seq: u64) -> Result<Option<String>, KvError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(AUDIT_TABLE)?;
        Ok(table.get(seq)?.map(|guard| guard.value().to_string()))
    }

    /// عدد السجلات المخزّنة حاليًا في الجدول.
    pub fn count(&self) -> Result<u64, KvError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(AUDIT_TABLE)?;
        Ok(table.len()?)
    }

    /// مرجع داخلي لاختبار التراجع التلقائي عند عدم استدعاء `commit()`.
    pub fn database(&self) -> &Database {
        &self.db
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redb_acid_write_commit_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("audit.redb");
        let store = RedbAuditStore::create(&db_path).unwrap();

        assert_eq!(store.count().unwrap(), 0);
        store.put(1, "user.created").unwrap();
        store.put(2, "policy.verified").unwrap();

        assert_eq!(store.get(1).unwrap().as_deref(), Some("user.created"));
        assert_eq!(store.get(2).unwrap().as_deref(), Some("policy.verified"));
        assert_eq!(store.get(99).unwrap(), None);
        assert_eq!(store.count().unwrap(), 2);
    }

    #[test]
    fn redb_uncommitted_transaction_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("rollback.redb");
        let store = RedbAuditStore::create(&db_path).unwrap();
        store.put(1, "committed").unwrap();

        // فتح معاملة كتابة ثم إسقاطها دون commit() -> تراجع تلقائي (ACID Atomicity)
        {
            let write_txn = store.database().begin_write().unwrap();
            {
                let mut table = write_txn.open_table(AUDIT_TABLE).unwrap();
                table.insert(2, "uncommitted").unwrap();
            }
            drop(write_txn);
        }

        assert_eq!(store.get(1).unwrap().as_deref(), Some("committed"));
        assert_eq!(store.get(2).unwrap(), None);
        assert_eq!(store.count().unwrap(), 1);
    }
}
