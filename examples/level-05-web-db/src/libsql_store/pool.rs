use std::sync::Mutex as StdMutex;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use libsql::{Connection, Database};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Semaphore, SemaphorePermit};

use super::LibsqlStore;

/// السعة القصوى الافتراضية لمجمع اتصالات الملفات (`FilePool`).
pub(super) const DEFAULT_FILE_POOL_SIZE: usize = 8;

/// سجل عنصر مخزّن في جدول `items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: i64,
    pub name: String,
    pub role: String,
}

/// سجل مستخدم في جدول `users` للعلاقات المرجعية (`JOIN`) وإثبات حقن SQL العملي.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub role: String,
}

/// صف ناتج عن ربط `LEFT JOIN` بين جدولَي `users` و`orders`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserOrderRow {
    pub username: String,
    pub order_total_cents: Option<i64>,
}

/// أخطاء طبقة التخزين العلائقي عبر `libsql`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LibsqlError {
    #[error("libsql error: {0}")]
    Db(#[from] libsql::Error),
    #[error(
        "cannot open an additional connection on an in-memory (:memory:) store; each :memory: connect() creates a separate empty database"
    )]
    InMemoryAdditionalConnectionUnsupported,
    #[error("file connection pool has been closed")]
    PoolClosed,
}

/// مجمّع اتصالات محدود لوضع الملفات يطبّق إعدادات `PRAGMA` مرة واحدة عند إنشاء كل اتصال
/// ويدير الاتصالات بنطاق RAII خالٍ من الهلع (`FilePool::with_conn`) بحيث يعود الاتصال السليم
/// للمجمّع ويُسقَط أي اتصال ملوّث أو مُلغى قبل تحرير `SemaphorePermit`.
pub(super) struct FilePool {
    db: Database,
    pub(super) semaphore: Semaphore,
    idle: StdMutex<Vec<Connection>>,
    #[cfg(test)]
    pragma_setup_count: AtomicUsize,
}

impl FilePool {
    pub(super) fn new(db: Database, max_connections: usize, initial_conn: Connection) -> Self {
        let capacity = max_connections.max(1);
        let mut idle = Vec::with_capacity(capacity);
        idle.push(initial_conn);
        Self {
            db,
            semaphore: Semaphore::new(capacity),
            idle: StdMutex::new(idle),
            #[cfg(test)]
            pragma_setup_count: AtomicUsize::new(1),
        }
    }

    pub(super) async fn with_conn<T, F>(&self, op: F) -> Result<T, LibsqlError>
    where
        F: AsyncFnOnce(&Connection) -> Result<T, LibsqlError>,
    {
        let _permit: SemaphorePermit<'_> = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| LibsqlError::PoolClosed)?;

        let reused = self
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();

        let conn = match reused {
            Some(conn) => conn,
            None => {
                let conn = self.db.connect()?;
                LibsqlStore::apply_connection_pragmas(&conn).await?;
                #[cfg(test)]
                self.pragma_setup_count.fetch_add(1, Ordering::Relaxed);
                conn
            }
        };

        let result = op(&conn).await;
        if result.is_ok() && conn.is_autocommit() {
            self.return_connection(conn);
        }
        // عند الفشل أو بقاء معاملة مفتوحة أو الهلع أو إلغاء المهمة:
        // يُسقَط `conn` قبل `_permit` (بترتيب الإعلان العكسي) قبل تحرير خانة السيمافور.
        result
    }

    pub(super) async fn open_unpooled_connection(&self) -> Result<Connection, LibsqlError> {
        let conn = self.db.connect()?;
        LibsqlStore::apply_connection_pragmas(&conn).await?;
        Ok(conn)
    }

    fn return_connection(&self, conn: Connection) {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(conn);
    }

    #[cfg(test)]
    pub(super) fn pragma_setup_count(&self) -> usize {
        self.pragma_setup_count.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn idle_len(&self) -> usize {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}
