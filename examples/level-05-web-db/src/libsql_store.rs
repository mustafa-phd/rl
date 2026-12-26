//! الدرس 5.2: قاعدة بيانات `libsql` (محرّك SQLite/Turso) غير متزامنة مدمجة في الذاكرة
//! أو على القرص بوضع `WAL` و`BEGIN IMMEDIATE` باستعلامات معلَّمة (`params![]`)
//! ومعاملات ذرّية تمنع حقن SQL (`SQL Injection`).

use std::path::Path;
use std::sync::Mutex as StdMutex;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use libsql::{Builder, Connection, Database, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};

/// السعة القصوى الافتراضية لمجمع اتصالات الملفات (`FilePool`).
const DEFAULT_FILE_POOL_SIZE: usize = 8;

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
struct FilePool {
    db: Database,
    semaphore: Semaphore,
    idle: StdMutex<Vec<Connection>>,
    #[cfg(test)]
    pragma_setup_count: AtomicUsize,
}

impl FilePool {
    fn new(db: Database, max_connections: usize, initial_conn: Connection) -> Self {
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

    async fn with_conn<T, F>(&self, op: F) -> Result<T, LibsqlError>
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

    async fn open_unpooled_connection(&self) -> Result<Connection, LibsqlError> {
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
    fn pragma_setup_count(&self) -> usize {
        self.pragma_setup_count.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn idle_len(&self) -> usize {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

/// الواجهة الخلفية الداخلية للمخزن لفصل مجمّع اتصالات الملفات عن اتصال الذاكرة المتسلسل.
enum StoreBackend {
    /// قاعدة على القرص: مجمّع محدود من الاتصالات المهيأة مسبقًا (`PRAGMA` تُطبَّق مرة واحدة لكل اتصال).
    File(FilePool),
    /// قاعدة `:memory:` في الذاكرة: اتصال وحيد مهيأ مسبقًا ومُسلسَل عبر `tokio::sync::Mutex`
    /// لأن كل استدعاء جديد لـ `db.connect()` على `:memory:` ينشئ قاعدة بيانات فارغة منفصلة تمامًا.
    InMemory(Mutex<Connection>),
}

/// مخزن `libsql` محلي غير متزامن يفرض المعاملات المربوطة ويعزل كل عملية على اتصال مجمَّع مهيأ مسبقًا
/// في وضع الملفات أو تحت `tokio::sync::Mutex` على اتصال `:memory:` الوحيد في وضع الذاكرة.
pub struct LibsqlStore {
    backend: StoreBackend,
    #[cfg(test)]
    query_count: AtomicUsize,
}

impl LibsqlStore {
    async fn init_schema(conn: &Connection) -> Result<(), LibsqlError> {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL CHECK (length(trim(role)) > 0)
            )",
            (),
        )
        .await?;
        Ok(())
    }

    async fn apply_connection_pragmas(conn: &Connection) -> Result<(), LibsqlError> {
        let mut timeout_rows = conn.query("PRAGMA busy_timeout = 5000", ()).await?;
        let _ = timeout_rows.next().await?;
        conn.execute("PRAGMA foreign_keys = ON", ()).await?;
        conn.execute("PRAGMA synchronous = NORMAL", ()).await?;
        Ok(())
    }

    async fn with_connection<T, F>(&self, op: F) -> Result<T, LibsqlError>
    where
        F: AsyncFnOnce(&Connection) -> Result<T, LibsqlError>,
    {
        #[cfg(test)]
        self.query_count.fetch_add(1, Ordering::Relaxed);
        match &self.backend {
            StoreBackend::File(pool) => pool.with_conn(op).await,
            StoreBackend::InMemory(mutex) => {
                let conn = mutex.lock().await;
                op(&conn).await
            }
        }
    }

    #[cfg(test)]
    pub fn query_count(&self) -> usize {
        self.query_count.load(Ordering::Relaxed)
    }

    async fn execute_batch_in_tx(
        tx: Transaction,
        items: &[(&str, &str)],
    ) -> Result<(), LibsqlError> {
        for (name, role) in items {
            if let Err(err) = tx
                .execute(
                    "INSERT INTO items (name, role) VALUES (?1, ?2)",
                    params![*name, *role],
                )
                .await
            {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// فتح قاعدة بيانات `libsql` محلية في الذاكرة (`:memory:`) وتهيئة المخطط وتفعيل `PRAGMA foreign_keys = ON`.
    ///
    /// ثابت معماري (`:memory:` single-connection invariant):
    /// تبقى قاعدة `:memory:` مربوطة باتصال واحد مهيأ مسبقًا ومحمي بـ `tokio::sync::Mutex`،
    /// لأن فتح اتصال إضافي على `:memory:` ينشئ قاعدة بيانات فارغة مستقلة تمامًا؛ ولذلك يعيد
    /// [`Self::open_connection`] خطأ [`LibsqlError::InMemoryAdditionalConnectionUnsupported`].
    pub async fn open_in_memory() -> Result<Self, LibsqlError> {
        let db = Builder::new_local(":memory:").build().await?;
        let conn = db.connect()?;
        Self::apply_connection_pragmas(&conn).await?;
        Self::init_schema(&conn).await?;
        Ok(Self {
            backend: StoreBackend::InMemory(Mutex::new(conn)),
            #[cfg(test)]
            query_count: AtomicUsize::new(0),
        })
    }

    /// فتح قاعدة بيانات `libsql` على ملف محلي مع مجمّع اتصالات محدود ومهيأ مسبقًا (`FilePool`) وتفعيل:
    /// - `PRAGMA busy_timeout = 5000`
    /// - `PRAGMA foreign_keys = ON`
    /// - `PRAGMA synchronous = NORMAL`
    /// - `PRAGMA journal_mode = WAL`
    pub async fn open_file(path: impl AsRef<Path>) -> Result<Self, LibsqlError> {
        let db = Builder::new_local(path.as_ref()).build().await?;
        let conn = db.connect()?;
        Self::apply_connection_pragmas(&conn).await?;
        let mut wal_rows = conn.query("PRAGMA journal_mode = WAL", ()).await?;
        let _ = wal_rows.next().await?;
        Self::init_schema(&conn).await?;
        Ok(Self {
            backend: StoreBackend::File(FilePool::new(db, DEFAULT_FILE_POOL_SIZE, conn)),
            #[cfg(test)]
            query_count: AtomicUsize::new(0),
        })
    }

    /// فتح اتصال إضافي مستقل (خارج المجمّع) على نفس قاعدة البيانات في وضع الملفات مع تطبيق
    /// `foreign_keys = ON` و `synchronous = NORMAL` و `busy_timeout = 5000`.
    ///
    /// يُعيد خطأً صريحًا عند استدعائه على مخزن `:memory:` لأن كل اتصال جديد ينشئ قاعدة فارغة منفصلة.
    pub async fn open_connection(&self) -> Result<Connection, LibsqlError> {
        match &self.backend {
            StoreBackend::File(pool) => pool.open_unpooled_connection().await,
            StoreBackend::InMemory(_) => Err(LibsqlError::InMemoryAdditionalConnectionUnsupported),
        }
    }

    /// يعيد `true` إذا كان فرض المفاتيح الأجنبية (`PRAGMA foreign_keys`) مفعّلًا (`1`) على الاتصال.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn.query("PRAGMA foreign_keys", ()).await?;
            match rows.next().await? {
                Some(row) => Ok(row.get::<i64>(0)? == 1),
                None => Ok(false),
            }
        })
        .await
    }

    /// يعيد نمط اليومية النشط (`journal_mode`) مثل `"wal"` أو `"memory"`.
    pub async fn journal_mode(&self) -> Result<String, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn.query("PRAGMA journal_mode", ()).await?;
            match rows.next().await? {
                Some(row) => Ok(row.get(0)?),
                None => Ok(String::new()),
            }
        })
        .await
    }

    /// يعيد مهلة الانتظار عند تزاحم الأقفال (`busy_timeout`) بالمللي ثانية.
    pub async fn busy_timeout_ms(&self) -> Result<i64, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn.query("PRAGMA busy_timeout", ()).await?;
            match rows.next().await? {
                Some(row) => Ok(row.get(0)?),
                None => Ok(0),
            }
        })
        .await
    }

    /// إدراج عنصر جديد ذرّيًا باستخدام `INSERT ... RETURNING id` ومعاملات مربوطة (`?1`, `?2`)
    /// على اتصال معزول لكل عملية.
    pub async fn insert_item(&self, name: &str, role: &str) -> Result<i64, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id",
                    params![name, role],
                )
                .await?;
            let row = rows
                .next()
                .await?
                .ok_or(libsql::Error::QueryReturnedNoRows)?;
            Ok(row.get(0)?)
        })
        .await
    }

    fn row_to_item(row: libsql::Row) -> Result<Item, LibsqlError> {
        Ok(Item {
            id: row.get(0)?,
            name: row.get(1)?,
            role: row.get(2)?,
        })
    }

    async fn query_optional_item(
        &self,
        sql: &str,
        params: impl libsql::params::IntoParams,
    ) -> Result<Option<Item>, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn.query(sql, params).await?;
            rows.next().await?.map(Self::row_to_item).transpose()
        })
        .await
    }

    /// إدراج عنصر جديد وإعادة السجل الكامل ([`Item`]) في استعلام ذرّي واحد عبر
    /// `INSERT ... RETURNING id, name, role` دون رحلة قراءة ثانية (`get_by_id`).
    pub async fn insert_item_returning(&self, name: &str, role: &str) -> Result<Item, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id, name, role",
                    params![name, role],
                )
                .await?;
            let row = rows
                .next()
                .await?
                .ok_or(libsql::Error::QueryReturnedNoRows)?;
            Self::row_to_item(row)
        })
        .await
    }

    /// إدراج دفعة عناصر داخل معاملة ذرّية واحدة معزولة (تتراجع بالكامل عند أي خرق للقيد).
    pub async fn insert_batch_atomic(&self, items: &[(&str, &str)]) -> Result<(), LibsqlError> {
        self.with_connection(async |conn| {
            let tx = conn.transaction().await?;
            Self::execute_batch_in_tx(tx, items).await
        })
        .await
    }

    /// إدراج دفعة عناصر داخل معاملة كتابة فورية (`BEGIN IMMEDIATE`) معزولة تحجز قفل الكتابة
    /// منذ البداية لمنع اختناق الترقية (`Write-Upgrade Deadlock`) وتتراجع ذرّيًا عند أي خطأ.
    pub async fn insert_batch_immediate(&self, items: &[(&str, &str)]) -> Result<(), LibsqlError> {
        self.with_connection(async |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .await?;
            Self::execute_batch_in_tx(tx, items).await
        })
        .await
    }

    /// جلب عنصر بالمعرّف باستخدام استعلام معلَّم.
    pub async fn get_by_id(&self, id: i64) -> Result<Option<Item>, LibsqlError> {
        self.query_optional_item(
            "SELECT id, name, role FROM items WHERE id = ?1",
            params![id],
        )
        .await
    }

    /// جلب عنصر بالمعرّف مقيَّدًا بالمالك (`role = ?2`) على مستوى SQL لمنع ثغرة BOLA وتعداد المعرّفات.
    pub async fn get_by_id_for_owner(
        &self,
        id: i64,
        owner: &str,
    ) -> Result<Option<Item>, LibsqlError> {
        self.query_optional_item(
            "SELECT id, name, role FROM items WHERE id = ?1 AND role = ?2",
            params![id, owner],
        )
        .await
    }

    /// فحص جاهزية اتصال قاعدة البيانات بزمن ثابت `O(1)` (`SELECT 1`) دون مسح أي جدول.
    pub async fn ping(&self) -> Result<(), LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn.query("SELECT 1", ()).await?;
            let _ = rows.next().await?;
            Ok(())
        })
        .await
    }

    /// البحث بالاسم باستخدام استعلام معلَّم آمن ضد حقن SQL.
    pub async fn find_by_name(&self, name: &str) -> Result<Option<Item>, LibsqlError> {
        self.query_optional_item(
            "SELECT id, name, role FROM items WHERE name = ?1",
            params![name],
        )
        .await
    }

    /// عدد الصفوف الحالية في جدول `items`.
    pub async fn count_items(&self) -> Result<i64, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn.query("SELECT COUNT(*) FROM items", ()).await?;
            let row = rows.next().await?;
            match row {
                Some(r) => Ok(r.get(0)?),
                None => Ok(0),
            }
        })
        .await
    }

    /// ينشئ جدولَي `users` و`orders` المرتبطَين بمفتاح أجنبي (`FOREIGN KEY`) لتجارب
    /// `INNER JOIN` و`LEFT JOIN` والفهارس B-Tree وإثبات حقن SQL الحقيقي.
    pub async fn init_users_and_orders_schema(&self) -> Result<(), LibsqlError> {
        self.with_connection(async |conn| {
            conn.execute(
                "CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL
                )",
                (),
            )
            .await?;
            conn.execute(
                "CREATE TABLE IF NOT EXISTS orders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    total_cents INTEGER NOT NULL CHECK (total_cents > 0)
                )",
                (),
            )
            .await?;
            Ok(())
        })
        .await
    }

    /// يدرج مستخدمًا في جدول `users` باستخدام استعلام معلَّم ويعيد معرّفه.
    pub async fn insert_user(&self, username: &str, role: &str) -> Result<i64, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "INSERT INTO users (username, role) VALUES (?1, ?2) RETURNING id",
                    params![username, role],
                )
                .await?;
            let row = rows
                .next()
                .await?
                .ok_or(libsql::Error::QueryReturnedNoRows)?;
            Ok(row.get(0)?)
        })
        .await
    }

    /// يدرج طلبًا في جدول `orders` مرتبطًا بمستخدم موجود عبر `FOREIGN KEY`.
    pub async fn insert_order(&self, user_id: i64, total_cents: i64) -> Result<i64, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "INSERT INTO orders (user_id, total_cents) VALUES (?1, ?2) RETURNING id",
                    params![user_id, total_cents],
                )
                .await?;
            let row = rows
                .next()
                .await?
                .ok_or(libsql::Error::QueryReturnedNoRows)?;
            Ok(row.get(0)?)
        })
        .await
    }

    /// يبحث عن المستخدمين بالاسم باستخدام استعلام معلَّم (`?1`) مقاوم لحقن SQL.
    pub async fn find_users_by_username_safe(
        &self,
        username: &str,
    ) -> Result<Vec<UserRow>, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, username, role FROM users WHERE username = ?1 ORDER BY id",
                    params![username],
                )
                .await?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().await? {
                out.push(UserRow {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    role: row.get(2)?,
                });
            }
            Ok(out)
        })
        .await
    }

    /// ينفّذ `INNER JOIN` بين `users` و`orders` لإرجاع المستخدمين الذين لديهم طلبات فقط.
    pub async fn query_user_orders_inner_join(&self) -> Result<Vec<(String, i64)>, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT u.username, o.total_cents
                     FROM users u
                     INNER JOIN orders o ON o.user_id = u.id
                     ORDER BY u.id, o.id",
                    (),
                )
                .await?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().await? {
                out.push((row.get(0)?, row.get(1)?));
            }
            Ok(out)
        })
        .await
    }

    /// ينفّذ `LEFT JOIN` بين `users` و`orders` لإرجاع جميع المستخدمين مع `None` لمن لا طلبات لديه.
    pub async fn query_user_orders_left_join(&self) -> Result<Vec<UserOrderRow>, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT u.username, o.total_cents
                     FROM users u
                     LEFT JOIN orders o ON o.user_id = u.id
                     ORDER BY u.id, o.id",
                    (),
                )
                .await?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().await? {
                out.push(UserOrderRow {
                    username: row.get(0)?,
                    order_total_cents: row.get(1)?,
                });
            }
            Ok(out)
        })
        .await
    }

    /// ينشئ فهرس B-Tree على عمود `orders(user_id)` لتحويل المسح الكامل (`SCAN`) إلى بحث بالفهرس (`SEARCH`).
    pub async fn create_orders_user_index(&self) -> Result<(), LibsqlError> {
        self.with_connection(async |conn| {
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_orders_user_id ON orders(user_id)",
                (),
            )
            .await?;
            Ok(())
        })
        .await
    }

    /// يعيد تفاصيل خطة التنفيذ (`EXPLAIN QUERY PLAN`) لاستعلام البحث عن طلبات مستخدم عبر `user_id`.
    pub async fn explain_orders_by_user_plan(&self) -> Result<Vec<String>, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "EXPLAIN QUERY PLAN SELECT id, total_cents FROM orders WHERE user_id = ?1",
                    params![1i64],
                )
                .await?;
            let mut details = Vec::new();
            while let Some(row) = rows.next().await? {
                details.push(row.get::<String>(3)?);
            }
            Ok(details)
        })
        .await
    }

    /// يدرج مستخدمًا وطلبًا أوليًا في معاملة ذرّية واحدة (`BEGIN` / `COMMIT` أو `ROLLBACK` عند الفشل).
    pub async fn create_user_with_order_atomic(
        &self,
        username: &str,
        role: &str,
        total_cents: i64,
    ) -> Result<(i64, i64), LibsqlError> {
        self.with_connection(async |conn| {
            let tx = conn.transaction().await?;
            let user_id: i64 = match tx
                .query(
                    "INSERT INTO users (username, role) VALUES (?1, ?2) RETURNING id",
                    params![username, role],
                )
                .await
            {
                Ok(mut rows) => match rows.next().await? {
                    Some(row) => row.get(0)?,
                    None => {
                        let _ = tx.rollback().await;
                        return Err(libsql::Error::QueryReturnedNoRows.into());
                    }
                },
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err.into());
                }
            };

            let order_id: i64 = match tx
                .query(
                    "INSERT INTO orders (user_id, total_cents) VALUES (?1, ?2) RETURNING id",
                    params![user_id, total_cents],
                )
                .await
            {
                Ok(mut rows) => match rows.next().await? {
                    Some(row) => row.get(0)?,
                    None => {
                        let _ = tx.rollback().await;
                        return Err(libsql::Error::QueryReturnedNoRows.into());
                    }
                },
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err.into());
                }
            };

            tx.commit().await?;
            Ok((user_id, order_id))
        })
        .await
    }
}

#[cfg(test)]
mod tests;
