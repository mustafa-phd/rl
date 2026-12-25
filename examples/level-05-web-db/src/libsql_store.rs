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
            Ok(Item {
                id: row.get(0)?,
                name: row.get(1)?,
                role: row.get(2)?,
            })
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
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, name, role FROM items WHERE id = ?1",
                    params![id],
                )
                .await?;
            match rows.next().await? {
                Some(row) => Ok(Some(Item {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    role: row.get(2)?,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// جلب عنصر بالمعرّف مقيَّدًا بالمالك (`role = ?2`) على مستوى SQL لمنع ثغرة BOLA وتعداد المعرّفات.
    pub async fn get_by_id_for_owner(
        &self,
        id: i64,
        owner: &str,
    ) -> Result<Option<Item>, LibsqlError> {
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, name, role FROM items WHERE id = ?1 AND role = ?2",
                    params![id, owner],
                )
                .await?;
            match rows.next().await? {
                Some(row) => Ok(Some(Item {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    role: row.get(2)?,
                })),
                None => Ok(None),
            }
        })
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
        self.with_connection(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, name, role FROM items WHERE name = ?1",
                    params![name],
                )
                .await?;
            match rows.next().await? {
                Some(row) => Ok(Some(Item {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    role: row.get(2)?,
                })),
                None => Ok(None),
            }
        })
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
mod tests {
    use super::*;

    #[tokio::test]
    async fn insert_item_returning_fetches_full_row_in_single_query() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        assert_eq!(store.query_count(), 0);

        let inserted = store
            .insert_item_returning("nour", "staff-engineer")
            .await
            .unwrap();
        assert_eq!(store.query_count(), 1);
        assert!(inserted.id > 0);
        assert_eq!(inserted.name, "nour");
        assert_eq!(inserted.role, "staff-engineer");

        // خرق قيد UNIQUE يُرفض صراحةً دون إدراج صف مكرر
        assert!(
            store
                .insert_item_returning("nour", "duplicate")
                .await
                .is_err()
        );
        assert_eq!(store.get_by_id(inserted.id).await.unwrap(), Some(inserted));
    }

    #[tokio::test]
    async fn crud_operations_work_in_memory() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        let id = store.insert_item("tariq", "principal").await.unwrap();
        let fetched = store.get_by_id(id).await.unwrap().unwrap();

        assert_eq!(fetched.id, id);
        assert_eq!(fetched.name, "tariq");
        assert_eq!(fetched.role, "principal");
        assert_eq!(store.find_by_name("tariq").await.unwrap(), Some(fetched));
        assert_eq!(store.count_items().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn parameterized_queries_neutralize_sql_injection() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        store.insert_item("admin", "owner").await.unwrap();

        // محاولة تجاوز شرط WHERE عبر حقن SQL
        let bypass = store.find_by_name("' OR '1'='1").await.unwrap();
        assert!(bypass.is_none());

        // محاولة إسقاط الجدول عبر حقن SQL
        let drop_attempt = store.find_by_name("'; DROP TABLE items; --").await.unwrap();
        assert!(drop_attempt.is_none());

        // الجدول ما زال سليمًا والبيانات محفوظة
        assert_eq!(store.count_items().await.unwrap(), 1);
        assert_eq!(
            store.find_by_name("admin").await.unwrap().map(|i| i.role),
            Some("owner".into())
        );
    }

    #[tokio::test]
    async fn transaction_rolls_back_on_constraint_violation() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        store.insert_item("alice", "engineer").await.unwrap();

        // العنصر الثاني يخرق قيد UNIQUE على العمود name -> تتراجع المعاملة بالكامل
        let err = store
            .insert_batch_atomic(&[("bob", "reviewer"), ("alice", "duplicate")])
            .await;
        assert!(err.is_err());

        // لم يُحفظ "bob" لأن المعاملة تراجعت ذرّيًا
        assert!(store.find_by_name("bob").await.unwrap().is_none());
        assert_eq!(store.count_items().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn file_backed_store_enables_wal_busy_timeout_and_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("level05_wal.db");

        {
            let store = LibsqlStore::open_file(&db_path).await.unwrap();
            assert_eq!(store.journal_mode().await.unwrap().to_lowercase(), "wal");
            assert_eq!(store.busy_timeout_ms().await.unwrap(), 5000);
            store.insert_item("layla", "sre").await.unwrap();
            assert_eq!(store.count_items().await.unwrap(), 1);
        }

        // إعادة فتح نفس الملف تثبت بقاء البيانات ونمط WAL على القرص.
        let reopened = LibsqlStore::open_file(&db_path).await.unwrap();
        assert_eq!(reopened.journal_mode().await.unwrap().to_lowercase(), "wal");
        assert_eq!(reopened.busy_timeout_ms().await.unwrap(), 5000);
        let item = reopened.find_by_name("layla").await.unwrap().unwrap();
        assert_eq!(item.role, "sre");
        assert_eq!(reopened.count_items().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn wal_mode_allows_concurrent_readers_during_active_write_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("level05_concurrent.db");

        let store = LibsqlStore::open_file(&db_path).await.unwrap();
        store.insert_item("initial", "admin").await.unwrap();

        let writer_conn = store.open_connection().await.unwrap();
        let reader_conn = store.open_connection().await.unwrap();

        // يبدأ الكاتب معاملة BEGIN IMMEDIATE ويدرج صفًا غير مُعتَمد بعد.
        let tx = writer_conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await
            .unwrap();
        tx.execute(
            "INSERT INTO items (name, role) VALUES (?1, ?2)",
            params!["pending_writer", "engineer"],
        )
        .await
        .unwrap();

        // أثناء احتفاظ الكاتب بقفل الكتابة، يقرأ القارئ المتزامن اللقطة المعتمدة فورًا دون حجب!
        let count_during_write: i64 = {
            let mut rows = reader_conn
                .query("SELECT COUNT(*) FROM items", ())
                .await
                .unwrap();
            rows.next().await.unwrap().unwrap().get(0).unwrap()
        };
        assert_eq!(count_during_write, 1);

        // بعد الاعتماد (commit) يرى القارئ الصف الجديد.
        tx.commit().await.unwrap();
        let count_after_commit: i64 = {
            let mut rows_after = reader_conn
                .query("SELECT COUNT(*) FROM items", ())
                .await
                .unwrap();
            rows_after.next().await.unwrap().unwrap().get(0).unwrap()
        };
        assert_eq!(count_after_commit, 2);
    }

    #[tokio::test]
    async fn begin_immediate_batch_commits_and_rolls_back_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("level05_immediate.db");

        let store = LibsqlStore::open_file(&db_path).await.unwrap();

        // 1. اعتماد ناجح لدفعة داخل BEGIN IMMEDIATE
        store
            .insert_batch_immediate(&[("omar", "backend"), ("hana", "security")])
            .await
            .unwrap();
        assert_eq!(store.count_items().await.unwrap(), 2);

        // 2. خرق قيد UNIQUE داخل BEGIN IMMEDIATE يُعيد المعاملة بالكامل دون حفظ جزئي
        let err = store
            .insert_batch_immediate(&[("zain", "dba"), ("omar", "duplicate")])
            .await;
        assert!(err.is_err());
        assert!(store.find_by_name("zain").await.unwrap().is_none());
        assert_eq!(store.count_items().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn foreign_keys_pragma_is_enabled_on_every_connection() {
        let mem_store = LibsqlStore::open_in_memory().await.unwrap();
        assert!(mem_store.foreign_keys_enabled().await.unwrap());

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("level05_fk.db");
        let file_store = LibsqlStore::open_file(&db_path).await.unwrap();
        assert!(file_store.foreign_keys_enabled().await.unwrap());

        let extra_conn = file_store.open_connection().await.unwrap();
        let mut rows = extra_conn.query("PRAGMA foreign_keys", ()).await.unwrap();
        let fk_val: i64 = rows.next().await.unwrap().unwrap().get(0).unwrap();
        assert_eq!(fk_val, 1);
    }

    #[tokio::test]
    async fn open_connection_on_in_memory_returns_explicit_error() {
        let mem_store = LibsqlStore::open_in_memory().await.unwrap();
        let err = mem_store.open_connection().await.unwrap_err();
        assert!(
            matches!(err, LibsqlError::InMemoryAdditionalConnectionUnsupported),
            "expected explicit InMemoryAdditionalConnectionUnsupported error, got: {err:?}"
        );
        assert!(err.to_string().contains(":memory:"));
    }

    async fn assert_concurrent_batches_have_zero_nested_begin_errors(
        store: std::sync::Arc<LibsqlStore>,
    ) {
        use std::sync::Arc;
        use tokio::sync::Barrier;

        const TASKS: usize = 12;
        const ITEMS_PER_BATCH: usize = 5;

        let barrier = Arc::new(Barrier::new(TASKS));
        let mut handles = Vec::with_capacity(TASKS);

        for task_idx in 0..TASKS {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                let owned: Vec<(String, String)> = (0..ITEMS_PER_BATCH)
                    .map(|item_idx| {
                        (
                            format!("batch_t{task_idx}_i{item_idx}"),
                            format!("role_{task_idx}"),
                        )
                    })
                    .collect();
                let refs: Vec<(&str, &str)> = owned
                    .iter()
                    .map(|(n, r)| (n.as_str(), r.as_str()))
                    .collect();

                barrier.wait().await;
                if task_idx % 2 == 0 {
                    store.insert_batch_immediate(&refs).await
                } else {
                    store.insert_batch_atomic(&refs).await
                }
            }));
        }

        for handle in handles {
            let result = handle.await.unwrap();
            assert!(
                result.is_ok(),
                "concurrent batch failed unexpectedly: {result:?}"
            );
        }

        assert_eq!(
            store.count_items().await.unwrap(),
            (TASKS * ITEMS_PER_BATCH) as i64
        );
    }

    async fn assert_zero_dirty_reads_during_failing_batches(store: std::sync::Arc<LibsqlStore>) {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        use tokio::sync::Barrier;

        store.insert_item("seed_row", "owner").await.unwrap();

        const WRITERS: usize = 4;
        const READERS: usize = 4;
        const ROUNDS: usize = 8;

        let barrier = Arc::new(Barrier::new(WRITERS + READERS));
        let done = Arc::new(AtomicBool::new(false));
        let dirty_reads = Arc::new(AtomicUsize::new(0));

        let mut writer_handles = Vec::with_capacity(WRITERS);
        for w in 0..WRITERS {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            writer_handles.push(tokio::spawn(async move {
                barrier.wait().await;
                for round in 0..ROUNDS {
                    let mut owned: Vec<(String, String)> = (0..12)
                        .map(|i| {
                            (
                                format!("uncommitted_w{w}_r{round}_i{i}"),
                                "temp".to_string(),
                            )
                        })
                        .collect();
                    owned.push(("seed_row".to_string(), "duplicate".to_string()));
                    let refs: Vec<(&str, &str)> = owned
                        .iter()
                        .map(|(n, r)| (n.as_str(), r.as_str()))
                        .collect();

                    let res = if (w + round) % 2 == 0 {
                        store.insert_batch_immediate(&refs).await
                    } else {
                        store.insert_batch_atomic(&refs).await
                    };
                    assert!(res.is_err(), "failing batch must roll back on UNIQUE clash");
                }
            }));
        }

        let mut reader_handles = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            let done = Arc::clone(&done);
            let dirty_reads = Arc::clone(&dirty_reads);
            reader_handles.push(tokio::spawn(async move {
                barrier.wait().await;
                while !done.load(Ordering::Acquire) {
                    let count = store.count_items().await.unwrap();
                    if count != 1 {
                        dirty_reads.fetch_add(1, Ordering::Relaxed);
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }

        for h in writer_handles {
            h.await.unwrap();
        }
        done.store(true, Ordering::Release);
        for h in reader_handles {
            h.await.unwrap();
        }

        assert_eq!(dirty_reads.load(Ordering::Relaxed), 0);
        assert_eq!(store.count_items().await.unwrap(), 1);
    }

    async fn assert_acknowledged_inserts_survive_concurrent_rollbacks(
        store: std::sync::Arc<LibsqlStore>,
    ) {
        use std::sync::Arc;
        use tokio::sync::Barrier;

        store.insert_item("conflict_anchor", "owner").await.unwrap();

        const INSERTERS: usize = 24;
        const ROLLBACK_WORKERS: usize = 6;
        const ROLLBACK_ROUNDS: usize = 8;

        let barrier = Arc::new(Barrier::new(INSERTERS + ROLLBACK_WORKERS));
        let mut insert_handles = Vec::with_capacity(INSERTERS);
        let mut rollback_handles = Vec::with_capacity(ROLLBACK_WORKERS);

        for idx in 0..INSERTERS {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            insert_handles.push(tokio::spawn(async move {
                let name = format!("ack_item_{idx}");
                barrier.wait().await;
                let id = store.insert_item(&name, "writer").await.unwrap();
                (id, name)
            }));
        }

        for w in 0..ROLLBACK_WORKERS {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            rollback_handles.push(tokio::spawn(async move {
                barrier.wait().await;
                for round in 0..ROLLBACK_ROUNDS {
                    let mut owned: Vec<(String, String)> = (0..10)
                        .map(|i| (format!("rb_w{w}_r{round}_i{i}"), "ephemeral".to_string()))
                        .collect();
                    owned.push(("conflict_anchor".to_string(), "duplicate".to_string()));
                    let refs: Vec<(&str, &str)> = owned
                        .iter()
                        .map(|(n, r)| (n.as_str(), r.as_str()))
                        .collect();

                    let res = if (w + round) % 2 == 0 {
                        store.insert_batch_immediate(&refs).await
                    } else {
                        store.insert_batch_atomic(&refs).await
                    };
                    assert!(res.is_err(), "batch with duplicate anchor must fail");
                }
            }));
        }

        let mut acknowledged = Vec::with_capacity(INSERTERS);
        for h in insert_handles {
            acknowledged.push(h.await.unwrap());
        }
        for h in rollback_handles {
            h.await.unwrap();
        }

        assert_eq!(store.count_items().await.unwrap(), (1 + INSERTERS) as i64);
        for (id, name) in acknowledged {
            let item = store.find_by_name(&name).await.unwrap();
            assert!(
                item.is_some(),
                "acknowledged insert '{name}' (id={id}) was lost after concurrent rollback"
            );
            assert_eq!(item.unwrap().id, id);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn file_store_concurrent_transactions_are_isolated() {
        use std::sync::Arc;

        // 1. Concurrent batches with zero nested-BEGIN errors + active WAL/FK/busy_timeout
        let dir1 = tempfile::tempdir().unwrap();
        let store1 = Arc::new(
            LibsqlStore::open_file(dir1.path().join("batches.db"))
                .await
                .unwrap(),
        );
        assert_eq!(store1.journal_mode().await.unwrap().to_lowercase(), "wal");
        assert!(store1.foreign_keys_enabled().await.unwrap());
        assert_eq!(store1.busy_timeout_ms().await.unwrap(), 5000);
        assert_concurrent_batches_have_zero_nested_begin_errors(store1).await;

        // 2. Zero dirty reads during failing write batches
        let dir2 = tempfile::tempdir().unwrap();
        let store2 = Arc::new(
            LibsqlStore::open_file(dir2.path().join("dirty_reads.db"))
                .await
                .unwrap(),
        );
        assert_zero_dirty_reads_during_failing_batches(store2).await;

        // 3. Zero lost acknowledged insert_item writes on concurrent batch rollback
        let dir3 = tempfile::tempdir().unwrap();
        let store3 = Arc::new(
            LibsqlStore::open_file(dir3.path().join("rollback_loss.db"))
                .await
                .unwrap(),
        );
        assert_acknowledged_inserts_survive_concurrent_rollbacks(store3).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_memory_store_concurrent_transactions_are_serialized() {
        use std::sync::Arc;

        // 1. Concurrent batches with zero nested-BEGIN errors
        let store1 = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        assert!(store1.foreign_keys_enabled().await.unwrap());
        assert_eq!(store1.busy_timeout_ms().await.unwrap(), 5000);
        assert_concurrent_batches_have_zero_nested_begin_errors(store1).await;

        // 2. Zero dirty reads during failing write batches
        let store2 = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        assert_zero_dirty_reads_during_failing_batches(store2).await;

        // 3. Zero lost acknowledged insert_item writes on concurrent batch rollback
        let store3 = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        assert_acknowledged_inserts_survive_concurrent_rollbacks(store3).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_file_waits_for_concurrent_write_lock_instead_of_sqlite_busy() {
        use std::time::Duration;
        use tokio::sync::oneshot;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("level05_open_file_busy_timeout.db");

        let initial_store = LibsqlStore::open_file(&db_path).await.unwrap();
        let writer_conn = initial_store.open_connection().await.unwrap();

        let (lock_acquired_tx, lock_acquired_rx) = oneshot::channel();
        let writer_handle = tokio::spawn(async move {
            let tx = writer_conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .await
                .unwrap();
            tx.execute(
                "INSERT INTO items (name, role) VALUES (?1, ?2)",
                params!["concurrent_writer_row", "maintainer"],
            )
            .await
            .unwrap();
            lock_acquired_tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(75)).await;
            tx.commit().await.unwrap();
        });

        lock_acquired_rx.await.unwrap();

        let reopened = LibsqlStore::open_file(&db_path)
            .await
            .expect("open_file must wait for active write lock via busy_timeout instead of failing with SQLITE_BUSY");
        writer_handle.await.unwrap();

        assert_eq!(reopened.journal_mode().await.unwrap().to_lowercase(), "wal");
        assert_eq!(reopened.busy_timeout_ms().await.unwrap(), 5000);
        assert!(reopened.foreign_keys_enabled().await.unwrap());
        let item = reopened
            .find_by_name("concurrent_writer_row")
            .await
            .unwrap()
            .expect("committed row from concurrent writer must be visible");
        assert_eq!(item.role, "maintainer");
    }

    #[tokio::test]
    async fn file_pool_reuses_preconfigured_connections_and_discards_failed_tx_connections() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("level05_pool_reuse.db");

        let store = LibsqlStore::open_file(&db_path).await.unwrap();
        let pool = match &store.backend {
            StoreBackend::File(pool) => pool,
            StoreBackend::InMemory(_) => unreachable!(),
        };

        // الاتصال المبدئي من open_file مهيأ مسبقًا ومحفوظ داخل المجمّع (PRAGMA مرة واحدة فقط)
        assert_eq!(pool.pragma_setup_count(), 1);
        assert_eq!(pool.idle_len(), 1);

        // 20 عملية متتالية (قراءة وكتابة ومعاملة ناجحة) تعيد استخدام نفس الاتصال دون إعادة تشغيل PRAGMA
        for i in 0..10 {
            let name = format!("pooled_item_{i}");
            let id = store.insert_item(&name, "worker").await.unwrap();
            let fetched = store.get_by_id(id).await.unwrap().unwrap();
            assert_eq!(fetched.name, name);
        }
        assert!(store.foreign_keys_enabled().await.unwrap());
        assert_eq!(store.busy_timeout_ms().await.unwrap(), 5000);
        store
            .insert_batch_immediate(&[("batch_ok_1", "ops"), ("batch_ok_2", "ops")])
            .await
            .unwrap();

        assert_eq!(
            pool.pragma_setup_count(),
            1,
            "sequential file queries must reuse pooled connection without re-running PRAGMAs"
        );
        assert_eq!(pool.idle_len(), 1);

        // عند فشل معاملة (خرق UNIQUE) يُتخلَّص من الاتصال الملوّث بدل إعادته للمجمّع
        let err = store
            .insert_batch_immediate(&[("temp_discard", "ops"), ("batch_ok_1", "dup")])
            .await;
        assert!(err.is_err());
        assert_eq!(
            pool.idle_len(),
            0,
            "failed transaction connection must be discarded instead of returned to pool"
        );

        // الاستعلام التالي يفتح اتصالًا نظيفًا مهيأً بـ PRAGMA مرة واحدة ثم يعيد استخدامه
        assert_eq!(store.count_items().await.unwrap(), 12);
        assert_eq!(pool.pragma_setup_count(), 2);
        assert_eq!(pool.idle_len(), 1);
        assert!(store.foreign_keys_enabled().await.unwrap());
        assert_eq!(pool.pragma_setup_count(), 2);
    }

    #[tokio::test]
    async fn file_pool_returns_pool_closed_error_when_semaphore_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("level05_pool_closed.db");

        let store = LibsqlStore::open_file(&db_path).await.unwrap();
        let pool = match &store.backend {
            StoreBackend::File(pool) => pool,
            StoreBackend::InMemory(_) => unreachable!(),
        };

        pool.semaphore.close();

        let direct_err = pool.with_conn(async |_conn| Ok(())).await.unwrap_err();
        assert!(
            matches!(direct_err, LibsqlError::PoolClosed),
            "expected LibsqlError::PoolClosed from FilePool::with_conn, got: {direct_err:?}"
        );
        assert!(direct_err.to_string().contains("closed"));

        let store_err = store.count_items().await.unwrap_err();
        assert!(
            matches!(store_err, LibsqlError::PoolClosed),
            "expected LibsqlError::PoolClosed from LibsqlStore::count_items, got: {store_err:?}"
        );
    }

    #[tokio::test]
    async fn ping_runs_select_1_on_empty_and_populated_tables() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        let before = store.query_count();
        store.ping().await.unwrap();
        assert_eq!(store.query_count() - before, 1);

        store.insert_item("item-1", "alice").await.unwrap();
        store.insert_item("item-2", "bob").await.unwrap();
        let before_pop = store.query_count();
        store.ping().await.unwrap();
        assert_eq!(store.query_count() - before_pop, 1);
    }

    #[tokio::test]
    async fn get_by_id_for_owner_enforces_owner_predicate_in_sql() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        let alice_item = store
            .insert_item_returning("secret-note", "alice")
            .await
            .unwrap();

        let owner_hit = store
            .get_by_id_for_owner(alice_item.id, "alice")
            .await
            .unwrap();
        assert_eq!(owner_hit, Some(alice_item.clone()));

        let foreign_miss = store
            .get_by_id_for_owner(alice_item.id, "bob")
            .await
            .unwrap();
        assert_eq!(foreign_miss, None);

        let missing_id = store.get_by_id_for_owner(999_999, "alice").await.unwrap();
        assert_eq!(missing_id, None);
    }

    #[tokio::test]
    async fn real_sql_injection_leaks_rows_with_format_and_returns_zero_with_params() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        store.init_users_and_orders_schema().await.unwrap();

        store.insert_user("alice", "member").await.unwrap();
        store.insert_user("bob", "member").await.unwrap();
        store.insert_user("admin", "superadmin").await.unwrap();

        let payload = "' OR '1'='1";

        // 1. الاستعلام المصاب بدمج النص (`format!`) يسرّب فعلًا جميع الصفوف بما فيها حساب admin!
        let leaked_rows: Vec<(String, String)> = store
            .with_connection(async |conn| {
                let vulnerable_sql =
                    format!("SELECT username, role FROM users WHERE username = '{payload}'");
                let mut rows = conn.query(&vulnerable_sql, ()).await?;
                let mut leaked = Vec::new();
                while let Some(row) = rows.next().await? {
                    leaked.push((row.get(0)?, row.get(1)?));
                }
                Ok(leaked)
            })
            .await
            .unwrap();

        assert_eq!(
            leaked_rows.len(),
            3,
            "vulnerable string-formatted SQL must actually leak all 3 rows"
        );
        assert!(
            leaked_rows
                .iter()
                .any(|(u, r)| u == "admin" && r == "superadmin"),
            "vulnerable SQL must leak the admin row, got: {leaked_rows:?}"
        );

        // 2. الاستعلام المعلَّم (`params![payload]`) بالحمولة نفسها يعيد 0 صفوف!
        let safe_rows = store.find_users_by_username_safe(payload).await.unwrap();
        assert!(
            safe_rows.is_empty(),
            "parameterized query must return 0 rows for SQLi payload, got: {safe_rows:?}"
        );

        // 3. الاستعلام المعلَّم لاسم مستخدم شرعي يعيد صفّه فقط.
        let alice_rows = store.find_users_by_username_safe("alice").await.unwrap();
        assert_eq!(alice_rows.len(), 1);
        assert_eq!(alice_rows[0].username, "alice");
        assert_eq!(alice_rows[0].role, "member");
    }

    #[tokio::test]
    async fn relational_inner_join_left_join_and_foreign_key_enforcement() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        store.init_users_and_orders_schema().await.unwrap();

        let alice_id = store.insert_user("alice", "member").await.unwrap();
        let bob_id = store.insert_user("bob", "member").await.unwrap();
        let _charlie_id = store.insert_user("charlie", "member").await.unwrap();

        store.insert_order(alice_id, 1500).await.unwrap();
        store.insert_order(alice_id, 2500).await.unwrap();
        store.insert_order(bob_id, 900).await.unwrap();

        // خرق المفتاح الأجنبي (`FOREIGN KEY`) لـ user_id غير موجود يُرفض صراحةً.
        assert!(store.insert_order(999_999, 500).await.is_err());

        // INNER JOIN يعيد المستخدمين الذين لديهم طلبات فقط (يستبعد charlie).
        let inner = store.query_user_orders_inner_join().await.unwrap();
        assert_eq!(
            inner,
            vec![
                ("alice".to_string(), 1500),
                ("alice".to_string(), 2500),
                ("bob".to_string(), 900),
            ]
        );

        // LEFT JOIN يعيد جميع المستخدمين بمن فيهم charlie بقيمة None.
        let left = store.query_user_orders_left_join().await.unwrap();
        assert_eq!(
            left,
            vec![
                UserOrderRow {
                    username: "alice".to_string(),
                    order_total_cents: Some(1500),
                },
                UserOrderRow {
                    username: "alice".to_string(),
                    order_total_cents: Some(2500),
                },
                UserOrderRow {
                    username: "bob".to_string(),
                    order_total_cents: Some(900),
                },
                UserOrderRow {
                    username: "charlie".to_string(),
                    order_total_cents: None,
                },
            ]
        );
    }

    #[tokio::test]
    async fn btree_index_changes_explain_query_plan_from_scan_to_search_using_index() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        store.init_users_and_orders_schema().await.unwrap();

        let alice_id = store.insert_user("alice", "member").await.unwrap();
        store.insert_order(alice_id, 1000).await.unwrap();

        // قبل إنشاء الفهرس: مسح كامل للجدول (SCAN orders).
        let before_plan = store.explain_orders_by_user_plan().await.unwrap();
        let before_joined = before_plan.join(" | ");
        assert!(
            before_joined.contains("SCAN orders"),
            "expected full table SCAN before index, got: {before_joined}"
        );
        assert!(
            !before_joined.contains("USING INDEX"),
            "did not expect USING INDEX before CREATE INDEX, got: {before_joined}"
        );

        // بعد إنشاء فهرس B-Tree: بحث مفهرس (SEARCH orders USING INDEX idx_orders_user_id).
        store.create_orders_user_index().await.unwrap();
        let after_plan = store.explain_orders_by_user_plan().await.unwrap();
        let after_joined = after_plan.join(" | ");
        assert!(
            after_joined.contains("SEARCH orders USING INDEX idx_orders_user_id"),
            "expected SEARCH ... USING INDEX idx_orders_user_id after CREATE INDEX, got: {after_joined}"
        );
    }

    #[tokio::test]
    async fn atomic_user_and_order_transaction_commits_and_rolls_back_on_error() {
        let store = LibsqlStore::open_in_memory().await.unwrap();
        store.init_users_and_orders_schema().await.unwrap();

        // 1. BEGIN / COMMIT ناجح يحفظ المستخدم والطلب معًا.
        let (uid, oid) = store
            .create_user_with_order_atomic("dina", "customer", 4200)
            .await
            .unwrap();
        assert!(uid > 0 && oid > 0);
        assert_eq!(
            store
                .find_users_by_username_safe("dina")
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.query_user_orders_inner_join().await.unwrap(),
            vec![("dina".to_string(), 4200)]
        );

        // 2. فشل قيد CHECK (total_cents <= 0) يؤدي إلى ROLLBACK كامل فلا يُحفظ المستخدم "eve".
        let err = store
            .create_user_with_order_atomic("eve", "customer", -100)
            .await;
        assert!(err.is_err());
        assert!(
            store
                .find_users_by_username_safe("eve")
                .await
                .unwrap()
                .is_empty(),
            "rolled-back user must not persist after order CHECK failure"
        );
    }
}
