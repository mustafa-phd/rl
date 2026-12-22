//! الدرس 5.2: قاعدة بيانات `libsql` (محرّك SQLite/Turso) غير متزامنة مدمجة في الذاكرة
//! أو على القرص بوضع `WAL` و`BEGIN IMMEDIATE` باستعلامات معلَّمة (`params![]`)
//! ومعاملات ذرّية تمنع حقن SQL (`SQL Injection`).

use std::path::Path;

use libsql::{params, Builder, Connection, Database, TransactionBehavior};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// سجل عنصر مخزّن في جدول `items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: i64,
    pub name: String,
    pub role: String,
}

/// أخطاء طبقة التخزين العلائقي عبر `libsql`.
#[derive(Debug, Error)]
pub enum LibsqlError {
    #[error("libsql error: {0}")]
    Db(#[from] libsql::Error),
}

/// مخزن `libsql` محلي غير متزامن يفرض المعاملات المربوطة في كل استعلام.
pub struct LibsqlStore {
    db: Database,
    conn: Connection,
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
        conn.execute("PRAGMA foreign_keys = ON", ()).await?;
        conn.execute("PRAGMA synchronous = NORMAL", ()).await?;
        let mut timeout_rows = conn.query("PRAGMA busy_timeout = 5000", ()).await?;
        let _ = timeout_rows.next().await?;
        Ok(())
    }

    /// فتح قاعدة بيانات `libsql` محلية في الذاكرة (`:memory:`) وتهيئة المخطط وتفعيل `PRAGMA foreign_keys = ON`.
    pub async fn open_in_memory() -> Result<Self, LibsqlError> {
        let db = Builder::new_local(":memory:").build().await?;
        let conn = db.connect()?;
        Self::apply_connection_pragmas(&conn).await?;
        Self::init_schema(&conn).await?;
        Ok(Self { db, conn })
    }

    /// فتح قاعدة بيانات `libsql` على ملف محلي مع تفعيل:
    /// - `PRAGMA journal_mode = WAL`
    /// - `PRAGMA foreign_keys = ON`
    /// - `PRAGMA synchronous = NORMAL`
    /// - `PRAGMA busy_timeout = 5000`
    pub async fn open_file(path: impl AsRef<Path>) -> Result<Self, LibsqlError> {
        let db = Builder::new_local(path.as_ref()).build().await?;
        let conn = db.connect()?;
        let mut wal_rows = conn.query("PRAGMA journal_mode = WAL", ()).await?;
        let _ = wal_rows.next().await?;
        Self::apply_connection_pragmas(&conn).await?;
        Self::init_schema(&conn).await?;
        Ok(Self { db, conn })
    }

    /// فتح اتصال إضافي على نفس قاعدة البيانات مع تطبيق `foreign_keys = ON` و `synchronous = NORMAL` و `busy_timeout = 5000`.
    pub async fn open_connection(&self) -> Result<Connection, LibsqlError> {
        let conn = self.db.connect()?;
        Self::apply_connection_pragmas(&conn).await?;
        Ok(conn)
    }

    /// يعيد `true` إذا كان فرض المفاتيح الأجنبية (`PRAGMA foreign_keys`) مفعّلًا (`1`) على الاتصال.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, LibsqlError> {
        let mut rows = self.conn.query("PRAGMA foreign_keys", ()).await?;
        match rows.next().await? {
            Some(row) => Ok(row.get::<i64>(0)? == 1),
            None => Ok(false),
        }
    }

    /// يعيد نمط اليومية النشط (`journal_mode`) مثل `"wal"` أو `"memory"`.
    pub async fn journal_mode(&self) -> Result<String, LibsqlError> {
        let mut rows = self.conn.query("PRAGMA journal_mode", ()).await?;
        match rows.next().await? {
            Some(row) => Ok(row.get(0)?),
            None => Ok(String::new()),
        }
    }

    /// يعيد مهلة الانتظار عند تزاحم الأقفال (`busy_timeout`) بالمللي ثانية.
    pub async fn busy_timeout_ms(&self) -> Result<i64, LibsqlError> {
        let mut rows = self.conn.query("PRAGMA busy_timeout", ()).await?;
        match rows.next().await? {
            Some(row) => Ok(row.get(0)?),
            None => Ok(0),
        }
    }

    /// إدراج عنصر جديد ذرّيًا باستخدام `INSERT ... RETURNING id` ومعاملات مربوطة (`?1`, `?2`)
    /// لتفادي تداخل `last_insert_rowid()` عبر نقاط `.await` على اتصال مشترك.
    pub async fn insert_item(&self, name: &str, role: &str) -> Result<i64, LibsqlError> {
        let mut rows = self
            .conn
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
    }

    /// إدراج دفعة عناصر داخل معاملة ذرّية واحدة (تتراجع بالكامل عند أي خرق للقيد).
    pub async fn insert_batch_atomic(&self, items: &[(&str, &str)]) -> Result<(), LibsqlError> {
        let tx = self.conn.transaction().await?;
        for (name, role) in items {
            tx.execute(
                "INSERT INTO items (name, role) VALUES (?1, ?2)",
                params![*name, *role],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// إدراج دفعة عناصر داخل معاملة كتابة فورية (`BEGIN IMMEDIATE`) تحجز قفل الكتابة منذ البداية
    /// لمنع اختناق الترقية (`Write-Upgrade Deadlock`) وتتراجع ذرّيًا عند أي خطأ.
    pub async fn insert_batch_immediate(&self, items: &[(&str, &str)]) -> Result<(), LibsqlError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;
        for (name, role) in items {
            tx.execute(
                "INSERT INTO items (name, role) VALUES (?1, ?2)",
                params![*name, *role],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// جلب عنصر بالمعرّف باستخدام استعلام معلَّم.
    pub async fn get_by_id(&self, id: i64) -> Result<Option<Item>, LibsqlError> {
        let mut rows = self
            .conn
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
    }

    /// البحث بالاسم باستخدام استعلام معلَّم آمن ضد حقن SQL.
    pub async fn find_by_name(&self, name: &str) -> Result<Option<Item>, LibsqlError> {
        let mut rows = self
            .conn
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
    }

    /// عدد الصفوف الحالية في جدول `items`.
    pub async fn count_items(&self) -> Result<i64, LibsqlError> {
        let mut rows = self.conn.query("SELECT COUNT(*) FROM items", ()).await?;
        let row = rows.next().await?;
        match row {
            Some(r) => Ok(r.get(0)?),
            None => Ok(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
