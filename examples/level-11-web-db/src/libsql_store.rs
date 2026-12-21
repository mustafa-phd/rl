//! الدرس 11.2: قاعدة بيانات `libsql` (محرّك SQLite/Turso) غير متزامنة مدمجة في الذاكرة
//! باستعلامات معلَّمة (`params![]`) ومعاملات ذرّية (`transaction`) تمنع حقن SQL (`SQL Injection`).

use libsql::{params, Builder, Connection, Database};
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
    _db: Database,
    conn: Connection,
}

impl LibsqlStore {
    /// فتح قاعدة بيانات `libsql` محلية في الذاكرة (`:memory:`) وتهيئة المخطط.
    pub async fn open_in_memory() -> Result<Self, LibsqlError> {
        let db = Builder::new_local(":memory:").build().await?;
        let conn = db.connect()?;
        conn.execute(
            "CREATE TABLE items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL CHECK (length(trim(role)) > 0)
            )",
            (),
        )
        .await?;
        Ok(Self { _db: db, conn })
    }

    /// إدراج عنصر جديد باستخدام معاملات مربوطة (`?1`, `?2`) وإرجاع معرّفه.
    pub async fn insert_item(&self, name: &str, role: &str) -> Result<i64, LibsqlError> {
        self.conn
            .execute(
                "INSERT INTO items (name, role) VALUES (?1, ?2)",
                params![name, role],
            )
            .await?;
        Ok(self.conn.last_insert_rowid())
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
        let drop_attempt = store
            .find_by_name("'; DROP TABLE items; --")
            .await
            .unwrap();
        assert!(drop_attempt.is_none());

        // الجدول ما زال سليمًا والبيانات محفوظة
        assert_eq!(store.count_items().await.unwrap(), 1);
        assert_eq!(
            store
                .find_by_name("admin")
                .await
                .unwrap()
                .map(|i| i.role),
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
}
