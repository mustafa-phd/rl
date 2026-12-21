//! الدرس 11.2: قاعدة بيانات SQLite مدمجة عبر `rusqlite` باستعلامات معلَّمة (`params![]`)
//! تمنع هجمات حقن SQL (`SQL Injection`) بالكامل.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// سجل عنصر مخزّن في جدول `items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: i64,
    pub name: String,
    pub role: String,
}

/// أخطاء طبقة التخزين العلائقي.
#[derive(Debug, Error)]
pub enum SqliteError {
    #[error("sqlite error: {0}")]
    Db(#[from] rusqlite::Error),
}

/// مخزن SQLite مدمج يفرض المعاملات المربوطة في كل استعلام.
pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    /// فتح قاعدة بيانات SQLite في الذاكرة وتهيئة المخطط.
    pub fn open_in_memory() -> Result<Self, SqliteError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                role TEXT NOT NULL
            );",
        )?;
        Ok(Self { conn })
    }

    /// إدراج عنصر جديد باستخدام معاملات مربوطة (`?1`, `?2`) وإرجاع معرّفه.
    pub fn insert_item(&self, name: &str, role: &str) -> Result<i64, SqliteError> {
        self.conn.execute(
            "INSERT INTO items (name, role) VALUES (?1, ?2)",
            params![name, role],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// جلب عنصر بالمعرّف باستخدام استعلام معلَّم.
    pub fn get_by_id(&self, id: i64) -> Result<Option<Item>, SqliteError> {
        self.conn
            .query_row(
                "SELECT id, name, role FROM items WHERE id = ?1",
                params![id],
                |row| {
                    Ok(Item {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        role: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(SqliteError::from)
    }

    /// البحث بالاسم باستخدام استعلام معلَّم آمن ضد حقن SQL.
    pub fn find_by_name(&self, name: &str) -> Result<Option<Item>, SqliteError> {
        self.conn
            .query_row(
                "SELECT id, name, role FROM items WHERE name = ?1",
                params![name],
                |row| {
                    Ok(Item {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        role: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(SqliteError::from)
    }

    /// عدد الصفوف الحالية في جدول `items`.
    pub fn count_items(&self) -> Result<i64, SqliteError> {
        self.conn
            .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
            .map_err(SqliteError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_operations_work_in_memory() {
        let store = SqliteStore::open_in_memory().unwrap();
        let id = store.insert_item("tariq", "principal").unwrap();
        let fetched = store.get_by_id(id).unwrap().unwrap();

        assert_eq!(fetched.id, id);
        assert_eq!(fetched.name, "tariq");
        assert_eq!(fetched.role, "principal");
        assert_eq!(store.find_by_name("tariq").unwrap(), Some(fetched));
        assert_eq!(store.count_items().unwrap(), 1);
    }

    #[test]
    fn parameterized_queries_neutralize_sql_injection() {
        let store = SqliteStore::open_in_memory().unwrap();
        store.insert_item("admin", "owner").unwrap();

        // محاولة تجاوز شرط WHERE عبر حقن SQL
        let bypass = store.find_by_name("' OR '1'='1").unwrap();
        assert!(bypass.is_none());

        // محاولة إسقاط الجدول عبر حقن SQL
        let drop_attempt = store.find_by_name("'; DROP TABLE items; --").unwrap();
        assert!(drop_attempt.is_none());

        // الجدول ما زال سليمًا والبيانات محفوظة
        assert_eq!(store.count_items().unwrap(), 1);
        assert_eq!(
            store.find_by_name("admin").unwrap().map(|i| i.role),
            Some("owner".into())
        );
    }
}
