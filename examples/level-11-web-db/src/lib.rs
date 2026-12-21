#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 11: واجهات الويب (`Axum` + `tower`) وقواعد البيانات
//! المدمجة (`libsql`/Turso باستعلامات غير متزامنة معلَّمة و `redb` بتخزين ACID بـ Rust نقي).
//!
//! - [`web`] (درسا 11.1 و 11.1ب): موجّه `axum::Router` مع حالة مشتركة `Arc`، مستخرجات
//!   `Json`/`Path`/`State`، وطبقات `tower` (`TimeoutLayer` + `ConcurrencyLimitLayer`)
//!   مختبَرة مباشرة عبر `tower::ServiceExt::oneshot` دون فتح منافذ شبكة.
//! - [`libsql_store`] (الدرس 11.2): مخزن `libsql` مدمج في الذاكرة (`:memory:`) غير متزامن
//!   (`params![]` ومعاملات `transaction`) يثبت مقاومة حقن SQL (`SQL Injection`).
//! - [`kv_store`] (الدرس 11.2): مخزن مفاتيح-قيم B-Tree بـ Rust نقي ومعاملات ACID عبر
//!   `redb` (`TableDefinition`، `begin_write`/`commit`، `begin_read`).
//!
//! ```
//! use level_11_web_db::libsql_store::LibsqlStore;
//!
//! let rt = tokio::runtime::Builder::new_current_thread()
//!     .enable_all()
//!     .build()
//!     .unwrap();
//! rt.block_on(async {
//!     let store = LibsqlStore::open_in_memory().await.unwrap();
//!     let id = store.insert_item("alice", "engineer").await.unwrap();
//!     let item = store.get_by_id(id).await.unwrap().unwrap();
//!     assert_eq!(item.name, "alice");
//!     // محاولة حقن SQL تُعامَل كنص خام ولا تُرجع أي صفوف
//!     assert!(store.find_by_name("' OR '1'='1").await.unwrap().is_none());
//! });
//! ```

pub mod kv_store;
pub mod libsql_store;
pub mod web;
