#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 5: واجهات الويب (`Axum` + `tower`)، والمصادقة
//! الحديثة (`OAuth 2.0 PKCE` و `OIDC` و `JWT HS256` و `PASETO v4.local` وإلغاء `jti`)،
//! وقواعد البيانات المدمجة (`libsql`/Turso باستعلامات غير متزامنة معلَّمة و `redb`
//! بتخزين ACID بـ Rust نقي).
//!
//! - [`web`] (دروس 5.1 و 5.1ب و 5.3): موجّه `axum::Router` مع حالة مشتركة `Arc`، مستخرجات
//!   `Json`/`Path`/`State` ومستخرج `FromRequestParts` للرمز الحامل (`Bearer`) على `/me`،
//!   سقف حجم الجسم (`DefaultBodyLimit`)، وطبقات `tower` (`LoadShedLayer` +
//!   `ConcurrencyLimitLayer` + `TimeoutLayer`) مختبَرة مباشرة عبر `tower::ServiceExt::oneshot`.
//! - [`auth`] (الدرس 5.3): بدائيات المصادقة الحتمية باستخدام الحزم المثبّتة في مساحة العمل:
//!   تحدي `PKCE S256`، تحقق مطالبات `OIDC` (`state`/`nonce`/`iss`/`aud`/`exp`/`nbf`)،
//!   توقيع وتحقق صارم لـ `JWT HS256`، تشفير مصادَق بنمط `PASETO v4.local` عبر
//!   `chacha20poly1305`، وقائمة إلغاء `jti` في الذاكرة.
//! - [`libsql_store`] (الدرس 5.2): مخزن `libsql` مدمج في الذاكرة (`:memory:`) غير متزامن
//!   (`params![]` ومعاملات `transaction`) يثبت مقاومة حقن SQL (`SQL Injection`).
//! - [`kv_store`] (الدرس 5.2): مخزن مفاتيح-قيم B-Tree بـ Rust نقي ومعاملات ACID عبر
//!   `redb` (`TableDefinition`، `begin_write`/`commit`، `begin_read`).
//!
//! ```
//! use level_05_web_db::libsql_store::LibsqlStore;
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

pub mod auth;
pub mod kv_store;
pub mod libsql_store;
pub mod web;
