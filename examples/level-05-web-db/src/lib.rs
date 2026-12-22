#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 5: واجهات الويب (`Axum` + `tower`)، وخدمات `gRPC`
//! بـ Rust نقي (`tonic` + `prost` دون `protoc`)، والمصادقة الحديثة (`OAuth 2.0 PKCE` و`OIDC`
//! و`Ed25519`/`EdDSA` `JWKS` غير متماثل بلقطات قراءة حرة من القفل عبر `tokio::sync::watch`
//! وتحديث غير متزامن، و`JWT HS256` مستقل، و`PASETO v4.local`، وإلغاء `jti`)،
//! وقواعد البيانات المدمجة (`libsql`/Turso بوضع `WAL` و`BEGIN IMMEDIATE` و`redb`
//! بتخزين ACID بـ Rust نقي).
//!
//! - [`web`] (دروس 5.1 و 5.1ب و 5.3): موجّه `axum::Router` مع حالة مشتركة `Arc`، مستخرجات
//!   `Json`/`Path`/`State` ومستخرجات `FromRequestParts` للرمز الحامل (`Bearer`) و`JWKS`
//!   غير المتزامن، سقف حجم الجسم (`DefaultBodyLimit`)، وطبقات `tower` (`LoadShedLayer` +
//!   `ConcurrencyLimitLayer` + `TimeoutLayer`) مختبَرة مباشرة عبر `tower::ServiceExt::oneshot`.
//! - [`grpc`] (الدرس 5.1ب): خادم وعميل `gRPC` أحادي (`tonic` + `prost` + `ProstCodec`) دون
//!   الحاجة إلى `tonic-build` أو ثنائي `protoc`، مع تحويل أخطاء `BoxError` إلى `tonic::Status`
//!   وطبقات `tower` (`TimeoutLayer` و`ConcurrencyLimitLayer` و`LoadShedLayer`).
//! - [`auth`] (الدرس 5.3): دمج المصادقة الحتمية مع `Axum` (`OIDC` لـ `state`/`nonce`/`iss`/`aud`/`exp`/`nbf`،
//!   ومحقّق `JWKS` غير متماثل بـ `Ed25519` مع لقطات `tokio::sync::watch` وتحديث أحادي الرحلة
//!   بـ `tokio::sync::Mutex` وحارس تبريد، وقائمة إلغاء `jti` محدودة بـ TTL)، مع تفويض البدائيات
//!   السلكية التشفيرية (`PAE`، `PASETO v4.local`، `PKCE S256`، `HMAC-SHA256`) إلى `token-primitives`.
//! - [`libsql_store`] (الدرس 5.2): مخزن `libsql` غير متزامن في الذاكرة (`:memory:`) وعلى القرص
//!   بوضع `WAL` و`synchronous = NORMAL` و`busy_timeout = 5000` ومعاملات `BEGIN IMMEDIATE`
//!   واستعلامات معلَّمة (`params![]`) تثبت مقاومة حقن SQL (`SQL Injection`).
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
pub mod grpc;
pub mod kv_store;
pub mod libsql_store;
pub mod web;
