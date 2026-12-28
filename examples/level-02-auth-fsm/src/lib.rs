//! مكتبة مرجعية للمستوى 2 (دروس 2.1–2.7) تعتمد على `std` والحزمة المحلية `secret-primitives`
//! (التي توفّر `constant_time_eq` فوق `subtle::ConstantTimeEq` و `SecretString` بـ `ZeroizeOnDrop`):
//! - الأنواع الجبرية و `Newtype` (`UserId`, `TaskId`, `Role`, `TaskStatus`, `AuthError`).
//! - سجلّ هويات موثوق داخلي (`AuthStore`) يخزّن الصلاحية المرجعية ومحقّق الرمز السري لمنع التزوير.
//! - مصرف تدقيق مستقل عن عمر الجلسة (`AuditSink` / `AuditLog`) يسجّل محاولات الدخول الفاشلة والناجحة معًا.
//! - آلة حالة جلسة بنمط `Typestate` و `PhantomData<fn() -> State>` (`Unauthenticated` -> `Authenticated` -> `Revoked`)
//!   مع منع وجود `Role` داخل `Session<Unauthenticated>` أصلًا عبر نوع مرتبط مختوم.
//! - آلة حالة حوادث أمنية ديناميكية بـ `enum` وقت التشغيل ([`incident`]) للمقارنة المعمارية مع `Typestate`.
//!
//! # استحالة استدعاء عمليات المصادقة على جلسة غير مصادَقة
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0599
//! use level_02_auth_fsm::{AuditLog, Session, TaskId, TaskIndex, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(1)?;
//!     let task_id = TaskId::new(10)?;
//!     let index = TaskIndex::new();
//!     let audit = AuditLog::new();
//!     let session = Session::new(user, "alice", &audit)?;
//!     // ❌ خطأ ترجمة E0599: `read_task` غير معرّفة على `Session<Unauthenticated>`
//!     let _ = session.read_task(&index, task_id, &audit);
//!     Ok(())
//! }
//! ```
//!
//! # استحالة إعادة استخدام جلسة بعد إلغائها (`Revoked`)
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0599
//! use level_02_auth_fsm::{AuditLog, AuthStore, Role, Session, TaskId, TaskIndex, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(1)?;
//!     let task_id = TaskId::new(10)?;
//!     let index = TaskIndex::new();
//!     let audit = AuditLog::new();
//!     let mut store = AuthStore::new();
//!     store.register(user, "alice", Role::Admin, "tok-secret")?;
//!     let session = Session::new(user, "alice", &audit)?
//!         .authenticate("tok-secret", &store, &audit)?;
//!     let revoked = session.revoke(&audit);
//!     // ❌ خطأ ترجمة E0599: `read_task` غير معرّفة على `Session<Revoked>`
//!     let _ = revoked.read_task(&index, task_id, &audit);
//!     Ok(())
//! }
//! ```
//!
//! # استحالة تزوير الصلاحية في `Session::new` (لا تقبل `Role` من المستدعي أصلًا)
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0061
//! use level_02_auth_fsm::{AuditLog, Role, Session, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(1)?;
//!     let audit = AuditLog::new();
//!     // ❌ خطأ ترجمة E0061: `Session::new` لا تقبل `Role` من المستدعي الخارجي
//!     let _ = Session::new(user, "mallory", Role::Admin, &audit)?;
//!     Ok(())
//! }
//! ```
//!
//! # حماية `Newtype` ضد خلط `UserId` مع `TaskId`
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0308
//! use level_02_auth_fsm::{TaskIndex, TaskRepository, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(7)?;
//!     let index = TaskIndex::new();
//!     // ❌ خطأ ترجمة E0308: الدالة تتوقع `TaskId` لا `UserId`
//!     let _ = index.get(user);
//!     Ok(())
//! }
//! ```
//!
//! # تحصين حدود الرؤية: استحالة تزوير `Session<Authenticated>` مباشرةً من خارج الحزمة
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0451
//! use std::marker::PhantomData;
//! use level_02_auth_fsm::{Authenticated, Role, Session, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(1)?;
//!     // ❌ خطأ ترجمة E0451: حقول `Session` خاصة لا يمكن بناؤها مباشرةً لتجاوز المصادقة
//!     let _forged: Session<Authenticated> = Session {
//!         user_id: user,
//!         username: String::from("root"),
//!         claims: Role::Admin,
//!         _state: PhantomData,
//!     };
//!     Ok(())
//! }
//! ```
//!
//! # تحصين السمة المختومة (`Sealed Trait`): استحالة اختراع حالة جلسة خارجية
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0277
//! use level_02_auth_fsm::SessionState;
//!
//! struct ForgedAdminState;
//! // ❌ خطأ ترجمة E0277: `SessionState` مختومة عبر `mod sealed` الخاص ولا يمكن تنفيذها خارج الحزمة
//! impl SessionState for ForgedAdminState {}
//!
//! fn main() {}
//! ```
//!
//! # تحصين `Task` ("حلّل ولا تتحقق فقط"): استحالة بناء مهمة بحقول خاصة لتجاوز ثوابت `Task::new`
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0451
//! use std::collections::BTreeSet;
//! use level_02_auth_fsm::{Task, TaskId, TaskStatus, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     // ❌ خطأ ترجمة E0451: حقول `Task` خاصة فلا يمكن تجاوز `Task::new` وبناء مهمة بعنوان فارغ
//!     let _forged = Task {
//!         id: TaskId::new(1)?,
//!         owner: UserId::new(1)?,
//!         title: String::new(),
//!         priority: 0,
//!         status: TaskStatus::Open,
//!         tags: BTreeSet::new(),
//!     };
//!     Ok(())
//! }
//! ```

#![forbid(unsafe_code)]

mod audit;
mod auth;
#[cfg(test)]
mod auth_tests;
mod domain;
pub mod incident;
mod session;
mod task;

pub use audit::{AuditEvent, AuditLog, AuditSink};
pub use auth::AuthStore;
pub use domain::{AuthError, Role, TaskId, TaskStatus, UserId, normalize_label};
pub use session::{Authenticated, Revoked, Session, SessionState, Unauthenticated};
pub use task::{Task, TaskIndex, TaskRepository};
