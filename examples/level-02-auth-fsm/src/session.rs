//! آلة حالة الجلسة وقت الترجمة (`Typestate`) بالسمة المختومة `SessionState`.

use crate::audit::{AuditEvent, AuditSink};
use crate::auth::AuthStore;
use crate::domain::{AuthError, Role, TaskId, TaskStatus, UserId, normalize_label};
use crate::task::{Task, TaskIndex, TaskRepository};
use std::fmt;
use std::marker::PhantomData;

mod sealed {
    use crate::Role;

    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ `SessionState` لأنواع مصطنعة،
    /// وتربط كل حالة بنوع المطالبات المسموح بحمله في الذاكرة (`()` لغير المصادَقة و `Role` للمصادَقة).
    pub trait Sealed {
        type Claims: std::fmt::Debug;
    }

    impl Sealed for super::Unauthenticated {
        type Claims = ();
    }

    impl Sealed for super::Authenticated {
        type Claims = Role;
    }

    impl Sealed for super::Revoked {
        type Claims = ();
    }
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `Session<State>` في الحالات الشرعية المعرّفة داخل الحزمة فقط.
pub trait SessionState: sealed::Sealed {}

/// علامة حالة فارغة (0 بايت) غير قابلة للإنشاء خارج الحزمة: جلسة لم تُصادَق بعد (لا تحمل أي `Role`).
#[derive(Debug)]
pub struct Unauthenticated(());

/// علامة حالة فارغة (0 بايت) غير قابلة للإنشاء خارج الحزمة: جلسة مصادَقة نشطة تحمل صلاحية `AuthStore`.
#[derive(Debug)]
pub struct Authenticated(());

/// علامة حالة فارغة (0 بايت) غير قابلة للإنشاء خارج الحزمة: جلسة ملغاة نهائيًا.
#[derive(Debug)]
pub struct Revoked(());

impl SessionState for Unauthenticated {}
impl SessionState for Authenticated {}
impl SessionState for Revoked {}

/// جلسة مستخدم محكومة بآلة حالة وقت الترجمة (`Typestate`) وسمة مختومة (`SessionState`)
/// مع حقول خاصة تمنع التزوير عبر حدود الحزم وفصلٍ تام لسجلّ التدقيق الخارجي ([`AuditSink`]).
pub struct Session<State: SessionState> {
    user_id: UserId,
    username: String,
    claims: State::Claims,
    _state: PhantomData<fn() -> State>,
}

impl<S: SessionState> fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("claims", &self.claims)
            .finish()
    }
}

impl Session<Unauthenticated> {
    /// ينشئ جلسة غير مصادَقة **بدون أي صلاحية `Role`** ويسجّل إنشاءها في مصرف التدقيق الخارجي.
    pub fn new(
        user_id: UserId,
        raw_username: &str,
        audit: &dyn AuditSink,
    ) -> Result<Self, AuthError> {
        let normalized = normalize_label(raw_username);
        if normalized.is_empty() {
            return Err(AuthError::EmptyInput("username"));
        }
        audit.record(AuditEvent::SessionCreated { user_id })?;
        Ok(Self {
            user_id,
            username: normalized.into_owned(),
            claims: (),
            _state: PhantomData,
        })
    }

    /// يستهلك الجلسة غير المصادَقة ويتحقّق من الرمز مقابل [`AuthStore`] الموثوق بزمن ثابت،
    /// مع تسجيل **كلٍ من الفشل والنجاح** في [`AuditSink`] المستقل عن عمر الجلسة.
    ///
    /// # أمثلة
    /// ```
    /// use level_02_auth_fsm::{AuditLog, AuthStore, Role, Session, UserId};
    ///
    /// fn main() -> Result<(), level_02_auth_fsm::AuthError> {
    ///     let uid = UserId::new(42)?;
    ///     let mut store = AuthStore::new();
    ///     store.register(uid, "alice", Role::Editor, "secret-1")?;
    ///     let audit = AuditLog::new();
    ///
    ///     let auth = Session::new(uid, " Alice ", &audit)?
    ///         .authenticate("secret-1", &store, &audit)?;
    ///     assert_eq!(auth.username(), "alice");
    ///     assert_eq!(auth.role(), Role::Editor);
    ///     assert_eq!(audit.len(), 2);
    ///     Ok(())
    /// }
    /// ```
    pub fn authenticate(
        self,
        token: &str,
        store: &AuthStore,
        audit: &dyn AuditSink,
    ) -> Result<Session<Authenticated>, AuthError> {
        match store.verify(self.user_id, &self.username, token) {
            Ok(authoritative_role) => {
                audit.record(AuditEvent::SessionAuthenticated {
                    user_id: self.user_id,
                })?;
                Ok(Session {
                    user_id: self.user_id,
                    username: self.username,
                    claims: authoritative_role,
                    _state: PhantomData,
                })
            }
            Err(err) => {
                // يُسجَّل الفشل في المصرف الخارجي قبل إسقاط Session<Unauthenticated>
                audit.record(AuditEvent::SessionAuthFailed {
                    user_id: self.user_id,
                })?;
                Err(err)
            }
        }
    }
}

impl Session<Authenticated> {
    /// يعيد معرّف المستخدم المرتبط بالجلسة.
    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    /// يعيد اسم المستخدم المطبَّع.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// يعيد الصلاحية المرجعية التي ثبّتها `AuthStore` وقت المصادقة فقط.
    pub fn role(&self) -> Role {
        self.claims
    }

    /// يقرأ مهمة من أي مستودع يطبّق `TaskRepository` ويسجّل الحدث في مصرف التدقيق الخارجي.
    pub fn read_task<'a, R>(
        &self,
        repo: &'a R,
        id: TaskId,
        audit: &dyn AuditSink,
    ) -> Result<&'a Task, AuthError>
    where
        R: TaskRepository<Key = TaskId, Item = Task, Error = AuthError>,
    {
        let task = repo.get(id)?;
        audit.record(AuditEvent::TaskRead { task_id: id })?;
        Ok(task)
    }

    /// ينشئ مهمة جديدة في الفهرس إن كانت صلاحية الجلسة `Editor` على الأقل.
    pub fn create_task(
        &self,
        index: &mut TaskIndex,
        id: TaskId,
        raw_title: &str,
        priority: u8,
        raw_tags: &[&str],
        audit: &dyn AuditSink,
    ) -> Result<(), AuthError> {
        if self.claims < Role::Editor {
            audit.record(AuditEvent::TaskCreateDenied { task_id: id })?;
            return Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: self.claims,
            });
        }
        let task = Task::new(id, self.user_id, raw_title, priority, raw_tags)?;
        index.insert(task)?;
        audit.record(AuditEvent::TaskCreated { task_id: id })?;
        Ok(())
    }

    /// يحدّث حالة مهمة قائمة إن كانت صلاحية الجلسة `Editor` على الأقل.
    pub fn update_task_status(
        &self,
        index: &mut TaskIndex,
        id: TaskId,
        status: TaskStatus,
        audit: &dyn AuditSink,
    ) -> Result<(), AuthError> {
        if self.claims < Role::Editor {
            audit.record(AuditEvent::TaskStatusUpdateDenied { task_id: id })?;
            return Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: self.claims,
            });
        }
        index.update_status(id, status)?;
        audit.record(AuditEvent::TaskStatusUpdated {
            task_id: id,
            status,
        })?;
        Ok(())
    }

    /// يستهلك الجلسة النشطة وينقلها نهائيًا إلى حالة `Revoked` مع تسجيل الإلغاء في المصرف الخارجي.
    pub fn revoke(self, audit: &dyn AuditSink) -> Result<Session<Revoked>, AuthError> {
        audit.record(AuditEvent::SessionRevoked {
            user_id: self.user_id,
        })?;
        Ok(Session {
            user_id: self.user_id,
            username: self.username,
            claims: (),
            _state: PhantomData,
        })
    }
}

impl Session<Revoked> {
    /// يعيد معرّف المستخدم للجلسة الملغاة لأغراض المراجعة فقط.
    pub fn user_id(&self) -> UserId {
        self.user_id
    }
}
