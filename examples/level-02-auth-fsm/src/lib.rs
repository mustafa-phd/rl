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
//! ```compile_fail,E0599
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
//! ```compile_fail,E0599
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
//! ```compile_fail,E0061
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
//! ```compile_fail,E0308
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
//! ```compile_fail,E0451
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
//! ```compile_fail,E0277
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
//! ```compile_fail,E0451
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

pub mod incident;

use secret_primitives::{Choice, SecretString, constant_time_eq_choice};
use std::borrow::Cow;
use std::cell::{Ref, RefCell};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;
use std::ops::{Bound, RangeBounds};
use std::sync::Arc;

/// معرّف مستخدم موجب (`Newtype` بتمثيل شفاف وفجوة صفرية `NonZeroU64` يمنع خلطه مع `TaskId`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserId(NonZeroU64);

impl UserId {
    /// ينشئ معرّف مستخدم صالحًا (`id > 0`).
    pub fn new(id: u64) -> Result<Self, AuthError> {
        NonZeroU64::new(id)
            .map(Self)
            .ok_or(AuthError::InvalidId("user_id"))
    }

    /// يعيد القيمة الرقمية الداخلية للمعرّف.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// معرّف مهمة موجب (`Newtype` بتمثيل شفاف وفجوة صفرية `NonZeroU64` يمنع خلطه مع `UserId`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(NonZeroU64);

impl TaskId {
    /// ينشئ معرّف مهمة صالحًا (`id > 0`).
    pub fn new(id: u64) -> Result<Self, AuthError> {
        NonZeroU64::new(id)
            .map(Self)
            .ok_or(AuthError::InvalidId("task_id"))
    }

    /// يعيد القيمة الرقمية الداخلية للمعرّف.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// صلاحية المستخدم مرتّبة تصاعديًا (`Viewer < Editor < Admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Viewer,
    Editor,
    Admin,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Viewer => "مشاهد",
            Self::Editor => "محرر",
            Self::Admin => "مشرف",
        };
        f.write_str(label)
    }
}

/// دورة حياة المهمة كنوع جبري (ADT).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskStatus {
    Open,
    InProgress,
    Done,
}

/// أخطاء النطاق الصريحة للمكتبة دون أي `unwrap()` أو `panic!`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// معرّف رقمي غير صالح (مثل `0`).
    InvalidId(&'static str),
    /// حقل نصي فارغ بعد إزالة المسافات.
    EmptyInput(&'static str),
    /// محاولة تسجيل مستخدم بمعرّف مسجَّل مسبقًا في `AuthStore`.
    DuplicateUser(UserId),
    /// فشل التحقق من هوية المستخدم أو رمز المصادقة.
    InvalidCredentials,
    /// صلاحية المستخدم أقل من المطلوب للعملية.
    InsufficientRole { required: Role, actual: Role },
    /// محاولة إدراج مهمة بمعرّف موجود مسبقًا.
    DuplicateTask(TaskId),
    /// المهمة المطلوبة غير موجودة في الفهرس.
    TaskNotFound(TaskId),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(field) => write!(f, "معرّف غير صالح في الحقل: {field}"),
            Self::EmptyInput(field) => write!(f, "قيمة فارغة غير مسموحة في الحقل: {field}"),
            Self::DuplicateUser(id) => write!(f, "المستخدم {} مسجَّل مسبقًا", id.get()),
            Self::InvalidCredentials => write!(f, "بيانات المصادقة غير صحيحة"),
            Self::InsufficientRole { required, actual } => {
                write!(
                    f,
                    "الصلاحية غير كافية: المطلوب «{required}» والحالي «{actual}»"
                )
            }
            Self::DuplicateTask(id) => write!(f, "المهمة {} موجودة مسبقًا", id.get()),
            Self::TaskNotFound(id) => write!(f, "المهمة {} غير موجودة", id.get()),
        }
    }
}

impl Error for AuthError {}

/// يطبّع النص (إزالة المسافات وتحويله لأحرف صغيرة) دون تخصيص في الكومة إذا كان جاهزًا أصلًا.
///
/// # أمثلة
/// ```
/// use std::borrow::Cow;
/// use level_02_auth_fsm::normalize_label;
///
/// assert!(matches!(normalize_label("backend"), Cow::Borrowed("backend")));
/// assert!(matches!(normalize_label("  Security "), Cow::Owned(ref s) if s == "security"));
/// ```
pub fn normalize_label(input: &str) -> Cow<'_, str> {
    let trimmed = input.trim();
    if trimmed.len() == input.len()
        && trimmed
            .chars()
            .all(|ch| !ch.is_uppercase() && ch.to_lowercase().eq(std::iter::once(ch)))
    {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(trimmed.to_lowercase())
    }
}

/// حدث تدقيق مهيكَل صفري التخصيص (`Copy`) يغطي جميع انتقالات الجلسات والمهام والحوادث الأمنية.
///
/// لا يحمل أي حقول `String` حتى لا يُجري تسجيل الأحداث أي تخصيص على الكومة؛ وتُحوَّل الأحداث
/// إلى صيغتها النصية المعيارية عند الطلب فقط عبر [`fmt::Display`] أو [`AuditLog::entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditEvent {
    SessionCreated { user_id: UserId },
    SessionAuthenticated { user_id: UserId },
    SessionAuthFailed { user_id: UserId },
    SessionRevoked { user_id: UserId },
    TaskRead { task_id: TaskId },
    TaskCreated { task_id: TaskId },
    TaskCreateDenied { task_id: TaskId },
    TaskStatusUpdated { task_id: TaskId, status: TaskStatus },
    TaskStatusUpdateDenied { task_id: TaskId },
    IncidentDetected { incident_id: incident::IncidentId },
    IncidentTriaged { incident_id: incident::IncidentId },
    IncidentContained { incident_id: incident::IncidentId },
    IncidentResolved { incident_id: incident::IncidentId },
}

impl fmt::Display for AuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::SessionCreated { user_id } => write!(f, "session:created:{}", user_id.get()),
            Self::SessionAuthenticated { user_id } => {
                write!(f, "session:authenticated:{}", user_id.get())
            }
            Self::SessionAuthFailed { user_id } => {
                write!(f, "session:auth_failed:{}", user_id.get())
            }
            Self::SessionRevoked { user_id } => write!(f, "session:revoked:{}", user_id.get()),
            Self::TaskRead { task_id } => write!(f, "task:read:{}", task_id.get()),
            Self::TaskCreated { task_id } => write!(f, "task:created:{}", task_id.get()),
            Self::TaskCreateDenied { task_id } => {
                write!(f, "task:denied_create:{}", task_id.get())
            }
            Self::TaskStatusUpdated { task_id, status } => {
                write!(f, "task:status:{}:{status:?}", task_id.get())
            }
            Self::TaskStatusUpdateDenied { task_id } => {
                write!(f, "task:denied_status:{}", task_id.get())
            }
            Self::IncidentDetected { incident_id } => {
                write!(f, "incident:detected:{}", incident_id.get())
            }
            Self::IncidentTriaged { incident_id } => {
                write!(f, "incident:triaged:{}", incident_id.get())
            }
            Self::IncidentContained { incident_id } => {
                write!(f, "incident:contained:{}", incident_id.get())
            }
            Self::IncidentResolved { incident_id } => {
                write!(f, "incident:resolved:{}", incident_id.get())
            }
        }
    }
}

/// سمة مصرف تدقيق (`AuditSink`) متوافقة مع `dyn` ومفصولة عن عمر الجلسة،
/// بحيث تُحفظ محاولات المصادقة الفاشلة والناجحة حتى عند إسقاط `Session<Unauthenticated>`.
pub trait AuditSink {
    /// يسجّل حدث تدقيق واحدًا بنوع مهيكَل صفري التخصيص داخل المصرف الخارجي.
    fn record(&self, event: AuditEvent);
}

/// سجلّ تدقيق append-only في الذاكرة يعتمد على التعديل الداخلي (`RefCell`) ويبقى حيًا خارج عمر الجلسة.
#[derive(Debug, Default)]
pub struct AuditLog {
    events: RefCell<Vec<AuditEvent>>,
}

impl AuditLog {
    /// ينشئ سجلّ تدقيق فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ سجلّ تدقيق بسعة محجوزة مسبقًا لتسجيل الأحداث بصفر تخصيصات على المسار الساخن.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            events: RefCell::new(Vec::with_capacity(capacity)),
        }
    }

    /// يعيد عدد الأحداث المسجّلة.
    pub fn len(&self) -> usize {
        self.events.borrow().len()
    }

    /// يعيد `true` إذا لم تُسجَّل أي أحداث بعد.
    pub fn is_empty(&self) -> bool {
        self.events.borrow().is_empty()
    }

    /// يمنح وصولًا مستعارًا لشريحة الأحداث المسجّلة دون نسخ المتجه الداخلي (`Vec<AuditEvent>`).
    pub fn borrow_events(&self) -> Ref<'_, [AuditEvent]> {
        Ref::map(self.events.borrow(), Vec::as_slice)
    }

    /// يمرّر شريحة الأحداث المسجّلة إلى دالة مغلقة دون نسخ المتجه الداخلي (`Vec<AuditEvent>`).
    pub fn with_events<R>(&self, f: impl FnOnce(&[AuditEvent]) -> R) -> R {
        let events = self.events.borrow();
        f(events.as_slice())
    }

    /// يعيد لقطة مملوكة مستقلة ومرتّبة زمنيًا من جميع الأحداث المهيكَلة المسجّلة.
    ///
    /// يُفضَّل استخدام [`Self::with_events`] أو [`Self::borrow_events`] لتجنّب نسخ المتجه الكامل.
    pub fn events(&self) -> Vec<AuditEvent> {
        self.events.borrow().clone()
    }

    /// يعيد لقطة مستقلة ومرتّبة زمنيًا من جميع الأحداث المسجّلة بصيغتها النصية المعيارية.
    pub fn entries(&self) -> Vec<String> {
        self.events
            .borrow()
            .iter()
            .map(ToString::to_string)
            .collect()
    }
}

impl AuditSink for AuditLog {
    fn record(&self, event: AuditEvent) {
        self.events.borrow_mut().push(event);
    }
}

#[derive(Debug)]
struct StoredIdentity {
    username: String,
    role: Role,
    token_verifier: SecretString,
}

/// سجلّ هويات موثوق (`IdentityRegistry` / `AuthStore`) يحفظ الصلاحية المرجعية (`Role`)
/// ومحقّق الرمز السري (`SecretString` بـ `ZeroizeOnDrop`)، ويُعدّ المصدر الوحيد للثقة عند المصادقة.
#[derive(Debug)]
pub struct AuthStore {
    identities: HashMap<UserId, StoredIdentity>,
    dummy_identity: StoredIdentity,
}

impl Default for AuthStore {
    fn default() -> Self {
        Self {
            identities: HashMap::new(),
            dummy_identity: StoredIdentity {
                username: String::from("dummy-user-placeholder"),
                role: Role::Viewer,
                token_verifier: SecretString::new("dummy-token-verifier-placeholder"),
            },
        }
    }
}

impl AuthStore {
    /// ينشئ سجلّ هويات فارغًا مع هوية وهمية ثابتة لمنع التسريب الزمني عند غياب `user_id`.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل هوية مستخدم موثوقة مع صلاحيته المرجعية ورمزه السري.
    pub fn register(
        &mut self,
        user_id: UserId,
        raw_username: &str,
        role: Role,
        secret_token: &str,
    ) -> Result<(), AuthError> {
        let normalized = normalize_label(raw_username);
        if normalized.is_empty() {
            return Err(AuthError::EmptyInput("username"));
        }
        if secret_token.trim().is_empty() {
            return Err(AuthError::EmptyInput("token"));
        }
        if self.identities.contains_key(&user_id) {
            return Err(AuthError::DuplicateUser(user_id));
        }
        self.identities.insert(
            user_id,
            StoredIdentity {
                username: normalized.into_owned(),
                role,
                token_verifier: SecretString::new(secret_token),
            },
        );
        Ok(())
    }

    /// يتحقّق من الهوية والرمز بزمن ثابت ودون تفريع مبكر على غياب `user_id`،
    /// ويعيد الصلاحية المرجعية من السجلّ فقط.
    pub(crate) fn verify(
        &self,
        user_id: UserId,
        normalized_username: &str,
        presented_token: &str,
    ) -> Result<Role, AuthError> {
        let token_non_empty = Choice::from(u8::from(!presented_token.trim().is_empty()));
        let (identity, user_present) = match self.identities.get(&user_id) {
            Some(found) => (found, Choice::from(1u8)),
            None => (&self.dummy_identity, Choice::from(0u8)),
        };
        let token_ok = constant_time_eq_choice(
            presented_token.as_bytes(),
            identity.token_verifier.as_bytes(),
        );
        let user_ok =
            constant_time_eq_choice(normalized_username.as_bytes(), identity.username.as_bytes());
        let authorized = token_non_empty & user_present & token_ok & user_ok;
        if bool::from(authorized) {
            Ok(identity.role)
        } else {
            Err(AuthError::InvalidCredentials)
        }
    }
}

mod sealed {
    use crate::Role;

    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ `SessionState` لأنواع مصطنعة،
    /// وتربط كل حالة بنوع المطالبات المسموح بحمله في الذاكرة (`()` لغير المصادَقة و `Role` للمصادَقة).
    pub trait Sealed {
        type Claims: std::fmt::Debug;
    }

    impl Sealed for crate::Unauthenticated {
        type Claims = ();
    }

    impl Sealed for crate::Authenticated {
        type Claims = Role;
    }

    impl Sealed for crate::Revoked {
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
        audit.record(AuditEvent::SessionCreated { user_id });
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
                });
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
                });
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
        audit.record(AuditEvent::TaskRead { task_id: id });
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
            audit.record(AuditEvent::TaskCreateDenied { task_id: id });
            return Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: self.claims,
            });
        }
        let task = Task::new(id, self.user_id, raw_title, priority, raw_tags)?;
        index.insert(task)?;
        audit.record(AuditEvent::TaskCreated { task_id: id });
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
            audit.record(AuditEvent::TaskStatusUpdateDenied { task_id: id });
            return Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: self.claims,
            });
        }
        index.update_status(id, status)?;
        audit.record(AuditEvent::TaskStatusUpdated {
            task_id: id,
            status,
        });
        Ok(())
    }

    /// يستهلك الجلسة النشطة وينقلها نهائيًا إلى حالة `Revoked` مع تسجيل الإلغاء في المصرف الخارجي.
    pub fn revoke(self, audit: &dyn AuditSink) -> Session<Revoked> {
        audit.record(AuditEvent::SessionRevoked {
            user_id: self.user_id,
        });
        Session {
            user_id: self.user_id,
            username: self.username,
            claims: (),
            _state: PhantomData,
        }
    }
}

impl Session<Revoked> {
    /// يعيد معرّف المستخدم للجلسة الملغاة لأغراض المراجعة فقط.
    pub fn user_id(&self) -> UserId {
        self.user_id
    }
}

/// مهمة نطاقية محفوظة داخل الفهرس مع وسوم مرتّبة وفريدة ومشتركة التخصيص (`BTreeSet<Arc<str>>`).
///
/// جميع الحقول خاصة لفرض مبدأ "حلّل ولا تتحقق فقط" (`Parse, don't validate`) عبر `Task::new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    id: TaskId,
    owner: UserId,
    title: String,
    priority: u8,
    status: TaskStatus,
    tags: BTreeSet<Arc<str>>,
}

impl Task {
    /// يبني مهمة جديدة مع تطبيع العنوان والوسوم عبر `Cow<'_, str>` وتخزين الوسوم كـ `Arc<str>`.
    pub fn new(
        id: TaskId,
        owner: UserId,
        raw_title: &str,
        priority: u8,
        raw_tags: &[&str],
    ) -> Result<Self, AuthError> {
        let title = raw_title.trim();
        if title.is_empty() {
            return Err(AuthError::EmptyInput("title"));
        }
        let mut tags: BTreeSet<Arc<str>> = BTreeSet::new();
        for &raw in raw_tags {
            let normalized = normalize_label(raw);
            if !normalized.is_empty() && !tags.contains(normalized.as_ref()) {
                tags.insert(Arc::<str>::from(normalized.as_ref()));
            }
        }
        Ok(Self {
            id,
            owner,
            title: title.to_owned(),
            priority,
            status: TaskStatus::Open,
            tags,
        })
    }

    /// يعيد معرّف المهمة.
    pub fn id(&self) -> TaskId {
        self.id
    }

    /// يعيد معرّف مالك المهمة.
    pub fn owner(&self) -> UserId {
        self.owner
    }

    /// يعيد عنوان المهمة المطبَّع.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// يعيد أولوية المهمة.
    pub fn priority(&self) -> u8 {
        self.priority
    }

    /// يعيد الحالة الحالية للمهمة.
    pub fn status(&self) -> TaskStatus {
        self.status
    }

    /// يعيد مجموعة الوسوم المرتّبة والفريدة للمهمة بمؤشرات `Arc<str>` مشتركة.
    pub fn tags(&self) -> &BTreeSet<Arc<str>> {
        &self.tags
    }
}

/// سمة مستودع عامة تستخدم الأنواع المرتبطة (`Associated Types`) لعزل التخزين عن منطق الجلسة.
pub trait TaskRepository {
    type Key;
    type Item;
    type Error;

    /// يجلب عنصرًا بالمعرّف أو يعيد خطأ صريحًا.
    fn get(&self, key: Self::Key) -> Result<&Self::Item, Self::Error>;

    /// يعيد إجمالي عدد العناصر المخزّنة.
    fn count(&self) -> usize;
}

/// فهرس مهام يجمع `BTreeMap` (ترتيب حتمي واستعلامات مجال)، وفهرسًا ثانويًا
/// `HashMap<UserId, BTreeSet<TaskId>>` (عدّ `O(1)` واسترجاع مهام المستخدم بترتيب حتمي دون مسح كامل)،
/// و `BTreeSet<Arc<str>>` لتوحيد الوسوم (`interning`) ومشاركة تخصيصاتها مع المهام دون نسخ سلاسل مكرّرة.
#[derive(Debug, Default)]
pub struct TaskIndex {
    tasks: BTreeMap<TaskId, Task>,
    tasks_by_user: HashMap<UserId, BTreeSet<TaskId>>,
    tags: BTreeSet<Arc<str>>,
}

impl TaskIndex {
    /// ينشئ فهرس مهام فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يدرج مهمة جديدة ويرفض التكرار ببحث واحد عبر `Entry API`، مع تحديث فهرس المستخدم
    /// وتوحيد وسوم المهمة (`Arc<str>` interning) بحيث تشترك `Task.tags` و `TaskIndex.tags`
    /// في نفس التخصيص على الكومة دون نسخ سلاسل مكرّرة.
    pub fn insert(&mut self, mut task: Task) -> Result<(), AuthError> {
        let id = task.id;
        match self.tasks.entry(id) {
            Entry::Occupied(_) => Err(AuthError::DuplicateTask(id)),
            Entry::Vacant(slot) => {
                let owner = task.owner;
                // نمرّ على وسوم المهمة بترتيب تصاعدي ونوحّد كل وسم مقابل `self.tags`:
                // - إن كان الوسم موجودًا مسبقًا، نبدّل المؤشر في مكانه عبر `BTreeSet::replace` (صفر تخصيصات).
                // - إن كان الوسم جديدًا، نشارك نفس `Arc<str>` داخل `self.tags` عبر `Arc::clone` (صفر تخصيص نصي).
                let mut cursor: Option<Arc<str>> = None;
                loop {
                    let (shared, needs_replace) = {
                        let next_tag = match &cursor {
                            None => task.tags.first(),
                            Some(prev) => task
                                .tags
                                .range::<str, _>((Bound::Excluded(prev.as_ref()), Bound::Unbounded))
                                .next(),
                        };
                        let Some(tag) = next_tag else {
                            break;
                        };
                        if let Some(interned) = self.tags.get(tag.as_ref()) {
                            let shared = Arc::clone(interned);
                            let needs_replace = !Arc::ptr_eq(interned, tag);
                            (shared, needs_replace)
                        } else {
                            let shared = Arc::clone(tag);
                            self.tags.insert(Arc::clone(&shared));
                            (shared, false)
                        }
                    };
                    if needs_replace {
                        task.tags.replace(Arc::clone(&shared));
                    }
                    cursor = Some(shared);
                }
                slot.insert(task);
                self.tasks_by_user.entry(owner).or_default().insert(id);
                Ok(())
            }
        }
    }

    /// يحدّث حالة مهمة موجودة في الفهرس.
    pub fn update_status(&mut self, id: TaskId, status: TaskStatus) -> Result<(), AuthError> {
        let task = self.tasks.get_mut(&id).ok_or(AuthError::TaskNotFound(id))?;
        task.status = status;
        Ok(())
    }

    /// يعيد عدد مهام مستخدم محدد بـ `O(1)` متوقّع عبر الفهرس الثانوي `tasks_by_user`.
    pub fn user_task_count(&self, user: UserId) -> usize {
        self.tasks_by_user.get(&user).map_or(0, BTreeSet::len)
    }

    /// يعيد مكررًا كسولًا ومرتّبًا حتميًا للمهام ضمن مجال معرّفات عبر `BTreeMap::range`.
    pub fn range_tasks<R>(&self, range: R) -> impl Iterator<Item = &Task>
    where
        R: RangeBounds<TaskId>,
    {
        self.tasks.range(range).map(|(_, task)| task)
    }

    /// يصفّي المهام بدالة مغلقة (`Closure`) دون تخصيص `Vec` وسيط.
    pub fn filter_tasks<'a, F>(&'a self, predicate: F) -> impl Iterator<Item = &'a Task>
    where
        F: Fn(&Task) -> bool + 'a,
    {
        self.tasks.values().filter(move |task| predicate(task))
    }

    /// يعيد مكررًا كسولًا ومرتّبًا حتميًا حسب `TaskId` للمهام المملوكة لمستخدم معيّن عبر الفهرس الثانوي
    /// (`O(k_user log N)` و `O(1)` عند غياب مهام للمستخدم دون مسح كامل للفهرس).
    pub fn tasks_for_user(&self, user: UserId) -> impl Iterator<Item = &Task> {
        self.tasks_by_user
            .get(&user)
            .into_iter()
            .flat_map(|ids| ids.iter())
            .filter_map(|id| self.tasks.get(id))
    }

    /// يعدّ المهام المطابقة لشرط محدّد باستخدام مكرر صفري التكلفة.
    pub fn count_matching<F>(&self, predicate: F) -> usize
    where
        F: Fn(&Task) -> bool,
    {
        self.tasks.values().filter(|task| predicate(task)).count()
    }

    /// يعيد كل الوسوم الفريدة مرتّبة أبجديًا عبر `BTreeSet`.
    pub fn all_tags(&self) -> impl Iterator<Item = &str> {
        self.tags.iter().map(Arc::as_ref)
    }

    /// يعيد المؤشر الموحَّد (`Arc<str>`) لوسم مسجَّل في الفهرس للتحقق من مشاركة التخصيص.
    pub fn interned_tag(&self, tag: &str) -> Option<&Arc<str>> {
        self.tags.get(tag)
    }
}

impl TaskRepository for TaskIndex {
    type Key = TaskId;
    type Item = Task;
    type Error = AuthError;

    fn get(&self, key: Self::Key) -> Result<&Self::Item, Self::Error> {
        self.tasks.get(&key).ok_or(AuthError::TaskNotFound(key))
    }

    fn count(&self) -> usize {
        self.tasks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_test_utils::assert_copy;
    use secret_primitives::constant_time_eq;

    #[test]
    fn normalize_label_borrows_when_clean_and_allocates_only_when_needed() {
        let clean = normalize_label("security-audit");
        assert!(matches!(clean, Cow::Borrowed("security-audit")));

        let dirty = normalize_label("  Auth_FSM ");
        assert!(matches!(dirty, Cow::Owned(ref value) if value == "auth_fsm"));
    }

    #[test]
    fn normalize_label_handles_unicode_titlecase_without_stale_borrow() {
        // الحرف `ǅ` (U+01C5) هو حرف Titlecase: الدالة `is_uppercase()` تعيد `false` له،
        // لكن `to_lowercase()` تحوّله إلى `ǆ` (U+01C6)، لذا يجب تخصيصه وتطبيعه لا استعارته كما هو.
        let single = normalize_label("ǅ");
        assert!(matches!(single, Cow::Owned(ref value) if value == "ǆ"));

        let prefixed = normalize_label("ǅabc");
        assert!(matches!(prefixed, Cow::Owned(ref value) if value == "ǆabc"));

        let already_lower = normalize_label("ǆabc");
        assert!(matches!(already_lower, Cow::Borrowed("ǆabc")));
    }

    #[test]
    fn constant_time_eq_compares_all_bytes_accurately() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"tok-secret-123", b"tok-secret-123"));
        assert!(!constant_time_eq(b"tok-secret-123", b"Tok-secret-123"));
        assert!(!constant_time_eq(b"tok-secret-123", b"tok-secret-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn full_session_lifecycle_and_decoupled_audit_log() -> Result<(), AuthError> {
        let alice = UserId::new(1)?;
        let t1 = TaskId::new(10)?;
        let t2 = TaskId::new(20)?;
        let mut index = TaskIndex::new();
        let mut store = AuthStore::new();
        store.register(alice, "alice", Role::Editor, "s3cr3t-token")?;
        let audit = AuditLog::new();

        let session =
            Session::new(alice, " Alice ", &audit)?.authenticate("s3cr3t-token", &store, &audit)?;
        assert_eq!(session.user_id(), alice);
        assert_eq!(session.username(), "alice");
        assert_eq!(session.role(), Role::Editor);

        session.create_task(
            &mut index,
            t1,
            "تطبيق Typestate",
            9,
            &["Rust", "security", "rust"],
            &audit,
        )?;
        session.create_task(
            &mut index,
            t2,
            "فهرسة BTreeMap",
            5,
            &["collections"],
            &audit,
        )?;
        session.update_task_status(&mut index, t1, TaskStatus::InProgress, &audit)?;

        let fetched = session.read_task(&index, t1, &audit)?;
        assert_eq!(fetched.id(), t1);
        assert_eq!(fetched.owner(), alice);
        assert_eq!(fetched.title(), "تطبيق Typestate");
        assert_eq!(fetched.priority(), 9);
        assert_eq!(fetched.status(), TaskStatus::InProgress);
        assert_eq!(
            fetched.tags().iter().map(Arc::as_ref).collect::<Vec<_>>(),
            vec!["rust", "security"]
        );

        let revoked = session.revoke(&audit);
        assert_eq!(revoked.user_id(), alice);
        assert_eq!(audit.len(), 7);
        assert_eq!(
            audit.entries(),
            vec![
                "session:created:1",
                "session:authenticated:1",
                "task:created:10",
                "task:created:20",
                "task:status:10:InProgress",
                "task:read:10",
                "session:revoked:1",
            ]
        );
        Ok(())
    }

    #[test]
    fn failed_authentication_records_durable_audit_entry_even_when_session_drops()
    -> Result<(), AuthError> {
        let uid = UserId::new(9)?;
        let mut store = AuthStore::new();
        store.register(uid, "bob", Role::Viewer, "real-token")?;
        let audit = AuditLog::new();

        let unauth = Session::new(uid, "bob", &audit)?;
        let err = unauth
            .authenticate("wrong-token", &store, &audit)
            .unwrap_err();
        assert_eq!(err, AuthError::InvalidCredentials);
        assert_eq!(
            audit.entries(),
            vec!["session:created:9", "session:auth_failed:9"]
        );
        Ok(())
    }

    #[test]
    fn collections_entry_api_range_queries_and_iterators() -> Result<(), AuthError> {
        let alice = UserId::new(1)?;
        let bob = UserId::new(2)?;
        let mut index = TaskIndex::new();
        let mut store = AuthStore::new();
        store.register(alice, "alice", Role::Admin, "tok-a")?;
        store.register(bob, "bob", Role::Editor, "tok-b")?;
        let audit = AuditLog::new();

        let s_alice =
            Session::new(alice, "alice", &audit)?.authenticate("tok-a", &store, &audit)?;
        let s_bob = Session::new(bob, "bob", &audit)?.authenticate("tok-b", &store, &audit)?;

        s_alice.create_task(
            &mut index,
            TaskId::new(30)?,
            "مراجعة الصلاحيات",
            8,
            &["auth", "sec"],
            &audit,
        )?;
        s_alice.create_task(
            &mut index,
            TaskId::new(10)?,
            "تهيئة الفهرس",
            3,
            &["core"],
            &audit,
        )?;
        s_bob.create_task(
            &mut index,
            TaskId::new(20)?,
            "كتابة الاختبارات",
            9,
            &["tests", "auth"],
            &audit,
        )?;

        assert_eq!(index.count(), 3);
        assert_eq!(index.user_task_count(alice), 2);
        assert_eq!(index.user_task_count(bob), 1);
        assert_eq!(index.user_task_count(UserId::new(99)?), 0);

        let ranged_ids: Vec<u64> = index
            .range_tasks(TaskId::new(10)?..=TaskId::new(25)?)
            .map(|task| task.id().get())
            .collect();
        assert_eq!(ranged_ids, vec![10, 20]);

        let alice_ids: Vec<u64> = index.tasks_for_user(alice).map(|t| t.id().get()).collect();
        assert_eq!(alice_ids, vec![10, 30]);

        assert_eq!(index.count_matching(|task| task.priority() >= 8), 2);
        assert_eq!(
            index.all_tags().collect::<Vec<_>>(),
            vec!["auth", "core", "sec", "tests"]
        );
        Ok(())
    }

    #[test]
    fn error_paths_and_role_enforcement() -> Result<(), AuthError> {
        assert_eq!(UserId::new(0), Err(AuthError::InvalidId("user_id")));
        assert_eq!(TaskId::new(0), Err(AuthError::InvalidId("task_id")));

        let uid = UserId::new(5)?;
        let audit = AuditLog::new();
        assert_eq!(
            Session::new(uid, "   ", &audit).unwrap_err(),
            AuthError::EmptyInput("username")
        );

        let mut store = AuthStore::new();
        store.register(uid, "viewer", Role::Viewer, "ok")?;
        assert_eq!(
            store.register(uid, "dup", Role::Admin, "x"),
            Err(AuthError::DuplicateUser(uid))
        );
        assert!(format!("{store:?}").contains("[REDACTED]"));

        let unauth = Session::new(uid, "viewer", &audit)?;
        assert_eq!(
            unauth.authenticate("wrong", &store, &audit).unwrap_err(),
            AuthError::InvalidCredentials
        );

        let viewer = Session::new(uid, "viewer", &audit)?.authenticate("ok", &store, &audit)?;
        let mut index = TaskIndex::new();
        assert_eq!(
            viewer.create_task(&mut index, TaskId::new(1)?, "ممنوع", 1, &[], &audit),
            Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: Role::Viewer,
            })
        );
        assert!(
            audit
                .entries()
                .contains(&String::from("task:denied_create:1"))
        );
        let denied_event = AuditEvent::TaskCreateDenied {
            task_id: TaskId::new(1)?,
        };
        assert!(audit.with_events(|events| events.contains(&denied_event)));
        assert!(audit.borrow_events().contains(&denied_event));
        Ok(())
    }

    #[test]
    fn audit_log_borrows_event_slice_without_cloning() -> Result<(), AuthError> {
        let uid = UserId::new(3)?;
        let tid = TaskId::new(11)?;
        let audit = AuditLog::with_capacity(4);
        audit.record(AuditEvent::SessionCreated { user_id: uid });
        audit.record(AuditEvent::TaskRead { task_id: tid });

        let expected = [
            AuditEvent::SessionCreated { user_id: uid },
            AuditEvent::TaskRead { task_id: tid },
        ];

        let borrowed_ptr = {
            let borrowed = audit.borrow_events();
            assert_eq!(&*borrowed, &expected);
            borrowed.as_ptr()
        };

        let visitor_ptr = audit.with_events(|events| {
            assert_eq!(events, &expected);
            events.as_ptr()
        });

        // كلا الأسلوبين يعيران الشريحة الداخلية نفسها مباشرة دون نسخ Vec.
        assert_eq!(borrowed_ptr, visitor_ptr);
        Ok(())
    }

    #[test]
    fn task_index_interns_and_shares_arc_str_tags_across_tasks() -> Result<(), AuthError> {
        let alice = UserId::new(1)?;
        let bob = UserId::new(2)?;
        let t1 = TaskId::new(100)?;
        let t2 = TaskId::new(200)?;

        let mut index = TaskIndex::new();
        index.insert(Task::new(t1, alice, "مهمة أولى", 5, &["Security", "rust"])?)?;
        index.insert(Task::new(t2, bob, "مهمة ثانية", 3, &["RUST", "ops"])?)?;

        let task1 = index.get(t1)?;
        let task2 = index.get(t2)?;

        let idx_rust = index.interned_tag("rust").expect("rust tag must exist");
        let idx_security = index
            .interned_tag("security")
            .expect("security tag must exist");
        let idx_ops = index.interned_tag("ops").expect("ops tag must exist");

        let t1_rust = task1.tags().get("rust").expect("task1 rust tag");
        let t1_security = task1.tags().get("security").expect("task1 security tag");
        let t2_rust = task2.tags().get("rust").expect("task2 rust tag");
        let t2_ops = task2.tags().get("ops").expect("task2 ops tag");

        // Task.tags و TaskIndex.tags والمهام المتعددة تشترك في نفس مؤشر Arc<str> على الكومة.
        assert!(Arc::ptr_eq(idx_rust, t1_rust));
        assert!(Arc::ptr_eq(idx_rust, t2_rust));
        assert!(Arc::ptr_eq(t1_rust, t2_rust));
        assert!(Arc::ptr_eq(idx_security, t1_security));
        assert!(Arc::ptr_eq(idx_ops, t2_ops));
        assert_eq!(Arc::strong_count(idx_rust), 3);
        assert_eq!(Arc::strong_count(idx_security), 2);
        assert_eq!(Arc::strong_count(idx_ops), 2);
        Ok(())
    }

    #[test]
    fn branchless_verify_rejects_unknown_users_empty_tokens_and_dummy_spoofs_uniformly()
    -> Result<(), AuthError> {
        assert_copy::<AuditEvent>();

        let existing = UserId::new(10)?;
        let unknown = UserId::new(999)?;
        let mut store = AuthStore::new();
        store.register(existing, "alice", Role::Admin, "real-secret-token")?;

        // 1) معرّف مستخدم غير موجود يعيد InvalidCredentials حتى عند تمرير بيانات الهوية الوهمية
        assert_eq!(
            store.verify(
                unknown,
                "dummy-user-placeholder",
                "dummy-token-verifier-placeholder"
            ),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            store.verify(unknown, "alice", "real-secret-token"),
            Err(AuthError::InvalidCredentials)
        );

        // 2) رمز فارغ أو مسافات فقط يُرفض بنفس الخطأ دون تسريب
        assert_eq!(
            store.verify(existing, "alice", ""),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            store.verify(existing, "alice", "   "),
            Err(AuthError::InvalidCredentials)
        );

        // 3) اسم مستخدم خاطئ أو رمز خاطئ يعيدان نفس الخطأ تمامًا
        assert_eq!(
            store.verify(existing, "bob", "real-secret-token"),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            store.verify(existing, "alice", "wrong-secret-token"),
            Err(AuthError::InvalidCredentials)
        );

        // 4) البيانات الصحيحة تعيد الصلاحية المرجعية من السجلّ
        assert_eq!(
            store.verify(existing, "alice", "real-secret-token"),
            Ok(Role::Admin)
        );
        Ok(())
    }
}
