//! مكتبة مرجعية للمستوى 2 (دروس 2.1–2.6) بصفر تبعيات خارجية (`std` فقط):
//! - الأنواع الجبرية و `Newtype` (`UserId`, `TaskId`, `Role`, `TaskStatus`, `AuthError`).
//! - آلة حالة جلسة بنمط `Typestate` و `PhantomData<fn() -> State>` (`Unauthenticated` -> `Authenticated` -> `Revoked`).
//! - السمات والأنواع المرتبطة (`TaskRepository`) والمكررات الكسولة والدوال المغلقة.
//! - التطبيع الصفري النسخ بـ `Cow<'a, str>` والتعديل الداخلي بـ `RefCell` لسجل التدقيق.
//! - هياكل البيانات: `HashMap` مع `Entry API`، و `BTreeMap` للاستعلامات المرتّبة، و `BTreeSet` للوسوم الفريدة.
//!
//! # استحالة استدعاء عمليات المصادقة على جلسة غير مصادَقة
//! ```compile_fail,E0599
//! use level_02_auth_fsm::{Role, Session, TaskId, TaskIndex, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(1)?;
//!     let task_id = TaskId::new(10)?;
//!     let index = TaskIndex::new();
//!     let session = Session::new(user, "alice", Role::Admin)?;
//!     // ❌ خطأ ترجمة E0599: `read_task` غير معرّفة على `Session<Unauthenticated>`
//!     let _ = session.read_task(&index, task_id);
//!     Ok(())
//! }
//! ```
//!
//! # استحالة إعادة استخدام جلسة بعد إلغائها (`Revoked`)
//! ```compile_fail,E0599
//! use level_02_auth_fsm::{Role, Session, TaskId, TaskIndex, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(1)?;
//!     let task_id = TaskId::new(10)?;
//!     let index = TaskIndex::new();
//!     let session = Session::new(user, "alice", Role::Admin)?
//!         .authenticate("tok-secret", "tok-secret")?;
//!     let revoked = session.revoke();
//!     // ❌ خطأ ترجمة E0599: `read_task` غير معرّفة على `Session<Revoked>`
//!     let _ = revoked.read_task(&index, task_id);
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
//! use std::cell::RefCell;
//! use std::marker::PhantomData;
//! use level_02_auth_fsm::{Authenticated, Role, Session, UserId};
//!
//! fn main() -> Result<(), level_02_auth_fsm::AuthError> {
//!     let user = UserId::new(1)?;
//!     // ❌ خطأ ترجمة E0451: حقول `Session` خاصة لا يمكن بناؤها مباشرةً لتجاوز المصادقة
//!     let _forged: Session<Authenticated> = Session {
//!         user_id: user,
//!         username: String::from("root"),
//!         role: Role::Admin,
//!         audit_log: RefCell::new(Vec::new()),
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

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;
use std::ops::RangeBounds;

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
    /// فشل التحقق من رمز المصادقة.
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

/// يقارن شريحتَي بايت دون خروج مبكر عند أول بايت مختلف للحد من تسريب المحتوى عبر التوقيت
/// (تطبيق تعليمي بصفر تبعيات).
///
/// ملاحظة أمنية: فحص اختلاف الطول (`a.len() != b.len()`) قد يكشف طول الرمز المتوقَّع؛
/// وفي أنظمة الإنتاج يُفضَّل استخدام حزمة متخصصة مثل `subtle::ConstantTimeEq`
/// أو مقارنة وسوم HMAC ثابتة الطول لأن المحسِّن (`LLVM`) قد يعيد ترتيب العمليات في الشيفرة الصافية.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(lhs ^ rhs);
    }
    std::hint::black_box(diff) == 0
}

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ `SessionState` لأنواع مصطنعة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `Session<State>` في الحالات الشرعية المعرّفة داخل الحزمة فقط.
pub trait SessionState: sealed::Sealed {}

/// علامة حالة فارغة (0 بايت) غير قابلة للإنشاء خارج الحزمة: جلسة لم تُصادَق بعد.
#[derive(Debug)]
pub struct Unauthenticated(());

/// علامة حالة فارغة (0 بايت) غير قابلة للإنشاء خارج الحزمة: جلسة مصادَقة نشطة.
#[derive(Debug)]
pub struct Authenticated(());

/// علامة حالة فارغة (0 بايت) غير قابلة للإنشاء خارج الحزمة: جلسة ملغاة نهائيًا.
#[derive(Debug)]
pub struct Revoked(());

impl sealed::Sealed for Unauthenticated {}
impl sealed::Sealed for Authenticated {}
impl sealed::Sealed for Revoked {}

impl SessionState for Unauthenticated {}
impl SessionState for Authenticated {}
impl SessionState for Revoked {}

/// جلسة مستخدم محكومة بآلة حالة وقت الترجمة (`Typestate`) وسمة مختومة (`SessionState`)
/// مع حقول خاصة تمنع التزوير عبر حدود الحزم وسجل تدقيق داخلي عبر `RefCell`.
pub struct Session<State: SessionState> {
    user_id: UserId,
    username: String,
    role: Role,
    audit_log: RefCell<Vec<String>>,
    _state: PhantomData<fn() -> State>,
}

impl<S: SessionState> fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("audit_log", &self.audit_log)
            .finish()
    }
}

impl Session<Unauthenticated> {
    /// ينشئ جلسة غير مصادَقة بعد التحقق من اسم المستخدم وتطبيعه عبر `Cow<'_, str>`.
    pub fn new(user_id: UserId, raw_username: &str, role: Role) -> Result<Self, AuthError> {
        let normalized = normalize_label(raw_username);
        if normalized.is_empty() {
            return Err(AuthError::EmptyInput("username"));
        }
        Ok(Self {
            user_id,
            username: normalized.into_owned(),
            role,
            audit_log: RefCell::new(vec![String::from("session:created")]),
            _state: PhantomData,
        })
    }

    /// يستهلك الجلسة غير المصادَقة وينقلها إلى `Session<Authenticated>` عند تطابق الرمز.
    ///
    /// # أمثلة
    /// ```
    /// use level_02_auth_fsm::{Role, Session, UserId};
    ///
    /// fn main() -> Result<(), level_02_auth_fsm::AuthError> {
    ///     let uid = UserId::new(42)?;
    ///     let auth = Session::new(uid, " Alice ", Role::Editor)?
    ///         .authenticate("secret-1", "secret-1")?;
    ///     assert_eq!(auth.username(), "alice");
    ///     assert_eq!(auth.audit_count(), 2);
    ///     Ok(())
    /// }
    /// ```
    pub fn authenticate(
        self,
        token: &str,
        expected_token: &str,
    ) -> Result<Session<Authenticated>, AuthError> {
        if token.trim().is_empty() || !constant_time_eq(token.as_bytes(), expected_token.as_bytes())
        {
            return Err(AuthError::InvalidCredentials);
        }
        self.audit_log
            .borrow_mut()
            .push(String::from("session:authenticated"));
        Ok(Session {
            user_id: self.user_id,
            username: self.username,
            role: self.role,
            audit_log: self.audit_log,
            _state: PhantomData,
        })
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

    /// يعيد صلاحية المستخدم.
    pub fn role(&self) -> Role {
        self.role
    }

    /// يقرأ مهمة من أي مستودع يطبّق `TaskRepository` ويسجّل الحدث داخليًا عبر `RefCell`.
    pub fn read_task<'a, R>(&self, repo: &'a R, id: TaskId) -> Result<&'a Task, AuthError>
    where
        R: TaskRepository<Key = TaskId, Item = Task, Error = AuthError>,
    {
        let task = repo.get(id)?;
        self.audit_log
            .borrow_mut()
            .push(format!("task:read:{}", id.get()));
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
    ) -> Result<(), AuthError> {
        if self.role < Role::Editor {
            return Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: self.role,
            });
        }
        let task = Task::new(id, self.user_id, raw_title, priority, raw_tags)?;
        index.insert(task)?;
        self.audit_log
            .borrow_mut()
            .push(format!("task:created:{}", id.get()));
        Ok(())
    }

    /// يحدّث حالة مهمة قائمة إن كانت صلاحية الجلسة `Editor` على الأقل.
    pub fn update_task_status(
        &self,
        index: &mut TaskIndex,
        id: TaskId,
        status: TaskStatus,
    ) -> Result<(), AuthError> {
        if self.role < Role::Editor {
            return Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: self.role,
            });
        }
        index.update_status(id, status)?;
        self.audit_log
            .borrow_mut()
            .push(format!("task:status:{}:{status:?}", id.get()));
        Ok(())
    }

    /// يعيد عدد الأحداث المسجّلة في سجل التدقيق الداخلي.
    pub fn audit_count(&self) -> usize {
        self.audit_log.borrow().len()
    }

    /// يعيد نسخة مرتّبة زمنيًا من سجل التدقيق.
    pub fn audit_entries(&self) -> Vec<String> {
        self.audit_log.borrow().clone()
    }

    /// يستهلك الجلسة النشطة وينقلها نهائيًا إلى حالة `Revoked`.
    pub fn revoke(self) -> Session<Revoked> {
        self.audit_log
            .borrow_mut()
            .push(String::from("session:revoked"));
        Session {
            user_id: self.user_id,
            username: self.username,
            role: self.role,
            audit_log: self.audit_log,
            _state: PhantomData,
        }
    }
}

impl Session<Revoked> {
    /// يعيد معرّف المستخدم للجلسة الملغاة لأغراض المراجعة فقط.
    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    /// يعيد عدد الأحداث النهائي المسجّل قبل الإلغاء وبعده.
    pub fn audit_count(&self) -> usize {
        self.audit_log.borrow().len()
    }

    /// يعيد سجل التدقيق الكامل للجلسة الملغاة.
    pub fn audit_entries(&self) -> Vec<String> {
        self.audit_log.borrow().clone()
    }
}

/// مهمة نطاقية محفوظة داخل الفهرس مع وسوم مرتّبة وفريدة (`BTreeSet`).
///
/// جميع الحقول خاصة لفرض مبدأ "حلّل ولا تتحقق فقط" (`Parse, don't validate`) عبر `Task::new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    id: TaskId,
    owner: UserId,
    title: String,
    priority: u8,
    status: TaskStatus,
    tags: BTreeSet<String>,
}

impl Task {
    /// يبني مهمة جديدة مع تطبيع العنوان والوسوم عبر `Cow<'_, str>`.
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
        let mut tags = BTreeSet::new();
        for &raw in raw_tags {
            let normalized = normalize_label(raw);
            if !normalized.is_empty() {
                tags.insert(normalized.into_owned());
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

    /// يعيد مجموعة الوسوم المرتّبة والفريدة للمهمة.
    pub fn tags(&self) -> &BTreeSet<String> {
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

/// فهرس مهام يجمع `BTreeMap` (ترتيب حتمي واستعلامات مجال)، و `HashMap` مع `Entry API` (عدّ لكل مستخدم)،
/// و `BTreeSet` (وسوم مرتّبة وفريدة).
#[derive(Debug, Default)]
pub struct TaskIndex {
    tasks: BTreeMap<TaskId, Task>,
    counts_by_user: HashMap<UserId, usize>,
    tags: BTreeSet<String>,
}

impl TaskIndex {
    /// ينشئ فهرس مهام فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يدرج مهمة جديدة ويرفض التكرار ببحث واحد عبر `Entry API`، مع تحديث عدّاد المستخدم.
    pub fn insert(&mut self, task: Task) -> Result<(), AuthError> {
        let id = task.id;
        match self.tasks.entry(id) {
            Entry::Occupied(_) => Err(AuthError::DuplicateTask(id)),
            Entry::Vacant(slot) => {
                let owner = task.owner;
                for tag in &task.tags {
                    self.tags.insert(tag.clone());
                }
                slot.insert(task);
                *self.counts_by_user.entry(owner).or_insert(0) += 1;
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

    /// يعيد عدد مهام مستخدم محدد بـ `O(1)` متوقّع عبر `HashMap`.
    pub fn user_task_count(&self, user: UserId) -> usize {
        self.counts_by_user.get(&user).copied().unwrap_or(0)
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

    /// يعيد مكررًا للمهام المملوكة لمستخدم معيّن.
    pub fn tasks_for_user(&self, user: UserId) -> impl Iterator<Item = &Task> {
        self.filter_tasks(move |task| task.owner == user)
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
        self.tags.iter().map(String::as_str)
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
    fn full_session_lifecycle_and_refcell_audit_log() -> Result<(), AuthError> {
        let alice = UserId::new(1)?;
        let t1 = TaskId::new(10)?;
        let t2 = TaskId::new(20)?;
        let mut index = TaskIndex::new();

        let session = Session::new(alice, " Alice ", Role::Editor)?
            .authenticate("s3cr3t-token", "s3cr3t-token")?;
        assert_eq!(session.user_id(), alice);
        assert_eq!(session.username(), "alice");
        assert_eq!(session.role(), Role::Editor);

        session.create_task(
            &mut index,
            t1,
            "تطبيق Typestate",
            9,
            &["Rust", "security", "rust"],
        )?;
        session.create_task(&mut index, t2, "فهرسة BTreeMap", 5, &["collections"])?;
        session.update_task_status(&mut index, t1, TaskStatus::InProgress)?;

        let fetched = session.read_task(&index, t1)?;
        assert_eq!(fetched.id(), t1);
        assert_eq!(fetched.owner(), alice);
        assert_eq!(fetched.title(), "تطبيق Typestate");
        assert_eq!(fetched.priority(), 9);
        assert_eq!(fetched.status(), TaskStatus::InProgress);
        assert_eq!(
            fetched
                .tags()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["rust", "security"]
        );

        let revoked = session.revoke();
        assert_eq!(revoked.user_id(), alice);
        assert_eq!(revoked.audit_count(), 7);
        assert_eq!(
            revoked.audit_entries(),
            vec![
                "session:created",
                "session:authenticated",
                "task:created:10",
                "task:created:20",
                "task:status:10:InProgress",
                "task:read:10",
                "session:revoked",
            ]
        );
        Ok(())
    }

    #[test]
    fn collections_entry_api_range_queries_and_iterators() -> Result<(), AuthError> {
        let alice = UserId::new(1)?;
        let bob = UserId::new(2)?;
        let mut index = TaskIndex::new();

        let s_alice = Session::new(alice, "alice", Role::Admin)?.authenticate("a", "a")?;
        let s_bob = Session::new(bob, "bob", Role::Editor)?.authenticate("b", "b")?;

        s_alice.create_task(
            &mut index,
            TaskId::new(30)?,
            "مراجعة الصلاحيات",
            8,
            &["auth", "sec"],
        )?;
        s_alice.create_task(&mut index, TaskId::new(10)?, "تهيئة الفهرس", 3, &["core"])?;
        s_bob.create_task(
            &mut index,
            TaskId::new(20)?,
            "كتابة الاختبارات",
            9,
            &["tests", "auth"],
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
        assert_eq!(
            Session::new(uid, "   ", Role::Viewer).unwrap_err(),
            AuthError::EmptyInput("username")
        );

        let unauth = Session::new(uid, "viewer", Role::Viewer)?;
        assert_eq!(
            unauth.authenticate("wrong", "expected").unwrap_err(),
            AuthError::InvalidCredentials
        );

        let viewer = Session::new(uid, "viewer", Role::Viewer)?.authenticate("ok", "ok")?;
        let mut index = TaskIndex::new();
        assert_eq!(
            viewer.create_task(&mut index, TaskId::new(1)?, "ممنوع", 1, &[]),
            Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: Role::Viewer,
            })
        );
        assert_eq!(
            viewer.update_task_status(&mut index, TaskId::new(1)?, TaskStatus::Done),
            Err(AuthError::InsufficientRole {
                required: Role::Editor,
                actual: Role::Viewer,
            })
        );

        let admin = Session::new(uid, "admin", Role::Admin)?.authenticate("ok", "ok")?;
        assert_eq!(
            admin.create_task(&mut index, TaskId::new(1)?, "   ", 1, &[]),
            Err(AuthError::EmptyInput("title"))
        );
        admin.create_task(&mut index, TaskId::new(1)?, "مهمة أولى", 4, &[])?;
        assert_eq!(
            admin.create_task(&mut index, TaskId::new(1)?, "مكررة", 4, &[]),
            Err(AuthError::DuplicateTask(TaskId::new(1)?))
        );
        assert_eq!(
            admin.read_task(&index, TaskId::new(999)?),
            Err(AuthError::TaskNotFound(TaskId::new(999)?))
        );

        assert!(
            AuthError::InvalidCredentials
                .to_string()
                .contains("المصادقة")
        );
        assert!(
            AuthError::DuplicateTask(TaskId::new(1)?)
                .to_string()
                .contains('1')
        );
        let role_err = AuthError::InsufficientRole {
            required: Role::Editor,
            actual: Role::Viewer,
        }
        .to_string();
        assert!(role_err.contains("محرر"));
        assert!(role_err.contains("مشاهد"));
        assert!(!role_err.contains("Editor"));
        assert!(!role_err.contains("Viewer"));
        Ok(())
    }

    #[test]
    fn session_debug_does_not_require_state_debug() -> Result<(), AuthError> {
        struct NonDebugState;
        impl sealed::Sealed for NonDebugState {}
        impl SessionState for NonDebugState {}

        fn assert_debug<T: fmt::Debug>() {}
        assert_debug::<Session<NonDebugState>>();

        let session = Session::new(UserId::new(3)?, "alice", Role::Admin)?;
        let formatted = format!("{session:?}");
        assert!(formatted.contains("Session"));
        assert!(formatted.contains("alice"));
        Ok(())
    }

    #[test]
    fn typestate_markers_have_zero_size_overhead() {
        assert_eq!(std::mem::size_of::<Unauthenticated>(), 0);
        assert_eq!(std::mem::size_of::<Authenticated>(), 0);
        assert_eq!(std::mem::size_of::<Revoked>(), 0);
        assert_eq!(
            std::mem::size_of::<Session<Unauthenticated>>(),
            std::mem::size_of::<Session<Authenticated>>()
        );
        assert_eq!(
            std::mem::size_of::<Option<UserId>>(),
            std::mem::size_of::<u64>()
        );
        assert_eq!(
            std::mem::size_of::<Option<TaskId>>(),
            std::mem::size_of::<u64>()
        );
    }
}
