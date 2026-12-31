//! الأنواع الجبرية الأساسية ومعرّفات `Newtype` وأخطاء النطاق وتطبيع النص.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::num::NonZeroU64;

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
#[non_exhaustive]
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
    /// امتلاء السعة القصوى لمخزن الهويات أو المهام أو الوسوم أو سجل التدقيق (فشل مغلق).
    CapacityExceeded { max: usize },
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
            Self::CapacityExceeded { max } => {
                write!(f, "تم بلوغ السعة القصوى للمخزن ({max})")
            }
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
