//! أحداث التدقيق المهيكَلة ومصرف التدقيق الخارجي (`AuditSink` / `AuditLog`).

use crate::domain::{TaskId, TaskStatus, UserId};
use crate::incident;
use std::cell::{Ref, RefCell};
use std::fmt;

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
