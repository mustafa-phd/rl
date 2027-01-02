//! آلة حالة حوادث أمنية ديناميكية وقت التشغيل (`Runtime Enum FSM`) للمقارنة المعمارية مع `Typestate`.
//!
//! في أنظمة الأمن والاستجابة للحوادث (`SIEM` / `SOC`)، تُحمَّل سجلات الحوادث من قاعدة البيانات
//! أو الشبكة بحالات غير معروفة وقت الترجمة (`Detected` | `Triaged` | `Contained` | `Resolved`)؛
//! لذلك نستخدم `enum` داخل مخزن موحَّد (`BTreeMap<IncidentId, IncidentRecord>`) بدل `Typestate`
//! لأن المترجم لا يستطيع معرفة حالة كل سجل مسبقًا، ولأن السجلات ذات الحالات المختلفة يجب أن تعيش
//! معًا في المجموعة نفسها وتُدقَّق انتقالاتها عبر مصرف تدقيق خارجي (`&dyn AuditSink`).

use crate::{AuditEvent, AuditSink, AuthError, UserId};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::num::NonZeroU64;

/// معرّف حادث أمني موجب (`Newtype` بتمثيل شفاف `NonZeroU64`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncidentId(NonZeroU64);

impl IncidentId {
    /// ينشئ معرّف حادث صالحًا (`id > 0`).
    pub fn new(id: u64) -> Result<Self, IncidentError> {
        NonZeroU64::new(id)
            .map(Self)
            .ok_or(IncidentError::InvalidIncidentId)
    }

    /// يعيد القيمة الرقمية للمعرّف.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// درجة خطورة الحادث الأمني مرتّبة تصاعديًا (`Low < Medium < High < Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// حالة الحادث الأمني وقت التشغيل كـ `enum` جبري يحمل بيانات كل مرحلة فقط.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncidentStatus {
    Detected {
        source: String,
    },
    Triaged {
        analyst: UserId,
        severity: IncidentSeverity,
    },
    Contained {
        isolated_at_unix: u64,
    },
    Resolved {
        root_cause: String,
    },
}

impl IncidentStatus {
    /// يعيد اسم الحالة النصي للتشخيص وتسجيل الأخطاء.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Detected { .. } => "Detected",
            Self::Triaged { .. } => "Triaged",
            Self::Contained { .. } => "Contained",
            Self::Resolved { .. } => "Resolved",
        }
    }
}

/// أخطاء دورة حياة الحادث الأمني وقت التشغيل.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncidentError {
    InvalidIncidentId,
    EmptyField(&'static str),
    DuplicateIncident(IncidentId),
    NotFound(IncidentId),
    InvalidTransition {
        from: &'static str,
        to: &'static str,
    },
    CapacityExceeded {
        max: usize,
    },
    AuditFailed(AuthError),
}

impl fmt::Display for IncidentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIncidentId => write!(f, "معرّف الحادث يجب أن يكون أكبر من الصفر"),
            Self::EmptyField(field) => write!(f, "الحقل `{field}` لا يمكن أن يكون فارغًا"),
            Self::DuplicateIncident(id) => write!(f, "الحادث {} مسجَّل مسبقًا", id.get()),
            Self::NotFound(id) => write!(f, "الحادث {} غير موجود", id.get()),
            Self::InvalidTransition { from, to } => {
                write!(f, "انتقال غير مشروع من حالة `{from}` إلى `{to}`")
            }
            Self::CapacityExceeded { max } => {
                write!(f, "تم بلوغ السعة القصوى لمخزن الحوادث ({max})")
            }
            Self::AuditFailed(err) => write!(f, "فشل تسجيل حدث التدقيق: {err}"),
        }
    }
}

impl Error for IncidentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AuditFailed(err) => Some(err),
            _ => None,
        }
    }
}

/// سجلّ حادث أمني محفوظ بحقول خاصة تفرض صحة الخدمة والملخّص وانتقالات الحالة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRecord {
    id: IncidentId,
    service: String,
    summary: String,
    status: IncidentStatus,
}

impl IncidentRecord {
    /// ينشئ سجلّ حادث جديدًا في حالة `IncidentStatus::Detected`.
    pub fn new(
        id: IncidentId,
        raw_service: &str,
        raw_summary: &str,
        raw_source: &str,
    ) -> Result<Self, IncidentError> {
        let service = raw_service.trim().to_ascii_lowercase();
        if service.is_empty() {
            return Err(IncidentError::EmptyField("service"));
        }
        let summary = raw_summary.trim();
        if summary.is_empty() {
            return Err(IncidentError::EmptyField("summary"));
        }
        let source = raw_source.trim();
        if source.is_empty() {
            return Err(IncidentError::EmptyField("source"));
        }
        Ok(Self {
            id,
            service,
            summary: summary.to_owned(),
            status: IncidentStatus::Detected {
                source: source.to_owned(),
            },
        })
    }

    pub fn id(&self) -> IncidentId {
        self.id
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn status(&self) -> &IncidentStatus {
        &self.status
    }
}

/// السقف الافتراضي لعدد الحوادث المخزَّنة في [`IncidentStore`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_INCIDENTS: usize = 10_000;

fn map_audit_error(err: AuthError) -> IncidentError {
    match err {
        AuthError::CapacityExceeded { max } => IncidentError::CapacityExceeded { max },
        other => IncidentError::AuditFailed(other),
    }
}

/// مخزن حوادث أمنية يدير انتقالات الحالة وقت التشغيل (`Detected -> Triaged -> Contained -> Resolved`)
/// بسقف سعة صارم مع فهرس ثانوي (`active_ids`) لاسترجاع الحوادث النشطة بترتيب حتمي دون مسح السجلات المغلقة.
#[derive(Debug)]
pub struct IncidentStore {
    rows: BTreeMap<IncidentId, IncidentRecord>,
    active_ids: BTreeSet<IncidentId>,
    max_incidents: usize,
}

impl Default for IncidentStore {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_INCIDENTS)
    }
}

impl IncidentStore {
    /// ينشئ مخزن حوادث فارغًا بالسعة الافتراضية ([`DEFAULT_MAX_INCIDENTS`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ مخزن حوادث فارغًا بسقف سعة صريح (`max_incidents`) يفشل مغلقًا عند الامتلاء.
    pub fn with_capacity(max_incidents: usize) -> Self {
        Self {
            rows: BTreeMap::new(),
            active_ids: BTreeSet::new(),
            max_incidents,
        }
    }

    /// يعيد إجمالي عدد الحوادث المحفوظة في المخزن.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// يعيد `true` إذا كان المخزن خاليًا من الحوادث.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// يعيد السقف الأقصى لعدد الحوادث المسموح بها في المخزن.
    pub const fn max_incidents(&self) -> usize {
        self.max_incidents
    }

    /// يدرج حادثًا جديدًا ويرفض تكرار المعرّف أو تجاوز السقف ببحث واحد عبر `Entry API` قبل تعديل
    /// `rows` أو `active_ids` أو تسجيل حدث التدقيق.
    pub fn insert(
        &mut self,
        record: IncidentRecord,
        audit: &dyn AuditSink,
    ) -> Result<(), IncidentError> {
        let id = record.id();
        let is_full = self.rows.len() >= self.max_incidents;
        match self.rows.entry(id) {
            Entry::Occupied(_) => return Err(IncidentError::DuplicateIncident(id)),
            Entry::Vacant(slot) => {
                if is_full {
                    return Err(IncidentError::CapacityExceeded {
                        max: self.max_incidents,
                    });
                }
                audit
                    .record(AuditEvent::IncidentDetected { incident_id: id })
                    .map_err(map_audit_error)?;
                slot.insert(record);
                self.active_ids.insert(id);
            }
        }
        Ok(())
    }

    /// يجلب سجلّ الحادث للقراءة فقط.
    pub fn get(&self, id: IncidentId) -> Result<&IncidentRecord, IncidentError> {
        self.rows.get(&id).ok_or(IncidentError::NotFound(id))
    }

    /// ينقل الحادث من `Detected` إلى `Triaged` فقط.
    pub fn triage(
        &mut self,
        id: IncidentId,
        analyst: UserId,
        severity: IncidentSeverity,
        audit: &dyn AuditSink,
    ) -> Result<(), IncidentError> {
        let record = self.rows.get_mut(&id).ok_or(IncidentError::NotFound(id))?;
        match &record.status {
            IncidentStatus::Detected { .. } => {
                audit
                    .record(AuditEvent::IncidentTriaged { incident_id: id })
                    .map_err(map_audit_error)?;
                record.status = IncidentStatus::Triaged { analyst, severity };
                Ok(())
            }
            other => Err(IncidentError::InvalidTransition {
                from: other.label(),
                to: "Triaged",
            }),
        }
    }

    /// يعزل الحادث من `Triaged` إلى `Contained` فقط (يمنع القفز المباشر من `Detected` أو `Resolved`).
    pub fn contain(
        &mut self,
        id: IncidentId,
        isolated_at_unix: u64,
        audit: &dyn AuditSink,
    ) -> Result<(), IncidentError> {
        let record = self.rows.get_mut(&id).ok_or(IncidentError::NotFound(id))?;
        match &record.status {
            IncidentStatus::Triaged { .. } => {
                audit
                    .record(AuditEvent::IncidentContained { incident_id: id })
                    .map_err(map_audit_error)?;
                record.status = IncidentStatus::Contained { isolated_at_unix };
                Ok(())
            }
            other => Err(IncidentError::InvalidTransition {
                from: other.label(),
                to: "Contained",
            }),
        }
    }

    /// يغلق الحادث من `Contained` إلى `Resolved` فقط بعد توثيق السبب الجذري.
    pub fn resolve(
        &mut self,
        id: IncidentId,
        raw_root_cause: &str,
        audit: &dyn AuditSink,
    ) -> Result<(), IncidentError> {
        let root_cause = raw_root_cause.trim();
        if root_cause.is_empty() {
            return Err(IncidentError::EmptyField("root_cause"));
        }
        let record = self.rows.get_mut(&id).ok_or(IncidentError::NotFound(id))?;
        match &record.status {
            IncidentStatus::Contained { .. } => {
                audit
                    .record(AuditEvent::IncidentResolved { incident_id: id })
                    .map_err(map_audit_error)?;
                record.status = IncidentStatus::Resolved {
                    root_cause: root_cause.to_owned(),
                };
                self.active_ids.remove(&id);
                Ok(())
            }
            other => Err(IncidentError::InvalidTransition {
                from: other.label(),
                to: "Resolved",
            }),
        }
    }

    /// يعيد مكررًا كسولًا للحوادث النشطة (غير المغلقة بـ `Resolved`) مرتّبةً حتميًا حسب `IncidentId`
    /// عبر الفهرس الثانوي `active_ids` (`O(k_active log N)` و `O(1)` عند غياب حوادث نشطة).
    pub fn active_incidents(&self) -> impl Iterator<Item = &IncidentRecord> {
        self.active_ids.iter().filter_map(|id| self.rows.get(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuditLog;

    #[test]
    fn runtime_incident_fsm_enforces_valid_transitions_and_audits()
    -> Result<(), Box<dyn std::error::Error>> {
        let analyst = UserId::new(11)?;
        let id = IncidentId::new(9001)?;
        let audit = AuditLog::new();
        let mut store = IncidentStore::new();

        let rec = IncidentRecord::new(
            id,
            "  Auth-Gateway ",
            "محاولة قراءة متكررة لرموز منتهية",
            "siem-rule-42",
        )?;
        assert_eq!(rec.service(), "auth-gateway");
        store.insert(rec, &audit)?;
        assert_eq!(store.active_incidents().count(), 1);

        // القفز المباشر من Detected إلى Contained أو Resolved مرفوض وقت التشغيل
        assert_eq!(
            store.contain(id, 1_735_200_000, &audit),
            Err(IncidentError::InvalidTransition {
                from: "Detected",
                to: "Contained",
            })
        );
        assert_eq!(
            store.resolve(id, "تدوير المفاتيح", &audit),
            Err(IncidentError::InvalidTransition {
                from: "Detected",
                to: "Resolved",
            })
        );

        // المسار الصالح: Detected -> Triaged -> Contained -> Resolved
        store.triage(id, analyst, IncidentSeverity::High, &audit)?;
        assert_eq!(
            store.get(id)?.status(),
            &IncidentStatus::Triaged {
                analyst,
                severity: IncidentSeverity::High,
            }
        );

        store.contain(id, 1_735_200_000, &audit)?;
        assert_eq!(store.active_incidents().count(), 1);

        store.resolve(id, "إلغاء الرمز المسرّب وتحديث سياسة الـ TTL", &audit)?;
        assert_eq!(store.active_incidents().count(), 0);
        assert_eq!(
            store.resolve(id, "إغلاق مكرر", &audit),
            Err(IncidentError::InvalidTransition {
                from: "Resolved",
                to: "Resolved",
            })
        );
        audit.with_events(|events| {
            assert_eq!(
                events,
                &[
                    AuditEvent::IncidentDetected { incident_id: id },
                    AuditEvent::IncidentTriaged { incident_id: id },
                    AuditEvent::IncidentContained { incident_id: id },
                    AuditEvent::IncidentResolved { incident_id: id },
                ]
            );
        });
        assert_eq!(
            audit.entries(),
            vec![
                "incident:detected:9001",
                "incident:triaged:9001",
                "incident:contained:9001",
                "incident:resolved:9001",
            ]
        );
        Ok(())
    }

    #[test]
    fn active_incidents_index_preserves_deterministic_order_and_excludes_resolved()
    -> Result<(), Box<dyn std::error::Error>> {
        let analyst = UserId::new(7)?;
        let audit = AuditLog::new();
        let mut store = IncidentStore::new();

        for raw in [50u64, 10, 40, 20, 30] {
            let id = IncidentId::new(raw)?;
            store.insert(IncidentRecord::new(id, "api", "spike", "siem")?, &audit)?;
        }
        // Duplicate insert must not corrupt active_ids
        assert_eq!(
            store.insert(
                IncidentRecord::new(IncidentId::new(10)?, "api", "dup", "siem")?,
                &audit
            ),
            Err(IncidentError::DuplicateIncident(IncidentId::new(10)?))
        );

        // Resolve 20 and 50; keep 10 (Detected), 30 (Triaged), 40 (Contained)
        for raw in [20u64, 50] {
            let id = IncidentId::new(raw)?;
            store.triage(id, analyst, IncidentSeverity::Medium, &audit)?;
            store.contain(id, 1_735_200_000, &audit)?;
            store.resolve(id, "mitigated", &audit)?;
        }
        store.triage(
            IncidentId::new(30)?,
            analyst,
            IncidentSeverity::High,
            &audit,
        )?;
        store.triage(
            IncidentId::new(40)?,
            analyst,
            IncidentSeverity::Critical,
            &audit,
        )?;
        store.contain(IncidentId::new(40)?, 1_735_200_100, &audit)?;

        let active_ids: Vec<u64> = store.active_incidents().map(|rec| rec.id().get()).collect();
        assert_eq!(active_ids, vec![10, 30, 40]);
        Ok(())
    }

    #[test]
    fn incident_store_enforces_max_incidents_fail_closed_without_mutating_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let audit = AuditLog::new();
        let mut store = IncidentStore::with_capacity(2);
        assert_eq!(store.max_incidents(), 2);
        assert!(store.is_empty());

        let i1 = IncidentId::new(101)?;
        let i2 = IncidentId::new(102)?;
        let i3 = IncidentId::new(103)?;
        store.insert(IncidentRecord::new(i1, "api", "s1", "siem")?, &audit)?;
        store.insert(IncidentRecord::new(i2, "api", "s2", "siem")?, &audit)?;
        assert_eq!(store.len(), 2);

        // التكرار يعيد DuplicateIncident حتى عند امتلاء المخزن
        assert_eq!(
            store.insert(IncidentRecord::new(i1, "api", "dup", "siem")?, &audit),
            Err(IncidentError::DuplicateIncident(i1))
        );
        // حادث ثالث يتجاوز السقف يُرفض بفشل مغلق قبل تعديل rows أو active_ids أو audit
        assert_eq!(
            store.insert(IncidentRecord::new(i3, "api", "s3", "siem")?, &audit),
            Err(IncidentError::CapacityExceeded { max: 2 })
        );
        assert_eq!(store.len(), 2);
        assert_eq!(store.active_incidents().count(), 2);
        assert_eq!(store.get(i3), Err(IncidentError::NotFound(i3)));
        assert_eq!(audit.entries().len(), 2);
        Ok(())
    }

    struct FailingAuditSink(AuthError);

    impl AuditSink for FailingAuditSink {
        fn record(&self, _event: AuditEvent) -> Result<(), AuthError> {
            Err(self.0.clone())
        }
    }

    #[test]
    fn custom_audit_sink_failure_preserves_error_and_leaves_store_unchanged()
    -> Result<(), Box<dyn std::error::Error>> {
        let analyst = UserId::new(17)?;
        let ok_audit = AuditLog::new();
        let failing_audit = FailingAuditSink(AuthError::InvalidCredentials);
        let mut store = IncidentStore::new();

        // insert fails closed before mutating rows or active_ids
        let id = IncidentId::new(701)?;
        let err = store
            .insert(
                IncidentRecord::new(id, "auth", "token leak", "siem")?,
                &failing_audit,
            )
            .unwrap_err();
        assert_eq!(
            err,
            IncidentError::AuditFailed(AuthError::InvalidCredentials)
        );
        assert!(
            err.to_string()
                .contains(&AuthError::InvalidCredentials.to_string())
        );
        assert_eq!(
            err.source().and_then(|s| s.downcast_ref::<AuthError>()),
            Some(&AuthError::InvalidCredentials)
        );
        assert!(store.is_empty());
        assert_eq!(store.active_incidents().count(), 0);

        // Insert with working audit, then verify triage/contain/resolve fail closed
        store.insert(
            IncidentRecord::new(id, "auth", "token leak", "siem")?,
            &ok_audit,
        )?;
        assert_eq!(
            store.triage(id, analyst, IncidentSeverity::High, &failing_audit),
            Err(IncidentError::AuditFailed(AuthError::InvalidCredentials))
        );
        assert!(matches!(
            store.get(id)?.status(),
            IncidentStatus::Detected { .. }
        ));

        store.triage(id, analyst, IncidentSeverity::High, &ok_audit)?;
        assert_eq!(
            store.contain(id, 1_735_200_500, &failing_audit),
            Err(IncidentError::AuditFailed(AuthError::InvalidCredentials))
        );
        assert!(matches!(
            store.get(id)?.status(),
            IncidentStatus::Triaged { .. }
        ));

        store.contain(id, 1_735_200_500, &ok_audit)?;
        assert_eq!(
            store.resolve(id, "rotated secrets", &failing_audit),
            Err(IncidentError::AuditFailed(AuthError::InvalidCredentials))
        );
        assert!(matches!(
            store.get(id)?.status(),
            IncidentStatus::Contained { .. }
        ));
        assert_eq!(store.active_incidents().count(), 1);
        Ok(())
    }
}
