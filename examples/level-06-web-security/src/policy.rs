//! محرّك سياسات التفويض المرجعي للمستوى 6 (الدرس 6.2ب):
//! `RBAC` (التحكم بالوصول المبني على الأدوار والقدرات)، و`ABAC` (السمات السياقية)،
//! و`ReBAC` (علاقات المخطط البياني المفهرس المحدود العمق والعقد) وفق مبدأ الرفض الافتراضي (`Deny-by-Default`).
//!
//! # ضمان وقت الترجمة (`compile_fail`)
//!
//! لا يمكن تزوير شاهد القبول [`PolicyDecision`] خارج هذه الوحدة لأن حقله خاص:
//!
//! ```compile_fail,E0451
//! use level_06_web_security::policy::PolicyDecision;
//!
//! let _forged = PolicyDecision { allowed: true };
//! ```

mod rebac;

use thiserror::Error;

pub use rebac::{EntityRef, RebacGraph, RebacScratch, Relation, RelationTuple};

/// الحد الأقصى الافتراضي لعمق اجتياز مخطط العلاقات في `ReBAC`.
pub const DEFAULT_MAX_TRAVERSAL_DEPTH: usize = 8;

/// السقف الصلب الأعلى لعمق اجتياز مخطط العلاقات مهما مرّر المستدعي.
pub const MAX_TRAVERSAL_DEPTH_CEILING: usize = 16;

/// السقف الافتراضي لعدد ثلاثيات العلاقات داخل [`RebacGraph`].
pub const DEFAULT_MAX_TUPLES: usize = 4_096;

/// السقف الافتراضي لعدد العقد المزارة أثناء استعلام [`RebacGraph::check_access`].
pub const DEFAULT_MAX_VISITED_NODES: usize = 1_024;

/// أخطاء تقييم سياسات التفويض (`RBAC` / `ABAC` / `ReBAC`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PolicyError {
    /// محاولة عبور حدود المستأجر — يجب إرجاعها خارجيًا كـ `404 Not Found` لمنع تسريب الوجود.
    #[error("cross-tenant policy access denied")]
    CrossTenantDenied,
    #[error("role does not hold the required capability")]
    MissingCapability,
    #[error("subject clearance is below resource classification")]
    InsufficientClearance,
    #[error("multi-factor authentication is required for this sensitive operation")]
    MfaRequired,
    #[error("resource is locked against modifications")]
    ResourceLocked,
    #[error("relationship graph traversal exceeded maximum depth")]
    GraphDepthExceeded,
    #[error("relationship graph exceeded maximum tuple capacity")]
    GraphCapacityExceeded,
    #[error("relationship graph traversal exceeded visited node budget")]
    GraphNodeBudgetExceeded,
    #[error("subject identifiers must be non-zero")]
    InvalidSubject,
    #[error("resource identifiers must be non-zero")]
    InvalidResource,
    #[error("entity kind must be non-empty and id must be non-zero")]
    InvalidEntity,
    #[error("policy authority or graph configuration is invalid")]
    InvalidConfig,
    #[error("access denied by default policy")]
    DeniedByDefault,
}

impl PolicyError {
    /// يعيد رمز حالة HTTP الآمن المقابل لقرار الرفض (`404` للعبور بين المستأجرين، `403` للباقي).
    pub const fn http_status_code(self) -> u16 {
        match self {
            Self::CrossTenantDenied => 404,
            Self::MissingCapability
            | Self::InsufficientClearance
            | Self::MfaRequired
            | Self::ResourceLocked
            | Self::GraphDepthExceeded
            | Self::GraphCapacityExceeded
            | Self::GraphNodeBudgetExceeded
            | Self::InvalidSubject
            | Self::InvalidResource
            | Self::InvalidEntity
            | Self::InvalidConfig
            | Self::DeniedByDefault => 403,
        }
    }
}

/// شاهد قبول خاص الحقل لا يُبنى إلا بعد اجتياز مُقيّم السياسة بنجاح.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyDecision {
    allowed: bool,
}

impl PolicyDecision {
    const fn allow() -> Self {
        Self { allowed: true }
    }

    /// يعيد `true` دائمًا لأن الشاهد لا يُنشأ إلا عند القبول.
    pub const fn is_allowed(self) -> bool {
        self.allowed
    }
}

/// أدوار RBAC المرجعية (تُفصل عن القدرات الصريحة لتجنّب تضخّم الأدوار).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyRole {
    Viewer,
    Contributor,
    Reviewer,
    Admin,
}

/// القدرات الدقيقة الممنوحة للأدوار في نموذج RBAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    ReadDocument,
    CreateDocument,
    EditOwnDocument,
    EditAnyDocument,
    ApproveDocument,
    DeleteDocument,
}

/// مُقيّم RBAC بمبدأ الرفض الافتراضي: يربط كل دور بقائمة صريحة من القدرات الدنيا.
pub struct RbacPolicy;

impl RbacPolicy {
    /// يتحقق مما إذا كان `role` يملك القدرة `capability` وفق مبدأ أقل صلاحية (`Least Privilege`).
    pub const fn allows(role: PolicyRole, capability: Capability) -> bool {
        matches!(
            (role, capability),
            (PolicyRole::Viewer, Capability::ReadDocument)
                | (
                    PolicyRole::Contributor,
                    Capability::ReadDocument
                        | Capability::CreateDocument
                        | Capability::EditOwnDocument,
                )
                | (
                    PolicyRole::Reviewer,
                    Capability::ReadDocument
                        | Capability::EditAnyDocument
                        | Capability::ApproveDocument,
                )
                | (PolicyRole::Admin, _)
        )
    }

    /// يقيّم القدرة المطلوبة ويعيد شاهد [`PolicyDecision`] أو [`PolicyError::MissingCapability`].
    pub const fn authorize(
        role: PolicyRole,
        capability: Capability,
    ) -> Result<PolicyDecision, PolicyError> {
        if Self::allows(role, capability) {
            Ok(PolicyDecision::allow())
        } else {
            Err(PolicyError::MissingCapability)
        }
    }
}

/// مستوى حساسية البيانات المستخدم في قواعد ABAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Classification {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Restricted = 3,
}

/// الفعل المطلوب تنفيذه في تقييم ABAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Read,
    Write,
    Approve,
    Delete,
}

/// حالة التحقق متعدد العوامل (`MFA`) الصريحة بدل `bool` خام.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MfaStatus {
    NotVerified,
    Verified,
}

/// حالة قفل المورد الصريحة بدل `bool` خام.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceLockState {
    Unlocked,
    Locked,
}

/// نافذة التوقيت البيئية الصريحة بدل `bool` خام.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScheduleWindow {
    BusinessHours,
    OffHours,
}

/// مستوى موثوقية شبكة الطلب الصريح بدل `bool` خام.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkTrust {
    Corporate,
    Untrusted,
}

/// سلطة إصدار سمات الفاعل بحقول خاصة تمنع تزوير [`SubjectAttributes`] خارج بوابة المصادقة.
///
/// ```compile_fail,E0451
/// use level_06_web_security::policy::PolicyAuthority;
///
/// let _forged = PolicyAuthority { issuer: "fake" };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyAuthority {
    issuer: &'static str,
}

impl PolicyAuthority {
    /// ينشئ سلطة إصدار بمعرّف مُصدِر غير فارغ.
    pub fn try_new(issuer: &'static str) -> Result<Self, PolicyError> {
        if issuer.trim().is_empty() {
            return Err(PolicyError::InvalidConfig);
        }
        Ok(Self { issuer })
    }

    /// يعيد معرّف المُصدِر المعتمد.
    pub const fn issuer(&self) -> &'static str {
        self.issuer
    }

    /// يُصدر [`SubjectAttributes`] موثَّقًا بعد ضمان أن `user_id` و`tenant_id` غير صفريين.
    pub const fn issue_subject(
        &self,
        user_id: u64,
        tenant_id: u64,
        role: PolicyRole,
        clearance: Classification,
        mfa_status: MfaStatus,
    ) -> Result<SubjectAttributes, PolicyError> {
        if user_id == 0 || tenant_id == 0 {
            return Err(PolicyError::InvalidSubject);
        }
        Ok(SubjectAttributes {
            user_id,
            tenant_id,
            role,
            clearance,
            mfa_status,
            issuer: self.issuer,
        })
    }
}

/// سمات الفاعل (`Subject`) في نموذج `ABAC` بحقول خاصة لا تُصدَر إلا عبر [`PolicyAuthority::issue_subject`].
///
/// ```compile_fail,E0451
/// use level_06_web_security::policy::{Classification, MfaStatus, PolicyRole, SubjectAttributes};
///
/// let _forged = SubjectAttributes {
///     user_id: 1,
///     tenant_id: 1,
///     role: PolicyRole::Admin,
///     clearance: Classification::Restricted,
///     mfa_status: MfaStatus::Verified,
///     issuer: "forged",
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectAttributes {
    user_id: u64,
    tenant_id: u64,
    role: PolicyRole,
    clearance: Classification,
    mfa_status: MfaStatus,
    issuer: &'static str,
}

impl SubjectAttributes {
    pub const fn user_id(&self) -> u64 {
        self.user_id
    }

    pub const fn tenant_id(&self) -> u64 {
        self.tenant_id
    }

    pub const fn role(&self) -> PolicyRole {
        self.role
    }

    pub const fn clearance(&self) -> Classification {
        self.clearance
    }

    pub const fn mfa_status(&self) -> MfaStatus {
        self.mfa_status
    }

    pub const fn mfa_verified(&self) -> bool {
        matches!(self.mfa_status, MfaStatus::Verified)
    }

    pub const fn issuer(&self) -> &'static str {
        self.issuer
    }
}

/// سمات المورد (`Resource`) في نموذج `ABAC` بحقول خاصة وبناء قابل للفشل يرفض المعرّفات الصفرية.
///
/// ```compile_fail,E0451
/// use level_06_web_security::policy::{Classification, ResourceAttributes, ResourceLockState};
///
/// let _forged = ResourceAttributes {
///     resource_id: 0,
///     tenant_id: 0,
///     owner_id: 0,
///     classification: Classification::Public,
///     lock_state: ResourceLockState::Unlocked,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceAttributes {
    resource_id: u64,
    tenant_id: u64,
    owner_id: u64,
    classification: Classification,
    lock_state: ResourceLockState,
}

impl ResourceAttributes {
    /// ينشئ سمات مورد بعد ضمان أن `resource_id` و`tenant_id` و`owner_id` غير صفرية.
    pub const fn try_new(
        resource_id: u64,
        tenant_id: u64,
        owner_id: u64,
        classification: Classification,
        lock_state: ResourceLockState,
    ) -> Result<Self, PolicyError> {
        if resource_id == 0 || tenant_id == 0 || owner_id == 0 {
            return Err(PolicyError::InvalidResource);
        }
        Ok(Self {
            resource_id,
            tenant_id,
            owner_id,
            classification,
            lock_state,
        })
    }

    pub const fn with_lock_state(mut self, lock_state: ResourceLockState) -> Self {
        self.lock_state = lock_state;
        self
    }

    pub const fn with_classification(mut self, classification: Classification) -> Self {
        self.classification = classification;
        self
    }

    pub const fn resource_id(&self) -> u64 {
        self.resource_id
    }

    pub const fn tenant_id(&self) -> u64 {
        self.tenant_id
    }

    pub const fn owner_id(&self) -> u64 {
        self.owner_id
    }

    pub const fn classification(&self) -> Classification {
        self.classification
    }

    pub const fn lock_state(&self) -> ResourceLockState {
        self.lock_state
    }

    pub const fn is_locked(&self) -> bool {
        matches!(self.lock_state, ResourceLockState::Locked)
    }
}

/// سمات البيئة السياقية (`Environment`) في نموذج `ABAC` بحقول خاصة وتعدادات صريحة.
///
/// ```compile_fail,E0451
/// use level_06_web_security::policy::{EnvironmentAttributes, NetworkTrust, ScheduleWindow};
///
/// let _forged = EnvironmentAttributes {
///     schedule: ScheduleWindow::BusinessHours,
///     network: NetworkTrust::Corporate,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvironmentAttributes {
    schedule: ScheduleWindow,
    network: NetworkTrust,
}

impl EnvironmentAttributes {
    pub const fn new(schedule: ScheduleWindow, network: NetworkTrust) -> Self {
        Self { schedule, network }
    }

    pub const fn schedule(&self) -> ScheduleWindow {
        self.schedule
    }

    pub const fn network(&self) -> NetworkTrust {
        self.network
    }

    pub const fn is_business_hours(&self) -> bool {
        matches!(self.schedule, ScheduleWindow::BusinessHours)
    }

    pub const fn from_corporate_network(&self) -> bool {
        matches!(self.network, NetworkTrust::Corporate)
    }
}

/// يقيّم طلب تفويض `ABAC` وفق مبدأ الرفض الافتراضي:
/// 1. عزل المستأجرين الإلزامي (`subject.tenant_id == resource.tenant_id`).
/// 2. مستوى التصريح الأمني (`subject.clearance >= resource.classification`).
/// 3. اشتراط `MFA` للوصول إلى موارد `Confidential`/`Restricted` أو لعمليات `Delete`.
/// 4. اشتراط الشبكة المؤسسية وساعات العمل لعمليات التعديل أو الاعتماد أو الحذف على موارد `Restricted`.
/// 5. فحص قفل المورد (`ResourceLockState::Locked`) لعمليات `Write` و`Approve` و`Delete` لغير `Admin`.
pub fn evaluate_abac(
    subject: &SubjectAttributes,
    resource: &ResourceAttributes,
    action: Action,
    env: &EnvironmentAttributes,
) -> Result<PolicyDecision, PolicyError> {
    if subject.tenant_id != resource.tenant_id {
        return Err(PolicyError::CrossTenantDenied);
    }
    if subject.clearance < resource.classification {
        return Err(PolicyError::InsufficientClearance);
    }

    let requires_mfa =
        resource.classification >= Classification::Confidential || action == Action::Delete;
    if requires_mfa && !subject.mfa_verified() {
        return Err(PolicyError::MfaRequired);
    }

    if resource.classification == Classification::Restricted
        && action != Action::Read
        && (!env.is_business_hours() || !env.from_corporate_network())
    {
        return Err(PolicyError::DeniedByDefault);
    }

    match action {
        Action::Read => RbacPolicy::authorize(subject.role, Capability::ReadDocument),
        Action::Write => {
            if resource.is_locked() && subject.role != PolicyRole::Admin {
                return Err(PolicyError::ResourceLocked);
            }
            if RbacPolicy::allows(subject.role, Capability::EditAnyDocument) {
                return Ok(PolicyDecision::allow());
            }
            if RbacPolicy::allows(subject.role, Capability::EditOwnDocument)
                && subject.user_id == resource.owner_id
            {
                return Ok(PolicyDecision::allow());
            }
            Err(PolicyError::MissingCapability)
        }
        Action::Approve => {
            if resource.is_locked() && subject.role != PolicyRole::Admin {
                return Err(PolicyError::ResourceLocked);
            }
            RbacPolicy::authorize(subject.role, Capability::ApproveDocument)
        }
        Action::Delete => {
            if resource.is_locked() && subject.role != PolicyRole::Admin {
                return Err(PolicyError::ResourceLocked);
            }
            RbacPolicy::authorize(subject.role, Capability::DeleteDocument)
        }
    }
}
