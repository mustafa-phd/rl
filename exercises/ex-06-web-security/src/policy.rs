//! تمارين الدرس 6.2ب: محرّك سياسات التفويض (`RBAC`، `ABAC`، و`ReBAC`) المغلق على الفشل
//! (`Deny-by-Default Policy Engine`) بسلطة إصدار غير قابلة للتزوير ([`PolicyAuthority`]).
//!
//! تعمل هذه الوحدة تحت `#![forbid(unsafe_code)]` وتغطي:
//! 1. **RBAC ([`RbacPolicy`]):** فصل الأدوار ([`PolicyRole`]) عن القدرات ([`Capability`]) وفق مبدأ أقل امتياز.
//! 2. **ABAC ([`PolicyAuthority`] + [`evaluate_abac`]):** إصدار سمات الفاعل ([`SubjectAttributes`]) بوسم تشفيري
//!    (`HMAC-SHA256`) والتحقق ثابت الزمن (`subtle::ConstantTimeEq`) قبل بوابات عزل المستأجرين والتصريح و`MFA` والبيئة.
//! 3. **ReBAC ([`RebacGraph`] + [`RebacScratch`]):** اجتياز مخطط علاقات مفهرس ومحدود السعة والعمق والعقد المزارة.
//!
//! # ضمان وقت الترجمة (`compile_fail`)
//!
//! لا يمكن تزوير شاهد القبول [`PolicyDecision`] خارج هذه الوحدة لأن حقله خاص:
//!
//! ```compile_fail,E0451
//! use ex_06_web_security::policy::PolicyDecision;
//!
//! let _forged = PolicyDecision { allowed: true };
//! ```

use std::fmt;

use secret_primitives::{CsrfOutboundNonce, CtDigest32};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

pub mod rebac;
pub use rebac::{
    DEFAULT_MAX_TRAVERSAL_DEPTH, DEFAULT_MAX_TUPLES, DEFAULT_MAX_VISITED_NODES, EntityRef,
    MAX_TRAVERSAL_DEPTH_CEILING, RebacGraph, RebacScratch, Relation, RelationTuple,
};

/// بادئة فصل النطاق لوسم سمات الفاعل (`HMAC-SHA256`) الصادر عن [`PolicyAuthority`].
pub const AUTHORITY_TAG_DOMAIN: &[u8] = b"level06.policy.abac.subject.v1";

/// أخطاء تقييم سياسات التفويض (`RBAC` / `ABAC` / `ReBAC`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// محاولة عبور حدود المستأجر — يجب إرجاعها خارجيًا كـ `404 Not Found` لمنع تسريب الوجود.
    CrossTenantDenied,
    MissingCapability,
    InsufficientClearance,
    MfaRequired,
    ResourceLocked,
    GraphDepthExceeded,
    GraphCapacityExceeded,
    GraphNodeBudgetExceeded,
    InvalidSubject,
    InvalidResource,
    InvalidEntity,
    /// سمات الفاعل لم تصدر عن سلطة السياسة الموثوقة أو فشل التحقق التشفيري من وسمها.
    UntrustedAuthority,
    /// تعذّر الحصول على عشوائية تشفيرية من مولّد نظام التشغيل عند تهيئة سلطة السياسة.
    RngUnavailable,
    InvalidConfig,
    DeniedByDefault,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CrossTenantDenied => f.write_str("cross-tenant policy access denied"),
            Self::MissingCapability => f.write_str("role does not hold the required capability"),
            Self::InsufficientClearance => {
                f.write_str("subject clearance is below resource classification")
            }
            Self::MfaRequired => {
                f.write_str("multi-factor authentication is required for this sensitive operation")
            }
            Self::ResourceLocked => f.write_str("resource is locked against modifications"),
            Self::GraphDepthExceeded => {
                f.write_str("relationship graph traversal exceeded maximum depth")
            }
            Self::GraphCapacityExceeded => {
                f.write_str("relationship graph exceeded maximum tuple capacity")
            }
            Self::GraphNodeBudgetExceeded => {
                f.write_str("relationship graph traversal exceeded visited node budget")
            }
            Self::InvalidSubject => f.write_str("subject identifiers must be non-zero"),
            Self::InvalidResource => f.write_str("resource identifiers must be non-zero"),
            Self::InvalidEntity => {
                f.write_str("entity kind must be non-empty and id must be non-zero")
            }
            Self::UntrustedAuthority => {
                f.write_str("subject attributes were not issued by the trusted policy authority")
            }
            Self::RngUnavailable => {
                f.write_str("OS CSPRNG unavailable while initializing policy authority")
            }
            Self::InvalidConfig => {
                f.write_str("policy authority or graph configuration is invalid")
            }
            Self::DeniedByDefault => f.write_str("access denied by default policy"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl PolicyError {
    /// يعيد رمز حالة HTTP الآمن المقابل لقرار الرفض:
    /// `404` للعبور بين المستأجرين، `401` لسلطة غير موثوقة، `503` لتعذّر مولّد العشوائية، و`403` للباقي.
    pub const fn http_status_code(self) -> u16 {
        match self {
            Self::CrossTenantDenied => 404,
            Self::UntrustedAuthority => 401,
            Self::RngUnavailable => 503,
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
    #[allow(dead_code)]
    const fn allow() -> Self {
        Self { allowed: true }
    }

    /// يعيد `true` دائمًا لأن الشاهد لا يُنشأ إلا عند القبول.
    pub const fn is_allowed(self) -> bool {
        self.allowed
    }
}

// ============================================================================
// القسم 1: RBAC — مصفوفة الأدوار والقدرات (Deny-by-Default)
// ============================================================================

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
    /// يتحقق مما إذا كان `role` يملك القدرة `capability` وفق مبدأ أقل صلاحية (`Least Privilege`):
    /// - `Viewer`: `ReadDocument` فقط.
    /// - `Contributor`: `ReadDocument` و`CreateDocument` و`EditOwnDocument`.
    /// - `Reviewer`: `ReadDocument` و`EditAnyDocument` و`ApproveDocument`.
    /// - `Admin`: جميع القدرات.
    #[expect(
        clippy::panic,
        reason = "تمرين بداية غير محلول داخل const fn حتى يكمله المتعلّم"
    )]
    pub const fn allows(_role: PolicyRole, _capability: Capability) -> bool {
        panic!("not yet implemented: نفّذ مصفوفة قدرات RbacPolicy::allows وفق مبدأ أقل صلاحية")
    }

    /// يقيّم القدرة المطلوبة ويعيد شاهد [`PolicyDecision`] أو [`PolicyError::MissingCapability`].
    #[expect(
        clippy::panic,
        reason = "تمرين بداية غير محلول داخل const fn حتى يكمله المتعلّم"
    )]
    pub const fn authorize(
        _role: PolicyRole,
        _capability: Capability,
    ) -> Result<PolicyDecision, PolicyError> {
        panic!("not yet implemented: نفّذ RbacPolicy::authorize عبر RbacPolicy::allows")
    }
}

// ============================================================================
// القسم 2: ABAC — سلطة الإصدار ومحرك السياسات السياقي
// ============================================================================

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
pub enum PolicyAction {
    Read,
    Write,
    Approve,
    Delete,
}

/// اسم بديل متوافق مع المثال المرجعي [`PolicyAction`].
pub type Action = PolicyAction;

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

/// سلطة إصدار سمات الفاعل غير قابلة للنسخ (`!Clone` / `!Copy`) ومفتاحها السري (256 بت)
/// يُولَّد من مولّد العشوائية التشفيري لنظام التشغيل ويُصفَّر تلقائيًا عند الإسقاط (`ZeroizeOnDrop`).
///
/// ```compile_fail,E0451
/// use ex_06_web_security::policy::PolicyAuthority;
/// let _forged = PolicyAuthority { issuer: "fake", signing_key: [0u8; 32] };
/// ```
///
/// ```compile_fail,E0382
/// use ex_06_web_security::policy::PolicyAuthority;
/// let authority = PolicyAuthority::try_new("auth.example.com").unwrap();
/// let _moved = authority;
/// let _copied = authority;
/// ```
///
/// ```compile_fail,E0599
/// use ex_06_web_security::policy::PolicyAuthority;
/// let authority = PolicyAuthority::try_new("auth.example.com").unwrap();
/// let _cloned = authority.clone();
/// ```
#[derive(ZeroizeOnDrop)]
pub struct PolicyAuthority {
    #[zeroize(skip)]
    issuer: &'static str,
    #[allow(dead_code)]
    signing_key: [u8; 32],
}

impl fmt::Debug for PolicyAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyAuthority")
            .field("issuer", &self.issuer)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl PolicyAuthority {
    /// ينشئ سلطة إصدار بمعرّف مُصدِر غير فارغ ومفتاح سري عشوائي (256 بت) من `OS CSPRNG`.
    pub fn try_new(issuer: &'static str) -> Result<Self, PolicyError> {
        if issuer.trim().is_empty() {
            return Err(PolicyError::InvalidConfig);
        }
        let lo = CsrfOutboundNonce::generate().map_err(|_| PolicyError::RngUnavailable)?;
        let hi = CsrfOutboundNonce::generate().map_err(|_| PolicyError::RngUnavailable)?;
        let mut signing_key = [0u8; 32];
        lo.consume_with(|b| signing_key[..16].copy_from_slice(b));
        hi.consume_with(|b| signing_key[16..].copy_from_slice(b));
        Ok(Self {
            issuer,
            signing_key,
        })
    }

    /// يعيد معرّف المُصدِر المعتمد.
    pub const fn issuer(&self) -> &'static str {
        self.issuer
    }

    /// يُصدر [`SubjectAttributes`] موثَّقًا بوسم تشفيري (`HMAC-SHA256` بطول 32 بايت عبر
    /// `secret_primitives::hmac_framing::compute_hs256_mac_framed`)
    /// بعد ضمان أن `user_id` و`tenant_id` غير صفريين.
    pub fn issue_subject(
        &self,
        _user_id: u64,
        _tenant_id: u64,
        _role: PolicyRole,
        _clearance: Classification,
        _mfa_status: MfaStatus,
    ) -> Result<SubjectAttributes, PolicyError> {
        todo!("تحقق من user_id/tenant_id غير الصفريين ووقّع SubjectAttributes بوسم HMAC-SHA256")
    }

    /// يحسب وسم `HMAC-SHA256` المتوقَّع لسمات الفاعل (نقطة البدء للتمرين).
    fn compute_subject_tag(&self, _subject: &SubjectAttributes) -> CtDigest32 {
        todo!("احسب وسم HMAC-SHA256 عبر secret_primitives::hmac_framing::compute_hs256_mac_framed")
    }

    /// يقيّم طلب تفويض `ABAC` مقابل هذه السلطة الموثوقة (واجهة مريحة تفوّض إلى [`evaluate_abac`]).
    pub fn evaluate_abac(
        &self,
        subject: &SubjectAttributes,
        resource: &ResourceAttributes,
        action: Action,
        env: &EnvironmentAttributes,
    ) -> Result<PolicyDecision, PolicyError> {
        evaluate_abac(self, subject, resource, action, env)
    }
}

/// سمات الفاعل (`Subject`) في نموذج `ABAC` بحقول خاصة ووسم سلطة تشفيري لا تُصدَر إلا عبر [`PolicyAuthority::issue_subject`].
///
/// ```compile_fail,E0451
/// use ex_06_web_security::policy::{Classification, MfaStatus, PolicyRole, SubjectAttributes};
/// let _forged = SubjectAttributes {
///     user_id: 1, tenant_id: 1, role: PolicyRole::Admin,
///     clearance: Classification::Restricted, mfa_status: MfaStatus::Verified,
///     issuer: "forged", authority_tag: secret_primitives::CtDigest32::new([0u8; 32]),
/// };
/// ```
///
/// ```compile_fail,E0382
/// use ex_06_web_security::policy::{Classification, MfaStatus, PolicyAuthority, PolicyRole};
/// let authority = PolicyAuthority::try_new("auth.example.com").unwrap();
/// let subject = authority
///     .issue_subject(1, 1, PolicyRole::Admin, Classification::Restricted, MfaStatus::Verified)
///     .unwrap();
/// let _moved = subject;
/// let _copied = subject;
/// ```
///
/// ```compile_fail,E0599
/// use ex_06_web_security::policy::{Classification, MfaStatus, PolicyAuthority, PolicyRole};
/// let authority = PolicyAuthority::try_new("auth.example.com").unwrap();
/// let subject = authority
///     .issue_subject(1, 1, PolicyRole::Admin, Classification::Restricted, MfaStatus::Verified)
///     .unwrap();
/// let _cloned = subject.clone();
/// ```
#[derive(ZeroizeOnDrop, PartialEq, Eq)]
pub struct SubjectAttributes {
    authority_tag: CtDigest32,
    #[zeroize(skip)]
    user_id: u64,
    #[zeroize(skip)]
    tenant_id: u64,
    #[zeroize(skip)]
    role: PolicyRole,
    #[zeroize(skip)]
    clearance: Classification,
    #[zeroize(skip)]
    mfa_status: MfaStatus,
    #[zeroize(skip)]
    issuer: &'static str,
}

impl fmt::Debug for SubjectAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = "[REDACTED]";
        f.debug_struct("SubjectAttributes")
            .field("authority_tag", &redacted)
            .field("user_id", &self.user_id)
            .field("tenant_id", &self.tenant_id)
            .field("role", &self.role)
            .field("clearance", &self.clearance)
            .field("mfa_status", &self.mfa_status)
            .field("issuer", &self.issuer)
            .finish()
    }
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
/// use ex_06_web_security::policy::{Classification, ResourceAttributes, ResourceLockState};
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
/// use ex_06_web_security::policy::{EnvironmentAttributes, NetworkTrust, ScheduleWindow};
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

/// يقيّم طلب تفويض `ABAC` وفق مبدأ الرفض الافتراضي بعد التحقق التشفيري من ارتباط الفاعل بالسلطة الموثوقة:
/// 0. التحقق ثابت الزمن (`subtle::ConstantTimeEq`) من وسم [`PolicyAuthority`] ومُعرّف المُصدِر (`UntrustedAuthority`).
/// 1. عزل المستأجرين الإلزامي (`subject.tenant_id == resource.tenant_id` وإلا `CrossTenantDenied`).
/// 2. مستوى التصريح الأمني (`subject.clearance >= resource.classification` وإلا `InsufficientClearance`).
/// 3. اشتراط `MFA` للوصول إلى موارد `Confidential`/`Restricted` أو لعمليات `Delete` (`MfaRequired`).
/// 4. اشتراط الشبكة المؤسسية وساعات العمل لعمليات التعديل أو الاعتماد أو الحذف على موارد `Restricted` (`DeniedByDefault`).
/// 5. فحص قفل المورد (`ResourceLockState::Locked`) لعمليات `Write` و`Approve` و`Delete` لغير `Admin` (`ResourceLocked`)
///    ثم التفويض إلى قدرات [`RbacPolicy`].
pub fn evaluate_abac(
    authority: &PolicyAuthority,
    subject: &SubjectAttributes,
    _resource: &ResourceAttributes,
    _action: Action,
    _env: &EnvironmentAttributes,
) -> Result<PolicyDecision, PolicyError> {
    let expected_tag = authority.compute_subject_tag(subject);
    if !bool::from(expected_tag.ct_eq(&subject.authority_tag)) {
        return Err(PolicyError::UntrustedAuthority);
    }
    todo!("نفّذ بوابات ABAC بالترتيب الإلزامي بعد التحقق من وسم PolicyAuthority")
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
