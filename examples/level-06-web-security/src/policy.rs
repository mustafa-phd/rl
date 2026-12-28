//! محرّك سياسات التفويض المرجعي للمستوى 6 (الدرس 6.2ب):
//! `RBAC` (التحكم بالوصول المبني على الأدوار والقدرات)، و`ABAC` (السمات السياقية)،
//! و`ReBAC` (علاقات المخطط البياني المحدودة العمق) وفق مبدأ الرفض الافتراضي (`Deny-by-Default`).
//!
//! # ضمان وقت الترجمة (`compile_fail`)
//!
//! لا يمكن تزوير شاهد القبول [`PolicyDecision`] خارج هذه الوحدة لأن حقله خاص:
//!
//! ```compile_fail,E0451
//! use level_06_web_security::policy::PolicyDecision;
//!
//! // ❌ خطأ ترجمة E0451: حقول PolicyDecision خاصة ولا تُنشأ إلا عبر مُقيّم السياسة
//! let _forged = PolicyDecision { allowed: true };
//! ```

use std::collections::{HashSet, VecDeque};
use thiserror::Error;

/// الحد الأقصى الافتراضي لعمق اجتياز مخطط العلاقات في `ReBAC` لمنع الدورات غير المنتهية.
pub const DEFAULT_MAX_TRAVERSAL_DEPTH: usize = 8;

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
    #[error("subject identifiers must be non-zero")]
    InvalidSubject,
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
            | Self::InvalidSubject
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

/// سمات الفاعل (Subject) في نموذج ABAC بحقول خاصة لا تُبنى إلا عبر [`SubjectAttributes::try_new`].
///
/// محاولة بناء [`SubjectAttributes`] مباشرةً من خارج الوحدة تفشل وقت الترجمة:
///
/// ```compile_fail,E0451
/// use level_06_web_security::policy::{Classification, PolicyRole, SubjectAttributes};
///
/// let _forged = SubjectAttributes {
///     user_id: 1,
///     tenant_id: 1,
///     role: PolicyRole::Admin,
///     clearance: Classification::Restricted,
///     mfa_verified: true,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectAttributes {
    user_id: u64,
    tenant_id: u64,
    role: PolicyRole,
    clearance: Classification,
    mfa_verified: bool,
}

impl SubjectAttributes {
    /// ينشئ سمات فاعل مُتحقَّق منها بعد ضمان أن `user_id` و`tenant_id` غير صفريين.
    pub const fn try_new(
        user_id: u64,
        tenant_id: u64,
        role: PolicyRole,
        clearance: Classification,
        mfa_verified: bool,
    ) -> Result<Self, PolicyError> {
        if user_id == 0 || tenant_id == 0 {
            return Err(PolicyError::InvalidSubject);
        }
        Ok(Self {
            user_id,
            tenant_id,
            role,
            clearance,
            mfa_verified,
        })
    }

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

    pub const fn mfa_verified(&self) -> bool {
        self.mfa_verified
    }
}

/// سمات المورد (Resource) في نموذج ABAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceAttributes {
    pub resource_id: u64,
    pub tenant_id: u64,
    pub owner_id: u64,
    pub classification: Classification,
    pub locked: bool,
}

/// سمات البيئة السياقية (Environment) في نموذج ABAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvironmentAttributes {
    pub is_business_hours: bool,
    pub from_corporate_network: bool,
}

/// يقيّم طلب تفويض `ABAC` وفق مبدأ الرفض الافتراضي:
/// 1. عزل المستأجرين الإلزامي (`subject.tenant_id == resource.tenant_id`).
/// 2. مستوى التصريح الأمني (`subject.clearance >= resource.classification`).
/// 3. اشتراط `MFA` للوصول إلى موارد `Confidential`/`Restricted` أو لعمليات `Delete`.
/// 4. اشتراط الشبكة المؤسسية وساعات العمل لعمليات التعديل أو الحذف على موارد `Restricted`.
/// 5. فحص قفل المورد (`locked`) وقدرات الدور والملكية.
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
    if requires_mfa && !subject.mfa_verified {
        return Err(PolicyError::MfaRequired);
    }

    if resource.classification == Classification::Restricted
        && action != Action::Read
        && (!env.is_business_hours || !env.from_corporate_network)
    {
        return Err(PolicyError::DeniedByDefault);
    }

    match action {
        Action::Read => RbacPolicy::authorize(subject.role, Capability::ReadDocument),
        Action::Write => {
            if resource.locked && subject.role != PolicyRole::Admin {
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
        Action::Approve => RbacPolicy::authorize(subject.role, Capability::ApproveDocument),
        Action::Delete => {
            if resource.locked && subject.role != PolicyRole::Admin {
                return Err(PolicyError::ResourceLocked);
            }
            RbacPolicy::authorize(subject.role, Capability::DeleteDocument)
        }
    }
}

/// معرّف كيان مكدسي (`Copy`) يُستخدم في علاقات `ReBAC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntityRef {
    pub kind: &'static str,
    pub id: u64,
}

impl EntityRef {
    pub const fn new(kind: &'static str, id: u64) -> Self {
        Self { kind, id }
    }
}

/// أنواع العلاقات المدعومة في مخطط `ReBAC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Relation {
    MemberOf,
    ParentOf,
    Viewer,
    Editor,
    Owner,
}

impl Relation {
    /// يعيد `true` إذا كانت العلاقة `held` تمنح ضمنيًا الصلاحية المطلوبة `required`
    /// (`Owner >= Editor >= Viewer`).
    pub const fn satisfies(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Owner, Self::Owner | Self::Editor | Self::Viewer)
                | (Self::Editor, Self::Editor | Self::Viewer)
                | (Self::Viewer, Self::Viewer)
                | (Self::MemberOf, Self::MemberOf)
                | (Self::ParentOf, Self::ParentOf)
        )
    }
}

/// ثلاثية علاقة `(subject, relation, object)` في مخطط `ReBAC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelationTuple {
    pub subject: EntityRef,
    pub relation: Relation,
    pub object: EntityRef,
}

/// مخطط علاقات `ReBAC` في الذاكرة مع اجتياز محدود العمق ومقاوم للدورات (`Cycle-Safe BFS`).
#[derive(Debug, Default, Clone)]
pub struct RebacGraph {
    tuples: Vec<RelationTuple>,
}

impl RebacGraph {
    /// ينشئ مخطط علاقات فارغًا.
    pub fn new() -> Self {
        Self { tuples: Vec::new() }
    }

    /// يضيف ثلاثية علاقة `(subject, relation, object)` إلى المخطط.
    pub fn add_tuple(&mut self, subject: EntityRef, relation: Relation, object: EntityRef) {
        self.tuples.push(RelationTuple {
            subject,
            relation,
            object,
        });
    }

    /// يتحقق مما إذا كان `subject` يملك العلاقة `required` على `object` مباشرةً أو عبر
    /// عضوية المجموعات (`MemberOf`) أو تسلسل المجلدات (`ParentOf`) بعمق لا يتجاوز `max_depth`.
    ///
    /// يعيد [`PolicyDecision`] عند ثبوت الصلاحية، أو [`PolicyError::GraphDepthExceeded`] إذا
    /// بقيت حواف غير مستكشفة تجاوزت `max_depth`، أو [`PolicyError::DeniedByDefault`] عند عدم وجود مسار.
    pub fn check_access(
        &self,
        subject: EntityRef,
        required: Relation,
        object: EntityRef,
        max_depth: usize,
    ) -> Result<PolicyDecision, PolicyError> {
        let mut reachable_principals = HashSet::new();
        let mut queue = VecDeque::new();
        reachable_principals.insert(subject);
        queue.push_back((subject, 0usize));

        let mut hit_depth_limit = false;

        // 1) توسيع المجموعات التي ينتمي إليها الفاعل عبر علاقات MemberOf (فحص الزيارة قبل حدّ العمق)
        while let Some((current, depth)) = queue.pop_front() {
            for tuple in &self.tuples {
                if tuple.subject == current && tuple.relation == Relation::MemberOf {
                    if reachable_principals.contains(&tuple.object) {
                        continue;
                    }
                    if depth >= max_depth {
                        hit_depth_limit = true;
                        continue;
                    }
                    reachable_principals.insert(tuple.object);
                    queue.push_back((tuple.object, depth + 1));
                }
            }
        }

        // 2) الصعود من المورد عبر علاقات ParentOf للتحقق من الصلاحيات المباشرة أو الموروثة
        let mut visited_objects = HashSet::new();
        let mut obj_queue = VecDeque::new();
        visited_objects.insert(object);
        obj_queue.push_back((object, 0usize));

        while let Some((current_obj, depth)) = obj_queue.pop_front() {
            for tuple in &self.tuples {
                if tuple.object == current_obj
                    && reachable_principals.contains(&tuple.subject)
                    && tuple.relation.satisfies(required)
                {
                    return Ok(PolicyDecision::allow());
                }
            }

            for tuple in &self.tuples {
                if tuple.object == current_obj && tuple.relation == Relation::ParentOf {
                    if visited_objects.contains(&tuple.subject) {
                        continue;
                    }
                    if depth >= max_depth {
                        hit_depth_limit = true;
                        continue;
                    }
                    visited_objects.insert(tuple.subject);
                    obj_queue.push_back((tuple.subject, depth + 1));
                }
            }
        }

        if hit_depth_limit {
            return Err(PolicyError::GraphDepthExceeded);
        }
        Err(PolicyError::DeniedByDefault)
    }
}
