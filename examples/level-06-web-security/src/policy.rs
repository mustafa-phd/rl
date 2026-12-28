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

/// سمات الفاعل (Subject) في نموذج ABAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectAttributes {
    pub user_id: u64,
    pub tenant_id: u64,
    pub role: PolicyRole,
    pub clearance: Classification,
    pub mfa_verified: bool,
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
    /// يفشل بـ [`PolicyError::GraphDepthExceeded`] إذا تعذّر إثبات الوصول ضمن الحد `max_depth`
    /// مع بقاء حواف غير مستكشفة، ويقاوم الدورات عبر مجموعة `visited`.
    pub fn check_access(
        &self,
        subject: EntityRef,
        required: Relation,
        object: EntityRef,
        max_depth: usize,
    ) -> Result<bool, PolicyError> {
        let mut reachable_principals = HashSet::new();
        let mut queue = VecDeque::new();
        reachable_principals.insert(subject);
        queue.push_back((subject, 0usize));

        let mut hit_depth_limit = false;

        // 1) توسيع المجموعات التي ينتمي إليها الفاعل عبر علاقات MemberOf (بعمق محدود)
        while let Some((current, depth)) = queue.pop_front() {
            for tuple in &self.tuples {
                if tuple.subject == current && tuple.relation == Relation::MemberOf {
                    if depth >= max_depth {
                        hit_depth_limit = true;
                        continue;
                    }
                    if reachable_principals.insert(tuple.object) {
                        queue.push_back((tuple.object, depth + 1));
                    }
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
                    return Ok(true);
                }
            }

            for tuple in &self.tuples {
                if tuple.object == current_obj && tuple.relation == Relation::ParentOf {
                    if depth >= max_depth {
                        hit_depth_limit = true;
                        continue;
                    }
                    if visited_objects.insert(tuple.subject) {
                        obj_queue.push_back((tuple.subject, depth + 1));
                    }
                }
            }
        }

        if hit_depth_limit {
            return Err(PolicyError::GraphDepthExceeded);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_enforces_least_privilege_and_deny_by_default() {
        assert!(RbacPolicy::authorize(PolicyRole::Viewer, Capability::ReadDocument).is_ok());
        assert_eq!(
            RbacPolicy::authorize(PolicyRole::Viewer, Capability::CreateDocument),
            Err(PolicyError::MissingCapability)
        );
        assert!(
            RbacPolicy::authorize(PolicyRole::Contributor, Capability::EditOwnDocument).is_ok()
        );
        assert_eq!(
            RbacPolicy::authorize(PolicyRole::Contributor, Capability::ApproveDocument),
            Err(PolicyError::MissingCapability)
        );
        assert!(RbacPolicy::authorize(PolicyRole::Reviewer, Capability::ApproveDocument).is_ok());
        assert_eq!(
            RbacPolicy::authorize(PolicyRole::Reviewer, Capability::DeleteDocument),
            Err(PolicyError::MissingCapability)
        );
        assert!(RbacPolicy::authorize(PolicyRole::Admin, Capability::DeleteDocument).is_ok());
    }

    #[test]
    fn abac_enforces_tenant_isolation_clearance_mfa_lock_and_environment() {
        let env_corp = EnvironmentAttributes {
            is_business_hours: true,
            from_corporate_network: true,
        };
        let env_off_hours = EnvironmentAttributes {
            is_business_hours: false,
            from_corporate_network: false,
        };

        let owner = SubjectAttributes {
            user_id: 7,
            tenant_id: 10,
            role: PolicyRole::Contributor,
            clearance: Classification::Confidential,
            mfa_verified: true,
        };
        let doc = ResourceAttributes {
            resource_id: 100,
            tenant_id: 10,
            owner_id: 7,
            classification: Classification::Confidential,
            locked: false,
        };

        assert!(
            evaluate_abac(&owner, &doc, Action::Write, &env_corp)
                .unwrap()
                .is_allowed()
        );

        // Cross-tenant access must fail with CrossTenantDenied (HTTP 404).
        let foreign_admin = SubjectAttributes {
            tenant_id: 99,
            role: PolicyRole::Admin,
            clearance: Classification::Restricted,
            ..owner
        };
        let err = evaluate_abac(&foreign_admin, &doc, Action::Read, &env_corp).unwrap_err();
        assert_eq!(err, PolicyError::CrossTenantDenied);
        assert_eq!(err.http_status_code(), 404);

        // Missing MFA on Confidential resource is rejected.
        let no_mfa = SubjectAttributes {
            mfa_verified: false,
            ..owner
        };
        assert_eq!(
            evaluate_abac(&no_mfa, &doc, Action::Read, &env_corp),
            Err(PolicyError::MfaRequired)
        );

        // Locked resource blocks non-Admin writes.
        let locked_doc = ResourceAttributes {
            locked: true,
            ..doc
        };
        assert_eq!(
            evaluate_abac(&owner, &locked_doc, Action::Write, &env_corp),
            Err(PolicyError::ResourceLocked)
        );

        // Restricted write outside business hours / corporate network is denied.
        let restricted_doc = ResourceAttributes {
            classification: Classification::Restricted,
            ..doc
        };
        let admin = SubjectAttributes {
            role: PolicyRole::Admin,
            clearance: Classification::Restricted,
            ..owner
        };
        assert_eq!(
            evaluate_abac(&admin, &restricted_doc, Action::Delete, &env_off_hours),
            Err(PolicyError::DeniedByDefault)
        );
        assert!(evaluate_abac(&admin, &restricted_doc, Action::Delete, &env_corp).is_ok());
    }

    #[test]
    fn rebac_resolves_transitive_groups_and_folders_and_halts_on_cycles_or_depth() {
        let alice = EntityRef::new("user", 1);
        let bob = EntityRef::new("user", 2);
        let team_eng = EntityRef::new("group", 10);
        let org_core = EntityRef::new("group", 20);
        let folder_root = EntityRef::new("folder", 100);
        let folder_sub = EntityRef::new("folder", 101);
        let doc = EntityRef::new("doc", 500);

        let mut graph = RebacGraph::new();
        graph.add_tuple(alice, Relation::MemberOf, team_eng);
        graph.add_tuple(team_eng, Relation::MemberOf, org_core);
        // Intentional group cycle to verify cycle-safe traversal
        graph.add_tuple(org_core, Relation::MemberOf, team_eng);
        graph.add_tuple(org_core, Relation::Editor, folder_root);
        graph.add_tuple(folder_root, Relation::ParentOf, folder_sub);
        graph.add_tuple(folder_sub, Relation::ParentOf, doc);

        // Alice inherits Editor (and therefore Viewer) on doc, but NOT Owner.
        assert_eq!(
            graph.check_access(alice, Relation::Editor, doc, DEFAULT_MAX_TRAVERSAL_DEPTH),
            Ok(true)
        );
        assert_eq!(
            graph.check_access(alice, Relation::Viewer, doc, DEFAULT_MAX_TRAVERSAL_DEPTH),
            Ok(true)
        );
        assert_eq!(
            graph.check_access(alice, Relation::Owner, doc, DEFAULT_MAX_TRAVERSAL_DEPTH),
            Ok(false)
        );

        // Bob has no relationship to doc.
        assert_eq!(
            graph.check_access(bob, Relation::Viewer, doc, DEFAULT_MAX_TRAVERSAL_DEPTH),
            Ok(false)
        );

        // Too-shallow max_depth fails closed with GraphDepthExceeded.
        assert_eq!(
            graph.check_access(alice, Relation::Viewer, doc, 1),
            Err(PolicyError::GraphDepthExceeded)
        );
    }
}
