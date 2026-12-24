//! وحدة تفويض حقول `GraphQL` الموحّدة لكل محلّل (`Per-Resolver Field Authorization`)،
//! تجمع بين قواعد الأدوار والملكية (`FieldAuthzPolicy` + `ActorContext<'a>`) وفحص نطاقات الصلاحية
//! (`require_field_scope` / `FieldAuthzRule::RequiredScope`).

use std::collections::HashMap;
use std::fmt;
use std::hint::black_box;

use crate::policy::GraphQlGuardError;

/// مقارنة بايتات ثابتة الزمن بصفر تخصيصات لرموز الجلسات.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

mod sealed {
    /// سمة داخلية خاصة تمنع الحزم الخارجية من تنفيذ [`super::SessionVerifier`] لتزوير فاعلين.
    pub trait Sealed {}
}

/// دالة سكّ داخلية خاصة لا يمكن استدعاؤها من خارج هذه الوحدة.
#[inline]
fn mint_actor_context<'a>(
    actor_id: &'a str,
    role: ActorRole,
) -> Result<ActorContext<'a>, GraphQlGuardError> {
    if matches!(role, ActorRole::Anonymous) || actor_id.trim().is_empty() {
        return Err(GraphQlGuardError::FieldUnauthorized);
    }
    Ok(ActorContext {
        actor_id: Some(actor_id),
        role,
    })
}

/// دور الفاعل المُصادَق عليه داخل سياق تفويض حقول `GraphQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRole {
    /// زائر غير مصادَق عليه (مسموح له بالحقول المصنَّفة [`FieldAuthzRule::Public`] فقط).
    Anonymous,
    /// مستخدم مصادَق عليه بلا امتيازات إدارية.
    Member,
    /// مدير نظام مُصرَّح له بالوصول إلى الحقول الإدارية.
    Admin,
}

/// سمة مختومة (`Sealed Trait`) للتحقق من جلسة `GraphQL` وإصدار [`ActorContext<'a>`] موثَّق بصفر تخصيصات.
///
/// يمنع الختم عبر `mod sealed` أي حزمة خارجية من تنفيذ مدقّق مزوّر:
///
/// ```compile_fail,E0277
/// use graphql_guard_primitives::{ActorContext, GraphQlGuardError, SessionVerifier};
///
/// struct FakeVerifier;
///
/// // ❌ خطأ ترجمة E0277: SessionVerifier سمة مختومة عبر mod sealed الخاص
/// impl SessionVerifier for FakeVerifier {
///     fn verify_actor<'a>(
///         &'a self,
///         _session_token: &str,
///     ) -> Result<ActorContext<'a>, GraphQlGuardError> {
///         Err(GraphQlGuardError::FieldUnauthorized)
///     }
/// }
/// ```
pub trait SessionVerifier: sealed::Sealed {
    /// يتحقق من رمز الجلسة ويعيد [`ActorContext<'a>`] مستعارًا من سلطة المصادقة بصفر تخصيصات كومة.
    fn verify_actor<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<ActorContext<'a>, GraphQlGuardError>;
}

struct StoredGraphQlSession {
    token: String,
    actor_id: String,
    role: ActorRole,
}

/// مُصدِر جلسات موثوق لسكّ [`ActorContext<'a>`] بعد التحقق من رمز الجلسة بصفر تخصيصات في المسار الساخن.
#[derive(Default)]
pub struct AuthIssuer {
    sessions: Vec<StoredGraphQlSession>,
}

impl fmt::Debug for AuthIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthIssuer")
            .field("sessions_count", &self.sessions.len())
            .finish()
    }
}

impl AuthIssuer {
    /// ينشئ مُصدِر جلسات `GraphQL` فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل جلسة موثوقة في سلطة المصادقة الخادمية ويرفض المعرّفات أو الرموز الفارغة أو دور `Anonymous`.
    pub fn register_session(
        &mut self,
        session_token: impl Into<String>,
        actor_id: impl Into<String>,
        role: ActorRole,
    ) -> Result<(), GraphQlGuardError> {
        let token = session_token.into();
        let actor_id = actor_id.into();
        if matches!(role, ActorRole::Anonymous)
            || token.trim().is_empty()
            || actor_id.trim().is_empty()
        {
            return Err(GraphQlGuardError::FieldUnauthorized);
        }
        let duplicate = self.sessions.iter().fold(false, |found, entry| {
            found | constant_time_eq(entry.token.as_bytes(), token.as_bytes())
        });
        if duplicate {
            return Err(GraphQlGuardError::FieldUnauthorized);
        }
        self.sessions.push(StoredGraphQlSession {
            token,
            actor_id,
            role,
        });
        Ok(())
    }
}

impl sealed::Sealed for AuthIssuer {}

impl SessionVerifier for AuthIssuer {
    #[inline]
    fn verify_actor<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<ActorContext<'a>, GraphQlGuardError> {
        if session_token.trim().is_empty() {
            return Err(GraphQlGuardError::FieldUnauthorized);
        }
        let mut matched: Option<(&'a str, ActorRole)> = None;
        for entry in &self.sessions {
            if constant_time_eq(entry.token.as_bytes(), session_token.as_bytes()) {
                matched = Some((entry.actor_id.as_str(), entry.role));
            }
        }
        match matched {
            Some((actor_id, role)) => mint_actor_context(actor_id, role),
            None => Err(GraphQlGuardError::FieldUnauthorized),
        }
    }
}

/// سياق فاعل مغلَّف وقت الترجمة لتفويض حقول `GraphQL` دون تخصيصات كومة.
///
/// الحقول خاصة (`actor_id` و`role`) ولا يُسكّ الفاعل المصادَق عليه إلا عبر [`SessionVerifier`] مختوم
/// لمنع أي حزمة خارجية من تزوير امتيازات المدير أو هوية المالك؛ كما يُحسَب تطابق الملكية داخل
/// [`FieldAuthzPolicy::authorize_field`] بدل قبول أعلام `bool` خام من المستدعي.
///
/// # مثال صحيح
///
/// ```
/// use graphql_guard_primitives::{
///     ActorContext, ActorRole, AuthIssuer, FieldAuthzPolicy, FieldAuthzRule,
/// };
///
/// let mut issuer = AuthIssuer::new();
/// issuer
///     .register_session("tok-alice", "user-alice", ActorRole::Member)
///     .unwrap();
///
/// let mut policy = FieldAuthzPolicy::new();
/// policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
///
/// let alice = ActorContext::authenticate("tok-alice", &issuer).unwrap();
/// assert!(policy.authorize_field("User", "salary", &alice, Some("user-alice")).is_ok());
/// assert!(policy.authorize_field("User", "salary", &alice, Some("user-bob")).is_err());
/// ```
///
/// # إثبات وقت الترجمة: استحالة تزوير سياق فاعل بصلاحية مدير عبر حرفية هيكل
///
/// ```compile_fail,E0451
/// use graphql_guard_primitives::{ActorContext, ActorRole};
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع تزوير امتيازات المدير
/// let _forged = ActorContext {
///     actor_id: Some("attacker"),
///     role: ActorRole::Admin,
/// };
/// ```
///
/// # إثبات وقت الترجمة: استحالة استدعاء دالة السكّ الداخلية
///
/// ```compile_fail,E0603
/// use graphql_guard_primitives::ActorRole;
/// use graphql_guard_primitives::authz::mint_actor_context;
///
/// // ❌ خطأ ترجمة E0603: دالة السكّ mint_actor_context خاصة داخل الوحدة
/// let _forged = mint_actor_context("attacker", ActorRole::Admin);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorContext<'a> {
    actor_id: Option<&'a str>,
    role: ActorRole,
}

impl<'a> ActorContext<'a> {
    /// يبني سياق زائر غير مصادَق عليه بلا معرّف مالك.
    #[inline]
    pub const fn anonymous() -> Self {
        Self {
            actor_id: None,
            role: ActorRole::Anonymous,
        }
    }

    /// يُصدِر سياق فاعل مصادَق عليه عبر مدقّق جلسة مختوم ([`SessionVerifier`]) بصفر تخصيصات كومة.
    #[inline]
    pub fn authenticate(
        session_token: &str,
        verifier: &'a impl SessionVerifier,
    ) -> Result<Self, GraphQlGuardError> {
        verifier.verify_actor(session_token)
    }

    /// يعيد معرّف الفاعل للقراءة فقط (`None` للزائر غير المصادَق عليه).
    #[inline]
    pub const fn actor_id(&self) -> Option<&'a str> {
        self.actor_id
    }

    /// يعيد دور الفاعل للقراءة فقط.
    #[inline]
    pub const fn role(&self) -> ActorRole {
        self.role
    }

    /// يعيد `true` فقط إذا كان دور الفاعل [`ActorRole::Admin`].
    #[inline]
    pub const fn is_admin(&self) -> bool {
        matches!(self.role, ActorRole::Admin)
    }

    /// يتحقق داخليًا من ملكية الفاعل للمورد دون تخصيصات كومة مع فشل مغلق على المعرّفات الفارغة.
    #[inline]
    pub fn owns_resource(&self, resource_owner_id: Option<&str>) -> bool {
        match (self.actor_id, resource_owner_id) {
            (Some(actor_id), Some(owner_id)) => {
                !actor_id.trim().is_empty() && !owner_id.trim().is_empty() && actor_id == owner_id
            }
            _ => false,
        }
    }
}

/// قاعدة تفويض على مستوى الحقل الواحد لكل محلّل (`Per-Resolver Field Authorization`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldAuthzRule {
    Public,
    OwnerOrAdmin,
    AdminOnly,
    RequiredScope(&'static str),
}

/// سياسة تفويض حقول GraphQL (Fail-Closed: الحقل غير المسجّل يُرفض افتراضيًا).
#[derive(Debug, Default)]
pub struct FieldAuthzPolicy {
    rules: HashMap<(&'static str, &'static str), FieldAuthzRule>,
}

impl FieldAuthzPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        type_name: &'static str,
        field_name: &'static str,
        rule: FieldAuthzRule,
    ) {
        self.rules.insert((type_name, field_name), rule);
    }

    /// يتحقق من صلاحية الفاعل لقراءة حقل معين داخل محلّل GraphQL عبر مقارنة [`ActorContext`]
    /// ومعرّف مالك المورد داخل السياسة بصفر تخصيصات كومة.
    pub fn authorize_field(
        &self,
        type_name: &str,
        field_name: &str,
        actor: &ActorContext<'_>,
        resource_owner_id: Option<&str>,
    ) -> Result<(), GraphQlGuardError> {
        self.authorize_field_with_scopes(type_name, field_name, actor, resource_owner_id, &[])
    }

    /// يتحقق من صلاحية الفاعل لقراءة حقل معين مع دعم قواعد الأدوار/الملكية ونطاقات OAuth/JWT معًا.
    pub fn authorize_field_with_scopes(
        &self,
        type_name: &str,
        field_name: &str,
        actor: &ActorContext<'_>,
        resource_owner_id: Option<&str>,
        caller_scopes: &[&str],
    ) -> Result<(), GraphQlGuardError> {
        let Some(&rule) = self.rules.get(&(type_name, field_name)) else {
            return Err(GraphQlGuardError::FieldUnauthorized);
        };
        match rule {
            FieldAuthzRule::Public => Ok(()),
            FieldAuthzRule::OwnerOrAdmin => {
                if actor.is_admin() || actor.owns_resource(resource_owner_id) {
                    Ok(())
                } else {
                    Err(GraphQlGuardError::FieldUnauthorized)
                }
            }
            FieldAuthzRule::AdminOnly => {
                if actor.is_admin() {
                    Ok(())
                } else {
                    Err(GraphQlGuardError::FieldUnauthorized)
                }
            }
            FieldAuthzRule::RequiredScope(required_scope) => {
                if matches!(actor.role(), ActorRole::Anonymous) {
                    return Err(GraphQlGuardError::FieldUnauthorized);
                }
                if !required_scope.trim().is_empty() && caller_scopes.contains(&required_scope) {
                    Ok(())
                } else {
                    Err(GraphQlGuardError::FieldScopeUnauthorized {
                        field: format!("{type_name}.{field_name}"),
                        required_scope: required_scope.to_string(),
                    })
                }
            }
        }
    }
}

/// حارس تفويض مباشر على مستوى نطاق الحقل داخل الـ Resolver (لا يكتفي بالتفويض عند بوابة HTTP).
pub fn require_field_scope(
    field: &str,
    required_scope: &str,
    caller_scopes: &[&str],
) -> Result<(), GraphQlGuardError> {
    if !required_scope.trim().is_empty() && caller_scopes.contains(&required_scope) {
        Ok(())
    } else {
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: field.to_string(),
            required_scope: required_scope.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_authz_policy_enforces_typed_actor_context_owner_and_scopes() {
        let mut policy = FieldAuthzPolicy::new();
        policy.register("User", "name", FieldAuthzRule::Public);
        policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
        policy.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);
        policy.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

        let mut issuer = AuthIssuer::new();
        issuer
            .register_session("tok-alice", "user-alice", ActorRole::Member)
            .unwrap();
        issuer
            .register_session("tok-bob", "user-bob", ActorRole::Member)
            .unwrap();
        issuer
            .register_session("tok-admin", "admin-root", ActorRole::Admin)
            .unwrap();

        // Fail-closed issuer rejects empty/whitespace IDs/tokens, Anonymous role, and duplicates
        assert_eq!(
            issuer.register_session("tok-empty-id", "", ActorRole::Member),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            issuer.register_session("tok-blank-id", "   ", ActorRole::Admin),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            issuer.register_session("   ", "user-alice", ActorRole::Member),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            issuer.register_session("tok-anon", "user-alice", ActorRole::Anonymous),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            issuer.register_session("tok-alice", "user-other", ActorRole::Admin),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        let anon = ActorContext::anonymous();
        let alice = ActorContext::authenticate("tok-alice", &issuer).unwrap();
        let bob = ActorContext::authenticate("tok-bob", &issuer).unwrap();
        let admin = ActorContext::authenticate("tok-admin", &issuer).unwrap();

        assert_eq!(anon.actor_id(), None);
        assert_eq!(anon.role(), ActorRole::Anonymous);
        assert_eq!(alice.actor_id(), Some("user-alice"));
        assert_eq!(alice.role(), ActorRole::Member);
        assert_eq!(admin.role(), ActorRole::Admin);

        // Public field allows anonymous, member, and admin
        assert!(
            policy
                .authorize_field("User", "name", &anon, Some("user-alice"))
                .is_ok()
        );
        assert!(policy.authorize_field("User", "name", &bob, None).is_ok());

        // OwnerOrAdmin computes ownership internally instead of trusting caller booleans
        assert!(
            policy
                .authorize_field("User", "salary", &alice, Some("user-alice"))
                .is_ok()
        );
        assert!(
            policy
                .authorize_field("User", "salary", &admin, Some("user-alice"))
                .is_ok()
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &bob, Some("user-alice")),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &anon, Some("user-alice")),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &alice, None),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &alice, Some("   ")),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        // AdminOnly rejects owners who are not admins
        assert_eq!(
            policy.authorize_field("Admin", "auditLogs", &alice, Some("user-alice")),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert!(
            policy
                .authorize_field("Admin", "auditLogs", &admin, None)
                .is_ok()
        );

        // RequiredScope checks caller scopes and fails closed when omitted
        assert_eq!(
            policy.authorize_field("User", "ssn", &admin, Some("admin-root")),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            policy.authorize_field_with_scopes(
                "User",
                "ssn",
                &alice,
                Some("user-alice"),
                &["profile:read", "pii:read"],
            ),
            Ok(())
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &["profile:read"]),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &["profile:read", "pii:read"]),
            Ok(())
        );

        // Unregistered field fails closed even for admins
        assert_eq!(
            policy.authorize_field("User", "unregisteredSecret", &admin, Some("admin-root")),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        // Fail-closed authentication rejects unknown/empty tokens and redacts Debug output
        assert_eq!(
            ActorContext::authenticate("forged-token", &issuer),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            ActorContext::authenticate("   ", &issuer),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert!(!format!("{issuer:?}").contains("tok-alice"));

        // RequiredScope strictly rejects Anonymous callers even if caller_scopes contains the scope
        assert_eq!(
            policy.authorize_field_with_scopes("User", "ssn", &anon, None, &["pii:read"],),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        // RequiredScope and require_field_scope reject empty or whitespace-only required scopes
        policy.register("User", "emptyScope", FieldAuthzRule::RequiredScope(""));
        policy.register("User", "blankScope", FieldAuthzRule::RequiredScope("   "));
        assert_eq!(
            policy.authorize_field_with_scopes("User", "emptyScope", &alice, None, &[""]),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.emptyScope".into(),
                required_scope: String::new(),
            })
        );
        assert_eq!(
            policy.authorize_field_with_scopes("User", "blankScope", &alice, None, &["   "]),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.blankScope".into(),
                required_scope: "   ".into(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", "", &[""]),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: String::new(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", " \t ", &[" \t "]),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: " \t ".into(),
            })
        );
    }
}
