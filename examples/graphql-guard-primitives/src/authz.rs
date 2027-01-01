//! وحدة تفويض حقول `GraphQL` الموحّدة لكل محلّل (`Per-Resolver Field Authorization`)،
//! تجمع بين قواعد الأدوار والملكية (`FieldAuthzPolicy` + `ActorContext<'a>`) وفحص نطاقات الصلاحية
//! (`require_field_scope` / `FieldAuthzRule::RequiredScope`).

use std::collections::HashMap;
use std::collections::hash_map::Entry;

pub use session_primitives::{
    CapabilityVerifier as SessionVerifier, DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS,
};
use session_primitives::{SessionAdapter, SessionAuthIssuer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::policy::{GraphQlGuardError, InlineLabel};

ttl_store::define_key_domains! {
    /// نطاق جلسات تفويض حقول `GraphQL` في `graphql-guard-primitives::authz`.
    #[doc(hidden)]
    pub GraphQlSessionDomain => b"graphql_guard.authz.session",
}

/// دالة سكّ داخلية خاصة لا يمكن استدعاؤها من خارج هذه الوحدة؛ تقبل فقط سجل جلسة
/// موثَّق ومملوك للخادم ([`StoredGraphQlSession`]) بدل قبول شرائح نطاقات خام من المستدعي.
#[inline]
fn mint_actor_context<'a>(
    session: &'a StoredGraphQlSession,
) -> Result<ActorContext<'a>, GraphQlGuardError> {
    if matches!(session.role, ActorRole::Anonymous) || session.actor_id.trim().is_empty() {
        return Err(GraphQlGuardError::FieldUnauthorized);
    }
    Ok(ActorContext {
        actor_id: Some(session.actor_id.as_str()),
        role: session.role,
        scopes: session.scopes.as_slice(),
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

#[doc(hidden)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StoredGraphQlSession {
    actor_id: String,
    #[zeroize(skip)]
    role: ActorRole,
    scopes: Vec<String>,
}

impl StoredGraphQlSession {
    fn try_new<I, S>(
        actor_id: impl Into<String>,
        role: ActorRole,
        scopes: I,
    ) -> Result<Self, GraphQlGuardError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let actor_id = actor_id.into();
        if matches!(role, ActorRole::Anonymous) || actor_id.trim().is_empty() {
            return Err(GraphQlGuardError::FieldUnauthorized);
        }
        let mut validated_scopes = Vec::new();
        for scope in scopes {
            let scope_str = scope.as_ref();
            if scope_str.trim().is_empty() {
                return Err(GraphQlGuardError::FieldUnauthorized);
            }
            validated_scopes.push(scope_str.to_string());
        }
        Ok(Self {
            actor_id,
            role,
            scopes: validated_scopes,
        })
    }
}

impl<S: Into<String>> TryFrom<(S, ActorRole)> for StoredGraphQlSession {
    type Error = GraphQlGuardError;

    fn try_from((actor_id, role): (S, ActorRole)) -> Result<Self, Self::Error> {
        Self::try_new(actor_id, role, std::iter::empty::<&str>())
    }
}

impl<S, I, Sc> TryFrom<(S, ActorRole, I)> for StoredGraphQlSession
where
    S: Into<String>,
    I: IntoIterator<Item = Sc>,
    Sc: AsRef<str>,
{
    type Error = GraphQlGuardError;

    fn try_from((actor_id, role, scopes): (S, ActorRole, I)) -> Result<Self, Self::Error> {
        Self::try_new(actor_id, role, scopes)
    }
}

#[doc(hidden)]
pub enum GraphQlSessionAdapter {}

impl SessionAdapter for GraphQlSessionAdapter {
    type Domain = GraphQlSessionDomain;
    type Claims = StoredGraphQlSession;
    type Error = GraphQlGuardError;
    type Capability<'a> = ActorContext<'a>;

    const DEBUG_NAME: &'static str = "AuthIssuer";

    #[inline]
    fn unauthorized() -> Self::Error {
        GraphQlGuardError::FieldUnauthorized
    }

    #[inline]
    fn mint<'a>(claims: &'a Self::Claims) -> Result<Self::Capability<'a>, Self::Error> {
        mint_actor_context(claims)
    }
}

/// مُصدِر جلسات موثوق لسكّ [`ActorContext<'a>`] بعد التحقق `O(1)` بصفر تخصيصات في المسار الساخن،
/// معرَّف كاسم مستعار مباشر فوق [`SessionAuthIssuer`] من `session-primitives` دون أي هيكل تغليف محلي.
///
/// يمنع الختم الموحّد لـ [`SessionVerifier`] في `session-primitives` أي حزمة خارجية من تنفيذ مدقّق مزوّر:
///
/// ```compile_fail,E0277
/// use graphql_guard_primitives::{ActorContext, GraphQlGuardError, SessionVerifier};
/// use graphql_guard_primitives::authz::GraphQlSessionAdapter;
///
/// struct FakeVerifier;
///
/// // ❌ خطأ ترجمة E0277: SessionVerifier مختومة عبر session-primitives
/// impl SessionVerifier for FakeVerifier {
///     type Adapter = GraphQlSessionAdapter;
///
///     fn verify_capability_at<'a>(
///         &'a self,
///         _session_token: &str,
///         _now_unix: u64,
///     ) -> Result<ActorContext<'a>, GraphQlGuardError> {
///         Err(GraphQlGuardError::FieldUnauthorized)
///     }
///
///     fn verify_capability<'a>(
///         &'a self,
///         _session_token: &str,
///     ) -> Result<ActorContext<'a>, GraphQlGuardError> {
///         Err(GraphQlGuardError::FieldUnauthorized)
///     }
/// }
/// ```
pub type AuthIssuer = SessionAuthIssuer<GraphQlSessionAdapter>;

/// سياق فاعل مغلَّف وقت الترجمة لتفويض حقول `GraphQL` دون تخصيصات كومة.
///
/// الحقول خاصة (`actor_id` و`role` و`scopes`) ولا يُسكّ الفاعل المصادَق عليه إلا عبر [`SessionVerifier`]
/// مختوم لمنع أي حزمة خارجية من تزوير امتيازات المدير أو هوية المالك أو نطاقات الصلاحية؛ كما يُحسَب
/// تطابق الملكية والنطاقات داخل [`FieldAuthzPolicy::authorize_field`] بدل قبول أعلام أو شرائح خام من المستدعي.
///
/// # مثال صحيح
///
/// ```
/// use graphql_guard_primitives::{
///     ActorContext, ActorRole, AuthIssuer, FieldAuthzPolicy, FieldAuthzRule,
/// };
///
/// let mut issuer = AuthIssuer::try_new().unwrap();
/// issuer
///     .register_session("tok-alice", ("user-alice", ActorRole::Member, ["pii:read"]))
///     .unwrap();
///
/// let mut policy = FieldAuthzPolicy::new();
/// policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
/// policy.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));
///
/// let alice = ActorContext::authenticate("tok-alice", &issuer).unwrap();
/// assert!(policy.authorize_field("User", "salary", &alice, Some("user-alice")).is_ok());
/// assert!(policy.authorize_field("User", "salary", &alice, Some("user-bob")).is_err());
/// assert!(policy.authorize_field("User", "ssn", &alice, Some("user-alice")).is_ok());
/// ```
///
/// # إثبات وقت الترجمة: استحالة تزوير سياق فاعل بصلاحية مدير عبر حرفية هيكل
///
/// ```compile_fail,E0451
/// use graphql_guard_primitives::{ActorContext, ActorRole};
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع تزوير امتيازات المدير أو النطاقات
/// let _forged = ActorContext {
///     actor_id: Some("attacker"),
///     role: ActorRole::Admin,
///     scopes: &[],
/// };
/// ```
///
/// # إثبات وقت الترجمة: استحالة استدعاء دالة السكّ الداخلية
///
/// ```compile_fail,E0603
/// use graphql_guard_primitives::authz::mint_actor_context;
///
/// // ❌ خطأ ترجمة E0603: دالة السكّ mint_actor_context خاصة داخل الوحدة
/// let _forged = mint_actor_context;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorContext<'a> {
    actor_id: Option<&'a str>,
    role: ActorRole,
    scopes: &'a [String],
}

impl<'a> ActorContext<'a> {
    /// يبني سياق زائر غير مصادَق عليه بلا معرّف مالك وبلا نطاقات صلاحية.
    #[inline]
    pub const fn anonymous() -> Self {
        Self {
            actor_id: None,
            role: ActorRole::Anonymous,
            scopes: &[],
        }
    }

    /// يُصدِر سياق فاعل مصادَق عليه مقابل وقت الساعة الجدارية الحالي عبر مدقّق جلسة مختوم ([`SessionVerifier`]) بصفر تخصيصات كومة.
    #[inline]
    pub fn authenticate(
        session_token: &str,
        verifier: &'a impl SessionVerifier<Adapter = GraphQlSessionAdapter>,
    ) -> Result<Self, GraphQlGuardError> {
        verifier.verify_capability(session_token)
    }

    /// يُصدِر سياق فاعل مصادَق عليه عند اللحظة الزمنية الصريحة `now_unix` عبر مدقّق جلسة مختوم ([`SessionVerifier`]) بصفر تخصيصات كومة.
    #[inline]
    pub fn authenticate_at(
        session_token: &str,
        verifier: &'a impl SessionVerifier<Adapter = GraphQlSessionAdapter>,
        now_unix: u64,
    ) -> Result<Self, GraphQlGuardError> {
        verifier.verify_capability_at(session_token, now_unix)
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

    /// يعيد نطاقات الصلاحية الصادرة عن الخادم والمربوطة بهذا الفاعل للقراءة فقط.
    #[inline]
    pub const fn scopes(&self) -> &'a [String] {
        self.scopes
    }

    /// يتحقق مما إذا كان الفاعل المصادَق عليه يحمل النطاق المطلوب (فشل مغلق للزائر أو النطاق الفارغ).
    #[inline]
    pub fn has_scope(&self, required_scope: &str) -> bool {
        if matches!(self.role, ActorRole::Anonymous) || required_scope.trim().is_empty() {
            return false;
        }
        self.scopes.iter().any(|scope| scope == required_scope)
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

/// السقف الافتراضي لعدد قواعد تفويض الحقول في [`FieldAuthzPolicy`].
pub const DEFAULT_MAX_AUTHZ_RULES: usize = 1_024;

/// سياسة تفويض حقول GraphQL (Fail-Closed: الحقل غير المسجّل يُرفض افتراضيًا، مع سقف سعة صريح للقواعد).
#[derive(Debug)]
pub struct FieldAuthzPolicy {
    rules: HashMap<(&'static str, &'static str), FieldAuthzRule>,
    max_rules: usize,
}

impl Default for FieldAuthzPolicy {
    fn default() -> Self {
        Self::with_max_rules(DEFAULT_MAX_AUTHZ_RULES)
    }
}

impl FieldAuthzPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ سياسة تفويض بسقف سعة صريح لعدد القواعد (`max_rules`).
    pub fn with_max_rules(max_rules: usize) -> Self {
        Self {
            rules: HashMap::new(),
            max_rules: max_rules.max(1),
        }
    }

    pub const fn max_rules(&self) -> usize {
        self.max_rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// يسجّل قاعدة تفويض لحقل واحد بفشل مغلق عند بلوغ `max_rules` لإدخال مفتاح جديد،
    /// مع السماح بتحديث قاعدة مسجَّلة مسبقًا دون زيادة العدد.
    pub fn try_register(
        &mut self,
        type_name: &'static str,
        field_name: &'static str,
        rule: FieldAuthzRule,
    ) -> Result<(), GraphQlGuardError> {
        let key = (type_name, field_name);
        let current_len = self.rules.len();
        match self.rules.entry(key) {
            Entry::Occupied(mut occupied) => {
                occupied.insert(rule);
                Ok(())
            }
            Entry::Vacant(vacant) => {
                if current_len >= self.max_rules {
                    return Err(GraphQlGuardError::AuthzRuleLimitExceeded {
                        max: self.max_rules,
                    });
                }
                vacant.insert(rule);
                Ok(())
            }
        }
    }

    /// يسجّل قاعدة تفويض لحقل واحد ضمن سقف السعة (يتجاهل الإدخال الجديد بصمت عند الامتلاء؛
    /// يُفضَّل [`Self::try_register`] في المسارات التي تتطلب إشارة خطأ صريحة).
    pub fn register(
        &mut self,
        type_name: &'static str,
        field_name: &'static str,
        rule: FieldAuthzRule,
    ) {
        let _ = self.try_register(type_name, field_name, rule);
    }

    /// يتحقق من صلاحية الفاعل لقراءة حقل معين داخل محلّل GraphQL عبر مقارنة [`ActorContext`]
    /// المختوم (الدور والملكية والنطاقات الصادرة عن الخادم) بصفر تخصيصات كومة في المسار السليم.
    pub fn authorize_field(
        &self,
        type_name: &str,
        field_name: &str,
        actor: &ActorContext<'_>,
        resource_owner_id: Option<&str>,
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
                if actor.has_scope(required_scope) {
                    Ok(())
                } else {
                    Err(GraphQlGuardError::FieldScopeUnauthorized {
                        field: InlineLabel::from_qualified(type_name, '.', field_name),
                        required_scope: InlineLabel::from_str_trunc(required_scope),
                    })
                }
            }
        }
    }
}

/// حارس تفويض مباشر على مستوى نطاق الحقل داخل دالة الحل (`Resolver`) يقرأ النطاقات المختومة من [`ActorContext`].
pub fn require_field_scope(
    field: &str,
    required_scope: &str,
    actor: &ActorContext<'_>,
) -> Result<(), GraphQlGuardError> {
    if matches!(actor.role(), ActorRole::Anonymous) {
        return Err(GraphQlGuardError::FieldUnauthorized);
    }
    if actor.has_scope(required_scope) {
        Ok(())
    } else {
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: InlineLabel::from_str_trunc(field),
            required_scope: InlineLabel::from_str_trunc(required_scope),
        })
    }
}

#[cfg(test)]
#[path = "authz_tests.rs"]
mod tests;
