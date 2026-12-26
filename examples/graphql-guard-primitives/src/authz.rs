//! وحدة تفويض حقول `GraphQL` الموحّدة لكل محلّل (`Per-Resolver Field Authorization`)،
//! تجمع بين قواعد الأدوار والملكية (`FieldAuthzPolicy` + `ActorContext<'a>`) وفحص نطاقات الصلاحية
//! (`require_field_scope` / `FieldAuthzRule::RequiredScope`).

use std::collections::HashMap;

pub use ttl_store::keyed::{DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::policy::{GraphQlGuardError, InlineLabel};

ttl_store::define_key_domains! {
    /// نطاق جلسات تفويض حقول `GraphQL` في `graphql-guard-primitives::authz`.
    GraphQlSessionDomain => b"graphql_guard.authz.session",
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
    scopes: &'a [String],
) -> Result<ActorContext<'a>, GraphQlGuardError> {
    if matches!(role, ActorRole::Anonymous) || actor_id.trim().is_empty() {
        return Err(GraphQlGuardError::FieldUnauthorized);
    }
    Ok(ActorContext {
        actor_id: Some(actor_id),
        role,
        scopes,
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
///     fn verify_actor_at<'a>(
///         &'a self,
///         _session_token: &str,
///         _now_unix: u64,
///     ) -> Result<ActorContext<'a>, GraphQlGuardError> {
///         Err(GraphQlGuardError::FieldUnauthorized)
///     }
///
///     fn verify_actor<'a>(
///         &'a self,
///         _session_token: &str,
///     ) -> Result<ActorContext<'a>, GraphQlGuardError> {
///         Err(GraphQlGuardError::FieldUnauthorized)
///     }
/// }
/// ```
pub trait SessionVerifier: sealed::Sealed {
    /// يتحقق من رمز الجلسة عند اللحظة الزمنية الصريحة `now_unix` ويعيد [`ActorContext<'a>`] مستعارًا بصفر تخصيصات كومة.
    fn verify_actor_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<ActorContext<'a>, GraphQlGuardError>;

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويعيد [`ActorContext<'a>`] مستعارًا بصفر تخصيصات كومة.
    fn verify_actor<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<ActorContext<'a>, GraphQlGuardError>;
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct StoredGraphQlSession {
    actor_id: String,
    #[zeroize(skip)]
    role: ActorRole,
    scopes: Vec<String>,
}

/// مُصدِر جلسات موثوق لسكّ [`ActorContext<'a>`] بعد التحقق `O(1)` بصفر تخصيصات في المسار الساخن،
/// مبني كغلاف رقيق فوق [`ttl_store::AuthIssuer`] المشترك.
#[derive(ZeroizeOnDrop)]
pub struct AuthIssuer(ttl_store::AuthIssuer<GraphQlSessionDomain, StoredGraphQlSession>);

impl std::fmt::Debug for AuthIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthIssuer([REDACTED])")
    }
}

impl AuthIssuer {
    fn validate_session_claims<I, S>(
        actor_id: impl Into<String>,
        role: ActorRole,
        scopes: I,
    ) -> Result<StoredGraphQlSession, GraphQlGuardError>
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
        Ok(StoredGraphQlSession {
            actor_id,
            role,
            scopes: validated_scopes,
        })
    }

    /// ينشئ مُصدِر جلسات `GraphQL` بالسعة والمهلة الافتراضيتين دون `panic!`.
    pub fn try_new() -> Result<Self, GraphQlGuardError> {
        Ok(Self(ttl_store::AuthIssuer::try_new()?))
    }

    /// ينشئ مُصدِر جلسات `GraphQL` بسقف سعة ومهلة `TTL` صريحين دون `panic!`.
    pub fn try_with_capacity(
        max_sessions: usize,
        default_ttl_secs: u64,
    ) -> Result<Self, GraphQlGuardError> {
        Ok(Self(ttl_store::AuthIssuer::try_with_capacity(
            max_sessions,
            default_ttl_secs,
        )?))
    }

    /// يسجّل جلسة موثوقة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي دون نطاقات صلاحية ويرفض المعرّفات أو الرموز الفارغة أو دور `Anonymous`.
    pub fn register_session(
        &mut self,
        session_token: impl AsRef<str>,
        actor_id: impl Into<String>,
        role: ActorRole,
    ) -> Result<(), GraphQlGuardError> {
        self.register_session_with_scopes(session_token, actor_id, role, std::iter::empty::<&str>())
    }

    /// يسجّل جلسة موثوقة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix` دون نطاقات صلاحية.
    pub fn register_session_at(
        &mut self,
        session_token: impl AsRef<str>,
        actor_id: impl Into<String>,
        role: ActorRole,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), GraphQlGuardError> {
        self.register_session_with_scopes_at(
            session_token,
            actor_id,
            role,
            std::iter::empty::<&str>(),
            now_unix,
            ttl_secs,
        )
    }

    /// يسجّل جلسة موثوقة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي مع نطاقات صلاحية صادرة عن الخادم (يرفض النطاقات الفارغة بفشل مغلق).
    pub fn register_session_with_scopes<I, S>(
        &mut self,
        session_token: impl AsRef<str>,
        actor_id: impl Into<String>,
        role: ActorRole,
        scopes: I,
    ) -> Result<(), GraphQlGuardError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let claims = Self::validate_session_claims(actor_id, role, scopes)?;
        self.0.register_session(session_token, claims)?;
        Ok(())
    }

    /// يسجّل جلسة موثوقة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix` مع نطاقات صادرة عن الخادم.
    pub fn register_session_with_scopes_at<I, S>(
        &mut self,
        session_token: impl AsRef<str>,
        actor_id: impl Into<String>,
        role: ActorRole,
        scopes: I,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), GraphQlGuardError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let claims = Self::validate_session_claims(actor_id, role, scopes)?;
        self.0
            .register_session_at(session_token, claims, now_unix, ttl_secs)?;
        Ok(())
    }

    /// يتحقق من رمز الجلسة عند اللحظة `now_unix` ويعيد [`ActorContext<'a>`] مستعارًا بصفر تخصيصات.
    #[inline]
    pub fn verify_actor_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<ActorContext<'a>, GraphQlGuardError> {
        let Some(entry) = self.0.verify_claims_at(session_token, now_unix) else {
            return Err(GraphQlGuardError::FieldUnauthorized);
        };
        mint_actor_context(entry.actor_id.as_str(), entry.role, entry.scopes.as_slice())
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke_session(&mut self, session_token: &str) -> bool {
        self.0.revoke_session(session_token)
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired_sessions(&mut self, now_unix: u64) -> usize {
        self.0.prune_expired_sessions(now_unix)
    }

    /// يعيد عدد الجلسات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// يعيد `true` إذا لم توجد جلسات مخزّنة.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl sealed::Sealed for AuthIssuer {}

impl SessionVerifier for AuthIssuer {
    #[inline]
    fn verify_actor_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<ActorContext<'a>, GraphQlGuardError> {
        AuthIssuer::verify_actor_at(self, session_token, now_unix)
    }

    #[inline]
    fn verify_actor<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<ActorContext<'a>, GraphQlGuardError> {
        let Some(entry) = self.0.verify_claims(session_token)? else {
            return Err(GraphQlGuardError::FieldUnauthorized);
        };
        mint_actor_context(entry.actor_id.as_str(), entry.role, entry.scopes.as_slice())
    }
}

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
///     .register_session_with_scopes("tok-alice", "user-alice", ActorRole::Member, ["pii:read"])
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
/// use graphql_guard_primitives::ActorRole;
/// use graphql_guard_primitives::authz::mint_actor_context;
///
/// // ❌ خطأ ترجمة E0603: دالة السكّ mint_actor_context خاصة داخل الوحدة
/// let _forged = mint_actor_context("attacker", ActorRole::Admin, &[]);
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
        verifier: &'a impl SessionVerifier,
    ) -> Result<Self, GraphQlGuardError> {
        verifier.verify_actor(session_token)
    }

    /// يُصدِر سياق فاعل مصادَق عليه عند اللحظة الزمنية الصريحة `now_unix` عبر مدقّق جلسة مختوم ([`SessionVerifier`]) بصفر تخصيصات كومة.
    #[inline]
    pub fn authenticate_at(
        session_token: &str,
        verifier: &'a impl SessionVerifier,
        now_unix: u64,
    ) -> Result<Self, GraphQlGuardError> {
        verifier.verify_actor_at(session_token, now_unix)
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

/// حارس تفويض مباشر على مستوى نطاق الحقل داخل الـ Resolver يقرأ النطاقات المختومة من [`ActorContext`].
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
