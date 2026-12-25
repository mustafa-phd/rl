//! وحدة تفويض حقول `GraphQL` الموحّدة لكل محلّل (`Per-Resolver Field Authorization`)،
//! تجمع بين قواعد الأدوار والملكية (`FieldAuthzPolicy` + `ActorContext<'a>`) وفحص نطاقات الصلاحية
//! (`require_field_scope` / `FieldAuthzRule::RequiredScope`).

use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ttl_store::OverflowPolicy;
use ttl_store::keyed::{BlindedSessionRegistry, SessionRegistryError};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::policy::{GraphQlGuardError, InlineLabel};

ttl_store::define_key_domains! {
    /// نطاق جلسات تفويض حقول `GraphQL` في `graphql-guard-primitives::authz`.
    GraphQlSessionDomain => b"graphql_guard.authz.session",
}

/// السقف الافتراضي لعدد جلسات `GraphQL` النشطة في [`AuthIssuer`].
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// المهلة الافتراضية لصلاحية جلسة `GraphQL` بالثواني (`1` ساعة).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;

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

/// يعيد الطابع الزمني الحالي بتوقيت Unix بالثواني ويفشل مغلقًا عند خطأ ساعة النظام.
#[inline]
fn current_unix_timestamp() -> Result<u64, GraphQlGuardError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| GraphQlGuardError::FieldUnauthorized)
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

/// مُصدِر جلسات موثوق لسكّ [`ActorContext<'a>`] بعد التحقق `O(1)` بصفر تخصيصات في المسار الساخن
/// فوق [`BlindedSessionRegistry`] مع تعمية `HMAC-SHA256` وسقف سعة ومهلة `TTL` وتصفير عند الإسقاط.
#[derive(ZeroizeOnDrop)]
pub struct AuthIssuer {
    sessions: BlindedSessionRegistry<GraphQlSessionDomain, StoredGraphQlSession>,
}

impl fmt::Debug for AuthIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthIssuer")
            .field("sessions", &self.sessions)
            .finish()
    }
}

impl AuthIssuer {
    /// ينشئ مُصدِر جلسات `GraphQL` بالسعة والمهلة الافتراضيتين دون `panic!`.
    pub fn try_new() -> Result<Self, GraphQlGuardError> {
        Self::try_with_capacity(DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS)
    }

    /// ينشئ مُصدِر جلسات `GraphQL` بسقف سعة ومهلة `TTL` صريحين دون `panic!`.
    pub fn try_with_capacity(
        max_sessions: usize,
        default_ttl_secs: u64,
    ) -> Result<Self, GraphQlGuardError> {
        let sessions = BlindedSessionRegistry::try_new(
            max_sessions,
            OverflowPolicy::RejectOnFull,
            default_ttl_secs,
        )
        .map_err(|err| match err {
            SessionRegistryError::InvalidTtl => GraphQlGuardError::InvalidSessionTtl,
            SessionRegistryError::RngUnavailable => GraphQlGuardError::RngUnavailable,
            SessionRegistryError::CapacityExceeded => GraphQlGuardError::SessionCapacityExceeded,
            SessionRegistryError::EmptyToken | SessionRegistryError::DuplicateToken => {
                GraphQlGuardError::FieldUnauthorized
            }
        })?;
        Ok(Self { sessions })
    }

    /// يسجّل جلسة موثوقة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي دون نطاقات صلاحية ويرفض المعرّفات أو الرموز الفارغة أو دور `Anonymous`.
    pub fn register_session(
        &mut self,
        session_token: impl AsRef<str>,
        actor_id: impl Into<String>,
        role: ActorRole,
    ) -> Result<(), GraphQlGuardError> {
        let now_unix = current_unix_timestamp()?;
        let ttl_secs = self.sessions.default_ttl_secs();
        self.register_session_at(session_token, actor_id, role, now_unix, ttl_secs)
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
        let now_unix = current_unix_timestamp()?;
        let ttl_secs = self.sessions.default_ttl_secs();
        self.register_session_with_scopes_at(
            session_token,
            actor_id,
            role,
            scopes,
            now_unix,
            ttl_secs,
        )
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
        self.sessions
            .register_with_ttl(
                session_token.as_ref(),
                StoredGraphQlSession {
                    actor_id,
                    role,
                    scopes: validated_scopes,
                },
                now_unix,
                ttl_secs,
            )
            .map_err(|err| match err {
                SessionRegistryError::InvalidTtl => GraphQlGuardError::InvalidSessionTtl,
                SessionRegistryError::CapacityExceeded => {
                    GraphQlGuardError::SessionCapacityExceeded
                }
                SessionRegistryError::RngUnavailable => GraphQlGuardError::RngUnavailable,
                SessionRegistryError::EmptyToken | SessionRegistryError::DuplicateToken => {
                    GraphQlGuardError::FieldUnauthorized
                }
            })
    }

    /// يتحقق من رمز الجلسة عند اللحظة `now_unix` ويعيد [`ActorContext<'a>`] مستعارًا بصفر تخصيصات.
    #[inline]
    pub fn verify_actor_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<ActorContext<'a>, GraphQlGuardError> {
        let Some(entry) = self.sessions.verify(session_token, now_unix) else {
            return Err(GraphQlGuardError::FieldUnauthorized);
        };
        mint_actor_context(entry.actor_id.as_str(), entry.role, entry.scopes.as_slice())
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke_session(&mut self, session_token: &str) -> bool {
        self.sessions.revoke(session_token)
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired_sessions(&mut self, now_unix: u64) -> usize {
        self.sessions.prune_expired(now_unix)
    }

    /// يعيد عدد الجلسات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// يعيد `true` إذا لم توجد جلسات مخزّنة.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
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
        let now_unix = current_unix_timestamp()?;
        AuthIssuer::verify_actor_at(self, session_token, now_unix)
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
mod tests {
    use super::*;

    #[test]
    fn field_authz_policy_enforces_typed_actor_context_owner_and_scopes() {
        let mut policy = FieldAuthzPolicy::new();
        policy.register("User", "name", FieldAuthzRule::Public);
        policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
        policy.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);
        policy.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

        let mut issuer = AuthIssuer::try_new().unwrap();
        issuer
            .register_session("tok-alice", "user-alice", ActorRole::Member)
            .unwrap();
        issuer
            .register_session("tok-bob", "user-bob", ActorRole::Member)
            .unwrap();
        issuer
            .register_session("tok-admin", "admin-root", ActorRole::Admin)
            .unwrap();
        issuer
            .register_session_with_scopes(
                "tok-pii",
                "user-pii",
                ActorRole::Member,
                ["profile:read", "pii:read"],
            )
            .unwrap();

        // Fail-closed issuer rejects empty/whitespace IDs/tokens/scopes, Anonymous role, and duplicates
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
        assert_eq!(
            issuer.register_session_with_scopes(
                "tok-empty-scope",
                "user-s",
                ActorRole::Member,
                [""]
            ),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            issuer.register_session_with_scopes(
                "tok-blank-scope",
                "user-s",
                ActorRole::Member,
                ["pii:read", " \t "]
            ),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        let anon = ActorContext::anonymous();
        let alice = ActorContext::authenticate("tok-alice", &issuer).unwrap();
        let bob = ActorContext::authenticate("tok-bob", &issuer).unwrap();
        let admin = ActorContext::authenticate("tok-admin", &issuer).unwrap();
        let pii_reader = ActorContext::authenticate("tok-pii", &issuer).unwrap();

        assert_eq!(anon.actor_id(), None);
        assert_eq!(anon.role(), ActorRole::Anonymous);
        assert!(anon.scopes().is_empty());
        assert!(!anon.has_scope("pii:read"));
        assert_eq!(alice.actor_id(), Some("user-alice"));
        assert_eq!(alice.role(), ActorRole::Member);
        assert!(alice.scopes().is_empty());
        assert!(!alice.has_scope("pii:read"));
        assert_eq!(admin.role(), ActorRole::Admin);
        assert_eq!(pii_reader.scopes(), &["profile:read", "pii:read"]);
        assert!(pii_reader.has_scope("pii:read"));
        assert!(!pii_reader.has_scope(""));
        assert!(!pii_reader.has_scope("   "));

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

        // RequiredScope checks sealed server-issued scopes bound inside ActorContext
        assert_eq!(
            policy.authorize_field("User", "ssn", &alice, Some("user-alice")),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            policy.authorize_field("User", "ssn", &admin, Some("admin-root")),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            policy.authorize_field("User", "ssn", &pii_reader, Some("user-pii")),
            Ok(())
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &alice),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &pii_reader),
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
        assert!(!format!("{issuer:?}").contains("tok-pii"));

        // RequiredScope and require_field_scope strictly reject Anonymous callers
        assert_eq!(
            policy.authorize_field("User", "ssn", &anon, None),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &anon),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        // RequiredScope and require_field_scope reject empty or whitespace-only required scopes
        policy.register("User", "emptyScope", FieldAuthzRule::RequiredScope(""));
        policy.register("User", "blankScope", FieldAuthzRule::RequiredScope("   "));
        assert_eq!(
            policy.authorize_field("User", "emptyScope", &pii_reader, None),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.emptyScope".into(),
                required_scope: "".into(),
            })
        );
        assert_eq!(
            policy.authorize_field("User", "blankScope", &pii_reader, None),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.blankScope".into(),
                required_scope: "   ".into(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", "", &pii_reader),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "".into(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", " \t ", &pii_reader),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: " \t ".into(),
            })
        );
    }

    #[test]
    fn auth_issuer_enforces_capacity_ttl_revocation_redaction_and_zeroize() {
        rl_test_utils::assert_send_sync::<AuthIssuer>();
        rl_test_utils::assert_zeroize_on_drop::<AuthIssuer>();

        assert_eq!(
            AuthIssuer::try_with_capacity(2, 0).unwrap_err(),
            GraphQlGuardError::InvalidSessionTtl
        );

        let mut issuer = AuthIssuer::try_with_capacity(2, 60).unwrap();
        assert_eq!(
            issuer.register_session_at("tok-zero", "user-1", ActorRole::Member, 1_000, 0),
            Err(GraphQlGuardError::InvalidSessionTtl)
        );

        issuer
            .register_session_at("tok-1", "user-1", ActorRole::Member, 1_000, 60)
            .unwrap();
        assert_eq!(
            issuer.register_session_at("tok-1", "user-dup", ActorRole::Admin, 1_010, 60),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        issuer
            .register_session_at("tok-2", "user-2", ActorRole::Admin, 1_000, 120)
            .unwrap();
        assert_eq!(
            issuer.register_session_at("tok-3", "user-3", ActorRole::Member, 1_010, 60),
            Err(GraphQlGuardError::SessionCapacityExceeded)
        );

        let actor_1 = issuer.verify_actor_at("tok-1", 1_059).unwrap();
        assert_eq!(actor_1.actor_id(), Some("user-1"));
        assert_eq!(
            issuer.verify_actor_at("tok-1", 1_060),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        let debug_str = format!("{issuer:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("tok-1"));
        assert!(!debug_str.contains("tok-2"));

        // Expired tok-1 is pruned on next insert, allowing tok-3
        issuer
            .register_session_at("tok-3", "user-3", ActorRole::Member, 1_060, 60)
            .unwrap();
        assert_eq!(
            issuer.verify_actor_at("tok-3", 1_060).unwrap().actor_id(),
            Some("user-3")
        );
        assert!(issuer.revoke_session("tok-2"));
        assert!(!issuer.revoke_session("tok-2"));
        assert_eq!(
            issuer.verify_actor_at("tok-2", 1_060),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(issuer.prune_expired_sessions(1_200), 1);
        assert!(issuer.is_empty());
    }

    #[test]
    fn actor_context_authenticate_at_and_authenticate_enforce_session_ttl() {
        let mut issuer = AuthIssuer::try_with_capacity(4, 60).unwrap();
        issuer
            .register_session_with_scopes_at(
                "tok-gql-expiring",
                "user-alice",
                ActorRole::Member,
                ["pii:read"],
                1_000,
                60,
            )
            .unwrap();

        // Valid strictly before expires_at_unix (1_000 + 60 = 1_060)
        let live = ActorContext::authenticate_at("tok-gql-expiring", &issuer, 1_059).unwrap();
        assert_eq!(live.actor_id(), Some("user-alice"));
        assert_eq!(live.role(), ActorRole::Member);
        assert!(live.has_scope("pii:read"));

        // Expired at exact boundary (now_unix == expires_at_unix) and afterwards
        assert_eq!(
            ActorContext::authenticate_at("tok-gql-expiring", &issuer, 1_060),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            ActorContext::authenticate_at("tok-gql-expiring", &issuer, 1_061),
            Err(GraphQlGuardError::FieldUnauthorized)
        );

        // Default wall-clock authenticate must also reject sessions expired in the past
        assert_eq!(
            ActorContext::authenticate("tok-gql-expiring", &issuer),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
    }
}
