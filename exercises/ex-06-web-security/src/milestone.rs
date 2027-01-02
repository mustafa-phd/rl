//! # تحدي الإنجاز للمستوى 6 (`Milestone`): بوابة القبول والسياسة الأمنية الشاملة
//!
//! يجمع هذا التحدي دفاعات المستوى السادس الأساسية في بوابة طلبات واستجابات واحدة
//! بصفر تبعيات خارجية (`std` فقط) وتحت `#![forbid(unsafe_code)]`:
//! 1. **المصادقة وعزل المستأجرين (6.1 و 6.2):** فرض إتمام `MFA`، والتحقق من عزل `tenant_id`
//!    مع إعادة `GatewayRejection::NotFound` (`404` لا `403`) عند التجاوز العابر للمستأجرين.
//! 2. **حماية `CSRF` و `CORS` (6.3):** فحص `Fetch Metadata` على جميع الطلبات (بعد توحيد اسم الطريقة إلى
//!    أحرف ASCII كبيرة) وسياسة `CORS` وقائمة سماح `Origin` عند وجود ترويسة `origin`.
//! 3. **الحقن والمسارات وتجاوز الترقيعات (6.4 و 6.6):** منع مسارات `/admin` المموَّهة لغير المشرفين،
//!    وفحص مسار الرفع النسبي ضد `Path Traversal` / `Zip Slip`، والتحقق من `ORDER BY` بقائمة سماح مغلقة.
//! 4. **البروتوكولات والتخزين المؤقت (6.5، 6.5ب، 6.5ج):** فحص عناوين `SSRF` للـ Webhooks، وفحص `Open Redirect`،
//!    وتطبيع مفتاح التخزين المؤقت للطلبات العامة القابلة للتخزين، وفحص ترويستَي استجابة التخزين المؤقت (`Cache-Control` و `Vary`).

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::auth_access::{AuthSession, MfaVerified, Role};
use crate::protocol_dos::ProxyTrust;

/// معرّف مستأجر قوي النوع (`#[repr(transparent)]`) يمنع الخلط بين معرّف المستأجر
/// ومعرّف المستخدم وقت الترجمة:
///
/// ```compile_fail,E0308
/// use ex_06_web_security::milestone::{ResourceTarget, TenantId, UserId};
///
/// let tenant = TenantId::new(10);
/// let user = UserId::new(42);
/// // ❌ خطأ ترجمة E0308: لا يمكن تبديل TenantId و UserId
/// let _bad = ResourceTarget {
///     tenant_id: user,
///     owner_id: tenant,
/// };
/// ```
///
/// كما تفشل محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::milestone::TenantId;
///
/// fn forge() -> TenantId {
///     TenantId { 0: 10 }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(transparent)]
pub struct TenantId(u64);

impl TenantId {
    /// ينشئ معرّف مستأجر قوي النوع.
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// يعيد القيمة العددية الداخلية عند الحاجة الصريحة (مثل تمريرها إلى دالة عزل المستأجرين).
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tenant:{}", self.0)
    }
}

/// معرّف مستخدم قوي النوع (`#[repr(transparent)]`) يمنع الخلط بين معرّف المستخدم ومعرّف المستأجر.
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::milestone::UserId;
///
/// fn forge() -> UserId {
///     UserId { 0: 42 }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(transparent)]
pub struct UserId(u64);

impl UserId {
    /// ينشئ معرّف مستخدم قوي النوع.
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// يعيد القيمة العددية الداخلية عند الحاجة الصريحة.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "user:{}", self.0)
    }
}

/// حالة مصادقة الفاعل المربوطة مباشرةً بنمط الحالة المغلق [`AuthSession<MfaVerified>`]
/// من وحدة `auth_access` بدل علم منطقي خام (`bool`).
///
/// يمنع المترجم تمرير جلسة لم تجتز `MFA` (مثل `AuthSession<PasswordVerified>`) إلى
/// [`ActorAuth::Verified`] وقت الترجمة:
///
/// ```compile_fail,E0308
/// use ex_06_web_security::auth_access::{AuthSession, PasswordVerified};
/// use ex_06_web_security::milestone::ActorAuth;
///
/// fn require_verified<'a>(session: &'a AuthSession<PasswordVerified>) -> ActorAuth<'a> {
///     // ❌ خطأ ترجمة E0308: ActorAuth::Verified يتطلب AuthSession<MfaVerified> فقط
///     ActorAuth::Verified(session)
/// }
/// ```
#[derive(Debug, Clone, Copy)]
pub enum ActorAuth<'a> {
    /// جلسة مصادَق عليها أوليًا فقط ولم تجتز `MFA` بعد.
    PendingMfa,
    /// جلسة موثَّقة بـ `MFA` مقترنة بمرجع إلى [`AuthSession<MfaVerified>`].
    Verified(&'a AuthSession<MfaVerified>),
}

impl<'a> ActorAuth<'a> {
    /// يعيد `true` فقط إذا حمل الفاعل جلسة [`AuthSession<MfaVerified>`].
    pub const fn is_mfa_verified(self) -> bool {
        matches!(self, Self::Verified(_))
    }

    /// يعيد مرجع الجلسة الموثَّقة بـ `MFA` إن وُجدت.
    pub const fn verified_session(self) -> Option<&'a AuthSession<MfaVerified>> {
        match self {
            Self::Verified(session) => Some(session),
            Self::PendingMfa => None,
        }
    }
}

/// بيانات الفاعل المصادَق عليه في بوابة الطلبات (بحقول خاصة وموصلات للقراءة فقط لمنع التزوير الخارجي).
///
/// محاولة بناء حقول `ActorContext` مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::auth_access::Role;
/// use ex_06_web_security::milestone::{ActorAuth, ActorContext, TenantId, UserId};
///
/// fn forge() -> ActorContext<'static> {
///     ActorContext {
///         tenant_id: TenantId::new(10),
///         user_id: UserId::new(42),
///         role: Role::Admin,
///         auth: ActorAuth::PendingMfa,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ActorContext<'a> {
    tenant_id: TenantId,
    user_id: UserId,
    role: Role,
    auth: ActorAuth<'a>,
}

impl<'a> ActorContext<'a> {
    /// ينشئ سياق فاعل موثَّق بـ `MFA` داخل حدود الحزمة عبر رمز السلطة المختوم [`AuthSession<MfaVerified>`].
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "مُنشئ داخل حدود الحزمة يُستخدم في اختبارات وتكامل البوابة"
        )
    )]
    pub(crate) const fn verified(
        tenant_id: TenantId,
        user_id: UserId,
        role: Role,
        session: &'a AuthSession<MfaVerified>,
    ) -> Self {
        Self {
            tenant_id,
            user_id,
            role,
            auth: ActorAuth::Verified(session),
        }
    }

    /// ينشئ سياق فاعل مصادَق عليه أوليًا داخل حدود الحزمة ولم يجتز `MFA` بعد ([`ActorAuth::PendingMfa`]).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "مُنشئ داخل حدود الحزمة يُستخدم في اختبارات وتكامل البوابة"
        )
    )]
    pub(crate) const fn pending_mfa(tenant_id: TenantId, user_id: UserId, role: Role) -> Self {
        Self {
            tenant_id,
            user_id,
            role,
            auth: ActorAuth::PendingMfa,
        }
    }

    /// يعيد معرّف المستأجر للفاعل للقراءة فقط.
    pub const fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    /// يعيد معرّف المستخدم للفاعل للقراءة فقط.
    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    /// يعيد دور الفاعل للقراءة فقط.
    pub const fn role(&self) -> Role {
        self.role
    }

    /// يعيد حالة مصادقة `MFA` للفاعل للقراءة فقط.
    pub const fn auth(&self) -> ActorAuth<'a> {
        self.auth
    }
}

/// بيانات المورد المستهدَف للتحقق من عزل المستأجرين وملكية المورد.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceTarget {
    pub tenant_id: TenantId,
    pub owner_id: UserId,
}

/// سياسة البوابة الأمنية الثابتة المحدَّدة على الخادم (بحقول خاصة ومُنشئ فشل مغلق
/// يضبط [`ProxyTrust::UntrustedEdge`] افتراضيًا).
///
/// محاولة بناء حقول `GatewayPolicy` مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::milestone::GatewayPolicy;
/// use ex_06_web_security::protocol_dos::ProxyTrust;
/// use std::path::Path;
///
/// let _forged = GatewayPolicy {
///     allowed_origins: &["https://app.example.com"],
///     allowed_redirect_hosts: &["app.example.com"],
///     upload_root: Path::new("/srv/uploads"),
///     allowed_cache_query_params: &["lang"],
///     sensitive_cache_prefixes: &["/account"],
///     proxy_trust: ProxyTrust::TrustedReverseProxy,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayPolicy<'a> {
    allowed_origins: &'a [&'a str],
    allowed_redirect_hosts: &'a [&'a str],
    upload_root: &'a Path,
    allowed_cache_query_params: &'a [&'a str],
    sensitive_cache_prefixes: &'a [&'a str],
    proxy_trust: ProxyTrust,
}

impl<'a> GatewayPolicy<'a> {
    /// ينشئ سياسة بوابة بفشل مغلق لحافة غير موثوقة ([`ProxyTrust::UntrustedEdge`]).
    #[inline]
    pub const fn untrusted_edge(
        allowed_origins: &'a [&'a str],
        allowed_redirect_hosts: &'a [&'a str],
        upload_root: &'a Path,
        allowed_cache_query_params: &'a [&'a str],
        sensitive_cache_prefixes: &'a [&'a str],
    ) -> Self {
        Self {
            allowed_origins,
            allowed_redirect_hosts,
            upload_root,
            allowed_cache_query_params,
            sensitive_cache_prefixes,
            proxy_trust: ProxyTrust::UntrustedEdge,
        }
    }

    /// يضبط مستوى الثقة بالوكيل العكسي صراحةً عبر [`ProxyTrust`].
    #[inline]
    pub const fn with_proxy_trust(mut self, proxy_trust: ProxyTrust) -> Self {
        self.proxy_trust = proxy_trust;
        self
    }

    /// يعيد قائمة أصول `CORS` المسموح بها للقراءة فقط.
    #[inline]
    pub const fn allowed_origins(&self) -> &'a [&'a str] {
        self.allowed_origins
    }

    /// يعيد قائمة مضيفي إعادة التوجيه المسموح بهم للقراءة فقط.
    #[inline]
    pub const fn allowed_redirect_hosts(&self) -> &'a [&'a str] {
        self.allowed_redirect_hosts
    }

    /// يعيد الجذر الآمن للرفع للقراءة فقط.
    #[inline]
    pub const fn upload_root(&self) -> &'a Path {
        self.upload_root
    }

    /// يعيد قائمة معاملات الاستعلام المسموح بها في مفتاح التخزين المؤقت للقراءة فقط.
    #[inline]
    pub const fn allowed_cache_query_params(&self) -> &'a [&'a str] {
        self.allowed_cache_query_params
    }

    /// يعيد قائمة بادئات المسارات الحساسة للتخزين المؤقت للقراءة فقط.
    #[inline]
    pub const fn sensitive_cache_prefixes(&self) -> &'a [&'a str] {
        self.sensitive_cache_prefixes
    }

    /// يعيد حالة الثقة بالوكيل العكسي للقراءة فقط.
    #[inline]
    pub const fn proxy_trust(&self) -> ProxyTrust {
        self.proxy_trust
    }
}

/// طلب وارد مع ترويسات الاستجابة المقترَحة لفحصها قبل إخراجها للعميل أو الـ CDN.
#[derive(Clone, Copy)]
pub struct GatewayRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub canonical_host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body_len: usize,
    pub headers: &'a [(&'a str, &'a str)],
    pub sec_fetch_site: Option<&'a str>,
    pub sec_fetch_mode: Option<&'a str>,
    pub origin: Option<&'a str>,
    pub actor: Option<ActorContext<'a>>,
    pub target_resource: Option<ResourceTarget>,
    pub upload_relative_path: Option<&'a str>,
    pub order_by: Option<(&'a str, &'a str)>,
    pub webhook_target_ip: Option<IpAddr>,
    pub redirect_target: Option<&'a str>,
    pub response_cache_control: Option<&'a str>,
    pub response_vary: Option<&'a str>,
    pub influencing_headers: &'a [&'a str],
}

impl fmt::Debug for GatewayRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayRequest")
            .field("method", &self.method)
            .field("scheme", &self.scheme)
            .field("canonical_host", &self.canonical_host)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("body_len", &self.body_len)
            .field("headers", &"[REDACTED]")
            .field("sec_fetch_site", &self.sec_fetch_site)
            .field("sec_fetch_mode", &self.sec_fetch_mode)
            .field("origin", &self.origin)
            .field("actor", &self.actor)
            .field("target_resource", &self.target_resource)
            .field("upload_relative_path", &self.upload_relative_path)
            .field("order_by", &self.order_by)
            .field("webhook_target_ip", &self.webhook_target_ip)
            .field("redirect_target", &self.redirect_target)
            .field("response_cache_control", &self.response_cache_control)
            .field("response_vary", &self.response_vary)
            .field("influencing_headers", &self.influencing_headers)
            .finish()
    }
}

/// قرار البوابة الأمنية عند نجاح الفحص (بحقول خاصة وموصلات للقراءة فقط لمنع التزوير الخارجي).
///
/// محاولة بناء حقول `AdmittedRequest` مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::milestone::AdmittedRequest;
///
/// fn forge() -> AdmittedRequest {
///     AdmittedRequest {
///         resolved_upload_path: None,
///         sanitized_order_by: None,
///         canonical_cache_key: None,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedRequest {
    /// المسار المحلول الآمن إن وُجد `upload_relative_path`.
    resolved_upload_path: Option<PathBuf>,
    /// عبارة `ORDER BY` الآمنة إن وُجدت `order_by`.
    sanitized_order_by: Option<String>,
    /// مفتاح التخزين المؤقت المعياري للطلبات العامة (`actor.is_none()`) من نوع `GET`/`HEAD`؛ و `None` للطلبات المصادَق عليها أو المغيِّرة للحالة.
    canonical_cache_key: Option<String>,
}

impl AdmittedRequest {
    /// يعيد المسار المحلول الآمن إن وُجد `upload_relative_path`.
    #[must_use]
    pub fn resolved_upload_path(&self) -> Option<&Path> {
        self.resolved_upload_path.as_deref()
    }

    /// يعيد عبارة `ORDER BY` الآمنة إن وُجدت `order_by`.
    #[must_use]
    pub fn sanitized_order_by(&self) -> Option<&str> {
        self.sanitized_order_by.as_deref()
    }

    /// يعيد مفتاح التخزين المؤقت المعياري للطلبات العامة (`GET`/`HEAD`) إن وُجد.
    #[must_use]
    pub fn canonical_cache_key(&self) -> Option<&str> {
        self.canonical_cache_key.as_deref()
    }
}

/// أسباب الرفض الحتمية لبوابة القبول والسياسة الأمنية.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayRejection {
    /// محاولة وصول مصادَق عليه دون اجتياز `MFA`.
    MfaRequired,
    /// وصول عابر للمستأجرين — يجب تعيينه إلى `404 Not Found` لمنع تعداد المستأجرين.
    NotFound,
    /// محاولة وصول غير مصادَق عليه إلى `target_resource`، أو إلى مورد داخل نفس المستأجر دون ملكية أو صلاحية مشرف، أو مسار `/admin` لغير مشرف.
    Forbidden,
    /// رفض `CSRF` (`Fetch Metadata`) أو أصل `Origin` غير صالح / خارج قائمة السماح.
    CsrfOrCorsBlocked,
    /// مسار رفع ملفات غير آمن (`Path Traversal` / `Zip Slip`) أو عبارة `ORDER BY` خارج قائمة السماح.
    InjectionOrPathBlocked,
    /// عنوان `SSRF` غير عام أو هدف `Open Redirect` غير آمن.
    SsrfOrRedirectBlocked,
    /// مخالفة سياسة مفتاح التخزين المؤقت أو ترويستَي الاستجابة `Cache-Control` / `Vary`.
    CachePolicyViolation,
}

impl fmt::Display for GatewayRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MfaRequired => f.write_str("MFA verification required"),
            Self::NotFound => f.write_str("resource not found (cross-tenant masked as 404)"),
            Self::Forbidden => f.write_str("access forbidden"),
            Self::CsrfOrCorsBlocked => f.write_str("blocked by CSRF/CORS policy"),
            Self::InjectionOrPathBlocked => f.write_str("blocked by injection or path guard"),
            Self::SsrfOrRedirectBlocked => f.write_str("blocked by SSRF or open-redirect guard"),
            Self::CachePolicyViolation => f.write_str("blocked by cache key or response policy"),
        }
    }
}

impl std::error::Error for GatewayRejection {}

/// يقيّم طلبًا واردًا وترويسات استجابته وفق مكدّس دفاعات المستوى السادس بالترتيب التالي:
///
/// 1. **التحقق من المسارات الإدارية (`Patch Bypass`):** إذا كان المسار يستهدف نطاق `/admin`
///    (بما يشمل محاولات التمويه مثل `/public/..;/admin` أو `/%61dmin`)، ارفض بـ
///    [`GatewayRejection::Forbidden`] ما لم يكن الفاعل مصادَقًا عليه بـ `actor.auth().is_mfa_verified()`
///    ودوره `actor.role() == Role::Admin`.
/// 2. **المصادقة وعزل المستأجرين:**
///    - إذا كان `req.actor.is_none()` و `req.target_resource.is_some()` -> [`GatewayRejection::Forbidden`] (فشل مغلق لطلب مورد محمي بلا هوية).
///    - عند وجود `actor`:
///      - إذا كان `!actor.auth().is_mfa_verified()` (أي [`ActorAuth::PendingMfa`]) -> [`GatewayRejection::MfaRequired`].
///      - عند وجود `target_resource`:
///        - إذا اختلف `actor.tenant_id() != target.tenant_id` -> [`GatewayRejection::NotFound`] (`404` دائمًا، حتى للمشرف!).
///        - إذا تطابق المستأجر ولم يكن `actor.user_id() == target.owner_id` ولا `actor.role() == Role::Admin` -> [`GatewayRejection::Forbidden`].
/// 3. **دفاع `CSRF` و `CORS` لجميع الطلبات:**
///    - حوّل `req.method` إلى أحرف ASCII كبيرة (`req.method.to_ascii_uppercase()`) ثم تحقّق من سياسة
///      `Fetch Metadata` عبر `injection_csrf::verify_fetch_metadata` (ما يحظر طلبات `GET`/`HEAD` العابرة
///      للمواقع غير الملاحية `cross-site` مع `mode != navigate` مع الإبقاء على التنقّل العام `navigate`)؛
///      عند الرفض -> [`GatewayRejection::CsrfOrCorsBlocked`].
///    - إذا وُجدت ترويسة `origin`: يجب أن تجتاز التحقق الصارم لـ `CORS` (`validate_cors_policy(origin, CorsCredentialsMode::AllowCredentials)`)
///      وأن تطابق حرفيًا أحد الأصول في `policy.allowed_origins`؛ وإلا -> [`GatewayRejection::CsrfOrCorsBlocked`].
/// 4. **حراسة المسار وحقن SQL:**
///    - عند وجود `upload_relative_path`: تحقّق منه داخل `policy.upload_root` دون `Path Traversal` أو `Zip Slip`؛
///      عند الفشل -> [`GatewayRejection::InjectionOrPathBlocked`].
///    - عند وجود `order_by`: حلّله عبر قائمة سماح `ORDER BY` المغلقة؛
///      عند الفشل -> [`GatewayRejection::InjectionOrPathBlocked`].
/// 5. **حراسة `SSRF` و `Open Redirect`:**
///    - عند وجود `webhook_target_ip`: يجب أن يكون عنوان IP عامًا وآمنًا ضد `SSRF`؛
///      وإلا -> [`GatewayRejection::SsrfOrRedirectBlocked`].
///    - عند وجود `redirect_target`: يجب أن يكون مسارًا نسبيًا آمنًا أو `https://` ضمن `policy.allowed_redirect_hosts`؛
///      وإلا -> [`GatewayRejection::SsrfOrRedirectBlocked`].
/// 6. **سياسة التخزين المؤقت للطلب والاستجابة:**
///    - تحقّق من ترويستَي الاستجابة `response_cache_control` و `response_vary` (مع `CacheVisibility::Authenticated` عند وجود `req.actor` و `CacheVisibility::Public` عند غيابه،
///      و `req.influencing_headers`)؛ عند الفشل -> [`GatewayRejection::CachePolicyViolation`].
///    - إذا كان الطلب عامًا (`req.actor.is_none()`) وطريقته `GET` أو `HEAD` (دون حساسية لحالة الأحرف):
///      ابنِ مفتاح التخزين المؤقت المعياري وارفُض أي مخالفة بـ [`GatewayRejection::CachePolicyViolation`].
///      وخلاف ذلك أبقِ `canonical_cache_key = None`.
#[expect(unused_variables, reason = "تحدي إنجاز غير محلول حتى يكمله المتعلّم")]
pub fn evaluate_gateway(
    req: &GatewayRequest<'_>,
    policy: &GatewayPolicy<'_>,
) -> Result<AdmittedRequest, GatewayRejection> {
    todo!("نفّذ بوابة القبول والسياسة الأمنية الشاملة وفق المواصفة")
}

#[cfg(test)]
#[path = "milestone_tests.rs"]
mod tests;

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn test_gateway_request_debug_redacts_headers() {
        let req = GatewayRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/catalog",
            query: None,
            body_len: 0,
            headers: &[
                ("Authorization", "Bearer gateway-secret-token"),
                ("Cookie", "sid=gateway-secret-cookie"),
            ],
            sec_fetch_site: Some("same-origin"),
            sec_fetch_mode: Some("navigate"),
            origin: None,
            actor: None,
            target_resource: None,
            upload_relative_path: None,
            order_by: None,
            webhook_target_ip: None,
            redirect_target: None,
            response_cache_control: Some("public, max-age=60"),
            response_vary: Some("Accept-Encoding"),
            influencing_headers: &[],
        };
        let rendered = format!("{req:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("gateway-secret-token"));
        assert!(!rendered.contains("gateway-secret-cookie"));

        let policy = GatewayPolicy::untrusted_edge(
            &["https://app.example.com"],
            &["app.example.com"],
            Path::new("/srv/uploads"),
            &["lang"],
            &["/account"],
        );
        assert!(evaluate_gateway(&req, &policy).is_ok());
    }
}
