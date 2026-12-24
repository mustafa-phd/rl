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
//! 4. **البروتوكولات والكاش (6.5، 6.5ب، 6.5ج):** فحص عناوين `SSRF` للـ Webhooks، وفحص `Open Redirect`،
//!    وتطبيع مفتاح الكاش للطلبات العامة القابلة للتخزين، وفحص ترويستَي استجابة الكاش (`Cache-Control` و `Vary`).

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::auth_access::{AuthSession, MfaVerified, Role};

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

/// سياسة البوابة الأمنية الثابتة المحدَّدة على الخادم.
#[derive(Debug, Clone, Copy)]
pub struct GatewayPolicy<'a> {
    pub allowed_origins: &'a [&'a str],
    pub allowed_redirect_hosts: &'a [&'a str],
    pub upload_root: &'a Path,
    pub allowed_cache_query_params: &'a [&'a str],
    pub sensitive_cache_prefixes: &'a [&'a str],
    pub trusted_proxy: bool,
}

/// طلب وارد مع ترويسات الاستجابة المقترَحة لفحصها قبل إخراجها للعميل أو الـ CDN.
#[derive(Debug, Clone, Copy)]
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

/// قرار البوابة الأمنية عند نجاح الفحص.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedRequest {
    /// المسار المحلول الآمن إن وُجد `upload_relative_path`.
    pub resolved_upload_path: Option<PathBuf>,
    /// عبارة `ORDER BY` الآمنة إن وُجدت `order_by`.
    pub sanitized_order_by: Option<String>,
    /// مفتاح الكاش المعياري للطلبات العامة (`actor.is_none()`) من نوع `GET`/`HEAD`؛ و `None` للطلبات المصادَق عليها أو المغيِّرة للحالة.
    pub canonical_cache_key: Option<String>,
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
    /// مخالفة سياسة مفتاح الكاش أو ترويستَي الاستجابة `Cache-Control` / `Vary`.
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
///    - إذا وُجدت ترويسة `origin`: يجب أن تجتاز التحقق الصارم لـ `CORS` (`validate_cors_policy(origin, true)`)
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
/// 6. **سياسة الكاش للطلب والاستجابة:**
///    - تحقّق من ترويستَي الاستجابة `response_cache_control` و `response_vary` (مع `is_authenticated = req.actor.is_some()`
///      و `req.influencing_headers`)؛ عند الفشل -> [`GatewayRejection::CachePolicyViolation`].
///    - إذا كان الطلب عامًا (`req.actor.is_none()`) وطريقته `GET` أو `HEAD` (دون حساسية لحالة الأحرف):
///      ابنِ مفتاح الكاش المعياري وارفُض أي مخالفة بـ [`GatewayRejection::CachePolicyViolation`].
///      وخلاف ذلك أبقِ `canonical_cache_key = None`.
#[expect(unused_variables, reason = "تحدي إنجاز غير محلول حتى يكمله المتعلّم")]
pub fn evaluate_gateway(
    req: &GatewayRequest<'_>,
    policy: &GatewayPolicy<'_>,
) -> Result<AdmittedRequest, GatewayRejection> {
    todo!("نفّذ بوابة القبول والسياسة الأمنية الشاملة وفق المواصفة")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_access::{CountingMfaVerifier, CountingPasswordVerifier, dynamic_test_secret};
    use std::str::FromStr;

    fn verified_mfa_session() -> AuthSession<MfaVerified> {
        let expected_pwd = dynamic_test_secret("milestone-pwd");
        let expected_otp = dynamic_test_secret("milestone-otp");
        let pwd = CountingPasswordVerifier::new(&expected_pwd);
        let otp = CountingMfaVerifier::new(&expected_otp);
        let session = AuthSession::new("sess-milestone")
            .verify_password(&expected_pwd, &pwd)
            .expect("test password must verify")
            .verify_mfa(&expected_otp, &otp)
            .expect("test MFA must verify");
        assert_eq!(
            pwd.calls(),
            1,
            "verify_password must invoke PasswordVerifier exactly once"
        );
        assert_eq!(
            otp.calls(),
            1,
            "verify_mfa must invoke MfaVerifier exactly once"
        );
        session
    }

    fn test_policy() -> GatewayPolicy<'static> {
        GatewayPolicy {
            allowed_origins: &["https://app.example.com"],
            allowed_redirect_hosts: &["app.example.com", "docs.example.com"],
            upload_root: Path::new("/srv/uploads"),
            allowed_cache_query_params: &["lang", "page"],
            sensitive_cache_prefixes: &["/account", "/api/private"],
            trusted_proxy: false,
        }
    }

    fn base_authenticated_post<'a>(
        mfa_session: &'a AuthSession<MfaVerified>,
    ) -> GatewayRequest<'a> {
        GatewayRequest {
            method: "POST",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/api/invoices",
            query: None,
            body_len: 128,
            headers: &[],
            sec_fetch_site: Some("same-origin"),
            sec_fetch_mode: Some("cors"),
            origin: Some("https://app.example.com"),
            actor: Some(ActorContext::verified(
                TenantId::new(10),
                UserId::new(42),
                Role::Member,
                mfa_session,
            )),
            target_resource: Some(ResourceTarget {
                tenant_id: TenantId::new(10),
                owner_id: UserId::new(42),
            }),
            upload_relative_path: Some("invoices/t10/inv-1.png"),
            order_by: Some(("created_at", "desc")),
            webhook_target_ip: Some(IpAddr::from_str("93.184.216.34").unwrap()),
            redirect_target: Some("/dashboard?tab=billing"),
            response_cache_control: Some("no-store, private"),
            response_vary: Some("Accept-Encoding"),
            influencing_headers: &[],
        }
    }

    #[test]
    fn milestone_admits_hardened_authenticated_request_and_masks_cross_tenant_as_404() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        ast.assert_non_exhaustive("src/milestone.rs", &["GatewayRejection"])
            .expect("حارس #[non_exhaustive] على GatewayRejection");
        ast.assert_newtype_private("src/milestone.rs", "TenantId")
            .expect("حارس خصوصية الحقل الداخلي في TenantId");
        ast.assert_newtype_private("src/milestone.rs", "UserId")
            .expect("حارس خصوصية الحقل الداخلي في UserId");

        let policy = test_policy();
        let mfa_session = verified_mfa_session();
        let req = base_authenticated_post(&mfa_session);

        let admitted = evaluate_gateway(&req, &policy).expect("hardened request must pass");
        assert_eq!(
            admitted.resolved_upload_path,
            Some(PathBuf::from("/srv/uploads/invoices/t10/inv-1.png"))
        );
        assert_eq!(
            admitted.sanitized_order_by.as_deref(),
            Some("ORDER BY created_at DESC")
        );
        assert_eq!(admitted.canonical_cache_key, None);

        // غياب MFA يُرفض قبل التفويض
        let mut no_mfa = req;
        no_mfa.actor = Some(ActorContext::pending_mfa(
            TenantId::new(10),
            UserId::new(42),
            Role::Member,
        ));
        assert_eq!(
            evaluate_gateway(&no_mfa, &policy),
            Err(GatewayRejection::MfaRequired)
        );

        // التجاوز العابر للمستأجرين (حتى من مشرف) يُخفى كـ 404 NotFound لمنع التعداد
        let mut cross_tenant_admin = req;
        cross_tenant_admin.actor = Some(ActorContext::verified(
            TenantId::new(20),
            UserId::new(1),
            Role::Admin,
            &mfa_session,
        ));
        assert_eq!(
            evaluate_gateway(&cross_tenant_admin, &policy),
            Err(GatewayRejection::NotFound)
        );

        // عضو آخر داخل نفس المستأجر يُرفض بـ Forbidden (BOLA)
        let mut same_tenant_bola = req;
        same_tenant_bola.actor = Some(ActorContext::verified(
            TenantId::new(10),
            UserId::new(99),
            Role::Member,
            &mfa_session,
        ));
        assert_eq!(
            evaluate_gateway(&same_tenant_bola, &policy),
            Err(GatewayRejection::Forbidden)
        );

        // طلب GET مصادَق عليه يُقبل ولكن لا يولّد مفتاح كاش مشتركًا أبدًا (canonical_cache_key == None)
        let mut auth_get = req;
        auth_get.method = "GET";
        auth_get.body_len = 0;
        let auth_get_admitted =
            evaluate_gateway(&auth_get, &policy).expect("authenticated GET must pass");
        assert_eq!(auth_get_admitted.canonical_cache_key, None);

        // طلب غير مصادَق عليه (actor: None) يستهدف موردًا محميًا (target_resource: Some) يُرفض بـ Forbidden
        let mut unauth_resource = auth_get;
        unauth_resource.actor = None;
        unauth_resource.response_cache_control = Some("public, max-age=60");
        assert_eq!(
            evaluate_gateway(&unauth_resource, &policy),
            Err(GatewayRejection::Forbidden)
        );
    }

    #[test]
    fn milestone_blocks_csrf_origin_spoofing_and_admin_patch_bypass() {
        let policy = test_policy();
        let mfa_session = verified_mfa_session();
        let base = base_authenticated_post(&mfa_session);

        // CSRF: cross-site POST يُرفض
        let mut csrf_req = base;
        csrf_req.sec_fetch_site = Some("cross-site");
        assert_eq!(
            evaluate_gateway(&csrf_req, &policy),
            Err(GatewayRejection::CsrfOrCorsBlocked)
        );

        // Origin غير مسموح أو null يُرفض
        for bad_origin in [
            "https://evil.example.com",
            "null",
            "*",
            "https://app.example.com\r\n",
        ] {
            let mut bad = base;
            bad.origin = Some(bad_origin);
            assert_eq!(
                evaluate_gateway(&bad, &policy),
                Err(GatewayRejection::CsrfOrCorsBlocked),
                "must reject origin {bad_origin:?}"
            );
        }

        // دفاع متعمّق ضد تهيئة خاطئة لـ allowed_origins: حتى لو أُدرجت قيم غير صالحة في القائمة،
        // يجب أن يرفضها validate_cors_policy(origin, true) بـ CsrfOrCorsBlocked
        let misconfigured_origins = [
            "*",
            "null",
            "https://app.example.com\r\n",
            "https://app.example.com/path",
        ];
        let mut misconfigured_policy = policy;
        misconfigured_policy.allowed_origins = &misconfigured_origins;
        for invalid_allowed in misconfigured_origins {
            let mut req = base;
            req.origin = Some(invalid_allowed);
            assert_eq!(
                evaluate_gateway(&req, &misconfigured_policy),
                Err(GatewayRejection::CsrfOrCorsBlocked),
                "must reject misconfigured allowed origin {invalid_allowed:?} via validate_cors_policy"
            );
        }

        // محاولة تجاوز مسار /admin عبر ..; لعضو عادي تُرفض، وتُقبل لمشرف اجتاز MFA
        let mut bypass_member = base;
        bypass_member.path = "/public/..;/admin/audit";
        assert_eq!(
            evaluate_gateway(&bypass_member, &policy),
            Err(GatewayRejection::Forbidden)
        );

        let mut admin_ok = bypass_member;
        admin_ok.actor = Some(ActorContext::verified(
            TenantId::new(10),
            UserId::new(1),
            Role::Admin,
            &mfa_session,
        ));
        assert!(evaluate_gateway(&admin_ok, &policy).is_ok());

        // وصول غير مصادَق عليه أو لمشرف بلا MFA إلى /admin يُرفض بـ Forbidden
        let mut unauth_admin = bypass_member;
        unauth_admin.actor = None;
        assert_eq!(
            evaluate_gateway(&unauth_admin, &policy),
            Err(GatewayRejection::Forbidden)
        );

        let mut admin_no_mfa = admin_ok;
        admin_no_mfa.actor = Some(ActorContext::pending_mfa(
            TenantId::new(10),
            UserId::new(1),
            Role::Admin,
        ));
        assert_eq!(
            evaluate_gateway(&admin_no_mfa, &policy),
            Err(GatewayRejection::Forbidden)
        );

        // Fetch Metadata يُطبَّق على GET أيضًا (بما فيها الأحرف الصغيرة): cross-site غير ملاحي يُرفض
        for method in ["GET", "get"] {
            let mut cross_site_get = base;
            cross_site_get.method = method;
            cross_site_get.body_len = 0;
            cross_site_get.sec_fetch_site = Some("cross-site");
            cross_site_get.sec_fetch_mode = Some("cors");
            assert_eq!(
                evaluate_gateway(&cross_site_get, &policy),
                Err(GatewayRejection::CsrfOrCorsBlocked),
                "must block cross-site non-navigate {method}"
            );
        }
    }

    #[test]
    fn milestone_blocks_ssrf_open_redirect_path_traversal_and_sqli() {
        let policy = test_policy();
        let mfa_session = verified_mfa_session();
        let base = base_authenticated_post(&mfa_session);

        // SSRF: AWS IMDS و IPv4-mapped IPv6
        for ssrf_ip in ["169.254.169.254", "::ffff:169.254.169.254", "127.0.0.1"] {
            let mut req = base;
            req.webhook_target_ip = Some(IpAddr::from_str(ssrf_ip).unwrap());
            assert_eq!(
                evaluate_gateway(&req, &policy),
                Err(GatewayRejection::SsrfOrRedirectBlocked),
                "must block SSRF IP {ssrf_ip}"
            );
        }

        // Open Redirect: /%5cevil.com و //evil.com تُرفض، بينما رابط https:// ضمن القائمة المسموحة يُقبل
        for bad_redir in ["/%5cevil.com", "//evil.com", "https://evil.com/phish"] {
            let mut req = base;
            req.redirect_target = Some(bad_redir);
            assert_eq!(
                evaluate_gateway(&req, &policy),
                Err(GatewayRejection::SsrfOrRedirectBlocked),
                "must block redirect {bad_redir}"
            );
        }

        let mut allowed_https_redir = base;
        allowed_https_redir.redirect_target = Some("https://docs.example.com/guide");
        assert!(
            evaluate_gateway(&allowed_https_redir, &policy).is_ok(),
            "allowed https redirect host must pass"
        );

        // Path Traversal و SQLi في ORDER BY
        let mut traversal = base;
        traversal.upload_relative_path = Some("../../etc/passwd");
        assert_eq!(
            evaluate_gateway(&traversal, &policy),
            Err(GatewayRejection::InjectionOrPathBlocked)
        );

        let mut sqli = base;
        sqli.order_by = Some(("created_at; DROP TABLE users--", "desc"));
        assert_eq!(
            evaluate_gateway(&sqli, &policy),
            Err(GatewayRejection::InjectionOrPathBlocked)
        );
    }

    #[test]
    fn milestone_enforces_cache_key_canonicalization_and_response_header_policy() {
        let policy = test_policy();

        let public_get = GatewayRequest {
            method: "GET",
            scheme: "HTTPS",
            canonical_host: "App.Example.com",
            path: "/docs/security",
            query: Some("page=2&utm_campaign=x&lang=ar"),
            body_len: 0,
            headers: &[("accept-encoding", "gzip")],
            sec_fetch_site: Some("cross-site"),
            sec_fetch_mode: Some("navigate"),
            origin: None,
            actor: None,
            target_resource: None,
            upload_relative_path: None,
            order_by: None,
            webhook_target_ip: None,
            redirect_target: None,
            response_cache_control: Some("public, max-age=60"),
            response_vary: Some("Accept-Encoding, Accept-Language"),
            influencing_headers: &["Accept-Encoding"],
        };

        let admitted = evaluate_gateway(&public_get, &policy).expect("public GET must pass");
        assert_eq!(
            admitted.canonical_cache_key.as_deref(),
            Some("GET https://app.example.com/docs/security?lang=ar&page=2")
        );

        // تطبيع الطرق بأحرف صغيرة ("get" و "head") إلى أحرف كبيرة في مفتاح الكاش
        let mut lower_get = public_get;
        lower_get.method = "get";
        assert_eq!(
            evaluate_gateway(&lower_get, &policy)
                .expect("lowercase public get must pass")
                .canonical_cache_key
                .as_deref(),
            Some("GET https://app.example.com/docs/security?lang=ar&page=2")
        );

        let mut lower_head = public_get;
        lower_head.method = "head";
        assert_eq!(
            evaluate_gateway(&lower_head, &policy)
                .expect("lowercase public head must pass")
                .canonical_cache_key
                .as_deref(),
            Some("HEAD https://app.example.com/docs/security?lang=ar&page=2")
        );

        // Fat GET (جسم غير فارغ مع GET) وخداع الكاش بمسار حساس وامتداد ثابت يُرفضان
        let mut fat_get = public_get;
        fat_get.body_len = 16;
        assert_eq!(
            evaluate_gateway(&fat_get, &policy),
            Err(GatewayRejection::CachePolicyViolation)
        );

        let mut cache_deception = public_get;
        cache_deception.path = "/account/profile.css";
        assert_eq!(
            evaluate_gateway(&cache_deception, &policy),
            Err(GatewayRejection::CachePolicyViolation)
        );

        // ترويسة تسميم غير مفهرَسة تُرفض
        let mut poisoned = public_get;
        poisoned.headers = &[("X-Forwarded-Host", "evil.com")];
        assert_eq!(
            evaluate_gateway(&poisoned, &policy),
            Err(GatewayRejection::CachePolicyViolation)
        );

        // نقص Vary لترويسة مؤثرة يُرفض
        let mut missing_vary = public_get;
        missing_vary.response_vary = Some("Accept-Language");
        assert_eq!(
            evaluate_gateway(&missing_vary, &policy),
            Err(GatewayRejection::CachePolicyViolation)
        );

        // استجابة مصادَق عليها بتوجيه Cache-Control غير آمن تُرفض
        let mfa_session = verified_mfa_session();
        let mut leaky_auth = base_authenticated_post(&mfa_session);
        leaky_auth.response_cache_control = Some(r#"no-cache="X-Foo, no-store, private""#);
        assert_eq!(
            evaluate_gateway(&leaky_auth, &policy),
            Err(GatewayRejection::CachePolicyViolation)
        );
    }
}
