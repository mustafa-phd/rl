//! دفاعات التفويض وعزل المستأجرين ومنع تسريب البيانات (الدرس 6.2).
//!
//! يضمّ هذا النموذج:
//! - [`TenantScoped<T>`]: فرض عزل `tenant_id` وملكية المورد لمنع BOLA و IDOR.
//! - [`Secret<T>`]: غلاف أسرار يحجب القيم في `Debug`/`Display` (`[REDACTED]`) ويصفّرها عند الإسقاط.
//! - [`sanitize_csv_cell`]: تعقيم خلايا CSV ضد حقن الصيغ (`=`, `+`, `-`, `@`, `\t`, `\r`).
//! - [`PageRequest`] و [`MAX_PAGE_SIZE`]: سقف آمن لترقيم الصفحات ضد استنزاف الموارد.

use crate::key_domains::AccessSessionDomain;
use std::borrow::Cow;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::{BlindedSessionRegistry, SessionRegistryError};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// الحد الأقصى المسموح به لعدد العناصر في الصفحة الواحدة.
pub const MAX_PAGE_SIZE: usize = 100;

/// السقف الافتراضي لعدد جلسات الفاعلين النشطة في [`AuthIssuer`].
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// المهلة الافتراضية لصلاحية جلسة الفاعل بالثواني (`1` ساعة).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;

/// أخطاء التحكم بالوصول والتفويض.
///
/// **قاعدة أمنية حرجة للاستجابات الخارجية:** يجب تعيين [`AccessError::CrossTenantDenied`] دائمًا
/// إلى رمز الحالة **HTTP `404 Not Found`** (وليس `403 Forbidden` أبدًا) لمنع تسريب وجود معرّفات
/// الموارد التابعة لمستأجرين آخرين (Cross-Tenant Existence Oracle). استخدم [`AccessError::http_status_code`]
/// لفرض هذا التعيين بشكل حتمي.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AccessError {
    /// فشل مصادقة الفاعل (رمز جلسة غير صالح أو فارغ أو غير مسجَّل).
    #[error("invalid actor credentials")]
    InvalidCredentials,
    /// محاولة وصول عابرة للمستأجرين — **يجب** أن تُعاد خارجيًا كـ `404 Not Found` لا `403`.
    #[error("cross-tenant access denied")]
    CrossTenantDenied,
    #[error("actor does not own resource and lacks admin role")]
    Forbidden,
    #[error("page number must be >= 1")]
    InvalidPage,
    #[error("page size must be in 1..={MAX_PAGE_SIZE}")]
    InvalidPageSize,
    #[error("actor session registry capacity exceeded")]
    SessionCapacityExceeded,
    #[error("actor session TTL must be greater than zero")]
    InvalidSessionTtl,
    #[error("OS CSPRNG unavailable while initializing actor auth issuer")]
    RngUnavailable,
}

impl AccessError {
    /// يعيد رمز حالة HTTP الآمن المقابل لخطأ التفويض:
    ///
    /// - [`AccessError::InvalidCredentials`] -> `401` (`Unauthorized`).
    /// - [`AccessError::CrossTenantDenied`] -> **`404` (`Not Found`)** حصرًا (لا `403` أبدًا!)
    ///   لإخفاء وجود الموارد التابعة لمستأجرين آخرين.
    /// - [`AccessError::Forbidden`] -> `403` (`Forbidden`).
    /// - [`AccessError::InvalidPage`] / [`AccessError::InvalidPageSize`] / [`AccessError::InvalidSessionTtl`] -> `400` (`Bad Request`).
    /// - [`AccessError::SessionCapacityExceeded`] / [`AccessError::RngUnavailable`] -> `503` (`Service Unavailable`).
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::InvalidCredentials => 401,
            Self::CrossTenantDenied => 404,
            Self::Forbidden => 403,
            Self::InvalidPage | Self::InvalidPageSize | Self::InvalidSessionTtl => 400,
            Self::SessionCapacityExceeded | Self::RngUnavailable => 503,
        }
    }
}

/// دور المستخدم داخل المستأجر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Member,
    Admin,
}

mod sealed {
    /// سمة داخلية خاصة تمنع الحزم الخارجية من تنفيذ [`super::SessionVerifier`] لتزوير فاعلين.
    pub trait Sealed {}
}

/// دالة سكّ داخلية خاصة لا يمكن استدعاؤها من خارج هذه الوحدة.
fn mint_actor(tenant_id: u64, user_id: u64, role: Role) -> Actor {
    Actor {
        tenant_id,
        user_id,
        role,
    }
}

/// يعيد الطابع الزمني الحالي بتوقيت Unix بالثواني ويفشل مغلقًا عند خطأ ساعة النظام.
#[inline]
fn current_unix_timestamp() -> Result<u64, AccessError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| AccessError::InvalidCredentials)
}

/// سمة مختومة (`Sealed Trait`) للتحقق من الجلسة وإصدار رمز قدرة [`Actor`] موثَّق.
///
/// يمنع الختم عبر `mod sealed` أي حزمة خارجية من تنفيذ مدقّق مزوّر يتجاوز التحقق:
///
/// ```compile_fail,E0277
/// use level_06_web_security::access::{AccessError, Actor, SessionVerifier};
///
/// struct FakeVerifier;
///
/// // ❌ خطأ ترجمة E0277: SessionVerifier سمة مختومة عبر mod sealed الخاص
/// impl SessionVerifier for FakeVerifier {
///     fn verify_session_at(
///         &self,
///         _session_token: &str,
///         _now_unix: u64,
///     ) -> Result<Actor, AccessError> {
///         Err(AccessError::InvalidCredentials)
///     }
///
///     fn verify_session(&self, _session_token: &str) -> Result<Actor, AccessError> {
///         Err(AccessError::InvalidCredentials)
///     }
/// }
/// ```
pub trait SessionVerifier: sealed::Sealed {
    /// يتحقق من رمز الجلسة عند اللحظة الزمنية الصريحة `now_unix` ويعيد [`Actor`] موثَّقًا.
    fn verify_session_at(&self, session_token: &str, now_unix: u64) -> Result<Actor, AccessError>;

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويعيد [`Actor`] يحمل الهوية والدور المرجعيَّين من الخادم.
    fn verify_session(&self, session_token: &str) -> Result<Actor, AccessError>;
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct StoredActorSession {
    tenant_id: u64,
    user_id: u64,
    #[zeroize(skip)]
    role: Role,
}

/// مُصدِر جلسات موثوق يعمل كسلطة مرجعية لسكّ رموز قدرة [`Actor`] عبر [`BlindedSessionRegistry`]
/// بتعمية `HMAC-SHA256` وزمن `O(1)` وسقف سعة ومهلة `TTL` وإلغاء وتصفير عند الإسقاط.
#[derive(ZeroizeOnDrop)]
pub struct AuthIssuer {
    sessions: BlindedSessionRegistry<AccessSessionDomain, StoredActorSession>,
}

impl fmt::Debug for AuthIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthIssuer")
            .field("sessions", &self.sessions)
            .finish()
    }
}

impl AuthIssuer {
    /// ينشئ مُصدِر جلسات بالسعة والمهلة الافتراضيتين دون `panic!`.
    pub fn try_new() -> Result<Self, AccessError> {
        Self::try_with_capacity(DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS)
    }

    /// ينشئ مُصدِر جلسات بسقف سعة ومهلة `TTL` صريحين دون `panic!`.
    pub fn try_with_capacity(
        max_sessions: usize,
        default_ttl_secs: u64,
    ) -> Result<Self, AccessError> {
        let sessions = BlindedSessionRegistry::try_new(
            max_sessions,
            OverflowPolicy::RejectOnFull,
            default_ttl_secs,
        )
        .map_err(|err| match err {
            SessionRegistryError::InvalidTtl => AccessError::InvalidSessionTtl,
            SessionRegistryError::RngUnavailable => AccessError::RngUnavailable,
            SessionRegistryError::CapacityExceeded => AccessError::SessionCapacityExceeded,
            SessionRegistryError::EmptyToken | SessionRegistryError::DuplicateToken => {
                AccessError::InvalidCredentials
            }
        })?;
        Ok(Self { sessions })
    }

    /// يسجّل جلسة موثوقة في سلطة المصادقة الخادمية بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي (فشل مغلق عند خطأ الساعة).
    pub fn register_session(
        &mut self,
        session_token: impl AsRef<str>,
        tenant_id: u64,
        user_id: u64,
        role: Role,
    ) -> Result<(), AccessError> {
        let now_unix = current_unix_timestamp()?;
        let ttl_secs = self.sessions.default_ttl_secs();
        self.register_session_at(session_token, tenant_id, user_id, role, now_unix, ttl_secs)
    }

    /// يسجّل جلسة موثوقة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix`.
    pub fn register_session_at(
        &mut self,
        session_token: impl AsRef<str>,
        tenant_id: u64,
        user_id: u64,
        role: Role,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), AccessError> {
        self.sessions
            .register_with_ttl(
                session_token.as_ref(),
                StoredActorSession {
                    tenant_id,
                    user_id,
                    role,
                },
                now_unix,
                ttl_secs,
            )
            .map_err(|err| match err {
                SessionRegistryError::InvalidTtl => AccessError::InvalidSessionTtl,
                SessionRegistryError::CapacityExceeded => AccessError::SessionCapacityExceeded,
                SessionRegistryError::RngUnavailable => AccessError::RngUnavailable,
                SessionRegistryError::EmptyToken | SessionRegistryError::DuplicateToken => {
                    AccessError::InvalidCredentials
                }
            })
    }

    /// يتحقق من رمز الجلسة عند اللحظة `now_unix` بزمن `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify_session_at(
        &self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<Actor, AccessError> {
        let Some(entry) = self.sessions.verify(session_token, now_unix) else {
            return Err(AccessError::InvalidCredentials);
        };
        Ok(mint_actor(entry.tenant_id, entry.user_id, entry.role))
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
    fn verify_session_at(&self, session_token: &str, now_unix: u64) -> Result<Actor, AccessError> {
        AuthIssuer::verify_session_at(self, session_token, now_unix)
    }

    #[inline]
    fn verify_session(&self, session_token: &str) -> Result<Actor, AccessError> {
        let now_unix = current_unix_timestamp()?;
        AuthIssuer::verify_session_at(self, session_token, now_unix)
    }
}

/// رمز قدرة مغلَّف يمثّل الفاعل المُصادَق عليه؛ لا يُسكّ إلا عبر [`SessionVerifier`] مختوم.
///
/// # مثال صحيح
///
/// ```
/// use level_06_web_security::access::{Actor, AuthIssuer, Role, TenantScoped};
///
/// let mut issuer = AuthIssuer::try_new().unwrap();
/// issuer
///     .register_session("tok-owner-10", 10, 1001, Role::Member)
///     .unwrap();
///
/// let actor = Actor::authenticate("tok-owner-10", &issuer).unwrap();
/// let invoice = TenantScoped::new(10, 1001, "INV-1");
/// assert_eq!(invoice.access(&actor).unwrap(), &"INV-1");
/// ```
///
/// # إثبات وقت الترجمة: استحالة تزوير الحقول عبر حرفية هيكل
///
/// ```compile_fail,E0451
/// use level_06_web_security::access::{Actor, Role};
///
/// // ❌ خطأ ترجمة E0451: حقول Actor خاصة لمنع التزوير الخارجي
/// let _forged = Actor {
///     tenant_id: 10,
///     user_id: 1,
///     role: Role::Admin,
/// };
/// ```
///
/// # إثبات وقت الترجمة: استحالة استدعاء دالة السكّ الداخلية
///
/// ```compile_fail,E0603
/// use level_06_web_security::access::{Role, mint_actor};
///
/// // ❌ خطأ ترجمة E0603: دالة السكّ mint_actor خاصة داخل الوحدة
/// let _forged = mint_actor(10, 1, Role::Admin);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Actor {
    tenant_id: u64,
    user_id: u64,
    role: Role,
}

impl Actor {
    /// يُصدِر رمز قدرة [`Actor`] بعد التحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي عبر مدقّق مختوم ([`SessionVerifier`]).
    #[inline]
    pub fn authenticate(
        session_token: &str,
        verifier: &impl SessionVerifier,
    ) -> Result<Self, AccessError> {
        verifier.verify_session(session_token)
    }

    /// يُصدِر رمز قدرة [`Actor`] بعد التحقق من رمز الجلسة عند اللحظة الزمنية الصريحة `now_unix` عبر مدقّق مختوم ([`SessionVerifier`]).
    #[inline]
    pub fn authenticate_at(
        session_token: &str,
        verifier: &impl SessionVerifier,
        now_unix: u64,
    ) -> Result<Self, AccessError> {
        verifier.verify_session_at(session_token, now_unix)
    }

    /// يعيد معرّف المستأجر للقراءة فقط.
    pub const fn tenant_id(&self) -> u64 {
        self.tenant_id
    }

    /// يعيد معرّف المستخدم للقراءة فقط.
    pub const fn user_id(&self) -> u64 {
        self.user_id
    }

    /// يعيد دور المستخدم للقراءة فقط.
    pub const fn role(&self) -> Role {
        self.role
    }
}

/// غلاف مورد محصور بمستأجر ومالك محددين لمنع ثغرات BOLA / IDOR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantScoped<T> {
    tenant_id: u64,
    owner_id: u64,
    inner: T,
}

impl<T> TenantScoped<T> {
    /// ينشئ موردًا مربوطًا صراحةً بـ `tenant_id` و `owner_id`.
    pub fn new(tenant_id: u64, owner_id: u64, inner: T) -> Self {
        Self {
            tenant_id,
            owner_id,
            inner,
        }
    }

    /// يعيد مرجعًا للمورد فقط إذا تطابق `tenant_id` وكان الفاعل هو المالك أو `Role::Admin` في نفس المستأجر.
    pub fn access(&self, actor: &Actor) -> Result<&T, AccessError> {
        if actor.tenant_id != self.tenant_id {
            return Err(AccessError::CrossTenantDenied);
        }
        if actor.user_id == self.owner_id || actor.role == Role::Admin {
            Ok(&self.inner)
        } else {
            Err(AccessError::Forbidden)
        }
    }

    /// يعيد مرجعًا قابلًا للتعديل وفق نفس شروط العزل والملكية الصارمة.
    pub fn access_mut(&mut self, actor: &Actor) -> Result<&mut T, AccessError> {
        if actor.tenant_id != self.tenant_id {
            return Err(AccessError::CrossTenantDenied);
        }
        if actor.user_id == self.owner_id || actor.role == Role::Admin {
            Ok(&mut self.inner)
        } else {
            Err(AccessError::Forbidden)
        }
    }
}

/// إعادة تصدير غلاف الأسرار العام [`secret_primitives::Secret`] الذي يحجب القيم في
/// `Debug`/`Display` (`[REDACTED]`) ويصفّرها عند الإسقاط (`ZeroizeOnDrop`).
pub use secret_primitives::Secret;

fn is_csv_ignorable_leading_char(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// يعقّم خلية CSV لمنع حقن الصيغ (CSV / Formula Injection) في Excel و LibreOffice.
///
/// أي خلية تبدأ بأحد المحارف الخطرة (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) أو بمسافات أو
/// محارف تحكم/تنسيق خفية (`\u{00AD}` soft hyphen، `\u{061C}` ALM، `\u{FEFF}` BOM،
/// `\u{200B}..=\u{200F}`، `\u{202A}..=\u{202E}`، `\u{2060}`، `\u{2066}..=\u{2069}`،
/// أو `char::is_control()`) تسبق بادئة صيغة (`=`, `+`, `-`, `@`) تُسبَق بعلامة `'`.
///
/// # افتراض التصدير (RFC 4180)
/// تفترض هذه الدالة أن مخرجاتها ستُمرَّر لاحقًا إلى مُسلسِل CSV متوافق مع **RFC 4180**
/// (مثل حزمة `csv`) يتولّى إحاطة الحقول بعلامات الاقتباس `"` وهروب الفواصل وعلامات الاقتباس
/// والأسطر الجديدة؛ فهي لا تقوم بالتنصيص أو الهروب البنيوي لـ CSV بنفسها.
pub fn sanitize_csv_cell<'a>(cell: &'a str) -> Cow<'a, str> {
    let first_significant = cell
        .trim_start_matches(is_csv_ignorable_leading_char)
        .chars()
        .next();
    let needs_prefix = matches!(
        cell.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n')
    ) || matches!(first_significant, Some('=' | '+' | '-' | '@'));
    if needs_prefix {
        Cow::Owned(format!("'{cell}"))
    } else {
        Cow::Borrowed(cell)
    }
}

/// طلب ترقيم صفحات محمي بسقف صارم (`MAX_PAGE_SIZE`) لمنع سحب الجدول كاملًا دفعة واحدة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    page: usize,
    per_page: usize,
}

impl PageRequest {
    /// يتحقق من رقم الصفحة وحجمها ويرفض أي قيمة تتجاوز [`MAX_PAGE_SIZE`].
    pub fn new(page: usize, per_page: usize) -> Result<Self, AccessError> {
        if page == 0 {
            return Err(AccessError::InvalidPage);
        }
        if per_page == 0 || per_page > MAX_PAGE_SIZE {
            return Err(AccessError::InvalidPageSize);
        }
        Ok(Self { page, per_page })
    }

    /// يبني طلب ترقيم صفحات بقصّ الحجم تلقائيًا إلى `1..=MAX_PAGE_SIZE` والصفحة إلى `>= 1`.
    pub fn clamped(page: usize, per_page: usize) -> Self {
        Self {
            page: page.max(1),
            per_page: per_page.clamp(1, MAX_PAGE_SIZE),
        }
    }

    pub fn page(&self) -> usize {
        self.page
    }

    pub fn per_page(&self) -> usize {
        self.per_page
    }

    /// يحسب الإزاحة الآمنة (`(page - 1) * per_page`) دون فيضان.
    pub fn offset(&self) -> usize {
        self.page.saturating_sub(1).saturating_mul(self.per_page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_scoped_enforces_bola_and_cross_tenant_isolation() {
        let invoice = TenantScoped::new(10, 1001, "INV-2026-001".to_string());

        let mut issuer = AuthIssuer::try_new().unwrap();
        issuer
            .register_session("tok-owner", 10, 1001, Role::Member)
            .unwrap();
        issuer
            .register_session("tok-other", 10, 1002, Role::Member)
            .unwrap();
        issuer
            .register_session("tok-admin-10", 10, 9999, Role::Admin)
            .unwrap();
        issuer
            .register_session("tok-admin-20", 20, 9999, Role::Admin)
            .unwrap();

        let owner = Actor::authenticate("tok-owner", &issuer).unwrap();
        let same_tenant_other = Actor::authenticate("tok-other", &issuer).unwrap();
        let same_tenant_admin = Actor::authenticate("tok-admin-10", &issuer).unwrap();
        let other_tenant_admin = Actor::authenticate("tok-admin-20", &issuer).unwrap();

        assert_eq!(owner.tenant_id(), 10);
        assert_eq!(owner.user_id(), 1001);
        assert_eq!(owner.role(), Role::Member);
        assert_eq!(same_tenant_admin.role(), Role::Admin);

        assert_eq!(invoice.access(&owner).unwrap(), "INV-2026-001");
        assert_eq!(invoice.access(&same_tenant_admin).unwrap(), "INV-2026-001");
        assert_eq!(
            invoice.access(&same_tenant_other),
            Err(AccessError::Forbidden)
        );
        assert_eq!(
            invoice.access(&other_tenant_admin),
            Err(AccessError::CrossTenantDenied)
        );

        // Fail-closed authentication rejects unknown, empty, and duplicate tokens
        assert_eq!(
            Actor::authenticate("forged-token", &issuer),
            Err(AccessError::InvalidCredentials)
        );
        assert_eq!(
            Actor::authenticate("   ", &issuer),
            Err(AccessError::InvalidCredentials)
        );
        assert_eq!(
            issuer.register_session("   ", 10, 1003, Role::Member),
            Err(AccessError::InvalidCredentials)
        );
        assert_eq!(
            issuer.register_session("tok-owner", 10, 1003, Role::Admin),
            Err(AccessError::InvalidCredentials)
        );
        assert!(!format!("{issuer:?}").contains("tok-owner"));
    }

    #[test]
    fn secret_redacts_debug_and_display() {
        let api_key = Secret::new("sk_live_very_secret_token".to_string());
        assert_eq!(format!("{api_key:?}"), "[REDACTED]");
        assert_eq!(format!("{api_key}"), "[REDACTED]");
        assert_eq!(api_key.expose_secret(), "sk_live_very_secret_token");
    }

    #[test]
    fn csv_sanitizer_neutralizes_formula_prefixes() {
        assert_eq!(
            sanitize_csv_cell("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_cell("+1+1"), "'+1+1");
        assert_eq!(sanitize_csv_cell("-2+3"), "'-2+3");
        assert_eq!(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(sanitize_csv_cell("\r=1+1"), "'\r=1+1");
        assert_eq!(sanitize_csv_cell("\n=1+1"), "'\n=1+1");
        assert_eq!(sanitize_csv_cell("\t+cmd"), "'\t+cmd");
        assert_eq!(sanitize_csv_cell(" =1+1"), "' =1+1");
        assert_eq!(sanitize_csv_cell("   -2+3"), "'   -2+3");
        assert_eq!(sanitize_csv_cell(" normal"), " normal");
        assert_eq!(sanitize_csv_cell("normal value"), "normal value");
        assert_eq!(sanitize_csv_cell(""), "");

        // Invisible format/control prefixes (soft hyphen, ALM, BOM, ZWSP, ZWNJ, ZWJ, LRM, RLM,
        // bidi embeddings/overrides/isolates, WJ, NUL, C0 controls) before formulas
        for bypassed in [
            "\u{00AD}=1+1",
            "\u{061C}=1+1",
            "\u{FEFF}=1+1",
            "\u{200B}+1+1",
            "\u{200C}-2+3",
            "\u{200D}@SUM(A1:A2)",
            "\u{200E}=1+1",
            "\u{200F}+1+1",
            "\u{202A}-2+3",
            "\u{202E}=CMD|' /C calc'!A0",
            "\u{2060}=HYPERLINK(\"http://evil\")",
            "\u{2066}=1+1",
            "\u{2069}@SUM(A1:A2)",
            "\0=CMD|' /C calc'!A0",
            "\x01\x02 =1+1",
            "\u{FEFF}\u{200B}\u{202E}  =1+1",
        ] {
            assert_eq!(
                sanitize_csv_cell(bypassed),
                format!("'{bypassed}"),
                "expected invisible/control prefix before formula to be neutralized: {bypassed:?}"
            );
        }
        // Benign text with BOM/bidi format chars and no formula prefix remains unchanged
        assert_eq!(sanitize_csv_cell("\u{FEFF}hello"), "\u{FEFF}hello");
        assert_eq!(sanitize_csv_cell("\u{200F}مرحبا"), "\u{200F}مرحبا");
    }

    #[test]
    fn pagination_enforces_max_page_size() {
        assert_eq!(PageRequest::new(0, 20), Err(AccessError::InvalidPage));
        assert_eq!(PageRequest::new(1, 0), Err(AccessError::InvalidPageSize));
        assert_eq!(
            PageRequest::new(1, MAX_PAGE_SIZE + 1),
            Err(AccessError::InvalidPageSize)
        );

        let p = PageRequest::new(3, 25).unwrap();
        assert_eq!(p.offset(), 50);

        let clamped = PageRequest::clamped(0, 999_999);
        assert_eq!(clamped.page(), 1);
        assert_eq!(clamped.per_page(), MAX_PAGE_SIZE);
    }

    #[test]
    fn cross_tenant_denied_always_maps_to_http_404_not_403() {
        assert_eq!(AccessError::InvalidCredentials.http_status_code(), 401);
        assert_eq!(AccessError::CrossTenantDenied.http_status_code(), 404);
        assert_eq!(AccessError::Forbidden.http_status_code(), 403);
        assert_eq!(AccessError::InvalidPage.http_status_code(), 400);
        assert_eq!(AccessError::InvalidPageSize.http_status_code(), 400);
        assert_eq!(AccessError::InvalidSessionTtl.http_status_code(), 400);
        assert_eq!(AccessError::SessionCapacityExceeded.http_status_code(), 503);
        assert_eq!(AccessError::RngUnavailable.http_status_code(), 503);
    }

    #[test]
    fn auth_issuer_enforces_capacity_ttl_revocation_redaction_and_zeroize() {
        rl_test_utils::assert_send_sync::<AuthIssuer>();
        rl_test_utils::assert_zeroize_on_drop::<AuthIssuer>();

        assert_eq!(
            AuthIssuer::try_with_capacity(2, 0).unwrap_err(),
            AccessError::InvalidSessionTtl
        );

        let mut issuer = AuthIssuer::try_with_capacity(2, 60).unwrap();
        assert_eq!(
            issuer.register_session_at("tok-zero", 10, 1, Role::Member, 1_000, 0),
            Err(AccessError::InvalidSessionTtl)
        );

        issuer
            .register_session_at("tok-1", 10, 1001, Role::Member, 1_000, 60)
            .unwrap();
        assert_eq!(
            issuer.register_session_at("tok-1", 10, 1002, Role::Admin, 1_010, 60),
            Err(AccessError::InvalidCredentials)
        );
        issuer
            .register_session_at("tok-2", 10, 1002, Role::Admin, 1_000, 120)
            .unwrap();
        assert_eq!(
            issuer.register_session_at("tok-3", 10, 1003, Role::Member, 1_010, 60),
            Err(AccessError::SessionCapacityExceeded)
        );

        let actor_1 = issuer.verify_session_at("tok-1", 1_059).unwrap();
        assert_eq!(actor_1.user_id(), 1001);
        assert_eq!(
            issuer.verify_session_at("tok-1", 1_060),
            Err(AccessError::InvalidCredentials)
        );

        let debug_str = format!("{issuer:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("tok-1"));
        assert!(!debug_str.contains("tok-2"));

        // Expired tok-1 is pruned on next insert, allowing tok-3
        issuer
            .register_session_at("tok-3", 10, 1003, Role::Member, 1_060, 60)
            .unwrap();
        assert_eq!(
            issuer.verify_session_at("tok-3", 1_060).unwrap().user_id(),
            1003
        );
        assert!(issuer.revoke_session("tok-2"));
        assert!(!issuer.revoke_session("tok-2"));
        assert_eq!(
            issuer.verify_session_at("tok-2", 1_060),
            Err(AccessError::InvalidCredentials)
        );
        assert_eq!(issuer.prune_expired_sessions(1_200), 1);
        assert!(issuer.is_empty());
    }

    #[test]
    fn actor_authenticate_at_and_authenticate_enforce_session_ttl() {
        let mut issuer = AuthIssuer::try_with_capacity(4, 60).unwrap();
        issuer
            .register_session_at("tok-expiring", 10, 1001, Role::Member, 1_000, 60)
            .unwrap();

        // Valid strictly before expires_at_unix (1_000 + 60 = 1_060)
        let live = Actor::authenticate_at("tok-expiring", &issuer, 1_059).unwrap();
        assert_eq!(live.tenant_id(), 10);
        assert_eq!(live.user_id(), 1001);
        assert_eq!(live.role(), Role::Member);

        // Expired at exact boundary (now_unix == expires_at_unix) and afterwards
        assert_eq!(
            Actor::authenticate_at("tok-expiring", &issuer, 1_060),
            Err(AccessError::InvalidCredentials)
        );
        assert_eq!(
            Actor::authenticate_at("tok-expiring", &issuer, 1_061),
            Err(AccessError::InvalidCredentials)
        );

        // Default wall-clock authenticate must also reject sessions expired in the past
        assert_eq!(
            Actor::authenticate("tok-expiring", &issuer),
            Err(AccessError::InvalidCredentials)
        );
    }
}
