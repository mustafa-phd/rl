//! دفاعات التفويض وعزل المستأجرين ومنع تسريب البيانات (الدرس 6.2).
//!
//! يضمّ هذا النموذج:
//! - [`TenantScoped<T>`]: فرض عزل `tenant_id` وملكية المورد لمنع BOLA و IDOR.
//! - [`Secret<T>`]: غلاف أسرار يحجب القيم في `Debug`/`Display` (`[REDACTED]`) ويصفّرها عند الإسقاط.
//! - [`sanitize_csv_cell`]: تعقيم خلايا CSV ضد حقن الصيغ (`=`, `+`, `-`, `@`, `\t`, `\r`).
//! - [`PageRequest`] و [`MAX_PAGE_SIZE`]: سقف آمن لترقيم الصفحات ضد استنزاف الموارد.

use crate::key_domains::AccessSessionDomain;
use std::borrow::Cow;
use thiserror::Error;
use ttl_store::keyed::SessionRegistryError;
pub use ttl_store::keyed::{DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// الحد الأقصى المسموح به لعدد العناصر في الصفحة الواحدة.
pub const MAX_PAGE_SIZE: usize = 100;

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

impl From<SessionRegistryError> for AccessError {
    #[inline]
    fn from(err: SessionRegistryError) -> Self {
        match err {
            SessionRegistryError::InvalidTtl => Self::InvalidSessionTtl,
            SessionRegistryError::CapacityExceeded => Self::SessionCapacityExceeded,
            SessionRegistryError::RngUnavailable => Self::RngUnavailable,
            SessionRegistryError::EmptyToken
            | SessionRegistryError::DuplicateToken
            | SessionRegistryError::ClockUnavailable => Self::InvalidCredentials,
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

/// مُصدِر جلسات موثوق يعمل كسلطة مرجعية لسكّ رموز قدرة [`Actor`]،
/// مبني كغلاف رقيق فوق [`ttl_store::AuthIssuer`] المشترك.
#[derive(ZeroizeOnDrop)]
pub struct AuthIssuer(ttl_store::AuthIssuer<AccessSessionDomain, StoredActorSession>);

impl std::fmt::Debug for AuthIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthIssuer([REDACTED])")
    }
}

impl AuthIssuer {
    /// ينشئ مُصدِر جلسات بالسعة والمهلة الافتراضيتين دون `panic!`.
    pub fn try_new() -> Result<Self, AccessError> {
        Ok(Self(ttl_store::AuthIssuer::try_new()?))
    }

    /// ينشئ مُصدِر جلسات بسقف سعة ومهلة `TTL` صريحين دون `panic!`.
    pub fn try_with_capacity(
        max_sessions: usize,
        default_ttl_secs: u64,
    ) -> Result<Self, AccessError> {
        Ok(Self(ttl_store::AuthIssuer::try_with_capacity(
            max_sessions,
            default_ttl_secs,
        )?))
    }

    /// يسجّل جلسة موثوقة في سلطة المصادقة الخادمية بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي (فشل مغلق عند خطأ الساعة).
    pub fn register_session(
        &mut self,
        session_token: impl AsRef<str>,
        tenant_id: u64,
        user_id: u64,
        role: Role,
    ) -> Result<(), AccessError> {
        self.0.register_session(
            session_token,
            StoredActorSession {
                tenant_id,
                user_id,
                role,
            },
        )?;
        Ok(())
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
        self.0.register_session_at(
            session_token,
            StoredActorSession {
                tenant_id,
                user_id,
                role,
            },
            now_unix,
            ttl_secs,
        )?;
        Ok(())
    }

    /// يتحقق من رمز الجلسة عند اللحظة `now_unix` بزمن `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify_session_at(
        &self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<Actor, AccessError> {
        let Some(entry) = self.0.verify_claims_at(session_token, now_unix) else {
            return Err(AccessError::InvalidCredentials);
        };
        Ok(mint_actor(entry.tenant_id, entry.user_id, entry.role))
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
    fn verify_session_at(&self, session_token: &str, now_unix: u64) -> Result<Actor, AccessError> {
        AuthIssuer::verify_session_at(self, session_token, now_unix)
    }

    #[inline]
    fn verify_session(&self, session_token: &str) -> Result<Actor, AccessError> {
        let Some(entry) = self.0.verify_claims(session_token)? else {
            return Err(AccessError::InvalidCredentials);
        };
        Ok(mint_actor(entry.tenant_id, entry.user_id, entry.role))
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
#[path = "access_tests.rs"]
mod tests;
