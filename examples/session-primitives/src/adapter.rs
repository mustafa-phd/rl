//! مُصدِر ومدقّق الجلسات المختوم (`AuthIssuer` و`SessionVerifier`) وتجريد محوّل الجلسات
//! النطاقي الموحّد (`SessionAdapter` و`SessionAuthIssuer` و`CapabilityVerifier`).

use std::fmt;

use ttl_store::keyed::KeyDomain;
use zeroize::ZeroizeOnDrop;

use crate::registry::{BlindedSessionRegistry, SessionRegistryError};

mod sealed {
    /// سمة داخلية خاصة تمنع الحزم الخارجية من تنفيذ [`super::SessionVerifier`] لتزوير مدقّق جلسات.
    pub trait Sealed {}
}

mod capability_sealed {
    /// سمة داخلية خاصة تمنع الحزم الخارجية من تنفيذ [`super::CapabilityVerifier`] لتزوير فاعلين.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) للتحقق من جلسة مُعمّاة وإرجاع مرجع للمطالبات `C`
/// بزمن `O(1)` وبصفر تخصيصات كومة.
///
/// يمنع الختم عبر `mod sealed` أي حزمة خارجية من تنفيذ مدقّق جلسات مزوَّر:
///
/// ```compile_fail,E0277
/// use session_primitives::{SessionRegistryError, SessionVerifier};
///
/// struct FakeVerifier;
///
/// // ❌ خطأ ترجمة E0277: SessionVerifier سمة مختومة عبر mod sealed الخاص
/// impl SessionVerifier<u64> for FakeVerifier {
///     fn verify_claims_at<'a>(&'a self, _session_token: &str, _now_unix: u64) -> Option<&'a u64> {
///         None
///     }
///
///     fn verify_claims<'a>(
///         &'a self,
///         _session_token: &str,
///     ) -> Result<Option<&'a u64>, SessionRegistryError> {
///         Ok(None)
///     }
/// }
/// ```
pub trait SessionVerifier<C>: sealed::Sealed {
    /// يتحقق من رمز الجلسة عند اللحظة الزمنية الصريحة `now_unix` ويعيد مرجعًا للمطالبات `C`
    /// بزمن `O(1)` وبصفر تخصيصات كومة.
    fn verify_claims_at<'a>(&'a self, session_token: &str, now_unix: u64) -> Option<&'a C>;

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويعيد مرجعًا للمطالبات `C`
    /// أو خطأ ساعة النظام بفشل مغلق.
    fn verify_claims<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<Option<&'a C>, SessionRegistryError>;
}

/// مُصدِر جلسات موثوق ومُعمّى (`AuthIssuer<D, C>`) فوق [`BlindedSessionRegistry<D, C>`]
/// يوحّد البناء والتسجيل والإلغاء والتقليم والتحقق المختوم وحجب `Debug` وتصفير الذاكرة
/// عند الإسقاط (`ZeroizeOnDrop` عند `C: ZeroizeOnDrop`) عبر مساحة العمل.
pub struct AuthIssuer<D: KeyDomain, C> {
    sessions: BlindedSessionRegistry<D, C>,
}

impl<D: KeyDomain, C> Drop for AuthIssuer<D, C> {
    fn drop(&mut self) {
        self.sessions.clear();
    }
}

impl<D: KeyDomain, C: ZeroizeOnDrop> ZeroizeOnDrop for AuthIssuer<D, C> {}

impl<D: KeyDomain, C> fmt::Debug for AuthIssuer<D, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthIssuer")
            .field("sessions", &self.sessions)
            .finish()
    }
}

impl<D: KeyDomain, C> AuthIssuer<D, C> {
    /// ينشئ مُصدِر جلسات بالسعة والمهلة الافتراضيتين دون `panic!`.
    pub fn try_new() -> Result<Self, SessionRegistryError> {
        Ok(Self {
            sessions: BlindedSessionRegistry::try_with_defaults()?,
        })
    }

    /// ينشئ مُصدِر جلسات بسقف سعة ومهلة `TTL` صريحين دون `panic!`.
    pub fn try_with_capacity(
        max_sessions: usize,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        Ok(Self {
            sessions: BlindedSessionRegistry::try_with_capacity(max_sessions, default_ttl_secs)?,
        })
    }

    /// يسجّل جلسة موثوقة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي.
    pub fn register_session(
        &mut self,
        session_token: impl AsRef<str>,
        claims: C,
    ) -> Result<(), SessionRegistryError> {
        self.sessions.register_now(session_token.as_ref(), claims)
    }

    /// يسجّل جلسة موثوقة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix`.
    pub fn register_session_at(
        &mut self,
        session_token: impl AsRef<str>,
        claims: C,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), SessionRegistryError> {
        self.sessions
            .register_with_ttl(session_token.as_ref(), claims, now_unix, ttl_secs)
    }

    /// يتحقق من رمز الجلسة عند اللحظة `now_unix` بزمن `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify_claims_at<'a>(&'a self, session_token: &str, now_unix: u64) -> Option<&'a C> {
        self.sessions.verify(session_token, now_unix)
    }

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي بزمن `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify_claims<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<Option<&'a C>, SessionRegistryError> {
        self.sessions.verify_now(session_token)
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke_session(&mut self, session_token: &str) -> bool {
        self.sessions.revoke(session_token)
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired_sessions(&mut self, now_unix: u64) -> usize {
        self.sessions.prune_expired(now_unix)
    }

    /// يفرغ جميع الجلسات المخزّنة ويصفّر البصمات في موضعها.
    pub fn clear(&mut self) {
        self.sessions.clear();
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

impl<D: KeyDomain, C> sealed::Sealed for AuthIssuer<D, C> {}

impl<D: KeyDomain, C> SessionVerifier<C> for AuthIssuer<D, C> {
    #[inline]
    fn verify_claims_at<'a>(&'a self, session_token: &str, now_unix: u64) -> Option<&'a C> {
        AuthIssuer::verify_claims_at(self, session_token, now_unix)
    }

    #[inline]
    fn verify_claims<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<Option<&'a C>, SessionRegistryError> {
        AuthIssuer::verify_claims(self, session_token)
    }
}

/// محوّل نطاقي يربط بين سجل الجلسات المُعمّى ([`AuthIssuer`]) ونوع القدرة النطاقية
/// (`Capability<'a>` — مستعارة أو مملوكة) ونوع الخطأ النطاقي (`Error`).
pub trait SessionAdapter {
    /// نطاق تعمية المفاتيح المعزول وقت الترجمة.
    type Domain: KeyDomain;
    /// المطالبات المملوكة للخادم المخزّنة لكل جلسة.
    type Claims;
    /// نوع الخطأ النطاقي الذي يحوّل [`SessionRegistryError`] بفشل مغلق.
    type Error: From<SessionRegistryError>;
    /// نوع القدرة الموثّقة التي تُسكّ عند نجاح التحقق (يمكن أن تكون مستعارة `'a` أو مملوكة).
    type Capability<'a>
    where
        Self::Claims: 'a;

    /// اسم النوع المعروض في مخرجات `Debug` المحجوبة (`<DEBUG_NAME>([REDACTED])`).
    const DEBUG_NAME: &'static str = "SessionAuthIssuer";

    /// الخطأ المعاد عند غياب الجلسة أو انتهاء صلاحيتها أو إلغائها.
    fn unauthorized() -> Self::Error;

    /// يسكّ رمز القدرة النطاقية من مطالبات موثّقة مملوكة للخادم بصفر تخصيصات كومة.
    fn mint<'a>(claims: &'a Self::Claims) -> Result<Self::Capability<'a>, Self::Error>;
}

/// مُصدِر جلسات نطاقي موحّد (`SessionAuthIssuer<A>`) مبني فوق [`AuthIssuer<A::Domain, A::Claims>`]
/// يجمع التهيئة والتسجيل والتحقق والإلغاء والتقليم وحجب `Debug` وتصفير الذاكرة (`ZeroizeOnDrop`)
/// دون الحاجة لتكرار أغلفة أو ماكروهات في الحزم المستهلِكة.
///
/// ```compile_fail,E0277
/// use session_primitives::{SessionAdapter, SessionAuthIssuer, SessionRegistryError};
/// use zeroize::ZeroizeOnDrop;
///
/// ttl_store::define_key_domains! {
///     TestAdapterDomain => b"session_primitives.zeroize_guard.adapter",
/// }
///
/// enum NonZeroizingAdapter {}
///
/// impl SessionAdapter for NonZeroizingAdapter {
///     type Domain = TestAdapterDomain;
///     type Claims = String;
///     type Error = SessionRegistryError;
///     type Capability<'a> = &'a str;
///
///     fn unauthorized() -> Self::Error {
///         SessionRegistryError::UnknownToken
///     }
///
///     fn mint<'a>(claims: &'a Self::Claims) -> Result<Self::Capability<'a>, Self::Error> {
///         Ok(claims.as_str())
///     }
/// }
///
/// fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
///
/// // ❌ خطأ ترجمة E0277: String لا يطبّق ZeroizeOnDrop
/// assert_zeroize_on_drop::<SessionAuthIssuer<NonZeroizingAdapter>>();
/// ```
pub struct SessionAuthIssuer<A: SessionAdapter> {
    inner: AuthIssuer<A::Domain, A::Claims>,
}

impl<A: SessionAdapter> Drop for SessionAuthIssuer<A> {
    fn drop(&mut self) {
        self.inner.clear();
    }
}

impl<A: SessionAdapter> ZeroizeOnDrop for SessionAuthIssuer<A> where A::Claims: ZeroizeOnDrop {}

impl<A: SessionAdapter> fmt::Debug for SessionAuthIssuer<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}([REDACTED])", A::DEBUG_NAME)
    }
}

impl<A: SessionAdapter> SessionAuthIssuer<A> {
    /// ينشئ مُصدِر جلسات نطاقي بالسعة والمهلة الافتراضيتين دون `panic!`.
    pub fn try_new() -> Result<Self, A::Error> {
        Ok(Self {
            inner: AuthIssuer::try_new()?,
        })
    }

    /// ينشئ مُصدِر جلسات نطاقي بسقف سعة ومهلة `TTL` صريحين دون `panic!`.
    pub fn try_with_capacity(max_sessions: usize, default_ttl_secs: u64) -> Result<Self, A::Error> {
        Ok(Self {
            inner: AuthIssuer::try_with_capacity(max_sessions, default_ttl_secs)?,
        })
    }

    /// يسجّل مطالبات جلسة موثوقة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي.
    pub fn register_claims(
        &mut self,
        session_token: impl AsRef<str>,
        claims: A::Claims,
    ) -> Result<(), A::Error> {
        self.inner.register_session(session_token, claims)?;
        Ok(())
    }

    /// يسجّل مطالبات جلسة موثوقة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix`.
    pub fn register_claims_at(
        &mut self,
        session_token: impl AsRef<str>,
        claims: A::Claims,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), A::Error> {
        self.inner
            .register_session_at(session_token, claims, now_unix, ttl_secs)?;
        Ok(())
    }

    /// يسجّل جلسة موثوقة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي عبر تحويل مفحوص
    /// (`TryInto<A::Claims>`) دون الحاجة إلى غلاف `AuthIssuer` محلي في الحزمة المستهلِكة.
    pub fn register_session<I>(
        &mut self,
        session_token: impl AsRef<str>,
        input: I,
    ) -> Result<(), A::Error>
    where
        I: TryInto<A::Claims, Error = A::Error>,
    {
        let claims = input.try_into()?;
        self.register_claims(session_token, claims)
    }

    /// يسجّل جلسة موثوقة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix` عبر تحويل مفحوص
    /// (`TryInto<A::Claims>`).
    pub fn register_session_at<I>(
        &mut self,
        session_token: impl AsRef<str>,
        input: I,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), A::Error>
    where
        I: TryInto<A::Claims, Error = A::Error>,
    {
        let claims = input.try_into()?;
        self.register_claims_at(session_token, claims, now_unix, ttl_secs)
    }

    /// يتحقق من رمز الجلسة عند اللحظة `now_unix` ويسكّ قدرة النطاق بصفر تخصيصات كومة.
    #[inline]
    pub fn verify_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<A::Capability<'a>, A::Error> {
        let Some(claims) = self.inner.verify_claims_at(session_token, now_unix) else {
            return Err(A::unauthorized());
        };
        A::mint(claims)
    }

    /// مرادف صريح لـ [`Self::verify_at`] للتحقق من الجلسة عند اللحظة الزمنية `now_unix`.
    #[inline]
    pub fn verify_session_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<A::Capability<'a>, A::Error> {
        self.verify_at(session_token, now_unix)
    }

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويسكّ قدرة النطاق بصفر تخصيصات كومة.
    #[inline]
    pub fn verify<'a>(&'a self, session_token: &str) -> Result<A::Capability<'a>, A::Error> {
        let Some(claims) = self.inner.verify_claims(session_token)? else {
            return Err(A::unauthorized());
        };
        A::mint(claims)
    }

    /// مرادف صريح لـ [`Self::verify`] للتحقق من الجلسة مقابل وقت الساعة الجدارية الحالي.
    #[inline]
    pub fn verify_session<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<A::Capability<'a>, A::Error> {
        self.verify(session_token)
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke_session(&mut self, session_token: &str) -> bool {
        self.inner.revoke_session(session_token)
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired_sessions(&mut self, now_unix: u64) -> usize {
        self.inner.prune_expired_sessions(now_unix)
    }

    /// يعيد عدد الجلسات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// يعيد `true` إذا لم توجد جلسات مخزّنة.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// سمة ربط للأغلفة النطاقية الرقيقة حول [`SessionAuthIssuer`] لتفعيل التحقق المختوم
/// ([`CapabilityVerifier`]) دون تكرار `mod sealed` في الحزم المستهلِكة.
pub trait SessionIssuerRef {
    /// محوّل النطاق المرتبط بهذا المُصدِر.
    type Adapter: SessionAdapter;

    /// يعيد مرجعًا للمُصدِر الداخلي الحقيقي المُعمّى ([`SessionAuthIssuer`]).
    fn as_session_issuer(&self) -> &SessionAuthIssuer<Self::Adapter>;
}

impl<A: SessionAdapter> SessionIssuerRef for SessionAuthIssuer<A> {
    type Adapter = A;

    #[inline]
    fn as_session_issuer(&self) -> &SessionAuthIssuer<A> {
        self
    }
}

/// سمة مختومة (`Sealed Trait`) للتحقق من جلسة مُعمّاة وسكّ قدرة نطاقية `A::Capability<'a>`
/// بزمن `O(1)` وبصفر تخصيصات كومة.
///
/// يمنع الختم عبر `mod sealed` أي حزمة خارجية من تنفيذ مدقّق مزوَّر:
///
/// ```compile_fail,E0277
/// use session_primitives::{CapabilityVerifier, SessionAdapter, SessionRegistryError};
///
/// ttl_store::define_key_domains! {
///     TestCapDomain => b"session_primitives.capability_verifier.sealed",
/// }
///
/// enum DemoAdapter {}
///
/// impl SessionAdapter for DemoAdapter {
///     type Domain = TestCapDomain;
///     type Claims = u64;
///     type Error = SessionRegistryError;
///     type Capability<'a> = u64;
///
///     fn unauthorized() -> Self::Error {
///         SessionRegistryError::UnknownToken
///     }
///
///     fn mint<'a>(claims: &'a Self::Claims) -> Result<Self::Capability<'a>, Self::Error> {
///         Ok(*claims)
///     }
/// }
///
/// struct FakeVerifier;
///
/// // ❌ خطأ ترجمة E0277: CapabilityVerifier سمة مختومة عبر mod capability_sealed الخاص
/// impl CapabilityVerifier for FakeVerifier {
///     type Adapter = DemoAdapter;
///
///     fn verify_capability_at<'a>(
///         &'a self,
///         _session_token: &str,
///         _now_unix: u64,
///     ) -> Result<u64, SessionRegistryError> {
///         Ok(1)
///     }
///
///     fn verify_capability<'a>(
///         &'a self,
///         _session_token: &str,
///     ) -> Result<u64, SessionRegistryError> {
///         Ok(1)
///     }
/// }
/// ```
pub trait CapabilityVerifier: capability_sealed::Sealed {
    /// المحوّل النطاقي المرتبط بهذا المدقّق.
    type Adapter: SessionAdapter;

    /// يتحقق من رمز الجلسة عند اللحظة `now_unix` ويسكّ قدرة النطاق بصفر تخصيصات كومة.
    fn verify_capability_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<
        <Self::Adapter as SessionAdapter>::Capability<'a>,
        <Self::Adapter as SessionAdapter>::Error,
    >;

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويسكّ قدرة النطاق بصفر تخصيصات كومة.
    fn verify_capability<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<
        <Self::Adapter as SessionAdapter>::Capability<'a>,
        <Self::Adapter as SessionAdapter>::Error,
    >;
}

impl<T: SessionIssuerRef> capability_sealed::Sealed for T {}

impl<T: SessionIssuerRef> CapabilityVerifier for T {
    type Adapter = T::Adapter;

    #[inline]
    fn verify_capability_at<'a>(
        &'a self,
        session_token: &str,
        now_unix: u64,
    ) -> Result<<T::Adapter as SessionAdapter>::Capability<'a>, <T::Adapter as SessionAdapter>::Error>
    {
        self.as_session_issuer().verify_at(session_token, now_unix)
    }

    #[inline]
    fn verify_capability<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<<T::Adapter as SessionAdapter>::Capability<'a>, <T::Adapter as SessionAdapter>::Error>
    {
        self.as_session_issuer().verify(session_token)
    }
}
