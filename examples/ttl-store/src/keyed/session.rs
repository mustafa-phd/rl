use std::error::Error;
use std::fmt;

use secret_primitives::SecretKeyBytes;
use zeroize::ZeroizeOnDrop;

use crate::keyed::blinder::KeyDomain;
use crate::keyed::store::KeyedTtlStore;
use crate::{ClockError, FutureDeadline, OverflowPolicy, TtlEntry};

/// السقف الافتراضي لعدد الجلسات النشطة في [`BlindedSessionRegistry`].
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// المهلة الافتراضية لصلاحية الجلسة بالثواني (`1` ساعة).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;

/// أخطاء سجل الجلسات المُعمّى ([`BlindedSessionRegistry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionRegistryError {
    /// رمز الجلسة فارغ أو يتكوّن من مسافات بيضاء فقط.
    EmptyToken,
    /// مهلة صلاحية الجلسة (`ttl_secs`) تساوي صفرًا.
    InvalidTtl,
    /// رمز الجلسة مسجَّل بالفعل وما زال حيًا في السجل.
    DuplicateToken,
    /// امتلأت سعة السجل تحت سياسة [`OverflowPolicy::RejectOnFull`].
    CapacityExceeded,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل (`getrandom`).
    RngUnavailable,
    /// تعذّر قراءة وقت الساعة الجدارية من نظام التشغيل (مثل ساعة تسبق حقبة Unix).
    ClockUnavailable,
}

impl fmt::Display for SessionRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyToken => f.write_str("session token must not be empty or whitespace"),
            Self::InvalidTtl => f.write_str("session TTL must be greater than zero"),
            Self::DuplicateToken => f.write_str("session token is already registered and live"),
            Self::CapacityExceeded => f.write_str("session registry capacity exceeded"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable for session registry"),
            Self::ClockUnavailable => {
                f.write_str("system wall clock unavailable for session registry")
            }
        }
    }
}

impl Error for SessionRegistryError {}

impl From<ClockError> for SessionRegistryError {
    #[inline]
    fn from(_: ClockError) -> Self {
        Self::ClockUnavailable
    }
}

/// يعيد الطابع الزمني الحالي بتوقيت Unix بالثواني ويفشل مغلقًا عند خطأ ساعة النظام.
#[inline]
pub fn current_unix_timestamp() -> Result<u64, SessionRegistryError> {
    crate::current_unix_secs().map_err(Into::into)
}

/// سجل جلسات مُعمّى عام ومحدود السعة (`BlindedSessionRegistry<D, C>`) فوق [`KeyedTtlStore<D, C>`].
///
/// - لا يخزّن رموز الجلسات الخام في الذاكرة؛ كل رمز يُعمّى على المكدس عبر `HMAC-SHA256` إلى بصمة 32 بايت.
/// - يتحقق من الجلسات الحية بزمن `O(1)` وبصفر تخصيصات كومة ([`Self::verify`]).
/// - يفرض سقف السعة، ومهلة الصلاحية (`TTL`)، ورفض الرموز الفارغة أو المكرّرة، والإلغاء الصريح،
///   والتقليم، وتصفير المفاتيح عند الإسقاط (`ZeroizeOnDrop` عند `C: ZeroizeOnDrop`)، وحجب `Debug`.
pub struct BlindedSessionRegistry<D: KeyDomain, C> {
    store: KeyedTtlStore<D, C>,
    default_ttl_secs: u64,
}

impl<D: KeyDomain, C> Drop for BlindedSessionRegistry<D, C> {
    fn drop(&mut self) {
        self.store.clear();
    }
}

impl<D: KeyDomain, C: ZeroizeOnDrop> ZeroizeOnDrop for BlindedSessionRegistry<D, C> {}

impl<D: KeyDomain, C> fmt::Debug for BlindedSessionRegistry<D, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindedSessionRegistry")
            .field("store", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .field("default_ttl_secs", &self.default_ttl_secs)
            .finish()
    }
}

impl<D: KeyDomain, C> BlindedSessionRegistry<D, C> {
    /// ينشئ سجل جلسات مُعمّى بالسعة والمهلة الافتراضيتين ([`DEFAULT_MAX_SESSIONS`]،
    /// [`DEFAULT_SESSION_TTL_SECS`]) وسياسة [`OverflowPolicy::RejectOnFull`] دون `panic!`.
    pub fn try_with_defaults() -> Result<Self, SessionRegistryError> {
        Self::try_with_capacity(DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS)
    }

    /// ينشئ سجل جلسات مُعمّى بسقف سعة ومهلة `TTL` صريحين وسياسة [`OverflowPolicy::RejectOnFull`] دون `panic!`.
    pub fn try_with_capacity(
        max_entries: usize,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        Self::try_new(max_entries, OverflowPolicy::RejectOnFull, default_ttl_secs)
    }

    /// ينشئ سجل جلسات مُعمّى بمفتاح `HMAC-SHA256` عشوائي من نظام التشغيل دون `panic!`.
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        let store = KeyedTtlStore::try_new(max_entries, overflow_policy)
            .map_err(|_| SessionRegistryError::RngUnavailable)?;
        Ok(Self {
            store,
            default_ttl_secs,
        })
    }

    /// ينشئ سجل جلسات مُعمّى بمفتاح `HMAC-SHA256` محدَّد صراحةً من المستدعي.
    pub fn from_key(
        hmac_key: SecretKeyBytes<32>,
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        Ok(Self {
            store: KeyedTtlStore::from_key(hmac_key, max_entries, overflow_policy),
            default_ttl_secs,
        })
    }

    /// يسجّل جلسة جديدة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي (فشل مغلق عند خطأ الساعة).
    pub fn register_now(&mut self, token: &str, claims: C) -> Result<(), SessionRegistryError> {
        let now_unix = current_unix_timestamp()?;
        self.register(token, claims, now_unix)
    }

    /// يسجّل جلسة جديدة بمهلة الصلاحية الافتراضية عند اللحظة `now_unix` مع فشل مغلق ضد الرموز
    /// الفارغة أو المكرّرة أو امتلاء السعة.
    pub fn register(
        &mut self,
        token: &str,
        claims: C,
        now_unix: u64,
    ) -> Result<(), SessionRegistryError> {
        self.register_with_ttl(token, claims, now_unix, self.default_ttl_secs)
    }

    /// يسجّل جلسة جديدة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix`.
    pub fn register_with_ttl(
        &mut self,
        token: &str,
        claims: C,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), SessionRegistryError> {
        let deadline =
            FutureDeadline::after(now_unix, ttl_secs).ok_or(SessionRegistryError::InvalidTtl)?;
        if token.trim().is_empty() {
            return Err(SessionRegistryError::EmptyToken);
        }
        match self.store.entry_live(token, now_unix) {
            TtlEntry::Occupied(_) => Err(SessionRegistryError::DuplicateToken),
            TtlEntry::Vacant(vac) => {
                vac.insert_deadline(claims, deadline)
                    .map_err(|_| SessionRegistryError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويعيد مرجعًا للمطالبات `C` إذا كانت حية
    /// (فشل مغلق عند خطأ ساعة النظام، بزمن `O(1)` وبصفر تخصيصات كومة).
    #[inline]
    pub fn verify_now(&self, token: &str) -> Result<Option<&C>, SessionRegistryError> {
        let now_unix = current_unix_timestamp()?;
        Ok(self.verify(token, now_unix))
    }

    /// يتحقق من رمز الجلسة ويعيد مرجعًا للمطالبات `C` فقط إذا كانت الجلسة حية عند `now_unix`
    /// بزمن `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify(&self, token: &str, now_unix: u64) -> Option<&C> {
        if token.trim().is_empty() {
            return None;
        }
        self.store.get_live(token, now_unix)
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke(&mut self, token: &str) -> bool {
        if token.trim().is_empty() {
            return false;
        }
        self.store.remove(token).is_some()
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
    }

    /// يفرغ جميع الجلسات ويصفّر البصمات في موضعها.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يعيد عدد الجلسات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان السجل فارغًا.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى لعدد الجلسات.
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يعيد مهلة الصلاحية الافتراضية بالثواني.
    pub fn default_ttl_secs(&self) -> u64 {
        self.default_ttl_secs
    }
}

mod sealed {
    /// سمة داخلية خاصة تمنع الحزم الخارجية من تنفيذ [`super::SessionVerifier`] لتزوير مدقّق جلسات.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) للتحقق من جلسة مُعمّاة وإرجاع مرجع للمطالبات `C`
/// بزمن `O(1)` وبصفر تخصيصات كومة.
///
/// يمنع الختم عبر `mod sealed` أي حزمة خارجية من تنفيذ مدقّق جلسات مزوَّر:
///
/// ```compile_fail,E0277
/// use ttl_store::SessionVerifier;
/// use ttl_store::keyed::SessionRegistryError;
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

/// ماكرو يولّد التغليف الموحّد (`Debug` المحجوب، `try_new`، `try_with_capacity`،
/// `revoke_session`، `prune_expired_sessions`، `len`، `is_empty`) فوق
/// `ttl_store::AuthIssuer` المشترك لمنع تكرار شيفرة التمرير بين الحزم.
#[macro_export]
macro_rules! impl_auth_issuer_delegation {
    ($wrapper:ty, $err:ty) => {
        impl ::std::fmt::Debug for $wrapper {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(concat!(stringify!($wrapper), "([REDACTED])"))
            }
        }

        impl $wrapper {
            /// ينشئ مُصدِر جلسات بالسعة والمهلة الافتراضيتين دون `panic!`.
            pub fn try_new() -> Result<Self, $err> {
                Ok(Self($crate::AuthIssuer::try_new()?))
            }

            /// ينشئ مُصدِر جلسات بسقف سعة ومهلة `TTL` صريحين دون `panic!`.
            pub fn try_with_capacity(
                max_sessions: usize,
                default_ttl_secs: u64,
            ) -> Result<Self, $err> {
                Ok(Self($crate::AuthIssuer::try_with_capacity(
                    max_sessions,
                    default_ttl_secs,
                )?))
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
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::define_key_domains! {
        TestAuthDomain => b"ttl_store.auth_issuer.test",
    }

    #[test]
    fn auth_issuer_registers_verifies_revokes_and_prunes_sessions() {
        let mut issuer = AuthIssuer::<TestAuthDomain, u64>::try_with_capacity(4, 60).unwrap();
        assert!(issuer.is_empty());
        issuer.register_session_at("tok-1", 42, 1_000, 60).unwrap();
        assert_eq!(issuer.len(), 1);
        assert_eq!(issuer.verify_claims_at("tok-1", 1_059), Some(&42));
        assert_eq!(issuer.verify_claims_at("tok-1", 1_060), None);
        assert_eq!(issuer.prune_expired_sessions(1_060), 1);
        assert!(issuer.is_empty());

        issuer.register_session_at("tok-2", 99, 1_000, 60).unwrap();
        assert!(issuer.revoke_session("tok-2"));
        assert!(!issuer.revoke_session("tok-2"));
        assert_eq!(issuer.verify_claims_at("tok-2", 1_010), None);
        assert!(format!("{issuer:?}").contains("[REDACTED]"));
    }

    #[test]
    fn clock_errors_map_fail_closed_to_session_registry_error() {
        assert_eq!(
            SessionRegistryError::from(ClockError::BeforeUnixEpoch),
            SessionRegistryError::ClockUnavailable
        );
        assert_eq!(
            SessionRegistryError::from(ClockError::Unavailable),
            SessionRegistryError::ClockUnavailable
        );
    }
}
