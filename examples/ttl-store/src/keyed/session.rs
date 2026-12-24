use std::error::Error;
use std::fmt;

use secret_primitives::SecretKeyBytes;
use zeroize::ZeroizeOnDrop;

use crate::keyed::blinder::KeyDomain;
use crate::keyed::store::KeyedTtlStore;
use crate::{FutureDeadline, OverflowPolicy, TtlEntry};

/// أخطاء سجل الجلسات المُعمّى ([`BlindedSessionRegistry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
}

impl fmt::Display for SessionRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyToken => f.write_str("session token must not be empty or whitespace"),
            Self::InvalidTtl => f.write_str("session TTL must be greater than zero"),
            Self::DuplicateToken => f.write_str("session token is already registered and live"),
            Self::CapacityExceeded => f.write_str("session registry capacity exceeded"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable for session registry"),
        }
    }
}

impl Error for SessionRegistryError {}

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
