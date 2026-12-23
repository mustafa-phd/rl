//! قائمة رفض `jti` في الذاكرة محدودة السعة وواعية بالـ `TTL` وهامش انحراف الساعة (`RevocationStore`).

use std::sync::RwLock;
use thiserror::Error;
use token_primitives::{DEFAULT_JWT_MAX_LEEWAY_SECS, JwtError};
use ttl_store::{BoundedTtlStore, OverflowPolicy};

/// أخطاء قائمة إلغاء الرموز (`jti` Denylist).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RevocationError {
    #[error(transparent)]
    InvalidLeeway(#[from] JwtError),
    #[error("token jti '{0}' has been revoked")]
    TokenRevoked(String),
    #[error("token jti claim is missing or empty")]
    MissingJti,
    #[error(
        "revocation store retention leeway ({store_leeway_secs}s) is shorter than JWT policy leeway ({policy_leeway_secs}s)"
    )]
    LeewayMismatch {
        store_leeway_secs: u64,
        policy_leeway_secs: u64,
    },
}

pub(super) fn enforce_jti_revocation(
    jti: &str,
    now_unix: u64,
    leeway_secs: u64,
    revocations: &dyn RevocationStore,
) -> Result<(), RevocationError> {
    let store_leeway_secs = revocations.retention_leeway_secs();
    if store_leeway_secs < leeway_secs {
        return Err(RevocationError::LeewayMismatch {
            store_leeway_secs,
            policy_leeway_secs: leeway_secs,
        });
    }
    if jti.trim().is_empty() {
        return Err(RevocationError::MissingJti);
    }
    if revocations.is_revoked_at(jti, now_unix.saturating_sub(leeway_secs)) {
        return Err(RevocationError::TokenRevoked(jti.to_string()));
    }
    Ok(())
}

/// سمة تجريدية لمخزن إلغاء الرموز (`jti` Denylist) آمنة للمشاركة بين الخيوط (`Send + Sync`).
pub trait RevocationStore: Send + Sync {
    /// يعيد `true` إذا كان معرّف الرمز `jti` ملغًى وفعّالًا عند اللحظة `now_unix`.
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;

    /// يعيد هامش الاحتفاظ بالثواني الذي يضمن المخزن بقاء قيود الإلغاء خلاله بعد انتهاء صلاحية الرمز (`exp`).
    fn retention_leeway_secs(&self) -> u64;
}

/// السقف الافتراضي لعدد قيود الإلغاء النشطة في [`RevocationList`].
pub const DEFAULT_MAX_REVOCATION_ENTRIES: usize = 100_000;

#[derive(Debug)]
struct RevocationState {
    store: BoundedTtlStore<String, ()>,
    /// عند رفض قيد إلغاء جديد بسبب امتلاء السعة، تتحوّل القائمة إلى الفشل المغلق (`Fail-Closed`)
    /// حتى لا يمرّ رمز ملغًى تعذّر تسجيله.
    saturated: bool,
}

/// قائمة رفض في الذاكرة مفهرسة بمعرّف الرمز `jti` مع دعم وقت الانتهاء (`TTL`) الشامل لهامش انحراف الساعة
/// وسقف سعة صريح (`BoundedTtlStore`) وتقليم `O(k log n)` مع فشل مغلق عند التشبّع.
#[derive(Debug)]
pub struct RevocationList {
    state: RwLock<RevocationState>,
    /// السقف الأقصى لهامش انحراف الساعة المضاف تلقائيًا لوقت انتهاء الرمز (`<= DEFAULT_JWT_MAX_LEEWAY_SECS`).
    max_leeway_secs: u64,
}

impl Default for RevocationList {
    fn default() -> Self {
        Self {
            state: RwLock::new(RevocationState {
                store: BoundedTtlStore::new(
                    DEFAULT_MAX_REVOCATION_ENTRIES,
                    OverflowPolicy::RejectOnFull,
                ),
                saturated: false,
            }),
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        }
    }
}

impl RevocationList {
    /// ينشئ قائمة إلغاء فارغة بهامش الاحتفاظ الافتراضي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ قائمة إلغاء فارغة بسقف هامش مخصّص (`<= DEFAULT_JWT_MAX_LEEWAY_SECS`) بفشل مغلق.
    pub fn with_max_leeway(max_leeway_secs: u64) -> Result<Self, RevocationError> {
        Self::with_max_leeway_and_capacity(max_leeway_secs, DEFAULT_MAX_REVOCATION_ENTRIES)
    }

    /// ينشئ قائمة إلغاء فارغة بسقف سعة مخصّص وهامش الاحتفاظ الافتراضي.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(RevocationState {
                store: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
                saturated: false,
            }),
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        }
    }

    /// ينشئ قائمة إلغاء بسقف هامش وسقف سعة صريحين.
    pub fn with_max_leeway_and_capacity(
        max_leeway_secs: u64,
        max_entries: usize,
    ) -> Result<Self, RevocationError> {
        token_primitives::validate_jwt_leeway(max_leeway_secs)?;
        Ok(Self {
            state: RwLock::new(RevocationState {
                store: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
                saturated: false,
            }),
            max_leeway_secs,
        })
    }

    /// يعيد هامش الاحتفاظ بالثواني المضاف لقيود `revoke_until`.
    pub fn max_leeway_secs(&self) -> u64 {
        self.max_leeway_secs
    }

    /// يعيد `true` إذا دخلت القائمة وضع الفشل المغلق بسبب تعذّر تسجيل قيد إلغاء عند امتلاء السعة.
    pub fn is_saturated(&self) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.saturated
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء بشكل دائم (بلا وقت انتهاء).
    pub fn revoke(&self, jti: impl Into<String>) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.store.insert_permanent(jti.into(), ()).is_err() {
            guard.saturated = true;
        }
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء حتى `expires_at_unix.saturating_add(self.max_leeway_secs)`
    /// حتى يظل القيد فعّالًا ومحصّنًا ضد التقليم طوال نافذة هامش انحراف الساعة.
    ///
    /// إذا كان `jti` ملغًى بشكل دائم مسبقًا فإنه يحتفظ بالإلغاء الدائم؛ وإذا كان له وقت احتفاظ سابق
    /// يُحتفَظ بالأطول حتى لا يُضعَف الإلغاء القائم.
    pub fn revoke_until(&self, jti: impl Into<String>, expires_at_unix: u64) {
        let retain_until_unix = expires_at_unix.saturating_add(self.max_leeway_secs);
        let jti = jti.into();
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((_, existing_expiry, _)) = guard.store.get_entry(&jti) {
            if let Some(current_retain_until) = existing_expiry {
                let merged = current_retain_until.max(retain_until_unix);
                if merged != current_retain_until {
                    guard.store.update_expiry(&jti, Some(merged));
                }
            }
            return;
        }
        if guard.store.insert(jti, (), retain_until_unix, 0).is_err() {
            guard.saturated = true;
        }
    }

    /// يتحقق مما إذا كان معرّف الرمز `jti` مسجّلًا في قائمة الإلغاء (بصرف النظر عن الساعة)،
    /// ويعيد `true` (فشل مغلق) إذا كانت القائمة في حالة تشبّع.
    pub fn is_revoked(&self, jti: &str) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.saturated || guard.store.get(jti).is_some()
    }

    /// يتحقق مما إذا كان معرّف الرمز `jti` ملغًى وفعّالًا عند اللحظة `now_unix`
    /// (`now_unix < retain_until_unix` للقيود المؤقتة)، ويعيد `true` (فشل مغلق) عند التشبّع.
    pub fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.saturated || guard.store.get_live(jti, now_unix).is_some()
    }

    /// يقلّم جميع قيود الإلغاء التي انقضت نافذة الاحتفاظ بها (`retain_until_unix <= now_unix`)
    /// بزمن `O(k log n)` لمنع نمو الذاكرة بلا حد، ويعيد عدد القيود التي أُزيلت.
    pub fn prune_expired(&self, now_unix: u64) -> usize {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.store.prune_expired(now_unix)
    }

    /// عدد الرموز الملغاة المسجّلة حاليًا.
    pub fn len(&self) -> usize {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.store.len()
    }

    /// يعيد `true` إذا كانت القائمة فارغة.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl RevocationStore for RevocationList {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
        RevocationList::is_revoked_at(self, jti, now_unix)
    }

    fn retention_leeway_secs(&self) -> u64 {
        self.max_leeway_secs
    }
}
