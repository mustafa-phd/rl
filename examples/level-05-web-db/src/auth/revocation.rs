//! قائمة رفض `jti` في الذاكرة محدودة السعة وواعية بالـ `TTL` وهامش انحراف الساعة (`RevocationStore`).

use crate::key_domains::JwtRevocationDomain;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use thiserror::Error;
use token_primitives::InlineLabel;
use token_primitives::{DEFAULT_JWT_MAX_LEEWAY_SECS, JwtError};
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{BoundedTtlStore, OverflowPolicy, TtlEntry};
use zeroize::ZeroizeOnDrop;

/// أخطاء قائمة إلغاء الرموز (`jti` Denylist) بصفر تخصيصات كومة (`Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RevocationError {
    #[error(transparent)]
    InvalidLeeway(#[from] JwtError),
    #[error("token jti '{0}' has been revoked")]
    TokenRevoked(InlineLabel),
    #[error("token jti claim is missing or empty")]
    MissingJti,
    #[error(
        "revocation store retention leeway ({store_leeway_secs}s) is shorter than JWT policy leeway ({policy_leeway_secs}s)"
    )]
    LeewayMismatch {
        store_leeway_secs: u64,
        policy_leeway_secs: u64,
    },
    #[error("OS CSPRNG unavailable while initializing revocation store")]
    RngUnavailable,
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
        return Err(RevocationError::TokenRevoked(InlineLabel::from_str_trunc(
            jti,
        )));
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

const SATURATED_BIT: u64 = 1u64 << 63;
const LEN_MASK: u64 = !SATURATED_BIT;

#[inline]
fn pack_fast_state(len: usize, saturated: bool) -> u64 {
    let clamped_len = (len as u64).min(LEN_MASK);
    if saturated {
        clamped_len | SATURATED_BIT
    } else {
        clamped_len
    }
}

#[inline]
fn is_fast_saturated(packed: u64) -> bool {
    (packed & SATURATED_BIT) != 0
}

#[inline]
fn fast_len(packed: u64) -> usize {
    (packed & LEN_MASK) as usize
}

/// حالة التشبّع ثلاثية الأوضاع لقائمة الإلغاء، تمنع الجمع المتناقض بين التشبّع المؤقت والدائم وقت الترجمة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SaturationState {
    #[default]
    Normal,
    /// تبقى القائمة في وضع الفشل المغلق حتى يتجاوز `prune_expired(now_unix)` هذا الحد.
    TemporaryUntil(u64),
    /// تعذّر تسجيل قيد إلغاء دائم بسبب امتلاء السعة؛ تبقى القائمة في وضع الفشل المغلق دائمًا.
    Permanent,
}

#[derive(Debug)]
struct RevocationState {
    store: BoundedTtlStore<BlindedKey<JwtRevocationDomain>, ()>,
    saturation: SaturationState,
}

impl RevocationState {
    #[inline]
    fn is_saturated(&self) -> bool {
        !matches!(self.saturation, SaturationState::Normal)
    }

    #[inline]
    fn record_temporary_saturation(&mut self, retain_until_unix: u64) {
        self.saturation = match self.saturation {
            SaturationState::Permanent => SaturationState::Permanent,
            SaturationState::TemporaryUntil(prev) => {
                SaturationState::TemporaryUntil(prev.max(retain_until_unix))
            }
            SaturationState::Normal => SaturationState::TemporaryUntil(retain_until_unix),
        };
    }

    #[inline]
    fn clear_expired_temporary_saturation(&mut self, now_unix: u64) {
        if let SaturationState::TemporaryUntil(until) = self.saturation
            && now_unix >= until
        {
            self.saturation = SaturationState::Normal;
        }
    }

    #[inline]
    fn prune_expired_and_clear_saturation(&mut self, now_unix: u64) -> usize {
        let removed = self.store.prune_expired(now_unix);
        self.clear_expired_temporary_saturation(now_unix);
        removed
    }
}

/// قائمة رفض في الذاكرة مفهرسة ببصمة معرّف الرمز `jti` (`BlindedKey<JwtRevocationDomain>`)
/// مع حساب `HMAC-SHA256` خارج قفل `RwLock` عبر [`KeyBlinder`] ودعم وقت الانتهاء (`TTL`)
/// الشامل لهامش انحراف الساعة وسقف سعة صريح ومسار سريع ذرّي خالٍ من الأقفال (`AtomicU64`).
#[derive(Debug)]
pub struct RevocationList {
    blinder: KeyBlinder<JwtRevocationDomain>,
    state: RwLock<RevocationState>,
    /// حالة مضغوطة للمسار السريع: البت 63 يمثّل `saturated`، والبتات 0..63 تمثّل `len`.
    fast_state: AtomicU64,
    /// السقف الأقصى لهامش انحراف الساعة المضاف تلقائيًا لوقت انتهاء الرمز (`<= DEFAULT_JWT_MAX_LEEWAY_SECS`).
    max_leeway_secs: u64,
}

impl Drop for RevocationList {
    fn drop(&mut self) {
        // Dropping every `BlindedKey` in `store` triggers `BlindedKey`'s `ZeroizeOnDrop`,
        // and `self.blinder` (`KeyBlinder`) automatically zeroizes its HMAC key on drop.
        match self.state.get_mut() {
            Ok(state) => state.store.clear(),
            Err(poisoned) => poisoned.into_inner().store.clear(),
        }
    }
}

impl ZeroizeOnDrop for RevocationList {}

impl RevocationList {
    /// ينشئ قائمة إلغاء فارغة بهامش الاحتفاظ الافتراضي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) دون `panic!`.
    pub fn try_new() -> Result<Self, RevocationError> {
        Self::try_with_max_entries(DEFAULT_MAX_REVOCATION_ENTRIES)
    }

    /// ينشئ قائمة إلغاء فارغة بسقف هامش مخصّص (`<= DEFAULT_JWT_MAX_LEEWAY_SECS`) بفشل مغلق.
    pub fn with_max_leeway(max_leeway_secs: u64) -> Result<Self, RevocationError> {
        Self::with_max_leeway_and_capacity(max_leeway_secs, DEFAULT_MAX_REVOCATION_ENTRIES)
    }

    /// ينشئ قائمة إلغاء فارغة بسقف سعة مخصّص وهامش الاحتفاظ الافتراضي دون `panic!`.
    pub fn try_with_max_entries(max_entries: usize) -> Result<Self, RevocationError> {
        let blinder = KeyBlinder::try_new().map_err(|_| RevocationError::RngUnavailable)?;
        let store = BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull);
        Ok(Self {
            blinder,
            state: RwLock::new(RevocationState {
                store,
                saturation: SaturationState::Normal,
            }),
            fast_state: AtomicU64::new(0),
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        })
    }

    /// ينشئ قائمة إلغاء بسقف هامش وسقف سعة صريحين دون `panic!`.
    pub fn with_max_leeway_and_capacity(
        max_leeway_secs: u64,
        max_entries: usize,
    ) -> Result<Self, RevocationError> {
        token_primitives::validate_jwt_leeway(max_leeway_secs)?;
        let blinder = KeyBlinder::try_new().map_err(|_| RevocationError::RngUnavailable)?;
        let store = BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull);
        Ok(Self {
            blinder,
            state: RwLock::new(RevocationState {
                store,
                saturation: SaturationState::Normal,
            }),
            fast_state: AtomicU64::new(0),
            max_leeway_secs,
        })
    }

    fn read_state(&self) -> RwLockReadGuard<'_, RevocationState> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, RevocationState> {
        self.state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn sync_fast_state(&self, guard: &RevocationState) {
        self.fast_state.store(
            pack_fast_state(guard.store.len(), guard.is_saturated()),
            Ordering::Release,
        );
    }

    /// يعيد هامش الاحتفاظ بالثواني المضاف لقيود `revoke_until`.
    pub fn max_leeway_secs(&self) -> u64 {
        self.max_leeway_secs
    }

    /// يعيد `true` إذا دخلت القائمة وضع الفشل المغلق بسبب تعذّر تسجيل قيد إلغاء عند امتلاء السعة.
    pub fn is_saturated(&self) -> bool {
        is_fast_saturated(self.fast_state.load(Ordering::Acquire))
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء بشكل دائم (بلا وقت انتهاء).
    pub fn revoke(&self, jti: impl AsRef<str>) {
        let blinded = self.blinder.blind(jti.as_ref());
        let mut guard = self.write_state();
        if guard.store.insert_permanent(blinded, ()).is_err() {
            guard.saturation = SaturationState::Permanent;
        }
        self.sync_fast_state(&guard);
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء بشكل دائم مع تقليم القيود المنتهية عند `now_unix`
    /// قبل الدخول في وضع الفشل المغلق الدائم عند امتلاء السعة.
    pub fn revoke_at(&self, jti: impl AsRef<str>, now_unix: u64) {
        let blinded = self.blinder.blind(jti.as_ref());
        let mut guard = self.write_state();
        if guard.store.len() >= guard.store.max_entries() && guard.store.get(&blinded).is_none() {
            guard.prune_expired_and_clear_saturation(now_unix);
        } else {
            guard.clear_expired_temporary_saturation(now_unix);
        }
        if guard.store.insert_permanent(blinded, ()).is_err() {
            guard.saturation = SaturationState::Permanent;
        }
        self.sync_fast_state(&guard);
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء حتى `expires_at_unix.saturating_add(self.max_leeway_secs)`
    /// حتى يظل القيد فعّالًا ومحصّنًا ضد التقليم طوال نافذة هامش انحراف الساعة.
    ///
    /// إذا كان `jti` ملغًى بشكل دائم مسبقًا فإنه يحتفظ بالإلغاء الدائم؛ وإذا كان له وقت احتفاظ سابق
    /// يُحتفَظ بالأطول حتى لا يُضعَف الإلغاء القائم.
    pub fn revoke_until(&self, jti: impl AsRef<str>, expires_at_unix: u64) {
        self.revoke_until_inner(jti.as_ref(), expires_at_unix, None);
    }

    /// يضيف معرّف الرمز `jti` بوقت انتهاء `expires_at_unix` مع تقليم القيود المنتهية عند `now_unix`
    /// قبل الدخول في وضع الفشل المغلق المؤقت (`saturated_until_unix`) عند امتلاء السعة.
    pub fn revoke_until_at(&self, jti: impl AsRef<str>, expires_at_unix: u64, now_unix: u64) {
        self.revoke_until_inner(jti.as_ref(), expires_at_unix, Some(now_unix));
    }

    fn revoke_until_inner(&self, jti: &str, expires_at_unix: u64, prune_now_unix: Option<u64>) {
        let retain_until_unix = expires_at_unix.saturating_add(self.max_leeway_secs);
        if let Some(now_unix) = prune_now_unix
            && retain_until_unix <= now_unix
        {
            return;
        }
        let blinded = self.blinder.blind(jti);
        let mut guard = self.write_state();
        if let Some(now_unix) = prune_now_unix {
            if guard.store.len() >= guard.store.max_entries() && guard.store.get(&blinded).is_none()
            {
                guard.prune_expired_and_clear_saturation(now_unix);
            } else {
                guard.clear_expired_temporary_saturation(now_unix);
            }
        }
        match guard.store.entry(blinded) {
            TtlEntry::Occupied(mut occ) => {
                if let Some(current_retain_until) = occ.expires_at_unix() {
                    let merged = current_retain_until.max(retain_until_unix);
                    if merged != current_retain_until {
                        occ.update_expiry(Some(merged));
                    }
                }
            }
            TtlEntry::Vacant(vac) => {
                if vac.insert((), retain_until_unix).is_err() {
                    guard.record_temporary_saturation(retain_until_unix);
                }
            }
        }
        self.sync_fast_state(&guard);
    }

    /// يتحقق مما إذا كان معرّف الرمز `jti` مسجّلًا في قائمة الإلغاء (بصرف النظر عن الساعة)،
    /// ويعيد `true` (فشل مغلق) إذا كانت القائمة في حالة تشبّع.
    pub fn is_revoked(&self, jti: &str) -> bool {
        let packed = self.fast_state.load(Ordering::Acquire);
        if is_fast_saturated(packed) {
            return true;
        }
        if fast_len(packed) == 0 {
            return false;
        }
        let blinded = self.blinder.blind(jti);
        let guard = self.read_state();
        guard.is_saturated() || guard.store.get(&blinded).is_some()
    }

    /// يتحقق مما إذا كان معرّف الرمز `jti` ملغًى وفعّالًا عند اللحظة `now_unix`
    /// (`now_unix < retain_until_unix` للقيود المؤقتة)، ويعيد `true` (فشل مغلق) عند التشبّع.
    pub fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
        let packed = self.fast_state.load(Ordering::Acquire);
        if is_fast_saturated(packed) {
            return true;
        }
        if fast_len(packed) == 0 {
            return false;
        }
        let blinded = self.blinder.blind(jti);
        let guard = self.read_state();
        guard.is_saturated() || guard.store.get_live(&blinded, now_unix).is_some()
    }

    /// يقلّم جميع قيود الإلغاء التي انقضت نافذة الاحتفاظ بها (`retain_until_unix <= now_unix`)
    /// بزمن `O(k log n)` لمنع نمو الذاكرة بلا حد، ويزيل التشبّع المؤقت فور بلوغ
    /// `now_unix >= saturated_until_unix` ما لم يحدث تشبّع دائم، ويعيد عدد القيود التي أُزيلت.
    pub fn prune_expired(&self, now_unix: u64) -> usize {
        let mut guard = self.write_state();
        let removed = guard.prune_expired_and_clear_saturation(now_unix);
        self.sync_fast_state(&guard);
        removed
    }

    /// عدد الرموز الملغاة المسجّلة حاليًا.
    pub fn len(&self) -> usize {
        fast_len(self.fast_state.load(Ordering::Acquire))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_saturated_fast_paths_bypass_rwlock_read() {
        let list = RevocationList::try_with_max_entries(1).unwrap();

        // Hold the write lock exclusively while checking the empty fast path on another thread.
        {
            let _write_guard = list.write_state();
            std::thread::scope(|scope| {
                let handle = scope.spawn(|| {
                    assert!(list.is_empty());
                    assert_eq!(list.len(), 0);
                    assert!(!list.is_saturated());
                    assert!(!list.is_revoked("jti-1"));
                    assert!(!list.is_revoked_at("jti-1", 1_000));
                });
                handle
                    .join()
                    .expect("empty fast path must not block on RwLock");
            });
        }

        // Fill capacity and trigger fail-closed saturation.
        list.revoke_until("jti-1", 1_000);
        list.revoke_until("jti-2", 1_100);
        assert!(list.is_saturated());

        // Hold the write lock exclusively while checking the saturated fast path on another thread.
        {
            let _write_guard = list.write_state();
            std::thread::scope(|scope| {
                let handle = scope.spawn(|| {
                    assert!(list.is_saturated());
                    assert!(list.is_revoked("jti-unseen"));
                    assert!(list.is_revoked_at("jti-unseen", 500));
                });
                handle
                    .join()
                    .expect("saturated fast path must not block on RwLock");
            });
        }
    }

    #[test]
    fn revocation_list_blinds_jti_keys_and_redacts_debug() {
        let list = RevocationList::try_with_max_entries(4).unwrap();
        list.revoke_until("jti-secret-blinded-1", 1_500);

        assert!(list.is_revoked("jti-secret-blinded-1"));
        assert!(list.is_revoked_at("jti-secret-blinded-1", 1_500));

        let rendered = format!("{list:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("jti-secret-blinded-1"));
    }

    #[test]
    fn prune_expired_restores_empty_fast_path_when_not_saturated() {
        let list = RevocationList::try_with_max_entries(4).unwrap();
        list.revoke_until("jti-temp", 1_000);
        assert_eq!(list.len(), 1);
        assert!(!list.is_empty());

        assert_eq!(list.prune_expired(1_000 + DEFAULT_JWT_MAX_LEEWAY_SECS), 1);
        assert_eq!(list.len(), 0);
        assert!(list.is_empty());

        let _write_guard = list.write_state();
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                assert!(!list.is_revoked_at("jti-temp", 2_000));
            });
            handle
                .join()
                .expect("pruned-to-empty list must re-enable lock-free fast path");
        });
    }

    #[test]
    fn revoke_until_at_and_revoke_at_prune_expired_entries_before_saturating() {
        let list = RevocationList::try_with_max_entries(2).unwrap();
        let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

        // Churn through 20 expiring revocations across capacity=2 without ever saturating.
        for i in 0..20u64 {
            let exp = 1_000 + i * 100;
            let now = exp; // previous entries with exp <= now - leeway have expired
            list.revoke_until_at(format!("jti-churn-{i}"), exp, now);
            assert!(
                !list.is_saturated(),
                "churn iteration {i} must prune expired entries instead of saturating"
            );
            assert!(list.is_revoked_at(&format!("jti-churn-{i}"), exp));
        }

        // Fill both slots with expiring entries, then insert a permanent entry after they expire.
        let list2 = RevocationList::try_with_max_entries(2).unwrap();
        list2.revoke_until_at("tmp-1", 2_000, 1_900);
        list2.revoke_until_at("tmp-2", 2_010, 1_900);
        list2.revoke_at("perm-1", 2_010 + leeway);
        assert!(!list2.is_saturated());
        assert!(list2.is_revoked("perm-1"));
        assert!(!list2.is_revoked_at("tmp-1", 2_010 + leeway));
    }

    #[test]
    fn temporary_saturation_fails_closed_until_watermark_and_recovers_on_prune() {
        let list = RevocationList::try_with_max_entries(1).unwrap();
        let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

        list.revoke_until_at("jti-1", 1_000, 900);
        // Live entry occupies capacity; jti-2 cannot fit -> temporary saturation until 1_200 + leeway.
        list.revoke_until_at("jti-2", 1_200, 950);
        assert!(list.is_saturated());
        assert!(list.is_revoked("jti-unseen"));
        assert!(list.is_revoked_at("jti-unseen", 950));

        // Pruning after jti-1 expires but before jti-2's retain watermark must remain fail-closed.
        let watermark = 1_200 + leeway;
        assert_eq!(list.prune_expired(watermark - 1), 1);
        assert!(list.is_saturated());
        assert!(list.is_revoked_at("jti-unseen", watermark - 1));

        // Once now_unix reaches saturated_until_unix, prune_expired clears temporary saturation.
        assert_eq!(list.prune_expired(watermark), 0);
        assert!(!list.is_saturated());
        assert!(!list.is_revoked("jti-unseen"));
        assert!(!list.is_revoked_at("jti-unseen", watermark));
    }

    #[test]
    fn permanent_saturation_never_clears_after_prune() {
        let list = RevocationList::try_with_max_entries(1).unwrap();
        list.revoke_until_at("jti-live", 1_000, 900);
        // Live entry cannot be pruned at 950 -> permanent revocation dropped -> permanent saturation.
        list.revoke_at("jti-perm-dropped", 950);
        assert!(list.is_saturated());

        assert_eq!(list.prune_expired(u64::MAX), 1);
        assert!(list.is_saturated());
        assert!(list.is_revoked("jti-unseen"));
        assert!(list.is_revoked_at("jti-unseen", u64::MAX));
    }

    #[test]
    fn revocation_list_implements_zeroize_on_drop() {
        rl_test_utils::assert_zeroize_on_drop::<RevocationList>();
    }

    #[test]
    fn expired_jti_revocation_is_ignored_without_consuming_capacity_or_saturating() {
        let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

        // 1) Empty store: expired jti consumes zero slots.
        let empty = RevocationList::try_with_max_entries(2).unwrap();
        empty.revoke_until_at("jti-expired-exact", 1_000, 1_000 + leeway);
        empty.revoke_until_at("jti-expired-past", 900, 1_000 + leeway);
        assert!(empty.is_empty());
        assert!(!empty.is_saturated());
        assert!(!empty.is_revoked("jti-expired-exact"));

        // 2) Full store: expired jti must NOT set SATURATED_BIT or block valid tokens.
        let full = RevocationList::try_with_max_entries(1).unwrap();
        full.revoke_until_at("jti-live", 2_000, 1_000);
        assert_eq!(full.len(), 1);
        full.revoke_until_at("jti-expired", 1_000, 1_000 + leeway);
        assert!(!full.is_saturated());
        assert_eq!(full.len(), 1);
        assert!(!full.is_revoked_at("jti-valid-other", 1_000 + leeway));

        // 3) Zero-capacity store: expired jti is a no-op, while live jti still saturates.
        let zero = RevocationList::try_with_max_entries(0).unwrap();
        zero.revoke_until_at("jti-expired", 500, 500 + leeway);
        assert!(!zero.is_saturated());
        zero.revoke_until_at("jti-live", 2_000, 1_000);
        assert!(zero.is_saturated());
    }

    #[test]
    fn temporary_saturation_recovers_via_revoke_until_at_and_revoke_at() {
        let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

        // Recovery via revoke_until_at on a full store and on an occupied entry.
        let list = RevocationList::try_with_max_entries(1).unwrap();
        list.revoke_until_at("jti-1", 1_000, 900);
        list.revoke_until_at("jti-dropped", 1_200, 950);
        assert!(list.is_saturated());

        // Re-revoking existing jti-1 after watermark clears temporary saturation and syncs fast_state.
        let watermark = 1_200 + leeway;
        list.revoke_until_at("jti-1", 2_000, watermark);
        assert!(!list.is_saturated());
        assert!(!list.is_revoked_at("jti-unrelated", watermark));
        assert!(list.is_revoked_at("jti-1", watermark));

        // Recovery via revoke_at after watermark on a non-full store.
        let list2 = RevocationList::try_with_max_entries(1).unwrap();
        list2.revoke_until_at("tmp-1", 1_000, 900);
        list2.revoke_until_at("tmp-dropped", 1_200, 950);
        assert!(list2.is_saturated());
        assert_eq!(list2.prune_expired(1_000 + leeway), 1);
        assert_eq!(list2.len(), 0);
        assert!(list2.is_saturated());
        list2.revoke_at("perm-1", watermark);
        assert!(!list2.is_saturated());
        assert!(list2.is_revoked("perm-1"));
        assert!(!list2.is_revoked("other-valid"));
    }
}
