//! قائمة رفض `jti` في الذاكرة محدودة السعة وواعية بالـ `TTL` وهامش انحراف الساعة (`RevocationStore`).

use crate::key_domains::JwtRevocationDomain;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use thiserror::Error;
use token_primitives::InlineLabel;
use token_primitives::{DEFAULT_JWT_MAX_LEEWAY_SECS, JwtError};
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{BoundedTtlStore, MonotonicWatermark, OverflowPolicy, TtlEntry};
use zeroize::ZeroizeOnDrop;

/// أخطاء قائمة إلغاء الرموز (`jti` Denylist) بصفر تخصيصات كومة (`Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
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
    watermark: MonotonicWatermark,
}

impl RevocationState {
    #[inline]
    fn is_saturated(&self) -> bool {
        !matches!(self.saturation, SaturationState::Normal)
    }

    #[inline]
    fn observe_now(&mut self, raw_now_unix: u64) -> u64 {
        self.watermark.observe(raw_now_unix)
    }

    #[inline]
    fn effective_now(&self, raw_now_unix: u64) -> u64 {
        self.watermark
            .current()
            .map_or(raw_now_unix, |prev| prev.max(raw_now_unix))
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
    fn clear_expired_temporary_saturation(&mut self, raw_now_unix: u64) {
        let now_unix = self.observe_now(raw_now_unix);
        if let SaturationState::TemporaryUntil(until) = self.saturation
            && now_unix >= until
        {
            self.saturation = SaturationState::Normal;
        }
    }

    #[inline]
    fn prune_expired_and_clear_saturation(&mut self, raw_now_unix: u64) -> usize {
        let now_unix = self.observe_now(raw_now_unix);
        let removed = self.store.prune_expired(now_unix);
        if let SaturationState::TemporaryUntil(until) = self.saturation
            && now_unix >= until
        {
            self.saturation = SaturationState::Normal;
        }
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
                watermark: MonotonicWatermark::new(),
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
                watermark: MonotonicWatermark::new(),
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
            let effective_now = guard.observe_now(now_unix);
            if retain_until_unix <= effective_now {
                guard.clear_expired_temporary_saturation(effective_now);
                self.sync_fast_state(&guard);
                return;
            }
            if guard.store.len() >= guard.store.max_entries() && guard.store.get(&blinded).is_none()
            {
                guard.prune_expired_and_clear_saturation(effective_now);
            } else {
                guard.clear_expired_temporary_saturation(effective_now);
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
        let effective_now = guard.effective_now(now_unix);
        guard.is_saturated() || guard.store.get_live(&blinded, effective_now).is_some()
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
#[path = "revocation_tests.rs"]
mod tests;
