//! حارس منع إعادة استخدام رموز `TOTP` (`RFC 6238`) داخل نفس نافذة الـ 30 ثانية أو أي خطوة أقدم.

use crate::key_domains::TotpReplayDomain;
use std::fmt;
use thiserror::Error;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::MonotonicKeyedTtlStore;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// السقف الافتراضي لعدد سجلات منع إعادة تشغيل `TOTP` النشطة في الذاكرة.
pub const DEFAULT_MAX_TOTP_REPLAY_ENTRIES: usize = 10_000;

/// السقف الأقصى المسموح به لانحراف خطوات `TOTP` (`RFC 6238` §5.2: حتى `10` خطوات = `5` دقائق).
pub const MAX_TOTP_SKEW_STEPS: u64 = 10;

/// أخطاء التحقق من خطوات `TOTP` ومنع إعادة التشغيل.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TotpError {
    /// قيمة الانحراف الزمني `max_skew` تتجاوز السقف المسموح به (`MAX_TOTP_SKEW_STEPS`).
    #[error(
        "TOTP max_skew {received_skew} exceeds maximum allowed skew of {max_allowed_skew} steps"
    )]
    SkewOutOfBounds {
        received_skew: u64,
        max_allowed_skew: u64,
    },
    /// الخطوة الزمنية لرمز `TOTP` خارج نافذة الانحراف المسموحة حول الوقت الحالي.
    #[error(
        "TOTP time step {received_step} is outside allowed skew window around {current_step} (+/- {max_skew})"
    )]
    StepOutOfWindow {
        current_step: u64,
        max_skew: u64,
        received_step: u64,
    },
    /// محاولة إعادة استخدام رمز TOTP ضمن نفس خطوة الـ 30 ثانية أو خطوة أقدم.
    #[error(
        "TOTP replay detected (last_accepted_step={last_accepted_step}, received={received_step})"
    )]
    ReplayDetected {
        last_accepted_step: u64,
        received_step: u64,
    },
    /// امتلاء سعة مخزن منع إعادة تشغيل `TOTP` (فشل مغلق).
    #[error("TOTP replay guard capacity exceeded")]
    CapacityExceeded,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    #[error("OS CSPRNG unavailable while initializing TOTP replay guard")]
    RngUnavailable,
}

/// نافذة انحراف خطوات `TOTP` المحقَّقة عند الإنشاء (`0..=MAX_TOTP_SKEW_STEPS`) وفق `RFC 6238`.
///
/// الحقل الداخلي خاص لمنع تجاوز [`TotpMaxSkew::try_new`] وتمرير قيم انحراف غير محدودة:
///
/// ```compile_fail,E0423
/// use level_06_web_security::modern_auth::TotpMaxSkew;
///
/// // ❌ خطأ ترجمة E0423: الحقل الخاص يمنع استدعاء مُنشئ الصف TotpMaxSkew مباشرة بقيمة غير محقَّقة
/// let _forged = TotpMaxSkew(u64::MAX);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TotpMaxSkew(u64);

impl TotpMaxSkew {
    /// الانحراف القياسي الموصى به في `RFC 6238` (§5.2): خطوة واحدة (`±30` ثانية).
    pub const DEFAULT: Self = Self(1);

    /// ينشئ [`TotpMaxSkew`] محقَّقًا أو يفشل مغلقًا بـ [`TotpError::SkewOutOfBounds`]
    /// إذا تجاوزت `steps` الحد الأقصى [`MAX_TOTP_SKEW_STEPS`].
    #[inline]
    pub const fn try_new(steps: u64) -> Result<Self, TotpError> {
        if steps > MAX_TOTP_SKEW_STEPS {
            return Err(TotpError::SkewOutOfBounds {
                received_skew: steps,
                max_allowed_skew: MAX_TOTP_SKEW_STEPS,
            });
        }
        Ok(Self(steps))
    }

    /// يعيد عدد خطوات الانحراف المحقَّق.
    #[inline]
    pub const fn steps(self) -> u64 {
        self.0
    }
}

impl Default for TotpMaxSkew {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// حارس محدود السعة وواعٍ بانتهاء النافذة يمنع إعادة استخدام رمز `TOTP` (`RFC 6238`)
/// داخل نفس خطوة الـ 30 ثانية أو أي خطوة أقدم، ويحصر الخطوة الزمنية ضمن نافذة انحراف محدودة
/// (`current_step ± max_skew`) لمنع قفل الحساب بقيم مستقبلية.
#[derive(ZeroizeOnDrop)]
pub struct TotpReplayGuard {
    last_accepted_step: MonotonicKeyedTtlStore<TotpReplayDomain, Zeroizing<u64>>,
}

impl fmt::Debug for TotpReplayGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpReplayGuard")
            .field("last_accepted_step", &self.last_accepted_step)
            .finish()
    }
}

impl TotpReplayGuard {
    /// ينشئ حارسًا جديدًا فارغًا بالسعة الافتراضية (`DEFAULT_MAX_TOTP_REPLAY_ENTRIES`) دون `panic!`.
    pub fn try_new() -> Result<Self, TotpError> {
        Self::try_with_capacity(DEFAULT_MAX_TOTP_REPLAY_ENTRIES)
    }

    /// ينشئ حارسًا جديدًا فارغًا بسقف سعة صريح (فشل مغلق عند الامتلاء) دون `panic!`.
    pub fn try_with_capacity(max_entries: usize) -> Result<Self, TotpError> {
        Ok(Self {
            last_accepted_step: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| TotpError::RngUnavailable)?,
        })
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub fn watermark(&self) -> Option<u64> {
        self.last_accepted_step.watermark()
    }

    /// يقبل الخطوة الزمنية فقط إذا كانت ضمن `[effective_step - max_skew, effective_step + max_skew]`
    /// وفق العلامة المائية الرتيبة (`max(watermark, current_step)`) وبحساب مُشبَع يمنع الفيضان،
    /// وأكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم — مع تثبيت العلامة المائية فقط عند القبول.
    pub fn accept_step(
        &mut self,
        user_id: u64,
        time_step: u64,
        current_step: u64,
        max_skew: TotpMaxSkew,
    ) -> Result<(), TotpError> {
        let staged = self.last_accepted_step.stage(current_step);
        let effective_step = staged.effective_now();
        let skew = max_skew.steps();
        let min_step = effective_step.saturating_sub(skew);
        let max_step = effective_step.saturating_add(skew);
        if time_step < min_step || time_step > max_step {
            return Err(TotpError::StepOutOfWindow {
                current_step: effective_step,
                max_skew: skew,
                received_step: time_step,
            });
        }

        let user_key = user_id.to_be_bytes();
        let expires_at = time_step
            .checked_add(MAX_TOTP_SKEW_STEPS)
            .and_then(|s| s.checked_add(1));

        if let Some(prev) = staged.get_live(&user_key[..]) {
            let prev_step = **prev;
            if time_step <= prev_step {
                return Err(TotpError::ReplayDetected {
                    last_accepted_step: prev_step,
                    received_step: time_step,
                });
            }
            let _ = staged.commit_update_with_expiry(&user_key[..], expires_at, |val| {
                *val = Zeroizing::new(time_step);
            });
            return Ok(());
        }

        staged
            .commit_insert_optional_expiry(&user_key[..], Zeroizing::new(time_step), expires_at)
            .map_err(|_| TotpError::CapacityExceeded)?;
        Ok(())
    }

    /// يعيد آخر خطوة زمنية مقبولة للمستخدم إن وجدت.
    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {
        let user_key = user_id.to_be_bytes();
        self.last_accepted_step.get(&user_key[..]).map(|v| **v)
    }

    /// يقلّم سجلات منع إعادة التشغيل المنتهية نافذتها عند الخطوة `current_step` ويعيد عدد السجلات المُزالة
    /// (أو `0` عند فيضان أفق `MAX_TOTP_SKEW_STEPS + 1` دون تعديل العلامة المائية).
    pub fn prune_expired(&mut self, current_step: u64) -> usize {
        self.last_accepted_step
            .prune_expired_with_horizon(current_step, MAX_TOTP_SKEW_STEPS + 1)
    }

    /// يعيد عدد سجلات المستخدمين المتتبَّعة حاليًا في الحارس.
    pub fn len(&self) -> usize {
        self.last_accepted_step.len()
    }

    /// يعيد `true` إذا لم توجد أي سجلات متتبَّعة حاليًا.
    pub fn is_empty(&self) -> bool {
        self.last_accepted_step.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_replay_is_rejected_even_when_max_skew_increases_later() {
        let mut guard = TotpReplayGuard::try_with_capacity(8).unwrap();
        let skew_zero = TotpMaxSkew::try_new(0).unwrap();
        let skew_one = TotpMaxSkew::try_new(1).unwrap();
        let skew_max = TotpMaxSkew::try_new(MAX_TOTP_SKEW_STEPS).unwrap();

        // Accept step 100 at t=100 with max_skew=0.
        assert_eq!(guard.accept_step(42, 100, 100, skew_zero), Ok(()));
        assert_eq!(guard.watermark(), Some(100));

        // Replaying step 100 at t=101 with max_skew=1 must still be rejected as ReplayDetected
        // because expiry is anchored to MAX_TOTP_SKEW_STEPS rather than the initial skew=0.
        assert_eq!(
            guard.accept_step(42, 100, 101, skew_one),
            Err(TotpError::ReplayDetected {
                last_accepted_step: 100,
                received_step: 100,
            })
        );
        assert_eq!(guard.watermark(), Some(100));

        // Even at the upper protocol skew bound (t=110 with max_skew=MAX_TOTP_SKEW_STEPS),
        // replaying step 100 must remain blocked.
        assert_eq!(
            guard.accept_step(42, 100, 100 + MAX_TOTP_SKEW_STEPS, skew_max),
            Err(TotpError::ReplayDetected {
                last_accepted_step: 100,
                received_step: 100,
            })
        );
        assert_eq!(guard.watermark(), Some(100));

        // A strictly newer step within the window is accepted and advances the watermark.
        assert_eq!(guard.accept_step(42, 101, 101, skew_one), Ok(()));
        assert_eq!(guard.watermark(), Some(101));
    }
}
