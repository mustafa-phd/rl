//! حارس منع إعادة استخدام رموز `TOTP` (`RFC 6238`) داخل نفس نافذة الـ 30 ثانية أو أي خطوة أقدم.

use crate::key_domains::TotpReplayDomain;
use std::fmt;
use thiserror::Error;
use ttl_store::keyed::MonotonicKeyedTtlStore;
use ttl_store::{OverflowPolicy, TtlEntry};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// السقف الافتراضي لعدد سجلات منع إعادة تشغيل `TOTP` النشطة في الذاكرة.
pub const DEFAULT_MAX_TOTP_REPLAY_ENTRIES: usize = 10_000;

/// أخطاء التحقق من خطوات `TOTP` ومنع إعادة التشغيل.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TotpError {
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

    /// يقبل الخطوة الزمنية فقط إذا كانت ضمن `[effective_step - max_skew, effective_step + max_skew]`
    /// وفق العلامة المائية الرتيبة (`max(watermark, current_step)`) وبحساب مُشبَع يمنع الفيضان،
    /// وأكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم.
    pub fn accept_step(
        &mut self,
        user_id: u64,
        time_step: u64,
        current_step: u64,
        max_skew: u64,
    ) -> Result<(), TotpError> {
        let effective_step = self.last_accepted_step.observe_time(current_step);
        let min_step = effective_step.saturating_sub(max_skew);
        let max_step = effective_step.saturating_add(max_skew);
        if time_step < min_step || time_step > max_step {
            return Err(TotpError::StepOutOfWindow {
                current_step: effective_step,
                max_skew,
                received_step: time_step,
            });
        }

        let user_key = user_id.to_be_bytes();
        let expires_at = time_step
            .checked_add(max_skew)
            .and_then(|s| s.checked_add(1));

        match self
            .last_accepted_step
            .entry_live(&user_key[..], effective_step)
        {
            TtlEntry::Occupied(mut occ) => {
                let prev = **occ.get();
                if time_step <= prev {
                    return Err(TotpError::ReplayDetected {
                        last_accepted_step: prev,
                        received_step: time_step,
                    });
                }
                *occ.get_mut() = Zeroizing::new(time_step);
                occ.update_expiry(expires_at);
                Ok(())
            }
            TtlEntry::Vacant(vac) => {
                let res = match expires_at {
                    Some(exp) => vac.insert(Zeroizing::new(time_step), exp),
                    None => vac.insert_permanent(Zeroizing::new(time_step)),
                };
                res.map_err(|_| TotpError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يعيد آخر خطوة زمنية مقبولة للمستخدم إن وجدت.
    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {
        let user_key = user_id.to_be_bytes();
        self.last_accepted_step.get(&user_key[..]).map(|v| **v)
    }

    /// يقلّم سجلات منع إعادة التشغيل المنتهية نافذتها عند الخطوة `current_step` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, current_step: u64) -> usize {
        self.last_accepted_step.prune_expired(current_step)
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
