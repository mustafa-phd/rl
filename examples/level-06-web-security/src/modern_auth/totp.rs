//! حارس منع إعادة استخدام رموز `TOTP` (`RFC 6238`) داخل نفس نافذة الـ 30 ثانية أو أي خطوة أقدم.

use std::collections::HashMap;
use thiserror::Error;

/// أخطاء التحقق من خطوات `TOTP` ومنع إعادة التشغيل.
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
}

/// حارس يمنع إعادة استخدام رمز `TOTP` (`RFC 6238`) داخل نفس خطوة الـ 30 ثانية أو أي خطوة أقدم،
/// ويحصر الخطوة الزمنية ضمن نافذة انحراف محدودة (`current_step ± max_skew`) لمنع قفل الحساب بقيم مستقبلية.
#[derive(Debug, Default)]
pub struct TotpReplayGuard {
    last_accepted_step: HashMap<u64, u64>,
}

impl TotpReplayGuard {
    /// ينشئ حارسًا جديدًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يقبل الخطوة الزمنية فقط إذا كانت ضمن `[current_step - max_skew, current_step + max_skew]`
    /// (بحساب مُشبَع يمنع الفيضان) وأكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم.
    pub fn accept_step(
        &mut self,
        user_id: u64,
        time_step: u64,
        current_step: u64,
        max_skew: u64,
    ) -> Result<(), TotpError> {
        let min_step = current_step.saturating_sub(max_skew);
        let max_step = current_step.saturating_add(max_skew);
        if time_step < min_step || time_step > max_step {
            return Err(TotpError::StepOutOfWindow {
                current_step,
                max_skew,
                received_step: time_step,
            });
        }
        if let Some(&prev) = self.last_accepted_step.get(&user_id)
            && time_step <= prev
        {
            return Err(TotpError::ReplayDetected {
                last_accepted_step: prev,
                received_step: time_step,
            });
        }
        self.last_accepted_step.insert(user_id, time_step);
        Ok(())
    }

    /// يعيد آخر خطوة زمنية مقبولة للمستخدم إن وجدت.
    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {
        self.last_accepted_step.get(&user_id).copied()
    }
}
