//! الدرس 11.4: ضبط موارد حاويات Linux عبر `Cgroups v2` (`memory.max` و `pids.max`)
//! بحساب آمن من الفيضان وتراجع ذرّي عند الفشل تحت `#![forbid(unsafe_code)]`.
//!
//! **القاعدة الجوهرية:** احسب القيمتين الجديدتين عبر `checked_add` وتحقق من السقفين **معًا**
//! قبل تعديل أي عدّاد؛ وبذلك لا يترك رفض `pids.max` عدّاد الذاكرة في حالة نصف محجوزة.
//!
//! **ملاحظات نواة Linux الفعلية (`Cgroups v2` و `User Namespaces`):**
//! - في واجهة نواة Linux الحقيقية (`cgroupfs`) تُقاس قيمة `memory.max` (و `memory.current`)
//!   بـ **البايت (bytes)** وليس بالكيلوبايت (`KiB`) كما في هذا المحاكي التعليمي.
//! - تفعيل `memory.oom.group = 1` يفرض إنهاء المجموعة بأكملها ذرّيًا عند نفاد الذاكرة (atomic OOM group kill)
//!   بدل قتل عملية واحدة وترك الحاوية في حالة متضرّرة جزئيًا.
//! - تقيّد التوزيعات الحديثة (مثل **Ubuntu 24.04+**) إنشاء فضاءات مستخدمين غير مميّزة (`unshare --user`)
//!   عبر AppArmor (`apparmor_restrict_unprivileged_userns=1`).

use thiserror::Error;

/// سبب رفض طلب حجز الموارد في `Cgroups v2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CgroupError {
    /// تجاوز سقف الذاكرة (`memory.max`) أو حدوث فيضان عددي عند الجمع.
    #[error("cgroup v2 memory.max limit exceeded or arithmetic overflow")]
    MemoryLimitExceeded,
    /// تجاوز سقف عدد العمليات (`pids.max`) أو حدوث فيضان عددي عند الجمع.
    #[error("cgroup v2 pids.max limit exceeded or arithmetic overflow")]
    PidsLimitExceeded,
}

/// نموذج ضبط موارد `Cgroups v2` بسقفين صارمين للذاكرة والعمليات يعمل حتميًا في الذاكرة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupV2 {
    mem_max_kb: u64,
    pids_max: u32,
    mem_used_kb: u64,
    pids_used: u32,
}

impl CgroupV2 {
    /// ينشئ مجموعة عزل فارغة بسقف ذاكرة (`mem_max_kb`) وسقف عمليات (`pids_max`).
    pub const fn new(mem_max_kb: u64, pids_max: u32) -> Self {
        Self {
            mem_max_kb,
            pids_max,
            mem_used_kb: 0,
            pids_used: 0,
        }
    }

    /// سقف الذاكرة المسموح به بالكيلوبايت في هذا المحاكي (`memory.max` في نواة Linux يُقاس بـ **البايت**).
    pub const fn mem_max_kb(&self) -> u64 {
        self.mem_max_kb
    }

    /// سقف العمليات المسموح به (`pids.max`).
    pub const fn pids_max(&self) -> u32 {
        self.pids_max
    }

    /// الذاكرة المستهلكة حاليًا بالكيلوبايت (`memory.current`).
    pub const fn mem_used_kb(&self) -> u64 {
        self.mem_used_kb
    }

    /// عدد العمليات المستهلك حاليًا (`pids.current`).
    pub const fn pids_used(&self) -> u32 {
        self.pids_used
    }

    /// يحجز ذاكرة (`kb`) وعمليات (`pids`) بشكل ذرّي وآمن من الفيضان (`checked_add`).
    ///
    /// - يفحص سقف الذاكرة أولًا ثم سقف العمليات دون تعديل الحالة الداخلية.
    /// - لا يحدّث `mem_used_kb` و `pids_used` إلا بعد نجاح الفحصين معًا (تراجع ذرّي عند الفشل).
    pub fn try_admit(&mut self, kb: u64, pids: u32) -> Result<(), CgroupError> {
        let next_mem = self
            .mem_used_kb
            .checked_add(kb)
            .filter(|&total| total <= self.mem_max_kb)
            .ok_or(CgroupError::MemoryLimitExceeded)?;

        let next_pids = self
            .pids_used
            .checked_add(pids)
            .filter(|&total| total <= self.pids_max)
            .ok_or(CgroupError::PidsLimitExceeded)?;

        self.mem_used_kb = next_mem;
        self.pids_used = next_pids;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_v2_enforces_limits_prevents_overflow_and_rolls_back_atomically() {
        let mut cg = CgroupV2::new(65_536, 16);
        assert_eq!((cg.mem_max_kb(), cg.pids_max()), (65_536, 16));

        assert_eq!(cg.try_admit(8_192, 4), Ok(()));
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

        // تجاوز سقف الذاكرة: يُرفض دون تغيير أي عدّاد
        assert_eq!(
            cg.try_admit(60_000, 1),
            Err(CgroupError::MemoryLimitExceeded)
        );
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

        // فيضان u64 في الذاكرة: يُرفض بأمان
        assert_eq!(
            cg.try_admit(u64::MAX, 0),
            Err(CgroupError::MemoryLimitExceeded)
        );
        assert_eq!(
            cg.try_admit(u64::MAX - 8_191, 0),
            Err(CgroupError::MemoryLimitExceeded)
        );

        // تراجع ذرّي: الذاكرة صالحة (1024) لكن pids تتجاوز السقف أو تفيض -> لا تتغير الذاكرة!
        assert_eq!(cg.try_admit(1_024, 13), Err(CgroupError::PidsLimitExceeded));
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));
        assert_eq!(
            cg.try_admit(1_024, u32::MAX),
            Err(CgroupError::PidsLimitExceeded)
        );
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

        // الوصول الدقيق إلى الحدّين الأقصيين ينجح
        assert_eq!(cg.try_admit(65_536 - 8_192, 12), Ok(()));
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (65_536, 16));
    }
}
