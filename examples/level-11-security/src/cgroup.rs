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
#[non_exhaustive]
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
