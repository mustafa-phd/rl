use crate::CgroupError;

/// نموذج ضبط موارد `Cgroups v2` بسقفين صارمين للذاكرة والعمليات.
///
/// > **ملاحظة وحدات Linux:** في واجهة نواة Linux الحقيقية (`cgroupfs`) يُقاس `memory.max`
/// > بـ **البايت (bytes)** وليس بالكيلوبايت (`KiB`) كما في هذا المحاكي التعليمي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupV2 {
    mem_max_kb: u64,
    pids_max: u32,
    mem_used_kb: u64,
    pids_used: u32,
}

impl CgroupV2 {
    /// أنشئ مجموعة عزل فارغة بسقف ذاكرة (`mem_max_kb`) وسقف عمليات (`pids_max`).
    pub const fn new(mem_max_kb: u64, pids_max: u32) -> Self {
        Self {
            mem_max_kb,
            pids_max,
            mem_used_kb: 0,
            pids_used: 0,
        }
    }

    /// سقف الذاكرة المسموح به بالكيلوبايت (`KiB`) في هذا المحاكي (`memory.max` في نواة Linux `cgroupfs` يُقاس بـ **البايت**).
    pub const fn mem_max_kb(&self) -> u64 {
        self.mem_max_kb
    }

    /// سقف العمليات المسموح به.
    pub const fn pids_max(&self) -> u32 {
        self.pids_max
    }

    /// الذاكرة المستهلكة حاليًا بالكيلوبايت.
    pub const fn mem_used_kb(&self) -> u64 {
        self.mem_used_kb
    }

    /// عدد العمليات المستهلك حاليًا.
    pub const fn pids_used(&self) -> u32 {
        self.pids_used
    }

    /// احجز ذاكرة (`kb`) وعمليات (`pids`) بشكل ذرّي وآمن من الفيضان.
    ///
    /// - افحص سقف الذاكرة أولًا ثم سقف العمليات (مع حماية الفيضان العددي).
    /// - **تراجع ذرّي:** لا تعدّل أي عدّاد داخلي إلا بعد نجاح الفحصين معًا.
    pub fn try_admit(&mut self, _kb: u64, _pids: u32) -> Result<(), CgroupError> {
        todo!("نفّذ الحجز الذرّي الآمن من الفيضان لسقفي الذاكرة والعمليات")
    }
}
