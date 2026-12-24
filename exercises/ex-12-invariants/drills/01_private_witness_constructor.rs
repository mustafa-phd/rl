//! تدريب 01 — حراسة الثابت بخصوصية الحقل (`Private Witness Constructor` — خطأ `E0603`).
//!
//! المهمة: تحاول `compute_budget` تزوير قيمة `NonZeroRate` عبر البناء المباشر متجاوزةً بوابة التحقق،
//! فيرفضها المترجم (`E0603`). أصلح `compute_budget` لاستخدام بوابة الإنشاء المفحوصة `NonZeroRate::new`
//! دون جعل الحقل الداخلي عامًا (`pub`).

#![crate_type = "lib"]

pub mod policy {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NonZeroRate(u32);

    impl NonZeroRate {
        pub const fn new(rate: u32) -> Option<Self> {
            if rate > 0 { Some(Self(rate)) } else { None }
        }

        pub const fn per_sec(self) -> u32 {
            self.0
        }
    }
}

pub fn burst_budget(rate: policy::NonZeroRate, secs: u32) -> u32 {
    rate.per_sec().saturating_mul(secs)
}

pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {
    let valid = policy::NonZeroRate(rate);
    Some(burst_budget(valid, secs))
}
