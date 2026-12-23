//! تدريب 01 — حراسة الثابت بخصوصية الحقل (`Private Witness Constructor` — خطأ `E0603`).
//!
//! المهمة: يحاول `main` تزوير قيمة `NonZeroRate` عبر البناء المباشر متجاوزًا بوابة التحقق،
//! فيرفضه المترجم (`E0603`). أصلح `main` لاستخدام بوابة الإنشاء `NonZeroRate::new`
//! والتحقق من رفض القيمة `0` وقبول القيمة `5` دون جعل الحقل الداخلي عامًا (`pub`).

mod policy {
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

fn burst_budget(rate: policy::NonZeroRate, secs: u32) -> u32 {
    rate.per_sec().saturating_mul(secs)
}

fn main() {
    // خطأ مقصود (E0603): الحقل الداخلي خاص لمنع بناء NonZeroRate(0) خارج وحدة `policy`.
    let invalid = policy::NonZeroRate(0);
    assert_eq!(invalid.per_sec(), 0);

    let valid = policy::NonZeroRate(5);
    assert_eq!(burst_budget(valid, 4), 20);
}
