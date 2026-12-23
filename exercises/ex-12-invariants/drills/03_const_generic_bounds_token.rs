//! تدريب 03 — حراسة الحدود عبر `const` Generics (`E0308`: عدم تطابق سعة رمز الإثبات).
//!
//! المهمة: يمرّر `main` رمز فهرس `BoundedIndex<8>` إلى مصفوفة طولها `4`، فيمنع المترجم
//! خطر تجاوز الحدود وقت الترجمة (`E0308`). أصلح إنشاء الرمز والفهرسة في `main`
//! مع التحقق من رفض الفهرس الخارج عن الحد (`4`) دون تعديل توقيع `read_slot`.

mod bounds {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BoundedIndex<const N: usize>(usize);

    impl<const N: usize> BoundedIndex<N> {
        pub const fn new(idx: usize) -> Option<Self> {
            if idx < N { Some(Self(idx)) } else { None }
        }

        pub const fn get(self) -> usize {
            self.0
        }
    }

    pub const fn read_slot<const N: usize>(table: &[u32; N], idx: BoundedIndex<N>) -> u32 {
        table[idx.get()]
    }
}

fn main() {
    let slots = [10u32, 20, 30, 40];
    // خطأ مقصود (E0308): سعة رمز الفهرس (8) لا تطابق طول المصفوفة (4).
    let wrong_idx = bounds::BoundedIndex::<8>::new(2).expect("valid index");
    let value = bounds::read_slot(&slots, wrong_idx);

    assert_eq!(value, 30);
    assert_eq!(bounds::BoundedIndex::<4>::new(4), None);
}
