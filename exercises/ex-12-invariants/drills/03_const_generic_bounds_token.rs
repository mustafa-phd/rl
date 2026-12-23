//! تدريب 03 — حراسة الحدود عبر `const` Generics (`E0308`: عدم تطابق عرض رمز الإثبات).
//!
//! المهمة: يمرّر `main` مؤشر إطار `FrameCursor<8>` إلى مصفوفة قنوات عرضها `4`، فيمنع
//! المترجم خطر تجاوز الحدود وقت الترجمة (`E0308`). أصلح إنشاء المؤشر في `main` مع التحقق
//! من رفض الإزاحة الخارجة عن الحد (`4`) دون تعديل توقيع `write_lane`.

#![forbid(unsafe_code)]

mod frame {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FrameCursor<const WIDTH: usize> {
        offset: usize,
    }

    impl<const WIDTH: usize> FrameCursor<WIDTH> {
        pub const fn at(offset: usize) -> Option<Self> {
            if offset < WIDTH {
                Some(Self { offset })
            } else {
                None
            }
        }

        pub const fn offset(self) -> usize {
            self.offset
        }
    }

    pub fn write_lane<const WIDTH: usize>(
        frame: &mut [u16; WIDTH],
        cursor: FrameCursor<WIDTH>,
        value: u16,
    ) -> u16 {
        let prev = frame[cursor.offset()];
        frame[cursor.offset()] = value;
        prev
    }
}

fn main() {
    let mut lanes = [100u16, 200, 300, 400];
    // خطأ مقصود (E0308): عرض مؤشر الإطار (8) لا يطابق عدد قنوات المصفوفة (4).
    let wrong_cursor = frame::FrameCursor::<8>::at(2).expect("valid offset");
    let prev = frame::write_lane(&mut lanes, wrong_cursor, 999);

    assert_eq!(prev, 300);
    assert_eq!(lanes[2], 999);
    assert_eq!(frame::FrameCursor::<4>::at(4), None);
}
