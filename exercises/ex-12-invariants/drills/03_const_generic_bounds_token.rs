//! تدريب 03 — حراسة الحدود عبر `const` Generics (`E0308`: عدم تطابق عرض رمز الإثبات).
//!
//! المهمة: تمرّر `update_lane_2` مؤشر إطار `FrameCursor<8>` إلى مصفوفة قنوات عرضها `4`، فيمنع
//! المترجم خطر تجاوز الحدود وقت الترجمة (`E0308`). أصلح إنشاء المؤشر في `update_lane_2`
//! دون تعديل توقيع `write_lane`.

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod frame {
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

pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {
    let wrong_cursor = frame::FrameCursor::<8>::at(2).expect("valid offset");
    frame::write_lane(lanes, wrong_cursor, value)
}
