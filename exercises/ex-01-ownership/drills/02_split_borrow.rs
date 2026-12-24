//! تدريب 02 — تقسيم الاستعارات المتغيرة (إصلاح خطأ المترجم `E0499`: استعارتان `&mut` متداخلتان).
//!
//! المهمة: أصلح `adjust_scores` بحيث تعدّل النصف الأيسر (`+5`) والنصف الأيمن (`-2`) عبر مرجعين
//! متغيرين منفصلين حيَّين معًا في النطاق نفسه دون `unsafe`.
#![crate_type = "lib"]

pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] {
    let left = &mut scores[..2];
    let right = &mut scores[2..];

    for x in left.iter_mut() {
        *x += 5;
    }
    for x in right.iter_mut() {
        *x -= 2;
    }

    scores
}
