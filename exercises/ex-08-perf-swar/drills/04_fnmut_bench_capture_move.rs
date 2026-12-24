//! تدريب 04 — التقاط المتغيرات في إغلاقات القياس `FnMut` مع `std::hint::black_box` (`E0507`).
//!
//! المهمة: حلقة القياس تستدعي الإغلاق مرارًا (`FnMut`)؛ نقل ملكية `data` داخل
//! `black_box(data)` يمنع إعادة الاستدعاء (`E0507`)، بينما `data.clone()` يُفسد القياس.
//! أصلح الاستدعاء في `measure_capture_sum` بتمرير مرجع مشترك إلى حاجز التحسين دون نقل الملكية ودون نسخ المتجه.

#![crate_type = "lib"]

use std::hint::black_box;

pub fn run_bench<F: FnMut() -> u64>(iters: u32, mut f: F) -> u64 {
    let mut acc = 0u64;
    for _ in 0..iters {
        acc = acc.wrapping_add(f());
    }
    acc
}

pub fn measure_capture_sum(data: Vec<u64>, iters: u32) -> (u64, usize) {
    let total = run_bench(iters, || {
        black_box(data)
            .iter()
            .copied()
            .fold(0u64, u64::wrapping_add)
    });
    (total, data.len())
}
