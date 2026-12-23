//! # درس 4.1: الخيوط النطاقية (`thread::scope`) والضغط العكسي (`sync_channel`)
//!
//! - `scoped_parallel_max`: تقسيم شريحة على خيطين داخل `std::thread::scope` دون `Arc` أو نسخ.
//! - `bounded_try_send_and_drain`: فرض سقف السعة عبر `std::sync::mpsc::sync_channel`
//!   وعدّ العناصر المرفوضة بالضغط العكسي ثم تصريف القناة بنظافة بعد إسقاط المرسل.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics threads::
//! ```

/// احسب أكبر قيمة في `_nums` بالتوازي عبر خيطين يستعيران من الشريحة المحلية دون نسخها ودون `Arc`.
///
/// - إذا كانت الشريحة فارغة، أعد `None`.
/// - إذا احتوت عنصرًا واحدًا، أعد `Some(nums[0])`.
/// - وإلا قسّم العمل بالتوازي بين خيطين نطاقيين وأعد القيمة العظمى النهائية في `Some(...)`.
pub fn scoped_parallel_max(_nums: &[i32]) -> Option<i32> {
    todo!("احسب القيمة العظمى بالتوازي عبر خيوط نطاقية دون Arc أو نسخ")
}

/// أرسل عناصر `_items` عبر قناة محدودة بسعة `_capacity` مع قياس الضغط العكسي ثم تصريف المقبول.
///
/// - حاول إرسال كل عنصر بصورة غير حاجبة قبل بدء الاستهلاك؛ عدّ العناصر المرفوضة عند امتلاء القناة.
/// - أغلق طرف الإرسال بنظافة بعد انتهاء المحاولات، ثم اجمع كل العناصر المقبولة بالترتيب في `Vec<u32>`.
/// - أعد `(drained, rejected)` (وتنبّه لسلوك قناة الالتقاء عند `capacity == 0`).
pub fn bounded_try_send_and_drain(_items: &[u32], _capacity: usize) -> (Vec<u32>, usize) {
    todo!("نفّذ الإرسال غير الحاجب عبر قناة محدودة ثم التصريف النظيف بعد الإغلاق")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_parallel_max_handles_empty_single_and_multi_slices() {
        assert_eq!(scoped_parallel_max(&[]), None);
        assert_eq!(scoped_parallel_max(&[42]), Some(42));
        assert_eq!(scoped_parallel_max(&[3, 9, 1, 7, 4, 8]), Some(9));
        assert_eq!(scoped_parallel_max(&[-50, -3, -100, -7, -1]), Some(-1));
    }

    #[test]
    fn bounded_channel_enforces_backpressure_and_drains_cleanly() {
        let (drained, rejected) = bounded_try_send_and_drain(&[10, 20, 30, 40], 2);
        assert_eq!(drained, vec![10, 20]);
        assert_eq!(rejected, 2);

        let (drained_all, rejected_none) = bounded_try_send_and_drain(&[7, 8], 4);
        assert_eq!(drained_all, vec![7, 8]);
        assert_eq!(rejected_none, 0);

        let (drained_zero, rejected_all) = bounded_try_send_and_drain(&[1, 2, 3], 0);
        assert!(drained_zero.is_empty());
        assert_eq!(rejected_all, 3);
    }
}
