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

/// احسب أكبر قيمة في `_nums` بالتوازي باستخدام `std::thread::scope` دون نسخ الشريحة أو استخدام `Arc`.
///
/// - إذا كانت الشريحة فارغة، أعد `None`.
/// - إذا احتوت عنصرًا واحدًا، أعد `Some(nums[0])`.
/// - وإلا قسّمها إلى نصفين عبر `split_at(nums.len() / 2)`، شغّل خيطين داخل `thread::scope`
///   لحساب القيمة العظمى في كل نصف، ثم أعد `Some(left_max.max(right_max))`.
///
/// تلميح: `thread::scope` يضمن انتهاء الخيوط قبل الخروج من النطاق، لذا يقبل استعارة `&[i32]` مباشرةً.
pub fn scoped_parallel_max(_nums: &[i32]) -> Option<i32> {
    todo!("قسّم الشريحة واستخدم std::thread::scope لحساب القيمة العظمى دون Arc")
}

/// أرسل العناصر عبر قناة محدودة `std::sync::mpsc::sync_channel(_capacity)` مع قياس الضغط العكسي.
///
/// - أنشئ قناة محدودة بسعة `_capacity` عبر `mpsc::sync_channel::<u32>(capacity)`.
/// - حاول إرسال كل عنصر من `_items` باستخدام `tx.try_send(item)` قبل قراءة القناة:
///   إذا أعادت `Err(_)` فزِد عدّاد العناصر المرفوضة (`rejected`).
/// - أسقط `tx` لإغلاق القناة بنظافة، ثم اجمع كل العناصر المقبولة من `rx` بالترتيب داخل `Vec<u32>`.
/// - أعد `(drained, rejected)`.
///
/// لماذا؟ القنوات المحدودة تمنع انفجار الذاكرة (OOM) عند بطء المستهلك عبر رفض أو إبطاء المنتِج.
pub fn bounded_try_send_and_drain(_items: &[u32], _capacity: usize) -> (Vec<u32>, usize) {
    todo!("استخدم mpsc::sync_channel مع try_send ثم drop(tx) وجمع عناصر rx")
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
