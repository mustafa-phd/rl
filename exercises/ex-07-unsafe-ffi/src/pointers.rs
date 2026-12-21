//! تمارين درسي 7.1 و 7.2: المؤشرات الخام، الترادف (`Stacked/Tree Borrows`)،
//! `UnsafeCell<T>`، والوصول غير المحاذى لهياكل `#[repr(packed)]`.

use std::cell::UnsafeCell;

/// قسّم الشريحة `slice` عند الفهرس `mid` إلى شريحتين متباعدتين وقابلتين للتعديل
/// باستخدام مؤشرات خام و `std::slice::from_raw_parts_mut`.
///
/// القواعد المطلوبة:
/// - تحقّق أولًا بـ `assert!(mid <= slice.len(), "mid خارج حدود الشريحة");` حتى تكون الدالة
///   سليمة (`Sound`) لأي مدخلات آمنة.
/// - اشتق مؤشرًا خامًا واحدًا `let ptr = slice.as_mut_ptr();` يحافظ على **Provenance** لكامل الشريحة.
/// - أنشئ داخل `unsafe` شريحتين غير متداخلتين: `[0..mid)` عبر `from_raw_parts_mut(ptr, mid)`
///   و `[mid..len)` عبر `from_raw_parts_mut(ptr.add(mid), len - mid)` مع تعليق `// SAFETY:`.
///
/// ملاحظة نحوية: يربط المترجم تلقائيًا مدة صلاحية الشريحتين المُعادتين بمدة صلاحية `slice`
/// (قواعد حذف مدد الصلاحية Lifetime Elision)، لذا لا يمكن استخدام `slice` الأصلية ما دام أيّ
/// من الجزأين حيًا.
#[allow(unused_variables)]
pub fn split_at_mut_raw<T>(slice: &mut [T], mid: usize) -> (&mut [T], &mut [T]) {
    todo!("تحقق من mid <= slice.len() ثم قسّم الشريحة بـ slice::from_raw_parts_mut")
}

/// عدّاد داخلي قابل للتعديل عبر مرجع مشترك `&Self` باستخدام `UnsafeCell<u64>`.
///
/// لأن `UnsafeCell<u64>` يُلغي سمة `Sync` تلقائيًا، يضمن المترجم عدم مشاركة `&SharedCounter`
/// بين خيطين دون مزامنة؛ وبما أننا لا نُخرج أي مرجع `&u64` أو `&mut u64` طويل العمر من دوال
/// الهيكل، يصبح التعديل عبر `self.val.get()` سليمًا (`Sound`) تحت Miri.
pub struct SharedCounter {
    val: UnsafeCell<u64>,
}

impl SharedCounter {
    /// أنشئ عدّادًا جديدًا بقيمة ابتدائية `initial`.
    pub const fn new(initial: u64) -> Self {
        Self {
            val: UnsafeCell::new(initial),
        }
    }

    /// زد القيمة الداخلية بمقدار 1 عبر مرجع مشترك `&self` وأعد القيمة الجديدة.
    ///
    /// تلميح: احصل على `*mut u64` عبر `self.val.get()` ثم اقرأ وزد القيمة داخل `unsafe`
    /// مع تعليق `// SAFETY:` يوضّح سبب عدم وجود ترادف (`!Sync` وعدم تسريب مراجع).
    pub fn inc(&self) -> u64 {
        let _ = self.val.get();
        todo!("استخدم self.val.get() داخل unsafe لزيادة العدّاد وإعادة القيمة الجديدة")
    }

    /// اقرأ القيمة الحالية للعدّاد عبر مرجع مشترك `&self`.
    pub fn get(&self) -> u64 {
        let _ = self.val.get();
        todo!("اقرأ *self.val.get() داخل unsafe مع تعليق SAFETY")
    }
}

/// ترويسة بروتوكول مضغوطة بلا حشو (`padding`) حيث يكون الحقل `len` غير محاذى على 4 بايت.
///
/// تحذير: إنشاء مرجع `&header.len` أو `&mut header.len` داخل `#[repr(C, packed)]` يُحدث
/// **UB فوريًا** بسبب خرق شرط المحاذاة؛ يجب دائمًا اشتقاق مؤشر خام مباشرةً عبر `&raw const`
/// أو `&raw mut` ثم استخدام `read_unaligned` / `write_unaligned`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct PackedHeader {
    pub tag: u8,
    pub len: u32,
}

/// اكتب قيمة جديدة في الحقل غير المحاذى `header.len` دون إنشاء مرجع وسيط `&mut u32`.
///
/// شرح الصيغة `&raw mut header.len`:
/// يُنشئ المعامل `&raw mut` (في Rust 2024) مؤشرًا خامًا `*mut u32` مباشرةً نحو عنوان الحقل
/// دون المرور بمرجع `&mut u32`، مما يتفادى UB عدم المحاذاة، ثم تُنفّذ الكتابة بأمان عبر
/// `std::ptr::write_unaligned` (أو `ptr.write_unaligned(new_len)`).
#[allow(unused_variables)]
pub fn write_packed_len(header: &mut PackedHeader, new_len: u32) {
    todo!("اشتق *mut u32 عبر &raw mut header.len ثم اكتب new_len بـ write_unaligned")
}

/// اقرأ الحقل غير المحاذى `header.len` عبر `&raw const header.len` و `read_unaligned`.
#[allow(unused_variables)]
pub fn read_packed_len(header: &PackedHeader) -> u32 {
    todo!("اشتق *const u32 عبر &raw const header.len ثم اقرأ القيمة بـ read_unaligned")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_at_mut_raw_splits_and_allows_disjoint_mutation() {
        let mut data = [1, 2, 3, 4, 5];
        let (left, right) = split_at_mut_raw(&mut data, 2);
        left[0] = 10;
        right[2] = 50;
        assert_eq!(left, &[10, 2]);
        assert_eq!(right, &[3, 4, 50]);
        assert_eq!(data, [10, 2, 3, 4, 50]);

        let (empty_l, all_r) = split_at_mut_raw(&mut data, 0);
        assert!(empty_l.is_empty());
        assert_eq!(all_r.len(), 5);

        let (all_l, empty_r) = split_at_mut_raw(&mut data, 5);
        assert_eq!(all_l.len(), 5);
        assert!(empty_r.is_empty());
    }

    #[test]
    #[should_panic(expected = "mid خارج حدود الشريحة")]
    fn split_at_mut_raw_panics_when_mid_out_of_bounds() {
        let mut data = [1, 2, 3];
        let _ = split_at_mut_raw(&mut data, 4);
    }

    #[test]
    fn shared_counter_increments_through_shared_ref() {
        let counter = SharedCounter::new(10);
        assert_eq!(counter.get(), 10);
        assert_eq!(counter.inc(), 11);
        assert_eq!(counter.inc(), 12);
        assert_eq!(counter.get(), 12);
    }

    #[test]
    fn write_and_read_packed_len_without_ub() {
        let mut hdr = PackedHeader { tag: 7, len: 100 };
        assert_eq!(read_packed_len(&hdr), 100);
        write_packed_len(&mut hdr, 0xDEAD_BEEF);
        let tag = hdr.tag;
        assert_eq!(tag, 7);
        assert_eq!(read_packed_len(&hdr), 0xDEAD_BEEF);
    }
}
