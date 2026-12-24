use std::cell::UnsafeCell;
use std::ptr;
use std::slice;

/// خلية تعديل داخلي مصغّرة مبنية فوق [`UnsafeCell`] لتوضيح قواعد الترادف (`Aliasing`).
///
/// لأن `UnsafeCell<T>` لا يحقق `Sync`، تبقى هذه الخلية محصورة بخيط واحد ولا تمنح مراجع
/// `&T` أو `&mut T` متداخلة، بل تنقل القيم عبر `ptr::replace` ونسخ `Copy`.
///
/// ```
/// use level_07_unsafe_miri::MiniCell;
///
/// let cell = MiniCell::new(10u32);
/// assert_eq!(cell.get(), 10);
/// cell.set(42);
/// assert_eq!(cell.get(), 42);
/// ```
pub struct MiniCell<T> {
    inner: UnsafeCell<T>,
}

impl<T> MiniCell<T> {
    /// إنشاء خلية جديدة بقيمة ابتدائية.
    pub const fn new(value: T) -> Self {
        Self {
            inner: UnsafeCell::new(value),
        }
    }

    /// استبدال القيمة الداخلية وإرجاع القيمة القديمة دون إبقاء أي مرجع متداخل حيّ.
    pub fn replace(&self, value: T) -> T {
        // SAFETY: `MiniCell` غير `Sync` (خيط واحد فقط)، ولا توجد مراجع `&T` أو `&mut T`
        // حيّة تشير إلى الداخل أثناء تنفيذ `ptr::replace`.
        unsafe { ptr::replace(self.inner.get(), value) }
    }

    /// تعيين قيمة جديدة وإسقاط القيمة القديمة بعد إتمام الاستبدال بأمان.
    pub fn set(&self, value: T) {
        let old = self.replace(value);
        drop(old);
    }

    /// استهلاك الخلية واستعادة القيمة الداخلية دون `unsafe`.
    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

impl<T: Copy> MiniCell<T> {
    /// قراءة نسخة من القيمة الداخلية للأنواع المحققة لـ `Copy`.
    pub fn get(&self) -> T {
        // SAFETY: `MiniCell` على خيط واحد فقط ولا توجد كتابة متزامنة على `self.inner.get()`.
        unsafe { *self.inner.get() }
    }

    /// تحديث القيمة الداخلية عبر دالة تحويل.
    pub fn update(&self, f: impl FnOnce(T) -> T) {
        let next = f(self.get());
        self.set(next);
    }
}

/// تقسيم شريحة قابلة للتعديل إلى شريحتين منفصلتين عبر المؤشرات الخام مع الحفاظ على
/// أصل المؤشر (`Provenance`) وقواعد `Stacked/Tree Borrows`.
///
/// ```
/// let mut data = [10, 20, 30, 40];
/// let (left, right) = level_07_unsafe_miri::split_at_mut_raw(&mut data, 2);
/// left[0] += 1;
/// right[1] += 2;
/// assert_eq!(data, [11, 20, 30, 42]);
/// ```
pub fn split_at_mut_raw<T>(slice: &mut [T], mid: usize) -> (&mut [T], &mut [T]) {
    let len = slice.len();
    assert!(
        mid <= len,
        "mid ({mid}) out of bounds for slice of length {len}"
    );

    let ptr = slice.as_mut_ptr();
    // SAFETY:
    // 1) `mid <= len` مضمونة بالتحقق أعلاه.
    // 2) كلتا الشريحتين مشتقتان من نفس المؤشر الخام `ptr` ولا تتقاطعان في الذاكرة:
    //    `[0, mid)` و `[mid, len)`.
    unsafe {
        (
            slice::from_raw_parts_mut(ptr, mid),
            slice::from_raw_parts_mut(ptr.add(mid), len - mid),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mini_cell_interior_mutability_is_miri_sound() {
        let cell = MiniCell::new(5u64);
        assert_eq!(cell.get(), 5);
        cell.update(|v| v * 3);
        assert_eq!(cell.get(), 15);
        assert_eq!(cell.replace(100), 15);
        assert_eq!(cell.into_inner(), 100);

        let string_cell = MiniCell::new(String::from("first"));
        let prev = string_cell.replace(String::from("second"));
        assert_eq!(prev, "first");
        string_cell.set(String::from("third"));
        assert_eq!(string_cell.into_inner(), "third");
    }

    #[test]
    fn split_at_mut_raw_preserves_disjoint_provenance() {
        let mut values = [1, 2, 3, 4, 5];
        let (left, right) = split_at_mut_raw(&mut values, 2);
        left[0] = 10;
        right[2] = 50;
        assert_eq!(left, &[10, 2]);
        assert_eq!(right, &[3, 4, 50]);
        assert_eq!(values, [10, 2, 3, 4, 50]);

        // حالات حدية: التقسيم عند البداية والنهاية
        let (empty_l, full_r) = split_at_mut_raw(&mut values, 0);
        assert!(empty_l.is_empty());
        assert_eq!(full_r.len(), 5);

        let (full_l, empty_r) = split_at_mut_raw(&mut values, 5);
        assert_eq!(full_l.len(), 5);
        assert!(empty_r.is_empty());
    }
}
