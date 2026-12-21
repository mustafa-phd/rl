//! # مختبر المستوى 7: تغليف `unsafe` وحدود FFI دون سلوك غير معرّف (UB)
//!
//! الهدف: بناء أغلفة آمنة فوق ثلاث بدائيات منخفضة المستوى:
//! 1. `init_array`: تهيئة مصفوفة ثابتة عبر `MaybeUninit` دون قراءة ذاكرة غير مهيّأة.
//! 2. `safe_slice_from_ffi`: التحقق من حدود المؤشر والطول قبل `slice::from_raw_parts`.
//! 3. `OwnedBox<T>`: غلاف ملكية آمن حول `NonNull<T>` يحرّر الذاكرة عند `Drop`.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-07-unsafe-ffi
//! ```
//! وعند توفر Miri تحقّق من انعدام UB والتسريب:
//! ```text
//! cargo +nightly miri test -p ex-07-unsafe-ffi
//! ```

use std::mem::MaybeUninit;
use std::ptr::NonNull;

/// أخطاء التحقق عند حدود FFI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FfiError {
    NullPointer,
    LengthOverflow,
}

/// هيّئ مصفوفة `[u32; N]` عنصرًا بعنصر عبر `MaybeUninit` ثم حوّلها إلى مصفوفة مهيّأة.
///
/// تلميح: أنشئ `let mut arr = [MaybeUninit::<u32>::uninit(); N];`، اكتب كل عنصر عبر
/// `slot.write(init(i))`، ثم حوّلها عبر `arr.map(|slot| unsafe { slot.assume_init() })`.
#[allow(unused_variables, unused_mut)]
pub fn init_array<const N: usize>(mut init: impl FnMut(usize) -> u32) -> [u32; N] {
    let _ = MaybeUninit::<u32>::uninit();
    todo!("هيّئ عناصر المصفوفة بـ MaybeUninit ثم أعدها بأمان")
}

/// تحقّق من ثوابت حدود FFI ثم أنشئ شريحة `&'a [u8]`.
///
/// القواعد المطلوبة:
/// - إذا كان `len == 0`: أعد `Ok(&[])` فورًا حتى لو كان `ptr` فارغًا (`null`)،
///   لأن `slice::from_raw_parts` يشترط مؤشرًا غير فارغ حتى عند الطول 0.
/// - إذا كان `ptr.is_null()` (مع `len > 0`): أعد `Err(FfiError::NullPointer)`.
/// - إذا كان `len > isize::MAX as usize`: أعد `Err(FfiError::LengthOverflow)`.
/// - وإلا استدعِ `std::slice::from_raw_parts(ptr, len)`.
///
/// # Safety
/// إذا كان `ptr` غير فارغ و `len > 0`، يجب أن يشير `ptr` إلى `len` بايت مهيّأ
/// ومتجاور وصالح للقراءة طوال مدة الصلاحية `'a`.
#[allow(unused_variables)]
pub unsafe fn safe_slice_from_ffi<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], FfiError> {
    todo!("تحقق من len == 0 و ptr.is_null() و isize::MAX ثم استدعِ slice::from_raw_parts")
}

/// غلاف ملكية آمن وبسيط حول مؤشر `NonNull<T>` مخصَّص على الكومة عبر `Box`.
pub struct OwnedBox<T> {
    // أزل #[allow(dead_code)] بعد استخدام ptr في get/get_mut/Drop.
    #[allow(dead_code)]
    ptr: NonNull<T>,
}

impl<T> OwnedBox<T> {
    /// خصّص `value` على الكومة عبر `Box::into_raw(Box::new(value))` وغلّفها بـ `NonNull`.
    #[allow(unused_variables)]
    pub fn new(value: T) -> Self {
        todo!("خصّص القيمة عبر Box::into_raw و NonNull::new_unchecked")
    }

    /// أعد مرجعًا مشتركًا `&T` إلى القيمة المملوكة.
    pub fn get(&self) -> &T {
        todo!("أعد مرجعًا عبر unsafe {{ self.ptr.as_ref() }} مع تعليق SAFETY")
    }

    /// أعد مرجعًا قابلًا للتعديل `&mut T` إلى القيمة المملوكة.
    pub fn get_mut(&mut self) -> &mut T {
        todo!("أعد مرجعًا متغيرًا عبر unsafe {{ self.ptr.as_mut() }} مع تعليق SAFETY")
    }
}

impl<T> Drop for OwnedBox<T> {
    fn drop(&mut self) {
        // ثابت مكسور عمدًا: لا يحرّر الذاكرة ولا يستدعي Drop للقيمة T!
        // أصلحه باستعادة الملكية عبر:
        // unsafe { drop(Box::from_raw(self.ptr.as_ptr())); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn init_array_populates_all_elements() {
        let squares: [u32; 5] = init_array(|i| (i * i) as u32);
        assert_eq!(squares, [0, 1, 4, 9, 16]);

        let empty: [u32; 0] = init_array(|_| 99);
        assert_eq!(empty, []);
    }

    #[test]
    fn safe_slice_from_ffi_validates_boundaries() {
        let data = [10u8, 20, 30, 40];

        // SAFETY: ptr null مع len == 0 يجب أن يعيد شريحة فارغة دون استدعاء from_raw_parts.
        let empty = unsafe { safe_slice_from_ffi(std::ptr::null(), 0) };
        assert_eq!(empty, Ok(&[][..]));

        // SAFETY: ptr null مع len > 0 يُرفض قبل أي قراءة.
        let null_err = unsafe { safe_slice_from_ffi(std::ptr::null(), 4) };
        assert_eq!(null_err, Err(FfiError::NullPointer));

        // SAFETY: الطول الأكبر من isize::MAX يُرفض قبل إنشاء الشريحة.
        let overflow_err = unsafe { safe_slice_from_ffi(data.as_ptr(), (isize::MAX as usize) + 1) };
        assert_eq!(overflow_err, Err(FfiError::LengthOverflow));

        // SAFETY: data مصفوفة صالحة ومهيأة بطول 4.
        let valid = unsafe { safe_slice_from_ffi(data.as_ptr(), data.len()) };
        assert_eq!(valid, Ok(&data[..]));
    }

    #[test]
    fn owned_box_reads_mutates_and_runs_drop_once() {
        struct DropTracker<'a>(&'a Cell<usize>);
        impl Drop for DropTracker<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        let drops = Cell::new(0usize);
        {
            let mut boxed = OwnedBox::new((10u32, DropTracker(&drops)));
            assert_eq!(boxed.get().0, 10);
            boxed.get_mut().0 = 42;
            assert_eq!(boxed.get().0, 42);
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 1, "يجب تشغيل Drop مرة واحدة بالضبط دون تسريب");
    }
}
