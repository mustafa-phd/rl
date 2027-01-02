use std::mem::{self, MaybeUninit};

/// تهيئة مصفوفة ثابتة الطول `[T; N]` باستخدام [`MaybeUninit`] دون الحاجة لقيمة افتراضية (`Default`).
///
/// إذا حدث `panic!` داخل الدالة `f` أثناء تهيئة العنصر `k`، يتم إسقاط العناصر المهيّأة
/// `0..k` فقط عبر `ptr::drop_in_place` لمنع تسريب الذاكرة.
///
/// ```
/// let squares = level_07_unsafe_miri::init_array_with::<u32, 4>(|i| ((i + 1) * (i + 1)) as u32);
/// assert_eq!(squares, [1, 4, 9, 16]);
/// ```
pub fn init_array_with<T, const N: usize>(mut f: impl FnMut(usize) -> T) -> [T; N] {
    struct InitGuard<'a, T, const N: usize> {
        buf: &'a mut [MaybeUninit<T>; N],
        initialized: usize,
    }

    impl<T, const N: usize> Drop for InitGuard<'_, T, N> {
        fn drop(&mut self) {
            for slot in self.buf.iter_mut().take(self.initialized) {
                // SAFETY: جميع الخانات في `0..self.initialized` كُتبت قيمها بنجاح قبل وقوع التوقّف الطارئ (`panic`).
                unsafe { slot.assume_init_drop() };
            }
        }
    }

    let mut buf: [MaybeUninit<T>; N] = [const { MaybeUninit::uninit() }; N];
    let mut guard = InitGuard {
        buf: &mut buf,
        initialized: 0,
    };

    for (i, slot) in guard.buf.iter_mut().enumerate() {
        slot.write(f(i));
        guard.initialized += 1;
    }

    // اكتملت التهيئة بنجاح؛ نلغي الحارس حتى لا يُسقط العناصر عند خروجه.
    mem::forget(guard);

    // SAFETY: جميع الخانات `0..N` تمت تهيئتها بالكامل في الحلقة أعلاه.
    buf.map(|slot| unsafe { slot.assume_init() })
}

#[cfg(test)]
#[path = "uninit_tests.rs"]
mod tests;
