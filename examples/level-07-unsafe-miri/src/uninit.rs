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
            for slot in &mut self.buf[..self.initialized] {
                // SAFETY: جميع الخانات في `0..self.initialized` كُتبت قيمها بنجاح قبل وقوع الـ panic.
                unsafe { slot.assume_init_drop() };
            }
        }
    }

    let mut buf: [MaybeUninit<T>; N] = [const { MaybeUninit::uninit() }; N];
    let mut guard = InitGuard {
        buf: &mut buf,
        initialized: 0,
    };

    for i in 0..N {
        guard.buf[i].write(f(i));
        guard.initialized += 1;
    }

    // اكتملت التهيئة بنجاح؛ نلغي الحارس حتى لا يُسقط العناصر عند خروجه.
    mem::forget(guard);

    // SAFETY: جميع الخانات `0..N` تمت تهيئتها بالكامل في الحلقة أعلاه.
    buf.map(|slot| unsafe { slot.assume_init() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;
    use std::slice;

    struct DropTracker {
        drops: Rc<Cell<usize>>,
        id: usize,
    }

    impl Drop for DropTracker {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    #[test]
    fn maybe_uninit_array_initializes_owned_values_without_leaks() {
        let drops = Rc::new(Cell::new(0));
        {
            let arr = init_array_with::<DropTracker, 4>(|i| DropTracker {
                drops: Rc::clone(&drops),
                id: i,
            });
            assert_eq!(arr[0].id, 0);
            assert_eq!(arr[3].id, 3);
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 4);
    }

    #[test]
    fn maybe_uninit_array_drops_partial_items_on_panic() {
        let drops = Rc::new(Cell::new(0));
        let drops_clone = Rc::clone(&drops);

        let result = catch_unwind(AssertUnwindSafe(move || {
            let _arr = init_array_with::<DropTracker, 5>(|i| {
                assert!(i < 3, "simulated panic during initialization");
                DropTracker {
                    drops: Rc::clone(&drops_clone),
                    id: i,
                }
            });
        }));

        assert!(result.is_err());
        // العناصر 0 و 1 و 2 فقط يجب أن تكون قد سقطت — لا تسريب ولا إسقاط لذاكرة غير مهيأة.
        assert_eq!(drops.get(), 3);
    }

    #[test]
    fn maybe_uninit_partial_prefix_and_drop_are_miri_sound() {
        let mut slot: MaybeUninit<String> = MaybeUninit::uninit();
        slot.write(String::from("uninit"));
        // SAFETY: `slot` مُهيّأ بـ `String` صالح عبر `write` أعلاه.
        unsafe {
            slot.assume_init_mut().push_str("-verified");
            assert_eq!(slot.assume_init_ref(), "uninit-verified");
            slot.assume_init_drop();
        }

        let mut buf: [MaybeUninit<u8>; 12] = [const { MaybeUninit::uninit() }; 12];
        let src = b"prefix";
        for (dst, &byte) in buf[..src.len()].iter_mut().zip(src) {
            dst.write(byte);
        }
        // SAFETY: البادئة `0..src.len()` مهيّأة بالكامل، ولا نلمس الذيل غير المهيّأ.
        let init_slice = unsafe { slice::from_raw_parts(buf.as_ptr().cast::<u8>(), src.len()) };
        assert_eq!(init_slice, b"prefix");
    }
}
